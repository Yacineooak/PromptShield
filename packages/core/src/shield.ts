import { resolveConfig } from "./config/resolve";
import type { PromptShieldConfigInput, ResolvedConfig } from "./config/schema";
import { ClassifierDetector } from "./detectors/classifier/classifier-detector";
import type { ClassifierProvider } from "./detectors/classifier/types";
import { HeuristicDetector } from "./detectors/heuristic/heuristic-detector";
import {
  CanaryDetector,
  CanaryManager,
  type CanaryInjectionResult,
  type CanaryInjectionStrategy,
  type CanaryRecord,
} from "./detectors/output/canary";
import { SensitiveDataDetector, SensitiveDataScanner } from "./detectors/output/sensitive-data";
import type { EmbeddingProvider } from "./detectors/semantic/embedding-provider";
import { LexicalHashingEmbeddingProvider } from "./detectors/semantic/lexical-provider";
import { SemanticDetector } from "./detectors/semantic/semantic-detector";
import { Enforcer } from "./enforcement/enforcer";
import { ConfigurationError, InvalidInputError, PromptShieldBlockedError } from "./errors";
import { MemoryEventSink, type EventSink } from "./observability/events";
import { noopLogger, type Logger } from "./observability/logger";
import { MetricsRegistry, PromptShieldMetrics } from "./observability/metrics";
import { noopTracer, type TracerLike } from "./observability/tracing";
import type {
  CanaryResolver,
  ConversationAnalyzer,
  EscalationDetector,
} from "./pipeline/contracts";
import { InspectionPipeline, type PipelineRequest } from "./pipeline/pipeline";
import { StreamGuard, type StreamGuardOptions } from "./pipeline/stream-guard";
import { PolicyEngine } from "./policy/policy-engine";
import { RiskScorer } from "./scoring/risk-scorer";
import { ConversationTracker } from "./security/conversation/conversation-tracker";
import { ToolGateway } from "./security/tool-gateway/tool-gateway";
import type {
  ToolCall,
  ToolCallContext,
  ToolCallDecision,
  ToolGatewayConfig,
  ToolTaint,
} from "./security/tool-gateway/types";
import { MemoryStore, type KeyValueStore } from "./storage/kv";
import type { InspectInput, InspectRequest, InspectSegmentInput, Principal } from "./types/content";
import type { Detector } from "./types/detection";
import type { InspectionResult } from "./types/results";
import type { ContentSource, Direction, ThreatCategory } from "./types/threat";
import { Fingerprinter } from "./utils/crypto";

/** Optional collaborators. Everything has an in-process default. */
export interface PromptShieldDependencies {
  /** Semantic layer provider. Default: built-in offline lexical-concept embeddings. */
  embeddingProvider?: EmbeddingProvider;
  /** Required when `detectors.classifier.enabled`. */
  classifierProvider?: ClassifierProvider;
  /** Short-lived state (canaries, conversation state). Default: in-process MemoryStore. */
  store?: KeyValueStore;
  /** Tool gateway policies (validateToolCall). */
  tools?: ToolGatewayConfig;
  /** Extra detectors appended to the built-in layers. */
  detectors?: readonly Detector[];
  /** Replaces the built-in detector set entirely (advanced / testing). */
  replaceDetectors?: readonly Detector[];
  escalation?: EscalationDetector;
  conversation?: ConversationAnalyzer;
  canaries?: CanaryResolver;
  eventSink?: EventSink;
  logger?: Logger;
  metrics?: MetricsRegistry;
  tracer?: TracerLike;
}

export interface InspectOptions {
  direction?: Direction;
  requestId?: string;
  conversationId?: string;
  principal?: Principal;
  canaryTokens?: readonly string[];
  signal?: AbortSignal;
  /** Suppress events and request metrics (internal scans). */
  quiet?: boolean;
}

function isInspectRequest(input: unknown): input is InspectRequest {
  return (
    typeof input === "object" &&
    input !== null &&
    !Array.isArray(input) &&
    Array.isArray((input as InspectRequest).segments)
  );
}

/** Normalizes the accepted input shapes into a pipeline request. */
export function toPipelineRequest(
  input: InspectInput,
  options: InspectOptions = {},
): PipelineRequest {
  let base: InspectRequest;
  if (typeof input === "string") base = { segments: [{ content: input }] };
  else if (Array.isArray(input)) base = { segments: input as readonly InspectSegmentInput[] };
  else if (isInspectRequest(input)) base = input;
  else if (
    input &&
    typeof input === "object" &&
    typeof (input as InspectSegmentInput).content === "string"
  )
    base = { segments: [input as InspectSegmentInput] };
  else
    throw new InvalidInputError(
      "inspect() expects a string, a segment, an array of segments, or { segments: [...] }",
    );

  const direction = options.direction ?? base.direction ?? "input";
  const requestId = options.requestId ?? base.requestId;
  const conversationId = options.conversationId ?? base.conversationId;
  const principal = options.principal ?? base.principal;
  const canaryTokens = options.canaryTokens ?? base.canaryTokens;
  const signal = options.signal ?? base.signal;
  return {
    segments: base.segments,
    direction,
    ...(requestId ? { requestId } : {}),
    ...(conversationId ? { conversationId } : {}),
    ...(principal ? { principal } : {}),
    ...(canaryTokens ? { canaryTokens } : {}),
    ...(signal ? { signal } : {}),
    ...(options.quiet ? { quiet: true } : {}),
  };
}

const UNTRUSTED_SOURCES: ReadonlySet<ContentSource> = new Set([
  "user",
  "retrieval",
  "tool",
  "external_api",
  "assistant",
]);

/**
 * PromptShield — the primary SDK entry point.
 *
 * ```ts
 * const shield = new PromptShield({ mode: "balanced" });
 * const result = await shield.inspect({ content: userPrompt, source: "user" });
 * if (!result.allowed) throw new Error("Request blocked by PromptShield");
 * ```
 *
 * A result is a risk assessment, not a guarantee: `allowed: true` means no
 * configured layer found sufficient evidence of an attack.
 */
export class PromptShield {
  readonly config: ResolvedConfig;
  readonly metrics: PromptShieldMetrics;
  readonly events: EventSink;
  readonly logger: Logger;
  /** Per-request canary tokens (leak detection). */
  readonly canaries: CanaryManager;
  readonly store: KeyValueStore;
  protected readonly fingerprinter: Fingerprinter;
  protected readonly pipeline: InspectionPipeline;
  protected readonly detectorList: readonly Detector[];
  protected readonly heuristic: HeuristicDetector;
  protected readonly sensitive: SensitiveDataScanner;
  protected readonly scorer: RiskScorer;
  protected readonly semantic: SemanticDetector | undefined;
  protected readonly conversationTracker: ConversationAnalyzer | undefined;
  private readonly toolGateway: ToolGateway | undefined;
  private readonly ownsStore: boolean;

  constructor(config: PromptShieldConfigInput = {}, deps: PromptShieldDependencies = {}) {
    this.config = resolveConfig(config);
    const cfg = this.config;
    this.logger = deps.logger ?? noopLogger;
    this.metrics = new PromptShieldMetrics(deps.metrics ?? new MetricsRegistry());
    this.events = deps.eventSink ?? new MemoryEventSink();
    this.fingerprinter = new Fingerprinter(cfg.privacy.fingerprintSalt);
    this.ownsStore = !deps.store;
    this.store = deps.store ?? new MemoryStore();
    this.scorer = new RiskScorer(cfg.scoring, cfg.policy);

    const h = cfg.detectors.heuristic;
    this.heuristic = new HeuristicDetector({
      disabledRules: h.disabledRules,
      ruleOverrides: h.ruleOverrides,
      customRules: h.customRules,
      sources: h.sources,
      detectionThreshold: h.detectionThreshold,
      includeExcerpts: cfg.privacy.includeExcerpts,
      maxExcerptChars: cfg.privacy.maxExcerptChars,
      directions:
        cfg.detectors.output.enabled && cfg.detectors.output.heuristicScan
          ? ["input", "output"]
          : ["input"],
    });
    this.sensitive = new SensitiveDataScanner(cfg.detectors.output);
    this.canaries = new CanaryManager(this.store, cfg.detectors.output.canary);

    const s = cfg.detectors.semantic;
    this.semantic = s.enabled
      ? new SemanticDetector(deps.embeddingProvider ?? new LexicalHashingEmbeddingProvider(), {
          ...(s.threshold !== undefined ? { threshold: s.threshold } : {}),
          ...(s.margin !== undefined ? { margin: s.margin } : {}),
          topK: s.topK,
          maxChunks: s.maxChunks,
          chunkTokens: s.chunkTokens,
          sources: s.sources,
          useBenignAnchors: s.useBenignAnchors,
          cacheSize: s.cacheSize,
        })
      : undefined;

    let escalation = deps.escalation;
    if (!escalation && cfg.detectors.classifier.enabled) {
      if (!deps.classifierProvider) {
        throw new ConfigurationError("Classifier enabled without a provider", [
          "pass deps.classifierProvider (e.g. new OpenAICompatibleClassifierProvider(...))",
        ]);
      }
      escalation = new ClassifierDetector(deps.classifierProvider, cfg.detectors.classifier, (t) =>
        this.sensitive.redact(t),
      );
    }

    const c = cfg.detectors.conversation;
    this.conversationTracker =
      deps.conversation ??
      (c.enabled
        ? new ConversationTracker(
            c,
            this.heuristic,
            c.mode === "stateful" ? this.store : undefined,
            (id) => this.fingerprinter.fingerprint(`conv:${id}`, 24),
          )
        : undefined);

    this.detectorList = deps.replaceDetectors ?? [
      ...this.buildDetectors(),
      ...(deps.detectors ?? []),
    ];
    this.toolGateway = deps.tools
      ? new ToolGateway(deps.tools, {
          heuristic: this.heuristic,
          sensitive: this.sensitive,
          scorer: this.scorer,
          metrics: this.metrics,
          requireApprovalForSensitiveTools: cfg.policy.requireApprovalForSensitiveTools,
        })
      : undefined;

    this.pipeline = new InspectionPipeline({
      config: cfg,
      detectors: this.detectorList,
      ...(escalation ? { escalation } : {}),
      ...(this.conversationTracker ? { conversation: this.conversationTracker } : {}),
      canaries: deps.canaries ?? this.canaries,
      scorer: this.scorer,
      policy: new PolicyEngine(cfg.policy),
      enforcer: new Enforcer(cfg.enforcement, this.fingerprinter, cfg.policy.exposeDetailsToClient),
      logger: this.logger,
      metrics: this.metrics,
      tracer: deps.tracer ?? noopTracer,
      events: this.events,
      fingerprinter: this.fingerprinter,
    });
  }

  /** Built-in detectors for the configured mode. */
  protected buildDetectors(): Detector[] {
    const cfg = this.config;
    const out: Detector[] = [];
    if (cfg.detectors.heuristic.enabled) out.push(this.heuristic);
    if (this.semantic) out.push(this.semantic);
    if (cfg.detectors.output.enabled) {
      out.push(new SensitiveDataDetector(this.sensitive, cfg.detectors.output.scanInput));
      if (cfg.detectors.output.canary.enabled) out.push(new CanaryDetector());
    }
    return out;
  }

  /** Active detector ids, in evaluation order. */
  get detectors(): string[] {
    return this.detectorList.map((d) => d.id);
  }

  /** Pre-computes exemplar embeddings so the first request does not pay for it. */
  async warmup(): Promise<void> {
    await this.semantic?.warmup();
  }

  /**
   * Inspects input content (prompts, history, retrieved chunks, tool results).
   * Accepts a string, a segment, an array of segments, or a full InspectRequest.
   */
  async inspect(input: InspectInput, options: InspectOptions = {}): Promise<InspectionResult> {
    return this.pipeline.run(toPipelineRequest(input, options));
  }

  /** Inspects model output (direction `output`, default source `assistant`). */
  async inspectOutput(
    output: string | InspectSegmentInput | readonly InspectSegmentInput[],
    options: Omit<InspectOptions, "direction"> = {},
  ): Promise<InspectionResult> {
    const segments: readonly InspectSegmentInput[] =
      typeof output === "string"
        ? [{ content: output, source: "assistant" }]
        : Array.isArray(output)
          ? (output as readonly InspectSegmentInput[])
          : [output as InspectSegmentInput];
    return this.pipeline.run(toPipelineRequest({ segments }, { ...options, direction: "output" }));
  }

  /** Inspects and throws PromptShieldBlockedError when not allowed. */
  async assertAllowed(
    input: InspectInput,
    options: InspectOptions = {},
  ): Promise<InspectionResult> {
    const result = await this.inspect(input, options);
    if (!result.allowed) {
      throw new PromptShieldBlockedError({
        requestId: result.requestId,
        action: result.action,
        categories: result.risk.categories,
        score: result.risk.score,
        ...(result.segments.find((s) => !s.decision.allowed)?.enforcement.message
          ? { message: result.segments.find((s) => !s.decision.allowed)?.enforcement.message }
          : {}),
      });
    }
    return result;
  }

  /** Issues a canary token for a request (store-backed, TTL-bound). */
  issueCanary(requestId: string): Promise<CanaryRecord> {
    return this.canaries.issue(requestId);
  }

  /** Provider-neutral, opt-in canary injection (see CanaryManager.inject). */
  injectCanary<M extends { role: string; content?: unknown }>(
    messages: readonly M[],
    token: string,
    strategy: CanaryInjectionStrategy = "system-suffix",
  ): CanaryInjectionResult<M> {
    return CanaryManager.inject(messages, token, strategy);
  }

  /** Streaming output guard with the configured strategy (see StreamGuard). */
  createStreamGuard(options: StreamGuardOptions = {}): StreamGuard {
    return new StreamGuard(this, {
      mode: this.config.streaming.mode,
      holdbackChars: this.config.streaming.holdbackChars,
      scanIntervalChars: this.config.streaming.scanIntervalChars,
      ...options,
    });
  }

  /** Validates a proposed tool call. Requires `deps.tools`. Never executes the tool. */
  async validateToolCall(call: ToolCall, context: ToolCallContext = {}): Promise<ToolCallDecision> {
    if (!this.toolGateway)
      throw new ConfigurationError("Tool gateway not configured", [
        "pass deps.tools to the PromptShield constructor",
      ]);
    const decision = await this.toolGateway.validate(call, context);
    if (decision.decision !== "allow") {
      void Promise.resolve(
        this.events.emit({
          id: `tool_${call.id ?? Date.now().toString(36)}_${decision.decision}`,
          timestamp: new Date().toISOString(),
          type: "tool_call",
          requestId: context.requestId ?? "unknown",
          ...(context.principal
            ? { principalRef: this.fingerprinter.fingerprint(`principal:${context.principal.id}`) }
            : {}),
          direction: "output",
          mode: this.config.mode,
          action: decision.decision === "deny" ? "block" : "require_approval",
          allowed: false,
          score: decision.risk.score,
          severity: decision.risk.severity,
          categories: decision.risk.categories,
          detectorIds: ["tool-gateway"],
          ruleIds: [
            ...new Set(
              decision.findings
                .flatMap((f) => f.evidence.map((e) => e.ruleId ?? ""))
                .filter(Boolean),
            ),
          ],
          segments: [],
          durationMs: 0,
          degraded: false,
          metadata: { tool: decision.toolName, decision: decision.decision },
        }),
      ).catch(() => this.metrics.eventsDropped.inc({ sink: "primary" }));
    }
    return decision;
  }

  /** Derives tool-call taint from an inspection of the turn's context. */
  taintFrom(result: InspectionResult): ToolTaint {
    const untrusted = result.segments.filter((s) => UNTRUSTED_SOURCES.has(s.source));
    const categories = new Set<ThreatCategory>();
    for (const s of untrusted) for (const c of s.risk.categories) categories.add(c);
    return {
      maxScore: Math.max(0, ...untrusted.map((s) => s.risk.score)),
      categories: [...categories],
      sources: [...new Set(untrusted.filter((s) => s.risk.score > 0).map((s) => s.source))],
    };
  }

  /** Records an operator-reported false positive (metrics + event). */
  reportFalsePositive(details: {
    eventId?: string;
    requestId: string;
    categories: readonly string[];
    note?: string;
  }): void {
    for (const c of details.categories.length ? details.categories : ["unknown"])
      this.metrics.falsePositiveReports.inc({ category: c });
    void Promise.resolve(
      this.events.emit({
        id: `fp_${details.requestId}`,
        timestamp: new Date().toISOString(),
        type: "false_positive_report",
        requestId: details.requestId,
        direction: "input",
        mode: this.config.mode,
        action: "allow",
        allowed: true,
        score: 0,
        severity: "none",
        categories: [],
        detectorIds: [],
        ruleIds: [],
        segments: [],
        durationMs: 0,
        degraded: false,
        metadata: {
          ...(details.eventId ? { eventId: details.eventId } : {}),
          reportedCategories: details.categories.join(",").slice(0, 200),
        },
      }),
    ).catch(() => this.metrics.eventsDropped.inc({ sink: "primary" }));
  }

  /** Flushes and closes owned resources (event sinks, in-process store timers). */
  async close(): Promise<void> {
    await this.events.flush?.();
    await this.events.close?.();
    if (this.ownsStore) await this.store.close?.();
  }
}
