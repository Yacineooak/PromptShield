import { resolveConfig } from "./config/resolve";
import type { PromptShieldConfigInput, ResolvedConfig } from "./config/schema";
import { HeuristicDetector } from "./detectors/heuristic/heuristic-detector";
import { Enforcer } from "./enforcement/enforcer";
import { InvalidInputError, PromptShieldBlockedError } from "./errors";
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
import { PolicyEngine } from "./policy/policy-engine";
import { RiskScorer } from "./scoring/risk-scorer";
import type { InspectInput, InspectRequest, InspectSegmentInput, Principal } from "./types/content";
import type { Detector } from "./types/detection";
import type { InspectionResult } from "./types/results";
import type { Direction } from "./types/threat";
import { Fingerprinter } from "./utils/crypto";

/** Optional collaborators. Everything has an in-process default. */
export interface PromptShieldDependencies {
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
  };
}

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
  protected readonly fingerprinter: Fingerprinter;
  protected readonly pipeline: InspectionPipeline;
  protected readonly detectorList: readonly Detector[];

  constructor(config: PromptShieldConfigInput = {}, deps: PromptShieldDependencies = {}) {
    this.config = resolveConfig(config);
    this.logger = deps.logger ?? noopLogger;
    this.metrics = new PromptShieldMetrics(deps.metrics ?? new MetricsRegistry());
    this.events = deps.eventSink ?? new MemoryEventSink();
    this.fingerprinter = new Fingerprinter(this.config.privacy.fingerprintSalt);
    this.detectorList = deps.replaceDetectors ?? [
      ...this.buildDetectors(),
      ...(deps.detectors ?? []),
    ];

    const scorer = new RiskScorer(this.config.scoring, this.config.policy);
    const policy = new PolicyEngine(this.config.policy);
    const enforcer = new Enforcer(
      this.config.enforcement,
      this.fingerprinter,
      this.config.policy.exposeDetailsToClient,
    );
    this.pipeline = new InspectionPipeline({
      config: this.config,
      detectors: this.detectorList,
      ...(deps.escalation ? { escalation: deps.escalation } : {}),
      ...(deps.conversation ? { conversation: deps.conversation } : {}),
      ...(deps.canaries ? { canaries: deps.canaries } : {}),
      scorer,
      policy,
      enforcer,
      logger: this.logger,
      metrics: this.metrics,
      tracer: deps.tracer ?? noopTracer,
      events: this.events,
      fingerprinter: this.fingerprinter,
    });
  }

  /** Built-in detectors for the configured mode. Extended by later layers. */
  protected buildDetectors(): Detector[] {
    const out: Detector[] = [];
    const h = this.config.detectors.heuristic;
    if (h.enabled) {
      out.push(
        new HeuristicDetector({
          disabledRules: h.disabledRules,
          ruleOverrides: h.ruleOverrides,
          customRules: h.customRules,
          sources: h.sources,
          detectionThreshold: h.detectionThreshold,
          includeExcerpts: this.config.privacy.includeExcerpts,
          maxExcerptChars: this.config.privacy.maxExcerptChars,
        }),
      );
    }
    return out;
  }

  /** Active detector ids, in evaluation order. */
  get detectors(): string[] {
    return this.detectorList.map((d) => d.id);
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
        message: result.segments.find((s) => !s.decision.allowed)?.enforcement.message,
      });
    }
    return result;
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

  /** Flushes and closes owned resources (event sinks, timers). */
  async close(): Promise<void> {
    await this.events.flush?.();
    await this.events.close?.();
  }
}
