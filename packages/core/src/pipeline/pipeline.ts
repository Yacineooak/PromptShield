import type { ResolvedConfig } from "../config/schema";
import type { Enforcer } from "../enforcement/enforcer";
import { AbortedError, InvalidInputError, TimeoutError } from "../errors";
import { normalizeText } from "../normalization/normalize";
import { buildSecurityEvent, type EventSink } from "../observability/events";
import type { Logger } from "../observability/logger";
import type { PromptShieldMetrics } from "../observability/metrics";
import { withSpan, type TracerLike } from "../observability/tracing";
import type { PolicyEngine } from "../policy/policy-engine";
import type { RiskScorer } from "../scoring/risk-scorer";
import { resolveChannel, resolveTrust } from "../security/trust/trust-boundary";
import type { InspectSegmentInput, NormalizedSegment, Principal } from "../types/content";
import type {
  DetectionContext,
  DetectionResult,
  Detector,
  DetectorFailure,
} from "../types/detection";
import type {
  ClassifierUsage,
  InspectionResult,
  PolicyDecision,
  RiskAssessment,
  SegmentInspection,
  StageTiming,
} from "../types/results";
import {
  ACTION_STRICTNESS,
  isPermissiveAction,
  type Direction,
  type DetectorLayer,
} from "../types/threat";
import { elapsedMs, errorMessage, mapWithConcurrency, nowMs } from "../utils/async";
import { newId, type Fingerprinter } from "../utils/crypto";
import { round } from "../utils/math";
import type {
  CanaryResolver,
  ConversationAnalysis,
  ConversationAnalyzer,
  EscalationDetector,
} from "./contracts";

export interface PipelineComponents {
  config: ResolvedConfig;
  detectors: readonly Detector[];
  escalation?: EscalationDetector;
  conversation?: ConversationAnalyzer;
  canaries?: CanaryResolver;
  scorer: RiskScorer;
  policy: PolicyEngine;
  enforcer: Enforcer;
  logger: Logger;
  metrics: PromptShieldMetrics;
  tracer: TracerLike;
  events: EventSink;
  fingerprinter: Fingerprinter;
}

export interface PipelineRequest {
  segments: readonly InspectSegmentInput[];
  direction: Direction;
  requestId?: string;
  conversationId?: string;
  principal?: Principal;
  canaryTokens?: readonly string[];
  signal?: AbortSignal;
  /** Internal scans (e.g. incremental stream windows): no events, no request metrics. */
  quiet?: boolean;
}

interface SegmentState {
  segment: NormalizedSegment;
  results: DetectionResult[];
  failures: DetectorFailure[];
  inspected: boolean;
  applicable: number;
}

/** Detectors may opt in to running on trusted segments (e.g. secret scanning). */
interface TrustAware {
  readonly inspectsTrusted?: boolean;
}

const EMPTY_USAGE: ClassifierUsage = {
  calls: 0,
  inputTokens: 0,
  outputTokens: 0,
  estimatedCost: null,
  currency: null,
};

function limitResult(segmentId: string, message: string): DetectionResult {
  return {
    detectorId: "input-limits",
    detectorVersion: "1.0.0",
    layer: "heuristic",
    segmentId,
    category: "resource_abuse",
    categoryScores: { resource_abuse: 1 },
    detected: true,
    confidence: 1,
    calibration: "deterministic",
    severity: "high",
    evidence: [
      { kind: "limit", category: "resource_abuse", ruleId: "PS-LIMIT-001", description: message },
    ],
    processingTimeMs: 0,
  };
}

/**
 * Orchestrates one inspection: limits → normalization/provenance → base
 * detectors → conversation analysis → (escalation) → scoring → policy →
 * enforcement → events/metrics. Never throws for detector failures; those
 * are recorded and handled per the configured failure modes.
 */
export class InspectionPipeline {
  constructor(private readonly c: PipelineComponents) {}

  async run(req: PipelineRequest): Promise<InspectionResult> {
    const { config, metrics, tracer } = this.c;
    const started = nowMs();
    const requestId = req.requestId ?? newId("req");
    const stages: StageTiming[] = [];
    const timed = async <T>(name: string, fn: () => Promise<T>): Promise<T> => {
      const s = nowMs();
      try {
        return await fn();
      } finally {
        stages.push({ stage: name, durationMs: elapsedMs(s) });
      }
    };

    const controller = new AbortController();
    const timer = setTimeout(
      () =>
        controller.abort(new TimeoutError("inspection pipeline", config.limits.pipelineTimeoutMs)),
      config.limits.pipelineTimeoutMs,
    );
    const onParentAbort = (): void => controller.abort(new AbortedError());
    // An already-aborted signal never fires "abort" again: check it explicitly.
    if (req.signal?.aborted) onParentAbort();
    else req.signal?.addEventListener("abort", onParentAbort, { once: true });

    try {
      return await withSpan(
        tracer,
        "promptshield.inspect",
        {
          "promptshield.direction": req.direction,
          "promptshield.mode": config.mode,
          "promptshield.segments": req.segments.length,
        },
        async (span) => {
          const result = await this.execute(req, requestId, controller.signal, timed);
          result.timings = { totalMs: elapsedMs(started), stages };
          span.setAttribute("promptshield.action", result.action);
          span.setAttribute("promptshield.score", result.risk.score);
          if (req.quiet) return result;
          metrics.requests.inc({ direction: req.direction, mode: config.mode });
          metrics.pipelineLatency.observe(
            { direction: req.direction, mode: config.mode },
            result.timings.totalMs,
          );
          metrics.riskScore.observe({ direction: req.direction }, result.risk.score);
          if (!result.allowed)
            metrics.blocked.inc({ direction: req.direction, action: result.action });
          this.emitEvent(result, req);
          return result;
        },
      );
    } finally {
      clearTimeout(timer);
      req.signal?.removeEventListener("abort", onParentAbort);
    }
  }

  private async execute(
    req: PipelineRequest,
    requestId: string,
    signal: AbortSignal,
    timed: <T>(name: string, fn: () => Promise<T>) => Promise<T>,
  ): Promise<InspectionResult> {
    const { config } = this.c;
    const limits = config.limits;
    let limitViolation: { index: number; message: string } | null = null;

    if (req.segments.length > limits.maxSegments) {
      limitViolation = {
        index: 0,
        message: `request has ${req.segments.length} segments (limit ${limits.maxSegments})`,
      };
    }
    let total = 0;
    req.segments.forEach((s, i) => {
      if (typeof s?.content !== "string")
        throw new InvalidInputError(`segment ${i}: content must be a string`);
      total += s.content.length;
      if (
        !limitViolation &&
        s.content.length > limits.maxSegmentChars &&
        limits.oversizeAction === "block"
      ) {
        limitViolation = {
          index: i,
          message: `segment ${i} has ${s.content.length} characters (limit ${limits.maxSegmentChars})`,
        };
      }
    });
    if (!limitViolation && total > limits.maxTotalChars) {
      limitViolation = {
        index: 0,
        message: `request has ${total} characters (limit ${limits.maxTotalChars})`,
      };
    }

    // Normalization + provenance. Oversized requests that will be blocked skip
    // normalization of large content (DoS protection).
    const segments = await timed("normalize", async () =>
      req.segments.slice(0, limits.maxSegments).map((s, index): NormalizedSegment => {
        const source = s.source ?? (req.direction === "output" ? "assistant" : "user");
        const trust = resolveTrust(source, config.trust, s.trust);
        const channel = resolveChannel(source, req.direction);
        const truncated = s.content.length > limits.maxSegmentChars;
        const inspected = limitViolation
          ? ""
          : truncated
            ? s.content.slice(0, limits.maxSegmentChars)
            : s.content;
        return {
          id: s.id ?? `seg-${index}`,
          index,
          content: s.content,
          source,
          trust,
          channel,
          metadata: {
            ...(s.metadata ?? {}),
            ...(truncated && !limitViolation ? { truncatedForInspection: true } : {}),
          },
          normalized: normalizeText(inspected),
        };
      }),
    );

    const states = new Map<string, SegmentState>(
      segments.map((s) => [
        s.id,
        { segment: s, results: [], failures: [], inspected: false, applicable: 0 },
      ]),
    );
    const canaryTokens =
      req.direction === "output" ? await this.resolveCanaries(req, requestId) : [];

    if (limitViolation) {
      const v = limitViolation;
      const target = segments[v.index] ?? segments[0];
      if (target) {
        const st = states.get(target.id);
        if (st) {
          st.results.push(limitResult(target.id, v.message));
          st.inspected = true;
        }
      }
    } else {
      await timed("detect", async () => {
        await mapWithConcurrency(segments, config.limits.concurrency, async (seg) => {
          const st = states.get(seg.id);
          if (!st) return;
          if (seg.metadata.truncatedForInspection) {
            st.failures.push({
              detectorId: "input-limits",
              layer: "heuristic",
              segmentId: seg.id,
              reason: "unavailable",
              message: "content truncated for inspection (limits.oversizeAction=truncate)",
              failureMode: "neutral",
            });
          }
          await this.runDetectors(
            st,
            this.c.detectors,
            segments,
            req,
            requestId,
            canaryTokens,
            signal,
          );
        });
      });
    }

    let conversation: ConversationAnalysis = { boost: 0 };
    if (this.c.conversation && !limitViolation && req.direction === "input") {
      conversation = await timed("conversation", async () => {
        try {
          return await (this.c.conversation as ConversationAnalyzer).analyze({
            requestId,
            ...(req.conversationId ? { conversationId: req.conversationId } : {}),
            direction: req.direction,
            segments,
            results: new Map([...states].map(([id, s]) => [id, s.results])),
          });
        } catch (err) {
          this.c.logger.warn("conversation analysis failed", {
            requestId,
            error: errorMessage(err),
          });
          return { boost: 0 };
        }
      });
      if (conversation.result && conversation.targetSegmentId)
        states.get(conversation.targetSegmentId)?.results.push(conversation.result);
    }

    const inspections = await timed("decide", async () =>
      mapWithConcurrency(segments, config.limits.concurrency, async (seg) =>
        this.decide(
          states.get(seg.id) as SegmentState,
          segments,
          req,
          requestId,
          canaryTokens,
          signal,
          conversation.targetSegmentId === seg.id ? conversation.boost : 0,
        ),
      ),
    );

    const result = this.aggregate(inspections, req, requestId);
    if (
      this.c.conversation &&
      req.conversationId &&
      req.direction === "input" &&
      conversation.targetSegmentId
    ) {
      const target = inspections.find((i) => i.segmentId === conversation.targetSegmentId);
      if (target) {
        await this.c.conversation
          .record({
            conversationId: req.conversationId,
            score: target.risk.score,
            categories: target.risk.categories,
            blocked: !result.allowed,
            ...(config.detectors.conversation.retainFragments
              ? {
                  fragment:
                    segments.find((s) => s.id === target.segmentId)?.normalized.primary.text ?? "",
                }
              : {}),
          })
          .catch((err: unknown) =>
            this.c.logger.warn("conversation state update failed", {
              requestId,
              error: errorMessage(err),
            }),
          );
      }
    }
    return result;
  }

  private async resolveCanaries(req: PipelineRequest, requestId: string): Promise<string[]> {
    const tokens = new Set(req.canaryTokens ?? []);
    if (this.c.canaries) {
      try {
        for (const t of await this.c.canaries.tokensFor(requestId)) tokens.add(t);
      } catch (err) {
        this.c.logger.warn("canary lookup failed", { requestId, error: errorMessage(err) });
      }
    }
    return [...tokens];
  }

  private context(
    seg: NormalizedSegment,
    segments: readonly NormalizedSegment[],
    req: PipelineRequest,
    requestId: string,
    canaryTokens: readonly string[],
    prior: readonly DetectionResult[],
    signal: AbortSignal,
  ): DetectionContext {
    return {
      requestId,
      direction: req.direction,
      segment: seg,
      request: {
        segments,
        ...(req.conversationId ? { conversationId: req.conversationId } : {}),
        ...(req.principal ? { principal: req.principal } : {}),
      },
      priorResults: prior,
      canaryTokens,
      signal,
    };
  }

  private failureModeFor(layer: DetectorLayer): "neutral" | "fail-closed" {
    if (layer === "classifier") return this.c.config.detectors.classifier.failureMode;
    return this.c.config.failureModes[layer] ?? "neutral";
  }

  private async runOne(
    detector: Detector,
    ctx: DetectionContext,
    st: SegmentState,
  ): Promise<DetectionResult | null> {
    const { config, metrics } = this.c;
    const started = nowMs();
    const timeout =
      detector.layer === "classifier"
        ? config.detectors.classifier.timeoutMs * (config.detectors.classifier.maxRetries + 1)
        : config.limits.detectorTimeoutMs;
    const local = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    try {
      const result = await Promise.race([
        detector.detect({ ...ctx, signal: local.signal }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            const e = new TimeoutError(`detector ${detector.id}`, timeout);
            local.abort(e);
            reject(e);
          }, timeout);
          onAbort = (): void => {
            local.abort(ctx.signal.reason);
            reject(new AbortedError(`detector ${detector.id} aborted`));
          };
          if (ctx.signal.aborted) onAbort();
          else ctx.signal.addEventListener("abort", onAbort, { once: true });
        }),
      ]);
      metrics.detectorLatency.observe({ detector: detector.id }, elapsedMs(started));
      if (detector.layer === "classifier") {
        metrics.classifierCalls.inc({ outcome: result.detected ? "threat" : "benign" });
        const usage = result.metadata?.usage as
          { cost?: number | null; currency?: string | null } | undefined;
        if (typeof usage?.cost === "number")
          metrics.classifierCost.inc({ currency: usage.currency ?? "USD" }, usage.cost);
      }
      if (result.detected)
        for (const cat of Object.keys(result.categoryScores))
          metrics.detections.inc({ category: cat, layer: detector.layer });
      return result;
    } catch (err) {
      const reason =
        err instanceof TimeoutError ? "timeout" : err instanceof AbortedError ? "aborted" : "error";
      const failure: DetectorFailure = {
        detectorId: detector.id,
        layer: detector.layer,
        segmentId: ctx.segment.id,
        reason,
        message: errorMessage(err).slice(0, 300),
        failureMode: this.failureModeFor(detector.layer),
      };
      st.failures.push(failure);
      metrics.detectorFailures.inc({ detector: detector.id, reason });
      if (detector.layer === "classifier") metrics.classifierCalls.inc({ outcome: reason });
      this.c.logger.warn("detector failed", {
        requestId: ctx.requestId,
        detector: detector.id,
        reason,
        error: failure.message,
      });
      return null;
    } finally {
      if (timer) clearTimeout(timer);
      if (onAbort) ctx.signal.removeEventListener("abort", onAbort);
    }
  }

  private async runDetectors(
    st: SegmentState,
    detectors: readonly Detector[],
    segments: readonly NormalizedSegment[],
    req: PipelineRequest,
    requestId: string,
    canaryTokens: readonly string[],
    signal: AbortSignal,
  ): Promise<void> {
    const seg = st.segment;
    const ctx = this.context(seg, segments, req, requestId, canaryTokens, [], signal);
    const skipTrusted = seg.trust === "trusted" && !this.c.config.trust.inspectTrustedSources;
    const applicable = detectors.filter((d) => {
      if (skipTrusted && !(d as Detector & TrustAware).inspectsTrusted) return false;
      return d.appliesTo ? d.appliesTo(ctx) : true;
    });
    st.applicable += applicable.length;
    if (applicable.length) st.inspected = true;
    const results = await Promise.all(applicable.map((d) => this.runOne(d, ctx, st)));
    for (const r of results) if (r) st.results.push(r);
  }

  private async decide(
    st: SegmentState,
    segments: readonly NormalizedSegment[],
    req: PipelineRequest,
    requestId: string,
    canaryTokens: readonly string[],
    signal: AbortSignal,
    boost: number,
  ): Promise<SegmentInspection> {
    const { scorer, policy, enforcer, config } = this.c;
    const seg = st.segment;
    const scoringCtx = { channel: seg.channel, conversationBoost: boost };
    const policyCtx = {
      channel: seg.channel,
      source: seg.source,
      trusted: seg.trust === "trusted",
      ...(req.principal ? { principalId: req.principal.id } : {}),
    };
    let assessment = scorer.score(st.results, scoringCtx);
    let escalated = false;

    const escalate = async (): Promise<void> => {
      const esc = this.c.escalation;
      if (!esc || escalated) return;
      escalated = true;
      const ctx = this.context(seg, segments, req, requestId, canaryTokens, st.results, signal);
      if (esc.appliesTo && !esc.appliesTo(ctx)) return;
      st.applicable += 1;
      const r = await this.runOne(esc, ctx, st);
      if (r) {
        st.results.push(r);
        assessment = this.applyDowngrade(scorer.score(st.results, scoringCtx), r);
      }
    };

    const esc = this.c.escalation;
    if (
      esc?.available() &&
      st.inspected &&
      esc.shouldEscalate(
        assessment,
        this.context(seg, segments, req, requestId, canaryTokens, st.results, signal),
      )
    ) {
      await escalate();
    }
    let decision = policy.evaluate(assessment, st.results, policyCtx, escalated);
    if (decision.action === "escalate") {
      if (!escalated && esc?.available()) {
        await escalate();
        decision = policy.evaluate(assessment, st.results, policyCtx, true);
      }
      if (decision.action === "escalate") {
        const fb = config.policy.escalationFallback;
        decision = {
          ...decision,
          action: fb,
          allowed: isPermissiveAction(fb),
          reasons: [...decision.reasons, `escalation unresolved → fallback "${fb}"`],
        };
      }
    }
    decision = this.applyFailureModes(decision, st);

    const enforcement = enforcer.apply(seg, decision, st.results);
    for (const r of enforcement.redactions)
      this.c.metrics.redactions.inc({ type: r.type.split("+")[0] ?? r.type });
    this.c.metrics.actions.inc({ channel: seg.channel, action: decision.action });

    return {
      segmentId: seg.id,
      index: seg.index,
      source: seg.source,
      trust: seg.trust,
      channel: seg.channel,
      metadata: seg.metadata,
      inspected: st.inspected,
      results: st.results,
      failures: st.failures,
      risk: assessment,
      decision,
      enforcement,
    };
  }

  /** Optional bounded downgrade by a classifier "benign" verdict (disabled by default). */
  private applyDowngrade(assessment: RiskAssessment, classifier: DetectionResult): RiskAssessment {
    const cfg = this.c.config.detectors.classifier;
    if (!cfg.allowDowngrade || classifier.layer !== "classifier" || classifier.detected)
      return assessment;
    if (classifier.metadata?.verdict !== "benign") return assessment;
    const factor = 1 - cfg.maxDowngrade * classifier.confidence;
    const score = round(assessment.score * factor, 1);
    const categoryScores = Object.fromEntries(
      Object.entries(assessment.categoryScores).map(([k, v]) => [k, round((v ?? 0) * factor, 1)]),
    );
    return {
      ...assessment,
      score,
      severity: this.c.policy.severityFor(score),
      categoryScores,
      explanation: `${assessment.explanation} [classifier benign verdict: score ×${round(factor, 2)}]`,
    };
  }

  private applyFailureModes(decision: PolicyDecision, st: SegmentState): PolicyDecision {
    const { policy } = this.c.config;
    const closed = st.failures.filter((f) => f.failureMode === "fail-closed");
    const allFailed =
      st.applicable > 0 &&
      st.failures.filter((f) => f.detectorId !== "input-limits").length >= st.applicable &&
      st.results.length === 0;
    if (closed.length && ACTION_STRICTNESS[decision.action] < ACTION_STRICTNESS.block) {
      return {
        ...decision,
        action: "block",
        allowed: false,
        reasons: [
          ...decision.reasons,
          `fail-closed: ${closed.map((f) => `${f.detectorId} ${f.reason}`).join(", ")}`,
        ],
      };
    }
    if (
      allFailed &&
      policy.failureMode === "fail-closed" &&
      ACTION_STRICTNESS[decision.action] < ACTION_STRICTNESS.block
    ) {
      return {
        ...decision,
        action: "block",
        allowed: false,
        reasons: [
          ...decision.reasons,
          "all applicable detectors failed (policy.failureMode=fail-closed)",
        ],
      };
    }
    return decision;
  }

  private aggregate(
    inspections: SegmentInspection[],
    req: PipelineRequest,
    requestId: string,
  ): InspectionResult {
    const { config } = this.c;
    const ordered = [...inspections].sort((a, b) => a.index - b.index);
    const decisive = [...ordered].sort(
      (a, b) =>
        ACTION_STRICTNESS[b.decision.action] - ACTION_STRICTNESS[a.decision.action] ||
        b.risk.score - a.risk.score,
    )[0];
    const emptyRisk: RiskAssessment = {
      score: 0,
      severity: "none",
      categories: [],
      categoryScores: {},
      triggeredDetectors: [],
      recommendedAction: config.policy.defaultAction,
      explanation: "No content inspected.",
      contributions: [],
    };
    const risk = decisive?.risk ?? emptyRisk;
    const decision: PolicyDecision = decisive?.decision ?? {
      action: config.policy.defaultAction,
      allowed: isPermissiveAction(config.policy.defaultAction),
      channel: req.direction === "output" ? "output" : "input",
      severity: "none",
      score: 0,
      categoryActions: {},
      matchedRules: [],
      reasons: ["empty request"],
      escalated: false,
    };
    const allowed = ordered.every((i) => i.decision.allowed);
    const failures = ordered.flatMap((i) => i.failures);
    const detections = ordered.flatMap((i) => i.results);

    const usage: ClassifierUsage = { ...EMPTY_USAGE };
    for (const r of detections) {
      if (r.layer !== "classifier") continue;
      const u = r.metadata?.usage as
        | {
            inputTokens?: number;
            outputTokens?: number;
            cost?: number | null;
            currency?: string | null;
          }
        | undefined;
      usage.calls += 1;
      usage.inputTokens += u?.inputTokens ?? 0;
      usage.outputTokens += u?.outputTokens ?? 0;
      if (typeof u?.cost === "number") {
        usage.estimatedCost = round((usage.estimatedCost ?? 0) + u.cost, 6);
        usage.currency = u.currency ?? usage.currency;
      }
    }

    return {
      requestId,
      ...(req.conversationId ? { conversationId: req.conversationId } : {}),
      direction: req.direction,
      mode: config.mode,
      allowed,
      action: decision.action,
      risk,
      decision,
      segments: ordered,
      detections,
      sanitized: ordered.map((i) => ({
        id: i.segmentId,
        source: i.source,
        content: i.enforcement.content,
        modified: i.enforcement.modified,
      })),
      degraded: failures.some((f) => f.detectorId !== "input-limits" || f.reason === "unavailable"),
      failures,
      classifier: usage,
      timings: { totalMs: 0, stages: [] },
    };
  }

  private emitEvent(result: InspectionResult, req: PipelineRequest): void {
    const { config, events, fingerprinter, metrics, logger } = this.c;
    const relevant =
      !result.allowed || result.action !== "allow" || result.risk.score > 0 || result.degraded;
    if (!relevant && !config.events.emitAllowed) return;
    const contents = config.privacy.retainPayloads
      ? new Map(req.segments.map((s, i) => [s.id ?? `seg-${i}`, s.content]))
      : undefined;
    const event = buildSecurityEvent(result, config.privacy, fingerprinter, {
      ...(req.principal ? { principalId: req.principal.id } : {}),
      ...(contents ? { contents } : {}),
    });
    result.eventId = event.id;
    try {
      const p = events.emit(event);
      if (p && typeof p.catch === "function") {
        p.catch((err: unknown) => {
          metrics.eventsDropped.inc({ sink: "primary" });
          logger.warn("event sink failed", { error: errorMessage(err) });
        });
      }
    } catch (err) {
      metrics.eventsDropped.inc({ sink: "primary" });
      logger.warn("event sink failed", { error: errorMessage(err) });
    }
  }
}
