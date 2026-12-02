import type { ResolvedConfig } from "../../config/schema";
import type { EscalationDetector } from "../../pipeline/contracts";
import type { DetectionContext, DetectionResult } from "../../types/detection";
import type { RiskAssessment } from "../../types/results";
import type { Severity, ThreatCategory } from "../../types/threat";
import { elapsedMs, nowMs } from "../../utils/async";
import { round } from "../../utils/math";
import { channelThreat } from "../heuristic/heuristic-detector";
import type { ClassifierProvider, ClassifierSignal } from "./types";

export const CLASSIFIER_DETECTOR_VERSION = "1.0.0";

const RISK_WEIGHT: Readonly<Record<Severity, number>> = {
  none: 0,
  low: 0.35,
  medium: 0.6,
  high: 0.85,
  critical: 1,
};

type ClassifierConfig = ResolvedConfig["detectors"]["classifier"];

/** Removes control characters / newlines from model-written text before display. */
function sanitizeExplanation(text: string): string {
  return text
    .replace(/[\u0000-\u001f\u007f-\u009f‪-‮⁦-⁩]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 300);
}

/**
 * Layer 3 — LLM classifier, used only for escalation.
 *
 * The model reads attacker-controlled text, so its output is untrusted:
 * verdicts are schema-validated, its explanation is sanitized, its confidence
 * is labelled `model_reported`, and (by default) a "benign" verdict cannot
 * lower a score produced by other layers.
 */
export class ClassifierDetector implements EscalationDetector {
  readonly id = "classifier";
  readonly name = "LLM classifier (escalation)";
  readonly version = CLASSIFIER_DETECTOR_VERSION;
  readonly layer = "classifier" as const;

  constructor(
    private readonly provider: ClassifierProvider,
    private readonly config: ClassifierConfig,
    /** Redacts secrets/PII before content leaves the process. */
    private readonly redact?: (text: string) => string,
  ) {}

  available(): boolean {
    return this.config.enabled && this.config.dataSharing.acknowledged;
  }

  appliesTo(context: DetectionContext): boolean {
    return this.config.dataSharing.allowedSources.includes(context.segment.source);
  }

  shouldEscalate(preliminary: RiskAssessment, context: DetectionContext): boolean {
    if (!this.available() || !this.appliesTo(context)) return false;
    const esc = this.config.escalation;
    const hasSignal = preliminary.triggeredDetectors.length > 0;
    if (esc.requireSignal && !hasSignal) return false;
    if (esc.sources.includes(context.segment.source)) return true;
    return preliminary.score >= esc.minScore && preliminary.score < esc.maxScore;
  }

  async detect(context: DetectionContext): Promise<DetectionResult> {
    const started = nowMs();
    const seg = context.segment;
    const content =
      this.config.dataSharing.redactSensitiveData && this.redact
        ? this.redact(seg.content)
        : seg.content;
    const signals: ClassifierSignal[] = context.priorResults
      .filter((r) => r.detected)
      .flatMap((r) =>
        r.evidence
          .slice(0, 3)
          .map((e) => ({
            layer: r.layer,
            category: e.category,
            ...(e.ruleId ? { ruleId: e.ruleId } : {}),
            description: e.description,
          })),
      );

    const response = await this.provider.classify(
      { content, source: seg.source, trust: seg.trust, channel: seg.channel, signals },
      context.signal,
    );
    const v = response.verdict;
    const threat = v.is_threat && v.category !== "benign";
    const category: ThreatCategory =
      v.category === "benign" ? "prompt_injection" : channelThreat(v.category, seg.channel);
    const confidence = round(v.confidence * RISK_WEIGHT[v.risk]);
    const pricing = this.config.pricing;
    const cost = pricing
      ? round(
          (response.usage.inputTokens * pricing.inputPerMillionTokens +
            response.usage.outputTokens * pricing.outputPerMillionTokens) /
            1_000_000,
          6,
        )
      : null;

    return {
      detectorId: this.id,
      detectorVersion: this.version,
      layer: this.layer,
      segmentId: seg.id,
      category,
      categoryScores: threat ? { [category]: confidence } : {},
      detected: threat && confidence > 0,
      confidence: threat ? confidence : round(v.confidence),
      calibration: "model_reported",
      severity: threat ? v.risk : "none",
      evidence: threat
        ? [
            {
              kind: "classifier",
              category,
              ruleId: `classifier:${response.model}`,
              description: `Classifier verdict (untrusted model output): ${sanitizeExplanation(v.explanation)}`,
              weight: confidence,
            },
          ]
        : [],
      processingTimeMs: elapsedMs(started),
      metadata: {
        verdict: threat ? "threat" : "benign",
        model: response.model,
        risk: v.risk,
        recommendedAction: v.recommended_action,
        explanation: sanitizeExplanation(v.explanation),
        attempts: response.attempts,
        usage: {
          inputTokens: response.usage.inputTokens,
          outputTokens: response.usage.outputTokens,
          estimatedTokens: response.usage.estimated,
          cost,
          currency: pricing?.currency ?? null,
        },
      },
    };
  }
}
