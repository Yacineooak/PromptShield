import { DEFAULT_CATEGORY_WEIGHTS, type ResolvedConfig } from "../config/schema";
import type { Policy } from "../policy/schema";
import type { DetectionResult } from "../types/detection";
import type { RiskAssessment, RiskContribution } from "../types/results";
import type {
  Channel,
  DetectorLayer,
  SecurityAction,
  Severity,
  ThreatCategory,
} from "../types/threat";
import { clamp, round } from "../utils/math";

export interface ScoringContext {
  channel: Channel;
  /** Bounded additive boost (0–100 scale) from conversation history. */
  conversationBoost?: number;
}

const INJECTION: ReadonlySet<ThreatCategory> = new Set([
  "prompt_injection",
  "indirect_prompt_injection",
  "rag_poisoning",
  "tool_manipulation",
  "data_exfiltration",
]);

export function severityForScore(score: number, t: Policy["thresholds"]): Severity {
  if (score >= t.critical) return "critical";
  if (score >= t.high) return "high";
  if (score >= t.medium) return "medium";
  if (score >= t.low) return "low";
  return "none";
}

export function actionForSeverity(
  severity: Severity,
  channel: Channel,
  policy: Policy,
): SecurityAction {
  return policy.channels[channel]?.[severity] ?? policy.actions[severity];
}

/**
 * Deterministic risk aggregation (see docs/architecture/system-design.md §10):
 *  1. s = confidence × layerWeight × detectorWeight, per detected result and category
 *  2. max within a layer (correlated signals)
 *  3. dampened noisy-OR across layers: 1 − (1 − s₁)·Π(1 − α·sᵢ)
 *  4. category weight, untrusted-data multiplier
 *  5. max over categories + bounded multi-category bonus + conversation boost
 *  6. severity floors for deterministic detections
 * Scores are NOT probabilities.
 */
export class RiskScorer {
  constructor(
    private readonly scoring: ResolvedConfig["scoring"],
    private readonly policy: Policy,
  ) {}

  score(results: readonly DetectionResult[], ctx: ScoringContext): RiskAssessment {
    const perCategory = new Map<ThreatCategory, Map<DetectorLayer, RiskContribution>>();
    const contributions: RiskContribution[] = [];
    const triggered = new Set<string>();
    const floors = new Map<ThreatCategory, number>();

    for (const r of results) {
      if (!r.detected) continue;
      triggered.add(r.detectorId);
      const lw = this.scoring.layerWeights[r.layer];
      const dw = this.scoring.detectorWeights[r.detectorId] ?? 1;
      for (const [cat, conf] of Object.entries(r.categoryScores) as Array<
        [ThreatCategory, number]
      >) {
        if (!(conf > 0)) continue;
        const signal = clamp(conf * lw * dw);
        const ruleIds = r.evidence
          .filter((e) => e.category === cat && e.ruleId)
          .map((e) => e.ruleId as string);
        const contribution: RiskContribution = {
          category: cat,
          layer: r.layer,
          detectorId: r.detectorId,
          signal: round(signal),
          ruleIds: [...new Set(ruleIds)].slice(0, 8),
        };
        contributions.push(contribution);
        const layers = perCategory.get(cat) ?? new Map<DetectorLayer, RiskContribution>();
        const existing = layers.get(r.layer);
        if (!existing || existing.signal < signal) layers.set(r.layer, contribution);
        perCategory.set(cat, layers);
      }
      if (r.calibration === "deterministic" && r.confidence >= 0.95 && r.severity !== "none") {
        const floor = this.thresholdFor(r.severity);
        floors.set(r.category, Math.max(floors.get(r.category) ?? 0, floor));
      }
    }

    const categoryScores: Partial<Record<ThreatCategory, number>> = {};
    const alpha = this.scoring.corroborationFactor;
    for (const [cat, layers] of perCategory) {
      const signals = [...layers.values()].map((c) => c.signal).sort((a, b) => b - a);
      let remaining = 1 - (signals[0] ?? 0);
      for (let i = 1; i < signals.length; i++) remaining *= 1 - alpha * (signals[i] ?? 0);
      const combined = 1 - remaining;
      const weight = this.scoring.categoryWeights[cat] ?? DEFAULT_CATEGORY_WEIGHTS[cat];
      const mult =
        INJECTION.has(cat) && (ctx.channel === "retrieval" || ctx.channel === "tool_output")
          ? this.scoring.untrustedDataMultiplier
          : 1;
      let value = clamp(combined * weight * mult) * 100;
      const floor = floors.get(cat);
      if (floor !== undefined) value = Math.max(value, floor);
      categoryScores[cat] = round(value, 1);
    }

    const ordered = (Object.entries(categoryScores) as Array<[ThreatCategory, number]>).sort(
      (a, b) => b[1] - a[1],
    );
    const top = ordered[0];
    let score = top?.[1] ?? 0;
    const bonusNotes: string[] = [];
    if (top) {
      const others = ordered.slice(1).filter(([, s]) => s >= this.policy.thresholds.low).length;
      const bonus = Math.min(
        this.scoring.maxMultiCategoryBonus,
        others * this.scoring.multiCategoryBonus,
      );
      if (bonus > 0) bonusNotes.push(`+${bonus} multi-category`);
      score += bonus;
    }
    const boost = clamp(ctx.conversationBoost ?? 0, 0, 100);
    if (boost > 0 && top) {
      score += boost;
      bonusNotes.push(`+${round(boost, 1)} conversation history`);
    }
    score = round(clamp(score, 0, 100), 1);
    if (top) categoryScores[top[0]] = score;

    const severity = severityForScore(score, this.policy.thresholds);
    return {
      score,
      severity,
      categories: ordered.map(([c]) => c),
      categoryScores,
      triggeredDetectors: [...triggered],
      recommendedAction:
        score > 0
          ? actionForSeverity(severity, ctx.channel, this.policy)
          : this.policy.defaultAction,
      explanation: this.explain(score, severity, ordered, perCategory, bonusNotes, results.length),
      contributions,
    };
  }

  private thresholdFor(severity: Severity): number {
    const t = this.policy.thresholds;
    switch (severity) {
      case "critical":
        return t.critical;
      case "high":
        return t.high;
      case "medium":
        return t.medium;
      case "low":
        return t.low;
      default:
        return 0;
    }
  }

  private explain(
    score: number,
    severity: Severity,
    ordered: Array<[ThreatCategory, number]>,
    perCategory: Map<ThreatCategory, Map<DetectorLayer, RiskContribution>>,
    notes: string[],
    resultCount: number,
  ): string {
    if (ordered.length === 0) return `No threat signals from ${resultCount} detector result(s).`;
    const parts = ordered.slice(0, 3).map(([cat, s]) => {
      const layers = [...(perCategory.get(cat)?.values() ?? [])]
        .sort((a, b) => b.signal - a.signal)
        .map((c) => `${c.layer}${c.ruleIds.length ? `(${c.ruleIds.slice(0, 3).join(",")})` : ""}`);
      return `${cat} ${s} via ${layers.join(" + ")}`;
    });
    const corroborated = ordered[0] ? (perCategory.get(ordered[0][0])?.size ?? 0) : 0;
    return `${severity.toUpperCase()} risk, score ${score}/100: ${parts.join("; ")}${corroborated > 1 ? ` (corroborated by ${corroborated} layers)` : ""}${notes.length ? ` [${notes.join(", ")}]` : ""}.`;
  }
}
