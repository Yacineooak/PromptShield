import { actionForSeverity, severityForScore } from "../scoring/risk-scorer";
import type { DetectionResult } from "../types/detection";
import type { PolicyDecision, RiskAssessment } from "../types/results";
import {
  ACTION_STRICTNESS,
  isPermissiveAction,
  strictestAction,
  type Channel,
  type ContentSource,
  type SecurityAction,
  type ThreatCategory,
} from "../types/threat";
import type { Policy, PolicyRule } from "./schema";

export interface PolicyContext {
  channel: Channel;
  source: ContentSource;
  principalId?: string;
  /** Trusted segments are report-only: actions are capped at `flag`. */
  trusted?: boolean;
}

/**
 * Evaluates a RiskAssessment against the declarative policy. Detection and
 * policy are deliberately separate: the same assessment can yield different
 * actions per channel, category, principal, or explicit rule.
 *
 * Precedence:
 *  1. no detections → defaultAction
 *  2. per category: channel severity map → global severity map → category override/floor
 *  3. strictest category action wins
 *  4. non-override rules are floors (strictest wins)
 *  5. highest-priority override rule sets the action outright
 */
export class PolicyEngine {
  constructor(readonly policy: Policy) {}

  severityFor(score: number): ReturnType<typeof severityForScore> {
    return severityForScore(score, this.policy.thresholds);
  }

  evaluate(
    assessment: RiskAssessment,
    results: readonly DetectionResult[],
    ctx: PolicyContext,
    escalated = false,
  ): PolicyDecision {
    const reasons: string[] = [];
    const matchedRules: string[] = [];
    const categoryActions: Partial<Record<ThreatCategory, SecurityAction>> = {};
    let action: SecurityAction;

    const scored = (
      Object.entries(assessment.categoryScores) as Array<[ThreatCategory, number]>
    ).filter(([, s]) => s > 0);
    if (scored.length === 0) {
      action = this.policy.defaultAction;
      reasons.push(`no detections → default action "${action}"`);
    } else {
      for (const [cat, catScore] of scored) {
        let a = actionForSeverity(this.severityFor(catScore), ctx.channel, this.policy);
        const cp = this.policy.categories[cat];
        if (cp && catScore >= (cp.minScore ?? this.policy.thresholds.low)) {
          if (cp.action) {
            a = cp.action;
            reasons.push(`category ${cat} (${catScore}) → "${cp.action}" by category policy`);
          }
          if (cp.minAction && ACTION_STRICTNESS[cp.minAction] > ACTION_STRICTNESS[a]) {
            a = cp.minAction;
            reasons.push(`category ${cat} raised to minimum "${cp.minAction}"`);
          }
        }
        categoryActions[cat] = a;
      }
      action = strictestAction(...Object.values(categoryActions));
      reasons.push(
        `severity ${assessment.severity} (score ${assessment.score}) on ${ctx.channel} channel → "${action}"`,
      );
    }

    const matching = this.policy.rules.filter((r) => this.ruleMatches(r, assessment, results, ctx));
    for (const rule of matching.filter((r) => !r.override)) {
      if (ACTION_STRICTNESS[rule.action] > ACTION_STRICTNESS[action]) {
        reasons.push(`rule ${rule.id} raised action to "${rule.action}"`);
        action = rule.action;
      }
      matchedRules.push(rule.id);
    }
    const override = matching.filter((r) => r.override).sort((a, b) => b.priority - a.priority)[0];
    if (override) {
      reasons.push(`override rule ${override.id} set action to "${override.action}"`);
      action = override.action;
      matchedRules.push(override.id);
    }

    if (ctx.trusted && ACTION_STRICTNESS[action] > ACTION_STRICTNESS.flag) {
      reasons.push(`trusted ${ctx.source} content is report-only: "${action}" capped to "flag"`);
      action = "flag";
    }

    return {
      action,
      allowed: isPermissiveAction(action),
      channel: ctx.channel,
      severity: assessment.severity,
      score: assessment.score,
      categoryActions,
      matchedRules,
      reasons,
      escalated,
    };
  }

  private ruleMatches(
    rule: PolicyRule,
    a: RiskAssessment,
    results: readonly DetectionResult[],
    ctx: PolicyContext,
  ): boolean {
    const w = rule.when;
    if (w.categories && !w.categories.some((c) => (a.categoryScores[c] ?? 0) > 0)) return false;
    if (w.sources && !w.sources.includes(ctx.source)) return false;
    if (w.channels && !w.channels.includes(ctx.channel)) return false;
    if (w.minScore !== undefined && a.score < w.minScore) return false;
    if (w.maxScore !== undefined && a.score > w.maxScore) return false;
    if (w.principals && (!ctx.principalId || !w.principals.includes(ctx.principalId))) return false;
    if (w.detectors && !results.some((r) => r.detected && w.detectors?.includes(r.detectorId)))
      return false;
    return true;
  }
}
