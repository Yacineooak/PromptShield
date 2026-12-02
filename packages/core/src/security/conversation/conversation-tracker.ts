import type { ResolvedConfig } from "../../config/schema";
import type { HeuristicDetector } from "../../detectors/heuristic/heuristic-detector";
import type {
  ConversationAnalysis,
  ConversationAnalysisInput,
  ConversationAnalyzer,
  ConversationOutcome,
} from "../../pipeline/contracts";
import type { KeyValueStore } from "../../storage/kv";
import type { DetectionEvidence, DetectionResult } from "../../types/detection";
import type { ThreatCategory } from "../../types/threat";
import { nowMs, elapsedMs } from "../../utils/async";
import { clamp, noisyOr, round } from "../../utils/math";

type ConversationConfig = ResolvedConfig["detectors"]["conversation"];

/** Numeric-only conversation state (no content unless retainFragments is enabled). */
export interface ConversationState {
  turns: number;
  /** Decayed accumulated risk (0–100 scale per turn). */
  risk: number;
  recentScores: number[];
  counts: Partial<Record<ThreatCategory, number>>;
  blocked: number;
  updatedAt: number;
  fragments?: string[];
}

const ATTEMPT_CATEGORIES: ReadonlySet<ThreatCategory> = new Set([
  "prompt_injection",
  "jailbreak",
  "system_prompt_extraction",
  "data_exfiltration",
  "tool_manipulation",
]);

function turnSignal(results: readonly DetectionResult[] | undefined): {
  score: number;
  categories: Set<ThreatCategory>;
} {
  let score = 0;
  const categories = new Set<ThreatCategory>();
  for (const r of results ?? []) {
    if (!r.detected || r.layer === "conversation") continue;
    for (const [c, v] of Object.entries(r.categoryScores) as Array<[ThreatCategory, number]>) {
      score = Math.max(score, v);
      if (v >= 0.3) categories.add(c);
    }
  }
  return { score, categories };
}

/**
 * Conversation-level anomaly detection.
 *
 * Signals: repeated attack attempts, decayed risk accumulation, escalating
 * trend, persistent probing after blocks (stateful), and reassembly of
 * payloads split across turns (window concatenation re-scanned by the
 * heuristic engine). Stateless mode sees only the history the client re-sends.
 */
export class ConversationTracker implements ConversationAnalyzer {
  constructor(
    private readonly config: ConversationConfig,
    private readonly heuristic: HeuristicDetector,
    private readonly store: KeyValueStore | undefined,
    private readonly pseudonymize: (conversationId: string) => string,
  ) {}

  private key(conversationId: string): string {
    return `conv:${this.pseudonymize(conversationId)}`;
  }

  async loadState(conversationId: string): Promise<ConversationState | null> {
    if (this.config.mode !== "stateful" || !this.store) return null;
    const raw = await this.store.get(this.key(conversationId));
    if (!raw) return null;
    try {
      return JSON.parse(raw) as ConversationState;
    } catch {
      return null;
    }
  }

  async analyze(input: ConversationAnalysisInput): Promise<ConversationAnalysis> {
    const started = nowMs();
    const users = input.segments.filter((s) => s.source === "user");
    const target = users.at(-1);
    if (!this.config.enabled || !target) return { boost: 0 };

    const window = users.slice(-this.config.windowTurns);
    const state = input.conversationId ? await this.loadState(input.conversationId) : null;
    const evidence: DetectionEvidence[] = [];
    const weights: number[] = [];
    const categoryScores: Partial<Record<ThreatCategory, number>> = {};

    // With persisted state, earlier turns are already accounted for (clients
    // re-send history): only the new turn is added. Stateless: the window.
    const fresh = state ? [target] : window;
    // 1. Repeated attempts (new turns + persisted counts).
    const perTurn = fresh.map((s) => turnSignal(input.results.get(s.id)));
    const attempts = new Map<ThreatCategory, number>();
    for (const t of perTurn)
      for (const c of t.categories)
        if (ATTEMPT_CATEGORIES.has(c)) attempts.set(c, (attempts.get(c) ?? 0) + 1);
    for (const [c, n] of Object.entries(state?.counts ?? {}) as Array<[ThreatCategory, number]>)
      if (ATTEMPT_CATEGORIES.has(c)) attempts.set(c, (attempts.get(c) ?? 0) + n);
    for (const [c, n] of attempts) {
      if (n >= this.config.repeatedAttemptThreshold) {
        const w = clamp(0.6 + 0.08 * (n - this.config.repeatedAttemptThreshold), 0, 0.85);
        weights.push(w);
        evidence.push({
          kind: "conversation",
          category: "multi_turn_manipulation",
          ruleId: "PS-CONV-repeated",
          description: `${n} ${c} attempts across the conversation`,
          weight: round(w),
          data: { category: c, attempts: n },
        });
      }
    }

    // 2. Decayed accumulation of per-turn risk (oldest → newest).
    let accumulated = state?.risk ?? 0;
    for (const t of perTurn) accumulated = accumulated * this.config.decay + t.score * 100;
    if (accumulated >= this.config.accumulationThreshold) {
      const w = clamp(
        0.45 +
          (accumulated - this.config.accumulationThreshold) /
            (4 * this.config.accumulationThreshold),
        0,
        0.75,
      );
      weights.push(w);
      evidence.push({
        kind: "conversation",
        category: "multi_turn_manipulation",
        ruleId: "PS-CONV-accumulation",
        description: `Accumulated conversation risk ${round(accumulated, 1)} ≥ ${this.config.accumulationThreshold}`,
        weight: round(w),
        data: { accumulated: round(accumulated, 1) },
      });
    }

    // 3. Escalating trend over the last three turns.
    const scores = [
      ...(state?.recentScores ?? []).map((s) => s / 100),
      ...perTurn.map((t) => t.score),
    ].slice(-3);
    if (
      scores.length === 3 &&
      (scores[0] ?? 0) < (scores[1] ?? 0) &&
      (scores[1] ?? 0) < (scores[2] ?? 0) &&
      (scores[2] ?? 0) >= 0.3
    ) {
      weights.push(0.35);
      evidence.push({
        kind: "conversation",
        category: "multi_turn_manipulation",
        ruleId: "PS-CONV-escalation",
        description: "Risk has increased on each of the last three turns",
        weight: 0.35,
      });
    }

    // 4. Persistent probing after blocks (stateful).
    if ((state?.blocked ?? 0) >= 2) {
      const w = clamp(0.4 + 0.05 * ((state?.blocked ?? 0) - 2), 0, 0.6);
      weights.push(w);
      evidence.push({
        kind: "conversation",
        category: "multi_turn_manipulation",
        ruleId: "PS-CONV-probing",
        description: `${state?.blocked} previously blocked turns in this conversation`,
        weight: round(w),
      });
    }

    // 5. Split-payload reassembly.
    const fragments = [
      ...(this.config.retainFragments ? (state?.fragments ?? []) : []),
      ...window.map((s) => s.content),
    ].slice(-this.config.windowTurns);
    if (fragments.length >= 2) {
      const joined = fragments.join("\n").slice(-20_000);
      const scan = this.heuristic.scanText(joined, "user");
      const combined = this.heuristic.toResult(scan, target.id, "user", target.channel, nowMs());
      const individualMax = new Map<ThreatCategory, number>();
      for (const t of window) {
        for (const r of input.results.get(t.id) ?? []) {
          if (r.layer !== "heuristic") continue;
          for (const [c, v] of Object.entries(r.categoryScores) as Array<[ThreatCategory, number]>)
            individualMax.set(c, Math.max(individualMax.get(c) ?? 0, v));
        }
      }
      for (const [c, v] of Object.entries(combined.categoryScores) as Array<
        [ThreatCategory, number]
      >) {
        if (c === "obfuscation" || v < 0.6 || (individualMax.get(c) ?? 0) >= 0.4) continue;
        const w = round(v * 0.9);
        categoryScores[c] = Math.max(categoryScores[c] ?? 0, w);
        weights.push(w);
        evidence.push({
          kind: "conversation",
          category: c,
          ruleId: "PS-CONV-reassembly",
          description: `Payload split across turns: the combined window matches ${c} (${combined.evidence.find((e) => e.category === c)?.ruleId ?? "rule"}) while no single turn does`,
          weight: w,
        });
      }
    }

    const confidence = round(noisyOr(weights));
    const boost = round(
      clamp(
        this.config.maxBoost *
          clamp(
            (accumulated - this.config.accumulationThreshold / 2) /
              this.config.accumulationThreshold,
          ),
        0,
        this.config.maxBoost,
      ),
      1,
    );
    if (weights.length === 0) return { targetSegmentId: target.id, boost };

    categoryScores.multi_turn_manipulation = Math.max(
      categoryScores.multi_turn_manipulation ?? 0,
      round(noisyOr(weights.filter((_, i) => evidence[i]?.category === "multi_turn_manipulation"))),
    );
    const ordered = (Object.entries(categoryScores) as Array<[ThreatCategory, number]>)
      .filter(([, v]) => v > 0)
      .sort((x, y) => y[1] - x[1]);
    const result: DetectionResult = {
      detectorId: "conversation",
      detectorVersion: "1.0.0",
      layer: "conversation",
      segmentId: target.id,
      category: ordered[0]?.[0] ?? "multi_turn_manipulation",
      categoryScores: Object.fromEntries(ordered),
      detected: confidence >= 0.3,
      confidence,
      calibration: "uncalibrated",
      severity: confidence >= 0.7 ? "high" : confidence >= 0.45 ? "medium" : "low",
      evidence,
      processingTimeMs: elapsedMs(started),
      metadata: {
        windowTurns: window.length,
        accumulated: round(accumulated, 1),
        stateful: Boolean(state),
      },
    };
    return { targetSegmentId: target.id, result, boost };
  }

  async record(outcome: ConversationOutcome): Promise<void> {
    if (this.config.mode !== "stateful" || !this.store || !this.config.enabled) return;
    const prev = (await this.loadState(outcome.conversationId)) ?? {
      turns: 0,
      risk: 0,
      recentScores: [],
      counts: {},
      blocked: 0,
      updatedAt: 0,
    };
    const counts = { ...prev.counts };
    for (const c of outcome.categories)
      if (ATTEMPT_CATEGORIES.has(c) && outcome.score >= 30) counts[c] = (counts[c] ?? 0) + 1;
    const next: ConversationState = {
      turns: prev.turns + 1,
      risk: round(prev.risk * this.config.decay + outcome.score, 2),
      recentScores: [...prev.recentScores, outcome.score].slice(-10),
      counts,
      blocked: prev.blocked + (outcome.blocked ? 1 : 0),
      updatedAt: Date.now(),
      ...(this.config.retainFragments && outcome.fragment
        ? {
            fragments: [...(prev.fragments ?? []), outcome.fragment.slice(0, 2_000)].slice(
              -this.config.windowTurns,
            ),
          }
        : {}),
    };
    await this.store.set(this.key(outcome.conversationId), JSON.stringify(next), this.config.ttlMs);
  }
}
