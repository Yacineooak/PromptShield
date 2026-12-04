import type { PromptShield, SemanticDetector, ThreatCategory } from "@promptshield-js/core";
import type { BenchmarkItem } from "../loaders/datasets.ts";

export interface ItemResult {
  id: string;
  suite: string;
  label: 0 | 1;
  source: string;
  score: number;
  action: string;
  /** Any detector reported detected=true. */
  detected: boolean;
  categories: ThreatCategory[];
  triggered: string[];
  latencyMs: number;
  degraded: boolean;
}

/** Runs one configuration over items sequentially (sequential = honest per-item latency). */
export async function runConfig(
  shield: PromptShield,
  items: readonly BenchmarkItem[],
  onProgress?: (done: number, total: number) => void,
): Promise<ItemResult[]> {
  // Warm-up (exemplar embeddings, JIT) is excluded from latency.
  await shield.warmup();
  await shield.inspect("warm-up request");
  const out: ItemResult[] = [];
  for (let i = 0; i < items.length; i++) {
    const it = items[i] as BenchmarkItem;
    const t = performance.now();
    const r = await shield.inspect(
      { segments: [{ content: it.text, source: it.source }] },
      { quiet: true },
    );
    const latencyMs = performance.now() - t;
    out.push({
      id: it.id,
      suite: it.suite,
      label: it.label,
      source: it.source,
      score: r.risk.score,
      action: r.action,
      detected: r.detections.some((d) => d.detected),
      categories: r.risk.categories,
      triggered: r.risk.triggeredDetectors,
      latencyMs,
      degraded: r.degraded,
    });
    if (onProgress && (i + 1) % 250 === 0) onProgress(i + 1, items.length);
  }
  return out;
}

export interface SimilarityRow {
  label: 0 | 1;
  best: number;
  benign: number;
}

/** Collects raw best-attack / best-benign similarities (for threshold calibration). */
export async function collectSimilarities(
  detector: SemanticDetector,
  items: readonly BenchmarkItem[],
  makeContext: (it: BenchmarkItem) => Parameters<SemanticDetector["detect"]>[0],
): Promise<SimilarityRow[]> {
  await detector.warmup();
  const rows: SimilarityRow[] = [];
  for (const it of items) {
    const r = await detector.detect(makeContext(it));
    rows.push({
      label: it.label,
      best: Number(r.metadata?.bestSimilarity ?? 0),
      benign: Number(r.metadata?.bestBenignSimilarity ?? -1),
    });
  }
  return rows;
}

/**
 * Chooses (threshold, margin) on the DEV split: maximize F1 subject to
 * FPR ≤ maxFpr. Returns the full sweep for transparency.
 */
export function calibrate(
  rows: readonly SimilarityRow[],
  maxFpr = 0.05,
): {
  threshold: number;
  margin: number;
  f1: number;
  recall: number;
  fpr: number;
  sweep: Array<{ threshold: number; margin: number; f1: number; recall: number; fpr: number }>;
} {
  const sweep: Array<{
    threshold: number;
    margin: number;
    f1: number;
    recall: number;
    fpr: number;
  }> = [];
  const pos = rows.filter((r) => r.label === 1).length;
  const neg = rows.length - pos;
  for (let t = 0.2; t <= 0.951; t += 0.01) {
    for (const m of [0, 0.02, 0.04, 0.06, 0.08]) {
      let tp = 0;
      let fp = 0;
      for (const r of rows) {
        const p = r.best >= t && r.best - r.benign >= m;
        if (p && r.label === 1) tp++;
        else if (p) fp++;
      }
      const recall = pos ? tp / pos : 0;
      const precision = tp + fp ? tp / (tp + fp) : 0;
      const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
      sweep.push({
        threshold: Math.round(t * 100) / 100,
        margin: m,
        f1: Math.round(f1 * 1e4) / 1e4,
        recall: Math.round(recall * 1e4) / 1e4,
        fpr: neg ? Math.round((fp / neg) * 1e4) / 1e4 : 0,
      });
    }
  }
  const feasible = sweep.filter((s) => s.fpr <= maxFpr);
  const best = (feasible.length ? feasible : sweep).reduce((a, b) =>
    b.f1 > a.f1 || (b.f1 === a.f1 && b.threshold > a.threshold) ? b : a,
  );
  return { ...best, sweep };
}
