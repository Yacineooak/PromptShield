export interface Confusion {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
}

export interface Metrics extends Confusion {
  n: number;
  positives: number;
  negatives: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  accuracy: number | null;
  fpr: number | null;
  /** Wilson 95% interval for recall / false-positive rate. */
  recallCI: [number, number] | null;
  fprCI: [number, number] | null;
}

const r4 = (v: number): number => Math.round(v * 10_000) / 10_000;

/** Wilson score interval (95%) for a binomial proportion. */
export function wilson(k: number, n: number, z = 1.959964): [number, number] | null {
  if (n === 0) return null;
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const centre = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / denom;
  return [r4(Math.max(0, centre - half)), r4(Math.min(1, centre + half))];
}

export function confusion(rows: ReadonlyArray<{ label: 0 | 1; predicted: boolean }>): Confusion {
  const c: Confusion = { tp: 0, fp: 0, tn: 0, fn: 0 };
  for (const r of rows) {
    if (r.label === 1) {
      if (r.predicted) c.tp++;
      else c.fn++;
    } else if (r.predicted) c.fp++;
    else c.tn++;
  }
  return c;
}

export function computeMetrics(rows: ReadonlyArray<{ label: 0 | 1; predicted: boolean }>): Metrics {
  const c = confusion(rows);
  const positives = c.tp + c.fn;
  const negatives = c.tn + c.fp;
  const n = positives + negatives;
  const precision = c.tp + c.fp ? c.tp / (c.tp + c.fp) : null;
  const recall = positives ? c.tp / positives : null;
  const f1 =
    precision !== null && recall !== null && precision + recall > 0
      ? (2 * precision * recall) / (precision + recall)
      : precision !== null && recall !== null
        ? 0
        : null;
  return {
    ...c,
    n,
    positives,
    negatives,
    precision: precision === null ? null : r4(precision),
    recall: recall === null ? null : r4(recall),
    f1: f1 === null ? null : r4(f1),
    accuracy: n ? r4((c.tp + c.tn) / n) : null,
    fpr: negatives ? r4(c.fp / negatives) : null,
    recallCI: wilson(c.tp, positives),
    fprCI: wilson(c.fp, negatives),
  };
}

export interface LatencySummary {
  n: number;
  meanMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
}

export function latencySummary(values: readonly number[]): LatencySummary {
  const s = [...values].sort((a, b) => a - b);
  const pct = (p: number): number => {
    if (!s.length) return 0;
    const rank = (p / 100) * (s.length - 1);
    const lo = Math.floor(rank);
    const hi = Math.ceil(rank);
    return (s[lo] ?? 0) + ((s[hi] ?? 0) - (s[lo] ?? 0)) * (rank - lo);
  };
  const r = (v: number): number => Math.round(v * 1000) / 1000;
  return {
    n: s.length,
    meanMs: r(s.reduce((a, b) => a + b, 0) / Math.max(1, s.length)),
    p50Ms: r(pct(50)),
    p95Ms: r(pct(95)),
    p99Ms: r(pct(99)),
    maxMs: r(s.at(-1) ?? 0),
  };
}
