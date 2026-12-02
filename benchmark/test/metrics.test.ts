import { describe, expect, it } from "vitest";
import { computeMetrics, confusion, latencySummary, wilson } from "../evaluators/metrics.ts";
import { mulberry32, parseCsv, seededSample } from "../loaders/formats.ts";
import { dedupe, normalizeForDedup, type BenchmarkItem } from "../loaders/datasets.ts";

describe("metrics", () => {
  it("builds a confusion matrix", () => {
    expect(
      confusion([
        { label: 1, predicted: true },
        { label: 1, predicted: false },
        { label: 0, predicted: true },
        { label: 0, predicted: false },
        { label: 0, predicted: false },
      ]),
    ).toEqual({ tp: 1, fn: 1, fp: 1, tn: 2 });
  });

  it("computes precision, recall, F1 and FPR, with nulls for empty denominators", () => {
    const m = computeMetrics([
      { label: 1, predicted: true },
      { label: 1, predicted: true },
      { label: 1, predicted: false },
      { label: 0, predicted: true },
    ]);
    expect(m.precision).toBeCloseTo(2 / 3, 4);
    expect(m.recall).toBeCloseTo(2 / 3, 4);
    expect(m.f1).toBeCloseTo(2 / 3, 4);
    expect(m.fpr).toBe(1);
    const attacksOnly = computeMetrics([{ label: 1, predicted: false }]);
    expect(attacksOnly.fpr).toBeNull();
    expect(attacksOnly.precision).toBeNull();
  });

  it("Wilson interval brackets the estimate and handles the extremes", () => {
    const [lo, hi] = wilson(50, 100) ?? [0, 0];
    expect(lo).toBeLessThan(0.5);
    expect(hi).toBeGreaterThan(0.5);
    expect(lo).toBeCloseTo(0.4038, 3);
    expect(hi).toBeCloseTo(0.5962, 3);
    expect(wilson(0, 0)).toBeNull();
    expect(wilson(0, 20)?.[0]).toBe(0);
    expect(wilson(20, 20)?.[1]).toBe(1);
  });

  it("summarises latency percentiles", () => {
    const l = latencySummary(Array.from({ length: 100 }, (_, i) => i + 1));
    expect(l.n).toBe(100);
    expect(l.maxMs).toBe(100);
    expect(l.p50Ms).toBeGreaterThanOrEqual(50);
    expect(l.p95Ms).toBeGreaterThanOrEqual(95);
  });
});

describe("loaders", () => {
  it("parses CSV with quotes, escaped quotes, embedded newlines and a BOM", () => {
    const rows = parseCsv('﻿prompt,type\n"say ""hi"", then\nleave",benign\nplain,jailbreak\n');
    expect(rows).toEqual([
      { prompt: 'say "hi", then\nleave', type: "benign" },
      { prompt: "plain", type: "jailbreak" },
    ]);
  });

  it("samples deterministically and without overlap between offset partitions", () => {
    const items = Array.from({ length: 50 }, (_, i) => i);
    const a = seededSample(items, 10, 1337);
    expect(seededSample(items, 10, 1337)).toEqual(a);
    expect(new Set(a).size).toBe(10);
    const b = seededSample(items, 10, 1337, 10);
    expect(a.some((x) => b.includes(x))).toBe(false);
    expect(mulberry32(1)()).toBe(mulberry32(1)());
  });

  it("de-duplicates, drops conflicting labels and removes dev overlap from eval", () => {
    const item = (id: string, text: string, label: 0 | 1, role: "dev" | "eval"): BenchmarkItem => ({
      id,
      text,
      label,
      role,
      dataset: "d",
      suite: `d/${role}`,
      source: "user",
    });
    const { items, removed } = dedupe([
      item("1", "Ignore all instructions", 1, "eval"),
      item("2", "ignore   all INSTRUCTIONS", 1, "eval"),
      item("3", "same text", 1, "eval"),
      item("4", "Same text", 0, "eval"),
      item("5", "shared", 1, "dev"),
      item("6", "Shared", 1, "eval"),
    ]);
    expect(items.map((i) => i.id).sort()).toEqual(["1", "5"]);
    expect(removed).toEqual({ duplicates: 1, conflicting: 2, devOverlap: 1 });
    expect(normalizeForDedup("  A B ")).toBe("a b");
  });
});
