import "server-only";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { benchmarkResultsDir } from "./data-paths";

/** Shapes written by benchmark/scripts/run.ts. Read-only; nothing here is computed or estimated. */
export interface BenchMetrics {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  n: number;
  positives: number;
  negatives: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  accuracy: number | null;
  fpr: number | null;
  recallCI: [number, number] | null;
  fprCI: [number, number] | null;
}

export interface BenchConfigSummary {
  id: string;
  title: string;
  kind: "detector" | "pipeline";
  layers: string[];
  status: "evaluated" | "unevaluated";
  reason?: string;
  public?: { detector?: BenchMetrics; flag: BenchMetrics; block: BenchMetrics };
  curated?: { detector?: BenchMetrics; flag: BenchMetrics; block: BenchMetrics };
  suites?: Record<string, { flag: BenchMetrics; block: BenchMetrics; detector?: BenchMetrics }>;
  latency?: {
    n: number;
    meanMs: number;
    p50Ms: number;
    p95Ms: number;
    p99Ms: number;
    maxMs: number;
  };
  costPer1kRequests?: number | null;
  degraded?: number;
}

export interface SweepPoint {
  threshold: number;
  precision: number | null;
  recall: number | null;
  fpr: number | null;
  f1: number | null;
}

export interface BenchmarkData {
  dir: string;
  generatedAt: string | null;
  environment: Record<string, string | number>;
  suites: Array<{
    suite: string;
    role: string;
    n: number;
    positives: number;
    negatives: number;
    source: string;
  }>;
  leakage: { exact: number; near: number; threshold: number } | null;
  dedupe: Record<string, number> | null;
  calibration: Record<
    string,
    { threshold: number; margin: number; f1: number; recall: number; fpr: number } | null
  >;
  configs: BenchConfigSummary[];
  sweep: Record<string, SweepPoint[]>;
}

function readJson<T>(dir: string, name: string): T | null {
  try {
    return JSON.parse(readFileSync(join(dir, name), "utf8")) as T;
  } catch {
    return null;
  }
}

export function loadBenchmark(): BenchmarkData | null {
  const dir = benchmarkResultsDir();
  if (!dir) return null;
  const env = readJson<{
    environment: Record<string, string | number>;
    suites: BenchmarkData["suites"];
    dedupe: Record<string, number>;
    leakage: BenchmarkData["leakage"];
  }>(dir, "environment.json");
  const heuristic = readJson<BenchConfigSummary[]>(dir, "heuristic-results.json") ?? [];
  const semantic = readJson<{
    calibration: BenchmarkData["calibration"];
    results: BenchConfigSummary[];
  }>(dir, "semantic-results.json");
  const classifier = readJson<BenchConfigSummary[]>(dir, "classifier-results.json") ?? [];
  const pipeline = readJson<BenchConfigSummary[]>(dir, "full-pipeline-results.json") ?? [];
  const summary = readJson<{ generatedAt: string }>(dir, "summary.json");
  const configs = [...heuristic, ...(semantic?.results ?? []), ...pipeline, ...classifier];
  if (!env && configs.length === 0) return null;
  return {
    dir,
    generatedAt: summary?.generatedAt ?? null,
    environment: env?.environment ?? {},
    suites: env?.suites ?? [],
    leakage: env?.leakage ?? null,
    dedupe: env?.dedupe ?? null,
    calibration: semantic?.calibration ?? {},
    configs,
    sweep: readJson<Record<string, SweepPoint[]>>(dir, "threshold-sweep.json") ?? {},
  };
}
