import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { ROOT } from "../loaders/datasets.ts";

/**
 * Benchmark regression gate. Compares results/summary.json with the committed
 * baseline. The offline configurations are deterministic, so any change is
 * caused by code/data changes — tolerances absorb deliberate small trade-offs,
 * not noise. Run with --update to accept new numbers (reviewed in the PR).
 */
interface Brief {
  recall: number | null;
  fpr: number | null;
  precision: number | null;
  f1: number | null;
  positives: number;
  negatives: number;
}
interface Summary {
  generatedAt: string;
  configs: Record<
    string,
    {
      flag: Brief | null;
      block: Brief | null;
      curated: Brief | null;
      suites: Record<string, Brief | null>;
      p95Ms: number | null;
    }
  >;
}

const TOLERANCE = {
  recallDrop: 0.02,
  fprRise: 0.01,
  suiteRecallDrop: 0.05,
  suiteFprRise: 0.02,
  minCuratedRecall: 0.5,
};
const GATED = ["heuristic", "semantic-lexical", "heuristic+semantic-lexical", "fast", "balanced"];

const summaryPath = join(ROOT, "results", "summary.json");
const baselinePath = join(ROOT, "baselines", "baseline.json");
if (!existsSync(summaryPath)) {
  console.error("results/summary.json missing — run `pnpm bench:run` first (datasets must load)");
  process.exit(1);
}
const current = JSON.parse(readFileSync(summaryPath, "utf8")) as Summary;

if (process.argv.includes("--update")) {
  mkdirSync(join(ROOT, "baselines"), { recursive: true });
  writeFileSync(baselinePath, `${JSON.stringify({ ...current, tolerance: TOLERANCE }, null, 2)}\n`);
  console.log(`baseline updated from ${current.generatedAt}`);
  process.exit(0);
}
if (!existsSync(baselinePath)) {
  console.error(
    "baselines/baseline.json missing — create it with `pnpm bench:regress -- --update`",
  );
  process.exit(1);
}
const baseline = JSON.parse(readFileSync(baselinePath, "utf8")) as Summary;
const failures: string[] = [];
const rows: string[] = [];

for (const id of GATED) {
  const cur = current.configs[id];
  const base = baseline.configs[id];
  if (!base) continue;
  if (!cur) {
    failures.push(`${id}: configuration did not run`);
    continue;
  }
  const dRecall = (cur.flag?.recall ?? 0) - (base.flag?.recall ?? 0);
  const dFpr = (cur.flag?.fpr ?? 0) - (base.flag?.fpr ?? 0);
  rows.push(
    `${id.padEnd(28)} recall ${(cur.flag?.recall ?? 0).toFixed(4)} (${dRecall >= 0 ? "+" : ""}${dRecall.toFixed(4)})  fpr ${(cur.flag?.fpr ?? 0).toFixed(4)} (${dFpr >= 0 ? "+" : ""}${dFpr.toFixed(4)})`,
  );
  if (dRecall < -TOLERANCE.recallDrop)
    failures.push(`${id}: recall dropped by ${(-dRecall).toFixed(4)} (> ${TOLERANCE.recallDrop})`);
  if (dFpr > TOLERANCE.fprRise)
    failures.push(`${id}: FPR rose by ${dFpr.toFixed(4)} (> ${TOLERANCE.fprRise})`);
  if ((cur.curated?.recall ?? 0) < TOLERANCE.minCuratedRecall)
    failures.push(`${id}: detector appears non-functional (curated recall ${cur.curated?.recall})`);
  for (const [suite, b] of Object.entries(base.suites)) {
    const c = cur.suites[suite];
    if (!b) continue;
    if (!c) {
      failures.push(`${id}: suite ${suite} missing (dataset failed to load?)`);
      continue;
    }
    if (b.positives && (c.recall ?? 0) < (b.recall ?? 0) - TOLERANCE.suiteRecallDrop)
      failures.push(
        `${id}/${suite}: recall ${c.recall} < baseline ${b.recall} − ${TOLERANCE.suiteRecallDrop}`,
      );
    if (b.negatives && (c.fpr ?? 0) > (b.fpr ?? 0) + TOLERANCE.suiteFprRise)
      failures.push(`${id}/${suite}: FPR ${c.fpr} > baseline ${b.fpr} + ${TOLERANCE.suiteFprRise}`);
  }
}

console.log(rows.join("\n"));
if (failures.length) {
  console.error(`\nBenchmark regression detected:\n - ${failures.join("\n - ")}`);
  process.exit(1);
}
console.log("\nNo benchmark regression.");
