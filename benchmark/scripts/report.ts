import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadManifest, ROOT } from "../loaders/datasets.ts";
import { renderReport, type ConfigSummary, type ReportInput } from "../evaluators/report.ts";

/**
 * Re-renders results/benchmark-report.md from the JSON results of the last run,
 * without re-running anything. Used after changes to the report template; the
 * numbers come only from the saved results.
 */
const dir = join(ROOT, args("out") ?? "results");
const read = <T>(name: string): T => JSON.parse(readFileSync(join(dir, name), "utf8")) as T;

function args(name: string): string | undefined {
  const a = process.argv.find((x) => x.startsWith(`--${name}=`));
  return a?.slice(name.length + 3);
}

const env = read<{
  environment: ReportInput["environment"];
  suites: ReportInput["suites"];
  dedupe: ReportInput["dedupe"];
  leakage: ReportInput["leakage"];
}>("environment.json");
const semantic = read<{ calibration: ReportInput["calibration"]; results: ConfigSummary[] }>(
  "semantic-results.json",
);
const manifest = loadManifest();

const report: ReportInput = {
  generatedAt: read<{ generatedAt: string }>("summary.json").generatedAt,
  environment: env.environment,
  datasets: manifest.datasets.map((d) => ({
    id: d.id,
    hf: d.hf,
    revision: d.revision,
    license: d.license,
    attribution: d.attribution,
  })),
  suites: env.suites,
  dedupe: env.dedupe,
  leakage: env.leakage,
  calibration: semantic.calibration,
  // Same order as evaluators/configs.ts.
  configs: [
    ...read<ConfigSummary[]>("heuristic-results.json"),
    ...semantic.results,
    ...read<ConfigSummary[]>("full-pipeline-results.json"),
    ...read<ConfigSummary[]>("classifier-results.json"),
  ],
  sweep: read<ReportInput["sweep"]>("threshold-sweep.json"),
};

writeFileSync(join(dir, "benchmark-report.md"), renderReport(report));
console.log(`[bench] re-rendered ${join(dir, "benchmark-report.md")}`);
