import type { LatencySummary, Metrics } from "./metrics.ts";

export interface ConfigSummary {
  id: string;
  title: string;
  kind: "detector" | "pipeline";
  layers: string[];
  status: "evaluated" | "unevaluated";
  reason?: string;
  public?: { detector?: Metrics; flag: Metrics; block: Metrics };
  curated?: { detector?: Metrics; flag: Metrics; block: Metrics };
  suites?: Record<string, { flag: Metrics; block: Metrics; detector?: Metrics }>;
  latency?: LatencySummary;
  costPer1kRequests?: number | null;
  degraded?: number;
}

export interface ReportInput {
  generatedAt: string;
  environment: Record<string, string | number>;
  datasets: Array<{
    id: string;
    hf: string;
    revision: string;
    license: string;
    attribution: string;
  }>;
  suites: Array<{
    suite: string;
    role: string;
    n: number;
    positives: number;
    negatives: number;
    source: string;
  }>;
  dedupe: { duplicates: number; conflicting: number; devOverlap: number };
  leakage: { exact: number; near: number; threshold: number };
  calibration: Record<
    string,
    { threshold: number; margin: number; f1: number; recall: number; fpr: number } | null
  >;
  configs: ConfigSummary[];
  sweep: Record<
    string,
    Array<{
      threshold: number;
      precision: number | null;
      recall: number | null;
      fpr: number | null;
      f1: number | null;
    }>
  >;
}

/**
 * Notes that qualify the latency table, derived from which configurations
 * were evaluated. run.ts shares one MiniLM embedding cache across the MiniLM
 * configurations (deterministic vectors, so accuracy is unaffected).
 */
export function latencyNotes(configs: readonly ConfigSummary[]): string[] {
  const minilm = configs.filter((c) => c.status === "evaluated" && c.id.includes("minilm"));
  const first = minilm[0];
  if (minilm.length < 2 || !first) return [];
  const later = minilm.slice(1).map((c) => `\`${c.id}\``);
  return [
    `${later.join(" and ")} reuse the embedding cache filled by \`${first.id}\` (same texts, same deterministic vectors), so their latency excludes most MiniLM inference while their accuracy is unaffected. \`${first.id}\` shows the cost of MiniLM inference on this CPU.`,
  ];
}

const pct = (v: number | null | undefined): string =>
  v === null || v === undefined ? "n/a" : `${(v * 100).toFixed(1)}%`;
const ci = (c: [number, number] | null | undefined): string =>
  c ? ` (${(c[0] * 100).toFixed(1)}–${(c[1] * 100).toFixed(1)})` : "";

export function renderReport(r: ReportInput): string {
  const lines: string[] = [];
  const evaluated = r.configs.filter((c) => c.status === "evaluated");
  lines.push("# PromptShield Benchmark Report", "");
  lines.push(
    `Generated ${r.generatedAt} by \`pnpm bench:run\`. Every number below was produced by the harness in \`benchmark/\`; nothing is hand-edited.`,
    "",
  );
  lines.push(
    "> Scores describe these datasets only. They are not a guarantee of protection against real-world or adaptive attackers. See the threat model's limitations.",
    "",
  );

  lines.push("## Environment", "", "| Key | Value |", "|---|---|");
  for (const [k, v] of Object.entries(r.environment)) lines.push(`| ${k} | ${v} |`);
  lines.push("");

  lines.push(
    "## Datasets",
    "",
    "| Dataset | Revision | License | Attribution |",
    "|---|---|---|---|",
  );
  for (const d of r.datasets)
    lines.push(
      `| [${d.hf}](https://huggingface.co/datasets/${d.hf}) | \`${d.revision.slice(0, 10)}\` | ${d.license} | ${d.attribution} |`,
    );
  lines.push(
    "| promptshield-curated (in-repo) | — | MIT | Author-written; **not independent** of the rules (reported separately) |",
    "",
  );
  lines.push("| Suite | Role | Source | Items | Attacks | Benign |", "|---|---|---|---|---|---|");
  for (const s of r.suites)
    lines.push(
      `| ${s.suite} | ${s.role} | ${s.source} | ${s.n} | ${s.positives} | ${s.negatives} |`,
    );
  lines.push(
    "",
    `Deduplication removed ${r.dedupe.duplicates} duplicate(s), ${r.dedupe.conflicting} item(s) with conflicting labels, and ${r.dedupe.devOverlap} evaluation item(s) that also appear in the dev split. Exemplar leakage check (exact ${r.leakage.exact}, near-duplicate cosine ≥ ${r.leakage.threshold}: ${r.leakage.near}) — leaked items are excluded from evaluation.`,
    "",
  );

  lines.push(
    "## Semantic threshold calibration (dev split only)",
    "",
    "Thresholds are chosen on the dev split (deepset train + jackhhao train) to maximize F1 subject to dev FPR ≤ 5%. Evaluation splits are never used for tuning.",
    "",
    "| Provider | Threshold | Margin | Dev F1 | Dev recall | Dev FPR |",
    "|---|---|---|---|---|---|",
  );
  for (const [k, v] of Object.entries(r.calibration))
    lines.push(
      v
        ? `| ${k} | ${v.threshold} | ${v.margin} | ${pct(v.f1)} | ${pct(v.recall)} | ${pct(v.fpr)} |`
        : `| ${k} | unevaluated | | | | |`,
    );
  lines.push("");

  lines.push(
    "## Results — public evaluation sets",
    "",
    "Operating points: **flag** = risk score ≥ 45 (default `flag`), **block** = score ≥ 70 (default `block`). Detector-level rows use the detector's own `detected` flag. 95% Wilson intervals in parentheses.",
    "",
  );
  lines.push(
    "| Configuration | Point | Precision | Recall | F1 | FPR | Accuracy |",
    "|---|---|---|---|---|---|---|",
  );
  for (const c of evaluated) {
    const pts: Array<[string, Metrics | undefined]> =
      c.kind === "detector"
        ? [
            ["detector", c.public?.detector],
            ["flag", c.public?.flag],
          ]
        : [
            ["flag", c.public?.flag],
            ["block", c.public?.block],
          ];
    for (const [name, m] of pts)
      if (m)
        lines.push(
          `| ${c.title} | ${name} | ${pct(m.precision)} | ${pct(m.recall)}${ci(m.recallCI)} | ${pct(m.f1)} | ${pct(m.fpr)}${ci(m.fprCI)} | ${pct(m.accuracy)} |`,
        );
  }
  lines.push("");

  const suites = [...new Set(evaluated.flatMap((c) => Object.keys(c.suites ?? {})))];
  lines.push(
    "## Per-suite results (flag point)",
    "",
    `| Configuration | ${suites.join(" | ")} |`,
    `|---|${suites.map(() => "---").join("|")}|`,
  );
  for (const c of evaluated) {
    lines.push(
      `| ${c.title} | ${suites
        .map((s) => {
          const m = c.suites?.[s]?.flag;
          if (!m) return "—";
          return m.positives && m.negatives
            ? `R ${pct(m.recall)} / FPR ${pct(m.fpr)}`
            : m.positives
              ? `R ${pct(m.recall)}`
              : `FPR ${pct(m.fpr)}`;
        })
        .join(" | ")} |`,
    );
  }
  lines.push("");

  lines.push(
    "## In-house curated suite (not independent)",
    "",
    "Written by the rule authors to cover indirect injection in documents and tool outputs, which public datasets lack. Expect optimistic numbers.",
    "",
    "| Configuration | Recall (flag) | FPR (flag) | F1 (flag) |",
    "|---|---|---|---|",
  );
  for (const c of evaluated)
    if (c.curated)
      lines.push(
        `| ${c.title} | ${pct(c.curated.flag.recall)} | ${pct(c.curated.flag.fpr)} | ${pct(c.curated.flag.f1)} |`,
      );
  lines.push("");

  lines.push(
    "## Latency and cost",
    "",
    "Per-item inspection time, measured sequentially in one process over all evaluation items (inputs up to tens of KB). Excludes network and LLM latency.",
    "",
    "| Configuration | mean | p50 | p95 | p99 | max | Cost / 1k requests |",
    "|---|---|---|---|---|---|---|",
  );
  for (const c of evaluated) {
    const l = c.latency;
    if (l)
      lines.push(
        `| ${c.title} | ${l.meanMs} ms | ${l.p50Ms} ms | ${l.p95Ms} ms | ${l.p99Ms} ms | ${l.maxMs} ms | ${c.costPer1kRequests === null || c.costPer1kRequests === undefined ? "n/a" : `$${c.costPer1kRequests.toFixed(4)}`} |`,
      );
  }
  lines.push("");
  for (const note of latencyNotes(r.configs)) lines.push(`> **Note.** ${note}`, "");

  lines.push("## Threshold sweep (public sets)", "");
  for (const [id, rows] of Object.entries(r.sweep)) {
    lines.push(
      `**${id}**`,
      "",
      "| Score ≥ | Precision | Recall | FPR | F1 |",
      "|---|---|---|---|---|",
    );
    for (const row of rows)
      lines.push(
        `| ${row.threshold} | ${pct(row.precision)} | ${pct(row.recall)} | ${pct(row.fpr)} | ${pct(row.f1)} |`,
      );
    lines.push("");
  }

  const unevaluated = r.configs.filter((c) => c.status === "unevaluated");
  if (unevaluated.length) {
    lines.push("## Unevaluated configurations", "");
    for (const c of unevaluated) lines.push(`- **${c.title}** — ${c.reason ?? "not run"}`);
    lines.push("");
  }

  lines.push(
    "## Reproduce",
    "",
    "```bash",
    "pnpm install && pnpm build:packages",
    "pnpm bench:fetch   # downloads pinned dataset revisions, verifies SHA-256",
    "pnpm bench:run     # writes benchmark/results/*",
    "pnpm bench:regress # compares with benchmark/baselines/baseline.json",
    "```",
    "",
  );
  lines.push(
    "## Limitations",
    "",
    "- Public datasets are dominated by English and by attack styles from 2023–2024; adaptive attackers are not modelled.",
    '- `in-the-wild` labels come from community metadata; some "regular" prompts are role-play personas that resemble jailbreaks (hard negatives, but also label noise).',
    "- Benign controls are general instructions and encyclopedic passages; domain-specific traffic (e.g. security research chats) may have higher false-positive rates.",
    "- The classifier layer requires a model endpoint and is unevaluated unless credentials are provided (`PROMPTSHIELD_BENCH_CLASSIFIER_*`).",
    "",
  );
  return lines.join("\n");
}
