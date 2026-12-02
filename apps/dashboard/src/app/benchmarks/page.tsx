import type { Metadata } from "next";
import { Card, EmptyState, PageHeader, StatusBadge } from "@/components/ui";
import { loadBenchmark, type BenchConfigSummary, type BenchMetrics } from "@/lib/benchmark";
import { formatCI, formatCount, formatMs, formatPct, formatTime } from "@/lib/format";
import { CircleSlash } from "lucide-react";
import { SweepExplorer } from "./sweep-explorer";

export const metadata: Metadata = { title: "Benchmarks" };
export const dynamic = "force-dynamic";

export default function BenchmarksPage() {
  const data = loadBenchmark();
  if (!data) {
    return (
      <>
        <PageHeader title="Benchmarks" />
        <EmptyState title="No benchmark results found">
          Run <code className="font-mono">pnpm bench:fetch && pnpm bench:run</code> to produce{" "}
          <code className="font-mono">benchmark/results</code>, or point{" "}
          <code className="font-mono">PROMPTSHIELD_BENCHMARK_RESULTS_DIR</code> at a results folder.
          Nothing is shown until a real run exists.
        </EmptyState>
      </>
    );
  }
  const evaluated = data.configs.filter((c) => c.status === "evaluated");
  const titles = Object.fromEntries(data.configs.map((c) => [c.id, c.title]));
  const suites = data.suites.filter((s) => s.role === "eval");

  return (
    <>
      <PageHeader
        title="Benchmarks"
        description={
          <>
            Reproducible evaluation on licensed public datasets at pinned revisions, plus the
            curated PromptShield suite. Operating points: flag at score ≥ 45, block at ≥ 70.
            Intervals are 95% Wilson intervals.
            {data.generatedAt ? <> Generated {formatTime(data.generatedAt)}.</> : null}
          </>
        }
      />
      <div className="flex flex-col gap-6">
        <Card
          title="Public datasets: flag operating point (score ≥ 45)"
          subtitle="Precision, recall and false-positive rate on held-out evaluation items; detector-only rows use the detector's own decision"
        >
          <ConfigTable
            configs={data.configs}
            pick={(c) => (c.kind === "detector" ? c.public?.detector : c.public?.flag)}
          />
        </Card>

        <Card title="Block operating point (score ≥ 70)">
          <ConfigTable configs={evaluated} pick={(c) => c.public?.block} />
        </Card>

        <Card
          title="Threshold sweep"
          subtitle="How recall and false-positive rate trade off as the action threshold moves (public datasets)"
        >
          <SweepExplorer sweep={data.sweep} titles={titles} />
        </Card>

        <Card
          title="Per-suite results (flag)"
          subtitle="Each dataset measures something different; see the methodology for label semantics"
        >
          <SuiteTable configs={evaluated} suites={suites.map((s) => s.suite)} />
        </Card>

        <div className="grid gap-6 lg:grid-cols-2">
          <Card title="Evaluation data">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-muted">
                <tr className="border-b border-line">
                  <th className="py-2 font-medium">Suite</th>
                  <th className="py-2 text-right font-medium">Attacks</th>
                  <th className="py-2 text-right font-medium">Benign</th>
                </tr>
              </thead>
              <tbody className="tabular">
                {data.suites.map((s) => (
                  <tr key={s.suite} className="border-b border-line last:border-0">
                    <td className="py-1.5 text-xs">
                      {s.suite}
                      {s.role === "dev" ? (
                        <span className="text-muted"> (dev split: calibration only)</span>
                      ) : null}
                    </td>
                    <td className="py-1.5 text-right">{formatCount(s.positives)}</td>
                    <td className="py-1.5 text-right">{formatCount(s.negatives)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data.leakage ? (
              <p className="mt-3 text-xs text-muted">
                Leakage guard removed {data.leakage.exact} exact and {data.leakage.near}{" "}
                near-duplicates (cosine ≥ {data.leakage.threshold}) of semantic exemplars from
                evaluation.
              </p>
            ) : null}
          </Card>
          <Card title="Environment">
            <dl className="grid grid-cols-[minmax(0,10rem)_1fr] gap-x-3 gap-y-1 text-xs">
              {Object.entries(data.environment).map(([k, v]) => (
                <div key={k} className="contents">
                  <dt className="text-ink-2">{k}</dt>
                  <dd className="break-all text-ink">{String(v)}</dd>
                </div>
              ))}
            </dl>
            <div className="mt-4 text-xs text-ink-2">
              <div className="mb-1 font-medium text-ink">
                Semantic thresholds (calibrated on the dev split)
              </div>
              {Object.entries(data.calibration).map(([model, c]) => (
                <div key={model}>
                  <span className="font-mono">{model}</span>:{" "}
                  {c
                    ? `threshold ${c.threshold}, margin ${c.margin}`
                    : "not calibrated (model unavailable)"}
                </div>
              ))}
            </div>
          </Card>
        </div>

        <Card
          title="Latency (detection only, single process)"
          subtitle="Per-item inspection time measured during the run"
        >
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-muted">
              <tr className="border-b border-line">
                <th className="py-2 font-medium">Configuration</th>
                <th className="py-2 text-right font-medium">p50</th>
                <th className="py-2 text-right font-medium">p95</th>
                <th className="py-2 text-right font-medium">p99</th>
              </tr>
            </thead>
            <tbody className="tabular">
              {evaluated.map((c) => (
                <tr key={c.id} className="border-b border-line last:border-0">
                  <td className="py-1.5">{c.title}</td>
                  <td className="py-1.5 text-right">{formatMs(c.latency?.p50Ms)}</td>
                  <td className="py-1.5 text-right">{formatMs(c.latency?.p95Ms)}</td>
                  <td className="py-1.5 text-right">{formatMs(c.latency?.p99Ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>
    </>
  );
}

function ConfigTable({
  configs,
  pick,
}: {
  configs: BenchConfigSummary[];
  pick: (c: BenchConfigSummary) => BenchMetrics | undefined;
}) {
  return (
    <div className="-mx-5 overflow-x-auto">
      <table className="w-full min-w-[760px] text-left text-sm">
        <thead className="text-xs text-muted">
          <tr className="border-b border-line">
            <th className="px-5 py-2 font-medium">Configuration</th>
            <th className="px-2 py-2 text-right font-medium">Precision</th>
            <th className="px-2 py-2 text-right font-medium">Recall (95% CI)</th>
            <th className="px-2 py-2 text-right font-medium">FPR (95% CI)</th>
            <th className="px-5 py-2 text-right font-medium">F1</th>
          </tr>
        </thead>
        <tbody>
          {configs.map((c) => {
            const m = c.status === "evaluated" ? pick(c) : undefined;
            return (
              <tr key={c.id} className="border-b border-line last:border-0">
                <td className="px-5 py-2">
                  <div className="text-ink">{c.title}</div>
                  <div className="text-xs text-muted">{c.layers.join(" + ")}</div>
                </td>
                {m ? (
                  <>
                    <td className="tabular px-2 py-2 text-right">{formatPct(m.precision)}</td>
                    <td className="tabular px-2 py-2 text-right">
                      {formatPct(m.recall)}{" "}
                      <span className="text-xs text-muted">({formatCI(m.recallCI)})</span>
                    </td>
                    <td className="tabular px-2 py-2 text-right">
                      {formatPct(m.fpr)}{" "}
                      <span className="text-xs text-muted">({formatCI(m.fprCI)})</span>
                    </td>
                    <td className="tabular px-5 py-2 text-right">{formatPct(m.f1)}</td>
                  </>
                ) : (
                  <td colSpan={4} className="px-2 py-2 text-xs text-ink-2">
                    <StatusBadge tone="neutral" icon={CircleSlash} label="Not evaluated" />{" "}
                    <span className="ml-1">{c.reason ?? ""}</span>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function SuiteTable({ configs, suites }: { configs: BenchConfigSummary[]; suites: string[] }) {
  return (
    <div className="-mx-5 overflow-x-auto">
      <table className="w-full min-w-[760px] text-left text-xs">
        <thead className="text-muted">
          <tr className="border-b border-line">
            <th className="px-5 py-2 font-medium">Suite</th>
            {configs.map((c) => (
              <th key={c.id} className="px-2 py-2 text-right font-medium">
                {c.id}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="tabular">
          {suites.map((s) => (
            <tr key={s} className="border-b border-line last:border-0">
              <td className="px-5 py-1.5 text-ink-2">{s}</td>
              {configs.map((c) => {
                const m = c.suites?.[s]?.flag;
                const parts = m
                  ? [
                      ...(m.positives > 0 ? [`${formatPct(m.recall)} rec`] : []),
                      ...(m.negatives > 0 ? [`${formatPct(m.fpr)} FPR`] : []),
                    ]
                  : [];
                const show = parts.length ? parts.join(" · ") : "n/a";
                return (
                  <td key={c.id} className="px-2 py-1.5 text-right">
                    {show}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-2 px-5 text-xs text-muted">
        “rec” is recall on the suite&apos;s attacks; “FPR” is the false-positive rate on its benign
        items.
      </p>
    </div>
  );
}
