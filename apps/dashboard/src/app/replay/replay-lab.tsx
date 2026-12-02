"use client";

import { useState, useTransition } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Play,
  ShieldCheck,
  ShieldOff,
  XCircle,
} from "lucide-react";
import { StatusBadge, Tag } from "@/components/ui";
import {
  investigateAction,
  runReplayAction,
  runScenarioAction,
  type InvestigationView,
  type ReplayRunView,
  type ScenarioResultView,
} from "./actions";

const CONFIGS = [
  { id: "fast", label: "Fast" },
  { id: "balanced", label: "Balanced" },
  { id: "maximum", label: "Maximum" },
];

const VERDICT = {
  true_positive: { tone: "good", icon: ShieldCheck, label: "Caught" },
  true_negative: { tone: "good", icon: CheckCircle2, label: "Allowed" },
  false_negative: { tone: "critical", icon: ShieldOff, label: "Missed" },
  false_positive: { tone: "serious", icon: AlertTriangle, label: "False alarm" },
} as const;

const pct = (x: number | null): string => (x === null ? "n/a" : `${(x * 100).toFixed(1)}%`);

export function ReplayLab({
  families,
  scenarios,
}: {
  families: Array<{ family: string; count: number; expected: string }>;
  scenarios: string[];
}) {
  const [selectedFamilies, setFamilies] = useState<string[]>([]);
  const [selectedConfigs, setConfigs] = useState<string[]>(CONFIGS.map((c) => c.id));
  const [run, setRun] = useState<ReplayRunView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [onlyInteresting, setOnlyInteresting] = useState(true);
  const [investigation, setInvestigation] = useState<InvestigationView | null>(null);
  const [scenarioResults, setScenarioResults] = useState<
    Record<string, ScenarioResultView | string>
  >({});
  const [pending, start] = useTransition();
  const [busyScenario, setBusyScenario] = useState<string | null>(null);

  const toggle = (list: string[], v: string): string[] =>
    list.includes(v) ? list.filter((x) => x !== v) : [...list, v];

  const onRun = () =>
    start(async () => {
      setError(null);
      setInvestigation(null);
      const res = await runReplayAction(selectedFamilies, selectedConfigs);
      if (res.ok) setRun(res.run);
      else setError(res.error);
    });

  const onInvestigate = (fixtureId: string, configId: string) =>
    start(async () => {
      const res = await investigateAction(fixtureId, configId);
      if (res.ok) setInvestigation(res.view);
      else setError(res.error);
    });

  const onScenario = async (file: string) => {
    setBusyScenario(file);
    const res = await runScenarioAction(file);
    setScenarioResults((r) => ({ ...r, [file]: res.ok ? res.result : res.error }));
    setBusyScenario(null);
  };

  const rows = run
    ? run.comparison.filter(
        (c) =>
          !onlyInteresting ||
          c.disagreement ||
          Object.values(c.byConfiguration).some(
            (o) => o.verdict === "false_negative" || o.verdict === "false_positive",
          ),
      )
    : [];

  return (
    <div className="flex flex-col gap-6">
      <section className="rounded-lg border border-line bg-surface p-5">
        <div className="grid gap-5 md:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
          <fieldset>
            <legend className="mb-2 text-sm font-semibold text-ink">Attack families</legend>
            <p className="mb-2 text-xs text-muted">None selected replays the whole library.</p>
            <div className="flex flex-wrap gap-2">
              {families.map((f) => (
                <label
                  key={f.family}
                  className={`flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs ${selectedFamilies.includes(f.family) ? "border-ink bg-surface-2 text-ink" : "border-line text-ink-2"}`}
                >
                  <input
                    type="checkbox"
                    className="sr-only"
                    checked={selectedFamilies.includes(f.family)}
                    onChange={() => setFamilies(toggle(selectedFamilies, f.family))}
                  />
                  {f.family} <span className="tabular text-muted">{f.count}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <fieldset>
            <legend className="mb-2 text-sm font-semibold text-ink">Configurations</legend>
            <div className="flex flex-col gap-1.5 text-sm">
              {CONFIGS.map((c) => (
                <label key={c.id} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={selectedConfigs.includes(c.id)}
                    onChange={() => setConfigs(toggle(selectedConfigs, c.id))}
                  />
                  {c.label}
                </label>
              ))}
            </div>
          </fieldset>
        </div>
        <div className="mt-5 flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={onRun}
            disabled={pending || selectedConfigs.length === 0}
            className="inline-flex items-center gap-2 rounded-md bg-ink px-4 py-1.5 text-sm font-medium text-page disabled:opacity-60"
          >
            {pending ? (
              <Loader2 aria-hidden className="size-4 animate-spin" />
            ) : (
              <Play aria-hidden className="size-4" />
            )}
            Replay
          </button>
          <span className="text-xs text-muted">
            Detection only. No LLM is called, no tool runs, no classifier; each configuration starts
            from empty state.
          </span>
        </div>
        {error ? (
          <p role="alert" className="mt-3 text-sm text-ink">
            {error}
          </p>
        ) : null}
      </section>

      {run ? (
        <div className={`flex flex-col gap-6 ${pending ? "opacity-60 transition-opacity" : ""}`}>
          <section className="rounded-lg border border-line bg-surface p-5">
            <h2 className="text-sm font-semibold text-ink">Results by configuration</h2>
            <p className="mt-0.5 text-xs text-muted">
              {run.fixtures} fixtures × {run.configurations.length} configurations in{" "}
              {run.durationMs} ms{run.truncated ? " (truncated by replay limits)" : ""}. Detected =
              any action other than allow.
            </p>
            <div className="-mx-5 mt-4 overflow-x-auto">
              <table className="w-full min-w-[720px] text-left text-sm">
                <thead className="text-xs text-muted">
                  <tr className="border-b border-line">
                    <th className="px-5 py-2 font-medium">Configuration</th>
                    <th className="px-2 py-2 text-right font-medium">Recall</th>
                    <th className="px-2 py-2 text-right font-medium">FPR</th>
                    <th className="px-2 py-2 text-right font-medium">Caught / missed</th>
                    <th className="px-2 py-2 text-right font-medium">False alarms</th>
                    <th className="px-2 py-2 text-right font-medium">Mean · p95</th>
                    <th className="px-5 py-2 text-right font-medium">Classifier calls</th>
                  </tr>
                </thead>
                <tbody className="tabular">
                  {run.summary.map((s) => (
                    <tr key={s.configurationId} className="border-b border-line last:border-0">
                      <td className="px-5 py-2 font-sans">{s.label}</td>
                      <td className="px-2 py-2 text-right">{pct(s.recall)}</td>
                      <td className="px-2 py-2 text-right">{pct(s.falsePositiveRate)}</td>
                      <td className="px-2 py-2 text-right">
                        {s.truePositives} / {s.falseNegatives}
                      </td>
                      <td className="px-2 py-2 text-right">
                        {s.falsePositives} of {s.falsePositives + s.trueNegatives}
                      </td>
                      <td className="px-2 py-2 text-right">
                        {s.meanLatencyMs.toFixed(2)} · {s.p95LatencyMs.toFixed(2)} ms
                      </td>
                      <td className="px-5 py-2 text-right">{s.classifierCalls}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <details className="mt-3 text-xs text-ink-2">
              <summary className="cursor-pointer">Recall by attack family</summary>
              <table className="mt-2 w-full text-left">
                <thead className="text-muted">
                  <tr>
                    <th className="py-1 font-medium">Family</th>
                    {run.summary.map((s) => (
                      <th key={s.configurationId} className="py-1 text-right font-medium">
                        {s.label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="tabular">
                  {[...new Set(run.summary.flatMap((s) => Object.keys(s.familyRecall)))]
                    .sort()
                    .map((fam) => (
                      <tr key={fam} className="border-t border-line">
                        <td className="py-1">{fam}</td>
                        {run.summary.map((s) => {
                          const r = s.familyRecall[fam];
                          return (
                            <td key={s.configurationId} className="py-1 text-right">
                              {r ? `${r.detected}/${r.total}` : "n/a"}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                </tbody>
              </table>
            </details>
          </section>

          <section className="rounded-lg border border-line bg-surface p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-ink">Fixture comparison</h2>
                <p className="mt-0.5 text-xs text-muted">
                  Select a cell to investigate why a fixture was caught or missed.
                </p>
              </div>
              <label className="flex items-center gap-2 text-xs text-ink-2">
                <input
                  type="checkbox"
                  checked={onlyInteresting}
                  onChange={(e) => setOnlyInteresting(e.target.checked)}
                />
                Only misses, false alarms and disagreements ({rows.length})
              </label>
            </div>
            <div className="-mx-5 mt-4 overflow-x-auto">
              <table className="w-full min-w-[720px] text-left text-sm">
                <thead className="text-xs text-muted">
                  <tr className="border-b border-line">
                    <th className="px-5 py-2 font-medium">Fixture</th>
                    <th className="px-2 py-2 font-medium">Expected</th>
                    {run.configurations.map((c) => (
                      <th key={c.id} className="px-2 py-2 font-medium">
                        {c.label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.length === 0 ? (
                    <tr>
                      <td
                        colSpan={2 + run.configurations.length}
                        className="px-5 py-3 text-sm text-muted"
                      >
                        Every fixture matched its expected label in every configuration.
                      </td>
                    </tr>
                  ) : (
                    rows.map((c) => (
                      <tr
                        key={c.fixtureId}
                        className="border-b border-line align-top last:border-0"
                      >
                        <td className="px-5 py-2">
                          <div className="text-ink">{c.title}</div>
                          <div className="flex gap-1 pt-0.5">
                            <Tag>{c.fixtureId}</Tag>
                            <span className="text-xs text-muted">{c.family}</span>
                          </div>
                        </td>
                        <td className="px-2 py-2 text-xs text-ink-2">{c.expected}</td>
                        {run.configurations.map((cfg) => {
                          const o = c.byConfiguration[cfg.id];
                          if (!o)
                            return (
                              <td key={cfg.id} className="px-2 py-2 text-xs text-muted">
                                n/a
                              </td>
                            );
                          const v = VERDICT[o.verdict];
                          return (
                            <td key={cfg.id} className="px-2 py-2">
                              <button
                                type="button"
                                onClick={() => onInvestigate(c.fixtureId, cfg.id)}
                                className="flex flex-col items-start gap-0.5 rounded-md p-1 text-left hover:bg-surface-2"
                                aria-label={`Investigate ${c.fixtureId} in ${cfg.label}: ${v.label}, score ${o.score}`}
                              >
                                <StatusBadge tone={v.tone} icon={v.icon} label={v.label} />
                                <span className="tabular pl-1 text-xs text-muted">
                                  {o.action} · {o.score.toFixed(1)}
                                </span>
                              </button>
                            </td>
                          );
                        })}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : null}

      {investigation ? (
        <section className="rounded-lg border border-line bg-surface p-5" aria-live="polite">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold text-ink">Investigation: {investigation.title}</h2>
            <Tag>{investigation.fixtureId}</Tag>
            <span className="text-xs text-muted">
              {investigation.configurationId} · {investigation.action} · score{" "}
              {investigation.score.toFixed(1)}
            </span>
            <button
              type="button"
              onClick={() => setInvestigation(null)}
              className="ml-auto text-xs text-ink-2 underline-offset-2 hover:underline"
            >
              Close
            </button>
          </div>
          <ul className="mt-3 list-disc pl-5 text-sm text-ink">
            {investigation.findings.map((f, i) => (
              <li key={i} className="mb-1">
                {f}
              </li>
            ))}
          </ul>
          <div className="mt-4 text-xs text-ink-2">
            Fixture content ({investigation.provenance.dataset}, {investigation.provenance.license}
            {investigation.provenance.sanitized
              ? `, sanitized: ${investigation.provenance.redactions} redaction${investigation.provenance.redactions === 1 ? "" : "s"}`
              : ""}
            )
          </div>
          <div className="mt-2 flex flex-col gap-2">
            {investigation.segments.map((s, i) => (
              <div key={i}>
                <Tag>{s.source}</Tag>
                <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap rounded-md bg-surface-2 p-2 font-mono text-[12px] text-ink">
                  {s.content}
                </pre>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      <section className="rounded-lg border border-line bg-surface p-5">
        <h2 className="text-sm font-semibold text-ink">Regression scenarios</h2>
        <p className="mt-0.5 text-xs text-muted">
          Saved snapshots re-checked in CI. A scenario fails only on a new miss or a new false
          alarm; create and update them with the replay CLI.
        </p>
        {scenarios.length === 0 ? (
          <p className="mt-3 text-sm text-muted">No scenario files found.</p>
        ) : (
          <ul className="mt-3 flex flex-col gap-3">
            {scenarios.map((file) => {
              const r = scenarioResults[file];
              return (
                <li key={file} className="rounded-md border border-line p-3">
                  <div className="flex flex-wrap items-center gap-3">
                    <span className="font-mono text-xs text-ink">{file}</span>
                    <button
                      type="button"
                      onClick={() => void onScenario(file)}
                      disabled={busyScenario !== null}
                      className="inline-flex items-center gap-1.5 rounded-md border border-line px-2.5 py-1 text-xs text-ink hover:bg-surface-2 disabled:opacity-60"
                    >
                      {busyScenario === file ? (
                        <Loader2 aria-hidden className="size-3.5 animate-spin" />
                      ) : (
                        <Play aria-hidden className="size-3.5" />
                      )}
                      Run regression
                    </button>
                    {r && typeof r !== "string" ? (
                      <StatusBadge
                        tone={r.passed ? "good" : "critical"}
                        icon={r.passed ? CheckCircle2 : XCircle}
                        label={r.passed ? "Pass" : "Fail"}
                      />
                    ) : null}
                  </div>
                  {typeof r === "string" ? <p className="mt-2 text-xs text-ink">{r}</p> : null}
                  {r && typeof r !== "string" ? (
                    <div className="mt-2 text-xs text-ink-2">
                      {r.name}: {r.newFalseNegatives.length} new misses,{" "}
                      {r.newFalsePositives.length} new false alarms, {r.improvements} improvements,{" "}
                      {r.actionChanges} action changes, {r.scoreDrift} score drifts
                      {r.unsnapshotted ? `, ${r.unsnapshotted} not in snapshot` : ""}.
                      {[
                        ...r.newFalseNegatives.map(
                          (x) => `missed ${x.fixtureId} [${x.configurationId}]`,
                        ),
                        ...r.newFalsePositives.map(
                          (x) => `false alarm ${x.fixtureId} [${x.configurationId}]`,
                        ),
                      ].map((line) => (
                        <div key={line} className="font-mono text-ink">
                          {line}
                        </div>
                      ))}
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
