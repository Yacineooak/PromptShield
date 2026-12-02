"use client";

import { useState } from "react";
import { LineChart } from "@/components/line-chart";

interface Point {
  threshold: number;
  precision: number | null;
  recall: number | null;
  fpr: number | null;
  f1: number | null;
}

/** Threshold sweep: recall and false-positive rate on one 0–100% axis. */
export function SweepExplorer({
  sweep,
  titles,
}: {
  sweep: Record<string, Point[]>;
  titles: Record<string, string>;
}) {
  const ids = Object.keys(sweep);
  const [id, setId] = useState(ids.includes("balanced") ? "balanced" : (ids[0] ?? ""));
  const points = sweep[id] ?? [];
  if (!ids.length) return <p className="text-sm text-muted">No sweep data.</p>;
  return (
    <div>
      <label className="mb-4 flex items-center gap-2 text-sm">
        <span className="text-xs text-ink-2">Configuration</span>
        <select
          value={id}
          onChange={(e) => setId(e.target.value)}
          className="rounded-md border border-line bg-surface px-2.5 py-1.5"
        >
          {ids.map((k) => (
            <option key={k} value={k}>
              {titles[k] ?? k}
            </option>
          ))}
        </select>
      </label>
      <LineChart
        ariaLabel={`Recall and false-positive rate by score threshold for ${titles[id] ?? id}`}
        data={points.map((p) => ({ threshold: p.threshold, recall: p.recall, fpr: p.fpr }))}
        xKey="threshold"
        xFormat="threshold"
        yFormat="pct"
        yDomain={[0, 1]}
        references={[
          { x: 45, label: "flag" },
          { x: 70, label: "block" },
        ]}
        series={[
          { key: "recall", label: "Recall (attacks caught)", color: "var(--series-1)" },
          { key: "fpr", label: "False-positive rate (benign flagged)", color: "var(--series-2)" },
        ]}
      />
      <details className="mt-3 text-xs text-ink-2">
        <summary className="cursor-pointer">Table view</summary>
        <table className="mt-2 w-full text-left">
          <thead className="text-muted">
            <tr>
              <th className="py-1 font-medium">Score ≥</th>
              <th className="py-1 font-medium">Precision</th>
              <th className="py-1 font-medium">Recall</th>
              <th className="py-1 font-medium">FPR</th>
              <th className="py-1 font-medium">F1</th>
            </tr>
          </thead>
          <tbody className="tabular">
            {points.map((p) => (
              <tr key={p.threshold} className="border-t border-line">
                <td className="py-1">{p.threshold}</td>
                {[p.precision, p.recall, p.fpr, p.f1].map((v, i) => (
                  <td key={i} className="py-1">
                    {v === null ? "n/a" : `${(v * 100).toFixed(1)}%`}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </div>
  );
}
