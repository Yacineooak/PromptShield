"use client";

import {
  CartesianGrid,
  Line,
  LineChart as RLineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipContentProps,
} from "recharts";
import type { NameType, ValueType } from "recharts/types/component/DefaultTooltipContent";

export interface Series {
  key: string;
  label: string;
  /** CSS colour (a series token such as var(--series-1)). */
  color: string;
}

/** Formatter kinds (functions cannot cross the server → client boundary). */
type XFormat = "hour" | "threshold" | "plain";
type YFormat = "count" | "pct";

const X_FORMATS: Record<XFormat, (v: number | string) => string> = {
  hour: (v) => {
    const d = new Date(v);
    return Number.isNaN(d.getTime())
      ? String(v)
      : `${d.toISOString().slice(5, 10)} ${d.toISOString().slice(11, 16)}`;
  },
  threshold: (v) => `≥ ${v}`,
  plain: (v) => String(v),
};
const Y_FORMATS: Record<YFormat, (v: number) => string> = {
  count: (v) =>
    Math.abs(v) < 10_000
      ? v.toLocaleString("en")
      : new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 }).format(v),
  pct: (v) => `${Math.round(v * 100)}%`,
};

interface Props {
  data: Array<Record<string, number | string | null>>;
  xKey: string;
  series: Series[];
  xFormat?: XFormat;
  yFormat?: YFormat;
  yDomain?: [number, number];
  references?: Array<{ x: number; label: string }>;
  height?: number;
  ariaLabel: string;
}

/**
 * One y-axis only. 2px lines, ≥ 8px end markers with a surface ring, solid
 * hairline grid, crosshair tooltip listing every series (value first).
 */
export function LineChart({
  data,
  xKey,
  series,
  xFormat: xKind = "plain",
  yFormat: yKind = "count",
  yDomain,
  references = [],
  height = 260,
  ariaLabel,
}: Props) {
  const xFormat = X_FORMATS[xKind];
  const yFormat = Y_FORMATS[yKind];
  const renderTooltip = ({ active, payload, label }: TooltipContentProps<ValueType, NameType>) => {
    if (!active || !payload?.length) return null;
    return (
      <div className="rounded-md border border-line bg-surface px-3 py-2 text-xs shadow-sm">
        <div className="mb-1 text-muted">{xFormat(label as number | string)}</div>
        {series.map((s) => {
          const p = payload.find((x) => x.dataKey === s.key);
          const v = p?.value;
          return (
            <div key={s.key} className="flex items-center gap-2">
              <span
                aria-hidden
                className="inline-block h-[2px] w-3"
                style={{ background: s.color }}
              />
              <span className="tabular font-semibold text-ink">
                {typeof v === "number" ? yFormat(v) : "n/a"}
              </span>
              <span className="text-ink-2">{s.label}</span>
            </div>
          );
        })}
      </div>
    );
  };

  return (
    <figure aria-label={ariaLabel}>
      {series.length > 1 ? (
        <ul className="mb-3 flex flex-wrap gap-4 text-xs text-ink-2">
          {series.map((s) => (
            <li key={s.key} className="flex items-center gap-1.5">
              <span
                aria-hidden
                className="inline-block h-[2px] w-4 rounded"
                style={{ background: s.color }}
              />
              {s.label}
            </li>
          ))}
        </ul>
      ) : null}
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <RLineChart data={data} margin={{ top: 8, right: 16, bottom: 4, left: 0 }}>
            <CartesianGrid vertical={false} stroke="var(--grid)" strokeWidth={1} />
            <XAxis
              dataKey={xKey}
              tickFormatter={(v: number | string) => xFormat(v)}
              stroke="var(--axis)"
              tick={{ fill: "var(--muted)", fontSize: 11 }}
              tickLine={false}
              minTickGap={24}
            />
            <YAxis
              tickFormatter={(v: number) => yFormat(v)}
              stroke="var(--axis)"
              tick={{ fill: "var(--muted)", fontSize: 11 }}
              tickLine={false}
              axisLine={false}
              width={48}
              allowDecimals={yKind !== "count"}
              {...(yDomain ? { domain: yDomain } : {})}
            />
            {references.map((r) => (
              <ReferenceLine
                key={r.x}
                x={r.x}
                stroke="var(--axis)"
                strokeWidth={1}
                label={{
                  value: r.label,
                  position: "insideTopRight",
                  fill: "var(--muted)",
                  fontSize: 11,
                }}
              />
            ))}
            <Tooltip
              content={renderTooltip}
              cursor={{ stroke: "var(--axis)", strokeWidth: 1 }}
              isAnimationActive={false}
            />
            {series.map((s) => (
              <Line
                key={s.key}
                type="monotone"
                dataKey={s.key}
                name={s.label}
                stroke={s.color}
                strokeWidth={2}
                strokeLinecap="round"
                strokeLinejoin="round"
                dot={
                  data.length <= 12
                    ? { r: 4, fill: s.color, stroke: "var(--surface)", strokeWidth: 2 }
                    : false
                }
                activeDot={{ r: 5, fill: s.color, stroke: "var(--surface)", strokeWidth: 2 }}
                connectNulls
                isAnimationActive={false}
              />
            ))}
          </RLineChart>
        </ResponsiveContainer>
      </div>
    </figure>
  );
}
