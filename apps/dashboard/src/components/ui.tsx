import type { ReactNode } from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  CircleDot,
  Flag,
  Info,
  PlugZap,
  ShieldAlert,
  Scissors,
  UserCheck,
} from "lucide-react";
import { formatCount, humanize } from "@/lib/format";

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="mb-8 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-ink">{title}</h1>
        {description ? <p className="mt-1 max-w-3xl text-sm text-ink-2">{description}</p> : null}
      </div>
      {actions}
    </header>
  );
}

export function Card({
  title,
  subtitle,
  children,
  className = "",
  action,
}: {
  title?: string;
  subtitle?: ReactNode;
  children: ReactNode;
  className?: string;
  action?: ReactNode;
}) {
  return (
    <section className={`rounded-lg border border-line bg-surface p-5 ${className}`}>
      {title ? (
        <div className="mb-4 flex items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-ink">{title}</h2>
            {subtitle ? <p className="mt-0.5 text-xs text-muted">{subtitle}</p> : null}
          </div>
          {action}
        </div>
      ) : null}
      {children}
    </section>
  );
}

/** Stat tile: label · value (proportional figures) · optional note. */
export function StatTile({
  label,
  value,
  note,
}: {
  label: string;
  value: string;
  note?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-line bg-surface p-5">
      <div className="text-xs font-medium text-ink-2">{label}</div>
      <div className="mt-2 text-3xl font-semibold text-ink">{value}</div>
      {note ? <div className="mt-1 text-xs text-muted">{note}</div> : null}
    </div>
  );
}

export function EmptyState({
  title,
  children,
  icon = "info",
}: {
  title: string;
  children?: ReactNode;
  icon?: "info" | "plug";
}) {
  const Icon = icon === "plug" ? PlugZap : Info;
  return (
    <div className="flex flex-col items-start gap-2 rounded-lg border border-dashed border-line bg-surface p-6">
      <div className="flex items-center gap-2 text-sm font-medium text-ink">
        <Icon aria-hidden className="size-4 text-muted" />
        {title}
      </div>
      {children ? <div className="text-sm text-ink-2">{children}</div> : null}
    </div>
  );
}

type Tone = "good" | "warning" | "serious" | "critical" | "neutral";
const TONE_COLOR: Record<Tone, string> = {
  good: "text-good",
  warning: "text-warning",
  serious: "text-serious",
  critical: "text-critical",
  neutral: "text-neutral",
};

/** Status chip: coloured icon + ink label. Status colour never carries meaning alone. */
export function StatusBadge({
  tone,
  icon: Icon,
  label,
}: {
  tone: Tone;
  icon: typeof Info;
  label: string;
}) {
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-full border border-line bg-surface-2 px-2 py-0.5 text-xs font-medium text-ink">
      <Icon aria-hidden className={`size-3.5 ${TONE_COLOR[tone]}`} />
      {label}
    </span>
  );
}

const ACTIONS: Record<string, { tone: Tone; icon: typeof Info }> = {
  allow: { tone: "good", icon: CheckCircle2 },
  flag: { tone: "warning", icon: Flag },
  redact: { tone: "warning", icon: Scissors },
  escalate: { tone: "serious", icon: AlertTriangle },
  require_approval: { tone: "serious", icon: UserCheck },
  block: { tone: "critical", icon: Ban },
};

export function ActionBadge({ action }: { action: string }) {
  const a = ACTIONS[action] ?? { tone: "neutral" as const, icon: CircleDot };
  return <StatusBadge tone={a.tone} icon={a.icon} label={humanize(action)} />;
}

const SEVERITIES: Record<string, Tone> = {
  critical: "critical",
  high: "serious",
  medium: "warning",
  low: "neutral",
  none: "neutral",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const tone = SEVERITIES[severity] ?? "neutral";
  return (
    <StatusBadge
      tone={tone}
      icon={tone === "critical" || tone === "serious" ? ShieldAlert : CircleDot}
      label={humanize(severity)}
    />
  );
}

export function Tag({ children }: { children: ReactNode }) {
  return (
    <span className="inline-block whitespace-nowrap rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
      {children}
    </span>
  );
}

/**
 * Single-series horizontal bars (slot 1), value printed at the tip.
 * Bars are ≤ 12px thick with a rounded data end and a square baseline.
 */
export function BarList({
  rows,
  emptyLabel = "No data in this window.",
  format = formatCount,
}: {
  rows: Array<{ label: string; value: number; hint?: string }>;
  emptyLabel?: string;
  format?: (n: number) => string;
}) {
  if (!rows.length) return <p className="text-sm text-muted">{emptyLabel}</p>;
  const max = Math.max(...rows.map((r) => r.value), 1);
  return (
    <ul className="flex flex-col gap-2.5">
      {rows.map((r) => (
        <li
          key={r.label}
          className="grid grid-cols-[minmax(0,11rem)_1fr] items-center gap-3 text-sm"
          title={
            r.hint ? `${r.label}: ${format(r.value)} (${r.hint})` : `${r.label}: ${format(r.value)}`
          }
        >
          <span className="truncate text-ink-2">{r.label}</span>
          <span className="flex items-center gap-2">
            <span
              className="h-3 rounded-r-[4px] bg-series-1"
              style={{ width: `${Math.max(1, (r.value / max) * 85)}%` }}
              aria-hidden
            />
            <span className="tabular text-xs text-ink">{format(r.value)}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}

/**
 * Tall segmented bar: one whole split into parts (≤ 6). Parts carry status
 * colours only when the part IS a status (allowed vs blocked); the legend names
 * every part and repeats the count, so nothing relies on colour.
 */
export function SegmentedBar({
  parts,
  label,
}: {
  parts: Array<{ key: string; label: string; value: number; color: string; ink?: string }>;
  label: string;
}) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  if (!total) return <p className="text-sm text-muted">No events in this window.</p>;
  const visible = parts.filter((p) => p.value > 0);
  return (
    <div>
      <div
        role="img"
        aria-label={`${label}: ${visible.map((p) => `${p.label} ${p.value} (${Math.round((p.value / total) * 100)}%)`).join(", ")}`}
        className="flex h-7 w-full gap-[2px]"
      >
        {visible.map((p) => {
          const share = p.value / total;
          return (
            <div
              key={p.key}
              className="flex items-center overflow-visible rounded-[4px] px-2 text-xs font-medium"
              style={{ width: `${share * 100}%`, background: p.color, color: p.ink ?? "#ffffff" }}
              title={`${p.label}: ${formatCount(p.value)} (${(share * 100).toFixed(1)}%)`}
            >
              {share >= 0.12 ? `${Math.round(share * 100)}%` : ""}
            </div>
          );
        })}
      </div>
      <ul className="mt-3 flex flex-wrap gap-x-5 gap-y-1.5 text-xs text-ink-2">
        {visible.map((p) => (
          <li key={p.key} className="flex items-center gap-1.5">
            <span
              aria-hidden
              className="inline-block size-2.5 rounded-[2px]"
              style={{ background: p.color }}
            />
            {p.label}
            <span className="tabular text-ink">{formatCount(p.value)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ConnectionNotice({ reason, message }: { reason: string; message: string }) {
  if (reason === "not_configured") {
    return (
      <EmptyState icon="plug" title="No proxy connected">
        <p>{message}</p>
        <p className="mt-2">
          This page shows only real data from a running PromptShield proxy. The playground,
          benchmarks and attack replay work without one.
        </p>
      </EmptyState>
    );
  }
  return (
    <EmptyState icon="plug" title="Cannot read from the proxy">
      <p>{message}</p>
    </EmptyState>
  );
}
