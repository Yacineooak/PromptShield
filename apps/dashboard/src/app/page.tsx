import Link from "next/link";
import { LineChart } from "@/components/line-chart";
import {
  BarList,
  Card,
  ConnectionNotice,
  PageHeader,
  SegmentedBar,
  StatTile,
} from "@/components/ui";
import { getStats, proxyLabel, type StatsResponse } from "@/lib/admin-api";
import { formatCount, formatMs, formatTime, humanize, sortedEntries } from "@/lib/format";

export const dynamic = "force-dynamic";

export default async function OverviewPage() {
  const stats = await getStats(24);
  const host = proxyLabel();

  return (
    <>
      <PageHeader
        title="Overview"
        description={
          stats.ok ? (
            <>
              Live data from the proxy at <span className="font-mono">{host}</span> (
              {stats.data.source === "postgres"
                ? "PostgreSQL event store, last 24 hours"
                : "in-memory event buffer since the proxy started"}
              ). Prompts and outputs are never stored or shown.
            </>
          ) : (
            "Security posture of a connected PromptShield proxy."
          )
        }
      />
      {!stats.ok ? (
        <ConnectionNotice reason={stats.reason} message={stats.message} />
      ) : (
        <Overview data={stats.data} />
      )}
    </>
  );
}

function Overview({ data }: { data: StatsResponse }) {
  const allowed = Math.max(0, data.total - data.blocked);
  const actionParts = [
    { key: "allow", label: "Allowed", value: data.byAction.allow ?? 0, color: "var(--good)" },
    {
      key: "flag",
      label: "Flagged",
      value: data.byAction.flag ?? 0,
      color: "var(--warning)",
      ink: "#0b0b0b",
    },
    { key: "redact", label: "Redacted", value: data.byAction.redact ?? 0, color: "var(--serious)" },
    {
      key: "require_approval",
      label: "Approval required",
      value: (data.byAction.require_approval ?? 0) + (data.byAction.escalate ?? 0),
      color: "var(--neutral)",
    },
    { key: "block", label: "Blocked", value: data.byAction.block ?? 0, color: "var(--critical)" },
  ];

  return (
    <div className="flex flex-col gap-6">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatTile
          label="Security events"
          value={formatCount(data.total)}
          note={data.source === "postgres" ? `last ${data.windowHours ?? 24} h` : "in buffer"}
        />
        <StatTile
          label="Not allowed"
          value={formatCount(data.blocked)}
          note={
            data.total
              ? `${((data.blocked / data.total) * 100).toFixed(1)}% of events · ${formatCount(allowed)} allowed`
              : "no events yet"
          }
        />
        <StatTile label="Flagged" value={formatCount(data.flagged)} note="continued and logged" />
        <StatTile
          label="Mean inspection time"
          value={formatMs(data.avgDurationMs)}
          note="detection pipeline only"
        />
      </div>

      <Card title="Decisions" subtitle="Share of recorded events by enforcement action">
        <SegmentedBar label="Decisions" parts={actionParts} />
      </Card>

      {data.hourly ? (
        <Card
          title="Events per hour"
          subtitle="All recorded events and those that were not allowed (blocked, approval or escalation)"
        >
          {data.hourly.length ? (
            <>
              <LineChart
                ariaLabel="Events per hour"
                data={data.hourly}
                xKey="hour"
                xFormat="hour"
                series={[
                  { key: "total", label: "All events", color: "var(--series-1)" },
                  { key: "blocked", label: "Not allowed", color: "var(--series-2)" },
                ]}
              />
              <details className="mt-3 text-xs text-ink-2">
                <summary className="cursor-pointer">Table view</summary>
                <table className="mt-2 w-full text-left">
                  <thead className="text-muted">
                    <tr>
                      <th className="py-1 font-medium">Hour</th>
                      <th className="py-1 font-medium">All events</th>
                      <th className="py-1 font-medium">Not allowed</th>
                    </tr>
                  </thead>
                  <tbody className="tabular">
                    {data.hourly.map((h) => (
                      <tr key={h.hour} className="border-t border-line">
                        <td className="py-1">{formatTime(h.hour)}</td>
                        <td className="py-1">{h.total}</td>
                        <td className="py-1">{h.blocked}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </details>
            </>
          ) : (
            <p className="text-sm text-muted">No events in the last 24 hours.</p>
          )}
        </Card>
      ) : (
        <Card title="Events per hour">
          <p className="text-sm text-muted">
            Hourly history needs the PostgreSQL event store (set DATABASE_URL on the proxy). The
            in-memory buffer keeps recent events only.
          </p>
        </Card>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <Card
          title="Threat categories"
          subtitle="Events per category (an event can carry several)"
          action={
            <Link href="/threats" className="text-xs text-ink-2 underline-offset-2 hover:underline">
              Details
            </Link>
          }
        >
          <BarList
            rows={sortedEntries(data.byCategory).map(([k, v]) => ({
              label: humanize(k),
              value: v,
            }))}
          />
        </Card>
        <Card title="Severity" subtitle="Events per risk severity">
          <BarList
            rows={["critical", "high", "medium", "low", "none"]
              .filter((s) => data.bySeverity[s])
              .map((s) => ({ label: humanize(s), value: data.bySeverity[s] ?? 0 }))}
          />
        </Card>
      </div>

      <p className="text-xs text-muted">
        Proxy counters since start: {formatCount(data.counters.requests)} input inspections,{" "}
        {formatCount(data.counters.blockedInput)} blocked.
      </p>
    </div>
  );
}
