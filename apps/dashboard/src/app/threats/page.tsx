import type { Metadata } from "next";
import type { SecurityEvent } from "@promptshield-js/core";
import { BarList, Card, ConnectionNotice, PageHeader, StatTile, Tag } from "@/components/ui";
import { getEvents } from "@/lib/admin-api";
import { formatCount, humanize, sortedEntries } from "@/lib/format";
import { ruleInfo } from "@/lib/rules";

export const metadata: Metadata = { title: "Threat intelligence" };
export const dynamic = "force-dynamic";

const SAMPLE = 500;

/** Aggregates over the most recent events (no content involved). */
function aggregate(events: SecurityEvent[]) {
  const rules = new Map<string, { count: number; blocked: number }>();
  const channels: Record<string, number> = {};
  const principals = new Map<string, { total: number; notAllowed: number }>();
  const detectors: Record<string, number> = {};
  let degraded = 0;
  for (const e of events) {
    if (e.degraded) degraded++;
    for (const d of e.detectorIds) detectors[d] = (detectors[d] ?? 0) + 1;
    for (const r of e.ruleIds) {
      const x = rules.get(r) ?? { count: 0, blocked: 0 };
      x.count++;
      if (!e.allowed) x.blocked++;
      rules.set(r, x);
    }
    for (const s of e.segments)
      if (s.action !== "allow")
        channels[`${s.source} → ${s.channel}`] = (channels[`${s.source} → ${s.channel}`] ?? 0) + 1;
    if (e.principalRef) {
      const p = principals.get(e.principalRef) ?? { total: 0, notAllowed: 0 };
      p.total++;
      if (!e.allowed) p.notAllowed++;
      principals.set(e.principalRef, p);
    }
  }
  return {
    rules: [...rules.entries()].sort((a, b) => b[1].count - a[1].count).slice(0, 15),
    channels,
    detectors,
    degraded,
    principals: [...principals.entries()]
      .sort((a, b) => b[1].notAllowed - a[1].notAllowed || b[1].total - a[1].total)
      .slice(0, 10),
  };
}

export default async function ThreatsPage() {
  const res = await getEvents({ limit: SAMPLE });
  return (
    <>
      <PageHeader
        title="Threat intelligence"
        description={`Which rules fire, where attacks enter, and which callers trigger them, computed from the ${SAMPLE} most recent security events.`}
      />
      {!res.ok ? (
        <ConnectionNotice reason={res.reason} message={res.message} />
      ) : (
        <Threats events={res.data.events} />
      )}
    </>
  );
}

function Threats({ events }: { events: SecurityEvent[] }) {
  if (!events.length) return <p className="text-sm text-muted">No security events recorded yet.</p>;
  const a = aggregate(events);
  const injected = events.filter((e) =>
    e.categories.some((c) => c === "indirect_prompt_injection" || c === "rag_poisoning"),
  ).length;
  return (
    <div className="flex flex-col gap-6">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatTile
          label="Events analysed"
          value={formatCount(events.length)}
          note="most recent first"
        />
        <StatTile
          label="Distinct rules fired"
          value={formatCount(new Set(events.flatMap((e) => e.ruleIds)).size)}
        />
        <StatTile
          label="Indirect injection events"
          value={formatCount(injected)}
          note="retrieved or tool content"
        />
        <StatTile
          label="Degraded inspections"
          value={formatCount(a.degraded)}
          note="a detector failed or timed out"
        />
      </div>

      <Card
        title="Most frequent rules"
        subtitle="Rule hits across the sample; “not allowed” counts events whose final decision was block, approval or escalation"
      >
        <div className="-mx-5 overflow-x-auto">
          <table className="w-full min-w-[640px] text-left text-sm">
            <thead className="text-xs text-muted">
              <tr className="border-b border-line">
                <th className="px-5 py-2 font-medium">Rule</th>
                <th className="px-2 py-2 font-medium">Name</th>
                <th className="px-2 py-2 font-medium">Detects</th>
                <th className="px-2 py-2 text-right font-medium">Events</th>
                <th className="px-5 py-2 text-right font-medium">Not allowed</th>
              </tr>
            </thead>
            <tbody>
              {a.rules.map(([id, r]) => (
                <tr key={id} className="border-b border-line last:border-0">
                  <td className="px-5 py-2">
                    <Tag>{id}</Tag>
                  </td>
                  <td className="px-2 py-2 text-ink-2">{ruleInfo(id).name}</td>
                  <td className="px-2 py-2 text-xs text-ink-2">
                    {ruleInfo(id).threat ? humanize(ruleInfo(id).threat ?? "") : "n/a"}
                  </td>
                  <td className="tabular px-2 py-2 text-right">{formatCount(r.count)}</td>
                  <td className="tabular px-5 py-2 text-right">{formatCount(r.blocked)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card
          title="Where attacks enter"
          subtitle="Segments with a non-allow decision, by content source → enforcement channel"
        >
          <BarList
            rows={sortedEntries(a.channels).map(([k, v]) => ({ label: k, value: v }))}
            emptyLabel="No segment-level detections."
          />
        </Card>
        <Card title="Detectors involved" subtitle="Events in which each detector produced a signal">
          <BarList rows={sortedEntries(a.detectors).map(([k, v]) => ({ label: k, value: v }))} />
        </Card>
      </div>

      <Card
        title="Callers triggering detections"
        subtitle="Pseudonymous principal references (salted hashes); raw API keys are never stored"
      >
        {a.principals.length === 0 ? (
          <p className="text-sm text-muted">No authenticated principals in the sample.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-muted">
              <tr className="border-b border-line">
                <th className="py-2 font-medium">Principal</th>
                <th className="py-2 text-right font-medium">Events</th>
                <th className="py-2 text-right font-medium">Not allowed</th>
              </tr>
            </thead>
            <tbody>
              {a.principals.map(([ref, p]) => (
                <tr key={ref} className="border-b border-line last:border-0">
                  <td className="py-2 font-mono text-xs">{ref}</td>
                  <td className="tabular py-2 text-right">{formatCount(p.total)}</td>
                  <td className="tabular py-2 text-right">{formatCount(p.notAllowed)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
