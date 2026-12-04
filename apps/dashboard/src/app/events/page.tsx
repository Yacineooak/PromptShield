import type { Metadata } from "next";
import {
  SECURITY_ACTIONS,
  SEVERITIES,
  THREAT_CATEGORIES,
  type SecurityEvent,
} from "@promptshield-js/core";
import {
  ActionBadge,
  Card,
  ConnectionNotice,
  PageHeader,
  SeverityBadge,
  Tag,
} from "@/components/ui";
import { getEvents } from "@/lib/admin-api";
import { formatMs, formatTime, humanize } from "@/lib/format";

export const metadata: Metadata = { title: "Security events" };
export const dynamic = "force-dynamic";

type Search = Record<string, string | string[] | undefined>;
const one = (v: string | string[] | undefined): string =>
  Array.isArray(v) ? (v[0] ?? "") : (v ?? "");
const pick = <T extends string>(v: string, allowed: readonly T[]): T | undefined =>
  (allowed as readonly string[]).includes(v) ? (v as T) : undefined;

export default async function EventsPage({ searchParams }: { searchParams: Promise<Search> }) {
  const sp = await searchParams;
  const severity = pick(one(sp.severity), SEVERITIES);
  const category = pick(one(sp.category), THREAT_CATEGORIES);
  const action = pick(one(sp.action), SECURITY_ACTIONS);
  const search = one(sp.search).slice(0, 100);
  const limit = [50, 100, 250, 500].includes(Number(one(sp.limit))) ? Number(one(sp.limit)) : 100;
  const res = await getEvents({
    limit,
    ...(severity ? { severity: [severity] } : {}),
    ...(category ? { category: [category] } : {}),
    ...(action ? { action: [action] } : {}),
    ...(search ? { search } : {}),
  });

  return (
    <>
      <PageHeader
        title="Security events"
        description="Content-free records of every inspection that triggered a detector: categories, scores, rule ids and pseudonymous references. Raw prompts are not stored unless payload retention is explicitly enabled on the proxy."
      />
      <form
        method="get"
        className="mb-6 flex flex-wrap items-end gap-3 text-sm"
        aria-label="Filter events"
      >
        <Filter
          label="Severity"
          name="severity"
          value={severity ?? ""}
          options={SEVERITIES.filter((s) => s !== "none")}
        />
        <Filter
          label="Category"
          name="category"
          value={category ?? ""}
          options={THREAT_CATEGORIES}
        />
        <Filter label="Action" name="action" value={action ?? ""} options={SECURITY_ACTIONS} />
        <label className="flex flex-col gap-1">
          <span className="text-xs text-ink-2">Request id or rule id contains</span>
          <input
            name="search"
            defaultValue={search}
            maxLength={100}
            className="w-56 rounded-md border border-line bg-surface px-2.5 py-1.5 text-ink"
          />
        </label>
        <label className="flex flex-col gap-1">
          <span className="text-xs text-ink-2">Rows</span>
          <select
            name="limit"
            defaultValue={String(limit)}
            className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-ink"
          >
            {[50, 100, 250, 500].map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" className="rounded-md bg-ink px-3 py-1.5 font-medium text-page">
          Apply
        </button>
        <a href="/events" className="px-1 py-1.5 text-ink-2 underline-offset-2 hover:underline">
          Reset
        </a>
      </form>

      {!res.ok ? (
        <ConnectionNotice reason={res.reason} message={res.message} />
      ) : (
        <Card
          title={`${res.data.events.length} event${res.data.events.length === 1 ? "" : "s"}`}
          subtitle={`Newest first · source: ${res.data.source === "postgres" ? "PostgreSQL" : "in-memory buffer"}`}
        >
          {res.data.events.length === 0 ? (
            <p className="text-sm text-muted">No events match these filters.</p>
          ) : (
            <EventTable events={res.data.events} />
          )}
        </Card>
      )}
    </>
  );
}

function Filter({
  label,
  name,
  value,
  options,
}: {
  label: string;
  name: string;
  value: string;
  options: readonly string[];
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-xs text-ink-2">{label}</span>
      <select
        name={name}
        defaultValue={value}
        className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-ink"
      >
        <option value="">Any</option>
        {options.map((o) => (
          <option key={o} value={o}>
            {humanize(o)}
          </option>
        ))}
      </select>
    </label>
  );
}

function EventTable({ events }: { events: SecurityEvent[] }) {
  return (
    <div className="-mx-5 overflow-x-auto">
      <table className="w-full min-w-[860px] text-left text-sm">
        <thead className="text-xs text-muted">
          <tr className="border-b border-line">
            <th className="px-5 py-2 font-medium">Time</th>
            <th className="px-2 py-2 font-medium">Action</th>
            <th className="px-2 py-2 font-medium">Severity</th>
            <th className="px-2 py-2 text-right font-medium">Score</th>
            <th className="px-2 py-2 font-medium">Categories</th>
            <th className="px-2 py-2 font-medium">Rules</th>
            <th className="px-2 py-2 font-medium">Direction</th>
            <th className="px-5 py-2 text-right font-medium">Time spent</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id} className="border-b border-line align-top last:border-0">
              <td className="px-5 py-2.5">
                <details>
                  <summary className="cursor-pointer whitespace-nowrap text-xs text-ink-2">
                    {formatTime(e.timestamp)}
                  </summary>
                  <EventDetail e={e} />
                </details>
              </td>
              <td className="px-2 py-2.5">
                <ActionBadge action={e.action} />
              </td>
              <td className="px-2 py-2.5">
                <SeverityBadge severity={e.severity} />
              </td>
              <td className="tabular px-2 py-2.5 text-right">{e.score.toFixed(1)}</td>
              <td className="px-2 py-2.5 text-xs text-ink-2">
                {e.categories.map(humanize).join(", ") || "none"}
              </td>
              <td className="px-2 py-2.5">
                <div className="flex max-w-[16rem] flex-wrap gap-1">
                  {e.ruleIds.slice(0, 4).map((r) => (
                    <Tag key={r}>{r}</Tag>
                  ))}
                  {e.ruleIds.length > 4 ? (
                    <span className="text-xs text-muted">+{e.ruleIds.length - 4}</span>
                  ) : null}
                </div>
              </td>
              <td className="px-2 py-2.5 text-xs text-ink-2">{e.direction}</td>
              <td className="tabular px-5 py-2.5 text-right text-xs">{formatMs(e.durationMs)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function EventDetail({ e }: { e: SecurityEvent }) {
  return (
    <dl className="mt-2 grid w-[min(36rem,80vw)] grid-cols-[8rem_1fr] gap-x-3 gap-y-1 rounded-md bg-surface-2 p-3 text-xs">
      <dt className="text-muted">Event id</dt>
      <dd className="font-mono break-all">{e.id}</dd>
      <dt className="text-muted">Request id</dt>
      <dd className="font-mono break-all">{e.requestId}</dd>
      <dt className="text-muted">Type · mode</dt>
      <dd>
        {e.type} · {e.mode}
      </dd>
      {e.principalRef ? (
        <>
          <dt className="text-muted">Principal (hashed)</dt>
          <dd className="font-mono break-all">{e.principalRef}</dd>
        </>
      ) : null}
      {e.conversationRef ? (
        <>
          <dt className="text-muted">Conversation (hashed)</dt>
          <dd className="font-mono break-all">{e.conversationRef}</dd>
        </>
      ) : null}
      <dt className="text-muted">Detectors</dt>
      <dd>{e.detectorIds.join(", ") || "none"}</dd>
      <dt className="text-muted">Degraded</dt>
      <dd>{e.degraded ? "yes (a detector failed or timed out)" : "no"}</dd>
      <dt className="col-span-2 mt-2 text-muted">Segments</dt>
      <dd className="col-span-2">
        <ul className="flex flex-col gap-1.5">
          {e.segments.map((s) => (
            <li key={s.segmentId} className="rounded border border-line bg-surface p-2">
              <div className="flex flex-wrap items-center gap-2">
                <Tag>{s.source}</Tag>
                <span className="text-muted">→ {s.channel}</span>
                <ActionBadge action={s.action} />
                <span className="tabular">score {s.score.toFixed(1)}</span>
              </div>
              {s.ruleIds.length ? (
                <div className="mt-1 text-ink-2">Rules: {s.ruleIds.join(", ")}</div>
              ) : null}
              {s.provenance ? (
                <div className="mt-1 text-ink-2">
                  Provenance:{" "}
                  {Object.entries(s.provenance)
                    .map(([k, v]) => `${k}=${v}`)
                    .join(", ")}
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      </dd>
    </dl>
  );
}
