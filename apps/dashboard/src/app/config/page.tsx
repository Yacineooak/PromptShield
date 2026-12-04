import type { Metadata } from "next";
import { SEVERITIES } from "@promptshield-js/core";
import { ActionBadge, Card, ConnectionNotice, PageHeader, Tag } from "@/components/ui";
import { getConfig } from "@/lib/admin-api";
import { humanize } from "@/lib/format";

export const metadata: Metadata = { title: "Detector config" };
export const dynamic = "force-dynamic";

export default async function ConfigPage() {
  const res = await getConfig();
  return (
    <>
      <PageHeader
        title="Detector configuration"
        description="The effective configuration of the connected proxy, after defaults and validation. It is read-only here: change it through the proxy's environment or policy file and restart, so every change is reviewed and versioned."
      />
      {!res.ok ? (
        <ConnectionNotice reason={res.reason} message={res.message} />
      ) : (
        <div className="flex flex-col gap-6">
          <div className="grid gap-6 lg:grid-cols-3">
            <Card title="Pipeline mode">
              <div className="text-2xl font-semibold text-ink">{humanize(res.data.mode)}</div>
              <p className="mt-1 text-xs text-muted">
                fast: heuristics + output scanning · balanced: + semantic · maximum: + classifier
                escalation (if configured)
              </p>
            </Card>
            <Card title="Active detectors" className="lg:col-span-2">
              <div className="flex flex-wrap gap-1.5">
                {res.data.detectors.map((d) => (
                  <Tag key={d}>{d}</Tag>
                ))}
              </div>
            </Card>
          </div>

          <Card
            title="Score thresholds and actions"
            subtitle="Risk score (0–100) at which each severity starts, and the default action per severity"
          >
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-muted">
                <tr className="border-b border-line">
                  <th className="py-2 font-medium">Severity</th>
                  <th className="py-2 font-medium">Starts at score</th>
                  <th className="py-2 font-medium">Input</th>
                  <th className="py-2 font-medium">Retrieval</th>
                  <th className="py-2 font-medium">Tool output</th>
                  <th className="py-2 font-medium">Output</th>
                </tr>
              </thead>
              <tbody>
                {SEVERITIES.map((s) => {
                  const { policy } = res.data;
                  const base = policy.actions[s];
                  const threshold = s === "none" ? 0 : policy.thresholds[s];
                  return (
                    <tr key={s} className="border-b border-line last:border-0">
                      <td className="py-2">{humanize(s)}</td>
                      <td className="tabular py-2">
                        {s === "none" ? "below " + policy.thresholds.low : `≥ ${threshold}`}
                      </td>
                      {(["input", "retrieval", "tool_output", "output"] as const).map((ch) => (
                        <td key={ch} className="py-2">
                          <ActionBadge action={policy.channels[ch]?.[s] ?? base} />
                        </td>
                      ))}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </Card>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Category policies" subtitle="Per-category overrides and floors">
              {Object.keys(res.data.policy.categories).length === 0 ? (
                <p className="text-sm text-muted">None.</p>
              ) : (
                <ul className="flex flex-col gap-2 text-sm">
                  {Object.entries(res.data.policy.categories).map(([cat, p]) => (
                    <li key={cat} className="flex flex-wrap items-center gap-2">
                      <span className="text-ink">{humanize(cat)}</span>
                      {p?.action ? (
                        <>
                          <span className="text-muted">action</span>{" "}
                          <ActionBadge action={p.action} />
                        </>
                      ) : null}
                      {p?.minAction ? (
                        <>
                          <span className="text-muted">at least</span>{" "}
                          <ActionBadge action={p.minAction} />
                        </>
                      ) : null}
                      {p?.minScore !== undefined ? (
                        <span className="text-xs text-muted">from score {p.minScore}</span>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card title="Policy behaviour">
              <dl className="grid grid-cols-[minmax(0,14rem)_1fr] gap-x-3 gap-y-2 text-sm">
                <dt className="text-ink-2">On detector failure</dt>
                <dd>
                  {res.data.policy.failureMode === "fail-closed"
                    ? "Fail closed (block)"
                    : "Fail open (allow, marked degraded)"}
                </dd>
                <dt className="text-ink-2">Default action</dt>
                <dd>
                  <ActionBadge action={res.data.policy.defaultAction} />
                </dd>
                <dt className="text-ink-2">Unresolved escalation</dt>
                <dd>
                  <ActionBadge action={res.data.policy.escalationFallback} />
                </dd>
                <dt className="text-ink-2">Approval for sensitive tools</dt>
                <dd>
                  {res.data.policy.requireApprovalForSensitiveTools ? "Required" : "Not required"}
                </dd>
                <dt className="text-ink-2">Details in client errors</dt>
                <dd>{res.data.policy.exposeDetailsToClient ? "Exposed" : "Hidden"}</dd>
              </dl>
            </Card>
          </div>

          <Card
            title={`Policy rules (${res.data.policy.rules.length})`}
            subtitle="Evaluated by priority; floors can only make a decision stricter, overrides set it outright"
          >
            {res.data.policy.rules.length === 0 ? (
              <p className="text-sm text-muted">No custom rules.</p>
            ) : (
              <ul className="flex flex-col gap-2 text-sm">
                {res.data.policy.rules.map((r) => (
                  <li key={r.id} className="flex flex-wrap items-center gap-2">
                    <Tag>{r.id}</Tag>
                    <ActionBadge action={r.action} />
                    <span className="text-xs text-muted">
                      priority {r.priority}
                      {r.override ? " · override" : " · floor"}
                    </span>
                    {r.description ? <span className="text-ink-2">{r.description}</span> : null}
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Limits">
              <KeyValues data={res.data.limits} />
            </Card>
            <Card title="Streaming">
              <KeyValues data={res.data.streaming} />
            </Card>
          </div>
        </div>
      )}
    </>
  );
}

function KeyValues({ data }: { data: Record<string, unknown> }) {
  return (
    <dl className="grid grid-cols-[minmax(0,14rem)_1fr] gap-x-3 gap-y-1.5 text-sm">
      {Object.entries(data).map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-ink-2">{k}</dt>
          <dd className="tabular break-all">{typeof v === "string" ? v : JSON.stringify(v)}</dd>
        </div>
      ))}
    </dl>
  );
}
