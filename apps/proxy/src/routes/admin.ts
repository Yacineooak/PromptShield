import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import {
  CONTENT_SOURCES,
  SEVERITIES,
  THREAT_CATEGORIES,
  type EventQuery,
  type MemoryEventSink,
  type PostgresEventSink,
  type PromptShield,
  type Severity,
  type ThreatCategory,
} from "@promptshield-js/core";
import type { PgHandle } from "../storage/backends";
import { eventStats } from "../storage/backends";
import { HttpError, readJsonBody, sendJson } from "../server/http-utils";

export interface AdminContext {
  shield: PromptShield;
  memory: MemoryEventSink;
  pgSink?: PostgresEventSink;
  pg?: PgHandle;
  maxBodyBytes: number;
}

const InspectBody = z.object({
  segments: z
    .array(
      z.object({ content: z.string().max(200_000), source: z.enum(CONTENT_SOURCES).optional() }),
    )
    .min(1)
    .max(50),
  direction: z.enum(["input", "output"]).optional(),
});

function query(url: URL): EventQuery {
  const list = <T extends string>(name: string, allowed: readonly T[]): T[] | undefined => {
    const v = url.searchParams
      .getAll(name)
      .flatMap((x) => x.split(","))
      .filter((x): x is T => (allowed as readonly string[]).includes(x));
    return v.length ? v : undefined;
  };
  const severity = list<Severity>("severity", SEVERITIES);
  const categories = list<ThreatCategory>("category", THREAT_CATEGORIES);
  const actions = list("action", [
    "allow",
    "flag",
    "redact",
    "escalate",
    "require_approval",
    "block",
  ] as const);
  const search = url.searchParams.get("search")?.slice(0, 100);
  const since = url.searchParams.get("since") ?? undefined;
  return {
    limit: Math.min(500, Math.max(1, Number(url.searchParams.get("limit") ?? 100) || 100)),
    ...(severity ? { severity } : {}),
    ...(categories ? { categories } : {}),
    ...(actions ? { actions } : {}),
    ...(search ? { search } : {}),
    ...(since && !Number.isNaN(Date.parse(since)) ? { since: new Date(since).toISOString() } : {}),
  };
}

function memoryStats(memory: MemoryEventSink): Record<string, unknown> {
  const events = memory.list({ limit: 10_000 });
  const count = (f: (e: (typeof events)[number]) => string[]): Record<string, number> => {
    const m: Record<string, number> = {};
    for (const e of events) for (const k of f(e)) m[k] = (m[k] ?? 0) + 1;
    return m;
  };
  return {
    source: "memory",
    total: events.length,
    blocked: events.filter((e) => !e.allowed).length,
    flagged: events.filter((e) => e.action === "flag").length,
    avgDurationMs: events.length
      ? Math.round((events.reduce((s, e) => s + e.durationMs, 0) / events.length) * 100) / 100
      : 0,
    byCategory: count((e) => e.categories),
    bySeverity: count((e) => [e.severity]),
    byAction: count((e) => [e.action]),
  };
}

/** Loop instead of `/\/+$/`, which is quadratic on a long run of slashes followed by text. */
function withoutTrailingSlashes(path: string): string {
  let end = path.length;
  while (end > 0 && path.charAt(end - 1) === "/") end--;
  return path.slice(0, end);
}

/** Admin API for the dashboard. Requires an admin key. Never returns prompt content. */
export async function handleAdmin(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  ctx: AdminContext,
): Promise<void> {
  const path = withoutTrailingSlashes(url.pathname);
  if (req.method === "GET" && path === "/admin/events") {
    const q = query(url);
    const events = ctx.pgSink ? await ctx.pgSink.query(q) : ctx.memory.list(q);
    return sendJson(res, 200, { source: ctx.pgSink ? "postgres" : "memory", events });
  }
  if (req.method === "GET" && path === "/admin/stats") {
    const counters = {
      requests: ctx.shield.metrics.requests.get({
        direction: "input",
        mode: ctx.shield.config.mode,
      }),
      blockedInput: ctx.shield.metrics.blocked.get({ direction: "input", action: "block" }),
    };
    if (ctx.pg) {
      const hours = Number(url.searchParams.get("hours") ?? 24) || 24;
      return sendJson(res, 200, {
        source: "postgres",
        counters,
        ...(await eventStats(ctx.pg.pool, hours)),
      });
    }
    return sendJson(res, 200, { counters, ...memoryStats(ctx.memory) });
  }
  if (req.method === "POST" && path === "/admin/inspect") {
    const parsed = InspectBody.safeParse(await readJsonBody(req, ctx.maxBodyBytes));
    if (!parsed.success)
      throw new HttpError(
        400,
        "invalid_request_error",
        "Expected { segments: [{ content, source? }], direction? }",
      );
    // Playground/test inspections are quiet: they must not pollute the event stream or request metrics.
    const result =
      parsed.data.direction === "output"
        ? await ctx.shield.inspectOutput(parsed.data.segments, { quiet: true })
        : await ctx.shield.inspect({ segments: parsed.data.segments }, { quiet: true });
    return sendJson(res, 200, result);
  }
  if (req.method === "GET" && path === "/admin/config") {
    const { config } = ctx.shield;
    return sendJson(res, 200, {
      mode: config.mode,
      detectors: ctx.shield.detectors,
      policy: config.policy,
      limits: config.limits,
      streaming: config.streaming,
    });
  }
  throw new HttpError(404, "not_found", "Not found");
}
