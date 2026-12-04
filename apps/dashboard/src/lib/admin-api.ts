import "server-only";
import type { InspectionResult, Policy, SecurityEvent } from "@promptshield-js/core";

/**
 * Server-side client for the proxy admin API. The admin key never leaves the
 * server; pages receive only the parsed, content-free responses.
 */
export type ApiFailure = {
  ok: false;
  reason: "not_configured" | "unreachable" | "unauthorized" | "error";
  message: string;
};
export type ApiResult<T> = { ok: true; data: T } | ApiFailure;

export interface StatsResponse {
  source: "memory" | "postgres";
  counters: { requests: number; blockedInput: number };
  windowHours?: number;
  total: number;
  blocked: number;
  flagged: number;
  avgDurationMs: number;
  byCategory: Record<string, number>;
  bySeverity: Record<string, number>;
  byAction: Record<string, number>;
  hourly?: Array<{ hour: string; total: number; blocked: number }>;
}

export interface EventsResponse {
  source: "memory" | "postgres";
  events: SecurityEvent[];
}

export interface ConfigResponse {
  mode: string;
  detectors: string[];
  policy: Policy;
  limits: Record<string, unknown>;
  streaming: Record<string, unknown>;
}

export interface EventFilters {
  severity?: string[];
  category?: string[];
  action?: string[];
  search?: string;
  since?: string;
  limit?: number;
}

export function proxyConfigured(): boolean {
  return Boolean(process.env.PROMPTSHIELD_PROXY_URL && process.env.PROMPTSHIELD_ADMIN_KEY);
}

export function proxyLabel(): string | null {
  const raw = process.env.PROMPTSHIELD_PROXY_URL;
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.host;
  } catch {
    return null;
  }
}

async function call<T>(path: string, init: RequestInit = {}): Promise<ApiResult<T>> {
  const base = process.env.PROMPTSHIELD_PROXY_URL;
  const key = process.env.PROMPTSHIELD_ADMIN_KEY;
  if (!base || !key) {
    return {
      ok: false,
      reason: "not_configured",
      message:
        "Set PROMPTSHIELD_PROXY_URL and PROMPTSHIELD_ADMIN_KEY to connect the dashboard to a proxy.",
    };
  }
  let res: Response;
  try {
    res = await fetch(new URL(path, base), {
      ...init,
      headers: {
        ...(init.headers ?? {}),
        authorization: `Bearer ${key}`,
        accept: "application/json",
      },
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(8_000),
    });
  } catch (err) {
    return {
      ok: false,
      reason: "unreachable",
      message: `Proxy unreachable (${err instanceof Error ? err.name : "error"}).`,
    };
  }
  if (res.status === 401 || res.status === 403)
    return { ok: false, reason: "unauthorized", message: "The proxy rejected the admin key." };
  if (!res.ok) return { ok: false, reason: "error", message: `Proxy returned HTTP ${res.status}.` };
  try {
    return { ok: true, data: (await res.json()) as T };
  } catch {
    return { ok: false, reason: "error", message: "The proxy returned an invalid response." };
  }
}

export function getStats(hours = 24): Promise<ApiResult<StatsResponse>> {
  return call(`/admin/stats?hours=${Math.max(1, Math.min(2160, Math.floor(hours)))}`);
}

export function getEvents(f: EventFilters = {}): Promise<ApiResult<EventsResponse>> {
  const q = new URLSearchParams();
  q.set("limit", String(Math.max(1, Math.min(500, f.limit ?? 100))));
  if (f.severity?.length) q.set("severity", f.severity.join(","));
  if (f.category?.length) q.set("category", f.category.join(","));
  if (f.action?.length) q.set("action", f.action.join(","));
  if (f.search) q.set("search", f.search.slice(0, 100));
  if (f.since) q.set("since", f.since);
  return call(`/admin/events?${q.toString()}`);
}

export function getConfig(): Promise<ApiResult<ConfigResponse>> {
  return call("/admin/config");
}

export function inspectViaProxy(
  segments: Array<{ content: string; source?: string }>,
  direction: "input" | "output",
): Promise<ApiResult<InspectionResult>> {
  return call("/admin/inspect", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ segments, direction }),
  });
}
