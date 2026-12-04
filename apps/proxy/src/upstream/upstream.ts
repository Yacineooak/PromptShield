import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { ConfigurationError, hostMatches, reservedAddress } from "@promptshield-js/core";
import {
  Agent,
  fetch as undiciFetch,
  type Dispatcher,
  type Response as UndiciResponse,
} from "undici";
import type { ProxyConfig } from "../configuration/config";

export class UpstreamError extends Error {
  constructor(
    readonly kind: "timeout" | "network" | "redirect" | "too_large" | "blocked_address",
    message: string,
  ) {
    super(message);
  }
}

/** Validates the configured upstream at startup (SSRF hardening). */
export function validateUpstream(cfg: ProxyConfig["upstream"]): URL {
  const url = new URL(cfg.baseUrl);
  const issues: string[] = [];
  if (url.username || url.password) issues.push("upstream URL must not embed credentials");
  if (url.search || url.hash) issues.push("upstream URL must not contain a query or fragment");
  if (url.protocol !== "https:" && !(cfg.allowPrivate && url.protocol === "http:"))
    issues.push(
      "upstream must use https (http allowed only with PROMPTSHIELD_ALLOW_PRIVATE_UPSTREAM)",
    );
  if (!hostMatches(url.hostname, cfg.allowedHosts))
    issues.push(`upstream host ${url.hostname} is not in PROMPTSHIELD_UPSTREAM_ALLOWED_HOSTS`);
  const reserved = reservedAddress(url.hostname);
  if (reserved && !cfg.allowPrivate) issues.push(`upstream resolves to a ${reserved} address`);
  if (/^(?:localhost|.*\.local|.*\.internal)$/i.test(url.hostname) && !cfg.allowPrivate)
    issues.push("internal upstream hostnames require PROMPTSHIELD_ALLOW_PRIVATE_UPSTREAM");
  if (issues.length) throw new ConfigurationError("Unsafe upstream configuration", issues);
  return url;
}

/**
 * undici Agent whose DNS lookup rejects reserved/private addresses unless
 * explicitly allowed - enforced per connection, which defeats DNS rebinding
 * between startup validation and request time.
 */
export function createUpstreamAgent(cfg: ProxyConfig["upstream"]): Agent {
  const lookup = (
    hostname: string,
    options: object,
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | LookupAddress[],
      family?: number,
    ) => void,
  ): void => {
    dnsLookup(hostname, { ...options, all: true }, (err, addresses) => {
      if (err) return callback(err, []);
      const list: LookupAddress[] = addresses;
      const bad = list.find((a) => reservedAddress(a.address));
      if (bad && !cfg.allowPrivate) {
        const e = new Error(
          `upstream ${hostname} resolved to a reserved address`,
        ) as NodeJS.ErrnoException;
        e.code = "EPROMPTSHIELD_BLOCKED_ADDRESS";
        return callback(e, []);
      }
      if ((options as { all?: boolean }).all) return callback(null, list);
      const first = list[0];
      return first
        ? callback(null, first.address, first.family)
        : callback(new Error("no addresses"), []);
    });
  };
  return new Agent({
    connect: { lookup, timeout: 10_000 },
    headersTimeout: cfg.timeoutMs,
    bodyTimeout: cfg.timeoutMs,
    keepAliveTimeout: 30_000,
  });
}

export interface UpstreamRequest {
  path: string;
  body: string;
  signal: AbortSignal;
  accept?: string;
}

/** Forwards to the upstream with server-side credentials only; never follows redirects. */
export async function forward(
  cfg: ProxyConfig["upstream"],
  agent: Dispatcher,
  req: UpstreamRequest,
): Promise<UndiciResponse> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    accept: req.accept ?? "application/json",
  };
  if (cfg.apiKey) headers.authorization = `Bearer ${cfg.apiKey}`;
  const timeout = AbortSignal.timeout(cfg.timeoutMs);
  let res: UndiciResponse;
  try {
    res = await undiciFetch(`${cfg.baseUrl}${req.path}`, {
      method: "POST",
      headers,
      body: req.body,
      redirect: "manual",
      dispatcher: agent,
      signal: AbortSignal.any([req.signal, timeout]),
    });
  } catch (err) {
    if (timeout.aborted) throw new UpstreamError("timeout", "upstream timed out");
    const code = (err as { cause?: { code?: string } }).cause?.code;
    if (code === "EPROMPTSHIELD_BLOCKED_ADDRESS")
      throw new UpstreamError("blocked_address", "upstream address blocked");
    throw new UpstreamError("network", "upstream request failed");
  }
  if (res.status >= 300 && res.status < 400) {
    await res.body?.cancel().catch(() => undefined);
    throw new UpstreamError("redirect", "upstream attempted a redirect (not followed)");
  }
  return res;
}

/** Reads a response body with a byte limit. */
export async function readLimited(res: UndiciResponse, maxBytes: number): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { value, done } = (await reader.read()) as ReadableStreamReadResult<Uint8Array>;
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new UpstreamError("too_large", "upstream response exceeds limit");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}
