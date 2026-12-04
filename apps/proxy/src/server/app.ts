import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import {
  CompositeEventSink,
  createJsonLogger,
  FallbackStore,
  FixedWindowRateLimiter,
  LoggerEventSink,
  MemoryEventSink,
  MemoryStore,
  MetricsRegistry,
  newId,
  PostgresEventSink,
  PromptShield,
  RedisStore,
  safeEqual,
  UsageAnomalyTracker,
  type KeyValueStore,
  type Logger,
} from "@promptshield-js/core";
import type { Agent } from "undici";
import { authenticate } from "../authentication/api-keys";
import type { ProxyConfig } from "../configuration/config";
import { handleAdmin } from "../routes/admin";
import { handleChatCompletions } from "../routes/chat-completions";
import type { PgHandle, RedisHandle } from "../storage/backends";
import { createUpstreamAgent, validateUpstream } from "../upstream/upstream";
import { errorBody, HttpError, sendJson } from "./http-utils";

export interface ProxyDeps {
  redis?: RedisHandle;
  pg?: PgHandle;
  logger?: Logger;
  /** Override the upstream dispatcher (tests). */
  agent?: Agent;
}

export interface ProxyApp {
  server: Server;
  shield: PromptShield;
  memoryEvents: MemoryEventSink;
  listen(): Promise<{ port: number; host: string }>;
  close(): Promise<void>;
}

/** Builds the proxy (no I/O until listen()). */
export function createProxyApp(config: ProxyConfig, deps: ProxyDeps = {}): ProxyApp {
  validateUpstream(config.upstream);
  const logger =
    deps.logger ??
    createJsonLogger({ level: config.logLevel, bindings: { service: "promptshield-proxy" } });
  const registry = new MetricsRegistry();
  const memoryEvents = new MemoryEventSink(5_000);
  const pgSink = deps.pg
    ? new PostgresEventSink(deps.pg.pool, {
        logger,
        onDrop: (n) => shield.metrics.eventsDropped.inc({ sink: "postgres" }, n),
      })
    : undefined;
  const sinks = [memoryEvents, new LoggerEventSink(logger), ...(pgSink ? [pgSink] : [])];
  const memoryStore = new MemoryStore();
  const store: KeyValueStore = deps.redis
    ? new FallbackStore(new RedisStore(deps.redis.client), memoryStore, {
        logger,
        onDegrade: () => upstreamErrors.inc({ kind: "redis_degraded" }),
      })
    : memoryStore;

  const shield = new PromptShield(config.shield, {
    store,
    eventSink: new CompositeEventSink(sinks),
    logger,
    metrics: registry,
    ...(config.tools ? { tools: { tools: config.tools } } : {}),
  });
  const upstreamErrors = shield.metrics.upstreamErrors;
  const httpRequests = registry.counter(
    "promptshield_proxy_http_requests_total",
    "HTTP requests by route and status",
    ["route", "status"],
  );
  const httpLatency = registry.histogram(
    "promptshield_proxy_http_latency_ms",
    "HTTP latency by route (ms)",
    ["route"],
  );
  const rateLimited = registry.counter(
    "promptshield_proxy_rate_limited_total",
    "Requests rejected by rate limiting",
  );
  const anomalies = registry.counter(
    "promptshield_proxy_usage_anomalies_total",
    "Principals flagged for anomalous usage",
  );
  const limiter =
    config.limits.ratePerMinute > 0
      ? new FixedWindowRateLimiter(store, { limit: config.limits.ratePerMinute, windowMs: 60_000 })
      : undefined;
  const usage = new UsageAnomalyTracker(store, {
    windowMs: 10 * 60_000,
    minRequests: 20,
    maxBlockRate: 0.5,
    maxRequests: Math.max(1_000, config.limits.ratePerMinute * 10),
  });
  const agent = deps.agent ?? createUpstreamAgent(config.upstream);

  let draining = false;
  let inflight = 0;

  const route = async (req: IncomingMessage, res: ServerResponse, url: URL): Promise<string> => {
    const path = url.pathname;
    if (req.method === "GET" && path === "/healthz") {
      sendJson(res, 200, { status: "ok" });
      return "healthz";
    }
    if (req.method === "GET" && path === "/readyz") {
      const checks: Record<string, string> = {};
      if (deps.redis)
        checks.redis = await deps.redis.client.ping().then(
          () => "ok",
          () => "unavailable (degraded to memory)",
        );
      if (deps.pg)
        checks.postgres = await deps.pg.pool.query("SELECT 1").then(
          () => "ok",
          () => "unavailable",
        );
      const ready = !draining && checks.postgres !== "unavailable";
      sendJson(res, ready ? 200 : 503, { status: ready ? "ready" : "not_ready", draining, checks });
      return "readyz";
    }
    if (req.method === "GET" && path === "/metrics") {
      if (
        config.metricsToken &&
        !safeEqual(req.headers.authorization ?? "", `Bearer ${config.metricsToken}`)
      )
        throw new HttpError(401, "unauthorized", "Unauthorized");
      const body = registry.render();
      res.writeHead(200, { "content-type": "text/plain; version=0.0.4; charset=utf-8" });
      res.end(body);
      return "metrics";
    }
    if (path.startsWith("/admin/")) {
      if (!authenticate(req.headers.authorization, config.auth.adminKeys))
        throw new HttpError(401, "unauthorized", "Admin authentication required");
      await handleAdmin(req, res, url, {
        shield,
        memory: memoryEvents,
        ...(pgSink ? { pgSink } : {}),
        ...(deps.pg ? { pg: deps.pg } : {}),
        maxBodyBytes: config.limits.maxBodyBytes,
      });
      return "admin";
    }
    if (
      req.method === "POST" &&
      (path === "/v1/chat/completions" || path === "/chat/completions")
    ) {
      if (draining)
        throw new HttpError(503, "service_unavailable", "Server is shutting down", {
          "retry-after": "5",
        });
      const auth = authenticate(req.headers.authorization, config.auth.keys);
      if (!auth && !config.auth.allowUnauthenticated)
        throw new HttpError(401, "invalid_api_key", "Invalid or missing API key");
      const keyId = auth?.keyId ?? "anonymous";
      if (limiter) {
        const rl = await limiter.consume(keyId);
        res.setHeader("x-ratelimit-limit", String(rl.limit));
        res.setHeader("x-ratelimit-remaining", String(rl.remaining));
        if (!rl.allowed) {
          rateLimited.inc();
          throw new HttpError(429, "rate_limit_exceeded", "Rate limit exceeded", {
            "retry-after": String(Math.ceil(rl.resetMs / 1000)),
          });
        }
      }
      await handleChatCompletions(req, res, {
        config,
        shield,
        agent,
        keyId,
        onUpstreamError: (kind) => upstreamErrors.inc({ kind }),
        onOutcome: (o) => {
          void usage.record(keyId, o.blocked).then(
            (u) => {
              if (u.anomalous) {
                anomalies.inc();
                logger.warn("anomalous usage", {
                  keyId,
                  requestId: o.requestId,
                  reason: u.reason,
                  requests: u.requests,
                  blockRate: u.blockRate,
                });
              }
            },
            () => undefined,
          );
        },
      });
      return "chat";
    }
    throw new HttpError(404, "not_found", "Not found");
  };

  const server = createServer(
    {
      requestTimeout: config.upstream.timeoutMs + 30_000,
      headersTimeout: 20_000,
      keepAliveTimeout: 5_000,
      maxHeaderSize: 16_384,
      requireHostHeader: true,
      insecureHTTPParser: false,
    },
    (req, res) => {
      const started = performance.now();
      const id = newId("http");
      inflight++;
      // Bounded label set for metrics/logs (never the raw path).
      const p = (req.url ?? "/").split("?")[0] ?? "/";
      let routeName =
        p === "/healthz"
          ? "healthz"
          : p === "/readyz"
            ? "readyz"
            : p === "/metrics"
              ? "metrics"
              : p.startsWith("/admin/")
                ? "admin"
                : p.endsWith("/chat/completions")
                  ? "chat"
                  : "other";
      res.on("finish", () => {
        httpRequests.inc({ route: routeName, status: String(res.statusCode) });
        httpLatency.observe({ route: routeName }, performance.now() - started);
        logger.info("request", {
          id,
          method: req.method,
          route: routeName,
          status: res.statusCode,
          durationMs: Math.round(performance.now() - started),
          promptshieldRequestId: res.getHeader("x-promptshield-request-id"),
        });
      });
      res.on("close", () => inflight--);
      const origin = req.headers.origin;
      if (origin && config.corsOrigins.includes(origin)) {
        res.setHeader("access-control-allow-origin", origin);
        res.setHeader("vary", "origin");
        res.setHeader("access-control-allow-headers", "authorization, content-type");
        if (req.method === "OPTIONS") {
          res.writeHead(204).end();
          return;
        }
      }
      let url: URL;
      try {
        url = new URL(req.url ?? "/", "http://proxy.invalid");
      } catch {
        sendJson(res, 400, errorBody("invalid_request_error", "Malformed URL"));
        return;
      }
      route(req, res, url)
        .then((name) => {
          routeName = name;
        })
        .catch((err: unknown) => {
          if (err instanceof HttpError) {
            return sendJson(res, err.status, errorBody(err.type, err.message), err.headers);
          }
          logger.error("unhandled error", {
            id,
            error: err instanceof Error ? err.message : String(err),
          });
          if (!res.headersSent) sendJson(res, 500, errorBody("internal_error", "Internal error"));
          else res.destroy();
        });
    },
  );
  server.on("clientError", (_err, socket) => {
    if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
  });

  return {
    server,
    shield,
    memoryEvents,
    listen: () =>
      new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(config.port, config.host, () => {
          const a = server.address() as AddressInfo;
          logger.info("listening", {
            host: a.address,
            port: a.port,
            upstreamHost: new URL(config.upstream.baseUrl).hostname,
            mode: shield.config.mode,
          });
          resolve({ port: a.port, host: a.address });
        });
      }),
    close: async () => {
      draining = true;
      const deadline = Date.now() + config.shutdownGraceMs;
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeIdleConnections();
        const tick = setInterval(() => {
          if (inflight <= 0 || Date.now() > deadline) {
            clearInterval(tick);
            server.closeAllConnections();
            resolve();
          }
        }, 50);
      });
      await shield.close();
      await agent.close().catch(() => undefined);
      await memoryStore.close();
    },
  };
}
