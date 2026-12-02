# Deploying the proxy

The proxy (`apps/proxy`) is an OpenAI-compatible gateway: clients send
`POST /v1/chat/completions` to it with a PromptShield API key, it inspects the
request, forwards it to your provider with the provider key it holds, inspects
the response (including streams), and records content-free security events.

```mermaid
flowchart LR
  C[Client / SDK] -- "psk_ API key" --> N[TLS edge<br/>nginx]
  N --> P[PromptShield proxy<br/>read-only, non-root]
  P -- "provider key" --> U[(LLM provider)]
  P <--> R[(Redis<br/>rate limits, canaries,<br/>conversation state)]
  P --> D[(PostgreSQL<br/>security events)]
  B[Dashboard] -- "admin key (server-side)" --> P
```

## Quick start (Docker Compose)

```sh
cp .env.example .env              # then edit: passwords, upstream URL and key
docker compose up -d --build      # redis, postgres, proxy on 127.0.0.1:8080
docker compose exec proxy node dist/keygen.js my-app       # client key
docker compose exec proxy node dist/keygen.js dashboard    # admin key
```

`keygen` prints the key **once** and a configuration entry `id:sha256`. Put
the entries (never the keys) in `PROMPTSHIELD_API_KEYS` / `PROMPTSHIELD_ADMIN_KEYS`
(comma-separated) and restart the proxy. Clients then use:

```ts
const client = new OpenAI({
  baseURL: "https://llm-gateway.example.com/v1",
  apiKey: process.env.PROMPTSHIELD_KEY,
});
```

Migrations run automatically at start-up when `DATABASE_URL` is set
(`node dist/migrate.js` runs them on their own).

## Environment variables

| Variable                              | Default            | Notes                                                                                                                                                 |
| ------------------------------------- | ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PROMPTSHIELD_UPSTREAM_URL`           | required           | Provider base URL, e.g. `https://api.openai.com/v1`                                                                                                   |
| `PROMPTSHIELD_UPSTREAM_API_KEY`       | none               | Provider key, held server-side only                                                                                                                   |
| `PROMPTSHIELD_UPSTREAM_ALLOWED_HOSTS` | upstream host      | Egress allow-list (comma-separated)                                                                                                                   |
| `PROMPTSHIELD_ALLOW_PRIVATE_UPSTREAM` | `false`            | Allow private/loopback upstream addresses (local models). Resolved addresses are checked at connect time (DNS-rebinding safe); redirects are refused. |
| `PROMPTSHIELD_UPSTREAM_TIMEOUT_MS`    | 120 000            |                                                                                                                                                       |
| `PROMPTSHIELD_API_KEYS`               | none               | `id:sha256` entries. Without keys the proxy refuses to start unless…                                                                                  |
| `PROMPTSHIELD_ALLOW_UNAUTHENTICATED`  | `false`            | …this is `true`. **Local development only.**                                                                                                          |
| `PROMPTSHIELD_ADMIN_KEYS`             | none               | Admin API (`/admin/*`) keys; separate from client keys                                                                                                |
| `PROMPTSHIELD_MODE`                   | `balanced`         | `fast`, `balanced`, `maximum`                                                                                                                         |
| `PROMPTSHIELD_CONFIG_FILE`            | none               | JSON [configuration](configuration.md) (policy, detectors, privacy…)                                                                                  |
| `PROMPTSHIELD_TOOLS_FILE`             | none               | JSON `{ "tools": [ToolPolicy…] }` to validate proposed tool calls                                                                                     |
| `PROMPTSHIELD_RATE_LIMIT_PER_MINUTE`  | 120                | Per API key; `0` disables                                                                                                                             |
| `PROMPTSHIELD_MAX_BODY_BYTES`         | 2 000 000          | Request body limit                                                                                                                                    |
| `PROMPTSHIELD_MAX_RESPONSE_BYTES`     | 20 000 000         | Upstream response limit                                                                                                                               |
| `PROMPTSHIELD_CANARY`                 | `none`             | `system-suffix` or `system-message` to inject a canary                                                                                                |
| `PROMPTSHIELD_OUTPUT_BLOCK_MODE`      | `content_filter`   | Blocked completions: OpenAI-style `content_filter` finish, or `error`                                                                                 |
| `PROMPTSHIELD_METRICS_TOKEN`          | none               | Bearer token required for `/metrics` (≥ 16 chars)                                                                                                     |
| `PROMPTSHIELD_FINGERPRINT_SALT`       | random per process | Stable pseudonymous references (≥ 16 chars, secret)                                                                                                   |
| `PROMPTSHIELD_CORS_ORIGINS`           | none               | Browser origins allowed to call the proxy                                                                                                             |
| `PROMPTSHIELD_LOG_LEVEL`              | `info`             |                                                                                                                                                       |
| `PROMPTSHIELD_SHUTDOWN_GRACE_MS`      | 10 000             | Drain time on SIGTERM                                                                                                                                 |
| `REDIS_URL`                           | none               | Without it, state is per process (memory)                                                                                                             |
| `DATABASE_URL`                        | none               | Without it, events stay in a bounded memory buffer                                                                                                    |

## Endpoints

| Endpoint                                             | Auth                   | Purpose                                                                                                                       |
| ---------------------------------------------------- | ---------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `POST /v1/chat/completions`                          | client key             | Inspected, forwarded, inspected again (streaming supported)                                                                   |
| `GET /healthz`                                       | none                   | Liveness: the process answers                                                                                                 |
| `GET /readyz`                                        | none                   | Readiness: 503 while draining or when PostgreSQL is unreachable; Redis outages degrade to memory and are reported in `checks` |
| `GET /metrics`                                       | metrics token (if set) | Prometheus text format                                                                                                        |
| `GET /admin/events`, `/admin/stats`, `/admin/config` | admin key              | Content-free events, aggregates, effective config                                                                             |
| `POST /admin/inspect`                                | admin key              | Quiet test inspection (no event, no metrics)                                                                                  |

## Hardening checklist

**Network**

- [ ] Terminate TLS in front of the proxy (`docker compose --profile edge up`
      uses `infrastructure/docker/nginx.conf`; mount real certificates).
- [ ] Publish only the TLS edge. Compose binds the proxy, Redis and PostgreSQL
      to `127.0.0.1`.
- [ ] Restrict egress to the provider (`PROMPTSHIELD_UPSTREAM_ALLOWED_HOSTS`, network policy).

**Authentication**

- [ ] Client keys per application; admin keys only for the dashboard and operators.
- [ ] `PROMPTSHIELD_ALLOW_UNAUTHENTICATED` unset.
- [ ] `PROMPTSHIELD_METRICS_TOKEN` set, or `/metrics` not exposed publicly.
- [ ] Rotate keys by adding the new entry, migrating clients, then removing the old one.

**Redis**

- [ ] `requirepass` (Compose sets it from `REDIS_PASSWORD`), TLS (`rediss://`)
      for remote Redis, `protected-mode yes`, no public exposure.
- [ ] A memory limit with `allkeys-lru` (Compose: 256 MB); every key PromptShield writes has a TTL.

**PostgreSQL**

- [ ] A dedicated database and credentials; grant the application the
      `promptshield_app` role (`SELECT, INSERT` on `security_events`).
- [ ] `sslmode=require` for remote databases.
- [ ] Schedule `SELECT promptshield_purge_events(30);` (see [data handling](../security/data-handling.md)).

**Containers** (already set in `docker-compose.yml`)

- [ ] Non-root user, read-only root filesystem, `tmpfs` for `/tmp`,
      `cap_drop: [ALL]`, `no-new-privileges`, health checks.
- [ ] Pin image digests in production and scan images in your registry.

**Policy**

- [ ] Decide `policy.failureMode` and per-layer `failureModes` explicitly.
- [ ] Review `policy.channels` for retrieval/tool content (quarantine vs block).
- [ ] Enable canaries (`PROMPTSHIELD_CANARY=system-suffix`) if responses must never reveal the system prompt.
- [ ] Watch `promptshield_detector_failures_total` and degraded results.

## Scaling

The proxy is stateless apart from Redis and PostgreSQL: run several replicas
behind the TLS edge with the same `REDIS_URL`, `DATABASE_URL` and
`PROMPTSHIELD_FINGERPRINT_SALT`. Rate limits, canaries and conversation state
are then consistent across replicas. Without Redis, each replica enforces its
own limits.

## Dashboard

```sh
# .env
PROMPTSHIELD_DASHBOARD_ADMIN_KEY=psk_dashboard_…     # an admin key from keygen
PROMPTSHIELD_DASHBOARD_PASSWORD=<12+ random characters>
docker compose --profile dashboard up -d             # http://127.0.0.1:3000
```

The dashboard holds the admin key server-side and protects every page and
action with HTTP Basic authentication; it refuses to serve (503) in production
without `PROMPTSHIELD_DASHBOARD_PASSWORD`. Put it behind TLS and, ideally, your
SSO proxy. It only receives explicitly listed variables (no `env_file`).
