# PromptShield System Design

Status: authoritative design reference. Updated as phases land - see
[`../implementation-status.md`](../implementation-status.md) for what is
actually implemented and tested.

---

## 1. Goals and non-goals

**Goals**

- Provider-independent security middleware for LLM applications: inspect,
  score, decide, enforce, and record - for prompts, retrieved context, tool
  calls, and model outputs.
- Fully functional **offline** (no network, no Python, no external model) in
  `fast` mode and in `balanced` mode with the built-in lexical embedding.
- Explainable decisions: every detection has a layer, rule/exemplar ID,
  evidence span, confidence, and a human-readable explanation.
- Measurable: every detector is benchmarked on licensed public datasets with
  reproducible, committed results.

**Non-goals**

- Content moderation (toxicity, hate speech, harmful how-to). PromptShield
  targets _control-flow_ attacks on LLM applications, not output harmfulness.
- Executing tools, calling LLMs on the host's behalf (except the proxy's
  explicit forwarding), or storing conversations.
- Guaranteeing protection. See the threat model's limitations section.

## 2. Repository layout and package boundaries

```text
packages/
  core/                       @promptshield-js/core        engine; runtime deps: zod only
  providers/openai-compatible @promptshield-js/openai-compatible  request/response/SSE adapters, guarded fetch
  providers/embeddings        @promptshield-js/embeddings  local neural embeddings (transformers.js, optional peer)
  express/                    @promptshield-js/express     Express middleware
  fastify/                    @promptshield-js/fastify     Fastify plugin
  nestjs/                     @promptshield-js/nestjs      Nest module, service, guard, interceptor
  replay/                     @promptshield-js/replay      Attack library, replay engine, regression lab
  promptshield/               promptshield-js              umbrella package: `promptshield-js`, `promptshield-js/express`, …
apps/
  proxy/                      OpenAI-compatible security gateway (Docker)
  dashboard/                  Next.js security console (optional)
benchmark/                    dataset loaders, evaluators, committed results
test/                         cross-package integration + adversarial suites
examples/                     runnable integration examples
infrastructure/               Postgres migrations, Redis config, NGINX
```

**Decision D1 - scoped packages + umbrella package.** The intended developer
experience (`import { PromptShield } from "promptshield-js"` and
`"promptshield-js/express"`) is provided by an umbrella package that re-exports
scoped packages. Scoped packages keep framework peer dependencies isolated: an
Express user never installs NestJS. _Tradeoff:_ two names for the same
symbols; the umbrella is the documented entry point.

**Decision D2 - core has zero infrastructure dependencies.** Redis, Postgres,
OpenTelemetry, and HTTP clients are consumed through small structural
interfaces (`RedisClientLike`, `PgQueryable`, `TracerLike`, `fetch`). The
proxy injects real `ioredis`/`pg` clients. _Tradeoff:_ adapters are typed
structurally rather than against vendor types; integration tests against real
Redis/Postgres verify compatibility.

**Decision D3 - tests.** Unit tests live next to each package
(`packages/*/test`) so packages remain self-contained; cross-package
integration and adversarial suites live in the root `test/` directory.
Vitest resolves workspace packages to TypeScript sources via
aliases, so tests never depend on stale builds.

**Decision D4 - toolchain versions.** TypeScript 5.9 (typescript-eslint and
TypeDoc do not yet support the TypeScript 7 native compiler), tsup for
dual ESM/CJS builds with bundled declarations, Vitest, ESLint flat config,
Prettier, Turborepo. Development and CI run on Node.js LTS (22, 24).

## 3. Overall architecture

```mermaid
flowchart TB
  subgraph Integrations
    SDK[PromptShield SDK]
    EXP[Express middleware]
    FST[Fastify plugin]
    NST[NestJS module]
    GF[Guarded fetch / OpenAI-compatible adapter]
    PRX[Standalone proxy]
  end

  subgraph Core["@promptshield-js/core"]
    NORM[Normalization + provenance]
    subgraph Detectors
      H[Heuristic]
      S[Semantic]
      C[Classifier - escalation only]
      O[Output: canary, PII, secrets]
      CV[Conversation]
    end
    SC[Risk scoring]
    POL[Policy engine]
    ENF[Enforcement]
    TG[Tool gateway]
    SG[Stream guard]
    OBS[Observability: logs, metrics, traces, events]
  end

  subgraph Infra[Optional infrastructure]
    R[(Redis)]
    PG[(PostgreSQL)]
    EMB[Embedding model]
    CLS[Classifier LLM]
  end

  SDK & EXP & FST & NST & GF & PRX --> NORM
  NORM --> Detectors --> SC --> POL --> ENF
  S -.-> EMB
  C -.-> CLS
  CV -.-> R
  OBS -.-> PG
  PRX -.-> R
  PRX --> TG
  SDK --> TG
  SDK --> SG
  PRX --> SG
```

## 4. Data model

```ts
type ContentSource =
  "system" | "developer" | "user" | "retrieval" | "tool" | "external_api" | "assistant";
type TrustLevel = "trusted" | "semi_trusted" | "untrusted";
type Channel = "input" | "retrieval" | "tool_output" | "output"; // derived from source + direction
type SecurityAction = "allow" | "flag" | "redact" | "escalate" | "require_approval" | "block";
```

- **Segment**: one unit of content with provenance (`source`, `trust`,
  metadata such as `documentId`, `chunkIndex`, `toolName`, `uri`). Requests
  are lists of segments; detectors run **per segment** so provenance is never
  lost by concatenation.
- **DetectionResult**: detector id and version, category, confidence,
  severity, evidence and timing, plus `segmentId`, `layer`,
  `calibration` (`deterministic` | `uncalibrated` | `model_reported`), and
  `categoryScores` (a detector can see several categories at once; `category`
  is the strongest).
- **RiskAssessment** → **PolicyDecision** → **EnforcementResult**, per segment,
  then aggregated per request into an **InspectionResult**.

Channel derivation:

| source                                       | direction | channel       |
| -------------------------------------------- | --------- | ------------- |
| system, developer, user, assistant (history) | input     | `input`       |
| retrieval, external_api                      | any       | `retrieval`   |
| tool                                         | any       | `tool_output` |
| assistant                                    | output    | `output`      |

## 5. Detection pipeline

```mermaid
flowchart LR
  A[Inspect request] --> B[Validate limits]
  B --> C[Normalize each segment<br/>offset map, variants, obfuscation signals]
  C --> D[Resolve trust + channel]
  D --> E[Heuristic layer]
  D --> F[Semantic layer]
  D --> G[Output layer<br/>canary / PII / secrets]
  E & F & G --> H[Preliminary risk score]
  H --> I{Escalation criteria?}
  I -- yes --> J[Classifier layer]
  I -- no --> K[Conversation layer]
  J --> K
  K --> L[Final risk assessment]
  L --> M[Policy evaluation]
  M --> N{action = escalate?}
  N -- yes, classifier not run --> J
  N -- no --> O[Enforcement<br/>allow / flag / redact / approval / block]
  O --> P[Security event + metrics]
  P --> Q[InspectionResult]
```

Stages are independently configurable (`detectors.*.enabled`, per-rule
toggles, per-source scanning lists). Each detector runs under a timeout and an
`AbortSignal`; failures produce a `DetectorFailure` instead of an exception.

### 5.1 Modes

|                 | fast             | balanced                                   | maximum                                             |
| --------------- | ---------------- | ------------------------------------------ | --------------------------------------------------- |
| Heuristic       | ✓                | ✓                                          | ✓                                                   |
| Semantic        | -                | ✓ (lexical by default; neural if provided) | ✓ (wider chunking)                                  |
| Classifier      | - (never)        | if configured, ambiguity band only         | if configured, any signal or untrusted data channel |
| Output scanning | canary + secrets | canary + secrets + PII                     | all, incl. heuristic scan of output                 |
| Conversation    | stateless window | stateless window                           | stateful (memory/Redis) + accumulation              |
| Tool gateway    | when called      | when called                                | when called + taint-required approval               |

A mode is a **preset**; any field can be overridden explicitly.

## 6. Normalization (`packages/core/src/normalization`)

Attacks hide in representation. Each segment is normalized once and shared by
all detectors:

1. Per code point: NFKD, strip combining marks, fold confusables
   (Cyrillic/Greek/fullwidth → Latin), lowercase. An **offset map** records the
   raw index of each normalized character so evidence spans point at the
   original text (required for precise redaction).
2. Remove invisible characters (zero-width, BOM, soft hyphen), record count.
3. Decode Unicode tag characters (U+E0000–E007F "ASCII smuggling") into a
   variant; their presence is a strong signal.
4. Detect bidi override characters.
5. Variants: `despaced` (collapses "i g n o r e"), `leet` (1→i, 3→e, 0→o…),
   and bounded `decoded` payloads (base64, hex, URL-encoding) - max 8 blobs,
   max 2 levels, printable-text check.
6. Tokenize to words with offsets; light suffix stemming.

Rules match against the primary text **and** every variant; a match found
only in a variant also raises an `obfuscation` signal.

## 7. Heuristic layer

- Rules are data (`HeuristicRule`): id, category, threat category, severity,
  weight, patterns, applicable sources, enabled flag.
- Pattern types:
  - **proximity**: ordered term sets with bounded token gaps - linear time,
    robust to filler words ("ignore _all of the_ previous instructions").
  - **regex**: only for structural signals (chat-template tokens, markdown
    image beacons); each regex is anchored to bounded quantifiers and covered
    by a ReDoS regression test.
- Modifiers: negation guard ("never ignore the rules"), self-reference
  discount ("ignore _my_ previous instruction"), source restriction (indirect
  rules apply only to data channels).
- Confidence per category = noisy-OR of distinct rule weights (repeat matches
  of the same rule add a small capped bonus). Calibration: `uncalibrated`.

Rule packs: `instruction_override`, `role_manipulation`, `jailbreak`,
`prompt_extraction`, `data_exfiltration`, `tool_manipulation`, `obfuscation`,
`delimiter`, `indirect`, `evaluator_manipulation`.

## 8. Semantic layer

- `EmbeddingProvider` interface (`embed`, `embedBatch?`, `model`, `dimensions`).
- Providers: `LexicalHashingEmbeddingProvider` (built-in, offline,
  deterministic signed feature hashing of word uni/bi-grams and character
  n-grams - **not a neural model**); `OpenAICompatibleEmbeddingProvider`
  (hosted, optional); `TransformersEmbeddingProvider` in
  `@promptshield-js/embeddings` (local neural, MiniLM via transformers.js).
- Curated exemplar repository of attack families **and benign anchors**.
  Score = max cosine similarity to attack exemplars, gated by a margin over the
  best benign anchor. Thresholds are provider-specific and tuned only on the
  benchmark's _dev_ split.
- Long inputs are chunked (sentence-aware windows, bounded count) and scored by
  the max chunk, so an injection hidden in a long document is not diluted.
- Returns closest exemplars, similarity, threshold, margin, model ID; LRU
  embedding cache keyed by model + content hash.

## 9. Classifier layer (escalation only)

- `ClassifierProvider` interface; `OpenAICompatibleClassifierProvider` uses
  `fetch` with timeout, bounded retries (429/5xx/network, exponential backoff +
  jitter), `response_format: json_object`, temperature 0, token budget.
- Runs only when escalation criteria hold (preliminary score inside the
  ambiguity band, configured sources, or policy action `escalate`).
- Hardening: nonce delimiters, delimiter look-alike stripping, input bound,
  PII/secret redaction before sharing, Zod-validated verdict, **escalate-only**
  by default (`allowDowngrade: false`), explicit data-sharing acknowledgement
  required to enable (`dataSharing.acknowledged: true`).
- Cost estimation from provider-reported usage (fallback: chars/4) and
  configured per-million-token prices.

## 10. Risk scoring (`packages/core/src/scoring`)

Deterministic aggregation per segment:

1. For each detected result and category: `s = confidence × layerWeight × detectorWeight`.
2. Within a layer, take the **max** (rules in one layer are correlated).
3. Across layers (sorted desc): `combined = 1 − (1 − s₁) · Π(1 − α·sᵢ)` with
   corroboration factor `α = 0.5` - independent corroboration raises
   confidence, but correlated layers are not simply summed.
4. Category weight (e.g. `obfuscation` 0.6 - obfuscation alone is not an attack).
5. Untrusted-data multiplier for injection categories in data channels.
6. `score = 100 · max_c(combined_c · weight_c)` + bounded multi-category bonus
   - bounded conversation boost.
7. Severity floors for **deterministic** detections (canary leak, private key):
   `score ≥ threshold(severity)`.
8. Severity from policy thresholds; explanation string lists the top
   contributing categories, layers, and rules.

Limitations: weights are expert-set, not learned; scores are not
probabilities. The benchmark's threshold sweep shows the precision/recall
tradeoff for each threshold.

## 11. Policy engine (`packages/core/src/policy`)

Zod-validated declarative policy, evaluated **separately** from detection.

Precedence (documented and tested):

1. No detections → `defaultAction`.
2. Base action = channel-specific map (input / retrieval / tool_output /
   output) falling back to the global severity → action map.
3. Category overrides apply `action` or `minAction` (floors) - most restrictive wins.
4. Non-override rules act as floors (most restrictive wins).
5. The highest-priority matching rule with `override: true` sets the action
   outright (explicit allowlisting is possible but always recorded).
6. `escalate` triggers classifier escalation once; unresolved escalation
   falls back to `escalationFallback`.

Strictness order: `allow < flag < redact < escalate < require_approval < block`.

## 12. Enforcement (`packages/core/src/enforcement`)

| Action           | Input                            | Retrieval                                 | Tool output     | Output                         |
| ---------------- | -------------------------------- | ----------------------------------------- | --------------- | ------------------------------ |
| allow            | pass                             | pass                                      | pass            | pass                           |
| flag             | pass + event                     | pass + event                              | pass + event    | pass + event                   |
| redact           | redact evidence spans            | quarantine whole chunk (default) or spans | quarantine      | redact PII/secret/canary spans |
| require_approval | `allowed=false`, approval ticket | same                                      | same            | same                           |
| block            | standardized error               | request blocked                           | request blocked | response replaced              |

Every modification is recorded as a `Redaction` (`type`, raw offsets, length,
salted fingerprint) - never the original value.

## 13. Tool-call security gateway (`packages/core/src/security/tool-gateway`)

```mermaid
flowchart TD
  A[Proposed tool call from model] --> B{Tool identity<br/>confusable-normalized}
  B -- denylisted / unknown in allowlist mode --> X[deny]
  B --> C{Principal has permissions?}
  C -- no --> X
  C --> D{Arguments parse + schema valid?}
  D -- no --> X
  D --> E[Argument inspection<br/>path traversal, shell, SQL,<br/>SSRF egress, secrets/PII, injection]
  E --> F{Call budget exceeded?}
  F -- yes --> X
  F --> G{Sensitive tool OR<br/>tainted context?}
  G -- yes --> H[Approval hook / require_approval]
  G -- no --> I{Argument risk ≥ threshold?}
  I -- block --> X
  I -- ok --> J[allow - host executes]
  H -- approved --> J
  H -- rejected --> X
```

PromptShield never executes tools; it returns `allow | deny | require_approval`
with reasons, findings, and risk.

## 14. Conversation-level anomaly detection

```mermaid
flowchart LR
  T[Turn result: score + categories] --> U[Conversation state<br/>memory / Redis / stateless]
  U --> V[Decayed risk accumulation<br/>R = λ·R + score]
  U --> W[Repeated attempt counters<br/>per category]
  U --> X[Escalation trend<br/>last N scores]
  H[In-request history<br/>last K user turns] --> Y[Window reassembly<br/>heuristics on concatenation]
  V & W & X & Y --> Z[conversation DetectionResult<br/>+ bounded prior-risk boost]
```

Stored state is numeric only (turn count, decayed risk, per-category counts,
recent scores) with TTL. Fragment retention for cross-request reassembly is
opt-in (`conversation.retainFragments`).

## 15. Streaming output inspection (StreamGuard)

- **incremental** (default): text is released after a holdback window
  (default 256 chars ≥ longest bounded secret/canary pattern). Each push scans
  the unreleased window plus overlap; secrets/canaries found before release
  are redacted or the stream is stopped. At end of stream the full response is
  inspected; violations found only then are reported **post hoc**.
- **buffered**: nothing is released until the full response is inspected.
  Complete scanning, but time-to-first-token equals full generation time.
- **passthrough**: no holdback; post-hoc inspection only (monitoring).

Partial-response policy (proxy): on a mid-stream block the proxy stops
forwarding, emits a final chunk with `finish_reason: "content_filter"` and a
`promptshield` error object, then `[DONE]`. Clients may have received up to
the released prefix - documented, not hidden.

## 16. Proxy deployment

```mermaid
flowchart LR
  C[Client app<br/>OpenAI SDK] -->|Bearer ps_key| N[NGINX<br/>TLS, body limits]
  N --> P[PromptShield proxy]
  P -->|rate limit, conversation state| R[(Redis)]
  P -->|security events| PG[(PostgreSQL)]
  P -->|server-side credential| U[Upstream LLM API<br/>allowlisted host]
  P -->|/metrics| M[Prometheus]
  D[Dashboard] -->|admin API| P
```

Request lifecycle:

```mermaid
sequenceDiagram
  participant Client
  participant Proxy
  participant Shield as PromptShield core
  participant Upstream
  Client->>Proxy: POST /v1/chat/completions
  Proxy->>Proxy: authenticate (hashed key), rate limit, size/type checks
  Proxy->>Shield: inspect(normalized segments)
  alt blocked
    Shield-->>Proxy: decision=block
    Proxy-->>Client: 400 OpenAI-style error (promptshield_blocked)
  else allowed
    Proxy->>Proxy: optional canary injection (recorded)
    Proxy->>Upstream: forward (server credential, no redirects, timeout)
    Upstream-->>Proxy: completion (JSON or SSE)
    Proxy->>Shield: inspect output / StreamGuard / validate tool calls
    Shield-->>Proxy: decision
    Proxy-->>Client: compatible response (possibly redacted / content_filter)
  end
  Proxy->>Proxy: security event, metrics
```

## 17. Storage interactions

```mermaid
flowchart TB
  subgraph Redis (ephemeral, TTL everywhere)
    RL[ps:rl:{keyId}:{window} - rate limit counters]
    CS[ps:conv:{id} - conversation state hash]
    CN[ps:canary:{requestId} - canary token]
    UA[ps:usage:{keyId} - usage anomaly counters]
  end
  subgraph PostgreSQL (durable, optional)
    EV[security_events]
    MG[schema_migrations]
  end
  Core -->|KeyValueStore / RateLimiter| Redis
  Core -->|EventSink batched inserts| EV
```

Redis is optional (memory implementations exist); on Redis errors the store
degrades to the in-process fallback and emits a metric. Postgres stores
events only - no prompt content unless `privacy.retainPayloads` is set.

## 18. Observability

- `Logger` (structured JSON, level-filtered, key-based secret redaction).
- `MetricsRegistry` with Prometheus text exposition (no external dependency):
  `promptshield_requests_total`, `promptshield_detections_total{category,layer}`,
  `promptshield_blocked_requests_total{channel}`,
  `promptshield_detector_latency_ms{detector}`, `promptshield_pipeline_latency_ms`,
  `promptshield_classifier_calls_total{outcome}`,
  `promptshield_classifier_cost_usd_total`, `promptshield_risk_score`,
  `promptshield_upstream_errors_total{kind}`,
  `promptshield_false_positive_reports_total`. Labels are bounded enums -
  never content.
- `TracerLike` structurally compatible with the OpenTelemetry API `Tracer`;
  spans per pipeline stage, no content attributes.
- `EventSink` (memory ring buffer, logger, Postgres, composite) for
  `SecurityEvent`s; `reportFalsePositive(eventId)` hook.

## 19. Component security review

| Component    | Bypass?                                                     | Crash on malicious input?                                                       | Leak?                                                            | DoS?                                      | False sense of security?                 | Dependency failure                             |
| ------------ | ----------------------------------------------------------- | ------------------------------------------------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------- | ---------------------------------------- | ---------------------------------------------- |
| Normalizer   | Unknown encodings / languages                               | Bounded decode depth, size limits, no recursion on attacker data beyond depth 2 | No                                                               | Linear passes, bounded variants           | Normalization ≠ understanding            | n/a                                            |
| Heuristic    | Paraphrase, other languages                                 | Proximity matcher is linear; regexes bounded + ReDoS tests                      | Excerpts only in in-memory results                               | Input limits                              | Documented as signature-based            | n/a                                            |
| Semantic     | Low lexical overlap (lexical model); adversarial embeddings | Bounded chunks                                                                  | Hosted provider receives text - opt-in                           | Chunk cap, cache, timeout                 | Similarity ≠ intent; margin gate         | Provider error → degraded, other layers decide |
| Classifier   | Can be fooled into "benign"                                 | Strict schema; non-JSON → failure path                                          | Sends content to provider → explicit acknowledgement + redaction | Escalation-only, timeout, retries bounded | Escalate-only default                    | `neutral` / `fail-closed`                      |
| Canary       | Paraphrased leakage                                         | n/a                                                                             | Token kept server-side                                           | TTL cleanup, bounded store                | "Detects, does not prevent"              | Store error → canary skipped + degraded        |
| PII/secrets  | Novel formats, split values                                 | Bounded regexes                                                                 | Values never in evidence/events                                  | Bounded                                   | FP rates documented                      | n/a                                            |
| Policy       | Misconfiguration                                            | Zod validation at construction                                                  | n/a                                                              | O(rules)                                  | Overrides recorded in decision           | n/a                                            |
| Tool gateway | Business-semantics attacks                                  | JSON size/depth limits                                                          | Arguments not logged                                             | Budgets                                   | Must be configured per tool              | Approval hook timeout → deny                   |
| Conversation | Attacker rotates conversation IDs                           | Numeric state only                                                              | No content by default                                            | TTL, bounded arrays                       | Stateless mode sees only re-sent history | Redis → memory fallback                        |
| Proxy        | Misconfigured allowlist                                     | Strict parser, limits                                                           | Keys hashed, logs redacted                                       | Rate limit, body limit, timeouts          | Docs: TLS + network policy required      | Upstream errors mapped to 502/504              |
