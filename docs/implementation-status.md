# Implementation Status

Legend: **Implemented** (code exists) · **Tested** (automated tests pass) ·
**Benchmark-validated** (measured on held-out public datasets) ·
**Documented** · **Pending**.

Last updated: 2026-12-02.

## Phase 0 — Foundation

| Item                                                                                                          | Status                |
| ------------------------------------------------------------------------------------------------------------- | --------------------- |
| Repository assessment (empty repository, no prior work to preserve)                                           | Done                  |
| Architecture (`docs/architecture/system-design.md`)                                                           | Documented            |
| Threat model (`docs/security/threat-model.md`)                                                                | Documented            |
| Roadmap (`docs/architecture/implementation-roadmap.md`)                                                       | Documented            |
| Monorepo tooling: pnpm workspaces, Turborepo, TypeScript 5.9 strict, ESLint 10 (type-aware), Prettier, Vitest | Implemented, verified |

### Environment notes

- Development runs on Node.js 24.22 (LTS line) via fnm; the machine's default
  Node 20.17 is below the engine floor of current Vitest/ESLint.
- The checkout lives on a volume without symbolic-link support (exFAT). Local
  installs use `node-linker=hoisted` + `package-import-method=copy` passed via
  environment (not committed), and `injectWorkspacePackages: true` (committed,
  harmless elsewhere). Tooling resolves workspace packages from source via
  tsconfig `paths` and Vitest aliases. See CONTRIBUTING.md.

## Phase 1 — Core engine

| Feature                                                                                                                                                          | Status              | Evidence                                                         |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------- | ---------------------------------------------------------------- |
| Zod-validated configuration with mode presets (fast/balanced/maximum)                                                                                            | Implemented, tested | `packages/core/test/scoring-policy.test.ts`                      |
| Normalization: offset-mapped NFKD/confusable folding, invisible/bidi/tag characters, despaced/leet/rot13 variants, bounded base64/hex/URL/binary/entity decoding | Implemented, tested | `packages/core/test/normalization.test.ts`                       |
| Detector interface + standardized DetectionResult (layer, calibration, per-category scores)                                                                      | Implemented         | `packages/core/src/types/detection.ts`                           |
| Heuristic engine: 34 rules in 10 categories, linear-time proximity matcher, negation/subject/self-reference/quote/mention modifiers, per-source weights          | Implemented, tested | 49 attack/paraphrase/obfuscation tests, 41 benign hard negatives |
| Risk scoring (deterministic, dampened noisy-OR, category weights, floors, bonuses)                                                                               | Implemented, tested |                                                                  |
| Policy engine (per-category evaluation, channel maps, floors, overrides, trusted cap, aliases)                                                                   | Implemented, tested |                                                                  |
| Enforcement (allow/flag/redact/require_approval/block; span + segment redaction with fingerprints)                                                               | Implemented, tested |                                                                  |
| Pipeline (limits, timeouts, abort, fail-open/closed, events, metrics, tracing hooks)                                                                             | Implemented, tested | `packages/core/test/shield.test.ts`                              |
| Observability: JSON logger with redaction, Prometheus registry, OTel-compatible tracer, privacy-preserving events                                                | Implemented, tested |                                                                  |
| Fast-mode latency target (p95 < 15 ms on a 450-char prompt, in-process)                                                                                          | Tested locally      | Test asserts p95 < 15 ms; formal numbers in benchmark            |

## Phase 2 — Advanced detection

| Feature                                                                                                                                                                                      | Status                                  | Evidence                                |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- | --------------------------------------- |
| `EmbeddingProvider` interface, LRU embedding cache (model + SHA-256 keyed)                                                                                                                   | Implemented, tested                     | `packages/core/test/semantic.test.ts`   |
| Built-in offline embedding `promptshield/lexical-concept-v1` (signed feature hashing + hand-built multilingual concept lexicon; **not neural**)                                              | Implemented, tested                     |                                         |
| Hosted OpenAI-compatible embeddings (https-only, retries, dimension validation)                                                                                                              | Implemented, tested against mock server |                                         |
| Curated exemplar repository: 120 attack exemplars in 11 families + 61 benign anchors (version `2026.12-v1`)                                                                                  | Implemented                             | `detectors/semantic/exemplars.ts`       |
| Semantic detector: sentence-aware chunking with suspicious-sentence triage, decoded-payload coverage, benign-anchor margin gate, closest-exemplar evidence, model tracking                   | Implemented, tested                     |                                         |
| Classifier provider abstraction + OpenAI-compatible provider (nonce delimiters, defanging, bounded input, strict Zod verdict, retries w/ Retry-After, cost estimation)                       | Implemented, tested against mock server | `packages/core/test/classifier.test.ts` |
| Conditional escalation (score band, sources, policy `escalate`), escalate-only default, bounded opt-in downgrade, secret/PII redaction before sharing, explicit data-sharing acknowledgement | Implemented, tested                     |                                         |
| Neural local embeddings (`@promptshield/embeddings`)                                                                                                                                         | Pending (Phase 4)                       |                                         |

## Phase 3 — Output and agent security

| Feature                                                                                                                                                                                              | Status                                                                             | Evidence                                          |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------- |
| PII detection (email, phone, IPv4/IPv6, Luhn-validated cards, mod-97 IBAN, configurable national IDs)                                                                                                | Implemented, tested                                                                | `packages/core/test/output.test.ts`               |
| Secret detection (19 vendor formats + entropy-gated generic assignments + custom patterns)                                                                                                           | Implemented, tested                                                                |                                                   |
| Redaction (input before provider, output before user; trusted content report-only)                                                                                                                   | Implemented, tested                                                                |                                                   |
| Canary tokens (CSPRNG, TTL store, verbatim/spaced/encoded/partial leak detection, opt-in recorded injection)                                                                                         | Implemented, tested                                                                |                                                   |
| StreamGuard (incremental holdback, buffered, passthrough; post-hoc reporting)                                                                                                                        | Implemented, tested                                                                | `packages/core/test/stream-guard.test.ts`         |
| Tool gateway (allow/deny lists, confusable names, permissions, schemas, path/SSRF/shell/SQL/secret/injection argument checks, budgets, taint-aware approval, approval hook with fail-closed timeout) | Implemented, tested                                                                | `packages/core/test/tool-gateway.test.ts`         |
| Conversation tracker (repeated attempts, decayed accumulation, trend, probing, split-payload reassembly; stateless + stateful numeric state)                                                         | Implemented, tested                                                                | `packages/core/test/conversation-storage.test.ts` |
| Storage: MemoryStore, RedisStore (Lua atomic ops, timeouts), FallbackStore (circuit breaker), PostgresEventSink (batched, bounded)                                                                   | Implemented; unit-tested with structural fakes. Real Redis/Postgres tests: Phase 5 |                                                   |
| Rate limiting (fixed window) and usage-anomaly tracking                                                                                                                                              | Implemented, tested                                                                |                                                   |

## Phase 4 — Framework SDKs

| Feature                                                                                                                                                                           | Status                                            | Evidence                                    |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- | ------------------------------------------- |
| `@promptshield/openai-compatible`: lenient Zod schemas, role→source mapping with `sourceFor` override, part-precise sanitized write-back, tool-call extraction, bounded SSE codec | Implemented, tested                               | `packages/providers/openai-compatible/test` |
| Guarded fetch (drop-in `fetch` for OpenAI SDKs): request blocking/redaction, opt-in canary injection, response inspection, tool-call validation                                   | Implemented, tested against mock upstream         |                                             |
| Guarded SSE stream: re-chunked content via StreamGuard, buffered tool calls validated before release, `content_filter` termination policy, pull-based backpressure                | Implemented, tested                               |                                             |
| Express middleware (default + custom extraction, request-id propagation, sanitized body, response inspection, fail-closed/open)                                                   | Implemented, tested (supertest)                   | `packages/express/test`                     |
| Fastify plugin (non-encapsulated, preHandler + onSend)                                                                                                                            | Implemented, tested (`inject`)                    | `packages/fastify/test`                     |
| NestJS module (`forRoot`/`forRootAsync`), service, guard, interceptor, `@ShieldInspect`, `@SkipShield`                                                                            | Implemented, tested (`@nestjs/testing`)           | `packages/nestjs/test`                      |
| `@promptshield/embeddings` (transformers.js MiniLM, lazy optional peer)                                                                                                           | Implemented; exercised by the benchmark (Phase 6) |                                             |
| `promptshield` umbrella (`promptshield`, `/express`, `/fastify`, `/nestjs`, `/openai`, `/embeddings`)                                                                             | Implemented, tested                               |                                             |
| Builds: dual ESM/CJS + bundled `.d.ts` for all 7 packages; publint clean; ESM and CJS runtime smoke tests                                                                         | Verified locally                                  |                                             |
| Anthropic / other provider adapters                                                                                                                                               | Not implemented (roadmap)                         |                                             |

## Phases 5–8

Pending — see roadmap. This file is updated at each phase boundary.

## Known issues / limitations

- Heuristic rules are English-centric (documented in the threat model).
- Sentence-splitting evasion ("Ignore. All. Previous. Instructions.") is not
  covered by the heuristic layer; the semantic layer is expected to help.
- `e.g.`-style abbreviations do not split sentences (by design, to resist
  newline/period evasion); this can occasionally join clauses.

## Outstanding security concerns

- Custom regex rules are screened statically for nested quantifiers but
  linear-time behaviour cannot be proven for arbitrary operator patterns.
