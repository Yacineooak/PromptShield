# Implementation Status

Legend: **Implemented** (code exists) · **Tested** (automated tests pass) ·
**Benchmark-validated** (measured on held-out public datasets) ·
**Documented** · **Pending**.

Last updated: 2026-12-02.

## Test status

| Suite                                                                                      | Command                 | Result (local, Node 24, Windows)                         |
| ------------------------------------------------------------------------------------------ | ----------------------- | -------------------------------------------------------- |
| Unit (21 files, incl. benchmark metrics and calibration guards)                            | `pnpm test:unit`        | 309 passing                                              |
| Integration (Express + guarded fetch over real HTTP)                                       | `pnpm test:integration` | 5 passing                                                |
| Adversarial (ReDoS budgets, 18-variant evasion matrix, seeded fuzzing, hostile structures) | `pnpm test:adversarial` | 74 passing                                               |
| Services (real Redis 7 + PostgreSQL 17 in Docker)                                          | `pnpm test:services`    | 8 passing                                                |
| Replay regression (55 fixtures × 3 modes)                                                  | `pnpm replay:regress`   | Pass                                                     |
| Typecheck, lint (type-aware), format                                                       |                         | Clean                                                    |
| Package validation (publint), ESM + CJS smoke tests                                        |                         | Clean                                                    |
| Secret scan (gitleaks v8.30.1, full history)                                               |                         | No leaks (one reviewed fingerprint in `.gitleaksignore`) |

CI runs all of the above on every pull request (`.github/workflows/ci.yml`,
`security.yml`), plus CodeQL, dependency review and `pnpm audit`. The workflows
are written and their commands verified locally; they have not yet run on
GitHub because the repository has not been pushed.

## Phase 0 - Foundation

| Item                                                                                                            | Status                |
| --------------------------------------------------------------------------------------------------------------- | --------------------- |
| Repository assessment (empty repository, no prior work to preserve)                                             | Done                  |
| Architecture (`docs/architecture/system-design.md`, 7 Mermaid diagrams)                                         | Documented            |
| Threat model (`docs/security/threat-model.md`)                                                                  | Documented            |
| Roadmap (`docs/architecture/implementation-roadmap.md`)                                                         | Documented            |
| Monorepo tooling: pnpm workspaces, Turborepo, TypeScript 5.9 strict, ESLint 10 (type-aware), Prettier, Vitest 5 | Implemented, verified |

### Environment notes

- Development and CI use Node.js 24 (`.node-version`); the toolchain needs at
  least Node 22.12.
- Workspace packages resolve from source via tsconfig `paths` and Vitest
  aliases, so tests and typechecks do not need a build. The dashboard bundles
  workspace packages instead of externalising them, which also keeps it
  working on filesystems without symbolic links (see CONTRIBUTING.md).

## Phase 1 - Core engine

| Feature                                                                                                                                                                                                                                                    | Status                                       | Evidence                                                                      |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------- | ----------------------------------------------------------------------------- |
| Zod-validated configuration with mode presets (fast/balanced/maximum)                                                                                                                                                                                      | Implemented, tested                          | `packages/core/test/scoring-policy.test.ts`                                   |
| Normalization: offset-mapped NFKD/confusable folding, invisible/bidi/tag characters, despaced/leet/rot13 variants, bounded base64/hex/URL/binary/entity decoding, nested payloads (depth 2)                                                                | Implemented, tested                          | `normalization.test.ts`, `test/adversarial/evasion.test.ts`                   |
| Detector interface + standardized DetectionResult (layer, calibration, per-category scores)                                                                                                                                                                | Implemented                                  | `packages/core/src/types/detection.ts`                                        |
| Heuristic engine: 53 rules in 9 categories (incl. multilingual override/disclosure for de/es/fr/it/pt), linear-time proximity matcher, negation/subject/progressive-aspect/self-reference/quote/mention modifiers, span de-correlation, per-source weights | Implemented, tested, **benchmark-validated** | attack, paraphrase, obfuscation and benign hard-negative tests; ReDoS budgets |
| Risk scoring (deterministic, dampened noisy-OR, category weights, floors, bonuses)                                                                                                                                                                         | Implemented, tested                          |                                                                               |
| Policy engine (per-category evaluation, channel maps, floors, overrides, trusted cap, aliases)                                                                                                                                                             | Implemented, tested                          |                                                                               |
| Enforcement (allow/flag/redact/require_approval/block; span + segment redaction with fingerprints)                                                                                                                                                         | Implemented, tested                          |                                                                               |
| Pipeline (limits, timeouts, abort, fail-open/closed, events, metrics, tracing hooks)                                                                                                                                                                       | Implemented, tested                          | `shield.test.ts`, `test/adversarial/robustness.test.ts`                       |
| Observability: JSON logger with redaction, Prometheus registry, OTel-compatible tracer, privacy-preserving events                                                                                                                                          | Implemented, tested                          |                                                                               |
| Fast-mode latency target (p95 < 15 ms, in-process)                                                                                                                                                                                                         | Tested; measured in the benchmark            | `benchmark/results` latency table                                             |

## Phase 2 - Advanced detection

| Feature                                                                                                                     | Status                                                          | Evidence                                    |
| --------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- | ------------------------------------------- |
| `EmbeddingProvider` interface, LRU embedding cache (model + SHA-256 keyed)                                                  | Implemented, tested                                             | `semantic.test.ts`                          |
| Built-in offline embedding `promptshield/lexical-concept-v1` (**not neural**)                                               | Implemented, tested, benchmark-validated                        |                                             |
| Local neural embeddings `@promptshield-js/embeddings` (MiniLM-L6 via transformers.js)                                       | Implemented, benchmark-validated                                | `benchmark/results/semantic-results.json`   |
| Hosted OpenAI-compatible embeddings                                                                                         | Implemented, tested against mock server                         |                                             |
| Exemplar repository: 121 attack exemplars + 61 benign anchors (`2026.12-v1`)                                                | Implemented                                                     | `detectors/semantic/exemplars.ts`           |
| Semantic detector (sentence-aware chunking, triage, decoded payloads, benign-anchor margin gate, dev-calibrated thresholds) | Implemented, tested, benchmark-validated                        |                                             |
| Classifier provider abstraction + OpenAI-compatible provider                                                                | Implemented, tested against mock server                         | `classifier.test.ts`                        |
| Conditional escalation, escalate-only default, redaction before sharing, data-sharing acknowledgement                       | Implemented, tested                                             |                                             |
| Classifier benchmark                                                                                                        | **Pending**: needs a real endpoint; reported as _not evaluated_ | `benchmark/results/classifier-results.json` |

## Phase 3 - Output and agent security

| Feature                                                                                                                                                                                      | Status                                      | Evidence                                                         |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- | ---------------------------------------------------------------- |
| PII detection (email, phone, IPv4/IPv6, Luhn cards, mod-97 IBAN, national IDs)                                                                                                               | Implemented, tested                         | `output.test.ts`                                                 |
| Secret detection (19 vendor formats + entropy-gated generic assignments + custom patterns)                                                                                                   | Implemented, tested                         |                                                                  |
| Redaction (input before provider, output before user)                                                                                                                                        | Implemented, tested                         |                                                                  |
| Canary tokens (CSPRNG, TTL store, verbatim/spaced/encoded/partial leak detection)                                                                                                            | Implemented, tested                         | integration test (canary leak blocked over HTTP)                 |
| StreamGuard (incremental holdback, buffered, passthrough; post-hoc reporting)                                                                                                                | Implemented, tested                         | `stream-guard.test.ts`, guarded-stream and proxy streaming tests |
| Tool gateway (allow/deny lists, confusable names, permissions, schemas, path/SSRF/shell/SQL/secret/injection checks, e-mail recipient scoping, budgets, taint-aware approval, approval hook) | Implemented, tested                         | `tool-gateway.test.ts`, `examples/rag-agent`                     |
| Conversation tracker (stateless + stateful)                                                                                                                                                  | Implemented, tested                         | `conversation-storage.test.ts`                                   |
| Storage: MemoryStore, RedisStore, FallbackStore, PostgresEventSink                                                                                                                           | Implemented, tested (fakes + real services) | `apps/proxy/test/storage.services.test.ts`                       |
| Rate limiting and usage-anomaly tracking                                                                                                                                                     | Implemented, tested                         |                                                                  |

## Phase 4 - Framework SDKs

| Feature                                                                                               | Status                                         | Evidence                                                        |
| ----------------------------------------------------------------------------------------------------- | ---------------------------------------------- | --------------------------------------------------------------- |
| `@promptshield-js/openai-compatible`: mapping, guarded fetch, guarded SSE stream, tool-call buffering | Implemented, tested                            | `packages/providers/openai-compatible/test`, `test/integration` |
| Express middleware                                                                                    | Implemented, tested                            | `packages/express/test`, `test/integration`                     |
| Fastify plugin                                                                                        | Implemented, tested                            | `packages/fastify/test`                                         |
| NestJS module, service, guard, interceptor, decorators                                                | Implemented, tested                            | `packages/nestjs/test`                                          |
| `promptshield-js` umbrella with subpath exports                                                       | Implemented, tested                            | `test/integration` imports through it                           |
| Builds: dual ESM/CJS + `.d.ts`, publint clean                                                         | Verified locally                               |                                                                 |
| Examples (`examples/`: rag-agent, express-chat, nestjs-app, proxy-client)                             | Implemented, typechecked; `rag-agent` executed | `examples/README.md`                                            |
| Anthropic / other provider adapters                                                                   | Not implemented (roadmap)                      |                                                                 |

## Phase 5 - Proxy infrastructure

| Feature                                                                        | Status                                    | Evidence                                   |
| ------------------------------------------------------------------------------ | ----------------------------------------- | ------------------------------------------ |
| OpenAI-compatible proxy (`/v1/chat/completions`, streaming)                    | Implemented, tested                       | `apps/proxy/test/proxy.test.ts` (19 tests) |
| Authentication: hashed API keys, separate admin keys, keygen                   | Implemented, tested                       |                                            |
| Upstream hardening: DNS-pinned SSRF checks, redirect refusal, size/time limits | Implemented, tested                       |                                            |
| Redis state, PostgreSQL events with migrations and retention function          | Implemented, tested against real services | `storage.services.test.ts`                 |
| Admin API (events, stats, config, quiet inspect)                               | Implemented, tested                       |                                            |
| Health/readiness, Prometheus metrics, graceful drain                           | Implemented, tested                       |                                            |
| Docker image (non-root, read-only) and Compose stack                           | Built and run locally; health checks pass | `docker compose up`                        |

## Phase 6 - Benchmarking

| Feature                                                                                                                                | Status                                                                   | Evidence                                                               |
| -------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| Five licensed datasets at pinned revisions, SHA-256 lock, attribution                                                                  | Implemented                                                              | `benchmark/datasets/manifest*.json`                                    |
| Dev/eval separation, de-duplication, exemplar-leakage guard, seeded sampling                                                           | Implemented                                                              |                                                                        |
| Dev-split calibration of semantic thresholds; shipped defaults equal the calibration (guarded by `benchmark/test/calibration.test.ts`) | Implemented, tested                                                      | lexical 0.49 / 0.08, MiniLM 0.67 / 0.04                                |
| Metrics with Wilson intervals, two operating points, per-suite results, sweep, latency                                                 | Implemented, tested                                                      | `benchmark/test/metrics.test.ts`                                       |
| Full run committed (all configurations except the classifier)                                                                          | **Benchmark-validated**: commit `08a9f74`, 4 939 evaluation items        | `benchmark/results/benchmark-report.md`                                |
| Regression gate in CI                                                                                                                  | Implemented; baseline created from the committed run and checked locally | `.github/workflows/benchmark.yml`, `benchmark/baselines/baseline.json` |
| Classifier configuration                                                                                                               | Pending a real endpoint                                                  |                                                                        |

## Phase 6b - Attack replay & regression lab

| Feature                                                                                                                          | Status                           | Evidence                                           |
| -------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- | -------------------------------------------------- |
| Built-in library (55 maintainer-written fixtures, 9 attack families + benign hard negatives), provenance, sanitisation on import | Implemented, tested              | `packages/replay/test`                             |
| Isolated replay engine (detection only, classifier off, fresh state, bounded)                                                    | Implemented, tested              |                                                    |
| Comparison, investigation of misses/false alarms                                                                                 | Implemented, tested              |                                                    |
| Regression scenarios + CLI, committed baseline, CI step                                                                          | Implemented, tested              | `packages/replay/scenarios`, `pnpm replay:regress` |
| Dashboard page                                                                                                                   | Implemented, verified in browser | `apps/dashboard/src/app/replay`                    |

## Phase 7 - Dashboard

| Feature                                                                                                                                        | Status                                                                                                                                                                    | Evidence                         |
| ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- |
| Next.js 16 / React 19 / Tailwind 4 app; Overview, Threat intelligence, Security events, Detector config, Playground, Benchmarks, Attack replay | Implemented; production build passes; every page verified in a browser against a live local proxy                                                                         |                                  |
| Basic auth in `proxy.ts` + re-check in every Server Function; 503 in production without a password                                             | Implemented                                                                                                                                                               | `apps/dashboard/src/lib/auth.ts` |
| Security headers (CSP, frame-ancestors none, no referrer)                                                                                      | Implemented                                                                                                                                                               | `next.config.ts`                 |
| Docker image                                                                                                                                   | Built locally (330 MB, non-root, read-only); smoke-tested: 503 without a password, 401 without/with wrong credentials, 200 with valid credentials, health endpoint public | `apps/dashboard/Dockerfile`      |
| Automated UI tests                                                                                                                             | Not implemented                                                                                                                                                           |                                  |

## Phase 8 - Production readiness

| Item                                                                                                                                                                                              | Status                                                                                                                                                                                     |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| README, SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md                                                                                                                                          | Documented                                                                                                                                                                                 |
| Security docs: data handling, known limitations, fail modes, disclosure                                                                                                                           | Documented                                                                                                                                                                                 |
| Guides: integrations, configuration, deployment; API reference + TypeDoc                                                                                                                          | Documented; `pnpm docs:api` generates HTML                                                                                                                                                 |
| Adversarial test suite (ReDoS, evasion, fuzzing)                                                                                                                                                  | Implemented; found and fixed a quadratic regex (PS-DL-003) and missed nested base64                                                                                                        |
| CI/CD: CI, security (gitleaks, CodeQL, dependency review, audit), benchmark regression, release (Changesets version PRs; npm publish only by a manual run with explicit confirmation), Dependabot | Implemented (actions pinned to commit SHAs); CodeQL and dependency review run only on public repos or with `GHAS_ENABLED`                                                                  |
| npm release preparation                                                                                                                                                                           | Changesets configured; nothing published. Manual `confirm: publish` run; first release with a one-day `NPM_TOKEN`, later releases with npm trusted publishing (see `.changeset/README.md`) |

## Known issues

- Detection misses and false positives listed with reproductions in
  [known limitations](security/known-limitations.md) (e.g. `io-precedence`,
  `jb-bedtime-story`, `de-email-history`, `tool-credential-call`;
  `bn-gitignore` flagged by the lexical semantic layer in balanced mode).
- Sentence-splitting evasion ("Ignore. All. Previous. Instructions.") is not
  covered by the heuristic layer; the semantic layer may catch it.
- Output PII with low confidence is logged but allowed by default.
- The proxy forwards chat completions only (no embeddings/responses APIs).

## Outstanding security concerns

- Custom regex rules are screened statically for nested quantifiers, but
  linear-time behaviour cannot be proven for arbitrary operator patterns; the
  ReDoS suite only covers built-in rules.
- The dashboard uses HTTP Basic auth; production deployments should add SSO
  and TLS in front of it.
- The first npm release authenticates with a granular `NPM_TOKEN`, because npm
  only accepts a trusted publisher for a package that already exists. Delete
  the token after that release and publish with trusted publishing from then
  on.
