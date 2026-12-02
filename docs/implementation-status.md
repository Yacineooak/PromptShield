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

## Phases 2–8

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
