# Contributing to PromptShield

Thanks for helping. PromptShield is security software, so changes are held to
a few extra rules: no fabricated results, no secrets, and evidence for every
detection change.

## Setup

Requirements: Node.js ≥ 22.12 (CI uses 24, see `.node-version`), pnpm 10
(`corepack enable`), and Docker for the proxy stack and service tests.

```sh
pnpm install
pnpm build:packages      # the dashboard and CLIs consume built packages
pnpm test:unit
```

Libraries import each other from source through `tsconfig` paths and Vitest
aliases, so unit tests and typechecks do not need a build.

### Filesystems without symlinks (exFAT, some network drives)

pnpm links workspace packages with symlinks/junctions. On a filesystem that
cannot create them, install with a hoisted copy layout instead:

```sh
pnpm config set node-linker hoisted --location project
pnpm config set package-import-method copy --location project
```

then build packages and copy each `package.json` + `dist/` into
`node_modules/<name>` (the dashboard and CLIs need this; tests and typechecks
do not). Never commit these local settings. If git refuses to operate on such
a drive ("dubious ownership"), pass `-c safe.directory=<path>` per command
rather than changing your global configuration.

## Everyday commands

| Command                              | What it does                                                                                    |
| ------------------------------------ | ----------------------------------------------------------------------------------------------- |
| `pnpm typecheck`                     | Strict TypeScript across all workspaces                                                         |
| `pnpm lint` / `pnpm format`          | ESLint (type-aware) / Prettier                                                                  |
| `pnpm test:unit`                     | Package and app unit tests                                                                      |
| `pnpm test:integration`              | Cross-package end-to-end tests over real HTTP                                                   |
| `pnpm test:adversarial`              | ReDoS budgets, evasion matrix, fuzzing                                                          |
| `pnpm test:services`                 | Real Redis and PostgreSQL (set `PROMPTSHIELD_TEST_REDIS_URL`, `PROMPTSHIELD_TEST_DATABASE_URL`) |
| `pnpm replay:regress`                | Attack-replay regression scenarios                                                              |
| `pnpm bench:fetch && pnpm bench:run` | Full benchmark (downloads pinned datasets)                                                      |
| `pnpm bench:regress`                 | Compare benchmark results with the committed baseline                                           |
| `docker compose up -d`               | Proxy + Redis + PostgreSQL (`.env` from `.env.example`)                                         |

## Changing detection (rules, exemplars, scoring, policy)

Detection changes are only accepted with evidence:

1. **Never tune on evaluation data.** Rule and threshold work may use the
   benchmark _dev_ splits and maintainer-written fixtures only. Looking at
   evaluation-split errors to write rules invalidates the benchmark.
2. Add tests: an attack test for what you now catch and a benign hard negative
   for what must keep passing (`packages/core/test/heuristic/`).
3. Run `pnpm test:adversarial`: every regex must stay within the ReDoS budget.
4. Run `pnpm replay:regress`. If outcomes change intentionally, re-record with
   `pnpm replay regress packages/replay/scenarios --update` and explain the
   change in the PR.
5. Run the benchmark. If the offline configurations move, update the baseline
   (`pnpm bench:regress --update`) in the same PR and report the before and
   after numbers. Regressions beyond tolerance need a written justification.
6. Turn every confirmed bypass into a replay fixture or scenario.

## Security rules for contributions

- Never commit secrets, `.env` files, generated keys, real customer data, or
  dataset content that is not licensed for redistribution. Test fixtures build
  fake secrets by string concatenation so scanners do not flag them.
- Do not log or persist prompt content by default. New fields in events must be
  content-free.
- Every input path must be bounded (size, count, time). Regexes must be
  linear-time; prefer bounded quantifiers.
- New external calls must be opt-in and documented in
  [data handling](docs/security/data-handling.md).
- Report vulnerabilities privately (see [SECURITY.md](SECURITY.md)).

## Commits, changesets and pull requests

- [Conventional Commits](https://www.conventionalcommits.org/):
  `feat(core): …`, `fix(proxy): …`, `docs(security): …`, `test(benchmark): …`.
- User-visible changes to published packages need a changeset
  (`pnpm changeset`); see [.changeset/README.md](.changeset/README.md).
- Keep [docs/implementation-status.md](docs/implementation-status.md) accurate:
  distinguish implemented, tested, benchmark-validated, documented and pending.
- CI must pass: typecheck, lint, format, unit, integration, adversarial,
  service tests, package validation, replay regression, Docker builds, secret
  scanning, CodeQL and dependency audit.

## Code style

Strict TypeScript, no `any` without a comment explaining why, small modules,
dependency injection over globals, explicit error types, runtime validation at
every boundary (Zod), and comments that explain _why_. Prefer deleting code to
adding abstractions nobody needs yet.

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
