## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] Tests added or updated (unit, adversarial or integration as appropriate)
- [ ] `pnpm typecheck`, `pnpm lint`, `pnpm test:unit` pass locally
- [ ] Detection changes: `pnpm replay:regress` passes; benchmark impact noted below
- [ ] A changeset is included for published packages (`pnpm changeset`)
- [ ] No secrets, real customer data, or unlicensed dataset content added
- [ ] Docs updated (README, `docs/`, `docs/implementation-status.md`)

## Detection impact

<!-- For rule, exemplar, scoring or policy changes: which replay fixtures or
benchmark suites changed, and why the trade-off is acceptable. Rules must be
tuned on the dev split only, never on evaluation data. -->
