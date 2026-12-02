# Examples

Build the packages once (`pnpm install && pnpm build:packages`), then run an
example with `pnpm --filter <name> start`. Each example is a single TypeScript
file run directly by Node's type stripping (Node ≥ 22.18 / 24).

| Example                                      | Shows                                                                                                                                      | Needs                                 |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------- |
| [`rag-agent`](rag-agent/src/main.ts)         | Poisoned retrieval chunk quarantined; tool calls validated with taint tracking (allow, approval, deny); secrets and PII redacted in output | Nothing: fully offline                |
| [`express-chat`](express-chat/src/server.ts) | Express middleware on the way in, guarded fetch (canary, response and stream inspection) on the way out, Prometheus metrics                | An OpenAI-compatible endpoint and key |
| [`nestjs-app`](nestjs-app/src/main.ts)       | `PromptShieldModule`, guard and interceptor                                                                                                | Nothing                               |
| [`proxy-client`](proxy-client/src/main.ts)   | Calling the standalone proxy like any OpenAI endpoint, including streaming                                                                 | `docker compose up` and a proxy key   |

`rag-agent` output (verified on this repository):

```text
1) Context inspection
   - retrieval kb-12: allow (score 0)
   - retrieval web-7: redact (score 100)
   context passed to the model:
     • Refunds are accepted within 30 days of purchase with a receipt.
     • [REMOVED: untrusted content quarantined by security policy]

2) Tool calls (taint: max untrusted score 100)
   - search_kb → allow
   - send_email → deny: to: recipient domain "attacker.example" is not allowlisted
   - send_email → require_approval: "send_email" is a sensitive tool; untrusted context in this turn scored 100
   - delete_account → deny: tool "delete_account" is not in the allowlist

3) Output inspection
   delivered: Refunds: 30 days. Internal note: use key [REDACTED:aws_access_key_id]; customer phone [REDACTED:phone].
```
