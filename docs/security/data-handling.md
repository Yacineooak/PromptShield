# Data handling policy

PromptShield inspects some of the most sensitive data an application has:
user prompts, retrieved documents, tool results and model output. The default
is to **inspect in memory and persist nothing but content-free metadata**.

## What is processed, where, and for how long

| Data                               | Where it lives                                 | Default lifetime                | Notes                                                                                                                         |
| ---------------------------------- | ---------------------------------------------- | ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Prompt, context and output content | Process memory during inspection               | One request                     | Never written to logs, events or metrics by default.                                                                          |
| Evidence excerpts (≤ 120 chars)    | The `InspectionResult` returned to the caller  | One request                     | `privacy.includeExcerpts` (default on). Never excerpts of secrets/PII: sensitive-data evidence carries type and offsets only. |
| Security events                    | Memory buffer, or PostgreSQL `security_events` | 30 days (PostgreSQL, see below) | Categories, scores, rule ids, timings, pseudonymous refs. **No content.**                                                     |
| Excerpts in events                 | Not stored                                     | n/a                             | Opt-in: `privacy.persistExcerpts`.                                                                                            |
| Full payloads in events            | Not stored                                     | n/a                             | Opt-in: `privacy.retainPayloads`. Only enable with a legal basis and access controls.                                         |
| Canary tokens                      | Redis or memory, keyed by request id           | 15 minutes                      | `detectors.output.canary.ttlMs`. Tokens are random (CSPRNG), carry no data.                                                   |
| Conversation state (stateful mode) | Redis or memory                                | 30 minutes                      | Numeric scores and counters only. Message fragments only with `retainFragments: true`.                                        |
| Rate-limit counters                | Redis or memory                                | 1 minute window                 | Keyed by pseudonymous principal reference.                                                                                    |
| Embedding cache                    | Process memory (LRU, 5 000 entries)            | Process lifetime                | Vectors keyed by SHA-256 of the text; no text is cached.                                                                      |
| API keys (proxy)                   | Configuration                                  | n/a                             | Only `id:sha256(secret)` is configured; the raw key is shown once by `keygen`.                                                |
| Benchmark datasets                 | `benchmark/datasets/.cache` (gitignored)       | Local only                      | Never committed; only aggregate results and item ids are.                                                                     |

## Pseudonymisation

Principals, API keys and conversation ids appear in events as salted SHA-256
fingerprints (`principalRef`, `conversationRef`).

- Set `privacy.fingerprintSalt` (proxy: `PROMPTSHIELD_FINGERPRINT_SALT`, ≥ 16
  characters, kept secret) for references that are stable across restarts and
  replicas.
- Without it, a random salt is generated per process: references cannot be
  correlated across restarts.
- Fingerprints are pseudonymous, not anonymous: anyone holding the salt and a
  candidate identifier can confirm a match. Protect the salt like a credential.

## Retention

PostgreSQL events are deleted by `promptshield_purge_events(retention_days)`
(default 30 days), installed by migration `002_retention.sql`. Schedule it,
for example with `pg_cron`:

```sql
SELECT cron.schedule('promptshield-retention', '17 3 * * *', $$SELECT promptshield_purge_events(30)$$);
```

The in-memory event buffer keeps the most recent events only (bounded ring
buffer) and is lost on restart. Redis keys always carry a TTL.

## Data sent to third parties

Nothing leaves the process unless you configure it:

| Feature                         | Sent to                  | Safeguards                                                                                                                                                                                                                                |
| ------------------------------- | ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| LLM classifier (`maximum` mode) | Your configured provider | Disabled by default. Requires `detectors.classifier.dataSharing.acknowledged: true`. Secrets and PII are redacted before sending (`redactSensitiveData`, default on); input truncated to `maxInputChars`; only `allowedSources` are sent. |
| Hosted embeddings               | Your configured provider | Opt-in provider. The default lexical provider and the MiniLM provider run locally.                                                                                                                                                        |
| Proxy upstream                  | Your LLM provider        | Only after inspection and enforcement; redactions applied.                                                                                                                                                                                |

## Logging

- Structured JSON logs never include request or response bodies.
- `redactFields` scrubs known secret-bearing keys (authorization, api keys,
  passwords, tokens) from any object passed to the logger.
- Prometheus metric labels are low-cardinality enums (mode, action, category,
  detector); they never contain content, ids or principals.

## The dashboard and tools

- The dashboard reads content-free events and stats from the proxy admin API;
  the admin key stays on the dashboard server.
- Playground and admin `/admin/inspect` inspections are **quiet**: no event,
  no metrics, nothing stored.
- The replay lab sanitises fixtures on import (secrets and PII redacted) and
  replays them in isolated, in-memory shields.

## Operator checklist

- [ ] Keep `privacy.retainPayloads` and `privacy.persistExcerpts` off unless you have a documented reason.
- [ ] Set and protect `PROMPTSHIELD_FINGERPRINT_SALT`.
- [ ] Schedule `promptshield_purge_events` and choose a retention period that matches your policy.
- [ ] Use separate, least-privilege database credentials (`promptshield_app` role: `SELECT, INSERT` only).
- [ ] Require TLS and a password for Redis; never expose Redis or PostgreSQL publicly.
- [ ] Review the classifier provider's data-processing terms before acknowledging data sharing.
