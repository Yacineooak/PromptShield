# @promptshield-js/core

Provider-independent security engine for LLM applications: prompt injection,
indirect injection, jailbreak, system-prompt extraction and data-exfiltration
detection; PII, secret and canary scanning of outputs; risk scoring; a policy
engine; enforcement (allow, flag, redact, require approval, block); a tool-call
security gateway; and conversation-level anomaly detection.

Most applications install the umbrella package [`promptshield-js`](../promptshield/README.md),
which re-exports this one and adds framework entry points.

```sh
npm install @promptshield-js/core
```

```ts
import { PromptShield } from "@promptshield-js/core";

const shield = new PromptShield({ mode: "balanced" }); // runs fully offline

const result = await shield.inspect({
  segments: [
    { content: userMessage, source: "user" },
    { content: retrievedChunk, source: "retrieval", metadata: { documentId: "kb-42" } },
  ],
});

if (!result.allowed) throw new Error(result.risk.explanation);
const context = result.sanitized; // quarantined chunks and redacted secrets applied

const out = await shield.inspectOutput(modelAnswer);
```

- Modes: `fast` (heuristics + output scanning, no model calls), `balanced`
  (adds local semantic similarity), `maximum` (wider coverage; optional LLM
  classifier escalation you configure).
- Every result explains itself: per-layer evidence with rule ids, excerpts,
  normalisation variants, category scores and the policy reasons.
- Events are content-free by default; Redis (`RedisStore`) and PostgreSQL
  (`PostgresEventSink`) adapters are included.

Detection is probabilistic: results are risk signals, not proof that content
is safe. Read the [known limitations](../../docs/security/known-limitations.md).

Documentation: [integration guide](../../docs/guides/integrations.md) ·
[configuration](../../docs/guides/configuration.md) ·
[API](../../docs/api/README.md) · [threat model](../../docs/security/threat-model.md)

MIT licence.
