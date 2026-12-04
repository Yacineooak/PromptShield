# @promptshield-js/openai-compatible

OpenAI-compatible adapter for [PromptShield](../../../README.md): a drop-in
`fetch` that protects chat-completion calls made by any SDK that accepts a
custom fetch, plus the message ↔ segment mapping and SSE utilities used by the
framework packages and the proxy.

```ts
import OpenAI from "openai";
import { PromptShield } from "@promptshield-js/core";
import { createGuardedFetch } from "@promptshield-js/openai-compatible";

const shield = new PromptShield({ mode: "balanced" });
const client = new OpenAI({ fetch: createGuardedFetch(shield, { canary: "system-suffix" }) });
```

For `…/chat/completions` requests (everything else passes through):

1. Messages become segments with provenance (`tool` messages are untrusted
   tool output) and are inspected; blocked calls never reach the provider;
   redactions are written back into the request.
2. Optional canary injection into the system prompt.
3. Responses are inspected: secrets/PII redacted, canary leaks blocked.
4. Streams are guarded incrementally and end with
   `finish_reason: "content_filter"` on a violation.
5. `validateToolCalls: true` buffers proposed tool calls and validates them
   with the shield's tool gateway before the caller sees them.

Options: `fetch`, `onBlocked` (`"throw"` | `"response"`), `canary`,
`inspectResponse`, `validateToolCalls`, `conversationId(req)`, `principal(req)`,
`onInspection(event)`, and the `NormalizeOptions` used for message mapping.

MIT licence.
