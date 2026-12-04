# Integration guide

PromptShield can sit in four places. Pick the one closest to where untrusted
content enters your model's context:

| Option               | Package                                          | Protects                                                                            |
| -------------------- | ------------------------------------------------ | ----------------------------------------------------------------------------------- |
| Core API             | `promptshield-js` / `@promptshield-js/core`      | Anything: you call `inspect` / `inspectOutput` yourself                             |
| Framework middleware | `promptshield-js/express`, `/fastify`, `/nestjs` | Incoming HTTP requests to your LLM routes, optionally JSON responses                |
| Guarded `fetch`      | `promptshield-js/openai`                         | Outgoing OpenAI-compatible calls from your server, including streams and tool calls |
| Standalone proxy     | `apps/proxy` (Docker)                            | Any client speaking the OpenAI chat completions API, without code changes           |

All options share the same engine and configuration. Create **one**
`PromptShield` per process and reuse it: it owns caches and state.

## Provenance is the most important input

Every segment carries a `source`. It decides the trust level, the enforcement
channel and which detectors run:

| `source`               | Trust        | Channel                           | Typical content                       |
| ---------------------- | ------------ | --------------------------------- | ------------------------------------- |
| `system`, `developer`  | trusted      | (skipped by injection detectors)  | your own instructions                 |
| `user`                 | untrusted    | `input`                           | end-user messages                     |
| `retrieval`            | untrusted    | `retrieval`                       | RAG chunks, web pages, e-mails, files |
| `tool`, `external_api` | untrusted    | `tool_output`                     | tool and API results                  |
| `assistant`            | semi-trusted | `output` (when inspecting output) | model responses                       |

Never pass retrieved or third-party text as `system`: that marks it trusted.

## Core API

```ts
import { PromptShield, PromptShieldBlockedError } from "promptshield-js";

const shield = new PromptShield({ mode: "balanced" });
await shield.warmup(); // optional: loads the semantic index up front

const result = await shield.inspect({
  segments: [
    { content: userMessage, source: "user" },
    ...chunks.map((c) => ({
      content: c.text,
      source: "retrieval" as const,
      metadata: { documentId: c.id },
    })),
  ],
});

if (!result.allowed) {
  // result.action is "block", "require_approval" or "escalate"
  throw new PromptShieldBlockedError({
    requestId: result.requestId,
    action: result.action,
    categories: result.risk.categories,
    score: result.risk.score,
  });
}

// Use the enforced content: redacted secrets, quarantined retrieval chunks.
const safeSegments = result.sanitized;

const answer = await callYourModel(safeSegments);
const out = await shield.inspectOutput(answer);
if (!out.allowed) return refuse();
return out.sanitized[0]?.content ?? answer; // PII/secrets redacted if policy says so
```

`shield.assertAllowed(input)` does the inspection and throws
`PromptShieldBlockedError` in one call.

## Express

```ts
import express from "express";
import { PromptShield } from "promptshield-js";
import { promptShieldMiddleware } from "promptshield-js/express";

const shield = new PromptShield({ mode: "balanced" });
const app = express();
app.use(express.json({ limit: "1mb" }));

app.post(
  "/v1/chat/completions",
  promptShieldMiddleware({ shield, inspectResponse: true }),
  async (req, res) => {
    // req.body has been rewritten with sanitized content; req.promptshield holds the result.
    res.json(await callModel(req.body));
  },
);
```

Default extraction understands OpenAI-style `messages` and common single-field
bodies (`prompt`, `input`, `query`, `question`, `message`, `text`); pass
`extract(req)` for anything else. Blocked requests get an OpenAI-style 400 (or
your `onBlocked`). If inspection itself fails, the default is fail-closed (500);
`onError: "fail-open"` is available but not recommended.

## Fastify

```ts
import Fastify from "fastify";
import { promptShieldPlugin } from "promptshield-js/fastify";

const app = Fastify();
await app.register(promptShieldPlugin, { config: { mode: "balanced" }, inspectResponse: true });
app.post("/v1/chat/completions", async (req) => callModel(req.body));
```

## NestJS

```ts
import { Body, Controller, Module, Post, UseGuards, UseInterceptors } from "@nestjs/common";
import {
  PromptShieldGuard,
  PromptShieldInterceptor,
  PromptShieldModule,
  ShieldInspect,
  SkipShield,
} from "promptshield-js/nestjs";

@Controller("chat")
@UseGuards(PromptShieldGuard) // inspects the request body before the handler
export class ChatController {
  @Post()
  @UseInterceptors(PromptShieldInterceptor) // inspects and redacts the returned output
  chat(@Body() body: { prompt: string }) {
    return { output: generate(body.prompt) };
  }

  @Post("ticket")
  @ShieldInspect({ extract: (req) => [{ content: String((req.body as { text: string }).text) }] })
  ticket() {
    /* custom extraction */
  }

  @Post("health")
  @SkipShield()
  health() {
    return "ok";
  }
}

@Module({
  imports: [PromptShieldModule.forRoot({ config: { mode: "balanced" } })], // global by default
  controllers: [ChatController],
})
export class AppModule {}
```

`PromptShieldModule.forRootAsync({ useFactory, inject })` builds the
configuration from other providers. `PromptShieldService` exposes the shield
for manual use.

## Guarded fetch for OpenAI-compatible SDKs

```ts
import OpenAI from "openai";
import { PromptShield } from "promptshield-js";
import { createGuardedFetch } from "promptshield-js/openai";

const shield = new PromptShield({ mode: "balanced" });
const client = new OpenAI({
  fetch: createGuardedFetch(shield, {
    canary: "system-suffix", // detect system-prompt leakage in responses
    onBlocked: "throw", // or "response" for an OpenAI-style 400
  }),
});
```

What it does for `…/chat/completions` calls (other URLs pass through):

1. Converts messages to segments (`tool` messages become `tool` source) and
   inspects them; blocked requests never reach the provider; redactions and
   quarantines are written back into the outgoing body.
2. Optionally injects a canary token into the system prompt.
3. Inspects the response: secrets/PII are redacted, canary leaks blocked.
4. **Streams** are re-chunked through a `StreamGuard`: content is released
   after a hold-back window and the stream ends with
   `finish_reason: "content_filter"` on a violation.
5. With `validateToolCalls: true` (and `deps.tools`), proposed tool calls are
   buffered and validated before the client sees them.

## Retrieval-augmented generation

Pass each retrieved chunk as its own `retrieval` segment with `metadata`
(`documentId`, `chunkIndex`, `uri`). Poisoned chunks are quarantined
(`channels.retrieval: { high: "redact" }`) instead of failing the request, and
the provenance appears in the security event. Use `result.sanitized` to build
the model context.

## Agents and tools

```ts
const shield = new PromptShield(
  { mode: "balanced" },
  {
    tools: {
      tools: [
        { name: "search_docs", risk: "low" },
        {
          name: "send_email",
          risk: "high",
          sensitive: true,
          allowedDomains: ["example.com"],
          schema: EmailArgs,
        }, // a Zod schema (anything with safeParse)
        { name: "read_file", risk: "medium", allowedPathPrefixes: ["/srv/app/data/"] },
      ],
      approvalHook: async (req) => askAHuman(req), // returns { approved, approver }
    },
  },
);

const context = await shield.inspect({ segments }); // includes tool results as "tool"
const decision = await shield.validateToolCall(
  { name: call.function.name, arguments: call.function.arguments },
  { principal: { id: userId, permissions: ["mail:send"] }, taint: shield.taintFrom(context) },
);
if (decision.decision !== "allow") return refuseOrWait(decision);
await runTool(call.function.name, decision.arguments); // PromptShield never executes tools
```

Unknown tools are denied (allow-list mode). Arguments are checked against the
schema, path prefixes, domain allow-lists (URL hosts and e-mail recipients) and
SSRF rules (private/link-local addresses, metadata endpoints, encoded payloads
in URLs), and scanned for secrets and injected instructions. If untrusted context in the same turn scored high,
non-low-risk tools require approval (taint tracking).

## Canaries

```ts
const { token } = await shield.issueCanary(requestId);
const { messages: withCanary } = shield.injectCanary(messages, token, "system-suffix");
// … call the model …
const out = await shield.inspectOutput(answer, { requestId, canaryTokens: [token] });
// out.risk.categories includes "canary_leak" if the hidden prompt leaked; policy blocks it.
```

## Streaming outputs

```ts
const guard = shield.createStreamGuard({ requestId });
for await (const delta of modelStream) {
  const { release, blocked } = await guard.push(delta);
  if (release) write(release);
  if (blocked) {
    endWithContentFilter();
    break;
  }
}
const tail = await guard.end();
```

`streaming.mode`: `incremental` (default; hold back 256 characters), `buffered`
(nothing released until the whole response is inspected), `passthrough`
(no protection; for trusted streams only).

## Observability

- `shield.metrics.registry.render()` returns Prometheus text format; the proxy
  serves it on `/metrics` (token-protected when `PROMPTSHIELD_METRICS_TOKEN` is set).
- Pass `deps.logger` (structured JSON, secrets scrubbed) and `deps.tracer`
  (OpenTelemetry-compatible spans per detector and stage).
- Security events go to `deps.eventSink` (`PostgresEventSink` for durable storage).
