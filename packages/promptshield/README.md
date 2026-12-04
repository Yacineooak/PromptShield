# promptshield-js

Security middleware for LLM applications. One install, every entry point:

```sh
npm install promptshield-js
```

| Import                       | For                                                                               |
| ---------------------------- | --------------------------------------------------------------------------------- |
| `promptshield-js`            | Core engine: `PromptShield`, inspection, policy, canaries, tool gateway           |
| `promptshield-js/express`    | `promptShieldMiddleware`                                                          |
| `promptshield-js/fastify`    | `promptShieldPlugin`                                                              |
| `promptshield-js/nestjs`     | `PromptShieldModule`, guard, interceptor, decorators                              |
| `promptshield-js/openai`     | `createGuardedFetch` for OpenAI-compatible SDKs (streams and tool calls included) |
| `promptshield-js/embeddings` | Local MiniLM embeddings (`@huggingface/transformers` peer, optional)              |

Framework packages are optional peers: install `express`, `fastify` or the
NestJS packages you use.

```ts
import express from "express";
import { PromptShield } from "promptshield-js";
import { promptShieldMiddleware } from "promptshield-js/express";

const shield = new PromptShield({ mode: "balanced" });
const app = express().use(express.json());
app.post("/chat", promptShieldMiddleware({ shield, inspectResponse: true }), handler);
```

See the [project README](../../README.md) for benchmarks, architecture and
security considerations. MIT licence.
