# @promptshield-js/fastify

Fastify plugin for [PromptShield](../../README.md).

```ts
import Fastify from "fastify";
import { promptShieldPlugin } from "@promptshield-js/fastify";

const app = Fastify();
await app.register(promptShieldPlugin, { config: { mode: "balanced" }, inspectResponse: true });
app.post("/v1/chat/completions", async (req) => callModel(req.body));
```

Options: `shield` / `config` / `deps`, `extract(request)`,
`onBlocked(request, reply, result)`, `inspectResponse`. The shield is exposed
as a Fastify decoration. Blocked requests receive an OpenAI-style 400.

Peer dependency: `fastify` ≥ 4.26. MIT licence.
