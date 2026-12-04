# @promptshield-js/express

Express middleware for [PromptShield](../../README.md).

```ts
import express from "express";
import { PromptShield } from "@promptshield-js/core";
import { promptShieldMiddleware } from "@promptshield-js/express";

const shield = new PromptShield({ mode: "balanced" });
const app = express();
app.use(express.json({ limit: "1mb" }));

app.post(
  "/v1/chat/completions",
  promptShieldMiddleware({ shield, inspectResponse: true }),
  async (req, res) => {
    res.json(await callModel(req.body)); // req.body is sanitized; req.promptshield holds the result
  },
);
```

| Option                                                      | Default                                                                      |                                                                                                |
| ----------------------------------------------------------- | ---------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `shield` / `config` / `deps`                                |                                                                              | Reuse a shield (recommended) or build one                                                      |
| `extract(req)`                                              | OpenAI `messages`, then `prompt`/`input`/`query`/`question`/`message`/`text` | Return segments, or `null` to skip                                                             |
| `inspectResponse`                                           | `false`                                                                      | Inspect `res.json()` bodies (OpenAI completions and `{ output \| text \| answer \| content }`) |
| `applySanitized`                                            | `true`                                                                       | Rewrite `req.body` with redacted content                                                       |
| `onBlocked(req, res, result)`                               | OpenAI-style 400                                                             | Custom blocked response                                                                        |
| `onError`                                                   | `"fail-closed"` (500)                                                        | Behaviour when inspection itself throws                                                        |
| `requestIdHeader`, `conversationIdHeader`, `principal(req)` |                                                                              | Correlation and per-caller policy                                                              |

Peer dependency: `express` ≥ 4.18. MIT licence.
