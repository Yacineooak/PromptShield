import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { noopLogger } from "@promptshield-js/core";
import { generateApiKey } from "../src/authentication/api-keys";
import { loadConfig, type ProxyConfig } from "../src/configuration/config";
import { createProxyApp, type ProxyApp, type ProxyDeps } from "../src/server/app";

export interface Captured {
  body: { messages: Array<{ role: string; content: string }>; stream?: boolean };
  authorization: string | undefined;
}

export type UpstreamHandler = (
  captured: Captured,
  res: ServerResponse,
  req: IncomingMessage,
) => void | Promise<void>;

/** A local OpenAI-compatible mock upstream. */
export async function startUpstream(handler: UpstreamHandler): Promise<{
  url: string;
  server: Server;
  calls: Captured[];
  setHandler: (h: UpstreamHandler) => void;
}> {
  const calls: Captured[] = [];
  let current = handler;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const captured: Captured = {
        body: JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as Captured["body"],
        authorization: req.headers.authorization,
      };
      calls.push(captured);
      void current(captured, res, req);
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}/v1`, server, calls, setHandler: (h) => (current = h) };
}

export function completion(res: ServerResponse, content: string): void {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(
    JSON.stringify({
      id: "cmpl-1",
      object: "chat.completion",
      created: 1,
      model: "mock",
      choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }],
      usage: { prompt_tokens: 3, completion_tokens: 3, total_tokens: 6 },
    }),
  );
}

export function streamCompletion(res: ServerResponse, pieces: string[]): void {
  res.writeHead(200, { "content-type": "text/event-stream" });
  const send = (o: unknown): boolean => res.write(`data: ${JSON.stringify(o)}\n\n`);
  send({
    id: "c",
    object: "chat.completion.chunk",
    created: 1,
    model: "mock",
    choices: [{ index: 0, delta: { role: "assistant" }, finish_reason: null }],
  });
  for (const p of pieces)
    send({
      id: "c",
      object: "chat.completion.chunk",
      created: 1,
      model: "mock",
      choices: [{ index: 0, delta: { content: p }, finish_reason: null }],
    });
  send({
    id: "c",
    object: "chat.completion.chunk",
    created: 1,
    model: "mock",
    choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
  });
  res.end("data: [DONE]\n\n");
}

export interface TestProxy {
  app: ProxyApp;
  base: string;
  key: string;
  adminKey: string;
  config: ProxyConfig;
}

export async function startProxy(
  upstreamUrl: string,
  env: Record<string, string> = {},
  deps: ProxyDeps = {},
): Promise<TestProxy> {
  const client = generateApiKey("client-1");
  const admin = generateApiKey("admin-1");
  const config = loadConfig({
    PROMPTSHIELD_HOST: "127.0.0.1",
    PROMPTSHIELD_PORT: "0",
    PROMPTSHIELD_UPSTREAM_URL: upstreamUrl,
    PROMPTSHIELD_UPSTREAM_API_KEY: "upstream-server-secret",
    PROMPTSHIELD_ALLOW_PRIVATE_UPSTREAM: "true",
    PROMPTSHIELD_API_KEYS: client.configEntry,
    PROMPTSHIELD_ADMIN_KEYS: admin.configEntry,
    PROMPTSHIELD_MODE: "fast",
    PROMPTSHIELD_LOG_LEVEL: "silent",
    PROMPTSHIELD_SHUTDOWN_GRACE_MS: "500",
    ...env,
  });
  const app = createProxyApp(config, { logger: noopLogger, ...deps });
  const { port } = await app.listen();
  return { app, base: `http://127.0.0.1:${port}`, key: client.key, adminKey: admin.key, config };
}

export function chat(
  p: TestProxy,
  messages: unknown[],
  extra: Record<string, unknown> = {},
  key = p.key,
): Promise<Response> {
  return fetch(`${p.base}/v1/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
    body: JSON.stringify({ model: "mock", messages, ...extra }),
  });
}
