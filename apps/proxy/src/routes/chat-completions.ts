import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import type { ReadableStream as NodeWebReadableStream } from "node:stream/web";
import {
  newId,
  type InspectionResult,
  type PromptShield,
  type ToolCall,
} from "@promptshield-js/core";
import {
  applySanitizedRequest,
  applySanitizedResponse,
  blockedErrorBody,
  ChatCompletionRequestSchema,
  ChatCompletionResponseSchema,
  guardChatCompletionStream,
  messagesToSegments,
  responseToSegments,
} from "@promptshield-js/openai-compatible";
import type { Dispatcher } from "undici";
import type { ProxyConfig } from "../configuration/config";
import {
  clientDisconnectSignal,
  errorBody,
  HttpError,
  readJsonBody,
  sendJson,
} from "../server/http-utils";
import { forward, readLimited, UpstreamError } from "../upstream/upstream";

export interface ChatContext {
  config: ProxyConfig;
  shield: PromptShield;
  agent: Dispatcher;
  keyId: string;
  onUpstreamError: (kind: string) => void;
  onOutcome: (outcome: {
    requestId: string;
    action: string;
    blocked: boolean;
    phase: "request" | "response" | "stream";
  }) => void;
}

const UPSTREAM_STATUS: Record<UpstreamError["kind"], number> = {
  timeout: 504,
  network: 502,
  redirect: 502,
  too_large: 502,
  blocked_address: 502,
};

function blockMessage(result: InspectionResult): string {
  return (
    result.segments.find((s) => !s.decision.allowed)?.enforcement.message ??
    "Request blocked by security policy"
  );
}

/**
 * POST /v1/chat/completions - inspect → (optionally inject canary) → forward →
 * inspect output (JSON or SSE) → return a compatible response.
 */
export async function handleChatCompletions(
  req: IncomingMessage,
  res: ServerResponse,
  ctx: ChatContext,
): Promise<void> {
  const { config, shield } = ctx;
  const requestId = newId("req");
  res.setHeader("x-promptshield-request-id", requestId);
  const body = await readJsonBody(req, config.limits.maxBodyBytes);
  const parsed = ChatCompletionRequestSchema.safeParse(body);
  if (!parsed.success)
    throw new HttpError(
      400,
      "invalid_request_error",
      "Body is not a valid chat completion request",
    );

  const conversationHeader = req.headers["x-conversation-id"];
  const conversationId =
    typeof conversationHeader === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(conversationHeader)
      ? conversationHeader
      : undefined;
  const principal = { id: ctx.keyId };

  const inbound = await shield.inspect(
    { segments: messagesToSegments(parsed.data.messages) },
    { requestId, principal, ...(conversationId ? { conversationId } : {}) },
  );
  if (!inbound.allowed) {
    ctx.onOutcome({ requestId, action: inbound.action, blocked: true, phase: "request" });
    return sendJson(res, 400, blockedErrorBody(inbound, blockMessage(inbound)));
  }

  let outgoing = applySanitizedRequest(parsed.data, inbound);
  if (config.canary !== "none") {
    const { token } = await shield.issueCanary(requestId);
    outgoing = {
      ...outgoing,
      messages: shield.injectCanary(outgoing.messages, token, config.canary).messages,
    };
  }
  const stream = outgoing.stream === true;
  const signal = clientDisconnectSignal(req, res);

  let upstream;
  try {
    upstream = await forward(config.upstream, ctx.agent, {
      path: "/chat/completions",
      body: JSON.stringify(outgoing),
      signal,
      accept: stream ? "text/event-stream" : "application/json",
    });
  } catch (err) {
    if (err instanceof UpstreamError) {
      ctx.onUpstreamError(err.kind);
      return sendJson(
        res,
        UPSTREAM_STATUS[err.kind],
        errorBody(
          "upstream_error",
          err.kind === "timeout" ? "Upstream timed out" : "Upstream unavailable",
        ),
      );
    }
    throw err;
  }

  if (!upstream.ok) {
    ctx.onUpstreamError(`http_${upstream.status}`);
    // Pass the provider's error through (bounded); it never contains our credentials.
    const text = await readLimited(upstream, 64_000).catch(() => "");
    let payload: unknown;
    try {
      payload = JSON.parse(text);
    } catch {
      payload = errorBody("upstream_error", `Upstream returned HTTP ${upstream.status}`);
    }
    return sendJson(res, upstream.status >= 500 ? 502 : upstream.status, payload);
  }

  const validateToolCalls = config.tools
    ? async (calls: ToolCall[]) =>
        Promise.all(
          calls.map((c) =>
            shield.validateToolCall(c, { requestId, principal, taint: shield.taintFrom(inbound) }),
          ),
        )
    : undefined;

  if (stream) {
    if (
      !upstream.body ||
      !String(upstream.headers.get("content-type") ?? "").includes("text/event-stream")
    ) {
      ctx.onUpstreamError("malformed");
      return sendJson(
        res,
        502,
        errorBody("upstream_error", "Upstream did not return an event stream"),
      );
    }
    const guard = shield.createStreamGuard({
      requestId,
      ...(conversationId ? { conversationId } : {}),
    });
    const { stream: guarded, outcome } = guardChatCompletionStream(
      upstream.body as unknown as ReadableStream<Uint8Array>,
      guard,
      { requestId, ...(validateToolCalls ? { validateToolCalls } : {}) },
    );
    res.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
      "x-promptshield-request-id": requestId,
    });
    Readable.fromWeb(guarded as unknown as NodeWebReadableStream<Uint8Array>).pipe(res);
    void outcome.then((o) =>
      ctx.onOutcome({
        requestId,
        action: o.blocked ? "block" : "allow",
        blocked: o.blocked,
        phase: "stream",
      }),
    );
    return;
  }

  let text: string;
  try {
    text = await readLimited(upstream, config.limits.maxResponseBytes);
  } catch (err) {
    if (err instanceof UpstreamError) ctx.onUpstreamError(err.kind);
    return sendJson(
      res,
      502,
      errorBody("upstream_error", "Upstream response too large or interrupted"),
    );
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    ctx.onUpstreamError("malformed");
    return sendJson(res, 502, errorBody("upstream_error", "Upstream returned malformed JSON"));
  }
  const response = ChatCompletionResponseSchema.safeParse(json);
  if (!response.success) {
    ctx.onUpstreamError("malformed");
    return sendJson(
      res,
      502,
      errorBody("upstream_error", "Upstream returned an unexpected response shape"),
    );
  }

  const view = responseToSegments(response.data);
  const outbound = await shield.inspectOutput(view.segments, {
    requestId,
    ...(conversationId ? { conversationId } : {}),
  });
  const toolDecisions =
    validateToolCalls && view.toolCalls.length ? await validateToolCalls(view.toolCalls) : [];
  const toolBlocked = toolDecisions.find((d) => d.decision !== "allow");

  if (!outbound.allowed || toolBlocked) {
    ctx.onOutcome({
      requestId,
      action: toolBlocked ? "block_tool" : outbound.action,
      blocked: true,
      phase: "response",
    });
    if (config.outputBlockMode === "error") {
      return sendJson(
        res,
        502,
        blockedErrorBody(
          outbound,
          toolBlocked
            ? `Tool call "${toolBlocked.toolName}" was ${toolBlocked.decision === "deny" ? "denied" : "held for approval"}`
            : "Response withheld by security policy",
          toolBlocked ? "promptshield_tool_blocked" : "promptshield_output_blocked",
        ),
      );
    }
    // Client-compatible withholding: same shape, content replaced, finish_reason content_filter.
    const withheld = {
      ...response.data,
      choices: response.data.choices.map((c) => ({
        ...c,
        message: { role: "assistant", content: shield.config.enforcement.blockMessage },
        finish_reason: "content_filter",
      })),
      promptshield: {
        blocked: true,
        request_id: requestId,
        ...(toolBlocked ? { tool: toolBlocked.toolName, decision: toolBlocked.decision } : {}),
      },
    };
    return sendJson(res, 200, withheld);
  }
  ctx.onOutcome({ requestId, action: outbound.action, blocked: false, phase: "response" });
  return sendJson(res, 200, applySanitizedResponse(response.data, outbound));
}
