import {
  PromptShieldBlockedError,
  newId,
  type CanaryInjectionStrategy,
  type InspectionResult,
  type PromptShield,
  type Principal,
  type ToolCallDecision,
} from "@promptshield-js/core";
import { guardChatCompletionStream } from "./guarded-stream";
import {
  applySanitizedRequest,
  applySanitizedResponse,
  blockedErrorBody,
  messagesToSegments,
  responseToSegments,
  type NormalizeOptions,
} from "./normalize";
import { ChatCompletionRequestSchema, ChatCompletionResponseSchema } from "./schema";

export interface GuardedFetchOptions extends NormalizeOptions {
  /** Underlying fetch (default: globalThis.fetch). */
  fetch?: typeof fetch;
  /** `throw` (default) raises PromptShieldBlockedError; `response` returns an OpenAI-style 400. */
  onBlocked?: "throw" | "response";
  /** Opt-in canary injection into the outgoing request (recorded in the result). */
  canary?: CanaryInjectionStrategy;
  inspectResponse?: boolean;
  /** Validate proposed tool calls with the shield's tool gateway (requires deps.tools). */
  validateToolCalls?: boolean;
  conversationId?: (request: Request) => string | undefined;
  principal?: (request: Request) => Principal | undefined;
  /** Observe inspection results (logging, metrics, UI). */
  onInspection?: (event: {
    phase: "request" | "response";
    result: InspectionResult;
    requestId: string;
  }) => void;
}

function isChatCompletions(url: string): boolean {
  try {
    return new URL(url).pathname.replace(/\/+$/, "").endsWith("/chat/completions");
  } catch {
    return false;
  }
}

function blockedResponse(result: InspectionResult, message: string, code?: string): Response {
  return Response.json(blockedErrorBody(result, message, code), { status: 400 });
}

/**
 * A drop-in `fetch` that protects OpenAI-compatible chat completion calls.
 * Works with SDKs that accept a custom fetch:
 *
 * ```ts
 * const client = new OpenAI({ fetch: createGuardedFetch(shield) });
 * ```
 *
 * Non-chat requests pass through untouched.
 */
export function createGuardedFetch(
  shield: PromptShield,
  options: GuardedFetchOptions = {},
): typeof fetch {
  const base = options.fetch ?? globalThis.fetch;
  const onBlocked = options.onBlocked ?? "throw";

  const blocked = (result: InspectionResult, message: string, code?: string): Response => {
    if (onBlocked === "throw") {
      throw new PromptShieldBlockedError({
        requestId: result.requestId,
        action: result.action,
        categories: result.risk.categories,
        score: result.risk.score,
        message,
      });
    }
    return blockedResponse(result, message, code);
  };

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    if (request.method !== "POST" || !isChatCompletions(request.url)) return base(input, init);

    let body: unknown;
    try {
      body = await request.clone().json();
    } catch {
      return base(input, init);
    }
    const parsed = ChatCompletionRequestSchema.safeParse(body);
    if (!parsed.success) return base(input, init);

    const requestId = newId("req");
    const conversationId = options.conversationId?.(request);
    const principal = options.principal?.(request);
    const inbound = await shield.inspect(
      { segments: messagesToSegments(parsed.data.messages, options) },
      {
        requestId,
        ...(conversationId ? { conversationId } : {}),
        ...(principal ? { principal } : {}),
      },
    );
    options.onInspection?.({ phase: "request", result: inbound, requestId });
    if (!inbound.allowed)
      return blocked(
        inbound,
        inbound.segments.find((s) => !s.decision.allowed)?.enforcement.message ??
          "Request blocked by security policy",
      );

    let outgoing = applySanitizedRequest(parsed.data, inbound);
    if (options.canary && options.canary !== "none") {
      const { token } = await shield.issueCanary(requestId);
      outgoing = {
        ...outgoing,
        messages: shield.injectCanary(outgoing.messages, token, options.canary).messages,
      };
    }

    const headers = new Headers(request.headers);
    headers.delete("content-length");
    const response = await base(request.url, {
      method: "POST",
      headers,
      body: JSON.stringify(outgoing),
      signal: request.signal,
    });
    if (!response.ok || options.inspectResponse === false || !response.body) return response;

    const validate = options.validateToolCalls
      ? async (
          calls: Parameters<PromptShield["validateToolCall"]>[0][],
        ): Promise<ToolCallDecision[]> =>
          Promise.all(
            calls.map((c) =>
              shield.validateToolCall(c, {
                requestId,
                taint: shield.taintFrom(inbound),
                ...(principal ? { principal } : {}),
              }),
            ),
          )
      : undefined;

    if (outgoing.stream) {
      const guard = shield.createStreamGuard({
        requestId,
        ...(conversationId ? { conversationId } : {}),
      });
      const { stream } = guardChatCompletionStream(response.body, guard, {
        requestId,
        ...(validate ? { validateToolCalls: validate } : {}),
      });
      const h = new Headers(response.headers);
      h.delete("content-length");
      return new Response(stream, { status: response.status, headers: h });
    }

    const json = ChatCompletionResponseSchema.safeParse(await response.json().catch(() => null));
    if (!json.success)
      return Response.json(
        { error: { message: "Malformed upstream response", type: "promptshield_upstream_error" } },
        { status: 502 },
      );
    const view = responseToSegments(json.data);
    const outbound = await shield.inspectOutput(view.segments, {
      requestId,
      ...(conversationId ? { conversationId } : {}),
    });
    options.onInspection?.({ phase: "response", result: outbound, requestId });
    if (!outbound.allowed)
      return blocked(
        outbound,
        "Response withheld by security policy",
        "promptshield_output_blocked",
      );
    if (validate && view.toolCalls.length) {
      const decisions = await validate(view.toolCalls);
      const bad = decisions.find((d) => d.decision !== "allow");
      if (bad)
        return blocked(
          outbound,
          `Tool call "${bad.toolName}" ${bad.decision === "deny" ? "denied" : "requires approval"} by security policy`,
          bad.decision === "deny" ? "promptshield_tool_denied" : "promptshield_approval_required",
        );
    }
    const h = new Headers(response.headers);
    h.delete("content-length");
    return Response.json(applySanitizedResponse(json.data, outbound), {
      status: response.status,
      headers: h,
    });
  };
}
