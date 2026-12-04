import {
  PromptShield,
  type InspectionResult,
  type InspectSegmentInput,
  type Principal,
  type PromptShieldConfigInput,
  type PromptShieldDependencies,
} from "@promptshield-js/core";
import {
  applySanitizedRequest,
  applySanitizedResponse,
  blockedErrorBody,
  ChatCompletionRequestSchema,
  ChatCompletionResponseSchema,
  messagesToSegments,
  responseToSegments,
  type NormalizeOptions,
} from "@promptshield-js/openai-compatible";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";

export interface PromptShieldFastifyOptions extends NormalizeOptions {
  shield?: PromptShield;
  config?: PromptShieldConfigInput;
  deps?: PromptShieldDependencies;
  extract?: (request: FastifyRequest) => InspectSegmentInput[] | null | undefined;
  principal?: (request: FastifyRequest) => Principal | undefined;
  conversationIdHeader?: string;
  onBlocked?: (request: FastifyRequest, reply: FastifyReply, result: InspectionResult) => unknown;
  applySanitized?: boolean;
  /** Inspect OpenAI-compatible JSON responses in an onSend hook. */
  inspectResponse?: boolean;
}

declare module "fastify" {
  interface FastifyInstance {
    promptshield: PromptShield;
  }
  interface FastifyRequest {
    promptshield: InspectionResult | null;
  }
}

function extractDefault(body: unknown, options: NormalizeOptions): InspectSegmentInput[] | null {
  const chat = ChatCompletionRequestSchema.safeParse(body);
  if (chat.success) return messagesToSegments(chat.data.messages, options);
  if (body && typeof body === "object") {
    for (const k of ["prompt", "input", "query", "question", "message"]) {
      const v = (body as Record<string, unknown>)[k];
      if (typeof v === "string") return [{ id: k, content: v, source: "user" }];
    }
  }
  return null;
}

/**
 * Fastify plugin (not encapsulated, like fastify-plugin, so hooks apply to
 * every route registered after it).
 */
async function plugin(
  fastify: FastifyInstance,
  options: PromptShieldFastifyOptions,
): Promise<void> {
  const shield = options.shield ?? new PromptShield(options.config ?? {}, options.deps ?? {});
  const convHeader = (options.conversationIdHeader ?? "x-conversation-id").toLowerCase();
  fastify.decorate("promptshield", shield);
  fastify.decorateRequest("promptshield", null);

  fastify.addHook("preHandler", async (request, reply) => {
    const segments = options.extract
      ? options.extract(request)
      : extractDefault(request.body, options);
    if (!segments?.length) return;
    const conv = request.headers[convHeader];
    const conversationId = typeof conv === "string" ? conv.slice(0, 128) : undefined;
    const principal = options.principal?.(request);
    const result = await shield.inspect(
      { segments },
      {
        requestId: String(request.id),
        ...(conversationId ? { conversationId } : {}),
        ...(principal ? { principal } : {}),
      },
    );
    request.promptshield = result;
    void reply.header("x-promptshield-request-id", result.requestId);
    if (!result.allowed) {
      if (options.onBlocked) return options.onBlocked(request, reply, result);
      const message =
        result.segments.find((s) => !s.decision.allowed)?.enforcement.message ??
        "Request blocked by security policy";
      return reply.code(400).send(blockedErrorBody(result, message));
    }
    if (options.applySanitized !== false && result.sanitized.some((s) => s.modified)) {
      const chat = ChatCompletionRequestSchema.safeParse(request.body);
      if (chat.success) request.body = applySanitizedRequest(chat.data, result);
    }
    return undefined;
  });

  if (options.inspectResponse) {
    fastify.addHook("onSend", async (request, reply, payload) => {
      if (
        typeof payload !== "string" ||
        !String(reply.getHeader("content-type") ?? "").includes("application/json")
      )
        return payload;
      let body: unknown;
      try {
        body = JSON.parse(payload);
      } catch {
        return payload;
      }
      const chat = ChatCompletionResponseSchema.safeParse(body);
      if (!chat.success) return payload;
      const out = await shield.inspectOutput(responseToSegments(chat.data).segments, {
        requestId: request.promptshield?.requestId ?? String(request.id),
      });
      if (!out.allowed) {
        void reply.code(502);
        return JSON.stringify(
          blockedErrorBody(
            out,
            "Response withheld by security policy",
            "promptshield_output_blocked",
          ),
        );
      }
      return JSON.stringify(applySanitizedResponse(chat.data, out));
    });
  }
}

// Equivalent of fastify-plugin: skip encapsulation so decorators/hooks are shared.
(plugin as unknown as Record<symbol, boolean>)[Symbol.for("skip-override")] = true;
(plugin as unknown as Record<symbol, string>)[Symbol.for("fastify.display-name")] = "promptshield";

export const promptShieldPlugin = plugin;
export default plugin;
export { PromptShield };
