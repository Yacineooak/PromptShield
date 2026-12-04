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
import type { NextFunction, Request, RequestHandler, Response } from "express";

export interface PromptShieldMiddlewareOptions extends NormalizeOptions {
  /** Use an existing shield (recommended: share one instance across routes). */
  shield?: PromptShield;
  config?: PromptShieldConfigInput;
  deps?: PromptShieldDependencies;
  /** Custom extraction. Return null/undefined to skip inspection for this request. */
  extract?: (req: Request) => InspectSegmentInput[] | null | undefined;
  requestIdHeader?: string;
  conversationIdHeader?: string;
  principal?: (req: Request) => Principal | undefined;
  /** Custom blocked response. Default: OpenAI-style 400 JSON. */
  onBlocked?: (req: Request, res: Response, result: InspectionResult) => void;
  /** Rewrite `req.body` with sanitized (redacted) content. Default true. */
  applySanitized?: boolean;
  /**
   * Inspect JSON responses sent with `res.json()`. `true` handles
   * OpenAI-compatible bodies and `{ output | text | answer | content }` strings.
   */
  inspectResponse?: boolean | { extract: (body: unknown) => string | null | undefined };
  /** Behaviour when inspection itself throws. Default "fail-closed" (500). */
  onError?: "fail-closed" | "fail-open";
}

declare module "express-serve-static-core" {
  interface Request {
    promptshield?: InspectionResult;
  }
}

const TEXT_KEYS = ["prompt", "input", "query", "question", "message", "text"] as const;

/** Default extraction: OpenAI-compatible `messages`, then common single-field shapes. */
export function defaultExtract(
  body: unknown,
  options: NormalizeOptions = {},
): InspectSegmentInput[] | null {
  if (!body || typeof body !== "object") return null;
  const chat = ChatCompletionRequestSchema.safeParse(body);
  if (chat.success) return messagesToSegments(chat.data.messages, options);
  const b = body as Record<string, unknown>;
  if (Array.isArray(b.messages)) {
    const msgs = b.messages.filter(
      (m): m is { role: string; content: string } =>
        !!m &&
        typeof m === "object" &&
        typeof (m as { content?: unknown }).content === "string" &&
        typeof (m as { role?: unknown }).role === "string",
    );
    if (msgs.length) return messagesToSegments(msgs, options);
  }
  for (const k of TEXT_KEYS) {
    const v = b[k];
    if (typeof v === "string") return [{ id: k, content: v, source: "user" }];
    if (Array.isArray(v) && v.every((x) => typeof x === "string"))
      return v.map((content: string, i) => ({ id: `${k}${i}`, content, source: "user" as const }));
  }
  return null;
}

function defaultResponseText(body: unknown): string | null {
  if (!body || typeof body !== "object") return null;
  for (const k of ["output", "text", "answer", "content", "completion"]) {
    const v = (body as Record<string, unknown>)[k];
    if (typeof v === "string") return v;
  }
  return null;
}

/**
 * Express middleware. Requires a JSON body parser (`express.json()`) before it.
 *
 * ```ts
 * app.use(express.json());
 * app.use(promptShieldMiddleware({ config: { mode: "balanced" } }));
 * ```
 */
export function promptShieldMiddleware(
  options: PromptShieldMiddlewareOptions = {},
): RequestHandler {
  const shield = options.shield ?? new PromptShield(options.config ?? {}, options.deps ?? {});
  const ridHeader = (options.requestIdHeader ?? "x-request-id").toLowerCase();
  const convHeader = (options.conversationIdHeader ?? "x-conversation-id").toLowerCase();

  const handler = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const body: unknown = req.body;
    const segments = options.extract ? options.extract(req) : defaultExtract(body, options);
    if (!segments || segments.length === 0) return next();

    const incomingId = req.get(ridHeader);
    const requestId =
      incomingId && /^[A-Za-z0-9._:-]{1,128}$/.test(incomingId) ? incomingId : undefined;
    const conversationId = req.get(convHeader)?.slice(0, 128);
    const principal = options.principal?.(req);
    const result = await shield.inspect(
      { segments },
      {
        ...(requestId ? { requestId } : {}),
        ...(conversationId ? { conversationId } : {}),
        ...(principal ? { principal } : {}),
      },
    );
    req.promptshield = result;
    res.setHeader("x-promptshield-request-id", result.requestId);

    if (!result.allowed) {
      if (options.onBlocked) return options.onBlocked(req, res, result);
      const message =
        result.segments.find((s) => !s.decision.allowed)?.enforcement.message ??
        "Request blocked by security policy";
      res.status(400).json(blockedErrorBody(result, message));
      return;
    }

    if (options.applySanitized !== false && result.sanitized.some((s) => s.modified)) {
      const chat = ChatCompletionRequestSchema.safeParse(body);
      if (chat.success) req.body = applySanitizedRequest(chat.data, result);
      else if (body && typeof body === "object") {
        const copy = { ...(body as Record<string, unknown>) };
        for (const s of result.sanitized) if (s.modified && s.id in copy) copy[s.id] = s.content;
        req.body = copy;
      }
    }

    if (options.inspectResponse) {
      const extract =
        typeof options.inspectResponse === "object" ? options.inspectResponse.extract : undefined;
      const originalJson = res.json.bind(res);
      res.json = ((payload: unknown) => {
        void (async () => {
          try {
            const chat = ChatCompletionResponseSchema.safeParse(payload);
            if (!extract && chat.success) {
              const view = responseToSegments(chat.data);
              const out = await shield.inspectOutput(view.segments, {
                requestId: result.requestId,
              });
              if (!out.allowed)
                return void res
                  .status(502)
                  .send(
                    JSON.stringify(
                      blockedErrorBody(
                        out,
                        "Response withheld by security policy",
                        "promptshield_output_blocked",
                      ),
                    ),
                  );
              return void originalJson(applySanitizedResponse(chat.data, out));
            }
            const text = (extract ?? defaultResponseText)(payload);
            if (typeof text !== "string") return void originalJson(payload);
            const out = await shield.inspectOutput(text, { requestId: result.requestId });
            if (!out.allowed)
              return void res
                .status(502)
                .send(
                  JSON.stringify(
                    blockedErrorBody(
                      out,
                      "Response withheld by security policy",
                      "promptshield_output_blocked",
                    ),
                  ),
                );
            if (!out.sanitized[0]?.modified) return void originalJson(payload);
            const sanitizedText = out.sanitized[0].content;
            const replaced =
              payload && typeof payload === "object"
                ? Object.fromEntries(
                    Object.entries(payload as Record<string, unknown>).map(([k, v]) => [
                      k,
                      v === text ? sanitizedText : v,
                    ]),
                  )
                : sanitizedText;
            return void originalJson(replaced);
          } catch {
            if (!res.headersSent)
              res.status(500).send(
                JSON.stringify({
                  error: { message: "Response inspection failed", type: "promptshield_error" },
                }),
              );
          }
        })();
        return res;
      }) as Response["json"];
    }
    next();
  };

  return (req, res, next) => {
    handler(req, res, next).catch((err: unknown) => {
      if (options.onError === "fail-open") return next();
      next(err);
    });
  };
}

export { PromptShield };
