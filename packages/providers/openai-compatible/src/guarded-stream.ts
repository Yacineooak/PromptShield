import type { StreamFinal, StreamGuard, ToolCall, ToolCallDecision } from "@promptshield-js/core";
import { ChatCompletionChunkSchema, type ChatCompletionChunk } from "./schema";
import { encodeSSE, parseSSE, SSE_DONE } from "./sse";

export interface GuardedStreamOptions {
  /** Validates the complete set of tool calls before any is released. */
  validateToolCalls?: (calls: ToolCall[]) => Promise<ToolCallDecision[]>;
  requestId?: string;
}

export interface GuardedStreamOutcome {
  blocked: boolean;
  reason?: "content" | "tool_call" | "upstream_error";
  /** Text released before a block (partial response delivered to the client). */
  releasedChars: number;
  postHoc: boolean;
  final?: StreamFinal;
  toolDecisions: ToolCallDecision[];
  usage?: unknown;
}

interface ToolDelta {
  id?: string;
  name: string;
  arguments: string;
}

type Template = Pick<ChatCompletionChunk, "id" | "object" | "created" | "model">;

function chunkWith(
  template: Template,
  choice: Record<string, unknown>,
  extra: Record<string, unknown> = {},
): Uint8Array {
  return encodeSSE({
    ...template,
    object: template.object ?? "chat.completion.chunk",
    choices: [{ index: 0, ...choice }],
    ...extra,
  });
}

/**
 * Wraps an upstream OpenAI-compatible SSE stream with a StreamGuard.
 *
 * Content deltas are re-chunked from guard releases; tool-call deltas are
 * buffered and validated as a whole before release. Partial-response policy:
 * if a violation is detected mid-stream, forwarding stops, a final chunk with
 * `finish_reason: "content_filter"` and a `promptshield` object is emitted,
 * then `[DONE]`. Text already released stays with the client (bounded by the
 * guard's holdback) - reported via `outcome.releasedChars` / `postHoc`.
 *
 * Backpressure: the upstream is read only when the downstream pulls.
 */
export function guardChatCompletionStream(
  upstream: ReadableStream<Uint8Array>,
  guard: StreamGuard,
  options: GuardedStreamOptions = {},
): { stream: ReadableStream<Uint8Array>; outcome: Promise<GuardedStreamOutcome> } {
  const events = parseSSE(upstream)[Symbol.asyncIterator]();
  let template: Template = { object: "chat.completion.chunk" };
  const tools = new Map<number, ToolDelta>();
  let finishReason: string | null = null;
  let usage: unknown;
  let roleSent = false;
  let done = false;
  let resolveOutcome!: (o: GuardedStreamOutcome) => void;
  const outcome = new Promise<GuardedStreamOutcome>((r) => (resolveOutcome = r));

  const terminate = (
    controller: ReadableStreamDefaultController<Uint8Array>,
    reason: GuardedStreamOutcome["reason"],
    extra: Partial<GuardedStreamOutcome> = {},
  ): void => {
    controller.enqueue(
      chunkWith(
        template,
        { delta: {}, finish_reason: "content_filter" },
        {
          promptshield: {
            blocked: true,
            reason,
            ...(options.requestId ? { request_id: options.requestId } : {}),
          },
        },
      ),
    );
    controller.enqueue(SSE_DONE);
    controller.close();
    done = true;
    resolveOutcome({
      blocked: true,
      ...(reason ? { reason } : {}),
      releasedChars: guard.releasedChars,
      postHoc: extra.postHoc ?? false,
      toolDecisions: extra.toolDecisions ?? [],
      ...(extra.final ? { final: extra.final } : {}),
      ...(usage !== undefined ? { usage } : {}),
    });
    void upstream.cancel().catch(() => undefined);
  };

  const finish = async (controller: ReadableStreamDefaultController<Uint8Array>): Promise<void> => {
    const final = await guard.end();
    if (final.blocked) return terminate(controller, "content", { postHoc: final.postHoc, final });
    if (final.release)
      controller.enqueue(
        chunkWith(template, { delta: { content: final.release }, finish_reason: null }),
      );

    let toolDecisions: ToolCallDecision[] = [];
    if (tools.size) {
      const calls: ToolCall[] = [...tools.values()].map((t) => ({
        ...(t.id ? { id: t.id } : {}),
        name: t.name,
        arguments: t.arguments,
      }));
      if (options.validateToolCalls) {
        toolDecisions = await options.validateToolCalls(calls);
        if (toolDecisions.some((d) => d.decision !== "allow"))
          return terminate(controller, "tool_call", { final, toolDecisions });
      }
      controller.enqueue(
        chunkWith(template, {
          delta: {
            tool_calls: [...tools.entries()].map(([index, t]) => ({
              index,
              ...(t.id ? { id: t.id } : {}),
              type: "function",
              function: { name: t.name, arguments: t.arguments },
            })),
          },
          finish_reason: null,
        }),
      );
    }
    controller.enqueue(chunkWith(template, { delta: {}, finish_reason: finishReason ?? "stop" }));
    if (usage !== undefined) controller.enqueue(encodeSSE({ ...template, choices: [], usage }));
    controller.enqueue(SSE_DONE);
    controller.close();
    done = true;
    resolveOutcome({
      blocked: false,
      releasedChars: guard.releasedChars,
      postHoc: final.postHoc,
      final,
      toolDecisions,
      ...(usage !== undefined ? { usage } : {}),
    });
  };

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (done) return;
      try {
        // Process upstream events until something is enqueued or the stream ends.
        for (;;) {
          const next = await events.next();
          if (next.done || next.value.data.trim() === "[DONE]") return await finish(controller);
          const parsed = ChatCompletionChunkSchema.safeParse(JSON.parse(next.value.data));
          if (!parsed.success) throw new Error("malformed upstream chunk");
          const chunk = parsed.data;
          template = {
            id: chunk.id ?? template.id,
            object: "chat.completion.chunk",
            created: chunk.created ?? template.created,
            model: chunk.model ?? template.model,
          };
          if (chunk.usage !== undefined && chunk.usage !== null) usage = chunk.usage;
          let enqueued = false;
          for (const choice of chunk.choices) {
            if ((choice.index ?? 0) !== 0) continue; // n>1 streaming is not supported by the guard
            const delta = choice.delta ?? {};
            if (delta.role && !roleSent) {
              controller.enqueue(
                chunkWith(template, { delta: { role: delta.role }, finish_reason: null }),
              );
              roleSent = true;
              enqueued = true;
            }
            for (const tc of delta.tool_calls ?? []) {
              const idx = tc.index ?? 0;
              const cur = tools.get(idx) ?? { name: "", arguments: "" };
              if (tc.id) cur.id = tc.id;
              if (tc.function?.name) cur.name += tc.function.name;
              if (tc.function?.arguments) cur.arguments += tc.function.arguments;
              if (cur.arguments.length > 1_000_000)
                throw new Error("tool call arguments exceed limit");
              tools.set(idx, cur);
            }
            if (delta.content) {
              const step = await guard.push(delta.content);
              if (step.blocked) return terminate(controller, "content");
              if (step.release) {
                controller.enqueue(
                  chunkWith(template, { delta: { content: step.release }, finish_reason: null }),
                );
                enqueued = true;
              }
            }
            if (choice.finish_reason) finishReason = choice.finish_reason;
          }
          if (enqueued) return;
        }
      } catch {
        if (!done) terminate(controller, "upstream_error");
      }
    },
    async cancel() {
      done = true;
      await upstream.cancel().catch(() => undefined);
      resolveOutcome({
        blocked: false,
        releasedChars: guard.releasedChars,
        postHoc: false,
        toolDecisions: [],
      });
    },
  });
  return { stream, outcome };
}
