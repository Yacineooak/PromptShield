import type {
  ContentSource,
  InspectSegmentInput,
  InspectionResult,
  ToolCall,
} from "@promptshield-js/core";
import type { ChatCompletionRequest, ChatCompletionResponse, ChatMessage } from "./schema";

export interface NormalizeOptions {
  /**
   * Override provenance per message. Use this to mark RAG context that your
   * app places inside system/user messages as `retrieval` - PromptShield cannot
   * infer provenance from position.
   */
  sourceFor?: (message: ChatMessage, index: number) => ContentSource | undefined;
}

/** Maps provider roles to PromptShield sources. Unknown roles are treated as untrusted user content. */
export function roleToSource(role: string): ContentSource {
  switch (role) {
    case "system":
      return "system";
    case "developer":
      return "developer";
    case "assistant":
      return "assistant";
    case "tool":
    case "function":
      return "tool";
    default:
      return "user";
  }
}

function partText(part: Record<string, unknown>): string | null {
  if (part.type === "text" && typeof part.text === "string") return part.text;
  if (part.type === "input_text" && typeof part.text === "string") return part.text;
  return null;
}

/**
 * Converts chat messages into provenance-tagged segments. Each text part
 * becomes its own segment (metadata.messageIndex / partIndex) so sanitized
 * content can be written back precisely. Assistant tool-call arguments in the
 * history are inspected too - clients can forge them.
 */
export function messagesToSegments(
  messages: readonly ChatMessage[],
  options: NormalizeOptions = {},
): InspectSegmentInput[] {
  const toolNames = new Map<string, string>();
  const segments: InspectSegmentInput[] = [];
  messages.forEach((m, i) => {
    const source = options.sourceFor?.(m, i) ?? roleToSource(m.role);
    for (const tc of m.tool_calls ?? []) if (tc.id) toolNames.set(tc.id, tc.function.name);
    const meta = {
      messageIndex: i,
      role: m.role,
      ...(m.tool_call_id
        ? {
            toolCallId: m.tool_call_id,
            ...(toolNames.get(m.tool_call_id) ? { toolName: toolNames.get(m.tool_call_id) } : {}),
          }
        : {}),
    };
    if (typeof m.content === "string") {
      segments.push({ id: `m${i}`, content: m.content, source, metadata: meta });
    } else if (Array.isArray(m.content)) {
      m.content.forEach((p, j) => {
        const text = partText(p);
        if (text !== null)
          segments.push({
            id: `m${i}p${j}`,
            content: text,
            source,
            metadata: { ...meta, partIndex: j },
          });
      });
    }
    (m.tool_calls ?? []).forEach((tc, k) => {
      if (tc.function.arguments) {
        segments.push({
          id: `m${i}t${k}`,
          content: tc.function.arguments,
          source,
          metadata: { ...meta, toolName: tc.function.name, toolCallIndex: k },
        });
      }
    });
  });
  return segments;
}

/** Writes sanitized (redacted/quarantined) segment content back into a copy of the request. */
export function applySanitizedRequest<T extends ChatCompletionRequest>(
  request: T,
  result: InspectionResult,
): T {
  if (!result.sanitized.some((s) => s.modified)) return request;
  const messages = request.messages.map((m) => ({
    ...m,
    ...(Array.isArray(m.content) ? { content: m.content.map((p) => ({ ...p })) } : {}),
  }));
  for (const seg of result.segments) {
    if (!seg.enforcement.modified) continue;
    const mi = seg.metadata.messageIndex;
    if (typeof mi !== "number") continue;
    const msg = messages[mi];
    if (!msg) continue;
    const content = seg.enforcement.content;
    if (typeof seg.metadata.toolCallIndex === "number") {
      const tc = msg.tool_calls?.[seg.metadata.toolCallIndex];
      if (tc)
        msg.tool_calls = msg.tool_calls?.map((t, k) =>
          k === seg.metadata.toolCallIndex
            ? { ...t, function: { ...t.function, arguments: content } }
            : t,
        );
    } else if (typeof seg.metadata.partIndex === "number" && Array.isArray(msg.content)) {
      const part = msg.content[seg.metadata.partIndex];
      if (part) msg.content[seg.metadata.partIndex] = { ...part, text: content };
    } else {
      msg.content = content;
    }
  }
  return { ...request, messages };
}

export interface ResponseView {
  segments: InspectSegmentInput[];
  toolCalls: ToolCall[];
}

/** Extracts output segments (one per choice) and proposed tool calls. */
export function responseToSegments(response: ChatCompletionResponse): ResponseView {
  const segments: InspectSegmentInput[] = [];
  const toolCalls: ToolCall[] = [];
  response.choices.forEach((c, i) => {
    const idx = c.index ?? i;
    if (typeof c.message.content === "string" && c.message.content.length) {
      segments.push({
        id: `choice${idx}`,
        content: c.message.content,
        source: "assistant",
        metadata: { choiceIndex: idx },
      });
    }
    for (const tc of c.message.tool_calls ?? [])
      toolCalls.push({
        ...(tc.id ? { id: tc.id } : {}),
        name: tc.function.name,
        arguments: tc.function.arguments ?? "",
      });
  });
  return { segments, toolCalls };
}

/** Writes sanitized output back into a copy of the response. */
export function applySanitizedResponse<T extends ChatCompletionResponse>(
  response: T,
  result: InspectionResult,
): T {
  if (!result.sanitized.some((s) => s.modified)) return response;
  const byChoice = new Map<number, string>();
  for (const seg of result.segments)
    if (seg.enforcement.modified && typeof seg.metadata.choiceIndex === "number")
      byChoice.set(seg.metadata.choiceIndex, seg.enforcement.content);
  return {
    ...response,
    choices: response.choices.map((c, i) => {
      const content = byChoice.get(c.index ?? i);
      return content === undefined ? c : { ...c, message: { ...c.message, content } };
    }),
  };
}

/** OpenAI-style error body for blocked requests (SDKs surface it as a 400 BadRequestError). */
export function blockedErrorBody(
  result: Pick<InspectionResult, "requestId" | "action">,
  message: string,
  code = "promptshield_blocked",
): Record<string, unknown> {
  return {
    error: {
      message,
      type: "promptshield_policy_violation",
      code,
      param: null,
      request_id: result.requestId,
      action: result.action,
    },
  };
}
