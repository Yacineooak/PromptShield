/**
 * Minimal, bounded Server-Sent Events codec for OpenAI-compatible streams.
 */
export interface SSEEvent {
  event?: string;
  data: string;
}

const MAX_EVENT_BYTES = 1_000_000;

/** Parses an SSE byte stream into events. Throws if an event exceeds 1 MB. */
export async function* parseSSE(stream: ReadableStream<Uint8Array>): AsyncGenerator<SSEEvent> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (value) buffer += decoder.decode(value, { stream: true });
      if (done) buffer += decoder.decode();
      let sep: RegExpExecArray | null;
      const SEP = /\r?\n\r?\n/g;
      let consumed = 0;
      while ((sep = SEP.exec(buffer)) !== null) {
        const raw = buffer.slice(consumed, sep.index);
        consumed = sep.index + sep[0].length;
        const ev = parseEvent(raw);
        if (ev) yield ev;
      }
      buffer = buffer.slice(consumed);
      if (buffer.length > MAX_EVENT_BYTES) throw new Error("SSE event exceeds maximum size");
      if (done) {
        const ev = parseEvent(buffer);
        if (ev) yield ev;
        return;
      }
    }
  } finally {
    reader.releaseLock();
  }
}

function parseEvent(raw: string): SSEEvent | null {
  if (!raw.trim()) return null;
  const data: string[] = [];
  let event: string | undefined;
  for (const line of raw.split(/\r?\n/)) {
    if (line.startsWith(":")) continue; // comment / keep-alive
    const idx = line.indexOf(":");
    const field = idx < 0 ? line : line.slice(0, idx);
    const value = idx < 0 ? "" : line.slice(idx + 1).replace(/^ /, "");
    if (field === "data") data.push(value);
    else if (field === "event") event = value;
  }
  if (data.length === 0) return null;
  return { ...(event ? { event } : {}), data: data.join("\n") };
}

const encoder = new TextEncoder();

export function encodeSSE(data: unknown): Uint8Array {
  return encoder.encode(`data: ${typeof data === "string" ? data : JSON.stringify(data)}\n\n`);
}

export const SSE_DONE = encoder.encode("data: [DONE]\n\n");
