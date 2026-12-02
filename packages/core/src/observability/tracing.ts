/**
 * Minimal tracing contract, structurally compatible with the OpenTelemetry
 * API (`trace.getTracer(...)` returns an object satisfying TracerLike), so the
 * core does not depend on @opentelemetry/api. Spans never carry content.
 */
export type AttributeValue = string | number | boolean;

export interface SpanLike {
  setAttribute(key: string, value: AttributeValue): unknown;
  setStatus?(status: { code: number; message?: string }): unknown;
  recordException?(exception: Error): unknown;
  end(): void;
}

export interface TracerLike {
  startSpan(name: string, options?: { attributes?: Record<string, AttributeValue> }): SpanLike;
}

const noopSpan: SpanLike = {
  setAttribute: () => undefined,
  end: () => undefined,
};

export const noopTracer: TracerLike = {
  startSpan: () => noopSpan,
};

/** OTel SpanStatusCode values. */
const STATUS_OK = 1;
const STATUS_ERROR = 2;

export async function withSpan<T>(
  tracer: TracerLike,
  name: string,
  attributes: Record<string, AttributeValue>,
  fn: (span: SpanLike) => Promise<T>,
): Promise<T> {
  const span = tracer.startSpan(name, { attributes });
  try {
    const result = await fn(span);
    span.setStatus?.({ code: STATUS_OK });
    return result;
  } catch (err) {
    span.setStatus?.({
      code: STATUS_ERROR,
      message: err instanceof Error ? err.message : String(err),
    });
    if (err instanceof Error) span.recordException?.(err);
    throw err;
  } finally {
    span.end();
  }
}
