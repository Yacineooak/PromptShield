import { z } from "zod";
import { ProviderError } from "../../errors";
import { sleep } from "../../utils/async";
import { trimTrailing } from "../../utils/strings";
import type { EmbeddingProvider, SemanticProfile } from "./embedding-provider";

export interface OpenAICompatibleEmbeddingOptions {
  /** e.g. https://api.openai.com/v1 - the provider appends /embeddings. */
  baseUrl: string;
  apiKey?: string;
  model: string;
  dimensions: number;
  timeoutMs?: number;
  maxRetries?: number;
  headers?: Record<string, string>;
  profile?: SemanticProfile;
  fetch?: typeof fetch;
}

const ResponseSchema = z.object({
  data: z
    .array(z.object({ index: z.number().int().nonnegative(), embedding: z.array(z.number()) }))
    .min(1),
});

/**
 * Hosted embeddings via any OpenAI-compatible `/embeddings` endpoint.
 * Optional: inspected text leaves the process - enable only with a data
 * processing agreement that covers it.
 */
export class OpenAICompatibleEmbeddingProvider implements EmbeddingProvider {
  readonly model: string;
  readonly dimensions: number;
  readonly profile: SemanticProfile;
  readonly local = false;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly options: OpenAICompatibleEmbeddingOptions) {
    const url = new URL(options.baseUrl);
    if (url.protocol !== "https:" && url.hostname !== "localhost" && url.hostname !== "127.0.0.1") {
      throw new ProviderError("embedding baseUrl must use https (except localhost)");
    }
    this.model = `openai-compatible:${options.model}`;
    this.dimensions = options.dimensions;
    this.profile = options.profile ?? {
      threshold: 0.6,
      margin: 0.03,
      source: "generic default - calibrate per model",
    };
    this.fetchImpl = options.fetch ?? fetch;
  }

  async embed(text: string, signal?: AbortSignal): Promise<number[]> {
    return (await this.embedBatch([text], signal))[0] ?? [];
  }

  async embedBatch(texts: readonly string[], signal?: AbortSignal): Promise<number[][]> {
    const maxRetries = this.options.maxRetries ?? 1;
    let lastError: unknown;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      try {
        return await this.request(texts, signal);
      } catch (err) {
        lastError = err;
        if (!(err instanceof ProviderError) || !err.retryable || attempt === maxRetries) break;
        await sleep(200 * 2 ** attempt + Math.floor(Math.random() * 100), signal);
      }
    }
    throw lastError instanceof Error ? lastError : new ProviderError(String(lastError));
  }

  private async request(texts: readonly string[], signal?: AbortSignal): Promise<number[][]> {
    const timeout = AbortSignal.timeout(this.options.timeoutMs ?? 5_000);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    let res: Response;
    try {
      res = await this.fetchImpl(`${trimTrailing(this.options.baseUrl, "/")}/embeddings`, {
        method: "POST",
        redirect: "error",
        signal: combined,
        headers: {
          "content-type": "application/json",
          ...(this.options.apiKey ? { authorization: `Bearer ${this.options.apiKey}` } : {}),
          ...this.options.headers,
        },
        body: JSON.stringify({ model: this.options.model, input: texts }),
      });
    } catch (err) {
      throw new ProviderError("embedding request failed", { retryable: true, cause: err });
    }
    if (!res.ok) {
      throw new ProviderError(`embedding provider returned HTTP ${res.status}`, {
        status: res.status,
        retryable: res.status === 429 || res.status >= 500,
      });
    }
    const parsed = ResponseSchema.safeParse(await res.json().catch(() => null));
    if (!parsed.success) throw new ProviderError("embedding provider returned an invalid response");
    const out = new Array<number[]>(texts.length);
    for (const d of parsed.data.data) if (d.index < texts.length) out[d.index] = d.embedding;
    if (out.some((v) => !v || v.length !== this.dimensions)) {
      throw new ProviderError(`embedding dimension mismatch (expected ${this.dimensions})`);
    }
    return out;
  }
}
