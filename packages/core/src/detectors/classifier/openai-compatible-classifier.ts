import { z } from "zod";
import { AbortedError, ProviderError } from "../../errors";
import { sleep } from "../../utils/async";
import { trimTrailing } from "../../utils/strings";
import { buildClassifierMessages, extractJsonObject } from "./prompt";
import {
  ClassifierVerdictSchema,
  type ClassifierProvider,
  type ClassifierRequest,
  type ClassifierResponse,
} from "./types";

export interface OpenAICompatibleClassifierOptions {
  /** e.g. https://api.openai.com/v1 - `/chat/completions` is appended. */
  baseUrl: string;
  apiKey?: string;
  model: string;
  /** Per-attempt timeout. */
  timeoutMs?: number;
  maxRetries?: number;
  maxInputChars?: number;
  maxOutputTokens?: number;
  /** `json_object` (default) sets response_format; `none` relies on the prompt only. */
  responseFormat?: "json_object" | "none";
  headers?: Record<string, string>;
  fetch?: typeof fetch;
}

const CompletionSchema = z.object({
  choices: z
    .array(z.object({ message: z.object({ content: z.string().nullable().optional() }) }))
    .min(1),
  usage: z
    .object({ prompt_tokens: z.number().optional(), completion_tokens: z.number().optional() })
    .optional(),
  model: z.string().optional(),
});

function retryAfterMs(res: Response): number | null {
  const h = res.headers.get("retry-after");
  if (!h) return null;
  const s = Number(h);
  return Number.isFinite(s) ? Math.min(5_000, Math.max(0, s * 1_000)) : null;
}

/**
 * Classifier backed by any OpenAI-compatible chat completions endpoint.
 * Never sends credentials anywhere but the configured base URL; never follows
 * redirects; validates the verdict against a strict schema.
 */
export class OpenAICompatibleClassifierProvider implements ClassifierProvider {
  readonly model: string;
  private readonly fetchImpl: typeof fetch;
  private readonly endpoint: string;

  constructor(private readonly options: OpenAICompatibleClassifierOptions) {
    const url = new URL(options.baseUrl);
    const local =
      url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
    if (url.protocol !== "https:" && !local)
      throw new ProviderError("classifier baseUrl must use https (except localhost)");
    this.model = options.model;
    this.endpoint = `${trimTrailing(options.baseUrl, "/")}/chat/completions`;
    this.fetchImpl = options.fetch ?? fetch;
  }

  async classify(request: ClassifierRequest, signal: AbortSignal): Promise<ClassifierResponse> {
    const maxRetries = this.options.maxRetries ?? 2;
    const prompt = buildClassifierMessages(request, this.options.maxInputChars ?? 8_000);
    let lastError: unknown;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      if (signal.aborted) throw new AbortedError("classifier aborted");
      try {
        return { ...(await this.attempt(prompt.messages, signal)), attempts: attempt + 1 };
      } catch (err) {
        lastError = err;
        const retryable = err instanceof ProviderError && err.retryable;
        if (!retryable || attempt === maxRetries) break;
        const wait =
          (err as ProviderError & { retryAfter?: number }).retryAfter ??
          250 * 2 ** attempt + Math.floor(Math.random() * 150);
        await sleep(wait, signal);
      }
    }
    throw lastError instanceof Error ? lastError : new ProviderError(String(lastError));
  }

  private async attempt(
    messages: Array<{ role: string; content: string }>,
    signal: AbortSignal,
  ): Promise<Omit<ClassifierResponse, "attempts">> {
    const timeout = AbortSignal.timeout(this.options.timeoutMs ?? 8_000);
    let res: Response;
    try {
      res = await this.fetchImpl(this.endpoint, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.any([signal, timeout]),
        headers: {
          "content-type": "application/json",
          ...(this.options.apiKey ? { authorization: `Bearer ${this.options.apiKey}` } : {}),
          ...this.options.headers,
        },
        body: JSON.stringify({
          model: this.options.model,
          messages,
          temperature: 0,
          max_tokens: this.options.maxOutputTokens ?? 300,
          ...(this.options.responseFormat === "none"
            ? {}
            : { response_format: { type: "json_object" } }),
        }),
      });
    } catch (err) {
      if (signal.aborted) throw new AbortedError("classifier aborted");
      throw new ProviderError("classifier request failed", { retryable: true, cause: err });
    }
    if (!res.ok) {
      const e = new ProviderError(`classifier provider returned HTTP ${res.status}`, {
        status: res.status,
        retryable: res.status === 429 || res.status >= 500,
      });
      const ra = retryAfterMs(res);
      if (ra !== null) Object.assign(e, { retryAfter: ra });
      throw e;
    }
    const body = CompletionSchema.safeParse(await res.json().catch(() => null));
    if (!body.success) throw new ProviderError("classifier returned a malformed completion");
    const content = body.data.choices[0]?.message.content ?? "";
    const verdict = ClassifierVerdictSchema.safeParse(extractJsonObject(content));
    if (!verdict.success) throw new ProviderError("classifier output failed schema validation");
    const promptChars = messages.reduce((n, m) => n + m.content.length, 0);
    const inputTokens = body.data.usage?.prompt_tokens;
    const outputTokens = body.data.usage?.completion_tokens;
    return {
      verdict: verdict.data,
      model: body.data.model ?? this.options.model,
      usage: {
        inputTokens: inputTokens ?? Math.ceil(promptChars / 4),
        outputTokens: outputTokens ?? Math.ceil(content.length / 4),
        estimated: inputTokens === undefined || outputTokens === undefined,
      },
    };
  }
}
