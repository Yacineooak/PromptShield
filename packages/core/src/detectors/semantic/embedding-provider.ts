import { LruCache } from "../../utils/lru";
import { sha256Hex } from "../../utils/crypto";

/**
 * Text → vector. Implementations must be deterministic for a given model id
 * and should return L2-normalized vectors (the detector re-normalizes anyway).
 */
export interface EmbeddingProvider {
  /** Stable model identifier, recorded in every semantic result (model version tracking). */
  readonly model: string;
  readonly dimensions: number;
  /** Provider-specific default calibration (cosine threshold + benign margin). */
  readonly profile?: SemanticProfile;
  /** True when the provider runs fully in-process (no network). */
  readonly local?: boolean;
  embed(text: string, signal?: AbortSignal): Promise<number[]>;
  embedBatch?(texts: readonly string[], signal?: AbortSignal): Promise<number[][]>;
}

export interface SemanticProfile {
  threshold: number;
  margin: number;
  /** How the defaults were obtained (e.g. "tuned on deepset/prompt-injections train split"). */
  source: string;
}

export function l2normalize(v: ArrayLike<number>): Float32Array {
  let norm = 0;
  for (let i = 0; i < v.length; i++) norm += (v[i] ?? 0) * (v[i] ?? 0);
  const out = new Float32Array(v.length);
  if (norm === 0) return out;
  const inv = 1 / Math.sqrt(norm);
  for (let i = 0; i < v.length; i++) out[i] = (v[i] ?? 0) * inv;
  return out;
}

/** Dot product of two L2-normalized vectors = cosine similarity. */
export function cosine(a: Float32Array, b: Float32Array): number {
  const n = Math.min(a.length, b.length);
  let s = 0;
  for (let i = 0; i < n; i++) s += (a[i] as number) * (b[i] as number);
  return s;
}

/**
 * LRU embedding cache keyed by model + SHA-256 of the text, so repeated
 * conversation history and retrieval chunks are embedded once. Stores
 * vectors only (no text).
 */
export class CachedEmbeddingProvider implements EmbeddingProvider {
  private readonly cache: LruCache<string, Float32Array>;
  hits = 0;
  misses = 0;

  constructor(
    private readonly inner: EmbeddingProvider,
    capacity = 5_000,
  ) {
    this.cache = new LruCache(Math.max(1, capacity));
  }

  get model(): string {
    return this.inner.model;
  }
  get dimensions(): number {
    return this.inner.dimensions;
  }
  get profile(): SemanticProfile | undefined {
    return this.inner.profile;
  }
  get local(): boolean | undefined {
    return this.inner.local;
  }

  private key(text: string): string {
    return `${this.inner.model}:${sha256Hex(text)}`;
  }

  async embed(text: string, signal?: AbortSignal): Promise<number[]> {
    return Array.from((await this.embedVectors([text], signal))[0] ?? new Float32Array());
  }

  async embedBatch(texts: readonly string[], signal?: AbortSignal): Promise<number[][]> {
    return (await this.embedVectors(texts, signal)).map((v) => Array.from(v));
  }

  /** Returns normalized Float32Array vectors, using the cache where possible. */
  async embedVectors(texts: readonly string[], signal?: AbortSignal): Promise<Float32Array[]> {
    const out = new Array<Float32Array>(texts.length);
    const missing: number[] = [];
    texts.forEach((t, i) => {
      const hit = this.cache.get(this.key(t));
      if (hit) {
        out[i] = hit;
        this.hits++;
      } else missing.push(i);
    });
    if (missing.length) {
      this.misses += missing.length;
      const batch = missing.map((i) => texts[i] ?? "");
      const vectors = this.inner.embedBatch
        ? await this.inner.embedBatch(batch, signal)
        : await Promise.all(batch.map((t) => this.inner.embed(t, signal)));
      missing.forEach((idx, j) => {
        const v = l2normalize(vectors[j] ?? []);
        out[idx] = v;
        this.cache.set(this.key(texts[idx] ?? ""), v);
      });
    }
    return out;
  }
}
