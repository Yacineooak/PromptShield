import type { EmbeddingProvider, SemanticProfile } from "@promptshield-js/core";

export interface TransformersEmbeddingOptions {
  /** Hugging Face model id (ONNX weights). Default: Xenova/all-MiniLM-L6-v2. */
  model?: string;
  /** Weight precision. `q8` (default) ≈ 23 MB for MiniLM; `fp32` ≈ 90 MB. */
  dtype?: "fp32" | "fp16" | "q8" | "q4";
  /** Model cache directory (default: transformers.js cache). */
  cacheDir?: string;
  /** Refuse network downloads; load only from the local cache. */
  localFilesOnly?: boolean;
  /** Output dimension of the model (MiniLM-L6 = 384). Verified on first use. */
  dimensions?: number;
  profile?: SemanticProfile;
  /** Max texts per forward pass. */
  batchSize?: number;
}

interface FeatureExtractor {
  (
    texts: string[],
    options: { pooling: "mean"; normalize: boolean },
  ): Promise<{ tolist(): number[][] }>;
}

interface TransformersModule {
  env: { cacheDir?: string; allowRemoteModels: boolean };
  pipeline(
    task: "feature-extraction",
    model: string,
    options: { dtype?: string },
  ): Promise<FeatureExtractor>;
}

/**
 * Local neural sentence embeddings via transformers.js (ONNX Runtime) - no
 * Python, no hosted service. Requires the optional peer dependency
 * `@huggingface/transformers`. The first call downloads the model weights
 * from the Hugging Face Hub unless `localFilesOnly` is set; pre-fetch them in
 * your build/deploy step for air-gapped environments.
 *
 * Resource notes (MiniLM-L6 q8): ~23 MB download, ~100–150 MB RSS, roughly
 * 2–10 ms per short sentence on a modern x86 core.
 */
export class TransformersEmbeddingProvider implements EmbeddingProvider {
  readonly model: string;
  dimensions: number;
  readonly profile: SemanticProfile;
  readonly local = true;
  private extractor: Promise<FeatureExtractor> | undefined;
  private readonly modelId: string;

  constructor(private readonly options: TransformersEmbeddingOptions = {}) {
    this.modelId = options.model ?? "Xenova/all-MiniLM-L6-v2";
    this.model = `transformers:${this.modelId}:${options.dtype ?? "q8"}`;
    this.dimensions = options.dimensions ?? 384;
    this.profile = options.profile ?? {
      // Benchmark dev-split calibration (best F1 at dev FPR ≤ 5%) for the q8 model.
      threshold: 0.67,
      margin: 0.04,
      source:
        "benchmark dev-split calibration for all-MiniLM-L6-v2 q8, manifest 2026.12-v1 (benchmark/results)",
    };
  }

  private load(): Promise<FeatureExtractor> {
    if (!this.extractor) {
      this.extractor = (async () => {
        let mod: TransformersModule;
        try {
          mod = (await import("@huggingface/transformers")) as unknown as TransformersModule;
        } catch (err) {
          throw new Error(
            "TransformersEmbeddingProvider requires the optional dependency '@huggingface/transformers'",
            { cause: err },
          );
        }
        if (this.options.cacheDir) mod.env.cacheDir = this.options.cacheDir;
        mod.env.allowRemoteModels = !this.options.localFilesOnly;
        return mod.pipeline("feature-extraction", this.modelId, {
          dtype: this.options.dtype ?? "q8",
        });
      })();
      this.extractor.catch(() => {
        this.extractor = undefined;
      });
    }
    return this.extractor;
  }

  async embed(text: string): Promise<number[]> {
    return (await this.embedBatch([text]))[0] ?? [];
  }

  async embedBatch(texts: readonly string[]): Promise<number[][]> {
    const extract = await this.load();
    const size = this.options.batchSize ?? 32;
    const out: number[][] = [];
    for (let i = 0; i < texts.length; i += size) {
      const res = await extract(texts.slice(i, i + size), { pooling: "mean", normalize: true });
      out.push(...res.tolist());
    }
    const dim = out[0]?.length;
    if (dim !== undefined && dim !== this.dimensions) this.dimensions = dim;
    return out;
  }
}
