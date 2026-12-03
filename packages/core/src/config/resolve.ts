import { ConfigurationError } from "../errors";
import { DEFAULT_CATEGORY_POLICY, DEFAULT_CHANNEL_ACTIONS } from "../policy/schema";
import type { PipelineMode } from "../types/threat";
import {
  PromptShieldConfigSchema,
  type PromptShieldConfigInput,
  type ResolvedConfig,
} from "./schema";

type DeepPartialInput = Record<string, unknown>;

/**
 * Mode presets. A preset only provides defaults; any explicitly configured
 * field wins. `fast` forbids model calls (semantic + classifier) - enabling
 * them explicitly in fast mode is a configuration error rather than a silent
 * override.
 */
export const MODE_PRESETS: Readonly<Record<PipelineMode, DeepPartialInput>> = {
  fast: {
    detectors: {
      semantic: { enabled: false },
      classifier: { enabled: false },
      // Basic output scanning: canaries, secrets, exfiltration beacons (no PII).
      output: { pii: { enabled: false } },
      conversation: { mode: "stateless" },
    },
  },
  balanced: {
    detectors: {
      semantic: { enabled: true },
      conversation: { mode: "stateless" },
    },
  },
  maximum: {
    detectors: {
      semantic: { enabled: true, maxChunks: 64 },
      classifier: {
        escalation: { minScore: 10, maxScore: 90, sources: ["retrieval", "tool", "external_api"] },
      },
      conversation: { mode: "stateful", windowTurns: 10 },
    },
    streaming: { mode: "buffered" },
  },
};

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return (
    typeof v === "object" &&
    v !== null &&
    !Array.isArray(v) &&
    Object.getPrototypeOf(v) === Object.prototype
  );
}

/** Deep merge where `override` wins; arrays are replaced, not concatenated. */
export function deepMerge(base: DeepPartialInput, override: DeepPartialInput): DeepPartialInput {
  const out: DeepPartialInput = { ...base };
  for (const [k, v] of Object.entries(override)) {
    if (v === undefined) continue;
    const b = out[k];
    out[k] = isPlainObject(b) && isPlainObject(v) ? deepMerge(b, v) : v;
  }
  return out;
}

function explicitlyEnabled(
  input: PromptShieldConfigInput,
  layer: "semantic" | "classifier",
): boolean {
  return input.detectors?.[layer]?.enabled === true;
}

/** Validates user configuration and applies the mode preset. Throws ConfigurationError. */
export function resolveConfig(input: PromptShieldConfigInput = {}): ResolvedConfig {
  if (!isPlainObject(input))
    throw new ConfigurationError("PromptShield configuration must be an object");
  const mode: PipelineMode = input.mode ?? "balanced";
  const preset = MODE_PRESETS[mode];
  if (!preset)
    throw new ConfigurationError(`Unknown mode "${String(input.mode)}"`, [
      "mode must be fast, balanced, or maximum",
    ]);

  if (mode === "fast") {
    const conflicts = (["semantic", "classifier"] as const).filter((l) =>
      explicitlyEnabled(input, l),
    );
    if (conflicts.length) {
      throw new ConfigurationError(
        "Fast mode performs no model calls",
        conflicts.map((l) => `detectors.${l}.enabled cannot be true in fast mode`),
      );
    }
  }

  // Policy defaults are merged (not replaced) so a user customizing one channel keeps the others.
  const base = deepMerge(
    { policy: { channels: DEFAULT_CHANNEL_ACTIONS, categories: DEFAULT_CATEGORY_POLICY } },
    preset,
  );
  const merged = deepMerge(base, input);
  const parsed = PromptShieldConfigSchema.safeParse({ ...merged, mode });
  if (!parsed.success) {
    throw new ConfigurationError(
      "Invalid PromptShield configuration",
      parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`),
    );
  }
  const config = parsed.data;

  const c = config.detectors.classifier;
  if (c.enabled && !c.dataSharing.acknowledged) {
    throw new ConfigurationError("Classifier requires explicit data-sharing acknowledgement", [
      "detectors.classifier.dataSharing.acknowledged must be true: inspected content is sent to a third-party model",
    ]);
  }
  if (c.escalation.minScore >= c.escalation.maxScore) {
    throw new ConfigurationError("Invalid classifier escalation band", [
      "escalation.minScore must be < escalation.maxScore",
    ]);
  }
  return config;
}
