import { z } from "zod";
import {
  ACTION_ALIASES,
  CHANNELS,
  CONTENT_SOURCES,
  SECURITY_ACTIONS,
  THREAT_CATEGORIES,
  type SecurityAction,
} from "../types/threat";

/** Accepts canonical action names and readable aliases ("flag-and-log", "redact-and-continue"). */
export const ActionSchema = z.preprocess(
  (v) => (typeof v === "string" ? (ACTION_ALIASES[v.toLowerCase()] ?? v.toLowerCase()) : v),
  z.enum(SECURITY_ACTIONS),
);

const score = z.number().min(0).max(100);

export const SeverityActionsSchema = z.object({
  none: ActionSchema.default("allow"),
  low: ActionSchema.default("allow"),
  medium: ActionSchema.default("flag"),
  high: ActionSchema.default("block"),
  critical: ActionSchema.default("block"),
});

export const PartialSeverityActionsSchema = z.object({
  none: ActionSchema.optional(),
  low: ActionSchema.optional(),
  medium: ActionSchema.optional(),
  high: ActionSchema.optional(),
  critical: ActionSchema.optional(),
});

export const ThresholdsSchema = z
  .object({
    low: score.default(20),
    medium: score.default(45),
    high: score.default(70),
    critical: score.default(90),
  })
  .refine((t) => t.low < t.medium && t.medium < t.high && t.high < t.critical, {
    message: "thresholds must be strictly ascending (low < medium < high < critical)",
  });

export const PolicyRuleSchema = z.object({
  id: z.string().min(1).max(64),
  description: z.string().max(500).optional(),
  priority: z.number().int().min(-1000).max(1000).default(0),
  when: z
    .object({
      categories: z.array(z.enum(THREAT_CATEGORIES)).optional(),
      sources: z.array(z.enum(CONTENT_SOURCES)).optional(),
      channels: z.array(z.enum(CHANNELS)).optional(),
      detectors: z.array(z.string()).optional(),
      principals: z.array(z.string()).optional(),
      minScore: score.optional(),
      maxScore: score.optional(),
    })
    .default({}),
  action: ActionSchema,
  /**
   * `false` (default): the rule acts as a floor - it can only make the decision stricter.
   * `true`: the highest-priority matching override rule sets the action outright
   * (allows explicit allowlisting; always recorded in the decision).
   */
  override: z.boolean().default(false),
});

export const CategoryPolicySchema = z.object({
  /** Replace the severity-derived action for this category. */
  action: ActionSchema.optional(),
  /** Minimum action for this category (floor). */
  minAction: ActionSchema.optional(),
  /** Category score (0–100) at which `action`/`minAction` apply. Default: thresholds.low. */
  minScore: score.optional(),
});

export const DEFAULT_CHANNEL_ACTIONS = {
  // Poisoned retrieval/tool content is quarantined rather than failing the whole request.
  retrieval: { high: "redact", critical: "redact" },
  tool_output: { high: "redact", critical: "redact" },
  // Generated output: redact offending spans; canary leaks escalate to block via category policy.
  output: { medium: "flag", high: "redact", critical: "redact" },
} as const satisfies Partial<
  Record<(typeof CHANNELS)[number], Partial<Record<string, SecurityAction>>>
>;

export const DEFAULT_CATEGORY_POLICY = {
  // Secrets/PII: remove before they reach the provider or the end user.
  sensitive_data_exposure: { action: "redact", minScore: 45 },
  // A canary in output means hidden context leaked: never deliver it.
  canary_leak: { minAction: "block" },
} as const;

export const PolicySchema = z.object({
  /** Action when no detector fired. */
  defaultAction: ActionSchema.default("allow"),
  thresholds: ThresholdsSchema.prefault({}),
  actions: SeverityActionsSchema.prefault({}),
  channels: z
    .object({
      input: PartialSeverityActionsSchema.optional(),
      retrieval: PartialSeverityActionsSchema.optional(),
      tool_output: PartialSeverityActionsSchema.optional(),
      output: PartialSeverityActionsSchema.optional(),
    })
    .prefault(DEFAULT_CHANNEL_ACTIONS),
  categories: z
    .partialRecord(z.enum(THREAT_CATEGORIES), CategoryPolicySchema)
    .prefault(DEFAULT_CATEGORY_POLICY),
  rules: z.array(PolicyRuleSchema).default([]),
  requireApprovalForSensitiveTools: z.boolean().default(true),
  /** Action when classifier escalation cannot resolve an `escalate` decision. */
  escalationFallback: ActionSchema.default("flag"),
  /** Behaviour when every enabled input detector failed for a segment. */
  failureMode: z.enum(["fail-open", "fail-closed"]).default("fail-closed"),
  /** Include categories and score in client-facing block messages (default: hidden). */
  exposeDetailsToClient: z.boolean().default(false),
});

export type Policy = z.output<typeof PolicySchema>;
export type PolicyInput = z.input<typeof PolicySchema>;
export type PolicyRule = z.output<typeof PolicyRuleSchema>;
