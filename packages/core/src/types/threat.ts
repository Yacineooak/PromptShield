/**
 * Core security vocabulary shared by every PromptShield component.
 *
 * These are deliberately plain string unions (with `as const` arrays) so they
 * serialize cleanly into events, metrics labels, and JSON policies.
 */

/** Internal threat taxonomy. See docs/security/threat-model.md §5. */
export const THREAT_CATEGORIES = [
  "prompt_injection",
  "indirect_prompt_injection",
  "jailbreak",
  "system_prompt_extraction",
  "data_exfiltration",
  "tool_manipulation",
  "rag_poisoning",
  "multi_turn_manipulation",
  "sensitive_data_exposure",
  "canary_leak",
  "obfuscation",
  "resource_abuse",
] as const;
export type ThreatCategory = (typeof THREAT_CATEGORIES)[number];

export const SEVERITIES = ["none", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function maxSeverity(...severities: readonly Severity[]): Severity {
  let best: Severity = "none";
  for (const s of severities) if (SEVERITY_RANK[s] > SEVERITY_RANK[best]) best = s;
  return best;
}

/**
 * Enforcement actions, ordered from least to most restrictive.
 * `flag` = continue and record an event ("flag-and-log").
 * `redact` = continue with offending spans/segments removed ("redact-and-continue").
 */
export const SECURITY_ACTIONS = [
  "allow",
  "flag",
  "redact",
  "escalate",
  "require_approval",
  "block",
] as const;
export type SecurityAction = (typeof SECURITY_ACTIONS)[number];

export const ACTION_STRICTNESS: Readonly<Record<SecurityAction, number>> = {
  allow: 0,
  flag: 1,
  redact: 2,
  escalate: 3,
  require_approval: 4,
  block: 5,
};

/** Spelling variants accepted in configuration for readability. */
export const ACTION_ALIASES: Readonly<Record<string, SecurityAction>> = {
  "flag-and-log": "flag",
  flag_and_log: "flag",
  log: "flag",
  "redact-and-continue": "redact",
  redact_and_continue: "redact",
  "require-approval": "require_approval",
  approval: "require_approval",
  deny: "block",
};

export function strictestAction(...actions: readonly SecurityAction[]): SecurityAction {
  let best: SecurityAction = "allow";
  for (const a of actions) if (ACTION_STRICTNESS[a] > ACTION_STRICTNESS[best]) best = a;
  return best;
}

/** Actions under which processing may continue (possibly with modified content). */
export function isPermissiveAction(action: SecurityAction): boolean {
  return action === "allow" || action === "flag" || action === "redact";
}

/** Where a piece of content came from. Provenance is never inferred from position. */
export const CONTENT_SOURCES = [
  "system",
  "developer",
  "user",
  "retrieval",
  "tool",
  "external_api",
  "assistant",
] as const;
export type ContentSource = (typeof CONTENT_SOURCES)[number];

export const TRUST_LEVELS = ["trusted", "semi_trusted", "untrusted"] as const;
export type TrustLevel = (typeof TRUST_LEVELS)[number];

/** Enforcement channel, derived from source + direction (see system-design §4). */
export const CHANNELS = ["input", "retrieval", "tool_output", "output"] as const;
export type Channel = (typeof CHANNELS)[number];

export type Direction = "input" | "output";

export const DETECTOR_LAYERS = [
  "heuristic",
  "semantic",
  "classifier",
  "output",
  "conversation",
  "tool",
] as const;
export type DetectorLayer = (typeof DETECTOR_LAYERS)[number];

/**
 * How to interpret a detector's confidence:
 * - `deterministic`: exact-match evidence (canary token found, Luhn-valid card).
 * - `uncalibrated`: a monotonic score that is NOT a probability (heuristics, similarity).
 * - `model_reported`: the classifier model's self-reported confidence (untrusted).
 */
export type Calibration = "deterministic" | "uncalibrated" | "model_reported";

export const PIPELINE_MODES = ["fast", "balanced", "maximum"] as const;
export type PipelineMode = (typeof PIPELINE_MODES)[number];
