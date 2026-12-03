import type {
  Channel,
  ContentSource,
  Direction,
  PipelineMode,
  SecurityAction,
  Severity,
  ThreatCategory,
} from "./threat";

/** Per-segment summary inside a security event. Contains no content. */
export interface SecurityEventSegment {
  segmentId: string;
  source: ContentSource;
  channel: Channel;
  action: SecurityAction;
  score: number;
  categories: ThreatCategory[];
  ruleIds: string[];
  /** Allowlisted provenance metadata (documentId, chunkIndex, toolName). */
  provenance?: Record<string, string | number>;
  /** Only present when `privacy.persistExcerpts` is enabled. */
  excerpts?: string[];
}

/**
 * Structured, privacy-preserving record of a security-relevant inspection.
 * By default it contains categories, scores, rule ids, and pseudonymous
 * identifiers - never raw prompts, outputs, secrets, or credentials.
 */
export interface SecurityEvent {
  id: string;
  timestamp: string;
  type: "inspection" | "tool_call" | "stream" | "rate_limit" | "false_positive_report";
  requestId: string;
  /** Pseudonymous (salted hash) conversation id. */
  conversationRef?: string;
  /** Pseudonymous principal / API-key identifier. Never a raw credential. */
  principalRef?: string;
  direction: Direction;
  mode: PipelineMode;
  action: SecurityAction;
  allowed: boolean;
  score: number;
  severity: Severity;
  categories: ThreatCategory[];
  detectorIds: string[];
  ruleIds: string[];
  segments: SecurityEventSegment[];
  durationMs: number;
  degraded: boolean;
  metadata?: Record<string, string | number | boolean>;
  /** Only present when `privacy.retainPayloads` is enabled (explicit opt-in). */
  payload?: Array<{ segmentId: string; content: string }>;
}
