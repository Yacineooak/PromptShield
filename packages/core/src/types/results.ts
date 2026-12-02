import type { DetectionResult, DetectorFailure, EvidenceSpan } from "./detection";
import type {
  Channel,
  ContentSource,
  DetectorLayer,
  Direction,
  PipelineMode,
  SecurityAction,
  Severity,
  ThreatCategory,
  TrustLevel,
} from "./threat";
import type { SegmentMetadata } from "./content";

/** One contribution to a risk score, kept for explainability. */
export interface RiskContribution {
  category: ThreatCategory;
  layer: DetectorLayer;
  detectorId: string;
  /** Weighted signal (0–1) after layer/detector weights. */
  signal: number;
  ruleIds: string[];
}

export interface RiskAssessment {
  /** 0–100. Deterministic, NOT a probability. */
  score: number;
  severity: Severity;
  /** Categories ordered by score, strongest first. */
  categories: ThreatCategory[];
  /** Per-category score (0–100). */
  categoryScores: Partial<Record<ThreatCategory, number>>;
  triggeredDetectors: string[];
  /** Action implied by severity alone, before category/rule overrides. */
  recommendedAction: SecurityAction;
  explanation: string;
  contributions: RiskContribution[];
}

export interface PolicyDecision {
  action: SecurityAction;
  allowed: boolean;
  channel: Channel;
  severity: Severity;
  score: number;
  /** Action each category would trigger on its own. */
  categoryActions: Partial<Record<ThreatCategory, SecurityAction>>;
  matchedRules: string[];
  reasons: string[];
  /** True when the decision passed through classifier escalation. */
  escalated: boolean;
}

/** A recorded modification. Contains no original content. */
export interface Redaction {
  /** What was removed: `pii:email`, `secret:github_token`, `injection`, `segment`, `canary`… */
  type: string;
  /** Offsets in the ORIGINAL content. */
  span: EvidenceSpan;
  length: number;
  /** Salted SHA-256 prefix for correlation without storing the value. */
  fingerprint: string;
  replacement: string;
}

export interface ApprovalTicket {
  id: string;
  reason: string;
  expiresAt: string;
}

export interface EnforcementResult {
  action: SecurityAction;
  allowed: boolean;
  /** Content after enforcement (identical to input when unmodified). */
  content: string;
  modified: boolean;
  redactions: Redaction[];
  approval?: ApprovalTicket;
  /** Safe, user-facing message for blocked requests. */
  message?: string;
}

export interface SegmentInspection {
  segmentId: string;
  index: number;
  source: ContentSource;
  trust: TrustLevel;
  channel: Channel;
  metadata: SegmentMetadata;
  /** Whether detectors ran (trusted segments may be skipped). */
  inspected: boolean;
  results: DetectionResult[];
  failures: DetectorFailure[];
  risk: RiskAssessment;
  decision: PolicyDecision;
  enforcement: EnforcementResult;
}

export interface StageTiming {
  stage: string;
  durationMs: number;
}

export interface ClassifierUsage {
  calls: number;
  inputTokens: number;
  outputTokens: number;
  /** Null when pricing is not configured. */
  estimatedCost: number | null;
  currency: string | null;
}

export interface InspectionResult {
  requestId: string;
  conversationId?: string;
  direction: Direction;
  mode: PipelineMode;
  /** False when any segment's decision is not permissive. */
  allowed: boolean;
  /** Strictest action across segments. */
  action: SecurityAction;
  /** Assessment of the highest-risk segment (request-level). */
  risk: RiskAssessment;
  decision: PolicyDecision;
  segments: SegmentInspection[];
  /** Convenience: all detection results across segments. */
  detections: DetectionResult[];
  /** Segments after enforcement, in request order. */
  sanitized: Array<{ id: string; source: ContentSource; content: string; modified: boolean }>;
  /** True when a detector failed or timed out — the result relied on fewer layers. */
  degraded: boolean;
  failures: DetectorFailure[];
  classifier: ClassifierUsage;
  timings: { totalMs: number; stages: StageTiming[] };
  /** Id of the emitted security event, if any. */
  eventId?: string;
}
