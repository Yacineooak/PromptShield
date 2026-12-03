import type { NormalizedSegment, Principal } from "./content";
import type { Calibration, Direction, DetectorLayer, Severity, ThreatCategory } from "./threat";

/** Character offsets into the segment's ORIGINAL content. `end` is exclusive. */
export interface EvidenceSpan {
  start: number;
  end: number;
}

export type EvidenceKind =
  | "pattern"
  | "structural"
  | "obfuscation"
  | "similarity"
  | "classifier"
  | "canary"
  | "pii"
  | "secret"
  | "conversation"
  | "tool"
  | "limit";

/**
 * Why a detector fired. Evidence is designed to be shown to security
 * engineers: it names the rule/exemplar and location, and NEVER contains the
 * value of a detected secret or PII item.
 */
export interface DetectionEvidence {
  kind: EvidenceKind;
  category: ThreatCategory;
  /** Rule, exemplar, or pattern identifier. */
  ruleId?: string;
  description: string;
  span?: EvidenceSpan;
  /** Short excerpt for injection-style evidence. Omitted for sensitive data. */
  excerpt?: string;
  /** Normalization variant in which the match was found (`primary`, `leet`, `base64`…). */
  variant?: string;
  /** Effective weight contributed by this evidence (0–1). */
  weight?: number;
  data?: Record<string, unknown>;
}

/** Standardized output of every detector. */
export interface DetectionResult {
  detectorId: string;
  detectorVersion: string;
  layer: DetectorLayer;
  segmentId: string;
  /** Strongest category observed by this detector. */
  category: ThreatCategory;
  /** Per-category confidence (0–1) - a detector may observe several categories. */
  categoryScores: Partial<Record<ThreatCategory, number>>;
  detected: boolean;
  /** 0–1. Interpret according to `calibration`; NOT a probability of attack success. */
  confidence: number;
  calibration: Calibration;
  severity: Severity;
  evidence: DetectionEvidence[];
  processingTimeMs: number;
  metadata?: Record<string, unknown>;
}

export type DetectorFailureReason = "timeout" | "error" | "aborted" | "unavailable";

/** A detector that could not produce a result. Never silently dropped. */
export interface DetectorFailure {
  detectorId: string;
  layer: DetectorLayer;
  segmentId: string;
  reason: DetectorFailureReason;
  message: string;
  /** How the pipeline treated the failure. */
  failureMode: "neutral" | "fail-closed";
}

/** Everything a detector may read. Detectors must treat it as immutable. */
export interface DetectionContext {
  readonly requestId: string;
  readonly direction: Direction;
  readonly segment: NormalizedSegment;
  readonly request: {
    readonly segments: readonly NormalizedSegment[];
    readonly conversationId?: string;
    readonly principal?: Principal;
  };
  /** Results already produced for this segment (used by escalation layers). */
  readonly priorResults: readonly DetectionResult[];
  /** Canary tokens issued for this request (output direction). */
  readonly canaryTokens: readonly string[];
  /** Aborted on detector timeout or pipeline cancellation. */
  readonly signal: AbortSignal;
}

/** The contract every detection layer implements. */
export interface Detector {
  readonly id: string;
  readonly name: string;
  readonly version: string;
  readonly layer: DetectorLayer;
  /** Whether this detector should run for the given segment. Defaults to true. */
  appliesTo?(context: DetectionContext): boolean;
  detect(context: DetectionContext): Promise<DetectionResult>;
}
