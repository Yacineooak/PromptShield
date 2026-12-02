import type { NormalizedSegment } from "../types/content";
import type { DetectionContext, DetectionResult, Detector } from "../types/detection";
import type { RiskAssessment } from "../types/results";
import type { Direction, ThreatCategory } from "../types/threat";

/**
 * A detector that only runs when escalation criteria hold (the classifier).
 * The pipeline asks `shouldEscalate` with the preliminary assessment.
 */
export interface EscalationDetector extends Detector {
  shouldEscalate(preliminary: RiskAssessment, context: DetectionContext): boolean;
  /** Whether escalation is possible at all (provider configured, data-sharing allowed). */
  available(): boolean;
}

export interface ConversationAnalysisInput {
  requestId: string;
  conversationId?: string;
  direction: Direction;
  segments: readonly NormalizedSegment[];
  results: ReadonlyMap<string, readonly DetectionResult[]>;
}

export interface ConversationAnalysis {
  /** Segment the conversation-level finding is attached to (usually the latest user turn). */
  targetSegmentId?: string;
  result?: DetectionResult;
  /** Bounded additive boost applied to the target segment's score. */
  boost: number;
}

export interface ConversationOutcome {
  conversationId: string;
  score: number;
  categories: readonly ThreatCategory[];
  blocked: boolean;
  /** Latest user turn text — only passed when `conversation.retainFragments` is enabled. */
  fragment?: string;
}

export interface ConversationAnalyzer {
  analyze(input: ConversationAnalysisInput): Promise<ConversationAnalysis>;
  record(outcome: ConversationOutcome): Promise<void>;
}

/** Resolves canary tokens issued for a request (output inspection). */
export interface CanaryResolver {
  tokensFor(requestId: string): Promise<string[]>;
}
