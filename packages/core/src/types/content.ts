import type { Channel, ContentSource, Direction, TrustLevel } from "./threat";
import type { NormalizedText } from "../normalization/types";

/** Provenance metadata preserved through the pipeline and into evidence. */
export interface SegmentMetadata {
  /** Retrieval: source document identifier. */
  documentId?: string;
  /** Retrieval: chunk position within the document. */
  chunkIndex?: number;
  /** Origin URI (web page, file path, API endpoint). */
  uri?: string;
  /** Tool output: tool name. */
  toolName?: string;
  /** Tool output: provider tool-call id. */
  toolCallId?: string;
  /** Position in the original message list. */
  messageIndex?: number;
  /** Original provider role, if it differs from `source`. */
  role?: string;
  [key: string]: unknown;
}

/** One unit of content to inspect, with explicit provenance. */
export interface InspectSegmentInput {
  id?: string;
  content: string;
  /** Defaults to `"user"` for input and `"assistant"` for output. */
  source?: ContentSource;
  /** Overrides the configured trust level for this segment. */
  trust?: TrustLevel;
  metadata?: SegmentMetadata;
}

/** The authenticated caller, used by policy rules and the tool gateway. */
export interface Principal {
  id: string;
  permissions?: readonly string[];
}

/** Full inspection request. Simpler shapes are accepted by `PromptShield.inspect`. */
export interface InspectRequest {
  segments: readonly InspectSegmentInput[];
  /** `input` (prompt/context, default) or `output` (model response). */
  direction?: Direction;
  /** Correlation id. Generated when absent. */
  requestId?: string;
  /** Enables conversation-level analysis across requests (stateful mode). */
  conversationId?: string;
  principal?: Principal;
  /** Output inspection: canary tokens to look for (otherwise looked up by requestId). */
  canaryTokens?: readonly string[];
  signal?: AbortSignal;
}

export type InspectInput =
  string | InspectSegmentInput | readonly InspectSegmentInput[] | InspectRequest;

/** A segment after provenance resolution. */
export interface ContentSegment {
  readonly id: string;
  readonly content: string;
  readonly source: ContentSource;
  readonly trust: TrustLevel;
  readonly channel: Channel;
  readonly metadata: SegmentMetadata;
  /** Position in the request. */
  readonly index: number;
}

/** A segment with its normalized representation, shared by all detectors. */
export interface NormalizedSegment extends ContentSegment {
  readonly normalized: NormalizedText;
}
