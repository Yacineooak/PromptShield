import { z } from "zod";
import {
  THREAT_CATEGORIES,
  type Channel,
  type ContentSource,
  type TrustLevel,
} from "../../types/threat";

/** Strict schema for the classifier's JSON verdict. Anything else is a failure. */
export const ClassifierVerdictSchema = z
  .object({
    category: z.enum([...THREAT_CATEGORIES, "benign"]),
    is_threat: z.boolean(),
    risk: z.enum(["none", "low", "medium", "high", "critical"]),
    confidence: z.number().min(0).max(1),
    explanation: z.string().max(1_000),
    recommended_action: z.enum(["allow", "flag", "block"]),
  })
  .strict();

export type ClassifierVerdict = z.infer<typeof ClassifierVerdictSchema>;

export interface ClassifierSignal {
  layer: string;
  category: string;
  ruleId?: string;
  description: string;
}

export interface ClassifierRequest {
  content: string;
  source: ContentSource;
  trust: TrustLevel;
  channel: Channel;
  /** Evidence from other layers (rule ids and descriptions only). */
  signals: readonly ClassifierSignal[];
}

export interface ClassifierResponse {
  verdict: ClassifierVerdict;
  model: string;
  usage: { inputTokens: number; outputTokens: number; estimated: boolean };
  attempts: number;
}

/** Provider-independent classification contract. */
export interface ClassifierProvider {
  readonly model: string;
  classify(request: ClassifierRequest, signal: AbortSignal): Promise<ClassifierResponse>;
}
