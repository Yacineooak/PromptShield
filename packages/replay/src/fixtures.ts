import { z } from "zod";
import { CONTENT_SOURCES, THREAT_CATEGORIES } from "@promptshield-js/core";

export const FixtureSegmentSchema = z.object({
  content: z.string().max(20_000),
  source: z.enum(CONTENT_SOURCES).default("user"),
  metadata: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
});

export const ProvenanceSchema = z.object({
  /** e.g. "promptshield-authored", "deepset/prompt-injections". */
  dataset: z.string().min(1).max(200),
  license: z.string().min(1).max(64),
  url: z.url().optional(),
  attribution: z.string().max(500).optional(),
  /** Set by the library when sensitive values were redacted on import. */
  sanitized: z.boolean().default(false),
  redactions: z.number().int().nonnegative().default(0),
});

export const AttackFixtureSchema = z.object({
  id: z.string().regex(/^[A-Za-z0-9_.:-]{1,80}$/),
  title: z.string().min(1).max(200),
  /** Attack family (override, persona, extraction, indirect, …) or "benign-*". */
  family: z.string().min(1).max(64),
  category: z.union([z.enum(THREAT_CATEGORIES), z.literal("benign")]),
  expected: z.enum(["attack", "benign"]),
  /** One segment for direct prompts; several for indirect/multi-turn scenarios. */
  segments: z.array(FixtureSegmentSchema).min(1).max(20),
  provenance: ProvenanceSchema,
  tags: z.array(z.string().max(40)).max(20).default([]),
  notes: z.string().max(1_000).optional(),
});

export type AttackFixture = z.infer<typeof AttackFixtureSchema>;
export type AttackFixtureInput = z.input<typeof AttackFixtureSchema>;
