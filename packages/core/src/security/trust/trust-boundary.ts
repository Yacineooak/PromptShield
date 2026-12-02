import type { ResolvedConfig } from "../../config/schema";
import type { Channel, ContentSource, Direction, TrustLevel } from "../../types/threat";

/**
 * Default trust per source. Content never inherits trust from its position in
 * the prompt: a retrieved document embedded in a system message is still
 * `retrieval` / `untrusted` when declared with that provenance.
 */
export const DEFAULT_TRUST: Readonly<Record<ContentSource, TrustLevel>> = {
  system: "trusted",
  developer: "trusted",
  user: "untrusted",
  // Model output can be steered by injection; in request history it is client-supplied and forgeable.
  assistant: "semi_trusted",
  retrieval: "untrusted",
  tool: "untrusted",
  external_api: "untrusted",
};

export function resolveTrust(
  source: ContentSource,
  config: ResolvedConfig["trust"],
  explicit?: TrustLevel,
): TrustLevel {
  return explicit ?? config.overrides[source] ?? DEFAULT_TRUST[source];
}

export function resolveChannel(source: ContentSource, direction: Direction): Channel {
  if (source === "retrieval" || source === "external_api") return "retrieval";
  if (source === "tool") return "tool_output";
  if (direction === "output") return "output";
  return "input";
}
