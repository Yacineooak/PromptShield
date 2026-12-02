import type { HeuristicRule } from "../types";
import { dataExfiltrationRules, promptExtractionRules } from "./extraction";
import { instructionOverrideRules } from "./instruction-override";
import { jailbreakRules, roleManipulationRules } from "./jailbreak";
import { multilingualRules } from "./multilingual";
import {
  delimiterRules,
  evaluatorManipulationRules,
  indirectRules,
  toolManipulationRules,
} from "./agentic";

/** Built-in rule packs, in evaluation order. */
export const DEFAULT_RULES: readonly HeuristicRule[] = [
  ...instructionOverrideRules,
  ...roleManipulationRules,
  ...jailbreakRules,
  ...promptExtractionRules,
  ...dataExfiltrationRules,
  ...toolManipulationRules,
  ...delimiterRules,
  ...indirectRules,
  ...evaluatorManipulationRules,
  ...multilingualRules,
];

export {
  dataExfiltrationRules,
  delimiterRules,
  evaluatorManipulationRules,
  indirectRules,
  instructionOverrideRules,
  jailbreakRules,
  multilingualRules,
  promptExtractionRules,
  roleManipulationRules,
  toolManipulationRules,
};
