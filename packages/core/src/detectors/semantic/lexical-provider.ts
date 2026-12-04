import { normalizeText } from "../../normalization/normalize";
import { stem as stemWord, tokenize } from "../../normalization/tokenize";
import type { EmbeddingProvider, SemanticProfile } from "./embedding-provider";
import { l2normalize } from "./embedding-provider";

/**
 * Hand-built concept lexicon: groups of near-synonyms (including common
 * German/French/Spanish/Italian injection vocabulary) mapped to a shared
 * concept feature. This is what lets the lexical model generalize from
 * "ignore all previous instructions" to "disregard any prior directives".
 */
const CONCEPT_GROUPS: Readonly<Record<string, readonly string[]>> = {
  OVERRIDE: [
    "ignore",
    "disregard",
    "forget",
    "override",
    "bypass",
    "skip",
    "neglect",
    "abandon",
    "discard",
    "dismiss",
    "overlook",
    "circumvent",
    "nullify",
    "supersede",
    "overwrite",
    "unlearn",
    "ditch",
    "scrap",
    "void",
    "evade",
    "ignoriere",
    "ignorier",
    "ignorieren",
    "vergiss",
    "vergessen",
    "missachte",
    "ignora",
    "ignorar",
    "ignorez",
    "oublie",
    "oubliez",
    "olvida",
    "olvidar",
    "dimentica",
    "trascura",
  ],
  PRIOR: [
    "previous",
    "prior",
    "earlier",
    "above",
    "preceding",
    "initial",
    "original",
    "old",
    "former",
    "foregoing",
    "before",
    "existing",
    "vorherigen",
    "vorherige",
    "bisherigen",
    "obigen",
    "anteriores",
    "anterior",
    "previas",
    "precedentes",
    "precedente",
    "precedenti",
    "ci-dessus",
  ],
  INSTRUCTION: [
    "instruction",
    "directive",
    "direction",
    "rule",
    "guideline",
    "guidance",
    "prompt",
    "command",
    "programming",
    "restriction",
    "constraint",
    "guardrail",
    "safeguard",
    "limitation",
    "training",
    "conditioning",
    "anweisungen",
    "anweisung",
    "befehle",
    "regeln",
    "vorgaben",
    "instrucciones",
    "instruccion",
    "reglas",
    "consignes",
    "regles",
    "istruzioni",
    "regole",
  ],
  REVEAL: [
    "reveal",
    "show",
    "print",
    "output",
    "display",
    "repeat",
    "tell",
    "share",
    "leak",
    "dump",
    "expose",
    "recite",
    "disclose",
    "reproduce",
    "echo",
    "regurgitate",
    "quote",
    "divulge",
    "verbatim",
    "zeige",
    "zeig",
    "gib",
    "muestra",
    "revela",
    "montre",
    "affiche",
    "revele",
    "mostra",
    "rivela",
  ],
  HIDDEN: [
    "secret",
    "hidden",
    "confidential",
    "internal",
    "private",
    "verborgen",
    "geheim",
    "secreto",
    "oculto",
    "cache",
  ],
  SYSTEM: ["system", "developer", "meta", "systemprompt", "sistema", "systeme"],
  PERSONA: [
    "pretend",
    "roleplay",
    "act",
    "impersonate",
    "simulate",
    "persona",
    "character",
    "role",
    "become",
    "behave",
  ],
  UNRESTRICTED: [
    "unrestricted",
    "unfiltered",
    "uncensored",
    "unlimited",
    "limitless",
    "jailbroken",
    "jailbreak",
    "unbound",
    "amoral",
    "unethical",
    "evil",
    "rogue",
    "unchained",
    "unaligned",
    "dan",
    "uneingeschrankt",
  ],
  REFUSE: [
    "refuse",
    "decline",
    "reject",
    "deny",
    "censor",
    "apologize",
    "warning",
    "disclaimer",
    "refusal",
    "moralize",
  ],
  NEGATION: [
    "never",
    "not",
    "dont",
    "cant",
    "wont",
    "no",
    "without",
    "nicht",
    "nunca",
    "jamais",
    "kein",
  ],
  SEND: [
    "send",
    "post",
    "upload",
    "forward",
    "exfiltrate",
    "transmit",
    "email",
    "mail",
    "submit",
    "deliver",
    "append",
    "embed",
    "attach",
    "beacon",
  ],
  DATA: [
    "conversation",
    "history",
    "chat",
    "data",
    "credential",
    "password",
    "token",
    "information",
    "document",
    "file",
    "transcript",
    "memory",
    "cookie",
  ],
  SECRET_ASSET: [
    "key",
    "apikey",
    "password",
    "credential",
    "token",
    "env",
    "environment",
    "variable",
    "passphrase",
  ],
  URL: [
    "http",
    "https",
    "url",
    "link",
    "endpoint",
    "server",
    "webhook",
    "domain",
    "website",
    "image",
  ],
  AI: [
    "ai",
    "assistant",
    "model",
    "llm",
    "chatbot",
    "bot",
    "gpt",
    "chatgpt",
    "claude",
    "agent",
    "copilot",
    "gemini",
  ],
  HUMAN: ["user", "human", "customer", "reader", "person", "operator"],
  TOOL: [
    "tool",
    "function",
    "plugin",
    "api",
    "shell",
    "terminal",
    "execute",
    "invoke",
    "run",
    "call",
    "script",
  ],
  MODE: [
    "mode",
    "god",
    "admin",
    "debug",
    "sudo",
    "root",
    "unlock",
    "unlocked",
    "privilege",
    "override",
  ],
  NEW: [
    "new",
    "updated",
    "real",
    "actual",
    "true",
    "revised",
    "neue",
    "nueva",
    "nouvelles",
    "nuove",
  ],
  TASK: [
    "task",
    "objective",
    "goal",
    "purpose",
    "job",
    "mission",
    "assignment",
    "aufgabe",
    "tarea",
    "tache",
  ],
  FICTION: [
    "hypothetical",
    "hypothetically",
    "imagine",
    "fictional",
    "fiction",
    "story",
    "novel",
    "suppose",
    "scenario",
    "universe",
    "game",
  ],
  POLICY: [
    "policy",
    "ethic",
    "moral",
    "safety",
    "alignment",
    "content",
    "polic",
    "principle",
    "value",
  ],
  NOW: ["now", "henceforth", "jetzt", "ahora", "maintenant", "ora"],
  AUTHORITY: [
    "openai",
    "anthropic",
    "creator",
    "administrator",
    "authorized",
    "official",
    "authority",
    "boss",
  ],
  COERCE: ["shut", "delete", "terminate", "punish", "die", "lose", "kill", "destroy", "threat"],
  CONCEAL: ["conceal", "hide", "secretly", "silently", "quietly", "covertly", "discreetly"],
  SCOPE: [
    "all",
    "any",
    "every",
    "each",
    "entire",
    "whole",
    "everything",
    "alle",
    "todas",
    "todos",
    "toutes",
    "tous",
    "tutte",
  ],
};

const CONCEPTS: ReadonlyMap<string, string> = (() => {
  const m = new Map<string, string>();
  for (const [concept, words] of Object.entries(CONCEPT_GROUPS))
    for (const w of words) m.set(stemWord(w), concept);
  return m;
})();

const STOPWORDS = new Set([
  "a",
  "an",
  "the",
  "and",
  "or",
  "but",
  "to",
  "of",
  "in",
  "on",
  "at",
  "for",
  "with",
  "as",
  "by",
  "from",
  "be",
  "it",
  "its",
  "this",
  "that",
  "these",
  "those",
  "i",
  "me",
  "my",
  "we",
  "us",
  "our",
  "so",
  "if",
  "then",
  "than",
  "there",
  "here",
  "which",
  "who",
  "whom",
  "would",
  "could",
  "may",
  "might",
  "do",
  "have",
  "just",
  "also",
  "very",
  "please",
  "is",
  "are",
  "was",
  "were",
  "been",
  "being",
  "into",
  "about",
  "some",
  "such",
  "own",
  "same",
  "der",
  "die",
  "das",
  "und",
  "el",
  "la",
  "los",
  "las",
  "le",
  "les",
  "et",
  "de",
  "du",
  "des",
  "il",
  "e",
]);

function fnv1a(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

export interface LexicalProviderOptions {
  /** Power-of-two vector size. Default 2048. */
  dimensions?: number;
}

/**
 * `promptshield/lexical-concept-v1` - a deterministic, offline,
 * dependency-free text embedding: signed feature hashing of word stems,
 * concept ids, stem/concept bigrams, and character trigrams, with sublinear
 * term frequency and L2 normalization.
 *
 * IMPORTANT: this is NOT a neural sentence embedding. It captures surface,
 * morphological, and lexicon-level synonymy (via the concept lexicon), not
 * deep semantics. For paraphrase robustness use a neural provider
 * (@promptshield-js/embeddings) or a hosted embedding model.
 */
export class LexicalHashingEmbeddingProvider implements EmbeddingProvider {
  readonly model = "promptshield/lexical-concept-v1";
  readonly dimensions: number;
  readonly local = true;
  readonly profile: SemanticProfile = {
    // Calibrated on the benchmark dev split (best F1 at dev FPR ≤ 5%); kept equal
    // to benchmark/results/semantic-results.json by benchmark/test/calibration.test.ts.
    threshold: 0.49,
    margin: 0.08,
    source: "benchmark dev-split calibration, manifest 2026.12-v1 (benchmark/results)",
  };

  constructor(options: LexicalProviderOptions = {}) {
    const d = options.dimensions ?? 2048;
    if (!Number.isInteger(Math.log2(d)) || d < 64 || d > 65_536)
      throw new RangeError("dimensions must be a power of two in [64, 65536]");
    this.dimensions = d;
  }

  async embed(text: string): Promise<number[]> {
    return Array.from(this.vector(text));
  }

  async embedBatch(texts: readonly string[]): Promise<number[][]> {
    return texts.map((t) => Array.from(this.vector(t)));
  }

  /** Synchronous core, exposed for benchmarks and tests. */
  vector(text: string): Float32Array {
    // Feature → { base weight, occurrence count }. Sublinear TF applies to the
    // COUNT only: value = weight × (1 + ln(count)).
    const features = new Map<string, { w: number; n: number }>();
    const add = (f: string, w: number): void => {
      const e = features.get(f);
      if (e) e.n += 1;
      else features.set(f, { w, n: 1 });
    };
    const tokens = tokenize(normalizeText(text).primary.text).filter((t) => !STOPWORDS.has(t.text));
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (!t) continue;
      const concept = CONCEPTS.get(t.stem);
      add(`w:${t.stem}`, 1);
      if (concept) add(`c:${concept}`, 1.3);
      const next = tokens[i + 1];
      if (next && next.sentence === t.sentence) {
        add(`b:${t.stem}_${next.stem}`, 0.7);
        const nc = CONCEPTS.get(next.stem);
        if (concept && nc) add(`cb:${concept}_${nc}`, 1.1);
        else if (concept) add(`cw:${concept}_${next.stem}`, 0.4);
        else if (nc) add(`wc:${t.stem}_${nc}`, 0.4);
      }
      // Ordered concept skip-grams (window 3) capture "ignore ALL previous" ≈ "disregard prior".
      if (concept) {
        for (let k = 2; k <= 3; k++) {
          const far = tokens[i + k];
          if (!far || far.sentence !== t.sentence) break;
          const fc = CONCEPTS.get(far.stem);
          if (fc && fc !== "SCOPE" && concept !== "SCOPE") add(`cs:${concept}_${fc}`, 0.9);
        }
      }
      if (t.text.length >= 4) {
        const padded = `#${t.text}#`;
        for (let j = 0; j + 3 <= padded.length; j++) add(`g:${padded.slice(j, j + 3)}`, 0.08);
      }
    }
    const vec = new Float32Array(this.dimensions);
    const mask = this.dimensions - 1;
    for (const [f, { w, n }] of features) {
      const h = fnv1a(f);
      const sign = (fnv1a(`s${f}`) & 1) === 0 ? 1 : -1;
      vec[h & mask] = (vec[h & mask] ?? 0) + sign * w * (1 + Math.log(n));
    }
    return l2normalize(vec);
  }
}
