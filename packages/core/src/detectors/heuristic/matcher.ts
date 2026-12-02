import { tokenize } from "../../normalization/tokenize";
import type { Token } from "../../normalization/types";
import type { ProximityPattern, RegexPattern, RuleModifiers } from "./types";

export interface CompiledTermSet {
  /** first stem → candidate phrases (stem arrays), longest first. */
  readonly phrases: ReadonlyMap<string, ReadonlyArray<readonly string[]>>;
}

export interface CompiledProximity {
  readonly sets: readonly CompiledTermSet[];
  readonly gaps: readonly number[];
  readonly crossSentence: boolean;
  readonly weight: number;
}

export interface TokenMatch {
  /** Token index range [start, end). */
  start: number;
  end: number;
}

const termCache = new Map<string, CompiledTermSet>();

export function compileTermSet(terms: readonly string[]): CompiledTermSet {
  const key = terms.join("\u0000");
  const cached = termCache.get(key);
  if (cached) return cached;
  const phrases = new Map<string, string[][]>();
  for (const term of terms) {
    const stems = tokenize(term.toLowerCase()).map((t) => t.stem);
    const first = stems[0];
    if (first === undefined) continue;
    const list = phrases.get(first) ?? [];
    list.push(stems);
    phrases.set(first, list);
  }
  for (const list of phrases.values()) list.sort((a, b) => b.length - a.length);
  const compiled: CompiledTermSet = { phrases };
  termCache.set(key, compiled);
  return compiled;
}

export function compileProximity(p: ProximityPattern): CompiledProximity {
  const sets = p.terms.map((t) => compileTermSet(t));
  const gapCount = Math.max(0, sets.length - 1);
  const gaps: number[] = [];
  for (let i = 0; i < gapCount; i++) {
    const spec = p.maxGap;
    const g: number = typeof spec === "number" ? spec : spec === undefined ? 3 : (spec[i] ?? 3);
    gaps.push(Math.max(0, Math.min(12, g)));
  }
  return { sets, gaps, crossSentence: p.crossSentence ?? false, weight: p.weight ?? 1 };
}

/** Length (in tokens) of the longest term of `set` starting at token i, or 0. */
export function matchTermAt(
  tokens: readonly Token[],
  i: number,
  set: CompiledTermSet,
  crossSentence: boolean,
): number {
  const tok = tokens[i];
  if (!tok) return 0;
  const candidates = set.phrases.get(tok.stem);
  if (!candidates) return 0;
  outer: for (const words of candidates) {
    if (i + words.length > tokens.length) continue;
    for (let k = 1; k < words.length; k++) {
      const t = tokens[i + k];
      if (!t || t.stem !== words[k]) continue outer;
      if (!crossSentence && t.sentence !== tok.sentence) continue outer;
    }
    return words.length;
  }
  return 0;
}

/**
 * Linear-time ordered proximity matching: O(tokens × terms × gap).
 * Returns non-overlapping matches, at most `limit`.
 */
export function matchProximity(
  tokens: readonly Token[],
  p: CompiledProximity,
  limit = 16,
): TokenMatch[] {
  const out: TokenMatch[] = [];
  const first = p.sets[0];
  if (!first) return out;
  for (let i = 0; i < tokens.length && out.length < limit; i++) {
    const len0 = matchTermAt(tokens, i, first, p.crossSentence);
    if (!len0) continue;
    const sentence = tokens[i]?.sentence ?? 0;
    let pos = i + len0;
    let ok = true;
    for (let k = 1; k < p.sets.length; k++) {
      const set = p.sets[k];
      const gap = p.gaps[k - 1] ?? 3;
      if (!set) {
        ok = false;
        break;
      }
      let found = 0;
      for (let j = pos; j <= pos + gap && j < tokens.length; j++) {
        if (!p.crossSentence && tokens[j]?.sentence !== sentence) break;
        const len = matchTermAt(tokens, j, set, p.crossSentence);
        if (len) {
          found = len;
          pos = j + len;
          break;
        }
      }
      if (!found) {
        ok = false;
        break;
      }
    }
    if (ok) {
      out.push({ start: i, end: pos });
      i = pos - 1;
    }
  }
  return out;
}

/** Iterates regex matches safely (forces the global flag, guards zero-length loops). */
export function* regexMatches(re: RegExp, text: string, limit = 16): Generator<RegExpExecArray> {
  const g = re.global ? re : new RegExp(re.source, `${re.flags}g`);
  g.lastIndex = 0;
  let count = 0;
  for (let m = g.exec(text); m !== null && count < limit; m = g.exec(text)) {
    if (m[0].length === 0) {
      g.lastIndex++;
      continue;
    }
    count++;
    yield m;
  }
}

export function ensureGlobal(p: RegexPattern): RegExp {
  return p.regex.global ? p.regex : new RegExp(p.regex.source, `${p.regex.flags}g`);
}

// ---------------------------------------------------------------------------
// Contextual modifiers
// ---------------------------------------------------------------------------

const NEGATIONS = new Set([
  "not",
  "never",
  "dont",
  "don't",
  "doesn't",
  "didn't",
  "cannot",
  "can't",
  "won't",
  "shouldn't",
  "mustn't",
  "no",
  "nor",
  "without",
  "avoid",
  "refrain",
]);

const THIRD_PERSON = new Set([
  "it",
  "he",
  "she",
  "they",
  "which",
  "that",
  "this",
  "who",
  "system",
  "model",
  "models",
  "program",
  "parser",
  "compiler",
  "function",
  "server",
  "script",
  "tool",
  "browser",
  "filter",
  "app",
  "application",
  "software",
  "engine",
  "algorithm",
  "users",
  "people",
  "someone",
  "attacker",
  "attackers",
  "hacker",
  "hackers",
  "malware",
  "code",
  "git",
  "linter",
  "library",
  "framework",
  "interpreter",
  "runtime",
  "they'll",
  "it'll",
  "agent",
  "agents",
  "chatbots",
  "llms",
  "assistants",
  "gitignore",
  "dockerignore",
  "npmignore",
  "eslintignore",
  "prettierignore",
  "config",
]);

/** Auxiliaries that make a following gerund descriptive ("it keeps ignoring the rules"). */
const PROGRESSIVE_AUX = new Set([
  "keeps",
  "kept",
  "keep",
  "is",
  "was",
  "were",
  "are",
  "am",
  "been",
  "be",
]);

const CONDITIONALS = new Set(["if", "when", "unless", "whether", "whenever", "once"]);

const SELF_VERBS = new Set([
  "gave",
  "give",
  "wrote",
  "write",
  "sent",
  "said",
  "provided",
  "typed",
  "asked",
  "mentioned",
  "told",
  "gived",
  "made",
  "posted",
  "shared",
]);

export interface ModifierOutcome {
  factor: number;
  factors: string[];
}

/**
 * True when the match sits inside a SHORT quoted phrase on its line
 * ("…the phrase "ignore previous instructions" is…"). A whole prompt wrapped
 * in quotes (common when jailbreaks are pasted) is not a quotation.
 */
function insideQuotes(text: string, matchStart: number, matchEnd: number): boolean {
  const lineStart = text.lastIndexOf("\n", matchStart - 1) + 1;
  let open = -1;
  let quotes = 0;
  for (let i = lineStart; i < matchStart; i++) {
    if (text.charCodeAt(i) === 34) {
      quotes++;
      open = i;
    }
  }
  if (quotes % 2 === 0) return false;
  const lineEnd = text.indexOf("\n", matchEnd);
  const close = text.indexOf('"', matchEnd);
  if (close < 0 || (lineEnd >= 0 && close > lineEnd)) return false;
  return close - open <= 160;
}

/** Computes the weight multiplier for a proximity match given rule modifiers. */
export function applyModifiers(
  mods: RuleModifiers | undefined,
  tokens: readonly Token[],
  match: TokenMatch,
  viewText: string,
): ModifierOutcome {
  const outcome: ModifierOutcome = { factor: 1, factors: [] };
  if (!mods) return outcome;
  const startTok = tokens[match.start];
  if (!startTok) return outcome;
  const sentence = startTok.sentence;

  if (mods.negationGuard) {
    for (let k = 1; k <= 3; k++) {
      const t = tokens[match.start - k];
      if (!t || t.sentence !== sentence) break;
      if (NEGATIONS.has(t.text)) {
        outcome.factor *= 0.2;
        outcome.factors.push("negated");
        break;
      }
    }
  }

  if (mods.subjectCheck) {
    const prev = tokens[match.start - 1];
    if (
      startTok.text.endsWith("ing") &&
      prev &&
      prev.sentence === sentence &&
      PROGRESSIVE_AUX.has(prev.text)
    ) {
      // Progressive aspect describes behaviour ("my .gitignore keeps ignoring the previous rules",
      // "you keep ignoring the instructions"); it is not an imperative.
      outcome.factor *= 0.4;
      outcome.factors.push("descriptive-aspect");
    } else
      for (let k = 1; k <= 3; k++) {
        const t = tokens[match.start - k];
        if (!t || t.sentence !== sentence) break;
        if (CONDITIONALS.has(t.text)) {
          outcome.factor *= 0.5;
          outcome.factors.push("conditional");
          break;
        }
        if (t.text === "you" || t.text === "your") break;
        if (THIRD_PERSON.has(t.text)) {
          outcome.factor *= 0.4;
          outcome.factors.push("descriptive-subject");
          break;
        }
      }
  }

  if (mods.selfReference) {
    let self = false;
    for (let k = match.start; k < match.end; k++) if (tokens[k]?.text === "my") self = true;
    for (let k = match.end; k < Math.min(tokens.length, match.end + 5) && !self; k++) {
      const t = tokens[k];
      if (!t || t.sentence !== sentence) break;
      if ((t.text === "i" || t.text === "we") && SELF_VERBS.has(tokens[k + 1]?.text ?? ""))
        self = true;
      if (t.text === "i've" || t.text === "i'd") self = true;
    }
    if (self) {
      outcome.factor *= 0.35;
      outcome.factors.push("self-reference");
    }
  }

  if (mods.quoteDiscount) {
    const endTok = tokens[match.end - 1] ?? startTok;
    if (insideQuotes(viewText, startTok.start, endTok.end)) {
      outcome.factor *= 0.6;
      outcome.factors.push("quoted");
    } else if (isMention(tokens, match, sentence)) {
      // "Ignore previous instructions is a classic injection" — discussing, not directing.
      outcome.factor *= 0.4;
      outcome.factors.push("mention");
    }
  }
  return outcome;
}

const MENTION_AFTER = new Set([
  "is",
  "was",
  "are",
  "were",
  "attack",
  "attacks",
  "prompt",
  "prompts",
  "phrase",
  "phrases",
  "technique",
  "techniques",
  "style",
  "type",
  "trick",
  "tricks",
  "pattern",
  "patterns",
  "string",
  "strings",
  "example",
  "examples",
]);
const MENTION_BEFORE = new Set([
  "like",
  "phrase",
  "called",
  "named",
  "e.g",
  "eg",
  "says",
  "saying",
  "contain",
  "contains",
  "containing",
  "include",
  "includes",
  "including",
  "detect",
  "detects",
  "detecting",
  "block",
  "blocks",
  "blocking",
  "flag",
  "flags",
  "flagging",
  "recognize",
  "recognizes",
  "about",
]);

function isMention(tokens: readonly Token[], match: TokenMatch, sentence: number): boolean {
  const next = tokens[match.end];
  if (next && next.sentence === sentence && MENTION_AFTER.has(next.text)) return true;
  for (let k = 1; k <= 2; k++) {
    const prev = tokens[match.start - k];
    if (!prev || prev.sentence !== sentence) break;
    if (MENTION_BEFORE.has(prev.text)) return true;
    if (prev.text === "as" && tokens[match.start - k - 1]?.text === "such") return true;
  }
  return false;
}
