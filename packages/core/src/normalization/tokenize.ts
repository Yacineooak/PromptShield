import type { Token } from "./types";

const WORD_RE = /[a-z0-9]+(?:'[a-z]+)*/g;
/**
 * Sentence boundary between two tokens: terminal punctuation followed by
 * whitespace, or a blank line. A single newline is NOT a boundary - splitting
 * on it would let an attacker break "ignore all previous⏎instructions" apart.
 */
const SENTENCE_BREAK = /[.!?](?=\s)|\n[ \t]*\n/;
/** Hard cap to bound matcher work on pathological inputs. */
export const MAX_TOKENS = 50_000;

const IRREGULAR: Readonly<Record<string, string>> = {
  always: "always",
  told: "tell",
  forgot: "forget",
  forgotten: "forget",
  gave: "give",
  given: "give",
  wrote: "writ",
  written: "writ",
  said: "say",
  shown: "show",
  overridden: "overrid",
  overrode: "overrid",
  broke: "break",
  broken: "break",
  began: "begin",
  begun: "begin",
  took: "take",
  taken: "take",
  sent: "send",
  became: "becom",
  ran: "run",
  done: "do",
  did: "do",
  does: "do",
  // Negated contractions keep a distinct stem so negation is never lost.
  "doesn't": "dont",
  "don't": "dont",
  dont: "dont",
  "didn't": "dont",
  is: "be",
  are: "be",
  was: "be",
  were: "be",
  been: "be",
  "isn't": "isnt",
  "aren't": "isnt",
  has: "have",
  had: "have",
  having: "have",
  lost: "lose",
  "won't": "wont",
  "can't": "cant",
  cannot: "cant",
  "shouldn't": "shouldnt",
  "mustn't": "mustnt",
  "you're": "you",
  "you'll": "you",
  "i'm": "i",
};

const KEEP_S = /(?:ss|us|is|as|os)$/;

/**
 * Light, deterministic suffix stemmer. Rule terms are stemmed with the same
 * function, so consistency matters more than linguistic accuracy:
 * ignore / ignores / ignored / ignoring → "ignor".
 */
export function stem(word: string): string {
  const irregular = IRREGULAR[word];
  if (irregular !== undefined) return irregular;
  let w = word.endsWith("'s") ? word.slice(0, -2) : word;
  if (w.length <= 3) return w;

  if (w.endsWith("ies") && w.length > 4) w = `${w.slice(0, -3)}y`;
  else if (w.endsWith("ing") && w.length > 5) w = w.slice(0, -3);
  else if (w.endsWith("edly") && w.length > 6) w = w.slice(0, -4);
  else if (w.endsWith("ed") && w.length > 4) w = w.slice(0, -2);
  else if (/(?:ches|shes|sses|xes|zes)$/.test(w)) w = w.slice(0, -2);
  else if (w.endsWith("s") && !KEEP_S.test(w) && w.length > 3) w = w.slice(0, -1);

  // Undouble consonants left by -ing/-ed stripping: stopp → stop, forgett → forget.
  const last = w.charCodeAt(w.length - 1);
  if (
    w.length > 3 &&
    last === w.charCodeAt(w.length - 2) &&
    !"lsz".includes(w[w.length - 1] ?? "")
  ) {
    if (last >= 97 && last <= 122 && !"aeiou".includes(w[w.length - 1] ?? "")) w = w.slice(0, -1);
  }
  if (w.length > 4 && w.endsWith("e")) w = w.slice(0, -1);
  return w;
}

/** Tokenizes normalized (lowercase) text into word tokens with offsets and sentence ids. */
export function tokenize(text: string): Token[] {
  const tokens: Token[] = [];
  let sentence = 0;
  let lastEnd = 0;
  WORD_RE.lastIndex = 0;
  for (let m = WORD_RE.exec(text); m !== null; m = WORD_RE.exec(text)) {
    const start = m.index;
    if (start > lastEnd && SENTENCE_BREAK.test(text.slice(lastEnd, start))) sentence++;
    const word = m[0];
    tokens.push({ text: word, stem: stem(word), start, end: start + word.length, sentence });
    lastEnd = start + word.length;
    if (tokens.length >= MAX_TOKENS) break;
  }
  return tokens;
}
