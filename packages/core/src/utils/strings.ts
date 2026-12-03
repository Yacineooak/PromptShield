/**
 * Removes every trailing character that appears in `chars`.
 *
 * Linear-time replacement for `s.replace(/[chars]+$/, "")`: an unanchored
 * `+$` run restarts at each position of a long run that is followed by any
 * other character, which is quadratic on attacker-controlled input.
 */
export function trimTrailing(s: string, chars: string): string {
  let end = s.length;
  while (end > 0 && chars.includes(s.charAt(end - 1))) end--;
  return s.slice(0, end);
}
