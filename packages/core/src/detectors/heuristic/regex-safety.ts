import { ConfigurationError } from "../../errors";

/**
 * Best-effort static screening of operator-supplied regular expressions for
 * catastrophic-backtracking shapes. It rejects:
 *  - a quantified group that itself contains a quantifier: (a+)+, (\w*)*, (x+){2,}
 *  - backreferences (\1) - non-regular, potentially exponential
 *  - excessive length
 * It cannot prove linearity (e.g. overlapping alternations); built-in rules are
 * additionally covered by timing tests in test/adversarial/redos.test.ts.
 */
const NESTED_QUANTIFIER =
  /\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,?\d*\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d+,\d*\})/;
const BACKREFERENCE = /\\[1-9]|\\k</;

export function assertSafeRegexSource(id: string, source: string, maxLength = 500): void {
  // Checked first and on its own: the shape checks below are regexes too
  // (NESTED_QUANTIFIER is quadratic), so they only ever see bounded input.
  if (source.length > maxLength)
    throw new ConfigurationError(`Unsafe custom pattern "${id}"`, [
      `pattern longer than ${maxLength} characters`,
    ]);
  const issues: string[] = [];
  if (NESTED_QUANTIFIER.test(source))
    issues.push("nested quantifier (potential catastrophic backtracking)");
  if (BACKREFERENCE.test(source)) issues.push("backreferences are not allowed");
  try {
    new RegExp(source);
  } catch (err) {
    issues.push(`invalid regular expression: ${(err as Error).message}`);
  }
  if (issues.length) throw new ConfigurationError(`Unsafe custom pattern "${id}"`, issues);
}

export function compileSafeRegex(id: string, source: string, flags: string): RegExp {
  assertSafeRegexSource(id, source);
  const f = new Set(flags.replace(/[^imsu]/g, "").split(""));
  f.add("g");
  return new RegExp(source, [...f].join(""));
}
