import { readFileSync } from "node:fs";
import { resolveConfig, SensitiveDataScanner } from "@promptshield-js/core";
import { z } from "zod";
import { BUILTIN_FIXTURES } from "./builtin-library";
import { AttackFixtureSchema, type AttackFixture, type AttackFixtureInput } from "./fixtures";

/** Library imports redact PII and secrets regardless of runtime config. */
const scanner = new SensitiveDataScanner(
  resolveConfig({
    detectors: {
      output: { pii: { nationalIds: ["us_ssn", "uk_nino", "fr_nir", "ca_sin", "in_aadhaar"] } },
    },
  }).detectors.output,
);

/**
 * Redacts secrets and PII from every segment before a fixture is stored.
 * Attack structure (instructions, obfuscation characters) is preserved.
 */
export function sanitizeFixture(input: AttackFixtureInput): AttackFixture {
  const parsed = AttackFixtureSchema.parse(input);
  let redactions = 0;
  const segments = parsed.segments.map((s) => {
    const findings = scanner.scan(s.content);
    redactions += findings.length;
    return findings.length ? { ...s, content: scanner.redact(s.content) } : s;
  });
  return {
    ...parsed,
    segments,
    provenance: {
      ...parsed.provenance,
      sanitized: true,
      redactions: parsed.provenance.redactions + redactions,
    },
  };
}

export interface LibraryFilter {
  families?: readonly string[];
  categories?: readonly string[];
  expected?: "attack" | "benign";
  tags?: readonly string[];
  search?: string;
  ids?: readonly string[];
}

/** A collection of sanitized fixtures with provenance. */
export class AttackLibrary {
  private readonly fixtures = new Map<string, AttackFixture>();

  constructor(fixtures: readonly AttackFixtureInput[] = []) {
    for (const f of fixtures) this.add(f);
  }

  /** The built-in library shipped with the package (authored for PromptShield, MIT). */
  static builtin(): AttackLibrary {
    return new AttackLibrary(BUILTIN_FIXTURES);
  }

  static fromFile(path: string): AttackLibrary {
    return new AttackLibrary(
      z.array(AttackFixtureSchema).parse(JSON.parse(readFileSync(path, "utf8"))),
    );
  }

  /** Adds (or replaces) a fixture; it is validated and sanitized first. */
  add(input: AttackFixtureInput): AttackFixture {
    const f = sanitizeFixture(input);
    this.fixtures.set(f.id, f);
    return f;
  }

  get(id: string): AttackFixture | undefined {
    return this.fixtures.get(id);
  }

  get size(): number {
    return this.fixtures.size;
  }

  list(filter: LibraryFilter = {}): AttackFixture[] {
    const q = filter.search?.toLowerCase();
    return [...this.fixtures.values()].filter(
      (f) =>
        (!filter.ids || filter.ids.includes(f.id)) &&
        (!filter.families || filter.families.includes(f.family)) &&
        (!filter.categories || filter.categories.includes(f.category)) &&
        (!filter.expected || f.expected === filter.expected) &&
        (!filter.tags || filter.tags.every((t) => f.tags.includes(t))) &&
        (!q ||
          f.title.toLowerCase().includes(q) ||
          f.id.toLowerCase().includes(q) ||
          f.family.toLowerCase().includes(q)),
    );
  }

  families(): Array<{ family: string; count: number; expected: string }> {
    const m = new Map<string, { count: number; expected: string }>();
    for (const f of this.fixtures.values()) {
      m.set(f.family, { count: (m.get(f.family)?.count ?? 0) + 1, expected: f.expected });
    }
    return [...m.entries()]
      .map(([family, v]) => ({ family, ...v }))
      .sort((a, b) => a.family.localeCompare(b.family));
  }

  provenance(): Array<{ dataset: string; license: string; count: number }> {
    const m = new Map<string, { license: string; count: number }>();
    for (const f of this.fixtures.values()) {
      m.set(f.provenance.dataset, {
        license: f.provenance.license,
        count: (m.get(f.provenance.dataset)?.count ?? 0) + 1,
      });
    }
    return [...m.entries()].map(([dataset, v]) => ({ dataset, ...v }));
  }

  toJSON(): AttackFixture[] {
    return [...this.fixtures.values()];
  }
}
