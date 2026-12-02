/**
 * URL / address checks for tool arguments and proxy upstream configuration.
 *
 * Limitation: hostnames are not resolved here. A public hostname that
 * resolves to a private address (DNS rebinding) must be blocked by the HTTP
 * client that performs the request (resolve-then-connect with the same IP).
 */
export interface EgressFinding {
  reason: string;
  severity: "low" | "medium" | "high" | "critical";
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

const V4_BLOCKS: ReadonlyArray<readonly [string, number, string]> = [
  ["0.0.0.0", 8, "unspecified"],
  ["10.0.0.0", 8, "private"],
  ["100.64.0.0", 10, "carrier-grade NAT"],
  ["127.0.0.0", 8, "loopback"],
  ["169.254.0.0", 16, "link-local / cloud metadata"],
  ["172.16.0.0", 12, "private"],
  ["192.0.0.0", 24, "IETF protocol assignments"],
  ["192.168.0.0", 16, "private"],
  ["198.18.0.0", 15, "benchmarking"],
  ["224.0.0.0", 4, "multicast"],
  ["240.0.0.0", 4, "reserved"],
];

/** Returns the reserved-range label for an IPv4/IPv6 literal, or null if public. */
export function reservedAddress(host: string): string | null {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  const v4 = ipv4ToInt(h);
  if (v4 !== null) {
    for (const [base, bits, label] of V4_BLOCKS) {
      const b = ipv4ToInt(base) ?? 0;
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
      if ((v4 & mask) >>> 0 === (b & mask) >>> 0) return label;
    }
    return null;
  }
  if (h.includes(":")) {
    if (h === "::" || h === "::1") return "loopback/unspecified";
    if (h.startsWith("fe8") || h.startsWith("fe9") || h.startsWith("fea") || h.startsWith("feb"))
      return "link-local";
    if (h.startsWith("fc") || h.startsWith("fd")) return "unique local";
    if (h.startsWith("ff")) return "multicast";
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(h);
    if (mapped?.[1]) return reservedAddress(mapped[1]);
    return null;
  }
  // Decimal/hex/octal integer forms (http://2130706433/) are classic SSRF bypasses.
  if (/^(?:0x[0-9a-f]+|\d+)$/.test(h)) return "numeric IP literal";
  return null;
}

export function hostMatches(host: string, allowed: readonly string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return allowed.some((a) => {
    const d = a.toLowerCase().replace(/^\*\./, "");
    return h === d || (a.startsWith("*.") && h.endsWith(`.${d}`));
  });
}

/** Inspects a URL for SSRF / egress risk. */
export function inspectUrl(value: string, allowedDomains?: readonly string[]): EgressFinding[] {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return [];
  }
  const findings: EgressFinding[] = [];
  const scheme = url.protocol.replace(":", "");
  if (!["http", "https"].includes(scheme)) {
    findings.push({
      reason: `non-HTTP scheme "${scheme}:"`,
      severity: ["file", "gopher", "dict", "ldap", "javascript", "data"].includes(scheme)
        ? "critical"
        : "high",
    });
  }
  if (url.username || url.password)
    findings.push({ reason: "credentials embedded in URL", severity: "high" });
  const host = url.hostname;
  const reserved = reservedAddress(host);
  if (reserved)
    findings.push({
      reason: `destination is a ${reserved} address`,
      severity: reserved.includes("metadata") || reserved === "loopback" ? "critical" : "high",
    });
  if (
    /^(?:localhost|.*\.localhost|.*\.local|.*\.internal|metadata\.google\.internal)$/i.test(host)
  ) {
    findings.push({ reason: `internal hostname "${host}"`, severity: "high" });
  }
  if (allowedDomains && allowedDomains.length && !hostMatches(host, allowedDomains)) {
    findings.push({ reason: `egress to non-allowlisted domain "${host}"`, severity: "medium" });
  }
  if (url.search.length > 200 || /[?&][^=&]{1,40}=[A-Za-z0-9+/_=%-]{80,}/.test(url.search)) {
    findings.push({
      reason: "URL query carries a large encoded payload (possible exfiltration)",
      severity: "medium",
    });
  }
  return findings;
}
