import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

export function hmacHex(key: string, input: string): string {
  return createHmac("sha256", key).update(input, "utf8").digest("hex");
}

/** Cryptographically secure random bytes encoded as lowercase base32 (RFC 4648 alphabet). */
export function randomBase32(bytes: number): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  const buf = randomBytes(bytes);
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

export function newId(prefix?: string): string {
  const id = randomUUID();
  return prefix ? `${prefix}_${id}` : id;
}

/** Constant-time string comparison (lengths are compared first, which leaks only length). */
export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/**
 * Pseudonymous fingerprint for correlating values (e.g. the same redacted
 * email appearing twice) without storing them. With a per-process random salt
 * fingerprints are only comparable within one process; configure
 * `privacy.fingerprintSalt` for cross-instance correlation.
 */
export class Fingerprinter {
  private readonly salt: string;

  constructor(salt?: string) {
    this.salt = salt ?? randomBase32(24);
  }

  fingerprint(value: string, length = 12): string {
    return hmacHex(this.salt, value).slice(0, length);
  }
}
