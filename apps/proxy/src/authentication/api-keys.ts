import { randomBytes } from "node:crypto";
import { safeEqual, sha256Hex } from "@promptshield-js/core";
import type { ApiKeyRecord } from "../configuration/config";

/** Key format: `psk_<id>_<secret>` (secret: 32 random bytes, base64url). */
const KEY_RE = /^psk_([A-Za-z0-9_-]{3,64}?)_([A-Za-z0-9_-]{32,128})$/;

export interface Authenticated {
  keyId: string;
}

export function generateApiKey(id: string): { key: string; configEntry: string } {
  if (!/^[A-Za-z0-9-]{3,64}$/.test(id)) throw new Error("key id must be 3–64 chars [A-Za-z0-9-]");
  const secret = randomBytes(32).toString("base64url");
  return { key: `psk_${id}_${secret}`, configEntry: `${id}:${sha256Hex(secret)}` };
}

/**
 * Verifies `Authorization: Bearer psk_<id>_<secret>` against hashed records.
 * Constant-time hash comparison; unknown ids still hash the secret so timing
 * does not reveal which ids exist.
 */
export function authenticate(
  header: string | undefined,
  records: readonly ApiKeyRecord[],
): Authenticated | null {
  if (!header || header.length > 512) return null;
  const m = /^Bearer\s+(\S+)$/i.exec(header.trim());
  const parsed = m?.[1] ? KEY_RE.exec(m[1]) : null;
  if (!parsed?.[1] || !parsed[2]) return null;
  const [, id, secret] = parsed;
  const digest = sha256Hex(secret);
  const record = records.find((r) => r.id === id);
  const ok = safeEqual(digest, record?.hash ?? "0".repeat(64));
  return ok && record ? { keyId: record.id } : null;
}
