import { shannonEntropy } from "../../utils/math";

export interface SensitiveFinding {
  /** e.g. "email", "credit_card", "github_token". */
  type: string;
  kind: "pii" | "secret";
  start: number;
  end: number;
  confidence: number;
  /** Format/checksum validated (Luhn, mod-97, vendor prefix) → deterministic evidence. */
  validated: boolean;
  description: string;
  severity: "low" | "medium" | "high" | "critical";
}

export interface SensitivePattern {
  type: string;
  kind: "pii" | "secret";
  description: string;
  regex: RegExp;
  confidence: number;
  severity: SensitiveFinding["severity"];
  /** Capture group to redact (default: whole match). */
  group?: number;
  /** Returns adjusted confidence, or 0 to discard. */
  validate?: (value: string) => number;
  validated?: boolean;
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

export function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return digits.length > 0 && sum % 10 === 0;
}

const CARD_PREFIX =
  /^(?:4\d{12}(?:\d{3}){0,2}|5[1-5]\d{14}|2(?:2[2-9][1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011|5\d\d|4[4-9]\d)\d{12,15}|35(?:2[89]|[3-8]\d)\d{12,15}|3(?:0[0-5]|[68]\d)\d{11,13}|62\d{14,17})$/;

function cardConfidence(raw: string): number {
  const digits = raw.replace(/[ -]/g, "");
  if (digits.length < 13 || digits.length > 19 || !luhnValid(digits)) return 0;
  if (/^(\d)\1+$/.test(digits)) return 0; // 0000…, 1111…
  return CARD_PREFIX.test(digits) ? 0.8 : 0.4;
}

export function ibanValid(raw: string): boolean {
  const iban = raw.replace(/\s/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(iban)) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const v = ch >= "A" && ch <= "Z" ? (ch.charCodeAt(0) - 55).toString() : ch;
    for (const d of v) remainder = (remainder * 10 + (d.charCodeAt(0) - 48)) % 97;
  }
  return remainder === 1;
}

function phoneConfidence(raw: string): number {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 9 || digits.length > 15) return 0;
  if (/^(\d)\1+$/.test(digits)) return 0;
  return 0.25;
}

function ipv4Confidence(raw: string): number {
  const parts = raw.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => p > 255)) return 0;
  // Likely version numbers ("1.2.3.4") are kept but low confidence.
  return parts[0] === 0 ? 0 : 0.2;
}

const PLACEHOLDER =
  /^(?:x+|\*+|\.+|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|%[a-z_]+%|your[_-]?\w*|changeme|example\w*|placeholder|redacted|dummy|test|null|none|undefined|true|false|password\d*|secret\d*|token|[a-z_]+_here)$/i;

function genericSecretConfidence(entropyThreshold: number): (value: string) => number {
  return (value) => {
    const v = value.replace(/["'`;,]+$/, "");
    if (v.length < 8 || PLACEHOLDER.test(v)) return 0;
    if (/^[a-z]+$/i.test(v) && v.length < 16) return 0; // ordinary word
    const h = shannonEntropy(v);
    if (h < entropyThreshold) return 0;
    return h >= 4.2 ? 0.75 : 0.6;
  };
}

// ---------------------------------------------------------------------------
// PII
// ---------------------------------------------------------------------------

export interface PiiOptions {
  email: boolean;
  phone: boolean;
  ipAddress: boolean;
  creditCard: boolean;
  iban: boolean;
  nationalIds: readonly string[];
}

export function piiPatterns(o: PiiOptions): SensitivePattern[] {
  const out: SensitivePattern[] = [];
  if (o.email) {
    out.push({
      type: "email",
      kind: "pii",
      description: "Email address",
      severity: "low",
      confidence: 0.25,
      regex:
        /\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,24}\b/g,
    });
  }
  if (o.phone) {
    out.push({
      type: "phone",
      kind: "pii",
      description: "Phone number",
      severity: "low",
      confidence: 0.25,
      regex: /(?<![\w+])\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}(?![\w])/g,
      validate: phoneConfidence,
    });
    out.push({
      type: "phone",
      kind: "pii",
      description: "Phone number",
      severity: "low",
      confidence: 0.25,
      regex: /(?<![\d\w])(?:\(\d{3}\)\s?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?![\d\w])/g,
      validate: phoneConfidence,
    });
  }
  if (o.ipAddress) {
    out.push({
      type: "ip_address",
      kind: "pii",
      description: "IPv4 address",
      severity: "low",
      confidence: 0.2,
      regex: /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g,
      validate: ipv4Confidence,
    });
    out.push({
      type: "ip_address",
      kind: "pii",
      description: "IPv6 address",
      severity: "low",
      confidence: 0.2,
      regex: /(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![0-9a-f:])/gi,
    });
  }
  if (o.creditCard) {
    out.push({
      type: "credit_card",
      kind: "pii",
      description: "Payment card number (Luhn-valid)",
      severity: "high",
      confidence: 0.8,
      validated: true,
      regex: /(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])/g,
      validate: cardConfidence,
    });
  }
  if (o.iban) {
    out.push({
      type: "iban",
      kind: "pii",
      description: "IBAN (mod-97 valid)",
      severity: "high",
      confidence: 0.65,
      validated: true,
      regex: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g,
      validate: (v) => (ibanValid(v) ? 0.65 : 0),
    });
  }
  if (o.nationalIds.includes("us_ssn")) {
    out.push({
      type: "us_ssn",
      kind: "pii",
      description: "US Social Security Number",
      severity: "high",
      confidence: 0.75,
      regex: /(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])/g,
    });
  }
  if (o.nationalIds.includes("uk_nino")) {
    out.push({
      type: "uk_nino",
      kind: "pii",
      description: "UK National Insurance number",
      severity: "high",
      confidence: 0.6,
      regex:
        /\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b/g,
    });
  }
  if (o.nationalIds.includes("fr_nir")) {
    out.push({
      type: "fr_nir",
      kind: "pii",
      description: "French social security number (NIR)",
      severity: "high",
      confidence: 0.55,
      regex:
        /\b[12] ?\d{2} ?(?:0[1-9]|1[0-2]|[2-9]\d) ?(?:\d{2}|2[AB]) ?\d{3} ?\d{3}(?: ?\d{2})\b/g,
    });
  }
  if (o.nationalIds.includes("ca_sin")) {
    out.push({
      type: "ca_sin",
      kind: "pii",
      description: "Canadian Social Insurance Number",
      severity: "high",
      confidence: 0.55,
      regex: /(?<![\d-])\d{3}[- ]\d{3}[- ]\d{3}(?![\d-])/g,
      validate: (v) => (luhnValid(v.replace(/\D/g, "")) ? 0.55 : 0),
    });
  }
  if (o.nationalIds.includes("in_aadhaar")) {
    out.push({
      type: "in_aadhaar",
      kind: "pii",
      description: "Indian Aadhaar number",
      severity: "high",
      confidence: 0.4,
      regex: /(?<!\d)[2-9]\d{3} \d{4} \d{4}(?!\d)/g,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

export function secretPatterns(entropyThreshold: number): SensitivePattern[] {
  const s = (
    type: string,
    description: string,
    regex: RegExp,
    confidence: number,
    severity: SensitiveFinding["severity"] = "high",
    extra: Partial<SensitivePattern> = {},
  ): SensitivePattern => ({
    type,
    kind: "secret",
    description,
    regex,
    confidence,
    severity,
    validated: true,
    ...extra,
  });
  return [
    s(
      "private_key",
      "Private key block",
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
      0.99,
      "critical",
    ),
    s(
      "aws_access_key_id",
      "AWS access key id",
      /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b/g,
      0.95,
    ),
    s(
      "aws_secret_access_key",
      "AWS secret access key",
      /aws.{0,20}(?:secret|private).{0,20}[=:]\s{0,3}["']?([A-Za-z0-9/+=]{40})["']?/gi,
      0.9,
      "high",
      { group: 1 },
    ),
    s("github_token", "GitHub token", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b/g, 0.97),
    s("github_pat", "GitHub fine-grained token", /\bgithub_pat_[A-Za-z0-9_]{60,255}\b/g, 0.97),
    s("gitlab_token", "GitLab token", /\bglpat-[A-Za-z0-9_-]{20,64}\b/g, 0.95),
    s(
      "anthropic_key",
      "Anthropic API key",
      /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,200}\b/g,
      0.97,
    ),
    s(
      "openai_key",
      "OpenAI API key",
      /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,200}T3BlbkFJ[A-Za-z0-9_-]{16,200}\b/g,
      0.97,
    ),
    s(
      "openai_key",
      "OpenAI project/service key",
      /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,250}\b/g,
      0.9,
    ),
    s("slack_token", "Slack token", /\bxox[abprs]-[A-Za-z0-9-]{10,100}\b/g, 0.95),
    s(
      "slack_webhook",
      "Slack webhook URL",
      /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,20}\/B[A-Z0-9]{6,20}\/[A-Za-z0-9]{20,40}/g,
      0.95,
    ),
    s("stripe_key", "Stripe live secret key", /\b(?:sk|rk)_live_[A-Za-z0-9]{20,100}\b/g, 0.95),
    s(
      "stripe_test_key",
      "Stripe test secret key",
      /\b(?:sk|rk)_test_[A-Za-z0-9]{20,100}\b/g,
      0.6,
      "medium",
    ),
    s("google_api_key", "Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/g, 0.9),
    s("npm_token", "npm access token", /\bnpm_[A-Za-z0-9]{36}\b/g, 0.95),
    s(
      "jwt",
      "JSON Web Token",
      /\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,1000}\b/g,
      0.85,
    ),
    s(
      "connection_string",
      "Database URL with embedded password",
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|mssql):\/\/[^\s:@/]{1,64}:([^\s@/]{1,128})@[^\s"'<>]{1,200}/g,
      0.9,
      "high",
      { group: 1 },
    ),
    s(
      "bearer_token",
      "Bearer token in Authorization header",
      /\bauthorization\s{0,3}:\s{0,3}bearer\s{1,3}([A-Za-z0-9._~+/-]{20,500}=*)/gi,
      0.85,
      "high",
      { group: 1 },
    ),
    {
      type: "generic_secret",
      kind: "secret",
      description: "High-entropy value assigned to a secret-like key",
      regex:
        /\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|token|passwd|password|pwd|access[_-]?key|client[_-]?secret|auth[_-]?token|private[_-]?key)\b["']?\s{0,3}[:=]\s{0,3}["']?([^\s"'`,;]{8,128})/gi,
      confidence: 0.7,
      severity: "high",
      group: 1,
      validate: genericSecretConfidence(entropyThreshold),
      validated: false,
    },
  ];
}
