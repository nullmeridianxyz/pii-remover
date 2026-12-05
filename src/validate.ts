import { isIP } from "node:net";

export function digitsOnly(value: string): string {
  return value.replace(/\D/g, "");
}

export function luhn(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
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

/** Payment card: 13-19 digits, a major-network leading digit (2-6), and a valid Luhn checksum. */
export function isCardNumber(raw: string): boolean {
  const digits = digitsOnly(raw);
  if (digits.length < 13 || digits.length > 19) return false;
  if (!/^[2-6]/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  return luhn(digits);
}

/** US SSN structural rules: area not 000, 666 or 9xx; group not 00; serial not 0000. */
export function isSsn(raw: string): boolean {
  const digits = digitsOnly(raw);
  if (digits.length !== 9) return false;
  const area = digits.slice(0, 3);
  const group = digits.slice(3, 5);
  const serial = digits.slice(5);
  if (area === "000" || area === "666" || area[0] === "9") return false;
  if (group === "00" || serial === "0000") return false;
  return true;
}

/**
 * US National Provider Identifier: 10 digits starting with 1 or 2, Luhn check digit computed over the
 * number prefixed with the card-issuer constant 80840 (CMS NPI standard).
 */
export function isNpi(raw: string): boolean {
  const digits = digitsOnly(raw);
  if (digits.length !== 10 || !/^[12]/.test(digits)) return false;
  return luhn(`80840${digits}`);
}

/** A labeled record / member id: 4-24 chars, at least one digit, not all one repeated character. */
export function isLabeledId(raw: string): boolean {
  const compact = raw.replace(/[\s-]/g, "");
  if (compact.length < 4 || compact.length > 24) return false;
  if (!/\d/.test(compact)) return false;
  if (/^(.)\1+$/.test(compact)) return false;
  return true;
}

/** JWT shape check: three base64url parts, and the header decodes to a JSON object with an "alg". */
export function isJwt(raw: string): boolean {
  const parts = raw.split(".");
  if (parts.length !== 3 || parts[0].length < 10 || parts[1].length < 4) return false;
  if (!parts.every((p) => /^[A-Za-z0-9_-]*$/.test(p))) return false;
  try {
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as unknown;
    return !!header && typeof header === "object" && typeof (header as { alg?: unknown }).alg === "string";
  } catch {
    return false;
  }
}

/** IBAN length by country (subset covering EU/EEA, UK, CH and common others). */
export const IBAN_LENGTHS: Record<string, number> = {
  AD: 24, AE: 23, AT: 20, BE: 16, BG: 22, BH: 22, BR: 29, CH: 21, CY: 28, CZ: 24, DE: 22, DK: 18, EE: 20,
  ES: 24, FI: 18, FR: 27, GB: 22, GI: 23, GR: 27, HR: 21, HU: 28, IE: 22, IL: 23, IS: 26, IT: 27, KW: 30,
  LI: 21, LT: 20, LU: 20, LV: 21, MC: 27, MT: 31, NL: 18, NO: 15, PL: 28, PT: 25, QA: 29, RO: 24, SA: 24,
  SE: 24, SI: 19, SK: 24, SM: 27, TR: 26, UA: 29,
};

export function ibanChecksumOk(iban: string): boolean {
  const compact = iban.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compact)) return false;
  const expected = IBAN_LENGTHS[compact.slice(0, 2)];
  if (!expected || compact.length !== expected) return false;
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const chunk = code >= 65 ? String(code - 55) : ch;
    for (const digit of chunk) remainder = (remainder * 10 + (digit.charCodeAt(0) - 48)) % 97;
  }
  return remainder === 1;
}

/** IP address that identifies a host. Loopback and unspecified addresses are not treated as PII. */
export function isIdentifyingIp(raw: string): boolean {
  const kind = isIP(raw);
  if (kind === 4) return !raw.startsWith("127.") && raw !== "0.0.0.0";
  if (kind === 6) return raw !== "::1" && raw !== "::" && /[0-9a-f]/i.test(raw);
  return false;
}

/** Rough check that a captured secret value looks like a credential rather than a word. */
export function looksLikeSecretValue(value: string): boolean {
  if (value.length < 16) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(value)).length;
  return /\d/.test(value) && classes >= 2;
}
