import { AMBIGUOUS, GIVEN_NAMES, NAME_VERBS, NOT_NAME } from "./names.ts";
import { deobfuscatedDetections } from "./obfuscation.ts";
import { ENTITY_TYPES, type Detection, type EntityType, type PiiConfig } from "./types.ts";
import {
  IBAN_LENGTHS,
  ibanChecksumOk,
  isCardNumber,
  isIdentifyingIp,
  isJwt,
  isLabeledId,
  isNpi,
  isSsn,
  looksLikeSecretValue,
} from "./validate.ts";

/** Thrown when a recognizer fails. Callers must treat this as "do not send". */
export class PiiDetectionError extends Error {
  readonly recognizer: string;
  constructor(recognizer: string, cause: unknown) {
    super(`PII recognizer "${recognizer}" failed; failing closed.`);
    this.name = "PiiDetectionError";
    this.recognizer = recognizer;
    this.cause = cause;
  }
}

interface Recognizer {
  name: string;
  type: EntityType;
  /** Cheap necessary condition (fast-path pre-scan). When it is false the recognizer cannot match, so it is skipped. */
  gate?: (text: string, pre: PreScan) => boolean;
  find(text: string): Array<{ start: number; end: number }>;
}

/** One pass of cheap checks shared by every recognizer's gate. */
interface PreScan {
  digit: boolean;
}
const DIGIT_RE = /\d/;
const API_KEY_GATES = [
  "sk-", /AKIA|ASIA|AGPA|AIDA|AROA/, /gh[pousr]_/, "github_pat_", "glpat-", /xox[abposr]-/, /[srp]k_(?:live|test)_/, "AIza", "eyJ",
  "xapp-", "hooks.slack.com", "whsec_", "ya29.", "GOCSPX-", "npm_", "hf_", "SG.", "pypi-", "shpat_", /SK[0-9a-f]{32}/,
];
const KEYED_SECRET_GATE = /api[_-]?key|apikey|secret|token|access[_-]?key|auth[_-]?key/i;
const PASSWORD_GATE = /pass|pwd/i;
const SSN_CONTEXT_GATE = /ssn|social security/i;
const has = (needle: string | RegExp) => (t: string) => (typeof needle === "string" ? t.includes(needle) : needle.test(t));
const digits = (_t: string, pre: PreScan) => pre.digit;

/** Higher wins when two detections overlap. */
const PRIORITY: Record<EntityType, number> = {
  PRIVATE_KEY: 100,
  API_KEY: 90,
  PASSWORD: 85,
  EMAIL: 80,
  IBAN: 75,
  CREDIT_CARD: 70,
  NPI: 68,
  SSN: 65,
  MRN: 64,
  HEALTH_ID: 63,
  DOB: 62,
  IP_ADDRESS: 60,
  PHONE: 55,
  ADDRESS: 50,
  PERSON: 40,
};

/**
 * Global copies of each pattern, compiled once: the hot path runs every recognizer on every chunk.
 * The "d" (indices) flag makes exec slower, so it is only added for patterns read through a capture group.
 */
const COMPILED = new WeakMap<RegExp, RegExp>();
const COMPILED_D = new WeakMap<RegExp, RegExp>();
function compiled(re: RegExp, indices: boolean): RegExp {
  const cache = indices ? COMPILED_D : COMPILED;
  let global = cache.get(re);
  if (!global) {
    let flags = re.flags.includes("g") ? re.flags : re.flags + "g";
    if (indices && !flags.includes("d")) flags += "d";
    global = new RegExp(re.source, flags);
    cache.set(re, global);
  }
  return global;
}

function all(re: RegExp, text: string, group = 0, accept?: (value: string, match: RegExpExecArray) => boolean) {
  const out: Array<{ start: number; end: number }> = [];
  const global = compiled(re, group !== 0);
  global.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = global.exec(text)) !== null) {
    if (match[0].length === 0) {
      global.lastIndex += 1;
      continue;
    }
    let start: number;
    let end: number;
    if (group === 0) {
      start = match.index;
      end = start + match[0].length;
    } else {
      const span = match.indices?.[group];
      if (!span) continue;
      start = span[0];
      end = span[1];
    }
    const value = group === 0 ? match[0] : text.slice(start, end);
    if (!accept || accept(value, match)) out.push({ start, end });
  }
  return out;
}


const STICKY = new WeakMap<RegExp, RegExp>();
/**
 * Same result as all(), but the pattern is only tried (sticky) at candidate start positions found by a
 * cheap literal pre-scan. `starts` must yield, in ascending order, every position where `re` could match.
 */
function anchoredAll(
  re: RegExp,
  text: string,
  starts: Iterable<number>,
  group = 0,
  accept?: (value: string, match: RegExpExecArray) => boolean,
) {
  let sticky = STICKY.get(re);
  if (!sticky) {
    sticky = new RegExp(re.source, re.flags.replace("g", "") + "y" + (group !== 0 && !re.flags.includes("d") ? "d" : ""));
    STICKY.set(re, sticky);
  }
  const out: Array<{ start: number; end: number }> = [];
  let lastEnd = 0;
  for (const p of starts) {
    if (p < lastEnd) continue;
    sticky.lastIndex = p;
    const match = sticky.exec(text);
    if (!match || match[0].length === 0) continue;
    lastEnd = p + match[0].length;
    let start = p;
    let end = lastEnd;
    if (group !== 0) {
      const span = match.indices?.[group];
      if (!span) continue;
      start = span[0];
      end = span[1];
    }
    const value = text.slice(start, end);
    if (!accept || accept(value, match)) out.push({ start, end });
  }
  return out;
}

const isLocalPart = (c: number) =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 46 || c === 95 || c === 37 || c === 43 || c === 45;
const isWordChar = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
const isHexOrColon = (c: number) => (c >= 48 && c <= 58) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
const isLetter = (c: number) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isSchemeChar = (c: number) => isLetter(c) || (c >= 48 && c <= 57) || c === 43 || c === 46 || c === 45;

/** Email can only start at the beginning of the local-part run that ends right before an "@". */
function* emailStarts(text: string): Generator<number> {
  for (let at = text.indexOf("@"); at !== -1; at = text.indexOf("@", at + 1)) {
    let s = at;
    while (s > 0 && isLocalPart(text.charCodeAt(s - 1))) s -= 1;
    if (s < at) yield s;
  }
}

/** IPv6 must cover a whole run of hex digits and colons (its lookarounds forbid either at the edges). */
function* ipv6Starts(text: string): Generator<number> {
  for (let c = text.indexOf(":"); c !== -1; ) {
    let s = c;
    while (s > 0 && isHexOrColon(text.charCodeAt(s - 1))) s -= 1;
    let e = c;
    while (e < text.length && isHexOrColon(text.charCodeAt(e))) e += 1;
    yield s;
    c = text.indexOf(":", e);
  }
}

/** A keyed secret starts at the beginning of the word that holds its key name. */
const KEY_NAME_RE = /api[_-]?key|apikey|secret|token|access[_-]?key|auth[_-]?key/gi;
function* keyedSecretStarts(text: string): Generator<number> {
  KEY_NAME_RE.lastIndex = 0;
  let prev = -1;
  let m: RegExpExecArray | null;
  while ((m = KEY_NAME_RE.exec(text)) !== null) {
    let s = m.index;
    while (s > 0 && isWordChar(text.charCodeAt(s - 1))) s -= 1;
    if (s !== prev) yield s;
    prev = s;
  }
}

/** URL credentials start at a word-boundary letter inside the scheme run before "://". */
function* urlCredentialStarts(text: string): Generator<number> {
  let floor = 0;
  for (let c = text.indexOf("://"); c !== -1; c = text.indexOf("://", c + 1)) {
    let s = c;
    while (s > floor && isSchemeChar(text.charCodeAt(s - 1))) s -= 1;
    for (let p = s; p < c; p += 1) {
      if (isLetter(text.charCodeAt(p)) && (p === 0 || !isWordChar(text.charCodeAt(p - 1)))) yield p;
    }
    floor = c;
  }
}


/** Every \p{Lu} is A-Z or at/above U+00C0, so this non-unicode scan finds a superset of uppercase starts, fast. */
const UPPER_START_RE = /[A-Z\u00C0-\uFFFF]/g;
function* upperStarts(text: string): Generator<number> {
  UPPER_START_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = UPPER_START_RE.exec(text)) !== null) yield m.index;
}

/**
 * Where ADDRESS_CUE_RE can start. "Not after an ASCII word char" admits every position its unicode,
 * case-insensitive \b admits, and U+017F (long s) case-folds to "s" under /iu, so it is listed explicitly.
 */
const ADDRESS_CUE_START_RE = /(?<![A-Za-z0-9_])(?:at|on|via|vi[sS\u017F]iting|located at|addre[sS\u017F][sS\u017F]|live[sS\u017F] on|moved to|[sS\u017F]hip to|deliver to)/gi;
function* addressCueStarts(text: string): Generator<number> {
  ADDRESS_CUE_START_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = ADDRESS_CUE_START_RE.exec(text)) !== null) {
    yield m.index;
    ADDRESS_CUE_START_RE.lastIndex = m.index + 1;
  }
}

// ---------------------------------------------------------------- secrets

const PEM_BEGIN_RE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g;
const PEM_END_RE = /-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g;
/** What follows a header when real key material does: newline, optional RFC 1421 headers, then base64. */
/** Also accepts JSON-escaped line breaks ("\\n", "\\r\\n"), as in a service-account key inside a JSON string. */
const PEM_BODY_RE = /[^\S\n]*(?:\r?\n|(?:\\r)?\\n)(?:(?:[A-Za-z-]+:[^\n]*?)?(?:\r?\n|(?:\\r)?\\n))*[A-Za-z0-9+/=]{20,}/y;

/**
 * BEGIN ... END private-key blocks, found in linear time. A single
 * `BEGIN[\s\S]*?END` regex rescans to the end of the text for every BEGIN marker
 * when no END exists, which is quadratic (1 MB of repeated markers took ~15 s).
 * Once one BEGIN has no END after it, no later BEGIN has one either.
 */
function findPrivateKeys(text: string, includeUnterminated = false): Array<{ start: number; end: number }> {
  const out: Array<{ start: number; end: number }> = [];
  let pos = 0;
  for (;;) {
    PEM_BEGIN_RE.lastIndex = pos;
    const begin = PEM_BEGIN_RE.exec(text);
    if (!begin) break;
    PEM_END_RE.lastIndex = begin.index + begin[0].length;
    const end = PEM_END_RE.exec(text);
    if (!end) {
      // A key cut off before its END marker (truncated paste, size-limited log line) is still key
      // material. Fail closed: cover everything from the header to the end of the text. A bare
      // mention of the header with no key body after it is prose, not a key.
      PEM_BODY_RE.lastIndex = begin.index + begin[0].length;
      if (includeUnterminated && PEM_BODY_RE.test(text)) out.push({ start: begin.index, end: text.length });
      break;
    }
    const stop = end.index + end[0].length;
    out.push({ start: begin.index, end: stop });
    pos = stop;
  }
  return out;
}

const API_KEY_PATTERNS: RegExp[] = [
  /(?<![A-Za-z0-9_-])sk-(?:proj-|ant-(?:api|admin)\d{2}-|live-|svcacct-)?[A-Za-z0-9_-]{20,}/,
  /(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}(?![0-9A-Z])/,
  /(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,255}/,
  /(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,255}/,
  /(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{20,}/,
  /(?<![A-Za-z0-9-])xox[abposr]-[A-Za-z0-9-]{10,}/,
  /(?<![A-Za-z0-9_])(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}/,
  /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}/,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}/,
  // Slack app-level token and incoming webhook URL
  /(?<![A-Za-z0-9_-])xapp-\d-[A-Z0-9]{8,}-\d{6,}-[A-Za-z0-9]{24,}/,
  /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9_/-]{20,}/,
  // Stripe webhook signing secret
  /(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{24,}/,
  // Google Cloud OAuth access token and OAuth client secret
  /(?<![A-Za-z0-9_.-])ya29\.[0-9A-Za-z_-]{30,}/,
  /(?<![A-Za-z0-9_-])GOCSPX-[0-9A-Za-z_-]{28,}/,
  // npm, Hugging Face, SendGrid, PyPI, Shopify, Twilio API key sid
  /(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9_])hf_[A-Za-z]{30,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9_.-])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{50,}/,
  /(?<![A-Za-z0-9_])shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![0-9A-Za-z])/,
];

/** Any JWT (three base64url parts) whose header decodes to JSON with an "alg". Catches non-eyJ payloads too. */
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{0,}/;

/** `name = value` where the name says it is a key, token or secret. Captures the value only. */
const KEYED_SECRET_RE =
  /\b[A-Za-z0-9_]*(?:api[_-]?key|apikey|secret|token|access[_-]?key|client[_-]?secret|auth[_-]?key)[A-Za-z0-9_]*["']?\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{16,})/i;
const BEARER_RE = /\bBearer\s+([A-Za-z0-9._~+/-]{20,}=*)/;

const PASSWORD_RE = /\b(?:password|passwd|pwd|passphrase|pass)\b["']?\s*(?:is|:|=)\s*["']?([^\s"',;]+)/i;
const URL_CREDENTIAL_RE = /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:([^\s@/]+)@/i;
const NOT_A_PASSWORD = new Set(
  "required incorrect wrong missing set empty invalid expired the a an not too reset changed weak strong correct".split(" "),
);

// ---------------------------------------------------------------- contact and ids

const EMAIL_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9-])/;

const NANP_RE = /(?<![\w+])(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?![\d])/;
const INTL_RE = /(?<![\w+])\+[1-9]\d{0,2}(?:[\s.-]?\(?\d{1,4}\)?){2,6}(?![\d])/;

/** Other phone shapes: starts with +, ( or 0, or follows a phone cue word. 9-15 digits, not date- or SSN-shaped. */
const PHONE_LEADING_RE = /(?<![\w+.\-])(?:\+|\(|0)[\d().\s-]{7,24}\d(?![\w])/;
const PHONE_CUE_RE = /\b(?:call|phone|tel|telephone|mobile|cell|text|reach|whatsapp|fax|contact number|phone number)\b[^\n\d@]{0,20}?([+(]?\d[\d().\s-]{7,24}\d)(?![\w])/i;
function phoneShaped(value: string): boolean {
  const digits = value.replace(/\D/g, "").length;
  if (digits < 9 || digits > 15) return false;
  if (!/[\s().-]/.test(value) && !value.startsWith("+")) return false;
  if (/^\d{3}-\d{2}-\d{4}$/.test(value)) return false;
  if (/^\d{1,4}[./-]\d{1,2}[./-]\d{1,4}$/.test(value)) return false;
  if (/\s{2,}/.test(value.trim())) return false;
  return true;
}

const SSN_RE = /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/;
const SSN_CONTEXT_RE = /\b(?:SSN|social security(?: number| no\.?)?)\s*(?:#|:|is)?\s*(\d{9})(?!\d)/i;

const CARD_RE = /(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d])/;

const IPV4_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)/;
const IPV6_RE = /(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])/;
const VERSION_CONTEXT_RE = /\b(?:version|ver\.?|v|build|release|rev)\s*$/i;

// ---------------------------------------------------------------- medical / PHI

/** Medical record number after its label: "MRN: 00482913", "Medical Record #: A-2291-77", "Patient ID 7781-22". */
const MRN_RE =
  /\b(?:MRN|M\.R\.N\.?|Medical Record(?: Number| No\.?| #|#)?|Med(?:ical)?\.? Rec(?:ord)?\.? (?:#|No\.?|Number)|Patient (?:ID|Number|No\.?|#)|Chart (?:#|No\.?|Number|ID)|Account (?:#|No\.?) \(?(?:medical|hospital)\)?)\s*(?:#|:|=|-|is)?\s*:?\s*([A-Za-z0-9][A-Za-z0-9-]{3,23})(?![A-Za-z0-9-])/i;
const MRN_GATE = /mrn|m\.r\.n|medical record|med\.? rec|patient (?:id|number|no|#)|chart/i;

/** NPI after its label. The value must pass the Luhn check over 80840 + NPI. */
const NPI_RE = /\b(?:NPI|National Provider (?:Identifier|ID|Number))(?:\s*(?:#|No\.?|Number))?\s*(?:[:#=-]|is)?\s*(\d{10})(?!\d)/i;
const NPI_GATE = /npi|national provider/i;

/** Health plan ids: member / policy / group / subscriber / beneficiary numbers, Medicare MBI, Medicaid ids. */
const HEALTH_ID_RE = new RegExp(
  "\\b(?:" +
    [
      "(?:Health |Insurance |Medical |Dental |Vision )?(?:Policy|Member|Subscriber|Beneficiary|Insured)(?: ID| Number| No\\.?| #|#)",
      "(?:Health |Insurance |Medical |Dental |Vision )?Group(?: Number| No\\.?| #|#)",
      "(?:Health |Insurance |Medical |Dental |Vision )(?:Group|Plan) ID",
      "Health Plan(?: ID| Number| No\\.?| #|#)?",
      "Insurance (?:ID|Number|No\\.?|#)",
      "Medicaid (?:ID|Number|No\\.?|#)",
      "Medicare (?:ID|Number|No\\.?|#|Beneficiary Identifier)",
      "MBI",
      "HICN",
    ].join("|") +
    ")\\s*(?:[:#=]|is)?\\s*:?\\s*([A-Za-z0-9][A-Za-z0-9-]{3,23})(?![A-Za-z0-9-])",
  "i",
);
const HEALTH_ID_GATE = /policy|member|subscriber|beneficiary|insured|group|health plan|insurance|medicaid|medicare|mbi|hicn/i;

const MONTH = "(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)";
/** Date of birth after its label. */
const DOB_RE = new RegExp(
  "\\b(?:DOB|D\\.O\\.B\\.?|Date of Birth|Birth ?date|Birthday|Born(?: on)?)\\s*(?:[:#=-]|is)?\\s*:?\\s*(" +
    "\\d{1,2}[/.-]\\d{1,2}[/.-](?:\\d{4}|\\d{2})(?!\\d)" +
    "|\\d{4}[/.-]\\d{1,2}[/.-]\\d{1,2}(?!\\d)" +
    `|${MONTH}\\.?\\s+\\d{1,2}(?:st|nd|rd|th)?,?\\s+\\d{4}` +
    `|\\d{1,2}(?:st|nd|rd|th)?\\s+${MONTH}\\.?,?\\s+\\d{4}` +
    ")",
  "i",
);
const DOB_GATE = /dob|d\.o\.b|date of birth|birth ?date|birthday|born/i;

/** Case-insensitive label without the "i" flag, so the name part can still require capital letters. */
function ci(label: string): string {
  return label.replace(/[A-Za-z]/g, (c) => `[${c.toUpperCase()}${c.toLowerCase()}]`);
}
/** "Patient Name: Doe, Jane", "Patient: Rosalind Achterberg", "Subscriber Name: MARCUS OYELARAN". */
const PHI_NAME_RE = new RegExp(
  `(?<![\\p{L}])(?:${["Patient's Full Name", "Patient's Name", "Patient Full Name", "Patient Name", "Name of Patient", "Patient", "Pt Name", "Pt. Name", "Insured's Name", "Insured Name", "Subscriber Name", "Member Name", "Guarantor Name", "Guarantor", "Policyholder Name", "Policy Holder Name", "Policyholder"].map((l) => ci(l).replace(/\./g, "\\.")).join("|")})\\s*[:#-]\\s*(\\p{Lu}[\\p{L}'’-]+(?:,?[ \\t]+\\p{Lu}[\\p{L}'’-]*\\.?){0,3})`,
  "u",
);
const PHI_NAME_GATE = /patient|pt\.? name|insured|subscriber name|member name|guarantor|policy ?holder/i;

// ---------------------------------------------------------------- addresses

const STREET_SUFFIX =
  "Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Ter|Parkway|Pkwy|Circle|Cir|Highway|Hwy|Expressway|Pike|Square|Sq|Crescent|Close|Row|Trail|Trl|Alley|Plaza|Gardens|Mews|Grove|Walk";
const CAP = "\\p{Lu}[\\p{L}'’-]*";
const CITY = "\\p{Lu}\\p{Ll}[\\p{L}'’-]*";
const ADDRESS_RE = new RegExp(
  `(?<![\\w])\\d{1,5}[A-Za-z]?\\s+(?:[NSEW]\\.?\\s+)?(?:${CAP}\\s+){1,4}?(?:${STREET_SUFFIX})\\.?` +
    `(?:,?\\s+(?:Apt|Apartment|Suite|Ste|Unit|Floor|Fl|Flat|#)\\.?\\s*[A-Za-z0-9-]+)?` +
    `(?:,\\s*${CITY}(?:\\s+${CITY}){0,2})?` +
    `(?:,?\\s+[A-Z]{2}(?![\\w]))?` +
    `(?:,?\\s+(?:\\d{5}(?:-\\d{4})?|[A-Z]{1,2}\\d[A-Z\\d]?\\s*\\d[A-Z]{2}))?`,
  "u",
);
/** Street-name-first formats (DE/AT/CH/NL/Nordics): "Kastanienallee 32, 10435 Berlin". */
const ADDRESS_EU_RE = new RegExp(
  `(?<![\\w])\\p{Lu}\\p{Ll}+(?:straße|strasse|str\\.|allee|weg|platz|gasse|ring|damm|gracht|laan|straat|gatan|vej|veien)\\s+\\d{1,4}[a-z]?` +
    `(?:,\\s*\\d{4,5}\\s+${CAP}(?:\\s+${CAP})?)?`,
  "u",
);

/** "Larkspur Way 48, Ghent" (number after the street name). */
const ADDRESS_STREET_FIRST_RE = new RegExp(
  `(?<![\\w])(?:${CAP}\\s+){1,3}(?:${STREET_SUFFIX})\\.?\\s+\\d{1,5}[A-Za-z]?(?![\\w.:/-])` +
    `(?:,\\s*${CITY}(?:\\s+${CITY}){0,2})?` +
    `(?:,?\\s+(?:\\d{5}(?:-\\d{4})?|[A-Z]{1,2}\\d[A-Z\\d]?\\s*\\d[A-Z]{2}))?`,
  "u",
);
/** A named street with no number, right after a location cue: "meet at Quillmere Lane", "Address: Brambleton Boulevard, Fernhollow". */
const ADDRESS_CUE_RE = new RegExp(
  `\\b(?:at|on|via|visiting|located at|address(?: is)?:?|lives on|moved to|ship to|deliver to)\\s+((?:${CAP}\\s+){1,3}(?:${STREET_SUFFIX})\\b\\.?(?:,\\s*${CITY}(?:\\s+${CITY}){0,2})?(?:,?\\s+(?:\\d{5}(?:-\\d{4})?|[A-Z]{1,2}\\d[A-Z\\d]?\\s*\\d[A-Z]{2}))?)`,
  "iu",
);

function trimSpan(text: string) {
  return (s: { start: number; end: number }) => {
    let { start, end } = s;
    while (start < end && /\s/.test(text[start])) start += 1;
    while (end > start && /\s/.test(text[end - 1])) end -= 1;
    return { start, end };
  };
}

// ---------------------------------------------------------------- names

const TOKEN = "(?:\\p{Lu}\\p{Ll}*['’]\\p{Lu}\\p{Ll}+|\\p{Lu}\\p{Ll}+(?:-\\p{Lu}\\p{Ll}+)?)";
const NAME_SEQ_RE = new RegExp(`${TOKEN}(?:\\s+(?:\\p{Lu}\\.\\s+)?${TOKEN}){0,2}`, "uy");
/**
 * Fast pre-scan for NAME_SEQ_RE: a name starts with \p{Lu}, and every \p{Lu} is A-Z or at/above U+00C0.
 * A non-unicode class scan is several times faster than letting the unicode regex try every position.
 */
const NAME_START_RE = /[A-Z\u00C0-\uFFFF]/g;
const TITLE_RE = /(?:\b(?:Mr|Mrs|Ms|Mx|Dr|Prof|Sir|Dame|Madame|Madam|Mme|Mlle|Mister|Miss|Lady|Lord|Master)\.?\s+)$/;
const STRONG_CUE_RE =
  /(?:\b(?:dear|hi|hello|hey|thanks|thank you|regards|cheers|best|sincerely|cc|bcc|from|name is|i'm|i am|this is|spoke with|speak to|talked to|met with|reply to|requested by|signed by|contact|customer|patient|applicant|employee|new hire|candidate|client|tenant|member|user|reviewer|assignee|owner|invoice for|on behalf of|to|led by|hosted by|presented by|written by|birthday of|identity of|resident|speaker|explorer|attendee|guest|driver|sender|recipient)\b[:,]?\s*(?:\n\s*)?)$/i;
const WEAK_CUE_RE = /(?:\b(?:with|for|to|by|and|ask|tell|email|call|ping|book|meet)\s+)$/i;
const JSON_NAME_RE = /"(?:name|full_name|fullName|customer_name|first_name|last_name|contact|owner|recipient)"\s*:\s*"([^"]{2,80})"/;

const LEADING_SPACE_RE = /\s+/y;

function nameCandidates(text: string): Array<{ start: number; end: number }> {
  const out: Array<{ start: number; end: number }> = [];
  NAME_START_RE.lastIndex = 0;
  let next = 0;
  let candidate: RegExpExecArray | null;
  while ((candidate = NAME_START_RE.exec(text)) !== null) {
    if (candidate.index < next) continue;
    NAME_SEQ_RE.lastIndex = candidate.index;
    const match = NAME_SEQ_RE.exec(text);
    if (match === null) continue;
    next = match.index + match[0].length;
    let tokens = match[0].split(/\s+/);
    let start = match.index;
    // Drop leading words that cannot start a name (sentence starters, cue words).
    while (tokens.length > 0 && NOT_NAME.has(tokens[0].replace(/\.$/, ""))) {
      start += tokens[0].length;
      LEADING_SPACE_RE.lastIndex = start;
      start += LEADING_SPACE_RE.exec(text)?.[0].length ?? 0;
      tokens = tokens.slice(1);
    }
    // Stop at the first word that cannot be part of a name.
    const kept: string[] = [];
    for (const token of tokens) {
      if (NOT_NAME.has(token.replace(/\.$/, ""))) break;
      kept.push(token);
    }
    // "Ask Yusuf Kaya", "Refund Siobhan Byrne": a capitalized imperative glued to a name. Drop the leading word.
    while (kept.length >= 2 && !GIVEN_NAMES.has(kept[0]) && GIVEN_NAMES.has(kept[1])) {
      start = text.indexOf(kept[1], start + kept[0].length);
      kept.shift();
    }
    if (kept.length === 0) continue;
    let end = start;
    for (let i = 0; i < kept.length; i += 1) {
      const at = text.indexOf(kept[i], end);
      end = at + kept[i].length;
    }
    const before = text.slice(Math.max(0, start - 40), start);
    const after = text.slice(end, end + 20);
    const first = kept[0];
    const multi = kept.length >= 2;
    const known = GIVEN_NAMES.has(first);
    const ambiguous = AMBIGUOUS.has(first);
    const sentenceStart = /(?:^|[.!?]\s+|\n\s*)$/.test(before);
    const nextWord = after.match(/^['’]?s?\s+([a-z']+)/)?.[1] ?? "";

    const lineStart = /(?:^|\n)[ \t]*(?:\d{1,2}:\d{2}(?::\d{2})?\s*(?:[AP]M)?\s+)?$/.test(before);
    const hasTimestamp = /\d{1,2}:\d{2}(?::\d{2})?\s*(?:[AP]M)?\s+$/.test(before);
    const speaker = lineStart && /^:\s/.test(after) && (multi || hasTimestamp);
    let isName = false;
    if (TITLE_RE.test(before)) isName = true;
    else if (speaker) isName = true;
    else if (multi && (NAME_VERBS.has(nextWord) || /^['’]s\b/.test(after))) isName = true;
    else if (STRONG_CUE_RE.test(before)) isName = true;
    else if (multi && known) isName = true;
    else if (multi && WEAK_CUE_RE.test(before)) isName = true;
    else if (known && !ambiguous && NAME_VERBS.has(nextWord)) isName = true;
    else if (known && !ambiguous && !sentenceStart && /^\s*[,)]/.test(after) && /[(,]\s*$/.test(before)) isName = true;
    // A trailing signature line: a lone 2-3 word capitalized line after "Thanks,\n" is covered by STRONG_CUE.
    if (isName) out.push({ start, end });
    next = Math.max(next, end);
    NAME_START_RE.lastIndex = next;
  }
  return out;
}

// ---------------------------------------------------------------- recognizer table

const RECOGNIZERS: Recognizer[] = [
  { name: "pem-private-key", type: "PRIVATE_KEY", gate: has("PRIVATE KEY"), find: (t) => findPrivateKeys(t) },
  ...API_KEY_PATTERNS.map((re, i) => ({ name: `api-key-${i}`, type: "API_KEY" as const, gate: has(API_KEY_GATES[i]), find: (t: string) => all(re, t) })),
  {
    name: "keyed-secret",
    type: "API_KEY",
    gate: has(KEYED_SECRET_GATE),
    find: (t) => anchoredAll(KEYED_SECRET_RE, t, keyedSecretStarts(t), 1, (v) => looksLikeSecretValue(v)),
  },
  { name: "jwt", type: "API_KEY", gate: has("eyJ"), find: (t) => all(JWT_RE, t, 0, (v) => isJwt(v)) },
  { name: "bearer", type: "API_KEY", gate: has("Bearer"), find: (t) => all(BEARER_RE, t, 1) },
  {
    name: "password-field",
    type: "PASSWORD",
    gate: has(PASSWORD_GATE),
    find: (t) =>
      all(PASSWORD_RE, t, 1, (v) => v.length >= 4 && !NOT_A_PASSWORD.has(v.toLowerCase().replace(/[.!]$/, ""))).map(
        (s) => (/[.]$/.test(t.slice(s.start, s.end)) ? { start: s.start, end: s.end - 1 } : s),
      ),
  },
  { name: "url-credential", type: "PASSWORD", gate: (t) => t.includes("://") && t.includes("@"), find: (t) => anchoredAll(URL_CREDENTIAL_RE, t, urlCredentialStarts(t), 1) },
  { name: "email", type: "EMAIL", gate: has("@"), find: (t) => anchoredAll(EMAIL_RE, t, emailStarts(t)) },
  {
    name: "iban",
    type: "IBAN",
    gate: digits,
    find: (t) => {
      const out: Array<{ start: number; end: number }> = [];
      const re = /(?<![A-Za-z0-9])([A-Z]{2})\d{2}/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(t)) !== null) {
        const length = IBAN_LENGTHS[m[1]];
        if (!length) continue;
        let i = m.index;
        let count = 0;
        let end = i;
        while (i < t.length && count < length) {
          const ch = t[i];
          if (/[A-Za-z0-9]/.test(ch)) {
            count += 1;
            end = i + 1;
          } else if (ch !== " " || t[i - 1] === " ") break;
          i += 1;
        }
        if (count !== length || /[A-Za-z0-9]/.test(t[end] ?? "")) continue;
        if (ibanChecksumOk(t.slice(m.index, end))) out.push({ start: m.index, end });
      }
      return out;
    },
  },
  { name: "card", type: "CREDIT_CARD", gate: digits, find: (t) => all(CARD_RE, t, 0, (v) => isCardNumber(v)) },
  { name: "ssn", type: "SSN", gate: digits, find: (t) => all(SSN_RE, t, 0, (v) => isSsn(v)) },
  { name: "npi", type: "NPI", gate: (t, pre) => pre.digit && NPI_GATE.test(t), find: (t) => all(NPI_RE, t, 1, (v) => isNpi(v)) },
  { name: "mrn", type: "MRN", gate: (t, pre) => pre.digit && MRN_GATE.test(t), find: (t) => all(MRN_RE, t, 1, (v) => isLabeledId(v)) },
  { name: "health-id", type: "HEALTH_ID", gate: (t, pre) => pre.digit && HEALTH_ID_GATE.test(t), find: (t) => all(HEALTH_ID_RE, t, 1, (v) => isLabeledId(v)) },
  { name: "dob", type: "DOB", gate: (t, pre) => pre.digit && DOB_GATE.test(t), find: (t) => all(DOB_RE, t, 1) },
  { name: "ssn-context", type: "SSN", gate: (t, pre) => pre.digit && SSN_CONTEXT_GATE.test(t), find: (t) => all(SSN_CONTEXT_RE, t, 1, (v) => isSsn(v)) },
  {
    name: "ipv4",
    type: "IP_ADDRESS",
    gate: (t, pre) => pre.digit && t.includes("."),
    find: (t) =>
      all(IPV4_RE, t, 0, (v, m) => isIdentifyingIp(v) && !VERSION_CONTEXT_RE.test(t.slice(Math.max(0, m.index - 12), m.index))),
  },
  { name: "ipv6", type: "IP_ADDRESS", gate: has(":"), find: (t) => anchoredAll(IPV6_RE, t, ipv6Starts(t), 0, (v) => v.length >= 6 && isIdentifyingIp(v)) },
  { name: "phone-nanp", type: "PHONE", gate: digits, find: (t) => all(NANP_RE, t) },
  {
    name: "phone-intl",
    type: "PHONE",
    gate: (t, pre) => pre.digit && t.includes("+"),
    find: (t) =>
      all(INTL_RE, t, 0, (v) => {
        const digits = v.replace(/\D/g, "").length;
        return digits >= 8 && digits <= 15;
      }),
  },
  { name: "phone-leading", type: "PHONE", gate: digits, find: (t) => all(PHONE_LEADING_RE, t, 0, (v) => phoneShaped(v.trim())).map(trimSpan(t)) },
  { name: "phone-cue", type: "PHONE", gate: digits, find: (t) => all(PHONE_CUE_RE, t, 1, (v) => phoneShaped(v.trim())).map(trimSpan(t)) },
  { name: "address", type: "ADDRESS", gate: digits, find: (t) => all(ADDRESS_RE, t) },
  { name: "address-street-first", type: "ADDRESS", gate: digits, find: (t) => anchoredAll(ADDRESS_STREET_FIRST_RE, t, upperStarts(t)) },
  { name: "address-cue", type: "ADDRESS", find: (t) => anchoredAll(ADDRESS_CUE_RE, t, addressCueStarts(t), 1) },
  { name: "address-eu", type: "ADDRESS", gate: digits, find: (t) => anchoredAll(ADDRESS_EU_RE, t, upperStarts(t)) },
  {
    name: "person-phi-label",
    type: "PERSON",
    gate: has(PHI_NAME_GATE),
    find: (t) =>
      all(PHI_NAME_RE, t, 1)
        .map((s) => {
          // Stop at the first word that is a label or cannot be part of a name ("Doe, Jane DOB: ...").
          const value = t.slice(s.start, s.end);
          let end = s.start;
          for (const m of value.matchAll(/[^\s,]+/g)) {
            if (NOT_NAME.has(m[0].replace(/\.$/, ""))) break;
            end = s.start + (m.index ?? 0) + m[0].length;
          }
          return { start: s.start, end };
        })
        .filter((s) => s.end > s.start),
  },
  { name: "person-context", type: "PERSON", find: nameCandidates },
  { name: "person-json", type: "PERSON", gate: has('"'), find: (t) => all(JSON_NAME_RE, t, 1, (v) => /^\p{Lu}/u.test(v)) },
];

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Keep the highest-priority, then longest, detection wherever spans overlap. O(n log n): kept spans never overlap, so one sorted array answers "does this collide?". */
export function resolveOverlaps(detections: Detection[]): Detection[] {
  const sorted = [...detections].sort(
    (a, b) => PRIORITY[b.type] - PRIORITY[a.type] || b.end - b.start - (a.end - a.start) || a.start - b.start,
  );
  const kept: Detection[] = [];
  for (const d of sorted) {
    // first kept span whose start is >= d.start
    let lo = 0;
    let hi = kept.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (kept[mid].start < d.start) lo = mid + 1;
      else hi = mid;
    }
    if (lo > 0 && kept[lo - 1].end > d.start) continue;
    if (lo < kept.length && kept[lo].start < d.end) continue;
    kept.splice(lo, 0, d);
  }
  return kept;
}

export type DetectorOptions = Pick<PiiConfig, "allowList" | "denyList" | "disabled"> & {
  /** Treat a PEM private-key header followed by key material but no END marker as a key through end of text. */
  unterminatedKeys: boolean;
  /** Scan decoded / normalized views too (URL, base64, hex, zero-width, full-width, homoglyphs). Default true. */
  deobfuscate: boolean;
  /** How many nested decodings to follow (base64 holding URL-encoded text is 2). Default 2. */
  deobfuscateDepth: number;
};

/**
 * Find PII and secrets in text. Throws PiiDetectionError if any recognizer fails,
 * so callers never forward text that was only partly scanned.
 */
export function detect(text: string, options: Partial<DetectorOptions> = {}): Detection[] {
  if (typeof text !== "string") throw new PiiDetectionError("input", new TypeError("text must be a string"));
  const disabled = new Set(options.disabled ?? []);
  const allow = new Set((options.allowList ?? []).map((v) => v.toLowerCase()));
  const found: Detection[] = [];
  const pre: PreScan = { digit: DIGIT_RE.test(text) };
  for (const recognizer of RECOGNIZERS) {
    if (disabled.has(recognizer.type)) continue;
    if (recognizer.gate && !recognizer.gate(text, pre)) continue;
    let spans: Array<{ start: number; end: number }>;
    try {
      spans = recognizer.find(text);
    } catch (error) {
      throw new PiiDetectionError(recognizer.name, error);
    }
    for (const span of spans) {
      const value = text.slice(span.start, span.end);
      if (allow.has(value.toLowerCase())) continue;
      found.push({ type: recognizer.type, start: span.start, end: span.end, value, recognizer: recognizer.name });
    }
  }
  if (options.unterminatedKeys && !disabled.has("PRIVATE_KEY") && text.includes("PRIVATE KEY")) {
    // Whole-text callers (proxy, SDK, /v1/redact) know no END marker is coming; streaming
    // callers handle an open key themselves and leave this off.
    try {
      for (const span of findPrivateKeys(text, true)) {
        if (span.end !== text.length) continue;
        found.push({ type: "PRIVATE_KEY", start: span.start, end: span.end, value: text.slice(span.start, span.end), recognizer: "pem-unterminated" });
      }
    } catch (error) {
      throw new PiiDetectionError("pem-unterminated", error);
    }
  }
  const depth = options.deobfuscateDepth ?? 2;
  if (options.deobfuscate !== false && depth > 0) {
    try {
      const nested = { ...options, deobfuscateDepth: depth - 1 };
      for (const d of deobfuscatedDetections(text, { detect: (t) => detect(t, nested), priority: PRIORITY })) {
        if (disabled.has(d.type) || allow.has(d.value.toLowerCase())) continue;
        found.push(d);
      }
    } catch (error) {
      if (error instanceof PiiDetectionError) throw error;
      throw new PiiDetectionError("deobfuscate", error);
    }
  }
  for (const entry of options.denyList ?? []) {
    if (!entry.value || disabled.has(entry.type)) continue;
    const re = new RegExp(`(?<![\\p{L}\\p{N}])${escapeRegExp(entry.value)}(?![\\p{L}\\p{N}])`, "giu");
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      // Deny-list hits outrank pattern hits of lower priority; give them the type's priority via a fresh detection.
      found.push({ type: entry.type, start: m.index, end: m.index + m[0].length, value: m[0], recognizer: "deny-list" });
    }
  }
  return resolveOverlaps(found);
}

export { ENTITY_TYPES };
