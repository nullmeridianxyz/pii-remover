import type { Detection, EntityType } from "./types.ts";

/**
 * Decoded and normalized views of a text, so PII and secrets hidden by encoding or Unicode tricks are still
 * found. Each view keeps an offset map back to the original, so a hit is redacted in place:
 *
 *  - unicode: zero-width / invisible / bidi-control / tag characters removed, full-width forms folded to
 *    ASCII, per-character NFKC (mathematical digits, circled digits), and common Cyrillic/Greek homoglyphs
 *    mapped to Latin.
 *  - url: %XX escapes decoded (UTF-8), mapped back escape by escape. Repeated encoding (%2540 -> %40 -> @) is
 *    peeled to a fixpoint inside one view, so stacking the same codec does not exhaust the nesting depth.
 *  - escape: backslash escapes (\xHH byte runs, \uHHHH, \u{H..}) and HTML character references
 *    (&#64; &#x40; &commat; ...) decoded, mapped back reference by reference.
 *  - base64 / base64url (single-line or MIME line-wrapped) and hex runs (plain, 0x-prefixed or byte-separated
 *    "31 32 2d"): decoded when the result is printable text, with same-codec layers peeled. A high-confidence
 *    hit inside a decoded run redacts the whole encoded run (there is no finer mapping for an encoded blob).
 *
 * Views nest (a base64 run that holds URL-encoded text) up to the caller's depth.
 */

export interface View {
  kind: "unicode" | "url" | "escape";
  text: string;
  /** Original index where normalized char i starts / ends (exclusive). */
  starts: number[];
  ends: number[];
  /** Homoglyph folding was applied (detections of free-text types are not trusted from this view). */
  folded: boolean;
}

// Characters that render as nothing (or are meant to be skipped) and so can be dropped into a value to split
// it: every Unicode Default_Ignorable_Code_Point (zero-width chars, soft hyphen, CGJ U+034F, Hangul fillers
// U+115F/U+1160/U+3164/U+FFA0, Mongolian FVS, variation selectors U+FE00-FE0F and U+E0100-E01EF, the tag block
// U+E0000-E007F used for "ASCII smuggling", BOM, word joiner / invisible operators) plus every format
// character (\p{Cf}: bidi controls incl. Arabic Letter Mark U+061C, interlinear annotation, etc.).
// Property escapes keep this aligned with the Unicode version of the runtime instead of a hand-kept list.
const INVISIBLE_RE = /[\p{Default_Ignorable_Code_Point}\p{Cf}]/u;
/** Combining marks (\p{M}) stacked on an ASCII character are rendering noise there ("1\u0336", "@\u0301"). */
const MARK_RE = /\p{M}/u;
const HAS_MARK_AFTER_ASCII_RE = /[\x21-\x7E]\p{M}/u;
const FULLWIDTH_RE = /[\u3000\uFF01-\uFF5E]/;
const HOMOGLYPHS: Record<string, string> = {
  // Cyrillic
  "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y",
  "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04BB": "h", "\u0501": "d", "\u051B": "q", "\u051D": "w",
  "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041A": "K", "\u041C": "M", "\u041D": "H", "\u041E": "O",
  "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S",
  // Greek
  "\u03BF": "o", "\u03B1": "a", "\u03C1": "p", "\u03BD": "v", "\u03B9": "i", "\u0391": "A", "\u0392": "B",
  "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039A": "K", "\u039C": "M", "\u039D": "N",
  "\u039F": "O", "\u03A1": "P", "\u03A4": "T", "\u03A5": "Y", "\u03A7": "X",
  // Lookalike punctuation used to split addresses and keys
  "\uFF20": "@", "\uFE6B": "@", "\u2024": ".", "\uFE52": ".", "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2212": "-",
};
const HOMOGLYPH_RE = new RegExp(`[${Object.keys(HOMOGLYPHS).join("")}]`);
/** Compatibility characters NFKC folds to ASCII digits/letters: math alphanumerics, circled / parenthesized digits, superscripts. */
const COMPAT_RE = /[\u00B2\u00B3\u00B9\u2070-\u2079\u2080-\u2089\u2460-\u24FF\u2776-\u2793]|\uD835[\uDC00-\uDFFF]/;

const URL_ESCAPE_RE = /%[0-9A-Fa-f]{2}/;
/**
 * Base64 / base64url runs. A run is a candidate when it is long (16+ chars), or shorter (12+) but either
 * carries "=" padding or mixes upper case, lower case and digits the way encoded bytes do (plain words don't).
 * A 9-11 byte value (an SSN, a short email) encodes to 12-15 chars.
 */
const BASE64_RUN_RE = /(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{16,}={0,2}|[A-Za-z0-9+/_-]{12,15}={1,2}|(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*\d)[A-Za-z0-9+/_-]{12,15})(?![A-Za-z0-9+/=_-])/g;
const BASE64_GATE_RE = /[A-Za-z0-9+/_-]{16}|[A-Za-z0-9+/_-]{12}/;
const HEX_RUN_RE = /(?<![0-9A-Za-z])(?:0x)?((?:[0-9A-Fa-f]{2}){10,})(?![0-9A-Za-z])/g;
/** Hex bytes with one consistent separator: "31 32 33", "31:32:33", "31-32-33", "0x31, 0x32, 0x33". At least 6 bytes. */
const SEP_HEX_RUN_RE = /(?<![0-9A-Za-z])(0x)?[0-9A-Fa-f]{2}((?:,\s?|[ :-])(?:0x)?)[0-9A-Fa-f]{2}(?:\2[0-9A-Fa-f]{2}){4,}(?![0-9A-Za-z])/g;
const SEP_HEX_GATE_RE = /[0-9A-Fa-f]{2}(?:,\s?|[ :-])(?:0x)?[0-9A-Fa-f]{2}(?:,\s?|[ :-])(?:0x)?[0-9A-Fa-f]{2}/;
/** Backslash escapes and HTML character references. */
const ESCAPE_GATE_RE = /\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\})|&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z]{2,8};)/;
/** Same-codec layers peeled inside one view before the result counts as one level of nesting. */
const MAX_PEEL = 8;
/** Whitespace / quote delimited tokens; the ones holding a %XX escape get a URL view. (Linear: the old
 * `[^\s]*%XX[^\s]*` form rescanned a long token from every start position, quadratic on a 100 KB word.) */
const URL_TOKEN_RE = /[^\s"'<>`]+/g;

/** Cheap check: does any decoder or normalizer have something to do? */
export function mayBeObfuscated(text: string): boolean {
  return (
    URL_ESCAPE_RE.test(text) ||
    INVISIBLE_RE.test(text) ||
    FULLWIDTH_RE.test(text) ||
    HOMOGLYPH_RE.test(text) ||
    COMPAT_RE.test(text) ||
    HAS_MARK_AFTER_ASCII_RE.test(text) ||
    ESCAPE_GATE_RE.test(text) ||
    BASE64_GATE_RE.test(text) ||
    SEP_HEX_GATE_RE.test(text)
  );
}

export function unicodeView(text: string): View | null {
  if (
    !INVISIBLE_RE.test(text) &&
    !FULLWIDTH_RE.test(text) &&
    !HOMOGLYPH_RE.test(text) &&
    !COMPAT_RE.test(text) &&
    !HAS_MARK_AFTER_ASCII_RE.test(text)
  ) {
    return null;
  }
  let out = "";
  const starts: number[] = [];
  const ends: number[] = [];
  let folded = false;
  let i = 0;
  /** The last character written to the view was printable ASCII (so a combining mark on it is noise). */
  let afterAscii = false;
  for (const ch of text) {
    const at = i;
    i += ch.length;
    let rep: string;
    if (INVISIBLE_RE.test(ch)) rep = "";
    else if (afterAscii && MARK_RE.test(ch)) rep = "";
    else if (ch === "\u3000") rep = " ";
    else if (/[\uFF01-\uFF5E]/.test(ch)) rep = String.fromCharCode(ch.charCodeAt(0) - 0xfee0);
    else if (HOMOGLYPHS[ch] !== undefined) {
      rep = HOMOGLYPHS[ch];
      if (/[A-Za-z]/.test(rep)) folded = true;
    } else if (COMPAT_RE.test(ch)) {
      const n = ch.normalize("NFKC");
      rep = /^[\x20-\x7E]+$/.test(n) ? n : ch;
    } else rep = ch;
    for (let k = 0; k < rep.length; k += 1) {
      starts.push(at);
      ends.push(i);
    }
    out += rep;
    if (rep.length > 0) {
      const last = rep.charCodeAt(rep.length - 1);
      afterAscii = last >= 0x21 && last <= 0x7e;
    }
  }
  return out === text ? null : { kind: "unicode", text: out, starts, ends, folded };
}

/** Map a view of a view back to the original: inner index i -> outer [starts, ends) -> original. */
function compose(outer: View, inner: View): View {
  const starts: number[] = [];
  const ends: number[] = [];
  for (let k = 0; k < inner.text.length; k += 1) {
    starts.push(outer.starts[inner.starts[k]]);
    ends.push(outer.ends[inner.ends[k] - 1]);
  }
  return { kind: outer.kind, text: inner.text, starts, ends, folded: outer.folded || inner.folded };
}

/** URL-decoded view, peeled to a fixpoint (%252540 -> %2540 -> %40 -> @), each layer mapped back to the original. */
export function urlView(text: string): View | null {
  let view = urlViewOnce(text);
  if (!view) return null;
  for (let layer = 1; layer < MAX_PEEL; layer += 1) {
    const next = urlViewOnce(view.text);
    if (!next || next.text === view.text) break;
    view = compose(view, next);
  }
  return view;
}

function urlViewOnce(text: string): View | null {
  if (!URL_ESCAPE_RE.test(text)) return null;
  let out = "";
  const starts: number[] = [];
  const ends: number[] = [];
  let i = 0;
  while (i < text.length) {
    if (text[i] === "%" && /^[0-9A-Fa-f]{2}$/.test(text.slice(i + 1, i + 3))) {
      const runStart = i;
      const bytes: number[] = [];
      while (text[i] === "%" && /^[0-9A-Fa-f]{2}$/.test(text.slice(i + 1, i + 3))) {
        bytes.push(parseInt(text.slice(i + 1, i + 3), 16));
        i += 3;
      }
      const decoded = Buffer.from(bytes).toString("utf8");
      for (let k = 0; k < decoded.length; k += 1) {
        starts.push(runStart);
        ends.push(i);
      }
      out += decoded;
    } else {
      starts.push(i);
      ends.push(i + 1);
      out += text[i];
      i += 1;
    }
  }
  return { kind: "url", text: out, starts, ends, folded: false };
}

/** HTML named references that stand for ASCII punctuation used inside emails, keys, numbers and URLs. */
const NAMED_REFS: Record<string, string> = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", commat: "@", period: ".", hyphen: "-", dash: "-",
  minus: "-", lowbar: "_", colon: ":", semi: ";", plus: "+", sol: "/", bsol: "\\", num: "#", percnt: "%",
  equals: "=", comma: ",", excl: "!", quest: "?", lpar: "(", rpar: ")", ast: "*", dollar: "$", tilde: "~",
  verbar: "|", grave: "`", Hat: "^", lsqb: "[", rsqb: "]", lcub: "{", rcub: "}", lbrack: "[", rbrack: "]", lbrace: "{", rbrace: "}",
};
const ESCAPE_TOKEN_RE = /\\x([0-9A-Fa-f]{2})|\\u\{([0-9A-Fa-f]{1,6})\}|\\u([0-9A-Fa-f]{4})|&#[xX]([0-9A-Fa-f]{1,6});?|&#([0-9]{1,7});?|&([A-Za-z]{2,8});/y;

function codePointText(cp: number): string | null {
  if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return null;
  return String.fromCodePoint(cp);
}

/**
 * Backslash-escape and HTML-reference decoded view. A run of \xHH escapes is decoded as UTF-8 bytes; \uHHHH
 * pairs that form a surrogate pair become one character. Each decoded character maps back to the escape(s) it
 * came from. Peeled to a fixpoint (&amp;#x40; -> &#x40; -> @).
 */
export function escapeView(text: string): View | null {
  let view = escapeViewOnce(text);
  if (!view) return null;
  for (let layer = 1; layer < MAX_PEEL; layer += 1) {
    const next = escapeViewOnce(view.text);
    if (!next || next.text === view.text) break;
    view = compose(view, next);
  }
  return view;
}

function escapeViewOnce(text: string): View | null {
  if (!ESCAPE_GATE_RE.test(text)) return null;
  let out = "";
  const starts: number[] = [];
  const ends: number[] = [];
  const emit = (s: string, from: number, to: number) => {
    for (let k = 0; k < s.length; k += 1) {
      starts.push(from);
      ends.push(to);
    }
    out += s;
  };
  let i = 0;
  let changed = false;
  while (i < text.length) {
    const c = text[i];
    if (c !== "\\" && c !== "&") {
      emit(c, i, i + 1);
      i += 1;
      continue;
    }
    ESCAPE_TOKEN_RE.lastIndex = i;
    let m = ESCAPE_TOKEN_RE.exec(text);
    if (!m) {
      emit(c, i, i + 1);
      i += 1;
      continue;
    }
    if (m[1] !== undefined) {
      // A run of \xHH byte escapes: decode together as UTF-8 so multi-byte characters survive.
      const runStart = i;
      const bytes: number[] = [];
      while (m && m[1] !== undefined) {
        bytes.push(parseInt(m[1], 16));
        i += m[0].length;
        ESCAPE_TOKEN_RE.lastIndex = i;
        m = ESCAPE_TOKEN_RE.exec(text);
      }
      const decoded = Buffer.from(bytes).toString("utf8");
      emit(decoded, runStart, i);
      changed = true;
      continue;
    }
    let rep: string | null = null;
    let end = i + m[0].length;
    if (m[2] !== undefined) rep = codePointText(parseInt(m[2], 16));
    else if (m[3] !== undefined) {
      const hi = parseInt(m[3], 16);
      if (hi >= 0xd800 && hi <= 0xdbff) {
        const lo = /^\\u([dD][c-fC-F][0-9A-Fa-f]{2})/.exec(text.slice(end, end + 6));
        if (lo) {
          rep = String.fromCharCode(hi, parseInt(lo[1], 16));
          end += 6;
        }
      } else rep = codePointText(hi);
    } else if (m[4] !== undefined) rep = codePointText(parseInt(m[4], 16));
    else if (m[5] !== undefined) rep = codePointText(parseInt(m[5], 10));
    else if (m[6] !== undefined) rep = NAMED_REFS[m[6]] ?? null;
    if (rep === null) {
      emit(c, i, i + 1);
      i += 1;
      continue;
    }
    emit(rep, i, end);
    i = end;
    changed = true;
  }
  return changed ? { kind: "escape", text: out, starts, ends, folded: false } : null;
}

/** Decoded text is "printable" when it is valid UTF-8 and at least 90% printable characters. */
export function printable(decoded: string): boolean {
  if (decoded.length < 6 || decoded.includes("\uFFFD")) return false;
  let ok = 0;
  for (const ch of decoded) {
    const c = ch.codePointAt(0) ?? 0;
    if (c === 9 || c === 10 || c === 13 || (c >= 0x20 && c < 0x7f) || c >= 0xa0) ok += 1;
  }
  return ok / [...decoded].length >= 0.9;
}

export function decodeBase64Run(run: string): string | null {
  const body = run.replace(/=+$/, "");
  const pad = run.length - body.length;
  if (body.length % 4 === 1) return null;
  // Padding must be exactly what the body length calls for.
  if (pad > 0 && (body.length + pad) % 4 !== 0) return null;
  const url = /[-_]/.test(body);
  if (url && /[+/]/.test(body)) return null;
  const decoded = Buffer.from(body, url ? "base64url" : "base64").toString("utf8");
  if (!printable(decoded)) return null;
  // A run of letters only is usually a word or identifier. Letters-only base64 of real text is still valid, so it
  // is not rejected outright; it is accepted only when it decodes to plain printable ASCII, which ordinary words
  // almost never do (their decoding is dominated by bytes >= 0x80 that are not valid UTF-8).
  if (/^[A-Za-z_]+$/.test(body) && !/^[\x09\x0A\x0D\x20-\x7E]+$/.test(decoded)) return null;
  return decoded;
}

/** Decode a run, then keep peeling while the result is itself one whole base64 run (b64(b64(b64(x))). */
export function peelBase64(run: string): string[] {
  const layers: string[] = [];
  let current = run;
  for (let layer = 0; layer < MAX_PEEL; layer += 1) {
    const decoded = decodeBase64Run(current);
    if (decoded === null) break;
    layers.push(decoded);
    const next = decoded.trim().replace(/\s+/g, "");
    if (next === current || !/^[A-Za-z0-9+/_-]{8,}={0,2}$/.test(next)) break;
    current = next;
  }
  return layers;
}

/**
 * MIME / PEM-style line-wrapped base64: 2+ consecutive lines made only of base64 characters, every line but the
 * last of the same length L (a multiple of 4, at least 8), the last no longer than L and the only one allowed "="
 * padding. Returns [start, end, joined] for each block.
 */
export function wrappedBase64Blocks(text: string): Array<[number, number, string]> {
  if (!text.includes("\n")) return [];
  const out: Array<[number, number, string]> = [];
  type Line = { start: number; end: number; body: string };
  let group: Line[] = [];
  let width = 0;
  const flush = () => {
    if (group.length >= 2) out.push([group[0].start, group[group.length - 1].end, group.map((l) => l.body).join("")]);
    group = [];
    width = 0;
  };
  const open = (line: Line) => {
    if (line.body.length >= 8 && line.body.length % 4 === 0 && !line.body.endsWith("=")) {
      group.push(line);
      width = line.body.length;
    }
  };
  let pos = 0;
  while (pos <= text.length) {
    let nl = text.indexOf("\n", pos);
    if (nl === -1) nl = text.length;
    const raw = text.slice(pos, nl).replace(/\r$/, "");
    const lead = raw.length - raw.trimStart().length;
    const body = raw.trim();
    const line = { start: pos + lead, end: pos + lead + body.length, body };
    pos = nl + 1;
    if (body.length < 4 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(body)) flush();
    else if (group.length === 0) open(line);
    else if (body.length === width && !body.endsWith("=")) group.push(line);
    else if (body.length <= width) {
      group.push(line);
      flush();
    } else {
      flush();
      open(line);
    }
  }
  flush();
  return out;
}

export function decodeHexRun(hex: string): string | null {
  if (hex.length % 2 !== 0) return null;
  const decoded = Buffer.from(hex, "hex").toString("utf8");
  return printable(decoded) ? decoded : null;
}

/** Types a decoded blob is trusted for. Free-text guesses (names, street addresses) are not. */
const ENCODED_TYPES = new Set<EntityType>([
  "EMAIL", "PHONE", "SSN", "CREDIT_CARD", "IBAN", "IP_ADDRESS", "API_KEY", "PRIVATE_KEY", "PASSWORD", "MRN", "NPI", "HEALTH_ID", "DOB",
]);

export interface DeobfuscateOptions {
  /** Detect in a derived text. Depth is decremented by the caller. */
  detect: (text: string) => Detection[];
  /** Higher wins when one encoded run holds several types. */
  priority: Record<EntityType, number>;
}

function fromView(view: View, found: Detection[], offset = 0): Detection[] {
  const out: Detection[] = [];
  for (const d of found) {
    if (view.folded && (d.type === "PERSON" || d.type === "ADDRESS")) continue;
    if (d.end <= d.start || d.end > view.starts.length) continue;
    const start = offset + view.starts[d.start];
    const end = offset + view.ends[d.end - 1];
    out.push({ type: d.type, start, end, value: "", recognizer: `${view.kind}:${d.recognizer}` });
  }
  return out;
}

/** Detections found only through decoding or normalization, as spans of the original text (value filled by caller). */
export function deobfuscatedDetections(text: string, options: DeobfuscateOptions): Detection[] {
  if (!mayBeObfuscated(text)) return [];
  const out: Detection[] = [];
  const uni = unicodeView(text);
  if (uni) out.push(...fromView(uni, options.detect(uni.text)));
  for (const m of URL_ESCAPE_RE.test(text) ? text.matchAll(URL_TOKEN_RE) : []) {
    if (!URL_ESCAPE_RE.test(m[0])) continue;
    const view = urlView(m[0]);
    if (view) out.push(...fromView(view, options.detect(view.text), m.index ?? 0));
  }
  const esc = escapeView(text);
  if (esc) out.push(...fromView(esc, options.detect(esc.text)));
  const blob = (start: number, end: number, decoded: string | null | string[], kind: string) => {
    const layers = decoded === null ? [] : typeof decoded === "string" ? [decoded] : decoded;
    let best: Detection | undefined;
    for (const layer of layers) {
      for (const d of options.detect(layer)) {
        if (!ENCODED_TYPES.has(d.type)) continue;
        if (!best || options.priority[d.type] > options.priority[best.type]) best = d;
      }
    }
    if (best) out.push({ type: best.type, start, end, value: "", recognizer: `${kind}:${best.recognizer}` });
  };
  for (const m of text.matchAll(BASE64_RUN_RE)) {
    const start = m.index ?? 0;
    blob(start, start + m[0].length, peelBase64(m[0]), "base64");
  }
  for (const [start, end, joined] of wrappedBase64Blocks(text)) blob(start, end, peelBase64(joined), "base64-wrapped");
  for (const m of text.matchAll(HEX_RUN_RE)) {
    const start = m.index ?? 0;
    blob(start, start + m[0].length, decodeHexRun(m[1]), "hex");
  }
  for (const m of text.matchAll(SEP_HEX_RUN_RE)) {
    const start = m.index ?? 0;
    const hex = m[0].replace(/0x/gi, "").replace(/[^0-9A-Fa-f]/g, "");
    blob(start, start + m[0].length, decodeHexRun(hex), "hex-separated");
  }
  for (const d of out) d.value = text.slice(d.start, d.end);
  return out;
}
