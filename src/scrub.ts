import { createHmac, randomBytes } from "node:crypto";
import { actionFor, resolveConfig } from "./config.ts";
import { detect } from "./detect.ts";
import { maskValue, PiiBlockedError } from "./remover.ts";
import type { Counts, EntityType, PiiConfig, PolicyAction } from "./types.ts";
import { normalizeValue, type Vault } from "./vault.ts";

/**
 * Active filtering core: irreversible scrubbing with typed placeholders ([EMAIL_1]) and an audit trail
 * that never holds raw values. Used by the stream filter, the batch CLI, the HTTP proxy and the middleware.
 */

/** A detection inside one piece of text. Carries a keyed hash, never the raw value. */
export interface Span {
  type: EntityType;
  start: number;
  end: number;
  rule: string;
  hash: string;
  /** Precomputed replacement when the policy is "mask". */
  mask?: string;
  /** Touches the end of a non-final scan window: the value may continue past it. */
  open?: boolean;
}

/** One audit line. Offsets and lengths are UTF-8 bytes of the original input (or of the JSON field, see `path`). */
export interface RedactionEvent {
  type: EntityType;
  rule: string;
  action: PolicyAction;
  offset: number;
  length: number;
  placeholder: string;
  /** HMAC-SHA-256 of the normalized value under the run key (first 128 bits, hex). Never the value. */
  hash: string;
  source?: string;
  /** JSON path of the string field, for JSON and JSONL inputs. */
  path?: string;
  /** 1-based line number, for JSONL inputs. */
  line?: number;
}

export interface ScrubSummary {
  redactions: number;
  byType: Counts;
  byAction: Partial<Record<PolicyAction, number>>;
  /** Types whose policy is "block" that were found (redacted, or the input was refused). */
  blocked: EntityType[];
  bytesIn: number;
  bytesOut: number;
  inputs: number;
  skipped: number;
  durationMs: number;
}

/** Keyed hash for audit lines and placeholder reuse. The key is random per run unless you pass one. */
export class Hasher {
  readonly key: string;
  constructor(key?: string) {
    this.key = key && key.length > 0 ? key : randomBytes(32).toString("hex");
  }
  hash(type: EntityType, value: string): string {
    // HMAC-SHA-256 (RFC 2104), not a prefix-keyed hash: no length extension, standard keyed PRF.
    return createHmac("sha256", this.key).update(`${type}\u0000${normalizeValue(type, value)}`).digest("hex").slice(0, 32);
  }
}

export interface Tokenizer {
  token(type: EntityType, hash: string, value?: string): string;
}

/**
 * Numbered placeholders keyed by hash, so the same value keeps the same placeholder. Holds no raw values.
 * Bounded (LRU): after `max` distinct values the oldest are forgotten, and a forgotten value that comes
 * back gets a new number. Memory stays constant on inputs of any size.
 */
export class HashTokenizer implements Tokenizer {
  private readonly map = new Map<string, string>();
  private readonly counters = new Map<EntityType, number>();
  private readonly max: number;
  constructor(max = 100_000) {
    this.max = max;
  }
  token(type: EntityType, hash: string): string {
    const key = type + hash;
    const hit = this.map.get(key);
    if (hit) {
      this.map.delete(key);
      this.map.set(key, hit);
      return hit;
    }
    const n = (this.counters.get(type) ?? 0) + 1;
    this.counters.set(type, n);
    const placeholder = `[${type}_${n}]`;
    this.map.set(key, placeholder);
    if (this.map.size > this.max) this.map.delete(this.map.keys().next().value as string);
    return placeholder;
  }
  get size(): number {
    return this.map.size;
  }
}

/** Reversible placeholders from a Vault (proxy --restore). The vault holds raw values in memory. */
export function vaultTokenizer(vault: Vault): Tokenizer {
  return { token: (type, _hash, value) => vault.tokenFor(type, value ?? "") };
}

export class ScrubStats {
  redactions = 0;
  byType: Counts = {};
  byAction: Partial<Record<PolicyAction, number>> = {};
  blocked = new Set<EntityType>();
  bytesIn = 0;
  bytesOut = 0;
  inputs = 0;
  skipped = 0;
  readonly started = Date.now();
  summary(): ScrubSummary {
    return {
      redactions: this.redactions,
      byType: { ...this.byType },
      byAction: { ...this.byAction },
      blocked: [...this.blocked],
      bytesIn: this.bytesIn,
      bytesOut: this.bytesOut,
      inputs: this.inputs,
      skipped: this.skipped,
      durationMs: Date.now() - this.started,
    };
  }
}

/**
 * Structural fields of chat payloads that normally hold no user text (model names, ids, enum values). Full
 * free-text detection is skipped for them, since a name or address guess there would break the request, but
 * they are still scanned for STRUCTURAL_FIELD_TYPES: a key, email, SSN or card number in "model" / "id" /
 * "detail" is never a legitimate structural value and is redacted like anywhere else.
 */
export const DEFAULT_SKIP_KEYS = [
  "model", "role", "type", "object", "id", "tool_call_id", "tool_use_id", "call_id", "media_type",
  "finish_reason", "stop_reason", "encoding_format", "detail", "format",
];

/** Types still detected inside skipKeys fields: validated or high-confidence patterns, never free-text guesses. */
export const STRUCTURAL_FIELD_TYPES: ReadonlySet<EntityType> = new Set<EntityType>([
  "API_KEY", "PRIVATE_KEY", "PASSWORD", "EMAIL", "SSN", "CREDIT_CARD", "IBAN",
]);

export interface ScrubberOptions {
  config?: Partial<PiiConfig>;
  hasher?: Hasher;
  /** Key for the audit hash; random per run when omitted. */
  auditKey?: string;
  tokenizer?: Tokenizer;
  /** Distinct values remembered for placeholder reuse (default 100,000). */
  maxTokens?: number;
  stats?: ScrubStats;
  onEvent?: (event: RedactionEvent) => void;
  /** "redact" (default): a "block" type becomes [TYPE]. "throw": PiiBlockedError, nothing is emitted. */
  onBlock?: "redact" | "throw";
  /** JSON keys whose string values get only the high-confidence scan (STRUCTURAL_FIELD_TYPES), not full detection. */
  skipKeys?: string[];
  /** Scrub JSON object keys too (default true). */
  scrubKeys?: boolean;
  source?: string;
  /** Hand raw values to the tokenizer (needed by vaultTokenizer for reversible placeholders). */
  keepValues?: boolean;
}

export interface EventMeta {
  source?: string;
  path?: string;
  line?: number;
}

const utf8Length = (s: string) => Buffer.byteLength(s, "utf8");

export class Scrubber {
  readonly config: PiiConfig;
  readonly hasher: Hasher;
  readonly tokenizer: Tokenizer;
  readonly stats: ScrubStats;
  readonly onBlock: "redact" | "throw";
  readonly skipKeys: Set<string>;
  readonly scrubKeys: boolean;
  readonly keepValues: boolean;
  source?: string;
  private readonly onEvent?: (event: RedactionEvent) => void;
  private readonly actions: Map<EntityType, PolicyAction> = new Map();

  /** Redactions made through this scrubber. Per instance, so concurrent requests sharing `stats` don't mix counts. */
  redacted = 0;

  constructor(options: ScrubberOptions = {}) {
    this.config = resolveConfig(options.config);
    this.hasher = options.hasher ?? new Hasher(options.auditKey);
    this.tokenizer = options.tokenizer ?? new HashTokenizer(options.maxTokens);
    this.stats = options.stats ?? new ScrubStats();
    this.onEvent = options.onEvent;
    this.onBlock = options.onBlock ?? "redact";
    this.skipKeys = new Set(options.skipKeys ?? DEFAULT_SKIP_KEYS);
    this.scrubKeys = options.scrubKeys ?? true;
    this.source = options.source;
    this.keepValues = options.keepValues ?? false;
  }

  action(type: EntityType): PolicyAction {
    let a = this.actions.get(type);
    if (!a) {
      a = actionFor(this.config, type);
      this.actions.set(type, a);
    }
    return a;
  }

  /** Detections that start in [from, to). One that starts earlier but reaches past `from` is clipped to `from`. */
  scan(text: string, from = 0, to = text.length): Span[] {
    const out: Span[] = [];
    for (const d of detect(text, this.config)) {
      if (d.end <= from || d.start >= to) continue;
      const start = Math.max(d.start, from);
      const action = this.action(d.type);
      if (action === "allow") continue;
      const span: Span = { type: d.type, start, end: d.end, rule: d.recognizer, hash: this.hasher.hash(d.type, d.value) };
      if (action === "mask") span.mask = maskValue(d.type, d.value);
      out.push(span);
    }
    return out;
  }

  /** Placeholder for a span, plus stats and the audit event. Throws PiiBlockedError when onBlock is "throw". */
  replace(span: Span, offset: number, length: number, meta: EventMeta = {}, value?: string): string {
    const action = this.action(span.type);
    let placeholder: string;
    if (action === "block") {
      this.stats.blocked.add(span.type);
      if (this.onBlock === "throw") throw new PiiBlockedError([span.type], { [span.type]: 1 });
      placeholder = `[${span.type}]`;
    } else if (action === "tokenize") placeholder = this.tokenizer.token(span.type, span.hash, value);
    else if (action === "mask") placeholder = span.mask ?? `[${span.type}]`;
    else placeholder = `[${span.type}]`;
    this.count(span.type, action);
    this.emit({ type: span.type, rule: span.rule, action, offset, length, placeholder, hash: span.hash, ...this.metaOf(meta) });
    return placeholder;
  }

  count(type: EntityType, action: PolicyAction): void {
    this.redacted += 1;
    const s = this.stats;
    s.redactions += 1;
    s.byType[type] = (s.byType[type] ?? 0) + 1;
    s.byAction[action] = (s.byAction[action] ?? 0) + 1;
  }

  emit(event: RedactionEvent): void {
    this.onEvent?.(event);
  }

  metaOf(meta: EventMeta): EventMeta {
    const out: EventMeta = {};
    const source = meta.source ?? this.source;
    if (source !== undefined) out.source = source;
    if (meta.path !== undefined) out.path = meta.path;
    if (meta.line !== undefined) out.line = meta.line;
    return out;
  }

  /** Scrub one string. Offsets in audit events are UTF-8 bytes from the start of `text`. */
  scrubText(text: string, meta: EventMeta = {}): string {
    return this.applySpans(text, this.scan(text), 0, text.length, meta);
  }

  /** Replace spans of text[from, to) (spans sorted, non-overlapping). Offsets are relative to `from`. */
  applySpans(text: string, spans: Span[], from: number, to: number, meta: EventMeta): string {
    if (spans.length === 0) return from === 0 && to === text.length ? text : text.slice(from, to);
    let out = "";
    let cursor = from;
    let bytes = 0;
    for (const s of spans) {
      const end = Math.min(s.end, to);
      if (s.start < cursor) continue;
      const before = text.slice(cursor, s.start);
      bytes += utf8Length(before);
      const raw = text.slice(s.start, end);
      const length = utf8Length(raw);
      out += before + this.replace(s, bytes, length, meta, this.keepValues ? raw : undefined);
      bytes += length;
      cursor = end;
    }
    return out + text.slice(cursor, to);
  }

  /**
   * Scrub a string that sits in a JSON object under `key`. The key is given to the detectors as context
   * (`"password": "…"`, `"name": "…"`), and only the value is changed.
   */
  scrubField(value: string, key: string | undefined, meta: EventMeta): string {
    if (value.length === 0) return value;
    if (key === undefined) return this.scrubText(value, meta);
    const prefix = `${JSON.stringify(key)}: "`;
    const text = `${prefix}${value}"`;
    const from = prefix.length;
    const to = from + value.length;
    const spans = this.scan(text, from, to);
    if (spans.length === 0) return value;
    return this.applySpans(text, spans, from, to, meta);
  }

  /** A structural field ("model", "id", ...): only STRUCTURAL_FIELD_TYPES are replaced, everything else is left as is. */
  scrubStructural(value: string, meta: EventMeta): string {
    if (value.length === 0) return value;
    const spans = this.scan(value).filter((s) => STRUCTURAL_FIELD_TYPES.has(s.type));
    if (spans.length === 0) return value;
    return this.applySpans(value, spans, 0, value.length, meta);
  }

  /** Deep copy of a JSON value with every string (and key) scrubbed; structural chat fields get the high-confidence scan only. */
  scrubJson<T>(value: T, meta: EventMeta = {}): T {
    const walk = (v: unknown, path: string, key: string | undefined, parent: Record<string, unknown> | undefined): unknown => {
      if (typeof v === "string") {
        if (key !== undefined && this.skipKeys.has(key)) return this.scrubStructural(v, { ...meta, path });
        if (key === "data" && parent?.type === "base64") return v;
        if (v.startsWith("data:") && v.slice(0, 120).includes(";base64,")) return v;
        return this.scrubField(v, key, { ...meta, path });
      }
      if (Array.isArray(v)) return v.map((item, i) => walk(item, `${path}[${i}]`, undefined, undefined));
      if (v && typeof v === "object") {
        const obj = v as Record<string, unknown>;
        const out: Record<string, unknown> = {};
        for (const k of Object.keys(obj)) {
          const childPath = path ? `${path}.${k}` : k;
          const newKey = this.scrubKeys && k.length > 3 ? this.scrubText(k, { ...meta, path: `${childPath}#key` }) : k;
          out[newKey] = walk(obj[k], childPath, k, obj);
        }
        return out;
      }
      return v;
    };
    return walk(value, "", undefined, undefined) as T;
  }

  summary(): ScrubSummary {
    return this.stats.summary();
  }
}

// ------------------------------------------------------------------ block pipeline

export interface BlockOptions {
  /** Characters committed per block (default 128 Ki). */
  block?: number;
  /** Extra characters scanned past the block so values that cross the boundary are seen whole (default 16 Ki). */
  lookahead?: number;
  /** Characters of already-emitted text given to the detectors as left context (default 256). */
  context?: number;
}

export const BLOCK_DEFAULTS = { block: 128 * 1024, lookahead: 16 * 1024, context: 256 };

export interface BlockJob {
  /** Absolute character index where the block starts. */
  start: number;
  /** context + block + lookahead. */
  text: string;
  ctxLen: number;
  blockLen: number;
  final: boolean;
}

export interface BlockResult {
  /** Positions relative to the block start (may be negative for a clipped crossing span: never, clipped to 0). */
  spans: Span[];
  /** Relative position of a private-key header whose END marker is not in the window, or -1. */
  pemOpenAt: number;
}

const PEM_BEGIN_RE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g;
const PEM_END_RE = /-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/;

/** Detect in one window. Pure: runs inline or in a worker thread. */
export function scanBlock(scrubber: Scrubber, job: BlockJob): BlockResult {
  const { text, ctxLen, blockLen, final } = job;
  const spans = scrubber.scan(text, ctxLen, ctxLen + blockLen);
  let pemOpenAt = -1;
  if (text.includes("PRIVATE KEY")) {
    PEM_BEGIN_RE.lastIndex = ctxLen;
    let m: RegExpExecArray | null;
    while ((m = PEM_BEGIN_RE.exec(text)) !== null && m.index < ctxLen + blockLen) {
      const at = m.index;
      if (spans.some((s) => s.type === "PRIVATE_KEY" && s.start <= at && s.end > at)) continue;
      if (!PEM_END_RE.test(text.slice(at))) {
        pemOpenAt = at;
        break;
      }
    }
  }
  const out: Span[] = [];
  for (const s of spans) {
    if (pemOpenAt !== -1 && s.start >= pemOpenAt) break;
    const rel: Span = { ...s, start: s.start - ctxLen, end: s.end - ctxLen };
    if (!final && s.end === text.length) rel.open = true;
    out.push(rel);
  }
  return { spans: out, pemOpenAt: pemOpenAt === -1 ? -1 : pemOpenAt - ctxLen };
}

const isSpace = (c: number) => c === 32 || (c >= 9 && c <= 13) || c === 0xa0 || c === 0x2028 || c === 0x2029;

interface Swallow {
  kind: "token" | "pem";
  event: RedactionEvent;
  tail: string;
}

/**
 * Turns a sequence of text chunks into fixed blocks, and applies scan results in order.
 * Memory is bounded by block + lookahead + the largest chunk. A value that crosses a block edge is seen
 * whole thanks to the lookahead; one longer than the lookahead (a key with no END marker, a giant token)
 * is redacted through to its end, failing closed.
 */
export class BlockPipeline {
  private buf = "";
  private base = 0;
  private total = 0;
  private next = 0;
  private done = 0;
  private bytesDone = 0;
  private swallow: Swallow | null = null;
  readonly block: number;
  readonly lookahead: number;
  readonly context: number;
  readonly scrubber: Scrubber;
  readonly meta: EventMeta;

  constructor(scrubber: Scrubber, options: BlockOptions = {}, meta: EventMeta = {}) {
    this.scrubber = scrubber;
    this.meta = meta;
    this.block = options.block ?? BLOCK_DEFAULTS.block;
    this.lookahead = options.lookahead ?? BLOCK_DEFAULTS.lookahead;
    this.context = options.context ?? BLOCK_DEFAULTS.context;
  }

  append(text: string): void {
    if (text.length === 0) return;
    this.buf += text;
    this.total += text.length;
  }

  /** Characters received but not yet dispatched. */
  get buffered(): number {
    return this.total - this.next;
  }

  /** Next window to scan, or null when more input is needed (or, with final, when everything is dispatched). */
  takeJob(final: boolean): BlockJob | null {
    const remaining = this.total - this.next;
    if (remaining <= 0) return null;
    let blockLen: number;
    let isFinal = false;
    if (remaining >= this.block + this.lookahead) {
      blockLen = this.block;
      const c = this.buf.charCodeAt(this.next + blockLen - 1 - this.base);
      if (c >= 0xd800 && c <= 0xdbff) blockLen -= 1;
    } else if (final) {
      blockLen = remaining;
      isFinal = true;
    } else return null;
    const ctxStart = Math.max(this.base, this.next - this.context);
    const scanEnd = Math.min(this.total, this.next + blockLen + this.lookahead);
    if (scanEnd === this.total && final) isFinal = true;
    const job: BlockJob = {
      start: this.next,
      text: this.buf.slice(ctxStart - this.base, scanEnd - this.base),
      ctxLen: this.next - ctxStart,
      blockLen,
      final: isFinal,
    };
    this.next += blockLen;
    return job;
  }

  private raw(a: number, b: number): string {
    return this.buf.slice(a - this.base, b - this.base);
  }

  private consumeRaw(a: number, b: number): string {
    const s = this.raw(a, b);
    this.bytesDone += utf8Length(s);
    return s;
  }

  /** Apply one scan result. Must be called in job order. Returns scrubbed text to emit. */
  apply(job: BlockJob, result: BlockResult): string {
    const blockEnd = job.start + job.blockLen;
    let out = "";
    if (this.swallow) this.continueSwallow(blockEnd);
    if (!this.swallow) {
      for (const rel of result.spans) {
        const sEnd = job.start + rel.end;
        if (sEnd <= this.done) continue;
        const sStart = Math.max(job.start + rel.start, this.done);
        out += this.consumeRaw(this.done, sStart);
        const offset = this.bytesDone;
        const raw = this.raw(sStart, sEnd);
        const length = utf8Length(raw);
        out += this.scrubber.replace(rel, offset, length, this.meta, this.scrubber.keepValues ? raw : undefined);
        this.bytesDone += length;
        this.done = sEnd;
        if (rel.open) {
          this.swallow = { kind: "token", event: this.lastEvent(rel, offset, length), tail: "" };
          break;
        }
      }
      if (!this.swallow && result.pemOpenAt >= 0) {
        const at = Math.max(job.start + result.pemOpenAt, this.done);
        out += this.consumeRaw(this.done, at);
        const span: Span = { type: "PRIVATE_KEY", start: at, end: at, rule: "pem-unterminated", hash: this.scrubber.hasher.hash("PRIVATE_KEY", `@${at}`) };
        out += this.scrubber.replace(span, this.bytesDone, 0, this.meta);
        this.swallow = { kind: "pem", event: this.lastEvent(span, this.bytesDone, 0), tail: "" };
        this.done = at;
      }
      if (!this.swallow && this.done < blockEnd) {
        out += this.consumeRaw(this.done, blockEnd);
        this.done = blockEnd;
      }
      if (this.swallow) this.continueSwallow(blockEnd);
    }
    if (this.done < blockEnd && !this.swallow) {
      out += this.consumeRaw(this.done, blockEnd);
      this.done = blockEnd;
    }
    this.trim();
    return out;
  }

  /** Swallowed text is reported as a follow-up event with the same placeholder and hash. */
  private lastEvent(span: Span, offset: number, length: number): RedactionEvent {
    return { type: span.type, rule: span.rule, action: this.scrubber.action(span.type), offset, length, placeholder: "", hash: span.hash };
  }

  private continueSwallow(limit: number): void {
    const sw = this.swallow!;
    if (this.done >= limit) return;
    let stop = -1;
    if (sw.kind === "token") {
      for (let i = this.done; i < limit; i += 1) {
        if (isSpace(this.buf.charCodeAt(i - this.base))) {
          stop = i;
          break;
        }
      }
    } else {
      const chunk = this.raw(this.done, limit);
      const hay = sw.tail + chunk;
      const m = PEM_END_RE.exec(hay);
      if (m) stop = this.done - sw.tail.length + m.index + m[0].length;
      else sw.tail = hay.slice(-80);
    }
    const end = stop === -1 ? limit : stop;
    const n = utf8Length(this.raw(this.done, end));
    sw.event.length += n;
    this.bytesDone += n;
    this.done = end;
    if (stop !== -1) this.endSwallow();
  }

  private endSwallow(): void {
    const sw = this.swallow!;
    this.swallow = null;
    this.scrubber.emit({ ...sw.event, rule: `${sw.event.rule}+continued`, placeholder: "(continued)", ...this.scrubber.metaOf(this.meta) });
  }

  /** Call once after the last apply. */
  finish(): void {
    if (this.swallow) this.endSwallow();
  }

  private trim(): void {
    // Drop consumed text after every block, so flattening the buffer never copies more than about one block.
    const keep = Math.min(this.done, this.next - this.context);
    if (keep > this.base) {
      this.buf = this.buf.slice(keep - this.base);
      this.base = keep;
    }
  }
}

/** Synchronous streaming session: push text, get scrubbed text back. */
export class ScrubSession {
  readonly pipeline: BlockPipeline;
  readonly scrubber: Scrubber;
  constructor(scrubber: Scrubber, options: BlockOptions = {}, meta: EventMeta = {}) {
    this.scrubber = scrubber;
    this.pipeline = new BlockPipeline(scrubber, options, meta);
  }
  push(text: string): string {
    this.pipeline.append(text);
    let out = "";
    let job: BlockJob | null;
    while ((job = this.pipeline.takeJob(false)) !== null) out += this.pipeline.apply(job, scanBlock(this.scrubber, job));
    return out;
  }
  end(): string {
    let out = "";
    let job: BlockJob | null;
    while ((job = this.pipeline.takeJob(true)) !== null) out += this.pipeline.apply(job, scanBlock(this.scrubber, job));
    this.pipeline.finish();
    return out;
  }
}
