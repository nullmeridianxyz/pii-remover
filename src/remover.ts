import { actionFor, resolveConfig } from "./config.ts";
import { detect } from "./detect.ts";
import type { AppliedEntity, Counts, Detection, EntityType, PiiConfig, PolicyAction, RedactResult } from "./types.ts";
import type { SigningKeyPair } from "./pqc.ts";
import { createReceipt, signReceipt, type SignedReceipt } from "./receipt.ts";
import { Vault } from "./vault.ts";

/** Thrown when a value whose policy is "block" is found. Carries types and counts only. */
export class PiiBlockedError extends Error {
  readonly types: EntityType[];
  readonly counts: Counts;
  constructor(types: EntityType[], counts: Counts) {
    super(`Blocked by NullMeridian PII policy: found ${types.join(", ")}.`);
    this.name = "PiiBlockedError";
    this.types = types;
    this.counts = counts;
  }
}

export interface RedactOptions {
  /** Vault for reversible tokens. A fresh one is made when omitted (returned on the result). */
  vault?: Vault;
  /** Throw PiiBlockedError when a "block" type is found (default true). When false, check result.blocked. */
  throwOnBlock?: boolean;
  /**
   * "live": the policy as configured (prompts, tool payloads, agent messages).
   * "log": irreversible for logs and traces. tokenize and block become redact, nothing is stored in a vault.
   */
  mode?: "live" | "log";
  /** Sign a zero-PII ML-DSA-65 redaction receipt with this key (returned as result.receipt). */
  receiptKey?: SigningKeyPair;
  /** Include entity offsets/lengths in the receipt (still no values). Default false. */
  receiptSpans?: boolean;
}

export function maskValue(type: EntityType, value: string): string {
  const digits = value.replace(/\D/g, "");
  switch (type) {
    case "CREDIT_CARD":
      return `**** **** **** ${digits.slice(-4)}`;
    case "PHONE":
      return `***-***-${digits.slice(-4)}`;
    case "SSN":
      return `***-**-${digits.slice(-4)}`;
    case "IBAN":
      return `${value.replace(/\s+/g, "").slice(0, 2)}** **** ${digits.slice(-4)}`;
    case "EMAIL": {
      const at = value.indexOf("@");
      return at > 0 ? `${value[0]}***${value.slice(at)}` : "***";
    }
    default:
      return `${value[0] ?? ""}***`;
  }
}

/** The library entry point. Local only: nothing here makes a network call. */
export class PiiRemover {
  readonly config: PiiConfig;

  constructor(config: Partial<PiiConfig> = {}) {
    this.config = resolveConfig(config);
  }

  /** Raw detections, including values. For local use only; never log this. */
  detect(text: string): Detection[] {
    return detect(text, { ...this.config, unterminatedKeys: true });
  }

  redact(text: string, options: RedactOptions & { vault: Vault }): RedactResult & { vault: Vault; receipt?: SignedReceipt };
  redact(text: string, options?: RedactOptions): RedactResult & { vault: Vault; receipt?: SignedReceipt };
  redact(text: string, options: RedactOptions = {}): RedactResult & { vault: Vault; receipt?: SignedReceipt } {
    const mode = options.mode ?? "live";
    const vault = options.vault ?? new Vault(undefined, this.config.vault.maxEntriesPerVault);
    if (mode === "live") vault.reserveLiterals(text);
    const detections = this.detect(text);
    const counts: Counts = {};
    const actions: Partial<Record<PolicyAction, number>> = {};
    const blocked = new Set<EntityType>();
    const entities: AppliedEntity[] = [];
    let out = "";
    let cursor = 0;
    for (const d of detections) {
      let action = actionFor(this.config, d.type);
      if (mode === "log" && (action === "tokenize" || action === "block")) action = "redact";
      counts[d.type] = (counts[d.type] ?? 0) + 1;
      actions[action] = (actions[action] ?? 0) + 1;
      if (action === "block") blocked.add(d.type);
      let replacement: string;
      switch (action) {
        case "allow":
          replacement = d.value;
          break;
        case "tokenize":
          replacement = vault.tokenFor(d.type, d.value);
          break;
        case "mask":
          replacement = maskValue(d.type, d.value);
          break;
        case "redact":
        case "block":
          replacement = `[${d.type}]`;
          break;
      }
      out += text.slice(cursor, d.start) + replacement;
      cursor = d.end;
      entities.push({ type: d.type, start: d.start, end: d.end, action, replacement });
    }
    out += text.slice(cursor);
    const result: RedactResult & { vault: Vault; receipt?: SignedReceipt } = { text: out, entities, counts, actions, blocked: [...blocked], vault };
    if (options.receiptKey) {
      result.receipt = signReceipt(createReceipt(result, { config: this.config, mode, includeSpans: options.receiptSpans }), options.receiptKey);
    }
    if (blocked.size > 0 && options.throwOnBlock !== false) throw new PiiBlockedError(result.blocked, counts);
    return result;
  }

  /** Put original values back for every placeholder this vault issued. */
  reidentify(text: string, vault: Vault): string {
    return vault.restore(text);
  }

  /** Irreversibly scrub a log line or trace attribute. Never throws on "block" types. */
  scrub(text: string): string {
    return this.redact(text, { mode: "log", throwOnBlock: false }).text;
  }

  /**
   * Deep-copy any JSON-like value with every string scrubbed (for span attributes, error bodies, log records).
   * Object keys are scrubbed too: a key is as visible in a log line as a value. When two keys scrub to the same
   * text ("[EMAIL]"), later ones get a " #2", " #3" suffix so no entry is silently dropped.
   */
  scrubObject<T>(value: T): T {
    const walk = (v: unknown): unknown => {
      if (typeof v === "string") return this.scrub(v);
      if (Array.isArray(v)) return v.map(walk);
      if (v && typeof v === "object") {
        const out: Record<string, unknown> = {};
        for (const [k, inner] of Object.entries(v as Record<string, unknown>)) {
          const base = this.scrub(k);
          let key = base;
          for (let n = 2; Object.prototype.hasOwnProperty.call(out, key); n += 1) key = `${base} #${n}`;
          // defineProperty: a "__proto__" key stays a plain own property instead of replacing the prototype.
          Object.defineProperty(out, key, { value: walk(inner), enumerable: true, writable: true, configurable: true });
        }
        return out;
      }
      return v;
    };
    return walk(value) as T;
  }
}

/** Merge counts from several redactions. */
export function addCounts(into: Counts, from: Counts): Counts {
  for (const [type, n] of Object.entries(from) as Array<[EntityType, number]>) into[type] = (into[type] ?? 0) + n;
  return into;
}
