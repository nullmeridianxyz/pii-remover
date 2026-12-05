import { createHash, type Hash } from "node:crypto";
import { createWriteStream, type WriteStream } from "node:fs";
import { signObject, verifyObject, type SignedObject, type SigningKeyPair, type SigningPublicKey } from "./pqc.ts";
import type { RedactionEvent, ScrubSummary } from "./scrub.ts";

/** Signature purpose for audit-log seals (domain separated from receipts and every other signed object). */
export const AUDIT_LOG_PURPOSE = "nullmeridian.pii.audit-log";

/** What the closing `{"seal": ...}` line signs: the line count and both digests of every byte before it. */
export interface AuditSeal {
  v: 1;
  type: "nullmeridian.pii.audit-seal";
  lines: number;
  sha256: string;
  sha3_256: string;
  sealedAt: string;
}

export type AuditVerifyResult =
  | { ok: true; lines: number; keyId: string }
  | { ok: false; reason: "unsealed" | "malformed" | "digest_mismatch" | "untrusted_key" | "wrong_purpose" | "bad_signature" | "missing_component" };

/**
 * Verify a sealed audit file's text: the last line must be a seal whose hybrid ML-DSA-65 + Ed25519 signature
 * verifies under a trusted key, and whose digests match every byte before it. Any edit, insertion, deletion,
 * reordering or truncation (including removing the seal) fails.
 */
export function verifyRedactionAuditLog(text: string, trusted: SigningPublicKey | SigningPublicKey[]): AuditVerifyResult {
  if (!text.endsWith("\n")) return { ok: false, reason: "unsealed" };
  const body = text.slice(0, -1);
  const cut = body.lastIndexOf("\n");
  const last = body.slice(cut + 1);
  const prefix = text.slice(0, cut + 1);
  let parsed: { seal?: SignedObject<AuditSeal> };
  try {
    parsed = JSON.parse(last);
  } catch {
    return { ok: false, reason: "unsealed" };
  }
  const seal = parsed.seal;
  if (!seal || typeof seal !== "object" || !seal.payload) return { ok: false, reason: "unsealed" };
  const v = verifyObject(seal, trusted, AUDIT_LOG_PURPOSE);
  if (!v.ok) return v;
  const p = seal.payload;
  const lines = prefix === "" ? 0 : prefix.split("\n").length - 1;
  if (p.type !== "nullmeridian.pii.audit-seal" || p.v !== 1) return { ok: false, reason: "malformed" };
  if (p.lines !== lines || p.sha256 !== createHash("sha256").update(prefix).digest("hex") || p.sha3_256 !== createHash("sha3-256").update(prefix).digest("hex")) {
    return { ok: false, reason: "digest_mismatch" };
  }
  return { ok: true, lines, keyId: v.keyId };
}

/**
 * JSONL audit of every redaction: one line per event (type, offset, length, rule, action, placeholder,
 * keyed hash, source, JSON path, line), then one `{"summary": ...}` line on close.
 * Built from RedactionEvent, which has no field that can hold a raw value. File mode 0600.
 */
export class RedactionAuditLog {
  private readonly out: WriteStream;
  private pending = "";
  private closed = false;
  readonly path: string;
  events = 0;
  private lines = 0;
  private readonly signingKey?: SigningKeyPair;
  private readonly h256: Hash = createHash("sha256");
  private readonly h3: Hash = createHash("sha3-256");

  /** With `signingKey`, close() appends a `{"seal": ...}` line: an ML-DSA-65 + Ed25519 signature over the whole file. */
  constructor(path: string, options: { signingKey?: SigningKeyPair } = {}) {
    this.path = path;
    this.signingKey = options.signingKey;
    this.out = createWriteStream(path, { flags: "w", mode: 0o600 });
  }

  /** Bound so it can be passed straight to `onEvent`. */
  readonly write = (event: RedactionEvent): void => {
    if (this.closed) return;
    this.events += 1;
    this.pending += JSON.stringify({
      type: event.type,
      offset: event.offset,
      length: event.length,
      rule: event.rule,
      action: event.action,
      placeholder: event.placeholder,
      hash: event.hash,
      ...(event.source !== undefined ? { source: event.source } : {}),
      ...(event.path !== undefined ? { path: event.path } : {}),
      ...(event.line !== undefined ? { line: event.line } : {}),
    }) + "\n";
    if (this.pending.length > 64 * 1024) this.flush();
  };

  private flush(): void {
    if (this.pending) {
      this.h256.update(this.pending);
      this.h3.update(this.pending);
      this.lines += this.pending.split("\n").length - 1;
      this.out.write(this.pending);
    }
    this.pending = "";
  }

  async close(summary?: ScrubSummary): Promise<void> {
    if (this.closed) return;
    if (summary) this.pending += JSON.stringify({ summary }) + "\n";
    this.flush();
    if (this.signingKey) {
      const seal: AuditSeal = {
        v: 1,
        type: "nullmeridian.pii.audit-seal",
        lines: this.lines,
        sha256: this.h256.digest("hex"),
        sha3_256: this.h3.digest("hex"),
        sealedAt: new Date().toISOString(),
      };
      this.out.write(JSON.stringify({ seal: signObject(seal, this.signingKey, AUDIT_LOG_PURPOSE) }) + "\n");
    }
    this.closed = true;
    await new Promise<void>((resolve, reject) => {
      this.out.once("error", reject);
      this.out.end(resolve);
    });
  }
}
