import { randomBytes } from "node:crypto";
import {
  canonicalJson,
  dualDigest,
  sha256Hex,
  sha3_256Hex,
  signObject,
  verifyObject,
  type SignedObject,
  type SigningKeyPair,
  type SigningPublicKey,
  type VerifyResult,
} from "./pqc.ts";
import type { Counts, EntityType, PiiConfig, PolicyAction, RedactResult } from "./types.ts";

export const RECEIPT_TYPE = "nullmeridian.pii.redaction-receipt";
/** Signature purpose (domain separation): a receipt signature never verifies as any other signed object. */
export const RECEIPT_PURPOSE = "nullmeridian.pii.redaction-receipt";

/**
 * Proof that a redaction happened, with zero raw PII: types, counts, actions, offsets/lengths, a digest of
 * the redacted output (placeholders only), the policy digest, and a timestamp. Signed with ML-DSA-65 AND Ed25519.
 *
 * Deliberately absent: the input text, any detected value, and any hash of the input. A plain hash of a short
 * input ("123-45-6789") can be brute-forced back to the value, so it would leak what the receipt protects.
 */
export interface RedactionReceipt {
  v: 1;
  type: typeof RECEIPT_TYPE;
  service: string;
  serviceVersion: string;
  /** SHA-256 of the canonical policy (actions per type, default action, disabled types), first 16 bytes. */
  policyVersion: string;
  issuedAt: string;
  mode: "live" | "log";
  counts: Counts;
  actions: Partial<Record<PolicyAction, number>>;
  categories: EntityType[];
  blocked: EntityType[];
  entityCount: number;
  /** Offsets and lengths in the input (UTF-16 code units). Present when requested. */
  spans?: Array<{ type: EntityType; start: number; length: number; action: PolicyAction }>;
  output: { sha256: string; sha3_256: string; length: number };
  /** Random, so two identical redactions still get distinct receipts. */
  nonce: string;
}

export function policyVersion(config: Pick<PiiConfig, "policy" | "defaultAction" | "disabled">): string {
  return sha256Hex(canonicalJson({ policy: config.policy, defaultAction: config.defaultAction, disabled: [...config.disabled].sort() })).slice(0, 32);
}

export interface ReceiptOptions {
  config: Pick<PiiConfig, "policy" | "defaultAction" | "disabled">;
  mode?: "live" | "log";
  includeSpans?: boolean;
  service?: string;
  serviceVersion?: string;
  now?: Date;
}

export function createReceipt(result: Pick<RedactResult, "text" | "entities" | "counts" | "actions" | "blocked">, options: ReceiptOptions): RedactionReceipt {
  const categories = (Object.keys(result.counts) as EntityType[]).sort();
  return {
    v: 1,
    type: RECEIPT_TYPE,
    service: options.service ?? "nullmeridian-pii-remover",
    serviceVersion: options.serviceVersion ?? "0.3.0",
    policyVersion: policyVersion(options.config),
    issuedAt: (options.now ?? new Date()).toISOString(),
    mode: options.mode ?? "live",
    counts: { ...result.counts },
    actions: { ...result.actions },
    categories,
    blocked: [...result.blocked].sort(),
    entityCount: result.entities.length,
    ...(options.includeSpans ? { spans: result.entities.map((e) => ({ type: e.type, start: e.start, length: e.end - e.start, action: e.action })) } : {}),
    output: { sha256: sha256Hex(result.text), sha3_256: sha3_256Hex(result.text), length: result.text.length },
    nonce: randomBytes(16).toString("hex"),
  };
}

export type SignedReceipt = SignedObject<RedactionReceipt>;

export function signReceipt(receipt: RedactionReceipt, key: SigningKeyPair): SignedReceipt {
  return signObject(receipt, key, RECEIPT_PURPOSE);
}

/** Digest of a receipt body (SHA-256 and SHA3-256 of its canonical JSON). */
export function receiptDigest(receipt: RedactionReceipt): { sha256: string; sha3_256: string } {
  return dualDigest(receipt);
}

export type ReceiptVerifyResult = VerifyResult | { ok: false; reason: "wrong_type" | "output_mismatch" };

/**
 * Verify the ML-DSA-65 signature against trusted keys and, when `output` is given, that it is exactly the text
 * the receipt covers. Fails closed.
 */
export function verifyReceipt(signed: SignedReceipt, trusted: SigningPublicKey | SigningPublicKey[], output?: string): ReceiptVerifyResult {
  const result = verifyObject(signed, trusted, RECEIPT_PURPOSE);
  if (!result.ok) return result;
  if (signed.payload?.type !== RECEIPT_TYPE || signed.payload?.v !== 1) return { ok: false, reason: "wrong_type" };
  if (output !== undefined) {
    const o = signed.payload.output;
    if (!o || o.sha256 !== sha256Hex(output) || o.sha3_256 !== sha3_256Hex(output) || o.length !== output.length) return { ok: false, reason: "output_mismatch" };
  }
  return result;
}
