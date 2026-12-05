/**
 * NullMeridian post-quantum cryptography helpers.
 *
 * Every primitive comes from Node's built-in `node:crypto` (OpenSSL 3.5+). Nothing here implements a
 * cipher, KEM, signature, KDF or hash; this module only composes standard primitives:
 *
 *  - Key encapsulation: NIST FIPS 203 ML-KEM-768 / ML-KEM-1024, combined with X25519 (RFC 7748) in a
 *    hybrid: the content key stays secret unless BOTH the post-quantum and the classical KEM are broken.
 *  - Key derivation: HKDF-SHA256 (RFC 5869) over both shared secrets; the salt is a length-prefixed transcript
 *    of the suite, both ciphertexts and both recipient public keys.
 *  - Content encryption: AES-256-GCM (NIST SP 800-38D), 96-bit random IV, pinned 128-bit tag, length-framed AAD.
 *  - Signatures: hybrid NIST FIPS 204 ML-DSA-65 (with FIPS 204 context string) AND Ed25519 (RFC 8032), both over
 *    the same domain-separated, length-prefixed message that binds label, suite, purpose and key id. Verification
 *    requires both (no single-algorithm downgrade).
 *  - Hashes: SHA-256 (FIPS 180-4) and SHA3-256 (FIPS 202).
 *
 * Everything fails closed: unsupported runtimes throw PqcUnavailableError, and any tampering throws on open
 * or is a rejection on verify.
 */
import * as nodeCrypto from "node:crypto";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as nodeSign,
  timingSafeEqual,
  verify as nodeVerify,
  type KeyObject,
} from "node:crypto";

// encapsulate/decapsulate exist from Node 24.7. Looked up at call time so older runtimes can still load this
// module (and the rest of the package); PQC calls then fail closed with PqcUnavailableError.
type KemApi = {
  encapsulate?: (key: KeyObject) => { sharedKey: Buffer; ciphertext: Buffer };
  decapsulate?: (key: KeyObject, ciphertext: Buffer) => Buffer;
};
const kemApi = nodeCrypto as unknown as KemApi;
function encapsulate(key: KeyObject): { sharedKey: Buffer; ciphertext: Buffer } {
  if (typeof kemApi.encapsulate !== "function") throw new PqcUnavailableError("ML-KEM encapsulation");
  const r = kemApi.encapsulate(key);
  return { sharedKey: Buffer.from(r.sharedKey), ciphertext: Buffer.from(r.ciphertext) };
}
function decapsulate(key: KeyObject, ciphertext: Buffer): Buffer {
  if (typeof kemApi.decapsulate !== "function") throw new PqcUnavailableError("ML-KEM decapsulation");
  return Buffer.from(kemApi.decapsulate(key, ciphertext));
}

export const KEM_ALGORITHMS = ["ml-kem-768", "ml-kem-1024"] as const;
export type KemAlgorithm = (typeof KEM_ALGORITHMS)[number];
export const SIGNATURE_SUITE = "ML-DSA-65+Ed25519" as const;

const SUITES: Record<KemAlgorithm, string> = {
  "ml-kem-768": "X25519+ML-KEM-768/HKDF-SHA256/AES-256-GCM",
  "ml-kem-1024": "X25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM",
};
/** FIPS 203 ciphertext sizes, checked before decapsulation. */
const KEM_CT_BYTES: Record<KemAlgorithm, number> = { "ml-kem-768": 1088, "ml-kem-1024": 1568 };
const X25519_SPKI_BYTES = 44;
const HKDF_INFO = "nullmeridian/pqc/hybrid-seal/v1";
const SIG_LABEL = "nullmeridian/sig/v1";
const ENVELOPE_PREFIX = "nmpq1.";
/** Input caps against oversized-input DoS. */
export const MAX_KEY_TEXT = 16 * 1024;
export const MAX_ENVELOPE_TEXT = 256 * 1024 * 1024;
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

export class PqcUnavailableError extends Error {
  constructor(what: string, cause?: unknown) {
    super(`${what} is not available in this Node.js runtime (needs Node >= 24.7 with OpenSSL >= 3.5); failing closed.`);
    this.name = "PqcUnavailableError";
    this.cause = cause;
  }
}

export class PqcIntegrityError extends Error {
  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "PqcIntegrityError";
    this.cause = cause;
  }
}

// ---------------------------------------------------------------- encoding, framing, hashing

export const b64u = (data: Uint8Array): string => Buffer.from(data).toString("base64url");
export const fromB64u = (text: string): Buffer => {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) throw new PqcIntegrityError("Malformed base64url field.");
  return Buffer.from(text, "base64url");
};
const bytes = (data: string | Uint8Array): Buffer => (typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data));

/** u16be(length) || bytes. Throws when the field does not fit. */
export function lp16(data: string | Uint8Array): Buffer {
  const b = bytes(data);
  if (b.length > 0xffff) throw new PqcIntegrityError("Field too long for u16 length prefix.");
  const l = Buffer.alloc(2);
  l.writeUInt16BE(b.length);
  return Buffer.concat([l, b]);
}
/** u32be(length) || bytes. */
export function lp32(data: string | Uint8Array): Buffer {
  const b = bytes(data);
  const l = Buffer.alloc(4);
  l.writeUInt32BE(b.length);
  return Buffer.concat([l, b]);
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(bytes(data)).digest("hex");
}
export function sha3_256Hex(data: string | Uint8Array): string {
  return createHash("sha3-256").update(bytes(data)).digest("hex");
}

/** Constant-time equality for public or secret byte strings / hex digests (length leak only). */
export function constantTimeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  const x = bytes(a);
  const y = bytes(b);
  if (x.length !== y.length) return false;
  return timingSafeEqual(x, y);
}

export class CanonicalJsonError extends TypeError {
  constructor(message: string) {
    super(`canonicalJson: ${message}`);
    this.name = "CanonicalJsonError";
  }
}
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * RFC 8785 (JCS) canonical JSON: object members sorted by UTF-16 code units, ECMAScript number serialization,
 * JSON string escaping, no whitespace. The input to every hash and signature.
 *
 * Strict, so nothing can be silently dropped while a signature still verifies: only plain objects (prototype
 * Object.prototype or null), arrays, strings, booleans, null and finite numbers are accepted. Date, Map, Set,
 * typed arrays / Buffers, RegExp, class instances, BigInt, functions, symbols, undefined array items, NaN /
 * Infinity, integers beyond 2^53, and the keys __proto__ / constructor / prototype all throw. An object member
 * whose value is undefined is omitted (it does not exist in JSON).
 */
export function canonicalJson(value: unknown): string {
  const out: string[] = [];
  const stack = new Set<object>();
  const walk = (v: unknown, depth: number): void => {
    if (depth > 64) throw new CanonicalJsonError("nesting deeper than 64");
    if (v === null) return void out.push("null");
    switch (typeof v) {
      case "string":
        return void out.push(JSON.stringify(v));
      case "boolean":
        return void out.push(v ? "true" : "false");
      case "number":
        if (!Number.isFinite(v)) throw new CanonicalJsonError("non-finite number");
        if (Number.isInteger(v) && !Number.isSafeInteger(v)) throw new CanonicalJsonError("integer outside the safe range");
        return void out.push(JSON.stringify(Object.is(v, -0) ? 0 : v));
      case "object":
        break;
      default:
        throw new CanonicalJsonError(`unsupported type ${typeof v}`);
    }
    const obj = v as object;
    if (stack.has(obj)) throw new CanonicalJsonError("cycle");
    stack.add(obj);
    if (Array.isArray(obj)) {
      out.push("[");
      for (let i = 0; i < obj.length; i += 1) {
        if (!(i in obj) || obj[i] === undefined) throw new CanonicalJsonError("undefined or missing array item");
        if (i > 0) out.push(",");
        walk(obj[i], depth + 1);
      }
      out.push("]");
    } else {
      const proto = Object.getPrototypeOf(obj);
      if (proto !== Object.prototype && proto !== null) throw new CanonicalJsonError(`non-plain object (${obj.constructor?.name ?? "unknown"})`);
      if (Object.getOwnPropertySymbols(obj).length > 0) throw new CanonicalJsonError("symbol keys");
      const keys = Object.getOwnPropertyNames(obj);
      for (const k of keys) if (FORBIDDEN_KEYS.has(k)) throw new CanonicalJsonError(`forbidden key "${k}"`);
      keys.sort();
      out.push("{");
      let first = true;
      for (const k of keys) {
        const inner = (obj as Record<string, unknown>)[k];
        if (inner === undefined) continue;
        if (!first) out.push(",");
        first = false;
        out.push(JSON.stringify(k), ":");
        walk(inner, depth + 1);
      }
      out.push("}");
    }
    stack.delete(obj);
  };
  walk(value, 0);
  return out.join("");
}

/** SHA-256 and SHA3-256 of the canonical form. For display and indexing; signatures do not rely on these. */
export function dualDigest(value: unknown): { sha256: string; sha3_256: string } {
  const c = canonicalJson(value);
  return { sha256: sha256Hex(c), sha3_256: sha3_256Hex(c) };
}

// ---------------------------------------------------------------- capability check

let support: { mlKem768: boolean; mlKem1024: boolean; mlDsa65: boolean; mlDsaContext: boolean; ed25519: boolean } | undefined;
export function pqcSupport(): { node: string; openssl: string; x25519: boolean; mlKem768: boolean; mlKem1024: boolean; mlDsa65: boolean; mlDsaContext: boolean; ed25519: boolean } {
  if (!support) {
    const probe = (fn: () => void) => {
      try {
        fn();
        return true;
      } catch {
        return false;
      }
    };
    const kem = (alg: KemAlgorithm) =>
      probe(() => {
        const { publicKey, privateKey } = generateKeyPairSync(alg as never);
        const { sharedKey, ciphertext } = encapsulate(publicKey);
        if (!decapsulate(privateKey, ciphertext).equals(sharedKey)) throw new Error("KEM self-test failed");
      });
    const msg = Buffer.from("nullmeridian self-test");
    support = {
      mlKem768: kem("ml-kem-768"),
      mlKem1024: kem("ml-kem-1024"),
      mlDsa65: probe(() => {
        const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-65" as never);
        if (!nodeVerify(null, msg, publicKey, nodeSign(null, msg, privateKey))) throw new Error("ML-DSA self-test failed");
      }),
      // FIPS 204 context: a signature under one context must not verify under another.
      mlDsaContext: probe(() => {
        const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-65" as never);
        const s = nodeSign(null, msg, { key: privateKey, context: Buffer.from("a") } as never);
        if (!nodeVerify(null, msg, { key: publicKey, context: Buffer.from("a") } as never, s)) throw new Error("ctx verify failed");
        if (nodeVerify(null, msg, { key: publicKey, context: Buffer.from("b") } as never, s)) throw new Error("ctx ignored");
      }),
      ed25519: probe(() => {
        const { publicKey, privateKey } = generateKeyPairSync("ed25519");
        if (!nodeVerify(null, msg, publicKey, nodeSign(null, msg, privateKey))) throw new Error("Ed25519 self-test failed");
      }),
    };
  }
  return { node: process.versions.node, openssl: process.versions.openssl, x25519: true, ...support };
}

function requireKem(alg: KemAlgorithm): void {
  if (!(KEM_ALGORITHMS as readonly string[]).includes(alg)) throw new PqcIntegrityError(`Unsupported KEM algorithm: ${String(alg)}`);
  const s = pqcSupport();
  if (!(alg === "ml-kem-768" ? s.mlKem768 : s.mlKem1024)) throw new PqcUnavailableError(alg.toUpperCase());
}
function requireSig(): void {
  const s = pqcSupport();
  if (!s.mlDsa65 || !s.mlDsaContext) throw new PqcUnavailableError("ML-DSA-65 with FIPS 204 context");
  if (!s.ed25519) throw new PqcUnavailableError("Ed25519");
}

function checkTextSize(text: unknown, max: number, what: string): asserts text is string {
  if (typeof text !== "string") throw new PqcIntegrityError(`${what} must be a string.`);
  if (text.length > max) throw new PqcIntegrityError(`${what} exceeds ${max} characters.`);
}

// ---------------------------------------------------------------- hybrid KEM keys

export interface HybridPublicKey {
  alg: KemAlgorithm;
  kem: KeyObject;
  x25519: KeyObject;
  /** SHA-256 over the length-prefixed algorithm and both SPKI encodings, first 16 bytes, hex. */
  kid: string;
}
export interface HybridPrivateKey {
  alg: KemAlgorithm;
  kem: KeyObject;
  x25519: KeyObject;
  kid: string;
}
export interface HybridKeyPair {
  publicKey: HybridPublicKey;
  privateKey: HybridPrivateKey;
}

const spki = (k: KeyObject): Buffer => k.export({ type: "spki", format: "der" }) as Buffer;
const pkcs8 = (k: KeyObject): Buffer => k.export({ type: "pkcs8", format: "der" }) as Buffer;
function hybridKid(alg: KemAlgorithm, kem: KeyObject, x: KeyObject): string {
  return createHash("sha256").update(lp16("nullmeridian/kem-kid/v1")).update(lp16(alg)).update(lp16(spki(kem))).update(lp16(spki(x))).digest("hex").slice(0, 32);
}

export function generateHybridKeyPair(alg: KemAlgorithm = "ml-kem-768"): HybridKeyPair {
  requireKem(alg);
  const kem = generateKeyPairSync(alg as never);
  const x = generateKeyPairSync("x25519");
  const kid = hybridKid(alg, kem.publicKey, x.publicKey);
  return {
    publicKey: { alg, kem: kem.publicKey, x25519: x.publicKey, kid },
    privateKey: { alg, kem: kem.privateKey, x25519: x.privateKey, kid },
  };
}

function assertKeyType(key: KeyObject, type: string, what: string): void {
  if (key.asymmetricKeyType !== type) throw new PqcIntegrityError(`${what} must be a ${type} key (got ${String(key.asymmetricKeyType)}).`);
}

function parseKeyText(text: unknown, prefix: string, what: string): { alg?: unknown; kem?: unknown; x25519?: unknown } {
  checkTextSize(text, MAX_KEY_TEXT, what);
  if (!text.startsWith(prefix)) throw new PqcIntegrityError(`Not a NullMeridian ${what}.`);
  try {
    const parsed = JSON.parse(fromB64u(text.slice(prefix.length)).toString("utf8")) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object");
    const p = parsed as Record<string, unknown>;
    if (typeof p.alg !== "string" || typeof p.kem !== "string" || typeof p.x25519 !== "string") throw new Error("bad field types");
    return p;
  } catch (error) {
    throw new PqcIntegrityError(`Malformed ${what}.`, error);
  }
}

/** Portable text form: "nmpk1.<base64url JSON>" holding the algorithm and both SPKI keys. Safe to publish. */
export function exportHybridPublicKey(key: HybridPublicKey): string {
  return "nmpk1." + b64u(Buffer.from(JSON.stringify({ alg: key.alg, kem: b64u(spki(key.kem)), x25519: b64u(spki(key.x25519)) })));
}
export function importHybridPublicKey(text: string): HybridPublicKey {
  const parsed = parseKeyText(text, "nmpk1.", "hybrid public key");
  const alg = parsed.alg as KemAlgorithm;
  requireKem(alg);
  try {
    // createPublicKey runs the FIPS 203 encapsulation-key checks (length, coefficient modulus).
    const kem = createPublicKey({ key: fromB64u(String(parsed.kem)), format: "der", type: "spki" });
    const x = createPublicKey({ key: fromB64u(String(parsed.x25519)), format: "der", type: "spki" });
    assertKeyType(kem, alg, "KEM public key");
    assertKeyType(x, "x25519", "X25519 public key");
    return { alg, kem, x25519: x, kid: hybridKid(alg, kem, x) };
  } catch (error) {
    if (error instanceof PqcIntegrityError) throw error;
    throw new PqcIntegrityError("Invalid hybrid public key.", error);
  }
}
/** The public half of a hybrid private key. */
export function hybridPublicFromPrivate(key: HybridPrivateKey): HybridPublicKey {
  const kem = createPublicKey(key.kem);
  const x = createPublicKey(key.x25519);
  return { alg: key.alg, kem, x25519: x, kid: hybridKid(key.alg, kem, x) };
}
/**
 * Secret, unencrypted PKCS#8. Store it like any private key (file mode 0600, a secret manager, or an env var);
 * wrapping at rest is the caller's key-management job.
 */
export function exportHybridPrivateKey(key: HybridPrivateKey): string {
  return "nmsk1." + b64u(Buffer.from(JSON.stringify({ alg: key.alg, kem: b64u(pkcs8(key.kem)), x25519: b64u(pkcs8(key.x25519)) })));
}
export function importHybridPrivateKey(text: string): HybridPrivateKey {
  const parsed = parseKeyText(text, "nmsk1.", "hybrid private key");
  const alg = parsed.alg as KemAlgorithm;
  requireKem(alg);
  try {
    const kem = createPrivateKey({ key: fromB64u(String(parsed.kem)), format: "der", type: "pkcs8" });
    const x = createPrivateKey({ key: fromB64u(String(parsed.x25519)), format: "der", type: "pkcs8" });
    assertKeyType(kem, alg, "KEM private key");
    assertKeyType(x, "x25519", "X25519 private key");
    return { alg, kem, x25519: x, kid: hybridKid(alg, createPublicKey(kem), createPublicKey(x)) };
  } catch (error) {
    if (error instanceof PqcIntegrityError) throw error;
    throw new PqcIntegrityError("Invalid hybrid private key.", error);
  }
}

// ---------------------------------------------------------------- hybrid seal / open

export interface SealedEnvelope {
  v: 1;
  suite: string;
  kem: KemAlgorithm;
  /** Recipient key id. */
  kid: string;
  /** Ephemeral X25519 public key (SPKI DER). */
  epk: string;
  /** ML-KEM ciphertext. */
  kct: string;
  iv: string;
  tag: string;
  ct: string;
}

/** AAD = u32be(len(header)) || header || u32be(len(aad)) || aad, header = canonical JSON of the envelope fields. */
function framedAad(env: Pick<SealedEnvelope, "v" | "suite" | "kem" | "kid" | "epk" | "kct">, aad: string | Uint8Array): Buffer {
  const header = canonicalJson({ v: env.v, suite: env.suite, kem: env.kem, kid: env.kid, epk: env.epk, kct: env.kct });
  return Buffer.concat([lp32(header), lp32(aad)]);
}

/**
 * Hybrid KEM combiner (exported for known-answer tests):
 *   salt = SHA-256( lp16(suite) || lp16(ct_MLKEM) || lp16(epk_X25519) || lp16(pk_MLKEM) || lp16(pk_X25519) )
 *   key  = HKDF-SHA256( IKM = ss_MLKEM || ss_X25519, salt, info = "nullmeridian/pqc/hybrid-seal/v1", L = 32 )
 * Public keys are SPKI DER. Rejects wrong-length secrets and an all-zero X25519 output.
 */
export function hybridCombine(alg: KemAlgorithm, kemSecret: Buffer, dhSecret: Buffer, kct: Buffer, epkSpki: Buffer, recipientKemSpki: Buffer, recipientXSpki: Buffer): Buffer {
  if (kemSecret.length !== 32 || dhSecret.length !== 32) throw new PqcIntegrityError("Unexpected shared-secret length.");
  // RFC 7748 section 6.1: an all-zero X25519 output means a low-order peer key. Reject it.
  if (timingSafeEqual(dhSecret, Buffer.alloc(32))) throw new PqcIntegrityError("X25519 produced an all-zero shared secret.");
  const salt = createHash("sha256")
    .update(lp16(SUITES[alg]))
    .update(lp16(kct))
    .update(lp16(epkSpki))
    .update(lp16(recipientKemSpki))
    .update(lp16(recipientXSpki))
    .digest();
  const ikm = Buffer.concat([kemSecret, dhSecret]);
  try {
    return Buffer.from(hkdfSync("sha256", ikm, salt, HKDF_INFO, 32));
  } finally {
    ikm.fill(0);
  }
}

function deriveKey(alg: KemAlgorithm, kemSecret: Buffer, dhSecret: Buffer, kct: Buffer, epk: Buffer, recipient: { kem: KeyObject; x25519: KeyObject }): Buffer {
  return hybridCombine(alg, kemSecret, dhSecret, kct, epk, spki(recipient.kem), spki(recipient.x25519));
}

/**
 * Encrypt to a recipient's hybrid public key. A fresh content key per call (ML-KEM encapsulation plus an
 * ephemeral X25519 exchange, combined with HKDF-SHA256), then AES-256-GCM with the header and `aad` authenticated.
 */
export function sealHybrid(plaintext: string | Uint8Array, recipient: HybridPublicKey, aad: string | Uint8Array = ""): SealedEnvelope {
  requireKem(recipient.alg);
  const { sharedKey, ciphertext } = encapsulate(recipient.kem);
  const eph = generateKeyPairSync("x25519");
  const dh = Buffer.from(diffieHellman({ privateKey: eph.privateKey, publicKey: recipient.x25519 }));
  const epk = spki(eph.publicKey);
  let key: Buffer | undefined;
  try {
    key = deriveKey(recipient.alg, sharedKey, dh, ciphertext, epk, recipient);
    const base = { v: 1 as const, suite: SUITES[recipient.alg], kem: recipient.alg, kid: recipient.kid, epk: b64u(epk), kct: b64u(ciphertext) };
    const iv = randomBytes(GCM_IV_BYTES);
    const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: GCM_TAG_BYTES });
    cipher.setAAD(framedAad(base, aad));
    const ct = Buffer.concat([cipher.update(bytes(plaintext)), cipher.final()]);
    return { ...base, iv: b64u(iv), tag: b64u(cipher.getAuthTag()), ct: b64u(ct) };
  } finally {
    key?.fill(0);
    sharedKey.fill(0);
    dh.fill(0);
  }
}

function validateEnvelope(envelope: unknown): asserts envelope is SealedEnvelope {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) throw new PqcIntegrityError("Not a sealed envelope.");
  const e = envelope as Record<string, unknown>;
  if (e.v !== 1) throw new PqcIntegrityError("Not a v1 sealed envelope.");
  for (const f of ["suite", "kem", "kid", "epk", "kct", "iv", "tag", "ct"]) {
    if (typeof e[f] !== "string") throw new PqcIntegrityError(`Sealed envelope field "${f}" must be a string.`);
  }
}

/** Decrypt a sealed envelope. Throws PqcIntegrityError on any tampering, wrong key, or wrong `aad`. */
export function openHybrid(envelope: SealedEnvelope, recipient: HybridPrivateKey, aad: string | Uint8Array = ""): Buffer {
  validateEnvelope(envelope);
  if (envelope.kem !== recipient.alg || envelope.suite !== SUITES[recipient.alg]) throw new PqcIntegrityError("Envelope suite does not match this key.");
  if (envelope.kid !== recipient.kid) throw new PqcIntegrityError("Envelope was sealed to a different key.");
  requireKem(recipient.alg);
  let kemSecret: Buffer | undefined;
  let dh: Buffer | undefined;
  let key: Buffer | undefined;
  try {
    const kct = fromB64u(envelope.kct);
    const epkDer = fromB64u(envelope.epk);
    const iv = fromB64u(envelope.iv);
    const tag = fromB64u(envelope.tag);
    if (kct.length !== KEM_CT_BYTES[recipient.alg]) throw new Error("bad KEM ciphertext length");
    if (epkDer.length !== X25519_SPKI_BYTES) throw new Error("bad ephemeral key length");
    if (iv.length !== GCM_IV_BYTES) throw new Error("bad IV length");
    if (tag.length !== GCM_TAG_BYTES) throw new Error("bad tag length");
    const epk = createPublicKey({ key: epkDer, format: "der", type: "spki" });
    assertKeyType(epk, "x25519", "Ephemeral key");
    kemSecret = decapsulate(recipient.kem, kct);
    dh = Buffer.from(diffieHellman({ privateKey: recipient.x25519, publicKey: epk }));
    const pub = { kem: createPublicKey(recipient.kem), x25519: createPublicKey(recipient.x25519) };
    key = deriveKey(recipient.alg, kemSecret, dh, kct, epkDer, pub);
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: GCM_TAG_BYTES });
    decipher.setAAD(framedAad(envelope, aad));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(fromB64u(envelope.ct)), decipher.final()]);
  } catch (error) {
    if (error instanceof PqcUnavailableError) throw error;
    // One generic error for every failure: no oracle that tells which part was wrong.
    throw new PqcIntegrityError("Sealed envelope failed authentication (tampered, truncated, or wrong key).", error);
  } finally {
    key?.fill(0);
    kemSecret?.fill(0);
    dh?.fill(0);
  }
}

export function sealJson(value: unknown, recipient: HybridPublicKey, aad?: string | Uint8Array): SealedEnvelope {
  return sealHybrid(JSON.stringify(value), recipient, aad);
}
export function openJson<T>(envelope: SealedEnvelope, recipient: HybridPrivateKey, aad?: string | Uint8Array): T {
  return JSON.parse(openHybrid(envelope, recipient, aad).toString("utf8")) as T;
}

/** Compact text form of an envelope: "nmpq1.<base64url JSON>". */
export function serializeEnvelope(envelope: SealedEnvelope): string {
  return ENVELOPE_PREFIX + b64u(Buffer.from(JSON.stringify(envelope)));
}
export function parseEnvelope(text: string): SealedEnvelope {
  checkTextSize(text, MAX_ENVELOPE_TEXT, "Sealed envelope");
  if (!text.startsWith(ENVELOPE_PREFIX)) throw new PqcIntegrityError("Not a NullMeridian sealed envelope.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(fromB64u(text.slice(ENVELOPE_PREFIX.length)).toString("utf8"));
  } catch (error) {
    throw new PqcIntegrityError("Malformed sealed envelope.", error);
  }
  validateEnvelope(parsed);
  return parsed;
}

// ---------------------------------------------------------------- hybrid signatures: ML-DSA-65 AND Ed25519

/** A signing identity: one ML-DSA-65 key and one Ed25519 key, used together. Never one without the other. */
export interface SigningPublicKey {
  mldsa: KeyObject;
  ed25519: KeyObject;
  /** SHA-256 over the length-prefixed suite and both SPKI encodings, first 16 bytes, hex. */
  keyId: string;
}
export interface SigningKeyPair {
  publicKey: SigningPublicKey;
  privateKey: { mldsa: KeyObject; ed25519: KeyObject };
  keyId: string;
}

/** Small-order Ed25519 points (identity, order 2, 4, 8; both sign bits). Rejected as public keys. */
const ED25519_SMALL_ORDER = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]);

function checkEd25519Public(key: KeyObject): void {
  assertKeyType(key, "ed25519", "Ed25519 public key");
  const raw = spki(key).subarray(-32).toString("hex");
  if (ED25519_SMALL_ORDER.has(raw)) throw new PqcIntegrityError("Ed25519 public key is a small-order point.");
}

export function signingKeyId(mldsa: KeyObject, ed25519: KeyObject): string {
  return createHash("sha256").update(lp16("nullmeridian/sig-kid/v1")).update(lp16(SIGNATURE_SUITE)).update(lp16(spki(mldsa))).update(lp16(spki(ed25519))).digest("hex").slice(0, 32);
}

export function generateSigningKeyPair(): SigningKeyPair {
  requireSig();
  const d = generateKeyPairSync("ml-dsa-65" as never);
  const e = generateKeyPairSync("ed25519");
  const keyId = signingKeyId(d.publicKey, e.publicKey);
  return { publicKey: { mldsa: d.publicKey, ed25519: e.publicKey, keyId }, privateKey: { mldsa: d.privateKey, ed25519: e.privateKey }, keyId };
}

export function exportSigningPublicKey(key: SigningPublicKey): string {
  return "nmvk2." + b64u(Buffer.from(JSON.stringify({ suite: SIGNATURE_SUITE, mldsa: b64u(spki(key.mldsa)), ed25519: b64u(spki(key.ed25519)) })));
}
function parseSigText(text: unknown, prefix: string, what: string): { mldsa: Buffer; ed25519: Buffer } {
  checkTextSize(text, MAX_KEY_TEXT, what);
  if (!text.startsWith(prefix)) throw new PqcIntegrityError(`Not a NullMeridian ${what}.`);
  let p: Record<string, unknown>;
  try {
    p = JSON.parse(fromB64u(text.slice(prefix.length)).toString("utf8")) as Record<string, unknown>;
  } catch (error) {
    throw new PqcIntegrityError(`Malformed ${what}.`, error);
  }
  if (!p || typeof p !== "object" || p.suite !== SIGNATURE_SUITE || typeof p.mldsa !== "string" || typeof p.ed25519 !== "string") {
    throw new PqcIntegrityError(`Malformed ${what} (needs both ML-DSA-65 and Ed25519).`);
  }
  return { mldsa: fromB64u(p.mldsa), ed25519: fromB64u(p.ed25519) };
}
export function importSigningPublicKey(text: string): SigningPublicKey {
  requireSig();
  const p = parseSigText(text, "nmvk2.", "signing public key");
  try {
    const mldsa = createPublicKey({ key: p.mldsa, format: "der", type: "spki" });
    const ed25519 = createPublicKey({ key: p.ed25519, format: "der", type: "spki" });
    assertKeyType(mldsa, "ml-dsa-65", "ML-DSA public key");
    checkEd25519Public(ed25519);
    return { mldsa, ed25519, keyId: signingKeyId(mldsa, ed25519) };
  } catch (error) {
    if (error instanceof PqcIntegrityError) throw error;
    throw new PqcIntegrityError("Invalid signing public key.", error);
  }
}
/** Secret, unencrypted PKCS#8 (both halves). */
export function exportSigningPrivateKey(key: SigningKeyPair): string {
  return "nmss2." + b64u(Buffer.from(JSON.stringify({ suite: SIGNATURE_SUITE, mldsa: b64u(pkcs8(key.privateKey.mldsa)), ed25519: b64u(pkcs8(key.privateKey.ed25519)) })));
}
export function importSigningPrivateKey(text: string): SigningKeyPair {
  requireSig();
  const p = parseSigText(text, "nmss2.", "signing private key");
  try {
    const mldsa = createPrivateKey({ key: p.mldsa, format: "der", type: "pkcs8" });
    const ed25519 = createPrivateKey({ key: p.ed25519, format: "der", type: "pkcs8" });
    assertKeyType(mldsa, "ml-dsa-65", "ML-DSA private key");
    assertKeyType(ed25519, "ed25519", "Ed25519 private key");
    const pub = { mldsa: createPublicKey(mldsa), ed25519: createPublicKey(ed25519) };
    const keyId = signingKeyId(pub.mldsa, pub.ed25519);
    return { publicKey: { ...pub, keyId }, privateKey: { mldsa, ed25519 }, keyId };
  } catch (error) {
    if (error instanceof PqcIntegrityError) throw error;
    throw new PqcIntegrityError("Invalid signing private key.", error);
  }
}

function checkPurpose(purpose: unknown): asserts purpose is string {
  if (typeof purpose !== "string" || !/^[a-z0-9][a-z0-9._/-]{2,100}$/.test(purpose)) {
    throw new PqcIntegrityError("Signature purpose must be a short lowercase identifier, e.g. \"nullmeridian.pii.receipt\".");
  }
}

/**
 * Domain-separated signing input:
 *   u16be-prefixed "nullmeridian/sig/v1" || suite || purpose || keyId, then u32be-prefixed canonical payload.
 * Label, algorithm suite, purpose and the signer's key id are all inside the signed bytes.
 */
export function signatureInput(purpose: string, keyId: string, canonicalPayload: string): Buffer {
  checkPurpose(purpose);
  return Buffer.concat([lp16(SIG_LABEL), lp16(SIGNATURE_SUITE), lp16(purpose), lp16(keyId), lp32(canonicalPayload)]);
}
/** FIPS 204 context string (at most 255 bytes) for ML-DSA, bound to the purpose. */
function mldsaContext(purpose: string): Buffer {
  const ctx = Buffer.from(`nullmeridian/ml-dsa/v1/${purpose}`, "utf8");
  if (ctx.length > 255) throw new PqcIntegrityError("ML-DSA context longer than 255 bytes.");
  return ctx;
}

export interface HybridSignature {
  v: 1;
  suite: typeof SIGNATURE_SUITE;
  purpose: string;
  keyId: string;
  sigs: { "ml-dsa-65": string; ed25519: string };
}

/** Sign raw bytes for a purpose with both algorithms. */
export function signDetached(data: string, key: SigningKeyPair, purpose: string): HybridSignature {
  requireSig();
  const input = signatureInput(purpose, key.keyId, data);
  const mldsa = nodeSign(null, input, { key: key.privateKey.mldsa, context: mldsaContext(purpose) } as never);
  const ed = nodeSign(null, input, key.privateKey.ed25519);
  return { v: 1, suite: SIGNATURE_SUITE, purpose, keyId: key.keyId, sigs: { "ml-dsa-65": b64u(mldsa), ed25519: b64u(ed) } };
}

export type VerifyResult =
  | { ok: true; keyId: string }
  | { ok: false; reason: "malformed" | "untrusted_key" | "wrong_purpose" | "bad_signature" | "missing_component" };

/**
 * Verify raw bytes. The verifier decides the purpose and the suite; key id and purpose are taken from the
 * verifier's side (the matched trusted key's own id, the expected purpose), never trusted from the signature.
 * Both ML-DSA-65 and Ed25519 must verify; a missing or failing component is a rejection.
 */
export function verifyDetached(data: string, signature: HybridSignature, trusted: SigningPublicKey | SigningPublicKey[], expectedPurpose: string): VerifyResult {
  try {
    requireSig();
    checkPurpose(expectedPurpose);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (!signature || typeof signature !== "object" || signature.v !== 1 || signature.suite !== SIGNATURE_SUITE || typeof signature.keyId !== "string") {
    return { ok: false, reason: "malformed" };
  }
  const sigs = signature.sigs as Record<string, unknown> | undefined;
  if (!sigs || typeof sigs !== "object" || typeof sigs["ml-dsa-65"] !== "string" || typeof sigs.ed25519 !== "string") {
    return { ok: false, reason: "missing_component" };
  }
  if (signature.purpose !== expectedPurpose) return { ok: false, reason: "wrong_purpose" };
  const key = (Array.isArray(trusted) ? trusted : [trusted]).find((k) => k && k.keyId === signature.keyId);
  if (!key) return { ok: false, reason: "untrusted_key" };
  try {
    // Recompute the key id from the key material, not from the stored field.
    const keyId = signingKeyId(key.mldsa, key.ed25519);
    if (keyId !== signature.keyId) return { ok: false, reason: "untrusted_key" };
    checkEd25519Public(key.ed25519);
    const input = signatureInput(expectedPurpose, keyId, data);
    const dsaSig = fromB64u(sigs["ml-dsa-65"] as string);
    const edSig = fromB64u(sigs.ed25519 as string);
    if (dsaSig.length !== 3309 || edSig.length !== 64) return { ok: false, reason: "bad_signature" };
    const dsaOk = nodeVerify(null, input, { key: key.mldsa, context: mldsaContext(expectedPurpose) } as never, dsaSig);
    const edOk = nodeVerify(null, input, key.ed25519, edSig);
    return dsaOk && edOk ? { ok: true, keyId } : { ok: false, reason: "bad_signature" };
  } catch {
    return { ok: false, reason: "bad_signature" };
  }
}

export interface SignedObject<T> {
  payload: T;
  signature: HybridSignature;
}

/** Sign the RFC 8785 canonical JSON of `payload` for one purpose. */
export function signObject<T>(payload: T, key: SigningKeyPair, purpose: string): SignedObject<T> {
  return { payload, signature: signDetached(canonicalJson(payload), key, purpose) };
}

/** Verify a signed object for the verifier's expected purpose against trusted keys. Fails closed. */
export function verifyObject<T>(signed: SignedObject<T>, trusted: SigningPublicKey | SigningPublicKey[], expectedPurpose: string): VerifyResult {
  if (!signed || typeof signed !== "object" || !("payload" in signed)) return { ok: false, reason: "malformed" };
  let c: string;
  try {
    c = canonicalJson(signed.payload);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  return verifyDetached(c, signed.signature, trusted, expectedPurpose);
}
