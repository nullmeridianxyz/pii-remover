import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { closeSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { openJson, parseEnvelope, sealJson, serializeEnvelope, type HybridPrivateKey, type HybridPublicKey, type SealedEnvelope } from "./pqc.ts";
import { ENTITY_TYPES, type EntityType } from "./types.ts";

/** Associated data for sealed vault material, so a vault envelope cannot be passed off as something else. */
const VAULT_AAD = "nullmeridian/pii/vault/v1";
const STORE_AAD = "nullmeridian/pii/vault-store/v1";

/** Placeholder format: [EMAIL_1], [CREDIT_CARD_3]. Matches only the known types. */
export const PLACEHOLDER_RE = new RegExp(`\\[(${ENTITY_TYPES.join("|")})_(\\d{1,6})\\]`, "g");
/** Longest possible placeholder, used by the stream restorer to decide how much tail to hold back. */
export const MAX_PLACEHOLDER_LENGTH = Math.max(...ENTITY_TYPES.map((t) => t.length)) + 9;

/** Normalize so that the same real value always maps to the same placeholder. */
export function normalizeValue(type: EntityType, value: string): string {
  switch (type) {
    case "EMAIL":
      return value.trim().toLowerCase();
    case "PHONE":
    case "CREDIT_CARD":
    case "SSN":
      return value.replace(/\D/g, "");
    case "IBAN":
      return value.replace(/\s+/g, "").toUpperCase();
    case "PERSON":
    case "ADDRESS":
      return value.replace(/\s+/g, " ").trim().toLowerCase();
    case "IP_ADDRESS":
      return value.trim().toLowerCase();
    case "NPI":
      return value.replace(/\D/g, "");
    case "MRN":
    case "HEALTH_ID":
      return value.replace(/[\s-]/g, "").toUpperCase();
    case "DOB":
      return value.replace(/\s+/g, " ").trim().toLowerCase();
    default:
      return value;
  }
}

export class VaultFullError extends Error {
  constructor() {
    super("Vault entry limit reached; failing closed.");
    this.name = "VaultFullError";
  }
}

/**
 * One conversation's mapping between real values and placeholders.
 * Lives in memory. It is never logged and never sent upstream.
 */
export class Vault {
  readonly id: string;
  lastUsed: number;
  private readonly byKey = new Map<string, string>();
  private readonly byToken = new Map<string, string>();
  private readonly counters = new Map<EntityType, number>();
  /** Placeholder-shaped text the caller wrote themselves. Never issued as a token, so it cannot be "restored" into a real value. */
  private readonly reserved = new Set<string>();
  private readonly maxEntries: number;

  constructor(id: string = randomUUID(), maxEntries = 10_000) {
    this.id = id;
    this.maxEntries = maxEntries;
    this.lastUsed = Date.now();
  }

  get size(): number {
    return this.byToken.size;
  }

  /** Same type + normalized value always returns the same placeholder. */
  tokenFor(type: EntityType, value: string): string {
    this.lastUsed = Date.now();
    const key = `${type}\u0000${normalizeValue(type, value)}`;
    const existing = this.byKey.get(key);
    if (existing) return existing;
    if (this.byToken.size >= this.maxEntries) throw new VaultFullError();
    let n = (this.counters.get(type) ?? 0) + 1;
    while (this.reserved.has(`[${type}_${n}]`)) n += 1;
    this.counters.set(type, n);
    const token = `[${type}_${n}]`;
    this.byKey.set(key, token);
    this.byToken.set(token, value);
    return token;
  }

  /**
   * Call with the caller's own text before redacting it. A literal "[EMAIL_1]" in the input would otherwise
   * collide with the token issued for a real address, and restore() would turn the user's own text into that
   * address. Literals this vault already issued are left alone (a client re-sending redacted history).
   */
  reserveLiterals(text: string): void {
    if (!text.includes("[")) return;
    for (const match of text.matchAll(PLACEHOLDER_RE)) if (!this.byToken.has(match[0])) this.reserved.add(match[0]);
  }

  has(token: string): boolean {
    return this.byToken.has(token);
  }

  /** Replace every known placeholder with its original value. Unknown placeholders are left as they are. */
  restore(text: string): string {
    this.lastUsed = Date.now();
    if (this.byToken.size === 0) return text;
    return text.replace(PLACEHOLDER_RE, (token) => this.byToken.get(token) ?? token);
  }

  toJSON(): { id: string; entries: Array<[string, string]>; counters: Array<[EntityType, number]> } {
    return { id: this.id, entries: [...this.byToken.entries()], counters: [...this.counters.entries()] };
  }

  /**
   * Seal this vault's mapping (real values included) to a hybrid X25519 + ML-KEM-768/1024 public key with
   * AES-256-GCM. Only the private-key holder can open it.
   */
  seal(recipient: HybridPublicKey): SealedEnvelope {
    return sealJson(this.toJSON(), recipient, VAULT_AAD);
  }

  /** Open a sealed vault. Throws PqcIntegrityError if it was tampered with or sealed to another key. */
  static openSealed(envelope: SealedEnvelope | string, recipient: HybridPrivateKey, maxEntries?: number): Vault {
    const env = typeof envelope === "string" ? parseEnvelope(envelope) : envelope;
    return Vault.fromJSON(openJson<ReturnType<Vault["toJSON"]>>(env, recipient, VAULT_AAD), maxEntries);
  }

  static fromJSON(data: ReturnType<Vault["toJSON"]>, maxEntries?: number): Vault {
    const vault = new Vault(data.id, maxEntries);
    for (const [type, n] of data.counters) vault.counters.set(type, n);
    for (const [token, value] of data.entries) {
      const type = token.slice(1, token.lastIndexOf("_")) as EntityType;
      vault.byToken.set(token, value);
      vault.byKey.set(`${type}\u0000${normalizeValue(type, value)}`, token);
    }
    return vault;
  }
}

/** NULLMERIDIAN_PII_VAULT_KEY, falling back to the pre-rename MARSFIRST_PII_VAULT_KEY so existing deployments keep working. */
export function vaultKeyFromEnv(env: NodeJS.ProcessEnv = process.env): string | undefined {
  return env.NULLMERIDIAN_PII_VAULT_KEY || env.MARSFIRST_PII_VAULT_KEY || undefined;
}

/**
 * Parse NULLMERIDIAN_PII_VAULT_KEY: a 32-byte root secret as exactly 64 hex chars or canonical base64
 * (43 chars + "="). Rejects all-zero and low-diversity keys (fewer than 16 distinct bytes). The value is a root
 * secret: snapshot keys are derived from it with HKDF and a per-file salt, it is never used as the AES key.
 */
export function parseVaultKey(raw: string | undefined): Buffer {
  if (!raw) throw new Error("NULLMERIDIAN_PII_VAULT_KEY is not set; refusing to persist the vault in plaintext.");
  let key: Buffer;
  if (/^[0-9a-f]{64}$/i.test(raw)) key = Buffer.from(raw, "hex");
  else if (/^[A-Za-z0-9+/]{43}=$/.test(raw)) key = Buffer.from(raw, "base64");
  else throw new Error("NULLMERIDIAN_PII_VAULT_KEY must be 32 bytes: 64 hex characters or 44-character base64.");
  if (key.length !== 32) throw new Error("NULLMERIDIAN_PII_VAULT_KEY must decode to 32 bytes.");
  if (new Set(key).size < 16) throw new Error("NULLMERIDIAN_PII_VAULT_KEY is too weak (all-zero or fewer than 16 distinct bytes); generate one with `openssl rand -hex 32`.");
  return key;
}

/** Public 8-byte id of a root key, for rotation: SHA-256("nullmeridian/pii/vault-keyid/v1" || key). */
export function vaultKeyId(rootKey: Buffer): Buffer {
  return createHash("sha256").update("nullmeridian/pii/vault-keyid/v1").update(rootKey).digest().subarray(0, 8);
}

const SNAPSHOT_MAGIC = "NMV2";
const SNAPSHOT_VERSION = 2;
const SNAPSHOT_ALG_AES256GCM = 1;
const SNAPSHOT_PURPOSE = "nullmeridian-pii/vault-snapshot";
const SNAPSHOT_INFO = "nullmeridian-pii/vault-snapshot/v2|aes-256-gcm";
const IV_BYTES = 12;
const TAG_BYTES = 16;
const SALT_BYTES = 32;

function u16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}

function snapshotKey(rootKey: Buffer, salt: Buffer): Buffer {
  return Buffer.from(hkdfSync("sha256", rootKey, salt, SNAPSHOT_INFO, 32));
}

/**
 * Snapshot format v2:
 *   "NMV2" || u8 version=2 || u8 alg=1 (AES-256-GCM) || u16be len(keyId) || keyId || salt(32) || iv(12) || ct || tag(16)
 * AES key = HKDF-SHA256(root key, salt, "nullmeridian-pii/vault-snapshot/v2|aes-256-gcm"), fresh per file.
 * AAD = the whole header (magic through salt) || u16be len(purpose) || purpose, so magic, version, algorithm,
 * key id and purpose are all authenticated. Tag length pinned to 16 bytes.
 */
export function encryptJson(value: unknown, rootKey: Buffer): Buffer {
  const keyId = vaultKeyId(rootKey);
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const header = Buffer.concat([Buffer.from(SNAPSHOT_MAGIC), Buffer.from([SNAPSHOT_VERSION, SNAPSHOT_ALG_AES256GCM]), u16(keyId.length), keyId, salt]);
  const key = snapshotKey(rootKey, salt);
  try {
    const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(Buffer.concat([header, u16(Buffer.byteLength(SNAPSHOT_PURPOSE)), Buffer.from(SNAPSHOT_PURPOSE)]));
    const body = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
    return Buffer.concat([header, iv, body, cipher.getAuthTag()]);
  } finally {
    key.fill(0);
  }
}

export interface DecryptOptions {
  /**
   * Also read the v1 format ("NMV1" / pre-rename "MFV1": raw key, no AAD, no KDF). Off by default; turn it on
   * once to migrate an old snapshot, which is rewritten as v2 on the next save.
   */
  allowLegacy?: boolean;
}

const VAULT_ERROR = "Vault snapshot failed authentication (wrong key, truncated, or tampered).";

export function decryptJson<T>(blob: Buffer, rootKey: Buffer, options: DecryptOptions = {}): T {
  const magic = blob.subarray(0, 4).toString("latin1");
  if (magic === "NMV1" || magic === "MFV1") {
    if (!options.allowLegacy) throw new Error("Legacy v1 vault snapshot; set allowLegacy to migrate it (it is rewritten as v2 on the next save).");
    if (blob.length < 4 + IV_BYTES + TAG_BYTES) throw new Error(VAULT_ERROR);
    try {
      const decipher = createDecipheriv("aes-256-gcm", rootKey, blob.subarray(4, 16), { authTagLength: TAG_BYTES });
      decipher.setAuthTag(blob.subarray(16, 32));
      return JSON.parse(Buffer.concat([decipher.update(blob.subarray(32)), decipher.final()]).toString("utf8")) as T;
    } catch {
      throw new Error(VAULT_ERROR);
    }
  }
  if (magic !== SNAPSHOT_MAGIC) throw new Error("Not a NullMeridian vault file.");
  if (blob.length < 6 + 2) throw new Error(VAULT_ERROR);
  if (blob[4] !== SNAPSHOT_VERSION || blob[5] !== SNAPSHOT_ALG_AES256GCM) throw new Error("Unsupported vault snapshot version or algorithm.");
  const keyIdLen = blob.readUInt16BE(6);
  const headerLen = 8 + keyIdLen + SALT_BYTES;
  if (keyIdLen !== 8 || blob.length < headerLen + IV_BYTES + TAG_BYTES) throw new Error(VAULT_ERROR);
  const header = blob.subarray(0, headerLen);
  const keyId = blob.subarray(8, 8 + keyIdLen);
  if (!timingSafeEqual(keyId, vaultKeyId(rootKey))) throw new Error("Vault snapshot was written with a different key (key id mismatch).");
  const salt = blob.subarray(8 + keyIdLen, headerLen);
  const iv = blob.subarray(headerLen, headerLen + IV_BYTES);
  const tag = blob.subarray(blob.length - TAG_BYTES);
  const ct = blob.subarray(headerLen + IV_BYTES, blob.length - TAG_BYTES);
  const key = snapshotKey(rootKey, salt);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(Buffer.concat([header, u16(Buffer.byteLength(SNAPSHOT_PURPOSE)), Buffer.from(SNAPSHOT_PURPOSE)]));
    decipher.setAuthTag(tag);
    return JSON.parse(Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8")) as T;
  } catch {
    throw new Error(VAULT_ERROR);
  } finally {
    key.fill(0);
  }
}

/** Crash-safe replace: unique temp file (O_EXCL, 0600), fsync, rename, fsync the directory. */
export function writeFileAtomic(path: string, data: string | Buffer): void {
  const tmp = `${path}.${randomBytes(8).toString("hex")}.tmp`;
  const fd = openSync(tmp, "wx", 0o600);
  try {
    writeSync(fd, typeof data === "string" ? Buffer.from(data) : data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    renameSync(tmp, path);
  } catch (error) {
    rmSync(tmp, { force: true });
    throw error;
  }
  try {
    const dfd = openSync(dirname(path), "r");
    try {
      fsyncSync(dfd);
    } finally {
      closeSync(dfd);
    }
  } catch {
    // Directory fsync is not supported everywhere; the rename itself is atomic.
  }
}

export interface VaultStoreOptions {
  ttlMs?: number;
  maxVaults?: number;
  maxEntriesPerVault?: number;
}

/** Named vaults (one per conversation), expired after idle time. */
export class VaultStore {
  private readonly vaults = new Map<string, Vault>();
  private readonly ttlMs: number;
  private readonly maxVaults: number;
  private readonly maxEntries: number;

  constructor(options: VaultStoreOptions = {}) {
    this.ttlMs = options.ttlMs ?? 60 * 60 * 1000;
    this.maxVaults = options.maxVaults ?? 10_000;
    this.maxEntries = options.maxEntriesPerVault ?? 10_000;
  }

  get size(): number {
    return this.vaults.size;
  }

  /** A vault that is not stored anywhere: used for one request and then dropped. */
  ephemeral(): Vault {
    return new Vault(randomUUID(), this.maxEntries);
  }

  get(id: string): Vault | undefined {
    this.sweep();
    const vault = this.vaults.get(id);
    if (vault) vault.lastUsed = Date.now();
    return vault;
  }

  getOrCreate(id?: string): Vault {
    if (id) {
      const existing = this.get(id);
      if (existing) return existing;
    }
    this.sweep();
    if (this.vaults.size >= this.maxVaults) {
      const oldest = [...this.vaults.values()].sort((a, b) => a.lastUsed - b.lastUsed)[0];
      if (oldest) this.vaults.delete(oldest.id);
    }
    const vault = new Vault(id ?? randomUUID(), this.maxEntries);
    this.vaults.set(vault.id, vault);
    return vault;
  }

  delete(id: string): boolean {
    return this.vaults.delete(id);
  }

  sweep(now = Date.now()): void {
    for (const [id, vault] of this.vaults) if (now - vault.lastUsed > this.ttlMs) this.vaults.delete(id);
  }

  /** Write an AES-256-GCM encrypted snapshot (v2: HKDF per-file key, authenticated header). */
  save(path: string, key: Buffer): void {
    const data = [...this.vaults.values()].map((v) => v.toJSON());
    writeFileAtomic(path, encryptJson(data, key));
  }

  /** Post-quantum snapshot: every vault sealed to a hybrid X25519 + ML-KEM public key (file mode 0600). */
  saveSealed(path: string, recipient: HybridPublicKey): void {
    const data = [...this.vaults.values()].map((v) => v.toJSON());
    writeFileAtomic(path, serializeEnvelope(sealJson(data, recipient, STORE_AAD)) + "\n");
  }

  loadSealed(path: string, recipient: HybridPrivateKey): number {
    const env = parseEnvelope(readFileSync(path, "utf8").trim());
    const data = openJson<Array<ReturnType<Vault["toJSON"]>>>(env, recipient, STORE_AAD);
    for (const item of data) this.vaults.set(item.id, Vault.fromJSON(item, this.maxEntries));
    return data.length;
  }

  load(path: string, key: Buffer, options: DecryptOptions = {}): number {
    const data = decryptJson<Array<ReturnType<Vault["toJSON"]>>>(readFileSync(path), key, options);
    for (const item of data) this.vaults.set(item.id, Vault.fromJSON(item, this.maxEntries));
    return data.length;
  }
}
