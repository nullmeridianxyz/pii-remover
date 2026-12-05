import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  exportHybridPublicKey,
  generateHybridKeyPair,
  generateSigningKeyPair,
  importSigningPublicKey,
  parseEnvelope,
  pqcSupport,
  PqcIntegrityError,
  signObject,
  verifyObject,
} from "../src/pqc.ts";
import { RECEIPT_PURPOSE, verifyReceipt } from "../src/receipt.ts";
import { AUDIT_LOG_PURPOSE, RedactionAuditLog, verifyRedactionAuditLog } from "../src/redaction-audit.ts";
import { PiiRemover } from "../src/remover.ts";
import { Scrubber } from "../src/scrub.ts";
import { startServer } from "../src/server.ts";
import { decryptJson, encryptJson, parseVaultKey, Vault, VaultStore, vaultKeyId } from "../src/vault.ts";

const s = pqcSupport();
const skip = !(s.mlKem768 && s.mlKem1024 && s.mlDsa65 && s.mlDsaContext && s.ed25519) && "runtime lacks ML-KEM / ML-DSA";
const RAW = ["Laura Bennett", "laura.bennett@example.com", "212-555-0198", "123-45-6789", "00482913", "1234567893"];
const INPUT = "Ping Laura Bennett at laura.bennett@example.com or 212-555-0198. SSN 123-45-6789, MRN: 00482913, NPI 1234567893.";
const tmp = () => mkdtempSync(join(tmpdir(), "nm-pii-pqc-"));
const ROOT = "0123456789abcdeffedcba98765432100f1e2d3c4b5a69788796a5b4c3d2e1f0";

test("signed zero-PII redaction receipt: verifies, binds the output, carries no raw value", { skip }, () => {
  const key = generateSigningKeyPair();
  const remover = new PiiRemover();
  const result = remover.redact(INPUT, { receiptKey: key, receiptSpans: true });
  assert.ok(result.receipt);
  const receipt = result.receipt!;
  const json = JSON.stringify(receipt);
  for (const raw of RAW) assert.ok(!json.includes(raw), `receipt leaks ${raw}`);
  assert.deepEqual(receipt.payload.categories, ["EMAIL", "MRN", "NPI", "PERSON", "PHONE", "SSN"]);
  assert.equal(receipt.payload.entityCount, 6);
  assert.equal(receipt.payload.spans?.length, 6);
  assert.match(receipt.payload.policyVersion, /^[0-9a-f]{32}$/);
  assert.equal(receipt.signature.purpose, RECEIPT_PURPOSE);
  assert.deepEqual(verifyReceipt(receipt, key.publicKey, result.text), { ok: true, keyId: key.keyId });
  assert.deepEqual(verifyReceipt(receipt, key.publicKey, result.text + " "), { ok: false, reason: "output_mismatch" });
  assert.equal(verifyReceipt({ ...receipt, payload: { ...receipt.payload, counts: { EMAIL: 0 } } }, key.publicKey).ok, false);
  assert.equal(verifyReceipt(receipt, generateSigningKeyPair().publicKey).ok, false);
  // Cross-purpose replay: a receipt signature is not a policy / audit signature and vice versa.
  assert.equal(verifyObject(receipt, key.publicKey, AUDIT_LOG_PURPOSE).ok, false);
  const other = signObject(receipt.payload, key, "nullmeridian.firewall.policy-bundle");
  assert.equal(verifyReceipt(other, key.publicKey).ok, false);
  // Two identical redactions get distinct receipts.
  assert.notEqual(remover.redact(INPUT, { receiptKey: key }).receipt!.payload.nonce, receipt.payload.nonce);
});

test("vault sealed with hybrid X25519 + ML-KEM-768/1024 + AES-256-GCM round-trips and rejects tampering", { skip }, () => {
  for (const alg of ["ml-kem-768", "ml-kem-1024"] as const) {
    const pair = generateHybridKeyPair(alg);
    const remover = new PiiRemover();
    const r = remover.redact(INPUT);
    const env = r.vault.seal(pair.publicKey);
    for (const raw of RAW) assert.ok(!JSON.stringify(env).includes(raw));
    const opened = Vault.openSealed(env, pair.privateKey);
    assert.equal(opened.restore(r.text), INPUT);
    assert.throws(() => Vault.openSealed({ ...env, ct: env.ct.slice(0, -4) + "AAAA" }, pair.privateKey), PqcIntegrityError);
    assert.throws(() => Vault.openSealed(env, generateHybridKeyPair(alg).privateKey), PqcIntegrityError);
  }
});

test("VaultStore sealed snapshot file: save/load, tamper and wrong-purpose rejection", { skip }, () => {
  const dir = tmp();
  const path = join(dir, "vault.nmpq");
  const pair = generateHybridKeyPair("ml-kem-1024");
  const store = new VaultStore();
  const v = store.getOrCreate("conv-1");
  const token = v.tokenFor("EMAIL", "laura.bennett@example.com");
  store.saveSealed(path, pair.publicKey);
  const text = readFileSync(path, "utf8");
  assert.ok(text.startsWith("nmpq1.") && !text.includes("laura"));
  const loaded = new VaultStore();
  assert.equal(loaded.loadSealed(path, pair.privateKey), 1);
  assert.equal(loaded.get("conv-1")!.restore(token), "laura.bennett@example.com");
  // A single vault envelope (different AAD/purpose) is not accepted as a store snapshot.
  writeFileSync(path, `nmpq1.${Buffer.from(JSON.stringify(v.seal(pair.publicKey))).toString("base64url")}\n`);
  assert.throws(() => new VaultStore().loadSealed(path, pair.privateKey), PqcIntegrityError);
  assert.ok(parseEnvelope(readFileSync(path, "utf8").trim()));
});

test("M1-M3: v2 AES-256-GCM snapshot (HKDF per-file key, authenticated header, pinned 16-byte tag)", () => {
  const key = parseVaultKey(ROOT);
  const blob = encryptJson([{ id: "a", entries: [["[EMAIL_1]", "x@example.com"]], counters: [] }], key);
  assert.equal(blob.subarray(0, 4).toString(), "NMV2");
  assert.equal(blob[4], 2);
  assert.equal(blob[5], 1);
  assert.deepEqual(blob.subarray(8, 16), vaultKeyId(key));
  assert.deepEqual(decryptJson(blob, key), [{ id: "a", entries: [["[EMAIL_1]", "x@example.com"]], counters: [] }]);
  // Per-file salt: two snapshots of the same data differ everywhere after the key id.
  assert.notDeepEqual(encryptJson([1], key).subarray(16, 48), encryptJson([1], key).subarray(16, 48));
  // Every header byte is authenticated (magic excluded: changing it is a format error).
  for (const at of [4, 5, 9, 20, 48, 60, blob.length - 1, blob.length - 16]) {
    const bad = Buffer.from(blob);
    bad[at] ^= 0x01;
    assert.throws(() => decryptJson(bad, key), undefined, `byte ${at}`);
  }
  // Truncated tag / blob.
  for (const cut of [1, 4, 15, 16, blob.length - 10]) assert.throws(() => decryptJson(blob.subarray(0, blob.length - cut), key));
  assert.throws(() => decryptJson(Buffer.from("NMV2"), key));
  // Different root key: key-id mismatch, before any decryption.
  assert.throws(() => decryptJson(blob, parseVaultKey("f0e1d2c3b4a5968778695a4b3c2d1e0f0123456789abcdeffedcba9876543210")), /different key/);
});

test("M3: weak or malformed root keys are refused; legacy v1 snapshots need an explicit opt-in", () => {
  assert.throws(() => parseVaultKey("00".repeat(32)), /too weak/);
  assert.throws(() => parseVaultKey("ab".repeat(32)), /too weak/);
  assert.throws(() => parseVaultKey("A".repeat(43) + "="), /too weak/);
  assert.throws(() => parseVaultKey("not*base64!!"), /64 hex characters/);
  assert.throws(() => parseVaultKey(Buffer.alloc(32, 1).toString("base64").replace("=", "")), /64 hex/);
  const legacy = Buffer.from("MFV1" + "x".repeat(40));
  assert.throws(() => decryptJson(legacy, parseVaultKey(ROOT)), /Legacy v1/);
  assert.throws(() => decryptJson(legacy, parseVaultKey(ROOT), { allowLegacy: true }), /failed authentication/);
});

test("L2: VaultStore.save writes atomically with 0600 permissions", () => {
  const dir = tmp();
  const path = join(dir, "vault.bin");
  const store = new VaultStore();
  store.getOrCreate("c").tokenFor("PHONE", "212-555-0198");
  const key = parseVaultKey(ROOT);
  store.save(path, key);
  store.save(path, key);
  const loaded = new VaultStore();
  assert.equal(loaded.load(path, key), 1);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(dir), ["vault.bin"], "no temp files left behind");
});

test("zero-PII structured audit: HMAC hashes, counts, types, offsets; ML-DSA + Ed25519 seal detects any edit", { skip }, async () => {
  const dir = tmp();
  const path = join(dir, "audit.jsonl");
  const key = generateSigningKeyPair();
  const log = new RedactionAuditLog(path, { signingKey: key });
  const scrubber = new Scrubber({ onEvent: log.write });
  const out = scrubber.scrubText(INPUT);
  await log.close(scrubber.stats.summary());
  const text = readFileSync(path, "utf8");
  for (const raw of RAW) {
    assert.ok(!out.includes(raw));
    assert.ok(!text.includes(raw), `audit leaks ${raw}`);
  }
  const lines = text.trim().split("\n").map((l) => JSON.parse(l));
  const events = lines.filter((l) => l.type);
  assert.ok(events.length >= 5);
  for (const e of events) {
    assert.deepEqual(Object.keys(e).sort().filter((k) => !["source", "path", "line"].includes(k)), ["action", "hash", "length", "offset", "placeholder", "rule", "type"]);
    assert.match(e.hash, /^[0-9a-f]{32}$/);
  }
  const pub = importSigningPublicKey((await import("../src/pqc.ts")).exportSigningPublicKey(key.publicKey));
  assert.deepEqual(verifyRedactionAuditLog(text, pub), { ok: true, lines: lines.length - 1, keyId: key.keyId });
  const ls = text.split("\n");
  const modified = text.replace(/"length":\d+/, '"length":999');
  const deleted = [...ls.slice(0, 1), ...ls.slice(2)].join("\n");
  const reordered = [ls[1], ls[0], ...ls.slice(2)].join("\n");
  const inserted = [ls[0], ls[0], ...ls.slice(1)].join("\n");
  const unsealed = ls.slice(0, -2).join("\n") + "\n";
  for (const [name, bad] of Object.entries({ modified, deleted, reordered, inserted, unsealed })) {
    assert.equal(verifyRedactionAuditLog(bad, key.publicKey).ok, false, name);
  }
  assert.equal(verifyRedactionAuditLog(text, generateSigningKeyPair().publicKey).ok, false, "untrusted key");
});

test("HTTP: /v1/redact receipt + sealTo, /v1/receipts/key, /v1/receipts/verify, /v1/pqc", { skip }, async () => {
  const signingKey = generateSigningKeyPair();
  const server = await startServer({ port: 0, signingKey });
  try {
    const post = (path: string, body: unknown) => fetch(`${server.url}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const pqc = (await (await fetch(`${server.url}/v1/pqc`)).json()) as Record<string, unknown>;
    assert.equal(pqc.mlKem768, true);
    assert.equal(pqc.signatures, "ML-DSA-65+Ed25519");
    const keyInfo = (await (await fetch(`${server.url}/v1/receipts/key`)).json()) as { keyId: string; publicKey: string };
    assert.equal(keyInfo.keyId, signingKey.keyId);
    const sealPair = generateHybridKeyPair("ml-kem-768");
    const res = await post("/v1/redact", { text: INPUT, receipt: true, sealTo: exportHybridPublicKey(sealPair.publicKey) });
    assert.equal(res.status, 200);
    const body = (await res.json()) as { text: string; receipt: never; sealedVault: string };
    for (const raw of RAW) assert.ok(!JSON.stringify(body.receipt).includes(raw) && !body.sealedVault.includes(raw) && !body.text.includes(raw));
    assert.deepEqual(verifyReceipt(body.receipt, importSigningPublicKey(keyInfo.publicKey), body.text), { ok: true, keyId: signingKey.keyId });
    assert.equal(Vault.openSealed(body.sealedVault, sealPair.privateKey).restore(body.text), INPUT);
    const ok = (await (await post("/v1/receipts/verify", { receipt: body.receipt, output: body.text })).json()) as { ok: boolean };
    assert.equal(ok.ok, true);
    const tampered = (await (await post("/v1/receipts/verify", { receipt: body.receipt, output: body.text + "x" })).json()) as { ok: boolean; reason: string };
    assert.deepEqual(tampered, { ok: false, reason: "output_mismatch" });
    const badKey = await post("/v1/redact", { text: "x", sealTo: "nmpk1.AAAA" });
    assert.equal(badKey.status, 400);
    assert.equal(((await badKey.json()) as { error: { type: string } }).error.type, "nullmeridian_pii_invalid_key");
    const audit = (await (await fetch(`${server.url}/v1/audit`)).json()) as { entries: Array<Record<string, unknown>> };
    const withReceipt = audit.entries.find((e) => e.receipt);
    assert.ok(withReceipt && !JSON.stringify(audit).includes("laura"));
  } finally {
    await server.close();
  }
});

test("legacy x-marsfirst-vault header and MARSFIRST_PII_VAULT_KEY env still work after the rename", async () => {
  const { vaultKeyFromEnv } = await import("../src/vault.ts");
  assert.equal(vaultKeyFromEnv({ MARSFIRST_PII_VAULT_KEY: "a" }), "a");
  assert.equal(vaultKeyFromEnv({ NULLMERIDIAN_PII_VAULT_KEY: "b", MARSFIRST_PII_VAULT_KEY: "a" }), "b");
  const { LEGACY_VAULT_HEADER, VAULT_HEADER } = await import("../src/proxy.ts");
  assert.equal(VAULT_HEADER, "x-nullmeridian-vault");
  assert.equal(LEGACY_VAULT_HEADER, "x-marsfirst-vault");
});
