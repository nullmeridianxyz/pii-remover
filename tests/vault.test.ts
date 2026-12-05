import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { randomBytes } from "node:crypto";
import { parseVaultKey, Vault, VaultStore } from "../src/vault.ts";

test("encrypted snapshot round-trips and holds no plaintext", () => {
  const dir = mkdtempSync(join(tmpdir(), "mf-pii-"));
  const path = join(dir, "snap.vault");
  const key = randomBytes(32);
  const store = new VaultStore();
  const v = store.getOrCreate("conv-1");
  const token = v.tokenFor("EMAIL", "secret.person@example.com");
  store.save(path, key);
  assert.ok(!readFileSync(path).toString("latin1").includes("secret.person"));
  const loaded = new VaultStore();
  assert.equal(loaded.load(path, key), 1);
  assert.equal(loaded.get("conv-1")!.restore(`hi ${token}`), "hi secret.person@example.com");
  assert.equal(loaded.get("conv-1")!.tokenFor("EMAIL", "SECRET.person@example.com"), token, "normalization survives reload");
  assert.throws(() => new VaultStore().load(path, randomBytes(32)), "wrong key must fail");
});

test("vault key parsing refuses missing or short keys", () => {
  assert.throws(() => parseVaultKey(undefined));
  assert.throws(() => parseVaultKey("abcd"));
  assert.throws(() => parseVaultKey("00".repeat(32)), /too weak/);
  assert.equal(parseVaultKey("0123456789abcdeffedcba98765432100f1e2d3c4b5a69788796a5b4c3d2e1f0").length, 32);
});

test("idle vaults expire; oldest is evicted at capacity", () => {
  const store = new VaultStore({ ttlMs: 1000, maxVaults: 2 });
  const a = store.getOrCreate("a");
  a.lastUsed = Date.now() - 5000;
  store.sweep();
  assert.equal(store.get("a"), undefined);
  store.getOrCreate("b");
  store.getOrCreate("c");
  store.getOrCreate("d");
  assert.equal(store.size, 2);
  assert.equal(store.get("b"), undefined);
});

test("restore leaves unknown and look-alike placeholders alone", () => {
  const v = new Vault();
  v.tokenFor("PERSON", "Ana");
  assert.equal(v.restore("[PERSON_1] [PERSON_2] [person_1] [FOO_1]"), "Ana [PERSON_2] [person_1] [FOO_1]");
});
