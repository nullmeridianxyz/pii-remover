import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, verify as nodeVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  b64u,
  canonicalJson,
  exportHybridPrivateKey,
  exportHybridPublicKey,
  exportSigningPrivateKey,
  exportSigningPublicKey,
  fromB64u,
  generateHybridKeyPair,
  generateSigningKeyPair,
  hybridCombine,
  importHybridPrivateKey,
  importHybridPublicKey,
  importSigningPrivateKey,
  importSigningPublicKey,
  openHybrid,
  openJson,
  parseEnvelope,
  pqcSupport,
  PqcIntegrityError,
  sealHybrid,
  sealJson,
  serializeEnvelope,
  signDetached,
  signObject,
  verifyDetached,
  verifyObject,
  type SealedEnvelope,
} from "../src/pqc.ts";

// Tharsis crypto review (2026-12-03) negative-test matrix (REVIEW.md A.5), plus FIPS 203/204 ACVP KATs,
// RFC 8785 vectors and an independent combiner KAT.

const support = pqcSupport();
const skip = !(support.mlKem768 && support.mlKem1024 && support.mlDsa65 && support.mlDsaContext && support.ed25519) && "runtime lacks ML-KEM / ML-DSA (needs Node >= 24.7, OpenSSL >= 3.5)";
const A = "nullmeridian.test.purpose-a";
const B = "nullmeridian.test.purpose-b";

const flip = (s: string, at = 0): string => {
  const b = fromB64u(s);
  b[Math.min(at, b.length - 1)] ^= 0x01;
  return b64u(b);
};

test("runtime exposes FIPS 203 / FIPS 204 natively (no third-party crypto)", { skip }, () => {
  assert.equal(support.mlKem768, true);
  assert.equal(support.mlKem1024, true);
  assert.equal(support.mlDsa65, true);
  assert.equal(support.mlDsaContext, true, "FIPS 204 context strings must be honored");
  assert.match(support.openssl, /^3\.(?:[5-9]|\d{2})/);
});

for (const alg of ["ml-kem-768", "ml-kem-1024"] as const) {
  test(`hybrid X25519 + ${alg} seal/open round-trip, export/import, serialized form`, { skip }, () => {
    const pair = generateHybridKeyPair(alg);
    const env = sealHybrid("patient MRN 00482913", pair.publicKey, "ctx-1");
    assert.equal(openHybrid(env, pair.privateKey, "ctx-1").toString(), "patient MRN 00482913");
    assert.equal(fromB64u(env.kct).length, alg === "ml-kem-768" ? 1088 : 1568);
    assert.equal(fromB64u(env.iv).length, 12);
    assert.equal(fromB64u(env.tag).length, 16);
    assert.ok(!env.ct.includes("MRN") && !JSON.stringify(env).includes("00482913"));
    const pub = importHybridPublicKey(exportHybridPublicKey(pair.publicKey));
    const priv = importHybridPrivateKey(exportHybridPrivateKey(pair.privateKey));
    assert.equal(pub.kid, pair.publicKey.kid);
    const env2 = parseEnvelope(serializeEnvelope(sealJson({ a: [1, 2] }, pub)));
    assert.deepEqual(openJson(env2, priv), { a: [1, 2] });
    // Fresh ephemeral key, encapsulation and IV per message.
    const again = sealHybrid("patient MRN 00482913", pair.publicKey, "ctx-1");
    assert.notEqual(again.epk, env.epk);
    assert.notEqual(again.kct, env.kct);
    assert.notEqual(again.iv, env.iv);
  });

  test(`${alg}: a flipped bit in every envelope field and in the caller AAD is rejected`, { skip }, () => {
    const pair = generateHybridKeyPair(alg);
    const env = sealHybrid("secret", pair.publicKey, "aad");
    for (const field of ["kct", "epk", "iv", "tag", "ct"] as const) {
      for (const at of [0, 7, 40]) {
        const bad = { ...env, [field]: flip(env[field], at) };
        assert.throws(() => openHybrid(bad, pair.privateKey, "aad"), PqcIntegrityError, `${field}@${at}`);
      }
    }
    for (const field of ["suite", "kem", "kid"] as const) {
      const bad = { ...env, [field]: env[field] + "x" } as SealedEnvelope;
      assert.throws(() => openHybrid(bad, pair.privateKey, "aad"), PqcIntegrityError, field);
    }
    assert.throws(() => openHybrid({ ...env, v: 2 } as unknown as SealedEnvelope, pair.privateKey, "aad"), PqcIntegrityError);
    assert.throws(() => openHybrid(env, pair.privateKey, "aae"), PqcIntegrityError, "caller AAD");
    assert.throws(() => openHybrid(env, pair.privateKey, ""), PqcIntegrityError, "missing AAD");
    assert.throws(() => openHybrid(env, generateHybridKeyPair(alg).privateKey, "aad"), PqcIntegrityError, "wrong key");
  });
}

test("wrong kid, suite or KEM parameter set is rejected", { skip }, () => {
  const p768 = generateHybridKeyPair("ml-kem-768");
  const p1024 = generateHybridKeyPair("ml-kem-1024");
  const env = sealHybrid("x", p768.publicKey);
  assert.throws(() => openHybrid(env, p1024.privateKey), /suite does not match/);
  assert.throws(() => openHybrid({ ...env, kem: "ml-kem-1024" }, p768.privateKey), PqcIntegrityError);
  assert.throws(() => openHybrid({ ...env, kid: p1024.publicKey.kid }, p768.privateKey), PqcIntegrityError);
  assert.throws(() => openHybrid({ ...env, suite: "X25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM" }, p768.privateKey), PqcIntegrityError);
});

test("GCM tag of 12/15 bytes and IV of 0/16 bytes are rejected", { skip }, () => {
  const pair = generateHybridKeyPair();
  const env = sealHybrid("x", pair.publicKey);
  const tag = fromB64u(env.tag);
  const iv = fromB64u(env.iv);
  for (const n of [12, 15]) assert.throws(() => openHybrid({ ...env, tag: b64u(tag.subarray(0, n)) }, pair.privateKey), PqcIntegrityError, `tag ${n}`);
  assert.throws(() => openHybrid({ ...env, tag: b64u(Buffer.concat([tag, Buffer.alloc(1)])) }, pair.privateKey), PqcIntegrityError, "tag 17");
  assert.throws(() => openHybrid({ ...env, iv: "" }, pair.privateKey), PqcIntegrityError, "iv 0");
  assert.throws(() => openHybrid({ ...env, iv: b64u(Buffer.concat([iv, Buffer.alloc(4)])) }, pair.privateKey), PqcIntegrityError, "iv 16");
  assert.throws(() => openHybrid({ ...env, kct: b64u(fromB64u(env.kct).subarray(0, 1000)) }, pair.privateKey), PqcIntegrityError, "short kct");
});

test("zero / low-order X25519 ephemeral key is rejected", { skip }, () => {
  const pair = generateHybridKeyPair();
  const env = sealHybrid("x", pair.publicKey);
  const prefix = fromB64u(env.epk).subarray(0, 12); // SPKI header for X25519
  const lowOrder = [
    Buffer.alloc(32), // u = 0
    Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]), // u = 1
    Buffer.from("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", "hex"), // order 8
  ];
  for (const u of lowOrder) {
    assert.throws(() => openHybrid({ ...env, epk: b64u(Buffer.concat([prefix, u])) }, pair.privateKey), PqcIntegrityError);
  }
  // Sealing to a low-order recipient key must also fail (all-zero shared secret).
  const lowPub = createPublicKey({ key: Buffer.concat([prefix, Buffer.alloc(32)]), format: "der", type: "spki" });
  assert.throws(() => sealHybrid("x", { ...pair.publicKey, x25519: lowPub }));
  assert.throws(() => hybridCombine("ml-kem-768", Buffer.alloc(32, 1), Buffer.alloc(32), Buffer.alloc(1088), Buffer.alloc(44), Buffer.alloc(1206), Buffer.alloc(44)), /all-zero/);
});

test("ML-KEM encapsulation key with a coefficient >= q = 3329 is rejected (FIPS 203 section 7.2)", { skip }, () => {
  const pair = generateHybridKeyPair("ml-kem-768");
  const text = exportHybridPublicKey(pair.publicKey);
  const parsed = JSON.parse(fromB64u(text.slice(6)).toString());
  const der = fromB64u(parsed.kem);
  const rawStart = der.length - 1184;
  der[rawStart] = 0xff;
  der[rawStart + 1] = 0xff; // first 12-bit coefficient = 0xFFF = 4095 >= 3329
  parsed.kem = b64u(der);
  assert.throws(() => importHybridPublicKey("nmpk1." + b64u(Buffer.from(JSON.stringify(parsed)))), PqcIntegrityError);
  // Wrong-length key material is rejected too.
  parsed.kem = b64u(der.subarray(0, der.length - 1));
  assert.throws(() => importHybridPublicKey("nmpk1." + b64u(Buffer.from(JSON.stringify(parsed)))), PqcIntegrityError);
});

test("key / envelope parsers reject oversized and malformed input", { skip }, () => {
  assert.throws(() => importHybridPublicKey("nmpk1." + "A".repeat(20_000)), /exceeds/);
  assert.throws(() => importSigningPublicKey("nmvk2." + "A".repeat(20_000)), /exceeds/);
  assert.throws(() => parseEnvelope("nmpq1.!!!"), PqcIntegrityError);
  assert.throws(() => parseEnvelope("nmpq1." + b64u(Buffer.from(JSON.stringify({ v: 1, suite: 1 })))), /must be a string/);
  assert.throws(() => importHybridPublicKey("garbage"), PqcIntegrityError);
});

test("combiner known-answer test (independent Python HKDF implementation)", () => {
  const seq = (n: number, from = 0) => Buffer.from(Array.from({ length: n }, (_, i) => (i + from) & 0xff));
  const key = hybridCombine("ml-kem-768", seq(32), seq(32, 32), Buffer.alloc(1088, 0xa5), Buffer.alloc(44, 0x11), Buffer.alloc(1206, 0x22), Buffer.alloc(44, 0x33));
  assert.equal(key.toString("hex"), "c4688c2251173b168c806284d087dd5701d6fc4cc82b0fa7e9a0d21c51b1a22b");
});

// ---------------------------------------------------------------- signatures

test("hybrid ML-DSA-65 + Ed25519: sign/verify, export/import, purpose binding", { skip }, () => {
  const key = generateSigningKeyPair();
  const signed = signObject({ policyId: "p1", rules: [1, 2] }, key, A);
  assert.equal(fromB64u(signed.signature.sigs["ml-dsa-65"]).length, 3309);
  assert.equal(fromB64u(signed.signature.sigs.ed25519).length, 64);
  assert.deepEqual(verifyObject(signed, key.publicKey, A), { ok: true, keyId: key.keyId });
  const pub = importSigningPublicKey(exportSigningPublicKey(key.publicKey));
  assert.equal(verifyObject(signed, pub, A).ok, true);
  const priv = importSigningPrivateKey(exportSigningPrivateKey(key));
  assert.equal(verifyObject(signObject({ x: 1 }, priv, A), key.publicKey, A).ok, true);
  // H1: a signature for purpose A never verifies under purpose B, even with the purpose field rewritten.
  assert.deepEqual(verifyObject(signed, key.publicKey, B), { ok: false, reason: "wrong_purpose" });
  assert.deepEqual(verifyObject({ ...signed, signature: { ...signed.signature, purpose: B } }, key.publicKey, B), { ok: false, reason: "bad_signature" });
});

test("tampered payload, swapped keyId, untrusted key are rejected", { skip }, () => {
  const k1 = generateSigningKeyPair();
  const k2 = generateSigningKeyPair();
  const signed = signObject({ a: 1 }, k1, A);
  assert.equal(verifyObject({ ...signed, payload: { a: 2 } }, k1.publicKey, A).ok, false);
  assert.deepEqual(verifyObject(signed, k2.publicKey, A), { ok: false, reason: "untrusted_key" });
  // keyId swapped to another trusted key: the signed bytes include the signer's key id, so it fails.
  const swapped = { ...signed, signature: { ...signed.signature, keyId: k2.keyId } };
  assert.equal(verifyObject(swapped, [k1.publicKey, k2.publicKey], A).ok, false);
  // A trusted entry whose keyId field lies about its key material is not trusted.
  assert.equal(verifyObject(signed, { ...k2.publicKey, keyId: k1.keyId }, A).ok, false);
});

test("M4: missing or substituted Ed25519 / ML-DSA component is rejected (no single-algorithm downgrade)", { skip }, () => {
  const key = generateSigningKeyPair();
  const s1 = signDetached("message one", key, A);
  const s2 = signDetached("message two", key, A);
  const { ed25519: _e, ...noEd } = s1.sigs;
  const { "ml-dsa-65": _d, ...noDsa } = s1.sigs;
  assert.equal(verifyDetached("message one", { ...s1, sigs: noEd as never }, key.publicKey, A).reason, "missing_component");
  assert.equal(verifyDetached("message one", { ...s1, sigs: noDsa as never }, key.publicKey, A).reason, "missing_component");
  assert.equal(verifyDetached("message one", { ...s1, sigs: { ...s1.sigs, ed25519: s2.sigs.ed25519 } }, key.publicKey, A).ok, false, "valid ML-DSA + wrong Ed25519");
  assert.equal(verifyDetached("message one", { ...s1, sigs: { ...s1.sigs, "ml-dsa-65": s2.sigs["ml-dsa-65"] } }, key.publicKey, A).ok, false, "wrong ML-DSA + valid Ed25519");
  assert.equal(verifyDetached("message one", { ...s1, suite: "ML-DSA-65" as never }, key.publicKey, A).ok, false, "suite downgrade");
  assert.equal(verifyDetached("message one", s1, key.publicKey, A).ok, true);
});

test("signatures are over the domain-separated input, not the raw payload", { skip }, () => {
  const key = generateSigningKeyPair();
  const s = signDetached('{"a":1}', key, A);
  // The raw payload alone does not verify with either component (label, suite, purpose, keyId are bound).
  assert.equal(nodeVerify(null, Buffer.from('{"a":1}'), key.publicKey.ed25519, fromB64u(s.sigs.ed25519)), false);
  assert.equal(nodeVerify(null, Buffer.from('{"a":1}'), key.publicKey.mldsa, fromB64u(s.sigs["ml-dsa-65"])), false);
});

test("small-order Ed25519 public keys are rejected", { skip }, () => {
  const key = generateSigningKeyPair();
  const text = exportSigningPublicKey(key.publicKey);
  const parsed = JSON.parse(fromB64u(text.slice(6)).toString());
  const der = fromB64u(parsed.ed25519);
  const identity = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]);
  parsed.ed25519 = b64u(Buffer.concat([der.subarray(0, 12), identity]));
  assert.throws(() => importSigningPublicKey("nmvk2." + b64u(Buffer.from(JSON.stringify(parsed)))), PqcIntegrityError);
  delete parsed.ed25519;
  assert.throws(() => importSigningPublicKey("nmvk2." + b64u(Buffer.from(JSON.stringify(parsed)))), /needs both/);
});

// ---------------------------------------------------------------- canonical JSON (M5)

test("M5: canonicalJson rejects non-JSON types and forbidden keys instead of dropping them", () => {
  const bad: unknown[] = [
    JSON.parse('{"a":1,"__proto__":{"admin":true}}'),
    { constructor: 1 },
    { prototype: 1 },
    { d: new Date(0) },
    { m: new Map() },
    { s: new Set() },
    { u: new Uint8Array([1, 2]) },
    { b: Buffer.from("x") },
    { r: /x/ },
    { n: Number.NaN },
    { i: Infinity },
    { big: 2 ** 60 },
    { f: () => 1 },
    { sym: Symbol("x") },
    [1, undefined],
    // eslint-disable-next-line no-sparse-arrays
    [1, , 3],
    10n,
  ];
  for (const v of bad) assert.throws(() => canonicalJson(v), /canonicalJson/, String(typeof v));
  const cyc: Record<string, unknown> = {};
  cyc.self = cyc;
  assert.throws(() => canonicalJson(cyc), /cycle/);
  assert.equal(canonicalJson(Object.assign(Object.create(null), { b: 1, a: 2 })), '{"a":2,"b":1}');
  assert.equal(canonicalJson({ a: undefined, b: null }), '{"b":null}');
});

test("RFC 8785 vectors: member ordering by UTF-16 code units and ECMAScript number serialization", () => {
  // RFC 8785 section 3.2.3 sorting example.
  const sorted = canonicalJson({ "\u20ac": "Euro Sign", "\r": "Carriage Return", "\ufb33": "Hebrew Letter Dalet With Dagesh", "1": "One", "\ud83d\ude00": "Emoji: Grinning Face", "\u0080": "Control", "\u00f6": "Latin Small Letter O With Diaeresis" });
  assert.equal(
    sorted,
    '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign","\ud83d\ude00":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}',
  );
  // RFC 8785 Appendix B number serialization samples (finite, non-integer or safe-integer values).
  const numbers: Array<[number, string]> = [
    [0, "0"],
    [-0, "0"],
    [5e-324, "5e-324"],
    [1.7976931348623157e308, "1.7976931348623157e+308"],
    [9007199254740991, "9007199254740991"],
    [-9007199254740991, "-9007199254740991"],
    [1e21, "1e+21"],
    [1e20 + 0.5, "100000000000000000000"],
    [0.000001, "0.000001"],
    [1e-7, "1e-7"],
    [333333333.3333333, "333333333.3333333"],
    [4.35, "4.35"],
    [0.1 + 0.2, "0.30000000000000004"],
  ];
  for (const [n, s] of numbers) {
    if (Number.isInteger(n) && !Number.isSafeInteger(n)) continue;
    assert.equal(canonicalJson(n), s, String(n));
  }
  // RFC 8785 section 3.2.2.2 string escaping example.
  assert.equal(canonicalJson("\u20ac$\u000f\nA'B\"\\\\\"/"), '"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"');
  assert.equal(canonicalJson({ b: [true, false, null], a: { d: 1, c: "x" } }), '{"a":{"c":"x","d":1},"b":[true,false,null]}');
});

// ---------------------------------------------------------------- NIST ACVP known-answer tests

const KAT = JSON.parse(readFileSync(new URL("./fixtures/acvp-fips203-204.json", import.meta.url), "utf8")) as {
  mlKemKeyGen: Array<{ parameterSet: string; tcId: number; d: string; z: string; ekSha256: string }>;
  mlDsaKeyGen: Array<{ tcId: number; seed: string; pkSha256: string }>;
  mlDsaSigVer: Array<{ tcId: number; testPassed: boolean; pk: string; message: string; context: string; signature: string }>;
};

test("FIPS 203 ACVP ML-KEM-768/1024 keyGen KATs (seed d||z -> ek)", { skip }, () => {
  assert.ok(KAT.mlKemKeyGen.length >= 10);
  for (const t of KAT.mlKemKeyGen) {
    const dk = createPrivateKey({ key: Buffer.from(t.d + t.z, "hex"), format: "raw-seed", asymmetricKeyType: t.parameterSet.toLowerCase() } as never);
    const ek = createPublicKey(dk).export({ format: "raw-public" } as never) as Buffer;
    assert.equal(createHash("sha256").update(ek).digest("hex"), t.ekSha256, `${t.parameterSet} tc ${t.tcId}`);
  }
});

test("FIPS 204 ACVP ML-DSA-65 keyGen KATs (seed -> pk)", { skip }, () => {
  for (const t of KAT.mlDsaKeyGen) {
    const sk = createPrivateKey({ key: Buffer.from(t.seed, "hex"), format: "raw-seed", asymmetricKeyType: "ml-dsa-65" } as never);
    const pk = createPublicKey(sk).export({ format: "raw-public" } as never) as Buffer;
    assert.equal(createHash("sha256").update(pk).digest("hex"), t.pkSha256, `tc ${t.tcId}`);
  }
});

test("FIPS 204 ACVP ML-DSA-65 sigVer KATs (external / pure, with context; valid and invalid)", { skip }, () => {
  let passed = 0;
  let failed = 0;
  for (const t of KAT.mlDsaSigVer) {
    let ok: boolean;
    try {
      const pk = createPublicKey({ key: Buffer.from(t.pk, "hex"), format: "raw-public", asymmetricKeyType: "ml-dsa-65" } as never);
      ok = nodeVerify(null, Buffer.from(t.message, "hex"), { key: pk, context: Buffer.from(t.context, "hex") } as never, Buffer.from(t.signature, "hex"));
    } catch {
      ok = false;
    }
    assert.equal(ok, t.testPassed, `tc ${t.tcId}`);
    if (t.testPassed) passed += 1;
    else failed += 1;
  }
  assert.ok(passed > 0 && failed > 0, "fixture holds both valid and invalid signatures");
});
