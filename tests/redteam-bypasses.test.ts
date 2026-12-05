// Regression tests for the 2026-12-03 red-team bypass classes (PII-02..PII-18). Every value is synthetic:
// secrets come from benchmark/fake.ts at runtime, emails use reserved domains, SSNs are voided ranges.
import assert from "node:assert/strict";
import { test } from "node:test";
import { fake } from "../benchmark/fake.ts";
import { escapeView, peelBase64, wrappedBase64Blocks } from "../src/obfuscation.ts";
import { PiiRemover } from "../src/remover.ts";
import { Scrubber } from "../src/scrub.ts";

const remover = new PiiRemover();
const r = (text: string) => remover.redact(text, { throwOnBlock: false });
const b64 = (s: string) => Buffer.from(s).toString("base64");
const SSN = "123-45-6789";
const EMAIL = "jane.doe@example.org";

test("PII-02..06: every Default_Ignorable / Cf / variation selector / Hangul filler splits nothing", () => {
  // CGJ, ALM, LRM-class Cf, VS1, VS16, VS17 (supplement), Hangul fillers, Mongolian FVS, interlinear annotation, tag char.
  const invisibles = ["\u034F", "\u061C", "\u200E", "\uFE00", "\uFE0F", "\u{E0100}", "\u115F", "\u1160", "\u3164", "\uFFA0", "\u180B", "\uFFF9", "\u{E0041}"];
  for (const z of invisibles) {
    const tag = `U+${z.codePointAt(0)!.toString(16).toUpperCase()}`;
    assert.equal(r(`ssn 123${z}-45${z}-6789`).text, "ssn [SSN_1]", `SSN ${tag}`);
    assert.equal(r(`mail jane.doe${z}@example.org`).text, "mail [EMAIL_1]", `email ${tag}`);
    assert.equal(r(`token ${fake.github(11).slice(0, 4)}${z}${fake.github(11).slice(4)}`).text, "token [API_KEY]", `github ${tag}`);
    assert.equal(r(`key ${fake.awsAccessKey(12).slice(0, 4)}${z}${fake.awsAccessKey(12).slice(4)}`).text, "key [API_KEY]", `aws ${tag}`);
  }
  const pem = fake.pem(13).replace("PRIVATE", "PRI\u034FVATE");
  const out = r(`key:\n${pem}`);
  assert.ok(out.blocked.includes("PRIVATE_KEY"), "PEM header split by CGJ still blocks");
  assert.ok(!out.text.includes(pem.split("\n")[1]), "key material removed");
  assert.throws(() => remover.redact(pem), { name: "PiiBlockedError" }, "default policy still fails closed");
});

test("combining marks stacked on ASCII characters cannot split a value", () => {
  assert.equal(r("ssn 1\u03362\u03363-45-6789").text, "ssn [SSN_1]");
  assert.equal(r("mail jane.doe@\u0301example.org").text, "mail [EMAIL_1]");
});

test("PII-07 / PII-09: short padded and letters-only base64 payloads are decoded", () => {
  assert.equal(b64(SSN).length, 16);
  assert.equal(r(`payload: ${b64(SSN)}`).text, "payload: [SSN_1]", "15 body chars + '='");
  assert.equal(r(`payload: ${Buffer.from(SSN).toString("base64url")}`).text, "payload: [SSN_1]", "unpadded base64url, 15 chars");
  // Letters-only base64 of a 12-character synthetic address (plaintext deliberately not written in this file).
  assert.equal(r("data: YWJhYWFhQGFhLmlv").entities[0]?.type, "EMAIL");
  assert.ok(!r("data: YWJhYWFhQGFhLmlv").text.includes("YWJhYWFhQGFhLmlv"));
});

test("PII-10: MIME / PEM-style line-wrapped base64 is unfolded", () => {
  for (const width of [12, 16, 64, 76]) {
    const enc = b64(fake.github(14)).match(new RegExp(`.{1,${width}}`, "g"))!;
    if (enc.length < 2) continue;
    const out = r(`key:\n${enc.join("\n")}\nend`);
    assert.equal(out.text, "key:\n[API_KEY]\nend", `width ${width}`);
  }
  const crlf = b64(`contact ${EMAIL} please`).match(/.{1,16}/g)!.join("\r\n");
  assert.equal(r(crlf).entities[0]?.type, "EMAIL", "CRLF wrapped");
  assert.deepEqual(wrappedBase64Blocks("prose line one\nsecond line here"), [], "prose is not a block");
});

test("PII-11 / PII-12: separated hex and backslash-escaped hex are decoded", () => {
  const pairs = Buffer.from(SSN).toString("hex").match(/.{2}/g)!;
  for (const sep of [" ", ":", "-", ", "]) assert.equal(r(`hex: ${pairs.join(sep)}`).text, "hex: [SSN_1]", JSON.stringify(sep));
  assert.equal(r(`hex: ${pairs.map((p) => `0x${p}`).join(", ")}`).text, "hex: [SSN_1]", "0x list");
  const escaped = [...Buffer.from(fake.github(15))].map((b) => `\\x${b.toString(16).padStart(2, "0")}`).join("");
  assert.equal(r(`tok: ${escaped}`).text, "tok: [API_KEY]");
  const uesc = [...EMAIL].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`).join("");
  assert.equal(r(`m: ${uesc}`).text, "m: [EMAIL_1]");
  assert.equal(escapeView("caf\\u00e9")?.text, "café");
});

test("PII-13: HTML numeric and named character references are decoded", () => {
  assert.equal(r("contact: jane&#x2e;doe&#x40;example&#x2e;org").text, "contact: [EMAIL_1]");
  assert.equal(r("contact: jane&#46;doe&#64;example&#46;org").text, "contact: [EMAIL_1]");
  assert.equal(r("contact: jane&period;doe&commat;example&period;org").text, "contact: [EMAIL_1]");
  assert.equal(r("ssn 123&#45;45&#x2D;6789").text, "ssn [SSN_1]");
  assert.equal(r("contact: jane.doe&amp;#64;example.org").text, "contact: [EMAIL_1]", "double-escaped");
});

test("PII-14 / PII-15: stacked layers of one codec are peeled without spending nesting depth", () => {
  let url = EMAIL;
  for (let i = 0; i < 4; i += 1) url = encodeURIComponent(url);
  assert.equal(r(`ref: ${url}`).text, "ref: [EMAIL_1]", "4x URL-encoded");
  let blob = fake.github(16);
  for (let i = 0; i < 4; i += 1) blob = b64(blob);
  assert.equal(r(`blob: ${blob}`).text, "blob: [API_KEY]", "4x base64");
  assert.equal(peelBase64(b64(b64("hello world, plain"))).at(-1), "hello world, plain");
  assert.equal(r(`nested ${b64(encodeURIComponent(encodeURIComponent(EMAIL)))}`).text, "nested [EMAIL_1]", "b64(url(url(x)))");
});

test("PII-17: structural JSON fields are still scanned for keys, emails, SSNs and cards", () => {
  const scrubber = new Scrubber();
  const out = scrubber.scrubJson({ model: fake.github(17), id: SSN, detail: EMAIL, call_id: "4111 1111 1111 1111", content: "benign" }) as Record<string, string>;
  assert.equal(out.model, "[API_KEY]");
  assert.notEqual(out.id, SSN);
  assert.match(out.id, /SSN/);
  assert.notEqual(out.detail, EMAIL);
  assert.notEqual(out.call_id, "4111 1111 1111 1111");
  // Legitimate structural values are left exactly as they are.
  const plain = {
    model: "gpt-4o-mini-2024-07-18", id: "chatcmpl-AbC123dEf456GhI789", role: "user", type: "text",
    tool_call_id: "call_Xy12AbCdEf34GhIjKl", detail: "high", object: "chat.completion", finish_reason: "stop",
    format: "json_object", media_type: "image/png", encoding_format: "base64",
  };
  assert.deepEqual(new Scrubber().scrubJson(plain), plain);
  // Free-text guesses are still not applied to structural fields.
  assert.equal((new Scrubber().scrubJson({ model: "Claude Sonnet" }) as { model: string }).model, "Claude Sonnet");
});

test("PII-18: PiiRemover.scrubObject scrubs object keys, keeps colliding keys, and is __proto__-safe", () => {
  const out = remover.scrubObject({ [EMAIL]: "hello", [SSN]: "world", "other@example.com": "again", plain: 1 }) as Record<string, unknown>;
  const keys = Object.keys(out);
  assert.ok(!keys.some((k) => k.includes(EMAIL) || k.includes(SSN) || k.includes("other@example.com")), keys.join(","));
  assert.equal(keys.length, 4, "no entry lost to a placeholder collision");
  assert.deepEqual(Object.values(out).sort(), [1, "again", "hello", "world"].sort() as unknown[]);
  const proto = remover.scrubObject(JSON.parse('{"__proto__":{"polluted":true}}')) as Record<string, unknown>;
  assert.equal(Object.getPrototypeOf(proto), Object.prototype);
  assert.ok(Object.prototype.hasOwnProperty.call(proto, "__proto__"));
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test("no new false positives from emoji, accents, scripts, ids, hashes, escapes and hex-like text", () => {
  for (const text of [
    "I \u2764\uFE0F this! \u{1F44D}\u{1F3FD} family \u{1F468}\u200D\u{1F469}\u200D\u{1F467}",
    "Cafe\u0301 cre\u0300me bru\u0302le\u0301e, naïve résumé",
    "Hangul 한국어 텍스트, Arabic مرحبا بالعالم, Hindi नमस्ते दुनिया, Thai สวัสดีครับ",
    "internationalization documentation responsibilities SupercalifragilisticExpialidocious",
    "uuid 123e4567-e89b-12d3-a456-426614174000, mac 00:1A:2B:3C:4D:5E",
    "colors #ff00aa &amp; &lt;b&gt; &nbsp; &copy; caf\\u00e9 printf(\"\\x1b[31mred\\x1b[0m\\n\")",
    "hex dump 48 65 6c 6c 6f 20 57 6f 72 6c 64, sha 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "VGhpcyBpcyBhIHRlc3Q= dGVzdA== words\nwordswor\nabcdefgh\nijklmnop\nqrst",
  ]) {
    assert.deepEqual(r(text).entities, [], text);
  }
});

test("decoders stay linear on adversarial input (no quadratic rescans)", () => {
  const n = 100_000;
  for (const text of ["a".repeat(n), "a".repeat(n) + "===", "41 ".repeat(n / 3), "\\x41".repeat(n / 4), "&#x41;".repeat(n / 6), "QUJDREVGR0hJSktM\n".repeat(n / 17), "a\u0301".repeat(n / 2)]) {
    const t = performance.now();
    r(text);
    assert.ok(performance.now() - t < 2000, `took ${(performance.now() - t).toFixed(0)} ms on ${JSON.stringify(text.slice(0, 12))}`);
  }
});
