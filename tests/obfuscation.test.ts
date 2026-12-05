import assert from "node:assert/strict";
import { test } from "node:test";
import { fake } from "../benchmark/fake.ts";
import { PiiRemover } from "../src/remover.ts";
import { Scrubber } from "../src/scrub.ts";

const remover = new PiiRemover();
const r = (text: string) => remover.redact(text, { throwOnBlock: false });
const b64 = (s: string) => Buffer.from(s).toString("base64");
const hex = (s: string) => Buffer.from(s).toString("hex");

test("URL-encoded email, SSN and card are redacted in place", () => {
  assert.equal(r("mail jane%2Edoe%40example%2Ecom please").text, "mail [EMAIL_1] please");
  assert.equal(r("q=123%2D45%2D6789&x=1").text, "q=[SSN_1]&x=1");
  assert.equal(r("pan=4111%201111%201111%201111").text, "pan=[CREDIT_CARD_1]");
  assert.equal(r("https://api.example.com/v1/users?email=jane.doe%40example.com&page=2").text, "https://api.example.com/v1/users?email=[EMAIL_1]&page=2");
});

test("base64 and base64url payloads holding PII or secrets are redacted whole", () => {
  assert.equal(r(`blob ${b64("contact jane.doe@example.com now")} end`).text, "blob [EMAIL_1] end");
  assert.equal(r(`k=${Buffer.from(`token ${fake.github(4)}`).toString("base64url")}`).text, "k=[API_KEY]");
  assert.equal(r(`x ${b64("ssn 123-45-6789")}`).text, "x [SSN_1]");
  const nested = b64("v=jane%40example.com");
  assert.equal(r(`nested ${nested}`).text, "nested [EMAIL_1]", "base64 of URL-encoded text (depth 2)");
  assert.ok(r(`k ${b64(fake.pem(5))}`).blocked.includes("PRIVATE_KEY"), "base64-wrapped PEM key still blocks");
});

test("hex-encoded payloads are decoded and redacted", () => {
  assert.equal(r(`hex: ${hex("ssn 123-45-6789")}`).text, "hex: [SSN_1]");
  assert.equal(r(`0x${hex("mail a.b@example.com")}`).text, "[EMAIL_1]");
});

test("zero-width, bidi, tag and soft-hyphen characters cannot split a value", () => {
  assert.equal(r("zw: jane\u200B.doe@exa\u200Dmple.com").text, "zw: [EMAIL_1]");
  assert.equal(r("ssn 123\u2060-45\uFEFF-6789").text, "ssn [SSN_1]");
  assert.equal(r("card 4111\u00AD1111\u200C1111\u200E1111").text, "card [CREDIT_CARD_1]");
  assert.equal(r(`key ${fake.openai(6).slice(0, 20)}\u200B${fake.openai(6).slice(20)}`).text, "key [API_KEY]");
});

test("full-width digits/letters and NFKC compatibility forms are folded", () => {
  const fw = (s: string) => s.replace(/[!-~]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 0xfee0));
  assert.equal(r(`card ${fw("4111 1111 1111 1111")}`).text, "card [CREDIT_CARD_1]");
  assert.equal(r(`mail ${fw("jane.doe@example.com")}`).text, "mail [EMAIL_1]");
  assert.equal(r("ssn \u{1D7CF}\u{1D7D0}\u{1D7D1}-45-6789").text, "ssn [SSN_1]", "mathematical bold digits");
});

test("Cyrillic / Greek homoglyphs in emails and keys are folded", () => {
  assert.equal(r("homoglyph: j\u0430ne@ex\u0430mple.com").text, "homoglyph: [EMAIL_1]");
  assert.equal(r("token gh\u0440_" + fake.github(7).slice(4)).text, "token [API_KEY]");
});

test("no false positives from ordinary encoded-looking text", () => {
  for (const text of [
    "hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "path /v1/chat/completions and nullmeridian_pii_invalid_body",
    "Привет, как дела? Всё хорошо.",
    "100% done, 50%off is not an escape",
    `image ${Buffer.from(Array.from({ length: 48 }, (_, i) => (i * 37) & 0xff)).toString("base64")}`,
  ]) {
    assert.equal(r(text).entities.length, 0, text);
  }
});

test("deobfuscate can be switched off; streaming scrubber also catches obfuscated values", () => {
  const off = new PiiRemover({ deobfuscate: false });
  assert.equal(off.redact("mail jane%2Edoe%40example%2Ecom").text, "mail jane%2Edoe%40example%2Ecom");
  const scrubber = new Scrubber();
  assert.match(scrubber.scrubText("hi jane\u200B.doe@example.com bye"), /\[EMAIL_\d+\]/);
});
