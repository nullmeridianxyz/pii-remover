import assert from "node:assert/strict";
import { Readable, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { test } from "node:test";
import { devCorpus } from "../benchmark/corpus.ts";
import { fake, fakeChars, rng } from "../benchmark/fake.ts";
import { parseMarkup } from "../benchmark/markup.ts";
import { createScrubStream, scrubIterable } from "../src/filter-stream.ts";
import { Hasher, Scrubber, type RedactionEvent } from "../src/scrub.ts";

const SAMPLE =
  "Ticket from Laura Bennett (laura.bennett@example.com, (206) 555-0142). Card 4111 1111 1111 1111, " +
  "IBAN GB82 WEST 1234 5698 7654 32, host 10.20.30.40. Café ünïcödé 😀 ok.";

async function collect(chunks: Array<string | Uint8Array>, options: Parameters<typeof scrubIterable>[1] = {}): Promise<string> {
  let out = "";
  for await (const t of scrubIterable(chunks, options)) out += t;
  return out;
}

test("stream: a value split at every possible chunk boundary is still caught", async () => {
  const hasher = new Hasher("test-key");
  const whole = new Scrubber({ hasher }).scrubText(SAMPLE);
  assert.match(whole, /\[PERSON_1\].*\[EMAIL_1\].*\[PHONE_1\].*\[CREDIT_CARD_1\].*\[IBAN_1\].*\[IP_ADDRESS_1\]/);
  for (let cut = 1; cut < SAMPLE.length; cut += 1) {
    const out = await collect([SAMPLE.slice(0, cut), SAMPLE.slice(cut)], { hasher, block: 16, lookahead: 64, context: 64 });
    assert.equal(out, whole, `split at ${cut}`);
  }
});

test("stream: UTF-8 byte splits inside multi-byte characters decode cleanly", async () => {
  const hasher = new Hasher("test-key");
  const whole = new Scrubber({ hasher }).scrubText(SAMPLE);
  const bytes = Buffer.from(SAMPLE, "utf8");
  for (let cut = 1; cut < bytes.length; cut += 3) {
    const out = await collect([bytes.subarray(0, cut), bytes.subarray(cut)], { hasher, block: 24, lookahead: 64 });
    assert.equal(out, whole, `byte split at ${cut}`);
  }
});

test("stream: random chunk sizes and block sizes give the same output as scrubbing the whole text", async () => {
  const text = devCorpus(600, 11).map((l) => parseMarkup(l).text).join("\n");
  const hasher = new Hasher("k");
  const whole = new Scrubber({ hasher }).scrubText(text);
  const r = rng(5);
  for (let trial = 0; trial < 12; trial += 1) {
    const bytes = Buffer.from(text);
    const chunks: Buffer[] = [];
    for (let i = 0; i < bytes.length; ) {
      const n = 1 + Math.floor(r() * 4000);
      chunks.push(bytes.subarray(i, i + n));
      i += n;
    }
    const out = await collect(chunks, { hasher, block: 500 + Math.floor(r() * 4000), lookahead: 512 });
    assert.equal(out, whole, `trial ${trial}`);
  }
});

test("stream: a private key longer than the lookahead window is redacted to its END line (fails closed)", async () => {
  const body = Array.from({ length: 40 }, (_, i) => fakeChars(100 + i, 64, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")).join("\n");
  const key = `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----`;
  const text = `before ${key} after laura.bennett@example.com`;
  const events: RedactionEvent[] = [];
  const out = await collect(text.match(/[\s\S]{1,100}/g)!, { block: 128, lookahead: 256, onEvent: (e) => events.push(e) });
  assert.equal(out, "before [PRIVATE_KEY] after [EMAIL_1]");
  const cont = events.find((e) => e.rule === "pem-unterminated+continued");
  assert.ok(cont, "a continuation event covers the swallowed key");
  assert.equal(cont.length, Buffer.byteLength(key));
});

test("stream: a key with no END marker at all is redacted through end of input", async () => {
  const text = `x -----BEGIN PRIVATE KEY-----\n${fakeChars(7, 3000)}`;
  const out = await collect([text], { block: 256, lookahead: 256 });
  assert.equal(out, "x [PRIVATE_KEY]");
});

test("stream: a secret token longer than the lookahead is swallowed to its end", async () => {
  const token = fakeChars(3, 2000, "abcdef0123456789");
  const out = await collect([`api_key=${token} next`], { block: 64, lookahead: 64 });
  assert.equal(out, "api_key=[API_KEY] next");
});

test("stream: Transform works in a pipeline, and keeps placeholders stable across the stream", async () => {
  const lines = Array.from({ length: 2000 }, (_, i) => `row ${i}: contact laura.bennett@example.com or ${fake.github(i % 3)}\n`);
  const parts: Buffer[] = [];
  const t = createScrubStream({ block: 4096, lookahead: 512 });
  await pipeline(Readable.from(lines), t, new Writable({ write(c, _e, cb) { parts.push(c); cb(); } }));
  const out = Buffer.concat(parts).toString("utf8");
  assert.equal(out.split("\n").filter(Boolean).length, 2000);
  assert.ok(!out.includes("laura.bennett@example.com"));
  assert.ok(!out.includes("ghp_"));
  assert.equal(new Set(out.match(/\[EMAIL_\d+\]/g)).size, 1);
  assert.equal(t.scrubber.summary().byType.EMAIL, 2000);
  assert.equal(t.scrubber.summary().bytesOut, Buffer.byteLength(out));
});

test("stream: block policy can refuse the stream instead of redacting", async () => {
  await assert.rejects(collect([`k ${fake.pem(1)}`], { onBlock: "throw" }), /Blocked by NullMeridian PII policy/);
});
