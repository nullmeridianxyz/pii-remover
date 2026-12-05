import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { fake, fakeChars, rng } from "../benchmark/fake.ts";
import { startActiveProxy } from "../src/active-proxy.ts";
import { detect } from "../src/detect.ts";
import { redactRequestBody } from "../src/openai.ts";
import { PiiRemover } from "../src/remover.ts";
import { startServer, MAX_BODY_BYTES, type RunningServer } from "../src/server.ts";
import { Vault } from "../src/vault.ts";
import { echoCompletion, fakeUpstream, type FakeUpstream } from "./helpers.ts";

const remover = new PiiRemover();
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
// Assembled at runtime so the repo-hygiene scan never sees a literal key header in source.
const BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----";
const END = "-----END " + "RSA PRIVATE KEY-----";
const keyBody = (seed: number) => `${fakeChars(seed, 64, B64)}\n${fakeChars(seed + 1, 64, B64)}`;

// --- private keys: linear time, and truncated keys fail closed ---

test("repeated PEM headers with no END marker are scanned in linear time (was ~15 s per MB)", () => {
  for (const unit of [`${BEGIN}`, `${BEGIN}\n`, "-----BEGIN ", `${BEGIN} ${BEGIN}`]) {
    const text = unit.repeat(Math.ceil(1_000_000 / unit.length));
    const started = performance.now();
    detect(text);
    remover.redact(text, { mode: "log" });
    const elapsed = performance.now() - started;
    assert.ok(elapsed < 3000, `${JSON.stringify(unit.slice(0, 20))} x ${text.length} took ${Math.round(elapsed)} ms`);
  }
});

test("a key truncated before its END marker is blocked, not forwarded", () => {
  const truncated = `Here is my key:\n${BEGIN}\n${keyBody(1)}`;
  const result = remover.redact(truncated, { throwOnBlock: false });
  assert.deepEqual(result.blocked, ["PRIVATE_KEY"]);
  assert.equal(result.text, "Here is my key:\n[PRIVATE_KEY]");
  assert.throws(() => remover.redact(truncated), /Blocked by NullMeridian PII policy/);
  // RFC 1421 style headers before the body still count as key material.
  const encrypted = `${BEGIN}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${fakeChars(5, 32, "0123456789ABCDEF")}\n\n${keyBody(2)}`;
  assert.deepEqual(remover.redact(encrypted, { throwOnBlock: false }).blocked, ["PRIVATE_KEY"]);
});

test("terminated keys are still redacted exactly to their END, and prose that merely names the header (no key body) is left alone", () => {
  const text = `before ${BEGIN}\n${keyBody(3)}\n${END} after jo.doe@example.com`;
  assert.equal(remover.redact(text, { throwOnBlock: false }).text, "before [PRIVATE_KEY] after [EMAIL_1]");
  const mention = `The header line is ${BEGIN}\nand that is all I know.`;
  assert.deepEqual(remover.redact(mention, { throwOnBlock: false }).blocked, []);
});

test("the streaming and batch scrubbers keep their own open-key handling (detect() default is unchanged)", () => {
  const open = `x ${BEGIN}\n${keyBody(4)}`;
  assert.equal(detect(open).filter((d) => d.type === "PRIVATE_KEY").length, 0);
  assert.equal(detect(open, { unterminatedKeys: true }).filter((d) => d.type === "PRIVATE_KEY").length, 1);
});

test("proxy path: a truncated key in a chat request returns 422 and never reaches upstream", async () => {
  const upstream = await fakeUpstream(({ json }) => ({ json: echoCompletion(json) }));
  const pii = await startServer({ port: 0, config: { upstream: { baseUrl: upstream.url } } });
  try {
    const res = await fetch(`${pii.url}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "m", messages: [{ role: "user", content: `debug this\n${BEGIN}\n${keyBody(6)}` }] }),
    });
    assert.equal(res.status, 422);
    assert.equal(upstream.calls.length, 0);
  } finally {
    await pii.close();
    await upstream.close();
  }
});

// --- placeholder collisions: the round trip must give back exactly what was sent ---

test("a literal [EMAIL_1] typed by the user is not turned into a real address on restore", () => {
  const vault = new Vault();
  const text = "tag is [EMAIL_1]; write to alice.smith@example.com";
  const out = remover.redact(text, { vault });
  assert.match(out.text, /^tag is \[EMAIL_1\]; write to \[EMAIL_\d+\]$/);
  assert.notEqual(out.text, "tag is [EMAIL_1]; write to [EMAIL_1]");
  assert.equal(vault.restore(out.text), text);
});

test("literal placeholders in a later message do not collide with a token issued in an earlier one", () => {
  const vault = new Vault();
  const body = {
    model: "m",
    messages: [
      { role: "user", content: "mail alice.smith@example.com" },
      { role: "assistant", content: "ok" },
      { role: "user", content: "my notes call this [EMAIL_1] and [PERSON_1]" },
    ],
  };
  const red = redactRequestBody(remover, vault, body);
  const restored = (red.body.messages as Array<{ content: string }>).map((m) => vault.restore(m.content));
  assert.deepEqual(restored, body.messages.map((m) => m.content));
});

test("a client re-sending placeholders this vault already issued still restores them (same vault, multi-turn)", () => {
  const vault = new Vault();
  const first = remover.redact("mail alice.smith@example.com", { vault });
  assert.equal(first.text, "mail [EMAIL_1]");
  const second = remover.redact("again: [EMAIL_1]", { vault });
  assert.equal(vault.restore(second.text), "again: alice.smith@example.com");
});

test("property: live redact then restore is the identity for text without private keys, including literal placeholders", () => {
  const r = rng(2026);
  const pick = <T,>(items: T[]): T => items[Math.floor(r() * items.length)]!;
  const pieces = [
    "Please contact", "Laura Bennett", "laura.bennett@example.com", "(206) 555-0142", "4111 1111 1111 1111", "078-05-1120",
    "[EMAIL_1]", "[PERSON_2]", "[SSN_1]", "[PHONE_3]", "[CREDIT_CARD_1]", "[API_KEY]", "[x]", "[EMAIL_", "_1]",
    "see ticket 4821", "thanks!", "\n", "  ", "and also", "10.1.2.3",
  ];
  for (let trial = 0; trial < 300; trial += 1) {
    const text = Array.from({ length: 3 + Math.floor(r() * 12) }, () => pick(pieces)).join(" ");
    const vault = new Vault();
    const out = remover.redact(text, { vault, throwOnBlock: false });
    assert.equal(vault.restore(out.text), text, `trial ${trial}: ${JSON.stringify(text)} -> ${JSON.stringify(out.text)}`);
  }
});

test("property: log-mode output never contains a detected value, and is idempotent", () => {
  const r = rng(7);
  const values = ["Laura Bennett", "laura.bennett@example.com", "(206) 555-0142", "4111 1111 1111 1111", "078-05-1120", fake.openai(1), fake.github(2), fake.awsAccessKey(3)];
  for (let trial = 0; trial < 200; trial += 1) {
    const chosen = Array.from({ length: 1 + Math.floor(r() * 4) }, () => values[Math.floor(r() * values.length)]!);
    const text = `note: ${chosen.join(" / ")} end`;
    const once = remover.scrub(text);
    for (const v of chosen) assert.ok(!once.includes(v), `leaked ${v.slice(0, 6)}… in ${once}`);
    assert.equal(remover.scrub(once), once, "scrubbing scrubbed text changes nothing");
  }
});

// --- HTTP service edge cases ---

let upstream: FakeUpstream;
let pii: RunningServer;

before(async () => {
  upstream = await fakeUpstream(({ json }) => ({ json: echoCompletion(json) }));
  pii = await startServer({ port: 0, config: { upstream: { baseUrl: upstream.url } } });
});

after(async () => {
  await pii.close();
  await upstream.close();
});

const post = (path: string, body: string) => fetch(`${pii.url}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body });

test("/v1/redact and /v1/reidentify answer 400 (not 500) for bad JSON, arrays, null and wrong types", async () => {
  for (const route of ["/v1/redact", "/v1/reidentify"]) {
    for (const body of ["{nope", "[1,2]", "null", '"text"', "42", ""]) {
      const res = await post(route, body);
      assert.equal(res.status, 400, `${route} ${JSON.stringify(body)}`);
      const json = (await res.json()) as { error: { type: string } };
      assert.match(json.error.type, /^nullmeridian_pii_invalid_/);
    }
    assert.equal((await post(route, JSON.stringify({ text: 5, vault: "v" }))).status, 400);
  }
});

test("oversized bodies get 413 and the service stays up; 400/413 audit entries carry no body content", async () => {
  const secret = "laura.bennett@example.com";
  const res = await post("/v1/redact", JSON.stringify({ text: `${secret} ${"x".repeat(MAX_BODY_BYTES)}` }));
  assert.equal(res.status, 413);
  await post("/v1/redact", `{"text": "${secret}"`);
  assert.equal((await fetch(`${pii.url}/health`)).status, 200);
  const audit = JSON.stringify(await (await fetch(`${pii.url}/v1/audit`)).json());
  assert.ok(!audit.includes(secret), "audit log must not contain raw values");
});

test("the proxy fallthrough also returns 413 for an oversized body instead of dropping the connection", async () => {
  const res = await post("/v1/chat/completions", JSON.stringify({ model: "m", messages: [{ role: "user", content: "x".repeat(MAX_BODY_BYTES + 10) }] }));
  assert.equal(res.status, 413);
});

test("responses carry nosniff and no-store", async () => {
  const res = await fetch(`${pii.url}/health`);
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.equal(res.headers.get("cache-control"), "no-store");
});

test("startServer and startActiveProxy reject (instead of hanging) when the port is taken", async () => {
  const blocker = createServer();
  await new Promise<void>((resolve) => blocker.listen(0, "127.0.0.1", resolve));
  const port = (blocker.address() as { port: number }).port;
  try {
    await assert.rejects(startServer({ port, host: "127.0.0.1" }), /EADDRINUSE/);
    await assert.rejects(startActiveProxy({ target: "http://127.0.0.1:1", port, host: "127.0.0.1" }), /EADDRINUSE/);
  } finally {
    await new Promise<void>((resolve) => blocker.close(() => resolve()));
  }
});

// --- CLI ---

const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const root = fileURLToPath(new URL("..", import.meta.url));
const node = ["--experimental-strip-types", "--no-warnings"];

test("cli: invalid --port exits 2 with a readable message", () => {
  for (const sub of [["serve", "--port", "abc"], ["proxy", "--target", "http://127.0.0.1:9", "--port", "99999"]]) {
    const result = spawnSync(process.execPath, [...node, cli, ...sub], { cwd: root, encoding: "utf8" });
    assert.equal(result.status, 2, sub.join(" "));
    assert.match(result.stderr, /--port must be an integer/);
  }
});

test("cli: redact exits 3 on a blocked type and prints counts only on stderr", () => {
  const input = `a ${fake.pem(9)} b`;
  const result = spawnSync(process.execPath, [...node, cli, "redact"], { cwd: root, input, encoding: "utf8" });
  assert.equal(result.status, 3);
  assert.ok(!result.stdout.includes("PRIVATE KEY") || result.stdout === "");
  assert.ok(!result.stderr.includes(fakeChars(9, 64, B64)));
});

test("cli: redact round-trips plain text and reports counts", () => {
  const result = spawnSync(process.execPath, [...node, cli, "redact"], { cwd: root, input: "mail jo.doe@example.com now", encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "mail [EMAIL_1] now");
  assert.deepEqual(JSON.parse(result.stderr.trim()), { EMAIL: 1 });
});
