import assert from "node:assert/strict";
import { createServer, request, type IncomingHttpHeaders, type Server } from "node:http";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { after, before, test } from "node:test";
import { fake } from "../benchmark/fake.ts";
import { startActiveProxy, type RunningActiveProxy } from "../src/active-proxy.ts";

interface Seen {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  body: string;
}

const seen: Seen[] = [];
let upstream: Server;
let target: string;
let proxy: RunningActiveProxy;
let restoring: RunningActiveProxy;
const dir = mkdtempSync(join(tmpdir(), "pii-proxy-"));
const auditPath = join(dir, "audit.jsonl");

const RAW = ["Laura Bennett", "laura.bennett@example.com", "(206) 555-0142", "4111 1111 1111 1111", "078-05-1120"];
const sseEvents = (texts: string[]) => texts.map((t) => `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: t } }] })}\n\n`);

before(async () => {
  upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", async () => {
      const body = Buffer.concat(chunks).toString("utf8");
      seen.push({ method: req.method!, url: req.url!, headers: req.headers, body });
      if (req.url!.startsWith("/v1/stream")) {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
        for (const e of [...sseEvents(["Reply to [PER", "SON_1] at [EMAIL_1]", " today"]), "data: [DONE]\n\n"]) {
          res.write(e);
          await new Promise((r) => setTimeout(r, 60));
        }
        res.end();
        return;
      }
      if (req.url!.startsWith("/text")) {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(`echo: ${body}`);
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ echo: body.length && req.headers["content-type"]?.includes("json") ? JSON.parse(body) : body }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", () => r()));
  const addr = upstream.address();
  target = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
  proxy = await startActiveProxy({ target, port: 0, auditPath, maxBody: 64 * 1024 });
  restoring = await startActiveProxy({ target, port: 0, restore: true });
});

after(async () => {
  await proxy.close();
  await restoring.close();
  await new Promise<void>((r) => upstream.close(() => r()));
  rmSync(dir, { recursive: true, force: true });
});

const last = () => seen[seen.length - 1];
const noRaw = (s: string) => {
  for (const v of RAW) assert.ok(!s.includes(v), `raw value reached upstream: ${v.slice(0, 5)}…`);
};

test("proxy: OpenAI chat payload has every string field scrubbed; structure untouched; count header both ways", async () => {
  const before = seen.length;
  const body = {
    model: "gpt-4o-mini",
    user: "laura.bennett@example.com",
    messages: [
      { role: "system", content: "You are a support agent." },
      { role: "user", content: "Customer Laura Bennett (laura.bennett@example.com, (206) 555-0142) paid with 4111 1111 1111 1111." },
      { role: "user", content: [{ type: "text", text: "SSN 078-05-1120" }, { type: "image_url", image_url: { url: "data:image/png;base64,iVBORw0KGgo=" } }] },
      { role: "assistant", content: null, tool_calls: [{ id: "call_1", type: "function", function: { name: "lookup", arguments: '{"email":"laura.bennett@example.com"}' } }] },
    ],
    stream: false,
  };
  const res = await fetch(`${proxy.url}/v1/chat/completions`, { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer test-not-a-key" }, body: JSON.stringify(body) });
  assert.equal(res.status, 200);
  assert.equal(seen.length, before + 1);
  const up = last();
  noRaw(up.body);
  const sent = JSON.parse(up.body);
  assert.equal(sent.model, "gpt-4o-mini");
  assert.equal(sent.messages[0].content, "You are a support agent.");
  assert.equal(sent.messages[1].content, "Customer [PERSON_1] ([EMAIL_1], [PHONE_1]) paid with [CREDIT_CARD_1].");
  assert.equal(sent.user, "[EMAIL_1]");
  assert.equal(sent.messages[2].content[0].text, "SSN [SSN_1]");
  assert.equal(sent.messages[2].content[1].image_url.url, "data:image/png;base64,iVBORw0KGgo=");
  assert.equal(sent.messages[3].tool_calls[0].id, "call_1");
  assert.equal(sent.messages[3].tool_calls[0].function.arguments, '{"email":"[EMAIL_1]"}');
  assert.equal(up.headers["x-pii-redactions"], "7");
  assert.equal(up.headers.authorization, "Bearer test-not-a-key", "auth header passes through");
  assert.equal(res.headers.get("x-pii-redactions"), "7");
  assert.ok(Number(res.headers.get("x-pii-scrub-ms")) >= 0);
});

test("proxy: Anthropic Messages payload (system, content blocks, tool_result, base64 image)", async () => {
  const body = {
    model: "claude-sonnet-4",
    max_tokens: 100,
    system: "Account owner: Laura Bennett",
    messages: [
      { role: "user", content: [{ type: "text", text: "Call me on (206) 555-0142" }, { type: "image", source: { type: "base64", media_type: "image/png", data: "iVBORw0KGgoAAAANSUhEUg==" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_1", content: "card 4111 1111 1111 1111 on file" }] },
    ],
  };
  const res = await fetch(`${proxy.url}/v1/messages`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": "test-not-a-key" }, body: JSON.stringify(body) });
  assert.equal(res.status, 200);
  const sent = JSON.parse(last().body);
  noRaw(last().body);
  assert.equal(sent.system, "Account owner: [PERSON_1]");
  assert.equal(sent.messages[0].content[0].text, "Call me on [PHONE_1]");
  assert.equal(sent.messages[0].content[1].source.data, "iVBORw0KGgoAAAANSUhEUg==");
  assert.equal(sent.messages[1].content[0].tool_use_id, "toolu_1");
  assert.equal(sent.messages[1].content[0].content, "card [CREDIT_CARD_1] on file");
  assert.equal(last().headers["x-api-key"], "test-not-a-key");
  assert.equal(res.headers.get("x-pii-redactions"), "3");
});

test("proxy: text bodies, form bodies and query values are scrubbed; GET passes through", async () => {
  await fetch(`${proxy.url}/text?email=laura.bennett%40example.com&page=2`, { method: "POST", headers: { "content-type": "text/plain" }, body: "Notes: call Laura Bennett at (206) 555-0142." });
  assert.equal(last().url, "/text?email=%5BEMAIL_1%5D&page=2");
  assert.equal(last().body, "Notes: call [PERSON_1] at [PHONE_1].");
  await fetch(`${proxy.url}/form`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "name=Laura+Bennett&ssn=078-05-1120&plan=pro" });
  assert.equal(last().body, "name=%5BPERSON_1%5D&ssn=%5BSSN_1%5D&plan=pro");
  const g = await fetch(`${proxy.url}/health?x=1`);
  assert.equal(g.status, 200);
  assert.equal(last().url, "/health?x=1");
  assert.equal(g.headers.get("x-pii-redactions"), "0");
});

test("proxy: gzip request bodies are decompressed and scrubbed; unknown encodings are refused", async () => {
  const n = seen.length;
  const gz = gzipSync(JSON.stringify({ input: "Email laura.bennett@example.com" }));
  const res = await new Promise<number>((resolve) => {
    const u = new URL(`${proxy.url}/v1/responses`);
    const req = request({ hostname: u.hostname, port: u.port, path: u.pathname, method: "POST", headers: { "content-type": "application/json", "content-encoding": "gzip", "content-length": gz.length } }, (r) => {
      r.resume();
      r.on("end", () => resolve(r.statusCode!));
    });
    req.end(gz);
  });
  assert.equal(res, 200);
  assert.equal(seen.length, n + 1);
  assert.equal(last().body, '{"input":"Email [EMAIL_1]"}');
  assert.equal(last().headers["content-encoding"], undefined);
  const bad = await fetch(`${proxy.url}/x`, { method: "POST", headers: { "content-type": "text/plain", "content-encoding": "zstd" }, body: "x" });
  assert.equal(bad.status, 415);
  assert.equal(seen.length, n + 1, "refused body never reaches upstream");
});

test("proxy: fails closed: private key 422, binary 415, oversize JSON 413; upstream not called", async () => {
  const n = seen.length;
  const r1 = await fetch(`${proxy.url}/v1/chat/completions`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ messages: [{ role: "user", content: `deploy with ${fake.pem(5)}` }] }) });
  assert.equal(r1.status, 422);
  const err = await r1.json();
  assert.equal(err.error.type, "pii_blocked");
  assert.deepEqual(err.error.types, ["PRIVATE_KEY"]);
  const r2 = await fetch(`${proxy.url}/upload`, { method: "POST", headers: { "content-type": "application/octet-stream" }, body: new Uint8Array([1, 2, 3]) });
  assert.equal(r2.status, 415);
  const r3 = await fetch(`${proxy.url}/v1/chat/completions`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ messages: [{ role: "user", content: "x".repeat(70 * 1024) }] }) });
  assert.equal(r3.status, 413);
  assert.equal(seen.length, n, "upstream was never called");
});

test("proxy: text bodies larger than max-body are streamed through the filter, not buffered or refused", async () => {
  const line = "Ticket from Laura Bennett, reach her at laura.bennett@example.com.\n";
  const body = line.repeat(5000); // ~330 KB > 64 KiB max-body
  const res = await fetch(`${proxy.url}/text`, { method: "POST", headers: { "content-type": "text/plain" }, body });
  assert.equal(res.status, 200);
  const got = last().body;
  noRaw(got);
  assert.equal(got, "Ticket from [PERSON_1], reach her at [EMAIL_1].\n".repeat(5000));
  assert.equal(res.headers.get("x-pii-redactions"), "10000");
});

test("proxy: SSE responses stream through as they arrive (not buffered)", async () => {
  const res = await fetch(`${proxy.url}/v1/stream`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ stream: true, messages: [{ role: "user", content: "hi" }] }) });
  assert.equal(res.headers.get("content-type"), "text/event-stream");
  const reader = res.body!.getReader();
  const decoder = new TextDecoder();
  const arrivals: number[] = [];
  let text = "";
  const t0 = Date.now();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    arrivals.push(Date.now() - t0);
    text += decoder.decode(value, { stream: true });
  }
  assert.ok(arrivals.length >= 3, `got ${arrivals.length} separate chunks`);
  assert.ok(arrivals[0] < 150 && arrivals.at(-1)! - arrivals[0] >= 120, `first chunk at ${arrivals[0]} ms, last at ${arrivals.at(-1)} ms`);
  assert.equal(text, [...sseEvents(["Reply to [PER", "SON_1] at [EMAIL_1]", " today"]), "data: [DONE]\n\n"].join(""), "without --restore the stream is byte-identical");
});

test("proxy --restore: placeholders in SSE and JSON replies are mapped back for the caller only", async () => {
  const res = await fetch(`${restoring.url}/v1/stream`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ stream: true, messages: [{ role: "user", content: "Write to Laura Bennett at laura.bennett@example.com" }] }) });
  const sse = await res.text();
  noRaw(last().body);
  const content = sse.split("\n\n").filter((e) => e.startsWith("data: {")).map((e) => JSON.parse(e.slice(6)).choices[0].delta.content).join("");
  assert.equal(content, "Reply to Laura Bennett at laura.bennett@example.com today");
  const j = await fetch(`${restoring.url}/v1/chat/completions`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ messages: [{ role: "user", content: "Phone (206) 555-0142" }] }) });
  const echoed = await j.json();
  assert.equal(last().body, '{"messages":[{"role":"user","content":"Phone [PHONE_1]"}]}');
  assert.equal(echoed.echo.messages[0].content, "Phone (206) 555-0142");
});

test("proxy audit log: events carry type/offset/length/rule/hash and the JSON path, never raw values", async () => {
  await proxy.close();
  const raw = readFileSync(auditPath, "utf8");
  noRaw(raw);
  const lines = raw.trim().split("\n").map((l) => JSON.parse(l));
  const events = lines.filter((l) => !l.summary);
  assert.ok(events.length >= 20);
  const e = events.find((x) => x.path === "messages[1].content");
  assert.ok(e, "event for messages[1].content");
  assert.equal(e.source, "POST /v1/chat/completions");
  assert.match(e.hash, /^[0-9a-f]{32}$/);
  assert.ok(lines.at(-1).summary.redactions >= events.length - 1);
  proxy = await startActiveProxy({ target, port: 0 }); // reopen for after()
});

test("proxy: x-pii-redactions is per request even when requests overlap", async () => {
  const url = new URL(proxy.url);
  const slow = new Promise<IncomingHttpHeaders>((resolve, reject) => {
    const req = request({ hostname: url.hostname, port: url.port, path: "/text/slow", method: "POST", headers: { "content-type": "text/plain", "transfer-encoding": "chunked" } }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.headers));
    });
    req.on("error", reject);
    req.write(`first user1@example.com `);
    // Finish only after a second request with three values has completed.
    setTimeout(async () => {
      try {
        const fast = await fetch(`${proxy.url}/text/fast`, { method: "POST", headers: { "content-type": "text/plain" }, body: `user2@example.com user3@example.com user4@example.com` });
        await fast.text();
        assert.equal(fast.headers.get("x-pii-redactions"), "3");
        req.end("done");
      } catch (error) {
        reject(error);
      }
    }, 50);
  });
  assert.equal((await slow)["x-pii-redactions"], "1");
});
