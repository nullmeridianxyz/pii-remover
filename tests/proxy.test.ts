import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { fake } from "../benchmark/fake.ts";
import { PiiRemover } from "../src/remover.ts";
import { startServer, type RunningServer } from "../src/server.ts";
import { echoCompletion, fakeUpstream, type FakeUpstream } from "./helpers.ts";

let upstream: FakeUpstream;
let pii: RunningServer;

const RAW = ["Rowan Ashby", "rowan.ashby@fernmail.example", "(312) 555-0187", "4111 1111 1111 1111"];
const PROMPT = `Summarize: customer Rowan Ashby (rowan.ashby@fernmail.example, (312) 555-0187) paid with 4111 1111 1111 1111.`;

before(async () => {
  upstream = await fakeUpstream(({ path, json }) => {
    if (json?.stream) {
      return {
        sse: [
          `data: ${JSON.stringify({ choices: [{ index: 0, delta: { role: "assistant", content: "" } }] })}\n\n`,
          `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: "Reply to [PER" } }] })}\n\n`,
          `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: "SON_1] at [EMAIL_1]" } }] })}\n\n`,
          `data: ${JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\n`,
          "data: [DONE]\n\n",
        ],
      };
    }
    if (path.endsWith("/responses")) return { json: { output: [{ type: "message", content: [{ type: "output_text", text: `Echo: ${json.input}` }] }] } };
    return { json: echoCompletion(json) };
  });
  pii = await startServer({ port: 0, config: { upstream: { baseUrl: upstream.url } } });
});

after(async () => {
  await pii.close();
  await upstream.close();
});

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(`${pii.url}${path}`, { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer test-not-a-key", ...headers }, body: typeof body === "string" ? body : JSON.stringify(body) });

test("health reports a local service", async () => {
  const res = await fetch(`${pii.url}/health`);
  assert.deepEqual(await res.json(), { name: "nullmeridian-pii-remover", version: "0.3.0", ok: true, local: true });
});

test("chat completions: upstream sees only placeholders, client gets originals back", async () => {
  const before = upstream.calls.length;
  const res = await post("/v1/chat/completions", { model: "gpt-test", messages: [{ role: "user", content: PROMPT }] });
  assert.equal(res.status, 200);
  const sent = upstream.calls[before];
  for (const raw of RAW) assert.ok(!sent.body.includes(raw), `upstream must not see ${raw}`);
  assert.match(sent.body, /\[PERSON_1\].*\[EMAIL_1\].*\[PHONE_1\].*\[CREDIT_CARD_1\]/);
  assert.equal(sent.headers.authorization, "Bearer test-not-a-key", "client auth is passed through");
  const json = (await res.json()) as any;
  assert.equal(json.choices[0].message.content, `You said: ${PROMPT}`);
});

test("tool calls and tool results are redacted too", async () => {
  const before = upstream.calls.length;
  await post("/v1/chat/completions", {
    model: "gpt-test",
    messages: [
      { role: "assistant", content: null, tool_calls: [{ id: "t1", type: "function", function: { name: "send_email", arguments: JSON.stringify({ to: "naomi@quillworks.example.org" }) } }] },
      { role: "tool", tool_call_id: "t1", content: JSON.stringify({ customer: { name: "Samuel Okafor", phone: "+1 646 555 0175" } }) },
      { role: "user", content: [{ type: "text", text: "Now email Samuel Okafor" }] },
    ],
  });
  const body = upstream.calls[before].body;
  for (const raw of ["naomi@quillworks.example.org", "Samuel Okafor", "646 555 0175"]) assert.ok(!body.includes(raw), raw);
  const parsed = JSON.parse(body);
  assert.doesNotThrow(() => JSON.parse(parsed.messages[0].tool_calls[0].function.arguments), "tool arguments stay valid JSON");
  assert.equal(parsed.messages[2].content[0].text, "Now email [PERSON_1]", "same person -> same placeholder across messages");
});

test("streaming: placeholders split across SSE deltas are restored", async () => {
  const res = await post("/v1/chat/completions", { model: "gpt-test", stream: true, messages: [{ role: "user", content: "I am Rowan Ashby, rowan.ashby@fernmail.example" }] });
  assert.match(res.headers.get("content-type") ?? "", /text\/event-stream/);
  const text = await res.text();
  const content = text
    .split("\n\n")
    .filter((e) => e.startsWith("data: {"))
    .map((e) => JSON.parse(e.slice(6)).choices[0].delta.content ?? "")
    .join("");
  assert.equal(content, "Reply to Rowan Ashby at rowan.ashby@fernmail.example");
  assert.ok(text.trimEnd().endsWith("data: [DONE]"));
});

test("Responses API input is redacted and output restored", async () => {
  const before = upstream.calls.length;
  const res = await post("/v1/responses", { model: "gpt-test", input: "Card 5555 5555 5555 4444 for Priya Shah" });
  assert.ok(!upstream.calls[before].body.includes("5555 5555 5555 4444"));
  const json = (await res.json()) as any;
  assert.equal(json.output[0].content[0].text, "Echo: Card 5555 5555 5555 4444 for Priya Shah");
});

test("x-nullmeridian-vault keeps placeholders stable across requests", async () => {
  const before = upstream.calls.length;
  await post("/v1/chat/completions", { model: "m", messages: [{ role: "user", content: "a@example.com then b@example.com" }] }, { "x-nullmeridian-vault": "conv-42" });
  await post("/v1/chat/completions", { model: "m", messages: [{ role: "user", content: "only b@example.com" }] }, { "x-nullmeridian-vault": "conv-42" });
  assert.match(upstream.calls[before + 1].body, /only \[EMAIL_2\]/);
});

test("policy block fails closed: 422 and the upstream is never called", async () => {
  const before = upstream.calls.length;
  const res = await post("/v1/chat/completions", { model: "m", messages: [{ role: "user", content: `deploy key:\n${fake.pem(5)}` }] });
  assert.equal(res.status, 422);
  const json = (await res.json()) as any;
  assert.equal(json.error.type, "nullmeridian_pii_blocked");
  assert.deepEqual(json.error.types, ["PRIVATE_KEY"]);
  assert.equal(upstream.calls.length, before);
});

test("detector failure fails closed: 500 and the upstream is never called", async () => {
  class Broken extends PiiRemover {
    override detect(): never {
      throw new Error("model crashed");
    }
  }
  const broken = await startServer({ port: 0, remover: new Broken(), config: { upstream: { baseUrl: upstream.url } } });
  const before = upstream.calls.length;
  const res = await fetch(`${broken.url}/v1/chat/completions`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "hi a@example.com" }] }) });
  assert.equal(res.status, 500);
  assert.equal(((await res.json()) as any).error.type, "nullmeridian_pii_failed_closed");
  assert.equal(upstream.calls.length, before);
  await broken.close();
});

test("unknown routes, non-POST, and invalid JSON are refused, never forwarded", async () => {
  const before = upstream.calls.length;
  assert.equal((await post("/v1/embeddings", { input: "Rowan Ashby" })).status, 404);
  assert.equal((await fetch(`${pii.url}/v1/files`)).status, 404);
  assert.equal((await post("/v1/chat/completions", "{not json")).status, 400);
  assert.equal(upstream.calls.length, before);
});

test("unreachable upstream returns 502", async () => {
  const dead = await startServer({ port: 0, config: { upstream: { baseUrl: "http://127.0.0.1:1" } } });
  const res = await fetch(`${dead.url}/v1/chat/completions`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "hello" }] }) });
  assert.equal(res.status, 502);
  await dead.close();
});

test("/v1/redact and /v1/reidentify round-trip through a stored vault", async () => {
  const r = (await (await post("/v1/redact", { text: "Ping Laura Bennett at 212-555-0198" })).json()) as any;
  assert.equal(r.text, "Ping [PERSON_1] at [PHONE_1]");
  assert.deepEqual(r.counts, { PERSON: 1, PHONE: 1 });
  assert.ok(r.entities.every((e: any) => !("value" in e)), "entities carry no raw values");
  const back = (await (await post("/v1/reidentify", { text: "Called [PERSON_1] on [PHONE_1]", vault: r.vault })).json()) as any;
  assert.equal(back.text, "Called Laura Bennett on 212-555-0198");
});

test("audit log and metrics are counts only: no raw value appears anywhere", async () => {
  const audit = JSON.stringify(await (await fetch(`${pii.url}/v1/audit?limit=1000`)).json());
  const metrics = JSON.stringify(await (await fetch(`${pii.url}/v1/metrics`)).json());
  for (const raw of [...RAW, "Samuel Okafor", "naomi@quillworks.example.org", "Laura Bennett", "212-555-0198", "PRIVATE KEY", "conv-42"]) {
    assert.ok(!audit.includes(raw), `audit leaked ${raw}`);
    assert.ok(!metrics.includes(raw), `metrics leaked ${raw}`);
  }
  const m = JSON.parse(metrics);
  assert.ok(m.byType.EMAIL >= 1 && m.outcomes.forwarded >= 1 && m.outcomes.blocked >= 1);
});
