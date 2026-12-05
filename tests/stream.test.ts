import assert from "node:assert/strict";
import { test } from "node:test";
import { SseRestorer, StreamRestorer } from "../src/stream.ts";
import { Vault } from "../src/vault.ts";

function vaultWith(): Vault {
  const v = new Vault();
  v.tokenFor("EMAIL", "jane@example.com");
  v.tokenFor("PERSON", "Jane Roe");
  return v;
}

test("StreamRestorer joins a placeholder split across chunks", () => {
  const r = new StreamRestorer(vaultWith());
  const out = ["Hello [PER", "SON_1], your mail [EMA", "IL_1", "] is set. [not a token"].map((c) => r.push(c)).join("") + r.flush();
  assert.equal(out, "Hello Jane Roe, your mail jane@example.com is set. [not a token");
});

const chunk = (content: string, finish: string | null = null) =>
  `data: ${JSON.stringify({ id: "c1", object: "chat.completion.chunk", choices: [{ index: 0, delta: { content }, finish_reason: finish }] })}\n\n`;

function contentOf(sse: string): string {
  return sse
    .split("\n\n")
    .filter((e) => e.startsWith("data: ") && !e.includes("[DONE]"))
    .map((e) => JSON.parse(e.slice(6)).choices?.[0]?.delta?.content ?? "")
    .join("");
}

test("SseRestorer restores placeholders split across events and across byte chunks", () => {
  const r = new SseRestorer(vaultWith());
  const stream = chunk("Hi [PERS") + chunk("ON_1]") + chunk(", mail [EMAIL_1].", "stop") + "data: [DONE]\n\n";
  // feed in awkward 7-byte pieces so events and JSON are cut mid-way
  let out = "";
  for (let i = 0; i < stream.length; i += 7) out += r.push(stream.slice(i, i + 7));
  out += r.end();
  assert.equal(contentOf(out), "Hi Jane Roe, mail jane@example.com.");
  assert.ok(out.trimEnd().endsWith("data: [DONE]"));
});

test("SseRestorer releases held text before [DONE] when the stream ends on a partial placeholder", () => {
  const r = new SseRestorer(vaultWith());
  const out = r.push(chunk("see [EMAIL_1") + "data: [DONE]\n\n") + r.end();
  assert.equal(contentOf(out), "see [EMAIL_1");
  assert.ok(out.indexOf("[EMAIL_1") < out.indexOf("[DONE]"));
});

test("SseRestorer restores tool-call argument deltas", () => {
  const r = new SseRestorer(vaultWith());
  const ev = (args: string) =>
    `data: ${JSON.stringify({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: args } }] } }] })}\n\n`;
  const out = r.push(ev('{"to":"[EM') + ev('AIL_1]"}') + "data: [DONE]\n\n") + r.end();
  const args = out
    .split("\n\n")
    .filter((e) => e.startsWith("data: {"))
    .map((e) => JSON.parse(e.slice(6)).choices[0].delta.tool_calls[0].function.arguments)
    .join("");
  assert.equal(args, '{"to":"jane@example.com"}');
});
