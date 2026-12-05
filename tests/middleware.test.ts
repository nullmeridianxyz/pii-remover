import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { after, before, test } from "node:test";
import { fake } from "../benchmark/fake.ts";
import { piiScrubber, withPiiScrub } from "../src/middleware.ts";

type Req = IncomingMessage & { body?: unknown; piiRedactions?: number; _body?: boolean };
type Handler = (req: Req, res: ServerResponse, next: (err?: unknown) => void) => void;

/** A minimal Connect-style app: runs middleware in order, then an error handler. */
function app(stack: Handler[]): Server {
  return createServer((req, res) => {
    let i = 0;
    const next = (err?: unknown) => {
      if (err) {
        const status = (err as { status?: number }).status ?? 500;
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: (err as Error).message, types: (err as { types?: unknown }).types }));
        return;
      }
      const h = stack[i++];
      if (h) h(req as Req, res, next);
    };
    next();
  });
}

const handler: Handler = (req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ body: req.body, url: req.url, redactions: req.piiRedactions }));
};

/** Stand-in for express.json(): parses JSON and marks req._body like body-parser does. */
const jsonParser: Handler = (req, _res, next) => {
  let data = "";
  req.on("data", (c) => (data += c));
  req.on("end", () => {
    req.body = JSON.parse(data);
    req._body = true;
    next();
  });
};

let plain: Server;
let parsed: Server;
let base1: string;
let base2: string;
const listen = (s: Server) => new Promise<string>((r) => s.listen(0, "127.0.0.1", () => { const a = s.address(); r(`http://127.0.0.1:${typeof a === "object" && a ? a.port : 0}`); }));

before(async () => {
  plain = app([piiScrubber(), handler]);
  parsed = app([jsonParser, piiScrubber(), handler]);
  base1 = await listen(plain);
  base2 = await listen(parsed);
});
after(() => {
  plain.close();
  parsed.close();
});

test("middleware: reads and scrubs a JSON body on its own, sets req.piiRedactions and the header", async () => {
  const res = await fetch(`${base1}/tickets?email=laura.bennett%40example.com`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: "Laura Bennett", note: "call (206) 555-0142", n: 3 }) });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-pii-redactions"), "3");
  const out = await res.json();
  assert.deepEqual(out.body, { name: "[PERSON_1]", note: "call [PHONE_1]", n: 3 });
  assert.equal(out.url, "/tickets?email=%5BEMAIL_1%5D");
  assert.equal(out.redactions, 3);
});

test("middleware: after a body parser, scrubs the parsed object", async () => {
  const res = await fetch(`${base2}/x`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ messages: [{ role: "user", content: "SSN 078-05-1120, card 4111 1111 1111 1111" }] }) });
  const out = await res.json();
  assert.deepEqual(out.body, { messages: [{ role: "user", content: "SSN [SSN_1], card [CREDIT_CARD_1]" }] });
  assert.equal(res.headers.get("x-pii-redactions"), "2");
});

test("middleware: text and form bodies", async () => {
  const t = await (await fetch(`${base1}/t`, { method: "POST", headers: { "content-type": "text/plain" }, body: "mail laura.bennett@example.com" })).json();
  assert.equal(t.body, "mail [EMAIL_1]");
  const f = await (await fetch(`${base1}/f`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "who=Laura+Bennett&plan=pro" })).json();
  assert.deepEqual(f.body, { who: "[PERSON_1]", plan: "pro" });
});

test("middleware: blocked types and binary bodies go to the error handler; the route never runs", async () => {
  const r = await fetch(`${base1}/k`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ key: fake.pem(9) }) });
  assert.equal(r.status, 422);
  assert.deepEqual((await r.json()).types, ["PRIVATE_KEY"]);
  const b = await fetch(`${base1}/b`, { method: "POST", headers: { "content-type": "image/png" }, body: new Uint8Array([1, 2]) });
  assert.equal(b.status, 415);
});

test("fetch wrapper: scrubs JSON strings, query, URLSearchParams and FormData before the real fetch", async () => {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const fakeFetch = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return new Response("ok");
  }) as typeof fetch;
  const safeFetch = withPiiScrub(fakeFetch);

  await safeFetch("https://api.example.com/v1/chat/completions?user=laura.bennett@example.com", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: "Bearer test-not-a-key" },
    body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "Phone Laura Bennett on (206) 555-0142" }] }),
  });
  let c = calls.at(-1)!;
  assert.equal(c.url, "https://api.example.com/v1/chat/completions?user=%5BEMAIL_1%5D");
  assert.equal(c.init.body, '{"model":"m","messages":[{"role":"user","content":"Phone [PERSON_1] on [PHONE_1]"}]}');
  const h = new Headers(c.init.headers);
  assert.equal(h.get("x-pii-redactions"), "3");
  assert.equal(h.get("authorization"), "Bearer test-not-a-key");

  await safeFetch("https://api.example.com/form", { method: "POST", body: new URLSearchParams({ ssn: "078-05-1120" }) });
  assert.equal(calls.at(-1)!.init.body, "ssn=%5BSSN_1%5D");

  const fd = new FormData();
  fd.append("note", "card 4111 1111 1111 1111");
  await safeFetch("https://api.example.com/upload", { method: "POST", body: fd });
  assert.equal((calls.at(-1)!.init.body as FormData).get("note"), "card [CREDIT_CARD_1]");

  await safeFetch(new Request("https://api.example.com/r", { method: "POST", headers: { "content-type": "text/plain" }, body: "mail laura.bennett@example.com" }));
  assert.equal(calls.at(-1)!.init.body, "mail [EMAIL_1]");
  assert.equal(safeFetch.stats.redactions, 6);
});

test("fetch wrapper: throws on blocked types and binary bodies, so nothing is sent", async () => {
  let called = 0;
  const safeFetch = withPiiScrub((async () => {
    called += 1;
    return new Response("ok");
  }) as typeof fetch);
  await assert.rejects(safeFetch("https://api.example.com/x", { method: "POST", body: `key ${fake.pem(2)}` }), /Blocked by NullMeridian PII policy/);
  await assert.rejects(safeFetch("https://api.example.com/x", { method: "POST", headers: { "content-type": "application/octet-stream" }, body: new Uint8Array([1]) }), /binary/);
  assert.equal(called, 0);
});
