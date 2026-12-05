import assert from "node:assert/strict";
import { test } from "node:test";
import { createPiiFetch, PiiClient } from "../src/sdk.ts";
import { startServer } from "../src/server.ts";
import { echoCompletion } from "./helpers.ts";

test("createPiiFetch redacts in-process and restores the reply (drop-in for an OpenAI client's fetch)", async () => {
  const seen: string[] = [];
  const realFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const body = String(init?.body ?? "");
    seen.push(`${String(input)} ${body}`);
    if (String(input).endsWith("/v1/models")) return new Response(JSON.stringify({ data: [] }), { headers: { "content-type": "application/json" } });
    return new Response(JSON.stringify(echoCompletion(JSON.parse(body))), { headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  const piiFetch = createPiiFetch({ fetch: realFetch });
  const res = await piiFetch("https://api.example.com/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "Refund Siobhan Byrne, IBAN GB82 WEST 1234 5698 7654 32" }] }),
  });
  const json = (await res.json()) as any;
  assert.equal(json.choices[0].message.content, "You said: Refund Siobhan Byrne, IBAN GB82 WEST 1234 5698 7654 32");
  assert.ok(!seen[0].includes("Siobhan Byrne") && !seen[0].includes("GB82 WEST"));
  await piiFetch("https://api.example.com/v1/models");
  assert.match(seen[1], /\/v1\/models/, "other routes pass through untouched");
  assert.equal(piiFetch.audit.metrics().byType.IBAN, 1);
});

test("PiiClient talks to a running service", async () => {
  const svc = await startServer({ port: 0 });
  const client = new PiiClient(svc.url);
  const r = await client.redact("Email Grace Liu at grace.liu@example.com");
  assert.match(r.text, /\[EMAIL_1\]/);
  assert.equal(await client.reidentify("ok [EMAIL_1]", r.vault), "ok grace.liu@example.com");
  await assert.rejects(client.reidentify("x", "no-such-vault"), /Unknown or expired vault/);
  await svc.close();
});
