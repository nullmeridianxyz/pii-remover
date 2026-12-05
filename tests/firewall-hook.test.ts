import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { test } from "node:test";
import { fake } from "../benchmark/fake.ts";
import { piiFirewallPlugin, redactFirewallMessage, restoreFirewallBody } from "../src/firewall-hook.ts";
import { PiiRemover } from "../src/remover.ts";

const msg = (body: string, extra: Record<string, unknown> = {}) => ({
  id: "m1", from: "planner", to: ["coder"], conversationId: "ship", channel: "dm", body, origin: "agent" as const, priority: "normal", timestamp: 1, ...extra,
});

test("hook rewrites PII to per-conversation placeholders and restores for an allowed reader", () => {
  const hook = piiFirewallPlugin();
  const effect = hook.apply({ message: msg("Ask Yusuf Kaya at yusuf@brightpath.example.net"), body: "Ask Yusuf Kaya at yusuf@brightpath.example.net" });
  assert.equal(effect?.type, "rewrite");
  assert.equal(effect && "body" in effect ? effect.body : "", "Ask [PERSON_1] at [EMAIL_1]");
  assert.match(effect!.reason, /PERSON x1, EMAIL x1/);
  assert.equal(restoreFirewallBody("Done: [EMAIL_1]", "ship", hook), "Done: yusuf@brightpath.example.net");
  assert.equal(hook.apply({ message: msg("status ok"), body: "status ok" }), null, "clean messages are untouched");
});

test("hook fails closed: block types and detector errors drop the message; it never throws", () => {
  const hook = piiFirewallPlugin();
  const blocked = hook.apply({ message: msg(fake.pem(1)), body: fake.pem(1) });
  assert.equal(blocked?.type, "drop");
  class Broken extends PiiRemover {
    override detect(): never {
      throw new Error("boom");
    }
  }
  const broken = piiFirewallPlugin({ remover: new Broken() });
  const effect = broken.apply({ message: msg("hi"), body: "hi" });
  assert.deepEqual(effect, { type: "drop", reason: "PII detection failed; message dropped (fail closed)." });
});

test("redactFirewallMessage covers traffic the allowlist gate would pass untouched", () => {
  const hook = piiFirewallPlugin();
  const out = redactFirewallMessage(msg("call me on (617) 555-0143", { origin: "human" }), hook);
  assert.equal(out.body, "call me on [PHONE_1]");
});

// Optional: set NULLMERIDIAN_FIREWALL_DIR to a local checkout of the NullMeridian Agent Firewall to run this integration test.
const FIREWALL = process.env.NULLMERIDIAN_FIREWALL_DIR ?? "";
test("integration with the real NullMeridian Agent Firewall", { skip: !(FIREWALL && existsSync(`${FIREWALL}/src/engine.ts`)) && "set NULLMERIDIAN_FIREWALL_DIR to run" }, async () => {
  const { TokenFirewall } = (await import(`${FIREWALL}/src/engine.ts`)) as { TokenFirewall: new (...a: unknown[]) => any };
  const hook = piiFirewallPlugin();
  const firewall = new TokenFirewall();
  firewall.register(hook);
  const out = firewall.submit({ ...msg("Please refund Marisol Vega, card 4111 1111 1111 1111, by Friday. ref-77"), taskId: "t-1" });
  const flushed = firewall.flush();
  // The firewall may hold short handoffs for batching; the delivery then comes out of flush().
  const delivered = [...out.deliveries, ...flushed.deliveries].map((d: any) => d.body).join("\n");
  assert.ok(delivered.includes("[PERSON_1]") && delivered.includes("[CREDIT_CARD_1]"), delivered);
  assert.ok(!delivered.includes("4111 1111 1111 1111") && !delivered.includes("Marisol Vega"));
  const drop = firewall.submit({ ...msg(`use this key ${fake.pem(2)}`), id: "m2", taskId: "t-2" });
  assert.equal(drop.deliveries.length, 0);
  assert.equal(drop.decisions[0].policy, "nullmeridian-pii");
});
