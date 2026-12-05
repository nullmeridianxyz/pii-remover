import assert from "node:assert/strict";
import { test } from "node:test";
import { fake } from "../benchmark/fake.ts";
import { resolveConfig } from "../src/config.ts";
import { PiiBlockedError, PiiRemover } from "../src/remover.ts";
import { Vault, VaultFullError } from "../src/vault.ts";

test("tokenize is consistent: the same value (normalized) gets the same placeholder", () => {
  const r = new PiiRemover();
  const out = r.redact("Mail jane@example.com, JANE@example.com and bob@example.org; call (312) 555-0187 or 312.555.0187");
  assert.equal(out.text, "Mail [EMAIL_1], [EMAIL_1] and [EMAIL_2]; call [PHONE_1] or [PHONE_1]");
  assert.deepEqual(out.counts, { EMAIL: 3, PHONE: 2 });
});

test("one vault across calls keeps placeholders stable; reidentify restores originals", () => {
  const r = new PiiRemover();
  const vault = new Vault();
  const a = r.redact("Customer Priya Shah, priya@example.com", { vault });
  const b = r.redact("Follow up with priya@example.com tomorrow", { vault });
  assert.match(a.text, /\[EMAIL_1\]/);
  assert.equal(b.text, "Follow up with [EMAIL_1] tomorrow");
  assert.equal(r.reidentify("Sent to [EMAIL_1] for [PERSON_1]. [EMAIL_7] unknown.", vault), "Sent to priya@example.com for Priya Shah. [EMAIL_7] unknown.");
});

test("per-type actions: redact, mask, allow", () => {
  const r = new PiiRemover({ policy: { EMAIL: "redact", CREDIT_CARD: "mask", PHONE: "allow" } });
  const out = r.redact("a@example.com paid with 4111 1111 1111 1111 from (312) 555-0187");
  assert.equal(out.text, "[EMAIL] paid with **** **** **** 1111 from (312) 555-0187");
  assert.deepEqual(out.actions, { redact: 1, mask: 1, allow: 1 });
});

test("block fails closed: throws by default, reports types only, never values", () => {
  const r = new PiiRemover({ policy: { SSN: "block" } });
  assert.throws(
    () => r.redact("SSN 219-09-9999"),
    (e: unknown) => e instanceof PiiBlockedError && e.types.join() === "SSN" && !e.message.includes("219-09-9999"),
  );
  const soft = r.redact("SSN 219-09-9999", { throwOnBlock: false });
  assert.deepEqual(soft.blocked, ["SSN"]);
  assert.ok(!soft.text.includes("219-09-9999"));
});

test("default policy blocks private keys and redacts API keys irreversibly", () => {
  const r = new PiiRemover();
  assert.throws(() => r.redact(fake.pem(1)), PiiBlockedError);
  const key = fake.openai(2);
  const out = r.redact(`use ${key}`);
  assert.equal(out.text, "use [API_KEY]");
  assert.equal(r.reidentify(out.text, out.vault), "use [API_KEY]", "redacted secrets are not reversible");
});

test("log mode is irreversible and never throws on block types", () => {
  const r = new PiiRemover();
  assert.equal(r.scrub(`user jane@example.com key ${fake.pem(3)}`), "user [EMAIL] key [PRIVATE_KEY]");
  const obj = r.scrubObject({ msg: "login by jane@example.com", attrs: { ip: "10.1.2.3", n: 3 }, list: ["(312) 555-0187"] });
  assert.deepEqual(obj, { msg: "login by [EMAIL]", attrs: { ip: "[IP_ADDRESS]", n: 3 }, list: ["[PHONE]"] });
});

test("vault entry limit fails closed instead of passing values through", () => {
  const r = new PiiRemover();
  const vault = new Vault(undefined, 1);
  assert.throws(() => r.redact("a@example.com b@example.com", { vault }), VaultFullError);
});

test("config validation rejects unknown types and actions", () => {
  assert.throws(() => resolveConfig({ policy: { NOPE: "redact" } as never }));
  assert.throws(() => resolveConfig({ policy: { EMAIL: "shred" } as never }));
});
