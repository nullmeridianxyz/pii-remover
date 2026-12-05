import assert from "node:assert/strict";
import { test } from "node:test";
import { fake } from "../benchmark/fake.ts";
import { detect, PiiDetectionError } from "../src/detect.ts";
import type { EntityType } from "../src/types.ts";
import { ibanChecksumOk, isCardNumber, isIdentifyingIp, isSsn, luhn } from "../src/validate.ts";

const found = (text: string) => detect(text).map((d) => `${d.type}:${d.value}`);
const has = (text: string, type: EntityType, value: string) =>
  assert.ok(found(text).includes(`${type}:${value}`), `expected ${type}:${value} in ${JSON.stringify(found(text))}`);
const none = (text: string, type?: EntityType) => {
  const hits = detect(text).filter((d) => !type || d.type === type);
  assert.equal(hits.length, 0, `expected no ${type ?? "detections"}, got ${JSON.stringify(hits.map((h) => h.type + ":" + h.value))}`);
};

test("validators: Luhn, card network, SSN rules, IBAN mod-97, identifying IPs", () => {
  assert.equal(luhn("4111111111111111"), true);
  assert.equal(luhn("4111111111111112"), false);
  assert.equal(isCardNumber("4111 1111 1111 1111"), true);
  assert.equal(isCardNumber("9783161484100"), false, "ISBN-like, wrong network digit");
  assert.equal(isSsn("078-05-1120"), true);
  for (const bad of ["000-12-3456", "666-12-3456", "912-34-5678", "123-00-4567", "123-45-0000"]) assert.equal(isSsn(bad), false, bad);
  assert.equal(ibanChecksumOk("GB82 WEST 1234 5698 7654 32"), true);
  assert.equal(ibanChecksumOk("GB82 WEST 1234 5698 7654 33"), false);
  assert.equal(isIdentifyingIp("10.0.0.5"), true);
  assert.equal(isIdentifyingIp("127.0.0.1"), false);
  assert.equal(isIdentifyingIp("172.16.0.300"), false);
});

test("EMAIL", () => {
  has("write to jane.doe+tag@mail.example.com today", "EMAIL", "jane.doe+tag@mail.example.com");
  none("version 1.2.3 is out @ noon", "EMAIL");
});

test("PHONE: NANP, international and cue-based; not dates, SSNs or short ticket numbers", () => {
  has("call (312) 555-0187 now", "PHONE", "(312) 555-0187");
  has("fax 1-617-555-0199.", "PHONE", "1-617-555-0199");
  has("UK: +44 20 7946 0958", "PHONE", "+44 20 7946 0958");
  has("mobile 07700 900123 after six", "PHONE", "07700 900123");
  none("Ticket 555-0100 is a duplicate", "PHONE");
  none("released on 2026-11-24 at 10:30", "PHONE");
  none("Reference 000-12-3456 is a placeholder", "PHONE");
});

test("ADDRESS: number-first, street-first, EU and cue forms; not a bare business name", () => {
  has("Ship to 19 Maple Street, Apt 2C, Portland, ME 04101 please", "ADDRESS", "19 Maple Street, Apt 2C, Portland, ME 04101");
  has("office at 6 Hawthorn Close, Oxford OX2 6JX.", "ADDRESS", "6 Hawthorn Close, Oxford OX2 6JX");
  has("Rechnung an Lindenstraße 14, 10969 Berlin", "ADDRESS", "Lindenstraße 14, 10969 Berlin");
  has("party at Larkspur Way 48, Ghent tonight", "ADDRESS", "Larkspur Way 48, Ghent");
  none("Main Street Coffee closes at 5 on weekdays", "ADDRESS");
});

test("SSN, CREDIT_CARD, IBAN, IP_ADDRESS", () => {
  has("SSN 219-09-9999 on file", "SSN", "219-09-9999");
  has("ssn: 078051120", "SSN", "078051120");
  has("card 5555-5555-5555-4444 declined", "CREDIT_CARD", "5555-5555-5555-4444");
  none("4111 1111 1111 1112 fails Luhn", "CREDIT_CARD");
  has("IBAN NL91 ABNA 0417 1643 00, thanks", "IBAN", "NL91 ABNA 0417 1643 00");
  none("Product code GB12 is out of stock", "IBAN");
  has("from 203.0.113.54 and 2001:db8::1f", "IP_ADDRESS", "203.0.113.54");
  has("from 203.0.113.54 and 2001:db8::1f", "IP_ADDRESS", "2001:db8::1f");
  none("Version 10.4.2.1 shipped; local 127.0.0.1:4317", "IP_ADDRESS");
});

test("API_KEY: provider formats, keyed values, bearer tokens (fake keys generated at runtime)", () => {
  for (const key of [fake.openai(1), fake.anthropic(2), fake.awsAccessKey(3), fake.github(4), fake.slack(5), fake.stripe(6), fake.google(7)]) {
    has(`token here: ${key} end`, "API_KEY", key);
  }
  const jwt = fake.jwt(8);
  has(`Authorization: Bearer ${jwt}`, "API_KEY", jwt);
  const hex = fake.generic(9);
  has(`{"api_key":"${hex}"}`, "API_KEY", hex);
  has(`aws_secret_access_key = ${fake.awsSecret(10)}`, "API_KEY", fake.awsSecret(10));
  none("token budget is 4096 per hour; GITHUB_TOKEN must be set", "API_KEY");
});

test("PRIVATE_KEY and PASSWORD", () => {
  const pem = fake.pem(11);
  has(`key:\n${pem}\nbye`, "PRIVATE_KEY", pem);
  has("db password: correct-horse-battery-staple", "PASSWORD", "correct-horse-battery-staple");
  has("postgres://app:xK9#mQ2vLp@db.internal:5432/prod", "PASSWORD", "xK9#mQ2vLp");
  has("his password is Tsunami!2291.", "PASSWORD", "Tsunami!2291");
  none("The password policy requires 12 characters; passwords rotate.", "PASSWORD");
  none("the password is required", "PASSWORD");
});

test("PERSON: cues, titles, known names with surnames, JSON fields, chat speakers; not places or orgs", () => {
  has("Dear Thandiwe Okonkwo, welcome", "PERSON", "Thandiwe Okonkwo");
  has("Ship to Dr. Amara Nwosu today", "PERSON", "Amara Nwosu");
  has("Escalate to Ms. Hannah Kowalczyk now", "PERSON", "Hannah Kowalczyk");
  has(`{"name":"Samuel Okafor","plan":"pro"}`, "PERSON", "Samuel Okafor");
  has("08:45 Mhedi Phong: see you there", "PERSON", "Mhedi Phong");
  has("Laura Bennett approved the change", "PERSON", "Laura Bennett");
  none("Apple and Amazon both changed pricing.", "PERSON");
  none("Main Street Coffee closes at 5.", "PERSON");
  assert.ok(!found("Escalate to Ms. Hannah Kowalczyk").includes("PERSON:Ms"));
});

test("overlaps resolve by priority: a password inside a URL is not also an email", () => {
  const hits = detect("redis://default:Hunter2!x9@cache.internal:6379");
  assert.deepEqual(hits.map((h) => h.type), ["PASSWORD"]);
});

test("allowList, denyList and disabled", () => {
  assert.equal(detect("Dear Police Officer, hello", { allowList: ["Police Officer"] }).length, 0);
  const deny = detect("Account owner is ACME-7731 per CRM", { denyList: [{ type: "PERSON", value: "ACME-7731" }] });
  assert.deepEqual(deny.map((d) => `${d.type}:${d.value}`), ["PERSON:ACME-7731"]);
  assert.equal(detect("mail a@example.com", { disabled: ["EMAIL"] }).length, 0);
});

test("non-string input fails closed with PiiDetectionError", () => {
  assert.throws(() => detect(undefined as unknown as string), PiiDetectionError);
});
