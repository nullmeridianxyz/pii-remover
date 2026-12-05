import assert from "node:assert/strict";
import { test } from "node:test";
import { fake } from "../benchmark/fake.ts";
import { detect } from "../src/detect.ts";
import { PiiRemover } from "../src/remover.ts";
import { ibanChecksumOk, isCardNumber, isJwt, isNpi, isSsn } from "../src/validate.ts";

const remover = new PiiRemover();
const types = (text: string) => detect(text, { unterminatedKeys: true }).map((d) => d.type);
const redacted = (text: string) => remover.redact(text, { throwOnBlock: false }).text;

test("MRN after its label is detected; unlabeled numbers are not", () => {
  for (const text of ["MRN: 00482913", "MRN 00482913", "Medical Record #: A-2291-77", "Medical Record Number 7781-2299", "Patient ID: PT-889120", "Chart #: 55120"]) {
    assert.deepEqual(types(text).filter((t) => t === "MRN"), ["MRN"], text);
  }
  assert.deepEqual(types("Build 00482913 passed").filter((t) => t === "MRN"), []);
  assert.deepEqual(types("MRN: AAAAAA").filter((t) => t === "MRN"), [], "needs a digit");
  assert.equal(redacted("MRN: 00482913 admitted"), "MRN: [MRN_1] admitted");
});

test("NPI: 10 digits with the Luhn check over 80840 + NPI; invalid checksums are rejected", () => {
  assert.equal(isNpi("1234567893"), true);
  assert.equal(isNpi("1245319599"), true);
  assert.equal(isNpi("1234567890"), false, "bad check digit");
  assert.equal(isNpi("3234567893"), false, "must start with 1 or 2");
  assert.equal(isNpi("123456789"), false);
  assert.equal(redacted("Rendering provider NPI: 1234567893"), "Rendering provider NPI: [NPI_1]");
  assert.equal(redacted("Rendering provider NPI: 1234567890"), "Rendering provider NPI: 1234567890");
  assert.equal(redacted("National Provider Identifier 1245319599"), "National Provider Identifier [NPI_1]");
});

test("health plan member / policy / group / subscriber ids after their label", () => {
  for (const text of ["Member ID: XQZ884512301", "Policy Number: HP-4471-0098", "Group #: 77120", "Subscriber ID W2201-8813", "Medicare Beneficiary Identifier: 1EG4-TE5-MK73", "MBI 1EG4TE5MK73", "Insurance ID: BCX99120044"]) {
    assert.ok(types(text).includes("HEALTH_ID"), text);
  }
  assert.ok(!types("Security Group ID: sg-0abc123").includes("HEALTH_ID"), "cloud security groups are not health ids");
  assert.ok(!types("policy #3 in the firewall").includes("HEALTH_ID"));
});

test("DOB with patient name context", () => {
  const out = redacted("Patient Name: Doe, Jane DOB: 03/14/1979 MRN: 00482913");
  assert.equal(out, "Patient Name: [PERSON_1] DOB: [DOB_1] MRN: [MRN_1]");
  assert.equal(redacted("Patient: Rosalind Achterberg, Date of Birth: March 14, 1979"), "Patient: [PERSON_1], Date of Birth: [DOB_1]");
  assert.equal(redacted("SUBSCRIBER NAME: MARCUS OYELARAN, born 1979-03-14"), "SUBSCRIBER NAME: [PERSON_1], born [DOB_1]");
  assert.equal(redacted("Release date: 03/14/1979"), "Release date: 03/14/1979", "a date without a birth label is not a DOB");
});

test("PHI placeholders round-trip through the vault", () => {
  const input = "Patient: Rosalind Achterberg, DOB 03/14/1979, Member ID XQZ884512301, NPI 1234567893";
  const r = remover.redact(input);
  assert.ok(!/Achterberg|1979|XQZ884512301|1234567893/.test(r.text));
  assert.equal(remover.reidentify(r.text, r.vault), input);
});

test("expanded secret patterns: Slack app/webhook, Stripe webhook, GCP, npm, HF, SendGrid, OpenAI svc, Anthropic admin", () => {
  const cases = [fake.slackApp(1), fake.slackWebhook(2), fake.stripeWebhook(3), fake.gcpOauth(4), fake.gcpClientSecret(5), fake.npm(6), fake.huggingface(7), fake.sendgrid(8), fake.openaiSvc(9), fake.anthropicAdmin(10), fake.awsAccessKey(11), fake.github(12), fake.stripe(13), fake.google(14), fake.slack(15)];
  for (const secret of cases) {
    const out = redacted(`config: ${secret} end`);
    assert.equal(out, "config: [API_KEY] end", secret.slice(0, 12));
  }
});

test("JWTs: validated 3-part structure with a JSON header carrying alg", () => {
  assert.equal(isJwt(fake.jwt(1)), true);
  assert.equal(isJwt(fake.jwtOddPayload(2)), true);
  assert.equal(isJwt("eyJub3RhbGciOjF9.abcdefgh.ijkl"), false, "header without alg");
  assert.equal(isJwt("eyJhbGciOiJIUzI1NiJ9.only-two-parts"), false);
  assert.equal(redacted(`auth=${fake.jwtOddPayload(3)}`), "auth=[API_KEY]");
});

test("PEM private keys: full, truncated, and JSON-escaped truncated keys are blocked", () => {
  assert.ok(remover.redact(fake.pem(1), { throwOnBlock: false }).blocked.includes("PRIVATE_KEY"));
  assert.ok(remover.redact(fake.pem(2).slice(0, 120), { throwOnBlock: false }).blocked.includes("PRIVATE_KEY"));
  const json = `{"type":"service_account","private_key":"${fake.pemJsonEscapedTruncated(3)}`;
  assert.ok(remover.redact(json, { throwOnBlock: false }).blocked.includes("PRIVATE_KEY"));
  assert.equal(remover.redact("rotate the -----BEGIN PRIVATE KEY----- header docs", { throwOnBlock: false }).blocked.length, 0, "bare header mention is prose");
});

test("checksums cut false positives: Luhn cards, SSN area/group/serial rules, IBAN mod-97", () => {
  assert.equal(isCardNumber("4111 1111 1111 1111"), true);
  assert.equal(isCardNumber("4111 1111 1111 1112"), false);
  assert.equal(isCardNumber("1111 1111 1111 1117"), false, "network prefix");
  assert.equal(isSsn("123-45-6789"), true);
  for (const bad of ["000-12-3456", "666-12-3456", "912-34-5678", "123-00-4567", "123-45-0000"]) assert.equal(isSsn(bad), false, bad);
  assert.equal(ibanChecksumOk("DE89370400440532013000"), true);
  assert.equal(ibanChecksumOk("DE89370400440532013001"), false);
  assert.equal(ibanChecksumOk("GB82WEST12345698765432"), true);
  assert.equal(ibanChecksumOk("GB82WEST12345698765433"), false);
  const out = redacted("card 4111 1111 1111 1112, ssn 666-12-3456, iban DE89370400440532013001, order 1234567890123");
  assert.equal(out, "card 4111 1111 1111 1112, ssn 666-12-3456, iban DE89370400440532013001, order 1234567890123");
  assert.equal(redacted("iban GB82 WEST 1234 5698 7654 32 ok"), "iban [IBAN_1] ok");
});
