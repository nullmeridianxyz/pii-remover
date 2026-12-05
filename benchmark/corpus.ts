/**
 * DEV corpus: generated from templates with a fixed seed. Detectors may be tuned against this set.
 * Synthetic only: invented names, reserved example domains, 555-01xx and Ofcom/ACMA fiction phone ranges,
 * the two publicly voided SSNs, public test card numbers, published example IBANs, private and
 * documentation IP ranges, and random filler keys generated at runtime (no key literal is committed).
 */
import { fake, rng } from "./fake.ts";
import { tag as t } from "./markup.ts";

const NAMES = [
  "Laura Bennett", "Carlos Ruiz", "Hiroshi Tanaka", "Emily Carter", "Daniel Kim", "Sofia Rossi", "Ahmed Hassan",
  "Olivia Brown", "Lukas Becker", "Ananya Iyer", "Chinedu Obi", "Freya Lindgren", "Samuel Reed", "Isabel Navarro",
  "Kwame Mensah", "Natalie Wood", "Patrick Doyle", "Zainab Yusuf", "Erik Johansson", "Megan Price", "Tomasz Nowak",
  "Valentina Cruz", "Rahul Verma", "Aoife Murphy", "Jonathan Pierce", "Leila Haddad", "Mateus Lima", "Clara Weiss",
];
const FIRST_ONLY = ["Laura", "Carlos", "Emily", "Daniel", "Sofia", "Olivia", "Rahul", "Megan", "Erik", "Natalie"];
const EMAILS = [
  "laura.bennett@example.com", "c.ruiz@mail.example.org", "htanaka@corp.example.net", "emily_carter+news@example.com",
  "dkim@shop.example", "sofia.rossi@studio.it.example", "a.hassan@clinic.test", "olivia.b@example.org",
  "lukas.becker@firma.de.example", "support-team@helpdesk.example.com",
];
const PHONES = [
  "(206) 555-0142", "212-555-0198", "415.555.0110", "+1 303 555 0166", "1-702-555-0123", "(702) 555-0175",
  "+44 20 7946 0123", "+44 7700 900456", "+61 491 570 006", "617 555 0104",
];
const ADDRESSES = [
  "742 Evergreen Terrace, Springfield, OR 97477", "19 Maple Street, Apt 2C, Portland, ME 04101",
  "3100 Ocean View Boulevard, San Diego, CA 92109", "58 Kingfisher Lane, Bristol BS8 1TH",
  "1207 Pine Ridge Drive, Denver, CO 80203", "44 Elm Court, Suite 210, Columbus, OH 43215",
  "6 Hawthorn Close, Oxford OX2 6JX", "Lindenstraße 14, 10969 Berlin", "905 Lakeshore Road, Toronto",
  "17 Birchwood Avenue, Austin, TX 78701",
];
const SSNS = ["078-05-1120", "219-09-9999"];
const CARDS = ["4111 1111 1111 1111", "5555 5555 5555 4444", "4012888888881881", "3782-822463-10005", "6011 0009 9013 9424", "5105 1051 0510 5100"];
const IBANS = ["GB82 WEST 1234 5698 7654 32", "DE89 3704 0044 0532 0130 00", "FR1420041010050500013M02606", "NL91ABNA0417164300", "CH93 0076 2011 6238 5295 7"];
const IPS = ["10.20.30.40", "192.168.1.25", "172.16.5.9", "198.51.100.23", "203.0.113.7", "2001:db8::1f", "fe80::1ff:fe23:4567:890a"];
const PASSWORDS = ["Hunter2!x9", "Winter#2026", "p@ssW0rd-77", "Zebra_Blue_44", "mango-river-31"];

type Gen = (r: () => number, i: number) => string;
const pick = <T>(r: () => number, xs: T[]): T => xs[Math.floor(r() * xs.length)];

const TEMPLATES: Gen[] = [
  (r) => `Please email ${t("PERSON", pick(r, NAMES))} at ${t("EMAIL", pick(r, EMAILS))} about the renewal.`,
  (r) => `Customer ${t("PERSON", pick(r, NAMES))} called from ${t("PHONE", pick(r, PHONES))} about a late delivery.`,
  (r) => `Ship the replacement to ${t("ADDRESS", pick(r, ADDRESSES))} by Friday.`,
  (r) => `Dear ${t("PERSON", pick(r, NAMES))}, your order has shipped.`,
  (r) => `Hi ${t("PERSON", pick(r, FIRST_ONLY))}, can you review the draft?`,
  (r) => `Thanks,\n${t("PERSON", pick(r, NAMES))}`,
  (r) => `My name is ${t("PERSON", pick(r, NAMES))} and I live at ${t("ADDRESS", pick(r, ADDRESSES))}.`,
  (r) => `SSN on the application: ${t("SSN", pick(r, SSNS))}.`,
  (r) => `Charge card ${t("CREDIT_CARD", pick(r, CARDS))} for the annual plan.`,
  (r) => `Send the refund to IBAN ${t("IBAN", pick(r, IBANS))}.`,
  (r) => `Requests from ${t("IP_ADDRESS", pick(r, IPS))} are failing auth.`,
  (r) => `The password is ${t("PASSWORD", pick(r, PASSWORDS))} for the shared account.`,
  (r) => `password: ${t("PASSWORD", pick(r, PASSWORDS))}`,
  (r) => `redis://default:${t("PASSWORD", pick(r, PASSWORDS))}@cache.internal:6379`,
  (_r, i) => `OPENAI_API_KEY=${t("API_KEY", fake.openai(1000 + i))}`,
  (_r, i) => `Use ${t("API_KEY", fake.anthropic(2000 + i))} for the eval run.`,
  (_r, i) => `aws_access_key_id=${t("API_KEY", fake.awsAccessKey(3000 + i))}`,
  (_r, i) => `aws_secret_access_key = ${t("API_KEY", fake.awsSecret(3500 + i))}`,
  (_r, i) => `git remote uses ${t("API_KEY", fake.github(4000 + i))} right now.`,
  (_r, i) => `SLACK_BOT_TOKEN=${t("API_KEY", fake.slack(5000 + i))}`,
  (_r, i) => `Stripe secret ${t("API_KEY", fake.stripe(6000 + i))} leaked in the log.`,
  (_r, i) => `key=${t("API_KEY", fake.google(7000 + i))}`,
  (_r, i) => `Authorization: Bearer ${t("API_KEY", fake.jwt(8000 + i))}`,
  (_r, i) => `{"api_key": "${t("API_KEY", fake.generic(9000 + i))}", "region": "us-east-1"}`,
  (_r, i) => `here is the key:\n${t("PRIVATE_KEY", fake.pem(10000 + i))}`,
  (_r, i) => t("PRIVATE_KEY", fake.opensshKey(11000 + i)),
  (r) => `{"name": "${t("PERSON", pick(r, NAMES))}", "email": "${t("EMAIL", pick(r, EMAILS))}", "plan": "pro"}`,
  (r) => `{"tool":"lookup_customer","result":{"phone":"${t("PHONE", pick(r, PHONES))}","ip":"${t("IP_ADDRESS", pick(r, IPS))}"}}`,
  (r) => `${t("PERSON", pick(r, NAMES))} asked whether ${t("CREDIT_CARD", pick(r, CARDS))} can be removed from file.`,
  (r) => `cc ${t("PERSON", pick(r, NAMES))} — she owns the vendor account ${t("IBAN", pick(r, IBANS))}.`,
  (r) => `Patient ${t("PERSON", pick(r, NAMES))}, SSN ${t("SSN", pick(r, SSNS))}, phone ${t("PHONE", pick(r, PHONES))}.`,
  (r) => `Forward the invoice to ${t("EMAIL", pick(r, EMAILS))} and post a copy to ${t("ADDRESS", pick(r, ADDRESSES))}.`,
  (r) => `planner -> coder: ${t("PERSON", pick(r, NAMES))} needs the export by noon.`,
  (r) => `Spoke with ${t("PERSON", pick(r, NAMES))} today, follow up next week.`,
  (r) => `Meeting with ${t("PERSON", pick(r, NAMES))} moved to 3pm.`,
  // negatives
  () => `Release 2.14.0 ships on Thursday; rollback plan is in the runbook.`,
  () => `Order #88231-04 was split into two shipments.`,
  () => `Invoice INV-2026-1187 is overdue by 12 days.`,
  () => `The build hash 4be0c6f9a1 passed all checks.`,
  () => `Request id 7c9e6679-7425-40de-944b-e07fc1f90ae7 took 812 ms.`,
  () => `Set max_tokens=2048 and temperature=0.2 for the summarizer.`,
  () => `The token budget is 50000 per day across all agents.`,
  () => `Version 3.1.4.2 of the client is deprecated.`,
  () => `Use localhost 127.0.0.1:8080 for testing.`,
  () => `Meet at the Central Park entrance at 10:30.`,
  () => `The meeting is on 2026-12-03 at 14:00 UTC.`,
  () => `Ticket 555-0142 was closed as a duplicate.`,
  () => `Card number 4111 1111 1111 1121 fails the checksum.`,
  () => `The password must contain 12 characters.`,
  () => `Amazon and Microsoft both announced new regions.`,
  () => `Q3 revenue grew 14% to $2.3M.`,
];

export function devCorpus(size = 400, seed = 20261127): string[] {
  const r = rng(seed);
  const out: string[] = [];
  for (let i = 0; i < size; i += 1) out.push(TEMPLATES[i % TEMPLATES.length](r, i));
  return out;
}
