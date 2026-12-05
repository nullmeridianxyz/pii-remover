import assert from "node:assert/strict";
import { test } from "node:test";
import { devCorpus } from "../benchmark/corpus.ts";
import { evaluate } from "../benchmark/evaluate.ts";
import { HOLDOUT } from "../benchmark/holdout.ts";
import { parseMarkup } from "../benchmark/markup.ts";
import { isIP } from "node:net";

test("markup parser yields exact gold spans, including labeled sub-parts", () => {
  const doc = parseMarkup("Hi ⟦PERSON|Dr. Ada Quill|Ada Quill⟧, mail ⟦EMAIL|ada@example.com⟧.");
  assert.equal(doc.text, "Hi Dr. Ada Quill, mail ada@example.com.");
  assert.deepEqual(doc.spans.map((s) => doc.text.slice(s.start, s.end)), ["Ada Quill", "ada@example.com"]);
  assert.throws(() => parseMarkup("⟦PERSON|Ada|Bob⟧"), /not inside/);
});

test("regression floors: holdout and dev scores must not fall below what v0.1 measured", () => {
  // Floors sit just under measured numbers so a regression fails CI. They are NOT accuracy claims; see README.
  const holdout = evaluate(HOLDOUT);
  assert.ok(holdout.strict.ALL.precision >= 0.97, `holdout precision ${holdout.strict.ALL.precision}`);
  assert.ok(holdout.strict.ALL.recall >= 0.97, `holdout recall ${holdout.strict.ALL.recall}`);
  for (const t of ["EMAIL", "PHONE", "SSN", "CREDIT_CARD", "IBAN", "IP_ADDRESS", "API_KEY", "PRIVATE_KEY", "PASSWORD"] as const)
    assert.equal(holdout.overlap[t].recall, 1, `${t} holdout recall`);
  const dev = evaluate(devCorpus());
  assert.ok(dev.covered.rate >= 0.99, `dev coverage ${dev.covered.rate}`);
});

// ---- synthetic-data-only guard: every labeled value must come from a reserved, fictional or test-only range ----
const values = (type: string) =>
  [...HOLDOUT, ...devCorpus()].flatMap((line) => {
    const d = parseMarkup(line);
    return d.spans.filter((s) => s.type === type).map((s) => d.text.slice(s.start, s.end));
  });

test("corpus emails use reserved domains only (RFC 2606 / RFC 6761)", () => {
  for (const v of values("EMAIL")) assert.match(v.toLowerCase(), /@(?:[a-z0-9-]+\.)*(?:example(?:\.(?:com|org|net))?|test|invalid|localhost)$/, v);
});

// ACMA's published fiction mobile list: acma.gov.au/phone-numbers-use-tv-shows-films-and-creative-works (checked 2026-11-27)
const ACMA_MOBILES = new Set("570006 570156 570157 570158 570159 570110 570313 570737 571266 571491 571804 572549 572665 572983 573770 573087 574118 574632 575254 575789 576398 576801 577426 577644 578957 578148 578888 579212 579760 579455".split(" ").map((n) => `491${n}`));

test("corpus phones are in fictional ranges (NANP 555-01xx, Ofcom drama ranges, ACMA fiction list)", () => {
  for (const v of values("PHONE")) {
    const d = v.replace(/\D/g, "");
    const national = d.replace(/^(?:00)?(?:1|44|61)(?=\d{9,10}$)/, "").replace(/^0/, "");
    const ok =
      /555(?:01\d\d)$/.test(d) || // NANP 555-0100..0199
      /^2079460\d{3}$/.test(national) || // Ofcom London drama range 020 7946 0xxx
      /^7700900\d{3}$/.test(national) || // Ofcom mobile drama range 07700 900xxx
      ACMA_MOBILES.has(national) ||
      /^[2378](?:5550|7010)\d{4}$/.test(national); // ACMA geographic fiction ranges
    assert.ok(ok, `phone not in a fictional range: ${v}`);
  }
});

test("corpus SSNs are voided or structurally invalid (never issued)", () => {
  for (const v of values("SSN")) {
    const d = v.replace(/\D/g, "");
    assert.ok(["078051120", "219099999"].includes(d) || /^(?:9|000|666)/.test(d), `SSN may be real: ${v}`);
  }
});

test("corpus cards are published test numbers; IPs are private or documentation ranges", () => {
  const TEST_CARDS = new Set(["4111111111111111", "4242424242424242", "5555555555554444", "5105105105105100", "378282246310005", "371449635398431", "6011111111111117", "4000000000000002", "4012888888881881", "5200828282828210", "3530111333300000", "6011000990139424", "4000056655665556", "2223003122003222", "36227206271667"]);
  for (const v of values("CREDIT_CARD")) assert.ok(TEST_CARDS.has(v.replace(/\D/g, "")), `card not a known test number: ${v}`);
  for (const v of values("IP_ADDRESS")) {
    assert.ok(isIP(v), v);
    assert.match(v, /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8:|fd|fe80:)/i, `IP not private/doc: ${v}`);
  }
});
