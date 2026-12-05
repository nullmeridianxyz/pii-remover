/**
 * Independent evaluation on the ai4privacy "open-pii-masking-500k" validation split (CC BY 4.0,
 * https://huggingface.co/datasets/ai4privacy/open-pii-masking-500k-ai4privacy). The data is NOT
 * committed to this repo. Download it yourself:
 *
 *   curl -L -o test.jsonl https://huggingface.co/datasets/ai4privacy/open-pii-masking-500k-ai4privacy/resolve/main/data/validation/test.jsonl
 *   node --experimental-strip-types tools/eval-external.ts test.jsonl [--lang en] [--limit N] [--half even|odd]
 *
 * Tuning discipline: detector changes were developed against --half even only; report --half odd.
 *
 * Label mapping (theirs -> ours). Adjacent spans separated only by spaces/commas are merged:
 *   GIVENNAME/SURNAME -> PERSON, EMAIL -> EMAIL, TELEPHONENUM -> PHONE, CREDITCARDNUMBER -> CREDIT_CARD,
 *   SOCIALNUM -> SSN, BUILDINGNUM/STREET (+ adjacent CITY/ZIPCODE) -> ADDRESS.
 * All other labels are outside v1 scope. Our detections that overlap an out-of-scope label are not counted as
 * false positives (the text is PII either way); out-of-scope labels are reported as uncovered types.
 */
import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";
import { detect } from "../src/detect.ts";
import type { EntityType } from "../src/types.ts";
import { isCardNumber } from "../src/validate.ts";

interface Mask { label: string; start: number; end: number; value: string }
interface Gold { type: EntityType; start: number; end: number; value: string }

const MAP: Record<string, EntityType | "ADDR_PART" | "NAME_PART"> = {
  GIVENNAME: "NAME_PART", SURNAME: "NAME_PART", EMAIL: "EMAIL", TELEPHONENUM: "PHONE",
  CREDITCARDNUMBER: "CREDIT_CARD", SOCIALNUM: "SSN", BUILDINGNUM: "ADDR_PART", STREET: "ADDR_PART",
};

function goldSpans(text: string, masks: Mask[]): { gold: Gold[]; outOfScope: Mask[] } {
  const sorted = [...masks].sort((a, b) => a.start - b.start);
  const gold: Gold[] = [];
  const outOfScope: Mask[] = [];
  let i = 0;
  while (i < sorted.length) {
    const m = sorted[i];
    const kind = MAP[m.label];
    if (kind === "NAME_PART" || kind === "ADDR_PART") {
      let end = m.end;
      let j = i + 1;
      const joinable = kind === "NAME_PART" ? ["GIVENNAME", "SURNAME"] : ["BUILDINGNUM", "STREET", "CITY", "ZIPCODE", "STATE"];
      while (j < sorted.length && joinable.includes(sorted[j].label) && /^[\s,]*$/.test(text.slice(end, sorted[j].start))) {
        end = sorted[j].end;
        j += 1;
      }
      const type: EntityType = kind === "NAME_PART" ? "PERSON" : "ADDRESS";
      // A lone CITY/ZIP is not an address under our convention, but a span that started with a street part is.
      gold.push({ type, start: m.start, end, value: text.slice(m.start, end) });
      i = j;
      continue;
    }
    if (kind) gold.push({ type: kind, start: m.start, end: m.end, value: m.value });
    else outOfScope.push(m);
    i += 1;
  }
  return { gold, outOfScope };
}

const file = process.argv[2];
if (!file) {
  console.error("usage: eval-external.ts <test.jsonl> [--lang en] [--limit N]");
  process.exit(2);
}
const langIdx = process.argv.indexOf("--lang");
const lang = langIdx !== -1 ? process.argv[langIdx + 1] : "en";
const limitIdx = process.argv.indexOf("--limit");
const limit = limitIdx !== -1 ? Number(process.argv[limitIdx + 1]) : Infinity;
const halfIdx = process.argv.indexOf("--half");
const half = halfIdx !== -1 ? process.argv[halfIdx + 1] : "all";

const types: EntityType[] = ["PERSON", "EMAIL", "PHONE", "ADDRESS", "SSN", "CREDIT_CARD"];
const tally: Record<string, { strictTp: number; overlapTp: number; fn: number; fpStrict: number; fpOverlap: number; gold: number }> = {};
for (const t of [...types, "CREDIT_CARD(luhn-valid)", "SSN(US ddd-dd-dddd)"]) tally[t] = { strictTp: 0, overlapTp: 0, fn: 0, fpStrict: 0, fpOverlap: 0, gold: 0 };
const outOfScopeCounts: Record<string, number> = {};
let records = 0;
let chars = 0;
let ms = 0;

const rl = createInterface({ input: createReadStream(file), crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  const row = JSON.parse(line) as { source_text: string; privacy_mask: Mask[]; language: string; uid: number };
  if (lang !== "all" && row.language !== lang) continue;
  if (half === "even" && row.uid % 2 !== 0) continue;
  if (half === "odd" && row.uid % 2 !== 1) continue;
  if (records >= limit) break;
  records += 1;
  const text = row.source_text;
  chars += text.length;
  const { gold, outOfScope } = goldSpans(text, row.privacy_mask);
  for (const m of outOfScope) outOfScopeCounts[m.label] = (outOfScopeCounts[m.label] ?? 0) + 1;
  const t0 = performance.now();
  const pred = detect(text).filter((p) => types.includes(p.type));
  ms += performance.now() - t0;

  for (const kind of ["strict", "overlap"] as const) {
    const used = new Set<number>();
    for (const g of gold) {
      const idx = pred.findIndex((p, k) => !used.has(k) && p.type === g.type && (kind === "strict" ? p.start === g.start && p.end === g.end : p.start < g.end && g.start < p.end));
      const buckets = [g.type as string];
      if (g.type === "CREDIT_CARD" && isCardNumber(g.value)) buckets.push("CREDIT_CARD(luhn-valid)");
      if (g.type === "SSN" && /^\d{3}-\d{2}-\d{4}$/.test(g.value)) buckets.push("SSN(US ddd-dd-dddd)");
      for (const b of buckets) {
        if (kind === "strict") tally[b].gold += 1;
        if (idx >= 0) {
          if (kind === "strict") tally[b].strictTp += 1;
          else tally[b].overlapTp += 1;
        } else if (kind === "overlap") tally[b].fn += 1;
      }
      if (idx >= 0) used.add(idx);
    }
    pred.forEach((p, k) => {
      if (used.has(k)) return;
      if (outOfScope.some((m) => p.start < m.end && m.start < p.end)) return;
      if (kind === "overlap" && gold.some((g) => p.start < g.end && g.start < p.end)) {
        // overlaps a gold span of another type: count as FP for this type (wrong type)
      }
      if (kind === "strict") tally[p.type].fpStrict += 1;
      else tally[p.type].fpOverlap += 1;
    });
  }
}

const pct = (n: number, d: number) => (d === 0 ? "   n/a" : `${((n / d) * 100).toFixed(1)}%`.padStart(6));
console.log(`ai4privacy open-pii-masking-500k validation, language=${lang}, half=${half}: ${records} records, ${chars} chars, ${(ms / (chars / 1024)).toFixed(3)} ms/KB`);
console.log(`type                       gold   strict P strict R  overlap P overlap R`);
for (const [t, r] of Object.entries(tally)) {
  const sub = t.includes("(");
  console.log(
    `${t.padEnd(25)} ${String(r.gold).padStart(6)}   ${sub ? "     -" : pct(r.strictTp, r.strictTp + r.fpStrict)}   ${pct(r.strictTp, r.gold)}    ${sub ? "     -" : pct(r.overlapTp, r.overlapTp + r.fpOverlap)}    ${pct(r.overlapTp, r.gold)}`,
  );
}
console.log(`\nLabels in this data that v1 does not detect (not scored): ${Object.entries(outOfScopeCounts).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(", ")}`);
