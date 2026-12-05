import { ENTITY_TYPES } from "../src/types.ts";
import { devCorpus } from "./corpus.ts";
import { evaluate, type EvalReport } from "./evaluate.ts";
import { HOLDOUT } from "./holdout.ts";

const pct = (x: number) => `${(x * 100).toFixed(1)}%`.padStart(7);

function print(name: string, report: EvalReport, showErrors: boolean): void {
  console.log(`\n== ${name}: ${report.records} records, ${report.characters} chars, ${report.covered.gold} labeled values`);
  console.log(`type          gold  strict P  strict R  overlap P overlap R`);
  for (const type of [...ENTITY_TYPES, "ALL" as const]) {
    const s = report.strict[type];
    const o = report.overlap[type];
    if (type !== "ALL" && s.gold === 0 && s.predicted === 0) continue;
    console.log(`${type.padEnd(12)} ${String(s.gold).padStart(5)} ${pct(s.precision)}   ${pct(s.recall)}   ${pct(o.precision)}   ${pct(o.recall)}`);
  }
  console.log(`values fully replaced (any type): ${report.covered.fullyCovered}/${report.covered.gold} = ${pct(report.covered.rate).trim()}`);
  console.log(`detection speed: ${report.msPerKb.toFixed(3)} ms per KB`);
  if (showErrors) {
    for (const m of report.misses) console.log(`  MISS ${m.type}: ${JSON.stringify(m.text.length > 70 ? m.text.slice(0, 70) + "…" : m.text)}`);
    for (const f of report.falsePositives) console.log(`  FP   ${f.type}: ${JSON.stringify(f.text.length > 70 ? f.text.slice(0, 70) + "…" : f.text)}`);
  }
}

const which = process.argv.includes("--holdout") ? "holdout" : process.argv.includes("--dev") ? "dev" : "both";
const verbose = process.argv.includes("--errors");
const json = process.argv.includes("--json");

const results: Record<string, EvalReport> = {};
if (which !== "holdout") results.dev = evaluate(devCorpus());
if (which !== "dev") results.holdout = evaluate(HOLDOUT);

if (json) console.log(JSON.stringify(results, (k, v) => (k === "misses" || k === "falsePositives" ? undefined : v), 2));
else {
  console.log("NullMeridian PII Remover benchmark v0.1 (synthetic corpora; see README for what these numbers do and do not mean)");
  for (const [name, report] of Object.entries(results)) print(name, report, verbose);
}
