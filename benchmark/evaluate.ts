import { detect } from "../src/detect.ts";
import { ENTITY_TYPES, type EntityType } from "../src/types.ts";
import { parseMarkup, type GoldSpan } from "./markup.ts";

export interface TypeScore {
  gold: number;
  predicted: number;
  tp: number;
  fp: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface EvalReport {
  records: number;
  characters: number;
  strict: Record<EntityType, TypeScore> & { ALL: TypeScore };
  overlap: Record<EntityType, TypeScore> & { ALL: TypeScore };
  /** Gold spans whose characters were all replaced by some detection, any type. "Did the value leave?" */
  covered: { gold: number; fullyCovered: number; rate: number };
  misses: Array<{ type: EntityType; text: string }>;
  falsePositives: Array<{ type: EntityType; text: string }>;
  msPerKb: number;
}

function score(tp: number, fp: number, fn: number): TypeScore {
  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  return { gold: tp + fn, predicted: tp + fp, tp, fp, fn, precision, recall, f1 };
}

export function evaluate(lines: string[]): EvalReport {
  const docs = lines.map(parseMarkup);
  const tally = {
    strict: new Map<EntityType, { tp: number; fp: number; fn: number }>(),
    overlap: new Map<EntityType, { tp: number; fp: number; fn: number }>(),
  };
  for (const kind of ["strict", "overlap"] as const) for (const type of ENTITY_TYPES) tally[kind].set(type, { tp: 0, fp: 0, fn: 0 });
  let covered = 0;
  let goldTotal = 0;
  let characters = 0;
  const misses: EvalReport["misses"] = [];
  const falsePositives: EvalReport["falsePositives"] = [];
  let elapsed = 0;

  for (const doc of docs) {
    characters += doc.text.length;
    const t0 = performance.now();
    const pred = detect(doc.text);
    elapsed += performance.now() - t0;

    for (const kind of ["strict", "overlap"] as const) {
      const used = new Set<number>();
      const matches = (g: GoldSpan, p: { type: EntityType; start: number; end: number }) =>
        g.type === p.type && (kind === "strict" ? g.start === p.start && g.end === p.end : g.start < p.end && p.start < g.end);
      for (const g of doc.spans) {
        const idx = pred.findIndex((p, i) => !used.has(i) && matches(g, p));
        const row = tally[kind].get(g.type)!;
        if (idx >= 0) {
          used.add(idx);
          row.tp += 1;
        } else {
          row.fn += 1;
          if (kind === "strict") misses.push({ type: g.type, text: doc.text.slice(g.start, g.end) });
        }
      }
      pred.forEach((p, i) => {
        if (used.has(i)) return;
        tally[kind].get(p.type)!.fp += 1;
        if (kind === "strict") falsePositives.push({ type: p.type, text: doc.text.slice(p.start, p.end) });
      });
    }
    for (const g of doc.spans) {
      goldTotal += 1;
      let ok = true;
      for (let c = g.start; c < g.end && ok; c += 1) {
        if (/\s/.test(doc.text[c])) continue;
        ok = pred.some((p) => p.start <= c && c < p.end);
      }
      if (ok) covered += 1;
    }
  }

  const build = (kind: "strict" | "overlap") => {
    const out = {} as Record<EntityType, TypeScore> & { ALL: TypeScore };
    let tp = 0;
    let fp = 0;
    let fn = 0;
    for (const type of ENTITY_TYPES) {
      const row = tally[kind].get(type)!;
      out[type] = score(row.tp, row.fp, row.fn);
      tp += row.tp;
      fp += row.fp;
      fn += row.fn;
    }
    out.ALL = score(tp, fp, fn);
    return out;
  };

  return {
    records: docs.length,
    characters,
    strict: build("strict"),
    overlap: build("overlap"),
    covered: { gold: goldTotal, fullyCovered: covered, rate: goldTotal ? covered / goldTotal : 1 },
    misses,
    falsePositives,
    msPerKb: characters ? elapsed / (characters / 1024) : 0,
  };
}
