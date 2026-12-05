import type { EntityType } from "../src/types.ts";

export interface GoldSpan {
  type: EntityType;
  start: number;
  end: number;
}

export interface LabeledText {
  text: string;
  spans: GoldSpan[];
}

/** Parse ⟦TYPE|value⟧ or ⟦TYPE|display|labeledPart⟧ markup into text plus gold spans. */
export function parseMarkup(line: string): LabeledText {
  let text = "";
  const spans: GoldSpan[] = [];
  const re = /⟦([A-Z_]+)\|([^⟧]*)⟧/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line)) !== null) {
    text += line.slice(last, m.index);
    const parts = m[2].split("|");
    const display = parts[0];
    const labeled = parts[1] ?? display;
    const offset = display.indexOf(labeled);
    if (offset < 0) throw new Error(`Labeled part "${labeled}" not inside "${display}"`);
    const start = text.length + offset;
    spans.push({ type: m[1] as EntityType, start, end: start + labeled.length });
    text += display;
    last = m.index + m[0].length;
  }
  text += line.slice(last);
  return { text, spans };
}

export const tag = (type: EntityType, value: string): string => `⟦${type}|${value}⟧`;
