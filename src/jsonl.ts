import { type EventMeta, type Span, Scrubber } from "./scrub.ts";

export interface JsonlJob {
  lines: string[];
  /** 1-based number of lines[0]. */
  firstLine: number;
}

/** A redaction found in a worker, numbered on the main thread so placeholders stay consistent. */
export interface JsonlMark {
  span: Span;
  offset: number;
  length: number;
  meta: EventMeta;
}

export interface JsonlResult {
  text: string;
  marks: JsonlMark[];
  /** The job held private-use marker characters; the main thread must redo it inline. */
  fallback?: boolean;
}

const MARKER_RE = /[\uE000-\uE001]/;

/** Scrub one JSONL line: valid JSON has every string walked; anything else is scrubbed as text. */
export function scrubJsonLine(scrubber: Scrubber, line: string, lineNo: number): string {
  const cr = line.endsWith("\r");
  const body = cr ? line.slice(0, -1) : line;
  const first = body.trimStart()[0];
  let out: string | undefined;
  if (first === "{" || first === "[" || first === '"') {
    try {
      out = JSON.stringify(scrubber.scrubJson(JSON.parse(body), { line: lineNo }));
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
    }
  }
  if (out === undefined) out = body.trim().length === 0 ? body : scrubber.scrubText(body, { line: lineNo });
  return cr ? out + "\r" : out;
}

/** Records marks instead of numbering placeholders (worker side). */
class MarkingScrubber extends Scrubber {
  marks: JsonlMark[] = [];
  override replace(span: Span, offset: number, length: number, meta: EventMeta = {}): string {
    this.marks.push({ span, offset, length, meta: this.metaOf(meta) });
    return `\uE000${this.marks.length - 1}\uE001`;
  }
}

const marking = new WeakMap<Scrubber, MarkingScrubber>();

/** Worker: scrub a batch of lines with markers in place of placeholders. */
export function scrubJsonLines(scrubber: Scrubber, job: JsonlJob): JsonlResult {
  if (job.lines.some((l) => MARKER_RE.test(l))) return { text: "", marks: [], fallback: true };
  let m = marking.get(scrubber);
  if (!m) {
    m = new MarkingScrubber({ config: scrubber.config, hasher: scrubber.hasher, skipKeys: [...scrubber.skipKeys], scrubKeys: scrubber.scrubKeys });
    marking.set(scrubber, m);
  }
  m.marks = [];
  const text = job.lines.map((l, i) => scrubJsonLine(m, l, job.firstLine + i)).join("\n");
  return { text, marks: m.marks };
}

/** Main thread: number the marks in output order and emit their audit events. */
export function applyJsonlResult(scrubber: Scrubber, job: JsonlJob, result: JsonlResult): string {
  if (result.fallback) return job.lines.map((l, i) => scrubJsonLine(scrubber, l, job.firstLine + i)).join("\n");
  if (result.marks.length === 0) return result.text;
  return result.text.replace(/\uE000(\d+)\uE001/g, (_, i: string) => {
    const mark = result.marks[Number(i)];
    return scrubber.replace(mark.span, mark.offset, mark.length, mark.meta);
  });
}
