import { MAX_PLACEHOLDER_LENGTH, type Vault } from "./vault.ts";

/**
 * Restores placeholders in text that arrives in pieces. A placeholder can be split across chunks
 * ("[EMA" + "IL_1]"), so a possible partial placeholder at the end of a chunk is held back until
 * the next chunk or flush().
 */
export class StreamRestorer {
  private pending = "";
  private readonly vault: Vault;

  constructor(vault: Vault) {
    this.vault = vault;
  }

  push(chunk: string): string {
    const text = this.pending + chunk;
    const open = text.lastIndexOf("[");
    if (open !== -1 && text.indexOf("]", open) === -1) {
      const tail = text.slice(open);
      if (tail.length <= MAX_PLACEHOLDER_LENGTH && /^\[[A-Z_]*\d*$/.test(tail)) {
        this.pending = tail;
        return this.vault.restore(text.slice(0, open));
      }
    }
    this.pending = "";
    return this.vault.restore(text);
  }

  flush(): string {
    const rest = this.pending;
    this.pending = "";
    return this.vault.restore(rest);
  }

  get holding(): boolean {
    return this.pending.length > 0;
  }
}

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/**
 * Restores placeholders inside an OpenAI-style SSE stream (chat completions or responses).
 * Every string field in each event is restored. Each field path keeps its own restorer, so a
 * placeholder split across deltas is joined. Held text is released before the stream ends.
 */
export class SseRestorer {
  private buffer = "";
  private readonly vault: Vault;
  private readonly restorers = new Map<string, StreamRestorer>();
  private readonly lastEvent = new Map<string, { event: Json; path: Array<string | number> }>();

  constructor(vault: Vault) {
    this.vault = vault;
  }

  /** Feed raw bytes-as-text; returns SSE text safe to forward. */
  push(chunk: string): string {
    this.buffer += chunk;
    let out = "";
    let sep: number;
    while ((sep = this.buffer.search(/\r?\n\r?\n/)) !== -1) {
      const match = this.buffer.slice(sep).match(/^\r?\n\r?\n/)!;
      const raw = this.buffer.slice(0, sep);
      this.buffer = this.buffer.slice(sep + match[0].length);
      out += this.event(raw);
    }
    return out;
  }

  /** Call at end of stream. Emits any held text and any unterminated trailing event. */
  end(): string {
    let out = "";
    if (this.buffer.trim()) out += this.event(this.buffer);
    this.buffer = "";
    out += this.releaseHeld();
    return out;
  }

  private event(raw: string): string {
    const lines = raw.split(/\r?\n/);
    const dataLines = lines.filter((l) => l.startsWith("data:"));
    if (dataLines.length === 0) return raw + "\n\n";
    const data = dataLines.map((l) => l.slice(5).replace(/^ /, "")).join("\n");
    if (data.trim() === "[DONE]") return this.releaseHeld() + raw + "\n\n";
    let parsed: Json;
    try {
      parsed = JSON.parse(data) as Json;
    } catch {
      return this.vault.restore(raw) + "\n\n";
    }
    const restored = this.walk(parsed, [], parsed);
    const other = lines.filter((l) => !l.startsWith("data:"));
    return [...other, `data: ${JSON.stringify(restored)}`].join("\n") + "\n\n";
  }

  private keyFor(root: Json, path: Array<string | number>): string {
    const scope: string[] = [];
    if (root && typeof root === "object" && !Array.isArray(root)) {
      for (const k of ["item_id", "output_index", "content_index"]) if (k in root) scope.push(`${k}=${String(root[k])}`);
    }
    return scope.join(",") + "|" + path.join(".");
  }

  private walk(value: Json, path: Array<string | number>, root: Json): Json {
    if (typeof value === "string") {
      const key = this.keyFor(root, path);
      let r = this.restorers.get(key);
      if (!r) {
        r = new StreamRestorer(this.vault);
        this.restorers.set(key, r);
      }
      this.lastEvent.set(key, { event: root, path });
      return r.push(value);
    }
    if (Array.isArray(value)) {
      return value.map((item, i) => {
        const id = item && typeof item === "object" && !Array.isArray(item) && typeof item.index === "number" ? `i${item.index}` : i;
        return this.walk(item, [...path, id], root);
      });
    }
    if (value && typeof value === "object") {
      const out: { [key: string]: Json } = {};
      for (const [k, v] of Object.entries(value)) out[k] = this.walk(v, [...path, k], root);
      return out;
    }
    return value;
  }

  /** Emit one synthetic event per field that still holds text, cloned from that field's last event. */
  private releaseHeld(): string {
    let out = "";
    for (const [key, restorer] of this.restorers) {
      if (!restorer.holding) continue;
      const last = this.lastEvent.get(key);
      const text = restorer.flush();
      if (!last) continue;
      const clone = blankStrings(JSON.parse(JSON.stringify(last.event)) as Json, last.path);
      setAt(clone, last.path, text);
      out += `data: ${JSON.stringify(clone)}\n\n`;
    }
    return out;
  }
}

/** In a cloned delta event, clear other text fields so the synthetic event carries only the held text. */
function blankStrings(value: Json, keep: Array<string | number>, path: Array<string | number> = []): Json {
  if (typeof value === "string") {
    const isDeltaText = path.some((p) => p === "delta" || p === "content" || p === "arguments" || p === "text");
    return isDeltaText && path.join(".") !== keep.join(".") ? "" : value;
  }
  if (Array.isArray(value)) return value.map((v, i) => blankStrings(v, keep, [...path, keepIndex(keep, path.length, i, v)]));
  if (value && typeof value === "object") {
    const out: { [key: string]: Json } = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === "finish_reason" || k === "usage") out[k] = null;
      else out[k] = blankStrings(v, keep, [...path, k]);
    }
    return out;
  }
  return value;
}

function keepIndex(_keep: Array<string | number>, _depth: number, i: number, v: Json): string | number {
  return v && typeof v === "object" && !Array.isArray(v) && typeof v.index === "number" ? `i${v.index}` : i;
}

function setAt(root: Json, path: Array<string | number>, text: string): void {
  let node: Json = root;
  for (let i = 0; i < path.length - 1; i += 1) {
    const p = path[i];
    if (Array.isArray(node)) {
      node = typeof p === "string" && p.startsWith("i") ? node.find((x) => x && typeof x === "object" && !Array.isArray(x) && x.index === Number(p.slice(1))) ?? null : node[p as number];
    } else if (node && typeof node === "object") node = node[p as string];
    if (node === null || node === undefined) return;
  }
  const lastKey = path[path.length - 1];
  if (Array.isArray(node)) {
    if (typeof lastKey === "number") node[lastKey] = text;
  } else if (node && typeof node === "object") node[lastKey as string] = text;
}
