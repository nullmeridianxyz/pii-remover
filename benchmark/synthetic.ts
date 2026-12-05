/**
 * Synthetic load for throughput and memory runs. Built only from the dev-corpus fixtures (reserved
 * example domains, fiction phone ranges, voided SSNs, test cards, example IBANs, documentation IPs,
 * runtime-generated filler keys) plus neutral filler prose. No real-looking personal data.
 */
import { devCorpus } from "./corpus.ts";
import { rng } from "./fake.ts";
import { parseMarkup } from "./markup.ts";

const FILLER =
  "the a of and to in is for on that with as it was at by from this be are or an we will can our system request service build release error retry queue worker latency cache deploy config value result status update record batch pipeline shard index report".split(" ");

/**
 * About `bytes` of text where a `density` share of lines (default 0.1) are PII-bearing fixture records and the rest
 * are filler sentences (some with numbers, ids and timings, which exercise the false-positive paths).
 */
export function syntheticText(bytes: number, options: { density?: number; seed?: number } = {}): string {
  const density = options.density ?? 0.1;
  const r = rng(options.seed ?? 20261128);
  const records = devCorpus(400).map((l) => parseMarkup(l).text);
  const lines: string[] = [];
  let size = 0;
  while (size < bytes) {
    let line: string;
    if (r() < density) line = records[Math.floor(r() * records.length)];
    else {
      const n = 8 + Math.floor(r() * 14);
      const w: string[] = [];
      for (let i = 0; i < n; i += 1) w.push(FILLER[Math.floor(r() * FILLER.length)]);
      w[0] = w[0][0].toUpperCase() + w[0].slice(1);
      const tail = r() < 0.3 ? ` took ${Math.floor(r() * 900)} ms (req ${Math.floor(r() * 1e8).toString(16)}).` : ".";
      line = w.join(" ") + tail;
    }
    lines.push(line);
    size += Buffer.byteLength(line) + 1;
  }
  return lines.join("\n") + "\n";
}

/**
 * A stream of `totalBytes` built from one synthetic block, with a unique fixture-style email per line group
 * (user<n>@example.com) so the placeholder table keeps growing up to its LRU bound.
 */
export async function* syntheticStream(totalBytes: number, options: { density?: number; chunk?: number } = {}): AsyncGenerator<Buffer> {
  const block = syntheticText(1 << 20, { density: options.density });
  const chunk = options.chunk ?? 64 * 1024;
  let sent = 0;
  let n = 0;
  while (sent < totalBytes) {
    const unique = Array.from({ length: 64 }, () => `ticket ${n} from user${n++}@example.com`).join("\n") + "\n";
    const buf = Buffer.from(block + unique);
    for (let i = 0; i < buf.length && sent < totalBytes; i += chunk) {
      const piece = buf.subarray(i, Math.min(buf.length, i + chunk, i + (totalBytes - sent)));
      sent += piece.length;
      yield piece;
    }
  }
}
