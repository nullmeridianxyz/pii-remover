/**
 * Streams N MiB of synthetic text through the filter and reports peak RSS.
 *   node --experimental-strip-types benchmark/memory.ts --mb 1100 [--workers 0|N] [--density 0.1]
 * --workers 0 uses the single-thread Transform; N > 0 uses the worker pool. Output is discarded.
 */
import { Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { parseArgs } from "node:util";
import { createScrubStream } from "../src/filter-stream.ts";
import { ScanPool, scrubTextParallel } from "../src/parallel.ts";
import { Scrubber } from "../src/scrub.ts";
import { syntheticStream } from "./synthetic.ts";

const { values } = parseArgs({ options: { mb: { type: "string" }, workers: { type: "string" }, density: { type: "string" } } });
const mb = Number(values.mb ?? 64);
const workers = Number(values.workers ?? 0);
const density = Number(values.density ?? 0.1);
const total = mb * 1024 * 1024;
const started = performance.now();
let outBytes = 0;
let redactions = 0;
let sampledPeak = 0;
const sampler = setInterval(() => (sampledPeak = Math.max(sampledPeak, process.memoryUsage.rss())), 50);
if (workers === 0) {
  const t = createScrubStream();
  await pipeline(syntheticStream(total, { density }), t, new Writable({ write(c: Buffer, _e, cb) { outBytes += c.length; cb(); } }));
  redactions = t.scrubber.stats.redactions;
} else {
  const scrubber = new Scrubber();
  const pool = new ScanPool(scrubber, workers);
  await scrubTextParallel(syntheticStream(total, { density }), (s) => { outBytes += s.length; }, scrubber, { pool });
  await pool.close();
  redactions = scrubber.stats.redactions;
}
clearInterval(sampler);
const seconds = (performance.now() - started) / 1000;
console.log(JSON.stringify({ mib: mb, workers, density, seconds: +seconds.toFixed(2), mibPerSec: +(mb / seconds).toFixed(2), maxRssMiB: +(process.resourceUsage().maxRSS / 1024).toFixed(1), redactions }));
