/**
 * Synthetic throughput and latency benchmark for active filtering.
 *   npm run bench:throughput -- [--mb 64] [--batch-mb 256] [--requests 2000] [--workers N]
 * Data comes from benchmark/synthetic.ts (dev-corpus fixtures + filler). Results are synthetic: they show
 * relative cost on this machine, not what your traffic will see.
 */
import { createServer, request, Agent } from "node:http";
import { cpus, loadavg, tmpdir } from "node:os";
import { mkdtempSync, rmSync, statSync, writeFileSync, createWriteStream } from "node:fs";
import { join } from "node:path";
import { Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { parseArgs } from "node:util";
import { startActiveProxy } from "../src/active-proxy.ts";
import { scrubPath } from "../src/batch.ts";
import { createScrubStream } from "../src/filter-stream.ts";
import { defaultWorkers } from "../src/parallel.ts";
import { devCorpus } from "./corpus.ts";
import { parseMarkup } from "./markup.ts";
import { syntheticStream, syntheticText } from "./synthetic.ts";

const { values } = parseArgs({ options: { mb: { type: "string" }, "batch-mb": { type: "string" }, requests: { type: "string" }, workers: { type: "string" }, only: { type: "string" } } });
const MB = Number(values.mb ?? 64);
const BATCH_MB = Number(values["batch-mb"] ?? 256);
const REQUESTS = Number(values.requests ?? 2000);
const WORKERS = values.workers ? Number(values.workers) : defaultWorkers();
const only = values.only?.split(",");
const want = (k: string) => !only || only.includes(k);
const out: Record<string, unknown> = {
  node: process.version,
  cpu: cpus()[0]?.model,
  cores: cpus().length,
  loadavgStart: loadavg().map((x) => +x.toFixed(2)),
};

async function streamBench(density: number) {
  const t = createScrubStream();
  const t0 = performance.now();
  let bytes = 0;
  await pipeline(syntheticStream(MB << 20, { density }), t, new Writable({ write(c: Buffer, _e, cb) { bytes += c.length; cb(); } }));
  const s = (performance.now() - t0) / 1000;
  return { mib: MB, density, seconds: +s.toFixed(2), mibPerSec: +(MB / s).toFixed(2), redactions: t.scrubber.stats.redactions, outMiB: +(bytes / 2 ** 20).toFixed(1) };
}

async function batchBench(dir: string, workers: number, jsonl: boolean) {
  const file = join(dir, jsonl ? "in.jsonl" : "in.txt");
  if (!statSafe(file)) {
    const ws = createWriteStream(file);
    if (jsonl) {
      const lines = syntheticText(1 << 20).split("\n").filter(Boolean);
      let written = 0;
      let i = 0;
      while (written < BATCH_MB << 20) {
        const chunk = lines.slice(0, 200).map((l) => JSON.stringify({ id: i++, role: "user", content: l, meta: { source: "synthetic" } })).join("\n") + "\n";
        lines.push(...lines.splice(0, 200));
        written += Buffer.byteLength(chunk);
        if (!ws.write(chunk)) await new Promise((r) => ws.once("drain", r));
      }
    } else {
      for await (const b of syntheticStream(BATCH_MB << 20)) if (!ws.write(b)) await new Promise((r) => ws.once("drain", r));
    }
    await new Promise<void>((r) => ws.end(r));
  }
  const size = statSync(file).size / 2 ** 20;
  const t0 = performance.now();
  const summary = await scrubPath(file, join(dir, jsonl ? "out.jsonl" : "out.txt"), { workers });
  const s = (performance.now() - t0) / 1000;
  return { mib: +size.toFixed(1), jsonl, workers, seconds: +s.toFixed(2), mibPerSec: +(size / s).toFixed(2), redactions: summary.redactions };
}

function statSafe(p: string) {
  try {
    return statSync(p);
  } catch {
    return undefined;
  }
}

const pct = (xs: number[], p: number) => {
  const s = [...xs].sort((a, b) => a - b);
  return +s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))].toFixed(3);
};

async function proxyBench(payloadBytes: number) {
  const upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", () => r()));
  const up = upstream.address() as { port: number };
  const proxy = await startActiveProxy({ target: `http://127.0.0.1:${up.port}`, port: 0 });
  // Private-key records are left out: the proxy refuses them (422), which would measure the refusal path.
  const records = devCorpus(400).map((l) => parseMarkup(l).text).filter((t) => !t.includes("PRIVATE KEY"));
  const filler = syntheticText(256 * 1024, { density: 0 }).split("\n");
  // A chat payload of about payloadBytes: ~10% fixture records, rest filler (as in the stream benchmark).
  const messages: Array<{ role: string; content: string }> = [{ role: "system", content: "You are a support agent." }];
  let size = 0;
  for (let i = 0; size < payloadBytes; i += 1) {
    const content = i % 10 === 0 ? records[i % records.length] : filler[i % filler.length];
    messages.push({ role: i % 2 ? "assistant" : "user", content });
    size += content.length + 30;
  }
  const body = JSON.stringify({ model: "gpt-4o-mini", messages });
  const agent = new Agent({ keepAlive: true, maxSockets: 1 });
  const once = (port: number) =>
    new Promise<{ ms: number; scrub: number }>((resolve, reject) => {
      const t0 = process.hrtime.bigint();
      const req = request({ hostname: "127.0.0.1", port, path: "/v1/chat/completions", method: "POST", agent, headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) } }, (res) => {
        if (res.statusCode !== 200) reject(new Error(`status ${res.statusCode}`));
        res.resume();
        res.on("end", () => resolve({ ms: Number(process.hrtime.bigint() - t0) / 1e6, scrub: Number(res.headers["x-pii-scrub-ms"] ?? NaN) }));
      });
      req.on("error", reject);
      req.end(body);
    });
  const run = async (port: number) => {
    for (let i = 0; i < 200; i += 1) await once(port); // warm-up
    const ms: number[] = [];
    const scrub: number[] = [];
    for (let i = 0; i < REQUESTS; i += 1) {
      const r = await once(port);
      ms.push(r.ms);
      scrub.push(r.scrub);
    }
    return { ms, scrub };
  };
  const direct = await run(up.port);
  const viaProxy = await run(proxy.port);
  agent.destroy();
  await proxy.close();
  upstream.close();
  return {
    payloadBytes: Buffer.byteLength(body),
    requests: REQUESTS,
    redactionsPerRequest: Math.round(proxy.stats.redactions / proxy.stats.inputs),
    directMs: { p50: pct(direct.ms, 50), p99: pct(direct.ms, 99) },
    proxiedMs: { p50: pct(viaProxy.ms, 50), p99: pct(viaProxy.ms, 99) },
    // Difference of percentiles (proxied p50 - direct p50, proxied p99 - direct p99), not a per-request delta.
    addedMs: { p50: +(pct(viaProxy.ms, 50) - pct(direct.ms, 50)).toFixed(3), p99: +(pct(viaProxy.ms, 99) - pct(direct.ms, 99)).toFixed(3) },
    scrubOnlyMs: { p50: pct(viaProxy.scrub, 50), p99: pct(viaProxy.scrub, 99) },
  };
}

if (want("stream")) {
  out.stream10 = await streamBench(0.1);
  out.stream100 = await streamBench(1);
  out.stream0 = await streamBench(0);
}
if (want("batch")) {
  const dir = mkdtempSync(join(tmpdir(), "pii-bench-"));
  try {
    out.batchText1 = await batchBench(dir, 1, false);
    out.batchText = await batchBench(dir, WORKERS, false);
    out.batchJsonl = await batchBench(dir, WORKERS, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
if (want("proxy")) {
  out.proxy2k = await proxyBench(2 * 1024);
  out.proxy64k = await proxyBench(64 * 1024);
}
out.loadavgEnd = loadavg().map((x) => +x.toFixed(2));
writeFileSync(1, JSON.stringify(out, null, 2) + "\n");
