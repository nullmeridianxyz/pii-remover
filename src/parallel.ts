import { availableParallelism } from "node:os";
import { StringDecoder } from "node:string_decoder";
import { Worker } from "node:worker_threads";
import { SurrogateGuard } from "./filter-stream.ts";
import { applyJsonlResult, scrubJsonLines, type JsonlJob, type JsonlResult } from "./jsonl.ts";
import { type BlockJob, type BlockOptions, BlockPipeline, type BlockResult, type EventMeta, scanBlock, Scrubber } from "./scrub.ts";

const WORKER_URL = new URL(`./scan-worker${import.meta.url.endsWith(".ts") ? ".ts" : ".js"}`, import.meta.url);

/**
 * CPUs - 1, capped at 4. The main thread numbers placeholders and writes the output, so it becomes the limit
 * at around 4 workers. Each worker also costs about 100-150 MB of RSS under load. Pass --workers to go higher.
 */
export function defaultWorkers(): number {
  return Math.max(1, Math.min(4, availableParallelism() - 1));
}

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
}

/** A fixed pool of detection workers. Each worker only finds spans; nothing is numbered or written there. */
export class ScanPool {
  readonly size: number;
  private readonly workers: Worker[] = [];
  private readonly load: number[] = [];
  private readonly pending = new Map<number, Pending & { worker: number }>();
  private nextId = 0;

  constructor(scrubber: Scrubber, size = defaultWorkers()) {
    this.size = size;
    const workerData = {
      config: scrubber.config,
      auditKey: scrubber.hasher.key,
      skipKeys: [...scrubber.skipKeys],
      scrubKeys: scrubber.scrubKeys,
    };
    for (let i = 0; i < size; i += 1) {
      const w = new Worker(WORKER_URL, { workerData, resourceLimits: process.env.PII_WORKER_HEAP_MB ? { maxOldGenerationSizeMb: Number(process.env.PII_WORKER_HEAP_MB) } : undefined });
      w.unref();
      w.on("message", (msg: { id: number; result?: unknown; error?: string }) => {
        const p = this.pending.get(msg.id);
        if (!p) return;
        this.pending.delete(msg.id);
        this.load[p.worker] -= 1;
        if (msg.error) p.reject(new Error(`scan worker failed: ${msg.error}`));
        else p.resolve(msg.result);
      });
      w.on("error", (error) => {
        for (const [id, p] of this.pending) if (p.worker === i) {
          this.pending.delete(id);
          p.reject(error);
        }
      });
      this.workers.push(w);
      this.load.push(0);
    }
  }

  private run<T>(kind: "text" | "jsonl", job: unknown): Promise<T> {
    let best = 0;
    for (let i = 1; i < this.size; i += 1) if (this.load[i] < this.load[best]) best = i;
    const id = this.nextId++;
    this.load[best] += 1;
    const promise = new Promise<T>((resolve, reject) => this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, worker: best }));
    this.workers[best].postMessage({ id, kind, job });
    return promise;
  }

  scan(job: BlockJob): Promise<BlockResult> {
    return this.run("text", job);
  }

  jsonl(job: JsonlJob): Promise<JsonlResult> {
    return this.run("jsonl", job);
  }

  async close(): Promise<void> {
    await Promise.all(this.workers.map((w) => w.terminate()));
  }
}

type Sink = (text: string) => void | Promise<void>;

export interface ParallelOptions extends BlockOptions {
  /** Omit to scan inline on this thread. */
  pool?: ScanPool;
  meta?: EventMeta;
  /** Max windows in flight (default 2 x pool size). Bounds memory. */
  inflight?: number;
}

function decode(decoder: StringDecoder, chunk: string | Uint8Array): string {
  return typeof chunk === "string" ? chunk : decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength));
}

/** Scrub a text stream with detection spread over the pool. Output order and placeholders match the inline stream. */
export async function scrubTextParallel(input: AsyncIterable<string | Uint8Array>, sink: Sink, scrubber: Scrubber, options: ParallelOptions = {}): Promise<void> {
  const pipe = new BlockPipeline(scrubber, options, options.meta);
  const decoder = new StringDecoder("utf8");
  const guard = new SurrogateGuard();
  const queue: Array<{ job: BlockJob; result: Promise<BlockResult> | BlockResult }> = [];
  const max = options.inflight ?? (options.pool ? options.pool.size * 2 : 1);
  const emit = async (text: string) => {
    const safe = guard.take(text);
    if (safe) {
      scrubber.stats.bytesOut += Buffer.byteLength(safe);
      await sink(safe);
    }
  };
  const drain = async () => {
    const head = queue.shift()!;
    await emit(pipe.apply(head.job, await head.result));
  };
  const dispatch = async (final: boolean) => {
    let job: BlockJob | null;
    while ((job = pipe.takeJob(final)) !== null) {
      let result: Promise<BlockResult> | BlockResult;
      if (options.pool) {
        const p = options.pool.scan(job);
        p.catch(() => {});
        result = p;
      } else result = scanBlock(scrubber, job);
      queue.push({ job, result });
      while (queue.length >= max) await drain();
    }
  };
  for await (const chunk of input) {
    scrubber.stats.bytesIn += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.byteLength;
    pipe.append(decode(decoder, chunk));
    await dispatch(false);
  }
  pipe.append(decoder.end());
  await dispatch(true);
  while (queue.length > 0) await drain();
  pipe.finish();
  const rest = guard.flush();
  if (rest) await emit(rest);
}

/** Scrub JSONL: each line's JSON strings are walked (invalid lines are scrubbed as text). Line order is kept. */
export async function scrubJsonlParallel(
  input: AsyncIterable<string | Uint8Array>,
  sink: Sink,
  scrubber: Scrubber,
  options: ParallelOptions & { jobBytes?: number } = {},
): Promise<void> {
  const decoder = new StringDecoder("utf8");
  const jobChars = options.jobBytes ?? 512 * 1024;
  const queue: Array<{ job: JsonlJob; result: Promise<JsonlResult> | JsonlResult }> = [];
  const max = options.inflight ?? (options.pool ? options.pool.size * 2 : 1);
  let carry = "";
  let lines: string[] = [];
  let size = 0;
  let lineNo = 1;
  let first = true;
  const drain = async () => {
    const head = queue.shift()!;
    const text = (first ? "" : "\n") + applyJsonlResult(scrubber, head.job, await head.result);
    first = false;
    scrubber.stats.bytesOut += Buffer.byteLength(text);
    await sink(text);
  };
  const flushJob = async () => {
    if (lines.length === 0) return;
    const job: JsonlJob = { lines, firstLine: lineNo };
    lineNo += lines.length;
    lines = [];
    size = 0;
    let result: Promise<JsonlResult> | JsonlResult;
    if (options.pool) {
      const p = options.pool.jsonl(job);
      p.catch(() => {});
      result = p;
    } else result = scrubJsonLines(scrubber, job);
    queue.push({ job, result });
    while (queue.length >= max) await drain();
  };
  const take = async (text: string, final: boolean) => {
    const parts = (carry + text).split("\n");
    // The last piece is an unfinished line, unless the input ended (then a trailing "" keeps the final newline).
    carry = final ? "" : parts.pop()!;
    for (const p of parts) {
      lines.push(p);
      size += p.length;
      if (size >= jobChars) await flushJob();
    }
  };
  for await (const chunk of input) {
    scrubber.stats.bytesIn += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.byteLength;
    await take(decode(decoder, chunk), false);
  }
  await take(decoder.end(), true);
  await flushJob();
  while (queue.length > 0) await drain();
}
