import { createReadStream, createWriteStream, type WriteStream } from "node:fs";
import { lstat, mkdir, open, readdir, rename, rm, stat } from "node:fs/promises";
import { basename, dirname, extname, join, relative, resolve, sep } from "node:path";
import { once } from "node:events";
import { defaultWorkers, ScanPool, scrubJsonlParallel, scrubTextParallel } from "./parallel.ts";
import { RedactionAuditLog } from "./redaction-audit.ts";
import { type BlockOptions, Hasher, Scrubber, type ScrubberOptions, ScrubStats, type ScrubSummary } from "./scrub.ts";

export interface BatchOptions extends ScrubberOptions, BlockOptions {
  /** Worker threads for detection (default: CPUs - 1). 0 or 1 scans inline. */
  workers?: number;
  /** Treat input as JSONL. "auto" (default) uses the .jsonl / .ndjson extension. */
  jsonl?: boolean | "auto";
  /** Write the JSONL audit log here. */
  auditPath?: string;
  /** Files scrubbed at the same time when the input is a directory (default 2 x workers). */
  concurrency?: number;
  stdin?: NodeJS.ReadableStream;
  stdout?: NodeJS.WritableStream;
}

const JSONL_EXT = new Set([".jsonl", ".ndjson"]);

async function isBinary(path: string): Promise<boolean> {
  const fh = await open(path, "r");
  try {
    const buf = Buffer.alloc(8192);
    const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
    return buf.subarray(0, bytesRead).includes(0);
  } finally {
    await fh.close();
  }
}

async function* walk(dir: string): AsyncGenerator<string> {
  const entries = await readdir(dir, { withFileTypes: true });
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) yield* walk(p);
    else if (e.isFile()) yield p;
  }
}

function writerFor(out: WriteStream | NodeJS.WritableStream) {
  return async (text: string) => {
    if (!out.write(text)) await once(out as WriteStream, "drain");
  };
}

/**
 * Scrub a file, a directory tree, or stdin ("-") to a file, a directory, or stdout ("-" / omitted).
 * Detection runs on worker threads; placeholders are numbered per file on the main thread.
 * Output is written to a temp file and renamed, so a failure never leaves a half-scrubbed file.
 * Binary files (NUL in the first 8 KiB) are skipped and counted in `skipped`.
 */
export async function scrubPath(input: string, output: string | undefined, options: BatchOptions = {}): Promise<ScrubSummary> {
  const stats = options.stats ?? new ScrubStats();
  const hasher = options.hasher ?? new Hasher(options.auditKey);
  const audit = options.auditPath ? new RedactionAuditLog(options.auditPath) : undefined;
  const onEvent = audit ? (options.onEvent ? (e: Parameters<typeof audit.write>[0]) => { audit.write(e); options.onEvent!(e); } : audit.write) : options.onEvent;
  const base = new Scrubber({ ...options, hasher, stats, onEvent });
  const workers = options.workers ?? defaultWorkers();
  const pool = workers > 1 ? new ScanPool(base, workers) : undefined;
  const fileScrubber = (source: string) => new Scrubber({ ...options, hasher, stats, onEvent, source });
  const isJsonl = (name: string) => (options.jsonl === undefined || options.jsonl === "auto" ? JSONL_EXT.has(extname(name).toLowerCase()) : options.jsonl);

  const one = async (src: AsyncIterable<string | Uint8Array>, sink: (t: string) => void | Promise<void>, name: string, jsonl: boolean) => {
    const scrubber = fileScrubber(name);
    stats.inputs += 1;
    if (jsonl) await scrubJsonlParallel(src, sink, scrubber, { pool, meta: { source: name } });
    else await scrubTextParallel(src, sink, scrubber, { ...options, pool, meta: { source: name } });
  };

  const fileToFile = async (from: string, to: string, name: string) => {
    if (await isBinary(from)) {
      stats.skipped += 1;
      return;
    }
    await mkdir(dirname(to), { recursive: true });
    const tmp = `${to}.pii-tmp-${process.pid}`;
    const out = createWriteStream(tmp);
    try {
      await one(createReadStream(from, { highWaterMark: 256 * 1024 }), writerFor(out), name, isJsonl(from));
      await new Promise<void>((res, rej) => {
        out.once("error", rej);
        out.end(res);
      });
      await rename(tmp, to);
    } catch (error) {
      out.destroy();
      await rm(tmp, { force: true });
      throw error;
    }
  };

  try {
    if (input === "-") {
      const stdout = options.stdout ?? process.stdout;
      const stdin = (options.stdin ?? process.stdin) as AsyncIterable<Uint8Array>;
      if (output && output !== "-") {
        const out = createWriteStream(output);
        await one(stdin, writerFor(out), "stdin", options.jsonl === true);
        await new Promise<void>((res) => out.end(res));
      } else await one(stdin, writerFor(stdout), "stdin", options.jsonl === true);
    } else {
      const info = await lstat(input);
      if (info.isDirectory()) {
        if (!output || output === "-") throw new Error("A directory input needs -o <output directory>.");
        const absIn = resolve(input);
        const absOut = resolve(output);
        if (absOut === absIn || absOut.startsWith(absIn + sep)) throw new Error("Output directory must not be inside the input directory.");
        await mkdir(absOut, { recursive: true });
        const limit = options.concurrency ?? Math.max(2, workers * 2);
        const running = new Set<Promise<void>>();
        let failure: unknown;
        for await (const file of walk(absIn)) {
          if (failure) break;
          const rel = relative(absIn, file);
          const task = fileToFile(file, join(absOut, rel), rel).catch((e) => {
            failure ??= e;
          });
          running.add(task);
          task.finally(() => running.delete(task));
          if (running.size >= limit) await Promise.race(running);
        }
        await Promise.all(running);
        if (failure) throw failure;
      } else if (info.isFile()) {
        if (!output || output === "-") {
          const stdout = options.stdout ?? process.stdout;
          if (await isBinary(input)) throw new Error("Input looks binary (NUL bytes); refusing to scrub it as text.");
          await one(createReadStream(input, { highWaterMark: 256 * 1024 }), writerFor(stdout), basename(input), isJsonl(input));
        } else {
          let to = output;
          try {
            if ((await stat(output)).isDirectory()) to = join(output, basename(input));
          } catch {
            // output does not exist yet: it is the file name
          }
          if (resolve(to) === resolve(input)) throw new Error("Output must differ from input.");
          if (await isBinary(input)) throw new Error("Input looks binary (NUL bytes); refusing to scrub it as text.");
          await fileToFile(input, to, basename(input));
        }
      } else throw new Error(`Not a file or directory: ${input}`);
    }
  } finally {
    await pool?.close();
  }
  const summary = stats.summary();
  await audit?.close(summary);
  return summary;
}
