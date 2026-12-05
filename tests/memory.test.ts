import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { join } from "node:path";
import { test } from "node:test";

// Constant memory: stream more text than the V8 heap is allowed to hold. If the filter buffered its input,
// the child would die with "heap out of memory". Scale up with PII_MEMORY_TEST_MB (e.g. 1100 for a 1 GB+ run).
const SCRIPT = join(import.meta.dirname, "..", "benchmark", "memory.ts");
const big = Number(process.env.PII_MEMORY_TEST_MB ?? 0);

function runMemory(mb: number, workers: number, heapMb: number): Promise<{ mib: number; maxRssMiB: number; redactions: number }> {
  return new Promise((resolve, reject) => {
    execFile(
      process.execPath,
      [`--max-old-space-size=${heapMb}`, "--experimental-strip-types", "--no-warnings", SCRIPT, "--mb", String(mb), "--workers", String(workers)],
      { maxBuffer: 1 << 20, timeout: 600_000 },
      (error, stdout, stderr) => (error ? reject(new Error(`${error.message}\n${stderr.slice(-500)}`)) : resolve(JSON.parse(stdout.trim().split("\n").at(-1)!))),
    );
  });
}

test("memory: 48 MiB through the single-thread Transform with a 40 MiB heap cap", { timeout: 600_000 }, async () => {
  const r = await runMemory(big || 48, 0, 40);
  assert.equal(r.mib, big || 48);
  assert.ok(r.redactions > 50_000, `redactions ${r.redactions}`);
});

test("memory: 96 MiB through the worker pool with a 64 MiB heap cap per thread", { timeout: 600_000 }, async () => {
  const r = await runMemory(big || 96, 2, 64);
  assert.equal(r.mib, big || 96);
  assert.ok(r.redactions > 100_000, `redactions ${r.redactions}`);
});
