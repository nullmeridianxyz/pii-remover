import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { promisify } from "node:util";
import { devCorpus } from "../benchmark/corpus.ts";
import { fake } from "../benchmark/fake.ts";
import { parseMarkup } from "../benchmark/markup.ts";
import { scrubPath } from "../src/batch.ts";
import { Hasher, Scrubber } from "../src/scrub.ts";

const run = promisify(execFile);
const dir = mkdtempSync(join(tmpdir(), "pii-batch-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const CLI = join(import.meta.dirname, "..", "src", "cli.ts");
const node = (args: string[], input?: string) =>
  new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
    const child = execFile(process.execPath, ["--experimental-strip-types", "--no-warnings", CLI, ...args], { maxBuffer: 64 << 20 }, (error, stdout, stderr) =>
      resolve({ code: error ? ((error as { code?: number }).code ?? 1) : 0, stdout, stderr }),
    );
    if (input !== undefined) child.stdin!.end(input);
  });

const corpusText = () => devCorpus(400).map((l) => parseMarkup(l).text).join("\n") + "\n";
// Every raw value in the dev corpus, to prove none survives.
const rawValues = () => [...new Set(devCorpus(400).flatMap((l) => { const d = parseMarkup(l); return d.spans.map((s) => d.text.slice(s.start, s.end)); }))];

test("batch: directory tree is mirrored, text and JSONL scrubbed, binaries skipped, parallel output equals inline", async () => {
  const input = join(dir, "in");
  mkdirSync(join(input, "nested"), { recursive: true });
  let big = corpusText();
  while (big.length < 1_500_000) big += big;
  writeFileSync(join(input, "big.txt"), big);
  writeFileSync(join(input, "nested", "chat.jsonl"), devCorpus(60).map((l, i) => JSON.stringify({ i, role: "user", content: parseMarkup(l).text, name: "Laura Bennett" })).join("\n") + "\nnot json, mail laura.bennett@example.com\n");
  writeFileSync(join(input, "nested", "image.bin"), Buffer.from([0x89, 0x50, 0x00, 0x01]));
  const hasher = new Hasher("fixed-test-key");
  const summary = await scrubPath(input, join(dir, "out"), { hasher, workers: 3, auditPath: join(dir, "audit.jsonl") });
  assert.equal(summary.inputs, 2);
  assert.equal(summary.skipped, 1);
  assert.ok(!existsSync(join(dir, "out", "nested", "image.bin")));

  const outBig = readFileSync(join(dir, "out", "big.txt"), "utf8");
  assert.equal(outBig, new Scrubber({ hasher }).scrubText(big), "parallel block scan gives the same bytes as one inline pass");
  for (const v of rawValues()) assert.ok(!outBig.includes(v), `raw value survived: ${v.slice(0, 6)}…`);

  const lines = readFileSync(join(dir, "out", "nested", "chat.jsonl"), "utf8").split("\n");
  assert.equal(lines.length, 62);
  assert.equal(lines.at(-1), "");
  assert.match(lines.at(-2)!, /^not json, mail \[EMAIL_\d+\]$/);
  const first = JSON.parse(lines[0]);
  assert.equal(first.role, "user");
  assert.match(first.name, /^\[PERSON_\d\]$/);
  assert.match(first.content, /\[PERSON_\d\].*\[EMAIL_1\]/);
  assert.equal(JSON.parse(lines[5]).name, first.name, "placeholders are stable within a file");
});

test("batch: inline (workers=1) and parallel JSONL outputs are identical", async () => {
  const file = join(dir, "x.jsonl");
  const rows = devCorpus(800, 3).map((l, i) => JSON.stringify({ id: i, text: parseMarkup(l).text, meta: { owner: "Carlos Ruiz", tags: ["a", "laura.bennett@example.com"] } }));
  writeFileSync(file, rows.join("\n"));
  const hasher = new Hasher("k2");
  await scrubPath(file, join(dir, "x1.jsonl"), { hasher, workers: 1 });
  await scrubPath(file, join(dir, "x4.jsonl"), { hasher, workers: 4 });
  const a = readFileSync(join(dir, "x1.jsonl"), "utf8");
  assert.equal(a, readFileSync(join(dir, "x4.jsonl"), "utf8"));
  assert.equal(a.split("\n").length, 800);
  assert.ok(!a.includes("Carlos Ruiz") && !a.includes("laura.bennett@example.com"));
});

test("audit log: one line per redaction with type, offset, length, rule, hash, and a summary; never a raw value", async () => {
  const text = `Ship to 742 Evergreen Terrace, Springfield, OR 97477. Card 4111 1111 1111 1111. Key ${fake.stripe(4)}. Mail laura.bennett@example.com.\n`;
  const file = join(dir, "a.txt");
  writeFileSync(file, text.repeat(5));
  const auditPath = join(dir, "a-audit.jsonl");
  const summary = await scrubPath(file, join(dir, "a-out.txt"), { auditPath, workers: 1 });
  const raw = readFileSync(auditPath, "utf8");
  const lines = raw.trim().split("\n").map((l) => JSON.parse(l));
  const events = lines.filter((l) => !l.summary);
  assert.equal(events.length, summary.redactions);
  assert.equal(events.length, 20);
  assert.deepEqual(lines.at(-1).summary.byType, { ADDRESS: 5, CREDIT_CARD: 5, API_KEY: 5, EMAIL: 5 });
  const bytes = Buffer.from(text.repeat(5));
  for (const e of events) {
    assert.deepEqual(Object.keys(e).sort(), ["action", "hash", "length", "offset", "placeholder", "rule", "source", "type"]);
    assert.match(e.hash, /^[0-9a-f]{32}$/);
    assert.equal(e.source, "a.txt");
    // offset/length point at the original bytes
    const value = bytes.subarray(e.offset, e.offset + e.length).toString();
    assert.ok(value.length > 0 && !value.includes(" Card"), `${e.type} span looks wrong`);
  }
  assert.equal(new Set(events.filter((e) => e.type === "EMAIL").map((e) => e.hash)).size, 1, "same value, same hash");
  for (const secret of ["742 Evergreen", "4111", "laura.bennett", fake.stripe(4), "example.com"]) assert.ok(!raw.includes(secret), "audit log holds no raw value");
  if (process.platform !== "win32") assert.equal((await import("node:fs")).statSync(auditPath).mode & 0o777, 0o600);
});

test("audit hash is keyed: same key correlates across runs, a different key does not", () => {
  const a = new Hasher("one").hash("EMAIL", "laura.bennett@example.com");
  assert.equal(a, new Hasher("one").hash("EMAIL", "LAURA.BENNETT@example.com"));
  assert.notEqual(a, new Hasher("two").hash("EMAIL", "laura.bennett@example.com"));
  assert.notEqual(new Hasher().hash("SSN", "078-05-1120"), new Hasher().hash("SSN", "078-05-1120"), "random per-run key by default");
});

test("CLI: scrub stdin to stdout, with a counts-only summary on stderr", async () => {
  const r = await node(["scrub", "-", "--workers", "1"], "Call Laura Bennett at (206) 555-0142 today.\n");
  assert.equal(r.code, 0);
  assert.equal(r.stdout, "Call [PERSON_1] at [PHONE_1] today.\n");
  const { summary } = JSON.parse(r.stderr.trim());
  assert.deepEqual(summary.byType, { PERSON: 1, PHONE: 1 });
  assert.ok(!r.stderr.includes("555"));
});

test("CLI: scrub a file with -o, JSONL by extension, and a directory", async () => {
  const f = join(dir, "c.jsonl");
  writeFileSync(f, `{"msg":"ssn 078-05-1120","password":"Winter#2026"}\n`);
  const r = await node(["scrub", f, "-o", join(dir, "c-out.jsonl"), "--audit", join(dir, "c-audit.jsonl")]);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(readFileSync(join(dir, "c-out.jsonl"), "utf8"), `{"msg":"ssn [SSN_1]","password":"[PASSWORD]"}\n`);
  const d = await node(["scrub", join(dir, "in"), "-o", join(dir, "out-cli"), "--workers", "2"]);
  assert.equal(d.code, 0, d.stderr);
  assert.ok(existsSync(join(dir, "out-cli", "nested", "chat.jsonl")));
});

test("CLI: --fail-on-block exits 3 and leaves no output file", async () => {
  const f = join(dir, "k.txt");
  writeFileSync(f, `deploy key:\n${fake.pem(77)}\n`);
  const out = join(dir, "k-out.txt");
  const r = await node(["scrub", f, "-o", out, "--fail-on-block", "--workers", "1"]);
  assert.equal(r.code, 3);
  assert.ok(!existsSync(out));
  const ok = await node(["scrub", f, "-o", out, "--workers", "1"]);
  assert.equal(ok.code, 0);
  assert.equal(readFileSync(out, "utf8"), "deploy key:\n[PRIVATE_KEY]\n");
});

test("CLI: refuses to write a directory into itself", async () => {
  const r = await node(["scrub", join(dir, "in"), "-o", join(dir, "in", "o")]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /must not be inside/);
  void run;
});
