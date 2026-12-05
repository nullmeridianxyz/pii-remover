import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { detect } from "../src/detect.ts";

// Open-source hygiene (.internal is ICANN-reserved for private use): nothing committed may contain a real-looking secret or a non-reserved email address.
const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], { encoding: "utf8" })
  .split("\n")
  .filter((f) => f && !f.endsWith(".tgz"));

test("no tracked file contains an API key, private key, or credential literal", () => {
  const hits: string[] = [];
  for (const f of files) {
    const text = readFileSync(f, "utf8");
    for (const d of detect(text)) {
      // A generator template such as `-----BEGIN ... KEY-----\n${fakeChars(...)}` holds no key material.
      if (d.value.includes("${")) continue;
      if (d.type === "API_KEY" || d.type === "PRIVATE_KEY") hits.push(`${f}: ${d.type} ${d.value.slice(0, 12)}…`);
    }
  }
  assert.deepEqual(hits, [], "fake secrets must be generated at runtime by benchmark/fake.ts, never committed");
});

test("every email address in the repo uses a reserved domain", () => {
  const bad: string[] = [];
  for (const f of files) {
    for (const m of readFileSync(f, "utf8").matchAll(/[\w.+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi)) {
      if (!/(?:^|\.)(?:example(?:\.(?:com|org|net))?|test|invalid|localhost|internal|nullmeridian\.local)$/i.test(m[1])) bad.push(`${f}: ${m[0]}`);
    }
  }
  assert.deepEqual(bad, []);
});
