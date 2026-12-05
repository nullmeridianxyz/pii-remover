// Emits plain JavaScript to lib/ so the packed package runs from node_modules (Node will not strip types there).
// Zero dependencies: uses Node's built-in type stripper. Type annotations are erased, never transformed.
import { chmodSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { join } from "node:path";

const SRC = "src";
const OUT = "lib";
rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });

let count = 0;
for (const file of readdirSync(SRC).filter((f) => f.endsWith(".ts"))) {
  const source = readFileSync(join(SRC, file), "utf8");
  let js = stripTypeScriptTypes(source, { mode: "strip" });
  // Relative .ts specifiers -> .js (static imports, re-exports, and dynamic import()).
  js = js.replace(/((?:from|import)\s*\(?\s*["'])(\.{1,2}\/[^"']+)\.ts(["'])/g, "$1$2.js$3");
  const out = join(OUT, file.replace(/\.ts$/, ".js"));
  writeFileSync(out, js);
  if (js.startsWith("#!")) chmodSync(out, 0o755);
  count++;
}
const leftovers = readdirSync(OUT).filter((f) => readFileSync(join(OUT, f), "utf8").match(/from\s+["']\.{1,2}\/[^"']+\.ts["']/));
if (leftovers.length) throw new Error(`Unrewritten .ts imports in: ${leftovers.join(", ")}`);
console.log(`built ${count} files into ${OUT}/`);
