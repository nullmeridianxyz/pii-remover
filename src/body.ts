import { scrubJsonLine } from "./jsonl.ts";
import type { Scrubber } from "./scrub.ts";

/** Content types the scrubbers read as text. Anything else is binary and is refused unless passed through on purpose. */
export function bodyKind(contentType: string | null | undefined): "json" | "jsonl" | "form" | "text" | "binary" {
  const ct = (contentType ?? "").split(";")[0].trim().toLowerCase();
  if (ct === "") return "text";
  if (ct === "application/json" || ct.endsWith("+json")) return "json";
  if (ct === "application/x-ndjson" || ct === "application/jsonl" || ct === "application/x-jsonlines" || ct === "application/jsonlines") return "jsonl";
  if (ct === "application/x-www-form-urlencoded") return "form";
  if (ct.startsWith("text/") || ct.endsWith("+xml") || ct === "application/xml" || ct === "application/javascript" || ct === "application/graphql" || ct === "application/yaml" || ct === "application/x-yaml")
    return "text";
  return "binary";
}

/** Scrub URL query values (keys are given as context). Returns the original string when nothing changed. */
export function scrubQuery(scrubber: Scrubber, search: string): string {
  if (!search || search === "?") return search;
  const params = new URLSearchParams(search);
  const out = new URLSearchParams();
  let changed = false;
  for (const [k, v] of params) {
    const nv = scrubber.scrubField(v, k, { path: `query.${k}` });
    if (nv !== v) changed = true;
    out.append(k, nv);
  }
  return changed ? `?${out.toString()}` : search;
}

/**
 * Scrub a request body by content type: JSON has every string field walked (invalid JSON falls back to text),
 * JSONL line by line, forms value by value, anything textual as plain text.
 */
export function scrubBodyText(scrubber: Scrubber, kind: ReturnType<typeof bodyKind>, text: string): string {
  if (text.length === 0) return text;
  if (kind === "json") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return scrubber.scrubText(text);
    }
    return JSON.stringify(scrubber.scrubJson(parsed));
  }
  if (kind === "jsonl") return text.split("\n").map((l, i) => scrubJsonLine(scrubber, l, i + 1)).join("\n");
  if (kind === "form") return scrubQuery(scrubber, `?${text}`).slice(1);
  return scrubber.scrubText(text);
}
