import { addCounts, type PiiRemover } from "./remover.ts";
import type { Counts, EntityType, PolicyAction } from "./types.ts";
import type { Vault } from "./vault.ts";

type Obj = Record<string, unknown>;

export interface RequestRedaction {
  body: Obj;
  counts: Counts;
  actions: Partial<Record<PolicyAction, number>>;
  blocked: EntityType[];
}

function isObj(v: unknown): v is Obj {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

/**
 * Redact the parts of an OpenAI-compatible request that carry user, tool or agent text:
 * chat `messages[].content` (string or text parts), `tool_calls[].function.arguments`, tool messages,
 * and Responses API `input` / `instructions` / `function_call_output.output`.
 * Model names, roles, tool schemas and parameters are not touched.
 */
export function redactRequestBody(remover: PiiRemover, vault: Vault, input: Obj): RequestRedaction {
  const body = JSON.parse(JSON.stringify(input)) as Obj;
  // Reserve literal placeholders across the whole request first: a literal in message 3 must not collide with a token issued in message 1.
  vault.reserveLiterals(JSON.stringify(input));
  const counts: Counts = {};
  const actions: Partial<Record<PolicyAction, number>> = {};
  const blocked = new Set<EntityType>();

  const r = (text: unknown): unknown => {
    if (typeof text !== "string" || text.length === 0) return text;
    const res = remover.redact(text, { vault, throwOnBlock: false });
    addCounts(counts, res.counts);
    for (const [a, n] of Object.entries(res.actions) as Array<[PolicyAction, number]>) actions[a] = (actions[a] ?? 0) + n;
    for (const t of res.blocked) blocked.add(t);
    return res.text;
  };

  const content = (c: unknown): unknown => {
    if (typeof c === "string") return r(c);
    if (Array.isArray(c)) {
      return c.map((part) => {
        if (!isObj(part)) return part;
        const next = { ...part };
        if (typeof next.text === "string") next.text = r(next.text);
        if (typeof next.output === "string") next.output = r(next.output);
        return next;
      });
    }
    return c;
  };

  const message = (m: unknown): unknown => {
    if (!isObj(m)) return m;
    const next: Obj = { ...m };
    if ("content" in next) next.content = content(next.content);
    if (Array.isArray(next.tool_calls)) {
      next.tool_calls = next.tool_calls.map((call) => {
        if (!isObj(call) || !isObj(call.function)) return call;
        return { ...call, function: { ...call.function, arguments: r(call.function.arguments) } };
      });
    }
    if (isObj(next.function_call)) next.function_call = { ...next.function_call, arguments: r(next.function_call.arguments) };
    // Responses API items
    if (next.type === "function_call_output" && typeof next.output === "string") next.output = r(next.output);
    if (next.type === "function_call" && typeof next.arguments === "string") next.arguments = r(next.arguments);
    return next;
  };

  if (Array.isArray(body.messages)) body.messages = body.messages.map(message);
  if (typeof body.prompt === "string") body.prompt = r(body.prompt);
  if (typeof body.instructions === "string") body.instructions = r(body.instructions);
  if (typeof body.system === "string") body.system = r(body.system);
  if (typeof body.input === "string") body.input = r(body.input);
  else if (Array.isArray(body.input)) body.input = body.input.map(message);

  return { body, counts, actions, blocked: [...blocked] };
}

/** Deep-restore every string in a JSON response. Placeholders only exist where the model echoed them. */
export function restoreJson<T>(value: T, vault: Vault): T {
  const walk = (v: unknown): unknown => {
    if (typeof v === "string") return vault.restore(v);
    if (Array.isArray(v)) return v.map(walk);
    if (isObj(v)) {
      const out: Obj = {};
      for (const [k, inner] of Object.entries(v)) out[k] = walk(inner);
      return out;
    }
    return v;
  };
  return walk(value) as T;
}
