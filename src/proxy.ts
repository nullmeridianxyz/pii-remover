import type { AuditLog } from "./audit.ts";
import { PiiDetectionError } from "./detect.ts";
import { redactRequestBody, restoreJson } from "./openai.ts";
import type { PiiRemover } from "./remover.ts";
import { SseRestorer } from "./stream.ts";
import type { Counts, PolicyAction } from "./types.ts";
import type { Vault, VaultStore } from "./vault.ts";
import { VaultFullError } from "./vault.ts";

/** Routes the proxy redacts. Anything else with a body is refused rather than forwarded unscanned. */
export const REDACTED_ROUTES = ["/v1/chat/completions", "/v1/responses", "/v1/completions"] as const;
/** Header that names a persistent vault so placeholders stay stable across turns of one conversation. */
export const VAULT_HEADER = "x-nullmeridian-vault";
/** Pre-rename header name, still accepted so existing clients keep their vault ids. */
export const LEGACY_VAULT_HEADER = "x-marsfirst-vault";

const FORWARD_HEADERS = ["authorization", "content-type", "accept", "openai-organization", "openai-project", "openai-beta", "user-agent"];

export interface ProxyContext {
  remover: PiiRemover;
  vaults: VaultStore;
  audit: AuditLog;
  fetchImpl?: typeof fetch;
  /** Used only when the client sent no Authorization header. */
  upstreamApiKey?: string;
}

export interface ProxyCall {
  method: string;
  /** Path including the /v1 prefix, e.g. /v1/chat/completions. */
  path: string;
  /** Full upstream URL to call. */
  upstreamUrl: string;
  headers: Headers;
  bodyText: string;
}

function errorResponse(status: number, type: string, message: string, extra: Record<string, unknown> = {}): Response {
  return new Response(JSON.stringify({ error: { type, message, ...extra } }), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "x-nullmeridian-pii": type },
  });
}

export function isRedactedRoute(path: string): boolean {
  return (REDACTED_ROUTES as readonly string[]).some((r) => path === r || path.endsWith(r.slice(3)));
}

/**
 * Redact an OpenAI-compatible request, forward it, and restore placeholders in the reply.
 * Fails closed: if detection, policy, or the vault fails, the upstream is never called.
 */
export async function proxyRequest(ctx: ProxyContext, call: ProxyCall): Promise<Response> {
  const started = Date.now();
  const fetchImpl = ctx.fetchImpl ?? fetch;
  const route = call.path;
  const audit = (outcome: "forwarded" | "blocked" | "error", extra: { counts?: Counts; actions?: Partial<Record<PolicyAction, number>>; status?: number; model?: string; reason?: string }) =>
    ctx.audit.record({ route, outcome, counts: extra.counts ?? {}, actions: extra.actions ?? {}, status: extra.status, model: extra.model, reason: extra.reason, latencyMs: Date.now() - started });

  if (call.method !== "POST" || !isRedactedRoute(call.path)) {
    audit("blocked", { status: 404, reason: "route_not_redacted" });
    return errorResponse(404, "nullmeridian_pii_route_not_supported", `NullMeridian PII Remover does not forward ${call.method} ${call.path}. Only ${REDACTED_ROUTES.join(", ")} are redacted and forwarded.`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(call.bodyText);
  } catch {
    audit("error", { status: 400, reason: "invalid_json" });
    return errorResponse(400, "nullmeridian_pii_invalid_json", "Request body is not valid JSON; nothing was forwarded.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    audit("error", { status: 400, reason: "invalid_body" });
    return errorResponse(400, "nullmeridian_pii_invalid_body", "Request body must be a JSON object; nothing was forwarded.");
  }
  const model = typeof (parsed as { model?: unknown }).model === "string" ? ((parsed as { model: string }).model) : undefined;

  const vaultId = call.headers.get(VAULT_HEADER) ?? call.headers.get(LEGACY_VAULT_HEADER) ?? undefined;
  let vault: Vault;
  let redacted: ReturnType<typeof redactRequestBody>;
  try {
    vault = vaultId ? ctx.vaults.getOrCreate(vaultId) : ctx.vaults.ephemeral();
    redacted = redactRequestBody(ctx.remover, vault, parsed as Record<string, unknown>);
  } catch (error) {
    const reason = error instanceof PiiDetectionError ? "detector_error" : error instanceof VaultFullError ? "vault_full" : "redaction_error";
    audit("error", { status: 500, model, reason });
    return errorResponse(500, "nullmeridian_pii_failed_closed", "PII redaction failed, so the request was not sent upstream.", { reason });
  }

  if (redacted.blocked.length > 0) {
    audit("blocked", { status: 422, model, counts: redacted.counts, actions: redacted.actions, reason: "policy_block" });
    return errorResponse(422, "nullmeridian_pii_blocked", `Request blocked by policy. It contains: ${redacted.blocked.join(", ")}. Nothing was sent upstream.`, { types: redacted.blocked });
  }

  const headers = new Headers();
  for (const name of FORWARD_HEADERS) {
    const value = call.headers.get(name);
    if (value) headers.set(name, value);
  }
  if (!headers.has("authorization") && ctx.upstreamApiKey) headers.set("authorization", `Bearer ${ctx.upstreamApiKey}`);
  headers.set("content-type", "application/json");

  let upstream: Response;
  try {
    upstream = await fetchImpl(call.upstreamUrl, { method: "POST", headers, body: JSON.stringify(redacted.body) });
  } catch {
    audit("error", { status: 502, model, counts: redacted.counts, actions: redacted.actions, reason: "upstream_unreachable" });
    return errorResponse(502, "nullmeridian_pii_upstream_unreachable", "The upstream model API could not be reached.");
  }

  const responseHeaders = new Headers();
  const contentType = upstream.headers.get("content-type") ?? "application/json";
  responseHeaders.set("content-type", contentType);
  responseHeaders.set("x-nullmeridian-pii", "redacted");
  for (const name of ["x-request-id", "openai-processing-ms", "openai-model"]) {
    const v = upstream.headers.get(name);
    if (v) responseHeaders.set(name, v);
  }

  audit("forwarded", { status: upstream.status, model, counts: redacted.counts, actions: redacted.actions });

  if (contentType.includes("text/event-stream") && upstream.body) {
    const restorer = new SseRestorer(vault);
    const decoder = new TextDecoder();
    const encoder = new TextEncoder();
    const transform = new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        const out = restorer.push(decoder.decode(chunk, { stream: true }));
        if (out) controller.enqueue(encoder.encode(out));
      },
      flush(controller) {
        const out = restorer.push(decoder.decode()) + restorer.end();
        if (out) controller.enqueue(encoder.encode(out));
      },
    });
    return new Response(upstream.body.pipeThrough(transform), { status: upstream.status, headers: responseHeaders });
  }

  const text = await upstream.text();
  let restoredText: string;
  try {
    restoredText = JSON.stringify(restoreJson(JSON.parse(text), vault));
  } catch {
    restoredText = vault.restore(text);
  }
  return new Response(restoredText, { status: upstream.status, headers: responseHeaders });
}
