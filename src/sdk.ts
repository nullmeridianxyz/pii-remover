import { AuditLog } from "./audit.ts";
import { isRedactedRoute, proxyRequest, VAULT_HEADER } from "./proxy.ts";
import { PiiRemover } from "./remover.ts";
import type { AppliedEntity, Counts, PiiConfig } from "./types.ts";
import { VaultStore } from "./vault.ts";

export interface PiiFetchOptions {
  remover?: PiiRemover;
  config?: Partial<PiiConfig>;
  vaults?: VaultStore;
  audit?: AuditLog;
  /** The real fetch to call upstream (default: global fetch). */
  fetch?: typeof fetch;
  /** Vault id to keep placeholders stable across calls (same as the x-nullmeridian-vault header). */
  vault?: string;
}

/**
 * In-process SDK: a drop-in `fetch` that redacts OpenAI-compatible requests before they leave the
 * process and restores placeholders in the reply. Pass it to an OpenAI client's `fetch` option.
 * Requests to other paths go through unchanged; no NullMeridian server is needed.
 */
export function createPiiFetch(options: PiiFetchOptions = {}): typeof fetch & { remover: PiiRemover; vaults: VaultStore; audit: AuditLog } {
  const remover = options.remover ?? new PiiRemover(options.config);
  const vaults = options.vaults ?? new VaultStore(remover.config.vault);
  const audit = options.audit ?? new AuditLog(remover.config.audit);
  const realFetch = options.fetch ?? fetch;

  const piiFetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (request.method !== "POST" || !isRedactedRoute(url.pathname)) return realFetch(input, init);
    const headers = new Headers(request.headers);
    if (options.vault && !headers.has(VAULT_HEADER)) headers.set(VAULT_HEADER, options.vault);
    const bodyText = await request.text();
    return proxyRequest(
      { remover, vaults, audit, fetchImpl: realFetch },
      { method: "POST", path: url.pathname, upstreamUrl: url.toString(), headers, bodyText },
    );
  }) as typeof fetch & { remover: PiiRemover; vaults: VaultStore; audit: AuditLog };
  piiFetch.remover = remover;
  piiFetch.vaults = vaults;
  piiFetch.audit = audit;
  return piiFetch;
}

export interface RemoteRedactResult {
  text: string;
  vault: string;
  entities: AppliedEntity[];
  counts: Counts;
}

/** Thin client for a running NullMeridian PII Remover service (`npm start`). */
export class PiiClient {
  readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(baseUrl = "http://127.0.0.1:4318", fetchImpl: typeof fetch = fetch) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetchImpl = fetchImpl;
  }

  private async post<T>(path: string, body: unknown): Promise<T> {
    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const json = (await res.json()) as T & { error?: { message: string } };
    if (!res.ok) throw new Error(json.error?.message ?? `HTTP ${res.status}`);
    return json;
  }

  redact(text: string, vault?: string, mode: "live" | "log" = "live"): Promise<RemoteRedactResult> {
    return this.post("/v1/redact", { text, vault, mode });
  }

  async reidentify(text: string, vault: string): Promise<string> {
    return (await this.post<{ text: string }>("/v1/reidentify", { text, vault })).text;
  }
}
