import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { AuditLog } from "./audit.ts";
import { resolveConfig } from "./config.ts";
import { PiiDetectionError } from "./detect.ts";
import { proxyRequest } from "./proxy.ts";
import { PiiBlockedError, PiiRemover } from "./remover.ts";
import type { PiiConfig } from "./types.ts";
import {
  exportSigningPublicKey,
  generateSigningKeyPair,
  importHybridPublicKey,
  importSigningPrivateKey,
  pqcSupport,
  PqcIntegrityError,
  PqcUnavailableError,
  serializeEnvelope,
  type SigningKeyPair,
} from "./pqc.ts";
import { verifyReceipt, type SignedReceipt } from "./receipt.ts";
import { VaultStore } from "./vault.ts";

export const SERVICE_NAME = "nullmeridian-pii-remover";
export const VERSION = "0.3.0";

/**
 * Receipt signing key: NULLMERIDIAN_PII_SIGNING_KEY (an exported "nmss2." hybrid ML-DSA-65 + Ed25519 private key),
 * otherwise a fresh key per process. Created on first use; PQC-less runtimes fail closed with 501.
 */
function receiptKeyLoader(explicit?: SigningKeyPair): () => SigningKeyPair {
  let key = explicit;
  return () => {
    if (!key) key = process.env.NULLMERIDIAN_PII_SIGNING_KEY ? importSigningPrivateKey(process.env.NULLMERIDIAN_PII_SIGNING_KEY) : generateSigningKeyPair();
    return key;
  };
}

export interface ServerOptions {
  config?: Partial<PiiConfig>;
  port?: number;
  host?: string;
  remover?: PiiRemover;
  vaults?: VaultStore;
  audit?: AuditLog;
  /** Override for tests: replaces global fetch for upstream calls. */
  fetchImpl?: typeof fetch;
  /** ML-DSA-65 + Ed25519 key for redaction receipts. Default: NULLMERIDIAN_PII_SIGNING_KEY or a per-process key. */
  signingKey?: SigningKeyPair;
}

export interface RunningServer {
  server: Server;
  url: string;
  port: number;
  remover: PiiRemover;
  vaults: VaultStore;
  audit: AuditLog;
  close(): Promise<void>;
}

export const MAX_BODY_BYTES = 5_000_000;

/** Client errors: answered with 4xx, never counted as internal failures. */
class HttpError extends Error {
  readonly status: number;
  readonly type: string;
  constructor(status: number, type: string, message: string) {
    super(message);
    this.status = status;
    this.type = type;
  }
}

function readBody(req: IncomingMessage, limit = MAX_BODY_BYTES): Promise<string> {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"]);
    if (Number.isFinite(declared) && declared > limit) {
      reject(new HttpError(413, "nullmeridian_pii_body_too_large", `Body exceeds ${limit} bytes; nothing was forwarded.`));
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let rejected = false;
    req.on("data", (chunk: Buffer) => {
      if (rejected) return;
      size += chunk.length;
      if (size > limit) {
        // Stop buffering but keep the socket so the 413 can be delivered.
        rejected = true;
        chunks.length = 0;
        reject(new HttpError(413, "nullmeridian_pii_body_too_large", `Body exceeds ${limit} bytes; nothing was forwarded.`));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!rejected) resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", reject);
  });
}

/** Parse a JSON object body; anything else is a 400, not a 500. */
async function readJsonObject(req: IncomingMessage): Promise<Record<string, unknown>> {
  const raw = await readBody(req);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new HttpError(400, "nullmeridian_pii_invalid_json", "Request body is not valid JSON; nothing was forwarded.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "nullmeridian_pii_invalid_body", "Request body must be a JSON object; nothing was forwarded.");
  }
  return parsed as Record<string, unknown>;
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
  });
  res.end(payload);
}

async function sendWeb(res: ServerResponse, response: Response): Promise<void> {
  const headers: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    headers[key] = value;
  });
  res.writeHead(response.status, headers);
  if (!response.body) {
    res.end();
    return;
  }
  const reader = response.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    res.write(value);
  }
  res.end();
}

function headersOf(req: IncomingMessage): Headers {
  const h = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (typeof v === "string") h.set(k, v);
    else if (Array.isArray(v)) h.set(k, v.join(", "));
  }
  return h;
}

export function startServer(options: ServerOptions = {}): Promise<RunningServer> {
  const config = resolveConfig(options.config);
  const remover = options.remover ?? new PiiRemover(config);
  const vaults = options.vaults ?? new VaultStore(config.vault);
  const audit = options.audit ?? new AuditLog(config.audit);
  const upstreamApiKey = config.upstream.apiKeyEnv ? process.env[config.upstream.apiKeyEnv] : undefined;
  const base = config.upstream.baseUrl.replace(/\/+$/, "");
  const receiptKey = receiptKeyLoader(options.signingKey);

  const server = createServer(async (req, res) => {
    const started = Date.now();
    try {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const path = url.pathname;

      if (req.method === "GET" && (path === "/" || path === "/health")) {
        send(res, 200, { name: SERVICE_NAME, version: VERSION, ok: true, local: true });
        return;
      }
      if (req.method === "GET" && path === "/v1/metrics") {
        send(res, 200, { ...audit.metrics(), vaults: vaults.size });
        return;
      }
      if (req.method === "GET" && path === "/v1/audit") {
        const limit = Math.min(1000, Number(url.searchParams.get("limit") ?? 100) || 100);
        send(res, 200, { entries: audit.recent(limit) });
        return;
      }
      if (req.method === "GET" && path === "/v1/pqc") {
        send(res, 200, { ...pqcSupport(), kem: ["X25519+ML-KEM-768", "X25519+ML-KEM-1024"], signatures: "ML-DSA-65+Ed25519", aead: "AES-256-GCM", hashes: ["SHA-256", "SHA3-256"] });
        return;
      }
      if (req.method === "GET" && path === "/v1/receipts/key") {
        const key = receiptKey();
        send(res, 200, { suite: "ML-DSA-65+Ed25519", keyId: key.keyId, publicKey: exportSigningPublicKey(key.publicKey) });
        return;
      }
      if (req.method === "POST" && path === "/v1/receipts/verify") {
        const payload = (await readJsonObject(req)) as { receipt?: unknown; output?: unknown };
        if (!payload.receipt || typeof payload.receipt !== "object" || (payload.output !== undefined && typeof payload.output !== "string")) {
          send(res, 400, { error: { type: "nullmeridian_pii_invalid_body", message: "Expected { receipt: object, output?: string }." } });
          return;
        }
        const result = verifyReceipt(payload.receipt as SignedReceipt, receiptKey().publicKey, payload.output as string | undefined);
        send(res, 200, result);
        return;
      }
      if (req.method === "POST" && path === "/v1/redact") {
        const payload = (await readJsonObject(req)) as { text?: unknown; vault?: unknown; mode?: unknown; receipt?: unknown; receiptSpans?: unknown; sealTo?: unknown };
        if (typeof payload.text !== "string") {
          send(res, 400, { error: { type: "nullmeridian_pii_invalid_body", message: "Expected { text: string }." } });
          return;
        }
        if (payload.sealTo !== undefined && typeof payload.sealTo !== "string") {
          send(res, 400, { error: { type: "nullmeridian_pii_invalid_body", message: "sealTo must be an exported hybrid public key (nmpk1.)." } });
          return;
        }
        let sealTo;
        try {
          sealTo = typeof payload.sealTo === "string" ? importHybridPublicKey(payload.sealTo) : undefined;
        } catch (error) {
          if (error instanceof PqcUnavailableError) throw error;
          send(res, 400, { error: { type: "nullmeridian_pii_invalid_key", message: "sealTo is not a valid hybrid X25519 + ML-KEM public key." } });
          return;
        }
        const vault = typeof payload.vault === "string" ? vaults.getOrCreate(payload.vault) : vaults.getOrCreate();
        try {
          const mode = payload.mode === "log" ? "log" : "live";
          const result = remover.redact(payload.text, {
            vault,
            mode,
            ...(payload.receipt === true ? { receiptKey: receiptKey(), receiptSpans: payload.receiptSpans === true } : {}),
          });
          audit.record({
            route: path,
            outcome: "redacted",
            counts: result.counts,
            actions: result.actions,
            status: 200,
            latencyMs: Date.now() - started,
            ...(result.receipt ? { receipt: { keyId: result.receipt.signature.keyId, nonce: result.receipt.payload.nonce } } : {}),
          });
          send(res, 200, {
            text: result.text,
            vault: vault.id,
            entities: result.entities,
            counts: result.counts,
            ...(result.receipt ? { receipt: result.receipt } : {}),
            ...(sealTo ? { sealedVault: serializeEnvelope(vault.seal(sealTo)) } : {}),
          });
        } catch (error) {
          if (error instanceof PiiBlockedError) {
            audit.record({ route: path, outcome: "blocked", counts: error.counts, actions: {}, status: 422, reason: "policy_block", latencyMs: Date.now() - started });
            send(res, 422, { error: { type: "nullmeridian_pii_blocked", message: error.message, types: error.types } });
            return;
          }
          throw error;
        }
        return;
      }
      if (req.method === "POST" && path === "/v1/reidentify") {
        const payload = (await readJsonObject(req)) as { text?: unknown; vault?: unknown };
        if (typeof payload.text !== "string" || typeof payload.vault !== "string") {
          send(res, 400, { error: { type: "nullmeridian_pii_invalid_body", message: "Expected { text: string, vault: string }." } });
          return;
        }
        const vault = vaults.get(payload.vault);
        if (!vault) {
          send(res, 404, { error: { type: "nullmeridian_pii_unknown_vault", message: "Unknown or expired vault." } });
          return;
        }
        audit.record({ route: path, outcome: "reidentified", counts: {}, actions: {}, status: 200, latencyMs: Date.now() - started });
        send(res, 200, { text: vault.restore(payload.text) });
        return;
      }

      // Everything else is treated as an OpenAI-compatible call: redacted and forwarded, or refused.
      const bodyText = req.method === "POST" ? await readBody(req) : "";
      const response = await proxyRequest(
        { remover, vaults, audit, fetchImpl: options.fetchImpl, upstreamApiKey },
        { method: req.method ?? "GET", path, upstreamUrl: `${base}${path}`, headers: headersOf(req), bodyText },
      );
      await sendWeb(res, response);
    } catch (error) {
      if (error instanceof HttpError) {
        audit.record({ route: req.url ?? "", outcome: "error", counts: {}, actions: {}, status: error.status, reason: error.type, latencyMs: Date.now() - started });
        if (!res.headersSent) send(res, error.status, { error: { type: error.type, message: error.message } });
        else res.end();
        return;
      }
      if (error instanceof PqcUnavailableError || error instanceof PqcIntegrityError) {
        audit.record({ route: req.url ?? "", outcome: "error", counts: {}, actions: {}, status: 501, reason: "pqc_unavailable", latencyMs: Date.now() - started });
        if (!res.headersSent) send(res, 501, { error: { type: "nullmeridian_pii_pqc_unavailable", message: error.message } });
        else res.end();
        return;
      }
      const reason = error instanceof PiiDetectionError ? "detector_error" : "internal_error";
      audit.record({ route: req.url ?? "", outcome: "error", counts: {}, actions: {}, status: 500, reason, latencyMs: Date.now() - started });
      if (!res.headersSent) send(res, 500, { error: { type: "nullmeridian_pii_failed_closed", message: "Internal error; nothing was forwarded.", reason } });
      else res.end();
    }
  });

  server.requestTimeout = 120_000;
  server.headersTimeout = 10_000;
  return new Promise((resolve, reject) => {
    // Without this a bind failure (EADDRINUSE, bad host) leaves the promise pending forever.
    server.once("error", reject);
    server.listen(options.port ?? config.server.port, options.host ?? config.server.host, () => {
      server.removeListener("error", reject);
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : (options.port ?? config.server.port);
      resolve({
        server,
        port,
        url: `http://${options.host ?? config.server.host}:${port}`,
        remover,
        vaults,
        audit,
        close: () => new Promise<void>((r) => server.close(() => r())),
      });
    });
  });
}
