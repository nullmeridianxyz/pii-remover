import { Agent as HttpAgent, createServer, request as httpRequest, type IncomingHttpHeaders, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";
import { pipeline } from "node:stream/promises";
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib";
import type { Readable } from "node:stream";
import { bodyKind, scrubBodyText, scrubQuery } from "./body.ts";
import { PiiDetectionError } from "./detect.ts";
import { ScrubTransform } from "./filter-stream.ts";
import { restoreJson } from "./openai.ts";
import { RedactionAuditLog } from "./redaction-audit.ts";
import { PiiBlockedError } from "./remover.ts";
import { HashTokenizer, Hasher, type RedactionEvent, Scrubber, type ScrubberOptions, ScrubStats, vaultTokenizer } from "./scrub.ts";
import { SseRestorer, StreamRestorer } from "./stream.ts";
import { VaultStore } from "./vault.ts";

export const REDACTIONS_HEADER = "x-pii-redactions";
const HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"]);

export interface ActiveProxyOptions extends ScrubberOptions {
  /** Upstream base URL, e.g. https://api.openai.com or http://127.0.0.1:8080/base. */
  target: string;
  port?: number;
  host?: string;
  /** Put original values back into responses (JSON, SSE and text). Off by default: responses pass through untouched. */
  restore?: boolean;
  /** Largest body buffered for scrubbing (default 32 MiB). Bigger text bodies are streamed through the filter; bigger JSON is refused (413). */
  maxBody?: number;
  /** Forward non-text bodies (images, octet-stream, multipart) unscanned instead of refusing them (415). */
  passBinary?: boolean;
  auditPath?: string;
}

export interface RunningActiveProxy {
  server: Server;
  url: string;
  port: number;
  stats: ScrubStats;
  audit?: RedactionAuditLog;
  close(): Promise<void>;
}

function fail(res: ServerResponse, status: number, type: string, message: string, extra: Record<string, unknown> = {}): void {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const body = JSON.stringify({ error: { type, message, ...extra } });
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(body), "x-pii-filter": type });
  res.end(body);
}

function decoded(req: IncomingMessage): Readable | null {
  const enc = (req.headers["content-encoding"] ?? "identity").toLowerCase().trim();
  if (enc === "identity" || enc === "") return req;
  if (enc === "gzip" || enc === "x-gzip") return req.pipe(createGunzip());
  if (enc === "deflate") return req.pipe(createInflate());
  if (enc === "br") return req.pipe(createBrotliDecompress());
  return null;
}

/** Buffer up to `limit` bytes. Past that, stop (stream paused, not destroyed) and hand back what was read. */
function readUpTo(stream: Readable, limit: number): Promise<{ text: string } | { over: Buffer[] }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    const onData = (chunk: Buffer) => {
      chunks.push(chunk);
      size += chunk.length;
      if (size > limit) {
        stream.pause();
        cleanup();
        resolve({ over: chunks });
      }
    };
    const onEnd = () => {
      cleanup();
      resolve({ text: Buffer.concat(chunks).toString("utf8") });
    };
    const onError = (error: Error) => {
      cleanup();
      reject(error);
    };
    const cleanup = () => {
      stream.off("data", onData);
      stream.off("end", onEnd);
      stream.off("error", onError);
    };
    stream.on("data", onData);
    stream.on("end", onEnd);
    stream.on("error", onError);
  });
}

function forwardHeaders(h: IncomingHttpHeaders, drop: string[] = []): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined || HOP.has(k) || drop.includes(k)) continue;
    out[k] = v;
  }
  return out;
}

/**
 * Drop-in scrubbing proxy for any HTTP API. Every request body (JSON string fields, JSONL, forms, text)
 * and every query value is scrubbed before it is forwarded. Responses, including SSE streams, are
 * streamed back as they arrive. Adds `x-pii-redactions: <count>` to the forwarded request and the response.
 * Fails closed: blocked types (422), unknown encodings or binary bodies (415), oversize JSON (413) and
 * scrubber errors (500) never reach the upstream.
 */
export function startActiveProxy(options: ActiveProxyOptions): Promise<RunningActiveProxy> {
  const target = new URL(options.target);
  const basePath = target.pathname.replace(/\/+$/, "");
  const isHttps = target.protocol === "https:";
  const agent = isHttps ? new HttpsAgent({ keepAlive: true, maxSockets: 256 }) : new HttpAgent({ keepAlive: true, maxSockets: 256 });
  const send = isHttps ? httpsRequest : httpRequest;
  const maxBody = options.maxBody ?? 32 * 1024 * 1024;
  const stats = options.stats ?? new ScrubStats();
  const hasher = options.hasher ?? new Hasher(options.auditKey);
  const audit = options.auditPath ? new RedactionAuditLog(options.auditPath) : undefined;
  const onEvent = audit ? (e: RedactionEvent) => { audit.write(e); options.onEvent?.(e); } : options.onEvent;
  const probe = new Scrubber({ ...options, hasher, stats });
  const vaults = options.restore ? new VaultStore(probe.config.vault) : undefined;

  const server = createServer(async (req, res) => {
    const t0 = process.hrtime.bigint();
    const url = new URL(req.url ?? "/", "http://proxy.invalid");
    const vault = vaults ? (vaultIdOf(req.headers) ? vaults.getOrCreate(vaultIdOf(req.headers) as string) : vaults.ephemeral()) : undefined;
    const scrubber = new Scrubber({
      ...options,
      hasher,
      stats,
      onEvent,
      onBlock: options.onBlock ?? "throw",
      tokenizer: vault ? vaultTokenizer(vault) : new HashTokenizer(10_000),
      keepValues: !!vault,
      source: `${req.method} ${url.pathname}`,
    });
    try {
      stats.inputs += 1;
      const search = scrubQuery(scrubber, url.search);
      const upstreamPath = `${basePath}${url.pathname}${search}`;
      const hasBody = req.headers["content-length"] ? req.headers["content-length"] !== "0" : !!req.headers["transfer-encoding"];
      const kind = bodyKind(req.headers["content-type"]);
      const drop = ["content-encoding", ...(vault ? ["accept-encoding"] : [])];
      const headers = forwardHeaders(req.headers, drop);
      if (vault) headers["accept-encoding"] = "identity";
      headers.host = target.host;

      let body: string | Readable | undefined;
      let bodyIsStream = false;
      if (hasBody) {
        if (kind === "binary") {
          if (!options.passBinary) return fail(res, 415, "pii_unsupported_media_type", "Binary request bodies cannot be scanned for PII; nothing was forwarded.");
          body = req;
          bodyIsStream = true;
          delete headers["content-encoding"];
          if (req.headers["content-encoding"]) headers["content-encoding"] = req.headers["content-encoding"];
        } else {
          const src = decoded(req);
          if (!src) return fail(res, 415, "pii_unsupported_encoding", `Content-Encoding ${req.headers["content-encoding"]} is not supported; nothing was forwarded.`);
          const read = await readUpTo(src, maxBody);
          if ("text" in read) {
            stats.bytesIn += Buffer.byteLength(read.text);
            body = scrubBodyText(scrubber, kind, read.text);
            stats.bytesOut += Buffer.byteLength(body);
          } else if (kind === "text") {
            // Large plain-text body: stream it through the filter instead of buffering it.
            const filter = new ScrubTransform({ scrubber });
            filter.write(Buffer.concat(read.over));
            src.pipe(filter);
            body = filter;
            bodyIsStream = true;
          } else return fail(res, 413, "pii_body_too_large", `Body exceeds ${maxBody} bytes; nothing was forwarded.`);
        }
      }
      const scrubMs = Number(process.hrtime.bigint() - t0) / 1e6;
      if (!bodyIsStream) {
        headers[REDACTIONS_HEADER] = String(scrubber.redacted);
        if (body !== undefined) headers["content-length"] = String(Buffer.byteLength(body as string));
      }

      const upstreamReq = send({ protocol: target.protocol, hostname: target.hostname, port: target.port, method: req.method, path: upstreamPath, headers, agent });
      upstreamReq.on("response", (up) => {
        const count = String(scrubber.redacted);
        const outHeaders = forwardHeaders(up.headers);
        outHeaders[REDACTIONS_HEADER] = count;
        outHeaders["x-pii-scrub-ms"] = scrubMs.toFixed(3);
        const ct = String(up.headers["content-type"] ?? "");
        const encoded = !!up.headers["content-encoding"] && up.headers["content-encoding"] !== "identity";
        if (!vault || encoded) {
          if (up.headers["content-length"]) outHeaders["content-length"] = up.headers["content-length"];
          res.writeHead(up.statusCode ?? 502, outHeaders);
          if (ct.includes("text/event-stream")) res.flushHeaders();
          up.pipe(res);
          return;
        }
        res.writeHead(up.statusCode ?? 502, outHeaders);
        if (ct.includes("text/event-stream")) {
          res.flushHeaders();
          const r = new SseRestorer(vault);
          up.setEncoding("utf8");
          up.on("data", (c: string) => {
            const out = r.push(c);
            if (out) res.write(out);
          });
          up.on("end", () => res.end(r.end()));
          return;
        }
        if (ct.includes("json")) {
          const chunks: Buffer[] = [];
          up.on("data", (c: Buffer) => chunks.push(c));
          up.on("end", () => {
            const text = Buffer.concat(chunks).toString("utf8");
            let restored: string;
            try {
              restored = JSON.stringify(restoreJson(JSON.parse(text), vault));
            } catch {
              restored = vault.restore(text);
            }
            res.end(restored);
          });
          return;
        }
        const r = new StreamRestorer(vault);
        up.setEncoding("utf8");
        up.on("data", (c: string) => {
          const out = r.push(c);
          if (out) res.write(out);
        });
        up.on("end", () => res.end(r.flush()));
      });
      upstreamReq.on("error", () => fail(res, 502, "pii_upstream_unreachable", "The upstream could not be reached."));
      if (bodyIsStream) {
        await pipeline(body as Readable, upstreamReq).catch((error) => {
          upstreamReq.destroy();
          if (error instanceof PiiBlockedError) fail(res, 422, "pii_blocked", error.message, { types: error.types });
          else fail(res, 500, "pii_failed_closed", "Scrubbing failed while streaming; the upstream request was aborted.");
        });
      } else upstreamReq.end(body);
    } catch (error) {
      if (error instanceof PiiBlockedError) return fail(res, 422, "pii_blocked", `${error.message} Nothing was forwarded.`, { types: error.types });
      const reason = error instanceof PiiDetectionError ? "detector_error" : "scrub_error";
      return fail(res, 500, "pii_failed_closed", "PII scrubbing failed, so nothing was forwarded.", { reason });
    }
  });

  return new Promise((resolve, reject) => {
    // Without this a bind failure (EADDRINUSE, bad host) leaves the promise pending forever.
    server.once("error", reject);
    server.listen(options.port ?? 4319, options.host ?? "127.0.0.1", () => {
      server.removeListener("error", reject);
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : (options.port ?? 4319);
      resolve({
        server,
        port,
        url: `http://${options.host ?? "127.0.0.1"}:${port}`,
        stats,
        audit,
        close: async () => {
          await new Promise<void>((r) => {
            server.close(() => r());
            server.closeAllConnections();
          });
          agent.destroy();
          await audit?.close(stats.summary());
        },
      });
    });
  });
}

/** x-nullmeridian-vault, or the pre-rename x-marsfirst-vault alias. */
function vaultIdOf(headers: Record<string, string | string[] | undefined>): string | undefined {
  const v = headers["x-nullmeridian-vault"] ?? headers["x-marsfirst-vault"];
  return typeof v === "string" ? v : undefined;
}
