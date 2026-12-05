import type { IncomingMessage, ServerResponse } from "node:http";
import { bodyKind, scrubBodyText, scrubQuery } from "./body.ts";
import { REDACTIONS_HEADER } from "./active-proxy.ts";
import { PiiBlockedError } from "./remover.ts";
import { HashTokenizer, Hasher, Scrubber, type ScrubberOptions, ScrubStats } from "./scrub.ts";

export interface MiddlewareOptions extends ScrubberOptions {
  /** Largest body read when no body parser ran first (default 32 MiB). */
  maxBody?: number;
  /** Also scrub query values in req.url (default true). */
  query?: boolean;
}

type Req = IncomingMessage & { body?: unknown; piiRedactions?: number; _body?: boolean; originalUrl?: string };
type Next = (error?: unknown) => void;

function httpError(status: number, message: string, extra: Record<string, unknown> = {}): Error {
  return Object.assign(new Error(message), { status, statusCode: status, expose: true, ...extra });
}

function scrubberFor(options: MiddlewareOptions, hasher: Hasher, stats: ScrubStats, source: string): Scrubber {
  return new Scrubber({ ...options, hasher, stats, onBlock: options.onBlock ?? "throw", tokenizer: new HashTokenizer(10_000), source });
}

/**
 * Express / Connect middleware: `app.use(piiScrubber())`. Scrubs req.body before your handlers see it.
 * Works after express.json() / express.text() (scrubs the parsed body), or on its own (reads and parses
 * JSON, JSONL, form and text bodies, and marks the body as parsed). Sets req.piiRedactions and the
 * `x-pii-redactions` response header. Blocked types, binary or oversize bodies go to next(err) (422/415/413).
 */
export function piiScrubber(options: MiddlewareOptions = {}) {
  const hasher = options.hasher ?? new Hasher(options.auditKey);
  const stats = options.stats ?? new ScrubStats();
  const maxBody = options.maxBody ?? 32 * 1024 * 1024;
  const middleware = (req: Req, res: ServerResponse, next: Next): void => {
    const scrubber = scrubberFor(options, hasher, stats, `${req.method} ${(req.url ?? "").split("?")[0]}`);
    const finish = () => {
      req.piiRedactions = scrubber.redacted;
      if (!res.headersSent) res.setHeader(REDACTIONS_HEADER, String(req.piiRedactions));
      next();
    };
    const fail = (error: unknown) => {
      if (error instanceof PiiBlockedError) next(httpError(422, error.message, { types: error.types }));
      else next(error);
    };
    try {
      if (options.query !== false && req.url && req.url.includes("?")) {
        const i = req.url.indexOf("?");
        const search = scrubQuery(scrubber, req.url.slice(i));
        req.url = req.url.slice(0, i) + search;
      }
      const kind = bodyKind(req.headers["content-type"]);
      const emptyObject = typeof req.body === "object" && req.body !== null && !Buffer.isBuffer(req.body) && Object.keys(req.body).length === 0;
      // body-parser sets req._body when it parsed; a non-matching parser leaves {} and an unread stream.
      if (req._body === true || (req.body !== undefined && !emptyObject)) {
        // A body parser already ran.
        if (typeof req.body === "string") req.body = scrubBodyText(scrubber, kind === "binary" ? "text" : kind, req.body);
        else if (Buffer.isBuffer(req.body)) {
          if (kind === "binary") throw httpError(415, "Binary request bodies cannot be scanned for PII.");
          req.body = Buffer.from(scrubBodyText(scrubber, kind, req.body.toString("utf8")));
        } else req.body = scrubber.scrubJson(req.body);
        return finish();
      }
      const hasBody = req.headers["content-length"] ? req.headers["content-length"] !== "0" : !!req.headers["transfer-encoding"];
      if (!hasBody) return finish();
      if (kind === "binary") throw httpError(415, "Binary request bodies cannot be scanned for PII.");
      if (req.headers["content-encoding"] && req.headers["content-encoding"] !== "identity") throw httpError(415, "Compressed request bodies are not supported by piiScrubber; decompress first.");
      const chunks: Buffer[] = [];
      let size = 0;
      let aborted = false;
      req.on("data", (c: Buffer) => {
        if (aborted) return;
        size += c.length;
        if (size > maxBody) {
          aborted = true;
          req.resume();
          return fail(httpError(413, `Body exceeds ${maxBody} bytes.`));
        }
        chunks.push(c);
      });
      req.on("error", (e) => {
        if (!aborted) fail(e);
        aborted = true;
      });
      req.on("end", () => {
        if (aborted) return;
        try {
          const text = scrubBodyText(scrubber, kind, Buffer.concat(chunks).toString("utf8"));
          if (kind === "json") {
            try {
              req.body = JSON.parse(text);
            } catch {
              req.body = text;
            }
          } else if (kind === "form") req.body = Object.fromEntries(new URLSearchParams(text));
          else req.body = text;
          req._body = true;
          finish();
        } catch (e) {
          fail(e);
        }
      });
    } catch (error) {
      fail(error);
    }
  };
  return Object.assign(middleware, { stats });
}

export interface ScrubFetchOptions extends ScrubberOptions {
  /** Forward non-text bodies (Blob, binary) unscanned instead of throwing. */
  passBinary?: boolean;
}

/**
 * Fetch wrapper: `const safeFetch = withPiiScrub(fetch)`. Scrubs query values and the request body
 * (string, JSON, URLSearchParams, FormData text fields, text Blobs/ArrayBuffers) before the real fetch runs,
 * and adds `x-pii-redactions`. Throws PiiBlockedError for blocked types, so nothing is sent.
 */
export function withPiiScrub(fetchImpl: typeof fetch = fetch, options: ScrubFetchOptions = {}): typeof fetch & { stats: ScrubStats } {
  const hasher = options.hasher ?? new Hasher(options.auditKey);
  const stats = options.stats ?? new ScrubStats();
  const wrapped = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const scrubber = scrubberFor(options, hasher, stats, `${request.method} ${url.pathname}`);
    url.search = scrubQuery(scrubber, url.search);
    const headers = new Headers(request.headers);
    let body: BodyInit | undefined;
    const kind = bodyKind(headers.get("content-type"));
    const raw = init?.body ?? (input instanceof Request ? input.body : undefined);
    if (raw !== undefined && raw !== null) {
      if (raw instanceof URLSearchParams) body = scrubQuery(scrubber, `?${raw.toString()}`).slice(1);
      else if (raw instanceof FormData) {
        const fd = new FormData();
        for (const [k, v] of raw) {
          if (typeof v === "string") fd.append(k, scrubber.scrubField(v, k, { path: `form.${k}` }));
          else if (options.passBinary) fd.append(k, v);
          else throw new TypeError("withPiiScrub: file fields cannot be scanned for PII (set passBinary to forward them).");
        }
        body = fd;
        headers.delete("content-type");
      } else if (typeof raw === "string") body = scrubBodyText(scrubber, kind === "binary" ? "text" : kind, raw);
      else {
        if (kind === "binary" && !(typeof raw === "string")) {
          if (!options.passBinary) throw new TypeError("withPiiScrub: binary bodies cannot be scanned for PII (set passBinary to forward them).");
          body = await request.arrayBuffer();
        } else body = scrubBodyText(scrubber, kind, await request.text());
      }
      if (typeof body === "string") headers.delete("content-length");
    }
    headers.set(REDACTIONS_HEADER, String(scrubber.redacted));
    return fetchImpl(url.toString(), {
      method: request.method,
      headers,
      body,
      signal: init?.signal ?? undefined,
      redirect: init?.redirect,
      credentials: init?.credentials,
      cache: init?.cache,
      keepalive: init?.keepalive,
    });
  }) as typeof fetch & { stats: ScrubStats };
  wrapped.stats = stats;
  return wrapped;
}
