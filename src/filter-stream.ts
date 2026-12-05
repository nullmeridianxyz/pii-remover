import { StringDecoder } from "node:string_decoder";
import { Transform, type TransformCallback } from "node:stream";
import { type BlockOptions, ScrubSession, Scrubber, type ScrubberOptions } from "./scrub.ts";

export interface ScrubStreamOptions extends ScrubberOptions, BlockOptions {
  /** Share one Scrubber (placeholders, stats, audit) across several streams. */
  scrubber?: Scrubber;
}

/** Holds back a trailing high surrogate so a code point is never split between two encoded chunks. */
export class SurrogateGuard {
  private held = "";
  take(text: string): string {
    const s = this.held + text;
    const last = s.charCodeAt(s.length - 1);
    if (last >= 0xd800 && last <= 0xdbff) {
      this.held = s.slice(-1);
      return s.slice(0, -1);
    }
    this.held = "";
    return s;
  }
  flush(): string {
    const s = this.held;
    this.held = "";
    return s;
  }
}

/**
 * A Node Transform that scrubs PII from text flowing through it. Accepts Buffers (UTF-8) or strings,
 * emits UTF-8 Buffers. PII split across chunk boundaries is caught: text is processed in fixed blocks
 * with a bounded lookahead and left context, so memory stays constant on inputs of any size.
 */
export class ScrubTransform extends Transform {
  readonly scrubber: Scrubber;
  private readonly session: ScrubSession;
  private readonly decoder = new StringDecoder("utf8");
  private readonly guard = new SurrogateGuard();

  constructor(options: ScrubStreamOptions = {}) {
    super();
    this.scrubber = options.scrubber ?? new Scrubber(options);
    this.session = new ScrubSession(this.scrubber, options, { source: options.source });
  }

  private emitText(text: string): void {
    const safe = this.guard.take(text);
    if (safe.length === 0) return;
    const buf = Buffer.from(safe, "utf8");
    this.scrubber.stats.bytesOut += buf.length;
    this.push(buf);
  }

  override _transform(chunk: Buffer | string, encoding: BufferEncoding, done: TransformCallback): void {
    try {
      const text = typeof chunk === "string" ? (encoding === "utf8" || (encoding as string) === "buffer" ? chunk : Buffer.from(chunk, encoding).toString("utf8")) : this.decoder.write(chunk);
      this.scrubber.stats.bytesIn += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.length;
      this.emitText(this.session.push(text));
      done();
    } catch (error) {
      done(error as Error);
    }
  }

  override _flush(done: TransformCallback): void {
    try {
      this.emitText(this.session.push(this.decoder.end()) + this.session.end());
      const rest = this.guard.flush();
      if (rest) this.emitText(rest);
      done();
    } catch (error) {
      done(error as Error);
    }
  }
}

export function createScrubStream(options: ScrubStreamOptions = {}): ScrubTransform {
  return new ScrubTransform(options);
}

/**
 * Async-iterable form: `for await (const text of scrubIterable(source)) ...`.
 * `source` may yield strings, Buffers or Uint8Arrays (UTF-8). Yields scrubbed strings.
 */
export async function* scrubIterable(
  source: AsyncIterable<string | Uint8Array> | Iterable<string | Uint8Array>,
  options: ScrubStreamOptions = {},
): AsyncGenerator<string> {
  const scrubber = options.scrubber ?? new Scrubber(options);
  const session = new ScrubSession(scrubber, options, { source: options.source });
  const decoder = new StringDecoder("utf8");
  const guard = new SurrogateGuard();
  for await (const chunk of source as AsyncIterable<string | Uint8Array>) {
    const text = typeof chunk === "string" ? chunk : decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength));
    scrubber.stats.bytesIn += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.byteLength;
    const out = guard.take(session.push(text));
    if (out) yield out;
  }
  const out = guard.take(session.push(decoder.end()) + session.end()) + guard.flush();
  if (out) yield out;
}
