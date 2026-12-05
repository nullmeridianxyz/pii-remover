import { createServer, type IncomingMessage, type Server } from "node:http";

export interface UpstreamCall {
  path: string;
  headers: IncomingMessage["headers"];
  body: string;
}

export interface FakeUpstream {
  url: string;
  calls: UpstreamCall[];
  close(): Promise<void>;
}

/** A fake OpenAI-compatible upstream. `respond` gets the parsed request and returns a JSON body or SSE text. */
export function fakeUpstream(
  respond: (req: { path: string; json: any }) => { json?: unknown; sse?: string[]; status?: number },
): Promise<FakeUpstream> {
  const calls: UpstreamCall[] = [];
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", async () => {
      const body = Buffer.concat(chunks).toString("utf8");
      calls.push({ path: req.url ?? "", headers: req.headers, body });
      const out = respond({ path: req.url ?? "", json: body ? JSON.parse(body) : null });
      if (out.sse) {
        res.writeHead(out.status ?? 200, { "content-type": "text/event-stream" });
        for (const piece of out.sse) {
          res.write(piece);
          await new Promise((r) => setTimeout(r, 2));
        }
        res.end();
        return;
      }
      const payload = JSON.stringify(out.json ?? {});
      res.writeHead(out.status ?? 200, { "content-type": "application/json" });
      res.end(payload);
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      resolve({ url: `http://127.0.0.1:${port}`, calls, close: () => new Promise<void>((r) => server.close(() => r())) });
    });
  });
}

/** Echo the last user message back as the assistant reply (placeholders and all). */
export function echoCompletion(json: any): unknown {
  const last = json.messages[json.messages.length - 1];
  const content = typeof last.content === "string" ? last.content : JSON.stringify(last.content);
  return {
    id: "chatcmpl-test",
    object: "chat.completion",
    model: json.model,
    choices: [{ index: 0, message: { role: "assistant", content: `You said: ${content}` }, finish_reason: "stop" }],
  };
}
