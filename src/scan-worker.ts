import { parentPort, workerData } from "node:worker_threads";
import { scrubJsonLines, type JsonlJob } from "./jsonl.ts";
import { scanBlock, Scrubber, type BlockJob } from "./scrub.ts";

/** Worker side of the batch pool: detection only. Placeholder numbering and output stay on the main thread. */
const init = workerData as { config: unknown; auditKey: string; skipKeys?: string[]; scrubKeys?: boolean };

type Message = { id: number; kind: "text"; job: BlockJob } | { id: number; kind: "jsonl"; job: JsonlJob };

const scrubber = new Scrubber({ config: init.config as never, auditKey: init.auditKey, skipKeys: init.skipKeys, scrubKeys: init.scrubKeys });

parentPort!.on("message", (msg: Message) => {
  try {
    if (msg.kind === "text") parentPort!.postMessage({ id: msg.id, result: scanBlock(scrubber, msg.job) });
    else parentPort!.postMessage({ id: msg.id, result: scrubJsonLines(scrubber, msg.job) });
  } catch (error) {
    parentPort!.postMessage({ id: msg.id, error: error instanceof Error ? `${error.name}: ${error.message}` : String(error) });
  }
});
