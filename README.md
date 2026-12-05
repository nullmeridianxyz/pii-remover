# NullMeridian PII Remover

**Keep personal data and secrets out of your AI agents' prompts, and get them back in the replies.**

NullMeridian PII Remover is an open-source (MIT), local-first redaction layer for LLM and agent traffic. It finds names, emails, phone numbers, addresses, SSNs, card numbers, IBANs, IP addresses, API keys, private keys and passwords. It swaps each value for a consistent placeholder like `[PERSON_1]` before the request leaves your machine, then puts the real values back into the model's reply. The model never sees the data, and your users never see the placeholders.

- Zero dependencies. Node 22.18+. Runs on your machine; nothing is sent anywhere except the redacted request you were already making.
- Drop-in OpenAI-compatible proxy, an in-process `fetch` wrapper, and a plugin for the NullMeridian Token Firewall.
- **Active filtering (v0.2)** for large data: a constant-memory stream filter, a scrubbing proxy for any HTTP API, one-line Express/fetch middleware, and a parallel batch CLI with a hash-only audit log. See [Active filtering](#active-filtering-v02-scrub-every-input-before-an-agent-sees-it).
- **Fails closed.** If detection errors, or a policy says block, the request is refused and the model is never called.
- Counts-only audit log: you can prove what was removed without storing what was removed.

> v0.1 uses validated patterns plus a name gazetteer, not a machine-learning model. It is very good at structured data (emails, phones, cards, keys) and it misses about half of free-text names and addresses in an independent dataset. See [Accuracy](#accuracy-measured-not-claimed) before you rely on it.

## Quickstart

```sh
npm test                 # 152 tests
npm start                # proxy on http://127.0.0.1:4318 -> https://api.openai.com
```

Point any OpenAI client at the proxy. Your `Authorization` header is passed through unchanged.

```sh
curl http://127.0.0.1:4318/v1/chat/completions \
  -H "authorization: Bearer $OPENAI_API_KEY" -H "content-type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Draft a reply to Laura Bennett (laura.bennett@example.com, 212-555-0198)"}]}'
```

OpenAI receives `Draft a reply to [PERSON_1] ([EMAIL_1], [PHONE_1])`. You receive the reply with the real name and email restored.

```js
import OpenAI from "openai";
const client = new OpenAI({ baseURL: "http://127.0.0.1:4318/v1" });
```

### In-process, no server

```js
import OpenAI from "openai";
import { createPiiFetch } from "@nullmeridian/pii-remover";

const client = new OpenAI({ fetch: createPiiFetch({ vault: "conversation-123" }) });
```

### Just redact some text

```js
import { PiiRemover, Vault } from "@nullmeridian/pii-remover";

const remover = new PiiRemover();
const vault = new Vault();
const { text, counts } = remover.redact("Call Grace Liu on (312) 555-0187", { vault });
// text: "Call [PERSON_1] on [PHONE_1]"   counts: { PERSON: 1, PHONE: 1 }
remover.reidentify("Booked [PERSON_1].", vault); // "Booked Grace Liu."
remover.scrub(logLine); // irreversible, for logs and traces
```

CLI: `echo "Ping Laura Bennett at 212-555-0198" | npx nullmeridian-pii redact` prints the redacted text and writes counts to stderr. It exits 3 if a blocked type is found.

### Token Firewall hook

```js
import { TokenFirewall } from "@nullmeridian/agent-firewall";
import { piiFirewallPlugin, redactFirewallMessage, restoreFirewallBody } from "@nullmeridian/pii-remover";

const pii = piiFirewallPlugin();
firewall.register(pii); // agent-to-agent messages are tokenized per conversation; blocked types are dropped
```

The firewall's allowlist gate (human, high and critical priority messages) runs **before** plugins, so those messages skip the hook. Call `redactFirewallMessage(message, pii)` on them before `submit` if they can contain PII. Use `restoreFirewallBody(body, conversationId, pii)` where a trusted reader needs the originals.

## Active filtering (v0.2): scrub every input before an agent sees it

For large volumes of data headed to agents and models: files, log dumps, JSONL datasets and live API traffic. Four modes share one detector and one placeholder scheme: a stream filter, an HTTP proxy, middleware and a batch CLI. Placeholders are typed and numbered (`[EMAIL_1]`, `[PERSON_2]`), and the same value keeps the same number within one file, stream or request. This path is **one-way**: nothing is stored that could reverse it, unless you turn on the proxy's `--restore`.

### 1. Streaming filter (Node Transform or async iterable)

```js
import { createReadStream, createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import { createScrubStream, scrubIterable } from "@nullmeridian/pii-remover";

await pipeline(createReadStream("dump.log"), createScrubStream(), createWriteStream("dump.clean.log"));

for await (const clean of scrubIterable(source)) agent.feed(clean); // any AsyncIterable<string | Uint8Array>
```

Input is scanned in 128 KiB blocks with a 16 KiB lookahead and 256 characters of left context, so a value split across chunk boundaries is still caught. Memory stays flat whatever the input size (see the numbers below). A value still running at the end of the lookahead is redacted through the next whitespace. An unterminated `BEGIN PRIVATE KEY` is redacted to the end of the input. Both rules fail closed. Blocked types are replaced with `[PRIVATE_KEY]` by default. `{ onBlock: "throw" }` stops the stream instead.

### 2. Proxy for any HTTP API

```sh
npx pii-remover proxy --target https://api.openai.com          # listens on http://127.0.0.1:4319
npx pii-remover proxy --target https://api.anthropic.com --port 4320 --audit audit.jsonl
```

Point your client's base URL at the proxy. Every request body is scrubbed before it is forwarded:
- JSON: every string value, at any depth. That covers OpenAI and Anthropic `messages`, tool arguments and system prompts. Routing fields (`model`, `role`, `type`, ids, ...) and base64 image data are left alone.
- Text, form and NDJSON bodies are scrubbed too, as are query-string values.
- gzip, deflate and br bodies are decompressed first.
- Text bodies above `--max-body` (default 32 MB) are streamed through the filter.

Responses, including SSE streams, pass through untouched and are flushed event by event. `--restore` puts the original values back into JSON, SSE and text replies; the map lives in memory for that one request. Each forwarded request carries `x-pii-redactions: <count>`, and the response also gets `x-pii-scrub-ms`. The proxy fails closed:

| situation | status | upstream called? |
|---|---|---|
| blocked type (default: `PRIVATE_KEY`) | 422, types and counts only | no |
| binary body (image, octet-stream, multipart) | 415, unless `--pass-binary` | no |
| JSON body over `--max-body` | 413 | no |
| detector error | 500 | no |
| upstream unreachable | 502 | tried |

### 3. Middleware and fetch wrapper (one line)

```js
import { piiScrubber, withPiiScrub } from "@nullmeridian/pii-remover";

app.use(piiScrubber());                 // Express/Connect, before or after express.json()
const safeFetch = withPiiScrub(fetch);  // scrubs the body and query of every outgoing request
```

`piiScrubber()` rewrites `req.body` (parsed or raw) and the query values, and sets `req.piiRedactions`. A blocked type ends the request with a 422 via `next(err)`. `withPiiScrub` handles string, JSON, `URLSearchParams`, `FormData` text fields and text `Blob`/`ArrayBuffer` bodies. It throws `PiiBlockedError` before anything is sent.

### 4. Batch CLI: files, directories, JSONL, stdin

```sh
npx pii-remover scrub dump.log -o dump.clean.log
npx pii-remover scrub ./exports -o ./exports-clean --workers 4 --audit audit.jsonl
npx pii-remover scrub chats.jsonl -o chats.clean.jsonl          # .jsonl/.ndjson: JSON strings walked per line
cat app.log | npx pii-remover scrub - > app.clean.log          # stdin to stdout
```

- Directories are mirrored. Binary files (any NUL byte) are skipped and counted.
- Each output is written to a temp file and renamed, and an output directory inside the input is refused.
- Detection runs on worker threads. The default is CPUs − 1, capped at 4, because past that the main thread is the limit. Placeholders are numbered on the main thread, so the output is byte-identical to a single-threaded run.
- A counts-only summary goes to stderr (`-q` silences it).
- `--fail-on-block` exits 3 instead of redacting blocked types.

### Audit log

`--audit audit.jsonl` (or `new RedactionAuditLog(path)` passed as `onEvent`) writes one line per redaction plus a summary line. The file is created with mode 0600. **Raw values are never logged:**

```json
{"type":"EMAIL","offset":40,"length":25,"rule":"email","action":"tokenize","placeholder":"[EMAIL_1]","hash":"640ea0d4b04cf13a69c97afd02a1eb41","source":"a.txt"}
{"summary":{"redactions":3,"byType":{"PERSON":1,"PHONE":1,"EMAIL":1},"byAction":{"tokenize":3},"blocked":[],"bytesIn":66,"bytesOut":42,"inputs":1,"skipped":0,"durationMs":56}}
```

- `offset` and `length` are UTF-8 bytes in the input. For JSON they are relative to the string field, and `path` and `line` say which field.
- `hash` is an HMAC-SHA-256 (first 128 bits) of the type and normalized value. The key is random per run, so hashes cannot be looked up or compared across runs.
- Set `--audit-key` or `PII_AUDIT_KEY` to correlate across runs. Treat that key as a secret: anyone holding it can confirm guesses.

### Throughput and latency (synthetic benchmarks)

Measured with `npm run bench:throughput -- --mb 64 --batch-mb 256 --requests 2000` and `benchmark/memory.ts`. Raw output is in `benchmark/results/active-filtering-synthetic.txt`.

**These are synthetic benchmarks.** The data comes from the dev-corpus templates plus generated filler (`benchmark/synthetic.ts`, reserved example domains only). Density is the share of lines that carry PII. They ran on a shared 8-core Xeon VM with Node 24.22.1 and a load average of 8–15 from other jobs, so treat them as lower bounds and expect run-to-run noise of ±30%.

| mode | input | throughput |
|---|---|---:|
| stream, 1 thread | 0% PII lines | 17.4 MiB/s |
| stream, 1 thread | 10% PII lines | 11.8 MiB/s |
| stream, 1 thread | 100% PII lines (worst case) | 4.3 MiB/s |
| batch text, 1 worker | 256 MiB, 10% | 12.0 MiB/s |
| batch text, 4 workers | 256 MiB, 10% | 30.1 MiB/s |
| batch JSONL, 4 workers | 256 MiB chat records | 35.7 MiB/s |
| stream 1,100 MiB, 1 thread | 10% | 12.6 MiB/s, peak RSS 341 MiB |
| stream 1,100 MiB, 4 workers | 10% | 47.0 MiB/s, peak RSS 1,143 MiB |

Memory is constant, not proportional to input:
- The 1,100 MiB single-thread run also completes under `--max-old-space-size=48` (peak RSS 268 MiB).
- The 4-worker run completes with a 96 MB main heap and 64 MB per worker (`PII_WORKER_HEAP_MB=64`), peaking at 824 MiB RSS.
- RSS above the heap cap is V8 collecting lazily. Each worker adds about 100–150 MB.

Proxy overhead, measured against a local echo upstream. "Added" means proxied minus direct at the same percentile:

| payload | direct p50 / p99 | proxied p50 / p99 | added p50 / p99 | scrub only p50 / p99 |
|---|---:|---:|---:|---:|
| 2.2 KB chat request, 3 redactions | 0.05 / 0.18 ms | 0.36 / 0.64 ms | **0.31 / 0.47 ms** | 0.20 / 0.33 ms |
| 66 KB chat request, 55 redactions | 0.30 / 3.09 ms | 5.54 / 7.91 ms | **5.2 / 4.8 ms** | 4.7 / 6.3 ms |

The hot path was optimized for this release with no change in output. The work: precompiled patterns, cheap pre-checks before each recognizer, anchored scans at candidate positions, and O(n log n) overlap resolution. A differential test showed byte-identical detections against v0.1 on 2,692 documents and 60,000 fuzz strings. Dense-corpus detection went from about 5.5 to about 7.4 MB/s on the same box.

## How it works

1. **Detect.** Every recognizer validates as well as matches: Luhn plus card-network prefixes, IBAN mod-97 plus per-country lengths, SSN structure rules, real IP parsing (loopback excluded), provider key formats, PEM blocks, `password=` style fields and URL credentials. Names come from a given-name gazetteer plus context (titles, "my name is", chat speaker prefixes, verbs, JSON `name` fields). Overlaps resolve by priority (secrets first).
2. **Apply policy per type** (`config/pii.json`):

   | action | result | reversible |
   |---|---|---|
   | `tokenize` | `[EMAIL_1]`, the same value always gets the same placeholder within a vault | yes |
   | `mask` | `***-**-1120`, `**** **** **** 1111`, `l***@example.com` | no |
   | `redact` | `[API_KEY]` | no |
   | `block` | request refused (HTTP 422), types and counts in the error | n/a |
   | `allow` | left as is | n/a |

   Defaults: PII is tokenized, `API_KEY` and `PASSWORD` are redacted (the model never needs them back), `PRIVATE_KEY` blocks the request. Also `allowList`, `denyList` (force values from your CRM), and `disabled`.
3. **Vault.** One vault per conversation (`x-nullmeridian-vault: <id>` header, or the `vault` SDK option), with an idle TTL and LRU caps. Requests without an id get a throwaway vault. Optional encrypted snapshot on `vault.persistPath`: post-quantum sealed (X25519 + ML-KEM, key in `NULLMERIDIAN_PII_VAULT_SEAL_KEY`) or AES-256-GCM with an HKDF per-file key (root key in `NULLMERIDIAN_PII_VAULT_KEY`).
4. **Restore.** JSON replies and SSE streams are restored, including placeholders split across stream chunks, tool-call arguments, and the Responses API.

### What gets redacted

Chat Completions `messages` (string or content parts), `tool_calls[].function.arguments`, legacy `function_call`; Responses `input`, `instructions` and `function_call_output`; Completions `prompt`.

### Fail-closed rules

| situation | response | upstream called? |
|---|---|---|
| blocked type found | 422 `nullmeridian_pii_blocked` (types and counts only) | no |
| detector or vault error | 500 `nullmeridian_pii_failed_closed` | no |
| route it does not understand (`/v1/embeddings`, files, ...) | 404 | no |
| invalid JSON, or a body that is not a JSON object (also on `/v1/redact` and `/v1/reidentify`) | 400 | no |
| body over 5,000,000 bytes (`serve`) | 413 `nullmeridian_pii_body_too_large` | no |
| private key header with key material but no END marker (truncated paste) | 422 `nullmeridian_pii_blocked`, same as a complete key | no |
| upstream unreachable | 502 | tried |

This is the opposite of the Token Firewall, which fails *open* (a broken plugin must not stop agents talking). A broken redactor must not leak data, so the hook returns `drop` on any error and never throws.

### Endpoints

| | |
|---|---|
| `POST /v1/chat/completions`, `/v1/responses`, `/v1/completions` | redact, forward, restore |
| `POST /v1/redact` `{text, vault?, mode?, receipt?, receiptSpans?, sealTo?}` | `{text, counts, entities (no values), vault}`, plus a signed `receipt` and a `sealedVault` envelope when asked |
| `GET /v1/receipts/key` | receipt signing key (ML-DSA-65 + Ed25519 public key, key id) |
| `POST /v1/receipts/verify` `{receipt, output?}` | `{ok, keyId}` or `{ok: false, reason}` |
| `GET /v1/pqc` | runtime PQC support (Node, OpenSSL, ML-KEM-768/1024, ML-DSA-65) |
| `POST /v1/reidentify` `{text, vault}` | `{text}` |
| `GET /v1/audit?limit=` | counts-only entries |
| `GET /v1/metrics` | totals by type, action and outcome |
| `GET /health` | |

Audit entries hold a timestamp, route, outcome, model, counts per type, actions, HTTP status, latency and a reason. They never hold values, vault ids, or text. A test checks this.

## Post-quantum crypto and PHI (v0.3)

All primitives are Node's built-in `node:crypto` (OpenSSL 3.5+): no third-party crypto, no custom primitives. PQC features need Node 24.7 or newer; on older runtimes they fail closed (`PqcUnavailableError`, HTTP 501) and the rest of the package still works.

| what | construction |
|---|---|
| sealed vault maps and snapshots (`vault.seal()`, `Vault.openSealed()`, `VaultStore.saveSealed()`, `/v1/redact` `sealTo`) | hybrid KEM: FIPS 203 ML-KEM-768 or ML-KEM-1024 + X25519, combined with HKDF-SHA256 over both secrets (salt = length-prefixed transcript of suite, both ciphertexts, both recipient keys), then AES-256-GCM (96-bit random IV, pinned 128-bit tag, length-framed AAD). Fresh encapsulation and ephemeral key per message. |
| redaction receipts (`receiptKey` option, `/v1/redact` `receipt: true`) | hybrid signature: FIPS 204 ML-DSA-65 (with a FIPS 204 context string) AND Ed25519, both over one domain-separated message that binds label, suite, purpose and key id. Verification needs both. The receipt holds types, counts, actions, optional offsets/lengths, the policy digest, a timestamp, a nonce, and SHA-256 + SHA3-256 of the redacted output. No input text, no values, no input hash (a hash of a short value can be brute-forced). |
| sealed audit files (`new RedactionAuditLog(path, { signingKey })`) | the closing line signs the line count and SHA-256 + SHA3-256 of every byte before it; `verifyRedactionAuditLog()` rejects any edit, insertion, deletion, reordering or truncation. Audit lines hold HMAC-SHA-256 hashes, types, offsets and lengths only. |
| AES-256-GCM snapshot (`NULLMERIDIAN_PII_VAULT_KEY`) | format v2: HKDF-SHA256 per-file key from the root key and a random salt, header (magic, version, algorithm, key id, salt) authenticated as AAD with a purpose string, 16-byte tag pinned, atomic write with fsync. Weak root keys are refused. v1 files need `allowLegacy` to migrate. |
| canonical form for everything signed | RFC 8785 (JCS). Non-JSON values and `__proto__` / `constructor` / `prototype` keys throw instead of being dropped. |

Keys: `pii-remover keygen seal [--kem ml-kem-1024]` and `pii-remover keygen sign` print a key pair as JSON. The private half is a secret.

The test suite includes NIST ACVP known-answer tests (ML-KEM-768/1024 keyGen, ML-DSA-65 keyGen and sigVer), RFC 8785 vectors, an independently computed combiner KAT, and a negative matrix from an internal crypto review: a flipped bit in every envelope field, short tags and wrong IV lengths, low-order X25519 keys, out-of-range ML-KEM coefficients, cross-purpose replay, swapped key ids, and missing or substituted signature components.

New detection in v0.3:

- **PHI:** `MRN` (after a record-number label), `NPI` (label plus the Luhn check over 80840 + NPI), `HEALTH_ID` (member, policy, group, subscriber, Medicare MBI, Medicaid and insurance ids after a label), `DOB` (a date after a birth label), and patient / subscriber / insured names after their label. All are tokenized by default, so they round-trip through the vault.
- **Secrets:** Slack app tokens and webhook URLs, Stripe webhook secrets, Google OAuth tokens and client secrets, npm, Hugging Face, SendGrid, PyPI, Shopify and Twilio keys, any JWT whose header decodes to JSON with an `alg`, and PEM keys inside JSON strings (escaped newlines), truncated or not.
- **Obfuscation:** URL-encoding, backslash escapes (`\xHH`, `\uHHHH`) and HTML character references (`&#x40;`, `&commat;`), base64 / base64url payloads (including short padded runs and MIME line-wrapped blocks), hex payloads (plain, `0x`-prefixed or byte-separated like `31 32 2d`), every Unicode Default_Ignorable and format (`Cf`) character (zero-width, bidi, tag, variation selectors, Hangul fillers, combining grapheme joiner), combining marks stacked on ASCII, soft hyphens, full-width forms, NFKC compatibility digits and common Cyrillic / Greek homoglyphs. Repeated layers of one codec (`%252540`, base64 of base64) are peeled inside one view; different codecs nest up to 2 levels. On by default (`deobfuscate: false` turns it off).
- **Structured JSON:** `Scrubber.scrubJson` skips full free-text detection for structural chat fields (`model`, `id`, `detail`, ...) but still replaces keys, emails, SSNs, cards and IBANs found there; object keys are scrubbed too (also in `PiiRemover.scrubObject`).

## Accuracy: measured, not claimed

All numbers below come from `npm run benchmark` and `tools/eval-external.ts`; raw output is in `benchmark/results/`. **Strict** means the exact span with the right type. **Overlap** means the right type covering at least part of the value.

### 1. Independent dataset (the number to trust most)

[ai4privacy/open-pii-masking-500k-ai4privacy](https://huggingface.co/datasets/ai4privacy/open-pii-masking-500k-ai4privacy) validation split, English, CC BY 4.0. It was not written by us and is not committed. We tuned only on records with even ids and report the odd half: **14,975 records, 1.6 M characters.**

| type | gold | strict P | strict R | overlap P | overlap R |
|---|---:|---:|---:|---:|---:|
| PERSON | 12,998 | 82.6% | 48.4% | 90.0% | **54.5%** |
| EMAIL | 1,772 | 95.7% | 95.0% | 100.0% | **99.3%** |
| PHONE | 2,267 | 90.8% | 91.0% | 97.2% | **97.9%** |
| ADDRESS | 2,147 | 58.1% | 30.2% | 97.2% | **50.8%** |
| SSN (all labels) | 315 | 100.0% | 20.0% | 100.0% | 20.0% |
| SSN, US `ddd-dd-dddd` format only | 72 | | 87.5% | | 87.5% |
| CREDIT_CARD (all labels) | 280 | 91.7% | 11.8% | 91.7% | 11.8% |
| CREDIT_CARD, Luhn-valid only | 33 | | 100.0% | | 100.0% |

Speed: 0.236 ms per KB of text on this run (single thread, box CPU).

How to read it:
- Structured values are strong: emails 99.3% and phones 97.9% recall, with high precision.
- **Names and addresses are where v0.1 is weak: about half are missed.** The name detector depends on a given-name list and context cues, and the address detector on house-number and street-word patterns. Free text that has neither gets through. A per-cause breakdown of misses is still on the to-do list.
- Most SSN and card labels in this dataset are not valid numbers (wrong format or failed Luhn). v0.1 deliberately only redacts numbers that validate, to avoid redacting order IDs. On the valid subsets, recall is 87.5% and 100%.
- Not detected in v0.1 at all (not scored above): dates, times, cities alone, ZIP codes alone, ages, gender, ID card, passport, tax and driver's license numbers.
- IBAN, IP addresses and the secret types (API keys, private keys, passwords) have no labels in this dataset. They are only measured on our own corpora below.

### 2. Holdout (frozen before any detector code was written)

92 hand-written synthetic records covering all 11 types. First run, recorded verbatim in `benchmark/results/holdout-first-run.txt`:

| | precision | recall |
|---|---:|---:|
| all types, strict | 100.0% | 98.9% |
| PERSON | 100.0% | 96.8% (missed "Lucas Moreau") |
| every other type (EMAIL, PHONE, ADDRESS, SSN, CREDIT_CARD, IBAN, IP_ADDRESS, API_KEY, PRIVATE_KEY, PASSWORD) | 100.0% | 100.0% |

It scores 100% now, but only because later general fixes happened to cover that miss; we don't count that. The holdout is small, and its author also wrote the detector, so it shows that the design works on all 11 types. It does not show real-world accuracy.

### 3. Dev corpus

400 template-generated records (seed 20261127) used for tuning. It scores 100% on every type. That only proves the templates are covered, so don't quote it.

## Limitations

- Pattern and gazetteer based. No NER model, so free-text names and addresses get about 50% recall (see above). Use `denyList` for names you know, and `block` for types you can't risk.
- A private-key header with key material after it but no END marker is treated as a key through the end of the text (fail closed). A bare mention of the header with no key body after it is left alone. The streaming and batch scrubbers apply their own, stricter open-key rule.
- Literal placeholder-shaped text in your input (for example `[EMAIL_1]` written by a user) is never issued as a token for a real value, so redact then restore returns exactly what you sent. Placeholders this vault already issued are restored.
- Not detected today (checked, not measured): emails with non-ASCII letters (`josé@exämple.com`) and spelled-out forms ("alice dot smith at example dot com"). Zero-width characters, full-width forms, common homoglyphs, URL-encoding, base64 and hex payloads are decoded since v0.3 (see Post-quantum crypto and PHI above); a hit inside a base64/hex run redacts the whole run.
- PHI identifiers (MRN, health-plan ids, DOB) are recognized only after a label ("MRN:", "Member ID", "DOB"). NPIs need a label and a valid check digit. Unlabeled record numbers are not caught.
- The holdout (frozen before v0.3) has no PHI labels, so its one record with a DOB and a member id now counts 2 "false positives" (precision 97.9%). They are real PHI; the holdout was not edited.
- Only redacts what the client sends. Model replies are restored, not scanned for new PII.
- The v0.1 vault proxy (`serve`) handles OpenAI-format APIs only (Chat Completions, Responses, Completions) and refuses other routes. The v0.2 `proxy` forwards any route.
- Active filtering does not scrub headers or URL paths, only bodies and query values. Responses are not scanned; `--restore` only puts values back.
- Binary bodies and files are refused or skipped, never scanned: images, PDFs, office documents and archives. Extract the text first.
- If a blocked type turns up partway through a streamed body (over `--max-body`), the upstream request is aborted mid-stream. Part of the body may already have been sent, scrubbed. JSON bodies are always checked in full before anything is sent.
- With `--workers`, each worker adds about 100–150 MB RSS. Single-threaded streaming peaks around 300 MB RSS by default and works under a 48 MB heap cap.
- English-centric name list, and US/UK/EU address shapes.
- Vaults live in memory, plus an optional encrypted snapshot on shutdown. Restarting without a snapshot loses the mapping for in-flight conversations.
- TypeScript users get JS only for now. The source `.ts` ships in `src/` for reference.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). The short version: synthetic data only, no key literals, never tune on the holdout, and report the real numbers.

```sh
npm test                                  # 152 tests, ~20 s
npm run benchmark -- --holdout --errors
npm run bench:throughput -- --mb 64 --batch-mb 256 --requests 2000
node --experimental-strip-types benchmark/memory.ts --mb 1100 --workers 0
node --experimental-strip-types tools/eval-external.ts path/to/validation.jsonl --lang en --half odd
npm run build && npm run pack:local   # tarball in dist-pkg/
```

## License and attribution

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 NullMeridian.

The external evaluation uses the ai4privacy open-pii-masking-500k dataset (CC BY 4.0). It is downloaded locally for evaluation and is not distributed with this project.
