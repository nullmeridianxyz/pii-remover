#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { loadConfig } from "./config.ts";
import { PiiBlockedError, PiiRemover } from "./remover.ts";
import { startServer, VERSION } from "./server.ts";
import {
  exportHybridPrivateKey,
  exportHybridPublicKey,
  exportSigningPrivateKey,
  exportSigningPublicKey,
  generateHybridKeyPair,
  generateSigningKeyPair,
  hybridPublicFromPrivate,
  importHybridPrivateKey,
  type KemAlgorithm,
} from "./pqc.ts";
import { parseVaultKey, vaultKeyFromEnv } from "./vault.ts";

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : undefined;
}

function portOf(value: string | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  const port = Number(value);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    process.stderr.write(`--port must be an integer between 0 and 65535 (got "${value}")\n`);
    process.exit(2);
  }
  return port;
}

function size(value: string | undefined): number | undefined {
  if (!value) return undefined;
  const m = /^(\d+(?:\.\d+)?)\s*(b|kb|k|mb|m|gb|g)?$/i.exec(value.trim());
  if (!m) throw new Error(`Bad size: ${value}`);
  const mult: Record<string, number> = { b: 1, k: 1024, kb: 1024, m: 1024 ** 2, mb: 1024 ** 2, g: 1024 ** 3, gb: 1024 ** 3 };
  return Math.round(Number(m[1]) * mult[(m[2] ?? "b").toLowerCase()]);
}

const USAGE = `NullMeridian PII Remover ${VERSION}

Active filtering:
  pii-remover scrub <file|dir|-> [-o <file|dir|->] [--jsonl] [--workers N] [--audit audit.jsonl]
                    [--audit-key KEY] [--config pii.json] [--fail-on-block]
      Scrub files, directory trees, JSONL or stdin. Summary (counts only) on stderr.
  pii-remover proxy --target <url> [--port 4319] [--host 127.0.0.1] [--restore] [--audit audit.jsonl]
                    [--max-body 32mb] [--pass-binary] [--config pii.json]
      Scrubbing HTTP proxy for any API: request bodies and query values are scrubbed before forwarding.

OpenAI-compatible vault proxy (reversible, v0.1):
  pii-remover serve  [--config config/pii.json] [--port 4318] [--host 127.0.0.1]
  pii-remover redact [--config file] [--mode live|log]  < input.txt   (counts on stderr; exit 3 if blocked)

Post-quantum keys (printed as JSON on stdout; the private half is a secret):
  pii-remover keygen seal [--kem ml-kem-768|ml-kem-1024]   hybrid X25519 + ML-KEM key for sealed vault snapshots
  pii-remover keygen sign                                   ML-DSA-65 + Ed25519 key for redaction receipts / audit seals
  Env: NULLMERIDIAN_PII_VAULT_SEAL_KEY (nmsk1.) seals vault.persistPath with X25519 + ML-KEM + AES-256-GCM;
       NULLMERIDIAN_PII_SIGNING_KEY (nmss2.) signs receipts. NULLMERIDIAN_PII_VAULT_KEY keeps the AES-256-GCM
       snapshot (HKDF per-file key).
`;

const command = process.argv[2] ?? "help";

if (command === "scrub") {
  const { values, positionals } = parseArgs({
    args: process.argv.slice(3),
    allowPositionals: true,
    options: {
      output: { type: "string", short: "o" },
      jsonl: { type: "boolean" },
      workers: { type: "string", short: "w" },
      audit: { type: "string" },
      "audit-key": { type: "string" },
      config: { type: "string" },
      "fail-on-block": { type: "boolean" },
      quiet: { type: "boolean", short: "q" },
    },
  });
  const input = positionals[0];
  if (!input) {
    process.stderr.write(USAGE);
    process.exit(2);
  }
  const { scrubPath } = await import("./batch.ts");
  try {
    const summary = await scrubPath(input, values.output, {
      config: loadConfig(values.config),
      jsonl: values.jsonl ? true : "auto",
      workers: values.workers !== undefined ? Number(values.workers) : undefined,
      auditPath: values.audit,
      auditKey: values["audit-key"] ?? process.env.PII_AUDIT_KEY,
      onBlock: values["fail-on-block"] ? "throw" : "redact",
    });
    if (!values.quiet) process.stderr.write(`${JSON.stringify({ summary })}\n`);
  } catch (error) {
    if (error instanceof PiiBlockedError) {
      process.stderr.write(`${error.message} Scrub stopped; no output file was written (stdout may hold partial output).\n`);
      process.exit(3);
    }
    process.stderr.write(`pii-remover scrub: ${(error as Error).message}\n`);
    process.exit(1);
  }
} else if (command === "proxy") {
  const { values } = parseArgs({
    args: process.argv.slice(3),
    options: {
      target: { type: "string", short: "t" },
      port: { type: "string", short: "p" },
      host: { type: "string" },
      restore: { type: "boolean" },
      audit: { type: "string" },
      "audit-key": { type: "string" },
      "max-body": { type: "string" },
      "pass-binary": { type: "boolean" },
      config: { type: "string" },
    },
  });
  if (!values.target) {
    process.stderr.write(USAGE);
    process.exit(2);
  }
  const { startActiveProxy } = await import("./active-proxy.ts");
  const running = await startActiveProxy({
    target: values.target,
    port: portOf(values.port, 4319),
    host: values.host ?? "127.0.0.1",
    restore: values.restore,
    auditPath: values.audit,
    auditKey: values["audit-key"] ?? process.env.PII_AUDIT_KEY,
    maxBody: size(values["max-body"]),
    passBinary: values["pass-binary"],
    config: loadConfig(values.config),
  });
  const stop = async () => {
    await running.close();
    process.stderr.write(`${JSON.stringify({ summary: running.stats.summary() })}\n`);
    process.exit(0);
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  console.log(`NullMeridian PII Remover proxy on ${running.url} -> ${values.target}${values.restore ? " (restore on)" : ""}`);
} else if (command === "serve") {
  const config = loadConfig(arg("config"));
  const port = portOf(arg("port"), config.server.port);
  const host = arg("host") ?? config.server.host;
  const running = await startServer({ config, port, host });
  const sealKeyText = process.env.NULLMERIDIAN_PII_VAULT_SEAL_KEY;
  if (config.vault.persistPath && sealKeyText) {
    // Post-quantum snapshot: sealed to a hybrid X25519 + ML-KEM key.
    const privateKey = importHybridPrivateKey(sealKeyText);
    const publicKey = hybridPublicFromPrivate(privateKey);
    try {
      running.vaults.loadSealed(config.vault.persistPath, privateKey);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    const save = () => running.vaults.saveSealed(config.vault.persistPath!, publicKey);
    process.on("SIGINT", () => {
      save();
      process.exit(0);
    });
    process.on("SIGTERM", () => {
      save();
      process.exit(0);
    });
  } else if (config.vault.persistPath) {
    const key = parseVaultKey(vaultKeyFromEnv());
    try {
      running.vaults.load(config.vault.persistPath, key);
    } catch (error) {
      // No snapshot yet is fine. A wrong key or a corrupt file is not: refuse to start rather than silently lose the vault.
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    const save = () => running.vaults.save(config.vault.persistPath!, key);
    process.on("SIGINT", () => {
      save();
      process.exit(0);
    });
    process.on("SIGTERM", () => {
      save();
      process.exit(0);
    });
  }
  console.log(`NullMeridian PII Remover listening on ${running.url} -> upstream ${config.upstream.baseUrl}`);
} else if (command === "keygen") {
  const kind = process.argv[3];
  if (kind === "seal") {
    const kem = (arg("kem") ?? "ml-kem-768") as KemAlgorithm;
    const pair = generateHybridKeyPair(kem);
    process.stdout.write(`${JSON.stringify({ kind: "seal", alg: `X25519+${kem.toUpperCase()}`, kid: pair.publicKey.kid, publicKey: exportHybridPublicKey(pair.publicKey), privateKey: exportHybridPrivateKey(pair.privateKey) }, null, 2)}\n`);
  } else if (kind === "sign") {
    const pair = generateSigningKeyPair();
    process.stdout.write(`${JSON.stringify({ kind: "sign", alg: "ML-DSA-65+Ed25519", keyId: pair.keyId, publicKey: exportSigningPublicKey(pair.publicKey), privateKey: exportSigningPrivateKey(pair) }, null, 2)}\n`);
  } else {
    process.stderr.write("Usage: pii-remover keygen seal|sign [--kem ml-kem-768|ml-kem-1024]\n");
    process.exit(2);
  }
} else if (command === "redact") {
  const config = loadConfig(arg("config"));
  const remover = new PiiRemover(config);
  const input = readFileSync(0, "utf8");
  const mode = arg("mode") === "log" ? "log" : "live";
  try {
    const result = remover.redact(input, { mode });
    process.stdout.write(result.text);
    process.stderr.write(`${JSON.stringify(result.counts)}\n`);
  } catch (error) {
    if (error instanceof PiiBlockedError) {
      process.stderr.write(`${error.message}\n`);
      process.exit(3);
    }
    throw error;
  }
} else {
  console.log(USAGE);
}
