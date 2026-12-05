export { PiiRemover, PiiBlockedError, maskValue, addCounts, type RedactOptions } from "./remover.ts";
export { detect, resolveOverlaps, PiiDetectionError } from "./detect.ts";
export { Vault, VaultStore, VaultFullError, PLACEHOLDER_RE, normalizeValue, parseVaultKey, vaultKeyFromEnv, vaultKeyId, encryptJson, decryptJson, writeFileAtomic } from "./vault.ts";
export { StreamRestorer, SseRestorer } from "./stream.ts";
export { redactRequestBody, restoreJson } from "./openai.ts";
export { proxyRequest, REDACTED_ROUTES, VAULT_HEADER, LEGACY_VAULT_HEADER } from "./proxy.ts";
export { startServer, SERVICE_NAME, VERSION } from "./server.ts";
export { createPiiFetch, PiiClient } from "./sdk.ts";
export { piiFirewallPlugin, redactFirewallMessage, restoreFirewallBody } from "./firewall-hook.ts";
export { AuditLog, type AuditEntry, type AuditMetrics } from "./audit.ts";
export { DEFAULT_CONFIG, resolveConfig, loadConfig } from "./config.ts";
export * from "./types.ts";
export {
  Scrubber,
  ScrubStats,
  ScrubSession,
  BlockPipeline,
  HashTokenizer,
  Hasher,
  scanBlock,
  vaultTokenizer,
  DEFAULT_SKIP_KEYS,
  BLOCK_DEFAULTS,
  type ScrubberOptions,
  type RedactionEvent,
  type ScrubSummary,
  type Span,
} from "./scrub.ts";
export { createScrubStream, scrubIterable, ScrubTransform, type ScrubStreamOptions } from "./filter-stream.ts";
export { RedactionAuditLog, verifyRedactionAuditLog, AUDIT_LOG_PURPOSE, type AuditSeal, type AuditVerifyResult } from "./redaction-audit.ts";
export { createReceipt, signReceipt, verifyReceipt, receiptDigest, policyVersion, RECEIPT_TYPE, RECEIPT_PURPOSE, type RedactionReceipt, type SignedReceipt, type ReceiptVerifyResult } from "./receipt.ts";
export { deobfuscatedDetections, unicodeView, urlView, decodeBase64Run, decodeHexRun, mayBeObfuscated } from "./obfuscation.ts";
export { isNpi, isJwt, isLabeledId, isCardNumber, isSsn, ibanChecksumOk, luhn } from "./validate.ts";
export * as pqc from "./pqc.ts";
export {
  generateHybridKeyPair,
  exportHybridPublicKey,
  importHybridPublicKey,
  exportHybridPrivateKey,
  importHybridPrivateKey,
  hybridPublicFromPrivate,
  sealHybrid,
  openHybrid,
  sealJson,
  openJson,
  serializeEnvelope,
  parseEnvelope,
  generateSigningKeyPair,
  exportSigningPublicKey,
  importSigningPublicKey,
  exportSigningPrivateKey,
  importSigningPrivateKey,
  signObject,
  verifyObject,
  canonicalJson,
  pqcSupport,
  PqcIntegrityError,
  PqcUnavailableError,
  type HybridKeyPair,
  type HybridPublicKey,
  type HybridPrivateKey,
  type SealedEnvelope,
  type SigningKeyPair,
  type SigningPublicKey,
  type SignedObject,
} from "./pqc.ts";
export { scrubPath, type BatchOptions } from "./batch.ts";
export { ScanPool, scrubTextParallel, scrubJsonlParallel, defaultWorkers } from "./parallel.ts";
export { scrubJsonLine } from "./jsonl.ts";
export { bodyKind, scrubBodyText, scrubQuery } from "./body.ts";
export { startActiveProxy, REDACTIONS_HEADER, type ActiveProxyOptions, type RunningActiveProxy } from "./active-proxy.ts";
export { piiScrubber, withPiiScrub, type MiddlewareOptions, type ScrubFetchOptions } from "./middleware.ts";
