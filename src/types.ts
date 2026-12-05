export const ENTITY_TYPES = [
  "PERSON",
  "EMAIL",
  "PHONE",
  "ADDRESS",
  "SSN",
  "CREDIT_CARD",
  "IBAN",
  "IP_ADDRESS",
  "API_KEY",
  "PRIVATE_KEY",
  "PASSWORD",
  // Medical / PHI identifiers (HIPAA Safe Harbor categories): medical record numbers, provider NPIs,
  // health plan member / policy / group / subscriber ids, and dates of birth.
  "MRN",
  "NPI",
  "HEALTH_ID",
  "DOB",
] as const;

export type EntityType = (typeof ENTITY_TYPES)[number];

/** What happens to a detected value. */
export const POLICY_ACTIONS = ["tokenize", "redact", "mask", "block", "allow"] as const;
export type PolicyAction = (typeof POLICY_ACTIONS)[number];

export interface Detection {
  type: EntityType;
  start: number;
  end: number;
  value: string;
  /** Recognizer that produced it, for debugging. Never logged with the value. */
  recognizer: string;
}

/** A detection after policy was applied. Carries no raw value. */
export interface AppliedEntity {
  type: EntityType;
  start: number;
  end: number;
  action: PolicyAction;
  replacement: string;
}

export type Counts = Partial<Record<EntityType, number>>;

export interface RedactResult {
  text: string;
  entities: AppliedEntity[];
  counts: Counts;
  actions: Partial<Record<PolicyAction, number>>;
  /** Types whose policy is "block" that were found. Non-empty means the text must not be sent. */
  blocked: EntityType[];
}

export interface PiiConfig {
  /** Action per entity type. Missing types use defaultAction. */
  policy: Partial<Record<EntityType, PolicyAction>>;
  defaultAction: PolicyAction;
  /** Values that are never treated as PII (case-insensitive exact match), e.g. "Police Officer". */
  allowList: string[];
  /** Values that are always treated as PII of the given type, e.g. names from a CRM export. */
  denyList: Array<{ type: EntityType; value: string }>;
  /** Detectors to switch off entirely. */
  disabled: EntityType[];
  /**
   * Also scan decoded / normalized views of the text: URL-encoding (%40), base64 and hex payloads, zero-width
   * characters, full-width forms and common homoglyphs (NFKC). A hit inside an encoded run redacts the whole run.
   * Default true.
   */
  deobfuscate?: boolean;
  vault: {
    /** Idle time before a named vault is dropped, in ms. */
    ttlMs: number;
    maxVaults: number;
    maxEntriesPerVault: number;
    /** Optional encrypted snapshot file. Needs NULLMERIDIAN_PII_VAULT_KEY (32 bytes, hex or base64). For post-quantum sealed snapshots see VaultStore.saveSealed(). */
    persistPath?: string;
  };
  audit: {
    /** Optional JSONL file for counts-only audit entries. */
    path?: string;
    /** Entries kept in memory for GET /v1/audit. */
    keep: number;
  };
  server: { host: string; port: number };
  upstream: {
    /** e.g. https://api.openai.com. The proxy appends the request path (/v1/chat/completions). */
    baseUrl: string;
    /** Optional env var holding an upstream key, used only when the client sends no Authorization header. */
    apiKeyEnv?: string;
  };
}
