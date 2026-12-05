import { readFileSync } from "node:fs";
import { ENTITY_TYPES, POLICY_ACTIONS, type EntityType, type PiiConfig, type PolicyAction } from "./types.ts";

export const DEFAULT_CONFIG: PiiConfig = {
  policy: {
    PERSON: "tokenize",
    EMAIL: "tokenize",
    PHONE: "tokenize",
    ADDRESS: "tokenize",
    SSN: "tokenize",
    CREDIT_CARD: "tokenize",
    IBAN: "tokenize",
    IP_ADDRESS: "tokenize",
    API_KEY: "redact",
    PRIVATE_KEY: "block",
    PASSWORD: "redact",
    MRN: "tokenize",
    NPI: "tokenize",
    HEALTH_ID: "tokenize",
    DOB: "tokenize",
  },
  defaultAction: "tokenize",
  allowList: [],
  denyList: [],
  disabled: [],
  deobfuscate: true,
  vault: { ttlMs: 60 * 60 * 1000, maxVaults: 10_000, maxEntriesPerVault: 10_000 },
  audit: { keep: 1000 },
  server: { host: "127.0.0.1", port: 4318 },
  upstream: { baseUrl: "https://api.openai.com" },
};

export function isEntityType(value: unknown): value is EntityType {
  return typeof value === "string" && (ENTITY_TYPES as readonly string[]).includes(value);
}

export function isPolicyAction(value: unknown): value is PolicyAction {
  return typeof value === "string" && (POLICY_ACTIONS as readonly string[]).includes(value);
}

/** Merge a partial config over the defaults and validate it. Throws on an unknown type or action. */
export function resolveConfig(partial: Partial<PiiConfig> = {}): PiiConfig {
  const config: PiiConfig = {
    ...DEFAULT_CONFIG,
    ...partial,
    policy: { ...DEFAULT_CONFIG.policy, ...(partial.policy ?? {}) },
    vault: { ...DEFAULT_CONFIG.vault, ...(partial.vault ?? {}) },
    audit: { ...DEFAULT_CONFIG.audit, ...(partial.audit ?? {}) },
    server: { ...DEFAULT_CONFIG.server, ...(partial.server ?? {}) },
    upstream: { ...DEFAULT_CONFIG.upstream, ...(partial.upstream ?? {}) },
    allowList: [...(partial.allowList ?? DEFAULT_CONFIG.allowList)],
    denyList: [...(partial.denyList ?? DEFAULT_CONFIG.denyList)],
    disabled: [...(partial.disabled ?? DEFAULT_CONFIG.disabled)],
  };
  for (const [type, action] of Object.entries(config.policy)) {
    if (!isEntityType(type)) throw new Error(`Unknown entity type in policy: ${type}`);
    if (!isPolicyAction(action)) throw new Error(`Unknown action "${String(action)}" for ${type}`);
  }
  if (!isPolicyAction(config.defaultAction)) throw new Error(`Unknown defaultAction: ${String(config.defaultAction)}`);
  for (const entry of config.denyList) {
    if (!isEntityType(entry.type)) throw new Error(`Unknown entity type in denyList: ${String(entry.type)}`);
  }
  for (const type of config.disabled) {
    if (!isEntityType(type)) throw new Error(`Unknown entity type in disabled: ${String(type)}`);
  }
  return config;
}

export function loadConfig(path?: string): PiiConfig {
  if (!path) return resolveConfig();
  return resolveConfig(JSON.parse(readFileSync(path, "utf8")) as Partial<PiiConfig>);
}

export function actionFor(config: PiiConfig, type: EntityType): PolicyAction {
  return config.policy[type] ?? config.defaultAction;
}
