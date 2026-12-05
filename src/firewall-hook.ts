import { PiiRemover } from "./remover.ts";
import type { Counts } from "./types.ts";
import { VaultStore } from "./vault.ts";

/**
 * Structural copies of the NullMeridian Agent Firewall plugin types (@nullmeridian/agent-firewall, src/types.ts),
 * so this package does not depend on the firewall at runtime.
 */
export interface FirewallMessageLike {
  id: string;
  conversationId: string;
  body: string;
  origin: "agent" | "human";
  [key: string]: unknown;
}
export interface FirewallPluginContext {
  message: FirewallMessageLike;
  body: string;
}
export type FirewallPluginEffect =
  | { type: "drop"; reason: string }
  | { type: "rewrite"; body: string; reason: string };
export interface FirewallPlugin {
  name: string;
  apply(ctx: FirewallPluginContext): FirewallPluginEffect | null;
}

export interface PiiFirewallHookOptions {
  remover?: PiiRemover;
  /** Placeholders are kept per conversation, so every agent in a thread sees the same [PERSON_1]. */
  vaults?: VaultStore;
  name?: string;
}

function describe(counts: Counts): string {
  return Object.entries(counts)
    .map(([t, n]) => `${t} x${n}`)
    .join(", ");
}

/**
 * A Token Firewall plugin that tokenizes PII and secrets in agent-to-agent messages before delivery.
 *
 * Fails closed: a "block" type, or any detector error, drops the message instead of delivering it.
 * (The firewall itself fails open when a plugin throws, so this plugin never throws.)
 *
 * Note: the firewall's allowlist gate runs before plugins, so human-origin and high/critical-priority
 * messages pass byte for byte and never reach this hook. Scrub those with `redactFirewallMessage`
 * before calling firewall.submit() if they must be covered.
 */
export function piiFirewallPlugin(options: PiiFirewallHookOptions = {}): FirewallPlugin & { vaults: VaultStore; remover: PiiRemover } {
  const remover = options.remover ?? new PiiRemover();
  const vaults = options.vaults ?? new VaultStore(remover.config.vault);
  return {
    name: options.name ?? "nullmeridian-pii",
    remover,
    vaults,
    apply(ctx) {
      try {
        const vault = vaults.getOrCreate(`conversation:${ctx.message.conversationId}`);
        const result = remover.redact(ctx.body, { vault, throwOnBlock: false });
        if (result.blocked.length > 0) {
          return { type: "drop", reason: `Dropped by PII policy: message contains ${result.blocked.join(", ")}.` };
        }
        if (result.entities.length === 0) return null;
        return { type: "rewrite", body: result.text, reason: `Tokenized PII/secrets: ${describe(result.counts)}.` };
      } catch {
        return { type: "drop", reason: "PII detection failed; message dropped (fail closed)." };
      }
    },
  };
}

/** Redact a firewall message before submit(), for traffic the allowlist gate would pass untouched. */
export function redactFirewallMessage<M extends FirewallMessageLike>(
  message: M,
  hook: { remover: PiiRemover; vaults: VaultStore },
): M {
  const vault = hook.vaults.getOrCreate(`conversation:${message.conversationId}`);
  const result = hook.remover.redact(message.body, { vault });
  return { ...message, body: result.text };
}

/** Restore placeholders for a reader who is allowed to see originals (a human, or an authorized tool). */
export function restoreFirewallBody(body: string, conversationId: string, hook: { vaults: VaultStore }): string {
  const vault = hook.vaults.get(`conversation:${conversationId}`);
  return vault ? vault.restore(body) : body;
}
