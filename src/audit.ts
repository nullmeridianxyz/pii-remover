import { appendFileSync } from "node:fs";
import type { Counts, EntityType, PolicyAction } from "./types.ts";

export type AuditOutcome = "forwarded" | "blocked" | "error" | "redacted" | "reidentified";

/**
 * One audit line. Counts only: never text, values, placeholders-to-value maps, or vault ids.
 */
export interface AuditEntry {
  ts: string;
  route: string;
  outcome: AuditOutcome;
  /** Upstream model name if the request named one. */
  model?: string;
  counts: Counts;
  actions: Partial<Record<PolicyAction, number>>;
  status?: number;
  latencyMs?: number;
  /** Short machine reason, e.g. "policy_block", "detector_error", "upstream_unreachable". */
  reason?: string;
  /** Signed receipt issued for this request: signer key id and receipt nonce only. */
  receipt?: { keyId: string; nonce: string };
}

export interface AuditMetrics {
  requests: number;
  outcomes: Partial<Record<AuditOutcome, number>>;
  byType: Counts;
  byAction: Partial<Record<PolicyAction, number>>;
}

export class AuditLog {
  private readonly entries: AuditEntry[] = [];
  private readonly keep: number;
  private readonly path?: string;
  private readonly metricsState: AuditMetrics = { requests: 0, outcomes: {}, byType: {}, byAction: {} };

  constructor(options: { keep?: number; path?: string } = {}) {
    this.keep = options.keep ?? 1000;
    this.path = options.path;
  }

  record(entry: Omit<AuditEntry, "ts"> & { ts?: string }): AuditEntry {
    const full: AuditEntry = {
      ts: entry.ts ?? new Date().toISOString(),
      route: entry.route,
      outcome: entry.outcome,
      ...(entry.model ? { model: String(entry.model).slice(0, 100) } : {}),
      counts: { ...entry.counts },
      actions: { ...entry.actions },
      ...(entry.status !== undefined ? { status: entry.status } : {}),
      ...(entry.latencyMs !== undefined ? { latencyMs: entry.latencyMs } : {}),
      ...(entry.reason ? { reason: entry.reason } : {}),
      ...(entry.receipt ? { receipt: { keyId: String(entry.receipt.keyId), nonce: String(entry.receipt.nonce) } } : {}),
    };
    this.entries.push(full);
    if (this.entries.length > this.keep) this.entries.splice(0, this.entries.length - this.keep);
    const m = this.metricsState;
    m.requests += 1;
    m.outcomes[full.outcome] = (m.outcomes[full.outcome] ?? 0) + 1;
    for (const [t, n] of Object.entries(full.counts) as Array<[EntityType, number]>) m.byType[t] = (m.byType[t] ?? 0) + n;
    for (const [a, n] of Object.entries(full.actions) as Array<[PolicyAction, number]>) m.byAction[a] = (m.byAction[a] ?? 0) + n;
    if (this.path) appendFileSync(this.path, JSON.stringify(full) + "\n", { mode: 0o600 });
    return full;
  }

  recent(limit = 100): AuditEntry[] {
    return this.entries.slice(-limit);
  }

  metrics(): AuditMetrics {
    return JSON.parse(JSON.stringify(this.metricsState)) as AuditMetrics;
  }
}
