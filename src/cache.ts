import crypto from "node:crypto";
import type { ServerDecision } from "./types.js";

interface CacheEntry {
  decision: ServerDecision;
  expiresAtMs: number;
}

export class VerificationCache {
  private readonly store = new Map<string, CacheEntry>();

  constructor(
    private readonly ttlMs: number,
    private readonly maxEntries: number
  ) {}

  static makeKey(applicationId: string, licenseKey: string, identifier: string, tier?: string): string {
    return crypto
      .createHash("sha256")
      .update(`${applicationId}:${licenseKey.trim()}:${identifier.trim()}:${(tier || "").trim()}`, "utf8")
      .digest("hex");
  }

  get(cacheKey: string, nowMs = Date.now()): ServerDecision | null {
    if (this.ttlMs <= 0) return null;
    const entry = this.store.get(cacheKey);
    if (!entry) return null;

    if (nowMs >= entry.expiresAtMs) {
      this.store.delete(cacheKey);
      return null;
    }

    // Fail-closed: also verify license validity & signed token expiry haven't passed while cached
    const validUntilIso = entry.decision.license?.validUntil;
    if (validUntilIso) {
      const validUntilMs = Date.parse(validUntilIso);
      if (Number.isFinite(validUntilMs) && nowMs >= validUntilMs) {
        this.store.delete(cacheKey);
        return null;
      }
    }
    const tokenExpSec = entry.decision.tokenClaims?.exp;
    if (tokenExpSec && nowMs / 1000 >= tokenExpSec) {
      this.store.delete(cacheKey);
      return null;
    }

    return {
      ...entry.decision,
      cached: true,
    };
  }

  set(cacheKey: string, decision: ServerDecision, nowMs = Date.now()): void {
    if (this.ttlMs <= 0 || !decision.approved || decision.state !== "approved") {
      return;
    }

    let expiresAtMs = nowMs + this.ttlMs;
    if (decision.tokenClaims?.exp) {
      expiresAtMs = Math.min(expiresAtMs, decision.tokenClaims.exp * 1000);
    }
    if (decision.license?.validUntil) {
      const validMs = Date.parse(decision.license.validUntil);
      if (Number.isFinite(validMs)) {
        expiresAtMs = Math.min(expiresAtMs, validMs);
      }
    }

    if (expiresAtMs <= nowMs) return;

    if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }

    this.store.set(cacheKey, {
      decision: {
        ...decision,
        expiresAt: new Date(expiresAtMs).toISOString(),
      },
      expiresAtMs,
    });
  }

  invalidate(cacheKey: string): void {
    this.store.delete(cacheKey);
  }

  clear(): void {
    this.store.clear();
  }
}
