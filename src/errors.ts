import type { LicenseState } from "./types.js";

export class XForgeServerError extends Error {
  public readonly code: string;
  public readonly statusCode: number;
  public readonly details?: Record<string, unknown>;
  public readonly retryable: boolean;
  public readonly retryAfterSeconds?: number;

  constructor(
    message: string,
    options: {
      code: string;
      statusCode: number;
      details?: Record<string, unknown>;
      retryable?: boolean;
      retryAfterSeconds?: number;
      cause?: unknown;
    }
  ) {
    super(redactSecrets(message), options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "XForgeServerError";
    this.code = options.code;
    this.statusCode = options.statusCode;
    this.details = options.details;
    this.retryable = Boolean(options.retryable);
    this.retryAfterSeconds = options.retryAfterSeconds;
  }
}

export function redactSecrets(input: string): string {
  return input
    .replace(/kg_live_[A-Za-z0-9_-]+/g, "kg_live_[REDACTED]")
    .replace(/\bKG-[A-Z0-9]{4,}-[A-Z0-9-]{4,}\b/gi, "KG-[REDACTED]");
}

/**
 * Matches XForge Guard docs/api-contract.md retry contract strictly by HTTP status & error code.
 */
export function isRetryableCoreResponse(statusCode: number, code?: string): boolean {
  if (statusCode === 429) {
    return code !== "QUOTA_EXCEEDED";
  }
  if (statusCode === 502 || statusCode === 503) {
    if (code && (code.endsWith("_NOT_CONFIGURED") || code.endsWith("_DISABLED"))) {
      return false;
    }
    return true;
  }
  if (statusCode === 500) {
    return code === "INTERNAL_ERROR" || !code;
  }
  return false;
}

export function mapErrorCodeToLicenseState(code?: string): LicenseState {
  switch (code) {
    case "LICENSE_EXPIRED":
    case "TOKEN_EXPIRED":
      return "expired";
    case "LICENSE_REVOKED":
    case "LICENSE_CANCELED":
      return "revoked";
    default:
      return "rejected";
  }
}

export function stateToHttpStatus(state: LicenseState, code: string): number {
  if (state === "approved") return 200;
  if (code === "MISSING_FIELDS" || code === "INVALID_BODY" || code === "APPLICATION_MISMATCH") {
    return 400;
  }
  if (code === "UNAUTHORIZED" || code === "INVALID_API_KEY" || code === "INVALID_PUBLISHABLE_KEY") {
    return 401;
  }
  if (code === "ORIGIN_NOT_ALLOWED" || code === "FORBIDDEN") {
    return 403;
  }
  if (code === "LICENSE_NOT_FOUND") {
    return 404;
  }
  if (code === "ACTIVATION_LIMIT" || code === "SESSION_LIMIT_REACHED") {
    return 409;
  }
  if (code === "RATE_LIMITED" || code === "LOCKED_OUT") {
    return 429;
  }
  if (state === "expired" || state === "revoked" || code === "LICENSE_SUSPENDED") {
    return 403;
  }
  return 403;
}
