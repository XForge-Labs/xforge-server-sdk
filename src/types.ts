export type LicenseState = "approved" | "rejected" | "expired" | "revoked";

export interface XForgeServerConfig {
  /** Base URL of the XForge Guard Core API (e.g. "https://guard.example.com"). */
  coreApiUrl: string;
  /** Developer Secret API Key (kg_live_...) kept strictly on the backend. Never expose to clients. */
  secretApiKey: string;
  /** XForge Guard Product / Application ID (UUID) owned by the developer. */
  applicationId: string;
  /** Optional XForge Guard product slug used for plan catalog and tier eligibility checks. */
  applicationSlug?: string;
  /**
   * Allowed frontend origins for CORS & Origin validation (exact origins like
   * "https://app.example.com", wildcard patterns like "https://*.example.com", or "*").
   */
  allowedOrigins?: string[] | "*";
  /** Reject browserless requests that omit the Origin header when strict browser-only access is desired. */
  requireOriginHeader?: boolean;
  /**
   * Optional allowlist of publishable client keys treated as frontend application identifiers
   * (never as authentication proof).
   */
  publishableKeys?: string[];
  /** Optional default expected plan tier code (e.g. "pro") enforced during eligibility checks. */
  expectedTier?: string;
  /** HTTP request timeout in milliseconds (default: 8000). */
  timeoutMs?: number;
  /** Maximum retry attempts for transient 429/5xx/network errors (default: 2). */
  maxRetries?: number;
  /** Base exponential backoff delay in milliseconds (default: 250). */
  retryBaseDelayMs?: number;
  /** Short-lived verification cache TTL in milliseconds (default: 30000; 0 disables caching). */
  cacheTtlMs?: number;
  /** Maximum cached verification entries held in memory (default: 1000). */
  maxCacheEntries?: number;
  /** Whether to verify Ed25519 signed tokens returned by Core activate/verify calls (default: true). */
  verifySignatures?: boolean;
  /** Optional static Ed25519 hex public key override (auto-fetched from Core /license/pubkey otherwise). */
  publicKeyHex?: string;
  /** Custom fetch implementation override (useful for testing or runtimes with custom TLS agents). */
  fetchFn?: typeof fetch;
}

export interface CoreSignedTokenClaims {
  lid: string;
  pid: string;
  pln: string;
  sts: string;
  did: string;
  ftr?: Record<string, unknown>;
  iat: number;
  exp: number;
  vun?: number;
  upd?: number;
  grc: number;
  nce: string;
  fpr?: string;
}

export interface CoreEligibilityPayload {
  eligible: boolean;
  status: string;
  license_id: string;
  product_id: string;
  product_slug: string;
  product_name: string;
  plan_id: string;
  plan_name: string;
  plan_slug: string;
  tier_code: string;
  billing_interval: string;
  billing_interval_days: number;
  duration_days?: number | null;
  purchased_at?: string | null;
  first_activated_at?: string | null;
  valid_until?: string | null;
  max_activations: number;
  active_devices: number;
  masked_key: string;
  user_name?: string;
}

export interface CoreActivatePayload {
  status: "activated" | "already_activated" | string;
  license_id: string;
  plan_name?: string;
  valid_until?: string | null;
  user_name?: string;
  token: string;
  meta: Record<string, unknown>;
  trial_expires_at?: string | null;
}

export interface CoreVerifyPayload {
  status: string;
  plan_id: string;
  plan_name: string;
  user_name?: string;
  valid_until?: string | null;
  updates_until?: string | null;
  features: Record<string, unknown>;
  token: string;
  grace_days: number;
  meta: Record<string, unknown>;
  external_customer_id?: string;
  external_workspace_id?: string;
}

export interface CoreSessionPayload {
  id: string;
  license_id: string;
  product_id: string;
  device_identifier: string;
  device_name?: string;
  os_info?: string;
  app_version?: string;
  started_at: string;
  last_heartbeat_at: string;
  expires_at: string;
  terminated_at?: string | null;
  termination_reason?: string;
}

export interface CoreEntitlementsPayload {
  entitlements: Record<string, unknown>;
  features?: Record<string, unknown>;
  status?: string;
  valid_until?: string | null;
}

export interface CorePlanPayload {
  id: string;
  name: string;
  slug: string;
  tier_code: string;
  license_type: string;
  billing_interval: string;
  billing_interval_days: number;
  price_inr_paise: number;
  price_usd_cents: number;
  currency_default: string;
  max_activations: number;
  max_seats: number;
  updates_days: number;
}

export interface LicenseSummary {
  licenseStatus: string;
  planId?: string;
  planName?: string;
  planSlug?: string;
  tierCode?: string;
  validUntil?: string | null;
  updatesUntil?: string | null;
  maskedKey?: string;
  userName?: string;
  maxActivations?: number;
  activeDevices?: number;
}

export interface ServerDecision {
  approved: boolean;
  state: LicenseState;
  code: string;
  message: string;
  applicationId: string;
  signatureVerified: boolean;
  cached: boolean;
  checkedAt: string;
  expiresAt?: string;
  features?: Record<string, unknown>;
  license?: LicenseSummary;
  tokenClaims?: CoreSignedTokenClaims;
}

export interface ActivateLicenseInput {
  licenseKey: string;
  identifier: string;
  identifierType?: "device" | "user";
  label?: string;
  hwidHash?: string;
  deviceUuidHash?: string;
  osInfo?: string;
  appVersion?: string;
  expectedTier?: string;
  idempotencyKey?: string;
}

export interface VerifyLicenseInput {
  licenseKey: string;
  identifier: string;
  hwidHash?: string;
  deviceUuidHash?: string;
  osInfo?: string;
  appVersion?: string;
  expectedTier?: string;
  skipCache?: boolean;
}

export interface ValidateAccessInput {
  licenseKey: string;
  expectedTier?: string;
  expectedPlanId?: string;
}

export interface SessionStartInput {
  licenseKey: string;
  deviceIdentifier: string;
  deviceName?: string;
  osInfo?: string;
  appVersion?: string;
}

export interface GatewaySessionResponse {
  ok: boolean;
  session?: CoreSessionPayload;
  error?: { code: string; message: string };
}

export interface MiddlewareOptions {
  /** Base path prefix handled by the middleware (default: "/api/license"). */
  basePath?: string;
  /** Optional custom logger receiving redacted operational events. */
  onLog?: (event: { action: string; ok: boolean; code: string; status: number }) => void;
}
