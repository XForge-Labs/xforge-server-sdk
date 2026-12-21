import crypto from "node:crypto";
import { VerificationCache } from "./cache.js";
import { verifySignedCoreToken } from "./crypto.js";
import { mapErrorCodeToLicenseState, XForgeServerError } from "./errors.js";
import { CoreHttpClient } from "./http.js";
import type {
  ActivateLicenseInput,
  CoreActivatePayload,
  CoreEligibilityPayload,
  CoreEntitlementsPayload,
  CorePlanPayload,
  CoreSessionPayload,
  CoreSignedTokenClaims,
  CoreVerifyPayload,
  GatewaySessionResponse,
  ServerDecision,
  SessionStartInput,
  ValidateAccessInput,
  VerifyLicenseInput,
  XForgeServerConfig,
} from "./types.js";

export class XForgeServerClient {
  public readonly config: Required<
    Pick<
      XForgeServerConfig,
      | "coreApiUrl"
      | "applicationId"
      | "timeoutMs"
      | "maxRetries"
      | "retryBaseDelayMs"
      | "cacheTtlMs"
      | "maxCacheEntries"
      | "verifySignatures"
    >
  > &
    XForgeServerConfig;

  private readonly http: CoreHttpClient;
  private readonly cache: VerificationCache;
  private cachedPublicKeysHex: string[] = [];
  private pubKeysFetchedAtMs = 0;

  constructor(config: XForgeServerConfig) {
    if (!config.coreApiUrl || !config.coreApiUrl.trim()) {
      throw new XForgeServerError("coreApiUrl is required.", { code: "INVALID_CONFIG", statusCode: 500 });
    }
    if (!config.secretApiKey || !config.secretApiKey.trim()) {
      throw new XForgeServerError("secretApiKey is required.", { code: "INVALID_CONFIG", statusCode: 500 });
    }
    if (!config.applicationId || !config.applicationId.trim()) {
      throw new XForgeServerError("applicationId is required.", { code: "INVALID_CONFIG", statusCode: 500 });
    }

    this.config = {
      ...config,
      coreApiUrl: config.coreApiUrl.replace(/\/+$/, ""),
      secretApiKey: config.secretApiKey.trim(),
      applicationId: config.applicationId.trim(),
      timeoutMs: config.timeoutMs ?? 8000,
      maxRetries: config.maxRetries ?? 2,
      retryBaseDelayMs: config.retryBaseDelayMs ?? 250,
      cacheTtlMs: config.cacheTtlMs ?? 30_000,
      maxCacheEntries: config.maxCacheEntries ?? 1000,
      verifySignatures: config.verifySignatures ?? true,
    };

    if (this.config.publicKeyHex) {
      this.cachedPublicKeysHex = [this.config.publicKeyHex.trim()];
      this.pubKeysFetchedAtMs = Date.now();
    }

    this.http = new CoreHttpClient({
      baseUrl: this.config.coreApiUrl,
      secretApiKey: this.config.secretApiKey,
      timeoutMs: this.config.timeoutMs,
      maxRetries: this.config.maxRetries,
      retryBaseDelayMs: this.config.retryBaseDelayMs,
      fetchFn: this.config.fetchFn,
    });
    this.cache = new VerificationCache(this.config.cacheTtlMs, this.config.maxCacheEntries);
  }

  /**
   * Authenticates the Secret API Key and checks subscription, product ownership, and
   * license lifecycle via Core `/api/v1/admin/licenses/verify-eligibility` without binding devices.
   */
  async validateLicenseAccess(input: ValidateAccessInput): Promise<ServerDecision> {
    const key = (input.licenseKey || "").trim();
    const checkedAt = new Date().toISOString();
    if (!key) {
      return this.failClosed("MISSING_FIELDS", "license_key is required.", "rejected", checkedAt);
    }

    try {
      const data = await this.http.request<CoreEligibilityPayload>(
        "/api/v1/admin/licenses/verify-eligibility",
        {
          method: "POST",
          useSecretKey: true,
          body: {
            license_key: key,
            product_slug: this.config.applicationSlug || "",
            expected_tier: input.expectedTier ?? this.config.expectedTier ?? "",
          },
        }
      );

      if (!data?.eligible) {
        return this.failClosed("LICENSE_INVALID", "License is not eligible.", "rejected", checkedAt);
      }

      if (data.product_id && data.product_id !== this.config.applicationId) {
        return this.failClosed(
          "PRODUCT_SCOPE_MISMATCH",
          "License does not belong to this Application ID.",
          "rejected",
          checkedAt
        );
      }

      if (input.expectedPlanId && data.plan_id !== input.expectedPlanId) {
        return this.failClosed(
          "PLAN_MISMATCH",
          "License plan does not grant access to the required subscription tier.",
          "rejected",
          checkedAt
        );
      }

      return {
        approved: true,
        state: "approved",
        code: "ELIGIBLE",
        message: "Developer credentials, application scope, and license subscription validated.",
        applicationId: this.config.applicationId,
        signatureVerified: false,
        cached: false,
        checkedAt,
        license: {
          licenseStatus: data.status,
          planId: data.plan_id,
          planName: data.plan_name,
          planSlug: data.plan_slug,
          tierCode: data.tier_code,
          validUntil: data.valid_until ?? null,
          maskedKey: data.masked_key,
          userName: data.user_name,
          maxActivations: data.max_activations,
          activeDevices: data.active_devices,
        },
      };
    } catch (err) {
      return this.failClosedFromError(err, checkedAt);
    }
  }

  /**
   * Validates developer credentials and subscription via Secret API Key, activates the device
   * on Core `/api/v1/license/activate`, and verifies the signed Ed25519 approval token.
   */
  async activateLicense(input: ActivateLicenseInput): Promise<ServerDecision> {
    const key = (input.licenseKey || "").trim();
    const identifier = (input.identifier || "").trim();
    const checkedAt = new Date().toISOString();

    if (!key || !identifier) {
      return this.failClosed("MISSING_FIELDS", "licenseKey and identifier are required.", "rejected", checkedAt);
    }

    const access = await this.validateLicenseAccess({
      licenseKey: key,
      expectedTier: input.expectedTier,
    });
    if (!access.approved) {
      return access;
    }

    try {
      const idempotencyKey = input.idempotencyKey || crypto.randomUUID();
      const activated = await this.http.request<CoreActivatePayload>("/api/v1/license/activate", {
        method: "POST",
        idempotencyKey,
        body: {
          license_key: key,
          identifier,
          identifier_type: input.identifierType ?? "device",
          label: input.label ?? "",
          hwid_hash: input.hwidHash ?? "",
          device_uuid_hash: input.deviceUuidHash ?? "",
          os_info: input.osInfo ?? "",
          app_version: input.appVersion ?? "",
        },
      });

      const tokenClaims = await this.verifyCoreTokenIfEnabled(activated.token, identifier);

      const decision: ServerDecision = {
        approved: true,
        state: "approved",
        code: activated.status === "already_activated" ? "ALREADY_ACTIVATED" : "ACTIVATED",
        message: "License activated and cryptographically verified.",
        applicationId: this.config.applicationId,
        signatureVerified: Boolean(tokenClaims),
        cached: false,
        checkedAt,
        expiresAt: tokenClaims?.exp ? new Date(tokenClaims.exp * 1000).toISOString() : undefined,
        features: tokenClaims?.ftr ?? {},
        license: {
          ...access.license,
          licenseStatus: tokenClaims?.sts || "active",
          planName: activated.plan_name || access.license?.planName,
          validUntil: activated.valid_until ?? access.license?.validUntil ?? null,
          userName: activated.user_name || access.license?.userName,
        },
        tokenClaims,
      };

      const cacheKey = VerificationCache.makeKey(
        this.config.applicationId,
        key,
        identifier,
        input.expectedTier ?? this.config.expectedTier
      );
      this.cache.set(cacheKey, decision);
      return decision;
    } catch (err) {
      return this.failClosedFromError(err, checkedAt);
    }
  }

  /**
   * Verifies developer Secret API Key, application & subscription validity, Core device verification,
   * and signed Ed25519 token. Enforces short-lived caching and fail-closed rejection behavior.
   */
  async verifyLicense(input: VerifyLicenseInput): Promise<ServerDecision> {
    const key = (input.licenseKey || "").trim();
    const identifier = (input.identifier || "").trim();
    const checkedAt = new Date().toISOString();

    if (!key || !identifier) {
      return this.failClosed("MISSING_FIELDS", "licenseKey and identifier are required.", "rejected", checkedAt);
    }

    const cacheKey = VerificationCache.makeKey(
      this.config.applicationId,
      key,
      identifier,
      input.expectedTier ?? this.config.expectedTier
    );

    if (!input.skipCache) {
      const cached = this.cache.get(cacheKey);
      if (cached) {
        return {
          ...cached,
          checkedAt,
        };
      }
    }

    const access = await this.validateLicenseAccess({
      licenseKey: key,
      expectedTier: input.expectedTier,
    });
    if (!access.approved) {
      this.cache.invalidate(cacheKey);
      return access;
    }

    try {
      const verified = await this.http.request<CoreVerifyPayload>("/api/v1/license/verify", {
        method: "POST",
        body: {
          license_key: key,
          identifier,
          hwid_hash: input.hwidHash ?? "",
          device_uuid_hash: input.deviceUuidHash ?? "",
          os_info: input.osInfo ?? "",
          app_version: input.appVersion ?? "",
        },
      });

      const tokenClaims = await this.verifyCoreTokenIfEnabled(verified.token, identifier);

      const decision: ServerDecision = {
        approved: true,
        state: "approved",
        code: "VERIFIED",
        message: "License and signed response verified cleanly.",
        applicationId: this.config.applicationId,
        signatureVerified: Boolean(tokenClaims),
        cached: false,
        checkedAt,
        expiresAt: tokenClaims?.exp ? new Date(tokenClaims.exp * 1000).toISOString() : undefined,
        features: verified.features ?? tokenClaims?.ftr ?? {},
        license: {
          ...access.license,
          licenseStatus: verified.status,
          planId: verified.plan_id || access.license?.planId,
          planName: verified.plan_name || access.license?.planName,
          validUntil: verified.valid_until ?? access.license?.validUntil ?? null,
          updatesUntil: verified.updates_until ?? null,
          userName: verified.user_name || access.license?.userName,
        },
        tokenClaims,
      };

      this.cache.set(cacheKey, decision);
      return decision;
    } catch (err) {
      this.cache.invalidate(cacheKey);
      // Differentiate unactivated licenses discovered during validateLicenseAccess
      if (
        access.license?.licenseStatus === "unactivated" &&
        err instanceof XForgeServerError &&
        err.code === "LICENSE_NOT_FOUND"
      ) {
        return this.failClosed(
          "DEVICE_NOT_ACTIVATED",
          "License is unactivated; activate this device before verification.",
          "rejected",
          checkedAt
        );
      }
      return this.failClosedFromError(err, checkedAt);
    }
  }

  async deactivateLicense(input: { licenseKey: string; identifier: string }): Promise<{
    deactivated: boolean;
    code: string;
    message: string;
  }> {
    const key = (input.licenseKey || "").trim();
    const identifier = (input.identifier || "").trim();
    if (!key || !identifier) {
      return { deactivated: false, code: "MISSING_FIELDS", message: "licenseKey and identifier are required." };
    }

    const access = await this.validateLicenseAccess({ licenseKey: key });
    if (!access.approved && access.code !== "LICENSE_EXPIRED") {
      return { deactivated: false, code: access.code, message: access.message };
    }

    try {
      await this.http.request("/api/v1/license/deactivate", {
        method: "POST",
        body: { license_key: key, identifier },
      });
      this.clearVerificationCache();
      return { deactivated: true, code: "DEACTIVATED", message: "Device deactivated cleanly." };
    } catch (err) {
      if (err instanceof XForgeServerError) {
        return { deactivated: false, code: err.code, message: err.message };
      }
      return { deactivated: false, code: "CORE_ERROR", message: "Unable to deactivate device." };
    }
  }

  async checkEntitlements(input: { licenseKey: string; identifier: string }): Promise<{
    approved: boolean;
    code: string;
    entitlements?: Record<string, unknown>;
    message: string;
  }> {
    const key = (input.licenseKey || "").trim();
    const identifier = (input.identifier || "").trim();
    if (!key || !identifier) {
      return { approved: false, code: "MISSING_FIELDS", message: "licenseKey and identifier are required." };
    }

    try {
      const data = await this.http.request<CoreEntitlementsPayload>("/api/v1/license/entitlements", {
        method: "POST",
        body: { license_key: key, identifier },
      });
      return {
        approved: true,
        code: "OK",
        entitlements: data.entitlements || data.features || {},
        message: "Entitlements resolved.",
      };
    } catch (err) {
      if (err instanceof XForgeServerError) {
        return { approved: false, code: err.code, message: err.message };
      }
      return { approved: false, code: "CORE_ERROR", message: "Failed to check entitlements." };
    }
  }

  async startSession(input: SessionStartInput): Promise<GatewaySessionResponse> {
    const access = await this.validateLicenseAccess({ licenseKey: input.licenseKey });
    if (!access.approved) {
      return { ok: false, error: { code: access.code, message: access.message } };
    }
    try {
      const session = await this.http.request<CoreSessionPayload>("/api/v1/license/sessions/start", {
        method: "POST",
        idempotencyKey: crypto.randomUUID(),
        body: {
          license_key: input.licenseKey.trim(),
          device_identifier: input.deviceIdentifier.trim(),
          device_name: input.deviceName ?? "",
          os_info: input.osInfo ?? "",
          app_version: input.appVersion ?? "",
        },
      });
      return { ok: true, session };
    } catch (err) {
      if (err instanceof XForgeServerError) {
        return { ok: false, error: { code: err.code, message: err.message } };
      }
      return { ok: false, error: { code: "CORE_ERROR", message: "Failed to start session." } };
    }
  }

  async heartbeatSession(sessionId: string): Promise<GatewaySessionResponse> {
    const trimmed = (sessionId || "").trim();
    if (!trimmed) {
      return { ok: false, error: { code: "MISSING_FIELDS", message: "session_id is required." } };
    }
    try {
      const session = await this.http.request<CoreSessionPayload>("/api/v1/license/sessions/heartbeat", {
        method: "POST",
        body: { session_id: trimmed },
      });
      return { ok: true, session };
    } catch (err) {
      if (err instanceof XForgeServerError) {
        return { ok: false, error: { code: err.code, message: err.message } };
      }
      return { ok: false, error: { code: "CORE_ERROR", message: "Session heartbeat failed." } };
    }
  }

  async endSession(sessionId: string, reason = "client_exit"): Promise<{ ok: boolean; status?: string }> {
    const trimmed = (sessionId || "").trim();
    if (!trimmed) return { ok: false };
    try {
      const res = await this.http.request<{ status: string }>("/api/v1/license/sessions/end", {
        method: "POST",
        body: { session_id: trimmed, reason },
      });
      return { ok: true, status: res.status };
    } catch {
      return { ok: false };
    }
  }

  async listPlans(productSlug = this.config.applicationSlug): Promise<CorePlanPayload[]> {
    if (!productSlug) {
      throw new XForgeServerError("applicationSlug is required to list product plans.", {
        code: "INVALID_CONFIG",
        statusCode: 400,
      });
    }
    const res = await this.http.request<{ plans: CorePlanPayload[] }>(
      `/api/v1/products/${encodeURIComponent(productSlug)}/plans`,
      { method: "GET" }
    );
    return res.plans || [];
  }

  clearVerificationCache(): void {
    this.cache.clear();
  }

  private async verifyCoreTokenIfEnabled(
    token: string,
    identifier: string
  ): Promise<CoreSignedTokenClaims | undefined> {
    if (!this.config.verifySignatures) {
      return undefined;
    }

    const keys = await this.getEd25519PublicKeys(false);
    try {
      return verifySignedCoreToken(token, keys, {
        expectedProductId: this.config.applicationId,
        expectedIdentifier: identifier,
      });
    } catch (err) {
      // On signature mismatch, force-refresh rotated public keys once in case operator rotated keys
      if (
        err instanceof XForgeServerError &&
        err.code === "SIGNATURE_VERIFICATION_FAILED" &&
        !this.config.publicKeyHex
      ) {
        const refreshed = await this.getEd25519PublicKeys(true);
        return verifySignedCoreToken(token, refreshed, {
          expectedProductId: this.config.applicationId,
          expectedIdentifier: identifier,
        });
      }
      throw err;
    }
  }

  private async getEd25519PublicKeys(forceRefresh: boolean): Promise<string[]> {
    if (this.config.publicKeyHex) {
      return [this.config.publicKeyHex.trim()];
    }

    const oneHourMs = 60 * 60 * 1000;
    if (!forceRefresh && this.cachedPublicKeysHex.length > 0 && Date.now() - this.pubKeysFetchedAtMs < oneHourMs) {
      return this.cachedPublicKeysHex;
    }

    const collected = new Set<string>();
    try {
      const primary = await this.http.request<{ public_key?: string }>("/api/v1/license/pubkey", {
        method: "GET",
      });
      if (primary?.public_key) {
        collected.add(primary.public_key.trim());
      }
    } catch {
      // Fall back to /pubkeys endpoint below
    }

    try {
      const rotated = await this.http.request<{ keys?: Array<{ public_key?: string }> }>(
        "/api/v1/license/pubkeys",
        { method: "GET" }
      );
      for (const entry of rotated?.keys || []) {
        if (entry?.public_key) {
          collected.add(entry.public_key.trim());
        }
      }
    } catch {
      // Optional rotation list
    }

    if (collected.size === 0) {
      throw new XForgeServerError("Could not retrieve Ed25519 public key from XForge Guard Core.", {
        code: "PUBLIC_KEY_UNAVAILABLE",
        statusCode: 503,
      });
    }

    this.cachedPublicKeysHex = Array.from(collected);
    this.pubKeysFetchedAtMs = Date.now();
    return this.cachedPublicKeysHex;
  }

  private failClosed(
    code: string,
    message: string,
    state: ServerDecision["state"],
    checkedAt: string
  ): ServerDecision {
    return {
      approved: false,
      state,
      code,
      message,
      applicationId: this.config.applicationId,
      signatureVerified: false,
      cached: false,
      checkedAt,
    };
  }

  private failClosedFromError(err: unknown, checkedAt: string): ServerDecision {
    if (err instanceof XForgeServerError) {
      return this.failClosed(err.code, err.message, mapErrorCodeToLicenseState(err.code), checkedAt);
    }
    return this.failClosed("CORE_ERROR", "License verification failed closed.", "rejected", checkedAt);
  }
}
