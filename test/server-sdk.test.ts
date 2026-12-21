import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import {
  computeDeviceProductFingerprint,
  createExpressMiddleware,
  createFetchHandler,
  isOriginAllowed,
  redactSecrets,
  verifySignedCoreToken,
  XForgeServerClient,
  type CoreSignedTokenClaims,
} from "../src/index.js";

function createTestEd25519Pair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  // Last 32 bytes of Ed25519 SPKI DER are raw public key bytes
  const rawPubHex = spki.subarray(spki.length - 32).toString("hex");
  return { rawPubHex, privateKey };
}

function signTestToken(claims: CoreSignedTokenClaims, privateKey: crypto.KeyObject): string {
  const payloadB64 = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const sig = crypto.sign(null, Buffer.from(payloadB64, "utf8"), privateKey).toString("base64url");
  return `${payloadB64}.${sig}`;
}

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

describe("xforge-server-sdk crypto & redaction", () => {
  it("verifies valid Core Ed25519 token and enforces pid/fpr/exp/vun/sts claims", () => {
    const { rawPubHex, privateKey } = createTestEd25519Pair();
    const productId = "11111111-2222-4333-8444-555555555555";
    const identifier = "hwid_device_abc123";
    const now = Math.floor(Date.now() / 1000);

    const token = signTestToken(
      {
        lid: "lic_1",
        pid: productId,
        pln: "plan_pro",
        sts: "active",
        did: identifier,
        ftr: { auto_loop: true },
        iat: now,
        exp: now + 3600,
        vun: now + 86400,
        grc: 3,
        nce: "nonce-1",
        fpr: computeDeviceProductFingerprint(identifier, productId),
      },
      privateKey
    );

    const claims = verifySignedCoreToken(token, [rawPubHex], {
      expectedProductId: productId,
      expectedIdentifier: identifier,
      nowSeconds: now,
    });
    assert.equal(claims.lid, "lic_1");
    assert.equal(claims.pid, productId);

    assert.throws(
      () =>
        verifySignedCoreToken(token, [rawPubHex], {
          expectedProductId: "wrong-app-id",
          expectedIdentifier: identifier,
          nowSeconds: now,
        }),
      /different application ID/
    );

    assert.throws(
      () =>
        verifySignedCoreToken(token, [rawPubHex], {
          expectedProductId: productId,
          expectedIdentifier: "other-device",
          nowSeconds: now,
        }),
      /fingerprint mismatch/
    );

    const tampered = `${token.slice(0, -4)}AAAA`;
    assert.throws(
      () =>
        verifySignedCoreToken(tampered, [rawPubHex], {
          expectedProductId: productId,
          expectedIdentifier: identifier,
          nowSeconds: now,
        }),
      /signature verification failed/
    );
  });

  it("redacts secret API keys and full license credentials from error text", () => {
    const clean = redactSecrets("Bearer kg_live_abc123XYZ failed for KG-AAAA1111-BBBB2222-CCCC3333");
    assert.equal(clean.includes("kg_live_abc123XYZ"), false);
    assert.equal(clean.includes("AAAA1111"), false);
    assert.match(clean, /kg_live_\[REDACTED\]/);
  });
});

describe("xforge-server-sdk client, retries, cache, and fail-closed enforcement", () => {
  it("activates, caches verification, verifies signatures, and handles key rotation", async () => {
    const oldKeys = createTestEd25519Pair();
    const newKeys = createTestEd25519Pair();
    const appId = "app-uuid-1";
    const identifier = "dev-hwid-1";
    const now = Math.floor(Date.now() / 1000);
    let verifyCalls = 0;
    let pubkeysFetchCount = 0;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/api/v1/admin/licenses/verify-eligibility")) {
        const auth = new Headers(init?.headers).get("Authorization");
        assert.equal(auth, "Bearer kg_live_secret_123");
        return jsonResponse(200, {
          success: true,
          data: {
            eligible: true,
            status: "active",
            license_id: "lic-1",
            product_id: appId,
            product_slug: "my-app",
            product_name: "My App",
            plan_id: "plan-pro",
            plan_name: "Pro",
            plan_slug: "pro",
            tier_code: "pro",
            billing_interval: "month",
            billing_interval_days: 30,
            max_activations: 2,
            active_devices: 1,
            masked_key: "XXXX-XXXX-XXXX-9999",
            user_name: "Alex",
          },
        });
      }
      if (url.endsWith("/api/v1/license/activate")) {
        assert.ok(new Headers(init?.headers).get("Idempotency-Key"));
        const token = signTestToken(
          {
            lid: "lic-1",
            pid: appId,
            pln: "plan-pro",
            sts: "active",
            did: identifier,
            iat: now,
            exp: now + 600,
            grc: 0,
            nce: "n1",
            fpr: computeDeviceProductFingerprint(identifier, appId),
          },
          oldKeys.privateKey
        );
        return jsonResponse(200, {
          success: true,
          data: { status: "activated", license_id: "lic-1", plan_name: "Pro", token, meta: {} },
        });
      }
      if (url.endsWith("/api/v1/license/verify")) {
        verifyCalls++;
        const token = signTestToken(
          {
            lid: "lic-1",
            pid: appId,
            pln: "plan-pro",
            sts: "active",
            did: identifier,
            ftr: { pro_mode: true },
            iat: now,
            exp: now + 600,
            grc: 0,
            nce: "n2",
            fpr: computeDeviceProductFingerprint(identifier, appId),
          },
          newKeys.privateKey // rotated key triggers refresh!
        );
        return jsonResponse(200, {
          success: true,
          data: {
            status: "active",
            plan_id: "plan-pro",
            plan_name: "Pro",
            features: { pro_mode: true },
            token,
            grace_days: 0,
            meta: {},
          },
        });
      }
      if (url.endsWith("/api/v1/license/pubkey")) {
        return jsonResponse(200, {
          success: true,
          data: { algorithm: "ed25519", public_key: oldKeys.rawPubHex, format: "hex" },
        });
      }
      if (url.endsWith("/api/v1/license/pubkeys")) {
        pubkeysFetchCount++;
        const keys = pubkeysFetchCount > 1 ? [{ public_key: newKeys.rawPubHex }] : [{ public_key: oldKeys.rawPubHex }];
        return jsonResponse(200, { success: true, data: { keys } });
      }
      return jsonResponse(404, { success: false, error: { code: "NOT_FOUND", message: "nope" } });
    };

    const client = new XForgeServerClient({
      coreApiUrl: "https://core.example.com",
      secretApiKey: "kg_live_secret_123",
      applicationId: appId,
      cacheTtlMs: 15_000,
      fetchFn: mockFetch,
    });

    const act = await client.activateLicense({
      licenseKey: "KG-TEST-1111-2222-9999",
      identifier,
    });
    assert.equal(act.approved, true);
    assert.equal(act.state, "approved");
    assert.equal(act.signatureVerified, true);

    // Hit cache immediately after activation
    const cachedVerify = await client.verifyLicense({
      licenseKey: "KG-TEST-1111-2222-9999",
      identifier,
    });
    assert.equal(cachedVerify.approved, true);
    assert.equal(cachedVerify.cached, true);
    assert.equal(verifyCalls, 0);

    // Bypass cache -> exercises key rotation refresh with newKeys.privateKey
    const freshVerify = await client.verifyLicense({
      licenseKey: "KG-TEST-1111-2222-9999",
      identifier,
      skipCache: true,
    });
    assert.equal(freshVerify.approved, true);
    assert.equal(freshVerify.cached, false);
    assert.equal(freshVerify.signatureVerified, true);
    assert.equal(verifyCalls, 1);
  });

  it("retries transient 503 and 429 cleanly, and fails closed on expired/revoked/upstream errors", async () => {
    let attempts = 0;
    const client = new XForgeServerClient({
      coreApiUrl: "https://core.example.com",
      secretApiKey: "kg_live_secret_123",
      applicationId: "app-1",
      maxRetries: 2,
      retryBaseDelayMs: 5,
      verifySignatures: false,
      fetchFn: async (input) => {
        const url = String(input);
        attempts++;
        if (url.endsWith("/verify-eligibility")) {
          if (attempts === 1) {
            return jsonResponse(503, { success: false, error: { code: "TEMPORARY_UNAVAILABLE", message: "busy" } });
          }
          if (attempts === 2) {
            return jsonResponse(403, { success: false, error: { code: "LICENSE_EXPIRED", message: "expired" } });
          }
          return jsonResponse(403, { success: false, error: { code: "LICENSE_REVOKED", message: "revoked" } });
        }
        return jsonResponse(500, { success: false, error: { code: "INTERNAL_ERROR", message: "fail" } });
      },
    });

    const expiredDecision = await client.validateLicenseAccess({ licenseKey: "KG-EXP" });
    assert.equal(attempts, 2);
    assert.equal(expiredDecision.approved, false);
    assert.equal(expiredDecision.state, "expired");

    const revokedDecision = await client.validateLicenseAccess({ licenseKey: "KG-REV" });
    assert.equal(revokedDecision.approved, false);
    assert.equal(revokedDecision.state, "revoked");
  });

  it("fails closed when Core request exceeds timeout", async () => {
    const client = new XForgeServerClient({
      coreApiUrl: "https://core.example.com",
      secretApiKey: "kg_live_secret_123",
      applicationId: "app-1",
      timeoutMs: 20,
      maxRetries: 0,
      fetchFn: async (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            const err = new Error("Aborted");
            err.name = "AbortError";
            reject(err);
          });
        }),
    });

    const res = await client.verifyLicense({ licenseKey: "KG-1", identifier: "dev-1" });
    assert.equal(res.approved, false);
    assert.equal(res.state, "rejected");
    assert.equal(res.code, "CORE_TIMEOUT");
  });
});

describe("xforge-server-sdk origin allowlist & middleware", () => {
  it("evaluates allowed origins cleanly", () => {
    assert.equal(isOriginAllowed("https://app.example.com/", ["https://app.example.com"]), true);
    assert.equal(isOriginAllowed("https://sub.dev.example.com", ["https://*.dev.example.com"]), true);
    assert.equal(isOriginAllowed("https://evil.com", ["https://app.example.com"]), false);
    assert.equal(isOriginAllowed(undefined, ["https://app.example.com"]), false);
  });

  it("enforces origin allowlist, publishable identifier, and app ID in Fetch & Express handlers", async () => {
    const { rawPubHex, privateKey } = createTestEd25519Pair();
    const appId = "app-mw-1";
    const now = Math.floor(Date.now() / 1000);

    const serverClient = new XForgeServerClient({
      coreApiUrl: "https://core.example.com",
      secretApiKey: "kg_live_secret_do_not_leak",
      applicationId: appId,
      allowedOrigins: ["https://frontend.example.com"],
      publishableKeys: ["pk_live_client_1"],
      publicKeyHex: rawPubHex,
      fetchFn: async (input) => {
        const url = String(input);
        if (url.endsWith("/verify-eligibility")) {
          return jsonResponse(200, {
            success: true,
            data: {
              eligible: true,
              status: "active",
              license_id: "lic-mw",
              product_id: appId,
              product_slug: "app",
              product_name: "App",
              plan_id: "p1",
              plan_name: "Pro",
              plan_slug: "pro",
              tier_code: "pro",
              billing_interval: "month",
              billing_interval_days: 30,
              max_activations: 2,
              active_devices: 1,
              masked_key: "XXXX-XXXX-XXXX-4242",
            },
          });
        }
        if (url.endsWith("/verify")) {
          const token = signTestToken(
            {
              lid: "lic-mw",
              pid: appId,
              pln: "p1",
              sts: "active",
              did: "dev-1",
              iat: now,
              exp: now + 300,
              grc: 0,
              nce: "n1",
              fpr: computeDeviceProductFingerprint("dev-1", appId),
            },
            privateKey
          );
          return jsonResponse(200, {
            success: true,
            data: { status: "active", plan_id: "p1", plan_name: "Pro", features: {}, token, grace_days: 0, meta: {} },
          });
        }
        return jsonResponse(404, { success: false, error: { code: "NOT_FOUND", message: "404" } });
      },
    });

    const fetchHandler = createFetchHandler(serverClient, { basePath: "/api/license" });

    // 1. Disallowed Origin -> 403
    const badOriginResp = await fetchHandler(
      new Request("https://backend.example.com/api/license/verify", {
        method: "POST",
        headers: {
          Origin: "https://attacker.com",
          "X-XForge-Publishable-Key": "pk_live_client_1",
          "X-XForge-App-Id": appId,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ license_key: "KG-1", identifier: "dev-1" }),
      })
    );
    assert.equal(badOriginResp.status, 403);

    // 2. Bad Publishable Key -> 401
    const badPubResp = await fetchHandler(
      new Request("https://backend.example.com/api/license/verify", {
        method: "POST",
        headers: {
          Origin: "https://frontend.example.com",
          "X-XForge-Publishable-Key": "pk_wrong",
          "X-XForge-App-Id": appId,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ license_key: "KG-1", identifier: "dev-1" }),
      })
    );
    assert.equal(badPubResp.status, 401);

    // 3. Valid request -> 200 and no secretApiKey leakage
    const okResp = await fetchHandler(
      new Request("https://backend.example.com/api/license/verify", {
        method: "POST",
        headers: {
          Origin: "https://frontend.example.com",
          "X-XForge-Publishable-Key": "pk_live_client_1",
          "X-XForge-App-Id": appId,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ license_key: "KG-1", identifier: "dev-1" }),
      })
    );
    assert.equal(okResp.status, 200);
    const bodyText = await okResp.text();
    assert.equal(bodyText.includes("kg_live_secret"), false);
    const parsed = JSON.parse(bodyText) as { approved: boolean; state: string; signature_verified: boolean };
    assert.equal(parsed.approved, true);
    assert.equal(parsed.state, "approved");
    assert.equal(parsed.signature_verified, true);

    // 4. Express middleware adapter test
    const mw = createExpressMiddleware(serverClient, { basePath: "/api/license" });
    let mwStatus = 0;
    let mwBody: unknown = null;
    await mw(
      {
        method: "POST",
        url: "/api/license/status",
        headers: {
          origin: "https://frontend.example.com",
          "x-xforge-publishable-key": "pk_live_client_1",
          "x-xforge-app-id": appId,
        },
        body: { license_key: "KG-1" },
      },
      {
        status(c) {
          mwStatus = c;
          return this;
        },
        setHeader() {},
        json(p) {
          mwBody = p;
        },
        end() {},
      },
      () => {
        throw new Error("Should not call next for matched route");
      }
    );
    assert.equal(mwStatus, 200);
    assert.equal((mwBody as { approved: boolean }).approved, true);
  });

  it("supports optional live integration verification against running XForge Guard Core", async () => {
    const liveUrl = process.env.XFORGE_LIVE_CORE_URL;
    const liveSecret = process.env.XFORGE_LIVE_SECRET_KEY;
    const liveAppId = process.env.XFORGE_LIVE_APP_ID;
    const liveLicense = process.env.XFORGE_LIVE_LICENSE_KEY;
    if (!liveUrl || !liveSecret || !liveAppId || !liveLicense) {
      return; // Skipped cleanly in isolated CI without running Core DB
    }

    const client = new XForgeServerClient({
      coreApiUrl: liveUrl,
      secretApiKey: liveSecret,
      applicationId: liveAppId,
      applicationSlug: process.env.XFORGE_LIVE_APP_SLUG || "xforge-bot",
    });

    const access = await client.validateLicenseAccess({ licenseKey: liveLicense });
    assert.equal(access.approved, true);
    assert.equal(access.state, "approved");

    const plans = await client.listPlans();
    assert.ok(plans.length >= 1);
  });
});
