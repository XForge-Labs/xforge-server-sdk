import crypto from "node:crypto";
import { XForgeServerError } from "./errors.js";
import type { CoreSignedTokenClaims } from "./types.js";

// RFC 8410 DER SPKI prefix for 32-byte raw Ed25519 public keys
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function publicKeyFromHex(publicKeyHex: string): crypto.KeyObject {
  const cleaned = publicKeyHex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleaned)) {
    throw new XForgeServerError("Invalid Ed25519 public key hex format (expected 64 hex chars).", {
      code: "INVALID_PUBLIC_KEY",
      statusCode: 500,
    });
  }
  const raw = Buffer.from(cleaned, "hex");
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  return crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
}

export function computeDeviceProductFingerprint(identifier: string, productId: string): string {
  return crypto
    .createHash("sha256")
    .update(`${identifier}:${productId}`, "utf8")
    .digest("hex")
    .slice(0, 16);
}

export function verifySignedCoreToken(
  token: string,
  candidatePublicKeysHex: string[],
  options: {
    expectedProductId: string;
    expectedIdentifier?: string;
    nowSeconds?: number;
  }
): CoreSignedTokenClaims {
  const trimmed = (token || "").trim();
  const dotIdx = trimmed.lastIndexOf(".");
  if (dotIdx <= 0 || dotIdx === trimmed.length - 1) {
    throw new XForgeServerError("Core license response contained a malformed signed token.", {
      code: "INVALID_SIGNATURE_FORMAT",
      statusCode: 502,
    });
  }

  const payloadB64 = trimmed.slice(0, dotIdx);
  const sigB64 = trimmed.slice(dotIdx + 1);
  const sigBytes = Buffer.from(sigB64, "base64url");
  const payloadBytes = Buffer.from(payloadB64, "utf8");

  if (candidatePublicKeysHex.length === 0) {
    throw new XForgeServerError("No Ed25519 public keys available to verify Core response.", {
      code: "PUBLIC_KEY_UNAVAILABLE",
      statusCode: 503,
    });
  }

  let signatureValid = false;
  for (const hexKey of candidatePublicKeysHex) {
    try {
      const keyObj = publicKeyFromHex(hexKey);
      if (crypto.verify(null, payloadBytes, keyObj, sigBytes)) {
        signatureValid = true;
        break;
      }
    } catch {
      // Try remaining rotated keys cleanly
    }
  }

  if (!signatureValid) {
    throw new XForgeServerError("Ed25519 signature verification failed for Core token.", {
      code: "SIGNATURE_VERIFICATION_FAILED",
      statusCode: 502,
    });
  }

  let claims: CoreSignedTokenClaims;
  try {
    claims = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as CoreSignedTokenClaims;
  } catch (err) {
    throw new XForgeServerError("Unable to parse verified Core token payload.", {
      code: "INVALID_TOKEN_PAYLOAD",
      statusCode: 502,
      cause: err,
    });
  }

  if (claims.pid !== options.expectedProductId) {
    throw new XForgeServerError("License token belongs to a different application ID.", {
      code: "PRODUCT_SCOPE_MISMATCH",
      statusCode: 403,
    });
  }

  if (options.expectedIdentifier && claims.fpr) {
    const expectedFpr = computeDeviceProductFingerprint(
      options.expectedIdentifier,
      options.expectedProductId
    );
    if (claims.fpr.toLowerCase() !== expectedFpr.toLowerCase()) {
      throw new XForgeServerError("Token device-product fingerprint mismatch.", {
        code: "DEVICE_BINDING_MISMATCH",
        statusCode: 403,
      });
    }
  }

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (claims.exp > 0 && nowSec > claims.exp) {
    throw new XForgeServerError("Signed Core verification token has expired.", {
      code: "TOKEN_EXPIRED",
      statusCode: 403,
    });
  }

  if (claims.vun && claims.vun > 0 && nowSec > claims.vun) {
    throw new XForgeServerError("License validity period has expired.", {
      code: "LICENSE_EXPIRED",
      statusCode: 403,
    });
  }

  if (claims.sts === "expired") {
    throw new XForgeServerError("License status in signed payload is expired.", {
      code: "LICENSE_EXPIRED",
      statusCode: 403,
    });
  }
  if (claims.sts === "revoked" || claims.sts === "canceled") {
    throw new XForgeServerError(`License status in signed payload is ${claims.sts}.`, {
      code: "LICENSE_REVOKED",
      statusCode: 403,
    });
  }
  if (claims.sts !== "active" && claims.sts !== "trialing") {
    throw new XForgeServerError(`License status '${claims.sts}' is not authorized.`, {
      code: "LICENSE_NOT_ACTIVE",
      statusCode: 403,
    });
  }

  return claims;
}
