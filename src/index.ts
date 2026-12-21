export { XForgeServerClient } from "./client.js";
export {
  computeDeviceProductFingerprint,
  publicKeyFromHex,
  verifySignedCoreToken,
} from "./crypto.js";
export { VerificationCache } from "./cache.js";
export {
  isRetryableCoreResponse,
  mapErrorCodeToLicenseState,
  redactSecrets,
  stateToHttpStatus,
  XForgeServerError,
} from "./errors.js";
export {
  createExpressMiddleware,
  createFetchHandler,
  isOriginAllowed,
  readNodeJsonBody,
  writeNodeJson,
} from "./middleware.js";
export type {
  ActivateLicenseInput,
  CoreActivatePayload,
  CoreEligibilityPayload,
  CoreEntitlementsPayload,
  CorePlanPayload,
  CoreSessionPayload,
  CoreSignedTokenClaims,
  CoreVerifyPayload,
  GatewaySessionResponse,
  LicenseState,
  LicenseSummary,
  MiddlewareOptions,
  ServerDecision,
  SessionStartInput,
  ValidateAccessInput,
  VerifyLicenseInput,
  XForgeServerConfig,
} from "./types.js";
