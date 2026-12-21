<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/readme/banner-light.svg" />
  <img alt="xforge-server-sdk Banner" src="./docs/assets/readme/banner-dark.svg" width="100%" />
</picture>

<br />

<h3>Official Server-Side License Verification &amp; Gateway SDK</h3>

<p>
  Zero-dependency Node.js TypeScript SDK for validating customer licenses, verifying Core Ed25519 tokens,<br />
  enforcing frontend origin allowlists, and mounting standardized gateway endpoints inside your backend.
</p>

<p>
  <a href="https://github.com/XForge-Labs/xforge-server-sdk/actions/workflows/ci.yml">
    <img alt="CI Status" src="https://github.com/XForge-Labs/xforge-server-sdk/actions/workflows/ci.yml/badge.svg" />
  </a>
  <img alt="Version 1.0.0" src="https://img.shields.io/badge/version-1.0.0-0284C7?style=flat-square" />
  <img alt="Node >=20.0.0" src="https://img.shields.io/badge/node-%3E%3D20.0.0-339933?style=flat-square&logo=nodedotjs&logoColor=white" />
  <img alt="TypeScript ESM & CJS" src="https://img.shields.io/badge/TypeScript-ESM%20%26%20CJS-3178C6?style=flat-square&logo=typescript&logoColor=white" />
  <img alt="Zero Dependencies" src="https://img.shields.io/badge/runtime%20deps-0-059669?style=flat-square" />
  <a href="./LICENSE">
    <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-475569?style=flat-square" />
  </a>
</p>

<p>
  <a href="#overview">Overview</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#configuration--environment-variables">Configuration</a> ·
  <a href="#api-reference">API Reference</a> ·
  <a href="#security-architecture">Security</a> ·
  <a href="#testing--verification">Testing</a>
</p>

</div>

<img alt="" src="./docs/assets/readme/divider.svg" width="100%" />

## Overview

`xforge-server-sdk` executes exclusively inside your backend infrastructure (`Express`, `Node http`, `Next.js App Router`, `Fetch`-compatible runtimes) so your **`secretApiKey`** (`kg_live_...`) never reaches client bundles or untrusted devices.

Frontend applications communicate strictly with your backend via [`xforge-client-sdk`](https://github.com/XForge-Labs/xforge-client-sdk), while your backend authenticates with upstream licensing endpoints and verifies **Ed25519** cryptographic signatures before approving access.

---

## Key Features

- **Fail-Closed License Enforcement:** Network failures, request timeouts, mismatched `applicationId` claims, tampered Ed25519 tokens, or expired/revoked states resolve consistently to `approved: false`.
- **Ed25519 Token Signature Verification:** `verifySignedCoreToken` verifies signature integrity, application ownership (`pid`), bound device fingerprint (`fpr`, SHA-256 of `identifier:applicationId`), expiration (`exp`), validity window (`vun`), and supports automated key rotation lookups (`/api/v1/license/pubkey` and `/pubkeys`).
- **Gateway Middleware Adapters:** Drop-in `createExpressMiddleware` (Express / Node HTTP) and `createFetchHandler` (Next.js App Router / Web Standards `Request` & `Response`) mounting `/activate`, `/verify`, `/status`, `/deactivate`, and `/sessions/{start,heartbeat,end}`.
- **Bounded Verification Cache:** Short-lived in-memory `VerificationCache` capped by `cacheTtlMs` (`30,000ms` default) and `maxCacheEntries` (`1,000` default) to eliminate redundant upstream round trips.
- **Origin & Identifier Guardrails:** Pattern-aware `allowedOrigins` CORS protection (`isOriginAllowed`) plus optional `publishableKeys` identifier allowlists.
- **Automatic Retry & Secret Redaction:** Exponential backoff for retryable `429`/`502`/`503`/`500` failures (`isRetryableCoreResponse`), automatic `Idempotency-Key` headers on activation/session creation, and `redactSecrets()` scrubbing in error messages.

---

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/readme/architecture-light.svg" />
  <img alt="xforge-server-sdk Gateway Architecture" src="./docs/assets/readme/architecture-dark.svg" width="100%" />
</picture>

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client App<br/>(xforge-client-sdk)
    participant Gateway as Your Backend<br/>(xforge-server-sdk)
    participant Upstream as Licensing API<br/>(/api/v1)

    Client->>Gateway: POST /api/license/activate<br/>Origin + X-XForge-Publishable-Key
    Gateway->>Gateway: Check allowedOrigins & app ID
    Gateway->>Upstream: POST /api/v1/admin/licenses/verify-eligibility<br/>Authorization: Bearer kg_live_...
    Upstream-->>Gateway: Eligible + plan & tier metadata
    Gateway->>Upstream: POST /api/v1/license/activate<br/>Idempotency-Key + device identifier
    Upstream-->>Gateway: Activation payload + Ed25519 token
    Gateway->>Gateway: Verify Ed25519 token (pid, fpr, exp, vun)
    Gateway-->>Client: Normalized decision JSON (redacted)
```

---

## Technology Stack & Compatibility

- **Runtime:** Node.js `>= 20.0.0` (uses native `fetch` and `node:crypto` Ed25519 verification)
- **Module Formats:** Native ESM (`./dist/esm/index.js`), CommonJS (`./dist/cjs/index.js`), and full TypeScript declarations (`./dist/esm/index.d.ts`)
- **Dependencies:** Zero third-party runtime dependencies

---

## Installation

```bash
npm install xforge-server-sdk
```

---

## Quick Start

### Express / Node.js Backend

```ts
import { createExpressMiddleware, XForgeServerClient } from "xforge-server-sdk";

const xforge = new XForgeServerClient({
  coreApiUrl: process.env.XFORGE_CORE_URL!,
  secretApiKey: process.env.XFORGE_SECRET_API_KEY!,
  applicationId: process.env.XFORGE_APP_ID!,
  applicationSlug: process.env.XFORGE_APP_SLUG,
  allowedOrigins: ["https://app.example.com", "http://localhost:3000"],
  publishableKeys: ["pk_live_my_frontend_app"],
  expectedTier: "pro",
  cacheTtlMs: 30_000,
  timeoutMs: 8_000,
  maxRetries: 2,
});

// Mount /activate, /verify, /status, /deactivate, /sessions/{start,heartbeat,end}
app.use("/api/license", createExpressMiddleware(xforge));

// Or call programmatically inside any protected backend handler:
const decision = await xforge.verifyLicense({
  licenseKey: customerLicenseKey,
  identifier: customerDeviceFingerprint,
});

if (!decision.approved) {
  // Fail-closed: decision.state is "rejected" | "expired" | "revoked"
  throw new Error(`${decision.code}: ${decision.message}`);
}
```

### Next.js App Router / Web Fetch Adapter

```ts
import { createFetchHandler, XForgeServerClient } from "xforge-server-sdk";

const xforge = new XForgeServerClient({
  coreApiUrl: process.env.XFORGE_CORE_URL!,
  secretApiKey: process.env.XFORGE_SECRET_API_KEY!,
  applicationId: process.env.XFORGE_APP_ID!,
  allowedOrigins: ["https://app.example.com"],
});

const handle = createFetchHandler(xforge, { basePath: "/api/license" });

export const POST = handle;
export const OPTIONS = handle;
```

Working runnable examples live in [`./examples/express-server.ts`](./examples/express-server.ts) and [`./examples/nextjs-route.ts`](./examples/nextjs-route.ts).

---

## Configuration & Environment Variables

Store upstream credentials strictly in server environment variables (`XForgeServerConfig`):

| Option | Env Variable Pattern | Default | Description |
| :--- | :--- | :---: | :--- |
| `coreApiUrl` | `XFORGE_CORE_URL` | Required | Base HTTPS URL of the upstream licensing API |
| `secretApiKey` | `XFORGE_SECRET_API_KEY` | Required | Developer Secret API Key (`kg_live_...`), kept strictly on the backend |
| `applicationId` | `XFORGE_APP_ID` | Required | Application UUID checked against signed claims (`pid`) |
| `applicationSlug` | `XFORGE_APP_SLUG` | `undefined` | Optional slug used by `listPlans()` and tier checks |
| `allowedOrigins` | — | `undefined` | Allowed browser origins (`string[]`, wildcard `https://*.example.com`, or `"*"`) |
| `requireOriginHeader` | — | `false` | Require browser `Origin` header on middleware requests |
| `publishableKeys` | — | `undefined` | Optional allowlist of frontend identifiers (`X-XForge-Publishable-Key`) |
| `expectedTier` | — | `undefined` | Default tier enforced during license validation |
| `cacheTtlMs` | — | `30_000` | In-memory verification cache lifetime (`0` disables cache) |
| `maxCacheEntries` | — | `1_000` | Maximum cached verification entries retained in LRU |
| `verifySignatures` | — | `true` | Enable cryptographic Ed25519 signature & claim checks |
| `publicKeyHex` | — | `undefined` | Optional static 32-byte Ed25519 public key in hex (auto-fetched otherwise) |
| `timeoutMs` | — | `8_000` | Per-request timeout in milliseconds |
| `maxRetries` | — | `2` | Maximum retries for transient `429` / `502` / `503` / network errors |
| `retryBaseDelayMs` | — | `250` | Exponential backoff base delay in milliseconds |

---

## API Reference

### `XForgeServerClient` Methods

- **`validateLicenseAccess(input)`** — Validates license eligibility, plan/tier scope, and product ownership without occupying a device activation slot.
- **`activateLicense(input)`** — Activates a device (`identifier`, `identifierType`, optional `hwidHash`, `deviceUuidHash`, `osInfo`, `appVersion`, `idempotencyKey`) and verifies its signed Ed25519 token.
- **`verifyLicense(input)`** — Checks cache unless `skipCache: true`, validates upstream eligibility & binding, and verifies Ed25519 signatures.
- **`deactivateLicense({ licenseKey, identifier })`** — Unbinds a device identifier and clears cached verification state.
- **`checkEntitlements({ licenseKey, identifier })`** — Resolves active feature flags/entitlements for a bound device.
- **`startSession(input)` / `heartbeatSession(sessionId)` / `endSession(sessionId, reason?)`** — Manages active concurrent sessions on upstream licensing endpoints.
- **`listPlans(productSlug?)`** — Fetches product subscription plans.
- **`clearVerificationCache()`** — Clears all cached verification decisions in memory.

### Middleware, Crypto & Error Exports

- **Adapters:** `createExpressMiddleware`, `createFetchHandler`, `isOriginAllowed`, `readNodeJsonBody`, `writeNodeJson`
- **Crypto:** `verifySignedCoreToken`, `computeDeviceProductFingerprint`, `publicKeyFromHex`
- **Cache & Errors:** `VerificationCache`, `XForgeServerError`, `redactSecrets`, `stateToHttpStatus`, `mapErrorCodeToLicenseState`, `isRetryableCoreResponse`

---

## Repository Structure

```text
xforge-server-sdk/
├── .github/workflows/ci.yml   # Node 20 & 22 typecheck, test & ESM/CJS verify workflow
├── docs/assets/readme/        # Light/dark banner & architecture SVGs
├── examples/
│   ├── express-server.ts      # Express & standalone Node HTTP gateway example
│   └── nextjs-route.ts        # Next.js App Router Fetch adapter example
├── scripts/
│   └── finalize-build.mjs     # Dual ESM/CJS package helper
├── src/
│   ├── cache.ts               # Bounded verification cache
│   ├── client.ts              # XForgeServerClient implementation
│   ├── crypto.ts              # Ed25519 verification & fingerprint helpers
│   ├── errors.ts              # Fail-closed status mapping & secret redaction
│   ├── http.ts                # Retry/timeout HTTP wrapper
│   ├── index.ts               # Public package entry point
│   ├── middleware.ts          # Express & Fetch middleware handlers
│   └── types.ts               # TypeScript interfaces
└── test/
    └── server-sdk.test.ts     # Automated unit, crypto, retry & middleware tests
```

---

## Security Architecture

- **Credential Containment:** Secret keys belong strictly in server environment variables; never forward them to frontends.
- **Identifier Separation:** `allowedOrigins` and `publishableKeys` filter rogue browser origins and route client apps cleanly without acting as proof of authentication.
- **Cryptographic Proof Binding:** `verifySignedCoreToken` verifies Ed25519 signatures and binds `pid` to `applicationId` and `fpr` to the SHA-256 fingerprint of `identifier:applicationId`.
- **Log Redaction:** `redactSecrets` automatically scrubs `kg_live_*` tokens and license strings from `XForgeServerError` messages.

---

## Testing & Verification

```bash
npm run typecheck
npm run test
npm run build
```

Test suite ([`test/server-sdk.test.ts`](./test/server-sdk.test.ts)) validates Ed25519 verification (`pid`/`fpr`/`exp`/`vun`/`sts` checks and tamper rejection), secret redaction, key rotation, retries/timeouts, origin allowlists, and Express/Fetch handlers. CI executes automatically across Node `20` and `22` ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)).

---

## Troubleshooting

- **`PRODUCT_SCOPE_MISMATCH`:** Confirm `applicationId` matches the product assigned to the customer's license.
- **`ORIGIN_NOT_ALLOWED`:** Ensure the requesting browser's exact origin is included in `allowedOrigins` (or check `requireOriginHeader`).
- **`SIGNATURE_VERIFICATION_FAILED`:** Verify `publicKeyHex` (if overridden) or network access to upstream `/api/v1/license/pubkey` / `/pubkeys`.

---

## Related Repositories & License

- **Companion Client SDK:** [`xforge-client-sdk`](https://github.com/XForge-Labs/xforge-client-sdk) — Frontend / desktop SDK designed to communicate exclusively with a backend running `xforge-server-sdk`.
- **License:** [MIT License](./LICENSE) — Copyright © 2026 **XForge Labs**.

<div align="center">

<img alt="" src="./docs/assets/readme/divider.svg" width="100%" />

<sub>Built and maintained by <strong>XForge Labs</strong> · Node.js Server SDK (`ESM` · `CJS` · Zero Runtime Dependencies)</sub>

</div>
