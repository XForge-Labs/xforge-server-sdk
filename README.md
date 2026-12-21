# xforge-server-sdk

Official **XForge Guard Server SDK** for integrating license activation, verification, signed response validation, and origin-guarded gateway middleware inside your independent backend application.

> **Security Model:** Your `secretApiKey` (`kg_live_...`) stays strictly in server environment variables. Never embed Secret API Keys in frontend or desktop code. Frontend applications communicate exclusively with your backend using `xforge-client-sdk`.

## Installation

```bash
npm install xforge-server-sdk
```

Requires Node.js `>=20.0.0`. Ships native ESM, CommonJS, and TypeScript `.d.ts` declarations with zero third-party runtime dependencies.

## Quick Start

```ts
import { XForgeServerClient, createExpressMiddleware } from "xforge-server-sdk";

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

// 1. Mount standardized routes (/activate, /verify, /status, /sessions/*, /deactivate)
app.use("/api/license", createExpressMiddleware(xforge));

// 2. Or call programmatically inside your own backend services:
const decision = await xforge.verifyLicense({
  licenseKey: customerLicenseKey,
  identifier: customerDeviceFingerprint,
});

if (!decision.approved) {
  // Fail-closed: decision.state is "rejected" | "expired" | "revoked"
  throw new Error(`${decision.code}: ${decision.message}`);
}
```

## Core API Contract Alignment

Every upstream call aligns directly with **XForge Guard Core API** (`/api/v1`):

- `POST /api/v1/admin/licenses/verify-eligibility` — Validates Secret API Key (`Authorization: Bearer kg_live_...`), product ownership, plan/tier eligibility, and explicit lifecycle states without burning device slots.
- `POST /api/v1/license/activate` — Activates a device with automatic `Idempotency-Key` support and returns an Ed25519-signed token.
- `POST /api/v1/license/verify` — Verifies bound device credentials and returns a fresh Ed25519-signed payload.
- `GET /api/v1/license/pubkey` & `GET /api/v1/license/pubkeys` — Fetches active/rotated Ed25519 public keys used by the Server SDK to cryptographically verify `token` signatures, `pid === applicationId`, `fpr` binding, `exp`, and `vun` timestamps.
- `POST /api/v1/license/sessions/start`, `/heartbeat`, `/end` — Manages concurrent application session tracking.
- `POST /api/v1/license/deactivate` & `POST /api/v1/license/entitlements` — Device deactivation and feature entitlements.

## Security Guarantees

- **Fail-Closed Verification:** Network errors, timeouts, mismatched `applicationId` claims, tampered Ed25519 signatures, and expired or revoked statuses always resolve to `approved: false`.
- **Identifier Separation:** `allowedOrigins` and `publishableKeys` identify caller apps and block unauthorized cross-origin traffic, never substituting for Secret API Key auth or signed Core verification.
- **Secret Redaction:** `kg_live_*` tokens and full license keys are scrubbed from SDK exception messages and middleware event logs.

## Examples

- [examples/express-server.ts](examples/express-server.ts) — Express & Node HTTP adapter
- [examples/nextjs-route.ts](examples/nextjs-route.ts) — Next.js App Router / Web Fetch handler

## Development

```bash
npm run typecheck
npm run test
npm run build
```
