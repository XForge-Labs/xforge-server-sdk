# Changelog

## 1.0.0 — 2026-12-22
- Initial public release of `xforge-server-sdk`.
- Added `XForgeServerClient` aligned with XForge Guard Core `/api/v1/license/*`, `/api/v1/admin/licenses/verify-eligibility`, and `/api/v1/products/:slug/plans` contracts.
- Added Ed25519 signed token verification (`token` claim validation for `pid`, `fpr`, `exp`, and `vun`).
- Added short-lived TTL verification caching, bounded retries with `Idempotency-Key` support, fail-closed error semantics, configurable origin allowlist, and Express/Fetch middleware helpers.
