import type { IncomingMessage, ServerResponse } from "node:http";
import type { XForgeServerClient } from "./client.js";
import { stateToHttpStatus } from "./errors.js";
import type { MiddlewareOptions, ServerDecision } from "./types.js";

export interface ExpressLikeRequest {
  method?: string;
  path?: string;
  url?: string;
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
}

export interface ExpressLikeResponse {
  status(code: number): ExpressLikeResponse;
  setHeader(name: string, value: string): unknown;
  json(payload: unknown): unknown;
  end(): unknown;
}

export type ExpressNextFunction = (err?: unknown) => void;

export function isOriginAllowed(origin: string | undefined, allowedOrigins?: string[] | "*"): boolean {
  if (!allowedOrigins || allowedOrigins === "*") {
    return true;
  }
  if (!origin) {
    return false;
  }
  const normalized = origin.trim().replace(/\/+$/, "").toLowerCase();
  for (const entry of allowedOrigins) {
    const pattern = entry.trim().replace(/\/+$/, "").toLowerCase();
    if (!pattern) continue;
    if (pattern === "*") return true;
    if (pattern.includes("*")) {
      // Safe wildcard matching (e.g. "https://*.example.com")
      const regexPattern = pattern
        .split("*")
        .map((segment) => segment.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
        .join("[^/]+");
      if (new RegExp(`^${regexPattern}$`, "i").test(normalized)) {
        return true;
      }
    } else if (normalized === pattern) {
      return true;
    }
  }
  return false;
}

function headerValue(headers: Record<string, string | string[] | undefined> | Headers, name: string): string {
  if (typeof (headers as Headers).get === "function") {
    return ((headers as Headers).get(name) || "").trim();
  }
  const record = headers as Record<string, string | string[] | undefined>;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(record)) {
    if (k.toLowerCase() === target) {
      return (Array.isArray(v) ? (v[0] ?? "") : (v ?? "")).trim();
    }
  }
  return "";
}

function redactDecisionForClient(decision: ServerDecision) {
  return {
    success: decision.approved,
    approved: decision.approved,
    state: decision.state,
    code: decision.code,
    message: decision.message,
    application_id: decision.applicationId,
    signature_verified: decision.signatureVerified,
    cached: decision.cached,
    checked_at: decision.checkedAt,
    expires_at: decision.expiresAt,
    features: decision.features ?? {},
    license: decision.license
      ? {
          status: decision.license.licenseStatus,
          plan_id: decision.license.planId,
          plan_name: decision.license.planName,
          tier_code: decision.license.tierCode,
          valid_until: decision.license.validUntil ?? null,
          user_name: decision.license.userName,
          max_activations: decision.license.maxActivations,
          active_devices: decision.license.activeDevices,
        }
      : undefined,
  };
}

function validateCallerIdentifiers(
  client: XForgeServerClient,
  headers: Record<string, string | string[] | undefined> | Headers
): { ok: true; corsOrigin?: string } | { ok: false; status: number; code: string; message: string } {
  const origin = headerValue(headers, "origin");
  if (origin) {
    if (!isOriginAllowed(origin, client.config.allowedOrigins)) {
      return { ok: false, status: 403, code: "ORIGIN_NOT_ALLOWED", message: "Frontend origin is not allowlisted." };
    }
  } else if (client.config.requireOriginHeader) {
    return { ok: false, status: 403, code: "ORIGIN_NOT_ALLOWED", message: "Origin header is required." };
  }

  const reqAppId = headerValue(headers, "x-xforge-app-id");
  if (reqAppId && reqAppId !== client.config.applicationId) {
    return { ok: false, status: 400, code: "APPLICATION_MISMATCH", message: "Application ID mismatch." };
  }

  if (client.config.publishableKeys && client.config.publishableKeys.length > 0) {
    const pubKey = headerValue(headers, "x-xforge-publishable-key");
    if (!pubKey || !client.config.publishableKeys.includes(pubKey)) {
      return {
        ok: false,
        status: 401,
        code: "INVALID_PUBLISHABLE_KEY",
        message: "Unrecognized publishable client identifier.",
      };
    }
  }

  return { ok: true, corsOrigin: origin || undefined };
}

async function dispatchGatewayAction(
  client: XForgeServerClient,
  actionPath: string,
  body: Record<string, unknown>
): Promise<{ status: number; payload: Record<string, unknown> }> {
  const appIdInBody = typeof body.application_id === "string" ? body.application_id.trim() : "";
  if (appIdInBody && appIdInBody !== client.config.applicationId) {
    return {
      status: 400,
      payload: {
        success: false,
        approved: false,
        state: "rejected",
        code: "APPLICATION_MISMATCH",
        message: "Request application_id does not match backend configuration.",
      },
    };
  }

  const licenseKey = String(body.license_key || "");
  const identifier = String(body.identifier || body.device_identifier || "");

  if (actionPath === "/activate") {
    const decision = await client.activateLicense({
      licenseKey,
      identifier,
      identifierType: body.identifier_type === "user" ? "user" : "device",
      label: typeof body.label === "string" ? body.label : undefined,
      hwidHash: typeof body.hwid_hash === "string" ? body.hwid_hash : undefined,
      deviceUuidHash: typeof body.device_uuid_hash === "string" ? body.device_uuid_hash : undefined,
      osInfo: typeof body.os_info === "string" ? body.os_info : undefined,
      appVersion: typeof body.app_version === "string" ? body.app_version : undefined,
      expectedTier: typeof body.expected_tier === "string" ? body.expected_tier : undefined,
      idempotencyKey: typeof body.idempotency_key === "string" ? body.idempotency_key : undefined,
    });
    return {
      status: stateToHttpStatus(decision.state, decision.code),
      payload: redactDecisionForClient(decision),
    };
  }

  if (actionPath === "/verify") {
    const decision = await client.verifyLicense({
      licenseKey,
      identifier,
      hwidHash: typeof body.hwid_hash === "string" ? body.hwid_hash : undefined,
      deviceUuidHash: typeof body.device_uuid_hash === "string" ? body.device_uuid_hash : undefined,
      osInfo: typeof body.os_info === "string" ? body.os_info : undefined,
      appVersion: typeof body.app_version === "string" ? body.app_version : undefined,
      expectedTier: typeof body.expected_tier === "string" ? body.expected_tier : undefined,
      skipCache: body.skip_cache === true,
    });
    return {
      status: stateToHttpStatus(decision.state, decision.code),
      payload: redactDecisionForClient(decision),
    };
  }

  if (actionPath === "/status") {
    const decision = await client.validateLicenseAccess({
      licenseKey,
      expectedTier: typeof body.expected_tier === "string" ? body.expected_tier : undefined,
      expectedPlanId: typeof body.expected_plan_id === "string" ? body.expected_plan_id : undefined,
    });
    return {
      status: stateToHttpStatus(decision.state, decision.code),
      payload: redactDecisionForClient(decision),
    };
  }

  if (actionPath === "/deactivate") {
    const res = await client.deactivateLicense({ licenseKey, identifier });
    return {
      status: res.deactivated ? 200 : 400,
      payload: { success: res.deactivated, ...res },
    };
  }

  if (actionPath === "/sessions/start") {
    const res = await client.startSession({
      licenseKey,
      deviceIdentifier: identifier,
      deviceName: typeof body.device_name === "string" ? body.device_name : undefined,
      osInfo: typeof body.os_info === "string" ? body.os_info : undefined,
      appVersion: typeof body.app_version === "string" ? body.app_version : undefined,
    });
    return {
      status: res.ok ? 200 : res.error?.code === "SESSION_LIMIT_REACHED" ? 409 : 403,
      payload: { success: res.ok, ...res },
    };
  }

  if (actionPath === "/sessions/heartbeat") {
    const res = await client.heartbeatSession(String(body.session_id || ""));
    return {
      status: res.ok ? 200 : 404,
      payload: { success: res.ok, ...res },
    };
  }

  if (actionPath === "/sessions/end") {
    const res = await client.endSession(
      String(body.session_id || ""),
      typeof body.reason === "string" ? body.reason : "client_exit"
    );
    return {
      status: res.ok ? 200 : 400,
      payload: { success: res.ok, ...res },
    };
  }

  return {
    status: 404,
    payload: {
      success: false,
      approved: false,
      state: "rejected",
      code: "NOT_FOUND",
      message: "Unknown XForge license action route.",
    },
  };
}

/**
 * Web-standard Fetch Request/Response handler (compatible with Next.js App Router, Workers, Bun, Deno).
 */
export function createFetchHandler(client: XForgeServerClient, options: MiddlewareOptions = {}) {
  const basePath = (options.basePath || "/api/license").replace(/\/+$/, "");

  return async (req: Request): Promise<Response> => {
    const url = new URL(req.url);
    const actionPath = url.pathname.startsWith(basePath)
      ? url.pathname.slice(basePath.length) || "/"
      : url.pathname;

    const idCheck = validateCallerIdentifiers(client, req.headers);
    const corsHeaders: Record<string, string> = {
      "Cache-Control": "no-store",
      Vary: "Origin",
    };
    if (idCheck.ok && idCheck.corsOrigin) {
      corsHeaders["Access-Control-Allow-Origin"] = idCheck.corsOrigin;
      corsHeaders["Access-Control-Allow-Methods"] = "POST,OPTIONS";
      corsHeaders["Access-Control-Allow-Headers"] =
        "Content-Type,X-XForge-Publishable-Key,X-XForge-App-Id";
    }

    if (!idCheck.ok) {
      options.onLog?.({ action: actionPath, ok: false, code: idCheck.code, status: idCheck.status });
      return Response.json(
        {
          success: false,
          approved: false,
          state: "rejected",
          code: idCheck.code,
          message: idCheck.message,
        },
        { status: idCheck.status, headers: corsHeaders }
      );
    }

    if (req.method.toUpperCase() === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (req.method.toUpperCase() !== "POST") {
      return Response.json(
        { success: false, approved: false, state: "rejected", code: "METHOD_NOT_ALLOWED", message: "Use POST." },
        { status: 405, headers: corsHeaders }
      );
    }

    let body: Record<string, unknown> = {};
    try {
      body = (await req.json()) as Record<string, unknown>;
    } catch {
      return Response.json(
        { success: false, approved: false, state: "rejected", code: "INVALID_BODY", message: "Invalid JSON body." },
        { status: 400, headers: corsHeaders }
      );
    }

    const out = await dispatchGatewayAction(client, actionPath, body);
    options.onLog?.({
      action: actionPath,
      ok: out.status >= 200 && out.status < 300,
      code: String(out.payload.code || ""),
      status: out.status,
    });
    return Response.json(out.payload, { status: out.status, headers: corsHeaders });
  };
}

/**
 * Express / Connect-compatible middleware mounted at `options.basePath` (default `/api/license`).
 */
export function createExpressMiddleware(client: XForgeServerClient, options: MiddlewareOptions = {}) {
  const basePath = (options.basePath || "/api/license").replace(/\/+$/, "");

  return async (
    req: ExpressLikeRequest,
    res: ExpressLikeResponse,
    next: ExpressNextFunction
  ): Promise<void> => {
    const rawPath = (req.path || req.url || "/").split("?")[0] || "/";
    const actionPath = rawPath.startsWith(basePath) ? rawPath.slice(basePath.length) || "/" : rawPath;

    const knownRoutes = new Set([
      "/activate",
      "/verify",
      "/status",
      "/deactivate",
      "/sessions/start",
      "/sessions/heartbeat",
      "/sessions/end",
    ]);
    if (!knownRoutes.has(actionPath)) {
      next();
      return;
    }

    const idCheck = validateCallerIdentifiers(client, req.headers);
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Vary", "Origin");
    if (idCheck.ok && idCheck.corsOrigin) {
      res.setHeader("Access-Control-Allow-Origin", idCheck.corsOrigin);
      res.setHeader("Access-Control-Allow-Methods", "POST,OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type,X-XForge-Publishable-Key,X-XForge-App-Id");
    }

    if (!idCheck.ok) {
      options.onLog?.({ action: actionPath, ok: false, code: idCheck.code, status: idCheck.status });
      res.status(idCheck.status).json({
        success: false,
        approved: false,
        state: "rejected",
        code: idCheck.code,
        message: idCheck.message,
      });
      return;
    }

    if ((req.method || "").toUpperCase() === "OPTIONS") {
      res.status(204).end();
      return;
    }

    const body =
      req.body && typeof req.body === "object" ? (req.body as Record<string, unknown>) : {};
    const out = await dispatchGatewayAction(client, actionPath, body);
    options.onLog?.({
      action: actionPath,
      ok: out.status >= 200 && out.status < 300,
      code: String(out.payload.code || ""),
      status: out.status,
    });
    res.status(out.status).json(out.payload);
  };
}

/**
 * Helper to read JSON body safely from raw Node `IncomingMessage` streams.
 */
export async function readNodeJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    totalBytes += buf.length;
    if (totalBytes > 256 * 1024) {
      throw new Error("BODY_TOO_LARGE");
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString("utf8").trim();
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}

export function writeNodeJson(res: ServerResponse, status: number, payload: unknown): void {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(payload));
}
