/**
 * Example: Standalone Express / Node backend integrating `xforge-server-sdk`.
 * Run your backend with `XFORGE_CORE_URL`, `XFORGE_SECRET_API_KEY`, and `XFORGE_APP_ID`
 * set in server environment variables (never exposed to browser bundles).
 */
import http from "node:http";
import {
  createExpressMiddleware,
  readNodeJsonBody,
  writeNodeJson,
  XForgeServerClient,
} from "../src/index.js";

const xforge = new XForgeServerClient({
  coreApiUrl: process.env.XFORGE_CORE_URL || "https://xforgeguard.example.com",
  secretApiKey: process.env.XFORGE_SECRET_API_KEY || "kg_live_replace_me",
  applicationId: process.env.XFORGE_APP_ID || "00000000-0000-0000-0000-000000000000",
  applicationSlug: process.env.XFORGE_APP_SLUG || "my-app",
  allowedOrigins: ["https://app.example.com", "http://localhost:3000"],
  publishableKeys: ["pk_live_frontend_my_app"],
  expectedTier: "pro",
  cacheTtlMs: 30_000,
});

// Mount into Express: app.use("/api/license", createExpressMiddleware(xforge));
const gatewayMiddleware = createExpressMiddleware(xforge, {
  basePath: "/api/license",
  onLog: (evt) => console.log(`[xforge-server] ${evt.action} -> ${evt.status} (${evt.code})`),
});

// Standalone Node HTTP adapter demonstration:
const server = http.createServer(async (req, res) => {
  let body: Record<string, unknown> = {};
  if (req.method === "POST") {
    try {
      body = await readNodeJsonBody(req);
    } catch {
      writeNodeJson(res, 400, { success: false, code: "INVALID_BODY", message: "Invalid JSON" });
      return;
    }
  }

  let statusCode = 200;
  await gatewayMiddleware(
    { method: req.method, url: req.url, headers: req.headers, body },
    {
      status(code) {
        statusCode = code;
        return this;
      },
      setHeader(name, value) {
        res.setHeader(name, value);
      },
      json(payload) {
        writeNodeJson(res, statusCode, payload);
      },
      end() {
        res.statusCode = statusCode;
        res.end();
      },
    },
    () => writeNodeJson(res, 404, { success: false, code: "NOT_FOUND", message: "Route not found" })
  );
});

if (process.env.START_EXAMPLE_SERVER === "true") {
  server.listen(4010, "127.0.0.1", () => {
    console.log("Example XForge backend gateway listening on http://127.0.0.1:4010");
  });
}
