/**
 * Example: Web Fetch / Next.js App Router catch-all route:
 * `src/app/api/license/[...slug]/route.ts`
 */
import { createFetchHandler, XForgeServerClient } from "../src/index.js";

const serverClient = new XForgeServerClient({
  coreApiUrl: process.env.XFORGE_CORE_URL || "https://xforgeguard.example.com",
  secretApiKey: process.env.XFORGE_SECRET_API_KEY || "kg_live_replace_me",
  applicationId: process.env.XFORGE_APP_ID || "00000000-0000-0000-0000-000000000000",
  applicationSlug: process.env.XFORGE_APP_SLUG,
  allowedOrigins: ["https://app.example.com"],
  publishableKeys: ["pk_live_web_client"],
});

const handle = createFetchHandler(serverClient, { basePath: "/api/license" });

export async function POST(request: Request): Promise<Response> {
  return handle(request);
}

export async function OPTIONS(request: Request): Promise<Response> {
  return handle(request);
}
