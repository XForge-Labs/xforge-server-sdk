import { isRetryableCoreResponse, XForgeServerError } from "./errors.js";

export interface HttpRequestOptions {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  body?: unknown;
  useSecretKey?: boolean;
  idempotencyKey?: string;
}

interface Envelope<T> {
  success?: boolean;
  data?: T;
  error?: {
    code?: string;
    message?: string;
    details?: Record<string, unknown>;
  };
}

export class CoreHttpClient {
  private readonly baseUrl: string;
  private readonly secretApiKey: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly retryBaseDelayMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: {
    baseUrl: string;
    secretApiKey: string;
    timeoutMs: number;
    maxRetries: number;
    retryBaseDelayMs: number;
    fetchFn?: typeof fetch;
  }) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.secretApiKey = options.secretApiKey.trim();
    this.timeoutMs = options.timeoutMs;
    this.maxRetries = options.maxRetries;
    this.retryBaseDelayMs = options.retryBaseDelayMs;
    this.fetchImpl = options.fetchFn ?? globalThis.fetch;
  }

  async request<T>(path: string, options: HttpRequestOptions = {}): Promise<T> {
    const method = options.method ?? (options.body !== undefined ? "POST" : "GET");
    const headers: Record<string, string> = {
      Accept: "application/json",
      "User-Agent": "xforge-server-sdk/1.0.0",
    };

    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (options.useSecretKey) {
      headers.Authorization = `Bearer ${this.secretApiKey}`;
    }
    if (options.idempotencyKey) {
      headers["Idempotency-Key"] = options.idempotencyKey;
    }

    const url = `${this.baseUrl}${path}`;
    const bodyText = options.body !== undefined ? JSON.stringify(options.body) : undefined;

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const resp = await this.fetchImpl(url, {
          method,
          headers,
          body: bodyText,
          signal: controller.signal,
          cache: "no-store",
        });

        clearTimeout(timer);

        if (resp.status === 204) {
          return undefined as T;
        }

        const rawText = await resp.text();
        let envelope: Envelope<T> = {};
        try {
          envelope = rawText ? (JSON.parse(rawText) as Envelope<T>) : {};
        } catch (parseErr) {
          if (attempt < this.maxRetries && resp.status >= 500) {
            await this.sleep(this.computeBackoffMs(attempt));
            continue;
          }
          throw new XForgeServerError("Non-JSON response received from XForge Guard Core API.", {
            code: "BAD_GATEWAY",
            statusCode: resp.status || 502,
            retryable: false,
            cause: parseErr,
          });
        }

        if (resp.ok && envelope.success === true) {
          return envelope.data as T;
        }

        const errCode = envelope.error?.code || (resp.status === 401 ? "UNAUTHORIZED" : "CORE_API_ERROR");
        const errMsg = envelope.error?.message || `XForge Guard Core returned status ${resp.status}`;
        const retryAfterRaw = resp.headers.get("Retry-After");
        const retryAfterSec = retryAfterRaw ? Number.parseInt(retryAfterRaw, 10) : undefined;
        const maxForStatus = resp.status === 500 ? Math.min(1, this.maxRetries) : this.maxRetries;
        const retryable = isRetryableCoreResponse(resp.status, errCode);

        if (retryable && attempt < maxForStatus) {
          const delayMs =
            retryAfterSec && Number.isFinite(retryAfterSec) && retryAfterSec > 0
              ? retryAfterSec * 1000
              : this.computeBackoffMs(attempt);
          await this.sleep(delayMs);
          continue;
        }

        throw new XForgeServerError(errMsg, {
          code: errCode,
          statusCode: resp.status,
          details: envelope.error?.details,
          retryable: false,
          retryAfterSeconds:
            retryAfterSec && Number.isFinite(retryAfterSec) ? retryAfterSec : undefined,
        });
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof XForgeServerError) {
          throw err;
        }
        const isTimeout = err instanceof Error && err.name === "AbortError";
        if (attempt < this.maxRetries) {
          await this.sleep(this.computeBackoffMs(attempt));
          continue;
        }
        throw new XForgeServerError(
          isTimeout
            ? `XForge Guard Core request timed out after ${this.timeoutMs}ms.`
            : "Network error while contacting XForge Guard Core API.",
          {
            code: isTimeout ? "CORE_TIMEOUT" : "CORE_UNREACHABLE",
            statusCode: 503,
            retryable: true,
            cause: err,
          }
        );
      }
    }

    throw new XForgeServerError("Exhausted Core API retry budget.", {
      code: "CORE_UNREACHABLE",
      statusCode: 503,
    });
  }

  private computeBackoffMs(attempt: number): number {
    return this.retryBaseDelayMs * Math.pow(2, attempt);
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}
