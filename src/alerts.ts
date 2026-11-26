import type { IncomingHttpHeaders } from "node:http";
import { appendFile } from "node:fs/promises";
import { createHmac } from "node:crypto";
import type { Alert } from "./types.js";
import { TripwireError } from "./types.js";

export interface AlertSink {
  readonly name: string;
  send(alert: Alert): Promise<void> | void;
}

const SENSITIVE_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-access-token",
  "x-csrf-token",
]);

/** Copies headers for an alert. Credentials and cookies are replaced, long values truncated. */
export function redactHeaders(headers: IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, raw] of Object.entries(headers)) {
    if (raw === undefined) continue;
    const lower = name.toLowerCase();
    if (SENSITIVE_HEADERS.has(lower)) {
      out[lower] = "[redacted]";
      continue;
    }
    const value = Array.isArray(raw) ? raw.join(", ") : raw;
    out[lower] = value.length > 512 ? `${value.slice(0, 512)}[truncated]` : value;
  }
  return out;
}

export function formatAlert(alert: Alert): string {
  const parts = [
    `[${alert.timestamp}] TRIPWIRE TRIGGERED`,
    `id=${alert.tokenId}`,
    `label=${JSON.stringify(alert.label)}`,
    `origin=${JSON.stringify(alert.origin)}`,
    `type=${alert.tokenType}`,
    `trigger=${alert.trigger}`,
    `ip=${alert.source.ip ?? "unknown"}`,
    `ua=${JSON.stringify(alert.request?.userAgent ?? null)}`,
  ];
  return parts.join(" ");
}

export function consoleSink(
  stream: { write(chunk: string): unknown } = process.stderr,
  format: "pretty" | "json" = "pretty",
): AlertSink {
  return {
    name: `console:${format}`,
    send(alert) {
      stream.write(`${format === "json" ? JSON.stringify(alert) : formatAlert(alert)}\n`);
    },
  };
}

export function jsonFileSink(path: string): AlertSink {
  return {
    name: `file:${path}`,
    async send(alert) {
      await appendFile(path, `${JSON.stringify(alert)}\n`, { mode: 0o600 });
    },
  };
}

export interface WebhookOptions {
  /** When set, requests carry `X-Tripwire-Timestamp` and `X-Tripwire-Signature: sha256=<hmac of "<timestamp>.<body>">`. */
  secret?: string;
  timeoutMs?: number;
  retries?: number;
}

export function webhookSink(url: string, options: WebhookOptions = {}): AlertSink {
  const parsed = new URL(url);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new TripwireError("INVALID_WEBHOOK", "Webhook URL must use http or https.");
  }
  const timeoutMs = options.timeoutMs ?? 5_000;
  const retries = options.retries ?? 2;

  return {
    name: `webhook:${parsed.origin}`,
    async send(alert) {
      const body = JSON.stringify({ event: "tripwire.triggered", alert });
      const timestamp = String(Math.floor(Date.now() / 1000));
      const headers: Record<string, string> = {
        "content-type": "application/json",
        "user-agent": "tripwire-tokens/1.0",
        "x-tripwire-timestamp": timestamp,
      };
      if (options.secret) {
        const signature = createHmac("sha256", options.secret).update(`${timestamp}.${body}`).digest("hex");
        headers["x-tripwire-signature"] = `sha256=${signature}`;
      }
      let lastError: unknown;
      for (let attempt = 0; attempt <= retries; attempt += 1) {
        try {
          const response = await fetch(url, {
            method: "POST",
            headers,
            body,
            signal: AbortSignal.timeout(timeoutMs),
          });
          if (response.ok) return;
          lastError = new Error(`Webhook responded with HTTP ${response.status}`);
        } catch (error) {
          lastError = error;
        }
        if (attempt < retries) await new Promise((resolve) => setTimeout(resolve, 250 * (attempt + 1)));
      }
      throw lastError instanceof Error ? lastError : new Error(String(lastError));
    },
  };
}
