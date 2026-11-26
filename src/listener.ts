import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { safeEqual } from "./crypto.js";
import { describeRequest } from "./http-utils.js";
import type { Tripwire } from "./tripwire.js";

export interface ListenerOptions {
  tripwire: Tripwire;
  port?: number;
  host?: string;
  /** Use the first X-Forwarded-For entry as the source IP. Only enable behind a proxy you control. */
  trustProxy?: boolean;
  /** When set, `POST /v1/check` requires `Authorization: Bearer <token>` or `X-Tripwire-Token`. */
  checkToken?: string;
  maxBodyBytes?: number;
  /** Requests per minute per source IP. 0 disables the limit. */
  rateLimitPerMinute?: number;
}

export interface RunningListener {
  server: Server;
  host: string;
  port: number;
  url: string;
  close(): Promise<void>;
}

const CANARY_PATH = /^\/t\/([a-z2-7]{10})(?:[/?].*)?$/;

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(payload) });
  res.end(payload);
}

class BodyTooLargeError extends Error {}

function readBody(req: IncomingMessage, limit: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        reject(new BodyTooLargeError());
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export function createListener(options: ListenerOptions): Server {
  const { tripwire } = options;
  const trustProxy = options.trustProxy ?? false;
  const maxBodyBytes = options.maxBodyBytes ?? 64 * 1024;
  const rateLimit = options.rateLimitPerMinute ?? 120;
  const windows = new Map<string, { start: number; count: number }>();

  const limited = (ip: string): boolean => {
    if (rateLimit <= 0) return false;
    const now = Date.now();
    if (windows.size > 10_000) {
      for (const [key, entry] of windows) if (now - entry.start > 60_000) windows.delete(key);
    }
    const entry = windows.get(ip);
    if (!entry || now - entry.start > 60_000) {
      windows.set(ip, { start: now, count: 1 });
      return false;
    }
    entry.count += 1;
    return entry.count > rateLimit;
  };

  const authorised = (req: IncomingMessage): boolean => {
    if (!options.checkToken) return true;
    const bearer = /^Bearer (.+)$/i.exec(req.headers.authorization ?? "")?.[1];
    const header = req.headers["x-tripwire-token"];
    const supplied = bearer ?? (Array.isArray(header) ? header[0] : header) ?? "";
    return safeEqual(supplied, options.checkToken);
  };

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const path = req.url ?? "/";
    const { source, request } = describeRequest(req, trustProxy);

    if (path === "/healthz") {
      sendJson(res, 200, { ok: true });
      return;
    }
    if (limited(source.ip ?? "unknown")) {
      sendJson(res, 429, { error: "rate_limited" });
      return;
    }

    const canary = CANARY_PATH.exec(path);
    if (canary?.[1]) {
      await tripwire.trigger(canary[1], { kind: "canary_url", source, request });
      // Identical answer for known and unknown ids so the endpoint cannot be used to enumerate tripwires.
      sendJson(res, 401, { error: "invalid_credentials" });
      return;
    }

    if (path === "/v1/check" && req.method === "POST") {
      if (!authorised(req)) {
        sendJson(res, 401, { error: "unauthorized" });
        return;
      }
      let parsed: { token?: unknown; input?: unknown; context?: unknown };
      try {
        parsed = JSON.parse(await readBody(req, maxBodyBytes)) as typeof parsed;
      } catch (error) {
        if (error instanceof BodyTooLargeError) {
          sendJson(res, 413, { error: "payload_too_large" });
        } else {
          sendJson(res, 400, { error: "invalid_json" });
        }
        return;
      }
      const context =
        typeof parsed.context === "object" && parsed.context !== null && !Array.isArray(parsed.context)
          ? (parsed.context as Record<string, unknown>)
          : {};
      const alerts = await tripwire.check([parsed.token, parsed.input], {
        kind: "token_presented",
        source,
        request,
        context,
      });
      sendJson(res, 200, {
        hit: alerts.length > 0,
        matches: alerts.map((a) => ({ tokenId: a.tokenId, label: a.label, alertId: a.id })),
      });
      return;
    }

    sendJson(res, 404, { error: "not_found" });
  };

  return createServer((req, res) => {
    handle(req, res).catch((error: unknown) => {
      process.stderr.write(`tripwire: listener error: ${error instanceof Error ? error.message : String(error)}\n`);
      if (!res.headersSent) sendJson(res, 500, { error: "internal_error" });
      else res.end();
    });
  });
}

export async function startListener(options: ListenerOptions): Promise<RunningListener> {
  const server = createListener(options);
  const host = options.host ?? "127.0.0.1";
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 8787, host, () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address() as AddressInfo;
  const urlHost = host.includes(":") ? `[${host}]` : host;
  return {
    server,
    host,
    port: address.port,
    url: `http://${urlHost}:${address.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
        server.closeAllConnections();
      }),
  };
}
