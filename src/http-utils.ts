import type { IncomingMessage } from "node:http";
import { redactHeaders } from "./alerts.js";
import type { RequestInfo, SourceInfo } from "./types.js";

function headerValue(value: string | string[] | undefined): string | null {
  if (value === undefined) return null;
  return Array.isArray(value) ? value.join(", ") : value;
}

/** Keeps the path and the query parameter names; values may be real user credentials, so they are dropped. */
export function redactUrl(url: string): string {
  const queryStart = url.indexOf("?");
  if (queryStart === -1) return url;
  const names = url
    .slice(queryStart + 1)
    .split("&")
    .filter((pair) => pair.length > 0)
    .map((pair) => `${pair.split("=")[0] ?? ""}=[redacted]`);
  return `${url.slice(0, queryStart)}?${names.join("&")}`;
}

export function describeRequest(
  req: IncomingMessage & { originalUrl?: string },
  trustProxy: boolean,
): { source: SourceInfo; request: RequestInfo } {
  const forwardedFor = headerValue(req.headers["x-forwarded-for"]);
  let ip = req.socket.remoteAddress ?? null;
  if (trustProxy && forwardedFor) {
    const first = forwardedFor.split(",")[0]?.trim();
    if (first) ip = first;
  }
  if (ip?.startsWith("::ffff:")) ip = ip.slice(7);
  const url = req.originalUrl ?? req.url ?? null;
  return {
    source: { ip, forwardedFor },
    request: {
      method: req.method ?? null,
      url: url === null ? null : redactUrl(url),
      userAgent: headerValue(req.headers["user-agent"]),
      headers: redactHeaders(req.headers),
    },
  };
}
