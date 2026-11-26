import type { IncomingMessage, ServerResponse } from "node:http";
import { describeRequest } from "./http-utils.js";
import type { Tripwire } from "./tripwire.js";
import type { Alert } from "./types.js";

type RequestLike = IncomingMessage & { body?: unknown; originalUrl?: string };
type NextFunction = (error?: unknown) => void;

export interface TripwireMiddlewareOptions {
  tripwire: Tripwire;
  /** `reject` answers 401 when a tripwire credential is presented, `continue` only raises the alert. Default: reject. */
  action?: "reject" | "continue";
  /** Also inspect `req.body` when a body parser already populated it. Default: true. */
  inspectBody?: boolean;
  trustProxy?: boolean;
  /** Runs after the alerts were stored and dispatched. */
  onHit?: (alerts: Alert[], req: IncomingMessage) => void | Promise<void>;
  /** Called when inspection itself fails. The request is let through (fail open). */
  onError?: (error: unknown) => void;
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Connect/Express compatible middleware. It scans every header value, the URL and,
 * optionally, the parsed body for tripwire credentials.
 */
export function createTripwireMiddleware(options: TripwireMiddlewareOptions) {
  const action = options.action ?? "reject";
  const inspectBody = options.inspectBody ?? true;
  const trustProxy = options.trustProxy ?? false;

  return (req: RequestLike, res: ServerResponse, next: NextFunction): void => {
    const run = async (): Promise<boolean> => {
      const url = req.originalUrl ?? req.url ?? "";
      const input: unknown[] = [Object.values(req.headers), url, safeDecode(url)];
      if (inspectBody && req.body !== undefined) input.push(req.body);
      const { source, request } = describeRequest(req, trustProxy);
      const alerts = await options.tripwire.check(input, { kind: "middleware", source, request });
      if (alerts.length === 0) return false;
      await options.onHit?.(alerts, req);
      return true;
    };

    run().then(
      (hit) => {
        if (hit && action === "reject") {
          const payload = JSON.stringify({ error: "invalid_credentials" });
          res.writeHead(401, { "content-type": "application/json", "content-length": Buffer.byteLength(payload) });
          res.end(payload);
          return;
        }
        next();
      },
      (error: unknown) => {
        options.onError?.(error);
        next();
      },
    );
  };
}
