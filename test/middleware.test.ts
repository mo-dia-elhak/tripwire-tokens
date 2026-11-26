import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { createTripwireMiddleware } from "../src/middleware.js";
import type { TripwireMiddlewareOptions } from "../src/middleware.js";
import { makeTripwire, memorySink } from "./helpers.js";

async function serve(options: TripwireMiddlewareOptions): Promise<{ server: Server; url: string }> {
  const middleware = createTripwireMiddleware(options);
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    middleware(req, res, () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

test("clean requests pass through untouched", async () => {
  const sink = memorySink();
  const { tripwire, cleanup } = await makeTripwire({ sinks: [sink] });
  const { server, url } = await serve({ tripwire });
  try {
    const response = await fetch(`${url}/data?page=2`, { headers: { authorization: "Bearer legit-user-token" } });
    assert.equal(response.status, 200);
    assert.equal(sink.alerts.length, 0);
  } finally {
    server.close();
    server.closeAllConnections();
    await cleanup();
  }
});

test("tripwire credentials in headers, query strings and URLs raise alerts and are rejected", async () => {
  const sink = memorySink();
  const { tripwire, cleanup } = await makeTripwire({ sinks: [sink] });
  const { server, url } = await serve({ tripwire });
  try {
    const stripe = (await tripwire.issue({ type: "api_key", style: "stripe", label: "stripe" })).record;
    const jwt = (await tripwire.issue({ type: "jwt", label: "jwt" })).record;

    const viaHeader = await fetch(`${url}/v1/charges`, {
      headers: { authorization: `Bearer ${stripe.value}`, "user-agent": "sqlmap/1.7", cookie: "session=real-cookie" },
    });
    assert.equal(viaHeader.status, 401);
    const viaQuery = await fetch(`${url}/v1/me?access_token=${encodeURIComponent(jwt.value)}`);
    assert.equal(viaQuery.status, 401);

    assert.equal(sink.alerts.length, 2);
    const first = sink.alerts[0]!;
    assert.equal(first.tokenId, stripe.id);
    assert.equal(first.trigger, "middleware");
    assert.equal(first.request?.userAgent, "sqlmap/1.7");
    assert.equal(first.request?.headers.authorization, "[redacted]");
    assert.equal(first.request?.headers.cookie, "[redacted]");
    assert.equal(sink.alerts[1]?.request?.url, "/v1/me?access_token=[redacted]");
    assert.ok(!JSON.stringify(sink.alerts).includes("real-cookie"));
  } finally {
    server.close();
    server.closeAllConnections();
    await cleanup();
  }
});

test("action continue alerts without blocking, and onHit is called", async () => {
  const sink = memorySink();
  const { tripwire, cleanup } = await makeTripwire({ sinks: [sink] });
  let hits = 0;
  const { server, url } = await serve({ tripwire, action: "continue", onHit: () => void (hits += 1) });
  try {
    const record = (await tripwire.issue({ type: "env_secret", label: "env" })).record;
    const response = await fetch(url, { headers: { "x-custom": record.value } });
    assert.equal(response.status, 200);
    assert.equal(sink.alerts.length, 1);
    assert.equal(hits, 1);
  } finally {
    server.close();
    server.closeAllConnections();
    await cleanup();
  }
});

test("middleware fails open when the registry cannot be read", async () => {
  const { tripwire, cleanup } = await makeTripwire();
  const errors: unknown[] = [];
  const { server, url } = await serve({ tripwire, onError: (error) => errors.push(error) });
  try {
    const { rm } = await import("node:fs/promises");
    await rm(tripwire.store.file);
    const response = await fetch(url, { headers: { "x-a": "b" } });
    assert.equal(response.status, 200);
    assert.equal(errors.length, 1);
  } finally {
    server.close();
    server.closeAllConnections();
    await cleanup();
  }
});
