import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { webhookSink } from "../src/alerts.js";
import { startListener } from "../src/listener.js";
import type { Alert } from "../src/types.js";
import { makeTripwire, memorySink } from "./helpers.js";

test("canary URL hits raise an alert with source, user-agent and headers", async () => {
  const sink = memorySink();
  const { tripwire, cleanup } = await makeTripwire({ sinks: [sink] });
  const listener = await startListener({ tripwire, port: 0 });
  try {
    const { record } = await tripwire.issue({ type: "api_key", label: "decoy", origin: "repo:web", baseUrl: listener.url });
    const response = await fetch(record.canaryUrl, {
      headers: { "user-agent": "attacker-scanner/2.0", authorization: "Bearer real-secret", "x-extra": "1" },
    });
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { error: "invalid_credentials" });
    assert.equal(sink.alerts.length, 1);
    const alert = sink.alerts[0]!;
    assert.equal(alert.trigger, "canary_url");
    assert.equal(alert.tokenId, record.id);
    assert.equal(alert.label, "decoy");
    assert.equal(alert.source.ip, "127.0.0.1");
    assert.equal(alert.request?.userAgent, "attacker-scanner/2.0");
    assert.equal(alert.request?.headers["x-extra"], "1");
    assert.equal(alert.request?.headers.authorization, "[redacted]");
    assert.equal(alert.request?.method, "GET");

    const unknown = await fetch(`${listener.url}/t/zzzzzzzzzz`);
    assert.equal(unknown.status, 401);
    assert.equal(sink.alerts.length, 1, "unknown ids raise no alert");
    assert.equal((await fetch(`${listener.url}/healthz`)).status, 200);
    assert.equal((await fetch(`${listener.url}/nope`)).status, 404);
  } finally {
    await listener.close();
    await cleanup();
  }
});

test("X-Forwarded-For is only trusted when trustProxy is enabled", async () => {
  for (const trustProxy of [false, true]) {
    const sink = memorySink();
    const { tripwire, cleanup } = await makeTripwire({ sinks: [sink] });
    const listener = await startListener({ tripwire, port: 0, trustProxy });
    try {
      const { record } = await tripwire.issue({ type: "jwt", label: "p" });
      await fetch(`${listener.url}/t/${record.id}`, { headers: { "x-forwarded-for": "198.51.100.7, 10.0.0.1" } });
      assert.equal(sink.alerts[0]?.source.ip, trustProxy ? "198.51.100.7" : "127.0.0.1");
      assert.equal(sink.alerts[0]?.source.forwardedFor, "198.51.100.7, 10.0.0.1");
    } finally {
      await listener.close();
      await cleanup();
    }
  }
});

test("POST /v1/check detects presented credentials and enforces the check token", async () => {
  const sink = memorySink();
  const { tripwire, cleanup } = await makeTripwire({ sinks: [sink] });
  const listener = await startListener({ tripwire, port: 0, checkToken: "s3cret" });
  try {
    const { record } = await tripwire.issue({ type: "db_url", label: "dsn" });
    const post = (body: string, token?: string) =>
      fetch(`${listener.url}/v1/check`, {
        method: "POST",
        headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
        body,
      });

    assert.equal((await post("{}")).status, 401);
    assert.equal((await post("{}", "wrong")).status, 401);

    const hit = await post(JSON.stringify({ token: record.value, context: { service: "billing" } }), "s3cret");
    assert.equal(hit.status, 200);
    const body = (await hit.json()) as { hit: boolean; matches: { tokenId: string }[] };
    assert.equal(body.hit, true);
    assert.equal(body.matches[0]?.tokenId, record.id);
    assert.equal(sink.alerts[0]?.trigger, "token_presented");
    assert.deepEqual(sink.alerts[0]?.context, { service: "billing" });

    const miss = await post(JSON.stringify({ token: "hello" }), "s3cret");
    assert.deepEqual(await miss.json(), { hit: false, matches: [] });
    assert.equal((await post("{broken", "s3cret")).status, 400);
    assert.equal(sink.alerts.length, 1);
  } finally {
    await listener.close();
    await cleanup();
  }
});

test("oversized bodies are rejected and rate limiting kicks in", async () => {
  const { tripwire, cleanup } = await makeTripwire();
  const listener = await startListener({ tripwire, port: 0, maxBodyBytes: 100, rateLimitPerMinute: 5 });
  try {
    const big = await fetch(`${listener.url}/v1/check`, { method: "POST", body: JSON.stringify({ input: "x".repeat(500) }) }).catch(
      () => null,
    );
    assert.ok(big === null || big.status === 413);
    const statuses: number[] = [];
    for (let i = 0; i < 8; i += 1) statuses.push((await fetch(`${listener.url}/nope`)).status);
    assert.ok(statuses.includes(429));
  } finally {
    await listener.close();
    await cleanup();
  }
});

test("webhook sink posts a signed JSON payload", async () => {
  const received: { headers: Record<string, string | string[] | undefined>; body: string }[] = [];
  const receiver = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      received.push({ headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      res.writeHead(204).end();
    });
  });
  await new Promise<void>((resolve) => receiver.listen(0, "127.0.0.1", resolve));
  const webhookUrl = `http://127.0.0.1:${(receiver.address() as AddressInfo).port}/hook`;
  const { tripwire: base, cleanup } = await makeTripwire();
  try {
    const { Tripwire } = await import("../src/tripwire.js");
    const tripwire = new Tripwire({ dir: base.store.dir, sinks: [webhookSink(webhookUrl, { secret: "whsec", retries: 0 })] });
    const { record } = await tripwire.issue({ type: "api_key", label: "hooked" });
    await tripwire.trigger(record.id, { kind: "manual" });

    assert.equal(received.length, 1);
    const { headers, body } = received[0]!;
    const timestamp = String(headers["x-tripwire-timestamp"]);
    const expected = createHmac("sha256", "whsec").update(`${timestamp}.${body}`).digest("hex");
    assert.equal(headers["x-tripwire-signature"], `sha256=${expected}`);
    const payload = JSON.parse(body) as { event: string; alert: Alert };
    assert.equal(payload.event, "tripwire.triggered");
    assert.equal(payload.alert.tokenId, record.id);
    assert.throws(() => webhookSink("ftp://example.com"), /http or https/);
  } finally {
    receiver.close();
    receiver.closeAllConnections();
    await cleanup();
  }
});
