import assert from "node:assert/strict";
import { test } from "node:test";
import { checkTripwire, Tripwire } from "../src/tripwire.js";
import { makeTempDir, makeTripwire, memorySink, TEST_KEY } from "./helpers.js";
import { join } from "node:path";

test("issue is idempotent per label and creates new tokens with fresh", async () => {
  const { tripwire, cleanup } = await makeTripwire();
  try {
    const a = await tripwire.issue({ type: "api_key", style: "stripe", label: "billing", origin: "repo:billing" });
    const b = await tripwire.issue({ type: "api_key", style: "stripe", label: "billing" });
    assert.equal(a.created, true);
    assert.equal(b.created, false);
    assert.equal(a.record.value, b.record.value);
    const c = await tripwire.issue({ type: "api_key", style: "stripe", label: "billing", fresh: true });
    assert.equal(c.created, true);
    assert.equal(c.record.nonce, 1);
    assert.notEqual(c.record.value, a.record.value);
    assert.equal((await tripwire.list()).length, 2);
    assert.equal(a.record.canaryUrl, `http://127.0.0.1:8787/t/${a.record.id}`);
  } finally {
    await cleanup();
  }
});

test("issue validates its input", async () => {
  const { tripwire, cleanup } = await makeTripwire();
  try {
    await assert.rejects(tripwire.issue({ type: "api_key", label: "" }), /Label/);
    await assert.rejects(tripwire.issue({ type: "nope" as never, label: "x" }), /Type must be/);
    await assert.rejects(tripwire.issue({ type: "env_secret", label: "x", envName: "bad name" }), /Environment variable/);
    await assert.rejects(tripwire.issue({ type: "api_key", label: "x", nonce: -1 }), /Nonce/);
  } finally {
    await cleanup();
  }
});

test("detect finds registry tokens, nested values and companions", async () => {
  const { tripwire, cleanup } = await makeTripwire();
  try {
    const aws = (await tripwire.issue({ type: "api_key", style: "aws", label: "ci" })).record;
    const jwt = (await tripwire.issue({ type: "jwt", label: "svc" })).record;
    const secret = aws.companions.AWS_SECRET_ACCESS_KEY ?? "";
    const matches = await tripwire.detect({ headers: ["x", `Bearer ${jwt.value}`], body: { nested: { s: secret } } });
    assert.deepEqual(matches.map((m) => m.id).sort(), [aws.id, jwt.id].sort());
    assert.deepEqual(await tripwire.detect("nothing to see here"), []);
    assert.deepEqual(await tripwire.detect(42), []);
  } finally {
    await cleanup();
  }
});

test("detect recognises validly signed tokens that are not in the local registry", async () => {
  const a = await makeTripwire({ key: TEST_KEY });
  const b = await makeTripwire({ key: TEST_KEY });
  try {
    const issued = (await a.tripwire.issue({ type: "db_url", label: "elsewhere" })).record;
    const matches = await b.tripwire.detect(`conn=${issued.value}`);
    assert.equal(matches.length, 1);
    assert.equal(matches[0]?.via, "signature");
    assert.equal(matches[0]?.id, issued.id);
    assert.equal(matches[0]?.record, undefined);
    const alert = await b.tripwire.trigger(matches[0]!, { kind: "token_presented" });
    assert.match(alert?.label ?? "", /not in local registry/);
  } finally {
    await a.cleanup();
    await b.cleanup();
  }
});

test("trigger stores the alert and dispatches to sinks; sink failures never throw", async () => {
  const sink = memorySink();
  const errors: string[] = [];
  const temp = await makeTempDir();
  try {
    const tripwire = new Tripwire({
      dir: join(temp.path, ".tripwire"),
      sinks: [
        sink,
        {
          name: "broken",
          send() {
            throw new Error("boom");
          },
        },
      ],
      onError: (_error, context) => errors.push(context),
    });
    await tripwire.init();
    const record = (await tripwire.issue({ type: "api_key", label: "x", origin: "repo:x" })).record;
    const alerts = await checkTripwire(tripwire, `key=${record.value}`, {
      kind: "token_presented",
      source: { ip: "203.0.113.9", forwardedFor: null },
      request: { method: "GET", url: "/", userAgent: "curl/8", headers: {} },
      context: { service: "api" },
    });
    assert.equal(alerts.length, 1);
    const alert = alerts[0]!;
    assert.equal(alert.tokenId, record.id);
    assert.equal(alert.label, "x");
    assert.equal(alert.origin, "repo:x");
    assert.equal(alert.source.ip, "203.0.113.9");
    assert.equal(alert.request?.userAgent, "curl/8");
    assert.deepEqual(alert.context, { service: "api" });
    assert.ok(!JSON.stringify(alert).includes(record.value), "alerts never contain the full credential");
    assert.ok(!Number.isNaN(Date.parse(alert.timestamp)));
    assert.equal(sink.alerts.length, 1);
    assert.equal((await tripwire.alerts()).length, 1);
    assert.equal(errors.length, 1);
    assert.equal(await tripwire.trigger("zzzzzzzzzz", { kind: "manual" }), null);
    assert.equal(await tripwire.trigger("not-an-id", { kind: "manual" }), null);
  } finally {
    await temp.cleanup();
  }
});
