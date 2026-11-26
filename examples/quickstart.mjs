// End-to-end demo: issue tokens, run the listener, simulate attacker activity, verify the alerts.
// Run with: npm run example   (exits with a non-zero status if anything does not work)
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  Tripwire,
  auditPath,
  consoleSink,
  createCanaryFile,
  createTripwireMiddleware,
  startListener,
} from "../dist/src/index.js";

const workDir = await mkdtemp(join(tmpdir(), "tripwire-example-"));
const alerts = [];
const collect = { name: "collect", send: (alert) => void alerts.push(alert) };

const tripwire = new Tripwire({
  dir: join(workDir, ".tripwire"),
  sinks: [consoleSink(process.stdout), collect],
});
await tripwire.init();

const listener = await startListener({ tripwire, port: 0 });
console.log(`1) listener running at ${listener.url}\n`);

// 2) Generate deterministic fake credentials.
const stripe = (
  await tripwire.issue({ type: "api_key", style: "stripe", label: "billing-service", origin: "repo:billing/.env.example", baseUrl: listener.url })
).record;
const dsn = (await tripwire.issue({ type: "db_url", label: "prod-postgres", origin: "wiki:runbook", baseUrl: listener.url })).record;
const again = (await tripwire.issue({ type: "api_key", style: "stripe", label: "billing-service" })).record;
assert.equal(again.value, stripe.value, "same label gives the same token");
console.log(`2) issued stripe-style key ${stripe.value}`);
console.log(`   issued database URL     ${dsn.value}\n`);

// 3) Attacker fetches the canary URL planted next to the credential.
console.log("3) attacker requests the canary URL");
await fetch(stripe.canaryUrl, { headers: { "user-agent": "Mozilla/5.0 (scanner)" } });

// 4) An application receives the stolen credential: the middleware catches it.
const guard = createTripwireMiddleware({ tripwire });
const app = createServer((req, res) => {
  guard(req, res, () => {
    res.writeHead(200).end("ok");
  });
});
await new Promise((resolve) => app.listen(0, "127.0.0.1", resolve));
const appUrl = `http://127.0.0.1:${app.address().port}`;
console.log("4) attacker replays the stolen API key against your app");
const rejected = await fetch(`${appUrl}/v1/charges`, { headers: { authorization: `Bearer ${stripe.value}` } });
assert.equal(rejected.status, 401);
const normal = await fetch(`${appUrl}/v1/charges`, { headers: { authorization: "Bearer a-real-user-token" } });
assert.equal(normal.status, 200);

// 5) A log pipeline or WAF reports a suspicious string to the listener.
console.log("5) a log pipeline reports the database URL to /v1/check");
const check = await fetch(`${listener.url}/v1/check`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ input: `connect failed: ${dsn.value}`, context: { source: "app-logs" } }),
});
assert.equal((await check.json()).hit, true);

// 6) Plant a decoy file and audit a project directory for leaks.
const decoy = await createCanaryFile(tripwire, { kind: "env", label: "honeypot", out: join(workDir, "project", ".env.backup"), baseUrl: listener.url });
const report = await auditPath({ tripwire, root: join(workDir, "project") });
assert.equal(report.unexpected.length, 0, "the planted decoy is an expected placement");
console.log(`6) wrote decoy ${decoy.path}; audit found ${report.findings.length} expected placements and 0 leaks\n`);

// 7) Verify the results.
assert.equal(alerts.length, 3, "three alerts expected");
assert.deepEqual(alerts.map((a) => a.trigger), ["canary_url", "middleware", "token_presented"]);
const first = alerts[0];
assert.equal(first.label, "billing-service");
assert.equal(first.request.userAgent, "Mozilla/5.0 (scanner)");
assert.equal((await tripwire.alerts()).length, 3);
JSON.parse(await readFile(tripwire.store.file, "utf8"));

console.log("\nOK - 3 alerts captured with timestamp, token id, label, origin, source IP, user-agent and headers.");
console.log("Sample alert as JSON:");
console.log(JSON.stringify(first, null, 2));

app.close();
app.closeAllConnections();
await listener.close();
await rm(workDir, { recursive: true, force: true });
