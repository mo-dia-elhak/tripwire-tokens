import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { makeTempDir } from "./helpers.js";

const CLI = join(process.cwd(), "dist", "src", "cli.js");

function tripwire(cwd: string, ...args: string[]) {
  const result = spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8" });
  return { code: result.status, out: result.stdout, err: result.stderr };
}

test("generate is deterministic, supports --raw/--json and rejects bad input", async () => {
  const temp = await makeTempDir();
  try {
    const first = tripwire(temp.path, "generate", "--label", "prod-db", "--type", "db_url", "--host", "pg.corp.example.com");
    assert.equal(first.code, 0, first.err);
    assert.match(first.out, /Tripwire issued/);
    const again = tripwire(temp.path, "generate", "--label", "prod-db", "--type", "db_url", "--host", "pg.corp.example.com");
    assert.match(again.out, /already exists/);

    const raw = tripwire(temp.path, "generate", "--label", "prod-db", "--type", "db_url", "--raw");
    assert.match(raw.out.trim(), /^postgres:\/\/svc_[a-z2-7]{4}:[A-Za-z0-9]{24}@pg\.corp\.example\.com:5432\/app_production$/);

    const json = tripwire(temp.path, "generate", "--label", "ci", "--type", "api_key", "--style", "aws", "--json");
    const parsed = JSON.parse(json.out) as { created: boolean; tripwire: { value: string; companions: Record<string, string> } };
    assert.equal(parsed.created, true);
    assert.match(parsed.tripwire.value, /^AKIA/);

    const env = tripwire(temp.path, "generate", "--label", "session", "--type", "env_secret", "--name", "APP_SECRET");
    assert.match(env.out, /APP_SECRET=[A-Za-z0-9]{48}/);

    assert.equal(tripwire(temp.path, "generate").code, 2);
    assert.equal(tripwire(temp.path, "generate", "--label", "x", "--type", "bogus").code, 2);
    assert.equal(tripwire(temp.path, "nonsense").code, 2);
    assert.equal(tripwire(temp.path, "--version").out.trim(), "1.0.0");
  } finally {
    await temp.cleanup();
  }
});

test("verify, simulate, alerts, list and audit work end to end", async () => {
  const temp = await makeTempDir();
  try {
    assert.equal(tripwire(temp.path, "init").code, 0);
    const issued = JSON.parse(tripwire(temp.path, "generate", "--label", "e2e", "--type", "jwt", "--origin", "repo:demo", "--json").out) as {
      tripwire: { id: string; value: string };
    };
    const { id, value } = issued.tripwire;

    assert.equal(tripwire(temp.path, "verify", value).code, 0);
    assert.equal(tripwire(temp.path, "verify", "not-a-token").code, 1);
    assert.match(tripwire(temp.path, "list").out, new RegExp(id));

    const simulated = tripwire(temp.path, "simulate", id);
    assert.equal(simulated.code, 0);
    assert.match(simulated.out, /TRIPWIRE TRIGGERED/);
    assert.match(simulated.out, /label="e2e"/);
    assert.equal(tripwire(temp.path, "simulate", "zzzzzzzzzz").code, 1);
    assert.match(tripwire(temp.path, "alerts").out, new RegExp(`id=${id}`));

    const project = join(temp.path, "project");
    await mkdir(project);
    assert.equal(tripwire(temp.path, "audit", "--path", project).code, 0);
    await writeFile(join(project, "leak.txt"), `token=${value}\n`);
    const leaked = tripwire(temp.path, "audit", "--path", project);
    assert.equal(leaked.code, 1);
    assert.match(leaked.out, /LEAK/);
    assert.ok(!leaked.out.includes(value));
    assert.equal(tripwire(temp.path, "audit", "--path", project, "--allow", "leak.txt").code, 0);
  } finally {
    await temp.cleanup();
  }
});

test("canary command writes a decoy file and reads defaults from tripwire.config.json", async () => {
  const temp = await makeTempDir();
  try {
    await writeFile(join(temp.path, "tripwire.config.json"), JSON.stringify({ dir: "state", baseUrl: "https://tw.example.com" }));
    const result = tripwire(temp.path, "canary", "--kind", "aws-credentials", "--label", "honeypot", "--out", "creds");
    assert.equal(result.code, 0, result.err);
    const list = tripwire(temp.path, "list", "--json");
    const records = JSON.parse(list.out) as { canaryUrl: string; placements: string[] }[];
    assert.equal(records.length, 1);
    assert.match(records[0]?.canaryUrl ?? "", /^https:\/\/tw\.example\.com\/t\/[a-z2-7]{10}$/);
    assert.equal(records[0]?.placements.length, 1);
    assert.equal(tripwire(temp.path, "canary", "--kind", "aws-credentials", "--label", "honeypot", "--out", "creds").code, 1);
  } finally {
    await temp.cleanup();
  }
});
