import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { auditPath } from "../src/audit.js";
import { createCanaryFile } from "../src/canary.js";
import { makeTripwire } from "./helpers.js";

function hasGit(): boolean {
  try {
    execFileSync("git", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("audit reports leaked tokens in plain directories and masks them", async () => {
  const { tripwire, root, cleanup } = await makeTripwire();
  try {
    const record = (await tripwire.issue({ type: "api_key", style: "stripe", label: "leaky" })).record;
    await mkdir(join(root, "src"));
    await writeFile(join(root, "src", "config.ts"), `// comment\nexport const key = "${record.value}";\n`);
    await writeFile(join(root, "clean.txt"), "nothing here\n");
    await writeFile(join(root, "binary.bin"), Buffer.from([0, 1, 2, record.value.charCodeAt(0)]));

    const report = await auditPath({ tripwire, root });
    assert.equal(report.unexpected.length, 1);
    const finding = report.unexpected[0]!;
    assert.equal(finding.file, join("src", "config.ts"));
    assert.equal(finding.line, 2);
    assert.equal(finding.tripwireId, record.id);
    assert.equal(finding.label, "leaky");
    assert.ok(!finding.preview.includes(record.value));
    assert.ok(report.scanned >= 2);
  } finally {
    await cleanup();
  }
});

test("recorded canary placements and --allow paths are reported as expected", async () => {
  const { tripwire, root, cleanup } = await makeTripwire();
  try {
    const canary = await createCanaryFile(tripwire, { kind: "env", label: "honeypot", out: join(root, "decoys", ".env.backup") });
    assert.equal(canary.records.length, 4);
    const record = (await tripwire.issue({ type: "jwt", label: "manual" })).record;
    await mkdir(join(root, "fixtures"));
    await writeFile(join(root, "fixtures", "token.txt"), record.value);

    const report = await auditPath({ tripwire, root, allow: ["fixtures"] });
    assert.ok(report.findings.length >= 5);
    assert.equal(report.unexpected.length, 0);

    const strict = await auditPath({ tripwire, root });
    assert.equal(strict.unexpected.length, 1);
    assert.equal(strict.unexpected[0]?.tripwireId, record.id);
  } finally {
    await cleanup();
  }
});

test("audit distinguishes tracked files and searches git history", { skip: !hasGit() }, async () => {
  const { tripwire, root, cleanup } = await makeTripwire();
  try {
    const git = (...args: string[]) =>
      execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-C", root, ...args], { stdio: "ignore" });
    git("init", "-q");
    const record = (await tripwire.issue({ type: "env_secret", label: "committed" })).record;
    await writeFile(join(root, ".gitignore"), ".tripwire/\n");
    await writeFile(join(root, "app.env"), `SECRET_KEY=${record.value}\n`);
    git("add", ".gitignore", "app.env");
    git("commit", "-q", "-m", "oops");
    await writeFile(join(root, "app.env"), "SECRET_KEY=rotated\n");
    git("commit", "-q", "-am", "rotate");

    const current = await auditPath({ tripwire, root });
    assert.equal(current.findings.length, 0, "removed from the worktree");

    const history = await auditPath({ tripwire, root, history: true });
    assert.equal(history.unexpected.length, 2);
    assert.ok(history.unexpected.every((f) => f.where === "git-history"));

    await writeFile(join(root, "app.env"), `SECRET_KEY=${record.value}\n`);
    git("add", "app.env");
    const tracked = await auditPath({ tripwire, root });
    assert.equal(tracked.unexpected[0]?.where, "tracked");
  } finally {
    await cleanup();
  }
});
