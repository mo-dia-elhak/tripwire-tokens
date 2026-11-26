import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { CANARY_KINDS, createCanaryFile } from "../src/canary.js";
import { makeTripwire } from "./helpers.js";

test("every canary kind writes a file whose tokens are detectable and registered", async () => {
  const { tripwire, root, cleanup } = await makeTripwire();
  try {
    for (const kind of CANARY_KINDS) {
      const out = join(root, `canary-${kind}`);
      const result = await createCanaryFile(tripwire, { kind, label: `lab-${kind}`, out, rows: 3 });
      const content = await readFile(out, "utf8");
      assert.ok(result.records.length >= 1);
      const found = new Set((await tripwire.detect(content)).map((m) => m.id));
      for (const record of result.records) {
        assert.ok(found.has(record.id), `${kind}: ${record.id} present in file`);
        assert.deepEqual(record.placements, [out]);
        assert.ok(record.origin.startsWith(`canary:${kind}:`));
      }
    }
    assert.equal((await tripwire.list()).length, 4 + 1 + 3 + 3);
  } finally {
    await cleanup();
  }
});

test("canary files refuse to overwrite unless forced", async () => {
  const { tripwire, root, cleanup } = await makeTripwire();
  try {
    const out = join(root, "customers.csv");
    await createCanaryFile(tripwire, { kind: "csv", label: "c", out, rows: 2 });
    await assert.rejects(createCanaryFile(tripwire, { kind: "csv", label: "c", out }), /already exists/);
    await createCanaryFile(tripwire, { kind: "csv", label: "c", out, force: true, rows: 2 });
    await assert.rejects(createCanaryFile(tripwire, { kind: "csv", label: "c", out, rows: 0, force: true }), /Rows/);
  } finally {
    await cleanup();
  }
});
