import assert from "node:assert/strict";
import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { FileStore } from "../src/store.js";
import { TripwireError } from "../src/types.js";
import { makeTempDir, makeTripwire, TEST_KEY } from "./helpers.js";

test("init creates a private registry and a catch-all .gitignore, and is idempotent", async () => {
  const temp = await makeTempDir();
  try {
    const store = new FileStore(join(temp.path, ".tripwire"));
    const first = await store.init();
    assert.equal(first.created, true);
    assert.match(first.registry.key, /^[0-9a-f]{64}$/);
    assert.equal((await readFile(join(store.dir, ".gitignore"), "utf8")).trim(), "*");
    if (process.platform !== "win32") {
      assert.equal((await stat(store.file)).mode & 0o777, 0o600);
    }
    const second = await store.init();
    assert.equal(second.created, false);
    assert.equal(second.registry.key, first.registry.key);
  } finally {
    await temp.cleanup();
  }
});

test("load fails with a helpful error before init and on corrupt files", async () => {
  const temp = await makeTempDir();
  try {
    const store = new FileStore(join(temp.path, ".tripwire"));
    await assert.rejects(store.load(), (error: unknown) => error instanceof TripwireError && error.code === "NOT_INITIALIZED");
    await store.init();
    const { writeFile } = await import("node:fs/promises");
    await writeFile(store.file, "{not json");
    const fresh = new FileStore(store.dir);
    await assert.rejects(fresh.load(), (error: unknown) => error instanceof TripwireError && error.code === "CORRUPT_REGISTRY");
  } finally {
    await temp.cleanup();
  }
});

test("a caller-provided key is used and validated", async () => {
  const ok = await makeTripwire({ key: TEST_KEY });
  try {
    assert.equal((await ok.tripwire.store.load()).key, TEST_KEY);
  } finally {
    await ok.cleanup();
  }
  const temp = await makeTempDir();
  try {
    await assert.rejects(new FileStore(join(temp.path, "x")).init({ key: "short" }), /64 hex/);
  } finally {
    await temp.cleanup();
  }
});

test("concurrent updates from several store instances are all persisted", async () => {
  const { tripwire, dir, cleanup } = await makeTripwire();
  try {
    const second = new FileStore(dir);
    await Promise.all(
      Array.from({ length: 25 }, (_, i) =>
        i % 2 === 0
          ? tripwire.issue({ type: "api_key", label: `a-${i}` })
          : second.update((registry) => {
              registry.alerts.push({
                id: `al_${i}`,
                timestamp: new Date().toISOString(),
                tokenId: "x",
                label: "x",
                origin: "x",
                tokenType: "unknown",
                tokenPreview: null,
                trigger: "manual",
                source: { ip: null, forwardedFor: null },
                request: null,
                context: {},
              });
            }),
      ),
    );
    const registry = await new FileStore(dir).load();
    assert.equal(registry.tripwires.length, 13);
    assert.equal(registry.alerts.length, 12);
  } finally {
    await cleanup();
  }
});
