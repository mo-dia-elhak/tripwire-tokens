import { chmod, mkdir, open, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { randomHex } from "./crypto.js";
import type { Registry } from "./types.js";
import { TripwireError } from "./types.js";

export const DEFAULT_DIR = ".tripwire";
const REGISTRY_FILE = "registry.json";
const MAX_ALERTS = 10_000;

function isRegistry(value: unknown): value is Registry {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<Registry>;
  return (
    candidate.version === 1 &&
    typeof candidate.key === "string" &&
    /^[0-9a-f]{64}$/.test(candidate.key) &&
    Array.isArray(candidate.tripwires) &&
    Array.isArray(candidate.alerts)
  );
}

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * JSON file store. Writes are atomic (temp file + rename), serialised inside the
 * process and guarded across processes by an exclusive lock file.
 */
export class FileStore {
  readonly dir: string;
  readonly file: string;
  private readonly lockFile: string;
  private queue: Promise<unknown> = Promise.resolve();
  private cache: { mtimeMs: number; size: number; data: Registry } | undefined;

  constructor(dir: string = DEFAULT_DIR) {
    this.dir = dir;
    this.file = join(dir, REGISTRY_FILE);
    this.lockFile = join(dir, "registry.lock");
  }

  async exists(): Promise<boolean> {
    return stat(this.file).then(
      () => true,
      () => false,
    );
  }

  /** Creates the store when it does not exist yet. Existing stores are left untouched. */
  async init(options: { key?: string } = {}): Promise<{ registry: Registry; created: boolean }> {
    if (await this.exists()) return { registry: await this.load(), created: false };
    if (options.key !== undefined && !/^[0-9a-f]{64}$/.test(options.key)) {
      throw new TripwireError("INVALID_KEY", "Signing key must be 64 hex characters (32 bytes).");
    }
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    await writeFile(join(this.dir, ".gitignore"), "*\n", { flag: "w", mode: 0o600 });
    const registry: Registry = {
      version: 1,
      key: options.key ?? randomHex(32),
      createdAt: new Date().toISOString(),
      tripwires: [],
      alerts: [],
    };
    await this.write(registry);
    return { registry, created: true };
  }

  async load(): Promise<Registry> {
    const info = await stat(this.file).catch(() => null);
    if (!info) {
      throw new TripwireError("NOT_INITIALIZED", `No tripwire registry at ${this.file}. Run "tripwire init" first.`);
    }
    if (this.cache && this.cache.mtimeMs === info.mtimeMs && this.cache.size === info.size) {
      return this.cache.data;
    }
    const data = await this.readFresh();
    this.cache = { mtimeMs: info.mtimeMs, size: info.size, data };
    return data;
  }

  /** Read-modify-write under lock. The callback may mutate the registry it is given. */
  update<T>(mutate: (registry: Registry) => T): Promise<T> {
    const run = async (): Promise<T> => {
      const release = await this.acquireLock();
      try {
        const registry = structuredClone(await this.readFresh());
        const result = mutate(registry);
        if (registry.alerts.length > MAX_ALERTS) {
          registry.alerts = registry.alerts.slice(registry.alerts.length - MAX_ALERTS);
        }
        await this.write(registry);
        return result;
      } finally {
        await release();
      }
    };
    const next = this.queue.then(run, run);
    this.queue = next.catch(() => undefined);
    return next;
  }

  private async readFresh(): Promise<Registry> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(await readFile(this.file, "utf8"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        throw new TripwireError("NOT_INITIALIZED", `No tripwire registry at ${this.file}. Run "tripwire init" first.`);
      }
      throw new TripwireError("CORRUPT_REGISTRY", `Could not read ${this.file}: ${(error as Error).message}`);
    }
    if (!isRegistry(parsed)) {
      throw new TripwireError("CORRUPT_REGISTRY", `${this.file} is not a valid tripwire registry.`);
    }
    return parsed;
  }

  private async write(registry: Registry): Promise<void> {
    const temp = `${this.file}.${process.pid}.${randomHex(4)}.tmp`;
    await writeFile(temp, `${JSON.stringify(registry, null, 2)}\n`, { mode: 0o600 });
    await rename(temp, this.file);
    await chmod(this.file, 0o600).catch(() => undefined);
    const info = await stat(this.file);
    this.cache = { mtimeMs: info.mtimeMs, size: info.size, data: registry };
  }

  private async acquireLock(): Promise<() => Promise<void>> {
    const deadline = Date.now() + 10_000;
    for (;;) {
      try {
        const handle = await open(this.lockFile, "wx", 0o600);
        await handle.close();
        return () => rm(this.lockFile, { force: true });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        const info = await stat(this.lockFile).catch(() => null);
        if (info && Date.now() - info.mtimeMs > 15_000) {
          await rm(this.lockFile, { force: true });
          continue;
        }
        if (Date.now() > deadline) {
          throw new TripwireError("LOCK_TIMEOUT", `Timed out waiting for ${this.lockFile}.`);
        }
        await sleep(15);
      }
    }
  }
}
