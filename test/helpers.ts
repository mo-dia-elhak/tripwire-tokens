import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AlertSink } from "../src/alerts.js";
import { Tripwire } from "../src/tripwire.js";
import type { Alert } from "../src/types.js";

export async function makeTempDir(): Promise<{ path: string; cleanup: () => Promise<void> }> {
  const path = await mkdtemp(join(tmpdir(), "tripwire-test-"));
  return { path, cleanup: () => rm(path, { recursive: true, force: true }) };
}

export function memorySink(): AlertSink & { alerts: Alert[] } {
  const alerts: Alert[] = [];
  return {
    name: "memory",
    alerts,
    send(alert) {
      alerts.push(alert);
    },
  };
}

export async function makeTripwire(
  options: { key?: string; sinks?: AlertSink[] } = {},
): Promise<{ tripwire: Tripwire; dir: string; root: string; cleanup: () => Promise<void> }> {
  const temp = await makeTempDir();
  const dir = join(temp.path, ".tripwire");
  const tripwire = new Tripwire({ dir, sinks: options.sinks ?? [], onError: () => undefined });
  await tripwire.init(options.key ? { key: options.key } : {});
  return { tripwire, dir, root: temp.path, cleanup: temp.cleanup };
}

export const TEST_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
