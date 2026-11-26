// Runs every compiled test file with the Node.js built-in test runner.
// Explicit file paths keep behaviour identical on Node 20 and Node 22.
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const testDir = join(process.cwd(), "dist", "test");
const files = readdirSync(testDir, { recursive: true })
  .map((entry) => String(entry))
  .filter((entry) => entry.endsWith(".test.js"))
  .map((entry) => join(testDir, entry))
  .sort();

if (files.length === 0) {
  console.error("No compiled test files found in dist/test. Run `npm run build` first.");
  process.exit(1);
}

const result = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
process.exit(result.status ?? 1);
