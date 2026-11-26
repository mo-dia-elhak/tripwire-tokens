import { execFile } from "node:child_process";
import { open, readdir, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { promisify } from "node:util";
import { mask } from "./crypto.js";
import type { Tripwire } from "./tripwire.js";
import type { TokenType } from "./types.js";

const run = promisify(execFile);

export interface AuditOptions {
  tripwire: Tripwire;
  root?: string;
  /** Also search the whole git history with `git log -S`. */
  history?: boolean;
  /** Also inspect shell histories, `.env*` files and common credential files in the home directory. */
  leakSpots?: boolean;
  /** Paths (relative to root) or absolute prefixes where tripwires are intentionally present. */
  allow?: string[];
  maxFileBytes?: number;
}

export interface Finding {
  where: "tracked" | "worktree" | "leak-spot" | "git-history";
  file: string;
  line: number;
  tripwireId: string;
  label: string;
  tokenType: TokenType | "unknown";
  preview: string;
  /** True when the file is a recorded canary placement or covered by `allow`. */
  expected: boolean;
}

export interface AuditReport {
  root: string;
  scanned: number;
  skipped: number;
  findings: Finding[];
  /** Findings that are not intentional placements. A non-empty list means a tripwire leaked. */
  unexpected: Finding[];
}

const SKIP_DIRS = new Set(["node_modules", ".git", ".tripwire", "dist", "coverage"]);
const BINARY_SNIFF_BYTES = 8_000;

async function git(root: string, args: string[]): Promise<string | null> {
  try {
    const { stdout } = await run("git", ["-C", root, ...args], { maxBuffer: 64 * 1024 * 1024 });
    return stdout;
  } catch {
    return null;
  }
}

async function walk(dir: string, out: string[]): Promise<void> {
  const entries = await readdir(dir, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) await walk(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
}

async function readText(path: string, maxBytes: number): Promise<string | null> {
  const info = await stat(path).catch(() => null);
  if (!info?.isFile() || info.size > maxBytes) return null;
  const handle = await open(path, "r").catch(() => null);
  if (!handle) return null;
  try {
    const buffer = await handle.readFile();
    if (buffer.subarray(0, BINARY_SNIFF_BYTES).includes(0)) return null;
    return buffer.toString("utf8");
  } finally {
    await handle.close();
  }
}

function lineNumbers(text: string, needle: string): number[] {
  const lines: number[] = [];
  let from = 0;
  for (;;) {
    const index = text.indexOf(needle, from);
    if (index === -1) return lines;
    let line = 1;
    for (let i = 0; i < index; i += 1) if (text.charCodeAt(i) === 10) line += 1;
    lines.push(line);
    from = index + needle.length;
  }
}

function isInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

export async function auditPath(options: AuditOptions): Promise<AuditReport> {
  const root = resolve(options.root ?? ".");
  const maxBytes = options.maxFileBytes ?? 2 * 1024 * 1024;
  const registry = await options.tripwire.store.load();
  const storeDir = resolve(options.tripwire.store.dir);
  const allow = (options.allow ?? []).map((p) => resolve(root, p));

  const files = new Map<string, Finding["where"]>();
  const tracked = await git(root, ["ls-files", "-z"]);
  if (tracked !== null) {
    const trackedSet = new Set(tracked.split("\0").filter(Boolean).map((f) => resolve(root, f)));
    const visible = await git(root, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
    for (const file of (visible ?? tracked).split("\0").filter(Boolean)) {
      const full = resolve(root, file);
      files.set(full, trackedSet.has(full) ? "tracked" : "worktree");
    }
  } else {
    const all: string[] = [];
    await walk(root, all);
    for (const file of all) files.set(file, "worktree");
  }

  if (options.leakSpots) {
    const rootEntries = await readdir(root).catch(() => [] as string[]);
    for (const name of rootEntries) {
      if (name.startsWith(".env")) files.set(join(root, name), files.get(join(root, name)) ?? "leak-spot");
    }
    const home = homedir();
    for (const spot of [
      ".bash_history",
      ".zsh_history",
      ".npmrc",
      join(".docker", "config.json"),
      join(".aws", "credentials"),
      join(".config", "gh", "hosts.yml"),
    ]) {
      const full = join(home, spot);
      if (!files.has(full)) files.set(full, "leak-spot");
    }
  }

  const findings: Finding[] = [];
  let scanned = 0;
  let skipped = 0;

  for (const [file, where] of files) {
    if (isInside(storeDir, file)) continue;
    const text = await readText(file, maxBytes);
    if (text === null) {
      if (where !== "leak-spot") skipped += 1;
      continue;
    }
    scanned += 1;
    const matches = await options.tripwire.detect(text);
    for (const match of matches) {
      const expected =
        (match.record?.placements ?? []).some((p) => resolve(p) === file) ||
        allow.some((prefix) => isInside(prefix, file));
      for (const line of lineNumbers(text, match.value)) {
        findings.push({
          where,
          file: where === "leak-spot" ? file : relative(root, file) || file,
          line,
          tripwireId: match.id,
          label: match.record?.label ?? "unknown (not in local registry)",
          tokenType: match.type,
          preview: mask(match.value),
          expected,
        });
      }
    }
  }

  if (options.history && tracked !== null) {
    for (const record of registry.tripwires) {
      const plantedHere = record.placements.some((p) => isInside(root, resolve(p)));
      for (const value of [record.value, ...Object.values(record.companions)]) {
        const output = await git(root, ["log", "--all", "--format=%h %s", `-S${value}`]);
        for (const commit of (output ?? "").split("\n").filter(Boolean)) {
          findings.push({
            where: "git-history",
            file: `commit ${commit.slice(0, 80)}`,
            line: 0,
            tripwireId: record.id,
            label: record.label,
            tokenType: record.type,
            preview: mask(value),
            expected: plantedHere,
          });
        }
      }
    }
  }

  return { root, scanned, skipped, findings, unexpected: findings.filter((f) => !f.expected) };
}
