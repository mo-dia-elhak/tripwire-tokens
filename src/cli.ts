#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { auditPath } from "./audit.js";
import type { AlertSink } from "./alerts.js";
import { consoleSink, formatAlert, jsonFileSink, webhookSink } from "./alerts.js";
import { CANARY_KINDS, createCanaryFile } from "./canary.js";
import type { CanaryKind } from "./canary.js";
import { startListener } from "./listener.js";
import { DEFAULT_DIR } from "./store.js";
import { verifyToken } from "./tokens.js";
import { Tripwire } from "./tripwire.js";
import type { IssueOptions } from "./tripwire.js";
import type { ApiKeyStyle, DbScheme, TokenType, TripwireRecord } from "./types.js";
import { API_KEY_STYLES, DB_SCHEMES, TOKEN_TYPES, TripwireError } from "./types.js";

const VERSION = "1.0.0";

const HELP = `tripwire ${VERSION} - honey-tokens, canary files and tripwire alerts

Usage: tripwire <command> [options]

Commands:
  init                    Create the local registry (.tripwire/)
  generate                Issue a deterministic fake credential
  canary                  Write a decoy file that contains several tripwires
  list                    List issued tripwires
  verify <token>          Check a credential against the signing key and registry
  listen                  Run the tripwire receiver (canary URLs and /v1/check)
  simulate <id>           Raise a manual alert for a tripwire (end-to-end test)
  alerts                  Show stored alerts
  audit                   Search files, shell history and git history for issued tripwires

Common options:
  --dir <path>            Registry directory (default ${DEFAULT_DIR}, env TRIPWIRE_DIR)
  --config <file>         JSON config file (default ./tripwire.config.json when present)
  --json                  Machine readable output

generate:
  --label <text>          Required. Internal label, never embedded in the token
  --type <type>           ${TOKEN_TYPES.join(" | ")} (default api_key)
  --style <style>         api_key only: ${API_KEY_STYLES.join(" | ")} (default generic)
  --scheme <scheme>       db_url only: ${DB_SCHEMES.join(" | ")} (default postgres)
  --host <host>           db_url only: host used in the URL
  --name <ENV_NAME>       env_secret only: variable name (default SECRET_KEY)
  --origin <text>         Where the token will be planted
  --base-url <url>        Listener base URL for the canary URL (default http://127.0.0.1:8787)
  --fresh                 Issue a new token even if the label already has one
  --raw                   Print only the credential

canary:
  --kind <kind>           ${CANARY_KINDS.join(" | ")}
  --label <text>          Required
  --out <path>            Output file (default depends on kind)
  --rows <n>              csv only: number of decoy rows (default 5)
  --force                 Overwrite an existing file

listen:
  --port <n>              Default 8787 (env PORT)
  --host <addr>           Default 127.0.0.1
  --webhook <url>         POST each alert as JSON (env TRIPWIRE_WEBHOOK_URL)
  --webhook-secret <s>    Sign webhook requests with HMAC-SHA256 (env TRIPWIRE_WEBHOOK_SECRET)
  --alert-file <path>     Append alerts as JSON lines
  --check-token <s>       Require this token for POST /v1/check (env TRIPWIRE_CHECK_TOKEN)
  --trust-proxy           Use X-Forwarded-For for the source IP

audit:
  --path <dir>            Directory to scan (default .)
  --history               Also search the full git history
  --leak-spots            Also inspect shell histories, .env* files and credential files in $HOME
  --allow <path>          Path where tripwires are intentionally present (repeatable)

alerts:
  --limit <n>             Show the last n alerts (default 20)

Exit codes: 0 success, 1 failure or unexpected findings (audit), 2 usage error.
`;

interface Config {
  dir?: string;
  baseUrl?: string;
  port?: number;
  host?: string;
  webhookUrl?: string;
  webhookSecret?: string;
  alertFile?: string;
  checkToken?: string;
  trustProxy?: boolean;
}

const OPTIONS = {
  dir: { type: "string" },
  config: { type: "string" },
  json: { type: "boolean" },
  label: { type: "string" },
  type: { type: "string" },
  style: { type: "string" },
  scheme: { type: "string" },
  host: { type: "string" },
  name: { type: "string" },
  origin: { type: "string" },
  "base-url": { type: "string" },
  fresh: { type: "boolean" },
  raw: { type: "boolean" },
  kind: { type: "string" },
  out: { type: "string" },
  rows: { type: "string" },
  force: { type: "boolean" },
  port: { type: "string" },
  webhook: { type: "string" },
  "webhook-secret": { type: "string" },
  "alert-file": { type: "string" },
  "check-token": { type: "string" },
  "trust-proxy": { type: "boolean" },
  path: { type: "string" },
  history: { type: "boolean" },
  "leak-spots": { type: "boolean" },
  allow: { type: "string", multiple: true },
  limit: { type: "string" },
  help: { type: "boolean", short: "h" },
  version: { type: "boolean", short: "v" },
} as const;

class UsageError extends Error {}

function loadConfig(explicit: string | undefined): Config {
  const path = explicit ?? "tripwire.config.json";
  if (!existsSync(path)) {
    if (explicit) throw new UsageError(`Config file not found: ${explicit}`);
    return {};
  }
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("must be a JSON object");
    return parsed as Config;
  } catch (error) {
    throw new UsageError(`Invalid config ${path}: ${(error as Error).message}`);
  }
}

function toInt(value: string | undefined, name: string, fallback: number): number {
  if (value === undefined) return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0) throw new UsageError(`--${name} must be a non-negative integer.`);
  return parsed;
}

function oneOf<T extends string>(value: string | undefined, allowed: readonly T[], name: string, fallback: T): T {
  if (value === undefined) return fallback;
  if (!(allowed as readonly string[]).includes(value)) {
    throw new UsageError(`--${name} must be one of: ${allowed.join(", ")}.`);
  }
  return value as T;
}

function describeRecord(record: TripwireRecord): string {
  const lines = [
    `  id:       ${record.id}`,
    `  label:    ${record.label}`,
    `  type:     ${record.type}${record.style ? ` (${record.style})` : ""}`,
    `  origin:   ${record.origin}`,
    `  created:  ${record.createdAt}`,
    record.envName ? `  env:      ${record.envName}=${record.value}` : `  value:    ${record.value}`,
  ];
  for (const [name, value] of Object.entries(record.companions)) lines.push(`  ${name}: ${value}`);
  lines.push(`  canary:   ${record.canaryUrl}`);
  return lines.join("\n");
}

async function main(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (error) {
    throw new UsageError((error as Error).message);
  }
  const { values, positionals } = parsed;
  const command = positionals[0];

  if (values.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (values.help || command === undefined || command === "help") {
    process.stdout.write(HELP);
    return command === undefined && !values.help ? 2 : 0;
  }

  const config = loadConfig(values.config);
  const dir = values.dir ?? process.env.TRIPWIRE_DIR ?? config.dir ?? DEFAULT_DIR;
  const baseUrl = values["base-url"] ?? process.env.TRIPWIRE_BASE_URL ?? config.baseUrl;
  const json = values.json === true;
  const print = (text: string): void => {
    process.stdout.write(`${text}\n`);
  };

  switch (command) {
    case "init": {
      const tripwire = new Tripwire({ dir });
      const { created } = await tripwire.init();
      print(created ? `Initialised registry in ${dir}/ (contains your signing key; keep it out of git).` : `Registry already exists in ${dir}/.`);
      return 0;
    }

    case "generate": {
      if (!values.label) throw new UsageError("generate requires --label.");
      const type = oneOf<TokenType>(values.type, TOKEN_TYPES, "type", "api_key");
      const tripwire = new Tripwire({ dir });
      await tripwire.init();
      const issue: IssueOptions = {
        type,
        label: values.label,
        style: oneOf<ApiKeyStyle>(values.style, API_KEY_STYLES, "style", "generic"),
        scheme: oneOf<DbScheme>(values.scheme, DB_SCHEMES, "scheme", "postgres"),
      };
      if (values.host) issue.host = values.host;
      if (values.name) issue.envName = values.name;
      if (values.origin) issue.origin = values.origin;
      if (baseUrl) issue.baseUrl = baseUrl;
      if (values.fresh) issue.fresh = true;
      const { record, created } = await tripwire.issue(issue);
      if (values.raw) print(record.value);
      else if (json) print(JSON.stringify({ created, tripwire: record }, null, 2));
      else print(`${created ? "Tripwire issued" : "Tripwire already exists (deterministic)"}:\n${describeRecord(record)}`);
      return 0;
    }

    case "canary": {
      if (!values.label) throw new UsageError("canary requires --label.");
      const kind = oneOf<CanaryKind>(values.kind, CANARY_KINDS, "kind", "env");
      const tripwire = new Tripwire({ dir });
      await tripwire.init();
      const options: Parameters<typeof createCanaryFile>[1] = { kind, label: values.label };
      if (values.out) options.out = values.out;
      if (values.force) options.force = true;
      if (baseUrl) options.baseUrl = baseUrl;
      if (values.host) options.host = values.host;
      if (values.rows) options.rows = toInt(values.rows, "rows", 5);
      const result = await createCanaryFile(tripwire, options);
      if (json) print(JSON.stringify({ path: result.path, kind: result.kind, tripwireIds: result.records.map((r) => r.id) }, null, 2));
      else print(`Wrote ${result.kind} canary file to ${result.path}\nTripwires: ${result.records.map((r) => r.id).join(", ")}`);
      return 0;
    }

    case "list": {
      const records = await new Tripwire({ dir }).list();
      if (json) print(JSON.stringify(records, null, 2));
      else if (records.length === 0) print("No tripwires issued yet.");
      else for (const r of records) print(`${r.id}  ${r.type.padEnd(10)} ${r.label}  (${r.origin})`);
      return 0;
    }

    case "verify": {
      const token = positionals[1];
      if (!token) throw new UsageError("verify requires a credential argument.");
      const tripwire = new Tripwire({ dir });
      const registry = await tripwire.store.load();
      const result = verifyToken(Buffer.from(registry.key, "hex"), token);
      const record = result ? await tripwire.find(result.id) : registry.tripwires.find((t) => t.value === token);
      const valid = result !== null || record !== undefined;
      if (json) print(JSON.stringify({ valid, id: result?.id ?? record?.id ?? null, type: result?.type ?? record?.type ?? null, label: record?.label ?? null }));
      else if (valid) print(`Valid tripwire credential: id=${result?.id ?? record?.id} type=${result?.type ?? record?.type} label=${JSON.stringify(record?.label ?? "not in local registry")}`);
      else print("Not a tripwire credential for this signing key.");
      return valid ? 0 : 1;
    }

    case "listen": {
      const sinks: AlertSink[] = [consoleSink(json ? process.stdout : process.stderr, json ? "json" : "pretty")];
      const alertFile = values["alert-file"] ?? config.alertFile;
      if (alertFile) sinks.push(jsonFileSink(alertFile));
      const webhookUrl = values.webhook ?? process.env.TRIPWIRE_WEBHOOK_URL ?? config.webhookUrl;
      const webhookSecret = values["webhook-secret"] ?? process.env.TRIPWIRE_WEBHOOK_SECRET ?? config.webhookSecret;
      if (webhookUrl) sinks.push(webhookSink(webhookUrl, webhookSecret ? { secret: webhookSecret } : {}));
      const tripwire = new Tripwire({ dir, sinks });
      await tripwire.store.load();

      const host = values.host ?? config.host ?? "127.0.0.1";
      const checkToken = values["check-token"] ?? process.env.TRIPWIRE_CHECK_TOKEN ?? config.checkToken;
      const loopback = host === "127.0.0.1" || host === "::1" || host === "localhost";
      if (!loopback && !checkToken) {
        process.stderr.write("warning: listening on a non-loopback address without --check-token; anyone can POST to /v1/check.\n");
      }
      const listenerOptions: Parameters<typeof startListener>[0] = {
        tripwire,
        host,
        port: toInt(values.port ?? process.env.PORT, "port", config.port ?? 8787),
      };
      if (values["trust-proxy"] ?? config.trustProxy) listenerOptions.trustProxy = true;
      if (checkToken) listenerOptions.checkToken = checkToken;
      const listener = await startListener(listenerOptions);
      process.stderr.write(`tripwire listening on ${listener.url} (canary URLs: ${listener.url}/t/<id>)\n`);
      await new Promise<void>((resolve) => {
        const stop = (): void => {
          listener.close().then(resolve, resolve);
        };
        process.once("SIGINT", stop);
        process.once("SIGTERM", stop);
      });
      return 0;
    }

    case "simulate": {
      const id = positionals[1];
      if (!id) throw new UsageError("simulate requires a tripwire id.");
      const sinks: AlertSink[] = [consoleSink(process.stdout, json ? "json" : "pretty")];
      const webhookUrl = values.webhook ?? process.env.TRIPWIRE_WEBHOOK_URL ?? config.webhookUrl;
      const webhookSecret = process.env.TRIPWIRE_WEBHOOK_SECRET ?? config.webhookSecret;
      if (webhookUrl) sinks.push(webhookSink(webhookUrl, webhookSecret ? { secret: webhookSecret } : {}));
      const tripwire = new Tripwire({ dir, sinks });
      const alert = await tripwire.trigger(id, { kind: "manual", context: { note: "simulated hit" } });
      if (!alert) {
        process.stderr.write(`No tripwire with id ${id}.\n`);
        return 1;
      }
      return 0;
    }

    case "alerts": {
      const alerts = await new Tripwire({ dir }).alerts(toInt(values.limit, "limit", 20));
      if (json) print(JSON.stringify(alerts, null, 2));
      else if (alerts.length === 0) print("No alerts recorded.");
      else for (const alert of alerts) print(formatAlert(alert));
      return 0;
    }

    case "audit": {
      const tripwire = new Tripwire({ dir });
      const auditOptions: Parameters<typeof auditPath>[0] = { tripwire };
      if (values.path) auditOptions.root = values.path;
      if (values.history) auditOptions.history = true;
      if (values["leak-spots"]) auditOptions.leakSpots = true;
      if (values.allow) auditOptions.allow = values.allow;
      const report = await auditPath(auditOptions);
      if (json) {
        print(JSON.stringify(report, null, 2));
      } else {
        print(`Scanned ${report.scanned} files (${report.skipped} skipped) in ${report.root}`);
        for (const f of report.findings) {
          const location = f.line > 0 ? `${f.file}:${f.line}` : f.file;
          print(`${f.expected ? "expected  " : "LEAK      "} [${f.where}] ${location}  id=${f.tripwireId} label=${JSON.stringify(f.label)} token=${f.preview}`);
        }
        print(report.unexpected.length === 0 ? "No leaked tripwires found." : `${report.unexpected.length} unexpected tripwire occurrence(s) found.`);
      }
      return report.unexpected.length === 0 ? 0 : 1;
    }

    default:
      throw new UsageError(`Unknown command "${command}". Run "tripwire help".`);
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    if (error instanceof UsageError) {
      process.stderr.write(`tripwire: ${error.message}\n`);
      process.exitCode = 2;
    } else if (error instanceof TripwireError) {
      process.stderr.write(`tripwire: ${error.message}\n`);
      process.exitCode = 1;
    } else {
      process.stderr.write(`tripwire: unexpected error: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}\n`);
      process.exitCode = 1;
    }
  },
);
