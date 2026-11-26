import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import type { IssueOptions, Tripwire } from "./tripwire.js";
import { TripwireError } from "./types.js";
import type { TripwireRecord } from "./types.js";

export const CANARY_KINDS = ["env", "aws-credentials", "json", "csv"] as const;
export type CanaryKind = (typeof CANARY_KINDS)[number];

export const DEFAULT_CANARY_NAMES: Record<CanaryKind, string> = {
  env: ".env.backup",
  "aws-credentials": "aws-credentials",
  json: "service-config.json",
  csv: "customers.csv",
};

export interface CanaryOptions {
  kind: CanaryKind;
  label: string;
  out?: string;
  force?: boolean;
  baseUrl?: string;
  host?: string;
  /** Number of decoy rows for `csv`. */
  rows?: number;
}

export interface CanaryResult {
  path: string;
  kind: CanaryKind;
  records: TripwireRecord[];
}

export async function createCanaryFile(tripwire: Tripwire, options: CanaryOptions): Promise<CanaryResult> {
  if (!CANARY_KINDS.includes(options.kind)) {
    throw new TripwireError("INVALID_KIND", `Kind must be one of: ${CANARY_KINDS.join(", ")}.`);
  }
  const rows = options.rows ?? 5;
  if (!Number.isInteger(rows) || rows < 1 || rows > 1000) {
    throw new TripwireError("INVALID_ROWS", "Rows must be an integer between 1 and 1000.");
  }
  const path = resolve(options.out ?? DEFAULT_CANARY_NAMES[options.kind]);
  const origin = `canary:${options.kind}:${path}`;
  const base = (type: IssueOptions["type"], suffix: string, extra: Partial<IssueOptions> = {}): IssueOptions => {
    const issue: IssueOptions = { type, label: `${options.label}/${suffix}`, origin, ...extra };
    if (options.baseUrl !== undefined) issue.baseUrl = options.baseUrl;
    if (options.host !== undefined) issue.host = options.host;
    return issue;
  };
  const issue = async (opts: IssueOptions): Promise<TripwireRecord> => (await tripwire.issue(opts)).record;

  const records: TripwireRecord[] = [];
  let content: string;

  switch (options.kind) {
    case "env": {
      const db = await issue(base("db_url", "database"));
      const stripe = await issue(base("api_key", "stripe", { style: "stripe" }));
      const aws = await issue(base("api_key", "aws", { style: "aws" }));
      const session = await issue(base("env_secret", "session", { envName: "SESSION_SECRET" }));
      records.push(db, stripe, aws, session);
      content = [
        "# production environment backup - do not commit",
        `DATABASE_URL=${db.value}`,
        `STRIPE_SECRET_KEY=${stripe.value}`,
        `AWS_ACCESS_KEY_ID=${aws.value}`,
        `AWS_SECRET_ACCESS_KEY=${aws.companions.AWS_SECRET_ACCESS_KEY ?? ""}`,
        `SESSION_SECRET=${session.value}`,
        `INTERNAL_STATUS_URL=${stripe.canaryUrl}`,
        "",
      ].join("\n");
      break;
    }
    case "aws-credentials": {
      const aws = await issue(base("api_key", "aws", { style: "aws" }));
      records.push(aws);
      content = [
        "[default]",
        `aws_access_key_id = ${aws.value}`,
        `aws_secret_access_key = ${aws.companions.AWS_SECRET_ACCESS_KEY ?? ""}`,
        "region = us-east-1",
        "",
      ].join("\n");
      break;
    }
    case "json": {
      const db = await issue(base("db_url", "database"));
      const jwt = await issue(base("jwt", "service-token"));
      const key = await issue(base("api_key", "api-key"));
      records.push(db, jwt, key);
      content = `${JSON.stringify(
        {
          database: { url: db.value },
          service: { token: jwt.value, apiKey: key.value, healthCheck: key.canaryUrl },
        },
        null,
        2,
      )}\n`;
      break;
    }
    case "csv": {
      const lines = ["id,email,api_key,created_at"];
      for (let row = 1; row <= rows; row += 1) {
        const record = await issue(base("api_key", `row-${row}`));
        records.push(record);
        lines.push(`${row},user${row}@example.com,${record.value},2025-0${(row % 9) + 1}-1${row % 9}T09:00:00Z`);
      }
      content = `${lines.join("\n")}\n`;
      break;
    }
  }

  await mkdir(dirname(path), { recursive: true });
  try {
    await writeFile(path, content, { flag: options.force ? "w" : "wx", mode: 0o600 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      throw new TripwireError("FILE_EXISTS", `${path} already exists. Use --force to overwrite it.`);
    }
    throw error;
  }
  for (const record of records) await tripwire.addPlacement(record.id, path);
  const refreshed: TripwireRecord[] = [];
  for (const record of records) refreshed.push((await tripwire.find(record.id)) ?? record);
  return { path, kind: options.kind, records: refreshed };
}
