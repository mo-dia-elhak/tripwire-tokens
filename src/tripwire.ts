import { mask, randomHex } from "./crypto.js";
import type { AlertSink } from "./alerts.js";
import { DEFAULT_DIR, FileStore } from "./store.js";
import { deriveId, generateToken, isValidId, scanForTokens } from "./tokens.js";
import type {
  Alert,
  ApiKeyStyle,
  DbScheme,
  TokenType,
  TriggerInfo,
  TripwireMatch,
  TripwireRecord,
} from "./types.js";
import { API_KEY_STYLES, DB_SCHEMES, TOKEN_TYPES, TripwireError } from "./types.js";

export interface TripwireOptions {
  /** Directory of the registry. Defaults to `.tripwire` in the working directory. */
  dir?: string;
  sinks?: AlertSink[];
  /** Called when a sink fails. Alerts are always stored locally even if every sink fails. */
  onError?: (error: unknown, context: string) => void;
}

export interface IssueOptions {
  type: TokenType;
  label: string;
  style?: ApiKeyStyle;
  origin?: string;
  /** Base URL of your listener, used to build the canary URL. */
  baseUrl?: string;
  /** Host used inside generated database URLs. */
  host?: string;
  scheme?: DbScheme;
  /** Variable name for `env_secret` tripwires. */
  envName?: string;
  /** Explicit nonce. The same label, type, style and nonce always produce the same token. */
  nonce?: number;
  /** Issue a new token for a label that already has one. */
  fresh?: boolean;
}

export interface IssueResult {
  record: TripwireRecord;
  created: boolean;
}

const DEFAULT_BASE_URL = "http://127.0.0.1:8787";
const MAX_COLLECTED_STRINGS = 5_000;

export function collectStrings(input: unknown, depth = 6): string[] {
  const out: string[] = [];
  const visit = (value: unknown, remaining: number): void => {
    if (out.length >= MAX_COLLECTED_STRINGS) return;
    if (typeof value === "string") {
      out.push(value);
    } else if (Buffer.isBuffer(value)) {
      out.push(value.toString("utf8", 0, 1_048_576));
    } else if (remaining > 0 && Array.isArray(value)) {
      for (const item of value) visit(item, remaining - 1);
    } else if (remaining > 0 && typeof value === "object" && value !== null) {
      for (const item of Object.values(value)) visit(item, remaining - 1);
    }
  };
  visit(input, depth);
  return out;
}

function hasControlCharacter(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 32 || code === 127) return true;
  }
  return false;
}

function validateLabel(label: string): void {
  if (label.length === 0 || label.length > 128 || hasControlCharacter(label)) {
    throw new TripwireError("INVALID_LABEL", "Label must be 1-128 characters without control characters.");
  }
}

export class Tripwire {
  readonly store: FileStore;
  readonly sinks: AlertSink[];
  private readonly onError: (error: unknown, context: string) => void;

  constructor(options: TripwireOptions = {}) {
    this.store = new FileStore(options.dir ?? DEFAULT_DIR);
    this.sinks = options.sinks ?? [];
    this.onError =
      options.onError ??
      ((error, context) => {
        process.stderr.write(`tripwire: ${context}: ${error instanceof Error ? error.message : String(error)}\n`);
      });
  }

  async init(options: { key?: string } = {}): Promise<{ created: boolean }> {
    const { created } = await this.store.init(options);
    return { created };
  }

  async issue(options: IssueOptions): Promise<IssueResult> {
    if (!TOKEN_TYPES.includes(options.type)) {
      throw new TripwireError("INVALID_TYPE", `Type must be one of: ${TOKEN_TYPES.join(", ")}.`);
    }
    const style = options.style ?? "generic";
    if (!API_KEY_STYLES.includes(style)) {
      throw new TripwireError("INVALID_STYLE", `Style must be one of: ${API_KEY_STYLES.join(", ")}.`);
    }
    const scheme = options.scheme ?? "postgres";
    if (!DB_SCHEMES.includes(scheme)) {
      throw new TripwireError("INVALID_SCHEME", `Scheme must be one of: ${DB_SCHEMES.join(", ")}.`);
    }
    validateLabel(options.label);
    if (options.nonce !== undefined && (!Number.isInteger(options.nonce) || options.nonce < 0)) {
      throw new TripwireError("INVALID_NONCE", "Nonce must be a non-negative integer.");
    }
    const envName = options.envName ?? "SECRET_KEY";
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(envName)) {
      throw new TripwireError("INVALID_ENV_NAME", "Environment variable name must match [A-Za-z_][A-Za-z0-9_]*.");
    }
    const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    const host = options.host ?? "db.internal.example.com";
    const styleKey = options.type === "api_key" ? style : undefined;

    return this.store.update((registry) => {
      const key = Buffer.from(registry.key, "hex");
      const sameSlot = registry.tripwires.filter(
        (t) => t.type === options.type && t.label === options.label && t.style === styleKey,
      );
      let nonce = options.nonce ?? 0;
      if (options.fresh && sameSlot.length > 0) {
        nonce = Math.max(...sameSlot.map((t) => t.nonce)) + 1;
      }
      const id = deriveId(key, options.type, styleKey ?? "default", options.label, nonce);
      const existing = registry.tripwires.find((t) => t.id === id);
      if (existing) return { record: existing, created: false };

      const generated = generateToken(key, { type: options.type, style, label: options.label, nonce, host, scheme, envName });
      const record: TripwireRecord = {
        id: generated.id,
        type: options.type,
        label: options.label,
        origin: options.origin ?? "unspecified",
        createdAt: new Date().toISOString(),
        nonce,
        value: generated.value,
        companions: generated.companions,
        canaryUrl: `${baseUrl}/t/${generated.id}`,
        placements: [],
      };
      if (styleKey) record.style = styleKey;
      if (options.type === "env_secret") record.envName = envName;
      registry.tripwires.push(record);
      return { record, created: true };
    });
  }

  async list(): Promise<TripwireRecord[]> {
    return [...(await this.store.load()).tripwires];
  }

  async find(id: string): Promise<TripwireRecord | undefined> {
    return (await this.store.load()).tripwires.find((t) => t.id === id);
  }

  async alerts(limit?: number): Promise<Alert[]> {
    const all = (await this.store.load()).alerts;
    return limit === undefined ? [...all] : all.slice(Math.max(0, all.length - limit));
  }

  async addPlacement(id: string, absolutePath: string): Promise<void> {
    await this.store.update((registry) => {
      const record = registry.tripwires.find((t) => t.id === id);
      if (record && !record.placements.includes(absolutePath)) record.placements.push(absolutePath);
    });
  }

  /**
   * Looks for tripwire credentials anywhere inside `input` (strings, buffers, nested arrays and objects).
   * Matches come from exact registry values and from signature verification with the signing key.
   */
  async detect(input: unknown): Promise<TripwireMatch[]> {
    const strings = collectStrings(input);
    if (strings.length === 0) return [];
    const registry = await this.store.load();
    const haystack = strings.join("\n");
    const byId = new Map(registry.tripwires.map((t) => [t.id, t]));
    const matches = new Map<string, TripwireMatch>();

    for (const record of registry.tripwires) {
      for (const value of [record.value, ...Object.values(record.companions)]) {
        if (haystack.includes(value)) {
          matches.set(`${record.id}\u0000${value}`, { id: record.id, value, via: "registry", type: record.type, record });
        }
      }
    }
    for (const token of scanForTokens(Buffer.from(registry.key, "hex"), haystack)) {
      const slot = `${token.id}\u0000${token.value}`;
      if (matches.has(slot)) continue;
      const record = byId.get(token.id);
      matches.set(slot, { id: token.id, value: token.value, via: "signature", type: record?.type ?? token.type, record });
    }
    return [...matches.values()];
  }

  /** Stores and dispatches an alert. Returns null when given an id that is not in the registry. */
  async trigger(target: TripwireMatch | string, info: TriggerInfo): Promise<Alert | null> {
    const id = typeof target === "string" ? target : target.id;
    if (typeof target === "string" && !isValidId(id)) return null;
    const registry = await this.store.load();
    const record = typeof target === "string" ? registry.tripwires.find((t) => t.id === id) : (target.record ?? registry.tripwires.find((t) => t.id === id));
    if (typeof target === "string" && !record) return null;

    const alert: Alert = {
      id: `al_${randomHex(6)}`,
      timestamp: new Date().toISOString(),
      tokenId: id,
      label: record?.label ?? "unknown (signature valid, not in local registry)",
      origin: record?.origin ?? "unknown",
      tokenType: record?.type ?? (typeof target === "string" ? "unknown" : target.type),
      tokenPreview: typeof target === "string" ? null : mask(target.value),
      trigger: info.kind,
      source: info.source ?? { ip: null, forwardedFor: null },
      request: info.request ?? null,
      context: info.context ?? {},
    };
    await this.store.update((reg) => {
      reg.alerts.push(alert);
    });
    const results = await Promise.allSettled(this.sinks.map(async (sink) => sink.send(alert)));
    results.forEach((result, index) => {
      if (result.status === "rejected") this.onError(result.reason, `sink ${this.sinks[index]?.name ?? "unknown"} failed`);
    });
    return alert;
  }

  /** `detect` followed by `trigger` for every match. */
  async check(input: unknown, info: TriggerInfo = { kind: "token_presented" }): Promise<Alert[]> {
    const alerts: Alert[] = [];
    for (const match of await this.detect(input)) {
      const alert = await this.trigger(match, info);
      if (alert) alerts.push(alert);
    }
    return alerts;
  }
}

/** Convenience wrapper: inspect `input` and raise alerts for any tripwire credential inside it. */
export function checkTripwire(tripwire: Tripwire, input: unknown, info?: TriggerInfo): Promise<Alert[]> {
  return tripwire.check(input, info);
}
