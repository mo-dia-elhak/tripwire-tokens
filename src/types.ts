export const TOKEN_TYPES = ["api_key", "jwt", "db_url", "env_secret"] as const;
export type TokenType = (typeof TOKEN_TYPES)[number];

export const API_KEY_STYLES = ["generic", "stripe", "aws"] as const;
export type ApiKeyStyle = (typeof API_KEY_STYLES)[number];

export const DB_SCHEMES = ["postgres", "mysql", "mongodb", "redis"] as const;
export type DbScheme = (typeof DB_SCHEMES)[number];

export interface TripwireRecord {
  /** 10 character identifier (lowercase base32) that is embedded in the token itself. */
  id: string;
  type: TokenType;
  /** Only set for `api_key` tripwires. */
  style?: ApiKeyStyle;
  /** Internal label. It is never embedded in the token. */
  label: string;
  /** Free-form description of where the token is planted. */
  origin: string;
  createdAt: string;
  nonce: number;
  /** The primary fake credential. */
  value: string;
  /** Additional fake values that belong to the same tripwire (for example an AWS secret). */
  companions: Record<string, string>;
  /** Environment variable name, for `env_secret` tripwires. */
  envName?: string;
  /** URL that raises an alert when requested while `tripwire listen` is running. */
  canaryUrl: string;
  /** Absolute paths of decoy files that contain this tripwire. */
  placements: string[];
}

export type TriggerKind = "canary_url" | "token_presented" | "middleware" | "manual";

export interface SourceInfo {
  ip: string | null;
  forwardedFor: string | null;
}

export interface RequestInfo {
  method: string | null;
  url: string | null;
  userAgent: string | null;
  headers: Record<string, string>;
}

export interface Alert {
  id: string;
  timestamp: string;
  tokenId: string;
  label: string;
  origin: string;
  tokenType: TokenType | "unknown";
  /** Masked preview of the credential that was presented, when there was one. */
  tokenPreview: string | null;
  trigger: TriggerKind;
  source: SourceInfo;
  request: RequestInfo | null;
  context: Record<string, unknown>;
}

export interface Registry {
  version: 1;
  /** Hex encoded 32 byte signing key. Anyone holding it can recognise your tripwires. */
  key: string;
  createdAt: string;
  tripwires: TripwireRecord[];
  alerts: Alert[];
}

export interface TripwireMatch {
  id: string;
  /** The credential as it was found in the inspected input. */
  value: string;
  /** `registry` = exact value known to the registry, `signature` = verified with the signing key only. */
  via: "registry" | "signature";
  type: TokenType | "unknown";
  record: TripwireRecord | undefined;
}

export interface TriggerInfo {
  kind: TriggerKind;
  source?: SourceInfo;
  request?: RequestInfo | null;
  context?: Record<string, unknown>;
}

export class TripwireError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "TripwireError";
    this.code = code;
  }
}
