import { ALPHABETS, base64Url, encode, expand, hmac, safeEqual } from "./crypto.js";
import type { ApiKeyStyle, DbScheme, TokenType } from "./types.js";

export const ID_LENGTH = 10;
const ID_PATTERN = /^[a-z2-7]{10}$/;

export function isValidId(candidate: string): boolean {
  return ID_PATTERN.test(candidate);
}

interface BodySpec {
  domain: string;
  length: number;
  tagLength: number;
  alphabet: string;
  upperCaseId: boolean;
}

/**
 * Layout of every tagged body: `id (10) + filler + tag`.
 * The tag is an HMAC over everything before it, so a body can be verified, and its
 * tripwire id recovered, with nothing but the signing key.
 */
const SPECS = {
  generic: { domain: "api_key.generic", length: 32, tagLength: 8, alphabet: ALPHABETS.base62, upperCaseId: false },
  stripe: { domain: "api_key.stripe", length: 24, tagLength: 6, alphabet: ALPHABETS.base62, upperCaseId: false },
  aws: { domain: "api_key.aws", length: 16, tagLength: 5, alphabet: ALPHABETS.base32Upper, upperCaseId: true },
  awsSecret: { domain: "api_key.aws.secret", length: 40, tagLength: 8, alphabet: ALPHABETS.base64Plain, upperCaseId: false },
  env: { domain: "env_secret", length: 48, tagLength: 8, alphabet: ALPHABETS.base62, upperCaseId: false },
  dbPassword: { domain: "db_url.password", length: 24, tagLength: 6, alphabet: ALPHABETS.base62, upperCaseId: false },
} as const satisfies Record<string, BodySpec>;

function tagFor(key: Buffer, spec: BodySpec, head: string): string {
  return encode(hmac(key, "tag", spec.domain, head), spec.alphabet, spec.tagLength);
}

function buildBody(key: Buffer, spec: BodySpec, id: string): string {
  const fillerLength = spec.length - ID_LENGTH - spec.tagLength;
  const filler = encode(expand(key, `filler\u0000${spec.domain}\u0000${id}`, fillerLength), spec.alphabet, fillerLength);
  const head = (spec.upperCaseId ? id.toUpperCase() : id) + filler;
  return head + tagFor(key, spec, head);
}

/** Returns the embedded tripwire id when `body` carries a valid tag, otherwise null. */
function verifyBody(key: Buffer, spec: BodySpec, body: string): string | null {
  if (body.length !== spec.length) return null;
  for (const char of body) {
    if (!spec.alphabet.includes(char)) return null;
  }
  const head = body.slice(0, spec.length - spec.tagLength);
  const tag = body.slice(spec.length - spec.tagLength);
  if (!safeEqual(tag, tagFor(key, spec, head))) return null;
  const id = head.slice(0, ID_LENGTH).toLowerCase();
  return isValidId(id) ? id : null;
}

export function deriveId(key: Buffer, type: TokenType, style: string, label: string, nonce: number): string {
  return encode(hmac(key, "id", type, style, label, String(nonce)), ALPHABETS.base32Lower, ID_LENGTH);
}

export interface GenerateInput {
  type: TokenType;
  style: ApiKeyStyle;
  label: string;
  nonce: number;
  host: string;
  scheme: DbScheme;
  envName: string;
}

export interface GeneratedToken {
  id: string;
  value: string;
  companions: Record<string, string>;
}

const DB_PORTS: Record<DbScheme, number> = { postgres: 5432, mysql: 3306, mongodb: 27017, redis: 6379 };

function jwtSigningKey(key: Buffer): Buffer {
  return hmac(key, "jwt-signing-key");
}

function buildJwt(key: Buffer, id: string): string {
  const stream = expand(key, `jwt\u0000${id}`, 8);
  const issuedAt = 1_704_067_200 + (stream.readUInt32BE(0) % 31_536_000);
  const header = base64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64Url(
    JSON.stringify({
      iss: "https://auth.internal.example.com",
      sub: `user_${stream.subarray(4, 8).toString("hex")}`,
      aud: "api",
      scope: "read write",
      iat: issuedAt,
      exp: issuedAt + 157_680_000,
      jti: id,
    }),
  );
  const signingInput = `${header}.${payload}`;
  const signature = base64Url(hmac(jwtSigningKey(key), signingInput));
  return `${signingInput}.${signature}`;
}

function verifyJwt(key: Buffer, token: string): string | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, payload, signature] = parts as [string, string, string];
  const expected = base64Url(hmac(jwtSigningKey(key), `${header}.${payload}`));
  if (!safeEqual(signature, expected)) return null;
  try {
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { jti?: unknown };
    return typeof claims.jti === "string" && isValidId(claims.jti) ? claims.jti : null;
  } catch {
    return null;
  }
}

/** Pure and deterministic: the same key and input always produce the same token. */
export function generateToken(key: Buffer, input: GenerateInput): GeneratedToken {
  const style = input.type === "api_key" ? input.style : "default";
  const id = deriveId(key, input.type, style, input.label, input.nonce);

  switch (input.type) {
    case "api_key": {
      if (input.style === "stripe") {
        return { id, value: `sk_live_${buildBody(key, SPECS.stripe, id)}`, companions: {} };
      }
      if (input.style === "aws") {
        return {
          id,
          value: `AKIA${buildBody(key, SPECS.aws, id)}`,
          companions: { AWS_SECRET_ACCESS_KEY: buildBody(key, SPECS.awsSecret, id) },
        };
      }
      return { id, value: `twk_${buildBody(key, SPECS.generic, id)}`, companions: {} };
    }
    case "jwt":
      return { id, value: buildJwt(key, id), companions: {} };
    case "db_url": {
      const user = `svc_${encode(expand(key, `dbuser\u0000${id}`, 4), ALPHABETS.base32Lower, 4)}`;
      const password = buildBody(key, SPECS.dbPassword, id);
      const port = DB_PORTS[input.scheme];
      const path = input.scheme === "redis" ? "0" : "app_production";
      const login = input.scheme === "redis" ? `default:${password}` : `${user}:${password}`;
      return { id, value: `${input.scheme}://${login}@${input.host}:${port}/${path}`, companions: {} };
    }
    case "env_secret":
      return { id, value: buildBody(key, SPECS.env, id), companions: {} };
  }
}

export interface VerifiedToken {
  id: string;
  type: TokenType;
  value: string;
  index: number;
}

interface Candidate {
  pattern: RegExp;
  type: TokenType;
  verify: (key: Buffer, raw: string) => string | null;
}

const NOT_ALNUM_BEFORE = "(?<![A-Za-z0-9])";
const NOT_ALNUM_AFTER = "(?![A-Za-z0-9])";

const CANDIDATES: Candidate[] = [
  {
    pattern: new RegExp(`${NOT_ALNUM_BEFORE}twk_[A-Za-z0-9]{32}${NOT_ALNUM_AFTER}`, "g"),
    type: "api_key",
    verify: (key, raw) => verifyBody(key, SPECS.generic, raw.slice(4)),
  },
  {
    pattern: new RegExp(`${NOT_ALNUM_BEFORE}sk_live_[A-Za-z0-9]{24}${NOT_ALNUM_AFTER}`, "g"),
    type: "api_key",
    verify: (key, raw) => verifyBody(key, SPECS.stripe, raw.slice(8)),
  },
  {
    pattern: new RegExp(`${NOT_ALNUM_BEFORE}AKIA[A-Z2-7]{16}${NOT_ALNUM_AFTER}`, "g"),
    type: "api_key",
    verify: (key, raw) => verifyBody(key, SPECS.aws, raw.slice(4)),
  },
  {
    pattern: /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40}(?![A-Za-z0-9+/])/g,
    type: "api_key",
    verify: (key, raw) => verifyBody(key, SPECS.awsSecret, raw),
  },
  {
    pattern: /eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{20,}/g,
    type: "jwt",
    verify: (key, raw) => verifyJwt(key, raw),
  },
  {
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s'"<>`]+/g,
    type: "db_url",
    verify: (key, raw) => {
      try {
        const password = decodeURIComponent(new URL(raw).password);
        return verifyBody(key, SPECS.dbPassword, password);
      } catch {
        return null;
      }
    },
  },
  {
    pattern: new RegExp(`(?<![A-Za-z0-9+/_-])[A-Za-z0-9]{48}(?![A-Za-z0-9+/_-])`, "g"),
    type: "env_secret",
    verify: (key, raw) => verifyBody(key, SPECS.env, raw),
  },
];

/**
 * Finds every substring of `text` that carries a valid signature for `key`.
 * Works without a registry, which makes it usable from any process that holds the key.
 */
export function scanForTokens(key: Buffer, text: string): VerifiedToken[] {
  const found = new Map<string, VerifiedToken>();
  for (const candidate of CANDIDATES) {
    for (const match of text.matchAll(candidate.pattern)) {
      const raw = match[0];
      const id = candidate.verify(key, raw);
      if (id !== null && !found.has(`${id}:${raw}`)) {
        found.set(`${id}:${raw}`, { id, type: candidate.type, value: raw, index: match.index ?? 0 });
      }
    }
  }
  return [...found.values()];
}

export function verifyToken(key: Buffer, token: string): { id: string; type: TokenType } | null {
  const hits = scanForTokens(key, token.trim());
  const first = hits.find((hit) => hit.value === token.trim());
  return first ? { id: first.id, type: first.type } : null;
}
