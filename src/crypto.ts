import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const BASE62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

export const ALPHABETS = {
  base32Lower: "abcdefghijklmnopqrstuvwxyz234567",
  base32Upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
  base62: BASE62,
  base64Plain: `${BASE62}+/`,
} as const;

/** HMAC-SHA256 over the parts, joined with a NUL byte so that part boundaries are unambiguous. */
export function hmac(key: Buffer, ...parts: string[]): Buffer {
  return createHmac("sha256", key).update(parts.join("\u0000")).digest();
}

/** Deterministic key stream derived from `key` and `context`. */
export function expand(key: Buffer, context: string, length: number): Buffer {
  const blocks: Buffer[] = [];
  let produced = 0;
  let counter = 0;
  while (produced < length) {
    const block = hmac(key, "expand", context, String(counter));
    blocks.push(block);
    produced += block.length;
    counter += 1;
  }
  return Buffer.concat(blocks).subarray(0, length);
}

export function encode(bytes: Uint8Array, alphabet: string, length: number): string {
  let out = "";
  for (let i = 0; i < length; i += 1) {
    out += alphabet.charAt((bytes[i] ?? 0) % alphabet.length);
  }
  return out;
}

export function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

export function base64Url(input: Buffer | string): string {
  return Buffer.from(input).toString("base64url");
}

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input).digest("hex");
}

export function randomHex(bytes: number): string {
  return randomBytes(bytes).toString("hex");
}

export function mask(value: string): string {
  if (value.length <= 12) return "****";
  return `${value.slice(0, 4)}\u2026${value.slice(-3)}`;
}
