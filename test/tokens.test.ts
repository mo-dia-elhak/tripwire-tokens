import assert from "node:assert/strict";
import { test } from "node:test";
import { generateToken, scanForTokens, verifyToken } from "../src/tokens.js";
import type { GenerateInput } from "../src/tokens.js";
import { API_KEY_STYLES, DB_SCHEMES } from "../src/types.js";
import { TEST_KEY } from "./helpers.js";

const key = Buffer.from(TEST_KEY, "hex");
const otherKey = Buffer.from("f".repeat(64), "hex");

function input(overrides: Partial<GenerateInput>): GenerateInput {
  return {
    type: "api_key",
    style: "generic",
    label: "prod-payments",
    nonce: 0,
    host: "db.internal.example.com",
    scheme: "postgres",
    envName: "SECRET_KEY",
    ...overrides,
  };
}

test("generation is deterministic for the same key, label and nonce", () => {
  const a = generateToken(key, input({}));
  const b = generateToken(key, input({}));
  assert.deepEqual(a, b);
  assert.notEqual(generateToken(key, input({ nonce: 1 })).value, a.value);
  assert.notEqual(generateToken(key, input({ label: "other" })).value, a.value);
  assert.notEqual(generateToken(otherKey, input({})).value, a.value);
});

test("token formats look like the credentials they imitate", () => {
  assert.match(generateToken(key, input({})).value, /^twk_[A-Za-z0-9]{32}$/);
  assert.match(generateToken(key, input({ style: "stripe" })).value, /^sk_live_[A-Za-z0-9]{24}$/);
  const aws = generateToken(key, input({ style: "aws" }));
  assert.match(aws.value, /^AKIA[A-Z2-7]{16}$/);
  assert.equal(aws.companions.AWS_SECRET_ACCESS_KEY?.length, 40);
  assert.match(generateToken(key, input({ type: "jwt" })).value, /^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+$/);
  assert.match(generateToken(key, input({ type: "env_secret" })).value, /^[A-Za-z0-9]{48}$/);
  for (const scheme of DB_SCHEMES) {
    const url = new URL(generateToken(key, input({ type: "db_url", scheme })).value);
    assert.equal(url.protocol, `${scheme}:`);
    assert.equal(url.hostname, "db.internal.example.com");
    assert.equal(url.password.length, 24);
  }
});

test("every type and style round-trips through verification and carries its id", () => {
  const cases: Partial<GenerateInput>[] = [
    ...API_KEY_STYLES.map((style) => ({ type: "api_key" as const, style })),
    { type: "jwt" },
    { type: "env_secret" },
    ...DB_SCHEMES.map((scheme) => ({ type: "db_url" as const, scheme })),
  ];
  for (const overrides of cases) {
    const token = generateToken(key, input(overrides));
    const verified = verifyToken(key, token.value);
    assert.ok(verified, `verify ${JSON.stringify(overrides)}`);
    assert.equal(verified.id, token.id);
    assert.equal(verifyToken(otherKey, token.value), null, "wrong key must not verify");
    for (const companion of Object.values(token.companions)) {
      assert.equal(scanForTokens(key, companion)[0]?.id, token.id);
    }
  }
});

test("tampered tokens fail verification", () => {
  const token = generateToken(key, input({ style: "stripe" })).value;
  const flipped = `${token.slice(0, -1)}${token.endsWith("A") ? "B" : "A"}`;
  assert.equal(verifyToken(key, flipped), null);
  const jwt = generateToken(key, input({ type: "jwt" })).value;
  assert.equal(verifyToken(key, `${jwt}x`), null);
});

test("labels never leak into the token", () => {
  const label = "super-secret-label-xyz";
  for (const type of ["api_key", "jwt", "db_url", "env_secret"] as const) {
    const token = generateToken(key, input({ type, label })).value;
    assert.ok(!token.includes(label));
    if (type === "jwt") {
      const payload = Buffer.from(token.split(".")[1] ?? "", "base64url").toString();
      assert.ok(!payload.includes(label));
    }
  }
});

test("scanForTokens finds tokens embedded in surrounding text and ignores look-alikes", () => {
  const stripe = generateToken(key, input({ style: "stripe" }));
  const jwt = generateToken(key, input({ type: "jwt" }));
  const db = generateToken(key, input({ type: "db_url" }));
  const text = [
    `STRIPE="${stripe.value}"`,
    `Authorization: Bearer ${jwt.value}`,
    `url: ${db.value}?sslmode=require`,
    "sk_live_AAAAAAAAAAAAAAAAAAAAAAAA",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
  ].join("\n");
  const ids = scanForTokens(key, text).map((t) => t.id).sort();
  assert.deepEqual(ids, [stripe.id, jwt.id, db.id].sort());
});
