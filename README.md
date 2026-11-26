# tripwire-tokens

Deterministic, verifiable honey-tokens and canary files, with a tripwire listener, drop-in middleware and a repository audit. No AI, no heavy dependencies: TypeScript on Node.js 20+ using only built-in modules at runtime.

Official repository: https://github.com/mo-dia-elhak/tripwire-tokens

## The problem

Most breaches are noticed weeks after the fact. A leaked repository, a compromised CI runner, a stolen laptop or a curious insider all end the same way: somebody finds a credential and tries it. Real credentials cannot tell you that, because using them looks like normal traffic.

A tripwire token is a fake credential that has no legitimate use. The moment anything touches it, you know, and you know which token, where it was planted and who touched it.

## How it works

1. **Generate.** `tripwire generate` derives a fake credential from a secret signing key, a label and a nonce. The same inputs always give the same token. Credentials imitate real shapes (Stripe-like keys, AWS-like key pairs, JWTs, database URLs, environment secrets) without containing your label.
2. **Verify.** Every token carries its own 10 character id and an HMAC-SHA256 tag (or, for JWTs, a real HS256 signature with the id in `jti`). Anything that holds the signing key can recognise a tripwire and recover its id without a registry lookup.
3. **Plant.** Put tokens in `.env.example` files, wikis, old branches, runbooks or decoy files from `tripwire canary`. Each token also has a canary URL.
4. **Detect.** Three ways to catch use:
   - the canary URL served by `tripwire listen` raises an alert when requested,
   - `createTripwireMiddleware` and `checkTripwire` inspect headers, URLs and bodies inside your own apps,
   - `POST /v1/check` lets log pipelines, WAFs and scripts report suspicious strings.
5. **Alert.** Each hit produces a structured alert (timestamp, token id, label, origin, source IP, user-agent, redacted headers, context) that is stored locally and sent to console, a JSON lines file and a signed webhook.
6. **Audit.** `tripwire audit` finds issued tokens that ended up in tracked files, untracked files, git history, shell history and common credential files.

## Install

The package is installed from source:

```bash
git clone https://github.com/mo-dia-elhak/tripwire-tokens.git
cd tripwire-tokens
npm install
npm run build
npm link        # makes the `tripwire` command available globally
```

Without `npm link`, run `node dist/src/cli.js` instead of `tripwire`.

## Quickstart

```bash
# 1. create the registry (holds the signing key, git-ignored automatically)
tripwire init

# 2. issue fake credentials
tripwire generate --label billing-service --type api_key --style stripe --origin "repo:billing/.env.example"
tripwire generate --label prod-postgres --type db_url --host pg.internal.example.com
tripwire generate --label ci-runner --type jwt
tripwire generate --label session --type env_secret --name SESSION_SECRET

# 3. start the receiver
tripwire listen --port 8787 --alert-file tripwire.alerts.jsonl

# 4. in another terminal: trigger a hit and read the alert
tripwire simulate <id-from-step-2>
curl -i http://127.0.0.1:8787/t/<id-from-step-2>
tripwire alerts

# 5. look for leaks in a project
tripwire audit --path ./my-project --history
```

To see the complete flow run on your machine with assertions, use `npm run example`.

## CLI reference

| Command | Purpose |
| --- | --- |
| `tripwire init` | Create `.tripwire/` with the signing key |
| `tripwire generate --label <text> [--type api_key\|jwt\|db_url\|env_secret]` | Issue a credential. Repeating the command returns the same token; add `--fresh` for a new one |
| `tripwire canary --kind env\|aws-credentials\|json\|csv --label <text> [--out <path>]` | Write a decoy file containing several tripwires and record where it was placed |
| `tripwire list` | List issued tripwires |
| `tripwire verify <token>` | Check a credential against the signing key |
| `tripwire listen` | Run the HTTP receiver |
| `tripwire simulate <id>` | Raise a manual alert to test your sinks end to end |
| `tripwire alerts [--limit n]` | Show stored alerts |
| `tripwire audit [--path dir] [--history] [--leak-spots] [--allow path]` | Search for leaked tripwires. Exits with 1 when unexpected occurrences are found |

Options for `generate`: `--style stripe|aws|generic` (api keys), `--scheme postgres|mysql|mongodb|redis` and `--host` (database URLs), `--name` (environment variable name), `--origin`, `--base-url`, `--raw` (print only the credential), `--json`.

Every command accepts `--dir` (also `TRIPWIRE_DIR`) and `--config`. Without `--config`, a `tripwire.config.json` in the working directory is used when present. A sample is in `examples/tripwire.config.example.json`. Precedence is flag, then environment variable, then config file, then default.

Exit codes: `0` success, `1` failure or unexpected audit findings, `2` usage error.

### Token formats

| Type | Example shape |
| --- | --- |
| `api_key`, `generic` | `twk_` plus 32 characters |
| `api_key`, `stripe` | `sk_live_` plus 24 characters |
| `api_key`, `aws` | `AKIA` plus 16 characters, with a matching 40 character secret as companion |
| `jwt` | Three part HS256 token with `iss`, `sub`, `aud`, `scope`, `iat`, `exp` and the tripwire id as `jti` |
| `db_url` | `postgres://svc_xxxx:<24 chars>@host:5432/app_production` (also mysql, mongodb, redis) |
| `env_secret` | 48 character secret to be used as `NAME=value` |

The label you pass is internal metadata. It is never written into a token.

## The receiver

`tripwire listen` serves:

| Route | Behaviour |
| --- | --- |
| `ANY /t/<id>` | Raises a `canary_url` alert and answers `401 {"error":"invalid_credentials"}`. Unknown ids get the same answer and raise nothing |
| `POST /v1/check` | Body `{"token": "<credential>", "input": <any JSON>, "context": {}}`. Returns `{"hit": boolean, "matches": []}` and raises a `token_presented` alert for each tripwire found |
| `GET /healthz` | Liveness probe |

Safety defaults: binds to `127.0.0.1`, 64 KiB body limit, 120 requests per minute per source IP, `X-Forwarded-For` ignored unless `--trust-proxy` is set, and an optional `--check-token` that protects `/v1/check`.

```bash
tripwire listen --host 0.0.0.0 --check-token "$CHECK_TOKEN" \
  --webhook https://hooks.example.com/tripwire --webhook-secret "$WEBHOOK_SECRET"
```

## Use it as a library

```ts
import { Tripwire, consoleSink, webhookSink, checkTripwire } from "tripwire-tokens";

const tripwire = new Tripwire({
  dir: ".tripwire",
  sinks: [consoleSink(), webhookSink("https://hooks.example.com/tripwire", { secret: process.env.WEBHOOK_SECRET })],
});
await tripwire.init();

const { record } = await tripwire.issue({ type: "api_key", style: "stripe", label: "billing-service" });
console.log(record.value);

// Anywhere you handle untrusted input: strings, buffers, nested objects and arrays are all inspected.
const alerts = await checkTripwire(tripwire, requestBody, {
  kind: "token_presented",
  context: { service: "billing" },
});
```

### Middleware

Works with Node's `http` server and any Connect-style framework such as Express. It scans every header value, the URL and the parsed body.

```ts
import { createTripwireMiddleware } from "tripwire-tokens";

app.use(
  createTripwireMiddleware({
    tripwire,
    action: "reject",              // answer 401 when a tripwire credential is presented; "continue" only alerts
    onHit: (alerts) => pager.notify(alerts),
    onError: (error) => logger.warn(error),   // inspection problems never take your app down (fail open)
  }),
);
```

A runnable version is in `examples/protect-an-app.mjs`.

### Verifying webhooks

Requests carry `X-Tripwire-Timestamp` and, when a secret is configured, `X-Tripwire-Signature: sha256=<hex>` computed over `<timestamp>.<raw body>` with HMAC-SHA256.

```ts
import { createHmac, timingSafeEqual } from "node:crypto";

function isAuthentic(rawBody: string, timestamp: string, signature: string, secret: string): boolean {
  const expected = `sha256=${createHmac("sha256", secret).update(`${timestamp}.${rawBody}`).digest("hex")}`;
  const a = Buffer.from(expected);
  const b = Buffer.from(signature);
  return a.length === b.length && timingSafeEqual(a, b) && Math.abs(Date.now() / 1000 - Number(timestamp)) < 300;
}
```

### Alert shape

```json
{
  "id": "al_41677b4ac268",
  "timestamp": "2026-11-25T23:05:44.377Z",
  "tokenId": "l3uqz32wzk",
  "label": "billing-service",
  "origin": "repo:billing/.env.example",
  "tokenType": "api_key",
  "tokenPreview": null,
  "trigger": "canary_url",
  "source": { "ip": "203.0.113.9", "forwardedFor": null },
  "request": {
    "method": "GET",
    "url": "/t/l3uqz32wzk",
    "userAgent": "Mozilla/5.0 (scanner)",
    "headers": { "host": "tripwire.example.com", "authorization": "[redacted]" }
  },
  "context": {}
}
```

Alerts never contain the full credential (only a masked preview), and credential-bearing headers and query string values are redacted before anything is stored or sent.

## Audit

`tripwire audit` reads git-tracked files (or walks the directory when there is no repository), skips binaries and files over 2 MB, and reports every occurrence of an issued tripwire with file, line and a masked token.

- `--history` also searches the whole git history, so a token that was committed and later deleted is still found.
- `--leak-spots` adds `.env*` files in the project and, in your home directory, shell histories, `.npmrc`, Docker, AWS and GitHub CLI credential files.
- Files written by `tripwire canary`, and paths passed with `--allow`, are reported as `expected` and do not affect the exit code. Everything else is a `LEAK` and makes the command exit with `1`.

Because the registry is deliberately kept out of git, a CI job needs access to it (for example restored from your secret store into `.tripwire/registry.json` before the step) and then runs `tripwire audit --history`.

## Storage and secrets

State lives in `.tripwire/registry.json`: the signing key, issued tripwires, placements and alerts (the latest 10,000). The directory is created with mode `0700`, the file with `0600`, a catch-all `.gitignore` is written inside it, and the repository `.gitignore` of this project excludes it as well. Writes are atomic and guarded by a lock file, so the CLI, the listener and your application can share one registry. Never commit this directory.

## Limits

- A tripwire only fires when something reaches a place you control: the canary URL, your middleware, your log pipeline or a `/v1/check` call. A fake database URL on its own does not call home.
- Detection by registry is a substring search over the issued values, which is comfortable for thousands of tripwires. Detection by signature works for any token produced with the same key.
- This tool adds a detection layer. It does not replace secret scanning, rotation or access control.

## Development

```bash
npm install
npm run lint        # eslint with typescript-eslint
npm run typecheck   # tsc --noEmit, strict mode
npm test            # build, then run the Node.js test runner
npm run example     # end-to-end demo with assertions
```

CI (`.github/workflows/ci.yml`) runs lint, typecheck, tests and the example on Node.js 20 and 22.

## License

tripwire-tokens is licensed under the **Business Source License 1.1** (see [LICENSE](LICENSE)).

- Licensor: Mohammed Dia Elhak
- Change Date: **2029-11-28**
- Change License: **MIT License**. On the Change Date this version becomes available under the MIT License.

**Free to use:** personal, educational, academic and hobby use, use by non-profit and educational institutions for their own purposes, and evaluation or testing for up to 60 days per organization per version in non-production environments. You may read, copy, modify and redistribute the source under the license terms.

**Commercial license required for:** production use by or for a for-profit organization, embedding or redistributing the software inside a commercial product or offering, and offering it to third parties as a hosted, managed or SaaS service.

For commercial licensing, enterprise terms or questions about whether your use is covered, contact **dia.elhak@engineer.com**. The text in [LICENSE](LICENSE) is the binding definition; this summary is for convenience only.

Source, issues and releases: https://github.com/mo-dia-elhak/tripwire-tokens

Security reports: see [SECURITY.md](SECURITY.md).

