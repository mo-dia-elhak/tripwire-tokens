# Security policy

## Reporting a vulnerability

Please report security issues privately by email to dia.elhak@engineer.com. Do not open a public issue for a vulnerability. You will receive an acknowledgement within a few days.

## Handling of secrets

- The registry (`.tripwire/registry.json`) contains the signing key and every issued tripwire. Treat it like a secret. It is created with file mode `0600` and the directory ships with a catch-all `.gitignore`.
- Anyone holding the signing key can recognise your tripwires. Anyone who can write to the registry can silence them.
- Generated credentials are fake and cannot authenticate anywhere. They are designed to be indistinguishable from real ones only by shape, never by function.
- Alerts store a masked preview of the credential, never the full value, and replace `Authorization`, `Cookie`, `X-Api-Key` and similar headers with `[redacted]`. Query string values are dropped from recorded URLs.

## Deployment notes

- `tripwire listen` binds to `127.0.0.1` by default. When exposing it, put it behind TLS and set `--check-token` so that only your own systems can post to `/v1/check`.
- Use `--trust-proxy` only when the listener sits behind a reverse proxy you control, otherwise `X-Forwarded-For` can be spoofed.
- Sign webhooks with `--webhook-secret` and verify `X-Tripwire-Signature` on the receiving side.
