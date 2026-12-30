# Security Policy — `safedok`

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Sysruna/safedok/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Sysruna/safedok)

## Reporting a vulnerability

Open a **private security advisory** on GitHub (Security → Advisories → Report a vulnerability).
Do not open a public issue or place exploit details in a pull request description.

Include version or commit SHA, affected interface (CLI, HTTP API, or MCP), configuration,
reproduction steps, actual behavior, and expected behavior.

| Stage | Target |
|---|---|
| Acknowledgement | 3 days |
| Triage and severity | 10 days |
| Fix or mitigation in `main` | 30 days (critical), 90 days (others) |
| Coordinated public disclosure | with the reporter, after a fix is available |

## Security guarantees

- **Envelope AES-256-GCM:** master key wraps a per-vault DEK; each entry uses a unique 12-byte nonce
  and key-bound AAD.
- **Fail-closed RBAC & auth:** missing/empty ACLs, expired secrets, invalid tokens, and unconfigured
  `UFQ-ID` headers are unconditionally denied (`401`/`403`).
- **TOTP 2FA unlock:** admin reveal, write, rotate, delete, and audit read enforce RFC 6238 TOTP
  with replay protection, short-TTL sessions, and sliding-window rate limiting.
- **Zero-disk execution & zero-echo logging:** `safedok run` injects secrets solely into child
  process memory and redacts stdout/stderr. `audit.jsonl` never stores secret values, tokens, or TOTP seeds.
- **Constant-time comparisons & `0600` files:** all credential checks use `hmac.compare_digest` and
  all sensitive local files are created atomically with `0600` permissions.

## In scope

- Plaintext secret, token, master key, DEK, or TOTP seed leakage in logs, errors, responses, or disk.
- RBAC bypass, TOTP replay/bypass, timing side-channels, or rate-limit evasion.
- Nonce reuse or improper AAD verification in AES-256-GCM envelope handling.
- MCP tool exposing unredacted secret values by default.

## Out of scope

- An already-compromised host or root attacker reading process memory or host key material.
- Operator misconfiguration exposing the HTTP API without TLS/reverse proxy to the public internet.

## Supported versions

| Version | Supported |
|---|---|
| `main` (`v0.1.x`) | yes |
