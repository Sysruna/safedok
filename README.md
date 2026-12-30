<p align="center">
  <img src="./assets/banner.svg" alt="safedok — Zero-Disk RBAC Encrypted Vault" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sysruna/safedok/actions/workflows/ci.yml"><img src="https://github.com/Sysruna/safedok/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Sysruna/safedok/releases/tag/v0.2.2"><img src="https://img.shields.io/badge/Release-v0.2.2-6366f1?style=flat-square" alt="Release v0.2.2" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-3b82f6?style=flat-square" alt="Apache-2.0" /></a>
  <a href="./llms.txt"><img src="https://img.shields.io/badge/AI%20Index-llms.txt-22d3ee?style=flat-square" alt="llms.txt" /></a>
  <a href="https://www.sysruna.com/oss/safedok"><img src="https://img.shields.io/badge/Portal-sysruna.com%2Foss%2Fsafedok-0ea5e9?style=flat-square" alt="Portal" /></a>
</p>

# safedok

[Korean (`README.ko.md`)](./README.ko.md) · [Agent Spec (`llms.txt`)](./llms.txt) · [Full Context (`llms-full.txt`)](./llms-full.txt) · [Showcase](https://www.sysruna.com/oss/safedok)

> **Self-hosted, zero-disk, RBAC-gated shared encrypted vault for multi-agent teams** — AES-256-GCM envelope encryption, TOTP 2FA unlock, UFQ-ID auth hooks, D-7 / D-1 expiry webhooks, zero-echo `safedok run`, and MCP/HTTP delivery.

[![CI](https://github.com/Sysruna/safedok/actions/workflows/ci.yml/badge.svg)](https://github.com/Sysruna/safedok/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

## Why `safedok`?

Multi-agent teams often fall into the trap of dropping `.env` files on disk, pasting tokens into chat transcripts, or granting every agent blanket access to shared credentials. `safedok` gives your team a minimal, auditable, self-hosted vault designed specifically for AI agent workflows:

- **Envelope AES-256-GCM at rest**: Master key wraps a per-vault Data Encryption Key (DEK); every secret is encrypted with a unique 12-byte random nonce and key-bound AAD.
- **Fail-closed per-entry RBAC**: Every secret declares `allowedMembers` and `allowedTags`. Empty or mismatched ACLs are unconditionally denied (`403`).
- **TOTP 2FA unlock (RFC 6238)**: Admin reveal, write, rotate, delete, and audit read require a valid TOTP code or short-TTL unlock session (`300s` default) with replay protection and rate limiting.
- **Zero-disk `safedok run -- <cmd>`**: Secrets are injected strictly into child process environment memory — never written to `.env` or temp files — and stdout/stderr are streamed through zero-echo masking (`[REDACTED:<key>]`).
- **D-7 / D-1 expiry webhooks**: Tracks ISO-8601 `expiresAt` timestamps and dispatches deduplicated HMAC-SHA256 signed webhooks (`X-Safedok-Signature`) to Slack, Discord, or hub feeds.
- **Zero-leak audit log (`audit.jsonl`)**: Records actor, action, key, decision, status, and reason. Plaintext secrets, tokens, and TOTP seeds are never written to logs, errors, or metadata responses.
- **MCP + HTTP delivery**: Zero-dependency JSON-RPC 2.0 MCP stdio server (`redactPreview: true` by default) and loopback-first HTTP API with `Cache-Control: no-store`.
- **Hardened local storage**: Config, key, vault, webhook state, and audit files are atomically created with `0600` permissions. All token comparisons use `hmac.compare_digest`.

## Architecture Boundaries (Sysruna Ecosystem)

`safedok` owns persistent encrypted shared vault storage and zero-disk injection — without duplicating sibling specifications:

| Component | Owned By | Integration Contract |
|---|---|---|
| Persistent AES-256-GCM CRUD, RBAC, TOTP unlock, `safedok run`, expiry webhooks, audit log | **`Sysruna/safedok`** | Primary runtime & CLI/HTTP/MCP |
| Cryptographic identity & rotating session verification | [`Sysruna/ufq-id`](https://github.com/Sysruna/ufq-id) | `X-UFQ-Session` / `X-UFQ-ID` verifier hook (`SAFEDOK_UFQ_VERIFY_URL`) |
| Role & JIT delegation contracts (optional) | [`Sysruna/rolemd`](https://github.com/Sysruna/rolemd), [`Sysruna/vestmd`](https://github.com/Sysruna/vestmd) | Compatible with `allowedMembers` / `allowedTags` grants |
| `{{vault:<key>}}` reference syntax & zero-echo masking | [`Sysruna/fromfive`](https://github.com/Sysruna/fromfive) | Supported in `resolve` API and `safedok_resolve_ref` MCP tool |
| Browser/UI output sanitization patterns | [`Sysruna/leowser`](https://github.com/Sysruna/leowser) | Complementary redaction across agent egress |
| One-shot ephemeral secret delivery | [`Sysruna/syncdok`](https://github.com/Sysruna/syncdok) | Kept separate from persistent vault CRUD |
| Non-custodial agent relay protocol | [`Sysruna/vroker`](https://github.com/Sysruna/vroker) | Kept strictly non-custodial (zero vault logic mixed in) |

## Quickstart

```bash
pip install -r requirements.txt
pip install --no-deps -e .

# 1. Initialize vault (creates 0600 files under ~/.safedok)
safedok init

# 2. Unlock with your authenticator app TOTP code
safedok unlock --totp-code 123456

# 3. Store a secret (reads from stdin to keep it out of shell history)
printf '%s' "$MY_SECRET" | safedok set openai/api_key \
  --stdin \
  --allowed-members researcher,builder \
  --allowed-tags prod \
  --expires-at 2027-01-15T00:00:00Z \
  --unlock-token "$SAFEDOK_UNLOCK_TOKEN"

# 4. Zero-disk execution with automatic stdout/stderr redaction
safedok run --env OPENAI_API_KEY=openai/api_key --member researcher -- python3 app.py

# 5. Inspect audit log & expiry alerts
safedok audit --limit 20
safedok check-expiries --dry-run
```

## HTTP API & MCP Server

```bash
# Start HTTP API (loopback default: 127.0.0.1:8787)
safedok serve --host 127.0.0.1 --port 8787

# Start MCP stdio server (redactPreview=true enforced by default)
safedok mcp
```

### HTTP Endpoints

| Method & Path | Auth | Notes |
|---|---|---|
| `GET /health` | None | Liveness probe |
| `GET /v1/status` | Bearer / UFQ-ID | Vault count, expiry summary, unlock state |
| `POST /v1/unlock` | Admin + TOTP | Issues short-TTL `unlockToken` (rate-limited) |
| `POST /v1/lock` | Admin | Revokes active `unlockToken` |
| `GET /v1/secrets` | Bearer / UFQ-ID | Metadata only, filtered by RBAC |
| `PUT /v1/secrets/<key>` | Admin + TOTP | Create/update encrypted secret |
| `POST /v1/secrets/<key>/rotate` | Admin + TOTP | Rotate secret value & increment version |
| `DELETE /v1/secrets/<key>` | Admin + TOTP | Delete secret |
| `POST /v1/secrets/<key>/reveal` | RBAC (+ TOTP for admin) | Decrypt value (`Cache-Control: no-store`, rate-limited) |
| `POST /v1/secrets/resolve` | RBAC | Resolve `{{vault:<key>}}` (`redactPreview: true` default) |
| `GET /v1/audit` | Admin + TOTP | Recent sanitized audit events |
| `POST /v1/webhooks/check` | Admin | Scan D-7 / D-1 expiries & send HMAC webhooks |

### MCP Tools

- `safedok_status` — vault summary (no values)
- `safedok_list` — RBAC-filtered secret metadata
- `safedok_resolve_ref` — resolves `{{vault:<key>}}` handles (`redactPreview: true` enforced by default; unredacted output requires explicit trusted opt-in)
- `safedok_expiries` — upcoming D-7 / D-1 / expired alerts (dry-run, no values)

## Docker

```bash
cp .env.example .env
# Edit .env with a 32-byte base64 SAFEDOK_MASTER_KEY
docker compose -f docker-compose.example.yml up --build
```

The container runs as non-root (`uid 1000`), binds to `127.0.0.1:8787`, mounts a read-only root filesystem, and drops all Linux capabilities.

## Development & Tests

```bash
python3 -m py_compile safedok/*.py tests/*.py
python3 -m unittest discover -s tests -v
```

Tests verify:
- Envelope AES-256-GCM roundtrip, unique nonces, and AAD binding
- `0600` file permissions on vault state
- TOTP replay protection, short-TTL expiry, and rate limiting
- Fail-closed RBAC (`allowedMembers` / `allowedTags`) and zero-leak `audit.jsonl`
- Zero-disk `safedok run` injection and stdout/stderr zero-echo masking
- D-7 / D-1 HMAC-SHA256 webhook delivery and deduplication
- MCP default-redacted reference resolution and HTTP `X-UFQ-Session` / `X-UFQ-ID` fail-closed hook

## License

Licensed under the [Apache License 2.0](LICENSE).

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->
