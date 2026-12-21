"""Command-line interface for safedok, including zero-disk `safedok run -- <cmd>` memory injection."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .crypto import redact_secrets
from .mcp_server import SafedokMCPServer
from .server import run_server
from .store import Principal, SafedokError, VaultStore

DEFAULT_DATA_DIR = Path(os.environ.get("SAFEDOK_DATA_DIR", str(Path.home() / ".safedok")))


def _split_csv(val: Optional[str]) -> Optional[List[str]]:
    if val is None:
        return None
    parts = [p.strip() for p in val.split(",") if p.strip()]
    return parts


def _run_with_injected_env(
    store: VaultStore,
    command: List[str],
    *,
    mappings: List[Tuple[str, str]],
    principal: Principal,
    unlock_token: Optional[str] = None,
    totp_code: Optional[str] = None,
    inherit_env: bool = True,
) -> int:
    """Execute command with secrets injected strictly into child process memory (never written to disk).

    Stdout and stderr are streamed through zero-echo masking so accidental prints are redacted.
    """
    if not command:
        raise SafedokError("No command specified after `--`", 400, "missing_command")

    child_env = os.environ.copy() if inherit_env else {}
    secret_map: Dict[str, str] = {}
    for env_name, vault_key in mappings:
        val = store.reveal_secret(
            vault_key,
            principal,
            unlock_token=unlock_token,
            totp_code=totp_code,
        )
        child_env[env_name] = val
        secret_map[vault_key] = val

    proc = subprocess.Popen(
        command,
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    def _pump(src, dst) -> None:
        try:
            for line in src:
                dst.write(redact_secrets(line, secret_map))
                dst.flush()
        finally:
            src.close()

    t_out = threading.Thread(target=_pump, args=(proc.stdout, sys.stdout), daemon=True)
    t_err = threading.Thread(target=_pump, args=(proc.stderr, sys.stderr), daemon=True)
    t_out.start()
    t_err.start()
    rc = proc.wait()
    t_out.join()
    t_err.join()
    return rc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="safedok", description="Zero-disk, RBAC-gated shared encrypted vault.")
    p.add_argument("--data-dir", default=str(DEFAULT_DATA_DIR), help="Vault data directory (default: ~/.safedok)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_init = sub.add_parser("init", help="Initialize a new encrypted vault (0600 files)")
    sp_init.add_argument("--admin-actor", default="admin")
    sp_init.add_argument("--totp-account", default="admin@safedok")
    sp_init.add_argument("--force", action="store_true")

    sp_unlock = sub.add_parser("unlock", help="Exchange TOTP code for a short-TTL unlock token")
    sp_unlock.add_argument("--totp-code", required=True)

    sp_set = sub.add_parser("set", help="Store or update an encrypted secret")
    sp_set.add_argument("key")
    sp_set.add_argument("--stdin", action="store_true", help="Read secret value from stdin")
    sp_set.add_argument("--allowed-members", default=None, help="Comma-separated member IDs")
    sp_set.add_argument("--allowed-tags", default=None, help="Comma-separated role tags")
    sp_set.add_argument("--expires-at", default=None, help="ISO-8601 UTC expiry timestamp")
    sp_set.add_argument("--description", default="")
    sp_set.add_argument("--totp-code", default=None)
    sp_set.add_argument("--unlock-token", default=None)

    sp_get = sub.add_parser("get", help="Reveal a secret (requires TOTP unlock for admin)")
    sp_get.add_argument("key")
    sp_get.add_argument("--totp-code", default=None)
    sp_get.add_argument("--unlock-token", default=None)

    sp_run = sub.add_parser("run", help="Run a command with zero-disk memory env injection and zero-echo masking")
    sp_run.add_argument("--env", action="append", default=[], metavar="ENV_VAR=VAULT_KEY", help="Map env var to vault key")
    sp_run.add_argument("--member", default=None, help="Run as non-admin member principal")
    sp_run.add_argument("--tags", default=None, help="Comma-separated tags for member principal")
    sp_run.add_argument("--totp-code", default=None)
    sp_run.add_argument("--unlock-token", default=None)
    sp_run.add_argument("command", nargs=argparse.REMAINDER)

    sp_aud = sub.add_parser("audit", help="View recent zero-leak audit entries")
    sp_aud.add_argument("--limit", type=int, default=50)

    sub.add_parser("status", help="Show vault status summary")

    sp_exp = sub.add_parser("check-expiries", help="Check D-7 / D-1 secret expirations and send HMAC webhooks")
    sp_exp.add_argument("--dry-run", action="store_true")

    sp_srv = sub.add_parser("serve", help="Run safedok HTTP API server (loopback default)")
    sp_srv.add_argument("--host", default=os.environ.get("SAFEDOK_HOST", "127.0.0.1"))
    sp_srv.add_argument("--port", type=int, default=int(os.environ.get("SAFEDOK_PORT", "8787")))
    sp_srv.add_argument("--expiry-interval", type=int, default=3600)

    sp_mcp = sub.add_parser("mcp", help="Run safedok MCP server over stdio")
    sp_mcp.add_argument("--allow-unredacted", action="store_true")

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = VaultStore(args.data_dir)

    try:
        if args.cmd == "init":
            res = store.init(admin_actor=args.admin_actor, totp_account=args.totp_account, force=args.force)
            print(json.dumps(res, indent=2))
            return 0

        if args.cmd == "unlock":
            print(json.dumps(store.unlock(args.totp_code), indent=2))
            return 0

        if args.cmd == "set":
            val = sys.stdin.read().rstrip("\r\n") if args.stdin else getpass.getpass(f"Value for {args.key}: ")
            meta = store.set_secret(
                args.key,
                val,
                allowed_members=_split_csv(args.allowed_members),
                allowed_tags=_split_csv(args.allowed_tags),
                expires_at=args.expires_at,
                description=args.description,
                totp_code=args.totp_code or os.environ.get("SAFEDOK_TOTP_CODE"),
                unlock_token=args.unlock_token or os.environ.get("SAFEDOK_UNLOCK_TOKEN"),
            )
            print(json.dumps(meta, indent=2))
            return 0

        if args.cmd == "get":
            p = Principal(actor="admin", is_admin=True, tags=("admin",), via="cli")
            val = store.reveal_secret(
                args.key,
                p,
                totp_code=args.totp_code or os.environ.get("SAFEDOK_TOTP_CODE"),
                unlock_token=args.unlock_token or os.environ.get("SAFEDOK_UNLOCK_TOKEN"),
            )
            print(val)
            return 0

        if args.cmd == "run":
            cmd = list(args.command)
            if cmd and cmd[0] == "--":
                cmd = cmd[1:]
            mappings: List[Tuple[str, str]] = []
            for item in args.env:
                if "=" not in item:
                    raise SafedokError(f"Invalid --env mapping: {item!r} (expected ENV_VAR=VAULT_KEY)", 400)
                env_name, vault_key = item.split("=", 1)
                mappings.append((env_name.strip(), vault_key.strip()))
            if args.member:
                p = Principal(actor=args.member, is_admin=False, tags=tuple(_split_csv(args.tags) or ()), via="cli")
            else:
                p = Principal(actor="admin", is_admin=True, tags=("admin",), via="cli")
            return _run_with_injected_env(
                store,
                cmd,
                mappings=mappings,
                principal=p,
                totp_code=args.totp_code or os.environ.get("SAFEDOK_TOTP_CODE"),
                unlock_token=args.unlock_token or os.environ.get("SAFEDOK_UNLOCK_TOKEN"),
            )

        if args.cmd == "audit":
            print(json.dumps(store.read_audit(limit=args.limit), indent=2))
            return 0

        if args.cmd == "status":
            print(json.dumps(store.status(), indent=2))
            return 0

        if args.cmd == "check-expiries":
            print(json.dumps(store.check_expiries(dry_run=args.dry_run), indent=2))
            return 0

        if args.cmd == "serve":
            run_server(store, host=args.host, port=args.port, expiry_check_interval_seconds=args.expiry_interval)
            return 0

        if args.cmd == "mcp":
            SafedokMCPServer(store, allow_unredacted=args.allow_unredacted).serve_stdio()
            return 0

        return 1
    except SafedokError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
