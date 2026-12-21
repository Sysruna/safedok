"""Core safedok vault store: envelope encryption, fail-closed RBAC, TOTP sessions, audit, webhooks."""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .crypto import (
    b64e,
    decrypt_bytes,
    encrypt_bytes,
    generate_key,
    generate_token,
    hmac_sha256_hex,
    load_master_key,
    mask_preview,
    sha256_hex,
    timing_safe_equal,
    unwrap_dek,
    wrap_dek,
    write_private_file,
)
from .totp import generate_totp_secret, provisioning_uri, verify_totp

KEY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-/]{0,127}$")
VAULT_REF_RE = re.compile(r"\{\{vault:([A-Za-z0-9][A-Za-z0-9_.\-/]{0,127})\}\}")


class SafedokError(Exception):
    def __init__(self, message: str, status: int = 400, code: str = "bad_request"):
        super().__init__(message)
        self.status = status
        self.code = code


class RateLimiter:
    """Thread-safe sliding window rate limiter."""

    def __init__(self, max_events: int = 10, window_seconds: int = 60):
        self.max_events = max_events
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, bucket: str, now: Optional[float] = None) -> bool:
        ts = time.monotonic() if now is None else now
        with self._lock:
            q = self._buckets[bucket]
            cutoff = ts - self.window_seconds
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_events:
                return False
            q.append(ts)
            return True


@dataclass
class Principal:
    actor: str
    is_admin: bool = False
    tags: Tuple[str, ...] = ()
    ufq_id: Optional[str] = None
    via: str = "token"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def default_webhook_sender(url: str, payload_bytes: bytes, headers: Dict[str, str]) -> int:
    req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return int(resp.status)


class VaultStore:
    """Thread-safe encrypted vault with RBAC, TOTP unlock TTL, audit log, and expiry webhooks."""

    def __init__(
        self,
        data_dir: str | Path,
        *,
        unlock_ttl_seconds: int = 300,
        rate_limit_max: int = 10,
        rate_limit_window: int = 60,
        require_totp_for_admin: bool = True,
        webhook_url: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        webhook_sender: Optional[Callable[[str, bytes, Dict[str, str]], int]] = None,
        ufq_verifier: Optional[Callable[[str, str], Optional[Principal]]] = None,
        clock: Callable[[], float] = time.time,
    ):
        self.data_dir = Path(data_dir)
        self.key_path = self.data_dir / "master.key"
        self.config_path = self.data_dir / "config.json"
        self.vault_path = self.data_dir / "vault.enc.json"
        self.audit_path = self.data_dir / "audit.jsonl"
        self.webhook_state_path = self.data_dir / "webhook_state.json"

        self.unlock_ttl_seconds = unlock_ttl_seconds
        self.require_totp_for_admin = require_totp_for_admin
        self.webhook_url = (webhook_url or os.environ.get("SAFEDOK_WEBHOOK_URL", "")).strip() or None
        self.webhook_secret = (webhook_secret or os.environ.get("SAFEDOK_WEBHOOK_SECRET", "")).strip() or None
        self.webhook_sender = webhook_sender or default_webhook_sender
        self.ufq_verifier = ufq_verifier
        self.clock = clock

        self._lock = threading.RLock()
        self.unlock_limiter = RateLimiter(max_events=rate_limit_max, window_seconds=rate_limit_window)
        self.reveal_limiter = RateLimiter(max_events=max(rate_limit_max, 20), window_seconds=rate_limit_window)
        # In-memory short-TTL unlock sessions: sha256(token) -> {actor, expires_at}
        self._unlock_sessions: Dict[str, Dict[str, Any]] = {}

    @property
    def is_initialized(self) -> bool:
        return self.config_path.exists() and self.vault_path.exists()

    def init(
        self,
        *,
        admin_actor: str = "admin",
        totp_account: str = "admin@safedok",
        force: bool = False,
        master_key: Optional[bytes] = None,
    ) -> Dict[str, str]:
        """Initialize a new encrypted vault. Returns one-time bootstrap secrets to save securely."""
        with self._lock:
            if self.is_initialized and not force:
                raise SafedokError("Vault already initialized (pass force=True to reinitialize)", 409, "exists")

            self.data_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.data_dir, 0o700)
            except OSError:
                pass

            if master_key is not None:
                mk = master_key
            elif os.environ.get("SAFEDOK_MASTER_KEY", "").strip():
                mk = load_master_key()
            else:
                mk = generate_key()
                write_private_file(self.key_path, b64e(mk) + "\n")

            dek = generate_key()
            wrapped_dek = wrap_dek(mk, dek)
            admin_token = f"sdk_adm_{generate_token(24)}"
            totp_secret = generate_totp_secret()
            totp_env = encrypt_bytes(dek, totp_secret.encode("utf-8"), aad=b"safedok:totp:v1")

            config = {
                "version": 1,
                "createdAt": _utc_now_iso(),
                "adminActor": admin_actor,
                "adminTokenHash": sha256_hex(admin_token),
                "wrappedDek": wrapped_dek,
                "totpEnvelope": totp_env,
                "totpLastCounter": None,
                "members": {},
            }
            vault = {"version": 1, "updatedAt": _utc_now_iso(), "entries": {}}

            write_private_file(self.config_path, json.dumps(config, indent=2) + "\n")
            write_private_file(self.vault_path, json.dumps(vault, indent=2) + "\n")
            write_private_file(self.webhook_state_path, json.dumps({"sent": {}}, indent=2) + "\n")
            if not self.audit_path.exists():
                write_private_file(self.audit_path, "")

            self._audit(admin_actor, "vault.init", "*", "allow", 200, "initialized")
            return {
                "adminToken": admin_token,
                "totpSecret": totp_secret,
                "otpauthUri": provisioning_uri(totp_secret, totp_account),
                "dataDir": str(self.data_dir),
            }

    def _load_config(self) -> Dict[str, Any]:
        if not self.config_path.exists():
            raise SafedokError("Vault not initialized", 500, "not_initialized")
        return json.loads(self.config_path.read_text(encoding="utf-8"))

    def _save_config(self, config: Dict[str, Any]) -> None:
        write_private_file(self.config_path, json.dumps(config, indent=2) + "\n")

    def _load_vault(self) -> Dict[str, Any]:
        if not self.vault_path.exists():
            raise SafedokError("Vault not initialized", 500, "not_initialized")
        return json.loads(self.vault_path.read_text(encoding="utf-8"))

    def _save_vault(self, vault: Dict[str, Any]) -> None:
        vault["updatedAt"] = _utc_now_iso()
        write_private_file(self.vault_path, json.dumps(vault, indent=2) + "\n")

    def _get_dek(self, config: Optional[Dict[str, Any]] = None) -> bytes:
        cfg = config or self._load_config()
        mk = load_master_key(self.key_path if self.key_path.exists() else None)
        return unwrap_dek(mk, cfg["wrappedDek"])

    def _audit(
        self,
        actor: str,
        action: str,
        key: str,
        decision: str,
        status: int,
        reason: str = "",
        request_id: Optional[str] = None,
    ) -> None:
        # Strict zero-leak rule: never accept or serialize secret values, tokens, or TOTP seeds.
        safe_reason = str(reason)[:160].replace("\n", " ")
        rec = {
            "ts": _utc_now_iso(),
            "requestId": request_id or uuid.uuid4().hex[:12],
            "actor": str(actor)[:64],
            "action": str(action)[:48],
            "key": str(key)[:128],
            "decision": decision,
            "status": status,
            "reason": safe_reason,
        }
        line = json.dumps(rec, ensure_ascii=True) + "\n"
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        fd = os.open(str(self.audit_path), flags, 0o600)
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line)
        finally:
            try:
                os.chmod(self.audit_path, 0o600)
            except OSError:
                pass

    def register_member(
        self,
        member_id: str,
        tags: Optional[List[str]] = None,
        *,
        unlock_token: Optional[str] = None,
        totp_code: Optional[str] = None,
    ) -> str:
        """Register a non-admin member/agent and return its one-time Bearer token."""
        with self._lock:
            self._require_unlock(unlock_token=unlock_token, totp_code=totp_code, actor="admin", action="member.register", key=member_id)
            cfg = self._load_config()
            token = f"sdk_mbr_{generate_token(24)}"
            cfg.setdefault("members", {})[member_id] = {
                "tokenHash": sha256_hex(token),
                "tags": sorted(set(tags or [])),
                "createdAt": _utc_now_iso(),
            }
            self._save_config(cfg)
            self._audit("admin", "member.register", member_id, "allow", 200, "registered")
            return token

    def authenticate_token(self, token: str) -> Optional[Principal]:
        if not token:
            return None
        cfg = self._load_config()
        presented = sha256_hex(token)
        if timing_safe_equal(presented, cfg["adminTokenHash"]):
            return Principal(actor=cfg.get("adminActor", "admin"), is_admin=True, tags=("admin",), via="token")
        for member_id, meta in (cfg.get("members") or {}).items():
            if timing_safe_equal(presented, meta.get("tokenHash", "")):
                return Principal(
                    actor=member_id,
                    is_admin=False,
                    tags=tuple(meta.get("tags") or ()),
                    via="token",
                )
        return None

    def authenticate_headers(self, headers: Dict[str, str]) -> Optional[Principal]:
        """Authenticate via Authorization Bearer token or optional Sysruna/ufq-id headers."""
        norm = {k.lower(): v.strip() for k, v in headers.items()}
        ufq_session = norm.get("x-ufq-session", "")
        ufq_id = norm.get("x-ufq-id", "")
        if ufq_session or ufq_id:
            if self.ufq_verifier is not None:
                return self.ufq_verifier(ufq_session, ufq_id)
            verify_url = os.environ.get("SAFEDOK_UFQ_VERIFY_URL", "").strip()
            if verify_url:
                return self._verify_ufq_remote(verify_url, ufq_session, ufq_id)
            # Fail-closed when UFQ headers are presented without a configured verifier
            return None
        auth = norm.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return self.authenticate_token(auth[7:].strip())
        return None

    def _verify_ufq_remote(self, verify_url: str, session_hdr: str, ufq_id_hdr: str) -> Optional[Principal]:
        if not session_hdr or not ufq_id_hdr:
            return None
        payload = json.dumps({"ufqId": ufq_id_hdr, "session": session_hdr}).encode("utf-8")
        req = urllib.request.Request(
            verify_url,
            data=payload,
            headers={"Content-Type": "application/json", "X-UFQ-ID": ufq_id_hdr, "X-UFQ-Session": session_hdr},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                if resp.status != 200:
                    return None
                data = json.loads(resp.read().decode("utf-8"))
                if not data.get("valid"):
                    return None
                return Principal(
                    actor=str(data.get("actor") or ufq_id_hdr),
                    is_admin=bool(data.get("isAdmin", False)),
                    tags=tuple(data.get("tags") or ()),
                    ufq_id=ufq_id_hdr,
                    via="ufq-id",
                )
        except Exception:
            return None

    def _verify_totp_internal(self, code: str, actor: str, action: str, key: str) -> None:
        if not self.unlock_limiter.check(f"totp:{actor}"):
            self._audit(actor, action, key, "deny", 429, "rate_limited")
            raise SafedokError("Too many TOTP attempts", 429, "rate_limited")
        cfg = self._load_config()
        dek = self._get_dek(cfg)
        totp_secret = decrypt_bytes(dek, cfg["totpEnvelope"], aad=b"safedok:totp:v1").decode("utf-8")
        ok, counter = verify_totp(
            totp_secret,
            code,
            timestamp=self.clock(),
            last_counter=cfg.get("totpLastCounter"),
        )
        if not ok or counter is None:
            self._audit(actor, action, key, "deny", 401, "invalid_totp")
            raise SafedokError("Invalid or replayed TOTP code", 401, "invalid_totp")
        cfg["totpLastCounter"] = counter
        self._save_config(cfg)

    def unlock(self, totp_code: str, *, actor: str = "admin") -> Dict[str, Any]:
        """Exchange a valid TOTP code for a short-TTL unlock session token."""
        with self._lock:
            self._verify_totp_internal(totp_code, actor, "vault.unlock", "*")
            self._prune_sessions()
            token = f"sdk_unl_{generate_token(24)}"
            expires_at = self.clock() + self.unlock_ttl_seconds
            self._unlock_sessions[sha256_hex(token)] = {
                "actor": actor,
                "expiresAt": expires_at,
            }
            self._audit(actor, "vault.unlock", "*", "allow", 200, f"ttl={self.unlock_ttl_seconds}s")
            return {
                "unlockToken": token,
                "expiresAt": datetime.fromtimestamp(expires_at, tz=timezone.utc)
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z"),
                "ttlSeconds": self.unlock_ttl_seconds,
            }

    def lock(self, unlock_token: str, *, actor: str = "admin") -> bool:
        with self._lock:
            h = sha256_hex(unlock_token) if unlock_token else ""
            removed = False
            for k in list(self._unlock_sessions.keys()):
                if timing_safe_equal(k, h):
                    del self._unlock_sessions[k]
                    removed = True
            self._audit(actor, "vault.lock", "*", "allow", 200, "locked" if removed else "noop")
            return removed

    def _prune_sessions(self) -> None:
        now = self.clock()
        expired = [k for k, v in self._unlock_sessions.items() if v["expiresAt"] <= now]
        for k in expired:
            del self._unlock_sessions[k]

    def is_unlock_valid(self, unlock_token: Optional[str]) -> bool:
        if not unlock_token:
            return False
        with self._lock:
            self._prune_sessions()
            h = sha256_hex(unlock_token)
            for k, v in self._unlock_sessions.items():
                if timing_safe_equal(k, h) and v["expiresAt"] > self.clock():
                    return True
            return False

    def _require_unlock(
        self,
        *,
        unlock_token: Optional[str],
        totp_code: Optional[str],
        actor: str,
        action: str,
        key: str,
    ) -> None:
        if not self.require_totp_for_admin:
            return
        if unlock_token and self.is_unlock_valid(unlock_token):
            return
        if totp_code:
            self._verify_totp_internal(totp_code, actor, action, key)
            return
        self._audit(actor, action, key, "deny", 403, "totp_unlock_required")
        raise SafedokError("TOTP 2FA unlock session or code required", 403, "totp_unlock_required")

    @staticmethod
    def _validate_key(key: str) -> None:
        if not KEY_NAME_RE.match(key or ""):
            raise SafedokError(f"Invalid secret key name: {key!r}", 400, "invalid_key")

    @staticmethod
    def _is_entry_expired(entry: Dict[str, Any], now_ts: float) -> bool:
        exp = _parse_iso(entry.get("expiresAt"))
        if exp is None:
            return False
        return exp.timestamp() <= now_ts

    def _authorize_entry(self, entry: Dict[str, Any], principal: Principal) -> Tuple[bool, str]:
        """Fail-closed RBAC evaluation on allowedMembers and allowedTags."""
        if principal.is_admin:
            return True, "admin"
        allowed_members = entry.get("allowedMembers") or []
        allowed_tags = entry.get("allowedTags") or []
        if not allowed_members and not allowed_tags:
            return False, "no_acl_grants"
        if "*" in allowed_members or principal.actor in allowed_members:
            return True, "allowed_member"
        if any(t in allowed_tags for t in principal.tags):
            return True, "allowed_tag"
        return False, "acl_denied"

    def set_secret(
        self,
        key: str,
        value: str,
        *,
        principal: Optional[Principal] = None,
        allowed_members: Optional[List[str]] = None,
        allowed_tags: Optional[List[str]] = None,
        expires_at: Optional[str] = None,
        description: str = "",
        unlock_token: Optional[str] = None,
        totp_code: Optional[str] = None,
        action: str = "secret.set",
    ) -> Dict[str, Any]:
        self._validate_key(key)
        actor = principal.actor if principal else "admin"
        if principal is not None and not principal.is_admin:
            self._audit(actor, action, key, "deny", 403, "admin_required")
            raise SafedokError("Admin privilege required", 403, "forbidden")
        if expires_at:
            _parse_iso(expires_at)  # validate format

        with self._lock:
            self._require_unlock(unlock_token=unlock_token, totp_code=totp_code, actor=actor, action=action, key=key)
            cfg = self._load_config()
            dek = self._get_dek(cfg)
            vault = self._load_vault()
            existing = vault["entries"].get(key)
            env = encrypt_bytes(dek, value.encode("utf-8"), aad=f"safedok:secret:{key}".encode("utf-8"))
            now_iso = _utc_now_iso()
            version = int(existing["version"]) + 1 if existing else 1
            entry = {
                "key": key,
                "envelope": env,
                "version": version,
                "allowedMembers": sorted(set(allowed_members if allowed_members is not None else (existing or {}).get("allowedMembers", []))),
                "allowedTags": sorted(set(allowed_tags if allowed_tags is not None else (existing or {}).get("allowedTags", []))),
                "expiresAt": expires_at if expires_at is not None else (existing or {}).get("expiresAt"),
                "description": description if description != "" else (existing or {}).get("description", ""),
                "createdAt": (existing or {}).get("createdAt", now_iso),
                "updatedAt": now_iso,
            }
            vault["entries"][key] = entry
            self._save_vault(vault)
            self._audit(actor, action, key, "allow", 200, f"v{version}")
            return self._public_meta(entry)

    def delete_secret(
        self,
        key: str,
        *,
        principal: Optional[Principal] = None,
        unlock_token: Optional[str] = None,
        totp_code: Optional[str] = None,
    ) -> bool:
        self._validate_key(key)
        actor = principal.actor if principal else "admin"
        if principal is not None and not principal.is_admin:
            self._audit(actor, "secret.delete", key, "deny", 403, "admin_required")
            raise SafedokError("Admin privilege required", 403, "forbidden")
        with self._lock:
            self._require_unlock(unlock_token=unlock_token, totp_code=totp_code, actor=actor, action="secret.delete", key=key)
            vault = self._load_vault()
            if key not in vault["entries"]:
                self._audit(actor, "secret.delete", key, "deny", 404, "not_found")
                return False
            del vault["entries"][key]
            self._save_vault(vault)
            self._audit(actor, "secret.delete", key, "allow", 200, "deleted")
            return True

    def _public_meta(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        now_ts = self.clock()
        exp = _parse_iso(entry.get("expiresAt"))
        days_rem: Optional[float] = None
        expired = False
        if exp is not None:
            days_rem = round((exp.timestamp() - now_ts) / 86400.0, 2)
            expired = exp.timestamp() <= now_ts
        return {
            "key": entry["key"],
            "version": entry.get("version", 1),
            "allowedMembers": entry.get("allowedMembers", []),
            "allowedTags": entry.get("allowedTags", []),
            "expiresAt": entry.get("expiresAt"),
            "daysRemaining": days_rem,
            "expired": expired,
            "description": entry.get("description", ""),
            "createdAt": entry.get("createdAt"),
            "updatedAt": entry.get("updatedAt"),
            "ref": f"{{{{vault:{entry['key']}}}}}",
        }

    def list_secrets(self, principal: Principal) -> List[Dict[str, Any]]:
        """List metadata only (never secret values) filtered by RBAC."""
        with self._lock:
            vault = self._load_vault()
            out: List[Dict[str, Any]] = []
            for entry in vault["entries"].values():
                ok, _ = self._authorize_entry(entry, principal)
                if ok:
                    out.append(self._public_meta(entry))
            out.sort(key=lambda item: item["key"])
            return out

    def reveal_secret(
        self,
        key: str,
        principal: Principal,
        *,
        unlock_token: Optional[str] = None,
        totp_code: Optional[str] = None,
        enforce_totp_for_member: bool = False,
    ) -> str:
        """Decrypt and return a secret value after fail-closed RBAC, expiry, rate limit, and TOTP checks."""
        self._validate_key(key)
        if not self.reveal_limiter.check(f"reveal:{principal.actor}"):
            self._audit(principal.actor, "secret.reveal", key, "deny", 429, "rate_limited")
            raise SafedokError("Too many reveal requests", 429, "rate_limited")

        with self._lock:
            vault = self._load_vault()
            entry = vault["entries"].get(key)
            if not entry:
                self._audit(principal.actor, "secret.reveal", key, "deny", 404, "not_found")
                raise SafedokError("Secret not found", 404, "not_found")
            ok, reason = self._authorize_entry(entry, principal)
            if not ok:
                self._audit(principal.actor, "secret.reveal", key, "deny", 403, reason)
                raise SafedokError("Access denied by RBAC policy", 403, "forbidden")
            if self._is_entry_expired(entry, self.clock()):
                self._audit(principal.actor, "secret.reveal", key, "deny", 403, "secret_expired")
                raise SafedokError("Secret has expired", 403, "expired")
            if principal.is_admin or enforce_totp_for_member:
                self._require_unlock(
                    unlock_token=unlock_token,
                    totp_code=totp_code,
                    actor=principal.actor,
                    action="secret.reveal",
                    key=key,
                )
            dek = self._get_dek()
            val = decrypt_bytes(dek, entry["envelope"], aad=f"safedok:secret:{key}".encode("utf-8")).decode("utf-8")
            self._audit(principal.actor, "secret.reveal", key, "allow", 200, reason)
            return val

    def resolve_reference(
        self,
        text: str,
        principal: Principal,
        *,
        unlock_token: Optional[str] = None,
        totp_code: Optional[str] = None,
        redact_preview: bool = True,
    ) -> Dict[str, Any]:
        """Resolve Sysruna/fromfive `{{vault:<key>}}` handles for an authorized principal."""
        refs = VAULT_REF_RE.findall(text or "")
        resolved: Dict[str, str] = {}
        out = text or ""
        for key in refs:
            val = self.reveal_secret(key, principal, unlock_token=unlock_token, totp_code=totp_code)
            if redact_preview:
                resolved[key] = mask_preview(val)
                out = out.replace(f"{{{{vault:{key}}}}}", f"[REDACTED:{key}]")
            else:
                resolved[key] = val
                out = out.replace(f"{{{{vault:{key}}}}}", val)
        return {
            "text": out,
            "redacted": redact_preview,
            "keys": sorted(set(refs)),
            "previews" if redact_preview else "values": resolved,
        }

    def check_expiries(self, *, dry_run: bool = False) -> Dict[str, Any]:
        """Inspect secret expirations and dispatch deduplicated HMAC-signed D-7 / D-1 webhooks."""
        with self._lock:
            vault = self._load_vault()
            now_ts = self.clock()
            state = (
                json.loads(self.webhook_state_path.read_text(encoding="utf-8"))
                if self.webhook_state_path.exists()
                else {"sent": {}}
            )
            sent_map: Dict[str, str] = state.setdefault("sent", {})
            alerts: List[Dict[str, Any]] = []
            dispatched: List[Dict[str, Any]] = []

            for key, entry in sorted(vault["entries"].items()):
                exp_iso = entry.get("expiresAt")
                exp_dt = _parse_iso(exp_iso)
                if exp_dt is None:
                    continue
                days_left = (exp_dt.timestamp() - now_ts) / 86400.0
                window: Optional[str] = None
                if days_left <= 0:
                    window = "expired"
                elif days_left <= 1.0:
                    window = "D-1"
                elif days_left <= 7.0:
                    window = "D-7"
                if window is None:
                    continue
                alert = {
                    "event": "secret.expiring",
                    "window": window,
                    "key": key,
                    "expiresAt": exp_iso,
                    "daysRemaining": round(days_left, 2),
                    "version": entry.get("version", 1),
                    "timestamp": _utc_now_iso(),
                }
                alerts.append(alert)
                dedupe_id = f"{key}|{exp_iso}|{window}"
                if dedupe_id in sent_map or dry_run or not self.webhook_url:
                    continue
                payload_bytes = json.dumps(alert, sort_keys=True).encode("utf-8")
                headers = {
                    "Content-Type": "application/json",
                    "X-Safedok-Event": "secret.expiring",
                    "X-Safedok-Window": window,
                }
                if self.webhook_secret:
                    sig = hmac_sha256_hex(self.webhook_secret, payload_bytes)
                    headers["X-Safedok-Signature"] = f"sha256={sig}"
                status_code = self.webhook_sender(self.webhook_url, payload_bytes, headers)
                sent_map[dedupe_id] = _utc_now_iso()
                dispatched.append({"key": key, "window": window, "status": status_code})
                self._audit("scheduler", "webhook.expiry", key, "allow", status_code, window)

            if dispatched:
                write_private_file(self.webhook_state_path, json.dumps(state, indent=2) + "\n")
            return {"alerts": alerts, "dispatched": dispatched, "webhookConfigured": bool(self.webhook_url)}

    def read_audit(self, limit: int = 50) -> List[Dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        out = []
        for line in lines[-max(1, min(limit, 500)) :]:
            line = line.strip()
            if line:
                out.append(json.loads(line))
        return out

    def status(self, unlock_token: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            self._prune_sessions()
            if not self.is_initialized:
                return {"initialized": False, "dataDir": str(self.data_dir)}
            vault = self._load_vault()
            now_ts = self.clock()
            expiring_7 = 0
            expiring_1 = 0
            expired = 0
            for entry in vault["entries"].values():
                exp = _parse_iso(entry.get("expiresAt"))
                if exp is None:
                    continue
                d = (exp.timestamp() - now_ts) / 86400.0
                if d <= 0:
                    expired += 1
                elif d <= 1.0:
                    expiring_1 += 1
                elif d <= 7.0:
                    expiring_7 += 1
            return {
                "initialized": True,
                "secretCount": len(vault["entries"]),
                "expiredCount": expired,
                "expiringD1Count": expiring_1,
                "expiringD7Count": expiring_7,
                "activeUnlockSessions": len(self._unlock_sessions),
                "unlocked": self.is_unlock_valid(unlock_token),
                "webhookConfigured": bool(self.webhook_url),
                "updatedAt": vault.get("updatedAt"),
            }
