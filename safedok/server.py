"""HTTP API server for safedok (stdlib ThreadingHTTPServer, loopback-by-default, zero-echo headers)."""

from __future__ import annotations

import json
import re
import threading
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from . import __version__
from .mcp_server import SafedokMCPServer
from .store import Principal, SafedokError, VaultStore

SECRET_PATH_RE = re.compile(r"^/v1/secrets/([^/]+)$")
ROTATE_PATH_RE = re.compile(r"^/v1/secrets/([^/]+)/rotate$")
REVEAL_PATH_RE = re.compile(r"^/v1/secrets/([^/]+)/reveal$")


class _SafedokHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: Tuple[str, int], handler_cls, store: VaultStore):
        self.store = store
        self.mcp = SafedokMCPServer(store)
        super().__init__(server_address, handler_cls)


class SafedokHandler(BaseHTTPRequestHandler):
    server: _SafedokHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr logging to prevent leaking sensitive query/header details.
        return

    def _send_json(self, status: int, body: Dict[str, Any], content_type: str = "application/json; charset=utf-8", extra_headers: Optional[Dict[str, str]] = None) -> None:
        raw = json.dumps(body, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        for hk, hv in (extra_headers or {}).items():
            self.send_header(hk, hv)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self, max_bytes: int = 65536) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        if length > max_bytes:
            raise SafedokError("Request body too large", 413, "payload_too_large")
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise SafedokError("Invalid JSON body", 400, "invalid_json") from exc
        if not isinstance(obj, dict):
            raise SafedokError("JSON body must be an object", 400, "invalid_json")
        return obj

    def _headers_dict(self) -> Dict[str, str]:
        return {k: v for k, v in self.headers.items()}

    def _require_principal(self) -> Principal:
        p = self.server.store.authenticate_headers(self._headers_dict())
        if p is None:
            raise SafedokError("Authentication required", 401, "unauthorized")
        return p

    def _unlock_token(self) -> Optional[str]:
        return (self.headers.get("X-Safedok-Unlock") or "").strip() or None

    def _totp_code(self, body: Optional[Dict[str, Any]] = None) -> Optional[str]:
        hdr = (self.headers.get("X-Safedok-TOTP") or "").strip()
        if hdr:
            return hdr
        if body and body.get("totpCode"):
            return str(body["totpCode"]).strip()
        return None

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        store = self.server.store

        try:
            if method == "GET" and path in ("/health", "/healthz"):
                self._send_json(200, {"ok": True, "service": "safedok", "version": __version__})
                return
            if method == "GET" and path in ("/ready", "/readyz"):
                self._send_json(200, {"ok": True, "ready": True, "service": "safedok", "version": __version__})
                return

            if method == "GET" and path == "/.well-known/sysruna-service.json":
                self._send_json(
                    200,
                    {
                        "name": "safedok",
                        "service_urn": f"urn:x-sysruna:adapter:sysruna/safedok@{__version__}",
                        "version": __version__,
                        "contracts_version": "0.2.2",
                        "mcp_protocol_version": "2026-07-28",
                        "status": "public",
                        "layer": "secrets",
                        "repository": "https://github.com/Sysruna/safedok",
                        "license": "Apache-2.0",
                        "summary": "Zero-disk, RBAC-gated shared encrypted vault with AES-256-GCM, TOTP unlock, and MCP/HTTP delivery.",
                        "interfaces": ["http", "mcp", "cli"],
                        "healthPath": "/health",
                        "mcpEndpoint": "/mcp",
                        "authModes": ["bearer", "ufq-id", "totp", "oauth2.1"],
                        "mcpTools": ["safedok_status", "safedok_list", "safedok_resolve_ref", "safedok_expiries"],
                    },
                )
                return

            if method == "GET" and path == "/.well-known/oauth-protected-resource":
                proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",", 1)[0].strip()
                host = (self.headers.get("Host") or "localhost").strip()
                self._send_json(
                    200,
                    {
                        "resource": f"{proto}://{host}",
                        "bearer_methods_supported": ["header"],
                        "scopes_supported": ["safedok:read", "safedok:resolve", "safedok:admin"],
                        "mcp_protocol_version": "2026-07-28",
                        "resource_documentation": "https://github.com/Sysruna/safedok",
                    },
                )
                return

            if method == "POST" and path == "/mcp":
                body = self._read_json()
                if body.get("method") != "server/discover":
                    self._require_principal()
                resp = self.server.mcp.handle_message(body)
                self._send_json(200, resp or {"jsonrpc": "2.0", "result": None})
                return

            if method == "GET" and path == "/v1/public-status":
                st = store.status()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": "safedok",
                        "initialized": st.get("initialized", False),
                        "secretCount": st.get("secretCount", 0),
                        "expiringD7Count": st.get("expiringD7Count", 0),
                        "expiringD1Count": st.get("expiringD1Count", 0),
                    },
                )
                return

            if method == "GET" and path == "/v1/status":
                principal = self._require_principal()
                st = store.status(self._unlock_token())
                st["actor"] = principal.actor
                st["isAdmin"] = principal.is_admin
                self._send_json(200, st)
                return

            if method == "POST" and path == "/v1/unlock":
                principal = self._require_principal()
                if not principal.is_admin:
                    raise SafedokError("Admin privilege required for unlock", 403, "forbidden")
                body = self._read_json()
                code = self._totp_code(body) or ""
                res = store.unlock(code, actor=principal.actor)
                self._send_json(200, res)
                return

            if method == "POST" and path == "/v1/lock":
                principal = self._require_principal()
                body = self._read_json()
                tok = self._unlock_token() or str(body.get("unlockToken") or "")
                removed = store.lock(tok, actor=principal.actor)
                self._send_json(200, {"locked": True, "revoked": removed})
                return

            if method == "GET" and path == "/v1/secrets":
                principal = self._require_principal()
                self._send_json(200, {"secrets": store.list_secrets(principal)})
                return

            if method == "POST" and path == "/v1/secrets/resolve":
                principal = self._require_principal()
                body = self._read_json()
                text = str(body.get("text") or "")
                redact = bool(body.get("redactPreview", True))
                res = store.resolve_reference(
                    text,
                    principal,
                    unlock_token=self._unlock_token(),
                    totp_code=self._totp_code(body),
                    redact_preview=redact,
                )
                self._send_json(200, res)
                return

            m_rev = REVEAL_PATH_RE.match(path)
            if method == "POST" and m_rev:
                principal = self._require_principal()
                key = urllib.parse.unquote(m_rev.group(1))
                body = self._read_json()
                val = store.reveal_secret(
                    key,
                    principal,
                    unlock_token=self._unlock_token(),
                    totp_code=self._totp_code(body),
                )
                self._send_json(200, {"key": key, "value": val})
                return

            m_rot = ROTATE_PATH_RE.match(path)
            if method == "POST" and m_rot:
                principal = self._require_principal()
                key = urllib.parse.unquote(m_rot.group(1))
                body = self._read_json()
                if "value" not in body:
                    raise SafedokError("Missing 'value' field", 400, "missing_value")
                meta = store.set_secret(
                    key,
                    str(body["value"]),
                    principal=principal,
                    allowed_members=body.get("allowedMembers"),
                    allowed_tags=body.get("allowedTags"),
                    expires_at=body.get("expiresAt"),
                    description=str(body.get("description", "")),
                    unlock_token=self._unlock_token(),
                    totp_code=self._totp_code(body),
                    action="secret.rotate",
                )
                self._send_json(200, {"secret": meta})
                return

            m_sec = SECRET_PATH_RE.match(path)
            if m_sec:
                principal = self._require_principal()
                key = urllib.parse.unquote(m_sec.group(1))
                if method == "PUT":
                    body = self._read_json()
                    if "value" not in body:
                        raise SafedokError("Missing 'value' field", 400, "missing_value")
                    meta = store.set_secret(
                        key,
                        str(body["value"]),
                        principal=principal,
                        allowed_members=body.get("allowedMembers"),
                        allowed_tags=body.get("allowedTags"),
                        expires_at=body.get("expiresAt"),
                        description=str(body.get("description", "")),
                        unlock_token=self._unlock_token(),
                        totp_code=self._totp_code(body),
                    )
                    self._send_json(200, {"secret": meta})
                    return
                if method == "DELETE":
                    body = self._read_json()
                    ok = store.delete_secret(
                        key,
                        principal=principal,
                        unlock_token=self._unlock_token(),
                        totp_code=self._totp_code(body),
                    )
                    if not ok:
                        raise SafedokError("Secret not found", 404, "not_found")
                    self._send_json(200, {"deleted": True, "key": key})
                    return

            if method == "GET" and path == "/v1/audit":
                principal = self._require_principal()
                if not principal.is_admin:
                    raise SafedokError("Admin privilege required", 403, "forbidden")
                store._require_unlock(
                    unlock_token=self._unlock_token(),
                    totp_code=self._totp_code(),
                    actor=principal.actor,
                    action="audit.read",
                    key="*",
                )
                qs = urllib.parse.parse_qs(parsed.query)
                limit = int((qs.get("limit") or ["50"])[0])
                self._send_json(200, {"entries": store.read_audit(limit=limit)})
                return

            if method == "POST" and path == "/v1/webhooks/check":
                principal = self._require_principal()
                if not principal.is_admin:
                    raise SafedokError("Admin privilege required", 403, "forbidden")
                body = self._read_json()
                res = store.check_expiries(dry_run=bool(body.get("dryRun", False)))
                self._send_json(200, res)
                return

            raise SafedokError("Not found", 404, "not_found")
        except SafedokError as exc:
            extra = {"WWW-Authenticate": 'Bearer realm="safedok"'} if exc.status == 401 else None
            self._send_json(
                exc.status,
                {
                    "type": f"https://schemas.sysruna.com/errors/{exc.code}",
                    "title": exc.code.replace("_", " ").title(),
                    "status": exc.status,
                    "detail": str(exc),
                    "retryable": exc.status in (429, 502, 503, 504),
                    "trace_id": f"tr_{uuid.uuid4().hex[:16]}",
                    "code": exc.code,
                    "error": exc.code,
                    "message": str(exc),
                },
                content_type="application/problem+json; charset=utf-8",
                extra_headers=extra,
            )
        except Exception:
            # Never leak internal stack traces or decrypted values in HTTP responses.
            self._send_json(
                500,
                {
                    "type": "https://schemas.sysruna.com/errors/internal_error",
                    "title": "Internal Error",
                    "status": 500,
                    "detail": "Internal server error",
                    "retryable": True,
                    "trace_id": f"tr_{uuid.uuid4().hex[:16]}",
                    "code": "internal_error",
                    "error": "internal_error",
                    "message": "Internal server error",
                },
                content_type="application/problem+json; charset=utf-8",
            )

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")


def create_server(store: VaultStore, host: str = "127.0.0.1", port: int = 8787) -> _SafedokHTTPServer:
    return _SafedokHTTPServer((host, port), SafedokHandler, store)


def run_server(
    store: VaultStore,
    host: str = "127.0.0.1",
    port: int = 8787,
    expiry_check_interval_seconds: int = 3600,
) -> None:
    stop_event = threading.Event()

    def _expiry_loop() -> None:
        while not stop_event.wait(expiry_check_interval_seconds):
            try:
                store.check_expiries()
            except Exception:
                pass

    if expiry_check_interval_seconds > 0:
        t = threading.Thread(target=_expiry_loop, daemon=True)
        t.start()

    httpd = create_server(store, host=host, port=port)
    try:
        httpd.serve_forever()
    finally:
        stop_event.set()
        httpd.server_close()
