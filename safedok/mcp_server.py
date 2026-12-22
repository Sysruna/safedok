"""Minimal zero-dependency MCP (JSON-RPC 2.0 over stdio) server for safedok."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from .store import Principal, SafedokError, VaultStore

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "safedok_status",
        "description": "Return safedok vault status, secret count, and expiry summary without exposing secret values.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "safedok_list",
        "description": "List metadata for secrets authorized for the caller (member/tags). Never returns plaintext values.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "member": {"type": "string", "description": "Caller member identifier"},
                "tags": {"type": "array", "items": {"type": "string"}, "description": "Caller role/agent tags"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "safedok_resolve_ref",
        "description": "Resolve {{vault:<key>}} references subject to RBAC. Defaults to redactPreview=true so raw secrets never enter chat transcripts.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "String containing {{vault:<key>}} references"},
                "member": {"type": "string", "description": "Caller member identifier"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "redactPreview": {
                    "type": "boolean",
                    "default": True,
                    "description": "Keep true (default) to prevent plaintext secret exposure in LLM chat logs.",
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "safedok_expiries",
        "description": "Return upcoming D-7 / D-1 / expired secret metadata alerts without dispatching webhooks or exposing values.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]


class SafedokMCPServer:
    def __init__(self, store: VaultStore, *, allow_unredacted: bool = False):
        self.store = store
        self.allow_unredacted = allow_unredacted

    def _principal_from_args(self, args: Dict[str, Any]) -> Principal:
        member = str(args.get("member") or "mcp-agent").strip()
        tags = tuple(str(t) for t in (args.get("tags") or []))
        # MCP callers are never granted implicit admin privileges.
        return Principal(actor=member, is_admin=False, tags=tags, via="mcp")

    def call_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "safedok_status":
            return self.store.status()
        if name == "safedok_list":
            p = self._principal_from_args(args)
            return {"secrets": self.store.list_secrets(p)}
        if name == "safedok_resolve_ref":
            p = self._principal_from_args(args)
            redact = bool(args.get("redactPreview", True))
            if not redact and not self.allow_unredacted:
                raise SafedokError(
                    "Unredacted MCP output is disabled by default; use `safedok run -- <cmd>` or set allow_unredacted=True on a trusted local channel.",
                    403,
                    "unredacted_disabled",
                )
            return self.store.resolve_reference(str(args.get("text") or ""), p, redact_preview=redact)
        if name == "safedok_expiries":
            return self.store.check_expiries(dry_run=True)
        raise SafedokError(f"Unknown tool: {name}", 404, "unknown_tool")

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        msg_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "server/discover":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2026-07-28",
                    "stateless": True,
                    "contractsVersion": "0.2.2",
                    "serverInfo": {
                        "name": "safedok",
                        "version": __version__,
                        "serviceUrn": f"urn:x-sysruna:adapter:sysruna/safedok@{__version__}",
                    },
                    "capabilities": {"tools": {"listChanged": False}, "statelessDiscovery": True},
                    "oauthProtectedResource": "/.well-known/oauth-protected-resource",
                    "tools": TOOLS,
                },
            }

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2026-07-28",
                    "serverInfo": {"name": "safedok", "version": __version__},
                    "capabilities": {"tools": {}},
                },
            }

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            try:
                res = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=True)}],
                        "isError": False,
                    },
                }
            except SafedokError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": exc.code, "message": str(exc)})}],
                        "isError": True,
                    },
                }

        if msg_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                stdout.write(json.dumps(resp) + "\n")
                stdout.flush()
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
                stdout.flush()
