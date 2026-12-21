"""Comprehensive security and functional test suite for safedok."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from safedok.cli import _run_with_injected_env
from safedok.crypto import decrypt_bytes, encrypt_bytes, generate_key, redact_secrets, unwrap_dek, wrap_dek
from safedok.mcp_server import SafedokMCPServer
from safedok.server import create_server
from safedok.store import Principal, SafedokError, VaultStore
from safedok.totp import totp_at


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class SafedokTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name) / "vault"
        self.clock = FakeClock()
        self.webhooks = []

        def _sender(url, payload, headers):
            self.webhooks.append((url, payload, headers))
            return 200

        self.store = VaultStore(
            self.data_dir,
            unlock_ttl_seconds=120,
            rate_limit_max=5,
            rate_limit_window=60,
            webhook_url="https://hooks.example.test/safedok",
            webhook_secret="whsec_unit_test_secret_123",
            webhook_sender=_sender,
            clock=self.clock,
        )
        self.boot = self.store.init(admin_actor="owner", totp_account="owner@example.test")
        self.admin_token = self.boot["adminToken"]
        self.totp_secret = self.boot["totpSecret"]
        self.admin = Principal(actor="owner", is_admin=True, tags=("admin",))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _totp(self) -> str:
        return totp_at(self.totp_secret, timestamp=self.clock())

    def test_envelope_encryption_roundtrip_and_unique_nonce(self) -> None:
        mk = generate_key()
        dek = generate_key()
        wrapped = wrap_dek(mk, dek)
        self.assertEqual(unwrap_dek(mk, wrapped), dek)

        e1 = encrypt_bytes(dek, b"same-secret-value", aad=b"safedok:secret:k")
        e2 = encrypt_bytes(dek, b"same-secret-value", aad=b"safedok:secret:k")
        self.assertNotEqual(e1["nonce"], e2["nonce"])
        self.assertNotEqual(e1["ciphertext"], e2["ciphertext"])
        self.assertEqual(decrypt_bytes(dek, e1, aad=b"safedok:secret:k"), b"same-secret-value")
        with self.assertRaises(Exception):
            decrypt_bytes(dek, e1, aad=b"safedok:secret:wrong-key")

    def test_private_file_permissions_0600(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX file modes not enforced on Windows")
        for fn in ["master.key", "config.json", "vault.enc.json", "audit.jsonl"]:
            mode = stat.S_IMODE((self.data_dir / fn).stat().st_mode)
            self.assertEqual(mode, 0o600, f"{fn} should be 0600, got {oct(mode)}")

    def test_totp_unlock_replay_protection_ttl_and_rate_limit(self) -> None:
        code = self._totp()
        sess = self.store.unlock(code, actor="owner")
        tok = sess["unlockToken"]
        self.assertTrue(self.store.is_unlock_valid(tok))

        # Replay of the same TOTP counter must fail
        with self.assertRaises(SafedokError) as ctx:
            self.store.unlock(code, actor="owner")
        self.assertEqual(ctx.exception.status, 401)

        # Advance past TTL -> session expires
        self.clock.advance(121)
        self.assertFalse(self.store.is_unlock_valid(tok))

        # Rate limit after repeated failures (1 ok + 1 replay = 2 used, 3 more = 5, 6th = 429)
        for _ in range(3):
            with self.assertRaises(SafedokError):
                self.store.unlock("000000", actor="owner")
        with self.assertRaises(SafedokError) as ctx_rl:
            self.store.unlock("000000", actor="owner")
        self.assertEqual(ctx_rl.exception.status, 429)

    def test_rbac_fail_closed_members_and_tags(self) -> None:
        code = self._totp()
        unlock = self.store.unlock(code)["unlockToken"]

        self.store.set_secret("private_key", "super-private-val", unlock_token=unlock)
        self.store.set_secret("member_key", "member-val-123", allowed_members=["agent-a"], unlock_token=unlock)
        self.store.set_secret("tag_key", "tag-val-456", allowed_tags=["deploy"], unlock_token=unlock)

        agent_a = Principal(actor="agent-a", is_admin=False, tags=("research",))
        agent_b = Principal(actor="agent-b", is_admin=False, tags=("deploy",))
        agent_c = Principal(actor="agent-c", is_admin=False, tags=())

        # Fail-closed on empty ACL
        with self.assertRaises(SafedokError):
            self.store.reveal_secret("private_key", agent_a)

        # Allowed by member
        self.assertEqual(self.store.reveal_secret("member_key", agent_a), "member-val-123")
        with self.assertRaises(SafedokError):
            self.store.reveal_secret("member_key", agent_b)

        # Allowed by tag
        self.assertEqual(self.store.reveal_secret("tag_key", agent_b), "tag-val-456")
        with self.assertRaises(SafedokError):
            self.store.reveal_secret("tag_key", agent_c)

        # Admin reveal requires TOTP unlock
        with self.assertRaises(SafedokError) as ctx_totp:
            self.store.reveal_secret("private_key", self.admin)
        self.assertEqual(ctx_totp.exception.status, 403)
        self.assertEqual(self.store.reveal_secret("private_key", self.admin, unlock_token=unlock), "super-private-val")

        # Audit log never contains plaintext values, admin token, or TOTP secret
        audit_text = (self.data_dir / "audit.jsonl").read_text(encoding="utf-8")
        for sensitive in ["super-private-val", "member-val-123", "tag-val-456", self.admin_token, self.totp_secret]:
            self.assertNotIn(sensitive, audit_text)

    def test_zero_disk_run_and_zero_echo_masking(self) -> None:
        unlock = self.store.unlock(self._totp())["unlockToken"]
        secret_val = "DEMO_INJECTED_VALUE_987654321"
        self.store.set_secret("api_token", secret_val, allowed_members=["runner"], unlock_token=unlock)

        runner = Principal(actor="runner", is_admin=False)
        before_files = set(Path(self.tmp.name).rglob("*"))

        buf = io.StringIO()
        orig_stdout = sys.stdout
        try:
            sys.stdout = buf
            rc = _run_with_injected_env(
                self.store,
                [sys.executable, "-c", "import os; print('LEAK=' + os.environ['MY_API_TOKEN'])"],
                mappings=[("MY_API_TOKEN", "api_token")],
                principal=runner,
            )
        finally:
            sys.stdout = orig_stdout

        after_files = set(Path(self.tmp.name).rglob("*"))
        self.assertEqual(rc, 0)
        self.assertEqual(before_files, after_files)  # zero extra files written to disk
        self.assertNotIn(secret_val, buf.getvalue())
        self.assertIn("[REDACTED:api_token]", buf.getvalue())

        # Direct redact_secrets check
        self.assertNotIn(secret_val, redact_secrets(f"err {secret_val}", {"api_token": secret_val}))

    def test_expiry_webhooks_d7_d1_hmac_and_dedup(self) -> None:
        unlock = self.store.unlock(self._totp())["unlockToken"]
        now_dt = datetime.fromtimestamp(self.clock(), tz=timezone.utc)
        exp_6d = (now_dt + timedelta(days=6)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        exp_12h = (now_dt + timedelta(hours=12)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        exp_30d = (now_dt + timedelta(days=30)).replace(microsecond=0).isoformat().replace("+00:00", "Z")

        self.store.set_secret("soon_d7", "v1", expires_at=exp_6d, unlock_token=unlock)
        self.store.set_secret("soon_d1", "v2", expires_at=exp_12h, unlock_token=unlock)
        self.store.set_secret("later_d30", "v3", expires_at=exp_30d, unlock_token=unlock)

        res1 = self.store.check_expiries()
        self.assertEqual(len(res1["dispatched"]), 2)
        windows = {d["key"]: d["window"] for d in res1["dispatched"]}
        self.assertEqual(windows, {"soon_d7": "D-7", "soon_d1": "D-1"})

        # Verify HMAC-SHA256 signature on webhook payloads
        for _, payload, headers in self.webhooks:
            expected = "sha256=" + hmac.new(b"whsec_unit_test_secret_123", payload, hashlib.sha256).hexdigest()
            self.assertEqual(headers["X-Safedok-Signature"], expected)
            self.assertNotIn(b"v1", json.loads(payload).keys())

        # Second call must deduplicate
        res2 = self.store.check_expiries()
        self.assertEqual(len(res2["dispatched"]), 0)

    def test_mcp_and_http_ufq_hook(self) -> None:
        unlock = self.store.unlock(self._totp())["unlockToken"]
        self.store.set_secret("db_pass", "ultra_secret_db_pw", allowed_members=["agent-x"], unlock_token=unlock)

        # MCP defaults to redactPreview=True and blocks unredacted mode
        mcp = SafedokMCPServer(self.store)
        res = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "safedok_resolve_ref",
                    "arguments": {"text": "dsn={{vault:db_pass}}", "member": "agent-x"},
                },
            }
        )
        payload = json.loads(res["result"]["content"][0]["text"])
        self.assertTrue(payload["redacted"])
        self.assertNotIn("ultra_secret_db_pw", res["result"]["content"][0]["text"])

        res_unred = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "safedok_resolve_ref",
                    "arguments": {"text": "{{vault:db_pass}}", "member": "agent-x", "redactPreview": False},
                },
            }
        )
        self.assertTrue(res_unred["result"]["isError"])

        # HTTP server + UFQ-ID verifier hook
        def _ufq_verify(session_hdr, ufq_id_hdr):
            if session_hdr == "valid-sess" and ufq_id_hdr == "ufq:agent-x":
                return Principal(actor="agent-x", is_admin=False, tags=(), ufq_id=ufq_id_hdr, via="ufq-id")
            return None

        self.store.ufq_verifier = _ufq_verify
        httpd = create_server(self.store, host="127.0.0.1", port=0)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            # Valid UFQ headers can list and reveal authorized secret
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/secrets/db_pass/reveal",
                data=b"{}",
                headers={"X-UFQ-ID": "ufq:agent-x", "X-UFQ-Session": "valid-sess", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["value"], "ultra_secret_db_pw")

            # Invalid UFQ session fails closed (401)
            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/secrets",
                headers={"X-UFQ-ID": "ufq:agent-x", "X-UFQ-Session": "forged"},
            )
            with self.assertRaises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(bad_req, timeout=5)
            self.assertEqual(err.exception.code, 401)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
