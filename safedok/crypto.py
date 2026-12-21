"""Cryptographic primitives for safedok: Envelope AES-256-GCM, timing-safe auth, redaction."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path
from typing import Dict, Iterable, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12
KEY_SIZE = 32

_COMMON_SECRET_PATTERNS = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"vk_live_[A-Za-z0-9]{16,}"),
)


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def generate_key() -> bytes:
    return secrets.token_bytes(KEY_SIZE)


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def hmac_sha256_hex(secret: str | bytes, payload: bytes) -> str:
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def timing_safe_equal(a: str | bytes, b: str | bytes) -> bool:
    if a is None or b is None:
        return False
    ab = a.encode("utf-8") if isinstance(a, str) else a
    bb = b.encode("utf-8") if isinstance(b, str) else b
    return hmac.compare_digest(ab, bb)


def encrypt_bytes(key: bytes, plaintext: bytes, aad: bytes = b"") -> Dict[str, str]:
    if len(key) != KEY_SIZE:
        raise ValueError("Encryption key must be exactly 32 bytes for AES-256-GCM")
    nonce = os.urandom(NONCE_SIZE)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad or None)
    return {
        "alg": "AES-256-GCM",
        "nonce": b64e(nonce),
        "ciphertext": b64e(ct),
    }


def decrypt_bytes(key: bytes, envelope: Dict[str, str], aad: bytes = b"") -> bytes:
    if len(key) != KEY_SIZE:
        raise ValueError("Decryption key must be exactly 32 bytes for AES-256-GCM")
    if envelope.get("alg") != "AES-256-GCM":
        raise ValueError(f"Unsupported cipher algorithm: {envelope.get('alg')}")
    nonce = b64d(envelope["nonce"])
    ct = b64d(envelope["ciphertext"])
    if len(nonce) != NONCE_SIZE:
        raise ValueError("Invalid GCM nonce length")
    return AESGCM(key).decrypt(nonce, ct, aad or None)


def wrap_dek(master_key: bytes, dek: bytes) -> Dict[str, str]:
    return encrypt_bytes(master_key, dek, aad=b"safedok:dek:v1")


def unwrap_dek(master_key: bytes, wrapped: Dict[str, str]) -> bytes:
    dek = decrypt_bytes(master_key, wrapped, aad=b"safedok:dek:v1")
    if len(dek) != KEY_SIZE:
        raise ValueError("Unwrapped DEK has invalid length")
    return dek


def write_private_file(path: Path, content: bytes | str) -> None:
    """Atomically write a file with strict 0600 permissions (owner read/write only)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    data = content.encode("utf-8") if isinstance(content, str) else content
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(path))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def load_master_key(key_file: Path | None = None) -> bytes:
    """Load 32-byte master key from SAFEDOK_MASTER_KEY (base64/hex) or 0600 key_file."""
    env_val = os.environ.get("SAFEDOK_MASTER_KEY", "").strip()
    if env_val:
        try:
            raw = b64d(env_val)
            if len(raw) == KEY_SIZE:
                return raw
        except Exception:
            pass
        try:
            raw = bytes.fromhex(env_val)
            if len(raw) == KEY_SIZE:
                return raw
        except ValueError:
            pass
        raise ValueError("SAFEDOK_MASTER_KEY must decode to 32 bytes (base64 or hex)")
    if key_file is None or not key_file.exists():
        raise FileNotFoundError("Master key not configured; set SAFEDOK_MASTER_KEY or run `safedok init`")
    raw = b64d(key_file.read_text(encoding="utf-8").strip())
    if len(raw) != KEY_SIZE:
        raise ValueError("Master key file must contain a base64-encoded 32-byte key")
    return raw


def mask_preview(value: str) -> str:
    """Return a non-reversible masked preview safe for logs/chat."""
    if not value:
        return "[EMPTY]"
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:2]}***{value[-2:]} (len={len(value)})"


def redact_secrets(text: str, secret_map: Dict[str, str], extra_values: Iterable[str] = ()) -> str:
    """Replace known secret values (longest-first) and common token patterns in text."""
    if not text:
        return text
    out = text
    pairs: list[Tuple[str, str]] = []
    for k, v in secret_map.items():
        if v and len(v) >= 4:
            pairs.append((v, f"[REDACTED:{k}]"))
            # Also redact URL-encoded or stripped forms if meaningfully long
            stripped = v.strip()
            if stripped and stripped != v and len(stripped) >= 4:
                pairs.append((stripped, f"[REDACTED:{k}]"))
    for v in extra_values:
        if v and len(v) >= 4:
            pairs.append((v, "[REDACTED]"))
    pairs.sort(key=lambda item: len(item[0]), reverse=True)
    for needle, replacement in pairs:
        if needle in out:
            out = out.replace(needle, replacement)
    for pat in _COMMON_SECRET_PATTERNS:
        out = pat.sub("[REDACTED:TOKEN]", out)
    return out
