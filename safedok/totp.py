"""Pure-stdlib RFC 6238 TOTP 2FA verification with replay protection and timing-safe compare."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse
from typing import Optional, Tuple


def generate_totp_secret(nbytes: int = 20) -> str:
    """Generate a base32-encoded TOTP secret (160-bit default, RFC 6238 compatible)."""
    return base64.b32encode(secrets.token_bytes(nbytes)).decode("ascii").rstrip("=")


def _decode_base32(secret: str) -> bytes:
    cleaned = secret.strip().replace(" ", "").upper()
    pad = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad), casefold=True)


def totp_at(secret: str, timestamp: Optional[float] = None, step: int = 30, digits: int = 6) -> str:
    ts = time.time() if timestamp is None else timestamp
    counter = int(ts // step)
    key = _decode_base32(secret)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def verify_totp(
    secret: str,
    code: str,
    *,
    timestamp: Optional[float] = None,
    step: int = 30,
    digits: int = 6,
    window: int = 1,
    last_counter: Optional[int] = None,
) -> Tuple[bool, Optional[int]]:
    """Verify a TOTP code in constant time across +/- window steps with replay protection.

    Returns (is_valid, matched_counter). Callers must persist matched_counter to prevent replay.
    """
    candidate = (code or "").strip().replace(" ", "")
    if len(candidate) != digits or not candidate.isdigit():
        return False, None

    ts = time.time() if timestamp is None else timestamp
    base_counter = int(ts // step)
    key = _decode_base32(secret)
    matched: Optional[int] = None

    for delta in range(-window, window + 1):
        counter = base_counter + delta
        if counter < 0:
            continue
        msg = struct.pack(">Q", counter)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
        expected = str(code_int).zfill(digits)
        if hmac.compare_digest(candidate, expected):
            if last_counter is not None and counter <= last_counter:
                return False, None
            matched = counter

    return (matched is not None), matched


def provisioning_uri(secret: str, account_name: str, issuer: str = "safedok") -> str:
    label = urllib.parse.quote(f"{issuer}:{account_name}")
    params = urllib.parse.urlencode(
        {"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": "6", "period": "30"}
    )
    return f"otpauth://totp/{label}?{params}"
