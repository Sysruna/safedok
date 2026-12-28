# SPDX-License-Identifier: Apache-2.0
"""Per-actor DEK crypto-shredding and outbound response secret-reflection scrubber."""
from __future__ import annotations
import hashlib, hmac, os
from typing import Iterable

class ActorKeyRing:
    def __init__(self) -> None:
        self._deks: dict[str, bytes] = {}
        self._shredded: set[str] = set()

    def ensure_dek(self, actor_id: str) -> bytes:
        if actor_id in self._shredded:
            raise ValueError(f"actor_shredded:{actor_id}")
        if actor_id not in self._deks:
            self._deks[actor_id] = os.urandom(32)
        return self._deks[actor_id]

    def seal_tag(self, actor_id: str, payload: bytes) -> str:
        dek = self.ensure_dek(actor_id)
        return hmac.new(dek, payload, hashlib.sha256).hexdigest()

    def shred_actor(self, actor_id: str) -> dict[str, object]:
        had = actor_id in self._deks
        if had:
            # Overwrite reference before dropping
            self._deks[actor_id] = b"\x00" * 32
            del self._deks[actor_id]
        self._shredded.add(actor_id)
        return {"actorId": actor_id, "shredded": True, "dekExisted": had}

def scrub_secret_reflection(text: str, secrets: Iterable[str], min_len: int = 8) -> str:
    out = str(text or "")
    for sec in secrets:
        s = str(sec or "")
        if len(s) >= min_len and s in out:
            out = out.replace(s, "[REDACTED_SECRET]")
    return out
