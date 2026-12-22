# SPDX-License-Identifier: Apache-2.0
"""Verify the shared lightweight contracts against `schemas/contracts/contracts.lock.json`.

Run from the repository root:

    pip install jsonschema
    python3 tools/verify_contracts.py

The check is deliberately literal: the lock records the SHA-256 **of the file bytes**, so a
contract that was "adjusted" for one product fails here instead of drifting silently. The same
script runs in `.github/workflows/contracts.yml` and in every repository that ships the standard.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

import jsonschema

DRAFT = "https://json-schema.org/draft/2020-12/schema"
ID_PREFIX = "https://schemas.sysruna.com/contracts/"
HOST_PREFIX = "https://schemas.sysruna.com/"

ROOT = pathlib.Path(".").resolve()
CDIR = ROOT / "schemas" / "contracts"


def jcs_controls() -> tuple[list, list]:
    """Positive and negative controls, as (target, instance, label) triples."""
    z = "sha256:" + "0" * 64
    urn = "urn:x-sysruna:role:shared/read-only-infra-auditor@0.2.2"
    positives = [
        ("authzen-decision.schema.json", {"decision": False},
         "denial is a 200 body, not an error"),
        ("authzen-decision.schema.json",
         {"decision": False, "context": {"reason": "POLICY_DENIED", "step_up_required": False,
                                         "trace_id": "t-1"}},
         "denial with context"),
        ("problem.schema.json",
         {"type": "https://example.invalid/errors/quota", "title": "Quota exhausted", "status": 429,
          "retryable": True, "trace_id": "t-1", "retry_after_sec": 30, "tos_tier": 1,
          "custom_hint": "RFC 9457 section 3.2 extension members are allowed"},
         "problem body with an extension member"),
        ("receipt.schema.json",
         {"receipt_version": "0.2.2", "receipt_id": "rcpt-0001", "receipt_type": "revocation",
          "issued_at": "2026-12-15T08:00:00Z", "actor_urn": urn, "outcome": "partial",
          "payload_digest": z, "prev_receipt_digest": z, "trace_id": "t-1", "span_id": "span-1"},
         "revocation-closure receipt that closed only part of a cascade"),
        ("identifier.schema.json", {"urn": urn, "digest": z}, "URN with the role kind"),
        ("identifier.schema.json",
         {"urn": "urn:x-sysruna:agent:shared/researcher@1.0.0", "digest": z},
         "URN with the agent kind"),
        ("identifier.schema.json",
         {"urn": "urn:x-sysruna:owner:shared/account-holder@1.0.0", "digest": z},
         "URN with the owner kind"),
        ("identifier.schema.json",
         {"urn": "urn:x-sysruna:adapter:com.stripe/rest@2026.1.0", "digest": z},
         "URN with the adapter kind and a reverse-domain namespace"),
        ("schema-pin.schema.json",
         {"schema_version": "0.2", "schema_urn": urn, "digest": z,
          "pinned_url": "https://example.invalid/contracts/x.schema.json",
          "canonicalization": "rfc8785-jcs"},
         "schema pin"),
        ("pulse.schema.json",
         {"schema_version": "2.0", "workspace_cursor": "cursor-42", "has_work": True,
          "pending_count": 1, "pending_ids": ["item-9"], "work_digest": z, "policy_rev": 7,
          "next_min_poll_sec": 300},
         "pulse with work pending"),
    ]
    negatives = [
        ("authzen-decision.schema.json", {"decision": False, "status": 403},
         "denial carrying an HTTP status"),
        ("authzen-decision.schema.json", {"decision": "false"}, "decision that is not a boolean"),
        ("problem.schema.json",
         {"type": "about:blank", "title": "t", "status": 200, "retryable": False},
         "problem body with a 2xx status"),
        ("problem.schema.json", {"type": "about:blank", "title": "t", "status": 401},
         "problem body without retryable"),
        ("receipt.schema.json",
         {"receipt_version": "0.2.1", "receipt_id": "rcpt-1", "receipt_type": "decision",
          "issued_at": "2026-12-15T08:00:00Z", "actor_urn": urn, "outcome": "ok",
          "payload_digest": z},
         "receipt from the previous contract version"),
        ("receipt.schema.json",
         {"receipt_version": "0.0.1", "receipt_id": "rcpt-1", "receipt_type": "decision",
          "issued_at": "2026-12-15T08:00:00Z", "actor_urn": urn, "outcome": "ok",
          "payload_digest": z},
         "receipt whose version is not a contract version at all"),
        ("receipt.schema.json",
         {"receipt_version": "0.2.2", "receipt_id": "rcpt-1", "receipt_type": "decision",
          "issued_at": "2026-12-15T08:00:00+09:00", "actor_urn": urn, "outcome": "ok",
          "payload_digest": z},
         "receipt with a non-UTC timestamp"),
        ("receipt.schema.json",
         {"receipt_version": "0.2.2", "receipt_id": "rcpt-1", "receipt_type": "decision",
          "issued_at": "2026-12-15T08:00:00Z", "actor_urn": urn, "outcome": "maybe",
          "payload_digest": z},
         "receipt outcome outside the enum"),
        ("identifier.schema.json", {"urn": "urn:x-sysruna:role:shared/x@0.2", "digest": z},
         "URN without a patch version"),
        ("identifier.schema.json", {"urn": "urn:x-sysruna:widget:shared/x@0.2.2", "digest": z},
         "URN with an unregistered kind"),
        ("identifier.schema.json",
         {"urn": "urn:x-sysruna:adapter:Com.Stripe/rest@2026.1.0", "digest": z},
         "URN with an uppercase namespace"),
        ("schema-pin.schema.json",
         {"schema_version": "0.2.2", "schema_urn": urn, "digest": z},
         "schema_version that is not MAJOR.MINOR"),
        ("schema-pin.schema.json",
         {"schema_version": "0.2", "schema_urn": urn, "digest": z,
          "canonicalization": "json-sort"},
         "canonicalisation other than RFC 8785 JCS"),
        ("pulse.schema.json",
         {"schema_version": "2.0", "workspace_cursor": "c", "has_work": True, "pending_count": 1,
          "work_digest": z, "policy_rev": 7, "next_min_poll_sec": 30},
         "pulse polling faster than the 60s floor"),
        ("pulse.schema.json",
         {"schema_version": "2.0", "workspace_cursor": "c", "has_work": False, "pending_count": 0,
          "work_digest": z, "next_min_poll_sec": 300},
         "pulse without policy_rev"),
    ]
    return positives, negatives


def main() -> int:
    errors: list[str] = []
    if not (CDIR / "contracts.lock.json").is_file():
        print("::error::schemas/contracts/contracts.lock.json is missing")
        return 1

    lock = json.loads((CDIR / "contracts.lock.json").read_text(encoding="utf-8"))
    version = str(lock.get("lock_version", ""))
    if version != lock.get("contract_version"):
        errors.append(f"lock_version {version!r} != contract_version "
                      f"{lock.get('contract_version')!r}")
    if lock.get("schema_draft") != DRAFT:
        errors.append(f"schema_draft must be JSON Schema Draft 2020-12, "
                      f"got {lock.get('schema_draft')!r}")

    def verify(rel_path: pathlib.Path, entry: dict, role: str, id_root: str) -> dict:
        path = ROOT / rel_path
        name = path.name
        raw = path.read_bytes()
        got = "sha256:" + hashlib.sha256(raw).hexdigest()
        if len(raw) != entry.get("bytes"):
            errors.append(f"{role}: {rel_path} is {len(raw)} bytes, lock says {entry.get('bytes')}")
        if got != entry.get("sha256"):
            errors.append(f"{role}: {rel_path} sha256 {got} != lock {entry.get('sha256')} "
                          "(the bytes must match the shared standard exactly)")
        doc = json.loads(raw.decode("utf-8"))
        if doc.get("$schema") != DRAFT:
            errors.append(f"{role}: {rel_path} $schema must be Draft 2020-12")
        sid = str(doc.get("$id", ""))
        if not sid.startswith(id_root):
            errors.append(f"{role}: {rel_path} $id must sit under {id_root}, got {sid!r}")
        elif sid.rsplit("/", 1)[-1] != name:
            errors.append(f"{role}: {rel_path} $id filename {sid.rsplit('/', 1)[-1]!r} != {name!r}")
        if entry.get("id") != sid:
            errors.append(f"{role}: {rel_path} lock id {entry.get('id')!r} != document $id {sid!r}")
        try:
            jsonschema.Draft202012Validator.check_schema(doc)
        except jsonschema.exceptions.SchemaError as exc:
            errors.append(f"{role}: {rel_path} invalid JSON Schema: {exc.message}")
        return doc

    schemas: dict[str, dict] = {}
    for name, entry in sorted(lock.get("contracts", {}).items()):
        rel = pathlib.Path("schemas") / "contracts" / name
        if not (ROOT / rel).is_file():
            errors.append(f"contracts: {name} named in the lock is missing")
            continue
        schemas[name] = verify(rel, entry, "contracts", f"{ID_PREFIX}{version}/")

    on_disk = {p.name for p in CDIR.glob("*.json")} - {"contracts.lock.json"}
    if on_disk != set(lock.get("contracts", {})):
        errors.append(f"schemas/contracts/: files on disk {sorted(on_disk)} != lock entries "
                      f"{sorted(lock.get('contracts', {}))}")

    # A wire schema shared by two or more products is verified by the repositories that ship it.
    wire_shipped: list[str] = []
    for rel_str, entry in sorted(lock.get("wire_schemas", {}).items()):
        if not (ROOT / rel_str).is_file():
            print(f"skip: {rel_str} is not shipped by this repository "
                  f"(shared_by {entry.get('shared_by')})")
            continue
        wire_shipped.append(rel_str)
        # register it under its filename so the wire schema's own controls run here too
        schemas[pathlib.Path(rel_str).name] = verify(pathlib.Path(rel_str), entry, "wire", HOST_PREFIX)

    # Examples for a wire schema stay with the schema, not with this product's own spec folder.
    examples = 0
    for example in sorted((ROOT / "schemas" / "examples").glob("*.example.json")):
        target = example.name.split(".")[0] + ".schema.json"
        schema_path = ROOT / "schemas" / target
        if not schema_path.is_file():
            errors.append(f"schemas/examples/{example.name}: no schemas/{target} to validate against")
            continue
        examples += 1
        schema = schemas.get(target) or json.loads(schema_path.read_text(encoding="utf-8"))
        instance = json.loads(example.read_text(encoding="utf-8"))
        for err in jsonschema.Draft202012Validator(schema).iter_errors(instance):
            errors.append(f"schemas/examples/{example.name}: {err.json_path}: {err.message}")

    positives, negatives = jcs_controls()
    checked_pos = checked_neg = 0
    for target, instance, label in positives:
        if target not in schemas:
            continue
        checked_pos += 1
        for err in jsonschema.Draft202012Validator(schemas[target]).iter_errors(instance):
            errors.append(f"positive control rejected by {target}: {label} - "
                          f"{err.json_path}: {err.message}")
    for target, instance, label in negatives:
        if target not in schemas:
            continue
        checked_neg += 1
        if jsonschema.Draft202012Validator(schemas[target]).is_valid(instance):
            errors.append(f"negative control wrongly accepted by {target}: {label}")

    if errors:
        for e in errors:
            print(f"::error::{e}")
        return 1
    print(f"OK: {len(schemas)} contracts byte-identical to the lock at version {version}, "
          f"{len(wire_shipped)} wire schema(s) verified, {examples} wire example(s) valid, "
          f"{checked_pos} positive and {checked_neg} negative controls behaved")
    return 0


if __name__ == "__main__":
    sys.exit(main())
