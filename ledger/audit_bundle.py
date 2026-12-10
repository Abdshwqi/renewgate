"""Cryptographically signed tenant audit bundle export & offline verification.

Produces a self-contained JSON bundle signed with HMAC-SHA256 over the
canonical JSON serialization of the tenant's hash-chained decisions,
reconciliations, and immutable policy history.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from engine.canonical import canonical_json
from engine.models import validate_tenant_id
from ledger.store import (
    genesis_hash_for_tenant,
    reconciliation_genesis_hash,
    verify_chain_rows,
    verify_reconciliation_rows,
)

SIGNATURE_PREFIX = "hmac-sha256:"
# 1.1 adds the reconciliation hash chain. 1.0 bundles (exported before it existed) still
# verify, without a reconciliation chain check; the signature rules out a forged downgrade.
BUNDLE_VERSION = "1.1"
SUPPORTED_BUNDLE_VERSIONS: tuple[str, ...] = ("1.0", "1.1")


@dataclass
class AuditBundleVerification:
    valid: bool
    tenant_id: str | None
    rows_checked: int
    errors: list[str] = field(default_factory=list)
    reconciliations_checked: int = 0

    def __bool__(self) -> bool:  # pragma: no cover
        return self.valid


def build_signed_audit_bundle(
    snapshot: dict[str, Any],
    signing_key: str,
    *,
    exported_at: str | None = None,
) -> dict[str, Any]:
    if not signing_key or not signing_key.strip():
        raise ValueError("signing_key must be a non-empty secret")
    tid = validate_tenant_id(snapshot["tenant_id"])
    payload: dict[str, Any] = {
        "bundle_version": BUNDLE_VERSION,
        "exported_at": exported_at or datetime.now(timezone.utc).isoformat(),
        "tenant_id": tid,
        "genesis_hash": snapshot["genesis_hash"],
        "ledger_head": snapshot["ledger_head"],
        "reconciliation_genesis_hash": snapshot["reconciliation_genesis_hash"],
        "reconciliation_head": snapshot["reconciliation_head"],
        "chain_verification": snapshot["chain_verification"],
        "decisions": snapshot["decisions"],
        "reconciliations": snapshot["reconciliations"],
        "policies": snapshot["policies"],
    }
    canonical_payload = canonical_json(payload)
    bundle_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
    mac = hmac.new(
        signing_key.strip().encode("utf-8"),
        f"{bundle_hash}|{canonical_payload}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {
        "payload": payload,
        "bundle_hash": bundle_hash,
        "signature": f"{SIGNATURE_PREFIX}{mac}",
    }


def verify_signed_audit_bundle(bundle: dict[str, Any], signing_key: str) -> AuditBundleVerification:
    """Verify HMAC-SHA256 signature, payload hash, AND full internal hash-chain integrity."""
    errors: list[str] = []
    if not signing_key or not signing_key.strip():
        return AuditBundleVerification(False, None, 0, ["signing_key must not be empty"])
    if not isinstance(bundle, dict):
        return AuditBundleVerification(False, None, 0, ["bundle must be a JSON object"])

    payload = bundle.get("payload")
    bundle_hash = bundle.get("bundle_hash")
    signature = bundle.get("signature")
    if not isinstance(payload, dict) or not isinstance(bundle_hash, str) or not isinstance(signature, str):
        return AuditBundleVerification(
            False, None, 0, ["bundle is missing required 'payload', 'bundle_hash', or 'signature'"]
        )
    if not signature.startswith(SIGNATURE_PREFIX):
        return AuditBundleVerification(
            False, None, 0, [f"unsupported signature scheme (expected {SIGNATURE_PREFIX}...)"]
        )

    try:
        tid = validate_tenant_id(payload.get("tenant_id", ""))
    except ValueError as exc:
        return AuditBundleVerification(False, None, 0, [f"invalid tenant_id in payload: {exc}"])

    canonical_payload = canonical_json(payload)
    expected_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
    if not secrets.compare_digest(bundle_hash.encode("utf-8"), expected_hash.encode("utf-8")):
        errors.append("bundle_hash does not match canonical payload SHA-256")

    expected_mac = hmac.new(
        signing_key.strip().encode("utf-8"),
        f"{expected_hash}|{canonical_payload}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    provided_mac = signature[len(SIGNATURE_PREFIX) :]
    if not secrets.compare_digest(provided_mac.encode("utf-8"), expected_mac.encode("utf-8")):
        errors.append("HMAC-SHA256 signature verification failed (tampered payload or wrong key)")

    version = payload.get("bundle_version")
    if version not in SUPPORTED_BUNDLE_VERSIONS:
        errors.append(f"unsupported bundle_version {version!r}")

    expected_genesis = genesis_hash_for_tenant(tid)
    if payload.get("genesis_hash") != expected_genesis:
        errors.append("payload genesis_hash does not match tenant genesis derivation")

    decisions = payload.get("decisions")
    head = payload.get("ledger_head")
    if not isinstance(decisions, list):
        errors.append("payload.decisions must be a list")
        rows_checked = 0
    else:
        chain_check = verify_chain_rows(decisions, head, expected_genesis=expected_genesis)
        rows_checked = chain_check.rows_checked
        errors.extend(chain_check.errors)

    reconciliations_checked = 0
    if version != "1.0":
        expected_rec_genesis = reconciliation_genesis_hash(tid)
        if payload.get("reconciliation_genesis_hash") != expected_rec_genesis:
            errors.append("payload reconciliation_genesis_hash does not match tenant derivation")
        reconciliations = payload.get("reconciliations")
        if not isinstance(reconciliations, list):
            errors.append("payload.reconciliations must be a list")
        else:
            try:
                rec_check = verify_reconciliation_rows(
                    reconciliations, payload.get("reconciliation_head"), expected_genesis=expected_rec_genesis
                )
            except (KeyError, TypeError):
                errors.append("payload.reconciliations rows are malformed")
            else:
                reconciliations_checked = rec_check.rows_checked
                errors.extend(rec_check.errors)

    return AuditBundleVerification(
        valid=not errors,
        tenant_id=tid,
        rows_checked=rows_checked,
        errors=errors,
        reconciliations_checked=reconciliations_checked,
    )
