#!/usr/bin/env python3
"""Offline CLI verifier for RenewGate signed audit bundles."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ledger.audit_bundle import verify_signed_audit_bundle  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle_path", type=Path, help="Path to exported JSON audit bundle")
    parser.add_argument(
        "--key",
        default=os.environ.get("RENEWGATE_AUDIT_SIGNING_KEY", ""),
        help="Audit signing key (defaults to RENEWGATE_AUDIT_SIGNING_KEY)",
    )
    args = parser.parse_args(argv)

    try:
        bundle = json.loads(args.bundle_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"ERROR: could not read bundle JSON: {exc}", file=sys.stderr)
        return 1

    result = verify_signed_audit_bundle(bundle, args.key)
    if result.valid:
        print(
            f"VALID: tenant='{result.tenant_id}' rows_checked={result.rows_checked} "
            f"reconciliations_checked={result.reconciliations_checked} "
            "HMAC-SHA256 signature and hash chains verified."
        )
        return 0

    print("INVALID AUDIT BUNDLE:", file=sys.stderr)
    for err in result.errors:
        print(f"  - {err}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
