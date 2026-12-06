"""Single shared canonical serializer.

Used everywhere a stable byte representation is required: ``decision_id``,
ledger ``record_hash`` and stored snapshots. Datetimes MUST be timezone-aware;
they are normalized to UTC and rendered with ``.isoformat()``.
"""

from __future__ import annotations

import json
from datetime import date, datetime, timezone
from typing import Any

from pydantic import BaseModel


def _normalize(obj: Any) -> Any:
    if isinstance(obj, BaseModel):
        return _normalize(obj.model_dump(mode="python"))
    if isinstance(obj, datetime):
        if obj.tzinfo is None or obj.tzinfo.utcoffset(obj) is None:
            # Fail closed: a naive datetime has no unambiguous canonical form.
            raise ValueError("canonical_json refuses naive datetime values")
        return obj.astimezone(timezone.utc).isoformat()
    if isinstance(obj, date):
        return obj.isoformat()
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            if not isinstance(key, str):
                raise TypeError(f"canonical_json requires str keys, got {type(key).__name__}")
            out[key] = _normalize(value)
        return out
    if isinstance(obj, (list, tuple)):
        return [_normalize(v) for v in obj]
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    raise TypeError(f"canonical_json cannot serialize {type(obj).__name__}")


def canonical_json(obj: Any) -> str:
    """Deterministic JSON: UTC ISO-8601 datetimes, sorted keys, no whitespace."""
    return json.dumps(_normalize(obj), sort_keys=True, separators=(",", ":"))
