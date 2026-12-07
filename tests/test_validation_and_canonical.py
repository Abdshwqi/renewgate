"""Two-layer validation, UTC normalization and canonical serialization."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from engine.canonical import canonical_json
from engine.evaluator import compute_decision_id, evaluate, to_engine_input
from engine.models import EngineInput, RefundEvaluationRequest
from tests.conftest import base_payload, make_request


# --------------------------------------------------------------------------- #
# Layer 1 — boundary DTO
# --------------------------------------------------------------------------- #
def test_datetimes_normalized_to_utc():
    req = make_request(renewal_paid_at="2026-11-02T15:00:00+03:00")
    assert req.renewal_paid_at == datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc)
    assert req.renewal_paid_at.tzinfo is timezone.utc
    assert req.requested_at.tzinfo is timezone.utc
    assert req.usage_synced_at.tzinfo is timezone.utc


def test_mixed_offsets_produce_identical_decision_id(policy):
    zulu = make_request(
        renewal_paid_at="2026-11-02T12:00:00Z",
        requested_at="2026-11-02T17:00:00Z",
        usage_synced_at="2026-11-02T16:58:00Z",
    )
    offset = make_request(
        renewal_paid_at="2026-11-02T15:00:00+03:00",
        requested_at="2026-11-02T12:00:00-05:00",
        usage_synced_at="2026-11-02T22:28:00+05:30",
    )
    assert evaluate(zulu, policy).decision_id == evaluate(offset, policy).decision_id


@pytest.mark.parametrize("field", ["renewal_paid_at", "requested_at", "usage_synced_at"])
def test_naive_datetime_rejected(field):
    with pytest.raises(ValidationError):
        make_request(**{field: "2026-11-02T12:00:00"})


@pytest.mark.parametrize("amount", [0, -1, -5000, 100_000_001])
def test_amount_bounds_rejected(amount):
    with pytest.raises(ValidationError):
        make_request(amount_cents=amount)


def test_amount_upper_bound_inclusive():
    assert make_request(amount_cents=100_000_000).amount_cents == 100_000_000


def test_negative_prior_refunds_rejected():
    with pytest.raises(ValidationError):
        make_request(prior_refunds_last_12m=-1)


def test_negative_usage_rejected_fail_closed():
    with pytest.raises(ValidationError):
        make_request(post_renewal_usage_events=-1)


@pytest.mark.parametrize("raw,expected", [("true", True), ("TRUE", True), ("1", True), ("False", False), ("0", False), (1, True), (0, False)])
def test_boolean_parsing(raw, expected):
    assert make_request(has_open_dispute=raw).has_open_dispute is expected


@pytest.mark.parametrize("raw", ["yes", "no", "", "2", 2, "t", None])
def test_invalid_boolean_rejected(raw):
    with pytest.raises(ValidationError):
        make_request(prior_refund_in_cycle=raw)


def test_unknown_field_rejected():
    with pytest.raises(ValidationError):
        RefundEvaluationRequest.model_validate(base_payload(surprise="x"))


def test_empty_ticket_id_rejected():
    with pytest.raises(ValidationError):
        make_request(ticket_id="")


# --------------------------------------------------------------------------- #
# Layer 2 — strict engine model
# --------------------------------------------------------------------------- #
def _engine_kwargs(**overrides):
    data = to_engine_input(make_request()).model_dump()
    data.update(overrides)
    return data


def test_engine_input_accepts_validated_values():
    ei = EngineInput.model_validate(_engine_kwargs())
    assert ei.requested_at.tzinfo is timezone.utc


def test_engine_input_rejects_iso_strings():
    with pytest.raises(ValidationError):
        EngineInput.model_validate(_engine_kwargs(requested_at="2026-11-02T17:00:00Z"))


def test_engine_input_rejects_string_ints():
    with pytest.raises(ValidationError):
        EngineInput.model_validate(_engine_kwargs(amount_cents="2900"))


def test_engine_input_rejects_naive_datetime():
    with pytest.raises(ValidationError):
        EngineInput.model_validate(_engine_kwargs(requested_at=datetime(2026, 11, 2, 17, 0)))


def test_engine_input_rejects_non_utc_offset():
    tz = timezone(timedelta(hours=3))
    with pytest.raises(ValidationError):
        EngineInput.model_validate(_engine_kwargs(requested_at=datetime(2026, 11, 2, 20, 0, tzinfo=tz)))


def test_engine_input_rejects_string_bool():
    with pytest.raises(ValidationError):
        EngineInput.model_validate(_engine_kwargs(has_open_dispute="true"))


# --------------------------------------------------------------------------- #
# Canonical JSON
# --------------------------------------------------------------------------- #
def test_canonical_json_sorted_compact_utc():
    tz = timezone(timedelta(hours=3))
    out = canonical_json({"b": 1, "a": datetime(2026, 1, 1, 3, 0, tzinfo=tz), "c": [None, True]})
    assert out == '{"a":"2026-01-01T00:00:00+00:00","b":1,"c":[null,true]}'


def test_canonical_json_matches_json_dumps_spec():
    obj = {"z": "x", "a": {"k": 2, "j": 1}}
    assert canonical_json(obj) == json.dumps(obj, sort_keys=True, separators=(",", ":"))


def test_canonical_json_rejects_naive_datetime():
    with pytest.raises(ValueError):
        canonical_json({"t": datetime(2026, 1, 1)})


def test_decision_id_formula(policy):
    ei = to_engine_input(make_request())
    expected = "dec_" + hashlib.sha256(
        f"{policy.policy_version}|{ei.ticket_id}|{canonical_json(ei.model_dump())}".encode()
    ).hexdigest()[:24]
    assert compute_decision_id(policy.policy_version, ei) == expected
    assert evaluate(ei, policy).decision_id == expected
