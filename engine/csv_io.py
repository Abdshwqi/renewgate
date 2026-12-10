"""Fail-closed CSV parsing for historical backtests.

If *any* row is invalid the whole upload is rejected, with every invalid row
number and its error details.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from pydantic import ValidationError

from engine.models import BacktestTicket

REQUIRED_COLUMNS: tuple[str, ...] = (
    "ticket_id",
    "customer_id",
    "stripe_invoice_id",
    "stripe_charge_id",
    "amount_cents",
    "renewal_paid_at",
    "requested_at",
    "post_renewal_usage_events",
    "usage_synced_at",
    "prior_refund_in_cycle",
    "prior_refunds_last_12m",
    "has_open_dispute",
    "historical_decision",
)
OPTIONAL_COLUMNS: tuple[str, ...] = ("currency", "historical_reviewer_notes", "plan_tier")
ALL_COLUMNS: tuple[str, ...] = REQUIRED_COLUMNS + OPTIONAL_COLUMNS
# Empty cell -> None (missing signal / unset optional tier), never 0 or "".
NULLABLE_COLUMNS: frozenset[str] = frozenset({"post_renewal_usage_events", "usage_synced_at", "plan_tier"})


class CSVValidationError(ValueError):
    def __init__(self, message: str, invalid_rows: list[dict[str, Any]] | None = None):
        super().__init__(message)
        self.message = message
        self.invalid_rows = invalid_rows or []

    def to_detail(self) -> dict[str, Any]:
        return {
            "message": self.message,
            "invalid_row_numbers": [r["row_number"] for r in self.invalid_rows],
            "invalid_rows": self.invalid_rows,
        }


def _error_list(exc: ValidationError) -> list[dict[str, Any]]:
    return [
        {"field": ".".join(str(p) for p in err["loc"]), "message": err["msg"], "type": err["type"]}
        for err in exc.errors(include_url=False)
    ]


def parse_backtest_csv(content: bytes | str) -> list[BacktestTicket]:
    """Parse and validate a backtest CSV. Raises ``CSVValidationError``.

    Row numbers are 1-based data rows (the header is not counted);
    ``line_number`` is the physical CSV line (header = line 1).
    """
    if isinstance(content, bytes):
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise CSVValidationError(f"CSV must be UTF-8 encoded: {exc}") from exc
    else:
        text = content.lstrip("﻿")

    reader = csv.DictReader(io.StringIO(text, newline=""))
    header = reader.fieldnames
    if not header:
        raise CSVValidationError("CSV is empty or has no header row")
    header = [h.strip() for h in header]
    reader.fieldnames = header

    duplicates = sorted({h for h in header if header.count(h) > 1})
    if duplicates:
        raise CSVValidationError(f"CSV has duplicate columns: {duplicates}")
    missing = [c for c in REQUIRED_COLUMNS if c not in header]
    if missing:
        raise CSVValidationError(f"CSV is missing required columns: {missing}")
    unknown = [c for c in header if c not in ALL_COLUMNS]
    if unknown:
        raise CSVValidationError(f"CSV has unknown columns (fail-closed): {unknown}")

    tickets: list[BacktestTicket] = []
    invalid: list[dict[str, Any]] = []
    for index, row in enumerate(reader, start=1):
        line_number = reader.line_num
        if None in row:  # more cells than header columns
            invalid.append(
                {
                    "row_number": index,
                    "line_number": line_number,
                    "errors": [{"field": "__row__", "message": "row has more cells than header columns", "type": "csv_shape"}],
                }
            )
            continue
        record: dict[str, Any] = {}
        shape_errors = []
        for column in header:
            value = row.get(column)
            if value is None:
                shape_errors.append(
                    {"field": column, "message": "row has fewer cells than header columns", "type": "csv_shape"}
                )
                continue
            if column in NULLABLE_COLUMNS and value.strip() == "":
                record[column] = None
            else:
                record[column] = value
        if shape_errors:
            invalid.append({"row_number": index, "line_number": line_number, "errors": shape_errors})
            continue
        try:
            tickets.append(BacktestTicket.model_validate(record))
        except ValidationError as exc:
            invalid.append({"row_number": index, "line_number": line_number, "errors": _error_list(exc)})

    if invalid:
        raise CSVValidationError(
            f"{len(invalid)} invalid row(s); entire upload rejected (fail-closed)", invalid
        )
    return tickets
