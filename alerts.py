#!/usr/bin/env python3
"""API Latency SLA Monitor - Wissen Technology campus assessment."""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path
from typing import Any

REQUIRED_CSV_COLUMNS = {"date", "endpoint", "p95_ms", "error_rate"}
RULE_TYPES = {"sla_breach", "pct_spike", "error_budget_burn", "p95_volatility"}


def _finite_number(value: Any, label: str) -> float:
    """Convert a numeric value to float and reject NaN/infinity."""
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a finite number")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a finite number") from None
    if not math.isfinite(number):
        raise ValueError(f"{label} must be a finite number")
    return number


def _rule_number(rule: dict[str, Any], field: str, label: str) -> float:
    """Require a JSON number (not a numeric-looking string or boolean)."""
    value = rule[field]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite JSON number")
    return _finite_number(value, label)


def _positive_integer(value: Any, label: str, *, allow_zero: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an integer")
    minimum = 0 if allow_zero else 1
    if value < minimum:
        comparison = "non-negative" if allow_zero else "at least 1"
        raise ValueError(f"{label} must be {comparison}")
    return value


def load_telemetry(csv_path: str | Path) -> dict[str, dict[date, dict[str, float]]]:
    """Load and validate telemetry, indexed as endpoint -> date -> metrics."""
    telemetry: dict[str, dict[date, dict[str, float]]] = defaultdict(dict)

    with open(csv_path, "r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        if not reader.fieldnames:
            raise ValueError("telemetry CSV is empty or has no header")

        # Tolerate harmless whitespace around header names.
        reader.fieldnames = [name.strip() if name else "" for name in reader.fieldnames]
        if len(set(reader.fieldnames)) != len(reader.fieldnames):
            raise ValueError("telemetry CSV contains duplicate column names")
        missing = REQUIRED_CSV_COLUMNS - set(reader.fieldnames)
        if missing:
            raise ValueError("telemetry CSV is missing required columns: " + ", ".join(sorted(missing)))

        row_count = 0
        for line_number, row in enumerate(reader, start=2):
            # Ignore completely blank lines, but not partially populated records.
            if not row or all(value is None or str(value).strip() == "" for value in row.values()):
                continue
            row_count += 1

            date_text = (row.get("date") or "").strip()
            try:
                day = date.fromisoformat(date_text)
            except ValueError:
                raise ValueError(f"CSV line {line_number}: invalid date {date_text!r}; expected YYYY-MM-DD") from None
            if day.isoformat() != date_text:
                raise ValueError(f"CSV line {line_number}: invalid date {date_text!r}; expected YYYY-MM-DD")

            endpoint = (row.get("endpoint") or "").strip()
            if not endpoint:
                raise ValueError(f"CSV line {line_number}: endpoint must not be empty")

            p95_ms = _finite_number(row.get("p95_ms"), f"CSV line {line_number}: p95_ms")
            error_rate = _finite_number(row.get("error_rate"), f"CSV line {line_number}: error_rate")
            if p95_ms < 0:
                raise ValueError(f"CSV line {line_number}: p95_ms must be non-negative")
            if not 0 <= error_rate <= 1:
                raise ValueError(f"CSV line {line_number}: error_rate must be between 0 and 1")

            if day in telemetry[endpoint]:
                raise ValueError(
                    f"CSV line {line_number}: duplicate telemetry for endpoint {endpoint!r} on {day.isoformat()}"
                )
            telemetry[endpoint][day] = {"p95_ms": p95_ms, "error_rate": error_rate}

    if row_count == 0:
        raise ValueError("telemetry CSV contains a header but no data rows")

    return {endpoint: records for endpoint, records in telemetry.items()}


def load_rules(json_path: str | Path) -> list[dict[str, Any]]:
    """Load and validate the official JSON array of rule objects."""
    with open(json_path, "r", encoding="utf-8-sig") as file:
        raw_rules = json.load(file)

    # The official build brief illustrates a top-level JSON array.
    if not isinstance(raw_rules, list):
        raise ValueError("rules JSON must be a top-level array of rule objects")

    validated: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for index, raw in enumerate(raw_rules, start=1):
        label = f"rule #{index}"
        if not isinstance(raw, dict):
            raise ValueError(f"{label} must be a JSON object")

        rule_id = raw.get("id")
        if isinstance(rule_id, bool) or not isinstance(rule_id, (str, int)):
            raise ValueError(f"{label}: id must be a string or integer")
        rule_id = str(rule_id).strip()
        if not rule_id:
            raise ValueError(f"{label}: id must not be empty")
        if rule_id in seen_ids:
            raise ValueError(f"duplicate rule id: {rule_id}")
        seen_ids.add(rule_id)

        endpoint = raw.get("endpoint")
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ValueError(f"{label}: endpoint must be a non-empty string")
        endpoint = endpoint.strip()

        rule_type = raw.get("type")
        if not isinstance(rule_type, str) or rule_type not in RULE_TYPES:
            raise ValueError(f"{label}: unsupported rule type {rule_type!r}")

        rule: dict[str, Any] = {"id": rule_id, "endpoint": endpoint, "type": rule_type}

        if rule_type == "sla_breach":
            required = ("max_ms", "consecutive_days", "cooldown_days")
            _require_fields(raw, required, label)
            rule["max_ms"] = _rule_number(raw, "max_ms", f"{label}: max_ms")
            if rule["max_ms"] < 0:
                raise ValueError(f"{label}: max_ms must be non-negative")
            rule["consecutive_days"] = _positive_integer(raw["consecutive_days"], f"{label}: consecutive_days")
            rule["cooldown_days"] = _positive_integer(
                raw["cooldown_days"], f"{label}: cooldown_days", allow_zero=True
            )

        elif rule_type == "pct_spike":
            required = ("window_days", "increase_pct", "min_baseline_ms")
            _require_fields(raw, required, label)
            rule["window_days"] = _positive_integer(raw["window_days"], f"{label}: window_days")
            rule["increase_pct"] = _rule_number(raw, "increase_pct", f"{label}: increase_pct")
            rule["min_baseline_ms"] = _rule_number(raw, "min_baseline_ms", f"{label}: min_baseline_ms")
            if rule["increase_pct"] < 0:
                raise ValueError(f"{label}: increase_pct must be non-negative")
            if rule["min_baseline_ms"] < 0:
                raise ValueError(f"{label}: min_baseline_ms must be non-negative")

        elif rule_type == "error_budget_burn":
            required = ("window_days", "max_avg_error_rate")
            _require_fields(raw, required, label)
            rule["window_days"] = _positive_integer(raw["window_days"], f"{label}: window_days")
            rule["max_avg_error_rate"] = _rule_number(
                raw, "max_avg_error_rate", f"{label}: max_avg_error_rate"
            )
            if not 0 <= rule["max_avg_error_rate"] <= 1:
                raise ValueError(f"{label}: max_avg_error_rate must be between 0 and 1")

        elif rule_type == "p95_volatility":
            required = ("window_days", "max_range_ms")
            _require_fields(raw, required, label)
            rule["window_days"] = _positive_integer(raw["window_days"], f"{label}: window_days")
            rule["max_range_ms"] = _rule_number(raw, "max_range_ms", f"{label}: max_range_ms")
            if rule["max_range_ms"] < 0:
                raise ValueError(f"{label}: max_range_ms must be non-negative")

        validated.append(rule)

    return validated


def _require_fields(rule: dict[str, Any], required: tuple[str, ...], label: str) -> None:
    missing = [field for field in required if field not in rule]
    if missing:
        raise ValueError(f"{label}: missing required field(s): {', '.join(missing)}")


def _number_text(value: float | int) -> str:
    """Format numbers without unnecessary trailing zeroes."""
    if isinstance(value, int) or float(value).is_integer():
        return str(int(value))
    return f"{value:g}"


def _rule_id_sort_key(rule_id: str) -> tuple[int, int | str, str]:
    """Sort numeric IDs numerically (2 before 10), other IDs alphabetically."""
    if rule_id.isdigit():
        return (0, int(rule_id), rule_id)
    return (1, rule_id.casefold(), rule_id)


def _make_alert(day: date, rule: dict[str, Any], detail: str) -> dict[str, Any]:
    return {
        "date": day,
        "rule_id": rule["id"],
        "endpoint": rule["endpoint"],
        "detail": detail,
    }


def evaluate_sla_breach(records: dict[date, dict[str, float]], rule: dict[str, Any]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    streak = 0
    already_in_breach = False
    last_fired: date | None = None
    previous_day: date | None = None

    for day in sorted(records):
        if previous_day is not None and day != previous_day + timedelta(days=1):
            streak = 0
            already_in_breach = False

        if records[day]["p95_ms"] > rule["max_ms"]:
            streak += 1
        else:
            streak = 0
            already_in_breach = False

        if streak >= rule["consecutive_days"] and not already_in_breach:
            already_in_breach = True
            cooldown_elapsed = (
                last_fired is None or (day - last_fired).days >= rule["cooldown_days"]
            )
            if cooldown_elapsed:
                detail = (
                    f"sla_breach > {_number_text(rule['max_ms'])}ms "
                    f"({rule['consecutive_days']}d)"
                )
                alerts.append(_make_alert(day, rule, detail))
                last_fired = day

        previous_day = day

    return alerts


def _window_records(
    records: dict[date, dict[str, float]], end_day: date, window_days: int
) -> list[dict[str, float]] | None:
    """Return a complete inclusive calendar-day window ending on end_day."""
    start_day = end_day - timedelta(days=window_days - 1)
    days = [start_day + timedelta(days=offset) for offset in range(window_days)]
    if any(day not in records for day in days):
        return None
    return [records[day] for day in days]


def evaluate_pct_spike(records: dict[date, dict[str, float]], rule: dict[str, Any]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    previous_condition = False
    previous_day: date | None = None
    window_days = rule["window_days"]

    for day in sorted(records):
        if previous_day is not None and day != previous_day + timedelta(days=1):
            previous_condition = False

        # pct_spike baseline is the N calendar days BEFORE today; today is excluded.
        baseline_days = [day - timedelta(days=offset) for offset in range(window_days, 0, -1)]
        if all(baseline_day in records for baseline_day in baseline_days):
            baseline = sum(records[d]["p95_ms"] for d in baseline_days) / window_days
            condition = (
                baseline >= rule["min_baseline_ms"]
                and records[day]["p95_ms"] >= baseline * (1 + rule["increase_pct"] / 100)
            )
        else:
            condition = False

        if condition and not previous_condition:
            detail = f"pct_spike >= {_number_text(rule['increase_pct'])}% ({window_days}d)"
            alerts.append(_make_alert(day, rule, detail))

        previous_condition = condition
        previous_day = day

    return alerts


def evaluate_error_budget(records: dict[date, dict[str, float]], rule: dict[str, Any]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    previous_condition = False
    previous_day: date | None = None
    window_days = rule["window_days"]

    for day in sorted(records):
        if previous_day is not None and day != previous_day + timedelta(days=1):
            previous_condition = False

        window = _window_records(records, day, window_days)
        condition = False
        if window is not None:
            average = sum(item["error_rate"] for item in window) / window_days
            condition = average > rule["max_avg_error_rate"]

        if condition and not previous_condition:
            detail = (
                f"error_budget_burn > {_number_text(rule['max_avg_error_rate'])} "
                f"({window_days}d)"
            )
            alerts.append(_make_alert(day, rule, detail))

        previous_condition = condition
        previous_day = day

    return alerts


def evaluate_volatility(records: dict[date, dict[str, float]], rule: dict[str, Any]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    previous_condition = False
    previous_day: date | None = None
    window_days = rule["window_days"]

    for day in sorted(records):
        if previous_day is not None and day != previous_day + timedelta(days=1):
            previous_condition = False

        window = _window_records(records, day, window_days)
        condition = False
        if window is not None:
            values = [item["p95_ms"] for item in window]
            condition = max(values) - min(values) > rule["max_range_ms"]

        if condition and not previous_condition:
            detail = (
                f"p95_volatility > {_number_text(rule['max_range_ms'])}ms "
                f"({window_days}d)"
            )
            alerts.append(_make_alert(day, rule, detail))

        previous_condition = condition
        previous_day = day

    return alerts


def evaluate_all_rules(
    telemetry: dict[str, dict[date, dict[str, float]]], rules: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Evaluate each rule independently and return chronologically sorted alerts."""
    all_alerts: list[dict[str, Any]] = []

    for rule in rules:
        endpoint_records = telemetry.get(rule["endpoint"], {})
        if not endpoint_records:
            continue

        rule_type = rule["type"]
        if rule_type == "sla_breach":
            alerts = evaluate_sla_breach(endpoint_records, rule)
        elif rule_type == "pct_spike":
            alerts = evaluate_pct_spike(endpoint_records, rule)
        elif rule_type == "error_budget_burn":
            alerts = evaluate_error_budget(endpoint_records, rule)
        else:  # p95_volatility; rule types are validated during loading.
            alerts = evaluate_volatility(endpoint_records, rule)
        all_alerts.extend(alerts)

    all_alerts.sort(key=lambda alert: (alert["date"], _rule_id_sort_key(alert["rule_id"])))
    return all_alerts


def format_alert(alert: dict[str, Any]) -> str:
    return (
        f"{alert['date'].isoformat()} {alert['rule_id']:>6}   "
        f"{alert['endpoint']:<16} {alert['detail']}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate API latency SLA rules against daily telemetry.")
    parser.add_argument("telemetry_csv", help="path to telemetry CSV file")
    parser.add_argument("rules_json", help="path to rules JSON file (top-level array)")
    args = parser.parse_args(argv)

    try:
        telemetry = load_telemetry(args.telemetry_csv)
        rules = load_rules(args.rules_json)
        alerts = evaluate_all_rules(telemetry, rules)
        for alert in alerts:
            print(format_alert(alert))
        return 0
    except (OSError, csv.Error, json.JSONDecodeError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
