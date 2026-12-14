import csv
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from alerts import (
    evaluate_all_rules,
    evaluate_error_budget,
    evaluate_pct_spike,
    evaluate_sla_breach,
    evaluate_volatility,
    format_alert,
    load_rules,
    load_telemetry,
)


def make_records(p95_values, error_values=None, start="2026-09-01"):
    first = date.fromisoformat(start)
    error_values = error_values if error_values is not None else [0.0] * len(p95_values)
    return {
        date.fromordinal(first.toordinal() + i): {
            "p95_ms": float(p95),
            "error_rate": float(error),
        }
        for i, (p95, error) in enumerate(zip(p95_values, error_values))
    }


def make_rule(rule_type, **kwargs):
    base = {"id": "1", "endpoint": "/api", "type": rule_type}
    base.update(kwargs)
    return base


class TelemetryLoadingTests(unittest.TestCase):
    def write_csv(self, text):
        temp = tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="", delete=False)
        temp.write(text)
        temp.close()
        self.addCleanup(Path(temp.name).unlink, missing_ok=True)
        return temp.name

    def test_loads_and_sorts_out_of_order_records(self):
        path = self.write_csv(
            "date,endpoint,p95_ms,error_rate\n"
            "2026-09-02,/api,200,0.1\n"
            "2026-09-01,/api,100,0.0\n"
        )
        result = load_telemetry(path)
        self.assertEqual(list(sorted(result["/api"])), [date(2026, 9, 1), date(2026, 9, 2)])

    def test_multiple_endpoints(self):
        path = self.write_csv(
            "date,endpoint,p95_ms,error_rate\n2026-09-01,/a,10,0\n2026-09-01,/b,20,0\n"
        )
        self.assertEqual(set(load_telemetry(path)), {"/a", "/b"})

    def test_extra_csv_column_is_allowed(self):
        path = self.write_csv("date,endpoint,p95_ms,error_rate,note\n2026-09-01,/a,10,0,ok\n")
        self.assertIn("/a", load_telemetry(path))

    def test_whitespace_around_header_and_endpoint_is_trimmed(self):
        path = self.write_csv(" date , endpoint , p95_ms , error_rate \n2026-09-01, /a ,10,0\n")
        self.assertIn("/a", load_telemetry(path))

    def test_zero_byte_csv_is_rejected(self):
        path = self.write_csv("")
        with self.assertRaisesRegex(ValueError, "no header"):
            load_telemetry(path)

    def test_header_only_csv_is_rejected(self):
        path = self.write_csv("date,endpoint,p95_ms,error_rate\n")
        with self.assertRaisesRegex(ValueError, "no data rows"):
            load_telemetry(path)

    def test_missing_columns_rejected(self):
        path = self.write_csv("date,endpoint,p95_ms\n2026-09-01,/a,10\n")
        with self.assertRaisesRegex(ValueError, "missing required columns"):
            load_telemetry(path)

    def test_invalid_date_rejected(self):
        path = self.write_csv("date,endpoint,p95_ms,error_rate\n2026/09/01,/a,10,0\n")
        with self.assertRaisesRegex(ValueError, "invalid date"):
            load_telemetry(path)

    def test_invalid_numeric_rejected(self):
        path = self.write_csv("date,endpoint,p95_ms,error_rate\n2026-09-01,/a,fast,0\n")
        with self.assertRaisesRegex(ValueError, "p95_ms"):
            load_telemetry(path)

    def test_negative_latency_rejected(self):
        path = self.write_csv("date,endpoint,p95_ms,error_rate\n2026-09-01,/a,-1,0\n")
        with self.assertRaisesRegex(ValueError, "non-negative"):
            load_telemetry(path)

    def test_error_rate_outside_range_rejected(self):
        for value in ("-0.01", "1.01"):
            path = self.write_csv(f"date,endpoint,p95_ms,error_rate\n2026-09-01,/a,10,{value}\n")
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "between 0 and 1"):
                load_telemetry(path)

    def test_missing_endpoint_rejected(self):
        path = self.write_csv("date,endpoint,p95_ms,error_rate\n2026-09-01, ,10,0\n")
        with self.assertRaisesRegex(ValueError, "endpoint"):
            load_telemetry(path)

    def test_duplicate_endpoint_date_rejected(self):
        path = self.write_csv(
            "date,endpoint,p95_ms,error_rate\n2026-09-01,/a,10,0\n2026-09-01,/a,11,0\n"
        )
        with self.assertRaisesRegex(ValueError, "duplicate telemetry"):
            load_telemetry(path)

    def test_missing_file_raises_os_error(self):
        with self.assertRaises(FileNotFoundError):
            load_telemetry("this_file_does_not_exist.csv")


class RuleLoadingTests(unittest.TestCase):
    def write_json(self, payload):
        temp = tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False)
        json.dump(payload, temp)
        temp.close()
        self.addCleanup(Path(temp.name).unlink, missing_ok=True)
        return temp.name

    def test_empty_rule_array_is_valid(self):
        self.assertEqual(load_rules(self.write_json([])), [])

    def test_loads_official_top_level_array(self):
        rule = {"id": "1", "endpoint": "/a", "type": "sla_breach", "max_ms": 300,
                "consecutive_days": 2, "cooldown_days": 3}
        self.assertEqual(load_rules(self.write_json([rule]))[0]["id"], "1")

    def test_non_array_root_rejected(self):
        with self.assertRaisesRegex(ValueError, "top-level array"):
            load_rules(self.write_json({"rules": []}))

    def test_invalid_rule_type_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported rule type"):
            load_rules(self.write_json([{"id": "x", "endpoint": "/a", "type": "unknown"}]))

    def test_non_string_rule_type_rejected_without_crashing(self):
        with self.assertRaisesRegex(ValueError, "unsupported rule type"):
            load_rules(self.write_json([{"id": "x", "endpoint": "/a", "type": []}]))

    def test_numeric_string_parameter_rejected(self):
        rule = {"id": "1", "endpoint": "/a", "type": "sla_breach", "max_ms": "300",
                "consecutive_days": 2, "cooldown_days": 3}
        with self.assertRaisesRegex(ValueError, "JSON number"):
            load_rules(self.write_json([rule]))

    def test_missing_parameter_rejected(self):
        rule = {"id": "1", "endpoint": "/a", "type": "sla_breach", "max_ms": 300}
        with self.assertRaisesRegex(ValueError, "missing required field"):
            load_rules(self.write_json([rule]))

    def test_duplicate_ids_rejected(self):
        a = {"id": "1", "endpoint": "/a", "type": "sla_breach", "max_ms": 1,
             "consecutive_days": 1, "cooldown_days": 0}
        b = dict(a, endpoint="/b")
        with self.assertRaisesRegex(ValueError, "duplicate rule id"):
            load_rules(self.write_json([a, b]))

    def test_invalid_window_days_rejected(self):
        rule = {"id": "1", "endpoint": "/a", "type": "p95_volatility",
                "window_days": 0, "max_range_ms": 10}
        with self.assertRaisesRegex(ValueError, "window_days"):
            load_rules(self.write_json([rule]))

    def test_invalid_error_threshold_rejected(self):
        rule = {"id": "1", "endpoint": "/a", "type": "error_budget_burn",
                "window_days": 2, "max_avg_error_rate": 2}
        with self.assertRaisesRegex(ValueError, "between 0 and 1"):
            load_rules(self.write_json([rule]))

    def test_negative_max_latency_rejected(self):
        rule = {"id": "1", "endpoint": "/a", "type": "sla_breach", "max_ms": -1,
                "consecutive_days": 1, "cooldown_days": 0}
        with self.assertRaisesRegex(ValueError, "max_ms"):
            load_rules(self.write_json([rule]))

    def test_missing_rules_file_raises_os_error(self):
        with self.assertRaises(FileNotFoundError):
            load_rules("this_file_does_not_exist.json")


class SlaBreachTests(unittest.TestCase):
    def rule(self, **kwargs):
        params = {"max_ms": 300, "consecutive_days": 2, "cooldown_days": 3}
        params.update(kwargs)
        return make_rule("sla_breach", **params)

    def test_fires_on_second_consecutive_day(self):
        alerts = evaluate_sla_breach(make_records([250, 310, 325]), self.rule())
        self.assertEqual([a["date"] for a in alerts], [date(2026, 9, 3)])

    def test_equal_to_threshold_does_not_breach(self):
        self.assertEqual(evaluate_sla_breach(make_records([300, 310]), self.rule()), [])

    def test_just_above_threshold_counts(self):
        alerts = evaluate_sla_breach(make_records([301, 302]), self.rule())
        self.assertEqual(len(alerts), 1)

    def test_interrupted_streak_resets(self):
        self.assertEqual(evaluate_sla_breach(make_records([310, 290, 320]), self.rule()), [])

    def test_missing_calendar_day_breaks_streak(self):
        records = make_records([310, 320])
        records.pop(date(2026, 9, 2))
        self.assertEqual(evaluate_sla_breach(records, self.rule()), [])

    def test_one_alert_per_continuous_breach(self):
        alerts = evaluate_sla_breach(make_records([310, 320, 330, 340]), self.rule())
        self.assertEqual(len(alerts), 1)

    def test_cooldown_expiry_allows_new_episode(self):
        # First episode fires Sep 2; second starts Sep 4 and reaches 2 days Sep 5.
        records = make_records([310, 320, 290, 310, 320])
        alerts = evaluate_sla_breach(records, self.rule(cooldown_days=3))
        self.assertEqual([a["date"] for a in alerts], [date(2026, 9, 2), date(2026, 9, 5)])

    def test_active_cooldown_suppresses_new_episode(self):
        records = make_records([310, 320, 290, 310, 320])
        alerts = evaluate_sla_breach(records, self.rule(cooldown_days=4))
        self.assertEqual([a["date"] for a in alerts], [date(2026, 9, 2)])

    def test_zero_cooldown_allows_each_new_episode(self):
        records = make_records([310, 320, 290, 310, 320])
        alerts = evaluate_sla_breach(records, self.rule(cooldown_days=0))
        self.assertEqual(len(alerts), 2)


class WindowRuleTests(unittest.TestCase):
    def test_pct_spike_excludes_today_and_triggers_at_exact_percent(self):
        records = make_records([100, 100, 100, 125])
        rule = make_rule("pct_spike", window_days=3, increase_pct=25, min_baseline_ms=100)
        alerts = evaluate_pct_spike(records, rule)
        self.assertEqual([a["date"] for a in alerts], [date(2026, 9, 4)])

    def test_pct_spike_requires_minimum_baseline(self):
        records = make_records([50, 50, 50, 100])
        rule = make_rule("pct_spike", window_days=3, increase_pct=50, min_baseline_ms=100)
        self.assertEqual(evaluate_pct_spike(records, rule), [])

    def test_pct_spike_needs_full_previous_window(self):
        records = make_records([100, 100, 200])
        rule = make_rule("pct_spike", window_days=3, increase_pct=50, min_baseline_ms=1)
        self.assertEqual(evaluate_pct_spike(records, rule), [])

    def test_pct_spike_missing_day_makes_baseline_incomplete(self):
        records = make_records([100, 100, 100, 200])
        records.pop(date(2026, 9, 2))
        rule = make_rule("pct_spike", window_days=2, increase_pct=50, min_baseline_ms=1)
        self.assertEqual(evaluate_pct_spike(records, rule), [])

    def test_pct_spike_only_fires_on_first_true_day(self):
        records = make_records([100, 100, 100, 200, 210])
        rule = make_rule("pct_spike", window_days=3, increase_pct=50, min_baseline_ms=1)
        alerts = evaluate_pct_spike(records, rule)
        self.assertEqual([a["date"] for a in alerts], [date(2026, 9, 4)])

    def test_error_budget_includes_today_and_requires_full_window(self):
        records = make_records([100, 100, 100], [0.01, 0.02, 0.04])
        rule = make_rule("error_budget_burn", window_days=3, max_avg_error_rate=0.02)
        alerts = evaluate_error_budget(records, rule)
        self.assertEqual([a["date"] for a in alerts], [date(2026, 9, 3)])

    def test_error_budget_equal_threshold_does_not_fire(self):
        records = make_records([1, 1], [0.01, 0.03])
        rule = make_rule("error_budget_burn", window_days=2, max_avg_error_rate=0.02)
        self.assertEqual(evaluate_error_budget(records, rule), [])

    def test_error_budget_missing_day_invalidates_window(self):
        records = make_records([1, 1, 1], [0.1, 0.1, 0.1])
        records.pop(date(2026, 9, 2))
        rule = make_rule("error_budget_burn", window_days=2, max_avg_error_rate=0.01)
        self.assertEqual(evaluate_error_budget(records, rule), [])

    def test_error_budget_alerts_again_after_condition_clears(self):
        # window=1 makes each day's value the full window.
        records = make_records([1] * 4, [0.03, 0.01, 0.03, 0.04])
        rule = make_rule("error_budget_burn", window_days=1, max_avg_error_rate=0.02)
        alerts = evaluate_error_budget(records, rule)
        self.assertEqual([a["date"] for a in alerts], [date(2026, 9, 1), date(2026, 9, 3)])

    def test_volatility_includes_today(self):
        records = make_records([100, 150, 220])
        rule = make_rule("p95_volatility", window_days=3, max_range_ms=100)
        alerts = evaluate_volatility(records, rule)
        self.assertEqual([a["date"] for a in alerts], [date(2026, 9, 3)])

    def test_volatility_only_fires_on_first_true_day(self):
        records = make_records([100, 120, 230, 240])
        rule = make_rule("p95_volatility", window_days=3, max_range_ms=100)
        alerts = evaluate_volatility(records, rule)
        self.assertEqual([a["date"] for a in alerts], [date(2026, 9, 3)])

    def test_volatility_equal_threshold_does_not_fire(self):
        records = make_records([100, 150, 200])
        rule = make_rule("p95_volatility", window_days=3, max_range_ms=100)
        self.assertEqual(evaluate_volatility(records, rule), [])

    def test_volatility_needs_full_calendar_window(self):
        records = make_records([100, 300])
        records.pop(date(2026, 9, 2))
        rule = make_rule("p95_volatility", window_days=2, max_range_ms=10)
        self.assertEqual(evaluate_volatility(records, rule), [])

    def test_multiple_rules_and_sorting_by_date_then_id(self):
        telemetry = {"/api": make_records([100, 400, 410], [0.01, 0.03, 0.04])}
        rules = [
            make_rule("sla_breach", id="10", max_ms=300, consecutive_days=2, cooldown_days=0),
            make_rule("error_budget_burn", id="2", window_days=2, max_avg_error_rate=0.02),
        ]
        alerts = evaluate_all_rules(telemetry, rules)
        self.assertEqual([(a["date"], a["rule_id"]) for a in alerts], [
            (date(2026, 9, 3), "2"), (date(2026, 9, 3), "10")
        ])

    def test_empty_rules_produce_no_alerts(self):
        telemetry = {"/api": make_records([900, 1000])}
        self.assertEqual(evaluate_all_rules(telemetry, []), [])

    def test_rule_for_unknown_endpoint_produces_no_alert(self):
        telemetry = {"/known": make_records([500, 500])}
        rule = make_rule("sla_breach", endpoint="/unknown", max_ms=1, consecutive_days=1, cooldown_days=0)
        self.assertEqual(evaluate_all_rules(telemetry, [rule]), [])

    def test_format_matches_expected_rule_description(self):
        telemetry = {"/v1/payments": make_records([310, 320])}
        rule = make_rule("sla_breach", endpoint="/v1/payments", max_ms=300, consecutive_days=2, cooldown_days=3)
        alert = evaluate_all_rules(telemetry, [rule])[0]
        self.assertIn("sla_breach > 300ms (2d)", format_alert(alert))


if __name__ == "__main__":
    unittest.main(verbosity=2)
