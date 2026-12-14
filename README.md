# API Latency SLA Monitor

A Python CLI that reads daily endpoint telemetry from CSV, evaluates SLA rules from JSON, and prints alerts ordered by date and rule ID.

## Run

Requires Python 3.10+. No third-party packages are needed.

```bash
python alerts.py telemetry.csv rules.json
python -m unittest -v
```

The rules file must be a top-level JSON array, matching the official Wissen brief.

## Validation and assumptions

- Required CSV columns: `date`, `endpoint`, `p95_ms`, `error_rate`. Dates use `YYYY-MM-DD`; latency must be non-negative; error rate must be in `[0, 1]`.
- Duplicate endpoint/date rows and duplicate rule IDs are rejected. Extra CSV columns are allowed.
- Consecutive days and windows mean calendar days. A missing day breaks an SLA streak and makes a window containing that day incomplete; missing values are never treated as zero.
- `pct_spike` uses the previous N days (excluding today). Error-budget and volatility windows use N days including today.
- Windowed rules alert on a false-to-true transition. The first complete window that is already true is treated as the first trigger; an incomplete window resets the transition state.
- An SLA alert fires once per continuous breach episode when its streak first reaches the configured length. If a new episode reaches that point during cooldown, it is suppressed rather than delayed.
- An empty rules array is valid and prints no alerts. An empty or header-only CSV is rejected.

## AI assistance and verification

AI helped draft the code, tests, and documentation. Prompts included: “Implement the four rules from the build brief”, “identify missing-data and boundary edge cases”, and “write unittest cases for thresholds, cooldown, and rolling windows”.

An earlier AI explanation incorrectly suggested wrapping rules in `{"rules": [...]}`. The PDF shows a top-level array, so the loader and tests were changed to require that format. The first AI-drafted test helper also passed `cooldown_days` twice when overriding it; the failing tests exposed this fixture error, which was corrected. The comparisons were checked against the brief: percentage spike uses `>=`; error-budget and volatility use strict `>`.
