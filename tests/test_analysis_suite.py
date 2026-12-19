"""Small checks for transparent statistics and framed-traffic accounting."""
import sys
import json
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
try:
    import analyze_suite  # type: ignore[reportMissingImports]
    import run_traffic  # type: ignore[reportMissingImports]
finally:
    sys.path.pop(0)


def test_p95_requires_twenty_observations():
    assert analyze_suite.summarize(range(19))["p95"] is None
    stats = analyze_suite.summarize(range(20))
    assert stats["n"] == 20
    assert stats["median"] == 9.5
    assert stats["p95"] == pytest.approx(18.05)
    assert analyze_suite.summarize([])["mean"] is None


def test_rates_count_failures_and_weight_actual_trials():
    c = analyze_suite.Collector()
    c.trial("scale", "star", "lookup", 1, "one", 1)
    c.trial("scale", "star", "lookup", 2, "two", 3)
    row = c.rates()[0]
    assert row["attempts"] == 4
    assert row["successes"] == 3
    assert row["rate"] == 0.75


def test_statistics_keep_observed_zero_and_all_values():
    c = analyze_suite.Collector()
    for value in (0, 1, 100):
        c.number("scale", "star", "duration", value, "s", "run")
    row = c.statistics()[0]
    assert row["min"] == 0 and row["max"] == 100
    assert row["n"] == 3 and row["median"] == 1
    with pytest.raises(ValueError):
        c.number("scale", "star", "duration", float("nan"), "s", "run")


def test_overhead_counts_payload_copy_per_hop():
    row = run_traffic.overhead(800, 100, 4)
    assert row["useful_hop_bytes"] == 400
    assert row["overhead_bytes"] == 400
    assert row["overhead_fraction"] == 0.5
    with pytest.raises(ValueError):
        run_traffic.overhead(300, 100, 4)


def test_baseline_smoke_cannot_be_reported_as_netem(tmp_path):
    base = tmp_path / "baseline"
    base.mkdir()
    (base / "manifest.json").write_text(json.dumps({"netem_applied": False}))
    with pytest.raises(ValueError):
        analyze_suite.collect_netem(analyze_suite.Collector(), tmp_path)