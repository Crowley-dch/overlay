"""Regression tests for the experiment planner without elevated privileges."""
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
try:
    import run_netem  # type: ignore[reportMissingImports]
finally:
    sys.path.pop(0)


def test_one_factor_at_a_time():
    base, delay, loss = run_netem.profiles(5, 0.1)
    assert (base["delay_ms"], base["loss_pct"]) == (0, 0)
    assert (delay["delay_ms"], delay["loss_pct"]) == (5, 0)
    assert (loss["delay_ms"], loss["loss_pct"]) == (0, 0.1)


def test_schedule_reproducible_and_distinct_endpoints():
    first = run_netem.schedule(20, 30, 42)
    assert first == run_netem.schedule(20, 30, 42)
    pairs, endpoints = first
    assert len(pairs) == 30
    assert all(a != b and 0 <= a < 20 and 0 <= b < 20 for a, b in pairs)
    assert endpoints[0] != endpoints[1]


def test_guard_never_changes_parent_namespace():
    with patch.object(run_netem, "namespace_id", return_value="net:[123]"), \
         patch.object(run_netem, "command") as command:
        with pytest.raises(RuntimeError):
            run_netem.apply_netem(run_netem.profiles(5, 0.1)[0], "net:[123]")
        command.assert_not_called()


def test_failure_is_counted_not_in_success_latency():
    data = run_netem.describe_rows([
        {"success": True, "duration_seconds": 0.25},
        {"success": False, "duration_seconds": 10},
    ])
    assert data["attempts"] == 2
    assert data["success_rate"] == 0.5
    assert data["duration_seconds"]["median"] == 0.25