"""Tests for the lab planner; never modify the real firewall."""
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
try:
    import run_underlay  # type: ignore[reportMissingImports]
finally:
    sys.path.pop(0)


def test_lab_addresses_are_local_and_distinct():
    addresses = run_underlay.lab_addresses(20)
    assert len(set(addresses)) == 20
    assert addresses[0] == "127.0.0.2"
    assert addresses[-1] == "127.0.0.21"
    for count in (3, 201):
        with pytest.raises(ValueError):
            run_underlay.lab_addresses(count)


def test_rule_only_targets_lab_ip():
    rule = run_underlay.restriction_rules("127.0.0.21")
    assert "ip daddr 127.0.0.21 counter reject" in rule
    assert "policy accept" in rule
    for target in ("192.0.2.1", "127.0.0.1", "127.0.0.21; drop"):
        with pytest.raises(ValueError):
            run_underlay.restriction_rules(target)


def test_namespace_guard_prevents_firewall_change():
    with patch.object(run_underlay, "namespace_id", return_value="net:[123]"), \
         patch.object(run_underlay, "command") as command:
        with pytest.raises(RuntimeError):
            run_underlay.install_restriction("127.0.0.21", "net:[123]")
        command.assert_not_called()


def test_criterion_requires_all_control_checks():
    def row(restricted, reachable):
        return {"target_restricted": restricted, "tcp_connected": reachable,
                "authenticated_ping": reachable}

    baseline = [row(True, True), row(False, True)]
    restricted = [row(True, False), row(False, True)]
    assert all(run_underlay.checks(baseline, restricted, baseline, 2).values())
    assert not all(run_underlay.checks(baseline, restricted, baseline, 0).values())
    assert not all(run_underlay.checks(baseline, restricted, [], 2).values())
    assert not all(run_underlay.checks(baseline, baseline, baseline, 2).values())


def test_firewall_counter_from_json():
    snapshot = {"nftables": [
        {"metainfo": {}},
        {"rule": {"expr": [{"match": {}}, {"counter": {"packets": 4, "bytes": 240}}]}},
    ]}
    assert run_underlay.restriction_counter(snapshot) == 4