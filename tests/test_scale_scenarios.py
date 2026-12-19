import asyncio
import importlib.util
from pathlib import Path
from types import SimpleNamespace


spec = importlib.util.spec_from_file_location(
    "run_scale",
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "run_scale.py",
)

scale = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scale)


class FakeRouting:

    def __init__(self):
        self.known = set()

    def get(self, node_id):
        return (
            node_id
            if node_id in self.known
            else None
        )

    def __len__(self):
        return len(self.known)


class FakeNode:

    def __init__(self, value):
        self.node_id = value.to_bytes(32, "big")

        self.routing = SimpleNamespace(
            routing=FakeRouting()
        )

    async def lookup_node(self, target):

        self.routing.routing.known.add(target)

        intermediate = (
            (999).to_bytes(32, "big").hex()
        )

        stats = SimpleNamespace(
            lookup_id="sample",
            iterations=1,
            rpc_count=1,
            duration=0.01,
            timeouts=0,
            errors=0,
            candidates_seen=1,
            queried_by_iteration=[
                [intermediate]
            ],
        )

        return [
            SimpleNamespace(node_id=target)
        ], stats


def test_unknown_target_sample_collects_30_distinct_pairs():

    nodes = [
        FakeNode(i)
        for i in range(10)
    ]

    result = asyncio.run(
        scale._nondegeneracy_check(
            nodes,
            {"success_rate": 1.0},
            initial_k=4,
        )
    )

    samples = result["sample_lookups"]

    assert len(samples) == 30

    assert len({
        (row["initiator"], row["target"])
        for row in samples
    }) == 30

    assert all(
        not row["was_known_before"]
        for row in samples
    )

    assert result["sample_criterion_met"]


def test_too_few_unknown_pairs_does_not_pass():

    nodes = [
        FakeNode(i)
        for i in range(3)
    ]

    result = asyncio.run(
        scale._nondegeneracy_check(
            nodes,
            {"success_rate": 1.0},
            initial_k=4,
        )
    )

    assert result["sample_lookups_count"] == 6

    assert not result["sample_criterion_met"]


def test_known_before_is_measured_before_lookup():

    nodes = [
        FakeNode(1),
        FakeNode(2),
    ]

    rows = asyncio.run(
        scale._lookup_series(
            nodes,
            count=1,
        )
    )

    assert len(rows) == 1

    assert not rows[0]["was_known_before"]

    assert rows[0]["found"]


def test_convergence_requires_two_consecutive_successes(
    monkeypatch,
):

    nodes = [
        FakeNode(1),
        FakeNode(2),
    ]

    rates = iter([
        1.0,
        0.8,
        1.0,
        1.0,
    ])

    async def control_round(_nodes):

        return {
            "success_rate": next(rates)
        }

    monkeypatch.setattr(
        scale,
        "_convergence_round",
        control_round,
    )

    result = asyncio.run(
        scale._wait_convergence(nodes)
    )

    assert result["converged"]

    assert result["rounds_used"] == 4