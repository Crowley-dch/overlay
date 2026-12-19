"""Matched comparison on the local stand: same identities and fault schedule."""
from __future__ import annotations

import argparse
import asyncio
import copy
import logging
import random
import secrets
import time
from datetime import datetime, timezone
from dataclasses import asdict
from pathlib import Path

from overlay.bootstrap import build_plan
from overlay.config import load_config
from overlay.identity import Identity, IdentityStore
from overlay.metrics.writer import new_run_dir, write_json, write_jsonl
from overlay.node import Node
from run_scale import _source_revision, _summary, _wait_convergence


def build_schedule(n: int, trials: int, seed: int, fault_every: int):
    rng = random.Random(seed)
    schedule = []
    for trial in range(trials):
        a, b = rng.sample(range(n), 2)
        failed = None
        if fault_every and (trial + 1) % fault_every == 0:
            failed = rng.choice([i for i in range(n) if i not in (a, b)])
        schedule.append({
            "trial": trial, "initiator_index": a,
            "destination_index": b, "failed_index": failed,
        })
    return schedule


async def _run_one(cfg, identities, schedule, strategy, root, seed, source_meta):
    started_at = datetime.now(timezone.utc).isoformat()
    config = copy.deepcopy(cfg)
    config.dht.relay_strategy = strategy
    run_dir = root / strategy
    run_dir.mkdir()
    random.seed(seed)
    nodes = []
    events = []
    try:
        for i, identity in enumerate(identities):
            node_cfg = copy.deepcopy(config)
            node_cfg.node.port = 0
            node_cfg.node.state_dir = str(run_dir / f"node-{i:02d}")
            IdentityStore(node_cfg.node.state_dir).save(identity)
            node = Node(node_cfg)
            await node.start()
            nodes.append(node)
        plan = build_plan(config.bootstrap.scheme, [node.self_contact() for node in nodes])
        by_id = {node.node_id.hex(): node for node in nodes}
        for _ in range(2):
            for nid in plan.launch_order:
                seeds = plan.seeds_for(nid)
                if seeds:
                    await by_id[nid].bootstrap(seeds)
        convergence = await _wait_convergence(nodes)
        write_json(run_dir / "convergence.json", convergence)
        write_json(run_dir / "bootstrap.json", plan.describe())

        for scenario in schedule:
            a = nodes[scenario["initiator_index"]]
            b = nodes[scenario["destination_index"]]
            failed_index = scenario["failed_index"]
            stopped = nodes[failed_index] if failed_index is not None else None
            event = {
                **scenario, "strategy": strategy,
                "initiator": a.node_id.hex(), "destination": b.node_id.hex(),
                "fault_injected": False, "built": False, "delivered": False,
            }
            secure = None
            try:
                if stopped is not None:
                    await stopped.stop()
                    event["fault_injected"] = True
                    event["failed_node_id"] = stopped.node_id.hex()
                started = time.monotonic()
                secure = await a.open_secure_tunnel(
                    b.self_contact(), relay_count=config.tunnel.relay_count
                )
                event["build_duration"] = time.monotonic() - started
                event["built"] = True
                route = a._tunnel_routes[secure.tunnel_id]
                event["route"] = [c.node_id_hex for c in route.hops]
                payload = f"strategy-{scenario['trial']}".encode()
                started = time.monotonic()
                result = await secure.send_message(payload)
                event["message_duration"] = time.monotonic() - started
                event["delivered"] = result == b"delivered:" + payload
            except Exception as exc:
                event["error"] = repr(exc)
            finally:
                if stopped is not None and event["fault_injected"]:
                    await stopped.start()
                if secure is not None:
                    await a.close_secure_tunnel(secure)
            events.append(event)

        write_json(run_dir / "profiles.json", {
            node.node_id.hex(): node.relay_profiles.snapshot() for node in nodes
        })
        write_json(run_dir / "manifest.json", {
            **source_meta, "started_at_utc": started_at, "netem": None,
            "bootstrap": plan.describe(),
            "configuration": asdict(config), "seed": seed,
            "node_ids": [identity.node_id.hex() for identity in identities],
            "n": len(identities), "trials": len(schedule),
            "clock": "monotonic", "time_unit": "seconds",
        })
    finally:
        for node in nodes:
            await node.stop()

    write_jsonl(run_dir / "trials.jsonl", events)
    summary = {
        "strategy": strategy, "trials": len(events),
        "built": sum(row["built"] for row in events),
        "delivered": sum(row["delivered"] for row in events),
        "fault_injections": sum(row["fault_injected"] for row in events),
        "build_success_rate": sum(row["built"] for row in events) / len(events),
        "delivery_success_rate": sum(row["delivered"] for row in events) / len(events),
        "build_duration": _summary([row["build_duration"] for row in events if row["built"]]),
        "message_duration": _summary([row["message_duration"] for row in events if row["delivered"]]),
    }
    write_json(run_dir / "summary.json", summary)
    return summary


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("config", nargs="?", default="configs/star.yaml")
    parser.add_argument("-n", type=int, default=20)
    parser.add_argument("--relay-count", type=int, default=None)
    parser.add_argument("--trials", type=int, default=40)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--fault-every", type=int, default=3)
    args = parser.parse_args()
    cfg = load_config(args.config)
    if args.relay_count is not None:
        cfg.tunnel.relay_count = args.relay_count
    if (
        cfg.tunnel.relay_count < 2 or cfg.tunnel.relay_count + 2 > cfg.tunnel.max_hops
        or args.n < cfg.tunnel.relay_count + 3 or args.trials < 1 or args.fault_every < 0
    ):
        raise ValueError("Недопустимые параметры эксперимента")
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    logging.basicConfig(level="WARNING", format=cfg.logging.format)
    root = new_run_dir(Path("data") / "runs", prefix="strategy-compare")
    schedule = build_schedule(args.n, args.trials, seed, args.fault_every)
    # Generate independent lab identities once for this matched run;
    # neither identity keys nor raw state are included in summary artifacts.
    identities = [Identity.generate() for _ in range(args.n)]
    write_json(root / "schedule.json", schedule)
    results = []
    source_meta = _source_revision(args.config)
    for strategy in ("random", "rating"):
        result = await _run_one(cfg, identities, schedule, strategy, root, seed, source_meta)
        results.append(result)
        print(
            f"{strategy}: построено {result['built']}/{args.trials}, "
            f"доставлено {result['delivered']}/{args.trials}, "
            f"инъекций {result['fault_injections']}"
        )
    write_json(root / "summary.json", results)
    print(f"Результаты: {root}")


if __name__ == "__main__":
    asyncio.run(main())