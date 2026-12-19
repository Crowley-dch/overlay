"""Measure failover to a prepared tunnel on the local experimental stand."""
from __future__ import annotations

import argparse
import asyncio
import logging
import random
import secrets
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from overlay.config import load_config
from overlay.metrics.writer import new_run_dir, write_json, write_jsonl
from run_scale import _source_revision, _start_network, _summary, _wait_convergence


async def run(config: str, n: int, trials: int, seed: int | None) -> Path:
    cfg = load_config(config)
    started_at = datetime.now(timezone.utc).isoformat()
    if n < cfg.tunnel.relay_count + 3 or trials < 1:
        raise ValueError("Недостаточно узлов или испытаний")
    seed = seed if seed is not None else secrets.randbits(64)
    random.seed(seed)
    logging.basicConfig(level=cfg.logging.level, format=cfg.logging.format)
    run_dir = new_run_dir(
        Path("data") / "runs", prefix=f"pool-{cfg.bootstrap.scheme}-n{n}"
    )
    nodes, plan, startup = await _start_network(config, n, run_dir)
    events = []
    try:
        convergence = await _wait_convergence(nodes)
        # Cycle through distinct initiators so cooldown from a previous
        # injection is not systematically reused in the next scenario.
        order = random.sample(nodes, len(nodes))
        for i in range(trials):
            a = order[i % len(order)]
            b = random.choice([node for node in nodes if node is not a])
            entry = {
                "trial": i, "initiator": a.node_id.hex(),
                "destination": b.node_id.hex(),
                "injected": False, "recovered": False, "used_prepared": False,
            }
            pool = None
            failed = None
            try:
                started = time.monotonic()
                pool = await a.open_tunnel_pool(b.self_contact())
                entry["pool_build_duration"] = time.monotonic() - started
                entry["before"] = pool.snapshot()
                primary = pool.tunnel_id
                route = a._tunnel_routes[primary]
                relay = random.choice(route.relays)
                failed = next(node for node in nodes if node.node_id == relay.node_id)
                entry["failed_relay"] = relay.node_id_hex
                entry["prepared_ids"] = [tid.hex() for tid in pool.tunnel_ids]
                await failed.stop()
                entry["injected"] = True
                payload = f"pool-switch-{i}".encode()
                response = await pool.send_message(payload)
                entry.update(pool.last_delivery)
                entry["after"] = pool.snapshot()
                entry["recovered"] = (
                    response == b"delivered:" + payload
                    and pool.tunnel_id != primary
                    and pool.tunnel_id.hex() in entry["prepared_ids"]
                    and entry["used_prepared"]
                )
            except Exception as exc:
                entry["error"] = repr(exc)
            finally:
                if failed is not None and entry["injected"]:
                    await failed.start()
                if pool is not None:
                    await pool.close()
            events.append(entry)
    finally:
        for node in nodes:
            await node.stop()

    summary = {
        "trials": trials,
        "injections": sum(bool(row["injected"]) for row in events),
        "prepared_switches": sum(bool(row["recovered"]) for row in events),
        "prepared_switch_rate": sum(bool(row["recovered"]) for row in events) / trials,
        "failure_detection_duration": _summary([
            row["failure_detection_duration"] for row in events
            if row.get("failure_detection_duration") is not None
        ]),
        "switch_duration": _summary([
            row["switch_duration"] for row in events
            if row["recovered"] and row.get("switch_duration") is not None
        ]),
        "pool_build_duration": _summary([
            row["pool_build_duration"] for row in events if "pool_build_duration" in row
        ]),
        "refill_duration": _summary([
            row["refill_duration"] for row in events if "refill_duration" in row
        ]),
        "fully_refilled": sum(
            row.get("ready_after", 0) >= cfg.tunnel.pool_size for row in events
        ),
    }
    write_json(run_dir / "manifest.json", {
        **_source_revision(config), "started_at_utc": started_at,
        "configuration": asdict(cfg), "netem": None, "bootstrap": plan.describe(),
        "scenario": "prepared_pool_failover", "config": config,
        "scheme": cfg.bootstrap.scheme, "n": n, "k": cfg.dht.k,
        "alpha": cfg.dht.alpha, "r": cfg.dht.replication_factor,
        "pool_size": cfg.tunnel.pool_size, "relay_count": cfg.tunnel.relay_count,
        "seed": seed, "trials": trials, "startup_duration": startup,
        "time_unit": "seconds", "clock": "monotonic",
    })
    write_json(run_dir / "plan.json", plan.describe())
    write_json(run_dir / "convergence.json", convergence)
    write_jsonl(run_dir / "pool_failures.jsonl", events)
    write_json(run_dir / "summary.json", summary)
    print(f"Пул: {cfg.tunnel.pool_size}, N={n}, ретрансляторов={cfg.tunnel.relay_count}")
    print(f"Инъекции отказов: {summary['injections']}/{trials}")
    print(f"Переключения на подготовленный резерв: {summary['prepared_switches']}/{trials}")
    print(f"Пополнение пула: {summary['fully_refilled']}/{trials}")
    if summary["switch_duration"]["count"]:
        print(f"Медиана переключения: {summary['switch_duration']['median']:.6f} с")
    print(f"Результаты: {run_dir}")
    return run_dir


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", nargs="?", default="configs/star.yaml")
    parser.add_argument("-n", type=int, default=20)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()
    asyncio.run(run(args.config, args.n, args.trials, args.seed))