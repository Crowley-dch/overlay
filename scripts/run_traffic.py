"""Measure framed-protocol overhead on the local stand, excluding TCP/IP overhead."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import logging
import random
import time
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from overlay.config import load_config
from overlay.metrics.writer import new_run_dir, write_json, write_jsonl
from overlay.transport.connection import Connection
from overlay.transport.frame import MessageType
from run_scale import _source_revision, _start_network, _wait_convergence, _summary


def overhead(framed_bytes, payload_bytes, hops):
    useful = payload_bytes * hops
    if useful <= 0 or framed_bytes < useful:
        raise ValueError("Invalid byte counts")
    return {"useful_hop_bytes": useful, "overhead_bytes": framed_bytes - useful,
            "overhead_fraction": (framed_bytes - useful) / framed_bytes}


async def run(args):
    cfg = load_config(args.config)
    if (args.n < cfg.tunnel.relay_count + 2 or args.trials < 1
            or any(not 0 < s <= cfg.files.max_file_size for s in args.sizes)):
        raise ValueError("Некорректные параметры")
    random.seed(args.seed)
    logging.basicConfig(level="WARNING", format=cfg.logging.format)
    root = new_run_dir(Path("data") / "runs", "traffic")
    started_at = datetime.now(timezone.utc).isoformat()
    nodes, plan, _ = await _start_network(args.config, args.n, root)
    tunnel = None
    rows = []
    try:
        convergence = await _wait_convergence(nodes)
        write_json(root / "convergence.json", convergence)
        write_json(root / "manifest.json", {
            **_source_revision(args.config), "started_at_utc": started_at,
            "configuration": asdict(cfg), "bootstrap": plan.describe(),
            "clock": "monotonic", "time_unit": "seconds", "seed": args.seed, "n": args.n,
            "scope": "successful Connection.send frames during established file transfer",
            "netem": None, "sizes": args.sizes, "trials": args.trials,
        })
        if not convergence["converged"]:
            raise RuntimeError("Сеть не сошлась")
        a, b = random.sample(nodes, 2)
        tunnel = await a.open_secure_tunnel(b.self_contact())
        original = Connection.send
        for size in args.sizes:
            payload = random.Random(args.seed + size).randbytes(size)
            digest = hashlib.sha256(payload).hexdigest()
            source = root / f"source-{size}.bin"
            source.write_bytes(payload)
            for i in range(args.trials):
                name = f"traffic-{size}-{i}.bin"
                by_type = Counter()
                counts = Counter()

                async def measured(connection, frame):
                    await original(connection, frame)
                    # Same frame length as supplied to StreamWriter.write.
                    # Version override changes no bytes of length.
                    label = MessageType(frame.msg_type).name
                    by_type[label] += len(frame.encode())
                    counts[label] += 1

                route = a._tunnel_routes.get(tunnel.tunnel_id)
                session_before = tunnel.session_id
                route_before = tunnel.tunnel_id
                row = {"trial": i, "payload_bytes": size, "success": False,
                       "session_unchanged": False,
                       "hops": len(route.hops) - 1 if route else 0}
                t = time.monotonic()
                try:
                    with patch.object(Connection, "send", measured):
                        meta = await tunnel.send_file(source, remote_name=name)
                    received = Path(b._config.node.state_dir) / "received" / name
                    row["success"] = (
                        meta.sha256_hex == digest and received.exists()
                        and hashlib.sha256(received.read_bytes()).hexdigest() == digest
                    )
                    row["session_unchanged"] = (
                        session_before == tunnel.session_id and route_before == tunnel.tunnel_id
                    )
                    row["framed_bytes"] = sum(by_type.values())
                    if row["success"] and row["session_unchanged"]:
                        row.update(overhead(row["framed_bytes"], size, row["hops"]))
                except Exception as exc:
                    row["error"] = repr(exc)
                row["duration_seconds"] = time.monotonic() - t
                row["frame_bytes_by_outer_type"] = dict(by_type)
                row["frame_count_by_outer_type"] = dict(counts)
                rows.append(row)
    finally:
        if tunnel is not None:
            await a.close_secure_tunnel(tunnel)
        for node in nodes:
            await node.stop()
        write_jsonl(root / "traffic.jsonl", rows)

    summary = {}
    for size in args.sizes:
        samples = [r for r in rows if r["payload_bytes"] == size]
        valid = [r["overhead_fraction"] for r in samples if "overhead_fraction" in r]
        stats = _summary(valid) if valid else {
            "count": 0, "min": None, "max": None, "mean": None, "median": None, "p95": None
        }
        summary[str(size)] = {"attempts": len(samples), "valid": len(valid),
                              "overhead_fraction": stats}
        display = f"{100 * stats['median']:.2f}%" if valid else "нет валидных данных"
        print(f"{size} байт: {len(valid)}/{len(samples)} валидных измерений, "
              f"медиана overhead {display}")
    write_json(root / "summary.json", summary)
    print(f"Результаты: {root}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", default="configs/star.yaml")
    parser.add_argument("-n", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--sizes", nargs="+", type=int, default=[65536, 262144])
    parser.add_argument("--trials", type=int, default=5)
    asyncio.run(run(parser.parse_args()))