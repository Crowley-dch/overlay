"""Steady-state experiment in a private Linux network namespace.

The ordinary baseline-only smoke mode never invokes ip or tc.
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import logging
import os
import random
import shutil
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from overlay.bootstrap import build_plan
from overlay.config import load_config
from overlay.identity import Identity, IdentityStore
from overlay.metrics.writer import new_run_dir, write_json, write_jsonl
from overlay.node import Node
from run_scale import _summary, _wait_convergence


def namespace_id():
    return os.readlink("/proc/self/ns/net")


def command(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout


def profiles(delay_ms, loss_pct):
    return [
        {"name": "baseline", "delay_ms": 0.0, "loss_pct": 0.0},
        {"name": "delay", "delay_ms": delay_ms, "loss_pct": 0.0},
        {"name": "loss", "delay_ms": 0.0, "loss_pct": loss_pct},
    ]


def apply_netem(profile, parent_namespace):
    if not parent_namespace or namespace_id() == parent_namespace:
        raise RuntimeError("Отказ: tc разрешён только в новом сетевом пространстве")
    command("tc", "qdisc", "replace", "dev", "lo", "root", "netem",
            "delay", f"{profile['delay_ms']}ms",
            "loss", f"{profile['loss_pct']}%")
    return command("tc", "-s", "qdisc", "show", "dev", "lo")


def validation(args, cfg):
    if args.n < cfg.tunnel.relay_count + 2:
        raise ValueError("Недостаточно узлов для заданного числа ретрансляторов")
    if min(args.lookups, args.messages, args.file_trials) <= 0:
        raise ValueError("Число наблюдений должно быть положительным")
    if not 0 < args.delay_ms <= 1000 or not 0 < args.loss_pct < 100:
        raise ValueError("Некорректные задержка или процент потерь")
    if not args.sizes or len(set(args.sizes)) != len(args.sizes):
        raise ValueError("Укажите различные размеры файлов")
    if any(size < 1 or size > cfg.files.max_file_size for size in args.sizes):
        raise ValueError("Размер файлов вне лимита конфигурации")


def schedule(n, trials, seed):
    rng = random.Random(seed)
    return [rng.sample(range(n), 2) for _ in range(trials)], rng.sample(range(n), 2)


def describe_rows(rows):
    successful = [row for row in rows if row["success"]]
    return {"attempts": len(rows), "successful": len(successful),
            "success_rate": len(successful) / len(rows) if rows else None,
            "duration_seconds": _summary([row["duration_seconds"] for row in successful])}


def source_digest(config_path):
    root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    paths = sorted(list((root / "src").rglob("*.py")) +
                   list((root / "scripts").glob("*.py")))
    for path in paths:
        digest.update(str(path.relative_to(root)).encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    digest.update(Path(config_path).read_bytes())
    return digest.hexdigest()


def code_revision():
    try:
        return command("git", "rev-parse", "HEAD").strip()
    except (OSError, subprocess.CalledProcessError):
        return None


async def run_profile(cfg, args, identities, pairs, endpoints, profile, root):
    name = profile["name"]
    path = root / name
    path.mkdir()
    random.seed(args.seed)
    nodes = []
    lookup_rows, message_rows, file_rows = [], [], []
    tunnel = None
    build_row = {"success": False}
    started_at = datetime.now(timezone.utc).isoformat()
    try:
        # Bootstrap all profiles with identical conditions. Impairment is
        # applied only after convergence, to isolate steady-state metrics.
        if not args.baseline_only:
            apply_netem(profiles(args.delay_ms, args.loss_pct)[0], args.parent_namespace)
        for i, identity in enumerate(identities):
            node_cfg = copy.deepcopy(cfg)
            node_cfg.node.host = "127.0.0.1"
            node_cfg.node.port = 0
            node_cfg.node.state_dir = str(path / f"node-{i:02d}")
            IdentityStore(node_cfg.node.state_dir).save(identity)
            node = Node(node_cfg)
            await node.start()
            nodes.append(node)
        plan = build_plan(cfg.bootstrap.scheme, [node.self_contact() for node in nodes])
        mapping = {node.node_id.hex(): node for node in nodes}
        for _ in range(2):
            for nid in plan.launch_order:
                seeds = plan.seeds_for(nid)
                if seeds:
                    await mapping[nid].bootstrap(seeds)
        convergence = await _wait_convergence(nodes)
        write_json(path / "convergence.json", convergence)
        write_json(path / "manifest.json", {
            "started_at_utc": started_at, "code_revision": code_revision(),
            "source_and_config_sha256": source_digest(args.config),
            "clock": "monotonic", "time_unit": "seconds", "seed": args.seed,
            "n": len(nodes), "configuration": asdict(cfg), "bootstrap": plan.describe(),
            "effective_node_host": "127.0.0.1", "effective_ports": [node.port for node in nodes],
            "node_ids": [node.node_id.hex() for node in nodes],
            "netem": profile if not args.baseline_only else None,
            "netem_applied": not args.baseline_only, "phase": "post_convergence",
            "converged": convergence["converged"],
        })
        if not convergence["converged"]:
            raise RuntimeError("Сеть не сошлась до начала измерений")
        if not args.baseline_only:
            (path / "qdisc-before.txt").write_text(
                apply_netem(profile, args.parent_namespace), encoding="utf-8")

        for i, (src, dst) in enumerate(pairs):
            a, b = nodes[src], nodes[dst]
            row = {"trial": i, "source": a.node_id.hex(), "target": b.node_id.hex(),
                   "target_initially_known": a.routing.routing.get(b.node_id) is not None,
                   "success": False}
            t = time.monotonic()
            try:
                contacts, stats = await a.lookup_node(b.node_id)
                row.update(success=any(c.node_id == b.node_id for c in contacts),
                           rpc=stats.rpc_count, iterations=stats.iterations,
                           timeouts=stats.timeouts, errors=stats.errors)
            except Exception as exc:
                row["error"] = repr(exc)
            row["duration_seconds"] = time.monotonic() - t
            lookup_rows.append(row)

        a, b = (nodes[i] for i in endpoints)
        t = time.monotonic()
        try:
            tunnel = await a.open_secure_tunnel(b.self_contact())
            build_row["success"] = True
            build_row["route"] = a._tunnel_routes[tunnel.tunnel_id].describe()
        except Exception as exc:
            build_row["error"] = repr(exc)
        build_row["duration_seconds"] = time.monotonic() - t
        for i in range(args.messages + 1):
            payload = f"netem-message-{i}".encode()
            row = {"trial": i, "phase": "first" if i == 0 else "established",
                   "success": False, "session_unchanged": False}
            t = time.monotonic()
            try:
                if tunnel is None:
                    raise RuntimeError("Туннель не построен")
                previous = tunnel.session_id
                ack = await tunnel.send_message(payload)
                row["success"] = ack == b"delivered:" + payload
                row["session_unchanged"] = tunnel.session_id == previous
            except Exception as exc:
                row["error"] = repr(exc)
            row["duration_seconds"] = time.monotonic() - t
            message_rows.append(row)

        for size in args.sizes:
            payload = random.Random(args.seed + size).randbytes(size)
            digest = hashlib.sha256(payload).hexdigest()
            source = path / f"source-{size}.bin"
            source.write_bytes(payload)
            for i in range(args.file_trials):
                remote_name = f"transfer-{size}-{i}.bin"
                row = {"trial": i, "payload_bytes": size, "sha256": digest, "success": False}
                t = time.monotonic()
                try:
                    if tunnel is None:
                        raise RuntimeError("Туннель не построен")
                    meta = await tunnel.send_file(source, remote_name=remote_name)
                    received = path / f"node-{endpoints[1]:02d}" / "received" / remote_name
                    row["success"] = (
                        meta.size == size and meta.sha256_hex == digest
                        and received.exists() and hashlib.sha256(received.read_bytes()).hexdigest() == digest
                    )
                except Exception as exc:
                    row["error"] = repr(exc)
                row["duration_seconds"] = time.monotonic() - t
                row["goodput_bytes_per_second"] = (
                    size / row["duration_seconds"] if row["success"] else None
                )
                file_rows.append(row)
        if not args.baseline_only:
            (path / "qdisc-after.txt").write_text(
                command("tc", "-s", "qdisc", "show", "dev", "lo"), encoding="utf-8")
    finally:
        if tunnel is not None:
            await a.close_secure_tunnel(tunnel)
        for node in nodes:
            await node.stop()
        write_jsonl(path / "lookup.jsonl", lookup_rows)
        write_jsonl(path / "messages.jsonl", message_rows)
        write_jsonl(path / "files.jsonl", file_rows)
        write_json(path / "build.json", build_row)

    steady = [row for row in message_rows if row["phase"] == "established"]
    unchanged = [row for row in steady if row["session_unchanged"]]
    summary = {
        "profile": profile, "netem_applied": not args.baseline_only,
        "lookup": describe_rows(lookup_rows), "build": build_row,
        "first_message": describe_rows(message_rows[:1]),
        "established_attempts": describe_rows(steady),
        "unchanged_session": describe_rows(unchanged),
        "files": {
            str(size): {
                **describe_rows([r for r in file_rows if r["payload_bytes"] == size]),
                "goodput_bytes_per_second": _summary([
                    r["goodput_bytes_per_second"] for r in file_rows
                    if r["payload_bytes"] == size and r["success"]
                ])
            } for size in args.sizes
        },
    }
    write_json(path / "summary.json", summary)
    return summary


async def run(args):
    cfg = load_config(args.config)
    validation(args, cfg)
    logging.basicConfig(level="WARNING", format=cfg.logging.format)
    if not args.baseline_only:
        if not args.parent_namespace or args.parent_namespace == namespace_id():
            raise RuntimeError("Сетевое пространство не изолировано")
        # A freshly created netns contains only loopback. Refuse any
        # configuration in a namespace with existing network interfaces.
        import json
        links = json.loads(command("ip", "-j", "link", "show"))
        if [link["ifname"] for link in links] != ["lo"]:
            raise RuntimeError("Ожидалось новое пространство только с lo")
        command("ip", "link", "set", "lo", "up")
        apply_netem(profiles(args.delay_ms, args.loss_pct)[0], args.parent_namespace)
    root = new_run_dir(Path("data") / "runs", "netem-smoke" if args.baseline_only else "netem")
    identities = [Identity.generate() for _ in range(args.n)]
    pairs, endpoints = schedule(args.n, args.lookups, args.seed)
    write_json(root / "schedule.json", {"pairs": pairs, "endpoints": endpoints, "seed": args.seed})
    chosen = profiles(args.delay_ms, args.loss_pct)
    if args.baseline_only:
        chosen = chosen[:1]
    results = []
    for profile in chosen:
        summary = await run_profile(cfg, args, identities, pairs, endpoints, profile, root)
        results.append(summary)
        print(f"{profile['name']}: lookup {summary['lookup']['successful']}/{args.lookups}, "
              f"сообщения {summary['established_attempts']['successful']}/{args.messages}, "
              f"файлы {sum(s['successful'] for s in summary['files'].values())}/"
              f"{args.file_trials * len(args.sizes)}", flush=True)
        for size, data in summary["files"].items():
            median = data["goodput_bytes_per_second"]["median"]
            print(f"  {size} байт: медиана goodput {median / 1024:.2f} КиБ/с", flush=True)
    write_json(root / "summary.json", results)
    print(f"Результаты: {root}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", default="configs/star.yaml")
    parser.add_argument("-n", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--lookups", type=int, default=30)
    parser.add_argument("--messages", type=int, default=30)
    parser.add_argument("--file-trials", type=int, default=5)
    parser.add_argument("--sizes", type=int, nargs="+", default=[65536, 262144])
    parser.add_argument("--delay-ms", type=float, default=5)
    parser.add_argument("--loss-pct", type=float, default=0.1)
    parser.add_argument("--baseline-only", action="store_true",
                        help="Проверка сценария без изменения сетевых настроек")
    parser.add_argument("--parent-namespace", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        validation(args, load_config(args.config))
        if not args.baseline_only and not args.parent_namespace:
            for executable in ("unshare", "ip", "tc"):
                if not shutil.which(executable):
                    raise RuntimeError(f"Не найдена команда {executable}")
            # Never modify the host namespace. The namespace, including its
            # qdisc, disappears when the child exits. No sudo fallback.
            flags = ["--net"] if os.geteuid() == 0 else ["--user", "--map-root-user", "--net"]
            return subprocess.call(["unshare", *flags, "--", sys.executable,
                                    str(Path(__file__).resolve()), *sys.argv[1:],
                                    "--parent-namespace", namespace_id()])
        asyncio.run(run(args))
        return 0
    except subprocess.CalledProcessError as exc:
        print(f"Ошибка сетевого стенда: {exc.stderr or exc}. "
              "Проверьте поддержку namespaces, iproute2 и sch_netem.", file=sys.stderr)
        return 1
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())