"""Measure real IP reachability of local lab nodes with nftables.

All firewall changes are restricted to a freshly created network namespace.
The scenario blocks inbound reachability to a single lab IP; it does not
attempt to circumvent the restriction.
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import ipaddress
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from overlay.bootstrap import build_plan
from overlay.config import load_config
from overlay.metrics.writer import new_run_dir, write_json, write_jsonl
from overlay.node import Node
from run_netem import code_revision, namespace_id, source_digest


TABLE = "overlay_lab"


def command(*args, input_text=None):
    return subprocess.run(
        args, input=input_text, text=True, capture_output=True, check=True
    ).stdout


def lab_addresses(n):
    if not 4 <= n <= 200:
        raise ValueError("Для этого стенда N должно быть от 4 до 200")
    return [f"127.0.0.{i + 2}" for i in range(n)]


def check_namespace(parent_namespace):
    if not parent_namespace or parent_namespace == namespace_id():
        raise RuntimeError("Отказ: требуется отдельное сетевое пространство")
    links = json.loads(command("ip", "-j", "link", "show"))
    if [link["ifname"] for link in links] != ["lo"]:
        raise RuntimeError("Отказ: в пространстве должен быть только lo")


def restriction_rules(address):
    ip = ipaddress.IPv4Address(address)
    if str(ip) not in lab_addresses(200):
        raise ValueError("Допустим только выделенный локальный адрес стенда")
    # Filter by destination IP (not NodeID, port or bootstrap relation).
    # IPv4 packets to this IP are rejected, including TCP connection attempts.
    return (
        f"table inet {TABLE} {{\n"
        "  chain output {\n"
        "    type filter hook output priority 0; policy accept;\n"
        f"    ip daddr {ip} counter reject with icmpx type admin-prohibited\n"
        "  }\n"
        "}\n"
    )


def install_restriction(address, parent_namespace):
    check_namespace(parent_namespace)
    rules = restriction_rules(address)
    command("nft", "-f", "-", input_text=rules)
    return rules


def remove_restriction(parent_namespace):
    check_namespace(parent_namespace)
    command("nft", "delete", "table", "inet", TABLE)


def restriction_counter(snapshot):
    counters = [
        expression["counter"]["packets"]
        for item in snapshot["nftables"]
        if "rule" in item
        for expression in item["rule"]["expr"]
        if "counter" in expression
    ]
    return sum(counters)


async def raw_probe(source, destination, timeout):
    started = time.monotonic()
    row = {
        "source_ip": source.host, "destination_ip": destination.host,
        "destination_port": destination.port, "tcp_connected": False,
    }
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(destination.host, destination.port,
                                    local_addr=(source.host, 0)),
            timeout=timeout,
        )
        row["tcp_connected"] = True
        row["actual_source_ip"] = writer.get_extra_info("sockname")[0]
        writer.close()
        await writer.wait_closed()
    except (OSError, TimeoutError) as exc:
        row["tcp_error"] = repr(exc)
    row["tcp_duration_seconds"] = time.monotonic() - started
    try:
        row["authenticated_ping"] = await source.ping(destination.self_contact())
    except Exception as exc:
        row["authenticated_ping"] = False
        row["ping_error"] = repr(exc)
    return row


async def phase_probes(nodes, phase):
    isolated = len(nodes) - 1
    # Test the same two target-IP paths and a healthy control before,
    # during and after the restriction. No full discovery scan.
    pairs = [(0, isolated), (1, isolated), (0, 2), (1, 2)]
    rows = []
    for src, dst in pairs:
        row = await raw_probe(nodes[src], nodes[dst], 3.0)
        row.update(phase=phase, source_index=src, destination_index=dst,
                   target_restricted=(dst == isolated))
        rows.append(row)
    return rows


def checks(baseline, restricted, restored, packets):
    def reachable(rows):
        return bool(rows) and all(
            row["tcp_connected"] and row["authenticated_ping"] for row in rows
        )

    blocked = [row for row in restricted if row["target_restricted"]]
    allowed = [row for row in restricted if not row["target_restricted"]]
    return {
        "baseline_reachable": reachable(baseline),
        "restricted_targets_unreachable": bool(blocked) and all(
            not row["tcp_connected"] and not row["authenticated_ping"] for row in blocked
        ),
        "allowed_targets_reachable": reachable(allowed),
        "restored_reachable": reachable(restored),
        "firewall_packets_matched": packets > 0,
    }


async def run(args):
    addresses = lab_addresses(args.n)
    cfg = load_config(args.config)
    logging.basicConfig(level="WARNING", format=cfg.logging.format)
    if not args.baseline_only:
        check_namespace(args.parent_namespace)
        command("ip", "link", "set", "lo", "up")
    root = new_run_dir(Path("data") / "runs",
                       "underlay-smoke" if args.baseline_only else "underlay")
    nodes = []
    baseline, restricted, restored = [], [], []
    packets = 0
    installed = False
    started = datetime.now(timezone.utc).isoformat()
    try:
        for i, address in enumerate(addresses):
            node_cfg = copy.deepcopy(cfg)
            node_cfg.node.host = address
            node_cfg.node.port = 0
            node_cfg.node.state_dir = str(root / f"node-{i:02d}")
            node = Node(node_cfg)
            await node.start()
            nodes.append(node)
        plan = build_plan(cfg.bootstrap.scheme, [node.self_contact() for node in nodes])
        by_id = {node.node_id.hex(): node for node in nodes}
        for _ in range(2):
            for nid in plan.launch_order:
                seeds = plan.seeds_for(nid)
                if seeds:
                    await by_id[nid].bootstrap(seeds)
        write_json(root / "manifest.json", {
            "started_at_utc": started, "clock": "monotonic",
            "code_revision": code_revision(), "source_and_config_sha256": source_digest(args.config),
            "configuration": asdict(cfg), "n": len(nodes), "bootstrap": plan.describe(),
            "restriction_enabled": not args.baseline_only,
            "restricted_destination_ip": addresses[-1],
            "nodes": [{"index": i, "node_id": node.node_id.hex(), "host": node.host,
                       "port": node.port} for i, node in enumerate(nodes)],
            "underlay": {
                "baseline": "all lab destination IPs reachable",
                "restricted": "all IPv4 traffic to the last lab destination IP rejected",
                "restored": "restriction removed",
            },
        })

        baseline = await phase_probes(nodes, "baseline")
        write_jsonl(root / "baseline.jsonl", baseline)
        if not args.baseline_only:
            rules = install_restriction(addresses[-1], args.parent_namespace)
            installed = True
            (root / "rules.nft").write_text(rules, encoding="utf-8")
            restricted = await phase_probes(nodes, "restricted")
            write_jsonl(root / "restricted.jsonl", restricted)
            snapshot = json.loads(command("nft", "-j", "list", "table", "inet", TABLE))
            write_json(root / "firewall.json", snapshot)
            packets = restriction_counter(snapshot)

            # A normal lookup on the healthy part of the network. A DHT
            # contact alone is not evidence that the peer is IP-reachable.
            contacts, stats = await nodes[0].lookup_node(nodes[2].node_id)
            found = any(c.node_id == nodes[2].node_id for c in contacts)
            write_json(root / "healthy_lookup.json", {
                "target": nodes[2].node_id.hex(), "found": found,
                "rpc": stats.rpc_count, "iterations": stats.iterations,
                "duration_seconds": stats.duration,
                "authenticated_ping": await nodes[0].ping(nodes[2].self_contact()),
            })
            remove_restriction(args.parent_namespace)
            installed = False
            restored = await phase_probes(nodes, "restored")
            write_jsonl(root / "restored.jsonl", restored)
    finally:
        if installed:
            remove_restriction(args.parent_namespace)
        for node in nodes:
            await node.stop()

    result = checks(baseline, restricted, restored, packets)
    passed = all(result.values()) if not args.baseline_only else None
    write_json(root / "summary.json", {
        "mode": "baseline_only" if args.baseline_only else "nftables",
        "checks": result, "matched_packets": packets, "criterion_met": passed,
    })
    print(f"Доступные пары до ограничения: {sum(r['tcp_connected'] and r['authenticated_ping'] for r in baseline)}/{len(baseline)}")
    if not args.baseline_only:
        print(f"Заблокированные пары недоступны: {'да' if result['restricted_targets_unreachable'] else 'нет'}")
        print(f"Контрольные пары доступны: {'да' if result['allowed_targets_reachable'] else 'нет'}")
        print(f"Доступность восстановлена: {'да' if result['restored_reachable'] else 'нет'}")
        print(f"Пакетов совпало с правилом nftables: {packets}")
        print(f"Критерий ограниченного underlay: {'да' if passed else 'нет'}")
    else:
        print("Проверка без nftables: критерий ограниченного underlay не оценивался")
    print(f"Результаты: {root}")
    return 0 if (result["baseline_reachable"] if args.baseline_only else passed) else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", default="configs/star.yaml")
    parser.add_argument("-n", type=int, default=20)
    parser.add_argument("--baseline-only", action="store_true")
    parser.add_argument("--parent-namespace", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        lab_addresses(args.n)
        if not args.baseline_only and not args.parent_namespace:
            for executable in ("unshare", "ip", "nft"):
                if not shutil.which(executable):
                    raise RuntimeError(f"Не найдена команда {executable}")
            flags = ["--net"] if os.geteuid() == 0 else ["--user", "--map-root-user", "--net"]
            return subprocess.call(["unshare", *flags, "--", sys.executable,
                                    str(Path(__file__).resolve()), *sys.argv[1:],
                                    "--parent-namespace", namespace_id()])
        return asyncio.run(run(args))
    except subprocess.CalledProcessError as exc:
        print(f"Ошибка стенда: {exc.stderr or exc}. Проверьте поддержку nftables и namespaces.",
              file=sys.stderr)
        return 1
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())