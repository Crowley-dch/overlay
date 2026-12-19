"""Capture only a disposable local lab's TCP traffic for the submission."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from overlay.app.file import encode_app_text
from overlay.metrics.writer import new_run_dir, write_json
from overlay.config import load_config
from run_scale import _start_network, _wait_convergence, _source_revision
from run_netem import namespace_id, command


def private_namespace(parent):
    if not parent or namespace_id() == parent:
        raise RuntimeError("Захват разрешён только в новом сетевом пространстве")
    links = json.loads(command("ip", "-j", "link", "show"))
    if [link["ifname"] for link in links] != ["lo"]:
        raise RuntimeError("Ожидалось пространство только с lo")


async def experiment(args):
    cfg = load_config(args.config)
    if args.n < cfg.tunnel.relay_count + 2:
        raise ValueError("Недостаточно узлов")
    logging.basicConfig(level="WARNING", format=cfg.logging.format)
    if not args.no_capture:
        private_namespace(args.parent_namespace)
        command("ip", "link", "set", "lo", "up")
    root = new_run_dir(Path("data") / "runs", "capture-smoke" if args.no_capture else "capture")
    nodes, plan, _ = await _start_network(args.config, args.n, root)
    capture = None
    tunnel = None
    log = None
    marker = ("overlay-capture-" + secrets.token_hex(16)).encode()
    file = root / "traffic.pcap"
    result = {"capture_enabled": not args.no_capture, "delivered": False,
              "marker": marker.decode(), "marker_absent": None}
    try:
        convergence = await _wait_convergence(nodes)
        write_json(root / "convergence.json", convergence)
        write_json(root / "manifest.json", {
            **_source_revision(args.config), "n": args.n, "bootstrap": plan.describe(),
            "clock": "monotonic", "time_unit": "seconds", "scope": "private loopback lab",
        })
        if not convergence["converged"]:
            raise RuntimeError("Сеть не сошлась")
        if not args.no_capture:
            private_namespace(args.parent_namespace)
            log = (root / "tcpdump.log").open("wb")
            capture = subprocess.Popen(
                [
                    "tcpdump", "-Z", "root",
                    "-i", "lo",
                    "-s", "0",
                    "-U",
                    "-G", "10",
                    "-W", "1",
                    "-w", str(file),
                    "tcp",
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            for _ in range(50):
                if capture.poll() is not None:
                    raise RuntimeError("tcpdump завершился; см. tcpdump.log")
                if "listening on" in (root / "tcpdump.log").read_text(
                        encoding="utf-8", errors="replace"):
                    break
                await asyncio.sleep(0.1)
            else:
                raise RuntimeError("tcpdump не подтвердил готовность")
        a, b = nodes[0], nodes[-1]
        tunnel = await a.open_secure_tunnel(b.self_contact())
        route = a._tunnel_routes[tunnel.tunnel_id]
        result["route"] = route.describe()
        reply = await tunnel.send_message(encode_app_text(marker.decode()))
        result["delivered"] = reply == b"ok" and any(
            row.get("text") == marker.decode() for row in b.get_inbox()
        )
        await asyncio.sleep(0.3)
    finally:
        if capture is not None:
            deadline = time.monotonic() + 20

            while capture.poll() is None and time.monotonic() < deadline:
                try:
                    await asyncio.wait_for(
                        nodes[0].ping(nodes[-1].self_contact()),
                        timeout=1,
                    )
                except (OSError, TimeoutError):
                    pass

                await asyncio.sleep(0.25)

            log.close()
        if tunnel is not None:
            await a.close_secure_tunnel(tunnel)
        for node in nodes:
            await node.stop()
    if not args.no_capture:
        raw = file.read_bytes()
        # tcpdump must contain at least one captured record (not just the header).
        result["pcap_bytes"] = len(raw)
        result["pcap_sha256"] = hashlib.sha256(raw).hexdigest()
        result["marker_absent"] = marker not in raw and marker.hex().encode() not in raw
        result["tcpdump_exit"] = capture.returncode
        result["capture_nonempty"] = len(raw) > 24
        result["capture_check_passed"] = (
            result["delivered"] and result["capture_nonempty"]
            and result["marker_absent"] and capture.returncode == 0
        )
    write_json(root / "summary.json", result)
    print(f"Доставка: {'да' if result['delivered'] else 'нет'}")
    if not args.no_capture:
        print(f"PCAP: {file}")
        print(f"Тестовый маркер отсутствует в байтах pcap: {'да' if result['marker_absent'] else 'нет'}")
    print(f"Результаты: {root}")
    return 0 if result["delivered"] and (args.no_capture or result["capture_check_passed"]) else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", default="configs/star.yaml")
    parser.add_argument("-n", type=int, default=20)
    parser.add_argument("--no-capture", action="store_true")
    parser.add_argument("--parent-namespace", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if not args.no_capture and not args.parent_namespace:
            for executable in ("unshare", "ip", "tcpdump"):
                if not shutil.which(executable):
                    raise RuntimeError(f"Не найдена команда {executable}")
            flags = ["--net"] if os.geteuid() == 0 else ["--user", "--map-root-user", "--net"]
            return subprocess.call(["unshare", *flags, "--", sys.executable,
                                    str(Path(__file__).resolve()), *sys.argv[1:],
                                    "--parent-namespace", namespace_id()])
        return asyncio.run(experiment(args))
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())