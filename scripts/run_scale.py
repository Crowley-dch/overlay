from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import subprocess
from dataclasses import asdict
from datetime import datetime, timezone
import json
import logging
import random
import secrets
import statistics
import time
from pathlib import Path

from overlay.bootstrap import BootstrapPlan, build_plan
from overlay.config import load_config
from overlay.dht.contact import Contact
from overlay.dht.record import build_record, record_key_for_alias, record_key_for_node
from overlay.metrics.writer import new_run_dir, write_json, write_jsonl
from overlay.node import Node
from overlay.tunnel import TunnelState


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    sorted_vals = sorted(values)
    k = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    if lo == hi:
        return sorted_vals[lo]
    frac = k - lo
    return sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac


def _summary(values: list[float]) -> dict:
    if not values:
        return {
            "count": 0,
            "min": 0.0,
            "max": 0.0,
            "mean": 0.0,
            "median": 0.0,
            "p95": None,
        }
    return {
        "count": len(values),
        "min": min(values),
        "max": max(values),
        "mean": statistics.mean(values),
        "median": statistics.median(values),
        "p95": _percentile(values, 95) if len(values) >= 20 else None,
    }


async def _start_network(
    cfg_path: str,
    n: int,
    run_dir: Path,
    scheme: str | None = None,
) -> tuple[list[Node], "BootstrapPlan", float]:
    cfg = load_config(cfg_path)
    started = time.monotonic()

    nodes: list[Node] = []
    for i in range(n):
        node_cfg = copy.deepcopy(cfg)
        node_cfg.node.port = 0
        node_cfg.node.state_dir = str(run_dir / f"node-{i:02d}")
        nodes.append(Node(node_cfg))

    for node in nodes:
        await node.start()

    contacts = [node.self_contact() for node in nodes]
    plan = build_plan(scheme or cfg.bootstrap.scheme, contacts)
    node_by_id = {c.node_id_hex: node for c, node in zip(contacts, nodes)}

    for node_id_hex in plan.launch_order:
        node = node_by_id[node_id_hex]
        seeds = plan.seeds_for(node_id_hex)
        if not seeds:
            continue
        await node.bootstrap(seeds)
    for node_id_hex in plan.launch_order:
        node = node_by_id[node_id_hex]
        seeds = plan.seeds_for(node_id_hex)
        if not seeds:
            continue
        await node.bootstrap(seeds)

    return nodes, plan, time.monotonic() - started


async def _convergence_round(nodes: list[Node]) -> dict:
    total = 0
    success = 0
    durations: list[float] = []
    for i, initiator in enumerate(nodes):
        for j, target in enumerate(nodes):
            if i == j:
                continue
            total += 1
            try:
                result, stats = await initiator.lookup_node(target.node_id)
                found = target.node_id in {c.node_id for c in result}
                if found:
                    success += 1
                durations.append(stats.duration)
            except Exception:
                pass
    return {
        "total": total,
        "succeeded": success,
        "success_rate": success / total if total else 0.0,
        "duration": _summary(durations),
    }


async def _wait_convergence(
    nodes: list[Node],
    max_rounds: int = 5,
    success_threshold: float = 0.95,
    stability_threshold: float = 0.10,
) -> dict:
    history: list[dict] = []
    prev_total: int | None = None
    prev_success = False
    started = time.monotonic()
    for round_idx in range(max_rounds):
        result = await _convergence_round(nodes)
        result["round"] = round_idx
        contacts_per_node = [len(n.routing.routing) for n in nodes]
        result["contacts_per_node"] = contacts_per_node
        total = sum(contacts_per_node)
        success = result["success_rate"] >= success_threshold
        change = (
            abs(total - prev_total) / max(prev_total, 1)
            if prev_total is not None else None
        )
        result["contact_change_ratio"] = change
        history.append(result)
        if success and prev_success and change is not None and change <= stability_threshold:
            return {
                "converged": True,
                "rounds": history,
                "rounds_used": round_idx + 1,
                "duration": time.monotonic() - started,
            }
        prev_total, prev_success = total, success
    return {
        "converged": False,
        "rounds": history,
        "rounds_used": len(history),
        "duration": time.monotonic() - started,
    }


async def _nondegeneracy_check(
    nodes: list[Node],
    convergence_round: dict,
    *,
    initial_k: int,
) -> dict:
    n = len(nodes)
    contacts_per_node = [len(node.routing.routing) for node in nodes]
    below_n_minus_1 = sum(1 for c in contacts_per_node if c < n - 1)
    ratio_below = below_n_minus_1 / n

    sample_lookups: list[dict] = []
    # The orchestrator may know all node IDs; the nodes themselves only use DHT.
    pairs = [(a, b) for a in nodes for b in nodes if a is not b]
    random.shuffle(pairs)
    for initiator, target in pairs:
        if len(sample_lookups) >= 30:
            break
        if initiator.routing.routing.get(target.node_id) is not None:
            continue
        try:
            result, stats = await initiator.lookup_node(target.node_id)
            found = target.node_id in {c.node_id for c in result}
            intermediate = any(
                nid not in {initiator.node_id.hex(), target.node_id.hex()}
                for batch in stats.queried_by_iteration for nid in batch
            )
            sample_lookups.append({
                "lookup_id": stats.lookup_id,
                "initiator": initiator.node_id.hex(),
                "target": target.node_id.hex(),
                "was_known_before": False,
                "found": found,
                "iterations": stats.iterations,
                "rpc_count": stats.rpc_count,
                "queried_by_iteration": stats.queried_by_iteration,
                "timeouts": stats.timeouts,
                "errors": stats.errors,
                "duration": stats.duration,
                "used_intermediate": intermediate,
            })
        except Exception as e:
            sample_lookups.append({
                "initiator": initiator.node_id.hex(),
                "target": target.node_id.hex(),
                "was_known_before": False,
                "found": False,
                "error": str(e),
            })

    all_intermediate = len(sample_lookups) >= 30 and all(
        s.get("found") and s.get("used_intermediate") for s in sample_lookups
    )

    return {
        "n": n,
        "initial_k": initial_k,
        "contacts_per_node": contacts_per_node,
        "below_n_minus_1_count": below_n_minus_1,
        "below_n_minus_1_ratio": ratio_below,
        "criterion_80pct": ratio_below >= 0.8,
        "sample_lookups_count": len(sample_lookups),
        "sample_lookups_found": sum(1 for s in sample_lookups if s.get("found")),
        "sample_lookups_used_intermediate": all_intermediate,
        "sample_criterion_met": all_intermediate,
        "sample_lookups": sample_lookups,
        "convergence_success_rate": convergence_round["success_rate"],
    }


async def _lookup_series(
    nodes: list[Node],
    count: int = 30,
) -> list[dict]:
    records: list[dict] = []
    attempts = 0
    while len(records) < count and attempts < count * 20:
        attempts += 1
        initiator, target = random.sample(nodes, 2)
        try:
            was_known = initiator.routing.routing.get(target.node_id) is not None
            result, stats = await initiator.lookup_node(target.node_id)
            found = target.node_id in {c.node_id for c in result}
            records.append({
                "lookup_id": stats.lookup_id,
                "initiator": initiator.node_id.hex(),
                "target": target.node_id.hex(),
                "found": found,
                "was_known_before": was_known,
                "iterations": stats.iterations,
                "rpc_count": stats.rpc_count,
                "timeouts": stats.timeouts,
                "errors": stats.errors,
                "candidates_seen": stats.candidates_seen,
                "queried_by_iteration": stats.queried_by_iteration,
                "duration": stats.duration,
            })
        except Exception as e:
            records.append({
                "initiator": initiator.node_id.hex(),
                "target": target.node_id.hex(),
                "found": False,
                "error": str(e),
            })
    return records


async def _store_failure_series(
    nodes: list[Node],
    count: int = 5,
) -> list[dict]:
    results: list[dict] = []
    owners = random.sample(nodes, min(count, len(nodes)))
    for attempt in range(count):
        owner = owners[attempt % len(owners)]
        record = build_record(
            node_id=owner.node_id,
            identity_public_key=owner.identity.public_key_bytes(),
            addresses=[f"{owner.host}:{owner.port}"],
            sequence_number=attempt + 1,
            ttl=180,
            private_key=owner.identity.private_key,
        )
        key = record_key_for_node(owner.node_id)
        started = time.monotonic()
        result = {"attempt": attempt, "found_after_failure": False, "injected": False}
        holder = None
        try:
            result["replicas"] = await owner.put_record(record)
            result["put_duration"] = time.monotonic() - started
            holders = [n for n in nodes if n.store.get(key) is not None]
            readers = [n for n in nodes if n not in holders and n is not owner]
            eligible = [n for n in holders if n is not owner]
            if not eligible or not readers:
                raise RuntimeError("no remote holder or uncached reader")
            holder = random.choice(eligible)
            reader = random.choice(readers)
            result["holder"] = holder.node_id.hex()
            result["reader"] = reader.node_id.hex()
            result["holders_before"] = [n.node_id.hex() for n in holders]
            await holder.stop()
            result["injected"] = True
            started = time.monotonic()
            got = await reader.get_record(key)
            result["get_duration"] = time.monotonic() - started
            result["found_after_failure"] = (
                got is not None and got.node_id == owner.node_id
                and got.sequence_number >= record.sequence_number
            )
        except Exception as exc:
            result["error"] = repr(exc)
        finally:
            if result["injected"]:
                await holder.start()
        results.append(result)
    return results


async def _relay_failure_series(
    nodes: list[Node],
    count: int = 5,
    relay_count: int = 3,
) -> list[dict]:
    results: list[dict] = []
    for attempt in range(count):
        if len(nodes) < relay_count + 3:
            break
        initiator, destination = random.sample(nodes, 2)
        result = {"attempt": attempt, "recovered": False, "injected": False}
        secure = None
        relay_node = None
        try:
            secure = await initiator.open_secure_tunnel(
                destination.self_contact(), relay_count=relay_count
            )
            old_tunnel = secure.tunnel_id
            route = initiator._tunnel_routes.get(old_tunnel)
            if route is None or not route.relays:
                raise RuntimeError("no relays")
            result["old_tunnel_id"] = old_tunnel.hex()
            result["old_route"] = [h.node_id_hex for h in route.hops]
            relay = random.choice(route.relays)
            relay_node = next(n for n in nodes if n.node_id == relay.node_id)
            result["killed_relay"] = relay.node_id_hex
            await relay_node.stop()
            result["injected"] = True
            started = time.monotonic()
            payload = f"recover-{attempt}".encode()
            try:
                resp = await secure.send_message(payload)
                result["response"] = resp[:64].decode("utf-8", "replace")
                new_route = initiator._tunnel_routes.get(secure.tunnel_id)
                result["new_tunnel_id"] = secure.tunnel_id.hex()
                result["new_route"] = [
                    h.node_id_hex for h in new_route.hops
                ] if new_route else []
                result["recovered"] = (
                    resp == b"delivered:" + payload
                    and old_tunnel != secure.tunnel_id
                    and new_route is not None
                    and new_route.state == TunnelState.ACTIVE
                    and new_route.relay_count >= relay_count
                    and relay.node_id_hex not in result["new_route"]
                )
            finally:
                result["recovery_duration"] = time.monotonic() - started
        except Exception as exc:
            result["error"] = repr(exc)
        finally:
            if result["injected"]:
                await relay_node.start()
            if secure is not None:
                await initiator.close_secure_tunnel(secure)
        results.append(result)
    return results


async def _lookup_candidate_failure_series(
    nodes: list[Node], count: int = 5,
) -> list[dict]:
    """Stop one actually queried non-target candidate during an RPC batch."""
    rows = []
    by_id = {node.node_id: node for node in nodes}
    for attempt in range(count):
        pairs = [(a, b) for a in nodes for b in nodes if a is not b
                 and len(a.routing.routing) > 0
                 and a.routing.routing.get(b.node_id) is None]
        if not pairs:
            pairs = [(a, b) for a in nodes for b in nodes if a is not b
                     and len(a.routing.routing) > 0]
        row = {"attempt": attempt, "injected": False, "found": False,
               "rpc_failure_observed": False}
        if not pairs:
            row["error"] = "no eligible initiator/target pair"
            rows.append(row)
            continue
        a, b = random.choice(pairs)
        row.update(initiator=a.node_id.hex(), target=b.node_id.hex(),
                   was_known_before=a.routing.routing.get(b.node_id) is not None)
        original = a._find_node_rpc
        failed = None
        started = time.monotonic()

        async def rpc(contact, target):
            nonlocal failed
            if (failed is None and contact.node_id != b.node_id
                    and contact.node_id in by_id and contact.node_id != a.node_id):
                # Assignment precedes await: only one task in this batch injects.
                failed = by_id[contact.node_id]
                row["failed_candidate"] = contact.node_id.hex()
                await failed.stop()
                row["injected"] = True
                row["injection_offset_seconds"] = time.monotonic() - started
                try:
                    return await original(contact, target)
                except Exception:
                    row["rpc_failure_observed"] = True
                    raise
            return await original(contact, target)

        # Only this experimental invocation is wrapped. The genuine lookup,
        # socket calls and failure handling remain unchanged.
        a._find_node_rpc = rpc
        try:
            contacts, stats = await a.lookup_node(b.node_id)
            row.update(
                found=any(c.node_id == b.node_id for c in contacts),
                lookup_id=stats.lookup_id, iterations=stats.iterations,
                rpc_count=stats.rpc_count, errors=stats.errors,
                timeouts=stats.timeouts, queried_by_iteration=stats.queried_by_iteration,
                duration=stats.duration,
            )
        except Exception as exc:
            row["error"] = repr(exc)
        finally:
            a._find_node_rpc = original
            if failed is not None and row["injected"]:
                await failed.start()
        rows.append(row)
    return rows


async def _message_series(
    nodes: list[Node],
    count: int = 30,
    relay_count: int = 3,
) -> list[dict]:
    if len(nodes) < relay_count + 2:
        return []
    initiator, destination = random.sample(nodes, 2)
    build_started = time.monotonic()
    try:
        secure = await initiator.open_secure_tunnel(
            destination.self_contact(), relay_count=relay_count
        )
    except Exception as e:
        build_duration = time.monotonic() - build_started
        return [
            {"i": i, "phase": "first" if i == 0 else "established",
             "ok": False, "attempted": False, "session_unchanged": False,
             "error": str(e), **({"build_duration": build_duration, "build_ok": False} if i == 0 else {})}
            for i in range(count + 1)
        ]
    build_duration = time.monotonic() - build_started
    results: list[dict] = []
    try:
        for i in range(count + 1):
            payload = f"msg-{i}-{secrets.token_hex(4)}".encode()
            row = {
                "i": i, "phase": "first" if i == 0 else "established",
                "attempted": True, "ok": False, "session_unchanged": False,
                "initiator": initiator.node_id.hex(), "destination": destination.node_id.hex(),
            }
            if i == 0:
                row.update(build_duration=build_duration, build_ok=True)
            started = time.monotonic()
            try:
                previous_session = secure.session_id
                resp = await secure.send_message(payload)
                row.update(ok=resp == b"delivered:" + payload,
                           session_unchanged=secure.session_id == previous_session,
                           response_len=len(resp))
            except Exception as exc:
                row["error"] = repr(exc)
            row["duration"] = time.monotonic() - started
            results.append(row)
    finally:
        await initiator.close_secure_tunnel(secure)
    return results


async def _no_seed_check(nodes: list[Node], plan) -> dict:
    seed_hex = plan.launch_order[0]
    seed_node = next(
        (n for n in nodes if n.node_id.hex() == seed_hex), None
    )
    if seed_node is None:
        return {"skipped": True, "reason": "seed not found"}

    survivors = [n for n in nodes if n is not seed_node]
    if len(survivors) < 2:
        return {"skipped": True, "reason": "not enough survivors"}

    # Publish a fresh record on the still-connected network. Choose an
    # uncached reader before disconnecting the seed to test genuine lookup.
    value_result = {"found": False}
    reader = None
    key = None
    owner = random.choice(survivors)
    try:
        alias = "seed-check-" + secrets.token_hex(8)
        record = build_record(
            node_id=owner.node_id,
            identity_public_key=owner.identity.public_key_bytes(),
            addresses=[f"{owner.host}:{owner.port}"],
            sequence_number=1,
            ttl=180,
            private_key=owner.identity.private_key,
            alias=alias,
        )
        key = record_key_for_alias(alias)
        await owner.put_record(record)
        readers = [n for n in survivors if n is not owner and n.store.get(key) is None]
        if not readers:
            raise RuntimeError("no uncached reader for FIND_VALUE")
        reader = random.choice(readers)
        value_result.update({"key": key.hex(), "reader": reader.node_id.hex(),
                             "owner": owner.node_id.hex()})
    except Exception as exc:
        value_result["error"] = repr(exc)

    await seed_node.stop()
    success = 0
    total = 10
    for _ in range(total):
        initiator, target = random.sample(survivors, 2)
        try:
            result, _ = await initiator.lookup_node(target.node_id)
            if target.node_id in {c.node_id for c in result}:
                success += 1
        except Exception:
            pass
    if reader is not None and key is not None:
        try:
            got = await reader.get_record(key)
            value_result["found"] = got is not None and got.node_id == owner.node_id
        except Exception as exc:
            value_result["error"] = repr(exc)

    return {
        "seed_stopped": seed_hex,
        "total": total,
        "success": success,
        "success_rate": success / total,
        "find_value": value_result,
    }


def _source_revision(config_path: str) -> dict:
    root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    for path in sorted(list((root / "src").rglob("*.py")) +
                       list((root / "scripts").glob("*.py"))):
        digest.update(str(path.relative_to(root)).encode() + b"\0")
        digest.update(path.read_bytes() + b"\0")
    digest.update(Path(config_path).read_bytes())
    try:
        revision = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True,
            text=True, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        revision = None
    return {"code_revision": revision, "source_and_config_sha256": digest.hexdigest()}


async def run(
    cfg_path: str,
    n: int,
    scheme: str,
    lookup_count: int,
    seed: int | None = None,
) -> Path:
    cfg = load_config(cfg_path)
    started_at = datetime.now(timezone.utc).isoformat()
    seed = seed if seed is not None else secrets.randbits(64)
    random.seed(seed)
    logging.basicConfig(level=cfg.logging.level, format=cfg.logging.format)

    run_dir = new_run_dir(
        Path("data") / "runs", prefix=f"scale-{scheme}-n{n}"
    )
    print(f"Каталог прогона: {run_dir}")

    nodes, plan, startup_duration = await _start_network(
        cfg_path, n, run_dir, scheme
    )
    try:
        relay_failures_count = (
            1 if n < 10 else min(5, max(1, (n - 5) // 1))
        )
        store_failures_count = min(5, max(1, n // 3))

        convergence = await _wait_convergence(nodes)

        nondegeneracy = await _nondegeneracy_check(
            nodes,
            convergence["rounds"][-1],
            initial_k=cfg.dht.k,
        )

        lookups = await _lookup_series(nodes, count=lookup_count)

        candidate_failures = await _lookup_candidate_failure_series(nodes, count=5)

        messages = await _message_series(
            nodes, count=30, relay_count=cfg.tunnel.relay_count
        )

        relay_failures = await _relay_failure_series(
            nodes, count=relay_failures_count, relay_count=cfg.tunnel.relay_count
        )

        store_failures = await _store_failure_series(
            nodes, count=store_failures_count
        )
        routing_snapshot = {}
        for node in nodes:
            routing_snapshot[node.node_id.hex()] = {
                "total_contacts": len(node.routing.routing),
                "buckets": node.routing.routing.buckets_info(),
            }
        no_seed = await _no_seed_check(nodes, plan)
    finally:
        for node in nodes:
            try:
                await node.stop()
            except Exception:
                pass

    manifest = {
        **_source_revision(cfg_path),
        "started_at_utc": started_at,
        "clock": "monotonic",
        "time_unit": "seconds",
        "configuration": asdict(cfg),
        "effective_bootstrap_scheme": scheme,
        "netem": None,
        "scheme": scheme,
        "seed": seed,
        "n": n,
        "k": cfg.dht.k,
        "alpha": cfg.dht.alpha,
        "replication_factor": cfg.dht.replication_factor,
        "config_file": str(cfg_path),
        "startup_duration": startup_duration,
        "cold_convergence_duration": startup_duration + convergence["duration"],
        "node_ids": [c.node_id_hex for c in [node.self_contact() for node in nodes]],
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "lookup_count_target": lookup_count,
        "relay_count_default": cfg.tunnel.relay_count,
        "message_count_target": 30,
        "store_failure_target": 5,
        "relay_failure_target": 5,
    }
    write_json(run_dir / "manifest.json", manifest)
    write_json(run_dir / "plan.json", plan.describe())
    write_json(run_dir / "routing.json", routing_snapshot)
    write_json(run_dir / "convergence.json", convergence)
    write_json(run_dir / "nondegeneracy.json", nondegeneracy)
    write_jsonl(run_dir / "lookups.jsonl", lookups)
    write_jsonl(run_dir / "candidate_failures.jsonl", candidate_failures)
    write_jsonl(run_dir / "store_failures.jsonl", store_failures)
    write_jsonl(run_dir / "relay_failures.jsonl", relay_failures)
    write_jsonl(run_dir / "messages.jsonl", messages)
    write_json(run_dir / "no_seed.json", no_seed)

    lookup_durations = [
        r["duration"] for r in lookups if "duration" in r
    ]
    steady_messages = [r for r in messages if r.get("phase") == "established"]
    message_durations = [
        r["duration"] for r in steady_messages if r.get("ok") and r.get("session_unchanged")
    ]
    relay_recovery = [
        r["recovery_duration"]
        for r in relay_failures
        if r.get("recovered")
    ]

    summary = {
        "converged": convergence["converged"],
        "convergence_success_rate": convergence["rounds"][-1]["success_rate"],
        "contacts_below_n_minus_1_ratio": nondegeneracy["below_n_minus_1_ratio"],
        "criterion_80pct": nondegeneracy["criterion_80pct"],
        "sample_lookups_found": nondegeneracy["sample_lookups_found"],
        "sample_lookups_count": nondegeneracy["sample_lookups_count"],
        "sample_criterion_met": nondegeneracy["sample_criterion_met"],
        "lookups_success_rate": (
            sum(1 for r in lookups if r.get("found")) / len(lookups)
            if lookups else 0.0
        ),
        "lookup_duration": _summary(lookup_durations),
        "candidate_failure_injections": sum(bool(r.get("injected")) for r in candidate_failures),
        "candidate_failure_observed": sum(bool(r.get("rpc_failure_observed")) for r in candidate_failures),
        "candidate_failure_lookup_successes": sum(bool(r.get("found")) for r in candidate_failures),
        "established_message_attempts": sum(bool(r.get("attempted")) for r in steady_messages),
        "stable_message_successes": sum(bool(r.get("ok") and r.get("session_unchanged")) for r in steady_messages),
        "first_message": messages[0] if messages else None,
        "store_failure_injections": sum(bool(r.get("injected")) for r in store_failures),
        "store_failure_success_rate": (
            sum(1 for r in store_failures if r.get("found_after_failure"))
            / len(store_failures)
            if store_failures else 0.0
        ),
        "relay_failure_injections": sum(bool(r.get("injected")) for r in relay_failures),
        "relay_failure_recovery_rate": (
            sum(1 for r in relay_failures if r.get("recovered"))
            / len(relay_failures)
            if relay_failures else 0.0
        ),
        "relay_recovery_duration": _summary(relay_recovery),
        "message_success_rate": (
            sum(1 for r in steady_messages if r.get("ok")) / len(steady_messages)
            if steady_messages else 0.0
        ),
        "message_duration": _summary(message_durations),
        "no_seed_success_rate": no_seed.get("success_rate", 0.0),
        "no_seed_find_value": no_seed.get("find_value", {}).get("found", False),
    }
    write_json(run_dir / "summary.json", summary)

    print()
    print(f"Схема: {scheme}, N={n}, k={cfg.dht.k}")
    print(f"Сходимость: {'да' if summary['converged'] else 'нет'} "
          f"({summary['convergence_success_rate'] * 100:.1f}%)")
    print(f"Невырожденность (≥80% узлов с <N-1): "
          f"{'да' if summary['criterion_80pct'] else 'нет'} "
          f"({summary['contacts_below_n_minus_1_ratio'] * 100:.1f}%)")
    print(f"Контрольные lookup, где цель не была известна: "
          f"{summary['sample_lookups_found']}/{summary['sample_lookups_count']}")
    print(f"Критерий 30 многопереходных lookup: "
          f"{'да' if summary['sample_criterion_met'] else 'нет'}")
    print(f"Lookup успех: {summary['lookups_success_rate'] * 100:.1f}%")
    print(f"Отказ кандидата lookup: {summary['candidate_failure_lookup_successes']}/5 "
          f"(инъекций: {summary['candidate_failure_injections']}/5, "
          f"ошибка RPC: {summary['candidate_failure_observed']}/5)")
    print(f"Отказ хранителя: {summary['store_failure_success_rate'] * 100:.1f}% "
          f"(инъекций: {summary['store_failure_injections']}/{store_failures_count})")
    print(f"Восстановление после отказа ретранслятора: "
          f"{summary['relay_failure_recovery_rate'] * 100:.1f}% "
          f"(инъекций: {summary['relay_failure_injections']}/{relay_failures_count})")
    print(f"Передача сообщений: {summary['message_success_rate'] * 100:.1f}%")
    print(f"Работа без seed: {summary['no_seed_success_rate'] * 100:.1f}%")
    print(f"FIND_VALUE без seed: {'да' if summary['no_seed_find_value'] else 'нет'}")
    print(f"Результаты: {run_dir}")
    return run_dir


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", nargs="?", default="configs/star.yaml")
    parser.add_argument("-n", type=int, default=12)
    parser.add_argument(
        "--scheme", default=None,
        help="Переопределить bootstrap.scheme из конфига",
    )
    parser.add_argument(
        "--lookups", type=int, default=30,
        help="Число контрольных lookup",
    )
    parser.add_argument("--seed", type=int, default=None, help="Seed выбора пар и сценариев (не криптографических ключей)")
    args = parser.parse_args()
    cfg = load_config(args.config)
    scheme = args.scheme if args.scheme else cfg.bootstrap.scheme
    asyncio.run(run(args.config, args.n, scheme, args.lookups, args.seed))