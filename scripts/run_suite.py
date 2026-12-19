"""Run independent, named coursework experiments and index only their raw outputs."""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from overlay.config import load_config
from overlay.metrics.writer import new_run_dir, write_json
from run_scale import _source_revision


SCHEMES = ("star", "ring", "tree", "multi-seed")
ROOT = Path(__file__).resolve().parents[1]


def plan(config, n, schemes, repeats, seed, advanced=False, netem=False, underlay=False):
    jobs = []
    for scheme in schemes:
        for index in range(repeats):
            jobs.append({
                "id": f"scale-{scheme}-{index + 1:02d}", "kind": "scale",
                "scheme": scheme, "repeat": index + 1, "seed": seed + index,
                "args": ["scripts/run_scale.py", config, "-n", str(n),
                         "--scheme", scheme, "--lookups", "30",
                         "--seed", str(seed + index)],
            })
    if advanced:
        for script, extra in (("run_pool", ["--trials", "5"]),
                              ("compare_relay_strategies", ["--trials", "40"])):
            jobs.append({"id": script, "kind": script, "seed": seed,
                         "args": [f"scripts/{script}.py", config, "-n", str(n),
                                  "--seed", str(seed), *extra]})
    if netem:
        jobs.append({"id": "netem", "kind": "netem", "seed": seed,
                     "args": ["scripts/run_netem.py", config, "-n", str(n), "--seed", str(seed)]})
    if underlay:
        jobs.append({"id": "underlay", "kind": "underlay",
                     "args": ["scripts/run_underlay.py", config, "-n", str(n)]})
    return jobs


def result_path(log_path, root):
    candidates = []
    with Path(log_path).open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if line.startswith("Результаты: "):
                candidates.append(line.strip().partition(": ")[2])
    if not candidates:
        return None
    # Only use a real result inside this project's run directory.
    path = (root / candidates[-1]).resolve()
    runs = (root / "data" / "runs").resolve()
    if path.parent != runs or not (path / "summary.json").is_file():
        return None
    return path.relative_to(root).as_posix()


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def scale_checks(run_path):
    summary = load_json(run_path / "summary.json")
    lookup = read_jsonl(run_path / "lookups.jsonl")
    messages = read_jsonl(run_path / "messages.jsonl")
    candidates = read_jsonl(run_path / "candidate_failures.jsonl")
    store = read_jsonl(run_path / "store_failures.jsonl")
    relay = read_jsonl(run_path / "relay_failures.jsonl")
    return {
        "converged": bool(summary["converged"]),
        "nondegenerate": bool(summary["criterion_80pct"] and summary["sample_criterion_met"]),
        "lookup_attempts": len(lookup),
        "lookup_successes": sum(bool(r.get("found")) for r in lookup),
        "candidate_injections": sum(bool(r.get("injected")) for r in candidates),
        "candidate_errors_observed": sum(bool(r.get("rpc_failure_observed")) for r in candidates),
        "candidate_lookup_successes": sum(bool(r.get("found")) for r in candidates),
        "store_injections": sum(bool(r.get("injected")) for r in store),
        "store_successes": sum(bool(r.get("found_after_failure")) for r in store),
        "relay_injections": sum(bool(r.get("injected")) for r in relay),
        "relay_successes": sum(bool(r.get("recovered")) for r in relay),
        "established_attempts": sum(
            bool(r.get("attempted")) for r in messages if r.get("phase") == "established"),
        "established_successes": sum(
            bool(r.get("ok") and r.get("session_unchanged"))
            for r in messages if r.get("phase") == "established"),
        "no_seed_find_value": bool(summary.get("no_seed_find_value")),
    }


def coverage(jobs, schemes):
    result = {}
    for scheme in schemes:
        rows = [j["checks"] for j in jobs if j.get("scheme") == scheme and j.get("checks")]
        counts = {
            "independent_runs": len(rows),
            "converged_runs": sum(r["converged"] for r in rows),
            "nondegenerate_runs": sum(r["nondegenerate"] for r in rows),
        }
        for key in ("lookup_attempts", "lookup_successes", "candidate_injections",
                    "candidate_errors_observed", "candidate_lookup_successes",
                    "store_injections", "store_successes", "relay_injections",
                    "relay_successes", "established_attempts", "established_successes"):
            counts[key] = sum(r[key] for r in rows)
        counts["sample_volume_met"] = (
            counts["independent_runs"] >= 5 and counts["lookup_attempts"] >= 30
            and counts["candidate_injections"] >= 5
            and counts["candidate_errors_observed"] >= 5
            and counts["store_injections"] >= 5 and counts["relay_injections"] >= 5
            and counts["established_attempts"] >= 30
            and counts["established_successes"] >= 30
        )
        counts["convergence_criterion_met"] = counts["converged_runs"] >= 5
        counts["nondegeneracy_all_runs"] = bool(rows) and counts["nondegenerate_runs"] == len(rows)
        result[scheme] = counts
    return result


def save_index(root, rows, schemes):
    write_json(root / "jobs.json", rows)
    data = coverage(rows, schemes)
    write_json(root / "coverage.json", data)
    with (root / "coverage.csv").open("w", encoding="utf-8", newline="") as stream:
        keys = ["scheme", *next(iter(data.values())).keys()]
        writer = csv.DictWriter(stream, fieldnames=keys)
        writer.writeheader()
        for scheme, row in data.items():
            writer.writerow({"scheme": scheme, **row})
    return data


def run(args):
    chosen = plan(args.config, args.n, args.schemes, args.repeats, args.seed,
                  args.advanced, args.with_netem, args.with_underlay)
    if args.dry_run:
        for job in chosen:
            print(sys.executable, *job["args"])
        return 0
    suite = new_run_dir(ROOT / "data" / "runs", "suite")
    write_json(suite / "manifest.json", {
        **_source_revision(args.config), "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "clock": "monotonic", "time_unit": "seconds", "n": args.n,
        "configuration": asdict(load_config(args.config)), "schemes": args.schemes,
        "repeats": args.repeats, "seed": args.seed, "jobs_planned": len(chosen),
        "factor": "bootstrap scheme for scale group; all other config fields fixed",
    })
    write_json(suite / "plan.json", chosen)
    rows = []
    print(f"Серия: {suite.relative_to(ROOT)}; задач: {len(chosen)}", flush=True)
    for index, job in enumerate(chosen, 1):
        log = suite / f"{job['id']}.log"
        row = dict(job, started_at_utc=datetime.now(timezone.utc).isoformat(),
                   log=log.relative_to(ROOT).as_posix(), status="running")
        rows.append(row)
        save_index(suite, rows, args.schemes)
        print(f"[{index}/{len(chosen)}] {job['id']} ...", flush=True)
        started = time.monotonic()
        try:
            with log.open("w", encoding="utf-8") as stream:
                proc = subprocess.run(
                    [sys.executable, "-u", *job["args"]], cwd=ROOT,
                    stdout=stream, stderr=subprocess.STDOUT, check=False,
                )
            row["returncode"] = proc.returncode
            row["run_dir"] = result_path(log, ROOT)
            row["status"] = "completed" if proc.returncode == 0 and row["run_dir"] else "failed"
            if row["status"] == "completed" and job["kind"] == "scale":
                row["checks"] = scale_checks(ROOT / row["run_dir"])
        except (OSError, ValueError, KeyError) as exc:
            row.update(status="failed", error=repr(exc))
        except KeyboardInterrupt:
            row["status"] = "interrupted"
            raise
        finally:
            row["duration_seconds"] = time.monotonic() - started
            save_index(suite, rows, args.schemes)
        print(f"    {row['status']}: {row.get('run_dir') or row['log']}", flush=True)

    result = save_index(suite, rows, args.schemes)
    for scheme, row in result.items():
        print(f"{scheme}: запусков {row['independent_runs']}/{args.repeats}, "
              f"сошлись {row['converged_runs']}, "
              f"lookup {row['lookup_successes']}/{row['lookup_attempts']}, "
              f"сообщения в неизменной сессии {row['established_successes']}/{row['established_attempts']}, "
              f"объём наблюдений: {'да' if row['sample_volume_met'] else 'нет'}")
    print(f"Результаты: {suite.relative_to(ROOT)}")
    if any(row["status"] != "completed" for row in rows):
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", default="configs/star.yaml")
    parser.add_argument("-n", type=int, default=20)
    parser.add_argument("--schemes", nargs="+", choices=SCHEMES, default=list(SCHEMES))
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--advanced", action="store_true", help="Также пул и сравнение стратегий")
    parser.add_argument("--with-netem", action="store_true")
    parser.add_argument("--with-underlay", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.repeats < 1 or args.n < 20 or len(set(args.schemes)) != len(args.schemes):
        parser.error("Нужно N≥20, положительное число повторов и различные схемы")
    if Path.cwd().resolve() != ROOT:
        parser.error("Запускайте из корня проекта")
    try:
        return run(args)
    except KeyboardInterrupt:
        print("Серия остановлена; завершённые результаты и индекс сохранены.")
        return 130


if __name__ == "__main__":
    sys.exit(main())