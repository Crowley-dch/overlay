"""Generate reproducible statistics and figures from selected raw experiment files."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCHEMES = ("star", "ring", "tree", "multi-seed")
METRIC_NAMES = {
    "cold_convergence": "Холодная сходимость",
    "lookup_duration": "Длительность lookup",
    "lookup_rpc": "RPC на lookup",
    "lookup_iterations": "Итерации lookup",
    "contacts": "Контакты после сходимости",
    "tunnel_build": "Построение туннеля и E2E handshake",
    "first_message": "Первое сообщение",
    "steady_message": "Сообщение в неизменной сессии",
    "relay_recovery": "Восстановление после отказа",
    "store_read": "FIND_VALUE после отказа хранителя",
    "candidate_lookup": "Lookup после отказа кандидата",
    "switch": "Переключение на резерв",
    "detect": "Обнаружение отказа",
    "refill": "Пополнение пула",
    "pool_build": "Подготовка пула",
    "message_duration": "Задержка доставки",
    "goodput_65536": "Goodput 64 КиБ",
    "goodput_262144": "Goodput 256 КиБ",
    "overhead_65536": "Накладные расходы 64 КиБ",
    "overhead_262144": "Накладные расходы 256 КиБ",
}


def summarize(values):
    values = sorted(values)
    n = len(values)
    p95 = None
    if n >= 20:
        index = (n - 1) * 0.95
        low = int(index)
        p95 = values[low] + (values[min(low + 1, n - 1)] - values[low]) * (index - low)
    return {
        "n": n, "min": values[0] if n else None, "max": values[-1] if n else None,
        "mean": statistics.mean(values) if n else None,
        "median": statistics.median(values) if n else None, "p95": p95,
    }


def write_csv(path, rows, fields):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


class Collector:
    def __init__(self):
        self.observations = []
        self.trials = []
        self.sources = {}

    def read(self, path, jsonl=False):
        path = Path(path).resolve()
        raw = path.read_bytes()
        self.sources[str(path)] = hashlib.sha256(raw).hexdigest()
        if jsonl:
            return [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
        return json.loads(raw.decode("utf-8"))

    def number(self, family, group, metric, value, unit, source):
        if value is None:
            return
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError(f"Недопустимое измерение {metric}: {value!r} ({source})")
        self.observations.append(dict(family=family, group=group, metric=metric,
                                      value=value, unit=unit, source=str(source)))

    def trial(self, family, group, metric, success, source, total=1):
        success, total = int(success), int(total)
        if not 0 <= success <= total:
            raise ValueError(f"Invalid trials: {success}/{total}")
        self.trials.append(dict(family=family, group=group, metric=metric,
                                successes=success, attempts=total, source=str(source)))

    def statistics(self):
        grouped = defaultdict(list)
        for row in self.observations:
            grouped[(row["family"], row["group"], row["metric"], row["unit"])].append(row["value"])
        return [dict(family=f, group=g, metric=m, unit=u, **summarize(values))
                for (f, g, m, u), values in sorted(grouped.items())]

    def rates(self):
        grouped = defaultdict(lambda: [0, 0])
        for row in self.trials:
            count = grouped[(row["family"], row["group"], row["metric"])]
            count[0] += row["successes"]
            count[1] += row["attempts"]
        return [dict(family=f, group=g, metric=m, successes=s, attempts=n,
                     rate=s / n if n else None)
                for (f, g, m), (s, n) in sorted(grouped.items())]


def scale_run(c, path, scheme):
    family = "scale"

    def val(metric, value, source, unit="s"):
        c.number(family, scheme, metric, value, unit, path / source)

    def trial(metric, ok, source, n=1):
        c.trial(family, scheme, metric, ok, path / source, n)

    manifest = c.read(path / "manifest.json")
    if manifest["scheme"] != scheme:
        raise ValueError(f"Несовпадение схемы: {path}")
    convergence = c.read(path / "convergence.json")
    trial("convergence", convergence["converged"], "convergence.json")
    if convergence["converged"]:
        val("cold_convergence", manifest["cold_convergence_duration"], "manifest.json")
    nondeg = c.read(path / "nondegeneracy.json")
    trial("nondegeneracy", nondeg["criterion_80pct"] and nondeg["sample_criterion_met"],
          "nondegeneracy.json")
    for count in nondeg["contacts_per_node"]:
        val("contacts", count, "nondegeneracy.json", "nodes")
    for row in nondeg["sample_lookups"]:
        trial("unknown_target_lookup", row.get("found", False), "nondegeneracy.json")
    for row in c.read(path / "lookups.jsonl", True):
        trial("lookup", row.get("found", False), "lookups.jsonl")
        if row.get("found"):
            val("lookup_duration", row.get("duration"), "lookups.jsonl")
        val("lookup_rpc", row.get("rpc_count"), "lookups.jsonl", "count")
        val("lookup_iterations", row.get("iterations"), "lookups.jsonl", "count")

    for row in c.read(path / "candidate_failures.jsonl", True):
        injected = row.get("injected") and row.get("rpc_failure_observed")
        trial("candidate_injection", bool(injected), "candidate_failures.jsonl")
        if injected:
            trial("candidate_recovery", row.get("found", False), "candidate_failures.jsonl")
            if row.get("found"):
                val("candidate_lookup", row.get("duration"), "candidate_failures.jsonl")
    for row in c.read(path / "store_failures.jsonl", True):
        trial("store_injection", row.get("injected", False), "store_failures.jsonl")
        if row.get("injected"):
            trial("store_recovery", row.get("found_after_failure", False), "store_failures.jsonl")
            if row.get("found_after_failure"):
                val("store_read", row.get("get_duration"), "store_failures.jsonl")
    for row in c.read(path / "relay_failures.jsonl", True):
        trial("relay_injection", row.get("injected", False), "relay_failures.jsonl")
        if row.get("injected"):
            trial("relay_recovery", row.get("recovered", False), "relay_failures.jsonl")
            if row.get("recovered"):
                val("relay_recovery", row.get("recovery_duration"), "relay_failures.jsonl")
    for row in c.read(path / "messages.jsonl", True):
        if row.get("phase") == "first":
            trial("tunnel_build", row.get("build_ok", False), "messages.jsonl")
            if row.get("build_ok"):
                val("tunnel_build", row.get("build_duration"), "messages.jsonl")
            trial("first_message", row.get("ok", False), "messages.jsonl")
            if row.get("ok"):
                val("first_message", row.get("duration"), "messages.jsonl")
        elif row.get("phase") == "established":
            stable = bool(row.get("ok") and row.get("session_unchanged"))
            trial("steady_delivery", row.get("ok", False), "messages.jsonl")
            trial("unchanged_session_delivery", stable, "messages.jsonl")
            if stable:
                val("steady_message", row.get("duration"), "messages.jsonl")
        else:
            raise ValueError(f"Устаревший формат messages.jsonl в {path}")
    no_seed = c.read(path / "no_seed.json")
    trial("no_seed_lookup", no_seed["success"], "no_seed.json", no_seed["total"])
    trial("no_seed_find_value", no_seed["find_value"]["found"], "no_seed.json")


def collect_suite(c, suite):
    jobs = c.read(suite / "jobs.json")
    manifest = c.read(suite / "manifest.json")
    seen = set()
    for job in jobs:
        if job.get("kind") != "scale" or job.get("status") != "completed":
            continue
        path = (ROOT / job["run_dir"]).resolve()
        if path.parent != (ROOT / "data" / "runs").resolve() or path in seen:
            raise ValueError(f"Недопустимый или повторный каталог прогона: {path}")
        seen.add(path)
        # Compare actual conditions against the suite, not against other
        # arbitrary older runs in data/runs.
        actual = c.read(path / "manifest.json")
        if (actual["n"] != manifest["n"] or actual["configuration"] != manifest["configuration"]
                or actual.get("seed") != job.get("seed")
                or actual.get("source_and_config_sha256") != manifest.get("source_and_config_sha256")):
            raise ValueError(f"Изменилась конфигурация/версия кода: {path}")
        scale_run(c, path, job["scheme"])
    if not seen:
        raise ValueError("Нет завершённых scale-прогонов в индексе")
    return len(seen)


def collect_pool(c, path):
    source = path / "pool_failures.jsonl"
    manifest = c.read(path / "manifest.json")
    for row in c.read(source, True):
        injected = row.get("injected", False)
        c.trial("pool", "pool", "injection", injected, source)
        if injected:
            c.trial("pool", "pool", "prepared_switch", row.get("recovered", False), source)
            c.trial("pool", "pool", "refilled",
                    row.get("ready_after", 0) >= manifest["pool_size"], source)
            c.number("pool", "pool", "detect", row.get("failure_detection_duration"), "s", source)
            if row.get("recovered"):
                c.number("pool", "pool", "switch", row.get("switch_duration"), "s", source)
        if row.get("ready_after", 0) >= manifest["pool_size"]:
            c.number("pool", "pool", "refill", row.get("refill_duration"), "s", source)
        c.number("pool", "pool", "pool_build", row.get("pool_build_duration"), "s", source)


def collect_strategy(c, path):
    for group in ("random", "rating"):
        source = path / group / "trials.jsonl"
        for row in c.read(source, True):
            c.trial("strategy", group, "build", row.get("built", False), source)
            c.trial("strategy", group, "delivery", row.get("delivered", False), source)
            if row.get("fault_injected"):
                c.trial("strategy", group, "delivery_with_fault", row.get("delivered", False), source)
            if row.get("built"):
                c.number("strategy", group, "tunnel_build", row.get("build_duration"), "s", source)
            if row.get("delivered"):
                c.number("strategy", group, "message_duration", row.get("message_duration"), "s", source)


def collect_netem(c, path):
    for group in ("baseline", "delay", "loss"):
        directory = path / group
        manifest = c.read(directory / "manifest.json")
        if not manifest.get("netem_applied"):
            raise ValueError(f"Это не реальный netem-результат: {directory}")
        source = directory / "lookup.jsonl"
        for row in c.read(source, True):
            c.trial("netem", group, "lookup", row["success"], source)
            if row["success"]:
                c.number("netem", group, "lookup_duration", row["duration_seconds"], "s", source)
        source = directory / "messages.jsonl"
        for row in c.read(source, True):
            if row["phase"] != "established":
                continue
            stable = row["success"] and row["session_unchanged"]
            c.trial("netem", group, "unchanged_session_delivery", stable, source)
            if stable:
                c.number("netem", group, "steady_message", row["duration_seconds"], "s", source)
        source = directory / "files.jsonl"
        for row in c.read(source, True):
            size = row["payload_bytes"]
            c.trial("netem", group, f"file_{size}", row["success"], source)
            if row["success"]:
                c.number("netem", group, f"goodput_{size}",
                         row["goodput_bytes_per_second"] / 1024, "KiB/s", source)


def collect_underlay(c, path):
    manifest = c.read(path / "manifest.json")
    if not manifest.get("restriction_enabled"):
        raise ValueError("Не обнаружена реальная фильтрация underlay")
    for phase in ("baseline", "restricted", "restored"):
        source = path / f"{phase}.jsonl"
        for row in c.read(source, True):
            target = "restricted_target" if row["target_restricted"] else "control_target"
            c.trial("underlay", phase, f"{target}_tcp", row["tcp_connected"], source)
            c.trial("underlay", phase, f"{target}_ping", row["authenticated_ping"], source)
    source = path / "firewall.json"
    data = c.read(source)
    packets = sum(expr["counter"]["packets"] for item in data["nftables"]
                  if "rule" in item for expr in item["rule"]["expr"] if "counter" in expr)
    c.number("underlay", "restricted", "matched_packets", packets, "count", source)


def collect_traffic(c, path):
    source = path / "traffic.jsonl"
    for row in c.read(source, True):
        size = row["payload_bytes"]
        metric = f"overhead_{size}"
        valid = "overhead_fraction" in row
        c.trial("traffic", "traffic", f"valid_{size}", valid, source)
        if valid:
            c.number("traffic", "traffic", metric, row["overhead_fraction"] * 100, "%", source)


def plot_all(c, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    labels = {"s": "мс", "count": "шт.", "nodes": "узлы", "KiB/s": "КиБ/с", "%": "%"}
    order = {name: index for index, name in enumerate(
        (*SCHEMES, "random", "rating", "baseline", "delay", "loss", "pool", "traffic"))}
    grouped = defaultdict(lambda: defaultdict(list))
    for row in c.observations:
        grouped[(row["family"], row["metric"], row["unit"])][row["group"]].append(row["value"])
    for (family, metric, unit), groups in grouped.items():
        names = sorted(groups, key=lambda x: order.get(x, 100))
        data = [[v * 1000 if unit == "s" else v for v in groups[name]] for name in names]
        fig, ax = plt.subplots(figsize=(8, 4.5))
        ax.boxplot(data, showmeans=True, whis=(0, 100))
        ax.set_xticks(range(1, len(names) + 1),
                      [f"{name}\nn={len(values)}" for name, values in zip(names, data)])
        ax.set_title(METRIC_NAMES.get(metric, metric))
        ax.set_ylabel(labels.get(unit, unit))
        ax.grid(axis="y", alpha=0.25)
        fig.tight_layout()
        fig.savefig(out / f"{family}_{metric}.png", dpi=160)
        plt.close(fig)

    rates = defaultdict(list)
    for row in c.rates():
        rates[(row["family"], row["metric"])].append(row)
    for (family, metric), rows in rates.items():
        rows = [r for r in rows if r["rate"] is not None]
        if not rows:
            continue
        rows.sort(key=lambda r: order.get(r["group"], 100))
        fig, ax = plt.subplots(figsize=(7, 4.2))
        bars = ax.bar([r["group"] for r in rows], [r["rate"] * 100 for r in rows], color="#356b91")
        ax.bar_label(bars, labels=[f"{r['successes']}/{r['attempts']}" for r in rows], padding=3)
        ax.set_ylim(0, 112)
        ax.set_ylabel("Доля, %")
        ax.set_title(metric.replace("_", " "))
        ax.grid(axis="y", alpha=0.2)
        fig.tight_layout()
        fig.savefig(out / f"{family}_rate_{metric}.png", dpi=160)
        plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", required=True, type=Path)
    for flag in ("pool", "strategy", "netem", "underlay", "traffic"):
        parser.add_argument("--" + flag, type=Path)
    parser.add_argument("--no-plots", action="store_true")
    args = parser.parse_args()
    c = Collector()
    count = collect_suite(c, args.suite)
    for flag, collector in (("pool", collect_pool), ("strategy", collect_strategy),
                            ("netem", collect_netem), ("underlay", collect_underlay),
                            ("traffic", collect_traffic)):
        path = getattr(args, flag)
        if path is not None:
            collector(c, path)
    out = ROOT / "data" / "analysis" / args.suite.resolve().name
    # Keep outputs for separate selections independent; no stale figures.
    from overlay.metrics.writer import new_run_dir
    out = new_run_dir(out, "analysis")
    write_csv(out / "observations.csv", c.observations,
              ["family", "group", "metric", "value", "unit", "source"])
    write_csv(out / "statistics.csv", c.statistics(),
              ["family", "group", "metric", "unit", "n", "min", "max", "mean", "median", "p95"])
    write_csv(out / "trials.csv", c.trials,
              ["family", "group", "metric", "successes", "attempts", "source"])
    write_csv(out / "success_rates.csv", c.rates(),
              ["family", "group", "metric", "successes", "attempts", "rate"])
    (out / "sources.json").write_text(json.dumps(c.sources, indent=2, ensure_ascii=False), encoding="utf-8")
    if not args.no_plots:
        plot_all(c, out)
    print(f"Обработано scale-прогонов: {count}")
    print(f"Измерений: {len(c.observations)}; строк исходов: {len(c.trials)}")
    print(f"Сводки: {out.relative_to(ROOT)}/statistics.csv, success_rates.csv")
    print(f"Результаты: {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
