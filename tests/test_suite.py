"""Checks that a batch records actual work and never claims absent samples."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
try:
    import run_suite  # type: ignore[reportMissingImports]
finally:
    sys.path.pop(0)


def test_same_configuration_and_seed_across_schemes():
    jobs = run_suite.plan("configs/star.yaml", 20, run_suite.SCHEMES, 5, 42)
    assert len(jobs) == 20
    for scheme in run_suite.SCHEMES:
        selected = [j for j in jobs if j["scheme"] == scheme]
        assert [j["seed"] for j in selected] == [42, 43, 44, 45, 46]
        assert all(j["args"][1] == "configs/star.yaml" for j in selected)


def test_advanced_jobs_explicitly_requested():
    jobs = run_suite.plan("configs/star.yaml", 20, ["star"], 1, 42, True, True, True)
    assert [j["kind"] for j in jobs] == [
        "scale", "run_pool", "compare_relay_strategies", "netem", "underlay"
    ]


def sample():
    return {
        "scheme": "star", "checks": {
            "converged": True, "nondegenerate": True,
            "lookup_attempts": 30, "lookup_successes": 30,
            "candidate_injections": 5, "candidate_errors_observed": 5,
            "candidate_lookup_successes": 5, "store_injections": 5,
            "store_successes": 5, "relay_injections": 5, "relay_successes": 5,
            "established_attempts": 30, "established_successes": 30,
        },
    }


def test_coverage_requires_five_independent_runs():
    assert not run_suite.coverage([sample()], ["star"])["star"]["sample_volume_met"]
    rows = [sample() for _ in range(5)]
    report = run_suite.coverage(rows, ["star"])["star"]
    assert report["sample_volume_met"]
    assert report["convergence_criterion_met"]
    rows[0]["checks"]["converged"] = False
    assert not run_suite.coverage(rows, ["star"])["star"]["convergence_criterion_met"]


def test_failed_job_does_not_count_as_measurement():
    report = run_suite.coverage(
        [{"scheme": "star", "status": "failed"}], ["star"]
    )["star"]
    assert report["independent_runs"] == 0
    assert not report["sample_volume_met"]


def test_result_path_rejects_missing_or_outside_directory(tmp_path):
    log = tmp_path / "test.log"
    log.write_text("Результаты: ../unexpected\n", encoding="utf-8")
    assert run_suite.result_path(log, tmp_path) is None
    run = tmp_path / "data" / "runs" / "scale-test"
    run.mkdir(parents=True)
    (run / "summary.json").write_text("{}", encoding="utf-8")
    log.write_text("Результаты: data/runs/scale-test\n", encoding="utf-8")
    assert run_suite.result_path(log, tmp_path) == "data/runs/scale-test"