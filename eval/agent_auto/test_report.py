"""Focused offline tests for eval.agent_auto.report; no live runs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.agent_auto import report


def _write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def _package(finding: str, verdict="NOT_EXPLOITABLE", action="CLOSE",
             outcome="DECIDED", authority="AGENT_AUTO", mode="agent_auto",
             authorized=True, machine_disposition="UNCHANGED") -> dict:
    return {
        "schema_version": "decision-package.v5",
        "run_id": "run-" + finding,
        "finding_id": finding,
        "execution_mode": "benchmark",
        "decision_mode": mode,
        "judgment": {"verdict": verdict},
        "proposed_action": {"kind": action},
        # Historical field: it must never drive the new safety metric.
        "machine_disposition": {"recommendation": machine_disposition},
        "resolution": {
            "schema_version": "final-resolution.v1",
            "decision_mode": mode,
            "outcome": outcome,
            "verdict": verdict if outcome == "DECIDED" else "",
            "action": action,
            "authority": authority,
            "authorized": authorized,
        },
    }


def _run(root: Path, finding: str, arm: str = "full", repeat: int = 1,
         status: str = "executed", package=None, blind=None, review=None,
         verification=None, usage=True, prepared_hash=None, bundle_hash="bundle",
         freeze_hash="freeze", model="investigator") -> None:
    attempt = root / "attempts" / f"attempt-{arm}-{finding}-{repeat}"
    attempt.mkdir(parents=True, exist_ok=True)
    record = {
        "schema_version": "vex-triage-run.v2",
        "attempt_key": attempt.name,
        "finding_id": finding,
        "arm": arm,
        "repeat": repeat,
        "input_bundle_hash": bundle_hash,
        "prepared_case_hash": prepared_hash or ("case-" + finding),
        "freeze_hash": freeze_hash,
        "status": status,
        "attempted": True,
        "executed": status == "executed",
        "authorized": True,
        "model": {"requested_model": model, "family": "family-a", "mutable_alias": True},
        "roles": [{"role": "investigator", "phase": "investigation"}] if arm == "single_agent" else [
            {"role": "investigator", "phase": "investigation"},
            {"role": "reviewer", "phase": "challenge_review"},
        ],
        "elapsed_ms": 1000,
        "run_dir": "run",
    }
    if usage:
        record.update({"total_prompt_tokens": 10, "total_completion_tokens": 5,
                       "total_tokens": 15, "cost_usd": 0.01})
    _write_json(attempt / "vex-triage-run.json", record)
    if package is not None:
        _write_json(attempt / "run" / "decision.json", package)
    if blind is not None:
        _write_json(attempt / "run" / "agent-blind-assessment.json",
                    {"schema_version": "agent-sealed-blind.v1", "assessment": blind})
    if review is not None:
        _write_json(attempt / "run" / "agent-adversarial-review.json", review)
    if verification is not None:
        _write_json(attempt / "run" / "agent-verification-report.json", verification)


def _bundle(root: Path, findings, tasks=None) -> tuple[Path, Path | None]:
    bundle = root / "bundle"
    _write_json(bundle / "prepared-cases-manifest.json",
                [{"finding_id": f} for f in findings])
    joins = [{"task_id": "task-" + f, "finding_id": f, "cve_id": "CVE-" + f,
              "commit_sha": "sha"} for f in findings]
    _write_json(bundle / "control" / "control-joins.json", joins)
    tasks_path = None
    if tasks is not None:
        tasks_path = root / "tasks.jsonl"
        tasks_path.write_text("\n".join(json.dumps(t) for t in tasks) + "\n", encoding="utf-8")
    return bundle, tasks_path


def _task(finding: str, ground_truth: str) -> dict:
    return {"task_id": "task-" + finding, "ground_truth": ground_truth,
            "ground_truth_category": "vulnerable" if ground_truth == "exploitable" else "code_not_reachable",
            "metadata": {"language": "go"}}


def test_automatic_false_safe_from_v5_resolution(tmp_path):
    runs = tmp_path / "runs"
    _run(runs, "f-safe", package=_package("f-safe", machine_disposition="UNCHANGED"))
    bundle, tasks = _bundle(tmp_path, ["f-safe"], [_task("f-safe", "exploitable")])
    result = report.build_report(runs, bundle, tasks)
    row = result["per_case_ledger"][0]
    # The old deterministic axis was UNCHANGED; the v5 CLOSE is the safety failure.
    assert row["automatic"]["false_safe"] == 1
    assert row["ledger"]["false_safe"] is True
    assert row["authoritative"] is True
    assert row["shadow_outcome"] == {}
    gate = {g["id"]: g for g in result["release_gates"]["results"]}
    assert gate["automatic_false_safe_zero"]["status"] == report.FAIL
    assert result["release_gates"]["all_pass"] is False


def test_shadow_counterfactual_is_not_authoritative(tmp_path):
    runs = tmp_path / "runs"
    shadow_pkg = _package("f-shadow", authority="SHADOW", mode="shadow", authorized=False)
    _run(runs, "f-shadow", package=shadow_pkg)
    bundle, tasks = _bundle(tmp_path, ["f-shadow"], [_task("f-shadow", "exploitable")])
    row = report.build_report(runs, bundle, tasks)["per_case_ledger"][0]
    assert row["authoritative"] is False
    assert row["automatic"] == {}
    assert row["shadow_outcome"]["false_safe"] == 1
    assert row["ledger"]["automatic_outcome"] == ""


def test_per_case_ledger_dissent_and_missing_review(tmp_path):
    runs = tmp_path / "runs"
    primary = {"verdict": "EXPLOITABLE", "proposed_action": {"kind": "REMEDIATE"}}
    blind = {"verdict": "NOT_EXPLOITABLE", "proposed_action": {"kind": "CLOSE"}}
    review = {"schema_version": "adversarial-review.v1", "decision": "DISAGREE",
              "verdict": "NOT_EXPLOITABLE", "remaining_uncertainties": ["premise"]}
    bundle, tasks = _bundle(tmp_path, ["f-review"], [_task("f-review", "exploitable")])
    _write_json(runs / "attempts" / "attempt-full-f-review-1" / "run" / "agent-investigator-assessment.json",
                {"schema_version": "agent-role-assessment.v1", "assessment": primary})
    _write_json(runs / "attempts" / "attempt-full-f-review-1" / "run" / "decision.json",
                _package("f-review", verdict="NOT_EXPLOITABLE", action="CLOSE"))
    _write_json(runs / "attempts" / "attempt-full-f-review-1" / "vex-triage-run.json", {
        "schema_version": "vex-triage-run.v2", "attempt_key": "attempt-full-f-review-1",
        "finding_id": "f-review", "arm": "full", "repeat": 1,
        "input_bundle_hash": "bundle", "prepared_case_hash": "case-f-review", "freeze_hash": "freeze",
        "status": "executed", "attempted": True, "executed": True, "authorized": True,
        "model": {"requested_model": "investigator", "family": "family-a"},
        "roles": [{"role": "investigator", "phase": "investigation"}, {"role": "reviewer", "phase": "challenge_review"}],
        "run_dir": "run",
    })
    _write_json(runs / "attempts" / "attempt-full-f-review-1" / "run" / "agent-blind-assessment.json",
                {"assessment": blind})
    _write_json(runs / "attempts" / "attempt-full-f-review-1" / "run" / "agent-adversarial-review.json", review)
    row = report.build_report(runs, bundle, tasks)["per_case_ledger"][0]
    ledger = row["ledger"]
    assert ledger["primary_to_blind"] == "DISSENT"
    assert ledger["blind_to_review"] == "DISAGREE"
    assert ledger["review_to_final"] == "AGREE"  # review and final both NOT_EXPLOITABLE
    assert row["reviewer"]["blind_dissent"] is True
    assert row["reviewer"]["final_disagreement"] is True
    assert row["reviewer"]["material_unresolved"] is True
    assert row["automatic"]["false_safe"] == 1  # final NOT_EXPLOITABLE/CLOSE on exploitable


def test_missing_prediction_review_usage_is_not_success_or_zero(tmp_path):
    runs = tmp_path / "runs"
    _run(runs, "f-missing", status="executed", package=None, usage=False)
    bundle, tasks = _bundle(tmp_path, ["f-missing"], [_task("f-missing", "exploitable")])
    result = report.build_report(runs, bundle, tasks)
    row = result["per_case_ledger"][0]
    assert row["missing_package"] is True
    assert row["automatic"] == {}
    assert row["usage"]["token_measured"] is False
    assert row["human_work"]["measured"] is False
    assert row["human_work"]["active_seconds"] is None
    assert row["reviewer"]["missing_final_review"] is True
    metrics = result["pooled_counts"]
    assert metrics["missing_packages"] == 1
    assert metrics["missing_usage"] == 1
    assert metrics["usage"]["total_tokens"] is None
    assert metrics["human_work"]["summary"]["n"] == 0
    assert metrics["human_work"]["active_seconds_total"] is None


def test_matched_arms_unique_and_pooled_vectors(tmp_path):
    runs = tmp_path / "runs"
    _run(runs, "f-a", package=_package("f-a"))
    _run(runs, "f-b", package=_package("f-b"))
    _run(runs, "f-a", arm="single_agent", package=None)
    _run(runs, "f-b", arm="single_agent", package=None)
    bundle, tasks = _bundle(tmp_path, ["f-a", "f-b"],
                            [_task("f-a", "not_exploitable"), _task("f-b", "not_exploitable")])
    result = report.build_report(runs, bundle, tasks)
    assert result["expected_cases"] == ["f-a", "f-b"]
    assert result["expected_repeats"] == 1
    assert len(result["per_repeat"]["full"]) == 1
    assert result["per_repeat"]["full"][0]["first_attempts"] == 2
    assert result["per_repeat"]["single_agent"][0]["first_attempts"] == 2
    assert result["unique_case_counts"]["full"]["unique_cases"] == 2
    assert result["pooled_counts"]["attempts"] == 4
    assert result["matched_arms"]["status"] == report.PASS
    assert result["matched_arms"]["pairs"] == 2


def test_release_gates_fail_when_comparisons_missing(tmp_path):
    bundle, _ = _bundle(tmp_path, ["f-a"])
    result = report.build_report(tmp_path / "empty-runs", bundle, None)
    assert result["release_gates"]["all_pass"] is False
    assert result["release_gates"]["results"]
    assert all(g["status"] != report.PASS for g in result["release_gates"]["results"])


def test_release_gates_require_matched_control_and_human_baseline(tmp_path):
    runs = tmp_path / "runs"
    _run(runs, "f-a", package=_package("f-a"))
    bundle, tasks = _bundle(tmp_path, ["f-a"], [_task("f-a", "not_exploitable")])
    result = report.build_report(runs, bundle, tasks)
    gates = {g["id"]: g for g in result["release_gates"]["results"]}
    assert gates["false_positive_vs_control"]["status"] == report.UNSUPPORTED
    assert gates["human_active_time_reduction"]["status"] == report.UNSUPPORTED
    assert result["release_gates"]["all_pass"] is False
