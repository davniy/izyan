"""Controller immutability, isolation and provenance tests (Task 9)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from eval.agent_auto.controller import (
    ARM_FULL,
    ARM_SINGLE_AGENT,
    DuplicateExperimentError,
    ExecutionValidationError,
    OpaqueFindingID,
    assert_isolation,
    check_expected_attempts,
    check_matched_arms,
    load_runs,
    run_experiment,
    validate_run_record,
)
from eval.agent_auto.protocol import PROTOCOL_SCHEMA


FINDING = "vex-0123456789ab"


def run_record(*, finding=FINDING, arm=ARM_FULL, repeat=1, status="executed") -> dict:
    roles = [
        {
            "role": "investigator",
            "phase": "investigation",
            "session_id": "s-inv",
            "requested_model": "inv",
            "family": "gemini",
            "prompt_hash": "prompt-1",
            "prompt_input": {"prompt_hash": "prompt-1"},
            "exchanges": [{"requested_model": "inv", "has_usage": True}],
        }
    ]
    if arm == ARM_FULL:
        roles.append(
            {
                "role": "reviewer",
                "phase": "blind_review",
                "session_id": "s-blind",
                "requested_model": "rev",
                "family": "claude",
                "prompt_hash": "prompt-2",
                "prompt_input": {"prompt_hash": "prompt-2"},
                "exchanges": [{"requested_model": "rev", "has_usage": True}],
            }
        )
    executed = status == "executed"
    return {
        "schema_version": "vex-triage-run.v2",
        "attempt_key": f"key-{arm}-{repeat}",
        "finding_id": finding,
        "arm": arm,
        "repeat": repeat,
        "input_bundle_hash": "bundle",
        "prepared_case_hash": "case",
        "freeze_hash": "freeze",
        "tool_registry_version": "triage-readonly-tools/1",
        "model": {"requested_model": "inv", "family": "gemini"},
        "authorized": True,
        "attempted": True,
        "executed": executed,
        "status": status,
        "roles": roles,
    }


def write_run(root: Path, record: dict) -> Path:
    attempt = root / "attempts" / record["attempt_key"]
    attempt.mkdir(parents=True, exist_ok=True)
    path = attempt / "vex-triage-run.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def pins(cases=(FINDING,), repeats=1, arms=(ARM_FULL, ARM_SINGLE_AGENT)):
    return {
        "schema": PROTOCOL_SCHEMA,
        "experiment_id": "exp-1",
        "code_commit": "worktree",
        "cli_sha256": "a" * 64,
        "input_bundle_sha256": "b" * 64,
        "task_file_sha256": "c" * 64,
        "image": "local-process",
        "toolchain": "go1.26",
        "tool_registry_version": "triage-readonly-tools/1",
        "prompt_contract": "d" * 64,
        "prompt_schema_version": "prompt-input.v1",
        "assessment_schema_version": "assessment.v4",
        "policy_hash": "e" * 64,
        "scorer_version": "triage-score.v1",
        "investigator": {"model": "inv", "family": "gemini"},
        "reviewer": {"model": "rev", "family": "claude"},
        "limits": {
            "max_steps": 8,
            "max_tool_calls": 24,
            "max_source_bytes": 1048576,
            "timeout_seconds": 600,
        },
        "repeats": repeats,
        "arms": list(arms),
        "selected_cases": list(cases),
    }


def test_opaque_finding_id_matches_go_contract():
    import hashlib

    expected = "vex-" + hashlib.sha256(b"finding:CVE-2026-0001:abcdef").hexdigest()[:24]
    assert OpaqueFindingID("cve-2026-0001", "ABCDEF") == expected


def test_valid_record_and_matched_arms_pass():
    records = [run_record(arm=ARM_FULL), run_record(arm=ARM_SINGLE_AGENT)]
    for record in records:
        assert validate_run_record(record) == []
    assert check_matched_arms(records) == []
    assert check_expected_attempts(records, cases=[FINDING], arms=[ARM_FULL, ARM_SINGLE_AGENT], repeats=1) == []


def test_executed_without_attempt_or_roles_is_invalid():
    record = run_record()
    record["attempted"] = False
    record["executed"] = False
    errors = validate_run_record(record)
    assert any("attempted=true" in error for error in errors)

    record = run_record()
    record["roles"] = []
    errors = validate_run_record(record)
    assert any("no role provenance" in error for error in errors)


def test_single_agent_cannot_carry_reviewer():
    record = run_record(arm=ARM_SINGLE_AGENT)
    record["roles"].append(run_record()["roles"][1])
    errors = validate_run_record(record)
    assert any("reviewer roles" in error for error in errors)


def test_matched_arm_model_change_is_rejected():
    records = [run_record(arm=ARM_FULL), run_record(arm=ARM_SINGLE_AGENT)]
    records[1]["model"]["family"] = "other-family"
    errors = check_matched_arms(records)
    assert any("investigator family differs" in error for error in errors)


def test_missing_and_unexpected_attempts_are_detected(tmp_path: Path):
    errors = check_expected_attempts([run_record()], cases=[FINDING], arms=[ARM_FULL, ARM_SINGLE_AGENT], repeats=1)
    assert any("missing attempt" in error for error in errors)
    extra = run_record(finding="vex-other")
    errors = check_expected_attempts([run_record(), run_record(arm=ARM_SINGLE_AGENT), extra], cases=[FINDING], arms=[ARM_FULL, ARM_SINGLE_AGENT], repeats=1)
    assert any("unexpected attempt" in error for error in errors)


def test_isolation_rejects_control_and_gt_material(tmp_path: Path):
    root = tmp_path / "runs"
    write_run(root, run_record())
    assert assert_isolation(root) == []

    (root / "attempts" / "key-full-1" / "control-joins.json").write_text("[]", encoding="utf-8")
    errors = assert_isolation(root)
    assert any("control-joins" in error for error in errors)

    (root / "attempts" / "key-full-1" / "ground-truth.json").write_text("{}", encoding="utf-8")
    errors = assert_isolation(root)
    assert any("ground-truth" in error for error in errors)


def test_input_root_allows_only_the_prepared_case(tmp_path: Path):
    root = tmp_path / "runs"
    write_run(root, run_record())
    input_dir = root / "attempts" / "key-full-1" / "input"
    input_dir.mkdir()
    (input_dir / "prepared-case.json").write_text("{}", encoding="utf-8")
    assert assert_isolation(root) == []
    (input_dir / "neighbor-transcript.json").write_text("{}", encoding="utf-8")
    errors = assert_isolation(root)
    assert any("non-case file" in error or "neighbor" in error for error in errors)


def test_run_experiment_refuses_overwrite_and_validates_records(tmp_path: Path):
    results_root = tmp_path / "results"
    pins_doc = pins()
    run_root = results_root / "exp-1" / "runs"
    write_run(run_root, run_record(arm=ARM_FULL))
    write_run(run_root, run_record(arm=ARM_SINGLE_AGENT))

    calls = []

    def fake_invoke(run_dir, argv, env):
        calls.append(list(argv))
        return SimpleNamespace(returncode=0)

    status = run_experiment(
        results_root,
        experiment_id="exp-1",
        bundle=tmp_path / "bundle",
        izyan="izyan",
        cases=[FINDING],
        arms=[ARM_FULL, ARM_SINGLE_AGENT],
        repeats=1,
        pins=pins_doc,
        invoke=fake_invoke,
    )
    assert status["executed"] == 2
    assert status["status"] == "executed"
    assert len(calls) == 2
    assert all("--authorize-execution" in argv for argv in calls)
    assert (results_root / "exp-1" / "protocol" / "freeze.json").exists()
    assert (results_root / "exp-1" / "status.json").exists()
    # GT/control joins are never part of the controller command line.
    assert all("ground" not in part for argv in calls for part in argv)

    with pytest.raises(DuplicateExperimentError):
        run_experiment(
            results_root,
            experiment_id="exp-1",
            bundle=tmp_path / "bundle",
            izyan="izyan",
            cases=[FINDING],
            arms=[ARM_FULL, ARM_SINGLE_AGENT],
            repeats=1,
            pins=pins_doc,
            invoke=fake_invoke,
        )


def test_command_failure_never_reports_executed(tmp_path: Path):
    results_root = tmp_path / "results"

    def failing_invoke(run_dir, argv, env):
        return SimpleNamespace(returncode=2)

    with pytest.raises(ExecutionValidationError):
        run_experiment(
            results_root,
            experiment_id="exp-fail",
            bundle=tmp_path / "bundle",
            izyan="izyan",
            cases=[FINDING],
            arms=[ARM_FULL, ARM_SINGLE_AGENT],
            repeats=1,
            pins=pins(),
            invoke=failing_invoke,
        )
    status = json.loads((results_root / "exp-fail" / "status.json").read_text())
    assert status["status"] == "not_executed"
    assert status["executed"] == 0


def test_load_runs_reads_immutable_records(tmp_path: Path):
    root = tmp_path / "runs"
    write_run(root, run_record())
    runs = load_runs(root)
    assert len(runs) == 1
    assert runs[0]["finding_id"] == FINDING


def test_process_attempt_extension_is_exclusive(tmp_path: Path):
    import sys

    from eval.c1.runner import DuplicateProcessAttemptError, run_process_attempt

    run_dir = tmp_path / "command"
    completed = run_process_attempt(run_dir, [sys.executable, "-c", "print('ok')"])
    assert completed.returncode == 0
    assert (run_dir / "stdout.txt").read_text().strip() == "ok"
    assert (run_dir / "command.json").exists()
    with pytest.raises(DuplicateProcessAttemptError):
        run_process_attempt(run_dir, [sys.executable, "-c", "print('again')"])
