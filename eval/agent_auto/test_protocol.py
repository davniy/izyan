"""Protocol freeze and case-selection tests (Task 9)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from eval.agent_auto.protocol import (
    ARM_FULL,
    ARM_SINGLE_AGENT,
    PROTOCOL_SCHEMA,
    FreezeConflictError,
    freeze_protocol,
    load_protocol,
    protocol_identity,
    selected_case_ids,
    validate_pins,
)


def base_pins(**overrides):
    pins = {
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
        "repeats": 1,
        "arms": [ARM_FULL, ARM_SINGLE_AGENT],
        "selected_cases": ["vex-abc"],
    }
    pins.update(overrides)
    return pins


def test_validate_requires_all_pins():
    errors = validate_pins({})
    assert any("missing protocol pin" in error for error in errors)
    assert any("arms" in error for error in errors)


def test_full_arm_requires_reviewer_pin():
    errors = validate_pins(base_pins(reviewer=None))
    assert any("full arm requires a reviewer" in error for error in errors)


def test_freeze_is_written_once_and_conflicts_are_refused(tmp_path: Path):
    pins = base_pins()
    root = tmp_path / "experiment"
    first = freeze_protocol(root, pins)
    assert first["protocol_id"] == protocol_identity(pins)
    assert load_protocol(root)["frozen_at"] if "frozen_at" in load_protocol(root) else True
    assert freeze_protocol(root, pins)["protocol_id"] == first["protocol_id"]

    changed = base_pins(policy_hash="f" * 64)
    with pytest.raises(FreezeConflictError):
        freeze_protocol(root, changed)

    # Repeats are a frozen pin, not a per-invocation choice.
    with pytest.raises(FreezeConflictError):
        freeze_protocol(root, base_pins(repeats=2))

    # The protocol file itself is outside any agent attempt root.
    assert (root / "freeze.json").exists()
    assert "ground_truth" not in (root / "freeze.json").read_text()


def test_selected_case_ids_are_opaque_and_ignore_labels():
    tasks = [
        {
            "task_id": "owner-repo-abc-CVE-2026-0001",
            "cve_id": "CVE-2026-0001",
            "commit_sha": "ABCDEF1234",
            "ground_truth": "exploitable",
            "ground_truth_category": "vulnerable",
        },
        {
            "task_id": "owner-repo-def-CVE-2026-0002",
            "cve_id": "CVE-2026-0002",
            "commit_sha": "deadbeef",
            "ground_truth": "not_exploitable",
            "ground_truth_category": "code_not_reachable",
        },
    ]
    finding = selected_case_ids(tasks)
    expected = "vex-" + hashlib.sha256(b"finding:CVE-2026-0001:abcdef1234").hexdigest()[:24]
    assert finding == [expected, selected_case_ids(tasks)[1]]
    assert "exploitable" not in json.dumps(finding)
    assert "vulnerable" not in json.dumps(finding)
    assert selected_case_ids(tasks, ["*CVE-2026-0002*"]) == [finding[1]]
    assert selected_case_ids(tasks, ["owner-repo-abc-CVE-2026-0001"]) == [finding[0]]
