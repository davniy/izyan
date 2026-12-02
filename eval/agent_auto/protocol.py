"""Frozen execution protocol for the agent_auto benchmark (Task 9).

Everything that a scored attempt depends on is fixed before the first model
call: models and families, prompts/schema contract, tools, limits, policy,
scorer version, runtime image, CLI binary digest and the exact selected case
set. The protocol file is written once per experiment; a later invocation with
different pins is refused rather than silently retried with new conditions.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

PROTOCOL_SCHEMA = "agent-auto-protocol/1"
FREEZE_FILE = "freeze.json"

ARM_FULL = "full"
ARM_SINGLE_AGENT = "single_agent"
ARMS = (ARM_FULL, ARM_SINGLE_AGENT)

RUN_SCHEMA = "vex-triage-run.v2"
EXECUTED = "executed"
FAILED = "failed"
INPUT_UNAVAILABLE = "input_unavailable"
STATUSES = (EXECUTED, FAILED, INPUT_UNAVAILABLE)

REQUIRED_PINS = (
    "schema",
    "experiment_id",
    "code_commit",
    "cli_sha256",
    "input_bundle_sha256",
    "task_file_sha256",
    "image",
    "toolchain",
    "tool_registry_version",
    "prompt_contract",
    "prompt_schema_version",
    "assessment_schema_version",
    "policy_hash",
    "scorer_version",
    "investigator",
    "limits",
    "repeats",
    "arms",
    "selected_cases",
)


class FreezeConflictError(RuntimeError):
    """The frozen protocol exists and the requested pins differ."""


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def protocol_identity(pins: Mapping[str, Any]) -> str:
    """Hash the pins, excluding the wall-clock freeze timestamp."""
    body = {key: value for key, value in pins.items() if key != "frozen_at"}
    return sha256_bytes(canonical_bytes(body))


def validate_pins(pins: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    for key in REQUIRED_PINS:
        if key not in pins:
            errors.append(f"missing protocol pin {key!r}")
    if pins.get("schema") != PROTOCOL_SCHEMA:
        errors.append(f"schema must be {PROTOCOL_SCHEMA!r}")
    arms = pins.get("arms")
    if not isinstance(arms, list) or not arms:
        errors.append("arms must be a non-empty list")
    elif any(arm not in ARMS for arm in arms):
        errors.append(f"arms must be drawn from {ARMS}")
    repeats = pins.get("repeats")
    if not isinstance(repeats, int) or repeats < 1:
        errors.append("repeats must be an integer >= 1")
    investigator = pins.get("investigator")
    if not isinstance(investigator, Mapping):
        errors.append("investigator pin must be an object")
    else:
        for key in ("model", "family"):
            if not str(investigator.get(key, "")).strip():
                errors.append(f"investigator.{key} is required")
    reviewer = pins.get("reviewer")
    if reviewer is not None:
        if not isinstance(reviewer, Mapping):
            errors.append("reviewer pin must be an object or null")
        else:
            for key in ("model", "family"):
                if not str(reviewer.get(key, "")).strip():
                    errors.append(f"reviewer.{key} is required")
    if ARM_FULL in (arms or []) and reviewer is None:
        errors.append("full arm requires a reviewer pin")
    cases = pins.get("selected_cases")
    if not isinstance(cases, list) or not cases:
        errors.append("selected_cases must be a non-empty list")
    limits = pins.get("limits")
    if not isinstance(limits, Mapping):
        errors.append("limits pin must be an object")
    else:
        for key in ("max_steps", "max_tool_calls", "max_source_bytes", "timeout_seconds"):
            if not isinstance(limits.get(key), int) or limits.get(key) < 1:
                errors.append(f"limits.{key} must be a positive integer")
    return errors


def freeze_protocol(root: Path, pins: Mapping[str, Any]) -> dict[str, Any]:
    """Write the protocol once and return the persisted document.

    A matching existing freeze is returned unchanged (including its
    ``frozen_at``); a changed pin set raises FreezeConflictError.
    """
    errors = validate_pins(pins)
    if errors:
        raise ValueError("; ".join(errors))
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    path = root / FREEZE_FILE
    document = dict(pins)
    document.setdefault("protocol_id", protocol_identity(pins))
    if path.exists():
        existing = json.loads(path.read_text(encoding="utf-8"))
        if existing.get("protocol_id") != document["protocol_id"]:
            raise FreezeConflictError(
                f"protocol {path} already frozen as {existing.get('protocol_id')} "
                f"but requested {document['protocol_id']}"
            )
        return existing
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return document


def load_protocol(root: Path) -> dict[str, Any]:
    path = Path(root) / FREEZE_FILE
    return json.loads(path.read_text(encoding="utf-8"))


def load_tasks(path: Path) -> list[dict[str, Any]]:
    tasks = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            tasks.append(json.loads(line))
    return tasks


def control_joins(path: Path) -> dict[str, str]:
    """TaskID→FindingID mapping. Control-plane only; never agent input."""
    if not Path(path).exists():
        return {}
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    return {str(join["task_id"]): str(join["finding_id"]) for join in doc}


def selected_case_ids(tasks: list[dict[str, Any]], filters: list[str] | None = None) -> list[str]:
    """Opaque finding IDs for the selected tasks, in file order.

    Filters match task IDs, CVE IDs or finding IDs; matching is deliberately
    control-plane-only. Ground-truth fields are never read.
    """
    from eval.agent_auto.controller import OpaqueFindingID  # local import avoids a cycle

    selected: list[str] = []
    for task in tasks:
        finding = OpaqueFindingID(task["cve_id"], task["commit_sha"])
        candidates = {str(task["task_id"]), str(task["cve_id"]), finding}
        if filters:
            matched = False
            for pattern in filters:
                for candidate in candidates:
                    if _glob_match(pattern, candidate):
                        matched = True
                        break
                if matched:
                    break
            if not matched:
                continue
        if finding not in selected:
            selected.append(finding)
    return selected


def _glob_match(pattern: str, value: str) -> bool:
    import fnmatch

    return pattern == value or fnmatch.fnmatchcase(value, pattern)
