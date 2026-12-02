"""Agent_auto benchmark controller: immutable attempts, isolation audit and
execution-record validation (Task 9).

The controller invokes the real ``izyan eval vex-triage execute`` command. It
never reimplements the agent loop, never writes an "executed" status for a
command that did not produce a real run record, and keeps ground truth,
control joins and neighboring attempts outside every agent-visible root.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from eval.agent_auto.protocol import (
    ARM_FULL,
    ARM_SINGLE_AGENT,
    EXECUTED,
    FAILED,
    FREEZE_FILE,
    INPUT_UNAVAILABLE,
    PROTOCOL_SCHEMA,
    RUN_SCHEMA,
    STATUSES,
    canonical_bytes,
    freeze_protocol,
    sha256_bytes,
)

RESULTS_DIR = "runs"
STATUS_FILE = "status.json"
FORBIDDEN_AGENT_NAMES = (
    "control-joins.json",
    "ground-truth",
    "ground_truth",
    "groundtruth",
    "neighbor",
    "previous-results",
    "previous_results",
    "task-joins",
)


class DuplicateExperimentError(RuntimeError):
    """The experiment already has a terminal status."""


class ExecutionValidationError(RuntimeError):
    """Execution records are missing, fabricated or not isolated."""


def OpaqueFindingID(cve_id: str, commit_sha: str) -> str:
    """Must match vexbench.OpaqueFindingID: sha256(finding:CVE:commit)[:12]."""
    payload = f"finding:{str(cve_id).strip().upper()}:{str(commit_sha).strip().lower()}".encode("utf-8")
    return "vex-" + sha256_bytes(payload)[:24]


def compute_attempt_id(protocol_id: str, arm: str, finding_id: str, repeat: int) -> str:
    payload = {
        "protocol_id": protocol_id,
        "arm": arm,
        "finding_id": finding_id,
        "repeat": repeat,
    }
    return "agent-auto-attempt-" + sha256_bytes(canonical_bytes(payload))[:32]


def _iter_run_paths(results_root: Path) -> Iterable[Path]:
    attempts = Path(results_root) / "attempts"
    if not attempts.is_dir():
        return []
    return sorted(attempts.glob("*/vex-triage-run.json"))


def load_runs(results_root: Path) -> list[dict[str, Any]]:
    runs = []
    for path in _iter_run_paths(results_root):
        record = json.loads(path.read_text(encoding="utf-8"))
        record["_path"] = str(path)
        runs.append(record)
    return runs


def _has_forbidden_key(value: Any) -> str:
    forbidden = {
        "ground_truth",
        "ground_truth_category",
        "pr_url",
        "control_join",
        "control_joins",
        "neighbor_transcript",
        "reference_pr",
    }
    if isinstance(value, Mapping):
        for key, child in value.items():
            if str(key).strip().lower() in forbidden:
                return str(key)
            found = _has_forbidden_key(child)
            if found:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _has_forbidden_key(child)
            if found:
                return found
    return ""


def validate_run_record(record: Mapping[str, Any]) -> list[str]:
    """Return every contract violation in one execution record."""
    errors: list[str] = []
    if record.get("schema_version") != RUN_SCHEMA:
        errors.append(f"schema_version must be {RUN_SCHEMA}")
    for key in ("attempt_key", "finding_id", "arm", "input_bundle_hash", "prepared_case_hash", "freeze_hash", "tool_registry_version"):
        if not str(record.get(key, "")).strip():
            errors.append(f"missing {key}")
    arm = record.get("arm")
    if arm not in (ARM_FULL, ARM_SINGLE_AGENT):
        errors.append(f"invalid arm {arm!r}")
    repeat = record.get("repeat")
    if not isinstance(repeat, int) or repeat < 1:
        errors.append("repeat must be >= 1")
    status = record.get("status")
    if status not in STATUSES:
        errors.append(f"invalid status {status!r}")
    if status == EXECUTED:
        if record.get("attempted") is not True or record.get("executed") is not True:
            errors.append("executed status requires attempted=true and executed=true")
    elif status in (FAILED, INPUT_UNAVAILABLE):
        if record.get("attempted") is not True:
            errors.append("terminal status requires an actual attempt")
        if record.get("executed") is True:
            errors.append("terminal status cannot claim executed")
    if record.get("attempted") is True and record.get("authorized") is not True:
        errors.append("attempt is not authorized")
    model = record.get("model") or {}
    if not str(model.get("requested_model", "")).strip() or not str(model.get("family", "")).strip():
        errors.append("investigator model/family pin is missing")
    roles = record.get("roles") or []
    if status == EXECUTED and not roles:
        errors.append("executed record has no role provenance")
    seen = set()
    for i, role in enumerate(roles):
        role_name = role.get("role")
        phase = role.get("phase")
        if not role_name or not phase:
            errors.append(f"role[{i}] is missing role/phase")
            continue
        key = f"{role_name}/{phase}"
        if key in seen:
            errors.append(f"duplicate role provenance {key}")
        seen.add(key)
        for field in ("requested_model", "family", "prompt_hash"):
            if not str(role.get(field, "")).strip():
                errors.append(f"role {key} is missing {field}")
        prompt = role.get("prompt_input") or {}
        if not str(prompt.get("prompt_hash", "")).strip():
            errors.append(f"role {key} is missing the exact prompt input")
        elif prompt.get("prompt_hash") != role.get("prompt_hash"):
            errors.append(f"role {key} prompt hash does not match prompt_input")
    if arm == ARM_SINGLE_AGENT:
        if len(roles) > 1:
            errors.append("single_agent arm carries reviewer roles")
        for role in roles:
            if role.get("role") != "investigator":
                errors.append("single_agent arm carries a non-investigator role")
    elif status == EXECUTED:
        reviewer_roles = [r for r in roles if r.get("role") == "reviewer"]
        if not reviewer_roles:
            errors.append("full executed arm has no reviewer role provenance")
    leaked = _has_forbidden_key(record)
    if leaked:
        errors.append(f"record carries control-plane key {leaked!r}")
    return errors


def _symlink_escapes(root: Path, path: Path) -> bool:
    try:
        resolved = path.resolve()
        root_resolved = root.resolve()
    except OSError:
        return True
    try:
        resolved.relative_to(root_resolved)
        return False
    except ValueError:
        return True


def assert_isolation(results_root: Path) -> list[str]:
    """Audit that GT/control-joins/neighbor material is outside agent roots.

    Every attempt is an agent-visible root. Its ``input/`` subtree may contain
    exactly one prepared-case.json; a neighbor case, control joins, GT file or
    escaping symlink is a hard isolation error.
    """
    errors: list[str] = []
    attempts = Path(results_root) / "attempts"
    if not attempts.is_dir():
        return [f"no attempts root at {attempts}"]
    for attempt in sorted(attempts.iterdir()):
        if not attempt.is_dir():
            continue
        for path in attempt.rglob("*"):
            name = path.name.lower()
            if any(marker in name for marker in FORBIDDEN_AGENT_NAMES):
                errors.append(f"agent attempt {attempt.name} carries forbidden material {path.relative_to(attempt)}")
            if path.is_symlink() and _symlink_escapes(attempt, path):
                errors.append(f"agent attempt {attempt.name} has escaping symlink {path.relative_to(attempt)}")
        input_dir = attempt / "input"
        if input_dir.is_dir():
            allowed = {"prepared-case.json"}
            for child in input_dir.rglob("*"):
                if child.is_file() and child.relative_to(input_dir).as_posix() not in allowed:
                    errors.append(f"agent input {attempt.name} carries non-case file {child.relative_to(input_dir)}")
    return errors


def check_expected_attempts(
    runs: Sequence[Mapping[str, Any]],
    *,
    cases: Sequence[str],
    arms: Sequence[str],
    repeats: int,
) -> list[str]:
    errors: list[str] = []
    seen_keys: set[str] = set()
    observed: set[tuple[str, str, int]] = set()
    for run in runs:
        key = str(run.get("attempt_key", ""))
        if key in seen_keys:
            errors.append(f"duplicate attempt key {key}")
        seen_keys.add(key)
        finding = str(run.get("finding_id", ""))
        arm = str(run.get("arm", ""))
        repeat = run.get("repeat")
        if isinstance(repeat, int):
            observed.add((finding, arm, repeat))
    expected = {(case, arm, repeat) for case in cases for arm in arms for repeat in range(1, repeats + 1)}
    missing = sorted(expected - observed)
    extra = sorted(observed - expected)
    for case, arm, repeat in missing:
        errors.append(f"missing attempt {case} arm={arm} repeat={repeat}")
    for case, arm, repeat in extra:
        errors.append(f"unexpected attempt {case} arm={arm} repeat={repeat}")
    return errors


def check_matched_arms(runs: Sequence[Mapping[str, Any]]) -> list[str]:
    """Verify the single-agent control is matched to the full arm.

    Same finding, repeat, prepared case and investigator model/family. The
    control must be investigator-only; the full arm must carry reviewer roles
    when it executed.
    """
    errors: list[str] = []
    index: dict[tuple[str, int], dict[str, Mapping[str, Any]]] = {}
    for run in runs:
        finding = str(run.get("finding_id", ""))
        repeat = run.get("repeat")
        arm = str(run.get("arm", ""))
        if isinstance(repeat, int):
            index.setdefault((finding, repeat), {})[arm] = run
    for (finding, repeat), arms in sorted(index.items()):
        if ARM_FULL not in arms or ARM_SINGLE_AGENT not in arms:
            continue
        full = arms[ARM_FULL]
        control = arms[ARM_SINGLE_AGENT]
        if full.get("prepared_case_hash") != control.get("prepared_case_hash"):
            errors.append(f"{finding} repeat {repeat}: prepared case differs between arms")
        if full.get("input_bundle_hash") != control.get("input_bundle_hash"):
            errors.append(f"{finding} repeat {repeat}: input bundle differs between arms")
        full_model = full.get("model") or {}
        control_model = control.get("model") or {}
        if full_model.get("requested_model") != control_model.get("requested_model"):
            errors.append(f"{finding} repeat {repeat}: investigator model differs between arms")
        if full_model.get("family") != control_model.get("family"):
            errors.append(f"{finding} repeat {repeat}: investigator family differs between arms")
        if (full.get("freeze_hash") or "") == "" or full.get("freeze_hash") != control.get("freeze_hash"):
            errors.append(f"{finding} repeat {repeat}: arms ran under different freezes")
        if full.get("status") == EXECUTED and not any(r.get("role") == "reviewer" for r in full.get("roles") or []):
            errors.append(f"{finding} repeat {repeat}: full arm executed without reviewer provenance")
    return errors


def summarize(runs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    counts = {status: 0 for status in STATUSES}
    for run in runs:
        status = run.get("status")
        if status in counts:
            counts[status] += 1
    return {
        "attempts": len(runs),
        "executed": counts[EXECUTED],
        "failed": counts[FAILED],
        "input_unavailable": counts[INPUT_UNAVAILABLE],
    }


def _default_invoke(run_dir: Path, argv: Sequence[str], env: Mapping[str, str] | None):
    from eval.c1.runner import run_process_attempt

    return run_process_attempt(run_dir, argv, env=dict(env) if env else None)


def build_command(
    *,
    izyan: str,
    bundle: Path,
    results_root: Path,
    arm: str,
    cases: Sequence[str],
    repeats: int,
    pins: Mapping[str, Any],
) -> list[str]:
    limits = pins["limits"]
    argv = [
        izyan,
        "eval",
        "vex-triage",
        "execute",
        "--bundle",
        str(bundle),
        "--out",
        str(results_root),
        "--authorize-execution",
        "--arm",
        arm,
        "--repeats",
        str(repeats),
        "--case",
        ",".join(cases),
        "--model",
        str(pins["investigator"]["model"]),
        "--investigator-family",
        str(pins["investigator"]["family"]),
        "--max-steps",
        str(limits["max_steps"]),
        "--max-tool-calls",
        str(limits["max_tool_calls"]),
        "--max-source-bytes",
        str(limits["max_source_bytes"]),
        "--timeout",
        str(limits["timeout_seconds"]),
        "--image",
        str(pins["image"]),
    ]
    reviewer = pins.get("reviewer")
    if reviewer:
        argv.extend(
            [
                "--reviewer-model",
                str(reviewer["model"]),
                "--reviewer-family",
                str(reviewer["family"]),
            ]
        )
    return argv


def run_experiment(
    results_root: Path,
    *,
    experiment_id: str,
    bundle: Path,
    izyan: str,
    cases: Sequence[str],
    arms: Sequence[str],
    repeats: int,
    pins: Mapping[str, Any],
    env: Mapping[str, str] | None = None,
    invoke: Callable[[Path, Sequence[str], Mapping[str, str] | None], Any] | None = None,
) -> dict[str, Any]:
    """Run both arms through the real CLI and validate every attempt.

    The experiment directory is immutable: an existing status.json aborts.
    The invocation is refused unless the protocol's selected case set matches.
    """
    if list(pins.get("selected_cases") or []) != list(cases):
        raise ValueError("protocol selected_cases do not match the requested cases")
    if int(pins.get("repeats", 0)) != int(repeats):
        raise ValueError("protocol repeats do not match the requested repeats")
    if list(pins.get("arms") or []) != list(arms):
        raise ValueError("protocol arms do not match the requested arms")
    experiment_root = Path(results_root) / experiment_id
    if (experiment_root / STATUS_FILE).exists():
        raise DuplicateExperimentError(f"experiment {experiment_id} already has a terminal status")
    protocol = freeze_protocol(experiment_root / "protocol", pins)
    protocol_id = protocol["protocol_id"]
    run_root = experiment_root / RESULTS_DIR
    run_root.mkdir(parents=True, exist_ok=True)
    invoke = invoke or _default_invoke
    command_records = []
    for arm in arms:
        run_dir = experiment_root / "commands" / arm
        argv = build_command(
            izyan=izyan,
            bundle=Path(bundle),
            results_root=run_root,
            arm=arm,
            cases=cases,
            repeats=repeats,
            pins=protocol,
        )
        completed = invoke(run_dir, argv, env)
        command_records.append(
            {
                "arm": arm,
                "exit_code": int(getattr(completed, "returncode", 0)),
                "attempt_id": compute_attempt_id(protocol_id, arm, ",".join(cases), repeats),
            }
        )

    runs = load_runs(run_root)
    record_errors: list[str] = []
    for run in runs:
        for error in validate_run_record(run):
            record_errors.append(f"{run.get('finding_id')} {run.get('arm')} r{run.get('repeat')}: {error}")
    expected_errors = check_expected_attempts(runs, cases=cases, arms=arms, repeats=repeats)
    isolation_errors = assert_isolation(run_root)
    matched_errors = check_matched_arms(runs)
    summary = summarize(runs)
    summary.update(
        {
            "schema": "agent-auto-status/1",
            "experiment_id": experiment_id,
            "protocol_id": protocol_id,
            "commands": command_records,
            "record_errors": record_errors,
            "expected_errors": expected_errors,
            "isolation_errors": isolation_errors,
            "matched_arm_errors": matched_errors,
            "executed": summary["executed"],
            "status": "executed" if summary["executed"] > 0 and not (
                record_errors or expected_errors or isolation_errors or matched_errors
            ) else "not_executed",
        }
    )
    status_path = experiment_root / STATUS_FILE
    status_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    problems = record_errors + expected_errors + isolation_errors + matched_errors
    if any(record["exit_code"] != 0 for record in command_records):
        problems.append("one or more execute commands exited non-zero")
    if problems:
        raise ExecutionValidationError("; ".join(problems))
    if summary["executed"] == 0:
        raise ExecutionValidationError("no attempt reached an executed state")
    return summary
