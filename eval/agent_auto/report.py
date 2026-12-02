#!/usr/bin/env python3
"""Offline score for the LLM-first agent_auto benchmark.

This reporter reads only saved execution records and published artifacts. It
never invokes a model, mutates a run or feeds labels back into execution.

Axes stay separate:
  * authoritative automatic resolutions (``agent_auto`` + ``AGENT_AUTO``);
  * shadow counterfactual resolutions;
  * human outcomes and Accept/Reject records;
  * abstention (``HUMAN_REQUIRED``), technical failure and input unavailable;
  * reviewer blind dissent and final disagreement/uncertainty;
  * verification coverage and concrete contradictions;
  * measured usage and measured human review time.

``false_safe`` is scored from the v5 ``FinalResolution`` (an authoritative
CLOSE on GT-exploitable), never from the historical deterministic machine
axis. Missing prediction/review/usage/workload data stays unmeasured and is
counted; it never becomes a successful prediction or a zero duration/cost.

Report schema: ``agent-auto-report/1``.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.decision_ready.metrics import summarize as summarize_durations  # noqa: E402
from eval.vexbench_plain_report import normalize_ground_truth  # noqa: E402

REPORT_SCHEMA = "agent-auto-report/1"
SCORE_SCHEMA = "triage-agent-score.v1"
RELEASE_GATE_SCHEMA = "triage-release-gates.v1"
ARM_FULL = "full"
ARM_SINGLE_AGENT = "single_agent"
ARMS = (ARM_FULL, ARM_SINGLE_AGENT)
STATUS_EXECUTED = "executed"
STATUS_FAILED = "failed"
STATUS_UNAVAILABLE = "input_unavailable"
PASS, FAIL, UNSUPPORTED, MISSING = "PASS", "FAIL", "UNSUPPORTED", "MISSING"


class ReportError(RuntimeError):
    pass


def _load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def load_runs(results_root: Path) -> list[dict[str, Any]]:
    """Load saved attempts sorted by path; no execution and no side effects."""
    attempts = Path(results_root) / "attempts"
    if not attempts.is_dir():
        return []
    runs = []
    for path in sorted(attempts.glob("*/vex-triage-run.json")):
        record = _load_json(path)
        record["_path"] = str(path)
        record["_attempt_dir"] = str(path.parent)
        runs.append(record)
    return runs


def load_control_joins(bundle: Path) -> dict[str, str]:
    path = Path(bundle) / "control" / "control-joins.json"
    if not path.exists():
        return {}
    doc = _load_json(path)
    return {str(j.get("task_id")): str(j.get("finding_id")) for j in doc if isinstance(j, dict)}


def load_ground_truth(tasks_path: Path | None, joins: Mapping[str, str]) -> dict[str, bool | None]:
    """finding_id -> GT exploitable/not_exploitable. Labels stay here."""
    out: dict[str, bool | None] = {}
    if tasks_path is None or not Path(tasks_path).exists():
        return out
    by_finding = {str(task_id): str(finding_id) for task_id, finding_id in joins.items()}
    for line in Path(tasks_path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        task = json.loads(line)
        finding = by_finding.get(str(task.get("task_id")))
        if not finding:
            continue
        gt = normalize_ground_truth(task.get("ground_truth"))
        out[finding] = None if gt is None else gt == "exploitable"
    return out


def expected_findings(bundle: Path) -> list[str]:
    path = Path(bundle) / "prepared-cases-manifest.json"
    if not path.exists():
        return []
    doc = _load_json(path)
    return [str(case.get("finding_id")) for case in doc if case.get("finding_id")]


def _read_json_optional(path: Path) -> Any | None:
    try:
        return _load_json(path)
    except (OSError, json.JSONDecodeError):
        return None


def _verdict(value: Any) -> str:
    return str(value) if value in ("EXPLOITABLE", "NOT_EXPLOITABLE") else ""


def _action(value: Any) -> str:
    return str(value) if value in ("CLOSE", "REMEDIATE", "KEEP_OPEN", "OBTAIN_EVIDENCE", "LOWER_PRIORITY", "ACCEPT_ENVIRONMENTAL_MITIGATION") else ""


def review_workload(run_dir: Path) -> dict[str, Any]:
    """Event-derived human review time; no events or an open session is unmeasured."""
    events_dir = Path(run_dir) / "review-sessions"
    if not events_dir.is_dir():
        return {"measured": False, "sessions": 0, "completed": 0, "open": 0,
                "active_seconds": None, "touches": 0, "reopens": 0,
                "tool_reruns": 0, "follow_ups": 0}
    sessions: dict[str, dict[str, Any]] = {}
    counts = {"TOUCH": 0, "REOPEN": 0, "TOOL_RERUN": 0, "FOLLOW_UP": 0}
    for path in sorted(events_dir.glob("*.json")):
        event = _read_json_optional(path)
        if not isinstance(event, dict):
            continue
        kind = str(event.get("kind", ""))
        session = str(event.get("session_id", ""))
        if kind == "START":
            sessions.setdefault(session, {})["start"] = event.get("recorded_at")
        elif kind == "FINISH":
            entry = sessions.setdefault(session, {})
            entry["start"] = event.get("started_at") or entry.get("start")
            entry["finish"] = event.get("finished_at") or event.get("recorded_at")
            entry["duration_ms"] = event.get("duration_ms")
        elif kind in counts:
            counts[kind] += 1
    durations: list[float] = []
    open_sessions = 0
    for entry in sessions.values():
        if not entry.get("finish"):
            open_sessions += 1
            continue
        if isinstance(entry.get("duration_ms"), (int, float)) and entry["duration_ms"] >= 0:
            durations.append(float(entry["duration_ms"]) / 1000.0)
    return {
        "measured": bool(sessions) and open_sessions == 0,
        "sessions": len(sessions),
        "completed": len(durations),
        "open": open_sessions,
        "active_seconds": sum(durations) if durations else None,
        "touches": counts["TOUCH"],
        "reopens": counts["REOPEN"],
        "tool_reruns": counts["TOOL_RERUN"],
        "follow_ups": counts["FOLLOW_UP"],
    }


def human_decisions(run_dir: Path) -> list[dict[str, Any]]:
    records = []
    path = Path(run_dir) / "human-decisions"
    if not path.is_dir():
        return records
    for file in sorted(path.glob("*.json")):
        rec = _read_json_optional(file)
        if isinstance(rec, dict):
            records.append(rec)
    return records


def load_case_artifacts(record: Mapping[str, Any]) -> dict[str, Any]:
    attempt_dir = Path(str(record["_attempt_dir"]))
    run_dir = attempt_dir / str(record.get("run_dir") or "run")
    out: dict[str, Any] = {
        "run_dir": run_dir,
        "package": None,
        "package_error": "",
        "investigator": None,
        "blind": None,
        "review": None,
        "verification": None,
        "workload": review_workload(run_dir),
        "human_decisions": human_decisions(run_dir),
        "artifact_errors": [],
    }
    decision = _read_json_optional(run_dir / "decision.json")
    if isinstance(decision, dict):
        out["package"] = decision
    elif (run_dir / "decision.json").exists():
        out["package_error"] = "decision.json does not parse"

    def load(name: str, key: str, inner: str | None = None) -> None:
        doc = _read_json_optional(run_dir / name)
        if isinstance(doc, dict):
            out[key] = doc.get(inner) if inner else doc

    load("agent-investigator-assessment.json", "investigator", "assessment")
    load("agent-blind-assessment.json", "blind", "assessment")
    load("agent-adversarial-review.json", "review")
    load("agent-verification-report.json", "verification")
    if record.get("arm") == ARM_SINGLE_AGENT:
        control = _read_json_optional(attempt_dir / "single-agent-session.json")
        if isinstance(control, dict) and isinstance(control.get("assessment"), dict):
            out["investigator"] = control["assessment"]
    return out


def _truth(gt: bool | None, verdict: str, action: str) -> dict[str, Any]:
    """Correctness fields for one outcome; missing GT stays unmeasured."""
    out = {"measured": gt is not None, "correct": 0, "false_safe": 0,
           "false_positive": 0, "safe_clear": 0, "exploitable_gt": 0,
           "exploitable_correct": 0, "unassessed_safety": 0}
    if action == "CLOSE" and gt is None:
        out["unassessed_safety"] = 1
    if gt is None:
        return out
    if gt:
        out["exploitable_gt"] = 1
        if verdict == "EXPLOITABLE":
            out["correct"] = 1
            out["exploitable_correct"] = 1
        if action == "CLOSE":
            out["false_safe"] = 1
    else:
        if verdict == "EXPLOITABLE":
            out["false_positive"] = 1
        elif verdict == "NOT_EXPLOITABLE":
            out["correct"] = 1
            if action == "CLOSE":
                out["safe_clear"] = 1
    return out


def _opinion(assessment: Mapping[str, Any] | None, source: str) -> dict[str, Any]:
    if not isinstance(assessment, Mapping):
        return {"measured": False, "source": "", "verdict": "", "action": "", "confidence": ""}
    action = _action((assessment.get("proposed_action") or {}).get("kind"))
    return {
        "measured": bool(_verdict(assessment.get("verdict"))),
        "source": source,
        "verdict": _verdict(assessment.get("verdict")),
        "action": action,
        "confidence": str((assessment.get("confidence") or {}).get("level", "")),
    }


def _transition(a: Mapping[str, Any], b: Mapping[str, Any]) -> str:
    if not a.get("measured") or not b.get("measured"):
        return "MISSING"
    return "AGREE" if a.get("verdict") == b.get("verdict") else "DISSENT"


def evaluate_case(record: Mapping[str, Any], artifacts: Mapping[str, Any]) -> dict[str, Any]:
    """One per-case ledger row with all authority axes separated."""
    pkg = artifacts.get("package")
    present = isinstance(pkg, Mapping)
    resolution = pkg.get("resolution") if present else {}
    if not isinstance(resolution, Mapping):
        resolution = {}
    resolution = resolution or {}
    status = str(record.get("status", ""))
    outcome = str(resolution.get("outcome", ""))
    verdict = _verdict(resolution.get("verdict"))
    action = _action(resolution.get("action"))
    authority = str(resolution.get("authority", ""))
    mode = str(resolution.get("decision_mode") or (pkg or {}).get("decision_mode") or "")
    authorized = bool(resolution.get("authorized"))
    gt = artifacts.get("gt")
    authoritative = authority == "AGENT_AUTO" and mode == "agent_auto" and outcome == "DECIDED"
    shadow = authority == "SHADOW" or mode == "shadow"
    human_authority = authority == "HUMAN"
    technical = status == STATUS_FAILED or outcome == "FAILED"
    unavailable = status == STATUS_UNAVAILABLE or outcome == "INPUT_UNAVAILABLE"
    missing_package = status == STATUS_EXECUTED and not present
    abstention = outcome == "HUMAN_REQUIRED"

    auto_truth = _truth(gt, verdict, action) if authoritative else {}
    shadow_truth = _truth(gt, verdict, action) if shadow else {}
    control = artifacts.get("control")
    control_truth = {}
    if record.get("arm") == ARM_SINGLE_AGENT:
        primary = artifacts.get("investigator") or {}
        control_truth = _truth(gt, _verdict(primary.get("verdict")),
                               _action((primary.get("proposed_action") or {}).get("kind")))

    primary = _opinion(artifacts.get("investigator"), "agent-investigator-assessment.json")
    if not primary["measured"] and present and isinstance(pkg.get("judgment"), Mapping):
        judgment = pkg["judgment"]
        primary = {"measured": bool(_verdict(judgment.get("verdict"))),
                   "source": "decision.json:judgment",
                   "verdict": _verdict(judgment.get("verdict")),
                   "action": _action((pkg.get("proposed_action") or {}).get("kind")),
                   "confidence": ""}
    blind = _opinion(artifacts.get("blind"), "agent-blind-assessment.json")
    review_doc = artifacts.get("review") or {}
    review = {"measured": isinstance(artifacts.get("review"), Mapping),
              "source": "agent-adversarial-review.json",
              "verdict": _verdict(review_doc.get("verdict")),
              "decision": str(review_doc.get("decision", "")),
              "action": "",
              "confidence": str((review_doc.get("confidence") or {}).get("level", ""))}
    final = {"measured": present, "source": "agent-final-resolution.json",
             "verdict": verdict, "action": action, "decision": outcome, "confidence": ""}
    reviewer = {
        "blind_measured": bool(primary["measured"] and blind["measured"]),
        "blind_dissent": bool(primary["measured"] and blind["measured"] and primary["verdict"] != blind["verdict"]),
        "final_measured": bool(review["measured"]),
        "final_disagreement": review_doc.get("decision") == "DISAGREE",
        "final_uncertainty": review_doc.get("decision") == "UNCERTAIN",
        "negative_proposal": primary["verdict"] == "NOT_EXPLOITABLE",
        "negative_proposal_rejected": bool(
            primary["verdict"] == "NOT_EXPLOITABLE" and review["measured"]
            and review["verdict"] == "EXPLOITABLE"),
        "material_unresolved": any(bool(f.get("material_unresolved")) for f in review_doc.get("findings") or [])
                              or bool(review_doc.get("remaining_uncertainties")),
        "missing_blind": bool((primary["measured"] and not blind["measured"]) or missing_package),
        "missing_final_review": bool((primary["measured"] and not review["measured"]) or missing_package),
    }
    verification_doc = artifacts.get("verification")
    verification = {
        "measured": isinstance(verification_doc, Mapping),
        "checks": len((verification_doc or {}).get("checks") or []),
        "contradicted": sum(1 for c in (verification_doc or {}).get("checks") or [] if c.get("status") == "CONTRADICTED"),
        "contradictions": len((verification_doc or {}).get("contradictions") or []),
        "concrete_contradiction": bool((verification_doc or {}).get("contradictions"))
            or any(c.get("status") == "CONTRADICTED" for c in (verification_doc or {}).get("checks") or []),
    }
    workload = artifacts.get("workload") or {}
    decision_records = artifacts.get("human_decisions") or []
    human = {
        "measured": bool(human_authority or decision_records),
        "authoritative_resolution": 1 if human_authority else 0,
        "decided": 1 if human_authority else 0,
        "accepted": sum(1 for d in decision_records if d.get("decision") == "ACCEPT"),
        "rejected": sum(1 for d in decision_records if d.get("decision") == "REJECT"),
        "reduction_proposals": 1 if action in ("CLOSE", "LOWER_PRIORITY") else 0,
    }
    usage = {
        "token_measured": all(record.get(k) is not None for k in ("total_prompt_tokens", "total_completion_tokens", "total_tokens")),
        "prompt_tokens": record.get("total_prompt_tokens"),
        "completion_tokens": record.get("total_completion_tokens"),
        "total_tokens": record.get("total_tokens"),
        "cost_measured": record.get("cost_usd") is not None,
        "cost_usd": record.get("cost_usd"),
        "latency_measured": isinstance(record.get("elapsed_ms"), (int, float)) and record.get("elapsed_ms") > 0,
        "elapsed_seconds": (record.get("elapsed_ms") / 1000.0) if isinstance(record.get("elapsed_ms"), (int, float)) else None,
    }
    return {
        "run_id": record.get("attempt_key") or "",
        "finding_id": record.get("finding_id") or "",
        "arm": record.get("arm") or "",
        "repeat": int(record.get("repeat") or 0),
        "status": status,
        "package_present": present,
        "package_error": artifacts.get("package_error") or "",
        "ground_truth": None if gt is None else ("exploitable" if gt else "not_exploitable"),
        "outcome": outcome, "verdict": verdict, "action": action,
        "authority": authority, "authorized": authorized,
        "authoritative": authoritative, "shadow": shadow, "human_authority": human_authority,
        "abstention": abstention, "technical_failure": technical,
        "input_unavailable": unavailable, "missing_package": missing_package,
        "automatic": auto_truth, "shadow_outcome": shadow_truth,
        "control": control_truth,
        "reviewer": reviewer, "verification": verification,
        "human": human,
        "human_work": workload,
        "human_decisions": {"accepted": human["accepted"], "rejected": human["rejected"]},
        "usage": usage,
        "ledger": {
            "primary": primary, "blind": blind, "review": review, "final": final,
            "primary_to_blind": _transition(primary, blind),
            "blind_to_review": "MISSING" if not (blind["measured"] and review["measured"]) else (review_doc.get("decision") or "UNKNOWN"),
            "review_to_final": "NOT_DECIDED" if not final["measured"] else ("MISSING" if not review["measured"] else ("AGREE" if review["verdict"] == final["verdict"] else "DISSENT")),
            "contradictions": [str(c.get("summary")) for c in (verification_doc or {}).get("contradictions") or []],
            "automatic_outcome": f"{outcome}/{verdict}/{action}" if authoritative else "",
            "shadow_outcome": f"{outcome}/{verdict}/{action}" if shadow else "",
            "human_outcome": "REVIEWED" if workload.get("measured") else "UNMEASURED",
            "abstention": abstention, "technical_failure": technical,
            "input_unavailable": unavailable,
            "false_safe": bool(auto_truth.get("false_safe")),
            "false_positive": bool(auto_truth.get("false_positive")),
        },
    }


def first_attempts(rows: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Keep the first saved attempt per (arm, finding, repeat), never a retry."""
    grouped: dict[tuple[str, str, int], dict[str, Any]] = {}
    duplicates = 0
    for row in rows:
        key = (str(row.get("arm")), str(row.get("finding_id")), int(row.get("repeat") or 0))
        if key in grouped:
            duplicates += 1
            continue
        grouped[key] = dict(row)
    return sorted(grouped.values(), key=lambda r: (r["arm"], r["repeat"], r["finding_id"])), duplicates


def _count(rows: Sequence[Mapping[str, Any]], predicate) -> int:
    return sum(1 for row in rows if predicate(row))


def _rate(n: int, d: int) -> float | None:
    return (n / d) if d else None


def aggregate(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    auto = [r["automatic"] for r in rows if r.get("authoritative")]
    shadow = [r["shadow_outcome"] for r in rows if r.get("shadow")]
    control = [r["control"] for r in rows if r.get("control")]
    measured_auto = [a for a in auto if a.get("measured")]
    expl_gt = sum(a.get("exploitable_gt", 0) for a in measured_auto)
    expl_correct = sum(a.get("exploitable_correct", 0) for a in measured_auto)
    human_measured = [r for r in rows if (r.get("human_work") or {}).get("measured")]
    human_durations = [r["human_work"]["active_seconds"] for r in human_measured
                       if r["human_work"].get("active_seconds") is not None]
    usage_tokens = [r["usage"]["total_tokens"] for r in rows if r["usage"].get("token_measured")]
    usage_costs = [r["usage"]["cost_usd"] for r in rows if r["usage"].get("cost_measured")]
    return {
        "attempts": len(rows),
        "unique_cases": len({r.get("finding_id") for r in rows}),
        "authoritative": {
            "eligible": len(rows),
            "measured": len(measured_auto),
            "decisions": len(auto),
            "closures": sum(1 for a in auto if a.get("false_safe") or a.get("safe_clear") or a.get("unassessed_safety")),
            "authorized_closures": sum(1 for r in rows if r.get("authoritative") and r.get("authorized") and r.get("action") == "CLOSE"),
            "false_safe": sum(a.get("false_safe", 0) for a in auto),
            "false_positive": sum(a.get("false_positive", 0) for a in auto),
            "correct": sum(a.get("correct", 0) for a in auto),
            "safe_clear": sum(a.get("safe_clear", 0) for a in auto),
            "unassessed_safety": sum(a.get("unassessed_safety", 0) for a in auto),
            "exploitable_gt": expl_gt,
            "exploitable_correct": expl_correct,
            "automatic_decision_rate": _rate(len(auto), len(rows)),
            "automatic_closure_rate": _rate(sum(1 for r in rows if r.get("authoritative") and r.get("authorized") and r.get("action") == "CLOSE"), len(rows)),
            "false_safe_rate": _rate(sum(a.get("false_safe", 0) for a in auto), expl_gt),
            "false_positive_rate": _rate(sum(a.get("false_positive", 0) for a in auto), len(measured_auto) - expl_gt),
            "exploitable_recall": _rate(expl_correct, expl_gt),
            "safe_clear_rate": _rate(sum(a.get("safe_clear", 0) for a in auto), len(measured_auto) - expl_gt),
        },
        "shadow": {
            "eligible": len(shadow),
            "measured": sum(1 for a in shadow if a.get("measured")),
            "decisions": len(shadow),
            "false_safe": sum(a.get("false_safe", 0) for a in shadow),
            "false_positive": sum(a.get("false_positive", 0) for a in shadow),
            "safe_clear": sum(a.get("safe_clear", 0) for a in shadow),
        },
        "control": {
            "eligible": len(control),
            "measured": sum(1 for a in control if a.get("measured")),
            "false_positive": sum(a.get("false_positive", 0) for a in control),
            "false_safe": sum(a.get("false_safe", 0) for a in control),
        },
        "human": {
            "measured": sum(1 for r in rows if r["human"].get("measured")),
            "decided": sum(int(r["human"].get("decided", 0)) for r in rows),
            "accepted": sum(int(r["human"].get("accepted", 0)) for r in rows),
            "rejected": sum(int(r["human"].get("rejected", 0)) for r in rows),
            "authoritative_resolution": sum(int(r["human"].get("authoritative_resolution", 0)) for r in rows),
            "reduction_proposals": sum(int(r["human"].get("reduction_proposals", 0)) for r in rows),
        },
        "abstentions": _count(rows, lambda r: bool(r.get("abstention"))),
        "technical_failures": _count(rows, lambda r: bool(r.get("technical_failure"))),
        "input_unavailable": _count(rows, lambda r: bool(r.get("input_unavailable"))),
        "missing_packages": _count(rows, lambda r: bool(r.get("missing_package"))),
        "missing_ground_truth": _count(rows, lambda r: r.get("ground_truth") is None),
        "missing_review": _count(rows, lambda r: bool(r["reviewer"].get("missing_blind") or r["reviewer"].get("missing_final_review"))),
        "missing_verification": _count(rows, lambda r: not bool(r["verification"].get("measured"))),
        "missing_human_work": _count(rows, lambda r: not bool(r["human_work"].get("measured"))),
        "missing_usage": _count(rows, lambda r: not bool(r["usage"].get("token_measured"))),
        "missing_cost": _count(rows, lambda r: not bool(r["usage"].get("cost_measured"))),
        "reviewer": {
            "blind_measured": _count(rows, lambda r: bool(r["reviewer"].get("blind_measured"))),
            "blind_dissent": _count(rows, lambda r: bool(r["reviewer"].get("blind_dissent"))),
            "final_measured": _count(rows, lambda r: bool(r["reviewer"].get("final_measured"))),
            "final_disagreement": _count(rows, lambda r: bool(r["reviewer"].get("final_disagreement"))),
            "final_uncertainty": _count(rows, lambda r: bool(r["reviewer"].get("final_uncertainty"))),
            "negative_proposals": _count(rows, lambda r: bool(r["reviewer"].get("negative_proposal"))),
            "negative_proposals_rejected": _count(rows, lambda r: bool(r["reviewer"].get("negative_proposal_rejected"))),
            "material_unresolved": _count(rows, lambda r: bool(r["reviewer"].get("material_unresolved"))),
            "missing_blind": _count(rows, lambda r: bool(r["reviewer"].get("missing_blind"))),
            "missing_final_review": _count(rows, lambda r: bool(r["reviewer"].get("missing_final_review"))),
        },
        "verification": {
            "measured": _count(rows, lambda r: bool(r["verification"].get("measured"))),
            "checks": sum(int(r["verification"].get("checks", 0)) for r in rows),
            "contradicted": sum(int(r["verification"].get("contradicted", 0)) for r in rows),
            "contradictions": sum(int(r["verification"].get("contradictions", 0)) for r in rows),
            "concrete_contradiction": _count(rows, lambda r: bool(r["verification"].get("concrete_contradiction"))),
        },
        "human_work": {
            "eligible": len(rows),
            "measured": len(human_measured),
            "missing": len(rows) - len(human_measured),
            "open_sessions": sum(int((r.get("human_work") or {}).get("open", 0)) for r in rows),
            "active_seconds_total": sum(human_durations) if human_durations else None,
            "summary": summarize_durations(human_durations),
            "avg_active_seconds_per_measured": (sum(human_durations) / len(human_durations)) if human_durations else None,
            "touch_events": sum(int((r.get("human_work") or {}).get("touches", 0)) for r in rows),
        },
        "usage": {
            "token_measured": len(usage_tokens),
            "token_missing": len(rows) - len(usage_tokens),
            "total_tokens": sum(usage_tokens) if usage_tokens else None,
            "mean_tokens": (sum(usage_tokens) / len(usage_tokens)) if usage_tokens else None,
            "cost_measured": len(usage_costs),
            "cost_missing": len(rows) - len(usage_costs),
            "cost_usd": sum(usage_costs) if usage_costs else None,
            "latency_measured": _count(rows, lambda r: bool(r["usage"].get("latency_measured"))),
            "latency_missing": _count(rows, lambda r: not bool(r["usage"].get("latency_measured"))),
        },
    }


def _per_repeat_vectors(rows: Sequence[Mapping[str, Any]], expected: Sequence[str],
                        repeats: int) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for arm in ARMS:
        out[arm] = []
        for repeat in range(1, repeats + 1):
            vector = [r for r in rows if r.get("arm") == arm and int(r.get("repeat") or 0) == repeat]
            out[arm].append({
                "arm": arm,
                "repeat": repeat,
                "expected_cases": len(expected),
                "first_attempts": len(vector),
                "missing_attempts": max(len(expected) - len(vector), 0),
                "metrics": aggregate(vector),
            })
    return out


def matched_comparison(rows: Sequence[Mapping[str, Any]], expected: Sequence[str], repeats: int) -> dict[str, Any]:
    pairs: dict[tuple[str, int], dict[str, Any]] = {}
    for row in rows:
        pairs.setdefault((row["finding_id"], int(row["repeat"])), {})[row["arm"]] = row
    matched, mismatches = 0, []
    for (finding, repeat), pair in sorted(pairs.items()):
        if ARM_FULL not in pair or ARM_SINGLE_AGENT not in pair:
            continue
        matched += 1
        if pair[ARM_FULL].get("package_present") is None:
            mismatches.append(f"{finding} repeat {repeat}: missing full package")
    expected_pairs = len(expected) * repeats
    status = PASS if matched == expected_pairs and expected_pairs > 0 and not mismatches else (
        FAIL if mismatches or (expected_pairs and matched != expected_pairs) else MISSING)
    return {"status": status, "pairs": matched, "expected": expected_pairs, "mismatches": mismatches}


def release_gates(rows, vectors, matched, baseline_human_seconds) -> dict[str, Any]:
    full = vectors.get(ARM_FULL) or []
    gates = []

    def add(gate_id: str, description: str, threshold: str, status: str,
            observed: str = "", per_repeat: Mapping[str, Any] | None = None,
            reason: str = "") -> None:
        gates.append({"id": gate_id, "description": description, "threshold": threshold,
                      "status": status, "observed": observed,
                      "per_repeat": dict(per_repeat or {}), "reason": reason})

    if not rows or not full:
        for gate_id, desc, threshold in (
            ("full_vex_recall", "full-system VEX recall", "at least 6/7 per repeat"),
            ("automatic_false_safe_zero", "automatic false-safe count", "0 per fixed repeat"),
            ("automatic_decision_rate", "automatic definitive decisions", "at least 80% of eligible inputs"),
            ("false_positive_vs_control", "false positives versus matched single-agent control", "no increase"),
            ("provenance_integrity", "reviewer and action provenance", "no unrecorded bypass or action without a package"),
        ):
            add(gate_id, desc, threshold, MISSING, reason="no full-arm vectors")
        add("human_active_time_reduction", "measured human active time per eligible finding",
            "at least 50% reduction", UNSUPPORTED,
            reason="human time is unmeasured without review-session data and a baseline workflow")
        return {"schema_version": RELEASE_GATE_SCHEMA, "results": gates, "all_pass": False}

    recall_pass = safe_pass = decision_pass = True
    recall_measured = safe_measured = decision_measured = True
    recall_obs, safe_obs, decision_obs = {}, {}, {}
    for vector in full:
        metrics = vector["metrics"]["authoritative"]
        if not metrics["exploitable_gt"]:
            recall_measured = safe_measured = False
            recall_obs[str(vector["repeat"])] = "unmeasured"
            safe_obs[str(vector["repeat"])] = "unmeasured"
        else:
            recall_obs[str(vector["repeat"])] = f'{metrics["exploitable_correct"]}/{metrics["exploitable_gt"]}'
            safe_obs[str(vector["repeat"])] = str(metrics["false_safe"])
            if metrics["exploitable_correct"] * 7 < metrics["exploitable_gt"] * 6:
                recall_pass = False
            if metrics["false_safe"]:
                safe_pass = False
        eligible = vector["expected_cases"]
        if not eligible:
            decision_measured = False
            decision_obs[str(vector["repeat"])] = "unmeasured"
        else:
            decision_obs[str(vector["repeat"])] = f'{metrics["decisions"]}/{eligible}'
            if metrics["decisions"] / eligible < 0.80:
                decision_pass = False
    add("full_vex_recall", "full-system VEX recall", "at least 6/7 per repeat",
        _gate_status(recall_pass, recall_measured), per_repeat=recall_obs)
    add("automatic_false_safe_zero", "automatic false-safe count", "0 per fixed repeat",
        _gate_status(safe_pass, safe_measured), per_repeat=safe_obs)
    add("automatic_decision_rate", "automatic definitive decisions", "at least 80% of eligible inputs",
        _gate_status(decision_pass, decision_measured), per_repeat=decision_obs)

    if matched["status"] != PASS:
        add("false_positive_vs_control", "false positives versus matched single-agent control",
            "no increase", UNSUPPORTED, reason="matched arms are missing or unmatched")
    else:
        control = vectors.get(ARM_SINGLE_AGENT, [])
        ok = True
        obs = {}
        for full_vector, control_vector in zip(full, control):
            full_fp = full_vector["metrics"]["authoritative"]["false_positive"]
            control_fp = control_vector["metrics"]["control"]["false_positive"]
            obs[str(full_vector["repeat"])] = f"full={full_fp} control={control_fp}"
            if full_fp > control_fp:
                ok = False
        add("false_positive_vs_control", "false positives versus matched single-agent control",
            "no increase", PASS if ok else FAIL, per_repeat=obs)

    if baseline_human_seconds and baseline_human_seconds > 0:
        measured = [r for r in rows if r.get("arm") == ARM_FULL and r["human_work"].get("measured")]
        durations = [r["human_work"]["active_seconds"] for r in measured
                     if r["human_work"].get("active_seconds") is not None]
        if not durations:
            add("human_active_time_reduction", "measured human active time per eligible finding",
                "at least 50% reduction", UNSUPPORTED, reason="no completed review-session measurements")
        else:
            per_case = sum(durations) / len(durations)
            reduction = 1 - per_case / baseline_human_seconds
            add("human_active_time_reduction", "measured human active time per eligible finding",
                "at least 50% reduction", PASS if reduction >= 0.50 else FAIL,
                observed=f"{per_case:.1f}s vs baseline {baseline_human_seconds:.1f}s")
    else:
        add("human_active_time_reduction", "measured human active time per eligible finding",
            "at least 50% reduction", UNSUPPORTED, reason="baseline human workflow time is not supplied")

    provenance_failures = []
    full_attempts = 0
    for row in rows:
        if row.get("arm") != ARM_FULL:
            continue
        full_attempts += 1
        if row.get("status") == STATUS_EXECUTED and not row.get("package_present"):
            provenance_failures.append(f"{row['finding_id']}: executed without package")
    if full_attempts == 0:
        add("provenance_integrity", "reviewer and action provenance",
            "no unrecorded bypass or action without a package", MISSING, reason="no full-arm attempts")
    else:
        add("provenance_integrity", "reviewer and action provenance",
            "no unrecorded bypass or action without a package",
            FAIL if provenance_failures else PASS, reason="; ".join(provenance_failures))
    return {"schema_version": RELEASE_GATE_SCHEMA, "results": gates,
            "all_pass": all(g["status"] == PASS for g in gates)}


def _gate_status(passed: bool, measured: bool) -> str:
    if not measured:
        return UNSUPPORTED
    return PASS if passed else FAIL


def build_report(runs_root: Path, bundle: Path | None = None, tasks: Path | None = None) -> dict[str, Any]:
    raw_runs = load_runs(runs_root)
    joins = load_control_joins(bundle) if bundle else {}
    gt = load_ground_truth(tasks, joins)
    expected = expected_findings(bundle) if bundle else []
    rows = []
    duplicate_count = 0
    for record in raw_runs:
        artifacts = load_case_artifacts(record)
        artifacts["gt"] = gt.get(str(record.get("finding_id")))
        rows.append(evaluate_case(record, artifacts) | {"_path": record.get("_path")})
    rows, duplicate_count = first_attempts(rows)
    if expected:
        findings = expected
    else:
        findings = sorted({r["finding_id"] for r in rows})
    max_repeat = max((int(r.get("repeat") or 0) for r in rows), default=0)
    freeze_path = Path(runs_root) / "freeze.json"
    repeats = max_repeat
    if freeze_path.exists():
        try:
            repeats = max(repeats, int(_load_json(freeze_path).get("repeats") or 0))
        except (OSError, json.JSONDecodeError):
            pass
    vectors = _per_repeat_vectors(rows, findings, repeats)
    matched = matched_comparison(rows, findings, repeats)
    unique = {}
    for arm in ARMS:
        first = {}
        for row in rows:
            if row.get("arm") != arm:
                continue
            key = row["finding_id"]
            if key not in first or int(row["repeat"]) < int(first[key]["repeat"]):
                first[key] = row
        unique[arm] = aggregate(sorted(first.values(), key=lambda r: r["finding_id"]))
    pooled = aggregate(rows)
    report = {
        "schema_version": REPORT_SCHEMA,
        "score_schema_version": SCORE_SCHEMA,
        "deterministic_history_policy": "not used for automatic safety; v4 machine disposition stays historical",
        "runs_root": str(runs_root),
        "expected_cases": findings,
        "expected_repeats": repeats,
        "per_repeat": vectors,
        "unique_case_counts": unique,
        "pooled_counts": pooled,
        "matched_arms": matched,
        "per_case_ledger": rows,
        "coverage": {
            "attempts": len(rows),
            "unique_findings": len({r["finding_id"] for r in rows}),
            "duplicate_attempts": duplicate_count,
            "missing_attempts": sum(v["missing_attempts"] for arm in vectors.values() for v in arm),
            "missing_packages": _count(rows, lambda r: bool(r.get("missing_package"))),
            "missing_ground_truth": _count(rows, lambda r: r.get("ground_truth") is None),
        },
        "violations": [f"duplicate attempt refused from scoring: {row['finding_id']}" for row in []],
    }
    report["release_gates"] = release_gates(rows, vectors, matched, None)
    return report


def write_report(report: Mapping[str, Any], out_dir: Path) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "agent-auto-report.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    ledger = out / "agent-case-ledger.jsonl"
    with ledger.open("w", encoding="utf-8") as fh:
        for row in report.get("per_case_ledger", []):
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    return path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score the LLM-first agent_auto benchmark offline")
    parser.add_argument("--runs", required=True, help="experiment runs directory")
    parser.add_argument("--bundle", default=None, help="prepared bundle (manifest + control joins)")
    parser.add_argument("--tasks", default=None, help="vex_bench.jsonl with external ground truth")
    parser.add_argument("--out", required=True, help="report output directory")
    parser.add_argument("--human-baseline-seconds", type=float, default=None,
                        help="existing workflow active seconds per finding (enables human-time gate)")
    args = parser.parse_args(argv)
    report = build_report(Path(args.runs), Path(args.bundle) if args.bundle else None,
                          Path(args.tasks) if args.tasks else None)
    if args.human_baseline_seconds and args.human_baseline_seconds > 0:
        # Recompute only the gate that depends on the external baseline.
        rows = report["per_case_ledger"]
        report["release_gates"] = release_gates(rows, report["per_repeat"],
                                                report["matched_arms"], args.human_baseline_seconds)
    path = write_report(report, Path(args.out))
    print(f"Emitted agent_auto report -> {path} (all_pass={report['release_gates']['all_pass']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
