"""Score a saved opinions run or paired report after collection."""

import argparse
import json
from collections import Counter
from pathlib import Path


def prediction(row):
    if "verdict" in row:
        return row["task_id"], row["verdict"]
    a, b = row["a"], row["b"]
    task = a["task_id"]
    if task != b["task_id"]:
        raise ValueError("unmatched tasks")
    if a["scope"] != b["scope"] or a.get("input_sha256") != b.get("input_sha256"):
        raise ValueError(f"{task}: unmatched inputs")
    votes = {a["verdict"], b["verdict"]}
    if not votes <= {"EXPLOITABLE", "NOT_AFFECTED", "FAILED", "UNKNOWN"}:
        raise ValueError(f"{task}: bad vote")
    if "EXPLOITABLE" in votes:
        return task, "EXPLOITABLE"
    if votes == {"NOT_AFFECTED"}:
        return task, "NOT_AFFECTED"
    return task, "FAILED" if "FAILED" in votes else "UNKNOWN"


def outcomes(tasks, cases):
    labels = {}
    for task in tasks:
        key = task["task_id"]
        if key in labels or task["ground_truth"] not in ("exploitable", "not_exploitable"):
            raise ValueError(f"{key}: duplicate or invalid label")
        labels[key] = task["ground_truth"] == "exploitable"
    results = {}
    for row in cases:
        key, answer = prediction(row)
        if key in results or key not in labels:
            raise ValueError(f"{key}: duplicate or unexpected result")
        results[key] = {
            "EXPLOITABLE": "correct" if labels[key] else "false_positive",
            "NOT_AFFECTED": "false_safe" if labels[key] else "correct",
            "UNKNOWN": "abstain",
            "FAILED": "failed",
        }[answer]
    if not results or results.keys() != labels.keys():
        raise ValueError("empty or incomplete result set")
    return results


def summarize(results):
    counts = Counter(correct=0, false_positive=0, false_safe=0, abstain=0, failed=0)
    counts.update(results.values())
    return dict(tasks=len(results), accuracy=counts["correct"] / len(results), **counts)


def score(tasks, cases):
    return summarize(outcomes(tasks, cases))


def three_forecasts(votes):
    """Retrospective benchmark only. No reference labels enter the vote."""
    if len(votes) != 3:
        raise ValueError("expected three forecasts")
    if "EXPLOITABLE" in votes:
        return "EXPLOITABLE"
    if "FAILED" in votes:
        return "FAILED"
    if votes.count("NOT_AFFECTED") >= 2:
        return "NOT_AFFECTED"
    return "UNKNOWN"


def score_repeats(tasks, reports):
    tasks = list(tasks)
    runs, history, votes = {}, {}, {}
    reference = None
    forecasts = True
    for report in reports:
        forecasts = forecasts and report.get("forecast", False)
        run_id = report.get("run_id")
        if not run_id or run_id in runs or not report.get("model"):
            raise ValueError("expected individual runs with distinct IDs and a model")
        rows = report["cases"]
        results = outcomes(tasks, rows)
        inputs = {r["task_id"]: (r["scope"], r.get("input_sha256")) for r in rows}
        if any(not digest for _, digest in inputs.values()):
            raise ValueError("missing input fingerprint")
        identity = (
            report["model"], report.get("forecast", False), report.get("brief", False),
            report.get("max_tokens"), report.get("timeout_sec"), report.get("reasoning_effort"),
            report.get("retry_length", False), report.get("retry_incomplete", False),
            report.get("public_tickets", False), inputs,
        )
        if reference is not None and reference != identity:
            raise ValueError("changed model, mode, budget, scope or material between repeats")
        reference = identity
        runs[run_id] = summarize(results)
        for row in rows:
            votes.setdefault(row["task_id"], []).append(row["verdict"])
        for key, result in results.items():
            history.setdefault(key, set()).add(result)
    if len(runs) < 2:
        raise ValueError("at least two runs required")
    summary = dict(
        runs=runs,
        stable_decisions=sum(len(s) == 1 and not s & {"failed", "abstain"} for s in history.values()),
        always_correct=sum(s == {"correct"} for s in history.values()),
        ever_false_safe=sum("false_safe" in s for s in history.values()),
    )

    if len(runs) == 3 and forecasts:
        combined = [{"task_id": k, "verdict": three_forecasts(v)} for k, v in votes.items()]
        summary["three_forecast_score"] = score(tasks, combined)
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tasks", type=Path, help="reference JSONL")
    parser.add_argument("report", type=Path, help="collected or paired JSON")
    parser.add_argument("--language", help="optional benchmark language filter")
    parser.add_argument("--repeat", action="append", type=Path, default=[],
                        help="additional individual run with the same model, mode and inputs")
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    tasks = (json.loads(line) for line in args.tasks.read_text().splitlines() if line.strip())
    if args.language:
        tasks = (t for t in tasks if t["metadata"]["language"].lower() == args.language.lower())
    if args.repeat:
        result = score_repeats(tasks, [report] + [json.loads(p.read_text()) for p in args.repeat])
    else:
        result = score(tasks, report["cases"])
    print(json.dumps(result, indent=2))
