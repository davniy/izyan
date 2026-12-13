"""Offline comparison of VEX-Bench category scores and saved analyst decisions."""

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path

from score_opinions import score


def evaluate_run(tasks, records, *, native):
    from evaluate.metrics import compute_metrics
    from evaluate.result_parser import VALID_CATEGORIES, to_binary

    indexed = {t["task_id"]: t for t in tasks}
    if not indexed or len(indexed) != len(tasks):
        raise ValueError("empty or duplicate task list")
    rows, strict, decisions = [], [], []
    for r in records:
        key = r["task_id"]
        if key not in indexed:
            raise ValueError(f"{key}: unexpected task")
        t = indexed[key]
        gt, label = t["ground_truth"], t["ground_truth_category"]
        if label not in VALID_CATEGORIES or to_binary(label) != gt:
            raise ValueError(f"{key}: inconsistent benchmark labels")
        for field in ("ground_truth", "ground_truth_category", "cve_id"):
            if field in r and r[field] != t[field]:
                raise ValueError(f"{key}: inconsistent {field}")
        if r.get("expected") not in (None, gt):
            raise ValueError(f"{key}: inconsistent expected label")
        failed = r["status"] != "ok" if native else bool(r.get("error")) or r.get("verdict") == "FAILED"
        cat = r.get("predicted_category" if native else "category")
        if failed:
            cat = None
        elif cat not in VALID_CATEGORIES:
            raise ValueError(f"{key}: missing or invalid category")
        pred = to_binary(cat)
        if native and r.get("predicted") != pred:
            raise ValueError(f"{key}: inconsistent binary prediction")
        rows.append(dict(task_id=key, ground_truth=gt, ground_truth_category=label,
                         predicted_category=cat, predicted=pred, run_id="single",
                         status="failed" if failed else "ok"))
        answer = {None: "FAILED", "uncertain": "UNKNOWN", "vulnerable": "EXPLOITABLE"}.get(
            cat, "NOT_AFFECTED")
        strict.append(dict(task_id=key, verdict=answer))
        if not native:
            verdict = "FAILED" if failed else r["verdict"]
            if verdict not in {"UNKNOWN", "EXPLOITABLE", "NOT_AFFECTED", "FAILED"}:
                raise ValueError(f"{key}: invalid saved decision")
            decisions.append(dict(task_id=key, verdict=verdict))
    strict_score = score(tasks, strict)
    metrics = compute_metrics(rows)
    report = dict(benchmark_binary=metrics["binary"]["totals"],
                  exact_category=sum(r["predicted_category"] == r["ground_truth_category"] for r in rows),
                  category_with_abstention=strict_score)
    if decisions:
        report["saved_decisions"] = score(tasks, decisions)
        report["category_decision_differences"] = sum(a != b for a, b in zip(strict, decisions))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tasks", type=Path)
    parser.add_argument("--language")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--parsed", type=Path, help="VEX-Bench parsed.jsonl")
    source.add_argument("--archive", type=Path, help="directory with manifest.json and metrics.json")
    args = parser.parse_args()
    raw = args.tasks.read_bytes()
    tasks = list(map(json.loads, raw.splitlines()))
    known = {t["task_id"] for t in tasks}
    if len(known) != len(tasks):
        raise ValueError("duplicate benchmark records")
    if args.language:
        tasks = [t for t in tasks if t["metadata"]["language"].lower() == args.language.lower()]
    selected = {t["task_id"] for t in tasks}
    runs = defaultdict(list)
    if args.archive:
        manifest = json.loads((args.archive / "manifest.json").read_bytes())
        if hashlib.sha256(raw).hexdigest() != manifest["tasks_sha256"]:
            raise ValueError("benchmark checksum mismatch")
        runs["archive"] = json.loads((args.archive / "metrics.json").read_bytes())["cases"]
    else:
        for record in map(json.loads, args.parsed.read_bytes().splitlines()):
            if record["task_id"] not in known or not record["run_id"]:
                raise ValueError("unexpected task or empty run identifier")
            run = runs[record["run_id"]]
            if record["task_id"] in selected:
                run.append(record)
    if not runs:
        raise ValueError("no runs")
    result = {key: evaluate_run(tasks, rows, native=bool(args.parsed)) for key, rows in runs.items()}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
