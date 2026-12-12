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


def score(tasks, cases):
    labels = {}
    for task in tasks:
        key = task["task_id"]
        if key in labels or task["ground_truth"] not in ("exploitable", "not_exploitable"):
            raise ValueError(f"{key}: duplicate or invalid label")
        labels[key] = task["ground_truth"] == "exploitable"
    seen = set()
    counts = Counter(correct=0, false_positive=0, false_safe=0, abstain=0, failed=0)
    for row in cases:
        key, answer = prediction(row)
        if key in seen or key not in labels:
            raise ValueError(f"{key}: duplicate or unexpected result")
        seen.add(key)
        outcome = {
            "EXPLOITABLE": "correct" if labels[key] else "false_positive",
            "NOT_AFFECTED": "false_safe" if labels[key] else "correct",
            "UNKNOWN": "abstain",
            "FAILED": "failed",
        }[answer]
        counts[outcome] += 1
    if not seen or seen != labels.keys():
        raise ValueError("empty or incomplete result set")
    return dict(tasks=len(seen), accuracy=counts["correct"] / len(seen), **counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tasks", type=Path, help="reference JSONL")
    parser.add_argument("report", type=Path, help="collected or paired JSON")
    parser.add_argument("--language", help="optional benchmark language filter")
    args = parser.parse_args()
    rows = json.loads(args.report.read_text())["cases"]
    tasks = (json.loads(line) for line in args.tasks.read_text().splitlines() if line.strip())
    if args.language:
        tasks = (t for t in tasks if t["metadata"]["language"].lower() == args.language.lower())
    print(json.dumps(score(tasks, rows), indent=2))
