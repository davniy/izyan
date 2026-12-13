"""Reconcile archived reports, retrospective forecasts and human review decisions."""

import argparse
import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path

import delivery
from score_opinions import score


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def save(path, data):
    with path.open("x", encoding="utf-8") as file:
        file.write(encode(data) + "\n")


def packet_hash(packet):
    body = encode(packet)
    for c in "<>&\u2028\u2029":
        body = body.replace(c, f"\\u{ord(c):04x}")
    return sha(body.encode())


MASK = re.compile(r"(?i:\b(?:not_affected|exploitable|not_exploitable|under_investigation)\b|(?<=status=)[a-z_]+)|\b(?:AFFECTED|UNKNOWN)\b")
VERDICTS = {"EXPLOITABLE", "NOT_AFFECTED", "UNKNOWN", "FAILED"}


def archived(root, row):
    key = row["task_id"]
    if not re.fullmatch(r"[a-zA-Z0-9._-]+", key) or key in {".", ".."}:
        raise ValueError("invalid task identifier")
    path = root / key / "cases" / key / "decision.json"
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("report outside archive")
    if not path.exists():
        return None
    raw = path.read_bytes()
    report = json.loads(raw)
    case = report["case"]
    if (case["commit"], case["cve"]) != (row["commit_sha"], row["cve_id"]):
        raise ValueError(f"{key}: inconsistent report scope")
    if report["verdict"] not in VERDICTS:
        raise ValueError(f"{key}: invalid archive verdict")
    row.update(original=report["verdict"], report_sha256=sha(raw),
               original_summary=report.get("summary", ""))
    advisory = report.get("advisory") or {}
    notice = advisory.get("summary") or advisory.get("details")
    notes = [{"statement": MASK.sub("[masked]", c["statement"])} for c in report.get("claims") or []]
    row["statements"] = len(notes)
    if not notes or not (notice or "").strip() or report["verdict"] == "FAILED":
        return None
    material = encode(dict(notes=notes, notice=notice))
    packet = dict(task_id=key, scope=row["scope"], material=material)
    row["input_sha256"] = packet_hash(packet)
    return packet


def index_artifacts(directory):
    found = {}
    if directory:
        for path in sorted(directory.iterdir()):
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            found[digest] = dict(name=path.name, bytes=path.stat().st_size, sha256=digest)
    return found


def prepare(tasks, archive, builds=(), boms=None, artifacts=None):
    audit, _, docs = delivery.prepare(tasks, builds, boms or {})
    by_id = {d["task_id"]: json.loads(d["text"]) for d in docs}
    rows, packets = [], []
    for task, source in zip(tasks, audit["tickets"], strict=True):
        key = source["task_id"]
        row = dict(task_id=key, scope=source["scope"], cve_id=task["cve_id"],
                   commit_sha=task["commit_sha"], language=task["metadata"]["language"],
                   repo=task["repo_url"], supply=source, inventory=by_id.get(key))
        if artifacts and source["status"] != "conflicting_build":
            row["artifact"] = artifacts.get(source.get("artifact_sha256"))
        packet = archived(archive, row)
        if packet:
            packets.append(packet)
        rows.append(row)
    return rows, packets


def collect(args, packets):
    if not packets:
        raise ValueError("no archived statements to review")
    if not args.model or args.workers < 1:
        raise ValueError("provide --model and positive --workers")
    cmd = [str(args.collect), "opinions", "collect", "--forecast", "--retry-incomplete",
           "--input", str(args.out / "packets.json"), "--model", args.model,
           "--workers", str(args.workers), "--run-id", args.out.name,
           "--archive", str(args.out / "raw")]
    result = subprocess.run(cmd, stdout=subprocess.PIPE)
    if not result.stdout:
        raise ValueError("collector did not return a run")
    run = json.loads(result.stdout)
    if result.returncode and not any(r["verdict"] == "FAILED" for r in run["cases"]):
        raise ValueError("collector failed")
    save(args.out / "run.json", run)
    return run


def reconcile(rows, run, decisions):
    if not run.get("forecast") or not run.get("model") or not run.get("run_id"):
        raise ValueError("expected an identified forecast run")
    answers = {a["task_id"]: a for a in run["cases"]}
    if len(answers) != len(run["cases"]):
        raise ValueError("duplicate forecast")
    actions = {a["task_id"]: a for a in decisions}
    if len(actions) != len(decisions):
        raise ValueError("duplicate human decision")
    for row in rows:
        key = row["task_id"]
        answer = answers.pop(key, None)
        if answer:
            if (not row.get("input_sha256") or row["input_sha256"] != answer["input_sha256"]
                    or row["scope"] != answer["scope"] or answer["verdict"] not in VERDICTS):
                raise ValueError(f"{key}: forecast does not match packet")
            row.update(proposal=answer["verdict"], reason=answer["reason"])
        if not row.get("original"):
            state = "no_report"
        elif not row.get("input_sha256"):
            state = "no_material"
        elif not answer:
            state = "no_forecast"
        elif row["proposal"] in ("UNKNOWN", "FAILED"):
            state = "open"
        elif row["original"] == "UNKNOWN":
            state = "new"
        else:
            state = "same" if row["original"] == row["proposal"] else "changed"
        row["state"] = state
        row["review_sha256"] = sha(encode([run["model"], run["run_id"], row]).encode())
        action = actions.pop(key, None)
        if action:
            if (action["review_sha256"] != row["review_sha256"] or
                    action["action"] not in {"priority", "dismiss", "review"} or
                    not isinstance(action["note"], str) or not action["note"].strip()):
                raise ValueError(f"{key}: invalid or stale human decision")
            row["decision"] = dict(action=action["action"], note=action["note"])
    if answers or actions:
        raise ValueError("unmatched forecasts or decisions")


def review_result(row):
    decision = row.get("decision")
    if not decision:
        return "pending"
    if decision["action"] == "review":
        return "review"
    proposal = {"EXPLOITABLE": "priority", "NOT_AFFECTED": "dismiss"}.get(row.get("proposal"))
    if not proposal:
        return "without_proposal"
    return "agreed" if proposal == decision["action"] else "changed"


def summarize(rows, run):
    return dict(model=run["model"], run_id=run["run_id"], tasks=len(rows),
                statements=sum(r.get("statements", 0) for r in rows),
                states=Counter(r["state"] for r in rows),
                original=Counter(r.get("original", "missing") for r in rows),
                proposal=Counter(r.get("proposal", "missing") for r in rows),
                human=Counter(r.get("decision", {}).get("action", "pending") for r in rows),
                review=Counter(review_result(r) for r in rows),
                sbom=Counter(r["supply"]["status"] for r in rows),
                artifacts=sum(bool(r.get("artifact")) for r in rows))


def evaluate(tasks, rows):
    reference = {t["task_id"]: t for t in tasks}
    result = {}
    for language in sorted({r["language"] for r in rows}):
        group = [r for r in rows if r["language"] == language]
        block = result[language] = dict(tasks=len(group))
        for field in ("original", "proposal"):
            cases = [dict(task_id=r["task_id"], verdict=r[field]) for r in group if field in r]
            block[field] = dict(missing=len(group) - len(cases))
            if cases and all("ground_truth" in reference[c["task_id"]] for c in cases):
                block[field]["observed"] = score([reference[c["task_id"]] for c in cases], cases)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tasks", type=Path)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--language")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--run", type=Path, help="saved opinions forecast JSON")
    source.add_argument("--collect", help="izyan executable, sends archived packets to configured model")
    parser.add_argument("--model")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--builds", type=Path)
    parser.add_argument("--sbom-dir", type=Path)
    parser.add_argument("--artifacts", type=Path, help="local distribution directory, digest only")
    parser.add_argument("--decisions", type=Path, help="review decisions exported by the local report")
    args = parser.parse_args()
    if args.decisions and not args.run:
        parser.error("--decisions requires the saved --run")
    if not args.archive.is_dir():
        parser.error("archive directory not found")
    manifest = args.archive / "manifest.json"
    if manifest.exists() and read(manifest)["tasks_sha256"] != sha(args.tasks.read_bytes()):
        parser.error("task file differs from archive manifest")
    tasks = [t for t in delivery.records(args.tasks)
             if not args.language or t["metadata"]["language"].lower() == args.language.lower()]
    rows, packets = prepare(tasks, args.archive, delivery.records(args.builds),
                            delivery.read_boms(args.sbom_dir), index_artifacts(args.artifacts))
    args.out.mkdir(mode=0o700)
    save(args.out / "packets.json", packets)
    run = read(args.run) if args.run else collect(args, packets)
    reconcile(rows, run, read(args.decisions) if args.decisions else [])
    summary = summarize(rows, run)
    queue = dict(summary=summary, tickets=rows)
    save(args.out / "queue.json", queue)
    template = Path(__file__).with_name("review_queue.html").read_text(encoding="utf-8")
    page = template.replace("__QUEUE__", encode(queue).replace("<", "\\u003c"))
    (args.out / "review.html").write_text(page, encoding="utf-8")
    save(args.out / "benchmark.json", evaluate(tasks, rows))
    print(encode(summary))
    if args.collect and (summary["proposal"]["FAILED"] or summary["states"]["no_forecast"]):
        raise SystemExit("incomplete forecast run, see queue.json")


if __name__ == "__main__":
    main()
