"""Join existing ticket records to a local release catalog and CycloneDX JSON."""

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path


def records(path):
    if path:
        with path.open(encoding="utf-8") as f:
            for line in f:
                yield json.loads(line)


def digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", value):
        raise ValueError("expected full SHA-256")
    return value.lower()


def revision(record):
    repo, rev = record["repo_url"], record["commit_sha"]
    if not repo or not re.fullmatch(r"[a-f0-9]{40}", rev):
        raise ValueError("expected repository and full commit_sha")
    return repo, rev


def read_boms(directory):
    index = defaultdict(dict)
    if directory is None:
        return index
    for path in sorted(directory.iterdir()):
        if path.suffix != ".json" or path.is_symlink() or not path.is_file():
            continue
        raw = path.read_bytes()
        bom = json.loads(raw)
        if bom.get("bomFormat") != "CycloneDX":
            continue
        root = bom.get("metadata", {}).get("component", {})
        hashes = {digest(h["content"]) for h in root.get("hashes", []) if h["alg"] == "SHA-256"}
        if len(hashes) != 1:
            raise ValueError(f"{path.name}: expected one primary artifact SHA-256")
        items = []
        for component in bom.get("components", []):
            item = {key: component[key] for key in ("group", "name", "version") if key in component}
            if not item.get("name") or not all(isinstance(v, str) for v in item.values()):
                raise ValueError(f"{path.name}: invalid component")
            items.append(item)
        fingerprint = hashlib.sha256(raw).hexdigest()
        index[hashes.pop()][fingerprint] = items
    return index


def match(row, candidates, metadata, boms):
    if "artifact_sha256" in metadata:
        pin = row["artifact_sha256"] = digest(metadata["artifact_sha256"])
        if candidates and pin not in candidates:
            return "conflicting_build", []
        candidates = {pin}
    if len(candidates) != 1:
        return ("ambiguous_build" if candidates else "missing_build"), []
    artifact = row["artifact_sha256"] = next(iter(candidates))
    options = boms.get(artifact, {})
    if len(options) != 1:
        return ("ambiguous_bom" if options else "missing_bom"), []
    fingerprint, items = next(iter(options.items()))
    row.update(bom_sha256=fingerprint, components=len(items))
    return ("matched" if items else "empty_bom"), items


def prepare(tickets, builds, boms):
    catalog = defaultdict(set)
    for build in builds:
        catalog[revision(build)].add(digest(build["artifact_sha256"]))
    seen, audit, additions = set(), [], []
    missing = defaultdict(list)
    for ticket in tickets:
        key = ticket["task_id"]
        if not key.strip() or key in seen:
            raise ValueError("missing or duplicate task_id")
        seen.add(key)
        repo, rev = revision(ticket)
        candidates = catalog[repo, rev]
        metadata = ticket.get("metadata", {})
        row = dict(task_id=key, repo_url=repo, commit_sha=rev,
                   scope=f"{repo}@{rev} {ticket['cve_id']}")
        status, items = match(row, candidates, metadata, boms)
        row["status"] = status
        if status == "matched":
            text = json.dumps(dict(artifact_sha256=row["artifact_sha256"],
                                   bom_sha256=row["bom_sha256"], reported_components=items),
                              ensure_ascii=False)
            additions.append(dict(task_id=key, scope=row["scope"], source="delivery", text=text))
        else:
            missing[repo, rev, row.get("artifact_sha256"), status].append(key)
        audit.append(row)
    if not audit:
        raise ValueError("no matching tickets")
    queue = [dict(repo_url=repo, commit_sha=rev, artifact_sha256=artifact, status=status,
                  task_ids=keys) for (repo, rev, artifact, status), keys in missing.items()]
    return dict(counts=dict(Counter(r["status"] for r in audit)), tickets=audit), queue, additions


def merge(documents, additions, audit):
    scopes = {r["task_id"]: r["scope"] for r in audit["tickets"]}
    seen = set()
    for doc in documents:
        key, src = doc["task_id"], doc["source"]
        if (key, src) in seen or src == "delivery" or doc["scope"] != scopes.get(key):
            raise ValueError("inconsistent ticket documents or existing delivery")
        seen.add((key, src))
    if any((key, "ticket") not in seen for key in scopes):
        raise ValueError("missing ticket document")
    return documents + additions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tasks", type=Path)
    parser.add_argument("--language")
    parser.add_argument("--builds", type=Path, help="release catalog JSONL")
    parser.add_argument("--sbom-dir", type=Path, help="directory of CycloneDX JSON files")
    parser.add_argument("--documents", type=Path, help="saved opinions tickets documents.json")
    parser.add_argument("--out", type=Path, required=True, help="new local directory")
    args = parser.parse_args()
    tasks = (t for t in records(args.tasks) if not args.language or
             t["metadata"]["language"].lower() == args.language.lower())
    audit, queue, docs = prepare(tasks, records(args.builds), read_boms(args.sbom_dir))
    if args.documents:
        docs = merge(json.loads(args.documents.read_bytes()), docs, audit)
    args.out.mkdir(mode=0o700)
    for name, data in [("coverage", audit), ("requests", queue),
                       ("documents" if args.documents else "delivery", docs)]:
        (args.out / (name + ".json")).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                                                encoding="utf-8")
    print(json.dumps(dict(counts=audit["counts"], requests=len(queue))))


if __name__ == "__main__":
    main()
