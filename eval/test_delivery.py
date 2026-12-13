import json
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest

from delivery import merge, prepare, read_boms


class Delivery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.rev = dict(repo_url="https://github.com/example/demo", commit_sha="a" * 40)
        self.ticket = dict(self.rev, task_id="one", cve_id="example")
        self.build = dict(self.rev, artifact_sha256="b" * 64)
        self.root = {"hashes": [{"alg": "SHA-256", "content": "B" * 64}]}
        self.bom = dict(bomFormat="CycloneDX", metadata=dict(component=self.root),
                        components=[dict(name="example", version="1", description="private")],
                        vulnerabilities=["private"])
        self.save()

    def save(self, name="one.json"):
        (self.folder / name).write_text(json.dumps(self.bom))

    def test_exact_match_and_scope(self):
        self.save("copy.json")
        tickets = [self.ticket, dict(self.ticket, task_id="two", cve_id="another")]
        audit, queue, docs = prepare(tickets, [self.build] * 2, read_boms(self.folder))
        self.assertEqual(audit["counts"], {"matched": 2})
        self.assertFalse(queue)
        self.assertEqual(len(docs), 2)
        self.assertNotIn("private", json.dumps(docs))
        self.assertEqual(json.loads(docs[0]["text"])["reported_components"],
                         [{"name": "example", "version": "1"}])
        base = [dict(d, source="ticket", text=d["scope"]) for d in docs]
        self.assertEqual(len(merge(base, docs, audit)), 4)
        for bad in [base[:1], base + docs, base * 2, [base[0], dict(base[1], scope="other")]]:
            with self.assertRaises(ValueError):
                merge(bad, docs, audit)

    def test_no_guessing(self):
        pinned = dict(self.ticket, metadata={"artifact_sha256": "b" * 64})
        other = dict(self.build, artifact_sha256="c" * 64)
        for case, catalog, status in [
            (self.ticket, [], "missing_build"),
            (self.ticket, [dict(self.build, repo_url="other")], "missing_build"),
            (self.ticket, [dict(self.build, commit_sha="d" * 40)], "missing_build"),
            (self.ticket, [other], "missing_bom"),
            (self.ticket, [self.build, other], "ambiguous_build"),
            (pinned, [other], "conflicting_build"),
            (pinned, [self.build, other], "matched"),
            (pinned, [], "matched"),
        ]:
            audit, queue, docs = prepare([case], catalog, read_boms(self.folder))
            self.assertEqual(audit["counts"], {status: 1})
            self.assertEqual(bool(queue), status != "matched")
            self.assertEqual(bool(docs), status == "matched")

    def test_distinct_boms_and_empty_inventory(self):
        self.bom["components"] = []
        self.save("empty.json")
        for status in ("ambiguous_bom", "empty_bom"):
            audit, _, docs = prepare([self.ticket], [self.build], read_boms(self.folder))
            self.assertEqual(audit["counts"], {status: 1})
            self.assertFalse(docs)
            if status == "ambiguous_bom":
                self.save()

    def test_missing_grouped_by_revision(self):
        tickets = [self.ticket, dict(self.ticket, task_id="two")]
        audit, queue, docs = prepare(tickets, [], {})
        self.assertEqual(audit["counts"], {"missing_build": 2})
        self.assertEqual([x["task_ids"] for x in queue], [["one", "two"]])
        self.assertFalse(docs)

    def test_invalid_identity(self):
        with self.assertRaises(ValueError):
            prepare([self.ticket] * 2, [], {})
        with self.assertRaises(ValueError):
            prepare([self.ticket], [dict(self.build, artifact_sha256="short")], {})
        self.root["hashes"] = []
        self.save()
        with self.assertRaises(ValueError):
            read_boms(self.folder)

    def test_command_merges_only_bound_documents(self):
        second = dict(self.ticket, task_id="other", commit_sha="c" * 40)
        tasks = [self.ticket, second]
        docs = []
        for t in tasks:
            scope = f"{t['repo_url']}@{t['commit_sha']} {t['cve_id']}"
            docs.append(dict(task_id=t["task_id"], source="ticket", scope=scope, text=scope))
        (self.folder / "tasks").write_text("\n".join(map(json.dumps, tasks)))
        (self.folder / "builds").write_text(json.dumps(self.build))
        (self.folder / "input").write_text(json.dumps(docs))
        cmd = [sys.executable, "-B", str(Path(__file__).with_name("delivery.py").resolve()),
               "tasks", "--builds", "builds", "--sbom-dir", ".", "--documents", "input",
               "--out", "out"]
        summary = subprocess.check_output(cmd, cwd=self.folder)
        self.assertEqual(json.loads(summary)["counts"], {"matched": 1, "missing_build": 1})
        result = json.loads((self.folder / "out" / "documents.json").read_bytes())
        self.assertEqual(result[:-1], docs)
        self.assertEqual(result[-1]["source"], "delivery")
        self.assertEqual(result[-1]["task_id"], "one")
        self.assertNotIn("private", result[-1]["text"])
