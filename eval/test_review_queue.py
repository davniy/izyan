import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import delivery
import review_queue as queue


class ReviewQueue(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ticket = dict(task_id="one", cve_id="example", commit_sha="a"*40, repo_url="example",
                           metadata={"language": "go", "pr_url": "hidden-link"},
                           ground_truth="not_exploitable", ground_truth_category="hidden-label")
        self.tasks = [self.ticket, dict(self.ticket, task_id="other")]
        self.report = dict(case=dict(commit="a"*40, cve="example"), verdict="UNKNOWN",
                           summary="prior </script> summary", advisory={"summary": "notice"},
                           claims=[dict(statement="review NOT_AFFECTED", status="hidden-status")])
        self.path = self.root / "one/cases/one/decision.json"
        self.path.parent.mkdir(parents=True)
        queue.save(self.path, self.report)
        self.rows, self.packets = queue.prepare(self.tasks, self.root)
        packet = self.packets[0]
        self.run = dict(run_id="r", model="demo", forecast=True, cases=[
            dict(task_id="one", scope=packet["scope"], verdict="NOT_AFFECTED", reason="proposal",
                 input_sha256=queue.packet_hash(packet))])

    def test_automatic_cards_have_no_reference_or_decision_fields(self):
        self.assertEqual(len(self.packets), 1)
        self.assertEqual(json.loads(self.packets[0]["material"]),
                         {"notes": [{"statement": "review [masked]"}], "notice": "notice"})
        queue.reconcile(self.rows, self.run, [])
        self.assertEqual([r["state"] for r in self.rows], ["new", "no_report"])
        self.assertEqual(queue.summarize(self.rows, self.run)["human"], {"pending": 2})
        self.assertNotIn("hidden-", queue.encode(self.rows))
        stats = queue.evaluate(self.tasks, self.rows)["go"]["proposal"]
        self.assertEqual((stats["missing"], stats["observed"]["correct"]), (1, 1))

    def test_reject_foreign_reports_and_stale_answers(self):
        for invalid in [dict(self.ticket, task_id="../one"), dict(self.ticket, commit_sha="b"*40),
                        dict(self.ticket, cve_id="different")]:
            with self.assertRaises(ValueError):
                queue.prepare([invalid], self.root)
        reply = self.run["cases"][0]
        for wrong in [[reply, reply], [dict(reply, scope="other")], [dict(reply, input_sha256="bad")]]:
            with self.assertRaises(ValueError):
                queue.reconcile(self.rows, dict(self.run, cases=wrong), [])

    def test_supplemental_data_stays_local(self):
        folder = self.root / "distributions"
        folder.mkdir()
        (folder / "example").write_bytes(b"sample distribution")
        digest = hashlib.sha256(b"sample distribution").hexdigest()
        build = dict(self.ticket, artifact_sha256=digest)
        bom = dict(bomFormat="CycloneDX",
                   metadata={"component": {"hashes": [{"alg": "SHA-256", "content": digest}]}},
                   components=[dict(name="example-package", version="1")])
        queue.save(self.root / "bom.json", bom)
        artifacts = queue.index_artifacts(folder)
        rows, packets = queue.prepare(self.tasks, self.root, [build], delivery.read_boms(self.root), artifacts)
        self.assertEqual(self.packets, packets)
        self.assertEqual(rows[0]["artifact"]["sha256"], digest)
        self.assertEqual(rows[0]["inventory"]["reported_components"], bom["components"])
        self.assertNotIn("example-package", queue.encode(packets))
        self.ticket["metadata"]["artifact_sha256"] = "b"*64
        rows, _ = queue.prepare(self.tasks, self.root, [build], delivery.read_boms(self.root), artifacts)
        self.assertEqual(rows[0]["supply"]["status"], "conflicting_build")
        self.assertFalse(rows[0].get("artifact"))
        self.assertFalse(rows[0]["inventory"])

    def test_review_bound_to_record(self):
        queue.reconcile(self.rows, self.run, [])
        decision = dict(task_id="one", action="review", note="review requested",
                        review_sha256=self.rows[0]["review_sha256"])
        rows, _ = queue.prepare(self.tasks, self.root)
        queue.reconcile(rows, self.run, [decision])
        self.assertEqual(rows[0]["decision"]["action"], "review")
        self.assertEqual(rows[0]["original"], "UNKNOWN")
        self.assertEqual(rows[0]["proposal"], "NOT_AFFECTED")
        for actions in [[decision, decision], [dict(decision, note="")], [dict(decision, action="bad")]]:
            rows, _ = queue.prepare(self.tasks, self.root)
            with self.assertRaises(ValueError):
                queue.reconcile(rows, self.run, actions)
        rows, _ = queue.prepare(self.tasks, self.root)
        with self.assertRaises(ValueError):
            queue.reconcile(rows, dict(self.run, run_id="new"), [decision])

    def test_review_summary_does_not_count_referrals_as_acceptance(self):
        for proposal, action, result in [
            ("NOT_AFFECTED", "dismiss", "agreed"),
            ("EXPLOITABLE", "dismiss", "changed"),
            ("NOT_AFFECTED", "review", "review"),
            (None, "priority", "without_proposal"),
        ]:
            row = dict(proposal=proposal, decision=dict(action=action))
            self.assertEqual(queue.review_result(row), result)

    def test_missing_notice_keeps_original(self):
        self.report.pop("advisory")
        self.path.write_text(json.dumps(self.report))
        rows, packets = queue.prepare(self.tasks, self.root)
        self.assertFalse(packets)
        queue.reconcile(rows, dict(self.run, cases=[]), [])
        self.assertEqual(rows[0]["state"], "no_material")
        self.assertEqual(rows[0]["original"], "UNKNOWN")

    def test_command_no_reference_in_review(self):
        tasks = self.root / "tasks"
        tasks.write_text("\n".join(map(json.dumps, self.tasks)))
        queue.save(self.root / "run", self.run)
        out = self.root / "results"
        cmd = [sys.executable, "-B", str(Path(queue.__file__).resolve()), str(tasks),
               "--archive", str(self.root), "--run", str(self.root / "run"), "--out", str(out)]
        subprocess.check_output(cmd)
        html = (out / "review.html").read_text()
        self.assertNotIn("prior </script>", html)
        self.assertNotIn("hidden-", html)
        self.assertNotIn("ground_truth", html)
        self.assertEqual(queue.read(out / "benchmark.json")["go"]["proposal"]["missing"], 1)
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
