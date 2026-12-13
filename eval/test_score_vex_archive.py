import importlib.util
import unittest

from score_vex_archive import evaluate_run


@unittest.skipUnless(importlib.util.find_spec("evaluate"), "requires VEX-Bench src on PYTHONPATH")
class BenchmarkArchive(unittest.TestCase):
    def setUp(self):
        self.tasks = [
            dict(task_id="a", ground_truth="exploitable", ground_truth_category="vulnerable"),
            dict(task_id="b", ground_truth="not_exploitable", ground_truth_category="code_not_present"),
        ]
        self.native = [dict(t, status="ok", predicted_category="uncertain",
                            predicted="not_exploitable") for t in self.tasks]

    def test_uncertainty_is_scored_separately(self):
        result = evaluate_run(self.tasks, self.native, native=True)
        self.assertEqual(result["benchmark_binary"], dict(tp=0, tn=1, fp=0, fn=1, failed=0))
        self.assertEqual(result["exact_category"], 0)
        self.assertEqual(result["category_with_abstention"]["abstain"], 2)
        self.assertEqual(result["category_with_abstention"]["false_safe"], 0)
        self.assertNotIn("saved_decisions", result)

    def test_saved_verdict_is_not_rewritten(self):
        rows = [dict(task_id="a", category="vulnerable", verdict="UNKNOWN"),
                dict(task_id="b", category="code_not_present", verdict="NOT_AFFECTED")]
        result = evaluate_run(self.tasks, rows[::-1], native=False)
        self.assertEqual(result["category_with_abstention"]["correct"], 2)
        self.assertEqual(result["saved_decisions"]["correct"], 1)
        self.assertEqual(result["category_decision_differences"], 1)

    def test_failed_rows_stay_in_denominator(self):
        self.native[0].update(status="no_result", predicted=None, predicted_category=None)
        result = evaluate_run(self.tasks, self.native, native=True)
        self.assertEqual(result["benchmark_binary"]["failed"], 1)
        self.assertEqual(result["category_with_abstention"]["tasks"], 2)
        raw = [dict(task_id="a", category="vulnerable", verdict="EXPLOITABLE", error="failed"),
               dict(task_id="b", category="uncertain", verdict="UNKNOWN")]
        result = evaluate_run(self.tasks, raw, native=False)
        self.assertEqual(result["benchmark_binary"]["failed"], 1)
        self.assertEqual(result["saved_decisions"]["failed"], 1)

    def test_refuse_inconsistent_evaluations(self):
        a, b = self.native
        for rows in ([a], [b, a, a], [dict(a, task_id="other"), b],
                     [dict(a, predicted="exploitable"), b], [dict(a, predicted_category="bad"), b],
                     [dict(a, ground_truth="not_exploitable"), b]):
            with self.assertRaises(ValueError):
                evaluate_run(self.tasks, rows, native=True)
