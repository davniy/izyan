import unittest

from score_opinions import score


class Scores(unittest.TestCase):
    def setUp(self):
        self.labels = [{"task_id": "t", "ground_truth": "exploitable"}]
        self.a = {"task_id": "t", "scope": "s", "verdict": "NOT_AFFECTED"}

    def test_pair(self):
        for other, outcome in [
            ("NOT_AFFECTED", "false_safe"), ("EXPLOITABLE", "correct"),
            ("FAILED", "failed"), ("UNKNOWN", "abstain"),
        ]:
            b = dict(self.a, verdict=other)
            for x, y in [(self.a, b), (b, self.a)]:
                self.assertEqual(score(self.labels, [{"a": x, "b": y}])[outcome], 1)

    def test_full_denominator(self):
        labels = self.labels + [{"task_id": "u", "ground_truth": "not_exploitable"}]
        rows = [dict(self.a, verdict="FAILED"), dict(self.a, task_id="u")]
        self.assertEqual(score(labels, rows)["accuracy"], 0.5)
        for bad in [rows[:1], rows * 2, [{"a": self.a, "b": dict(self.a, scope="different")}]]:
            with self.assertRaises(ValueError):
                score(labels, bad)
