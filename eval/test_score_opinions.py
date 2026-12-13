import unittest

from score_opinions import score, score_repeats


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

    def test_repeat_identity(self):
        row = dict(self.a, input_sha256="a" * 64)
        run = dict(run_id="one", model="model", cases=[row])
        other = dict(run, run_id="two")
        for changed in [run, dict(other, model="other"), dict(other, forecast=True),
                        dict(other, max_tokens=16384), dict(other, timeout_sec=210),
                        dict(other, retry_length=True), dict(other, retry_incomplete=True),
                        dict(other, brief=True), dict(other, reasoning_effort="low"),
                        dict(other, cases=[dict(row, scope="other")]),
                        dict(other, cases=[dict(row, input_sha256="b" * 64)]),
                        dict(other, cases=[self.a])]:
            with self.assertRaises(ValueError):
                score_repeats(self.labels, [run, changed])

    def test_repeats_keep_each_false_safe_and_exclude_failures_from_agreement(self):
        labels = [dict(self.labels[0], task_id=str(i)) for i in range(4)]

        def run(name, verdict):
            rows = [dict(self.a, task_id=str(i), verdict=v, input_sha256="a" * 64)
                    for i, v in enumerate([verdict, "EXPLOITABLE", "FAILED", "UNKNOWN"])]
            return dict(run_id=name, model="model", cases=rows)

        a, b = run("a", "NOT_AFFECTED"), run("b", "EXPLOITABLE")
        b["cases"].reverse()
        result = score_repeats(iter(labels), [a, b])
        self.assertEqual(result["ever_false_safe"], 1)
        self.assertEqual(result["stable_decisions"], 1)
        self.assertEqual(result["always_correct"], 1)
        self.assertEqual(result["runs"]["b"]["accuracy"], 0.5)

    def test_repeated_error_is_stable_but_never_correct(self):
        row = dict(self.a, input_sha256="b" * 64)
        runs = [dict(run_id=name, model="model", cases=[row]) for name in ("a", "b", "c")]
        result = score_repeats(self.labels, runs)
        self.assertEqual(result["stable_decisions"], 1)
        self.assertEqual(result["always_correct"], 0)
        self.assertEqual(result["ever_false_safe"], 1)
