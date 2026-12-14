package opinions

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScorePairsAndFailures(t *testing.T) {
	task := Task{ID: "one", Truth: "exploitable"}
	a := Opinion{TaskID: task.ID, Scope: "s", Verdict: "NOT_AFFECTED"}
	for _, v := range []string{"NOT_AFFECTED", "EXPLOITABLE", "UNKNOWN", "FAILED"} {
		b := a
		b.Verdict = v
		for _, pair := range []Pair{{A: a, B: b}, {A: b, B: a}} {
			raw, _ := json.Marshal(Report{Cases: []Pair{pair}})
			got, err := ScoreReports([]Task{task}, [][]byte{raw})
			var want Score
			if err != nil || want.Add(task, v) != nil || got != want {
				t.Fatal(v, err, got)
			}
		}
	}
	tasks := []Task{task, {ID: "two", Truth: "not_exploitable"}}
	raw := []byte(`{"cases":[{"task_id":"one","verdict":"FAILED"},{"task_id":"two","verdict":"NOT_AFFECTED"}]}`)
	score, err := ScoreReports(tasks, [][]byte{raw})
	if err != nil || score.(Score).Accuracy != 0.5 || score.(Score).Failed != 1 {
		t.Fatal(score, err)
	}
	for _, bad := range []string{`{"cases":[]}`, strings.Replace(string(raw), "two", "one", 1), strings.Replace(string(raw), "two", "foreign", 1), strings.Replace(string(raw), "FAILED", "invalid", 1)} {
		if _, err = ScoreReports(tasks, [][]byte{[]byte(bad)}); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestScoreRepetitions(t *testing.T) {
	tasks := []Task{{ID: "one", Truth: "exploitable"}, {ID: "two", Truth: "not_exploitable"}}
	report := func(id, a, b string) []byte {
		run := Run{Source: Source{RunID: id, Model: "demo", Forecast: true, MaxTokens: 10}, Cases: []Opinion{
			{TaskID: "one", Scope: "s", InputSHA256: "h1", Verdict: a},
			{TaskID: "two", Scope: "s", InputSHA256: "h2", Verdict: b},
		}}
		if id == "c" {
			run.Cases[0], run.Cases[1] = run.Cases[1], run.Cases[0]
		}
		raw, _ := json.Marshal(run)
		return raw
	}
	a, b, c := report("a", "NOT_AFFECTED", "NOT_AFFECTED"), report("b", "NOT_AFFECTED", "NOT_AFFECTED"), report("c", "EXPLOITABLE", "UNKNOWN")
	score, err := ScoreReports(tasks, [][]byte{a, b})
	if err != nil {
		t.Fatal(err)
	}
	s := score.(repeats)
	if s.Three != nil || s.Stable != 2 || s.Correct != 1 || s.Unsafe != 1 {
		t.Fatal(s)
	}
	score, err = ScoreReports(tasks, [][]byte{a, b, c})
	if err != nil {
		t.Fatal(err)
	}
	s = score.(repeats)
	if s.Three.Correct != 2 || s.Unsafe != 1 || s.Stable != 0 {
		t.Fatal(s)
	}
	for token, modified := range map[string]string{"h1": "different", "demo": "other", "10": "20", `"scope":"s"`: `"scope":"p"`, `"forecast":true`: `"forecast":false`, `"run_id":"b"`: `"run_id":"a"`} {
		if _, err = ScoreReports(tasks, [][]byte{a, []byte(strings.Replace(string(b), token, modified, 1))}); err == nil {
			t.Fatal(token)
		}
	}
	for _, v := range []string{"FAILED", "UNKNOWN"} {
		score, err = ScoreReports(tasks, [][]byte{report("a", v, v), report("b", v, v)})
		if err != nil || score.(repeats).Stable != 0 {
			t.Fatal(score, err)
		}
	}
	if vote([]string{"FAILED", "NOT_AFFECTED", "NOT_AFFECTED"}) != "FAILED" || vote([]string{"FAILED", "UNKNOWN", "EXPLOITABLE"}) != "EXPLOITABLE" || vote([]string{"UNKNOWN", "NOT_AFFECTED", "UNKNOWN"}) != "UNKNOWN" {
		t.Fatal("three-way vote")
	}
}

func TestScoreChecksReferenceScope(t *testing.T) {
	task := sampleTask("one")
	a := Opinion{TaskID: task.ID, Scope: task.scope(), Verdict: "NOT_AFFECTED", InputSHA256: "input"}
	one, _ := json.Marshal(Run{Source: Source{RunID: "first", Model: "demo"}, Cases: []Opinion{a}})
	two := []byte(strings.Replace(string(one), "first", "second", 1))
	pair, _ := json.Marshal(Report{Cases: []Pair{{A: a, B: a}}})
	for _, reports := range [][][]byte{{one}, {one, two}, {pair}} {
		if _, err := ScoreReports([]Task{task}, reports); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"repo", "revision", "notice"} {
			changed := task
			switch key {
			case "repo":
				changed.Repo = "other"
			case "revision":
				changed.Revision = strings.Repeat("b", 40)
			case "notice":
				changed.CVE = "another"
			}
			if _, err := ScoreReports([]Task{changed}, reports); err == nil {
				t.Fatal("stale " + key)
			}
		}
	}
}

func TestScoreOutcomes(t *testing.T) {
	var s Score
	for _, truth := range []string{"exploitable", "not_exploitable"} {
		for _, v := range []string{"EXPLOITABLE", "NOT_AFFECTED", "UNKNOWN", "FAILED"} {
			if err := s.Add(Task{Truth: truth}, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	if s.Tasks != 8 || s.PriorityTasks != 4 || s.Correct != 2 || s.CorrectPriority != 1 || s.CorrectDismissal != 1 || s.FalsePositive != 1 || s.FalseSafe != 1 || s.Abstain != 2 || s.Failed != 2 || s.Accuracy != 0.25 {
		t.Fatal(s)
	}
}
