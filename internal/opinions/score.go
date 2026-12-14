package opinions

import (
	"encoding/json"
	"fmt"
	"slices"
)

type Score struct {
	Tasks            int     `json:"tasks"`
	Accuracy         float64 `json:"accuracy"`
	Correct          int     `json:"correct"`
	PriorityTasks    int     `json:"priority_tasks"`
	CorrectPriority  int     `json:"correct_priority"`
	CorrectDismissal int     `json:"correct_dismissal"`
	FalsePositive    int     `json:"false_positive"`
	FalseSafe        int     `json:"false_safe"`
	Abstain          int     `json:"abstain"`
	Failed           int     `json:"failed"`
}

func validVerdict(v string) bool {
	switch v {
	case "EXPLOITABLE", "NOT_AFFECTED", "UNKNOWN", "FAILED":
		return true
	}
	return false
}

func (s *Score) Add(t Task, v string) error {
	positive := t.Truth == "exploitable"
	if !positive && t.Truth != "not_exploitable" || !validVerdict(v) {
		return fmt.Errorf("%s: invalid label or verdict", t.ID)
	}
	if positive {
		s.PriorityTasks++
	}
	switch {
	case v == "UNKNOWN":
		s.Abstain++
	case v == "FAILED":
		s.Failed++
	case positive && v == "EXPLOITABLE":
		s.CorrectPriority++
	case !positive && v == "NOT_AFFECTED":
		s.CorrectDismissal++
	case positive:
		s.FalseSafe++
	default:
		s.FalsePositive++
	}
	s.Tasks++
	s.Correct = s.CorrectPriority + s.CorrectDismissal
	s.Accuracy = float64(s.Correct) / float64(s.Tasks)
	return nil
}

type observed struct {
	Missing   int    `json:"missing"`
	Observed  *Score `json:"observed,omitempty"`
	unlabeled bool
}

func (o *observed) include(t Task, v string) error {
	if v == "" {
		o.Missing++
		return nil
	}
	if t.Truth == "" {
		o.unlabeled = true
		o.Observed = nil
	}
	if o.unlabeled {
		return nil
	}
	if o.Observed == nil {
		o.Observed = new(Score)
	}
	return o.Observed.Add(t, v)
}

type BenchmarkGroup struct {
	Tasks    int       `json:"tasks"`
	Original observed  `json:"original"`
	Proposal observed  `json:"proposal"`
	Human    *observed `json:"human,omitempty"`
}

func (q Queue) Benchmark(tasks []Task) (map[string]*BenchmarkGroup, error) {
	if len(tasks) != len(q.Rows) {
		return nil, fmt.Errorf("mismatched task count")
	}
	groups := map[string]*BenchmarkGroup{}
	for i, r := range q.Rows {
		t := tasks[i]
		if r.ID != t.ID {
			return nil, fmt.Errorf("mismatched task order")
		}
		b := groups[r.Language]
		if b == nil {
			b = new(BenchmarkGroup)
			groups[r.Language] = b
		}
		b.Tasks++
		if r.Decision != nil {
			if b.Human == nil {
				b.Human = &observed{Missing: b.Tasks - 1}
			}
			verdict := map[string]string{"priority": "EXPLOITABLE", "dismiss": "NOT_AFFECTED", "review": "UNKNOWN"}[r.Decision.Action]
			if err := b.Human.include(t, verdict); err != nil {
				return nil, err
			}
		} else if b.Human != nil {
			b.Human.Missing++
		}
		if err := b.Original.include(t, r.Original); err != nil {
			return nil, err
		}
		if err := b.Proposal.include(t, r.Proposal); err != nil {
			return nil, err
		}
	}
	return groups, nil
}

func vote(votes []string) string {
	if slices.Contains(votes, "EXPLOITABLE") {
		return "EXPLOITABLE"
	}
	if slices.Contains(votes, "FAILED") {
		return "FAILED"
	}
	n := 0
	for _, v := range votes {
		if v == "NOT_AFFECTED" {
			n++
		}
	}
	if n >= 2 {
		return "NOT_AFFECTED"
	}
	return "UNKNOWN"
}

type repeats struct {
	Runs    map[string]Score `json:"runs"`
	Stable  int              `json:"stable_decisions"`
	Correct int              `json:"always_correct"`
	Unsafe  int              `json:"ever_false_safe"`
	Three   *Score           `json:"three_forecast_score,omitempty"`
}

type runSettings struct {
	Source
	Brief       bool   `json:"brief"`
	RetryLength bool   `json:"retry_length"`
	Effort      string `json:"reasoning_effort"`
}

func readVotes(raw []byte, repeated bool) (runSettings, map[string]Opinion, error) {
	var data struct {
		runSettings
		Cases []struct {
			Opinion
			Pair
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return runSettings{}, nil, err
	}
	entries := map[string]Opinion{}
	for _, row := range data.Cases {
		o := row.Opinion
		if row.A.TaskID != "" || row.B.TaskID != "" {
			a, b := row.A, row.B
			if repeated || o.TaskID != "" || a.TaskID != b.TaskID || a.Scope == "" || a.Scope != b.Scope || a.InputSHA256 != b.InputSHA256 || !validVerdict(a.Verdict) || !validVerdict(b.Verdict) {
				return runSettings{}, nil, fmt.Errorf("invalid pair for %s", a.TaskID)
			}
			o = a
			o.Verdict = vote([]string{a.Verdict, b.Verdict})
		}
		if o.TaskID == "" || entries[o.TaskID].TaskID != "" || repeated && (o.Scope == "" || o.InputSHA256 == "") {
			return runSettings{}, nil, fmt.Errorf("duplicate or incomplete entry %q", o.TaskID)
		}
		entries[o.TaskID] = o
	}
	return data.runSettings, entries, nil
}

func ScoreReports(tasks []Task, reports [][]byte) (any, error) {
	if len(tasks) == 0 || len(reports) == 0 {
		return nil, fmt.Errorf("empty inputs")
	}
	seen := map[string]bool{}
	for _, t := range tasks {
		if t.ID == "" || seen[t.ID] {
			return nil, fmt.Errorf("empty or duplicate task")
		}
		seen[t.ID] = true
	}
	summary := repeats{Runs: map[string]Score{}}
	history := map[string][]string{}
	var first runSettings
	var ref map[string]Opinion
	for i, raw := range reports {
		settings, entries, err := readVotes(raw, len(reports) > 1)
		if err != nil {
			return nil, err
		}
		id := settings.RunID
		settings.RunID = ""
		if _, dup := summary.Runs[id]; dup || len(reports) > 1 && (id == "" || settings.Model == "") {
			return nil, fmt.Errorf("expected distinct run IDs and model")
		}
		if i == 0 {
			first, ref = settings, entries
		}
		if settings != first || len(entries) != len(tasks) {
			return nil, fmt.Errorf("changed settings or incomplete results")
		}
		var score Score
		for _, t := range tasks {
			o, ok := entries[t.ID]
			if !ok || ref[t.ID].Scope != o.Scope || ref[t.ID].InputSHA256 != o.InputSHA256 {
				return nil, fmt.Errorf("%s: missing or changed input", t.ID)
			}
			if (t.localScope != "" || t.Repo != "" && t.Revision != "" && t.CVE != "") && o.Scope != t.scope() {
				return nil, fmt.Errorf("%s: forecast scope does not match reference", t.ID)
			}
			if err := score.Add(t, o.Verdict); err != nil {
				return nil, err
			}
			history[t.ID] = append(history[t.ID], o.Verdict)
		}
		if len(reports) == 1 {
			return score, nil
		}
		summary.Runs[id] = score
	}
	if first.Forecast && len(reports) == 3 {
		summary.Three = new(Score)
	}
	for _, t := range tasks {
		v := history[t.ID]
		if t.Truth == "exploitable" && slices.Contains(v, "NOT_AFFECTED") {
			summary.Unsafe++
		}
		if v[0] != "UNKNOWN" && v[0] != "FAILED" && slices.IndexFunc(v, func(s string) bool { return s != v[0] }) < 0 {
			summary.Stable++
			if (v[0] == "EXPLOITABLE") == (t.Truth == "exploitable") {
				summary.Correct++
			}
		}
		if summary.Three != nil {
			if err := summary.Three.Add(t, vote(v)); err != nil {
				return nil, err
			}
		}
	}
	return summary, nil
}
