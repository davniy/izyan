package opinions

import (
	"fmt"
	"sort"
	"strings"
)

type Source struct {
	RequestFacts    bool   `json:"request_facts,omitempty"`
	PublicTickets   bool   `json:"public_tickets,omitempty"`
	RetryIncomplete bool   `json:"retry_incomplete,omitempty"`
	MaxTokens       int    `json:"max_tokens,omitempty"`
	TimeoutSec      int    `json:"timeout_sec,omitempty"`
	RunID           string `json:"run_id"`
	Model           string `json:"model"`
	Forecast        bool   `json:"forecast,omitempty"`
}

type Run struct {
	Source
	Cases []Opinion `json:"cases"`
}

type Opinion struct {
	Facts        *FactRequest      `json:"fact_request,omitempty"`
	SourceSHA256 map[string]string `json:"source_sha256,omitempty"`
	Sources      []string          `json:"sources,omitempty"`
	Missing      string            `json:"missing_information,omitempty"`
	RetryReason  string            `json:"retry_reason,omitempty"`
	FinishReason string            `json:"finish_reason,omitempty"`
	TaskID       string            `json:"task_id"`
	Scope        string            `json:"scope"`
	Verdict      string            `json:"verdict"`
	Reason       string            `json:"reason"`
	InputSHA256  string            `json:"input_sha256,omitempty"`
	ElapsedMS    int64             `json:"elapsed_ms,omitempty"`
}

type Pair struct {
	A       Opinion `json:"a"`
	B       Opinion `json:"b"`
	Action  string  `json:"action"`
	Flagged bool    `json:"flagged"`
}

type Report struct {
	A      Source         `json:"a"`
	B      Source         `json:"b"`
	Counts map[string]int `json:"counts"`
	Cases  []Pair         `json:"cases"`
}

func (r Run) index() (map[string]Opinion, error) {
	if strings.TrimSpace(r.RunID) == "" || strings.TrimSpace(r.Model) == "" || len(r.Cases) == 0 {
		return nil, fmt.Errorf("run_id, model and a nonempty cases array are required")
	}
	byID := make(map[string]Opinion, len(r.Cases))
	for i, o := range r.Cases {
		if strings.TrimSpace(o.TaskID) == "" || strings.TrimSpace(o.Scope) == "" || strings.TrimSpace(o.Reason) == "" {
			return nil, fmt.Errorf("case %d requires task_id, scope and reason", i+1)
		}
		if !validVerdict(o.Verdict) {
			return nil, fmt.Errorf("%q: invalid verdict %q", o.TaskID, o.Verdict)
		}
		if _, ok := byID[o.TaskID]; ok {
			return nil, fmt.Errorf("duplicate task_id %q", o.TaskID)
		}
		byID[o.TaskID] = o
	}
	return byID, nil
}

func Compare(a, b Run) (Report, error) {
	if a.Forecast != b.Forecast {
		return Report{}, fmt.Errorf("cannot compare forecasts with evidence assessments")
	}
	left, err := a.index()
	if err != nil {
		return Report{}, fmt.Errorf("a: %w", err)
	}
	right, err := b.index()
	if err != nil {
		return Report{}, fmt.Errorf("b: %w", err)
	}
	if strings.TrimSpace(a.RunID) == strings.TrimSpace(b.RunID) {
		return Report{}, fmt.Errorf("supply two distinct run IDs")
	}
	if len(left) != len(right) {
		return Report{}, fmt.Errorf("different task counts (%d vs %d), record missing attempts as FAILED", len(left), len(right))
	}
	report := Report{A: a.Source, B: b.Source, Counts: map[string]int{}}
	for _, x := range a.Cases {
		y, ok := right[x.TaskID]
		if !ok {
			return Report{}, fmt.Errorf("b: missing task %q", x.TaskID)
		}
		action := nextAction(x, y)
		report.Counts[action]++
		report.Cases = append(report.Cases, Pair{
			A: x, B: y, Action: action,
			Flagged: x.Verdict == "EXPLOITABLE" || y.Verdict == "EXPLOITABLE",
		})
	}
	sort.Slice(report.Cases, func(i, j int) bool { return report.Cases[i].A.TaskID < report.Cases[j].A.TaskID })
	return report, nil
}

func nextAction(a, b Opinion) string {
	switch {
	case a.Scope != b.Scope || a.InputSHA256 != b.InputSHA256:
		return "check_scope"
	case a.Verdict == "FAILED" || b.Verdict == "FAILED":
		return "retry_failed"
	case a.Verdict == "UNKNOWN" || b.Verdict == "UNKNOWN":
		return "request_evidence"
	case a.Verdict != b.Verdict:
		return "resolve_disagreement"
	case a.Verdict == "EXPLOITABLE":
		return "prioritize"
	case a.Verdict == "NOT_AFFECTED":
		return "review_closure"
	default:
		return "request_evidence"
	}
}
