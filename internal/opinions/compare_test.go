package opinions

import (
	"reflect"
	"testing"
)

func sample(id, verdict string) Run {
	return Run{Source: Source{RunID: id, Model: "same-model"}, Cases: []Opinion{{TaskID: "example", Scope: "revision-1", Verdict: verdict, Reason: "from " + id}}}
}

func TestOpinionsActions(t *testing.T) {
	for _, tc := range []struct{ a, b, want string }{
		{"EXPLOITABLE", "EXPLOITABLE", "prioritize"},
		{"NOT_AFFECTED", "NOT_AFFECTED", "review_closure"},
		{"EXPLOITABLE", "NOT_AFFECTED", "resolve_disagreement"},
		{"UNKNOWN", "NOT_AFFECTED", "request_evidence"},
		{"UNKNOWN", "UNKNOWN", "request_evidence"},
		{"FAILED", "NOT_AFFECTED", "retry_failed"},
		{"FAILED", "UNKNOWN", "retry_failed"},
		{"EXPLOITABLE", "FAILED", "retry_failed"},
		{"EXPLOITABLE", "UNKNOWN", "request_evidence"},
		{"FAILED", "FAILED", "retry_failed"},
	} {
		x, y := sample("first", tc.a), sample("second", tc.b)
		for range 2 {
			r, err := Compare(x, y)
			if err != nil || len(r.Cases) != 1 || r.Counts[tc.want] != 1 || !reflect.DeepEqual(r.Cases[0], Pair{A: x.Cases[0], B: y.Cases[0], Action: tc.want, Flagged: tc.a == "EXPLOITABLE" || tc.b == "EXPLOITABLE"}) {
				t.Fatalf("%s/%s: %+v %v", tc.a, tc.b, r, err)
			}
			x, y = y, x
		}
	}
}

func TestOpinionsMatchTasksAndScope(t *testing.T) {
	x, y := sample("a", "NOT_AFFECTED"), sample("b", "NOT_AFFECTED")
	y.Cases[0].Scope = "revision-2"
	z := Opinion{TaskID: "another", Scope: "revision-1", Verdict: "EXPLOITABLE", Reason: "example"}
	x.Cases = append(x.Cases, z)
	y.Cases = append([]Opinion{z}, y.Cases...)
	r, err := Compare(x, y)
	if err != nil || len(r.Cases) != 2 || !reflect.DeepEqual(r.Cases[0].A, z) || r.Counts["check_scope"] != 1 || r.Counts["prioritize"] != 1 || r.Counts["review_closure"] != 0 {
		t.Fatal(r, err)
	}
}

func TestOpinionsRejectIncompleteRuns(t *testing.T) {
	a := sample("one", "NOT_AFFECTED")
	for _, mutate := range []func(*Run){
		func(b *Run) { b.RunID = " one " },
		func(b *Run) { b.Model = "" },
		func(b *Run) { b.Cases = nil },
		func(b *Run) { b.Cases[0].Verdict = "unsupported" },
		func(b *Run) { b.Cases[0].Scope = " " },
		func(b *Run) { b.Cases[0].Reason = "" },
		func(b *Run) { b.Cases[0].TaskID = "other" },
		func(b *Run) { b.Cases = append(b.Cases, b.Cases[0]) },
		func(b *Run) {
			b.Cases = append(b.Cases, Opinion{TaskID: "extra", Scope: "rev", Verdict: "FAILED", Reason: "timeout"})
		},
	} {
		b := sample("two", "NOT_AFFECTED")
		mutate(&b)
		if _, err := Compare(a, b); err == nil {
			t.Fatalf("accepted %+v", b)
		}
	}
}
