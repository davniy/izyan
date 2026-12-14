package opinions

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const initialReply = `{"verdict":"UNKNOWN","reason":"initial estimate","sources":["ticket"],"requested_facts":%s}`

func ticketsWithNotice(tasks []Task) []Document {
	docs := TicketDocuments(tasks)
	for _, t := range tasks {
		docs = append(docs, noticeDocuments(t, "test", "record", "")...)
	}
	return docs
}

func firstPass(t *testing.T, tasks []Task, docs []Document, requests map[string]string) Run {
	t.Helper()
	packets, err := Assemble(docs)
	if err != nil {
		t.Fatal(err)
	}
	run, err := Collect(t.Context(), Source{RunID: "test", Model: "demo", Forecast: true, RequestFacts: true}, packets, 2, func(_ context.Context, system, body string) (string, string, error) {
		var p Packet
		if err := json.Unmarshal([]byte(body), &p); err != nil || !strings.Contains(system, "requested_facts") {
			t.Error("wrong initial request", err)
		}
		keys := requests[p.TaskID]
		if keys == "" {
			keys = "[]"
		}
		return fmt.Sprintf(initialReply, keys), "stop", nil
	})
	if err != nil || len(run.Cases) != len(tasks) {
		t.Fatal(err, run)
	}
	return run
}

type selectedFacts func([]Task) ([]Document, error)

func (f selectedFacts) Facts(tasks []Task) ([]Document, error) { return f(tasks) }

func TestFollowUpMixed(t *testing.T) {
	tasks := []Task{sampleTask("a"), sampleTask("b"), sampleTask("c"), sampleTask("d")}
	docs := ticketsWithNotice(tasks)
	origin := &Origin{"import", "recorded"}
	docs = append(docs, Document{origin, "a", tasks[0].scope(), "build", "existing"})
	first := firstPass(t, tasks, docs, map[string]string{"a": `["build","deployment","checks"]`, "b": `["build"]`, "d": `["checks"]`})
	reads, calls := 0, 0
	provider := selectedFacts(func(selected []Task) ([]Document, error) {
		reads++
		if len(selected) != 3 || selected[0].ID != "a" || selected[1].ID != "b" || selected[2].ID != "d" {
			t.Fatal("wrong selection")
		}
		return []Document{
			{origin, "a", tasks[0].scope(), "build", "replacement"},
			{origin, "a", tasks[0].scope(), "deployment", "release"},
			{origin, "b", tasks[1].scope(), "deployment", "unrequested"},
			{origin, "c", tasks[2].scope(), "build", "unrequested"},
			{origin, "d", tasks[3].scope(), "checks", "count"},
		}, nil
	})
	final, updated, err := FollowUp(tasks, docs, first, provider, func(src Source, changed []Packet) (Run, error) {
		calls++
		if src.RequestFacts || len(changed) != 2 || changed[0].TaskID != "a" || changed[1].TaskID != "d" || changed[0].Documents["build"] != "existing" {
			t.Fatal(changed)
		}
		return Collect(t.Context(), src, changed, 2, func(_ context.Context, system, body string) (string, string, error) {
			if strings.Contains(system, "requested_facts") || strings.Contains(body, "initial estimate") {
				t.Error("first pass leaked into second")
			}
			if strings.Contains(body, "release") {
				return `{"verdict":"EXPLOITABLE","reason":"review release","sources":["deployment"]}`, "stop", nil
			}
			return "", "", fmt.Errorf("unavailable")
		})
	})
	if err != nil || calls != 1 || reads != 1 || len(updated) != len(docs)+2 {
		t.Fatal(err, calls, reads, updated)
	}
	a, b, c, d := final.Cases[0], final.Cases[1], final.Cases[2], final.Cases[3]
	if a.Verdict != "EXPLOITABLE" || a.Facts.InitialVerdict != "UNKNOWN" || !slices.Equal(a.Facts.AlreadyPresent, []string{"build"}) || !slices.Equal(a.Facts.Added, []string{"deployment"}) || !slices.Equal(a.Facts.Unavailable, []string{"checks"}) {
		t.Fatal(a)
	}
	if a.InputSHA256 == a.Facts.InitialInputSHA256 || first.Cases[0].Facts.InitialVerdict != "" || first.Cases[0].Verdict != "UNKNOWN" {
		t.Fatal("lost original")
	}
	if !slices.Equal(b.Facts.Unavailable, []string{"build"}) || b.InputSHA256 != first.Cases[1].InputSHA256 || c.Facts != nil || d.Verdict != "FAILED" || d.Facts.InitialVerdict != "UNKNOWN" {
		t.Fatal(b, c, d)
	}
	if review, err := Review(final, updated); err != nil || !strings.Contains(review, "Добавлены сведения — deployment") || !strings.Contains(review, "В источнике нет данных — checks") {
		t.Fatal(err, review)
	}
	if _, err := Review(first, docs); err != nil {
		t.Fatal(err)
	}
}

func TestFollowUpBoundaries(t *testing.T) {
	tasks := []Task{sampleTask("a")}
	base := ticketsWithNotice(tasks)
	never := func(Source, []Packet) (Run, error) { t.Fatal("unexpected second pass"); return Run{}, nil }
	noRead := RecordedFacts{Path: ""}
	for _, keys := range []string{`["build","build"]`, `["other"]`, `[{"path":"file"}]`} {
		run := firstPass(t, tasks, base, map[string]string{"a": keys})
		if run.Cases[0].Verdict != "FAILED" || run.Cases[0].Facts != nil {
			t.Fatal(run)
		}
		if _, _, err := FollowUp(tasks, base, run, noRead, never); err != nil {
			t.Fatal(err)
		}
	}
	row := Document{&Origin{"import", "recorded"}, "a", tasks[0].scope(), "build", "profile"}
	for _, docs := range [][]Document{base, append(slices.Clone(base), row)} {
		first := firstPass(t, tasks, docs, map[string]string{"a": `["build"]`})
		var provider FactProvider = SuppliedFacts{}
		if len(docs) > len(base) {
			provider = noRead
		}
		got, _, err := FollowUp(tasks, docs, first, provider, never)
		if err != nil || got.Cases[0].InputSHA256 != first.Cases[0].InputSHA256 {
			t.Fatal(err, got)
		}
		if _, _, err := FollowUp(tasks, docs, got, provider, never); err == nil {
			t.Fatal("accepted completed request")
		}
	}
	first := firstPass(t, tasks, base, map[string]string{"a": `["build"]`})
	for _, bad := range []Document{{row.Origin, "a", "other", "build", "x"}, {nil, "a", row.Scope, "build", "x"}, {&Origin{"import", "reported"}, "a", row.Scope, "build", "x"}} {
		if _, _, err := FollowUp(tasks, base, first, SuppliedFacts{bad}, never); err == nil {
			t.Fatal("invalid origin or scope")
		}
	}
	got, _, err := FollowUp(tasks, base, first, SuppliedFacts{row}, func(src Source, p []Packet) (Run, error) {
		return Collect(t.Context(), src, p, 1, func(context.Context, string, string) (string, string, error) {
			return fmt.Sprintf(initialReply, `["checks"]`), "stop", nil
		})
	})
	if err != nil || got.Cases[0].Reason != "invalid fact request" || got.Cases[0].Verdict != "FAILED" {
		t.Fatal(err, got)
	}
}
