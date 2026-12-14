package opinions

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCollectSeparatesSessions(t *testing.T) {
	packets := []Packet{{TaskID: "one", Scope: "first", Material: "record 1"}, {TaskID: "two", Scope: "second", Material: "record 2"}}
	var calls atomic.Int32
	ask := func(_ context.Context, instruction, body string) (string, string, error) {
		calls.Add(1)
		var p Packet
		if json.Unmarshal([]byte(body), &p) != nil || (!reflect.DeepEqual(p, packets[0]) && !reflect.DeepEqual(p, packets[1])) || strings.Contains(instruction+body, "other-session") {
			t.Error("unexpected input")
		}
		return `{"verdict":"UNKNOWN","reason":"other-session"}`, "stop", nil
	}
	r, err := Collect(t.Context(), Source{RunID: "run", Model: "model"}, packets, 2, ask)
	if err != nil || calls.Load() != 2 || len(r.Cases) != 2 {
		t.Fatal(r, err)
	}
	for i, o := range r.Cases {
		if o.TaskID != packets[i].TaskID || o.Scope != packets[i].Scope || o.Verdict != "UNKNOWN" || len(o.InputSHA256) != 64 || o.Reason != "other-session" {
			t.Fatal(o)
		}
	}
	packets[1].Material = "record 3"
	s, err := Collect(t.Context(), Source{RunID: "next", Model: "model"}, packets, 1, func(context.Context, string, string) (string, string, error) {
		return "```json\n{\"verdict\":\"NOT_AFFECTED\",\"reason\":\"review\"}\n```", "stop", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := Compare(r, s)
	if err != nil || report.Counts["check_scope"] != 1 || report.Counts["request_evidence"] != 1 {
		t.Fatal(report, err)
	}
	packets[1] = packets[0]
	if _, err = Collect(t.Context(), Source{RunID: "run", Model: "model"}, packets, 1, ask); err == nil || calls.Load() != 2 {
		t.Fatal("did not validate all inputs before sending")
	}
}

func TestCollectIncompleteReplies(t *testing.T) {
	for _, tc := range []struct {
		raw, finish string
		err         error
	}{
		{"", "", errors.New("private upstream error")},
		{`{"verdict":"NOT_AFFECTED","reason":"partial"}`, "length", nil},
		{`{"verdict":"NOT_AFFECTED","reason":""}`, "stop", nil},
		{`{"verdict":"not valid","reason":"why"}`, "stop", nil},
		{`{"verdict":"NOT_AFFECTED","reason":"one"}{}`, "stop", nil},
	} {
		got := (Source{}).collectOne(t.Context(), Packet{TaskID: "one", Scope: "s", Material: "material"}, assessment, func(context.Context, string, string) (string, string, error) { return tc.raw, tc.finish, tc.err })
		if got.FinishReason != tc.finish || got.Verdict != "FAILED" || got.Reason == "" || strings.Contains(got.Reason, "private") {
			t.Fatal(got)
		}
	}
}

func TestCollectRetryCause(t *testing.T) {
	for _, tc := range []struct{ raw, finish, want string }{
		{`{"verdict":"UNKNOWN"}`, "stop", ""},
		{`{"verdict":"other","reason":"text"}`, "stop", ""},
		{`{"verdict":"UNKNOWN","reason":"invalid JSON"}`, "stop", ""},
		{"broken", "content_filter", ""},
		{"broken", "stop", "invalid_json"},
		{"partial", "length", "length"},
	} {
		got := (Source{}).collectOne(t.Context(), Packet{TaskID: "task", Scope: "s", Material: "record"}, assessment, func(context.Context, string, string) (string, string, error) {
			return tc.raw, tc.finish, nil
		})
		if got.RetryCause() != tc.want {
			t.Fatal(tc, got)
		}
		got.RetryReason = "length"
		if got.RetryCause() != "" {
			t.Fatal("second retry")
		}
	}
}

func TestForecastStaysSeparate(t *testing.T) {
	r, err := Collect(t.Context(), Source{RunID: "first", Model: "demo", Forecast: true}, []Packet{{TaskID: "one", Scope: "first", Material: "record 1"}}, 1, func(_ context.Context, s, b string) (string, string, error) {
		if !strings.Contains(s, forecast) || strings.Contains(s, assessment) {
			t.Error("wrong protocol")
		}
		return `{"verdict":"UNKNOWN","reason":"insufficient data"}`, "stop", nil
	})
	if err != nil || !r.Forecast {
		t.Fatal(err)
	}
	other := r
	other.RunID = "second"
	other.Forecast = false
	if _, err := Compare(r, other); err == nil {
		t.Fatal("mixed forecast and assessment")
	}
}

func TestTicketProtocol(t *testing.T) {
	src := Source{RunID: "test", Model: "demo", Forecast: true}
	public := ticketsWithNotice([]Task{sampleTask("one")})
	_, tracker, err := TrackerDocuments(strings.NewReader(`{"id":"local","product":"demo","vulnerability":"notice"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []bool{false, true} {
		src.RequestFacts = request
		var prompts []string
		for i, docs := range [][]Document{public, tracker, public, public[:1]} {
			packets, err := Assemble(docs)
			if err != nil {
				t.Fatal(err)
			}
			src.PublicTickets = i == 0
			run, err := Collect(t.Context(), src, packets, 1, func(_ context.Context, system, body string) (string, string, error) {
				prompts = append(prompts, system)
				return `{"verdict":"UNKNOWN","reason":"gap","sources":["ticket"]}`, "stop", nil
			})
			if err != nil || (run.Cases[0].Verdict == "FAILED") != (i == 3) {
				t.Fatal(err, run)
			}
		}
		if len(prompts) != 3 || prompts[0] != prompts[1] || prompts[0] != prompts[2] || !strings.Contains(prompts[0], ticketForecast) || strings.Contains(prompts[0], requestFacts) != request {
			t.Fatal("inconsistent ticket prompts")
		}
	}
}
