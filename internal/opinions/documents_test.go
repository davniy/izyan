package opinions

import (
	"context"
	"strings"
	"testing"
)

func TestDocumentForecast(t *testing.T) {
	rows := []Document{{nil, "one", "a", "notice", "record"}, {nil, "two", "b", "notice", "other"}, {nil, "one", "a", "inventory", "list"}}
	src := Source{Model: "demo", RunID: "first", Forecast: true}
	ask := func(_ context.Context, instruction, body string) (string, string, error) {
		if !strings.Contains(instruction, citedReply) || !strings.Contains(instruction, forecast) || strings.Contains(body, "other") == strings.Contains(body, "list") {
			t.Error("wrong protocol or mixed records")
		}
		return `{"verdict":"UNKNOWN","reason":"gap","sources":["notice"],"missing_information":"more data"}`, "stop", nil
	}
	run := func(rows []Document) Run {
		packets, err := Assemble(rows)
		if err != nil {
			t.Fatal(err)
		}
		result, err := Collect(t.Context(), src, packets, 2, ask)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	a := run(rows)
	if len(a.Cases) != 2 || len(a.Cases[0].SourceSHA256) != 2 || a.Cases[0].Verdict != "UNKNOWN" || a.Cases[0].Missing != "more data" || a.Cases[0].Sources[0] != "notice" {
		t.Fatal(a)
	}
	rows[0], rows[2] = rows[2], rows[0]
	if run(rows).Cases[0].InputSHA256 != a.Cases[0].InputSHA256 {
		t.Fatal("order affected hash")
	}
	rows[0].Text = "new list"
	b := run(rows)
	if b.Cases[0].InputSHA256 == a.Cases[0].InputSHA256 || b.Cases[0].SourceSHA256["inventory"] == a.Cases[0].SourceSHA256["inventory"] || b.Cases[1].InputSHA256 != a.Cases[1].InputSHA256 {
		t.Fatal("lost input identity")
	}
}

func TestDocumentBoundaries(t *testing.T) {
	base := Document{nil, "one", "a", "notice", "text"}
	for _, extra := range []Document{base, {nil, "one", "b", "inventory", "text"}, {nil, "two", "a", " ", "text"}, {nil, "one", "a", "extra", " "}} {
		packets, err := Assemble([]Document{base, extra})
		if err == nil {
			_, err = Collect(t.Context(), Source{Model: "demo", RunID: "run"}, packets, 1, func(context.Context, string, string) (string, string, error) {
				t.Error("invalid batch sent")
				return "", "", nil
			})
		}
		if err == nil {
			t.Fatal(extra)
		}
	}
	p := Packet{TaskID: "one", Scope: "a", Documents: map[string]string{"notice": "text"}}
	for _, ids := range []string{`[]`, `["missing"]`, `["notice","notice"]`} {
		o := (Source{}).collectOne(t.Context(), p, forecast, func(context.Context, string, string) (string, string, error) {
			return `{"verdict":"NOT_AFFECTED","reason":"review","sources":` + ids + `}`, "stop", nil
		})
		if o.Verdict != "FAILED" || o.RetryCause() != "" || o.Reason != "invalid source references" {
			t.Fatal(o)
		}
	}
}
