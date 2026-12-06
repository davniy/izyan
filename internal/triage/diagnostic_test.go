package triage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type diagnosticStub struct {
	calls  int
	system string
	input  diagnosticInput
	reply  Reply
	err    error
}

func (s *diagnosticStub) Complete(_ context.Context, system string, messages []Message) (Reply, error) {
	s.calls++
	s.system = system
	if len(messages) != 1 || messages[0].Role != "user" {
		return Reply{}, errors.New("expected independent user message")
	}
	if err := json.Unmarshal([]byte(messages[0].Content), &s.input); err != nil {
		return Reply{}, err
	}
	return s.reply, s.err
}

func diagnosticFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"decision.json":                    `{"verdict":"UNKNOWN"}`,
		"transcript.jsonl":                 `{"Role":"user","Content":"synthetic observation"}`,
		"transcript-fallback-0-test.jsonl": `{"Role":"assistant","Content":"second investigator"}`,
		"unrelated.txt":                    "must not be read",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestWriteDiagnostic(t *testing.T) {
	dir := diagnosticFixture(t)
	g := &diagnosticStub{reply: Reply{Content: "# Diagnostic\nSynthetic report", FinishReason: "stop"}}
	r := &diagnosticStub{reply: Reply{Content: `{"status":"PASS","findings":[]}`, FinishReason: "stop"}}
	if err := WriteDiagnostic(context.Background(), dir, VerdictNotAffected, g, r); err != nil {
		t.Fatal(err)
	}
	if g.calls != 1 || r.calls != 1 || g.system == r.system || g.input.Report != "" || r.input.Report != g.reply.Content {
		t.Fatal("expected independent generation and review of the candidate")
	}
	for _, input := range []diagnosticInput{g.input, r.input} {
		if input.Expected != VerdictNotAffected || len(input.Artifacts) != 3 || input.Artifacts["transcript-fallback-0-test.jsonl"] == "" {
			t.Fatalf("unexpected artifact context: %+v", input)
		}
	}
	for name, want := range map[string]string{"diagnostic.md": "Synthetic report", "diagnostic-review.json": `"PASS"`} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !strings.Contains(string(raw), want) {
			t.Fatalf("%s: %s (%v)", name, raw, err)
		}
	}
}

func TestWriteDiagnosticReviewFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		reply      Reply
		err        error
		wantReview bool
	}{
		{name: "findings", reply: Reply{Content: `{"status":"FAIL","findings":[{"fragment":"section 1","reason":"private identifier","recommendation":"generalize"}]}`}, wantReview: true},
		{name: "malformed", reply: Reply{Content: "PASS"}},
		{name: "contradictory", reply: Reply{Content: `{"status":"PASS","findings":[{}]}`}},
		{name: "truncated", reply: Reply{Content: `{"status":"PASS","findings":[]}`, FinishReason: "length"}},
		{name: "unavailable", err: errors.New("endpoint unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := diagnosticFixture(t)
			path := filepath.Join(dir, "diagnostic-review.json")
			if err := os.WriteFile(path, []byte(`{"status":"PASS","findings":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			g := &diagnosticStub{reply: Reply{Content: "# Candidate"}}
			r := &diagnosticStub{reply: tc.reply, err: tc.err}
			if err := WriteDiagnostic(context.Background(), dir, "", g, r); err == nil {
				t.Fatal("expected review failure")
			}
			raw, err := os.ReadFile(path)
			if tc.wantReview {
				if err != nil || !strings.Contains(string(raw), `"FAIL"`) {
					t.Fatalf("expected findings, got %s (%v)", raw, err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("stale or invalid review remains: %s (%v)", raw, err)
			}
		})
	}
}

func TestWriteDiagnosticMissingTranscript(t *testing.T) {
	dir := diagnosticFixture(t)
	if err := os.Remove(filepath.Join(dir, transcriptName)); err != nil {
		t.Fatal(err)
	}
	g := &diagnosticStub{reply: Reply{Content: "# Limited candidate"}}
	r := &diagnosticStub{reply: Reply{Content: `{"status":"FAIL","findings":[{"fragment":"report","reason":"insufficient context","recommendation":"supply missing transcript"}]}`}}
	if err := WriteDiagnostic(context.Background(), dir, "", g, r); err == nil {
		t.Fatal("expected reviewer failure")
	}
	if len(g.input.Missing) != 1 || g.input.Missing[0] != transcriptName {
		t.Fatalf("missing context not reported: %+v", g.input)
	}
}
