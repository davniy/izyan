package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/davniy/izyan/internal/ticket"
	"github.com/davniy/izyan/internal/triage"
)

func TestTicketLifecycle(t *testing.T) {
	dir := t.TempDir()
	d := triage.Decision{SchemaVersion: triage.SchemaVersion, Case: triage.CaseInfo{CVE: "test", Commit: "version-a"}, Verdict: triage.VerdictNotAffected, Policy: triage.PolicyResult{Accepted: true}, Summary: "recorded reason"}
	save := func() []byte {
		t.Helper()
		if err := triage.WriteReport(dir, &d); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, "decision.json"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	initial := save()
	args := []string{"--input", dir, "--ticket-id", "example"}
	read := func(extra ...string) ticketView {
		t.Helper()
		var buf bytes.Buffer
		if err := runTriageTicket(append(args, extra...), &buf); err != nil {
			t.Fatal(err)
		}
		var v ticketView
		if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	first := read()
	if first.Decision != nil || first.Recommendation != ticket.Close || first.Revision == "" || first.Summary != d.Summary {
		t.Fatalf("%+v", first)
	}
	edit := []string{"--revision", first.Revision, "--action", "KEEP_OPEN", "--actor", "reviewer", "--reason", "release pending", "--review-time", "2m"}
	second := read(edit...)
	if second.Decision == nil || second.Decision.Action != ticket.KeepOpen || second.Decision.ReviewMS != 120000 || second.Recommendation != ticket.Close || second.Revision == first.Revision {
		t.Fatalf("%+v", second)
	}
	if err := runTriageTicket(append(args, edit...), new(bytes.Buffer)); err == nil {
		t.Fatal("accepted stale revision")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "decision.json")); err != nil || !bytes.Equal(b, initial) {
		t.Fatal("analysis changed")
	}
	if got := read(); got.Decision == nil || got.Decision.Actor != "reviewer" || got.Revision != second.Revision {
		t.Fatalf("%+v", got)
	}
	d.Case.Commit = "version-b"
	save()
	third := read()
	if third.Decision != nil || third.Revision == second.Revision || len(third.History) != 1 {
		t.Fatalf("%+v", third)
	}
	edit[1] = second.Revision
	if err := runTriageTicket(append(args, edit...), new(bytes.Buffer)); err == nil {
		t.Fatal("accepted decision for different source")
	}
	edit[1] = third.Revision
	edit[3] = "CLOSE"
	if v := read(edit...); v.Decision == nil || v.Decision.Action != ticket.Close || len(v.History) != 2 {
		t.Fatalf("%+v", v)
	}
}

func TestTicketRecommendation(t *testing.T) {
	for _, tc := range []struct {
		verdict   triage.Verdict
		accepted  bool
		failure   string
		questions []string
		want      ticket.Action
	}{
		{triage.VerdictExploitable, true, "", nil, ticket.Remediate},
		{triage.VerdictNotAffected, true, "", nil, ticket.Close},
		{triage.VerdictUnknown, false, "", []string{"missing release"}, ticket.ObtainEvidence},
		{triage.VerdictUnknown, false, "", nil, ticket.KeepOpen},
		{triage.VerdictUnknown, false, "interrupted", nil, ticket.KeepOpen},
		{triage.VerdictNotAffected, false, "", nil, ticket.KeepOpen},
		{triage.VerdictNotAffected, true, "interrupted", nil, ticket.KeepOpen},
	} {
		d := triage.Decision{Verdict: tc.verdict, Policy: triage.PolicyResult{Accepted: tc.accepted}, Error: tc.failure, OpenQuestions: tc.questions}
		if got := recommendTicket(&d); got != tc.want {
			t.Errorf("%+v got %s", tc, got)
		}
	}
}

func TestTicketRejectsInvalidInput(t *testing.T) {
	dir := t.TempDir()
	args := []string{"--input", dir, "--ticket-id", "example"}
	for _, data := range []string{"{", "{}", `{"schema_version":"lean-triage/v1","case":{"cve":"test"},"verdict":"other"}`, `{"schema_version":"other","case":{"cve":"test"},"verdict":"UNKNOWN"}`} {
		if err := os.WriteFile(filepath.Join(dir, "decision.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := runTriageTicket(args, &buf); err == nil || buf.Len() != 0 {
			t.Fatalf("expected rejection for %q", data)
		}
	}
}
