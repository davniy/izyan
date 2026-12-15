package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/ticket"
	"github.com/davniy/izyan/internal/triage"
)

type ticketView struct {
	ticket.Record
	SchemaVersion string         `json:"schema_version"`
	Advisory      string         `json:"advisory"`
	Module        string         `json:"module,omitempty"`
	Commit        string         `json:"commit,omitempty"`
	Verdict       triage.Verdict `json:"verdict"`
	Summary       string         `json:"summary,omitempty"`
	Reasons       []string       `json:"reasons,omitempty"`
	OpenQuestions []string       `json:"open_questions,omitempty"`
	Warning       string         `json:"warning,omitempty"`
	Error         string         `json:"error,omitempty"`
}

func recommendTicket(d *triage.Decision) ticket.Action {
	if d.Error != "" {
		return ticket.KeepOpen
	}
	if d.Policy.Accepted {
		switch d.Verdict {
		case triage.VerdictNotAffected:
			return ticket.Close
		case triage.VerdictExploitable:
			return ticket.Remediate
		}
	}
	for _, q := range d.OpenQuestions {
		if strings.TrimSpace(q) != "" {
			return ticket.ObtainEvidence
		}
	}
	return ticket.KeepOpen
}

func runTriageTicket(args []string, out io.Writer) error {
	if len(args) == 1 && args[0] == "stats" {
		return runTicketStats(os.Stdin, out)
	}
	fs := flag.NewFlagSet("triage ticket", flag.ContinueOnError)
	dir := fs.String("input", "", "directory containing decision.json")
	id := fs.String("ticket-id", "", "tracker ticket ID")
	revision := fs.String("revision", "", "revision from the ticket being reviewed")
	action := fs.String("action", "", "record CLOSE, REMEDIATE, KEEP_OPEN or OBTAIN_EVIDENCE locally")
	actor := fs.String("actor", "", "reviewer name")
	reason := fs.String("reason", "", "reviewer rationale")
	spent := fs.Duration("review-time", 0, "optional time spent reviewing, e.g. 3m")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || strings.TrimSpace(*dir) == "" || strings.TrimSpace(*id) == "" {
		return fmt.Errorf("triage ticket requires --input and --ticket-id")
	}
	raw, err := os.ReadFile(filepath.Join(*dir, "decision.json"))
	if err != nil {
		return err
	}
	var d triage.Decision
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	if d.SchemaVersion != triage.SchemaVersion || strings.TrimSpace(d.Case.CVE) == "" {
		return fmt.Errorf("triage ticket: unsupported or incomplete decision.json")
	}
	switch d.Verdict {
	case triage.VerdictNotAffected, triage.VerdictExploitable, triage.VerdictUnknown:
	default:
		return fmt.Errorf("triage ticket: unsupported verdict %q", d.Verdict)
	}
	r, err := ticket.Load(*dir, strings.TrimSpace(*id), raw, recommendTicket(&d))
	if err != nil {
		return err
	}
	if *action != "" || *actor != "" || *reason != "" || *revision != "" || *spent != 0 {
		if *spent < 0 || *spent%time.Millisecond != 0 {
			return fmt.Errorf("triage ticket: review time must be a non-negative whole number of milliseconds")
		}
		review := ticket.Review{Action: ticket.Action(*action), Actor: strings.TrimSpace(*actor), Reason: strings.TrimSpace(*reason), ReviewMS: spent.Milliseconds()}
		if err := r.Append(*dir, *revision, review); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(ticketView{
		Record: r, SchemaVersion: "ticket/v1",
		Advisory: d.Case.CVE, Module: d.Case.MainModule, Commit: d.Case.Commit,
		Verdict: d.Verdict, Summary: d.Summary, Reasons: d.Policy.Reasons,
		OpenQuestions: d.OpenQuestions, Warning: d.Warning, Error: d.Error,
	})
}

func runTicketStats(in io.Reader, out io.Writer) error {
	stats, err := ticket.Summarize(in)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(stats)
}
