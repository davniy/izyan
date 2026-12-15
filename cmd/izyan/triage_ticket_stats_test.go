package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/davniy/izyan/internal/ticket"
)

func TestTicketStats(t *testing.T) {
	dir := t.TempDir()
	var input, output bytes.Buffer
	write := func(id, source string, reviews ...ticket.Review) {
		t.Helper()
		r, err := ticket.Load(dir, id, []byte(source), ticket.Remediate)
		if err != nil {
			t.Fatal(err)
		}
		for _, review := range reviews {
			review.Actor = "reviewer"
			review.Reason = "reviewed"
			if err := r.Append(dir, r.Revision, review); err != nil {
				t.Fatal(err)
			}
		}
		if err := json.NewEncoder(&input).Encode(ticketView{Record: r, SchemaVersion: "ticket/v1"}); err != nil {
			t.Fatal(err)
		}
	}
	write("unreviewed", "a")
	if err := runTicketStats(bytes.NewReader(input.Bytes()), &output); err != nil {
		t.Fatal(err)
	}
	var empty ticket.Stats
	if err := json.Unmarshal(output.Bytes(), &empty); err != nil || empty.Tickets != 1 || empty.OverrideRate != nil || empty.MedianMS != nil || empty.P95MS != nil {
		t.Fatalf("%+v %v", empty, err)
	}
	output.Reset()
	write("accepted", "a", ticket.Review{Action: ticket.Remediate, ReviewMS: 2000})
	write("changed", "a", ticket.Review{Action: ticket.Remediate}, ticket.Review{Action: ticket.KeepOpen, ReviewMS: 5000})
	stale, err := ticket.Load(dir, "stale", []byte("a"), ticket.Close)
	if err != nil {
		t.Fatal(err)
	}
	if err := stale.Append(dir, stale.Revision, ticket.Review{Action: ticket.Close, Actor: "one", Reason: "reviewed"}); err != nil {
		t.Fatal(err)
	}
	write("stale", "b")
	if err := runTicketStats(bytes.NewReader(input.Bytes()), &output); err != nil {
		t.Fatal(err)
	}
	var s ticket.Stats
	if err := json.Unmarshal(output.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s.Tickets != 4 || s.Reviewed != 2 || s.Stale != 1 || s.Overrides != 1 || s.OverrideRate == nil || *s.OverrideRate != 0.5 || s.Reviews != 4 || s.RepeatReviews != 1 || s.MissingTimes != 2 || s.MedianMS == nil || *s.MedianMS != 3500 || s.P95MS == nil || *s.P95MS != 5000 {
		t.Fatalf("%+v", s)
	}
	corrupt := bytes.Replace(input.Bytes(), []byte(`"review_ms":5000`), []byte(`"review_ms":5100`), 1)
	write("accepted", "a")
	for _, bad := range [][]byte{corrupt, input.Bytes(), nil, []byte("{}"), []byte("{")} {
		output.Reset()
		if err := runTicketStats(bytes.NewReader(bad), &output); err == nil || output.Len() != 0 {
			t.Fatal("expected invalid batch rejection")
		}
	}
}
