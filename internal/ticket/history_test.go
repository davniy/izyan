package ticket

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHistoryConcurrentReview(t *testing.T) {
	dir := t.TempDir()
	load := func(id string) Record {
		t.Helper()
		r, err := Load(dir, id, []byte("source"), Remediate)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, b := load("first"), load("first")
	review := Review{Action: Remediate, Actor: "one", Reason: "approved"}
	if err := a.Append(dir, a.Revision, review); err != nil {
		t.Fatal(err)
	}
	review.Actor = "two"
	if err := b.Append(dir, b.Revision, review); err == nil {
		t.Fatal("overwrote a concurrent decision")
	}
	if got := load("first"); got.Decision == nil || got.Decision.Actor != "one" || len(got.History) != 1 {
		t.Fatalf("%+v", got)
	}
	if other := load("second"); other.Decision != nil || len(other.History) != 0 {
		t.Fatal("shared decisions across tickets")
	}
	if err := a.Append(dir, a.Revision, review); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(historyDir(dir, "first"), eventName(0))); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, "first", []byte("source"), Remediate); err == nil {
		t.Fatal("accepted incomplete history")
	}
}

func TestInvalidReview(t *testing.T) {
	dir := t.TempDir()
	r, err := Load(dir, "example", []byte("source"), KeepOpen)
	if err != nil {
		t.Fatal(err)
	}
	for _, review := range []Review{
		{Action: "invalid", Actor: "one", Reason: "approved"},
		{Action: Close, Actor: " ", Reason: "approved"},
		{Action: Close, Actor: "one"},
		{Action: Close, Actor: "one", Reason: "approved", ReviewMS: -1},
	} {
		if err := r.Append(dir, r.Revision, review); err == nil {
			t.Errorf("accepted %+v", review)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("invalid review changed history")
	}
}
