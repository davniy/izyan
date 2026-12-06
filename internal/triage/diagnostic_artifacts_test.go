package triage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRunClearsPreviousDiagnosticArtifacts(t *testing.T) {
	dir := t.TempDir()
	old := []string{decisionJSONName, decisionMDName, vexJSONName, transcriptName,
		"transcript-fallback-0-old.jsonl", "transcript-fallback-1-old.jsonl",
		"diagnostic.md", "diagnostic-review.json"}
	for _, name := range append(old, "unrelated.txt") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("previous"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	// An early failure must still invalidate the old transcripts and review.
	d, err := Run(context.Background(), Config{Case: Case{OutDir: dir}})
	if err != nil || d == nil || d.Error == "" {
		t.Fatalf("expected a fresh failed decision, got %v, %v", d, err)
	}
	for _, name := range old[3:] {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("old artifact %s remains: %v", name, err)
		}
	}
	for _, name := range old[:3] {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(raw) == "previous" {
			t.Fatalf("expected fresh artifact %s: %v", name, err)
		}
	}
	for _, name := range []string{"cache", "unrelated.txt"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("unrelated entry %s removed: %v", name, err)
		}
	}
}

func TestDiagnosticClientRefusesRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("diagnostic request followed redirect")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	c := NewLLMCompleter(LLMConfig{BaseURL: source.URL, Model: "test", NoRedirects: true})
	if _, err := c.Complete(context.Background(), "system", []Message{{Role: "user", Content: "synthetic confidential context"}}); err == nil {
		t.Fatal("expected redirect error")
	}
}

func TestRunRejectsUnusableArtifactDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, transcriptName), 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := Run(context.Background(), Config{Case: Case{OutDir: dir}})
	if err == nil || d == nil || d.Error == "" {
		t.Fatalf("expected a decision and artifact cleanup error, got %v, %v", d, err)
	}
	if _, err := os.Stat(filepath.Join(dir, decisionJSONName)); !os.IsNotExist(err) {
		t.Fatalf("unexpected decision file after cleanup failure: %v", err)
	}
}
