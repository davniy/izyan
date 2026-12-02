package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestHistoricalV7LiveCapturesReplay pins both live v7 captures that carry
// evidence-acquisition.v1. Their recorded hash must keep its original
// semantics; the requirements/v3 wiring must not rewrite history.
func TestHistoricalV7LiveCapturesReplay(t *testing.T) {
	root := filepath.Join("..", "..", "eval", "agent_auto", "runs")
	captures := []string{
		"v7-live-caddy-fix-20261121",
		"headscale-live-ingress-20261121",
	}
	for _, capture := range captures {
		t.Run(capture, func(t *testing.T) {
			source := filepath.Join(root, capture, "attempts")
			entries, err := os.ReadDir(source)
			if os.IsNotExist(err) {
				t.Skipf("historical capture %s is not present", capture)
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Fatalf("expected one attempt under %s, got %d", capture, len(entries))
			}
			runDir := filepath.Join(source, entries[0].Name(), "run")
			out := filepath.Join(t.TempDir(), "replay")
			if err := runTriage([]string{"--replay-run", runDir, "--out", out}); err != nil {
				t.Fatalf("replay %s: %v", capture, err)
			}
			matches, err := filepath.Glob(filepath.Join(out, "*", "agent-replay.json"))
			if err != nil || len(matches) == 0 {
				t.Fatalf("replay %s produced no agent replay artifact (matches=%v err=%v)", capture, matches, err)
			}
		})
	}
}
