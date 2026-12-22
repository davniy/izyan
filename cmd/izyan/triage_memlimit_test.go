package main

import (
	"context"
	"errors"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/harness"
)

// The triage commands accept --mem-limit with 4GiB (triage) and 8GiB
// (triage bench) defaults; zero disables the process memory guard.
func TestTriageMemLimitFlagParses(t *testing.T) {
	oldLimit := debug.SetMemoryLimit(-1)
	debug.SetMemoryLimit(oldLimit)
	t.Cleanup(func() { debug.SetMemoryLimit(oldLimit) })

	for _, tc := range []struct {
		name string
		args []string
		want int64
	}{
		{name: "default 4GiB", want: 4 << 30},
		{name: "explicit 4GiB", args: []string{"--mem-limit=4GiB"}, want: 4 << 30},
		{name: "zero disables", args: []string{"--mem-limit=0"}, want: 0},
	} {
		t.Run("triage "+tc.name, func(t *testing.T) {
			original := triageRun
			t.Cleanup(func() { triageRun = original })
			var got int64 = -1
			triageRun = func(_ context.Context, cfg harness.CaseConfig) (harness.CaseOutcome, error) {
				got = cfg.MemLimit
				return harness.CaseOutcome{
					Verdict: harness.Verdict{
						AdvisoryID:   "GO-2026-0001",
						VEXStatus:    harness.VEXStatusUnderInvestigation,
						FinalVerdict: harness.VerdictUnknown,
					},
				}, nil
			}
			args := append([]string{"--cve", "GO-2026-0001", "--repo", t.TempDir(), "--out", t.TempDir()}, tc.args...)
			if err := runTriage(args); err != nil {
				t.Fatalf("runTriage: %v", err)
			}
			if got != tc.want {
				t.Fatalf("CaseConfig.MemLimit = %d, want %d", got, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name string
		args []string
		want int64
	}{
		{name: "default 8GiB", want: 8 << 30},
		{name: "2GiB", args: []string{"--mem-limit=2GiB"}, want: 2 << 30},
		{name: "zero disables", args: []string{"--mem-limit=0"}, want: 0},
	} {
		t.Run("bench "+tc.name, func(t *testing.T) {
			original := triageRunBench
			t.Cleanup(func() { triageRunBench = original })
			var got int64 = -1
			triageRunBench = func(_ context.Context, cfg harness.BenchConfig) (harness.BenchSummary, error) {
				got = cfg.MemLimit
				return harness.BenchSummary{}, nil
			}
			args := append([]string{"--tasks", "tasks.jsonl", "--repos-dir", t.TempDir(), "--out", t.TempDir()}, tc.args...)
			if err := runTriageBench(args); err != nil {
				t.Fatalf("runTriageBench: %v", err)
			}
			if got != tc.want {
				t.Fatalf("BenchConfig.MemLimit = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestTriageBenchInterruptedPrintsMetricsAndLine(t *testing.T) {
	original := triageRunBench
	t.Cleanup(func() { triageRunBench = original })
	interruption := errors.New("bench interrupted: memory_limit — 1 of 2 cases not started")
	triageRunBench = func(_ context.Context, _ harness.BenchConfig) (harness.BenchSummary, error) {
		return harness.BenchSummary{Interrupted: "memory_limit", Tasks: 1}, interruption
	}
	out := t.TempDir()
	stdout, err := captureStdoutForTest(t, func() error {
		return runTriageBench([]string{"--tasks", "tasks.jsonl", "--repos-dir", t.TempDir(), "--out", out})
	})
	if !errors.Is(err, interruption) {
		t.Fatalf("runTriageBench error = %v, want the interruption error", err)
	}
	if !strings.Contains(stdout, "metrics: "+out+"/metrics.json") {
		t.Fatalf("stdout = %q, want the metrics location", stdout)
	}
	if !strings.Contains(stdout, "interrupted: memory_limit — 1 of 2 cases not started") {
		t.Fatalf("stdout = %q, want the interruption line", stdout)
	}
}
