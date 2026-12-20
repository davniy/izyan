package harness

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseAdvisoryIdentifiers(t *testing.T) {
	got := ParseAdvisoryIdentifiers("  go-2026-6443, GHSA-2V4P-QF9Q-27WJ cve-2026-84445 GO-2026-6443  ")
	want := []string{"GO-2026-6443", "GHSA-2v4p-qf9q-27wj", "CVE-2026-84445"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d]=%q, want %q", i, got[i], want[i])
		}
	}
	if empty := ParseAdvisoryIdentifiers("no ids here"); len(empty) != 0 {
		t.Fatalf("expected empty slice, got %v", empty)
	}
}

func TestExecuteCaseFastPathSkipsLLMFactory(t *testing.T) {
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/clean\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	vulnFile := filepath.Join(dir, "vuln.json")
	vulnJSON := `{
		"id": "GO-2021-0061",
		"summary": "YAML DoS",
		"affected": [{
			"package": {"ecosystem": "Go", "name": "gopkg.in/yaml.v2"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.2.8"}]}]
		}]
	}`
	if err := os.WriteFile(vulnFile, []byte(vulnJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	var factoryCalled atomic.Int32
	outDir := filepath.Join(dir, "out")
	outcome, err := ExecuteCase(context.Background(), CaseConfig{
		Input: TriageInput{
			CaseID:   "fast-path-case",
			VulnID:   "GO-2021-0061",
			VulnFile: vulnFile,
			RepoPath: repoDir,
		},
		OutDir:          outDir,
		SkipGovulncheck: true,
		WithCritic:      true,
		ClientFactory: func() (Completer, error) {
			factoryCalled.Add(1)
			return nil, errors.New("must not be called on fast-path")
		},
	})
	if err != nil {
		t.Fatalf("ExecuteCase: %v", err)
	}
	if factoryCalled.Load() != 0 {
		t.Fatalf("expected ClientFactory not to be called on fast-path, called %d times", factoryCalled.Load())
	}
	if outcome.Verdict.FinalVerdict != VerdictNotAffected || !outcome.Verdict.DeterministicClosure {
		t.Fatalf("expected deterministic NOT_AFFECTED, got %+v", outcome.Verdict)
	}
	for _, p := range []string{outcome.InputPath, outcome.FactsPath, outcome.VerdictPath, outcome.Markdown, outcome.OpenVEX} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected output artifact %s: %v", p, err)
		}
	}
}

func TestExecuteCaseCheckoutCommitUsesIsolatedWorktree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitRun := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	gitRun("init", "-q")
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/wtapp\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", ".")
	gitRun("commit", "-qm", "v1")
	sha1 := gitRun("rev-parse", "HEAD")

	// Add a second commit so HEAD differs from sha1.
	if err := os.WriteFile(filepath.Join(repoDir, "extra.txt"), []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", ".")
	gitRun("commit", "-qm", "v2")
	sha2 := gitRun("rev-parse", "HEAD")

	vulnFile := filepath.Join(dir, "vuln.json")
	vulnJSON := `{
		"id": "GO-2021-0061",
		"summary": "YAML DoS",
		"affected": [{
			"package": {"ecosystem": "Go", "name": "gopkg.in/yaml.v2"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.2.8"}]}]
		}]
	}`
	if err := os.WriteFile(vulnFile, []byte(vulnJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	outcome, err := ExecuteCase(context.Background(), CaseConfig{
		Input: TriageInput{
			CaseID:   "wt-case",
			VulnID:   "GO-2021-0061",
			VulnFile: vulnFile,
			RepoPath: repoDir,
			Commit:   sha1,
		},
		OutDir:          outDir,
		CheckoutCommit:  true,
		SkipGovulncheck: true,
	})
	if err != nil {
		t.Fatalf("ExecuteCase CheckoutCommit: %v", err)
	}
	if outcome.Input.Commit != sha1 {
		t.Fatalf("expected resolved commit %s, got %s", sha1, outcome.Input.Commit)
	}
	if outcome.Verdict.FinalVerdict != VerdictNotAffected {
		t.Fatalf("expected NOT_AFFECTED, got %+v", outcome.Verdict)
	}
	// Working tree must remain untouched at sha2.
	if cur := gitRun("rev-parse", "HEAD"); cur != sha2 {
		t.Fatalf("working tree HEAD mutated: got %s, want %s", cur, sha2)
	}
}

func TestRunBenchScoringArtifactsAndMemoryInterrupt(t *testing.T) {
	dir := t.TempDir()
	reposDir := filepath.Join(dir, "repos")
	tasksPath := filepath.Join(dir, "tasks.jsonl")
	sha := strings.Repeat("a", 40)
	lines := []string{
		`{"task_id":"case-safe","repo_url":"https://github.com/org/app","commit_sha":"` + sha + `","cve_id":"GO-2026-0001","ground_truth":"not_exploitable","metadata":{"language":"go"}}`,
		`{"task_id":"case-exp","repo_url":"https://github.com/org/app","commit_sha":"` + sha + `","cve_id":"GO-2026-0002","ground_truth":"exploitable","metadata":{"language":"go"}}`,
		`{"task_id":"case-abstain","repo_url":"https://github.com/org/app","commit_sha":"` + sha + `","cve_id":"GO-2026-0003","ground_truth":"not_exploitable","metadata":{"language":"go"}}`,
		`{"task_id":"case-py-skip","repo_url":"https://github.com/org/py","commit_sha":"` + sha + `","cve_id":"CVE-2026-0004","ground_truth":"exploitable","metadata":{"language":"python"}}`,
	}
	if err := os.WriteFile(tasksPath, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "bench-out")
	summary, err := RunBench(context.Background(), BenchConfig{
		TasksPath: tasksPath,
		ReposDir:  reposDir,
		OutDir:    outDir,
		Workers:   2,
		RunCase: func(_ context.Context, cfg CaseConfig) (CaseOutcome, error) {
			switch cfg.Input.CaseID {
			case "case-safe":
				return CaseOutcome{
					Verdict: Verdict{
						AdvisoryID:           cfg.Input.VulnID,
						VEXStatus:            VEXStatusNotAffected,
						VEXJustification:     VEXJustCodeNotInExecutePath,
						TriageTier:           TriageTierAutoNotAffected,
						FinalVerdict:         VerdictNoExploitPathFound,
						DeterministicClosure: true,
						ClosureBasis:         "zero_product_refs",
					},
				}, nil
			case "case-exp":
				return CaseOutcome{
					Verdict: Verdict{
						AdvisoryID:   cfg.Input.VulnID,
						VEXStatus:    VEXStatusAffected,
						TriageTier:   TriageTierConfirmedAffected,
						FinalVerdict: VerdictExploitable,
					},
				}, nil
			default:
				return CaseOutcome{
					Verdict: Verdict{
						AdvisoryID:   cfg.Input.VulnID,
						VEXStatus:    VEXStatusUnderInvestigation,
						TriageTier:   TriageTierNeedsReview,
						FinalVerdict: VerdictUnknown,
					},
				}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("RunBench: %v", err)
	}
	if summary.Tasks != 3 || summary.Decided != 2 || summary.Correct != 2 || summary.Abstain != 1 || summary.FalseSafe != 0 || summary.FalsePositive != 0 || summary.DeterministicClosed != 1 {
		t.Fatalf("unexpected bench summary: %+v", summary)
	}
	for _, name := range []string{"cases.jsonl", "metrics.json", "metrics.md"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("expected bench output %s: %v", name, err)
		}
	}
	rawMetrics, err := os.ReadFile(filepath.Join(outDir, "metrics.json"))
	if err != nil {
		t.Fatal(err)
	}
	var decoded BenchSummary
	if err := json.Unmarshal(rawMetrics, &decoded); err != nil {
		t.Fatalf("decode metrics.json: %v", err)
	}
	if decoded.Tasks != 3 || decoded.Correct != 2 {
		t.Fatalf("decoded metrics mismatch: %+v", decoded)
	}

	// Verify memory-limit cancellation labels the interruption properly.
	memCtx, cancelCause := context.WithCancelCause(context.Background())
	cancelCause(ErrMemoryLimit)
	intOut := filepath.Join(dir, "bench-int")
	intSummary, intErr := RunBench(memCtx, BenchConfig{
		TasksPath: tasksPath,
		ReposDir:  reposDir,
		OutDir:    intOut,
		Workers:   1,
		Timeout:   time.Minute,
		RunCase: func(_ context.Context, _ CaseConfig) (CaseOutcome, error) {
			return CaseOutcome{}, errors.New("should not execute")
		},
	})
	if intErr == nil || !strings.Contains(intErr.Error(), "memory_limit") {
		t.Fatalf("expected memory_limit interruption error, got err=%v summary=%+v", intErr, intSummary)
	}
	if intSummary.Interrupted != "memory_limit" {
		t.Fatalf("expected Interrupted=memory_limit, got %q", intSummary.Interrupted)
	}
}
