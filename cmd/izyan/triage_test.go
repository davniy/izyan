package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/harness"
)

func clearLLMEnvForTest(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"LLM_BASE_URL",
		"LLM_API_KEY",
		"LLM_ANALYZE_MODEL",
		"LLM_BUILD_MODEL",
		"LLM_REASONING_EFFORT",
		"LLM_TIMEOUT_SEC",
		"LLM_MAX_TOKENS",
		"LLM_INSECURE_TLS",
	} {
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
}

func captureStdoutForTest(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	<-done
	_ = r.Close()
	return buf.String(), runErr
}

func TestRunTriageRequiresArgs(t *testing.T) {
	if err := runTriage([]string{"--cve", "GO-2026-0001", "--repo", t.TempDir()}); err == nil ||
		!strings.Contains(err.Error(), "requires --out") {
		t.Fatalf("expected --out error, got %v", err)
	}
	if err := runTriage([]string{"--out", t.TempDir()}); err == nil ||
		!strings.Contains(err.Error(), "triage requires") {
		t.Fatalf("expected input validation error, got %v", err)
	}
	if err := runTriageBench([]string{"--out", t.TempDir()}); err == nil ||
		!strings.Contains(err.Error(), "triage bench requires") {
		t.Fatalf("expected bench validation error, got %v", err)
	}
}

func TestRunTriageReasoningEffortFlagReachesBothCommands(t *testing.T) {
	clearLLMEnvForTest(t)
	if err := runTriage([]string{"--reasoning-effort= low "}); err == nil ||
		!strings.Contains(err.Error(), "requires --out") {
		t.Fatalf("triage did not parse --reasoning-effort: %v", err)
	}
	if got := os.Getenv("LLM_REASONING_EFFORT"); got != "low" {
		t.Fatalf("LLM_REASONING_EFFORT = %q, want low", got)
	}
	if err := runTriageBench([]string{"--reasoning-effort", "none"}); err == nil ||
		!strings.Contains(err.Error(), "triage bench requires") {
		t.Fatalf("bench did not parse --reasoning-effort: %v", err)
	}
	if got := os.Getenv("LLM_REASONING_EFFORT"); got != "none" {
		t.Fatalf("LLM_REASONING_EFFORT = %q, want none", got)
	}
}

func TestRunTriageFastPathE2EZeroLLM(t *testing.T) {
	clearLLMEnvForTest(t)
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/triageapp\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	vulnFile := filepath.Join(dir, "vuln.json")
	vulnJSON := `{
		"id": "GO-2021-0061",
		"summary": "Excessive resource consumption in gopkg.in/yaml.v2",
		"affected": [{
			"package": {"ecosystem": "Go", "name": "gopkg.in/yaml.v2"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.2.8"}]}],
			"ecosystem_specific": {"imports": [{"path": "gopkg.in/yaml.v2", "symbols": ["Unmarshal"]}]}
		}]
	}`
	if err := os.WriteFile(vulnFile, []byte(vulnJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	stdout, err := captureStdoutForTest(t, func() error {
		return runTriage([]string{
			"--vuln-file", vulnFile,
			"--repo", repoDir,
			"--skip-govulncheck",
			"--out", outDir,
		})
	})
	if err != nil {
		t.Fatalf("runTriage fast-path failed: %v", err)
	}
	if !strings.Contains(stdout, "not_affected") {
		t.Fatalf("expected OpenVEX not_affected in stdout, got:\n%s", stdout)
	}
	for _, name := range []string{"input.json", "facts.json", "verdict.json", "decision.md", "openvex.json"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("missing artifact %s: %v", name, err)
		}
	}
	v, err := harness.ReadVerdict(filepath.Join(outDir, "verdict.json"))
	if err != nil {
		t.Fatalf("ReadVerdict: %v", err)
	}
	if v.VEXStatus != harness.VEXStatusNotAffected || !v.DeterministicClosure {
		t.Fatalf("unexpected verdict: %+v", v)
	}
}

func TestRunTriageFlagWiringToHarness(t *testing.T) {
	clearLLMEnvForTest(t)
	orig := triageRun
	t.Cleanup(func() { triageRun = orig })

	var got harness.CaseConfig
	triageRun = func(_ context.Context, cfg harness.CaseConfig) (harness.CaseOutcome, error) {
		got = cfg
		return harness.CaseOutcome{
			VerdictPath: filepath.Join(cfg.OutDir, "verdict.json"),
			Verdict: harness.Verdict{
				AdvisoryID:   cfg.Input.PrimaryVulnID(),
				VEXStatus:    harness.VEXStatusUnderInvestigation,
				FinalVerdict: harness.VerdictUnknown,
			},
		}, nil
	}

	dir := t.TempDir()
	ticketFile := filepath.Join(dir, "ticket.txt")
	if err := os.WriteFile(ticketFile, []byte("Operator context note"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	err := runTriage([]string{
		"--cve", "CVE-2026-1234, GO-2026-5678",
		"--repo", dir,
		"--commit", "v1.2.3",
		"--checkout-commit",
		"--ticket", ticketFile,
		"--component", "edge-gw",
		"--goos", "linux",
		"--goarch", "amd64",
		"--build-tags", "amq,prod",
		"--target-pkg", "./cmd/gw",
		"--distributions-dir", "/tmp/distr",
		"--artifact-url", "https://artifacts.example.com/app.zip",
		"--download-inputs",
		"--out", outDir,
	})
	if err != nil {
		t.Fatalf("runTriage: %v", err)
	}
	if got.Input.PrimaryVulnID() != "CVE-2026-1234" || len(got.Input.VulnIDs) != 2 {
		t.Fatalf("unexpected VulnIDs: %+v", got.Input)
	}
	if !got.CheckoutCommit || got.Input.Commit != "v1.2.3" {
		t.Fatalf("unexpected checkout config: checkout=%t commit=%q", got.CheckoutCommit, got.Input.Commit)
	}
	if got.Input.GOOS != "linux" || got.Input.GOARCH != "amd64" || len(got.Input.BuildTags) != 2 {
		t.Fatalf("unexpected build config: %+v", got.Input)
	}
	if len(got.Input.TargetPackages) != 1 || got.Input.TargetPackages[0] != "./cmd/gw" {
		t.Fatalf("unexpected target packages: %+v", got.Input.TargetPackages)
	}
	if got.DistributionsDir != "/tmp/distr" || !got.DownloadInputs || got.Input.ArtifactURL != "https://artifacts.example.com/app.zip" {
		t.Fatalf("unexpected distribution flags: dir=%q dl=%t url=%q", got.DistributionsDir, got.DownloadInputs, got.Input.ArtifactURL)
	}
	if got.Input.ContextNote != "Operator context note" {
		t.Fatalf("unexpected context note: %q", got.Input.ContextNote)
	}
	if !got.WithCritic {
		t.Fatalf("expected --critic default true for izyan triage")
	}
}

func TestRunTriageBenchE2EStubbed(t *testing.T) {
	clearLLMEnvForTest(t)
	orig := triageRunBench
	t.Cleanup(func() { triageRunBench = orig })

	var got harness.BenchConfig
	triageRunBench = func(_ context.Context, cfg harness.BenchConfig) (harness.BenchSummary, error) {
		got = cfg
		raw, _ := json.Marshal(harness.BenchSummary{Tasks: 2, Decided: 2, Correct: 2, Accuracy: 1, DecidedRate: 1})
		_ = os.MkdirAll(cfg.OutDir, 0o755)
		_ = os.WriteFile(filepath.Join(cfg.OutDir, "metrics.json"), raw, 0o644)
		return harness.BenchSummary{Tasks: 2, Decided: 2, Correct: 2, Accuracy: 1, DecidedRate: 1}, nil
	}

	outDir := filepath.Join(t.TempDir(), "bench-out")
	stdout, err := captureStdoutForTest(t, func() error {
		return runTriage([]string{
			"bench",
			"--tasks", "tasks.jsonl",
			"--repos-dir", t.TempDir(),
			"--case", "demo-*",
			"--workers", "2",
			"--out", outDir,
		})
	})
	if err != nil {
		t.Fatalf("runTriage bench: %v", err)
	}
	if got.CaseGlob != "demo-*" || got.Workers != 2 {
		t.Fatalf("unexpected bench config: %+v", got)
	}
	if !strings.Contains(stdout, "cases=2 decided=2 correct=2") {
		t.Fatalf("unexpected bench stdout:\n%s", stdout)
	}
}
