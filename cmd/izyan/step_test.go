package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/harness"
)

func TestRunStepVerifyFastPathAndReport(t *testing.T) {
	dir := t.TempDir()
	factsPath := filepath.Join(dir, "facts.json")
	if err := harness.WriteFacts(factsPath, harness.Facts{
		SchemaVersion: harness.FactsSchemaVersion,
		CaseID:        "cli-fast-path",
		RepoDir:       dir,
		Advisory:      harness.AdvisoryBrief{ID: "GO-2021-0061", Summary: "YAML DoS"},
		Product: harness.ProductBrief{
			MainModule:      "example.com/demo",
			DepVersion:      "gopkg.in/yaml.v2@v2.4.0",
			VersionAffected: "FALSE",
		},
		FastPathVerdict: harness.VerdictNotAffected,
		FastPathReason:  "resolved version v2.4.0 is outside affected range",
	}); err != nil {
		t.Fatalf("WriteFacts: %v", err)
	}

	outDir := filepath.Join(dir, "out")
	if err := runStep([]string{"verify", "--facts", factsPath, "--out", outDir}); err != nil {
		t.Fatalf("runStep verify failed: %v", err)
	}
	verdictPath := filepath.Join(outDir, "verdict.json")
	v, err := harness.ReadVerdict(verdictPath)
	if err != nil {
		t.Fatalf("ReadVerdict: %v", err)
	}
	if v.FinalVerdict != harness.VerdictNotAffected {
		t.Fatalf("want NOT_AFFECTED, got %+v", v)
	}

	// Step investigate must skip LLM cleanly when fast-path already closed the case.
	invOut := filepath.Join(dir, "inv")
	if err := runStep([]string{"investigate", "--facts", factsPath, "--out", invOut}); err != nil {
		t.Fatalf("runStep investigate fast-path skip failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(invOut, "analysis.json")); err == nil {
		t.Fatalf("expected no analysis.json when fast-path skips LLM")
	}

	// Step report must emit decision.md and strict OpenVEX openvex.json.
	repOut := filepath.Join(dir, "report")
	if err := runStep([]string{"report", "--facts", factsPath, "--verdict", verdictPath, "--out", repOut}); err != nil {
		t.Fatalf("runStep report failed: %v", err)
	}
	mdRaw, err := os.ReadFile(filepath.Join(repOut, harness.DecisionMarkdownFile))
	if err != nil {
		t.Fatalf("read decision.md: %v", err)
	}
	if !strings.Contains(string(mdRaw), "NOT_AFFECTED") {
		t.Fatalf("unexpected decision.md:\n%s", string(mdRaw))
	}
	vexRaw, err := os.ReadFile(filepath.Join(repOut, harness.OpenVEXFile))
	if err != nil {
		t.Fatalf("read openvex.json: %v", err)
	}
	var vex struct {
		Statements []struct {
			Status        string `json:"status"`
			Justification string `json:"justification"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(vexRaw, &vex); err != nil {
		t.Fatalf("parse openvex.json: %v", err)
	}
	if len(vex.Statements) != 1 || vex.Statements[0].Status != "not_affected" || vex.Statements[0].Justification != "vulnerable_code_not_present" {
		t.Fatalf("unexpected openvex statements: %+v", vex.Statements)
	}
}

func TestRunStepIntakeAndFastPathE2E(t *testing.T) {
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/clean\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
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

	// Step 1 via --intake-cmd extension point.
	intakeOut := filepath.Join(dir, "intake")
	intakeCmd := `printf '{"case_id":"e2e-clean","vuln_id":"GO-2021-0061","vuln_file":"` + vulnFile + `","repo_path":"` + repoDir + `","component":"clean-svc"}'`
	if err := runStep([]string{"intake", "--intake-cmd", intakeCmd, "--out", intakeOut}); err != nil {
		t.Fatalf("runStep intake failed: %v", err)
	}
	inputPath := filepath.Join(intakeOut, "input.json")
	in, err := harness.ReadInput(inputPath)
	if err != nil {
		t.Fatalf("ReadInput: %v", err)
	}
	if in.CaseID != "e2e-clean" || in.Component != "clean-svc" {
		t.Fatalf("unexpected input.json: %+v", in)
	}

	// Full E2E `izyan step run --input input.json` (closes via fast-path with 0 LLM calls and writes all artifacts).
	runOut := filepath.Join(dir, "e2e-out")
	if err := runStep([]string{"run", "--input", inputPath, "--skip-govulncheck", "--out", runOut}); err != nil {
		t.Fatalf("runStep run failed: %v", err)
	}
	for _, name := range []string{"input.json", "facts.json", "verdict.json", "decision.md", "openvex.json"} {
		if _, err := os.Stat(filepath.Join(runOut, name)); err != nil {
			t.Fatalf("expected artifact %s: %v", name, err)
		}
	}
	v, err := harness.ReadVerdict(filepath.Join(runOut, "verdict.json"))
	if err != nil {
		t.Fatalf("ReadVerdict: %v", err)
	}
	if v.FinalVerdict != harness.VerdictNotAffected || !v.DeterministicClosure {
		t.Fatalf("expected deterministic NOT_AFFECTED, got %+v", v)
	}
}

func TestRunStepIntakeContextFileAndTargetPkgFlags(t *testing.T) {
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".izyan"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/ctxapp\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctxJSON := `{"target_packages":["./cmd/api"],"deployment_context":{"target_os":"linux","network_exposure":"internal"}}`
	if err := os.WriteFile(filepath.Join(repoDir, ".izyan", "context.json"), []byte(ctxJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	if err := runStep([]string{
		"intake",
		"--repo", repoDir,
		"--vuln", "GO-2026-0001",
		"--target-pkg", "./cmd/worker,./cmd/cron",
		"--out", outDir,
	}); err != nil {
		t.Fatalf("runStep intake failed: %v", err)
	}
	in, err := harness.ReadInput(filepath.Join(outDir, "input.json"))
	if err != nil {
		t.Fatalf("ReadInput: %v", err)
	}
	if in.GOOS != "linux" {
		t.Fatalf("expected GOOS=linux inherited from .izyan/context.json, got %q", in.GOOS)
	}
	if len(in.TargetPackages) != 2 || in.TargetPackages[0] != "./cmd/worker" || in.TargetPackages[1] != "./cmd/cron" {
		t.Fatalf("expected CLI --target-pkg to override context.json, got %v", in.TargetPackages)
	}
	if in.DeploymentContext == nil || in.DeploymentContext.NetworkExposure != "internal" {
		t.Fatalf("expected DeploymentContext preserved from .izyan/context.json, got %+v", in.DeploymentContext)
	}
}

func TestRunStepFactsGoEnvAndCacheDirFlags(t *testing.T) {
	t.Setenv("GOPROXY", "https://before.example")
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/envapp\n\ngo 1.23\n"), 0o644); err != nil {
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
	goEnvFile := filepath.Join(dir, "go.env")
	if err := os.WriteFile(goEnvFile, []byte("GOPROXY=https://step-goenv.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	cacheDir := filepath.Join(dir, "cache")
	if err := runStep([]string{
		"facts",
		"--repo", repoDir,
		"--vuln-file", vulnFile,
		"--go-env", goEnvFile,
		"--cache-dir", cacheDir,
		"--govulncheck-max-concurrent", "2",
		"--skip-govulncheck",
		"--out", outDir,
	}); err != nil {
		t.Fatalf("runStep facts with --go-env and --cache-dir failed: %v", err)
	}
	if got := os.Getenv("GOPROXY"); got != "https://step-goenv.example" {
		t.Fatalf("expected --go-env to apply GOPROXY, got %q", got)
	}
	facts, err := harness.ReadFacts(filepath.Join(outDir, "facts.json"))
	if err != nil {
		t.Fatalf("ReadFacts: %v", err)
	}
	if facts.FastPathVerdict != harness.VerdictNotAffected {
		t.Fatalf("expected NOT_AFFECTED fast path, got %+v", facts)
	}
}
