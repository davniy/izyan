package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/eval/vexbench"
	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/triage"
)

func setupVexBenchmarkCLI(t *testing.T) (bundleDir, tasksFile string) {
	t.Helper()
	repos := t.TempDir()
	advisories := t.TempDir()
	bundleDir = t.TempDir()

	sha := "ec78c0f95fbe478f6e7a8f70c2b51ad937d6fa02"
	snapDir := filepath.Join(repos, "kubernetes", "kubernetes", sha)
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	advContent := `{
		"id": "CVE-2021-3121",
		"modified": "2021-05-15T00:00:00Z",
		"affected": [{
			"package": {"name": "github.com/gonuts/binary", "ecosystem": "Go"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.1.0"}]}]
		}],
		"references": [{"type": "FIX", "url": "https://github.com/gonuts/binary/pull/123"}]
	}`
	if err := os.WriteFile(filepath.Join(advisories, "CVE-2021-3121.json"), []byte(advContent), 0o644); err != nil {
		t.Fatal(err)
	}
	tasksFile = filepath.Join(t.TempDir(), "tasks.jsonl")
	taskLine := `{"repo_url": "https://github.com/kubernetes/kubernetes", "commit_sha": "ec78c0f95fbe478f6e7a8f70c2b51ad937d6fa02", "task_id": "kubernetes-kubernetes-ec78c0f-CVE-2021-3121", "ground_truth_category": "vulnerable", "ground_truth": "exploitable", "cve_id": "CVE-2021-3121", "metadata": {"language": "go", "pr_url": "https://github.com/kubernetes/kubernetes/pull/101154"}}` + "\n"
	if err := os.WriteFile(tasksFile, []byte(taskLine), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runVexTriage([]string{
		"prepare",
		"--tasks", tasksFile,
		"--repos-dir", repos,
		"--advisories-dir", advisories,
		"--out", bundleDir,
	}); err != nil {
		t.Fatalf("prepare failed: %v", err)
	}
	return bundleDir, tasksFile
}

type fakeVexExecutor struct {
	status string
	err    error
	calls  int
}

func (f *fakeVexExecutor) Execute(_ context.Context, attempt vexTriageAttempt) (vexbench.VexTriageRun, error) {
	f.calls++
	run := attempt.Run
	run.Attempted = true
	prompt := triage.NewPromptInput("benchmark system prompt", []llm.ChatMessage{{Role: "user", Content: "case"}}, nil)
	role := vexbench.VexTriageRoleRun{
		Role:           string(triage.SessionRoleInvestigator),
		Phase:          string(triage.SessionPhaseInvestigation),
		SessionID:      "fake-session",
		RequestedModel: attempt.Freeze.Investigator.RequestedModel,
		ReturnedModel:  attempt.Freeze.Investigator.RequestedModel,
		Family:         attempt.Freeze.Investigator.Family,
		Attempts:       1,
		PromptHash:     prompt.PromptHash,
		PromptInput:    prompt,
		FinalContent:   `{"verdict":"EXPLOITABLE"}`,
		HasUsage:       true,
		Exchanges: []llm.ChatExchange{{
			RequestedModel: attempt.Freeze.Investigator.RequestedModel,
			ReturnedModel:  attempt.Freeze.Investigator.RequestedModel,
			HasUsage:       true,
			Usage:          &llm.TokenUsage{PromptTokens: ptr(11), CompletionTokens: ptr(7), TotalTokens: ptr(18)},
		}},
	}
	run.Roles = []vexbench.VexTriageRoleRun{role}
	run.PromptHash = prompt.PromptHash
	run.PromptInput = prompt
	run.Model.ReturnedModel = attempt.Freeze.Investigator.RequestedModel
	run.Outcome = "DECIDED"
	run.Verdict = "EXPLOITABLE"
	run.Action = "KEEP_OPEN"
	run.Authority = "SHADOW"
	switch f.status {
	case vexbench.StatusExecuted:
		run.Status = vexbench.StatusExecuted
		run.Executed = true
		return run, nil
	case vexbench.StatusUnavailable:
		run.Status = vexbench.StatusUnavailable
		run.Error = "missing exact input"
		return run, errors.New("missing exact input")
	default:
		run.Status = vexbench.StatusFailed
		run.Error = "provider failed"
		run.ErrorClass = triage.ErrClassProvider
		return run, errors.New("provider failed")
	}
}

func ptr(v int64) *int64 { return &v }

func withFakeVexExecutor(t *testing.T, status string) *fakeVexExecutor {
	t.Helper()
	fake := &fakeVexExecutor{status: status}
	previous := vexTriageExecutorFor
	vexTriageExecutorFor = func(vexTriageExecConfig) (vexTriageExecutor, error) { return fake, nil }
	t.Cleanup(func() { vexTriageExecutorFor = previous })
	return fake
}

func captureVexStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	out, readErr := io.ReadAll(r)
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(out), runErr
}

func executeArgs(bundleDir, outDir string, extra ...string) []string {
	args := []string{
		"execute",
		"--bundle", bundleDir,
		"--out", outDir,
		"--authorize-execution",
		"--model", "investigator-model",
		"--investigator-family", "family-a",
		"--reviewer-model", "reviewer-model",
		"--reviewer-family", "family-b",
	}
	return append(args, extra...)
}

func findRuns(t *testing.T, outDir string) []vexbench.VexTriageRun {
	t.Helper()
	var runs []vexbench.VexTriageRun
	attempts := filepath.Join(outDir, "attempts")
	entries, err := os.ReadDir(attempts)
	if err != nil {
		t.Fatalf("read attempts: %v", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(attempts, entry.Name(), "vex-triage-run.json")
		run, err := vexbench.LoadRun(path)
		if err != nil {
			t.Fatalf("load run %s: %v", path, err)
		}
		runs = append(runs, run)
	}
	return runs
}

func TestVexTriagePrepareCLI(t *testing.T) {
	bundleDir, _ := setupVexBenchmarkCLI(t)

	entries, err := os.ReadDir(bundleDir)
	if err != nil {
		t.Fatal(err)
	}
	var hasCases bool
	for _, entry := range entries {
		if entry.Name() == "cases" && entry.IsDir() {
			hasCases = true
		}
		if strings.HasPrefix(entry.Name(), "vex-") {
			t.Fatalf("prepared case leaked to bundle root: %s", entry.Name())
		}
	}
	if !hasCases {
		t.Fatal("cases/ directory missing")
	}
	joinsFile := vexbench.ControlJoinsPath(bundleDir)
	joinsData, err := os.ReadFile(joinsFile)
	if err != nil {
		t.Fatalf("control joins missing: %v", err)
	}
	if !strings.Contains(string(joinsData), "kubernetes-kubernetes-ec78c0f-CVE-2021-3121") {
		t.Fatal("control joins must hold the TaskID mapping")
	}
	if _, err := os.Stat(filepath.Join(bundleDir, "prepared-cases-manifest.json")); err != nil {
		t.Fatalf("manifest missing: %v", err)
	}
	caseEntries, err := os.ReadDir(vexbench.CasesDir(bundleDir))
	if err != nil {
		t.Fatal(err)
	}
	if len(caseEntries) != 1 || !strings.HasPrefix(caseEntries[0].Name(), "vex-") {
		t.Fatalf("expected exactly one opaque case dir, got %v", caseEntries)
	}
	caseData, err := os.ReadFile(filepath.Join(vexbench.CasesDir(bundleDir), caseEntries[0].Name(), "prepared-case.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"ground_truth", "exploitable", "vulnerable", "pull/101154", "kubernetes-kubernetes-ec78c0f"} {
		if strings.Contains(string(caseData), leak) {
			t.Fatalf("prepared-case.json leaks %q", leak)
		}
	}
}

func writeProfileSelection(t *testing.T, profiles ...triage.TriageProfile) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profiles.json")
	raw, err := json.Marshal(map[string]any{
		"schema_version": profileSelectionSchemaVersion,
		"profiles":       profiles,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPrepareProfileSelectionAndDefaultAbsence(t *testing.T) {
	// Reuse the shared fixture layout but prepare each bundle separately.
	reposDir := t.TempDir()
	advisoriesDir := t.TempDir()
	sha := "ec78c0f95fbe478f6e7a8f70c2b51ad937d6fa02"
	snapDir := filepath.Join(reposDir, "kubernetes", "kubernetes", sha)
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	advisory := `{"id":"CVE-2021-3121","affected":[{"package":{"name":"github.com/gonuts/binary","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.1.0"}]}]}]}`
	if err := os.WriteFile(filepath.Join(advisoriesDir, "CVE-2021-3121.json"), []byte(advisory), 0o644); err != nil {
		t.Fatal(err)
	}
	tasksFile := filepath.Join(t.TempDir(), "tasks.jsonl")
	taskLine := `{"repo_url":"https://github.com/kubernetes/kubernetes","commit_sha":"` + sha + `","task_id":"k8s-prof","ground_truth":"exploitable","ground_truth_category":"vulnerable","cve_id":"CVE-2021-3121","metadata":{"language":"go"}}` + "\n"
	if err := os.WriteFile(tasksFile, []byte(taskLine), 0o644); err != nil {
		t.Fatal(err)
	}
	defaultProfile := triage.NewTriageProfile(triage.TriageProfile{ID: "source-default", Kind: triage.TriageProfileSource})
	diagnosticsProfile := triage.NewTriageProfile(triage.TriageProfile{
		ID: "source-diagnostics", Kind: triage.TriageProfileSource,
		ConfigurationDigest: "diagnostics-enabled",
	})
	defaultBundle := t.TempDir()
	diagnosticsBundle := t.TempDir()
	prepare := func(out, manifest, id string) {
		if err := runVexTriage([]string{
			"prepare", "--tasks", tasksFile, "--repos-dir", reposDir,
			"--advisories-dir", advisoriesDir, "--out", out,
			"--profile-manifest", manifest, "--profile", id,
		}); err != nil {
			t.Fatalf("prepare %s: %v", id, err)
		}
	}
	prepare(defaultBundle, writeProfileSelection(t, defaultProfile), "source-default")
	prepare(diagnosticsBundle, writeProfileSelection(t, diagnosticsProfile), "source-diagnostics")

	defaultCases := findPreparedCases(t, defaultBundle)
	diagnosticsCases := findPreparedCases(t, diagnosticsBundle)
	if len(defaultCases) != 1 || len(diagnosticsCases) != 1 {
		t.Fatalf("case counts = %d/%d", len(defaultCases), len(diagnosticsCases))
	}
	if defaultCases[0].ProfileDigest != defaultProfile.SHA256 ||
		diagnosticsCases[0].ProfileDigest != diagnosticsProfile.SHA256 ||
		defaultCases[0].ProfileDigest == diagnosticsCases[0].ProfileDigest {
		t.Fatalf("profile-specific bundles were not distinct: %+v vs %+v", defaultCases[0], diagnosticsCases[0])
	}
	if defaultCases[0].Investigation.RequirementBinding == nil || diagnosticsCases[0].Investigation.RequirementBinding == nil {
		t.Fatal("prepared cases carry no requirement binding")
	}

	// Omission is explicit profile absence, not a default profile.
	absentBundle := t.TempDir()
	if err := runVexTriage([]string{
		"prepare", "--tasks", tasksFile, "--repos-dir", reposDir,
		"--advisories-dir", advisoriesDir, "--out", absentBundle,
	}); err != nil {
		t.Fatal(err)
	}
	absent := findPreparedCases(t, absentBundle)
	if len(absent) != 1 || absent[0].ProfileDigest != "" ||
		absent[0].Investigation.RequirementBinding == nil ||
		!absent[0].Investigation.RequirementBinding.ProfileAbsent {
		t.Fatalf("profile absence was not explicit: %+v", absent)
	}

	// An operator cannot mark a deployment profile verified.
	verified := triage.NewTriageProfile(triage.TriageProfile{ID: "deploy", Kind: triage.TriageProfileDeployment, Verified: true})
	err := runVexTriage([]string{
		"prepare", "--tasks", tasksFile, "--repos-dir", reposDir,
		"--advisories-dir", advisoriesDir, "--out", t.TempDir(),
		"--profile-manifest", writeProfileSelection(t, verified), "--profile", "deploy",
	})
	if err == nil || !strings.Contains(err.Error(), "verified") {
		t.Fatalf("operator-verified deployment was admitted: %v", err)
	}
}

func findPreparedCases(t *testing.T, bundleDir string) []vexbench.PreparedCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(bundleDir, "prepared-cases-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []vexbench.PreparedCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func TestBenchmarkEvidenceSurfaceExposesTypedPrerequisites(t *testing.T) {
	names := benchmarkUnscopedEvidenceTools()
	have := map[string]bool{}
	for _, name := range names {
		have[name] = true
	}
	for _, required := range []string{"module_internal_reach", "find_listeners", "field_assignments"} {
		if !have[required] {
			t.Fatalf("benchmark allowlist omits %q: %v", required, names)
		}
	}
}

func TestExecuteRejectsProfileOverride(t *testing.T) {
	bundleDir := t.TempDir()
	err := runVexTriage([]string{
		"execute", "--bundle", bundleDir, "--out", t.TempDir(),
		"--authorize-execution", "--profile", "source-default",
	})
	if err == nil || !strings.Contains(err.Error(), "profile") {
		t.Fatalf("execute accepted a profile override: %v", err)
	}
}

func TestPrepareCannotExecute(t *testing.T) {
	outDir := t.TempDir()
	err := runVexTriage([]string{"prepare"})
	if err == nil {
		t.Fatal("expected error on missing required prepare flags")
	}
	if _, statErr := os.Stat(filepath.Join(outDir, "vex-triage-run.json")); !os.IsNotExist(statErr) {
		t.Fatal("prepare must not emit execution artifacts")
	}
}

func TestExecutionRequiresExplicitAuthorization(t *testing.T) {
	outDir := t.TempDir()
	bundleDir := t.TempDir()
	err := runVexTriage([]string{
		"execute",
		"--bundle", bundleDir,
		"--out", outDir,
	})
	if err == nil {
		t.Fatal("expected execute to fail without explicit run authorization flag")
	}
	if !strings.Contains(err.Error(), "explicit run authorization") && !strings.Contains(err.Error(), "authorize") {
		t.Fatalf("expected error mentioning authorization, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outDir, "attempts")); !os.IsNotExist(statErr) {
		t.Fatal("unauthorized execution must not create an attempts root")
	}
}

func TestVexTriageExecuteRealRecord(t *testing.T) {
	bundleDir, _ := setupVexBenchmarkCLI(t)
	outDir := t.TempDir()
	fake := withFakeVexExecutor(t, vexbench.StatusExecuted)

	stdout, err := captureVexStdout(t, func() error {
		return runVexTriage(executeArgs(bundleDir, outDir, "--repeats", "2"))
	})
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if fake.calls != 2 {
		t.Fatalf("expected 2 real executor calls, got %d", fake.calls)
	}
	if !strings.Contains(stdout, "Executed 2 of 2") {
		t.Fatalf("expected executed count in output, got:\n%s", stdout)
	}
	runs := findRuns(t, outDir)
	if len(runs) != 2 {
		t.Fatalf("expected 2 run records, got %d", len(runs))
	}
	for _, run := range runs {
		if err := run.Validate(); err != nil {
			t.Fatalf("invalid run record: %v", err)
		}
		if run.Status != vexbench.StatusExecuted || !run.Executed || !run.Attempted {
			t.Fatalf("record does not represent an executed attempt: %+v", run)
		}
		if len(run.Roles) != 1 || run.Roles[0].Family != "family-a" {
			t.Fatalf("missing role-specific provenance: %+v", run.Roles)
		}
		if run.TotalTokens == nil || *run.TotalTokens != 18 {
			t.Fatalf("usage not aggregated: %v", run.TotalTokens)
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, "freeze.json")); err != nil {
		t.Fatalf("freeze pins missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "attempts", runs[0].AttemptKey, "input", "prepared-case.json")); err != nil {
		t.Fatalf("isolated per-case input missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "attempts", runs[0].AttemptKey, "input", "control-joins.json")); !os.IsNotExist(err) {
		t.Fatal("control joins must not be materialized into the agent root")
	}
}

func TestVexTriageExecuteRefusesOverwrite(t *testing.T) {
	bundleDir, _ := setupVexBenchmarkCLI(t)
	outDir := t.TempDir()
	withFakeVexExecutor(t, vexbench.StatusExecuted)
	if err := runVexTriage(executeArgs(bundleDir, outDir)); err != nil {
		t.Fatalf("first execute: %v", err)
	}
	runs := findRuns(t, outDir)
	if len(runs) != 1 {
		t.Fatalf("expected one run, got %d", len(runs))
	}
	recordPath := filepath.Join(outDir, "attempts", runs[0].AttemptKey, "vex-triage-run.json")
	before, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	_, secondErr := captureVexStdout(t, func() error {
		return runVexTriage(executeArgs(bundleDir, outDir))
	})
	if secondErr == nil || !strings.Contains(secondErr.Error(), "refusing to overwrite") {
		t.Fatalf("expected duplicate attempt refusal, got %v", secondErr)
	}
	after, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("duplicate execution overwrote the existing record")
	}
}

func TestVexTriageExecuteCaseFilter(t *testing.T) {
	bundleDir, _ := setupVexBenchmarkCLI(t)
	outDir := t.TempDir()
	withFakeVexExecutor(t, vexbench.StatusExecuted)

	if _, err := captureVexStdout(t, func() error {
		return runVexTriage(executeArgs(bundleDir, outDir, "--case", "does-not-exist"))
	}); err == nil || !strings.Contains(err.Error(), "no matching cases") {
		t.Fatalf("expected no-matching-cases error, got %v", err)
	}

	// A control-plane task ID is accepted as a filter without being exposed
	// to the agent case root.
	if _, err := captureVexStdout(t, func() error {
		return runVexTriage(executeArgs(bundleDir, outDir, "--case", "kubernetes-kubernetes-ec78c0f-CVE-2021-3121"))
	}); err != nil {
		t.Fatalf("task-ID filter execute: %v", err)
	}
	runs := findRuns(t, outDir)
	if len(runs) != 1 {
		t.Fatalf("expected one filtered attempt, got %d", len(runs))
	}
}

func TestVexTriageExecuteNeverPrintsExecutedForMetadataOnly(t *testing.T) {
	bundleDir, _ := setupVexBenchmarkCLI(t)
	outDir := t.TempDir()
	withFakeVexExecutor(t, vexbench.StatusFailed)

	stdout, err := captureVexStdout(t, func() error {
		return runVexTriage(executeArgs(bundleDir, outDir))
	})
	if err == nil {
		t.Fatal("expected failed attempt to return an error")
	}
	if strings.Contains(stdout, "Executed 1") {
		t.Fatalf("failed attempt printed as executed:\n%s", stdout)
	}
	if !strings.Contains(stdout, "executed=0") {
		t.Fatalf("expected explicit zero-executed line, got:\n%s", stdout)
	}
	runs := findRuns(t, outDir)
	if len(runs) != 1 || runs[0].Status != vexbench.StatusFailed || runs[0].Executed {
		t.Fatalf("failed run record is wrong: %+v", runs)
	}
}

func TestVexTriageExecuteFreezeRefusesChangedPins(t *testing.T) {
	bundleDir, _ := setupVexBenchmarkCLI(t)
	outDir := t.TempDir()
	withFakeVexExecutor(t, vexbench.StatusExecuted)
	if err := runVexTriage(executeArgs(bundleDir, outDir)); err != nil {
		t.Fatalf("first execute: %v", err)
	}
	changed := executeArgs(bundleDir, outDir, "--model", "different-investigator")
	_, err := captureVexStdout(t, func() error { return runVexTriage(changed) })
	if err == nil || !strings.Contains(err.Error(), "already fixed") {
		t.Fatalf("expected freeze pin refusal, got %v", err)
	}
}

func TestVexTriageScoreCLI(t *testing.T) {
	outDir := t.TempDir()
	bundleDir := t.TempDir()
	runsDir := t.TempDir()
	manifestFile := filepath.Join(bundleDir, "prepared-cases-manifest.json")
	if err := os.WriteFile(manifestFile, []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := runVexTriage([]string{
		"score",
		"--bundle", bundleDir,
		"--runs", runsDir,
		"--out", outDir,
	})
	if err != nil {
		t.Fatalf("expected score CLI to succeed on valid manifest: %v", err)
	}
	scorePath := filepath.Join(outDir, "triage-score.json")
	if _, err := os.Stat(scorePath); err != nil {
		t.Fatalf("triage-score.json was not created: %v", err)
	}
}

func TestVexTriageExecuteManifestCaseIsReadByRealCasePath(t *testing.T) {
	// Guard the layout contract: the manifest points at the per-case file the
	// executor reads, and that file carries no label/control data.
	bundleDir, _ := setupVexBenchmarkCLI(t)
	data, err := os.ReadFile(filepath.Join(bundleDir, "prepared-cases-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []vexbench.PreparedCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 {
		t.Fatalf("expected one prepared case, got %d", len(cases))
	}
	if _, err := os.Stat(vexbench.CasePath(bundleDir, cases[0].FindingID)); err != nil {
		t.Fatalf("manifest case path missing: %v", err)
	}
}

// TestTriageScoreWiringFromSavedRun verifies the score command populates the
// v5 score from actual saved run/package artifacts, not just the manifest.
func TestTriageScoreWiringFromSavedRun(t *testing.T) {
	bundleDir := t.TempDir()
	runsDir := t.TempDir()
	outDir := t.TempDir()
	manifest := []vexbench.PreparedCase{{FindingID: "f-wire", CVEID: "CVE-WIRE"}}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "prepared-cases-manifest.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	attemptDir := filepath.Join(runsDir, "attempts", "attempt-wire")
	runDir := filepath.Join(attemptDir, "run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	run := vexbench.VexTriageRun{
		SchemaVersion:       vexbench.VexTriageRunSchemaVersion,
		AttemptKey:          "attempt-wire",
		FindingID:           "f-wire",
		Arm:                 vexbench.ArmFull,
		Repeat:              1,
		ToolRegistryVersion: "triage-readonly-tools/1",
		Model:               vexbench.ModelPin{RequestedModel: "investigator", Family: "family-a"},
		Authorized:          true,
		Attempted:           true,
		Status:              vexbench.StatusFailed,
		RunDir:              "run",
		ErrorClass:          triage.ErrClassInternal,
	}
	if err := run.Save(filepath.Join(attemptDir, "vex-triage-run.json")); err != nil {
		t.Fatal(err)
	}
	pkg := triage.AgentDecisionPackage{
		SchemaVersion: triage.DecisionPackageV5SchemaVersion,
		RunID:         "run-wire",
		FindingID:     "f-wire",
		ExecutionMode: "benchmark",
		DecisionMode:  triage.DecisionModeAgentAuto,
		Resolution: triage.FinalResolution{
			SchemaVersion: triage.FinalResolutionSchemaVersion,
			DecisionMode:  triage.DecisionModeAgentAuto,
			Outcome:       triage.ResolutionOutcomeFailed,
			Action:        triage.ResolutionActionKeepOpen,
			Authority:     triage.ResolutionAuthorityNone,
			ReasonCodes:   []string{triage.ReasonTechnicalFailure},
		},
	}
	if err := pkg.Validate(); err != nil {
		t.Fatalf("fixture package invalid: %v", err)
	}
	decisionData, err := json.Marshal(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "decision.json"), decisionData, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runVexTriage([]string{"score", "--bundle", bundleDir, "--runs", runsDir, "--out", outDir}); err != nil {
		t.Fatalf("score: %v", err)
	}
	scoreData, err := os.ReadFile(filepath.Join(outDir, "triage-score.json"))
	if err != nil {
		t.Fatal(err)
	}
	var score vexbench.TriageScore
	if err := json.Unmarshal(scoreData, &score); err != nil {
		t.Fatal(err)
	}
	if len(score.AgentAuto.PerCase) != 1 {
		t.Fatalf("per-case ledger rows = %d", len(score.AgentAuto.PerCase))
	}
	row := score.AgentAuto.PerCase[0]
	if row.Evaluation.FindingID != "f-wire" || !row.Evaluation.TechnicalFailure || row.Evaluation.PackagePresent == false {
		t.Fatalf("wired evaluation = %+v", row.Evaluation)
	}
	if !row.Package || row.Evaluation.Coverage.ExpectedJudgment != triage.ComparisonUnassessed {
		t.Fatalf("wired package/coverage = %+v / %+v", row, row.Evaluation.Coverage)
	}
	if score.AgentAuto.Coverage.MissingGroundTruth != 1 {
		t.Fatalf("missing ground truth = %+v", score.AgentAuto.Coverage)
	}
	if score.ReleaseGates.AllPass {
		t.Fatal("release gates passed on a failed attempt with no ground truth")
	}
	if _, err := os.Stat(filepath.Join(outDir, "agent-metrics.json")); err != nil {
		t.Fatalf("agent metrics not written: %v", err)
	}
}
