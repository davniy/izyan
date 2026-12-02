package vexbench_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/eval/vexbench"
	"github.com/davniy/izyan/internal/productb/triage"
)

func setupTestTask(t *testing.T) (vexbench.Task, string, string) {
	repos := t.TempDir()
	advisories := t.TempDir()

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

	task := vexbench.Task{
		TaskID:              "k8s-ec78c0f-CVE-2021-3121",
		RepoURL:             "https://github.com/kubernetes/kubernetes",
		CommitSHA:           sha,
		CVEID:               "CVE-2021-3121",
		GroundTruth:         "exploitable",
		GroundTruthCategory: "vulnerable",
		Language:            "go",
		PRURL:               "https://github.com/kubernetes/kubernetes/pull/101154",
	}

	return task, repos, advisories
}

func TestPreparePersistsProfileAndRequirementBinding(t *testing.T) {
	task, repos, advisories := setupTestTask(t)
	bundleDir := t.TempDir()
	profile := triage.NewTriageProfile(triage.TriageProfile{
		ID: "source-default", Kind: triage.TriageProfileSource, Source: "operator-declared",
	})
	prep, err := task.PrepareTriageCase(repos, advisories, vexbench.CasesDir(bundleDir), vexbench.PrepareTriageOptions{
		ProfileID: "source-default",
		Investigation: triage.InvestigationInputs{
			Profile: &profile,
		},
	})
	if err != nil {
		t.Fatalf("prepare failed: %v", err)
	}
	if prep.ProfileDigest != profile.SHA256 {
		t.Fatalf("profile digest = %q", prep.ProfileDigest)
	}
	if prep.Investigation.RequirementBinding == nil {
		t.Fatal("prepared case carries no requirement binding")
	}
	binding := prep.Investigation.RequirementBinding
	if binding.ProfileAbsent || binding.ProfileDigest != profile.SHA256 {
		t.Fatalf("binding profile = %+v", binding)
	}
	if len(binding.Requirements) != 0 {
		t.Fatalf("module-only advisory invented requirements: %+v", binding.Requirements)
	}
	if len(binding.Entries) != 1 || binding.Entries[0].AffectedEntry != "affected[0]" || len(binding.Entries[0].Residual) == 0 {
		t.Fatalf("module-only advisory lost its open affected-entry obligation: %+v", binding.Entries)
	}
	caseDir := filepath.Dir(vexbench.CasePath(bundleDir, prep.FindingID))
	if _, err := os.Stat(filepath.Join(caseDir, "investigation-inputs.json")); err != nil {
		t.Fatalf("case carries no investigation projection: %v", err)
	}
	if _, err := os.Stat(filepath.Join(caseDir, "materials", prep.AdvisorySHA)); err != nil {
		t.Fatalf("case carries no digest-addressed advisory: %v", err)
	}
	caseData, err := json.MarshalIndent(prep, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vexbench.CasePath(bundleDir, prep.FindingID), caseData, 0o644); err != nil {
		t.Fatal(err)
	}
	agentRoot := t.TempDir()
	if _, inputDir, err := vexbench.MaterializeCaseInput(bundleDir, prep.FindingID, agentRoot); err != nil {
		t.Fatalf("materialize: %v", err)
	} else {
		archived, err := triage.ReadInvestigationInputs(inputDir)
		if err != nil {
			t.Fatalf("read isolated inputs: %v", err)
		}
		if archived.RequirementBinding == nil || archived.RequirementBinding.Hash != binding.Hash {
			t.Fatalf("isolated archive lost the binding: %+v", archived.RequirementBinding)
		}
	}
}

func TestPrepareProfileSelectionIsStrictAndMayBeAbsent(t *testing.T) {
	task, repos, advisories := setupTestTask(t)
	profile := triage.NewTriageProfile(triage.TriageProfile{
		ID: "selected", Kind: triage.TriageProfileSource,
	})
	cases := map[string]vexbench.PrepareTriageOptions{
		"missing definition": {ProfileID: "selected"},
		"mismatched id":      {ProfileID: "other", Investigation: triage.InvestigationInputs{Profile: &profile}},
		"definition without selection": {
			Investigation: triage.InvestigationInputs{Profile: &profile},
		},
		"verified deployment": {
			ProfileID: "selected",
			Investigation: triage.InvestigationInputs{Profile: func() *triage.TriageProfile {
				p := triage.NewTriageProfile(triage.TriageProfile{ID: "selected", Kind: triage.TriageProfileDeployment, Verified: true})
				return &p
			}()},
		},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := task.PrepareTriageCase(repos, advisories, t.TempDir(), opts); err == nil {
				t.Fatalf("%s was admitted", name)
			}
		})
	}

	// Omission is explicit absence, not vendor defaults.
	prep, err := task.PrepareTriageCase(repos, advisories, t.TempDir(), vexbench.PrepareTriageOptions{})
	if err != nil {
		t.Fatalf("profile-absent prepare failed: %v", err)
	}
	if prep.ProfileDigest != "" || prep.Investigation.RequirementBinding == nil ||
		!prep.Investigation.RequirementBinding.ProfileAbsent {
		t.Fatalf("absent profile was not explicit: %+v", prep.Investigation.RequirementBinding)
	}
}

func TestPreparedCaseHasNoLabelFields(t *testing.T) {
	task, repos, advisories := setupTestTask(t)
	bundleDir := t.TempDir()

	prep, err := task.PrepareTriageCase(repos, advisories, bundleDir, vexbench.PrepareTriageOptions{})
	if err != nil {
		t.Fatalf("prepare failed: %v", err)
	}

	raw, err := json.Marshal(prep)
	if err != nil {
		t.Fatal(err)
	}
	rawStr := string(raw)

	for _, forbidden := range []string{
		"ground_truth",
		"exploitable",
		"vulnerable",
		"pull/101154",
		"k8s-ec78c0f-CVE-2021-3121",
	} {
		if strings.Contains(rawStr, forbidden) {
			t.Fatalf("prepared case bundle leaked label/task info: contains %q in JSON: %s", forbidden, rawStr)
		}
	}
}

func TestTaskIDCannotLeakThroughFindingID(t *testing.T) {
	task, repos, advisories := setupTestTask(t)
	bundleDir := t.TempDir()

	prep, err := task.PrepareTriageCase(repos, advisories, bundleDir, vexbench.PrepareTriageOptions{})
	if err != nil {
		t.Fatalf("prepare failed: %v", err)
	}

	if prep.FindingID == task.TaskID || strings.Contains(prep.FindingID, "k8s") {
		t.Fatalf("finding ID %q must be opaque and not leak task ID %q", prep.FindingID, task.TaskID)
	}
	if !strings.HasPrefix(prep.FindingID, "vex-") {
		t.Fatalf("expected finding ID prefix vex-, got %q", prep.FindingID)
	}
}

func TestPreparedInputsMatchAcrossProducts(t *testing.T) {
	task, repos, advisories := setupTestTask(t)
	bundleDir := t.TempDir()
	target := &domain.ProductTarget{
		GOOS:   "linux",
		GOARCH: "amd64",
		Source: domain.ProductTargetSourceOperatorDeclared,
		Scope:  domain.ProductTargetScopeOperator,
	}

	prep, err := task.PrepareTriageCase(repos, advisories, bundleDir, vexbench.PrepareTriageOptions{BuildTarget: target})
	if err != nil {
		t.Fatalf("prepare failed: %v", err)
	}

	// Product A and Product B see identical source snapshot and commit
	if prep.ProductAInput.RepoPath != prep.RepoPath {
		t.Fatalf("product A repo path mismatch: got %q want %q", prep.ProductAInput.RepoPath, prep.RepoPath)
	}
	if prep.ProductBInput.Finding.Target.Repository != prep.RepoPath {
		t.Fatalf("product B repo path mismatch: got %q want %q", prep.ProductBInput.Finding.Target.Repository, prep.RepoPath)
	}
	if prep.ProductAInput.CommitSHA != prep.CommitSHA {
		t.Fatalf("product A commit mismatch: got %q want %q", prep.ProductAInput.CommitSHA, prep.CommitSHA)
	}
	if prep.ProductBInput.Finding.Target.Revision != prep.CommitSHA {
		t.Fatalf("product B revision mismatch: got %q want %q", prep.ProductBInput.Finding.Target.Revision, prep.CommitSHA)
	}

	// Advisory digests match
	if len(prep.Investigation.Records) != 1 {
		t.Fatalf("expected 1 captured record, got %d", len(prep.Investigation.Records))
	}
	if prep.Investigation.Records[0].SHA256 != prep.AdvisorySHA {
		t.Fatalf("investigation record SHA mismatch: %q vs %q", prep.Investigation.Records[0].SHA256, prep.AdvisorySHA)
	}
}

func TestPartialAdvisoryStillPreparesForProductB(t *testing.T) {
	repos := t.TempDir()
	advisories := t.TempDir()

	sha := "fdacff08d1a56b0398bcd5d0f7b39e415fd10c09"
	snapDir := filepath.Join(repos, "labstack", "echo", sha)
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// An advisory that is Partial (one Go entry usable, another without valid range)
	advContent := `{
		"id": "CVE-2020-26160",
		"modified": "2020-10-01T00:00:00Z",
		"affected": [
			{
				"package": {"name": "github.com/dgrijalva/jwt-go", "ecosystem": "Go"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.2.1"}]}]
			},
			{
				"package": {"name": "github.com/labstack/echo", "ecosystem": "Go"},
				"ranges": []
			}
		]
	}`
	if err := os.WriteFile(filepath.Join(advisories, "CVE-2020-26160.json"), []byte(advContent), 0o644); err != nil {
		t.Fatal(err)
	}

	task := vexbench.Task{
		TaskID:    "echo-fdacff0-CVE-2020-26160",
		RepoURL:   "https://github.com/labstack/echo",
		CommitSHA: sha,
		CVEID:     "CVE-2020-26160",
	}

	bundleDir := t.TempDir()
	prep, err := task.PrepareTriageCase(repos, advisories, bundleDir, vexbench.PrepareTriageOptions{})
	if err != nil {
		t.Fatalf("partial advisory must prepare successfully for Product B: %v", err)
	}
	if len(prep.Investigation.Records) == 0 {
		t.Fatal("expected captured record in investigation inputs")
	}
	if !prep.Investigation.Records[0].Partial {
		t.Fatal("expected record to be marked Partial")
	}
}

func TestPreparedCaseRejectsSnapshotDrift(t *testing.T) {
	task, repos, advisories := setupTestTask(t)
	bundleDir := t.TempDir()

	prep, err := task.PrepareTriageCase(repos, advisories, bundleDir, vexbench.PrepareTriageOptions{})
	if err != nil {
		t.Fatalf("prepare failed: %v", err)
	}

	if err := prep.VerifySnapshotDrift(); err != nil {
		t.Fatalf("initial verification should succeed: %v", err)
	}

	// Mutate snapshot file
	mainFile := filepath.Join(prep.RepoPath, "main.go")
	if err := os.WriteFile(mainFile, []byte("package modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := prep.VerifySnapshotDrift(); err == nil {
		t.Fatal("expected drift verification failure after snapshot modification")
	} else if !strings.Contains(err.Error(), "drift") {
		t.Fatalf("expected error mentioning drift, got %v", err)
	}
}

func TestPreparedCaseBlindingAndIsolation(t *testing.T) {
	task, repos, advisories := setupTestTask(t)
	bundleDir := t.TempDir()
	casesDir := vexbench.CasesDir(bundleDir)

	prep, err := task.PrepareTriageCase(repos, advisories, casesDir, vexbench.PrepareTriageOptions{})
	if err != nil {
		t.Fatalf("prepare failed: %v", err)
	}
	data, err := json.MarshalIndent(prep, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	casePath := vexbench.CasePath(bundleDir, prep.FindingID)
	if err := os.MkdirAll(filepath.Dir(casePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(casePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := vexbench.WriteControlJoins(bundleDir, []vexbench.ControlJoin{task.ControlJoin()}); err != nil {
		t.Fatalf("write control joins: %v", err)
	}
	// Control-plane sentinels exist outside the agent root.
	gtPath := filepath.Join(bundleDir, "ground-truth.json")
	if err := os.WriteFile(gtPath, []byte(`{"ground_truth":"exploitable","task_id":"`+task.TaskID+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	neighborDir := filepath.Join(casesDir, "vex-neighbor")
	if err := os.MkdirAll(neighborDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(neighborDir, "prepared-case.json"), []byte(`{"finding_id":"vex-neighbor"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(neighborDir, "neighbor-transcript.json"), []byte(`{"task_id":"neighbor"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	agentRoot := filepath.Join(t.TempDir(), "attempt")
	materialized, inputDir, err := vexbench.MaterializeCaseInput(bundleDir, prep.FindingID, agentRoot)
	if err != nil {
		t.Fatalf("materialize isolated input: %v", err)
	}
	if materialized.FindingID != prep.FindingID {
		t.Fatalf("materialized wrong case: %s", materialized.FindingID)
	}
	if _, err := os.Stat(filepath.Join(inputDir, "prepared-case.json")); err != nil {
		t.Fatalf("prepared-case.json missing from agent input: %v", err)
	}
	if err := vexbench.ValidateAgentCaseRoot(agentRoot); err != nil {
		t.Fatalf("clean agent root rejected: %v", err)
	}
	// No control joins, GT, task IDs or neighboring cases are copied.
	for _, leaked := range []string{"control-joins.json", "ground-truth.json", "neighbor-transcript.json"} {
		if _, err := os.Stat(filepath.Join(agentRoot, leaked)); !os.IsNotExist(err) {
			t.Fatalf("agent root leaked %s", leaked)
		}
	}
	if err := vexbench.EnsureOutside(agentRoot, bundleDir); err != nil {
		t.Fatalf("disjoint agent root rejected: %v", err)
	}
	if err := vexbench.EnsureOutside(filepath.Join(casesDir, prep.FindingID), bundleDir); err == nil {
		t.Fatal("expected case dir inside bundle to be rejected as an agent root")
	}
	nestedBundle := filepath.Join(agentRoot, "nested-bundle")
	if err := os.MkdirAll(nestedBundle, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := vexbench.EnsureOutside(agentRoot, nestedBundle); err == nil {
		t.Fatal("expected bundle inside agent root to be rejected")
	}
	_ = os.Remove(nestedBundle)

	// Sentinels injected into the agent root are rejected before execution.
	injected := filepath.Join(agentRoot, "ground-truth-sentinel.json")
	if err := os.WriteFile(injected, []byte(`{"ground_truth":"exploitable"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := vexbench.ValidateAgentCaseRoot(agentRoot); err == nil {
		t.Fatal("expected GT sentinel in agent root to be rejected")
	}
	if err := os.Remove(injected); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentRoot, "control-joins.json"), []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := vexbench.ValidateAgentCaseRoot(agentRoot); err == nil {
		t.Fatal("expected control-joins sentinel in agent root to be rejected")
	}
	if err := os.Remove(filepath.Join(agentRoot, "control-joins.json")); err != nil {
		t.Fatal(err)
	}

	// A symlink escaping the agent root is rejected.
	escape := filepath.Join(agentRoot, "escape-link")
	if err := os.Symlink(gtPath, escape); err == nil {
		if err := vexbench.ValidateAgentCaseRoot(agentRoot); err == nil {
			t.Fatal("expected escaping symlink to be rejected")
		}
	} else if !strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
		// Some filesystems do not allow symlinks; skip only that case.
		if err := os.Remove(escape); err == nil {
			_ = err
		}
	}
}

func TestPreparedCaseIsolationRejectsLabelKeys(t *testing.T) {
	bundleDir := t.TempDir()
	casesDir := vexbench.CasesDir(bundleDir)
	findingID := "vex-labeled"
	if err := os.MkdirAll(casesDir+"/"+findingID, 0o755); err != nil {
		t.Fatal(err)
	}
	labeled := `{"schema_version":"prepared-case.v1","finding_id":"vex-labeled","ground_truth":"exploitable"}`
	if err := os.WriteFile(vexbench.CasePath(bundleDir, findingID), []byte(labeled), 0o644); err != nil {
		t.Fatal(err)
	}
	agentRoot := filepath.Join(t.TempDir(), "attempt")
	if _, _, err := vexbench.MaterializeCaseInput(bundleDir, findingID, agentRoot); err == nil {
		t.Fatal("expected labeled prepared case to be refused")
	}
}
