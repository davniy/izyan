package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/productb/claimshape"
	triage "github.com/davniy/izyan/internal/productb/triage"
)

const (
	releaseClosurePackage = "golang.org/x/net/html"
	releaseClosureRoot    = "example.com/release/cmd/app"
)

func releaseClosureFixture(t *testing.T) (domain.ProductSnapshot, affected.ReleasePackageScopeBinding) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/release\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "cmd", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cmd", "app", "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipe := []byte("version: 2\nbuilds:\n  - id: release\n    main: ./cmd/app\n")
	if err := os.WriteFile(filepath.Join(root, ".goreleaser.yml"), recipe, 0o644); err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256(recipe)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"}, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "abc123", ContentHash: "content-hash",
		GoVersion: "go version go1.26.1 linux/amd64", GoModDirective: "1.23.1",
		GOOS: target.GOOS, GOARCH: target.GOARCH, BuildTags: target.BuildTags,
		CGOEnabled: target.CGOEnabled, Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "release",
		ModuleRoot: ".", Entrypoint: "./cmd/app",
	}
	binding, err := affected.BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot, binding
}

func releaseClosureRaw(includeHTML bool, runErr error, snapshot domain.ProductSnapshot, binding affected.ReleasePackageScopeBinding, mutate func(*affected.PackageInventoryMeasurement)) affected.PackageInventoryMeasurement {
	root := `{"ImportPath":"` + releaseClosureRoot + `","Name":"main"`
	if includeHTML {
		root += `,"Imports":["golang.org/x/net/html"],"Deps":["golang.org/x/net/html"]`
	}
	root += "}"
	raw := []byte(root + "\n")
	if includeHTML {
		raw = append(raw, []byte(`{"ImportPath":"golang.org/x/net/html","Name":"html","DepOnly":true,"Module":{"Path":"golang.org/x/net"}}`+"\n")...)
	}
	m := affected.RecordEntrypointPackageInventory(raw, runErr, snapshot, binding)
	if mutate != nil {
		mutate(&m)
	}
	return m
}

func releaseClosureObservation(t *testing.T, snapshot domain.ProductSnapshot, binding affected.ReleasePackageScopeBinding, m affected.PackageInventoryMeasurement, status string, complete bool) (triage.RecordedObservation, triage.EvidenceRef) {
	t.Helper()
	payload := map[string]any{
		"tool": "package-inventory", "fact": "release closure", "scope": "release entrypoint",
		"completeness": "COMPLETE", "tool_status": "OK",
		"data": map[string]any{
			"scope":             "release_entrypoint",
			"scope_hash":        binding.ScopeHash,
			"root_import_path":  binding.RootImportPath,
			"entrypoint":        binding.Scope.Entrypoint,
			"module_root":       binding.Scope.ModuleRoot,
			"recipe_ref":        binding.Scope.RecipeRef,
			"recipe_sha256":     binding.Scope.RecipeSHA256,
			"recipe_build_id":   binding.Scope.RecipeBuildID,
			"closure_complete":  complete,
			"affected_packages": []map[string]string{{"import_path": releaseClosurePackage, "status": status}},
			"inventory_ref":     m.RawReference,
			"binding":           binding,
			"inventory":         m,
			"import_closure": map[string]any{
				"hash": m.RawSHA256, "scope_hash": binding.ScopeHash, "complete": complete,
			},
		},
		"scope_details": map[string]any{
			"snapshot_hash": verificationSnapshot,
			"build_context": map[string]any{"goos": "linux", "goarch": "amd64"},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	obs := triage.RecordedObservation{
		ID: "det-closure", Tool: "package-inventory", Status: "OK",
		Completeness: evidencetools.CompletenessComplete, Payload: raw,
		DataSHA256: "sha-closure", SnapshotHash: verificationSnapshot,
		BuildContextHash: verificationBuildHash, RunID: "run-1", Attempt: 1,
	}
	if !complete {
		obs.Completeness = evidencetools.CompletenessPartial
	}
	return obs, triage.EvidenceRef{ID: "ev-closure", Kind: "observation", Locator: "obs:det-closure"}
}

func releaseClosureAssertion(t *testing.T, binding affected.ReleasePackageScopeBinding, expected triage.ClaimCheckPolarity) triage.ClaimCheckAssertion {
	t.Helper()
	return triage.ClaimCheckAssertion{
		ID: "check-closure", ClaimID: "c1",
		Predicate: string(claimshape.ShapeBuildPackageInImportClosure),
		Subject:   triage.ClaimCheckSubject{Kind: "package", Name: releaseClosurePackage},
		Parameters: map[string]string{
			"entrypoint":       binding.Scope.Entrypoint,
			"module_root":      binding.Scope.ModuleRoot,
			"recipe_ref":       binding.Scope.RecipeRef,
			"recipe_build_id":  binding.Scope.RecipeBuildID,
			"recipe_sha256":    binding.Scope.RecipeSHA256,
			"scope_hash":       binding.ScopeHash,
			"root_import_path": binding.RootImportPath,
		},
		Expected:     expected,
		Scope:        "release entrypoint " + binding.RootImportPath,
		EvidenceRefs: []string{"ev-closure"},
	}
}

func verifyReleaseClosure(t *testing.T, assertion triage.ClaimCheckAssertion, obs triage.RecordedObservation, evidence triage.EvidenceRef) triage.ClaimCheckResult {
	t.Helper()
	assessment := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{evidence}, assertion)
	report, err := AssessmentVerifier{Offline: true}.VerifyClaims(context.Background(), verifierRequest(
		verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, assessment, []triage.RecordedObservation{obs}, nil), nil, triage.SnapshotManifest{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("report invalid: %v", err)
	}
	return findCheck(t, report, triage.VerificationRoleInvestigator, assertion.ID)
}

func TestPackageImportClosureAssertionPresent(t *testing.T) {
	snapshot, binding := releaseClosureFixture(t)
	m := releaseClosureRaw(true, nil, snapshot, binding, nil)
	obs, ev := releaseClosureObservation(t, snapshot, binding, m, "present", true)

	check := verifyReleaseClosure(t, releaseClosureAssertion(t, binding, triage.ClaimCheckHolds), obs, ev)
	if check.Status != triage.ClaimCheckConfirmed || check.Observed != triage.ClaimCheckHolds {
		t.Fatalf("present HOLDS = %+v", check)
	}
	check = verifyReleaseClosure(t, releaseClosureAssertion(t, binding, triage.ClaimCheckDisproved), obs, ev)
	if check.Status != triage.ClaimCheckContradicted || check.Observed != triage.ClaimCheckHolds {
		t.Fatalf("present DISPROVED = %+v", check)
	}
}

func TestPackageImportClosureAssertionAbsentRequiresReplay(t *testing.T) {
	snapshot, binding := releaseClosureFixture(t)
	m := releaseClosureRaw(false, nil, snapshot, binding, nil)
	obs, ev := releaseClosureObservation(t, snapshot, binding, m, "absent", true)
	check := verifyReleaseClosure(t, releaseClosureAssertion(t, binding, triage.ClaimCheckDisproved), obs, ev)
	if check.Status != triage.ClaimCheckConfirmed || check.Observed != triage.ClaimCheckDisproved {
		t.Fatalf("complete absence DISPROVED = %+v", check)
	}

	// A miss on an incomplete stream is UNVERIFIED, never DISPROVED, even
	// when the summary claims absence.
	failed := releaseClosureRaw(false, errors.New("exit status 1"), snapshot, binding, nil)
	obs, ev = releaseClosureObservation(t, snapshot, binding, failed, "absent", false)
	check = verifyReleaseClosure(t, releaseClosureAssertion(t, binding, triage.ClaimCheckDisproved), obs, ev)
	if check.Status != triage.ClaimCheckUnverified || check.Observed != "" {
		t.Fatalf("incomplete absence = %+v", check)
	}
	obs, ev = releaseClosureObservation(t, snapshot, binding, failed, "unknown", false)
	check = verifyReleaseClosure(t, releaseClosureAssertion(t, binding, triage.ClaimCheckDisproved), obs, ev)
	if check.Status != triage.ClaimCheckUnverified {
		t.Fatalf("unknown miss = %+v", check)
	}
}

func TestPackageImportClosureAssertionRejectsUnboundScope(t *testing.T) {
	snapshot, binding := releaseClosureFixture(t)
	m := releaseClosureRaw(false, nil, snapshot, binding, nil)
	obs, ev := releaseClosureObservation(t, snapshot, binding, m, "absent", true)

	mutated := m
	mutated.RawStream += " "
	obs, ev = releaseClosureObservation(t, snapshot, binding, mutated, "absent", true)
	check := verifyReleaseClosure(t, releaseClosureAssertion(t, binding, triage.ClaimCheckDisproved), obs, ev)
	if check.Status != triage.ClaimCheckUnverified {
		t.Fatalf("mutated digest confirmed absence: %+v", check)
	}

	obs, ev = releaseClosureObservation(t, snapshot, binding, m, "absent", true)
	assertion := releaseClosureAssertion(t, binding, triage.ClaimCheckDisproved)
	assertion.Parameters["scope_hash"] = strings.Repeat("0", 64)
	check = verifyReleaseClosure(t, assertion, obs, ev)
	if check.Status != triage.ClaimCheckUnverified {
		t.Fatalf("wrong scope parameter confirmed absence: %+v", check)
	}
}

func TestPackageImportClosureAssertionFailedPrefixPreservesPresence(t *testing.T) {
	snapshot, binding := releaseClosureFixture(t)
	m := releaseClosureRaw(true, errors.New("exit status 1"), snapshot, binding, nil)
	obs, ev := releaseClosureObservation(t, snapshot, binding, m, "present", false)
	check := verifyReleaseClosure(t, releaseClosureAssertion(t, binding, triage.ClaimCheckHolds), obs, ev)
	if check.Status != triage.ClaimCheckConfirmed || check.Observed != triage.ClaimCheckHolds {
		t.Fatalf("failed-prefix presence = %+v", check)
	}
}
