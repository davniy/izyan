package triage

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
)

// TestEchoLibraryRootInventory binds and admits the shipped middleware
// package as a library/API root. It is fixture-backed and skips when the
// pinned checkout is unavailable.
func TestLibraryScopeUsesSourceTarget(t *testing.T) {
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	scope := affected.ReleasePackageScope{
		Kind: affected.ReleaseScopeKindLibraryRoot, Target: target,
		ModuleRoot: ".", Entrypoint: "./middleware",
	}
	profileValue := NewTriageProfile(TriageProfile{ID: "echo-library", Kind: TriageProfileSource})
	profile := &profileValue
	s0 := Stage0Result{
		Input:         FindingInput{Finding: Finding{Vulnerability: Vulnerability{IDs: []string{"CVE-test"}}}},
		Snapshot:      SnapshotManifest{ContentHash: "snapshot"},
		Investigation: InvestigationInputs{ReleaseScope: &scope, Profile: profile},
	}
	got := RequestedRequirementTarget(s0)
	if got == nil || got.Kind != TriageTargetSourceSnapshot {
		t.Fatalf("library target = %+v, want SOURCE_SNAPSHOT", got)
	}
	if got.Entrypoint != scope.Entrypoint || got.ModuleRoot != scope.ModuleRoot || got.RecipeRef != "" {
		t.Fatalf("library target lost exact root or gained a recipe: %+v", got)
	}
	if got.Build == nil || hashCanonical(*got.Build) != hashCanonical(target) {
		t.Fatalf("library target build = %+v", got.Build)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("library target does not validate: %v", err)
	}
}

func TestEchoLibraryRootInventory(t *testing.T) {
	fixture := requireTriageFixture(t, "echo")
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	scope := affected.ReleasePackageScope{
		Kind: affected.ReleaseScopeKindLibraryRoot, Target: target,
		ModuleRoot: ".", Entrypoint: "./middleware",
	}
	snapshot := domain.ProductSnapshot{
		Repository: fixture.Root, Commit: fixture.CommitSHA, ContentHash: fixture.ContentSHA256,
		GoVersion: fixture.Toolchain, GOOS: target.GOOS, GOARCH: target.GOARCH,
		CGOEnabled: target.CGOEnabled, Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	binding, err := affected.BindReleasePackageScope(fixture.Root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind Echo library root: %v", err)
	}
	if binding.RootImportPath != "github.com/labstack/echo/v4/middleware" {
		t.Fatalf("root import path = %q", binding.RootImportPath)
	}
	ctx, cancel := context.WithTimeout(t.Context(), fixtureCallTimeout)
	defer cancel()
	measurement := affected.MeasureEntrypointPackageInventory(ctx, affected.ExecGoTool{}, fixture.Root, snapshot, binding)
	if !measurement.Run.Completed || !measurement.Run.Complete {
		t.Fatalf("library inventory did not complete: %+v", measurement.Run)
	}
	inventory, err := measurement.AdmitLibraryRoot(binding)
	if err != nil {
		t.Fatalf("admit Echo library root: %v", err)
	}
	var roots int
	for _, pkg := range inventory.Packages {
		if pkg.ImportPath == binding.RootImportPath {
			roots++
			if pkg.Name != "middleware" {
				t.Fatalf("library root package name = %q", pkg.Name)
			}
		}
	}
	if roots != 1 {
		t.Fatalf("library root occurrences = %d", roots)
	}
	if _, err := measurement.AdmitEntrypoint(binding); err == nil {
		t.Fatal("release admission accepted a library-root measurement")
	}
	moduleDir := filepath.Join(fixture.Root, filepath.FromSlash(binding.Scope.ModuleRoot))
	raw, runErr := affected.ExecGoTool{}.ListEntrypointModules(ctx, moduleDir, snapshot, binding)
	selection := affected.RecordReleaseModuleSelection(raw, runErr, moduleDir, snapshot, binding)
	if _, err := selection.AdmitRelease(binding); err != nil {
		t.Fatalf("admit library selected-module stream: %v", err)
	}
	membership := measurement.ProjectRootedReleaseModuleMembership(
		binding, &selection, "github.com/dgrijalva/jwt-go/v4")
	if membership.Selection != affected.ModuleNotSelected {
		t.Fatalf("jwt-go/v4 selection = %s, want NOT_SELECTED (%+v)", membership.Selection, membership)
	}
	if membership.Linkage != affected.ModuleNotLinked {
		t.Fatalf("jwt-go/v4 linkage = %s, want NOT_LINKED (%+v)", membership.Linkage, membership)
	}
	if ok, reasons := membership.QualifiedExclusion(); !ok {
		t.Fatalf("jwt-go/v4 exclusion not qualified: %v", reasons)
	}
}
