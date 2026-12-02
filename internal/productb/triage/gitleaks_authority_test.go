package triage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
)

// TestGitleaksAuthorityCohortUsesExactStdlibBranches exercises the reviewed
// launcher-authority shape against the archived GO-2025-3563 advisory. It
// uses a synthetic release binding: the test owns the exact branch join, not
// a live gitleaks measurement.
func TestGitleaksAuthorityCohortUsesExactStdlibBranches(t *testing.T) {
	base := newLauncherAuthorityFixture(t)
	cohort := buildGitleaksCohort(t, &base.scope, &base.binding)
	assertGitleaksCohort(t, cohort)
}

// TestGitleaksReleaseScopeBindsRepoRoot binds the pinned Dockerfile selection
// to the repository-root main package and joins the real advisory authority
// to that exact release scope. It is fixture-backed and skips when the
// external checkout is unavailable.
func TestGitleaksReleaseScopeBindsRepoRoot(t *testing.T) {
	fixture := requireTriageFixture(t, "gitleaks")
	raw, err := os.ReadFile(filepath.Join("testdata", "gitleaks-release-scope.json"))
	if err != nil {
		t.Fatal(err)
	}
	var scope affected.ReleasePackageScope
	if err := json.Unmarshal(raw, &scope); err != nil {
		t.Fatal(err)
	}
	target := scope.Target
	snapshot := domain.ProductSnapshot{
		Repository: fixture.Root, Commit: fixture.CommitSHA, ContentHash: fixture.ContentSHA256,
		GoVersion: fixture.Toolchain, GOOS: target.GOOS, GOARCH: target.GOARCH,
		BuildTags: append([]string(nil), target.BuildTags...), CGOEnabled: target.CGOEnabled,
		Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	binding, err := affected.BindReleasePackageScope(fixture.Root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind Gitleaks repo-root scope: %v", err)
	}
	if binding.RootImportPath != "github.com/zricethezav/gitleaks/v8" {
		t.Fatalf("root import path = %q", binding.RootImportPath)
	}
	if binding.PackageDir != "." {
		t.Fatalf("package dir = %q, want repository root", binding.PackageDir)
	}
	args, err := affected.EntrypointListArgs(snapshot, ".")
	if err != nil {
		t.Fatalf("literal-dot argv: %v", err)
	}
	if len(args) == 0 || args[len(args)-1] != "." {
		t.Fatalf("literal-dot argv = %v", args)
	}
	cohort := buildGitleaksCohort(t, &scope, &binding)
	assertGitleaksCohort(t, cohort)
	ctx, cancel := context.WithTimeout(t.Context(), fixtureCallTimeout)
	defer cancel()
	rawInventory, err := (affected.ExecGoTool{}).ListEntrypointPackages(ctx, fixture.Root, snapshot, ".")
	if err != nil {
		t.Fatalf("Gitleaks rooted inventory: %v", err)
	}
	if int64(len(rawInventory)) <= AcquisitionMaxSourceBytes {
		t.Fatalf("Gitleaks rooted inventory shrank to %d bytes; re-evaluate the source frontier", len(rawInventory))
	}
	t.Logf("Gitleaks rooted inventory frontier: raw=%d bytes, acquisition allowance=%d", len(rawInventory), AcquisitionMaxSourceBytes)
}

func assertGitleaksCohort(t *testing.T, cohort launcherCensusCohort) {
	t.Helper()
	if len(cohort.Keys) != 2 {
		t.Fatalf("launcher keys = %+v, want two exact branches", cohort.Keys)
	}
	if len(cohort.Catalogue) != 8 {
		t.Fatalf("catalogue = %d entries, want 8 reviewed net/http launchers", len(cohort.Catalogue))
	}
	if len(cohort.RequirementHashes) != 1 {
		t.Fatalf("requirement hashes = %v", cohort.RequirementHashes)
	}
	for _, key := range cohort.Keys {
		if key.AffectedEntry != "affected[0]" || key.AffectedEntryIndex == nil || *key.AffectedEntryIndex != 0 {
			t.Fatalf("launcher key is not scoped to affected[0]: %+v", key)
		}
	}
}

// buildGitleaksCohort constructs the reviewed authority from the archived
// advisory and the exact release binding. It deliberately does not run a
// live acquisition: the cohort identity is the unit under test.
func buildGitleaksCohort(t *testing.T, scope *affected.ReleasePackageScope, releaseBinding *affected.ReleasePackageScopeBinding) launcherCensusCohort {
	t.Helper()
	advisoryRaw, err := os.ReadFile(filepath.Join("testdata", "advisories", "GO-2025-3563.json"))
	if err != nil {
		t.Fatal(err)
	}
	advisoryHash := hashBytes(advisoryRaw)
	index := 0
	structured := func(symbol, branch string) PrerequisiteRequirement {
		return PrerequisiteRequirement{
			AdvisoryDigest: advisoryHash, AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
			Branch: branch, Kind: PrerequisiteRequirementReachability,
			Subject: "net/http/internal." + symbol, Package: "net/http/internal", Symbol: symbol,
			Provenance: PrerequisiteRequirementStructured,
			Descriptor: &ReviewedRequirementDescriptor{Locator: "affected[0].ecosystem_specific.imports[0].symbols[0]"},
		}
	}
	read := structured("chunkedReader.Read", "affected[0]:net/http/internal.chunkedReader.Read")
	line := structured("readChunkLine", "affected[0]:net/http/internal.readChunkLine")
	launcher := PrerequisiteRequirement{
		AdvisoryDigest: advisoryHash, AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Branch: "default-launcher-census", Kind: PrerequisiteRequirementLauncherCensus,
		Subject: "product-listener-census", Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "gitleaks-http-role", Source: LauncherAuthorityDescriptorSource, Locator: "requirements[0]",
		},
	}
	requirements := CanonicalPrerequisiteRequirements([]PrerequisiteRequirement{read, line, launcher})
	configuration := LauncherAuthorityConfiguration{
		Mode: LauncherAuthoritySourceDefaultsOnly, SourceProfile: goanalysis.LauncherCensusSourceProfile,
	}
	catalogue := []goanalysis.LauncherSymbol{
		{Package: "net/http", Member: "Serve"},
		{Package: "net/http", Member: "ServeTLS"},
		{Package: "net/http", Member: "ListenAndServe"},
		{Package: "net/http", Member: "ListenAndServeTLS"},
		{Package: "net/http", Receiver: "Server", Pointer: true, Member: "Serve"},
		{Package: "net/http", Receiver: "Server", Pointer: true, Member: "ServeTLS"},
		{Package: "net/http", Receiver: "Server", Pointer: true, Member: "ListenAndServe"},
		{Package: "net/http", Receiver: "Server", Pointer: true, Member: "ListenAndServeTLS"},
	}
	authority := LauncherAuthority{
		SchemaVersion:         LauncherAuthoritySchema,
		ReleaseScopeHash:      releaseBinding.ScopeHash,
		ProfileID:             "gitleaks-default-source",
		PrimaryAdvisoryDigest: advisoryHash,
		Configuration:         configuration,
		Catalogue:             catalogue,
		Requirements: []LauncherAuthorityRequirement{{
			RequirementSHA256:  CanonicalPrerequisiteRequirementHash(launcher),
			AffectedEntryIndex: index,
			Subject:            launcher.effectiveSubject(),
			Branches:           []string{read.Branch, line.Branch},
		}},
	}
	raw, err := json.Marshal(authority)
	if err != nil {
		t.Fatal(err)
	}
	sha := hashBytes(raw)
	profileValue := NewTriageProfile(TriageProfile{
		ID: authority.ProfileID, Kind: TriageProfileRelease, Source: "reviewed-launcher-authority",
		ConfigurationDigest: CanonicalLauncherAuthorityConfigurationHash(configuration),
		MaterialDigest:      sha,
	})
	profile := &profileValue
	build := scope.Target
	target := &TriageTarget{
		Kind: TriageTargetReleaseBuild, SnapshotHash: releaseBinding.Build.ContentHash,
		Entrypoint: scope.Entrypoint, Build: &build, RecipeRef: scope.RecipeRef,
		RecipeSHA256: scope.RecipeSHA256, RecipeBuildID: scope.RecipeBuildID,
		ModuleRoot: scope.ModuleRoot, Source: "operator-declared",
		Profile: cloneTriageProfile(profile),
	}
	requirementBinding := &PrerequisiteRequirementBinding{
		SchemaVersion:               PrerequisiteRequirementsSchemaVersion,
		DerivationPolicy:            PrerequisiteRequirementDerivationPolicy,
		FindingID:                   "gitleaks-real-advisory",
		FindingInputHash:            "gitleaks-real-advisory-input",
		SnapshotHash:                releaseBinding.Build.ContentHash,
		RequestedTarget:             cloneTriageTarget(target),
		RequestedTargetHash:         hashCanonical(*target),
		Profile:                     cloneTriageProfile(profile),
		ProfileDigest:               profileDigestOf(profile),
		PrimaryAdvisoryDigest:       advisoryHash,
		AffectedEntryInventoryCount: 1,
		Requirements:                requirements,
		RequirementsHash:            CanonicalPrerequisiteRequirementsHash(requirements),
		Entries: []PrerequisiteEntryBinding{{
			AffectedEntry: "affected[0]", EntryIndex: 0, Module: "stdlib", Ecosystem: "Go",
			Disposition: "STRUCTURED", RequirementIndexes: requirementIndexesFor(requirements, "affected[0]"),
		}},
	}
	requirementBinding.Hash = CanonicalPrerequisiteRequirementBindingHash(*requirementBinding)
	if err := ValidatePrerequisiteRequirementBinding(*requirementBinding); err != nil {
		t.Fatalf("requirement binding: %v", err)
	}
	in := PrerequisitePlanInput{
		FindingID: requirementBinding.FindingID, SnapshotHash: requirementBinding.SnapshotHash,
		EffectiveBuildHash: "analysis-build", MeasuredBuildHash: hashCanonical(releaseBinding.Build),
		AdvisoryDigest: advisoryHash, AdvisoryRaw: advisoryRaw, AffectedEntry: "affected[0]",
		Target: target, Profile: profile, ReleaseScope: cloneReleasePackageScope(scope),
		ReleaseScopeComplete: true,
		ReleaseScopeBinding:  cloneReleasePackageScopeBinding(releaseBinding),
		RequirementBinding:   requirementBinding, Requirements: requirements,
		LauncherAuthority: &CapturedLauncherAuthority{SHA256: sha, Size: int64(len(raw)), Raw: raw},
	}
	cohort, err := deriveLauncherCensusCohort(in)
	if err != nil {
		t.Fatalf("launcher cohort: %v", err)
	}
	return cohort
}
