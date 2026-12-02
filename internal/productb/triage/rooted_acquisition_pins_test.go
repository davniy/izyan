package triage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/rootedproof"
)

// rootedOperationOptions selects the original affected entry the reviewed
// operation names and optionally makes both entries name the same declared
// operation tuple.
type rootedOperationOptions struct {
	SelectedIndex     int
	DuplicateSelector bool
	ReplacementAlias  bool
}

// rootedOperationCase builds one synthetic library-root operation case. The
// advisory always carries two original affected entries plus a package-only
// import, so sibling and package-residual derivation are both exercised.
func rootedOperationCase(t *testing.T, selectedIndex int) RootedCaseInput {
	t.Helper()
	return rootedOperationCaseWith(t, rootedOperationOptions{SelectedIndex: selectedIndex})
}

func rootedOperationCaseWith(t *testing.T, opts rootedOperationOptions) RootedCaseInput {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/release\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "middleware"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "middleware", "middleware.go"), []byte("package middleware\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	modules := []string{"example.test/dep", "example.test/dep/v2"}
	if opts.DuplicateSelector {
		modules = []string{"example.test/dep", "example.test/dep"}
	}
	advisory := []byte(`{"affected":[` +
		`{"package":{"name":"` + modules[0] + `","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"ecosystem_specific":{"imports":[{"path":"` + modules[0] + `","symbols":["Server.Serve"]},{"path":"` + modules[0] + `/extra"}]}},` +
		`{"package":{"name":"` + modules[1] + `","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"ecosystem_specific":{"imports":[{"path":"` + modules[1] + `","symbols":["Server.Serve"]}]}}` +
		`]}`)
	advisoryDigest := hashBytes(advisory)

	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "rooted-operation-commit", ContentHash: hashBytes([]byte("rooted-operation-content")),
		GoVersion: "go1.25.0", GoModDirective: "1.25",
		GOOS: target.GOOS, GOARCH: target.GOARCH, CGOEnabled: target.CGOEnabled,
		Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	if opts.ReplacementAlias {
		snapshot.ReplaceDirectives = []domain.ReplaceDirective{{Old: "example.test/alias@v1.0.0", New: "example.test/alias/v2@v2.0.0"}}
	}
	scope := affected.ReleasePackageScope{
		Kind: affected.ReleaseScopeKindLibraryRoot, Target: target,
		ModuleRoot: ".", Entrypoint: "./middleware",
	}
	releaseBinding, err := affected.BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind rooted operation scope: %v", err)
	}
	profileValue := NewTriageProfile(TriageProfile{ID: "rooted-operation-source", Kind: TriageProfileSource, Source: "library-source"})
	profile := &profileValue
	build := scope.Target
	requested := &TriageTarget{
		Kind: TriageTargetSourceSnapshot, SnapshotHash: releaseBinding.Build.ContentHash,
		Entrypoint: scope.Entrypoint, Build: &build, ModuleRoot: scope.ModuleRoot,
		Source: "operator-declared", Profile: cloneTriageProfile(profile),
	}
	reviewed := []PrerequisiteRequirement{rootedOperationRequirement(advisoryDigest, opts.SelectedIndex, modules[opts.SelectedIndex])}
	if opts.DuplicateSelector {
		other := 1 - opts.SelectedIndex
		reviewed = append(reviewed, rootedOperationRequirement(advisoryDigest, other, modules[other]))
	}
	findingDigest := hashBytes([]byte("rooted-operation-finding"))
	derived, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: FindingInput{SHA256: findingDigest}, FindingID: "rooted-operation-case",
		AdvisoryRaw: advisory, AdvisoryDigest: advisoryDigest,
		SnapshotHash:    releaseBinding.Build.ContentHash,
		RequestedTarget: requested, Profile: profile,
		ReviewedDescriptors: reviewed,
	})
	if err != nil {
		t.Fatalf("derive rooted operation binding: %v", err)
	}
	binding := &derived
	pins := RootedCaseInput{
		Case: PrerequisitePlanInput{
			FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash,
			EffectiveBuildHash: hashCanonical(*requested.Build),
			MeasuredBuildHash:  hashCanonical(releaseBinding.Build),
			AdvisoryDigest:     advisoryDigest, AdvisoryRaw: advisory, AffectedEntry: "affected[0]",
			Target: requested, Profile: profile, ReleaseScope: &scope, ReleaseScopeComplete: true,
			ReleaseScopeBinding: &releaseBinding,
			RequirementBinding:  binding, Requirements: binding.Requirements,
		},
		Finding:             FindingInput{SHA256: findingDigest},
		ReviewedDescriptors: reviewed,
		Variant:             rootedproof.VariantOperation, Revision: "rooted-operation-revision",
		RunID: "rooted-operation-run", Attempt: 1, SessionID: "rooted-operation-session",
		PolicyEpoch: "rooted-epoch-1",
		Configuration: rootedproof.ConfigurationPolicy{
			Digest: hashBytes([]byte("rooted-operation-configuration")), Mode: rootedproof.ConfigurationSourceDefaultsOnly,
		},
		Toolchain: rootedproof.ToolchainPin{Version: "go1.25.0", Digest: hashBytes([]byte("rooted-toolchain"))},
	}
	if opts.ReplacementAlias {
		pins.Replacements = []rootedproof.Replacement{{
			DeclaredPath: "example.test/alias", DeclaredVersion: "v1.0.0",
			EffectivePath: "example.test/alias/v2", EffectiveVersion: "v2.0.0",
		}}
	}
	return pins
}

func rootedOperationRequirement(advisoryDigest string, index int, module string) PrerequisiteRequirement {
	entry := fmt.Sprintf("affected[%d]", index)
	return PrerequisiteRequirement{
		AdvisoryDigest: advisoryDigest, AffectedEntry: entry, AffectedEntryIndex: &index,
		Branch: "operation-serve-" + strconv.Itoa(index), Kind: PrerequisiteRequirementOperation,
		Subject: module + ".Server.Serve", Package: module, Symbol: "Server.Serve",
		Receiver: "Server", Operation: "Serve", Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "reviewed-serve-" + entry, Source: "advisory",
			Locator: entry + ".ecosystem_specific.imports[0].symbols[0]",
		},
	}
}

func rootedLauncherCase(t *testing.T) RootedCaseInput {
	t.Helper()
	fixture := newLauncherPlanFixture(t)
	base := fixture.in
	oldBinding := *base.ReleaseScopeBinding
	scope := oldBinding.Scope
	content := hashBytes([]byte("rooted-launcher-content"))
	snapshot := domain.ProductSnapshot{
		Repository: oldBinding.Build.Repository, Commit: oldBinding.Build.Commit,
		ContentHash: content, GoVersion: "go1.25.0", GoModDirective: "1.25",
		GOOS: oldBinding.Build.GOOS, GOARCH: oldBinding.Build.GOARCH,
		BuildTags:  append([]string(nil), oldBinding.Build.BuildTags...),
		CGOEnabled: oldBinding.Build.CGOEnabled, Target: &scope.Target,
		GoWorkFile: domain.GoWorkOff, VendorMode: oldBinding.Build.VendorMode,
	}
	releaseBinding, err := affected.BindReleasePackageScope(oldBinding.Build.Repository, snapshot, scope)
	if err != nil {
		t.Fatalf("rebind rooted launcher scope: %v", err)
	}
	doc, err := ParseLauncherAuthority(base.LauncherAuthority.Raw)
	if err != nil {
		t.Fatalf("parse launcher authority: %v", err)
	}
	doc.ReleaseScopeHash = releaseBinding.ScopeHash
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sha := hashBytes(raw)
	profileValue := NewTriageProfile(TriageProfile{
		ID: doc.ProfileID, Kind: TriageProfileRelease, Source: "reviewed-launcher-authority",
		ConfigurationDigest: CanonicalLauncherAuthorityConfigurationHash(doc.Configuration),
		MaterialDigest:      sha,
	})
	profile := &profileValue
	build := scope.Target
	target := &TriageTarget{
		Kind: TriageTargetReleaseBuild, SnapshotHash: content,
		Entrypoint: scope.Entrypoint, Build: &build, RecipeRef: scope.RecipeRef,
		RecipeSHA256: scope.RecipeSHA256, RecipeBuildID: scope.RecipeBuildID,
		ModuleRoot: scope.ModuleRoot, Source: "operator-declared", Profile: cloneTriageProfile(profile),
	}
	advisoryRaw := append([]byte(nil), base.AdvisoryRaw...)
	advisoryDigest := hashBytes(advisoryRaw)
	reviewed := []PrerequisiteRequirement{fixture.launcher}
	findingDigest := hashBytes([]byte("rooted-launcher-finding"))
	derived, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: FindingInput{SHA256: findingDigest}, FindingID: "rooted-launcher-case",
		AdvisoryRaw: advisoryRaw, AdvisoryDigest: advisoryDigest, SnapshotHash: content,
		RequestedTarget: target, Profile: profile, ReviewedDescriptors: reviewed,
	})
	if err != nil {
		t.Fatalf("derive rooted launcher binding: %v", err)
	}
	binding := &derived
	return RootedCaseInput{
		Case: PrerequisitePlanInput{
			FindingID: binding.FindingID, SnapshotHash: content,
			EffectiveBuildHash: hashCanonical(build), MeasuredBuildHash: hashCanonical(releaseBinding.Build),
			AdvisoryDigest: binding.PrimaryAdvisoryDigest, AdvisoryRaw: advisoryRaw,
			AffectedEntry: base.AffectedEntry, Target: target, Profile: profile,
			ReleaseScope: &scope, ReleaseScopeComplete: true,
			ReleaseScopeBinding: &releaseBinding,
			RequirementBinding:  binding, Requirements: binding.Requirements,
			LauncherAuthority: &CapturedLauncherAuthority{SHA256: sha, Size: int64(len(raw)), Raw: raw},
		},
		Finding:             FindingInput{SHA256: findingDigest},
		ReviewedDescriptors: reviewed,
		Variant:             rootedproof.VariantLauncher, Revision: "rooted-launcher-revision",
		RunID: "rooted-launcher-run", Attempt: 1, SessionID: "rooted-launcher-session",
		PolicyEpoch: "rooted-epoch-1",
		Configuration: rootedproof.ConfigurationPolicy{
			Digest: CanonicalLauncherAuthorityConfigurationHash(doc.Configuration),
			Mode:   rootedproof.ConfigurationSourceDefaultsOnly,
		},
		Toolchain: rootedproof.ToolchainPin{Version: "go1.25.0", Digest: hashBytes([]byte("rooted-toolchain"))},
	}
}

// rootedSupplementalOperationCase builds one library-root operation case whose
// primary advisory entry has no structured symbol path. The reviewed
// operation is grounded only by independent supplemental relation bytes.
func rootedSupplementalOperationCase(t *testing.T) RootedCaseInput {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/release\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "middleware"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "middleware", "middleware.go"), []byte("package middleware\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	primary := []byte(`{"affected":[{"package":{"name":"example.test/dep","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`)
	supplemental := []byte(`{"affected":[{"package":{"name":"example.test/dep","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.test/dep","symbols":["Server.Serve"]}]}}]}`)
	primaryDigest := hashBytes(primary)
	supplementalDigest := hashBytes(supplemental)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "rooted-supplemental-commit", ContentHash: hashBytes([]byte("rooted-supplemental-content")),
		GoVersion: "go1.25.0", GoModDirective: "1.25",
		GOOS: target.GOOS, GOARCH: target.GOARCH, CGOEnabled: target.CGOEnabled,
		Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := affected.ReleasePackageScope{
		Kind: affected.ReleaseScopeKindLibraryRoot, Target: target,
		ModuleRoot: ".", Entrypoint: "./middleware",
	}
	releaseBinding, err := affected.BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind rooted supplemental scope: %v", err)
	}
	profileValue := NewTriageProfile(TriageProfile{ID: "rooted-supplemental-source", Kind: TriageProfileSource})
	profile := &profileValue
	build := scope.Target
	requested := &TriageTarget{
		Kind: TriageTargetSourceSnapshot, SnapshotHash: releaseBinding.Build.ContentHash,
		Entrypoint: scope.Entrypoint, Build: &build, ModuleRoot: scope.ModuleRoot,
		Source: "operator-declared", Profile: cloneTriageProfile(profile),
	}
	index := 0
	reviewed := []PrerequisiteRequirement{{
		AdvisoryDigest: primaryDigest, AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Branch: "supplemental-serve", Kind: PrerequisiteRequirementOperation,
		Subject: "example.test/dep.Server.Serve", Package: "example.test/dep", Symbol: "Server.Serve",
		Receiver: "Server", Operation: "Serve", Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{ID: "supplemental-serve", Source: "supplemental", Locator: "supplemental-advisory:affected[0]"},
	}}
	relations := []SupplementalAdvisoryRelation{{
		SchemaVersion:         SupplementalAdvisoryRelationSchemaVersion,
		PrimaryAdvisoryDigest: primaryDigest, PrimaryAffectedEntry: "affected[0]", PrimaryEntryIndex: 0,
		SupplementalAdvisoryDigest: supplementalDigest, SupplementalAffectedEntry: "affected[0]", SupplementalEntryIndex: 0,
		ImportIndex: 0, SymbolIndex: 0, Package: "example.test/dep", Receiver: "Server", Member: "Serve",
	}}
	records := []CapturedRecord{{RecordID: "supplemental", SHA256: supplementalDigest, Size: int64(len(supplemental)), Raw: supplemental}}
	findingDigest := hashBytes([]byte("rooted-supplemental-finding"))
	derived, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: FindingInput{SHA256: findingDigest}, FindingID: "rooted-supplemental-case",
		AdvisoryRaw: primary, AdvisoryDigest: primaryDigest,
		SnapshotHash: releaseBinding.Build.ContentHash, RequestedTarget: requested, Profile: profile,
		ReviewedDescriptors: reviewed, SupplementalAdvisoryRelations: relations, SupplementalAdvisoryRecords: records,
	})
	if err != nil {
		t.Fatalf("derive rooted supplemental binding: %v", err)
	}
	binding := &derived
	pins := RootedCaseInput{
		Case: PrerequisitePlanInput{
			FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash,
			EffectiveBuildHash: hashCanonical(*requested.Build), MeasuredBuildHash: hashCanonical(releaseBinding.Build),
			AdvisoryDigest: primaryDigest, AdvisoryRaw: primary, AffectedEntry: "affected[0]",
			Target: requested, Profile: profile, ReleaseScope: &scope, ReleaseScopeComplete: true,
			ReleaseScopeBinding: &releaseBinding,
			RequirementBinding:  binding, Requirements: binding.Requirements,
		},
		Finding:                               FindingInput{SHA256: findingDigest},
		ReviewedDescriptors:                   reviewed,
		ReviewedSupplementalAdvisoryRelations: relations,
		SupplementalAdvisoryRecords:           records,
		Variant:                               rootedproof.VariantOperation,
		Revision:                              "rooted-supplemental-revision",
		RunID:                                 "rooted-supplemental-run", Attempt: 1, SessionID: "rooted-supplemental-session",
		PolicyEpoch: "rooted-epoch-1",
		Configuration: rootedproof.ConfigurationPolicy{
			Digest: hashBytes([]byte("rooted-supplemental-configuration")), Mode: rootedproof.ConfigurationSourceDefaultsOnly,
		},
		Toolchain: rootedproof.ToolchainPin{Version: "go1.25.0", Digest: hashBytes([]byte("rooted-toolchain"))},
	}
	return pins
}

func repinRootedOperationBinding(t *testing.T, in *RootedCaseInput) {
	t.Helper()
	derived, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: in.Finding, FindingID: in.Case.FindingID,
		AdvisoryRaw: in.Case.AdvisoryRaw, AdvisoryDigest: in.Case.AdvisoryDigest,
		SnapshotHash: in.Case.SnapshotHash, RequestedTarget: in.Case.Target,
		Profile: in.Case.Profile, ReviewedDescriptors: in.ReviewedDescriptors,
		SupplementalAdvisoryRelations: in.Case.RequirementBinding.SupplementalAdvisoryRelations,
		SupplementalAdvisoryRecords:   in.SupplementalAdvisoryRecords,
		Dependency:                    in.Case.Dependency,
	})
	if err != nil {
		t.Fatalf("repin rooted operation binding: %v", err)
	}
	in.Case.RequirementBinding = &derived
	in.Case.Requirements = derived.Requirements
}

func TestRootedCasePins(t *testing.T) {
	t.Run("operation deterministic request and batch", func(t *testing.T) {
		in := rootedOperationCase(t, 0)
		first, err := PrepareRootedCasePins(in)
		if err != nil {
			t.Fatalf("prepare rooted pins: %v", err)
		}
		second, err := PrepareRootedCasePins(in)
		if err != nil {
			t.Fatalf("re-prepare rooted pins: %v", err)
		}
		if string(first.CanonicalRequest) != string(second.CanonicalRequest) || first.RequestDigest != second.RequestDigest {
			t.Fatal("the same independent case did not produce one deterministic request")
		}
		decoded, err := rootedproof.DecodeBuildRequest(first.CanonicalRequest)
		if err != nil {
			t.Fatalf("pinned request is not canonical/valid: %v", err)
		}
		if decoded.Variant != rootedproof.VariantOperation || decoded.Operation == nil || decoded.Launcher != nil {
			t.Fatalf("unexpected pinned variant body: %+v", decoded)
		}
		if first.Observation.Role != string(SessionRoleAcquisition) || first.Observation.Phase != string(SessionPhaseAcquisition) ||
			first.Observation.Tool != RootedBuildAttestationTool || first.Observation.Attempt != 1 {
			t.Fatalf("unexpected pass-one observation identity: %+v", first.Observation)
		}
		if len(first.Batch.ServicedKeys) != 1 || first.Batch.ServicedKeys[0].AffectedEntryIndex != 0 {
			t.Fatalf("operation batch did not service exactly the original index: %+v", first.Batch.ServicedKeys)
		}
		if len(first.Batch.AffectedIndices) != 1 || first.Batch.AffectedIndices[0] != 0 {
			t.Fatalf("operation affected indices = %v", first.Batch.AffectedIndices)
		}
		if len(first.Batch.RequirementHashes) != 1 || len(first.Batch.OperationRequirements) != 1 ||
			len(first.Batch.OperationSelectors) != 1 ||
			selectorIdentity(first.Batch.OperationSelectors[0]) != selectorIdentity(first.Batch.OperationRequirements[0].Selector) {
			t.Fatalf("operation requirement pins = %+v", first.Batch)
		}
		if len(first.Request.Inputs.BranchUniverse) < 2 {
			t.Fatalf("branch universe did not freeze every branch: %+v", first.Request.Inputs.BranchUniverse)
		}
		for _, key := range first.Request.Inputs.ServicedKeys {
			found := false
			for _, universeKey := range first.Request.Inputs.BranchUniverse {
				if universeKey == key {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("serviced key %+v is not in the frozen universe", key)
			}
		}
		lookups := map[string]bool{}
		for _, lookup := range first.Request.Inputs.LookupKeys {
			lookups[string(lookup.Kind)+":"+lookup.Key] = true
		}
		for _, want := range []string{
			"selected_module:example.test/dep", "selected_module:example.test/dep/v2",
			"rooted_owner_declared:example.test/dep", "rooted_owner_effective:example.test/dep/v2",
			"package:example.test/dep/extra",
		} {
			if !lookups[want] {
				t.Fatalf("missing exact lookup %q in %+v", want, first.Request.Inputs.LookupKeys)
			}
		}
	})

	t.Run("original affected index versus sibling", func(t *testing.T) {
		zero, err := PrepareRootedCasePins(rootedOperationCase(t, 0))
		if err != nil {
			t.Fatalf("index 0 pins: %v", err)
		}
		sibling, err := PrepareRootedCasePins(rootedOperationCase(t, 1))
		if err != nil {
			t.Fatalf("sibling pins: %v", err)
		}
		if zero.CaseDigest == sibling.CaseDigest {
			t.Fatal("a different original affected index must change the case pin")
		}
		if len(sibling.Batch.AffectedIndices) != 1 || sibling.Batch.AffectedIndices[0] != 1 {
			t.Fatalf("sibling affected indices = %v", sibling.Batch.AffectedIndices)
		}
		// Both sibling modules stay in the lookup set even though only one
		// entry is serviced.
		for _, pins := range []RootedCasePins{zero, sibling} {
			seen := map[string]bool{}
			for _, lookup := range pins.Batch.LookupKeys {
				seen[lookup.Key] = true
			}
			if !seen["example.test/dep"] || !seen["example.test/dep/v2"] {
				t.Fatalf("sibling relevance lost from lookups: %+v", pins.Batch.LookupKeys)
			}
		}
	})

	t.Run("changed advisory or requirement bytes are refused", func(t *testing.T) {
		in := rootedOperationCase(t, 0)
		in.Case.AdvisoryRaw = append([]byte(nil), in.Case.AdvisoryRaw...)
		in.Case.AdvisoryRaw[len(in.Case.AdvisoryRaw)-1] = ' '
		if _, err := PrepareRootedCasePins(in); err == nil {
			t.Fatal("altered advisory bytes were admitted")
		}

		in = rootedOperationCase(t, 0)
		mutated := *in.Case.RequirementBinding
		mutated.Requirements = clonePrerequisiteRequirements(mutated.Requirements)
		for i := range mutated.Requirements {
			mutated.Requirements[i].Branch = "changed-branch"
		}
		mutated.RequirementsHash = CanonicalPrerequisiteRequirementsHash(mutated.Requirements)
		mutated.Hash = CanonicalPrerequisiteRequirementBindingHash(mutated)
		in.Case.RequirementBinding = &mutated
		in.Case.Requirements = mutated.Requirements
		if _, err := PrepareRootedCasePins(in); err == nil {
			t.Fatal("a rehashed binding that does not reproduce from independent inputs was admitted")
		}

		in = rootedOperationCase(t, 0)
		in.ReviewedDescriptors[0].Branch = "changed-branch"
		repinRootedOperationBinding(t, &in)
		changed, err := PrepareRootedCasePins(in)
		if err != nil {
			t.Fatalf("changed reviewed requirement should produce different pins: %v", err)
		}
		original, err := PrepareRootedCasePins(rootedOperationCase(t, 0))
		if err != nil {
			t.Fatal(err)
		}
		if changed.RequestDigest == original.RequestDigest {
			t.Fatal("changed requirement bytes did not change the request digest")
		}
	})

	t.Run("foreign root profile or build is refused", func(t *testing.T) {
		in := rootedOperationCase(t, 0)
		foreignTarget := cloneTriageTarget(in.Case.Target)
		foreignTarget.Entrypoint = "./other"
		in.Case.Target = foreignTarget
		if _, err := PrepareRootedCasePins(in); err == nil {
			t.Fatal("a foreign root was admitted")
		}

		in = rootedOperationCase(t, 0)
		foreignProfile := NewTriageProfile(TriageProfile{ID: "foreign", Kind: TriageProfileSource})
		in.Case.Profile = &foreignProfile
		if _, err := PrepareRootedCasePins(in); err == nil {
			t.Fatal("a foreign profile was admitted")
		}

		in = rootedOperationCase(t, 0)
		in.Case.MeasuredBuildHash = hashBytes([]byte("foreign-build"))
		if _, err := PrepareRootedCasePins(in); err == nil {
			t.Fatal("a foreign measured build was admitted")
		}
	})

	t.Run("conflicting variant or configuration authority", func(t *testing.T) {
		operation := rootedOperationCase(t, 0)
		operation.Variant = rootedproof.VariantLauncher
		if _, err := PrepareRootedCasePins(operation); err == nil {
			t.Fatal("operation material admitted as a launcher attempt")
		}

		launcher := rootedLauncherCase(t)
		valid, err := PrepareRootedCasePins(launcher)
		if err != nil {
			t.Fatalf("baseline launcher pins: %v", err)
		}
		if len(valid.Batch.ServicedKeys) != 2 || len(valid.Request.Inputs.ServicedKeys) != 2 {
			t.Fatalf("launcher cohort should service exactly the two reviewed branches: %+v", valid.Batch.ServicedKeys)
		}
		if valid.Request.Launcher == nil || valid.Request.Operation != nil ||
			valid.Request.Launcher.AuthorityDigest != launcher.Case.LauncherAuthority.SHA256 {
			t.Fatalf("launcher pins body = %+v", valid.Request)
		}
		symbols := make([]goanalysis.LauncherSymbol, len(valid.Batch.Catalogue))
		for i, row := range valid.Batch.Catalogue {
			symbols[i] = goanalysis.LauncherSymbol{
				Package: row.Package, Receiver: row.Receiver, Pointer: row.Pointer, Member: row.Member,
			}
		}
		digest, err := rootedCatalogueDigest(symbols)
		if err != nil || digest != valid.Batch.CatalogueDigest {
			t.Fatalf("frozen launcher catalogue digest = %s, want %s (%v)", digest, valid.Batch.CatalogueDigest, err)
		}

		launcherOperation := rootedLauncherCase(t)
		launcherOperation.Variant = rootedproof.VariantOperation
		if _, err := PrepareRootedCasePins(launcherOperation); err == nil {
			t.Fatal("launcher material admitted as an operation attempt")
		}

		conflict := rootedLauncherCase(t)
		conflict.Configuration.Digest = hashBytes([]byte("foreign-configuration"))
		if _, err := PrepareRootedCasePins(conflict); err == nil {
			t.Fatal("a conflicting configuration authority was admitted")
		}
	})

	t.Run("rehashed binding cannot drop a sibling or package residual", func(t *testing.T) {
		droppedSibling := rootedOperationCase(t, 0)
		binding := *droppedSibling.Case.RequirementBinding
		binding.Entries = append([]PrerequisiteEntryBinding(nil), binding.Entries...)
		binding.Entries = binding.Entries[:1]
		binding.AffectedEntryInventoryCount = 1
		binding.Hash = CanonicalPrerequisiteRequirementBindingHash(binding)
		droppedSibling.Case.RequirementBinding = &binding
		droppedSibling.Case.Requirements = binding.Requirements
		if _, err := PrepareRootedCasePins(droppedSibling); err == nil {
			t.Fatal("a rehashed binding with a dropped sibling was admitted")
		}

		droppedResidual := rootedOperationCase(t, 0)
		binding = *droppedResidual.Case.RequirementBinding
		binding.Entries = append([]PrerequisiteEntryBinding(nil), binding.Entries...)
		binding.Entries[0].Residual = nil
		binding.Requirements = clonePrerequisiteRequirements(binding.Requirements)
		binding.RequirementsHash = CanonicalPrerequisiteRequirementsHash(binding.Requirements)
		binding.Hash = CanonicalPrerequisiteRequirementBindingHash(binding)
		droppedResidual.Case.RequirementBinding = &binding
		droppedResidual.Case.Requirements = binding.Requirements
		if _, err := PrepareRootedCasePins(droppedResidual); err == nil {
			t.Fatal("a rehashed binding with a dropped package residual was admitted")
		}
	})

	t.Run("replacement aliases are production lookup keys", func(t *testing.T) {
		in := rootedOperationCaseWith(t, rootedOperationOptions{SelectedIndex: 0, ReplacementAlias: true})
		pins, err := PrepareRootedCasePins(in)
		if err != nil {
			t.Fatalf("prepare replacement alias pins: %v", err)
		}
		if len(pins.Request.Build.Replacements) != 1 {
			t.Fatalf("pinned replacement rows = %+v", pins.Request.Build.Replacements)
		}
		replacement := pins.Request.Build.Replacements[0]
		if replacement.DeclaredPath != "example.test/alias" || replacement.EffectivePath != "example.test/alias/v2" {
			t.Fatalf("unexpected replacement pin: %+v", replacement)
		}
		lookups := map[string]bool{}
		for _, lookup := range pins.Request.Inputs.LookupKeys {
			lookups[string(lookup.Kind)+":"+lookup.Key] = true
		}
		for _, modulePath := range []string{"example.test/alias", "example.test/alias/v2"} {
			for _, kind := range []string{
				"selected_module", "selected_module_path", "rooted_owner_declared", "rooted_owner_effective",
			} {
				want := kind + ":" + modulePath
				if !lookups[want] {
					t.Fatalf("missing replacement alias lookup %q in %+v", want, pins.Request.Inputs.LookupKeys)
				}
			}
		}
	})

	t.Run("supplemental relations are independent inputs", func(t *testing.T) {
		in := rootedSupplementalOperationCase(t)
		pins, err := PrepareRootedCasePins(in)
		if err != nil {
			t.Fatalf("supplemental pins: %v", err)
		}
		supplementalDigest := in.ReviewedSupplementalAdvisoryRelations[0].SupplementalAdvisoryDigest
		if !slices.Contains(pins.Request.Inputs.ReviewedMaterialDigests, supplementalDigest) {
			t.Fatalf("supplemental material digest missing from request: %+v", pins.Request.Inputs.ReviewedMaterialDigests)
		}

		droppedStored := in
		binding := *in.Case.RequirementBinding
		binding.SupplementalAdvisoryRelations = nil
		binding.Hash = CanonicalPrerequisiteRequirementBindingHash(binding)
		droppedStored.Case.RequirementBinding = &binding
		droppedStored.Case.Requirements = binding.Requirements
		if _, err := PrepareRootedCasePins(droppedStored); err == nil {
			t.Fatal("a stored binding that dropped a supplemental relation was admitted")
		}

		droppedIndependent := rootedSupplementalOperationCase(t)
		droppedIndependent.ReviewedSupplementalAdvisoryRelations = nil
		if _, err := PrepareRootedCasePins(droppedIndependent); err == nil {
			t.Fatal("a pin that omitted an independent supplemental relation was admitted")
		}
	})

	t.Run("foreign effective build hash is refused", func(t *testing.T) {
		in := rootedOperationCase(t, 0)
		in.Case.EffectiveBuildHash = hashBytes([]byte("foreign-effective-build"))
		if _, err := PrepareRootedCasePins(in); err == nil {
			t.Fatal("a foreign effective build identity was admitted")
		}
	})

	t.Run("duplicate operation selectors deduplicate but hashes do not", func(t *testing.T) {
		in := rootedOperationCaseWith(t, rootedOperationOptions{SelectedIndex: 0, DuplicateSelector: true})
		pins, err := PrepareRootedCasePins(in)
		if err != nil {
			t.Fatalf("duplicate selector pins: %v", err)
		}
		if len(pins.Batch.RequirementHashes) != 2 || len(pins.Batch.OperationRequirements) != 2 {
			t.Fatalf("duplicate operation requirements were collapsed: %+v", pins.Batch)
		}
		if len(pins.Batch.ServicedKeys) != 2 {
			t.Fatalf("duplicate operation keys were collapsed: %+v", pins.Batch.ServicedKeys)
		}
		if len(pins.Batch.OperationSelectors) != 1 {
			t.Fatalf("duplicate selector tuples were not deduplicated: %+v", pins.Batch.OperationSelectors)
		}
		seen := map[string]bool{}
		for _, selector := range pins.Batch.OperationSelectors {
			if seen[selectorIdentity(selector)] {
				t.Fatalf("selector appears twice: %+v", pins.Batch.OperationSelectors)
			}
			seen[selectorIdentity(selector)] = true
		}
	})

	t.Run("private planner text cannot become a branch or subject", func(t *testing.T) {
		in := rootedOperationCase(t, 0)
		in.ReviewedDescriptors[0].Branch = "/home/reviewer/checkout/secret"
		repinRootedOperationBinding(t, &in)
		pins, err := PrepareRootedCasePins(in)
		if err != nil {
			t.Fatalf("prepare pins with a reviewed branch name: %v", err)
		}
		if bytes.Contains(pins.CanonicalRequest, []byte("/home/reviewer/checkout/secret")) {
			t.Fatal("private reviewed branch text crossed the wire")
		}

		index := 0
		privateBranch := []PrerequisiteKey{{AdvisoryDigest: hashBytes([]byte("advisory")), AffectedEntry: "affected[0]",
			AffectedEntryIndex: &index, TargetIdentity: hashBytes([]byte("target")), ProfileDigest: hashBytes([]byte("profile")),
			Branch: "/home/reviewer/checkout/secret", Premise: PrerequisitePremiseOperation, Subject: "example.test/dep.Server.Serve"}}
		if _, err := rootedBranchKeys(privateBranch); err == nil {
			t.Fatal("an absolute checkout path became a branch key")
		}
		privateBranch[0].Branch = "affected[0]:/home/reviewer/checkout/secret"
		if _, err := rootedBranchKeys(privateBranch); err == nil {
			t.Fatal("an embedded host path became a branch key")
		}
		for _, branch := range []string{
			"affected[0]@/home/reviewer/checkout",
			"affected[0]/home/reviewer/checkout",
			"affected[0]\\home\\reviewer",
			"affected[0]:import[0]/home/reviewer",
		} {
			privateBranch[0].Branch = branch
			if _, err := rootedBranchKeys(privateBranch); err == nil {
				t.Fatalf("host path branch %q became a branch key", branch)
			}
		}
		privateBranch[0].Branch = "affected[0]:operation"
		privateBranch[0].Subject = "func Secret() { return nil }"
		if _, err := rootedBranchKeys(privateBranch); err == nil {
			t.Fatal("a source excerpt became a subject key")
		}
		privateBranch[0].Subject = "home/reviewer"
		if _, err := rootedBranchKeys(privateBranch); err == nil {
			t.Fatal("a relative host path became a subject key")
		}

		for _, value := range []string{
			"/home/reviewer/checkout", "func Secret() { return nil }", "path with spaces",
			"affected[0]:/home/reviewer/checkout", "affected[0]:/home/reviewer/checkout/",
			"affected[0]@/home/reviewer/checkout", "affected[0]/home/reviewer/checkout",
			"affected[0]\\home\\reviewer", "affected[0]:home/reviewer/checkout",
			"affected[0]:", "home/reviewer/checkout",
		} {
			if err := rootedPortableBranch(value); err == nil {
				t.Fatalf("private or path-shaped branch text %q passed the grammar", value)
			}
		}
		for _, value := range []string{
			"affected[0]", "entry:affected[0]", "affected[0]:import[1]",
			"affected[0]:example.test/lib.Read", "operation-serve-0",
			"affected[0]:net/http/internal.chunkedReader.Read",
		} {
			if err := rootedPortableBranch(value); err != nil {
				t.Fatalf("portable branch %q was rejected: %v", value, err)
			}
		}
		for _, value := range []string{
			"/home/reviewer", "home/reviewer", "example.test/lib/../../secret",
			"func Secret() { return nil }", "example.test/dep@v1.0.0",
		} {
			if err := rootedPortableSubject(value); err == nil {
				t.Fatalf("path-shaped subject %q passed the grammar", value)
			}
		}
		for _, value := range []string{
			"example.test/dep", "example.test/dep.Server.Serve", "example.test",
			"net/http/internal.chunkedReader.Read",
		} {
			if err := rootedPortableSubject(value); err != nil {
				t.Fatalf("portable subject %q was rejected: %v", value, err)
			}
		}
		if err := rootedAffectedEntryIdentity("pkg:example.test/lib"); err == nil {
			t.Fatal("a non-selector affected entry was admitted")
		}
	})

	t.Run("changed run attempt or session changes only the attempt namespace", func(t *testing.T) {
		base := rootedOperationCase(t, 0)
		basePins, err := PrepareRootedCasePins(base)
		if err != nil {
			t.Fatal(err)
		}
		for _, mutate := range []func(*RootedCaseInput){
			func(in *RootedCaseInput) { in.RunID = "rooted-operation-run-2" },
			func(in *RootedCaseInput) { in.Attempt = 2 },
			func(in *RootedCaseInput) { in.SessionID = "rooted-operation-session-2" },
		} {
			changed := base
			mutate(&changed)
			pins, err := PrepareRootedCasePins(changed)
			if err != nil {
				t.Fatalf("changed attempt namespace: %v", err)
			}
			if pins.CaseDigest != basePins.CaseDigest {
				t.Fatal("attempt namespace changed the frozen case digest")
			}
			if hashCanonical(pins.Batch) != hashCanonical(basePins.Batch) {
				t.Fatal("attempt namespace changed the authorized batch")
			}
			if pins.RequestDigest == basePins.RequestDigest || pins.Observation == basePins.Observation {
				t.Fatal("attempt namespace did not change the request/observation identity")
			}
		}
	})

	t.Run("caller mutation after pinning cannot change the pin", func(t *testing.T) {
		in := rootedOperationCase(t, 0)
		pins, err := PrepareRootedCasePins(in)
		if err != nil {
			t.Fatal(err)
		}
		in.Case.AdvisoryRaw[0] = 'x'
		in.Case.RequirementBinding.Requirements[0].Branch = "mutated-after-pin"
		in.Case.Target.Entrypoint = "./mutated"
		second, err := PrepareRootedCasePins(in)
		if err == nil {
			t.Fatalf("mutated case was admitted: %+v", second.Variant)
		}
		if pins.PlanInput.RequirementBinding.Requirements[0].Branch == "mutated-after-pin" ||
			pins.PlanInput.Target.Entrypoint == "./mutated" {
			t.Fatal("pin retained caller-owned mutable state")
		}
	})

	t.Run("transient premise status does not change pins", func(t *testing.T) {
		base := rootedOperationCase(t, 0)
		basePins, err := PrepareRootedCasePins(base)
		if err != nil {
			t.Fatal(err)
		}
		transient := base
		transient.Case.Acquisition = &EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV4}
		transient.Case.Facts = []ReachabilityFact{{FindingID: "transient", Kind: ReachabilityFactPrerequisiteAbsent, Qualified: true}}
		transient.Case.AdmittedOperationKeys = map[string]bool{"transient": true}
		transient.Case.LauncherSites = []PrerequisiteLauncherSite{{Subject: "transient"}}
		transient.Case.ReleaseInventoryReference = "transient-inventory"
		pins, err := PrepareRootedCasePins(transient)
		if err != nil {
			t.Fatalf("transient status preparation: %v", err)
		}
		if pins.RequestDigest != basePins.RequestDigest || pins.CaseDigest != basePins.CaseDigest {
			t.Fatal("a transient premise status changed the authorized pins")
		}
	})
}
