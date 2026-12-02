package triage

import (
	"context"
	"os"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
)

// TestEchoSupplementalAdvisoryGroundsOperation exercises the real archived
// GHSA/GO-2020-0017 pair and the library root. It does not run a census.
func TestEchoSupplementalAdvisoryGroundsOperation(t *testing.T) {
	fixture := requireTriageFixture(t, "echo")
	primary, err := os.ReadFile(fixture.AdvisoryPath)
	if err != nil {
		t.Fatal(err)
	}
	if fixture.SupplementalAdvisoryPath == "" {
		t.Fatal("echo fixture has no supplemental advisory")
	}
	supplemental, err := os.ReadFile(fixture.SupplementalAdvisoryPath)
	if err != nil {
		t.Fatal(err)
	}
	primaryDigest := hashBytes(primary)
	supplementalDigest := hashBytes(supplemental)
	if supplementalDigest != fixture.SupplementalAdvisorySHA {
		t.Fatalf("supplemental advisory digest %s != fixture %s", supplementalDigest, fixture.SupplementalAdvisorySHA)
	}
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
	releaseBinding, err := affected.BindReleasePackageScope(fixture.Root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind Echo library root: %v", err)
	}
	build := target
	profileValue := NewTriageProfile(TriageProfile{
		ID: "echo-middleware-source", Kind: TriageProfileSource, Source: "library-source",
	})
	profile := &profileValue
	requested := &TriageTarget{
		Kind: TriageTargetSourceSnapshot, SnapshotHash: fixture.ContentSHA256,
		Entrypoint: scope.Entrypoint, Build: &build, ModuleRoot: scope.ModuleRoot,
		Source: "operator-declared", Profile: cloneTriageProfile(profile),
	}
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion, FindingID: "echo-supplemental-relation",
			Vulnerability: Vulnerability{IDs: []string{"CVE-2020-26160"}},
			Target:        Target{Repository: fixture.Root, Revision: fixture.CommitSHA},
		},
		Raw: []byte("echo supplemental relation fixture"),
	}
	finding.SHA256 = hashBytes(finding.Raw)
	const module = "github.com/dgrijalva/jwt-go"
	index := 0
	requirement := PrerequisiteRequirement{
		Kind: PrerequisiteRequirementOperation, Branch: "jwt-default-claims",
		Subject: module + ".MapClaims.VerifyAudience", Package: module,
		Symbol:        "MapClaims.VerifyAudience",
		EntrySubjects: []string{module + ".MapClaims.Valid"},
		AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "echo-mapclaims", Source: "advisory", Locator: "supplemental:GO-2020-0017#MapClaims.VerifyAudience",
		},
	}
	relation := SupplementalAdvisoryRelation{
		SchemaVersion:         SupplementalAdvisoryRelationSchemaVersion,
		PrimaryAdvisoryDigest: primaryDigest, PrimaryAffectedEntry: "affected[0]", PrimaryEntryIndex: 0,
		SupplementalAdvisoryDigest: supplementalDigest, SupplementalAffectedEntry: "affected[0]", SupplementalEntryIndex: 0,
		ImportIndex: 0, SymbolIndex: 0, Package: module, Receiver: "MapClaims", Member: "VerifyAudience",
	}
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: finding, AdvisoryRaw: primary, AdvisoryDigest: primaryDigest,
		SnapshotHash: fixture.ContentSHA256, RequestedTarget: requested, Profile: profile,
		ReviewedDescriptors:           []PrerequisiteRequirement{requirement},
		SupplementalAdvisoryRelations: []SupplementalAdvisoryRelation{relation},
		SupplementalAdvisoryRecords: []CapturedRecord{
			{RecordID: "GHSA-w73w-5m7g-f7qc", SHA256: primaryDigest, Size: int64(len(primary)), Raw: primary},
			{RecordID: "GO-2020-0017", SHA256: supplementalDigest, Size: int64(len(supplemental)), Raw: supplemental},
		},
	})
	if err != nil {
		t.Fatalf("derive Echo requirement binding: %v", err)
	}
	if len(binding.SupplementalAdvisoryRelations) != 1 || len(binding.SupplementalAdvisoryRelations[0].Raw) == 0 {
		t.Fatalf("binding lost supplemental advisory bytes: %+v", binding.SupplementalAdvisoryRelations)
	}
	in := PrerequisitePlanInput{
		FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash,
		EffectiveBuildHash: "analysis-build", MeasuredBuildHash: hashCanonical(releaseBinding.Build),
		AdvisoryDigest: primaryDigest, AdvisoryRaw: primary, AffectedEntry: "affected[0]",
		Target: requested, Profile: profile, ReleaseScope: &scope, ReleaseScopeComplete: true,
		ReleaseScopeBinding: &releaseBinding,
		RequirementBinding:  &binding, Requirements: binding.Requirements,
	}
	if err := operationCensusReleaseGate(in, &releaseBinding); err != nil {
		t.Fatalf("library source target failed the census gate: %v", err)
	}
	plan := BuildPrerequisitePlan(in)
	var key PrerequisiteKey
	found := false
	for _, branch := range plan.Branches {
		for _, candidate := range branch.Keys {
			if candidate.Premise == PrerequisitePremiseOperation {
				key, found = candidate, true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		t.Fatalf("plan has no operation premise: %+v", plan)
	}
	witness := operationCensusWitnessInput{
		FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash,
		AdvisoryDigest: primaryDigest, AdvisoryRaw: primary,
		ReleaseScope: &scope, ReleaseScopeBinding: &releaseBinding,
		RequirementBinding: &binding, Requirements: binding.Requirements,
		Context: context.Background(),
	}
	if err := operationAuthorityGrounded(witness, releaseBinding, key); err != nil {
		t.Fatalf("supplemental relation did not ground the operation: %v", err)
	}
}
