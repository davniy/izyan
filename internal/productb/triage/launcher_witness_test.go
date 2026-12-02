package triage

// Synthetic, non-product tests for the v4 launcher-census qualifier. Every
// fixture is an unrelated temp module; no real target, advisory corpus or
// benchmark input is consulted.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/affected"
	canonicaldomain "github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/repository"
	canonicalvulnerability "github.com/davniy/izyan/internal/vulnerability"
)

const (
	launcherWitnessModule   = "example.test/shapes"
	launcherWitnessVulnID   = "GO-TEST-LAUNCHER-WITNESS"
	launcherWitnessBuildTag = "build-launcher-witness"
)

type launcherWitnessFixture struct {
	root           string
	advisory       []byte
	target         *TriageTarget
	snapshotHash   string
	releaseScope   *affected.ReleasePackageScope
	releaseBinding *affected.ReleasePackageScopeBinding
	requirement    *PrerequisiteRequirementBinding
	profile        *TriageProfile
	measuredBuild  string
	session        *evidencetools.Session
	authority      *CapturedLauncherAuthority
	launcher       PrerequisiteRequirement
	read           PrerequisiteRequirement
	write          PrerequisiteRequirement
	sibling        PrerequisiteRequirement
	dependency     *DependencyApplicability
	facts          []ReachabilityFact
}

func launcherWitnessMain(body string, withOS bool) string {
	imports := "\t\"example.test/shapes\"\n"
	if withOS {
		imports += "\t\"os\"\n"
	}
	return "package main\n\nimport (\n" + imports + ")\n\nfunc main() {\n\t" + body + "\n}\n"
}

func newLauncherWitnessFixture(t *testing.T, mainFile string) *launcherWitnessFixture {
	t.Helper()
	root := t.TempDir()
	writeFile := func(rel, content string) {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("go.mod", "module "+launcherWitnessModule+"\n\ngo 1.23\n")
	writeFile("shapes.go", `package shapes

func Serve() {}
func ServeOn(mode string) { _ = mode }
func Ping() {}
`)
	writeFile("cmd/selected/main.go", mainFile)
	writeFile("cmd/other/main.go", "package main\n\nfunc main() {}\n")
	recipe := []byte("version: 2\nbuilds:\n  - id: shapes\n    main: ./cmd/selected\n")
	writeFile(".goreleaser.yml", string(recipe))
	recipeSum := sha256.Sum256(recipe)

	targetBuild := canonicaldomain.ProductTarget{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGOEnabled: false,
		Source: canonicaldomain.ProductTargetSourceOperatorDeclared, Scope: canonicaldomain.ProductTargetScopeOperator,
	}
	snapshot := canonicaldomain.ProductSnapshot{
		Repository: root, Commit: "launcher-witness", ContentHash: "",
		GoVersion:      "go version go1.25.0 " + runtime.GOOS + "/" + runtime.GOARCH,
		GoModDirective: "1.23",
		GOOS:           targetBuild.GOOS, GOARCH: targetBuild.GOARCH, CGOEnabled: targetBuild.CGOEnabled,
		Target: &targetBuild, GoWorkFile: canonicaldomain.GoWorkOff,
	}
	hash, err := repository.ContentHash(root)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.ContentHash = hash
	scope := affected.ReleasePackageScope{
		Target: targetBuild, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "shapes",
		ModuleRoot: ".", Entrypoint: "./cmd/selected",
	}
	advisory := []byte(`{"id":"GO-TEST-LAUNCHER-WITNESS","affected":[{"package":{"name":"example.test/shapes","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.test/shapes","symbols":["Serve","ServeOn","Ping"]}]}}]}`)
	advisoryHash := hashBytes(advisory)
	vuln := &canonicaldomain.Vulnerability{
		ID: launcherWitnessVulnID,
		AffectedPackages: []canonicaldomain.AffectedPackage{
			{Path: launcherWitnessModule},
		},
	}
	baseConfig := evidencetools.SessionConfig{
		CVEID:                  launcherWitnessVulnID,
		SnapshotRoot:           root,
		ExternalSHA:            "launcher-witness",
		GOOS:                   targetBuild.GOOS,
		GOARCH:                 targetBuild.GOARCH,
		CGOEnabled:             targetBuild.CGOEnabled,
		Target:                 &targetBuild,
		ReleaseScope:           &scope,
		AllowAcquisitionCensus: true,
		Strict:                 true,
		AllowToolchain:         true,
		VulnSource: canonicalvulnerability.StaticSource{Vulns: map[string]*canonicaldomain.Vulnerability{
			launcherWitnessVulnID: vuln,
		}},
		GoTool: affected.ExecGoTool{Env: []string{"GOFLAGS=", "GOTOOLCHAIN=local"}},
		Audit:  evidencetools.NopAudit{},
	}
	probe, err := evidencetools.NewSession(baseConfig)
	if err != nil {
		t.Fatalf("evidence probe session: %v", err)
	}
	binding, err := affected.BindReleasePackageScope(root, probe.Build, scope)
	if err != nil {
		t.Fatalf("bind release scope: %v", err)
	}

	index := 0
	siblingIndex := 1
	structured := func(symbol, branch, entry string, entryIndex *int) PrerequisiteRequirement {
		return PrerequisiteRequirement{
			AdvisoryDigest: advisoryHash, AffectedEntry: entry, AffectedEntryIndex: entryIndex,
			Branch: branch, Kind: PrerequisiteRequirementReachability,
			Subject: launcherWitnessModule + "." + symbol,
			Package: launcherWitnessModule, Symbol: symbol,
			Provenance: PrerequisiteRequirementStructured,
			Descriptor: &ReviewedRequirementDescriptor{Locator: entry + ".imports." + symbol},
		}
	}
	read := structured("Ping", "affected[0]:"+launcherWitnessModule+".Ping", "affected[0]", &index)
	write := structured("ServeOn", "affected[0]:"+launcherWitnessModule+".ServeOn", "affected[0]", &index)
	launcher := PrerequisiteRequirement{
		AdvisoryDigest: advisoryHash, AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Branch: "launcher-role", Kind: PrerequisiteRequirementLauncherCensus,
		Subject:    "product-listener-census",
		Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "reviewed-launcher", Source: LauncherAuthorityDescriptorSource, Locator: "requirements[0]",
		},
	}
	sibling := PrerequisiteRequirement{
		AdvisoryDigest: advisoryHash, AffectedEntry: "affected[1]", AffectedEntryIndex: &siblingIndex,
		Branch: "sibling-launcher", Kind: PrerequisiteRequirementLauncherCensus,
		Subject:    "sibling-listener-census",
		Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "reviewed-sibling-launcher", Source: LauncherAuthorityDescriptorSource, Locator: "requirements[1]",
		},
	}
	requirements := CanonicalPrerequisiteRequirements([]PrerequisiteRequirement{read, write, launcher, sibling})
	configuration := LauncherAuthorityConfiguration{
		Mode: LauncherAuthoritySourceDefaultsOnly, SourceProfile: goanalysis.LauncherCensusSourceProfile,
	}
	authority := LauncherAuthority{
		SchemaVersion:         LauncherAuthoritySchema,
		ReleaseScopeHash:      binding.ScopeHash,
		ProfileID:             "launcher-witness-profile",
		PrimaryAdvisoryDigest: advisoryHash,
		Configuration:         configuration,
		Catalogue: []goanalysis.LauncherSymbol{
			{Package: launcherWitnessModule, Member: "Serve"},
			{Package: launcherWitnessModule, Member: "ServeOn"},
		},
		Requirements: []LauncherAuthorityRequirement{{
			RequirementSHA256:  CanonicalPrerequisiteRequirementHash(launcher),
			AffectedEntryIndex: index,
			Subject:            launcher.effectiveSubject(),
			Branches:           []string{read.Branch, write.Branch},
		}},
	}
	raw, err := json.Marshal(authority)
	if err != nil {
		t.Fatal(err)
	}
	authoritySHA := hashBytes(raw)
	captured := &CapturedLauncherAuthority{SHA256: authoritySHA, Size: int64(len(raw)), Raw: raw}
	profileValue := NewTriageProfile(TriageProfile{
		ID: authority.ProfileID, Kind: TriageProfileRelease, Source: "reviewed-launcher-authority",
		ConfigurationDigest: CanonicalLauncherAuthorityConfigurationHash(configuration),
		MaterialDigest:      authoritySHA,
	})
	profile := &profileValue
	target := &TriageTarget{
		Kind: TriageTargetReleaseBuild, SnapshotHash: hash, Entrypoint: scope.Entrypoint,
		Build: &targetBuild, RecipeRef: scope.RecipeRef, RecipeSHA256: scope.RecipeSHA256,
		RecipeBuildID: scope.RecipeBuildID, ModuleRoot: scope.ModuleRoot, Source: "operator-declared",
		Profile: cloneTriageProfile(profile),
	}
	requirementBinding := &PrerequisiteRequirementBinding{
		SchemaVersion:               PrerequisiteRequirementsSchemaVersion,
		DerivationPolicy:            PrerequisiteRequirementDerivationPolicy,
		FindingID:                   "vex-launcher-witness",
		FindingInputHash:            "launcher-witness-finding",
		SnapshotHash:                hash,
		RequestedTarget:             cloneTriageTarget(target),
		RequestedTargetHash:         hashCanonical(*target),
		Profile:                     cloneTriageProfile(profile),
		ProfileDigest:               profileDigestOf(profile),
		PrimaryAdvisoryDigest:       advisoryHash,
		AffectedEntryInventoryCount: 2,
		Requirements:                requirements,
		RequirementsHash:            CanonicalPrerequisiteRequirementsHash(requirements),
		Entries: []PrerequisiteEntryBinding{
			{
				AffectedEntry: "affected[0]", EntryIndex: 0, Module: launcherWitnessModule, Ecosystem: "Go",
				Disposition: "STRUCTURED", RequirementIndexes: launcherWitnessRequirementIndexes(requirements, "affected[0]"),
			},
			{
				AffectedEntry: "affected[1]", EntryIndex: 1, Module: launcherWitnessModule, Ecosystem: "Go",
				Disposition: "STRUCTURED", RequirementIndexes: launcherWitnessRequirementIndexes(requirements, "affected[1]"),
			},
		},
	}
	requirementBinding.Hash = CanonicalPrerequisiteRequirementBindingHash(*requirementBinding)
	if err := ValidatePrerequisiteRequirementBinding(*requirementBinding); err != nil {
		t.Fatalf("launcher witness requirement binding: %v", err)
	}
	pin := &evidencetools.PreparedLauncherCensus{
		Binding:           binding,
		AuthoritySHA256:   authoritySHA,
		Catalogue:         append([]goanalysis.LauncherSymbol(nil), authority.Catalogue...),
		RequirementHashes: []string{CanonicalPrerequisiteRequirementHash(launcher)},
	}
	baseConfig.LauncherCensus = pin
	session, err := evidencetools.NewSession(baseConfig)
	if err != nil {
		t.Fatalf("evidence prepared session: %v", err)
	}
	measuredBuild := hashCanonical(binding.Build)
	dependency := &DependencyApplicability{
		AdvisoryDigest: advisoryHash, SnapshotHash: hash, BuildHash: measuredBuild,
		ModulePath: launcherWitnessModule, AffectedEntry: "affected[0]",
		VersionBasis: DependencyBasisResolvedBuild, Result: DependencyRangeInRange,
	}
	facts := []ReachabilityFact{
		launcherWitnessClosedAbsenceFact(read.Subject, hash, advisoryHash, profile, binding, measuredBuild),
		launcherWitnessClosedAbsenceFact(write.Subject, hash, advisoryHash, profile, binding, measuredBuild),
	}
	return &launcherWitnessFixture{
		root: root, advisory: advisory, target: target, snapshotHash: hash,
		releaseScope: &scope, releaseBinding: &binding, requirement: requirementBinding,
		profile: profile, measuredBuild: measuredBuild, session: session,
		authority: captured, launcher: launcher, read: read, write: write, sibling: sibling,
		dependency: dependency, facts: facts,
	}
}

func launcherWitnessRequirementIndexes(requirements []PrerequisiteRequirement, entry string) []int {
	var out []int
	for i, requirement := range requirements {
		if requirement.AffectedEntry == entry {
			out = append(out, i)
		}
	}
	return out
}

func launcherWitnessClosedAbsenceFact(subject, snapshotHash, advisoryDigest string, profile *TriageProfile,
	binding affected.ReleasePackageScopeBinding, measuredBuild string) ReachabilityFact {
	return ReachabilityFact{
		Kind: ReachabilityFactStaticPathAbsent, Subject: subject,
		FindingID: "vex-launcher-witness", SnapshotHash: snapshotHash,
		AdvisoryDigest: advisoryDigest, ProfileDigest: profileDigestOf(profile),
		BuildContextHash: launcherWitnessBuildTag, EffectiveBuildHash: measuredBuild,
		ReleaseBound: true, ReleaseScopeHash: hashCanonical(binding.Scope),
		Qualified: true, Coverage: evidencetools.CompletenessComplete,
		Reason: "synthetic closed caller graph for the exact planned subject",
	}
}

func (f *launcherWitnessFixture) planInput() PrerequisitePlanInput {
	return PrerequisitePlanInput{
		FindingID: "vex-launcher-witness", SnapshotHash: f.snapshotHash,
		EffectiveBuildHash: launcherWitnessBuildTag, MeasuredBuildHash: f.measuredBuild,
		AdvisoryDigest: hashBytes(f.advisory), AdvisoryRaw: f.advisory, AffectedEntry: "affected[0]",
		Target: f.target, Profile: f.profile, ReleaseScope: f.releaseScope,
		ReleaseScopeBinding: f.releaseBinding, RequirementBinding: f.requirement,
		Requirements: f.requirement.Requirements, LauncherAuthority: f.authority,
		Facts: f.facts,
	}
}

func (f *launcherWitnessFixture) replayInput() AcquisitionReplayInput {
	return AcquisitionReplayInput{
		FindingID: "vex-launcher-witness", SnapshotHash: f.snapshotHash,
		Scope:          DecisionScope{SnapshotHash: f.snapshotHash, Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: hashBytes(f.advisory), AdvisoryEntry: "affected[0]", AdvisoryRaw: f.advisory,
		Target: f.target, Profile: f.profile, MeasuredBuildHash: f.measuredBuild,
		EffectiveBuildHash: launcherWitnessBuildTag,
		ReleaseScope:       f.releaseScope, ReleaseScopeBinding: f.releaseBinding,
		Requirements: f.requirement.Requirements, RequirementBinding: f.requirement,
		LauncherAuthority: cloneCapturedLauncherAuthority(f.authority),
		Facts:             f.facts,
	}
}

func (f *launcherWitnessFixture) evaluationInput(acq *EvidenceAcquisition) PrerequisiteInput {
	return PrerequisiteInput{
		FindingID: "vex-launcher-witness", SnapshotHash: f.snapshotHash,
		AdvisoryDigest: hashBytes(f.advisory), AffectedEntry: "affected[0]",
		Target: f.target, Profile: f.profile, MeasuredBuildHash: f.measuredBuild,
		EffectiveBuildHash: launcherWitnessBuildTag,
		ReleaseScope:       f.releaseScope, RequirementBinding: f.requirement,
		Requirements: f.requirement.Requirements, Acquisition: acq, Facts: f.facts,
	}
}

func (f *launcherWitnessFixture) tools(t *testing.T) (*DeterministicTools, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	client, err := f.session.Connect(ctx)
	if err != nil {
		cancel()
		t.Fatalf("connect: %v", err)
	}
	return &DeterministicTools{
		Caller:           ClientCaller{Client: client},
		Catalog:          CatalogFromCheckCatalog(f.session.CheckCatalog()),
		ObservationStore: NewObservationStore(0),
	}, func() { _ = client.Close(); cancel() }
}

func (f *launcherWitnessFixture) acquisitionInput() AcquisitionInput {
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxToolCalls: 8, MaxSourceBytes: 256 << 10, Deadline: time.Minute})
	return AcquisitionInput{
		FindingID: "vex-launcher-witness", SnapshotHash: f.snapshotHash,
		Scope:          DecisionScope{SnapshotHash: f.snapshotHash, Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: hashBytes(f.advisory), AdvisoryEntry: "affected[0]", AdvisoryRaw: f.advisory,
		RequestedTarget: f.target, RequestedProfile: f.profile.ID, Profile: f.profile,
		RequirementBinding: f.requirement, Requirements: f.requirement.Requirements,
		MeasuredBuildHash: f.measuredBuild, EffectiveBuildHash: launcherWitnessBuildTag, Budget: budget,
		ReleaseScope: f.releaseScope, ReleaseScopeBinding: f.releaseBinding,
		LauncherAuthority: cloneCapturedLauncherAuthority(f.authority),
		ReachabilityFacts: f.facts,
	}
}

func (f *launcherWitnessFixture) investigationInputs() InvestigationInputs {
	return InvestigationInputs{
		Records: []CapturedRecord{{
			RecordID: launcherWitnessVulnID,
			SHA256:   hashBytes(f.advisory),
			Size:     int64(len(f.advisory)),
			Raw:      append([]byte(nil), f.advisory...),
		}},
		Profile:             cloneTriageProfile(f.profile),
		ReleaseScope:        cloneReleasePackageScope(f.releaseScope),
		ReleaseScopeBinding: cloneReleasePackageScopeBinding(f.releaseBinding),
		Requirements:        clonePrerequisiteRequirements(f.requirement.Requirements),
		RequirementBinding:  cloneRequirementBinding(f.requirement),
		LauncherAuthority:   cloneCapturedLauncherAuthority(f.authority),
	}
}

// stage0Result reconstructs the pinned Stage 0 surface Runner.Run sees after
// it has reproduced the requirement and release bindings. The launcher
// authority is carried as prepared investigation input, not as probe output.
func (f *launcherWitnessFixture) stage0Result() Stage0Result {
	build := f.releaseBinding.Build
	return Stage0Result{
		Input: FindingInput{Finding: Finding{
			FindingID:     "vex-launcher-witness",
			Vulnerability: Vulnerability{IDs: []string{launcherWitnessVulnID}},
		}},
		Snapshot:      SnapshotManifest{ContentHash: f.snapshotHash},
		Materials:     MaterialSet{PackageBuild: &build},
		Investigation: f.investigationInputs(),
	}
}

func (f *launcherWitnessFixture) replayInputWith(authority *CapturedLauncherAuthority) AcquisitionReplayInput {
	in := f.replayInput()
	in.LauncherAuthority = cloneCapturedLauncherAuthority(authority)
	// The publication/replay rebind recovers the affected entry from the
	// recorded dependency fact, exactly as production does.
	in.Dependency = f.dependency
	return in
}

// rebuildAnswer runs the common publication/replay rebind for one synthetic
// acquisition. Publication and replay call this identical function; the test
// varies only the archive and the independently restored authority.
func (f *launcherWitnessFixture) rebuildAnswer(t *testing.T, acq EvidenceAcquisition,
	archive *ObservationArchive, authority *CapturedLauncherAuthority) TriageAnswer {
	t.Helper()
	pkg := AgentDecisionPackage{
		SchemaVersion: DecisionPackageV7SchemaVersion,
		RunID:         acq.RunID,
		FindingID:     "vex-launcher-witness",
		Scope:         DecisionScope{SnapshotHash: f.snapshotHash, Boundary: DecisionBoundaryExactRecords},
		ReleaseScope:  cloneReleasePackageScope(f.releaseScope),
		Acquisition:   &acq,
	}
	record := AgentRunRecord{
		BuildContext: launcherWitnessBuildTag, BuildContextHash: launcherWitnessBuildTag,
		Acquisition: &acq, AcquisitionArchive: archive,
	}
	answer, err := rebuildV7AnswerFromRecord(record, pkg, f.snapshotHash, f.dependency, nil, nil,
		f.profile, f.requirement.Requirements, f.target, archive, f.requirement, f.releaseBinding,
		f.measuredBuild, f.advisory, authority, nil)
	if err != nil {
		t.Fatalf("v7 answer rebind: %v", err)
	}
	return answer
}

func (f *launcherWitnessFixture) acquire(t *testing.T) (EvidenceAcquisition, ObservationArchive, *DeterministicTools) {
	t.Helper()
	tools, closeTools := f.tools(t)
	defer closeTools()
	acq := AcquireEvidence(context.Background(), tools, f.acquisitionInput())
	archive, acq, err := BuildAcquisitionArchive(acq, acq.WitnessPayloads)
	if err != nil {
		t.Fatalf("acquisition archive: %v", err)
	}
	return acq, archive, tools
}

type launcherWitnessTamperCaller struct {
	inner  DetCaller
	mutate func(*evidencetools.Observation)
}

func (c launcherWitnessTamperCaller) CallTool(ctx context.Context, name string, args json.RawMessage) (*evidencetools.Observation, error) {
	obs, err := c.inner.CallTool(ctx, name, args)
	if err == nil && obs != nil && name == evidencetools.RootedLauncherCensusTool {
		c.mutate(obs)
	}
	return obs, err
}

func (f *launcherWitnessFixture) cohort(t *testing.T) launcherCensusCohort {
	t.Helper()
	cohort, err := deriveLauncherCensusCohort(f.planInput())
	if err != nil {
		t.Fatalf("derive launcher cohort: %v", err)
	}
	if len(cohort.Keys) != 2 {
		t.Fatalf("launcher cohort keys = %+v, want two named branches", cohort.Keys)
	}
	return cohort
}

func launcherWitnessPlanKeys(t *testing.T, in PrerequisitePlanInput) []PrerequisiteKey {
	t.Helper()
	return BuildPrerequisitePlan(in).Keys
}

func launcherWitnessCallSummary(acq EvidenceAcquisition) []string {
	var out []string
	for _, call := range flattenLauncherWitnessCalls(acq) {
		out = append(out, fmt.Sprintf("p%d/%s/%s/exec=%t/obs=%s/bytes=%d/err=%s", call.Pass, call.Tool, call.Status, call.Executed, call.ObservationID, call.Bytes, call.Error))
	}
	return out
}

func launcherWitnessFindings(findings []AcquisitionFinding, kind AcquisitionFindingKind) []AcquisitionFinding {
	var out []AcquisitionFinding
	for _, finding := range findings {
		if finding.Kind == kind {
			out = append(out, finding)
		}
	}
	return out
}

func launcherWitnessSiblingKey(t *testing.T, in PrerequisitePlanInput) PrerequisiteKey {
	t.Helper()
	for _, key := range launcherWitnessPlanKeys(t, in) {
		if key.Premise == PrerequisitePremiseLauncherCensus && key.AffectedEntry == "affected[1]" {
			return key
		}
	}
	t.Fatal("sibling launcher key is missing from the independent plan")
	return PrerequisiteKey{}
}

func flattenLauncherWitnessCalls(acq EvidenceAcquisition) []AcquisitionCall {
	var out []AcquisitionCall
	for _, pass := range acq.Passes {
		out = append(out, pass.Calls...)
	}
	return out
}

func (f *launcherWitnessFixture) witnessInput(acq EvidenceAcquisition) launcherCensusWitnessInput {
	return launcherCensusWitnessInput{
		FindingID: "vex-launcher-witness", SnapshotHash: f.snapshotHash,
		EffectiveBuildHash: launcherWitnessBuildTag, MeasuredBuildHash: f.measuredBuild,
		AdvisoryDigest: hashBytes(f.advisory), AdvisoryEntry: "affected[0]",
		AdvisoryRaw: append([]byte(nil), f.advisory...),
		Target:      f.target, Profile: f.profile,
		ReleaseScope: f.releaseScope, ReleaseScopeBinding: f.releaseBinding,
		Requirements: f.requirement.Requirements, RequirementBinding: f.requirement,
		LauncherAuthority:    cloneCapturedLauncherAuthority(f.authority),
		RunID:                acq.RunID,
		AcquisitionSessionID: acq.AcquisitionSessionID,
		Observations:         append([]RecordedObservation(nil), acq.WitnessPayloads...),
		Calls:                flattenLauncherWitnessCalls(acq),
		Context:              context.Background(),
	}
}

func TestV4LauncherCensusAdmission(t *testing.T) {
	cases := []struct {
		name     string
		main     string
		negative bool
	}{
		{
			name:     "complete empty",
			main:     launcherWitnessMain("shapes.Ping()", false),
			negative: true,
		},
		{
			name: "all disabled",
			main: launcherWitnessMain(`enabled := false
	if enabled {
		shapes.Serve()
	}`, false),
			negative: true,
		},
		{
			name: "mixed enabled route is non-polar",
			main: launcherWitnessMain(`if false {
		shapes.ServeOn("disabled")
	}
	shapes.Serve()`, false),
			negative: false,
		},
		{
			name:     "callback is non-polar",
			main:     launcherWitnessMain("f := shapes.Serve\n\tf()", false),
			negative: false,
		},
		{
			name: "unknown override is non-polar",
			main: launcherWitnessMain(`modes := map[string]bool{"serve": true}
	if modes["other"] {
		shapes.Serve()
	}`, false),
			negative: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newLauncherWitnessFixture(t, tc.main)
			cohort := fixture.cohort(t)
			acq, archive, _ := fixture.acquire(t)
			if acq.Calls > AcquisitionMaxCalls || acq.SourceBytes > AcquisitionMaxSourceBytes {
				t.Fatalf("acquisition budget exceeded: calls=%d bytes=%d", acq.Calls, acq.SourceBytes)
			}
			wantAdmitted := 0
			if tc.negative {
				wantAdmitted = len(cohort.Keys)
			}
			if len(acq.admittedLauncherKeys) != wantAdmitted {
				t.Fatalf("admitted launcher keys = %v, want %d (negative=%t); missing=%v calls=%v", acq.admittedLauncherKeys, wantAdmitted, tc.negative, acq.MissingMeasurements, launcherWitnessCallSummary(acq))
			}
			blockers := launcherWitnessFindings(acq.Findings, AcquisitionFindingCommonBlocker)
			unresolved := launcherWitnessFindings(acq.Findings, AcquisitionFindingLauncherCensusUnresolved)
			if tc.negative {
				if len(blockers) != len(cohort.Keys) || len(unresolved) != 0 {
					t.Fatalf("negative findings = blockers %+v unresolved %+v, want %d exact blockers", blockers, unresolved, len(cohort.Keys))
				}
				var shared []ReachabilityObservationRef
				for i, finding := range blockers {
					if finding.Basis != AcquisitionBasisRootedLauncherCensus || !finding.Qualified ||
						!finding.ReleaseBound || finding.Coverage != evidencetools.CompletenessComplete ||
						finding.AffectedEntryIndex == nil || !launcherBlockerSupportRefs(finding.ObservationRefs) {
						t.Fatalf("blocker is not the exact typed projection: %+v", finding)
					}
					if i == 0 {
						shared = finding.ObservationRefs
					} else if hashCanonical(shared) != hashCanonical(finding.ObservationRefs) {
						t.Fatalf("blockers do not share the same witnesses: %+v vs %+v", shared, finding.ObservationRefs)
					}
				}
			} else {
				if len(blockers) != 0 {
					t.Fatalf("non-polar census minted a common blocker: %+v", blockers)
				}
				if len(unresolved) != len(cohort.Keys) {
					t.Fatalf("non-polar findings = %+v, want %d exact unresolved premises; missing=%v calls=%v", unresolved, len(cohort.Keys), acq.MissingMeasurements, launcherWitnessCallSummary(acq))
				}
				for _, finding := range unresolved {
					if finding.Basis != "" || finding.Qualified || len(finding.ObservationRefs) != 2 {
						t.Fatalf("non-polar finding is not an exact unresolved premise: %+v", finding)
					}
					if !launcherBlockerSupportRefs(finding.ObservationRefs) {
						t.Fatalf("non-polar finding lost its exact witnesses: %+v", finding)
					}
				}
			}

			live := EvaluatePrerequisites(fixture.evaluationInput(&acq))
			if live.Justified() {
				t.Fatalf("evaluation adjudicated the launcher premise: %+v", live)
			}
			for _, key := range cohort.Keys {
				status := live.PremiseStatus(key)
				if tc.negative && status != PrerequisitePremiseBlocked {
					t.Fatalf("launcher premise %+v = %s, want BLOCKED", key, status)
				}
				if !tc.negative && status == PrerequisitePremiseBlocked {
					t.Fatalf("non-polar census blocked premise %+v", key)
				}
			}
			siblingKey := launcherWitnessSiblingKey(t, fixture.planInput())
			if live.PremiseStatus(siblingKey) == PrerequisitePremiseBlocked {
				t.Fatalf("uncovered sibling premise was blocked: %+v", siblingKey)
			}
			if tc.negative {
				// Every exact premise of the serviced affected entry is
				// blocked, so only the uncovered sibling keeps the overall
				// evaluation from becoming a negative.
				for _, key := range launcherWitnessPlanKeys(t, fixture.planInput()) {
					if key.AffectedEntry != "affected[0]" ||
						(key.Premise != PrerequisitePremiseReachability && key.Premise != PrerequisitePremiseLauncherCensus) {
						continue
					}
					if live.PremiseStatus(key) != PrerequisitePremiseBlocked {
						t.Fatalf("serviced premise %+v = %s, want BLOCKED", key, live.PremiseStatus(key))
					}
				}
			}

			if err := os.RemoveAll(fixture.root); err != nil {
				t.Fatal(err)
			}
			replayed, err := RederiveAcquisitionFindings(acq, archive, fixture.replayInput())
			if err != nil {
				t.Fatalf("offline launcher rederivation: %v", err)
			}
			if hashCanonical(replayed.Findings) != hashCanonical(acq.Findings) {
				t.Fatalf("replayed findings drifted:\n got %+v\nwant %+v", replayed.Findings, acq.Findings)
			}
			if len(replayed.admittedLauncherKeys) != len(acq.admittedLauncherKeys) {
				t.Fatalf("replayed launcher admissions = %v, want %v", replayed.admittedLauncherKeys, acq.admittedLauncherKeys)
			}
			replayedEval := EvaluatePrerequisites(fixture.evaluationInput(&replayed))
			if replayedEval.Justified() {
				t.Fatalf("replayed evaluation adjudicated the launcher premise: %+v", replayedEval)
			}
			for _, key := range cohort.Keys {
				if replayedEval.PremiseStatus(key) != live.PremiseStatus(key) {
					t.Fatalf("replayed premise %+v drifted: %s != %s", key, replayedEval.PremiseStatus(key), live.PremiseStatus(key))
				}
			}
		})
	}
}

func TestV4LauncherCensusCommittedQualificationSurvivesExpiredDeadline(t *testing.T) {
	fixture := newLauncherWitnessFixture(t, launcherWitnessMain("shapes.Ping()", false))
	cohort := fixture.cohort(t)
	acq, _, _ := fixture.acquire(t)
	if len(acq.admittedLauncherKeys) != len(cohort.Keys) {
		t.Fatalf("fixture did not commit a qualified receipt: %v", acq.admittedLauncherKeys)
	}

	expired, cancel := context.WithCancel(t.Context())
	cancel()
	state := &acquisitionState{
		in:  fixture.acquisitionInput(),
		acq: acq,
		launcherQualification: &launcherCensusQualification{
			findings: append([]AcquisitionFinding(nil), acq.Findings...),
			admitted: acq.admittedLauncherKeys,
		},
		liveContext: expired,
		deadline:    time.Now().Add(-time.Second),
	}
	state.ingestLauncherCensusFindings()
	if got, want := hashCanonical(state.acq.admittedLauncherKeys), hashCanonical(acq.admittedLauncherKeys); got != want {
		t.Fatalf("analysis dropped the committed launcher admission under an expired deadline: %v", state.acq.admittedLauncherKeys)
	}
	if len(launcherWitnessFindings(state.findings, AcquisitionFindingCommonBlocker)) != len(cohort.Keys) {
		t.Fatalf("analysis dropped committed launcher findings under an expired deadline: %+v", state.findings)
	}
}

func TestV4LauncherCensusNegativeWording(t *testing.T) {
	fixture := newLauncherWitnessFixture(t, launcherWitnessMain("shapes.Ping()", false))
	key := fixture.cohort(t).Keys[0]
	in := fixture.planInput()
	in.Acquisition = &EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV4}
	evaluated := blockedEvaluation(
		PrerequisiteEvaluation{Branches: []PrerequisiteBranchEvaluation{{ID: key.Branch}}},
		in,
		[]PrerequisiteBranchEvaluation{{ID: key.Branch, Premises: []PrerequisitePremiseEvaluation{{
			Key: key, Status: PrerequisitePremiseBlocked,
		}}}},
	)
	if !strings.Contains(evaluated.Reason, "independently rederived rooted launcher census") ||
		!strings.Contains(evaluated.Reason, "no enabled launcher route") {
		t.Fatalf("v4 launcher negative reason is inaccurate: %q", evaluated.Reason)
	}
	for _, text := range []string{evaluated.Reason, evaluated.ConfidenceReason} {
		if strings.Contains(text, "guard/default/override") {
			t.Fatalf("v4 launcher negative claims guard/default/override evidence: %q", text)
		}
	}
}

func TestV4LauncherCensusAdvisoryGrounding(t *testing.T) {
	fixture := newLauncherWitnessFixture(t, launcherWitnessMain("shapes.Ping()", false))
	if _, err := deriveLauncherCensusCohort(fixture.planInput()); err != nil {
		t.Fatalf("baseline cohort: %v", err)
	}

	t.Run("entry module must match the archived advisory", func(t *testing.T) {
		binding := cloneRequirementBinding(fixture.requirement)
		binding.Entries[0].Module = "example.test/foreign"
		binding.Hash = CanonicalPrerequisiteRequirementBindingHash(*binding)
		in := fixture.planInput()
		in.RequirementBinding = binding
		in.Requirements = binding.Requirements
		if _, err := deriveLauncherCensusCohort(in); err == nil ||
			!strings.Contains(err.Error(), "grounded in the archived advisory") {
			t.Fatalf("a foreign affected-entry module was admitted: %v", err)
		}
	})

	t.Run("mechanism must be enumerated by the archived advisory", func(t *testing.T) {
		binding := cloneRequirementBinding(fixture.requirement)
		mutated := false
		for i := range binding.Requirements {
			requirement := &binding.Requirements[i]
			if requirement.Branch != fixture.read.Branch {
				continue
			}
			requirement.Package = launcherWitnessModule
			requirement.Symbol = "NotInTheAdvisory"
			mutated = true
		}
		if !mutated {
			t.Fatal("fixture structured requirement is missing")
		}
		binding.RequirementsHash = CanonicalPrerequisiteRequirementsHash(binding.Requirements)
		binding.Hash = CanonicalPrerequisiteRequirementBindingHash(*binding)
		in := fixture.planInput()
		in.RequirementBinding = binding
		in.Requirements = binding.Requirements
		if _, err := deriveLauncherCensusCohort(in); err == nil ||
			!strings.Contains(err.Error(), "grounded in the archived advisory") {
			t.Fatalf("an unenumerated mechanism was admitted: %v", err)
		}
	})
}

// retamperLauncherCensusPayload rewrites the archived launcher receipt and
// recomputes every affected acquisition self-hash so validation reaches the
// semantic recomputation. A producer that trusted the recorded certificate
// would admit it.
func cloneLauncherWitnessAcquisition(acq EvidenceAcquisition) EvidenceAcquisition {
	out := acq
	out.Passes = make([]AcquisitionPass, len(acq.Passes))
	for i, pass := range acq.Passes {
		out.Passes[i] = pass
		out.Passes[i].Calls = append([]AcquisitionCall(nil), pass.Calls...)
		for j := range out.Passes[i].Calls {
			out.Passes[i].Calls[j].Arguments = append(json.RawMessage(nil), pass.Calls[j].Arguments...)
			out.Passes[i].Calls[j].Keys = canonicalPrerequisiteKeys(pass.Calls[j].Keys)
		}
	}
	out.Findings = append([]AcquisitionFinding(nil), acq.Findings...)
	for i := range out.Findings {
		out.Findings[i].ObservationRefs = append([]ReachabilityObservationRef(nil), acq.Findings[i].ObservationRefs...)
		out.Findings[i].CoveredBranches = append([]string(nil), acq.Findings[i].CoveredBranches...)
		out.Findings[i].EvidenceRefs = append([]string(nil), acq.Findings[i].EvidenceRefs...)
		out.Findings[i].AffectedEntryIndex = cloneIntPointer(acq.Findings[i].AffectedEntryIndex)
	}
	out.ObservationRefs = append([]ReachabilityObservationRef(nil), acq.ObservationRefs...)
	out.Requirements = clonePrerequisiteRequirements(acq.Requirements)
	out.WitnessPayloads = append([]RecordedObservation(nil), acq.WitnessPayloads...)
	return out
}

func retamperLauncherCensusPayload(t *testing.T, acq EvidenceAcquisition, archive ObservationArchive,
	mutate func(*launcherWitnessTestEnvelope)) (EvidenceAcquisition, ObservationArchive) {
	t.Helper()
	acq = cloneLauncherWitnessAcquisition(acq)
	archive = cloneObservationArchive(archive)
	index := -1
	for i := range archive.Observations {
		if archive.Observations[i].Tool == evidencetools.RootedLauncherCensusTool {
			index = i
			break
		}
	}
	if index < 0 {
		t.Fatal("launcher census observation missing from archive")
	}
	obs := archive.Observations[index]
	oldHash := obs.DataSHA256
	payload := archive.Payloads[oldHash]
	var envelope launcherWitnessTestEnvelope
	if err := json.Unmarshal(payload, &envelope); err != nil {
		t.Fatal(err)
	}
	mutate(&envelope)
	canonical, err := json.Marshal(envelope.Data.Census)
	if err != nil {
		t.Fatal(err)
	}
	envelope.Data.CensusSHA256 = hashBytes(canonical)
	replacement, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	newHash := hashBytes(replacement)
	archive.Payloads[newHash] = replacement
	delete(archive.Payloads, oldHash)
	archive.Observations[index].DataSHA256 = newHash
	for i := range acq.Findings {
		for j := range acq.Findings[i].ObservationRefs {
			ref := &acq.Findings[i].ObservationRefs[j]
			if ref.PayloadHash == oldHash {
				ref.PayloadHash = newHash
			}
		}
	}
	for i := range acq.ObservationRefs {
		if acq.ObservationRefs[i].PayloadHash == oldHash {
			acq.ObservationRefs[i].PayloadHash = newHash
		}
	}
	delta := int64(len(replacement) - len(payload))
	for pass := range acq.Passes {
		for callIndex := range acq.Passes[pass].Calls {
			call := &acq.Passes[pass].Calls[callIndex]
			if call.DataSHA256 != oldHash {
				continue
			}
			call.DataSHA256 = newHash
			if call.Tool == evidencetools.RootedLauncherCensusTool && call.Status == string(ToolStatusOK) {
				call.Bytes += delta
				acq.SourceBytes += delta
			}
		}
	}
	acq.Findings = CanonicalAcquisitionFindings(acq.Findings)
	acq.FindingsHash = CanonicalAcquisitionFindingsHash(acq.Findings)
	acq.ArchiveHash = CanonicalAcquisitionArchiveHash(archive)
	acq.Hash = CanonicalAcquisitionHash(acq)
	return acq, archive
}

type launcherWitnessTestEnvelope struct {
	Tool         string                                 `json:"tool"`
	ToolStatus   string                                 `json:"tool_status"`
	Completeness string                                 `json:"completeness"`
	Data         evidencetools.RootedLauncherCensusData `json:"data"`
}

func TestV4LauncherCensusRepinnedTamper(t *testing.T) {
	fixture := newLauncherWitnessFixture(t, launcherWitnessMain("shapes.Ping()", false))
	acq, archive, _ := fixture.acquire(t)

	t.Run("wrong producing arguments", func(t *testing.T) {
		wrong := acq
		wrong.Passes = append([]AcquisitionPass(nil), acq.Passes...)
		for pass := range wrong.Passes {
			wrong.Passes[pass].Calls = append([]AcquisitionCall(nil), acq.Passes[pass].Calls...)
			for callIndex := range wrong.Passes[pass].Calls {
				call := &wrong.Passes[pass].Calls[callIndex]
				if call.Tool != evidencetools.RootedLauncherCensusTool {
					continue
				}
				call.Arguments = mustJSON(map[string]any{
					"inventory_reference": "sha256:" + strings.Repeat("0", 64),
					"authority_sha256":    strings.Repeat("1", 64),
					"requirement_hashes":  []string{strings.Repeat("2", 64)},
				})
				call.ArgumentsSHA256 = hashBytes(call.Arguments)
			}
		}
		wrong.Hash = CanonicalAcquisitionHash(wrong)
		if err := ValidateAcquisitionArchive(wrong, archive); err == nil ||
			!strings.Contains(err.Error(), "arguments") {
			t.Fatalf("wrong launcher arguments were admitted: %v", err)
		}
	})

	t.Run("wrong serviced keys with recomputed record hash", func(t *testing.T) {
		tampered := acq
		tampered.Passes = append([]AcquisitionPass(nil), acq.Passes...)
		for pass := range tampered.Passes {
			tampered.Passes[pass].Calls = append([]AcquisitionCall(nil), acq.Passes[pass].Calls...)
			for callIndex := range tampered.Passes[pass].Calls {
				call := &tampered.Passes[pass].Calls[callIndex]
				if call.Tool != evidencetools.RootedLauncherCensusTool {
					continue
				}
				call.Keys = call.Keys[:1]
			}
		}
		tampered.Hash = CanonicalAcquisitionHash(tampered)
		if err := ValidateAcquisitionArchive(tampered, archive); err != nil {
			t.Fatalf("recomputed self-hashes should stay structurally valid: %v", err)
		}
		if _, err := RederiveAcquisitionFindings(tampered, archive, fixture.replayInput()); err == nil {
			t.Fatal("a dropped serviced key was admitted")
		}
	})

	t.Run("call pass must match its containing pass", func(t *testing.T) {
		misplaced := cloneLauncherWitnessAcquisition(acq)
		var launcherCall AcquisitionCall
		for pass := range misplaced.Passes {
			calls := misplaced.Passes[pass].Calls
			for i := range calls {
				if calls[i].Tool == evidencetools.RootedLauncherCensusTool {
					launcherCall = calls[i]
					misplaced.Passes[pass].Calls = append(append([]AcquisitionCall(nil), calls[:i]...), calls[i+1:]...)
					break
				}
			}
		}
		if launcherCall.Pass != 2 {
			t.Fatalf("fixture launcher call is in pass %d", launcherCall.Pass)
		}
		misplaced.Passes[0].Calls = append(misplaced.Passes[0].Calls, launcherCall)
		misplaced.Hash = CanonicalAcquisitionHash(misplaced)
		if err := ValidateAcquisitionArchive(misplaced, archive); err == nil ||
			!strings.Contains(err.Error(), "inside pass") {
			t.Fatalf("a producing call in the wrong containing pass was admitted: %v", err)
		}
	})

	t.Run("second launcher batch is rejected", func(t *testing.T) {
		second := acq
		second.Passes = append([]AcquisitionPass(nil), acq.Passes...)
		var launcherCall AcquisitionCall
		for pass := range acq.Passes {
			for _, call := range acq.Passes[pass].Calls {
				if call.Tool == evidencetools.RootedLauncherCensusTool {
					launcherCall = call
					break
				}
			}
		}
		secondCall := launcherCall
		secondCall.ObservationID = "det-launcher-second"
		secondCall.Bytes = 0
		secondKey := *launcherCall.ObservationKey
		secondKey.ObservationID = secondCall.ObservationID
		secondCall.ObservationKey = &secondKey
		for pass := range second.Passes {
			second.Passes[pass].Calls = append([]AcquisitionCall(nil), acq.Passes[pass].Calls...)
			if second.Passes[pass].Number == launcherCall.Pass {
				second.Passes[pass].Calls = append(second.Passes[pass].Calls, secondCall)
			}
		}
		second.Calls = acq.Calls + 1
		second.Hash = CanonicalAcquisitionHash(second)
		if err := ValidateAcquisitionArchive(second, archive); err != nil {
			t.Fatalf("second-batch record should stay structurally valid: %v", err)
		}
		if _, err := RederiveAcquisitionFindings(second, archive, fixture.replayInput()); err == nil {
			t.Fatal("a second successful launcher batch was admitted")
		}
	})

	t.Run("rehashed certificate rows are rejected", func(t *testing.T) {
		tampered, tamperedArchive := retamperLauncherCensusPayload(t, acq, archive,
			func(envelope *launcherWitnessTestEnvelope) {
				envelope.Data.Census.Sites = nil
				envelope.Data.Census.CallSites = nil
				envelope.Data.Census.Complete = true
				envelope.Data.Census.Status = goanalysis.LauncherCensusAllDisabled
			})
		if err := ValidateAcquisitionArchive(tampered, tamperedArchive); err != nil {
			t.Fatalf("recomputed self-hashes should stay structurally valid: %v", err)
		}
		if _, err := RederiveAcquisitionFindings(tampered, tamperedArchive, fixture.replayInput()); err == nil {
			t.Fatal("rehashed certificate rows were admitted")
		}
	})

	t.Run("edited source with recomputed hashes is rejected", func(t *testing.T) {
		tampered, tamperedArchive := retamperLauncherCensusPayload(t, acq, archive,
			func(envelope *launcherWitnessTestEnvelope) {
				for i := range envelope.Data.Source.Packages {
					if len(envelope.Data.Source.Packages[i].Files) == 0 {
						continue
					}
					envelope.Data.Source.Packages[i].Files[0].Bytes = append(
						append([]byte(nil), envelope.Data.Source.Packages[i].Files[0].Bytes...),
						[]byte("\n// edited after capture\n")...)
					break
				}
			})
		if err := ValidateAcquisitionArchive(tampered, tamperedArchive); err != nil {
			t.Fatalf("recomputed self-hashes should stay structurally valid: %v", err)
		}
		if _, err := RederiveAcquisitionFindings(tampered, tamperedArchive, fixture.replayInput()); err == nil {
			t.Fatal("edited source was admitted")
		}
	})

	t.Run("repinned source bundle is rejected", func(t *testing.T) {
		tampered, tamperedArchive := retamperLauncherCensusPayload(t, acq, archive,
			func(envelope *launcherWitnessTestEnvelope) {
				replacement := strings.Repeat("0", 64)
				envelope.Data.Source.ContentHash = replacement
				envelope.Data.Binding.Build.ContentHash = replacement
				envelope.Data.Census.ContentHash = replacement
			})
		if err := ValidateAcquisitionArchive(tampered, tamperedArchive); err != nil {
			t.Fatalf("repinned self-hashes should validate structurally: %v", err)
		}
		if _, err := RederiveAcquisitionFindings(tampered, tamperedArchive, fixture.replayInput()); err == nil {
			t.Fatal("repinned source bundle was admitted")
		}
	})

	t.Run("incomplete envelope is rejected", func(t *testing.T) {
		tampered, tamperedArchive := retamperLauncherCensusPayload(t, acq, archive,
			func(envelope *launcherWitnessTestEnvelope) {
				envelope.Completeness = string(evidencetools.CompletenessPartial)
			})
		if err := ValidateAcquisitionArchive(tampered, tamperedArchive); err != nil {
			t.Fatalf("completeness drift should stay structurally valid: %v", err)
		}
		if _, err := RederiveAcquisitionFindings(tampered, tamperedArchive, fixture.replayInput()); err == nil {
			t.Fatal("an incomplete measurement envelope was admitted")
		}
	})

	t.Run("competing complete inventories are rejected", func(t *testing.T) {
		input := fixture.witnessInput(acq)
		var original RecordedObservation
		var envelope launcherCensusInventoryEnvelope
		for _, obs := range input.Observations {
			if obs.Tool != launcherCensusReleaseInventoryTool {
				continue
			}
			var candidate launcherCensusInventoryEnvelope
			if err := json.Unmarshal(obs.Payload, &candidate); err != nil {
				continue
			}
			if candidate.Data.Inventory.RawReference == "" {
				continue
			}
			original, envelope = obs, candidate
			break
		}
		if original.Key == nil {
			t.Fatal("fixture package inventory is missing")
		}
		variant := envelope
		variant.Data.Inventory.RawStream += "\n"
		sum := sha256.Sum256([]byte(variant.Data.Inventory.RawStream))
		digest := hex.EncodeToString(sum[:])
		variant.Data.Inventory.RawSHA256 = digest
		variant.Data.Inventory.RawReference = "sha256:" + digest
		variant.Data.Inventory.RawSize = len(variant.Data.Inventory.RawStream)
		variant.Data.Inventory.Run.RawSHA256 = digest
		variant.Data.InventoryRef = variant.Data.Inventory.RawReference
		if _, err := variant.Data.Inventory.AdmitEntrypoint(*fixture.releaseBinding); err != nil {
			t.Fatalf("variant inventory is not replay-admissible: %v", err)
		}
		payload, err := json.Marshal(variant)
		if err != nil {
			t.Fatal(err)
		}
		second := original
		second.ID = "det-inventory-second"
		key := *original.Key
		key.ObservationID = second.ID
		second.Key = &key
		second.Payload = payload
		second.DataSHA256 = hashBytes(payload)
		input.Observations = append(input.Observations, second)
		if _, err := launcherCensusInventoryFor(input, *fixture.releaseBinding,
			envelope.Data.InventoryRef); err == nil ||
			!strings.Contains(err.Error(), "more than one complete release inventory") {
			t.Fatalf("competing complete inventories were resolved: %v", err)
		}
	})

	t.Run("typed payload above the producer bound is rejected", func(t *testing.T) {
		padding := strings.Repeat("x", evidencetools.MaxTypedProofPayloadBytes)
		payload := []byte(`{"tool":"` + evidencetools.RootedLauncherCensusTool +
			`","tool_status":"OK","completeness":"PARTIAL","data":{"padding":"` + padding + `"}}`)
		if len(payload) > evidencetools.MaxSerializedProofObservationBytes {
			t.Fatalf("test payload %d also exceeds the full-envelope cap", len(payload))
		}
		obs := RecordedObservation{
			ID: "typed-overflow", Tool: evidencetools.RootedLauncherCensusTool,
			Status: string(ToolStatusOK), Completeness: evidencetools.CompletenessPartial,
			Payload: payload, DataSHA256: hashBytes(payload),
		}
		if _, _, err := decodeLauncherCensusWitness(obs); err == nil ||
			!strings.Contains(err.Error(), "proof-payload bound") {
			t.Fatalf("a typed payload above the producer bound was decoded: %v", err)
		}
	})

	t.Run("live non-reproducible receipt is downgraded", func(t *testing.T) {
		liveFixture := newLauncherWitnessFixture(t, launcherWitnessMain("shapes.Ping()", false))
		tools, closeTools := liveFixture.tools(t)
		defer closeTools()
		tools.Caller = launcherWitnessTamperCaller{
			inner: tools.Caller,
			mutate: func(obs *evidencetools.Observation) {
				receipt, ok := obs.Data.(map[string]any)
				if !ok {
					t.Fatalf("launcher receipt data type = %T", obs.Data)
				}
				census, ok := receipt["census"].(map[string]any)
				if !ok {
					t.Fatalf("launcher receipt certificate = %T", receipt["census"])
				}
				census["status"] = string(goanalysis.LauncherCensusAllDisabled)
				census["complete"] = true
			},
		}
		acq := AcquireEvidence(context.Background(), tools, liveFixture.acquisitionInput())
		archive, acq, err := BuildAcquisitionArchive(acq, acq.WitnessPayloads)
		if err != nil {
			t.Fatalf("rejected live receipt did not produce a valid record: %v", err)
		}
		var launcherCall *AcquisitionCall
		for pass := range acq.Passes {
			for callIndex := range acq.Passes[pass].Calls {
				call := &acq.Passes[pass].Calls[callIndex]
				if call.Tool == evidencetools.RootedLauncherCensusTool {
					launcherCall = call
				}
			}
		}
		if launcherCall == nil || launcherCall.Status == string(ToolStatusOK) || launcherCall.Bytes != 0 {
			t.Fatalf("non-reproducible receipt was retained as a successful measurement: %+v", launcherCall)
		}
		for _, obs := range archive.Observations {
			if obs.Tool == evidencetools.RootedLauncherCensusTool {
				t.Fatalf("non-reproducible launcher receipt was archived: %+v", obs)
			}
		}
		if len(acq.admittedLauncherKeys) != 0 ||
			len(launcherWitnessFindings(acq.Findings, AcquisitionFindingCommonBlocker)) != 0 {
			t.Fatalf("rejected receipt minted authority: %v %+v", acq.admittedLauncherKeys, acq.Findings)
		}
		if err := os.RemoveAll(liveFixture.root); err != nil {
			t.Fatal(err)
		}
		replayed, err := RederiveAcquisitionFindings(acq, archive, liveFixture.replayInput())
		if err != nil {
			t.Fatalf("replay of a downgraded measurement: %v", err)
		}
		if hashCanonical(replayed.Findings) != hashCanonical(acq.Findings) {
			t.Fatalf("downgraded replay drifted: %+v vs %+v", replayed.Findings, acq.Findings)
		}
		evaluation := EvaluatePrerequisites(liveFixture.evaluationInput(&replayed))
		if evaluation.Justified() {
			t.Fatalf("a rejected receipt was treated as evidence: %+v", evaluation)
		}
	})

	t.Run("missing inventory is rejected", func(t *testing.T) {
		input := fixture.witnessInput(acq)
		var retained []RecordedObservation
		for _, obs := range input.Observations {
			if obs.Tool != "package-inventory" {
				retained = append(retained, obs)
			}
		}
		input.Observations = retained
		if _, _, _, err := reduceLauncherCensusWitness(input); err == nil ||
			!strings.Contains(err.Error(), "inventory") {
			t.Fatalf("missing inventory was admitted: %v", err)
		}
	})

	t.Run("wrong producing pass is rejected", func(t *testing.T) {
		input := fixture.witnessInput(acq)
		for i := range input.Calls {
			if input.Calls[i].Tool == evidencetools.RootedLauncherCensusTool {
				input.Calls[i].Pass = 1
			}
		}
		if _, _, _, err := reduceLauncherCensusWitness(input); err == nil ||
			!strings.Contains(err.Error(), "pass 2") {
			t.Fatalf("a pass-one launcher receipt was admitted: %v", err)
		}
	})

	t.Run("wrong role is rejected", func(t *testing.T) {
		input := fixture.witnessInput(acq)
		mutated := false
		for i := range input.Observations {
			if input.Observations[i].Tool == evidencetools.RootedLauncherCensusTool {
				input.Observations[i].Role = VerificationRoleBlindReviewer
				mutated = true
			}
		}
		if !mutated {
			t.Fatal("launcher observation missing from the witness input")
		}
		if _, _, _, err := reduceLauncherCensusWitness(input); err == nil {
			t.Fatal("a foreign-role launcher receipt was admitted")
		}
	})

	t.Run("wrong session is rejected", func(t *testing.T) {
		input := fixture.witnessInput(acq)
		for i := range input.Observations {
			if input.Observations[i].Tool == evidencetools.RootedLauncherCensusTool {
				input.Observations[i].SessionID = "foreign-session"
			}
		}
		if _, _, _, err := reduceLauncherCensusWitness(input); err == nil {
			t.Fatal("a foreign-session launcher receipt was admitted")
		}
	})

	t.Run("orphan successful receipt is rejected", func(t *testing.T) {
		input := fixture.witnessInput(acq)
		var calls []AcquisitionCall
		for _, call := range input.Calls {
			if call.Tool == evidencetools.RootedLauncherCensusTool {
				continue
			}
			calls = append(calls, call)
		}
		input.Calls = calls
		if _, _, _, err := reduceLauncherCensusWitness(input); err == nil {
			t.Fatal("an orphan successful launcher receipt was admitted")
		}
	})

	t.Run("unselected successful call is rejected", func(t *testing.T) {
		input := fixture.witnessInput(acq)
		var observations []RecordedObservation
		for _, obs := range input.Observations {
			if obs.Tool == evidencetools.RootedLauncherCensusTool {
				continue
			}
			observations = append(observations, obs)
		}
		input.Observations = observations
		if _, _, _, err := reduceLauncherCensusWitness(input); err == nil {
			t.Fatal("an unselected successful launcher call was admitted")
		}
	})

	t.Run("repinned catalogue is rejected", func(t *testing.T) {
		document, err := fixture.authority.Document()
		if err != nil {
			t.Fatal(err)
		}
		document.Catalogue = append(document.Catalogue, goanalysis.LauncherSymbol{
			Package: launcherWitnessModule, Member: "Ping",
		})
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		sha := hashBytes(raw)
		profileValue := NewTriageProfile(TriageProfile{
			ID: document.ProfileID, Kind: TriageProfileRelease, Source: "reviewed-launcher-authority",
			ConfigurationDigest: CanonicalLauncherAuthorityConfigurationHash(document.Configuration),
			MaterialDigest:      sha,
		})
		input := fixture.witnessInput(acq)
		input.LauncherAuthority = &CapturedLauncherAuthority{SHA256: sha, Size: int64(len(raw)), Raw: raw}
		input.Profile = &profileValue
		binding := cloneRequirementBinding(fixture.requirement)
		binding.Profile = cloneTriageProfile(&profileValue)
		binding.ProfileDigest = profileDigestOf(&profileValue)
		binding.Hash = CanonicalPrerequisiteRequirementBindingHash(*binding)
		input.RequirementBinding = binding
		input.Requirements = binding.Requirements
		if _, _, _, err := reduceLauncherCensusWitness(input); err == nil {
			t.Fatal("a repinned launcher catalogue was admitted")
		}
	})
}

func TestV4LauncherCensusSerializedBlocker(t *testing.T) {
	fixture := newLauncherWitnessFixture(t, launcherWitnessMain("shapes.Ping()", false))
	cohort := fixture.cohort(t)
	acq, _, _ := fixture.acquire(t)
	key := cohort.Keys[0]

	var refs []ReachabilityObservationRef
	for _, ref := range acq.ObservationRefs {
		switch ref.Tool {
		case "package-inventory", evidencetools.RootedLauncherCensusTool:
			refs = append(refs, ref)
		}
	}
	if len(refs) != 2 || !launcherBlockerSupportRefs(refs) {
		t.Fatalf("fixture witnesses are not the exact launcher pair: %+v", refs)
	}
	index := 0
	scope := prerequisiteScopeFor(fixture.planInput())
	forged := AcquisitionFinding{
		Kind:    AcquisitionFindingCommonBlocker,
		Basis:   AcquisitionBasisRootedLauncherCensus,
		Subject: key.Subject, Detail: "forged serialized common blocker",
		AffectedEntry: key.AffectedEntry, AffectedEntryIndex: &index, Branch: key.Branch,
		CoveredBranches:    []string{key.Branch},
		ClosedAbsenceScope: &scope,
		Qualified:          true, ReleaseBound: true,
		Coverage:        evidencetools.CompletenessComplete,
		EvidenceRefs:    []string{"forged-evidence"},
		ObservationRefs: refs,
	}
	record := acq
	record.Findings = []AcquisitionFinding{forged}
	record.admittedLauncherKeys = nil
	record.admittedOperationKeys = nil
	record.FindingsHash = CanonicalAcquisitionFindingsHash(record.Findings)
	record.Hash = CanonicalAcquisitionHash(record)
	if err := record.Validate(); err != nil {
		t.Fatalf("the forged record should be structurally valid: %v", err)
	}

	evaluation := EvaluatePrerequisites(fixture.evaluationInput(&record))
	if evaluation.Justified() {
		t.Fatalf("a serialized common blocker adjudicated the launcher premise: %+v", evaluation)
	}
	if status := evaluation.PremiseStatus(key); status == PrerequisitePremiseBlocked {
		t.Fatalf("a serialized common blocker blocked the exact premise: %+v", evaluation)
	}
	if len(record.admittedLauncherKeys) != 0 {
		t.Fatalf("a serialized finding populated the qualifier admission map: %v", record.admittedLauncherKeys)
	}

	// A forged basis with every serialized field is still not admission, but
	// an exact reducer-minted fingerprint is: prove the evaluator path is not
	// simply rejecting every launcher finding.
	live, _, _ := fixture.acquire(t)
	liveEval := EvaluatePrerequisites(fixture.evaluationInput(&live))
	if status := liveEval.PremiseStatus(key); status != PrerequisitePremiseBlocked {
		t.Fatalf("a genuine reducer admission did not block the exact premise: %s", status)
	}

	// The fingerprint binds the exact serialized finding. Editing it while
	// retaining the live admission map must defeat the projection.
	tampered := cloneLauncherWitnessAcquisition(live)
	for i := range tampered.Findings {
		finding := &tampered.Findings[i]
		if finding.Kind == AcquisitionFindingCommonBlocker && finding.Branch == key.Branch &&
			finding.Subject == key.Subject && sameAffectedIndex(finding.AffectedEntryIndex, key.AffectedEntryIndex) {
			finding.Detail += " (edited after qualification)"
		}
	}
	tamperedEval := EvaluatePrerequisites(fixture.evaluationInput(&tampered))
	if status := tamperedEval.PremiseStatus(key); status == PrerequisitePremiseBlocked {
		t.Fatalf("an edited blocker fingerprint still blocked the premise: %+v", tamperedEval.Premises)
	}

	refTampered := cloneLauncherWitnessAcquisition(live)
	for i := range refTampered.Findings {
		finding := &refTampered.Findings[i]
		if finding.Kind != AcquisitionFindingCommonBlocker || finding.Branch != key.Branch ||
			finding.Subject != key.Subject {
			continue
		}
		finding.ObservationRefs[0].PayloadHash = strings.Repeat("0", 64)
	}
	refEval := EvaluatePrerequisites(fixture.evaluationInput(&refTampered))
	if status := refEval.PremiseStatus(key); status == PrerequisitePremiseBlocked {
		t.Fatalf("an edited supporting reference still blocked the premise: %+v", refEval.Premises)
	}
}

func TestV4LauncherCensusStage0Pin(t *testing.T) {
	fixture := newLauncherWitnessFixture(t, launcherWitnessMain("shapes.Ping()", false))
	cohort := fixture.cohort(t)
	pin, err := PrepareLauncherCensusForStage0(fixture.stage0Result())
	if err != nil {
		t.Fatalf("prepare launcher pin: %v", err)
	}
	if pin == nil {
		t.Fatal("a prepared authority produced no launcher pin")
	}
	if hashCanonical(pin) != hashCanonical(cohort.preparedPin()) {
		t.Fatalf("Stage 0 pin differs from the planner cohort pin: %+v vs %+v", pin, cohort.preparedPin())
	}

	unprepared := fixture.stage0Result()
	unprepared.Investigation.LauncherAuthority = nil
	if pin, err := PrepareLauncherCensusForStage0(unprepared); err != nil || pin != nil {
		t.Fatalf("an unprepared session produced a launcher pin: %+v (%v)", pin, err)
	}

	drifted := fixture.stage0Result()
	profile := *drifted.Investigation.Profile
	profile.MaterialDigest = strings.Repeat("0", 64)
	drifted.Investigation.Profile = &profile
	if _, err := PrepareLauncherCensusForStage0(drifted); err == nil {
		t.Fatal("a drifted authority/profile produced a launcher pin")
	}
}

func TestV4LauncherCensusOfflineRoundTrip(t *testing.T) {
	cases := []struct {
		name     string
		main     string
		negative bool
	}{
		{
			name: "named disabled profile",
			main: launcherWitnessMain(`enabled := false
	if enabled {
		shapes.Serve()
	}`, false),
			negative: true,
		},
		{
			name:     "independently pinned enabled profile",
			main:     launcherWitnessMain("shapes.Serve()", false),
			negative: false,
		},
		{
			name: "callback override is non-polar",
			main: launcherWitnessMain(`modes := map[string]bool{"serve": true}
	if modes["other"] {
		shapes.Serve()
	}`, false),
			negative: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newLauncherWitnessFixture(t, tc.main)
			cohort := fixture.cohort(t)
			acq, archive, _ := fixture.acquire(t)

			// The production writer indents the acquisition artifact; replay
			// decodes the stored RawMessage arguments. Round-trip the record
			// through that exact encoder/decoder before any offline check.
			encodedAcq, err := encodeAgentDocument(acq)
			if err != nil {
				t.Fatalf("encode acquisition record: %v", err)
			}
			var persisted EvidenceAcquisition
			if err := strictAgentJSON(encodedAcq, &persisted); err != nil {
				t.Fatalf("decode acquisition record: %v", err)
			}
			if err := persisted.Validate(); err != nil {
				t.Fatalf("round-tripped acquisition record is invalid: %v", err)
			}
			if got, want := hashCanonical(persisted), hashCanonical(acq); got != want {
				t.Fatalf("round-tripped acquisition identity drifted: %s != %s", got, want)
			}
			indented := false
			for _, pass := range persisted.Passes {
				for _, call := range pass.Calls {
					if call.Tool == evidencetools.RootedLauncherCensusTool &&
						strings.Contains(string(call.Arguments), "\n") {
						indented = true
					}
				}
			}
			if !indented {
				t.Fatal("production encoder did not reformat launcher arguments; the replay whitespace path is unexercised")
			}

			// Persist and re-read both independent inputs exactly as
			// publication and offline replay do.
			inputsDir := t.TempDir()
			if err := (ArtifactWriter{}).WriteInvestigationInputs(t.Context(), inputsDir,
				fixture.investigationInputs()); err != nil {
				t.Fatalf("persist investigation inputs: %v", err)
			}
			loadedInputs, err := ReadInvestigationInputs(inputsDir)
			if err != nil {
				t.Fatalf("read investigation inputs: %v", err)
			}
			if loadedInputs.LauncherAuthority == nil ||
				hashCanonical(loadedInputs.LauncherAuthority) != hashCanonical(fixture.authority) {
				t.Fatalf("archived launcher authority drifted: %+v", loadedInputs.LauncherAuthority)
			}
			archivePath := filepath.Join(t.TempDir(), "acquisition-observations.json")
			rawArchive, err := json.Marshal(archive)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(archivePath, rawArchive, 0o644); err != nil {
				t.Fatal(err)
			}
			decodedArchive, err := ReadObservationArchive(archivePath)
			if err != nil {
				t.Fatalf("read acquisition archive: %v", err)
			}

			// The live publication rebind sees the in-memory archive and the
			// prepared authority; it is the answer the run records.
			published := fixture.rebuildAnswer(t, acq, &archive, fixture.authority)

			// From here on there is no synthetic checkout: replay must rely
			// only on the archived payloads and the independently restored
			// authority blob.
			if err := os.RemoveAll(fixture.root); err != nil {
				t.Fatal(err)
			}
			rederived, err := RederiveAcquisitionFindings(persisted, decodedArchive,
				fixture.replayInputWith(loadedInputs.LauncherAuthority))
			if err != nil {
				t.Fatalf("offline launcher rederivation: %v", err)
			}
			if got, want := hashCanonical(rederived.Findings), hashCanonical(acq.Findings); got != want {
				t.Fatalf("offline findings drifted: %s != %s", got, want)
			}
			if got, want := hashCanonical(rederived.ObservationRefs), hashCanonical(acq.ObservationRefs); got != want {
				t.Fatalf("offline observation refs drifted: %s != %s", got, want)
			}
			if got, want := hashCanonical(rederived.admittedLauncherKeys), hashCanonical(acq.admittedLauncherKeys); got != want {
				t.Fatalf("offline launcher admissions drifted: %v != %v", rederived.admittedLauncherKeys, acq.admittedLauncherKeys)
			}
			replayed := fixture.rebuildAnswer(t, persisted, &decodedArchive, loadedInputs.LauncherAuthority)
			if got, want := hashCanonical(replayed), hashCanonical(published); got != want {
				t.Fatalf("offline answer drifted: %+v != %+v", replayed, published)
			}
			// The receipt is proof bytes, not authority: without the
			// independently archived blob replay must fail even though the
			// payload still carries its claimed certificate and pins.
			if _, err := RederiveAcquisitionFindings(persisted, decodedArchive,
				fixture.replayInputWith(nil)); err == nil {
				t.Fatal("the proof payload supplied missing launcher authority")
			}

			blockers := launcherWitnessFindings(acq.Findings, AcquisitionFindingCommonBlocker)
			unresolved := launcherWitnessFindings(acq.Findings, AcquisitionFindingLauncherCensusUnresolved)
			if tc.negative {
				if len(acq.admittedLauncherKeys) != len(cohort.Keys) || len(blockers) != len(cohort.Keys) || len(unresolved) != 0 {
					t.Fatalf("disabled profile admissions = %v blockers %+v unresolved %+v, want %d exact blockers",
						acq.admittedLauncherKeys, blockers, unresolved, len(cohort.Keys))
				}
			} else {
				if len(acq.admittedLauncherKeys) != 0 || len(blockers) != 0 {
					t.Fatalf("non-polar profile minted launcher authority: %v %+v", acq.admittedLauncherKeys, blockers)
				}
				if len(unresolved) != len(cohort.Keys) {
					t.Fatalf("non-polar profile findings = %+v, want %d exact unresolved premises", unresolved, len(cohort.Keys))
				}
			}
		})
	}
}
