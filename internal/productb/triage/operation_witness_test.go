package triage

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/davniy/izyan/internal/affected"
	canonicaldomain "github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/repository"
	canonicalvulnerability "github.com/davniy/izyan/internal/vulnerability"
)

const operationWitnessModule = "example.test/shapes"

type operationWitnessFixture struct {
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
	// cacheRoot is set by the archived-module fixture variant so replay can
	// prove the download cache is not needed after capture.
	cacheRoot string
}

func newOperationWitnessFixture(t *testing.T, scoreBody string) *operationWitnessFixture {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module "+operationWitnessModule+"\n\ngo 1.23\n")
	write("shapes.go", `package shapes

type Steady struct{}
type Alternate struct{}

type Scorer interface{ Score() }

func Process(s Scorer) { drive(s) }
func drive(s Scorer) { s.Score() }

func (Steady) Score() { `+scoreBody+` }
func (Alternate) Score() { _ = Steady{}.Calibrate() }
func (Steady) Calibrate() bool { return true }
`)
	write("cmd/selected/main.go", `package main

import "example.test/shapes"

func main() { shapes.Process(shapes.Steady{}) }
`)
	write("cmd/other/main.go", `package main

import "example.test/shapes"

func main() { _ = shapes.Steady{}.Calibrate() }
`)
	recipe := []byte("version: 2\nbuilds:\n  - id: shapes\n    main: ./cmd/selected\n")
	write(".goreleaser.yml", string(recipe))
	recipeSum := sha256.Sum256(recipe)

	targetBuild := canonicaldomain.ProductTarget{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGOEnabled: false,
		Source: canonicaldomain.ProductTargetSourceOperatorDeclared, Scope: canonicaldomain.ProductTargetScopeOperator,
	}
	snapshot := canonicaldomain.ProductSnapshot{
		Repository: root, Commit: "operation-witness", ContentHash: "",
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
	advisory := []byte(`{"id":"GO-TEST-SHAPES","affected":[{"package":{"name":"example.test/shapes","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.test/shapes","symbols":["Steady.Calibrate"]}]}}]}`)
	vuln := &canonicaldomain.Vulnerability{
		ID: "GO-TEST-SHAPES", AffectedPackages: []canonicaldomain.AffectedPackage{{Path: operationWitnessModule}},
	}
	session, err := evidencetools.NewSession(evidencetools.SessionConfig{
		CVEID:                  "GO-TEST-SHAPES",
		SnapshotRoot:           root,
		ExternalSHA:            "operation-witness",
		GOOS:                   targetBuild.GOOS,
		GOARCH:                 targetBuild.GOARCH,
		CGOEnabled:             targetBuild.CGOEnabled,
		Target:                 &targetBuild,
		ReleaseScope:           &scope,
		AllowAcquisitionCensus: true,
		Strict:                 true,
		AllowToolchain:         true,
		VulnSource: canonicalvulnerability.StaticSource{Vulns: map[string]*canonicaldomain.Vulnerability{
			"GO-TEST-SHAPES": vuln,
		}},
		GoTool: affected.ExecGoTool{Env: []string{"GOFLAGS=", "GOTOOLCHAIN=local"}},
		Audit:  evidencetools.NopAudit{},
	})
	if err != nil {
		t.Fatalf("evidence session: %v", err)
	}
	binding, err := affected.BindReleasePackageScope(root, session.Build, scope)
	if err != nil {
		t.Fatalf("bind release scope: %v", err)
	}
	index := 0
	requirement := PrerequisiteRequirement{
		AdvisoryDigest: hashBytes(advisory), AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Branch: "op", Kind: PrerequisiteRequirementOperation,
		Subject: operationWitnessModule + ".Steady.Calibrate",
		Package: operationWitnessModule, Symbol: "Steady.Calibrate", Receiver: "Steady",
		Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "shapes-calibrate", Source: "archived-advisory",
			Locator: "affected[0].ecosystem_specific.imports[0].symbols[0]",
		},
	}
	requirements := CanonicalPrerequisiteRequirements([]PrerequisiteRequirement{requirement})
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion, FindingID: "vex-shapes",
			Vulnerability: Vulnerability{IDs: []string{"GO-TEST-SHAPES"}},
			Target:        Target{Repository: root, Revision: "operation-witness"},
		},
		Raw: []byte(`{"finding_id":"vex-shapes"}`),
	}
	finding.SHA256 = hashBytes(finding.Raw)
	profileValue := NewTriageProfile(TriageProfile{
		ID: "shapes-release", Kind: TriageProfileRelease, Source: "operator-declared",
		ConfigurationDigest: "shapes-config", MaterialDigest: "shapes-material",
	})
	profile := &profileValue
	target := &TriageTarget{
		Kind: TriageTargetReleaseBuild, SnapshotHash: hash, Entrypoint: scope.Entrypoint,
		Build: &targetBuild, RecipeRef: scope.RecipeRef, RecipeSHA256: scope.RecipeSHA256,
		RecipeBuildID: scope.RecipeBuildID, ModuleRoot: scope.ModuleRoot,
	}
	requirementBinding := &PrerequisiteRequirementBinding{
		SchemaVersion: PrerequisiteRequirementsSchemaVersion, DerivationPolicy: PrerequisiteRequirementDerivationPolicy,
		FindingID: "vex-shapes", FindingInputHash: hashCanonical(finding.Finding),
		SnapshotHash: hash, RequestedTarget: target, RequestedTargetHash: hashCanonical(*target),
		RequestedTargetAbsent: false, Profile: profile, ProfileDigest: profileDigestOf(profile), ProfileAbsent: false,
		PrimaryAdvisoryDigest: hashBytes(advisory), PrimaryAdvisoryAbsent: false,
		AffectedEntryInventoryCount: 1,
		Requirements:                requirements,
		RequirementsHash:            CanonicalPrerequisiteRequirementsHash(requirements),
		Entries: []PrerequisiteEntryBinding{{
			AffectedEntry: "affected[0]", EntryIndex: 0, Module: operationWitnessModule, Ecosystem: "Go",
			Disposition: "REVIEWED_DESCRIPTOR", RequirementIndexes: []int{0},
		}},
	}
	requirementBinding.Hash = CanonicalPrerequisiteRequirementBindingHash(*requirementBinding)
	if err := ValidatePrerequisiteRequirementBinding(*requirementBinding); err != nil {
		t.Fatalf("requirement binding: %v", err)
	}
	return &operationWitnessFixture{
		root: root, advisory: advisory, target: target, snapshotHash: hash,
		releaseScope: &scope, releaseBinding: &binding, requirement: requirementBinding,
		profile: profile, measuredBuild: hashCanonical(binding.Build), session: session,
	}
}

func (f *operationWitnessFixture) tools(t *testing.T) (*DeterministicTools, func()) {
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

func (f *operationWitnessFixture) acquire(t *testing.T) (EvidenceAcquisition, ObservationArchive, *DeterministicTools) {
	t.Helper()
	tools, closeTools := f.tools(t)
	defer closeTools()
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxToolCalls: 8, MaxSourceBytes: 256 << 10, Deadline: time.Minute})
	acq := AcquireEvidence(context.Background(), tools, AcquisitionInput{
		FindingID: "vex-shapes", SnapshotHash: f.snapshotHash,
		Scope:          DecisionScope{SnapshotHash: f.snapshotHash, Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: hashBytes(f.advisory), AdvisoryEntry: "affected[0]", AdvisoryRaw: f.advisory,
		RequestedTarget: f.target, RequestedProfile: f.profile.ID, Profile: f.profile,
		RequirementBinding: f.requirement, Requirements: f.requirement.Requirements,
		MeasuredBuildHash: f.measuredBuild, EffectiveBuildHash: "build-shapes", Budget: budget,
		ReleaseScope: f.releaseScope, ReleaseScopeBinding: f.releaseBinding,
	})
	archive, acq, err := BuildAcquisitionArchive(acq, acq.WitnessPayloads)
	if err != nil {
		t.Fatalf("acquisition archive: %v", err)
	}
	return acq, archive, tools
}

func (f *operationWitnessFixture) replayInput() AcquisitionReplayInput {
	return AcquisitionReplayInput{
		FindingID: "vex-shapes", SnapshotHash: f.snapshotHash,
		Scope:          DecisionScope{SnapshotHash: f.snapshotHash, Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: hashBytes(f.advisory), AdvisoryEntry: "affected[0]", AdvisoryRaw: f.advisory,
		Target: f.target, Profile: f.profile, MeasuredBuildHash: f.measuredBuild,
		EffectiveBuildHash: "build-shapes",
		ReleaseScope:       f.releaseScope, ReleaseScopeBinding: f.releaseBinding,
		Requirements: f.requirement.Requirements, RequirementBinding: f.requirement,
	}
}

func operationPremiseKey(t *testing.T, binding *PrerequisiteRequirementBinding) PrerequisiteKey {
	t.Helper()
	plan := BuildPrerequisitePlan(PrerequisitePlanInput{
		FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash,
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, AffectedEntry: "affected[0]",
		Target: binding.RequestedTarget, Profile: binding.Profile, Requirements: binding.Requirements, RequirementBinding: binding,
	})
	for _, key := range plan.Keys {
		if key.Premise == PrerequisitePremiseOperation {
			return key
		}
	}
	t.Fatal("operation premise key missing from the independent plan")
	return PrerequisiteKey{}
}

func TestV4AnchoredOperationRoundTrip(t *testing.T) {
	fixture := newOperationWitnessFixture(t, "")
	acq, archive, _ := fixture.acquire(t)
	var blocker *AcquisitionFinding
	for i := range acq.Findings {
		if acq.Findings[i].Kind == AcquisitionFindingDefectOperationAbsent {
			blocker = &acq.Findings[i]
		}
	}
	if blocker == nil {
		t.Fatalf("acquisition issued no operation blocker: findings=%+v calls=%+v", acq.Findings, acq.Passes)
	}
	if blocker.Basis != AcquisitionBasisRootedNoInvocation || blocker.Coverage != evidencetools.CompletenessComplete ||
		!blocker.Qualified || blocker.AffectedEntryIndex == nil || len(blocker.ObservationRefs) != 2 {
		t.Fatalf("blocker is not the typed rooted projection: %+v", blocker)
	}
	if acq.Calls > AcquisitionMaxCalls || acq.SourceBytes > AcquisitionMaxSourceBytes {
		t.Fatalf("acquisition budget exceeded: calls=%d bytes=%d", acq.Calls, acq.SourceBytes)
	}
	key := operationPremiseKey(t, fixture.requirement)
	var censusCall *AcquisitionCall
	for p := range acq.Passes {
		for c := range acq.Passes[p].Calls {
			call := &acq.Passes[p].Calls[c]
			if call.Tool == evidencetools.RootedOperationCensusTool && call.Executed {
				censusCall = call
			}
		}
	}
	if censusCall == nil || len(censusCall.Keys) != 1 || censusCall.Keys[0].String() != key.String() {
		t.Fatalf("census call did not carry the exact serviced key: %+v", censusCall)
	}

	// Offline replay after the source tree is gone: the archived bytes are
	// the only input to the recomputed census.
	if err := os.RemoveAll(fixture.root); err != nil {
		t.Fatal(err)
	}
	replayed, err := RederiveAcquisitionFindings(acq, archive, fixture.replayInput())
	if err != nil {
		t.Fatalf("offline rederivation: %v", err)
	}
	if hashCanonical(replayed.Findings) != hashCanonical(acq.Findings) {
		t.Fatalf("replayed findings drifted:\n got %+v\nwant %+v", replayed.Findings, acq.Findings)
	}
	evaluation := EvaluatePrerequisites(PrerequisiteInput{
		FindingID: "vex-shapes", SnapshotHash: fixture.snapshotHash,
		AdvisoryDigest: hashBytes(fixture.advisory), AffectedEntry: "affected[0]",
		Target: fixture.target, Profile: fixture.profile, MeasuredBuildHash: fixture.measuredBuild,
		EffectiveBuildHash: "build-shapes",
		ReleaseScope:       fixture.releaseScope, RequirementBinding: fixture.requirement,
		Requirements: fixture.requirement.Requirements, Acquisition: &replayed,
	})
	premiseKey := operationPremiseKey(t, fixture.requirement)
	if evaluation.PremiseStatus(premiseKey) != PrerequisitePremiseBlocked {
		t.Fatalf("operation premise = %s, want BLOCKED; evaluation=%+v", evaluation.PremiseStatus(premiseKey), evaluation)
	}
	if evaluation.Status != PrerequisiteBlocked || evaluation.Exploitability != ExploitabilityNotExploitable {
		t.Fatalf("evaluation = %+v", evaluation)
	}
}

func TestV4AnchoredOperationResiduals(t *testing.T) {
	// A direct invocation on the rooted path defeats absence and must remain
	// an exact unresolved operation premise, never a positive operation
	// finding.
	fixture := newOperationWitnessFixture(t, "_ = Steady{}.Calibrate()")
	acq, archive, _ := fixture.acquire(t)
	for _, finding := range acq.Findings {
		if finding.Kind == AcquisitionFindingDefectOperationAbsent {
			t.Fatalf("a possible invocation produced an operation-absence blocker: %+v", finding)
		}
		if finding.Kind == AcquisitionFindingExactOperationPresent {
			t.Fatalf("the defensive census emitted a positive operation finding: %+v", finding)
		}
	}
	var residual *AcquisitionFinding
	for i := range acq.Findings {
		if acq.Findings[i].Kind == AcquisitionFindingUnresolved &&
			acq.Findings[i].Subject == operationWitnessModule+".Steady.Calibrate" {
			residual = &acq.Findings[i]
		}
	}
	if residual == nil {
		t.Fatalf("possible invocation did not remain an exact residual: %+v", acq.Findings)
	}
	if residual.Branch != "op" || residual.AffectedEntry != "affected[0]" || residual.AffectedEntryIndex == nil {
		t.Fatalf("residual is not bound to the exact operation premise: %+v", residual)
	}
	if _, err := RederiveAcquisitionFindings(acq, archive, fixture.replayInput()); err != nil {
		t.Fatalf("residual replay: %v", err)
	}
	evaluation := EvaluatePrerequisites(PrerequisiteInput{
		FindingID: "vex-shapes", SnapshotHash: fixture.snapshotHash,
		AdvisoryDigest: hashBytes(fixture.advisory), AffectedEntry: "affected[0]",
		Target: fixture.target, Profile: fixture.profile, MeasuredBuildHash: fixture.measuredBuild,
		EffectiveBuildHash: "build-shapes",
		ReleaseScope:       fixture.releaseScope, RequirementBinding: fixture.requirement,
		Requirements: fixture.requirement.Requirements, Acquisition: &acq,
	})
	if evaluation.Justified() {
		t.Fatalf("possible invocation was adjudicated: %+v", evaluation)
	}
	if evaluation.PremiseStatus(operationPremiseKey(t, fixture.requirement)) == PrerequisitePremiseBlocked {
		t.Fatalf("possible invocation blocked the operation premise: %+v", evaluation)
	}

}

// retamperCensusPayload rewrites one archived census payload and recomputes
// every affected acquisition self-hash so validation reaches the semantic
// recomputation. A producer that trusted the recorded census would admit it.
func retamperCensusPayload(t *testing.T, acq EvidenceAcquisition, archive ObservationArchive,
	mutate func(*evidencetools.RootedOperationCensusData)) (EvidenceAcquisition, ObservationArchive) {
	t.Helper()
	acq = cloneLauncherWitnessAcquisition(acq)
	archive = cloneObservationArchive(archive)
	var obsIndex = -1
	for i := range archive.Observations {
		if archive.Observations[i].Tool == evidencetools.RootedOperationCensusTool {
			obsIndex = i
			break
		}
	}
	if obsIndex < 0 {
		t.Fatal("census observation missing from archive")
	}
	obs := archive.Observations[obsIndex]
	oldHash := obs.DataSHA256
	payload := archive.Payloads[oldHash]
	var envelope struct {
		Tool         string                                  `json:"tool"`
		ToolStatus   string                                  `json:"tool_status"`
		Completeness string                                  `json:"completeness"`
		Data         evidencetools.RootedOperationCensusData `json:"data"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		t.Fatal(err)
	}
	mutate(&envelope.Data)
	canonical, err := json.Marshal(envelope.Data.Census)
	if err != nil {
		t.Fatal(err)
	}
	envelope.Data.CensusSHA256 = hashBytes(canonical)
	payload, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	newHash := hashBytes(payload)
	archive.Payloads[newHash] = payload
	delete(archive.Payloads, oldHash)
	archive.Observations[obsIndex].DataSHA256 = newHash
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
	var byteDelta int64
	for p := range acq.Passes {
		for c := range acq.Passes[p].Calls {
			if acq.Passes[p].Calls[c].DataSHA256 == oldHash {
				byteDelta += int64(len(payload)) - acq.Passes[p].Calls[c].Bytes
				acq.Passes[p].Calls[c].DataSHA256 = newHash
				acq.Passes[p].Calls[c].Bytes = int64(len(payload))
			}
		}
	}
	acq.SourceBytes += byteDelta
	acq.Findings = CanonicalAcquisitionFindings(acq.Findings)
	acq.FindingsHash = CanonicalAcquisitionFindingsHash(acq.Findings)
	acq.ArchiveHash = CanonicalAcquisitionArchiveHash(archive)
	acq.Hash = CanonicalAcquisitionHash(acq)
	return acq, archive
}

func TestV4AnchoredOperationRejectsRepinnedTamper(t *testing.T) {
	fixture := newOperationWitnessFixture(t, "")
	acq, archive, _ := fixture.acquire(t)

	// Wrong producing arguments with a recomputed call hash are rejected
	// against the archived observation's canonical arguments.
	wrong := acq
	wrong.Passes = append([]AcquisitionPass(nil), acq.Passes...)
	for p := range wrong.Passes {
		wrong.Passes[p].Calls = append([]AcquisitionCall(nil), acq.Passes[p].Calls...)
		for c := range wrong.Passes[p].Calls {
			call := &wrong.Passes[p].Calls[c]
			if call.Tool != evidencetools.RootedOperationCensusTool {
				continue
			}
			call.Arguments = mustJSON(map[string]any{
				"inventory_reference": "sha256:" + strings.Repeat("0", 64),
				"requirements":        []any{},
			})
			call.ArgumentsSHA256 = hashBytes(call.Arguments)
		}
	}
	wrong.Hash = CanonicalAcquisitionHash(wrong)
	if err := ValidateAcquisitionArchive(wrong, archive); err == nil ||
		!strings.Contains(err.Error(), "arguments") {
		t.Fatalf("wrong census arguments were admitted: %v", err)
	}

	// Drop the recorded route rows and recompute every self-hash. Semantic
	// recomputation from the archived source must reject it.
	tampered, tamperedArchive := retamperCensusPayload(t, acq, archive, func(data *evidencetools.RootedOperationCensusData) {
		data.Census.Calls = nil
		data.Census.Adoptions = nil
	})
	if err := ValidateAcquisitionArchive(tampered, tamperedArchive); err != nil {
		t.Fatalf("recomputed self-hashes should keep the record internally consistent: %v", err)
	}
	if _, err := RederiveAcquisitionFindings(tampered, tamperedArchive, fixture.replayInput()); err == nil {
		t.Fatal("recomputed self-hash route deletion was admitted")
	}

	// Repin the source bundle to a different snapshot hash. The independent
	// release binding must reject the payload even when the payload's own
	// hashes are consistent.
	repinned, repinnedArchive := retamperCensusPayload(t, acq, archive, func(data *evidencetools.RootedOperationCensusData) {
		data.Source.ContentHash = strings.Repeat("0", 64)
		data.Binding.Build.ContentHash = strings.Repeat("0", 64)
	})
	if err := ValidateAcquisitionArchive(repinned, repinnedArchive); err != nil {
		t.Fatalf("repinned self-hashes should validate structurally: %v", err)
	}
	if _, err := RederiveAcquisitionFindings(repinned, repinnedArchive, fixture.replayInput()); err == nil {
		t.Fatal("repinned source bundle was admitted against the independent binding")
	}
}

func TestV4RawOperationFindingCannotBlockWithoutBasis(t *testing.T) {
	index := 0
	raw := AcquisitionFinding{
		Kind: AcquisitionFindingDefectOperationAbsent, Basis: AcquisitionBasisRootedNoInvocation,
		Subject:       operationWitnessModule + ".Steady.Calibrate",
		AffectedEntry: "affected[0]", AffectedEntryIndex: &index, Branch: "op",
		Qualified: true, Coverage: evidencetools.CompletenessComplete,
		ObservationRefs: []ReachabilityObservationRef{
			{ID: "a", Tool: "rooted_operation_census", Owner: VerificationRoleAcquisition, SessionID: "s",
				RunID: "r", SessionRole: SessionRoleAcquisition, Phase: SessionPhaseAcquisition, PayloadHash: "h1"},
			{ID: "b", Tool: "package-inventory", Owner: VerificationRoleAcquisition, SessionID: "s",
				RunID: "r", SessionRole: SessionRoleAcquisition, Phase: SessionPhaseAcquisition, PayloadHash: "h2"},
		},
	}
	requirements := CanonicalPrerequisiteRequirements([]PrerequisiteRequirement{{
		AdvisoryDigest: "sha256:raw", AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Branch: "op", Kind: PrerequisiteRequirementOperation,
		Subject: operationWitnessModule + ".Steady.Calibrate", Package: operationWitnessModule,
		Symbol: "Steady.Calibrate", Receiver: "Steady",
	}})
	scope := prerequisiteScopeFor(PrerequisitePlanInput{
		FindingID: "vex-raw", SnapshotHash: "snap-raw", AdvisoryDigest: "sha256:raw",
		AffectedEntry: "affected[0]",
	})
	acq := EvidenceAcquisition{
		SchemaVersion: EvidenceAcquisitionSchemaVersionV4, FindingID: "vex-raw", SnapshotHash: "snap-raw",
		RunID: "r", AcquisitionOwner: VerificationRoleAcquisition, AcquisitionSessionID: "s",
		Scope: &scope, AdvisoryDigest: "sha256:raw", AdvisoryEntry: "affected[0]",
		Requirements: requirements, RequirementSetHash: CanonicalPrerequisiteRequirementsHash(requirements),
		Findings: []AcquisitionFinding{raw},
	}
	in := PrerequisiteInput{
		FindingID: "vex-raw", SnapshotHash: "snap-raw", AdvisoryDigest: "sha256:raw",
		AffectedEntry: "affected[0]", Acquisition: &acq, Requirements: requirements,
	}
	evaluation := EvaluatePrerequisites(in)
	if evaluation.Justified() {
		t.Fatalf("serialized v4 operation basis without qualifier admission blocked the premise: %+v", evaluation)
	}
}

func TestV4AnchoredOperationRequiresMeasuredReleaseProfile(t *testing.T) {
	fixture := newOperationWitnessFixture(t, "")
	base := PrerequisitePlanInput{
		FindingID: "vex-shapes", SnapshotHash: fixture.snapshotHash,
		MeasuredBuildHash: fixture.measuredBuild, Target: fixture.target, Profile: fixture.profile,
		ReleaseScope: fixture.releaseScope, ReleaseScopeBinding: fixture.releaseBinding,
		RequirementBinding: fixture.requirement,
	}
	if err := operationCensusReleaseGate(base, fixture.releaseBinding); err != nil {
		t.Fatalf("complete release profile was refused: %v", err)
	}
	for name, mutate := range map[string]func(*PrerequisitePlanInput){
		"missing measured build": func(in *PrerequisitePlanInput) { in.MeasuredBuildHash = "" },
		"wrong measured build":   func(in *PrerequisitePlanInput) { in.MeasuredBuildHash = strings.Repeat("0", 64) },
		"missing profile":        func(in *PrerequisitePlanInput) { in.Profile = nil },
		"source target":          func(in *PrerequisitePlanInput) { in.Target.Kind = TriageTargetSourceSnapshot },
	} {
		t.Run(name, func(t *testing.T) {
			in := base
			if in.Target != nil {
				target := *in.Target
				in.Target = &target
			}
			mutate(&in)
			if err := operationCensusReleaseGate(in, fixture.releaseBinding); err == nil {
				t.Fatal("incomplete release profile was admitted")
			}
		})
	}
}

type operationArchiveGoTool struct {
	packages []byte
	modules  []byte
}

func (t *operationArchiveGoTool) ListModules(context.Context, string, canonicaldomain.ProductSnapshot) ([]byte, string, error) {
	return t.modules, "go list -m -json all", nil
}

func (t *operationArchiveGoTool) ListPackages(context.Context, string, canonicaldomain.ProductSnapshot) ([]byte, error) {
	return t.packages, nil
}

func (t *operationArchiveGoTool) ListPackagesScope(context.Context, string, canonicaldomain.ProductSnapshot, bool) ([]byte, error) {
	return t.packages, nil
}

func (t *operationArchiveGoTool) ListEntrypointPackages(context.Context, string, canonicaldomain.ProductSnapshot, string) ([]byte, error) {
	return t.packages, nil
}

func (t *operationArchiveGoTool) ListEntrypointModules(context.Context, string, canonicaldomain.ProductSnapshot,
	affected.ReleasePackageScopeBinding) ([]byte, error) {
	return t.modules, nil
}

func operationArchiveWitnessZip(t *testing.T, coord module.Version, files map[string][]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := coord.Path + "@" + coord.Version + "/"
	for _, name := range names {
		header := &zip.FileHeader{Name: prefix + name, Method: zip.Store}
		writer, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatalf("create archive member %q: %v", name, err)
		}
		if _, err := writer.Write(files[name]); err != nil {
			t.Fatalf("write archive member %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close module archive: %v", err)
	}
	return buf.Bytes()
}

func operationArchiveWitnessH1(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "module.zip")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	h1, err := dirhash.HashZip(path, dirhash.Hash1)
	if err != nil {
		t.Fatalf("hash module archive independently: %v", err)
	}
	return h1
}

func operationArchiveWitnessSingleH1(t *testing.T, _ module.Version, rel string, raw []byte) string {
	t.Helper()
	// Go's version/go.mod checksum is a single-file h1 over the literal
	// module-relative name, without the module@version prefix.
	h1, err := dirhash.Hash1([]string{rel}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	})
	if err != nil {
		t.Fatalf("hash single module file independently: %v", err)
	}
	return h1
}

func newOperationArchiveWitnessFixture(t *testing.T) *operationWitnessFixture {
	t.Helper()
	root := t.TempDir()
	cacheRoot := t.TempDir()
	write := func(rel, content string) {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dep := module.Version{Path: "example.test/remote", Version: "v1.0.0"}
	depGoMod := []byte("module example.test/remote\n\ngo 1.21\n")
	depSource := []byte(`package pkg

type Thing struct{}

func (Thing) Do() {}
func Other() {}
func Remote() {}
`)
	zipRaw := operationArchiveWitnessZip(t, dep, map[string][]byte{
		"go.mod":     depGoMod,
		"pkg/dep.go": depSource,
	})
	zipH1 := operationArchiveWitnessH1(t, zipRaw)
	goModH1 := operationArchiveWitnessSingleH1(t, dep, "go.mod", depGoMod)
	releaseGoSum := []byte(dep.Path + " " + dep.Version + " " + zipH1 + "\n" +
		dep.Path + " " + dep.Version + "/go.mod " + goModH1 + "\n")

	write("go.mod", "module "+operationWitnessModule+"\n\ngo 1.23\n\nrequire "+dep.Path+" "+dep.Version+"\n")
	write("go.sum", string(releaseGoSum))
	write("shapes.go", `package shapes

type Steady struct{}
type Alternate struct{}

type Scorer interface{ Score() }

func Process(s Scorer) { drive(s) }
func drive(s Scorer) { s.Score() }

func (Steady) Score() { _ = Steady{}.Calibrate() }
func (Alternate) Score() { _ = Steady{}.Calibrate() }
func (Steady) Calibrate() bool { return true }
`)
	write("cmd/selected/main.go", `package main

import (
	"example.test/remote/pkg"
	"example.test/shapes"
)

func main() { shapes.Process(shapes.Steady{}); pkg.Other() }
`)
	recipe := []byte("version: 2\nbuilds:\n  - id: shapes\n    main: ./cmd/selected\n")
	write(".goreleaser.yml", string(recipe))
	recipeSum := sha256.Sum256(recipe)

	targetBuild := canonicaldomain.ProductTarget{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGOEnabled: false,
		Source: canonicaldomain.ProductTargetSourceOperatorDeclared, Scope: canonicaldomain.ProductTargetScopeOperator,
	}
	hash, err := repository.ContentHash(root)
	if err != nil {
		t.Fatal(err)
	}
	scope := affected.ReleasePackageScope{
		Target: targetBuild, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "shapes",
		ModuleRoot: ".", Entrypoint: "./cmd/selected",
	}
	advisory := []byte(`{"id":"GO-TEST-SHAPES","affected":[{"package":{"name":"example.test/remote/pkg","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.test/remote/pkg","symbols":["Thing.Do"]}]}}]}`)
	vuln := &canonicaldomain.Vulnerability{
		ID: "GO-TEST-SHAPES", AffectedPackages: []canonicaldomain.AffectedPackage{{Path: operationWitnessModule}},
	}
	tool := &operationArchiveGoTool{}
	session, err := evidencetools.NewSession(evidencetools.SessionConfig{
		CVEID:                  "GO-TEST-SHAPES",
		SnapshotRoot:           root,
		ExternalSHA:            "operation-archive-witness",
		GOOS:                   targetBuild.GOOS,
		GOARCH:                 targetBuild.GOARCH,
		CGOEnabled:             targetBuild.CGOEnabled,
		Target:                 &targetBuild,
		ReleaseScope:           &scope,
		ModCacheRoot:           cacheRoot,
		AllowAcquisitionCensus: true,
		Strict:                 true,
		AllowToolchain:         true,
		VulnSource: canonicalvulnerability.StaticSource{Vulns: map[string]*canonicaldomain.Vulnerability{
			"GO-TEST-SHAPES": vuln,
		}},
		GoTool: tool,
		Audit:  evidencetools.NopAudit{},
	})
	if err != nil {
		t.Fatalf("evidence session: %v", err)
	}
	binding, err := affected.BindReleasePackageScope(root, session.Build, scope)
	if err != nil {
		t.Fatalf("bind release scope: %v", err)
	}
	if binding.Build.ContentHash != hash {
		t.Fatalf("fixture content hash drifted")
	}
	snapshotRoot := binding.Build.Repository

	escapedPath, err := module.EscapePath(dep.Path)
	if err != nil {
		t.Fatal(err)
	}
	escapedVersion, err := module.EscapeVersion(dep.Version)
	if err != nil {
		t.Fatal(err)
	}
	zipDir := filepath.Join(cacheRoot, "cache", "download", filepath.FromSlash(escapedPath), "@v")
	if err := os.MkdirAll(zipDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zipDir, escapedVersion+".zip"), zipRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	remoteDir := filepath.Join(cacheRoot, filepath.FromSlash(escapedPath+"@"+escapedVersion), "pkg")
	if err := os.MkdirAll(remoteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteDir, "dep.go"),
		[]byte("package pkg\n\nfunc Extracted() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	packages := []affected.Package{
		{
			ImportPath: binding.RootImportPath, Name: "main",
			Dir:     filepath.Join(snapshotRoot, filepath.FromSlash(binding.PackageDir)),
			GoFiles: []string{"main.go"},
			Module:  &affected.Module{Path: operationWitnessModule, Main: true},
			Imports: []string{"example.test/remote/pkg", operationWitnessModule},
			Deps:    []string{"example.test/remote/pkg", operationWitnessModule},
		},
		{
			ImportPath: operationWitnessModule, Name: "shapes", DepOnly: true,
			Dir:     snapshotRoot,
			GoFiles: []string{"shapes.go"},
			Module:  &affected.Module{Path: operationWitnessModule, Main: true},
		},
		{
			ImportPath: "example.test/remote/pkg", Name: "pkg", DepOnly: true,
			Dir:     remoteDir,
			GoFiles: []string{"dep.go"},
			Module:  &affected.Module{Path: dep.Path, Version: dep.Version},
		},
	}
	packageRaw, err := json.Marshal(packages)
	if err != nil {
		t.Fatal(err)
	}
	selectionRows := []affected.Module{
		{Path: operationWitnessModule, Main: true},
		{Path: dep.Path, Version: dep.Version},
	}
	var stream strings.Builder
	for _, row := range selectionRows {
		encoded, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		stream.Write(encoded)
		stream.WriteByte('\n')
	}
	tool.packages = packageRaw
	tool.modules = []byte(stream.String())
	fixtureInventory := affected.RecordEntrypointPackageInventory(packageRaw, nil, session.Build, binding)
	if _, err := fixtureInventory.AdmitEntrypoint(binding); err != nil {
		t.Fatalf("fixture package inventory does not admit: %v", err)
	}

	index := 0
	requirement := PrerequisiteRequirement{
		AdvisoryDigest: hashBytes(advisory), AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Branch: "op", Kind: PrerequisiteRequirementOperation,
		Subject: "example.test/remote/pkg.Thing.Do",
		Package: "example.test/remote/pkg", Symbol: "Thing.Do", Receiver: "Thing",
		Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "shapes-calibrate", Source: "archived-advisory",
			Locator: "affected[0].ecosystem_specific.imports[0].symbols[0]",
		},
	}
	requirements := CanonicalPrerequisiteRequirements([]PrerequisiteRequirement{requirement})
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion, FindingID: "vex-shapes",
			Vulnerability: Vulnerability{IDs: []string{"GO-TEST-SHAPES"}},
			Target:        Target{Repository: root, Revision: "operation-witness"},
		},
		Raw: []byte(`{"finding_id":"vex-shapes"}`),
	}
	finding.SHA256 = hashBytes(finding.Raw)
	profileValue := NewTriageProfile(TriageProfile{
		ID: "shapes-release", Kind: TriageProfileRelease, Source: "operator-declared",
		ConfigurationDigest: "shapes-config", MaterialDigest: "shapes-material",
	})
	profile := &profileValue
	target := &TriageTarget{
		Kind: TriageTargetReleaseBuild, SnapshotHash: hash, Entrypoint: scope.Entrypoint,
		Build: &targetBuild, RecipeRef: scope.RecipeRef, RecipeSHA256: scope.RecipeSHA256,
		RecipeBuildID: scope.RecipeBuildID, ModuleRoot: scope.ModuleRoot,
	}
	requirementBinding := &PrerequisiteRequirementBinding{
		SchemaVersion: PrerequisiteRequirementsSchemaVersion, DerivationPolicy: PrerequisiteRequirementDerivationPolicy,
		FindingID: "vex-shapes", FindingInputHash: hashCanonical(finding.Finding),
		SnapshotHash: hash, RequestedTarget: target, RequestedTargetHash: hashCanonical(*target),
		RequestedTargetAbsent: false, Profile: profile, ProfileDigest: profileDigestOf(profile), ProfileAbsent: false,
		PrimaryAdvisoryDigest: hashBytes(advisory), PrimaryAdvisoryAbsent: false,
		AffectedEntryInventoryCount: 1,
		Requirements:                requirements,
		RequirementsHash:            CanonicalPrerequisiteRequirementsHash(requirements),
		Entries: []PrerequisiteEntryBinding{{
			AffectedEntry: "affected[0]", EntryIndex: 0, Module: "example.test/remote/pkg", Ecosystem: "Go",
			Disposition: "REVIEWED_DESCRIPTOR", RequirementIndexes: []int{0},
		}},
	}
	requirementBinding.Hash = CanonicalPrerequisiteRequirementBindingHash(*requirementBinding)
	if err := ValidatePrerequisiteRequirementBinding(*requirementBinding); err != nil {
		t.Fatalf("requirement binding: %v", err)
	}
	return &operationWitnessFixture{
		root: root, advisory: advisory, target: target, snapshotHash: hash,
		releaseScope: &scope, releaseBinding: &binding, requirement: requirementBinding,
		profile: profile, measuredBuild: hashCanonical(binding.Build), session: session,
		cacheRoot: cacheRoot,
	}
}

func operationWitnessInputForArchive(fixture *operationWitnessFixture, acq EvidenceAcquisition,
	archive ObservationArchive) operationCensusWitnessInput {
	var observations []RecordedObservation
	for _, obs := range archive.Observations {
		if obs.Tool != "package-inventory" && obs.Tool != evidencetools.RootedOperationCensusTool {
			continue
		}
		payload, ok := archive.Payloads[obs.DataSHA256]
		if !ok {
			continue
		}
		copied := obs
		copied.Payload = append(json.RawMessage(nil), payload...)
		observations = append(observations, copied)
	}
	var calls []AcquisitionCall
	for _, pass := range acq.Passes {
		calls = append(calls, pass.Calls...)
	}
	return operationCensusWitnessInput{
		FindingID: "vex-shapes", SnapshotHash: fixture.snapshotHash,
		EffectiveBuildHash: "build-shapes", MeasuredBuildHash: fixture.measuredBuild,
		AdvisoryDigest: hashBytes(fixture.advisory), AdvisoryEntry: "affected[0]",
		AdvisoryRaw: fixture.advisory, Target: fixture.target,
		ReleaseScope: fixture.releaseScope, ReleaseScopeBinding: fixture.releaseBinding,
		Requirements: fixture.requirement.Requirements, RequirementBinding: fixture.requirement,
		Observations: observations, Calls: calls, Context: context.Background(),
	}
}

func TestV4OperationQualificationUsesLiveDeadline(t *testing.T) {
	fixture := newOperationArchiveWitnessFixture(t)
	acq, archive, _ := fixture.acquire(t)
	input := operationWitnessInputForArchive(fixture, acq, archive)

	var candidate RecordedObservation
	var inventoryObservations []RecordedObservation
	for _, obs := range input.Observations {
		switch obs.Tool {
		case evidencetools.RootedOperationCensusTool:
			candidate = obs
		case "package-inventory":
			inventoryObservations = append(inventoryObservations, obs)
		}
	}
	var call AcquisitionCall
	for _, candidateCall := range input.Calls {
		if candidateCall.Tool == evidencetools.RootedOperationCensusTool && candidateCall.Executed {
			call = candidateCall
			break
		}
	}
	if candidate.ID == "" || call.Tool == "" || len(inventoryObservations) == 0 {
		t.Fatalf("fixture lacks a qualified operation receipt: candidate=%+v call=%+v inventory=%d",
			candidate.ID, call.Tool, len(inventoryObservations))
	}

	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	state := &acquisitionState{
		in: AcquisitionInput{
			FindingID: input.FindingID, SnapshotHash: input.SnapshotHash,
			AdvisoryDigest: input.AdvisoryDigest, AdvisoryEntry: input.AdvisoryEntry,
			AdvisoryRaw: input.AdvisoryRaw, RequestedTarget: input.Target, Profile: fixture.profile,
			ReleaseScope: input.ReleaseScope, ReleaseScopeBinding: input.ReleaseScopeBinding,
			MeasuredBuildHash: input.MeasuredBuildHash, EffectiveBuildHash: input.EffectiveBuildHash,
			Requirements: input.Requirements, RequirementBinding: input.RequirementBinding,
		},
		acq:               acq,
		probeObservations: inventoryObservations,
		liveContext:       expired,
	}
	if _, err := state.qualifyOperationCensusReceipt(candidate, call); err == nil {
		t.Fatal("operation receipt was qualified after the live deadline expired")
	}
}

func TestV4OperationArchiveReplay(t *testing.T) {
	fixture := newOperationArchiveWitnessFixture(t)
	acq, archive, _ := fixture.acquire(t)

	// A v2 receipt whose archived sources are fully admitted is no longer
	// categorically rejected: the complete no-invocation census must project
	// one qualified operation finding.
	var blocker *AcquisitionFinding
	for i := range acq.Findings {
		if acq.Findings[i].Kind == AcquisitionFindingDefectOperationAbsent {
			blocker = &acq.Findings[i]
		}
	}
	if blocker == nil || !blocker.Qualified || blocker.Basis != AcquisitionBasisRootedNoInvocation ||
		blocker.Subject != "example.test/remote/pkg.Thing.Do" {
		t.Fatalf("v2 attachment did not project the admitted remote negative: findings=%+v", acq.Findings)
	}
	if len(acq.admittedOperationKeys) != 1 {
		t.Fatalf("archive attachment admitted operation keys: %v", acq.admittedOperationKeys)
	}
	var censusObs *RecordedObservation
	for i := range archive.Observations {
		if archive.Observations[i].Tool == evidencetools.RootedOperationCensusTool {
			censusObs = &archive.Observations[i]
		}
	}
	if censusObs == nil {
		var tools []string
		for _, obs := range archive.Observations {
			tools = append(tools, obs.Tool+":"+obs.Status+":"+string(obs.Completeness))
		}
		var witnessed []string
		for _, obs := range acq.WitnessPayloads {
			witnessed = append(witnessed, obs.Tool+":"+obs.Status+":"+string(obs.Completeness))
		}
		t.Fatalf("census observation missing from archive: tools=%v witnessed=%v findings=%+v calls=%+v", tools, witnessed, acq.Findings, acq.Passes)
	}
	payload := archive.Payloads[censusObs.DataSHA256]
	var envelope struct {
		Data evidencetools.RootedOperationCensusData `json:"data"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.Schema != evidencetools.RootedOperationCensusReceiptSchemaV2 ||
		envelope.Data.ArchivedModules == nil || len(envelope.Data.ArchivedModules.Modules) != 1 {
		t.Fatalf("census receipt is not a v2 attachment: %+v", envelope.Data)
	}

	// A v2 receipt must resolve its owning pass-one inventory. Without the
	// archived inventory observation it is rejected instead of silently
	// dropping the attachment.
	var recordedCalls []AcquisitionCall
	for _, pass := range acq.Passes {
		recordedCalls = append(recordedCalls, pass.Calls...)
	}
	censusCopy := *censusObs
	censusCopy.Payload = append(json.RawMessage(nil), payload...)
	missingInventory := operationCensusWitnessInput{
		FindingID: "vex-shapes", SnapshotHash: fixture.snapshotHash,
		EffectiveBuildHash: "build-shapes", MeasuredBuildHash: fixture.measuredBuild,
		AdvisoryDigest: hashBytes(fixture.advisory), AdvisoryEntry: "affected[0]",
		AdvisoryRaw: fixture.advisory, Target: fixture.target,
		ReleaseScope: fixture.releaseScope, ReleaseScopeBinding: fixture.releaseBinding,
		Requirements: fixture.requirement.Requirements, RequirementBinding: fixture.requirement,
		Observations: []RecordedObservation{censusCopy}, Calls: recordedCalls,
		Context: context.Background(),
	}
	if _, _, _, err := reduceOperationCensusWitnesses(missingInventory); err == nil ||
		!strings.Contains(err.Error(), "inventory") {
		t.Fatalf("v2 receipt without its owning inventory was not rejected: %v", err)
	}

	// Offline replay after deleting the synthetic snapshot and cache.
	if err := os.RemoveAll(fixture.root); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(fixture.cacheRoot); err != nil {
		t.Fatal(err)
	}
	replayed, err := RederiveAcquisitionFindings(acq, archive, fixture.replayInput())
	if err != nil {
		t.Fatalf("offline archive replay: %v", err)
	}
	if hashCanonical(replayed.Findings) != hashCanonical(acq.Findings) {
		t.Fatalf("replayed findings drifted:\n got %+v\nwant %+v", replayed.Findings, acq.Findings)
	}
	evaluation := EvaluatePrerequisites(PrerequisiteInput{
		FindingID: "vex-shapes", SnapshotHash: fixture.snapshotHash,
		AdvisoryDigest: hashBytes(fixture.advisory), AffectedEntry: "affected[0]",
		Target: fixture.target, Profile: fixture.profile, MeasuredBuildHash: fixture.measuredBuild,
		EffectiveBuildHash: "build-shapes",
		ReleaseScope:       fixture.releaseScope, RequirementBinding: fixture.requirement,
		Requirements: fixture.requirement.Requirements, Acquisition: &replayed,
	})
	if evaluation.Status != PrerequisiteBlocked || evaluation.Exploitability != ExploitabilityNotExploitable {
		t.Fatalf("archive replay did not adjudicate the admitted operation premise: %+v", evaluation)
	}
	if evaluation.PremiseStatus(operationPremiseKey(t, fixture.requirement)) != PrerequisitePremiseBlocked {
		t.Fatalf("archive replay did not block the admitted operation premise: %+v", evaluation)
	}

	// Historical v2 receipts were recorded before the verified sources
	// entered the derivation. Rebuilding the exact local-only result and
	// re-signing the payload must remain readable, without gaining negative
	// authority that the historical derivation did not have.
	var archivedInventory affected.PackageInventoryMeasurement
	for i := range archive.Observations {
		inspected := archive.Observations[i]
		if inspected.Tool != "package-inventory" {
			continue
		}
		raw, ok := archive.Payloads[inspected.DataSHA256]
		if !ok {
			continue
		}
		var inventoryEnvelope struct {
			Data struct {
				Inventory affected.PackageInventoryMeasurement `json:"inventory"`
			} `json:"data"`
		}
		if err := json.Unmarshal(raw, &inventoryEnvelope); err != nil {
			t.Fatalf("archived inventory payload: %v", err)
		}
		archivedInventory = inventoryEnvelope.Data.Inventory
		break
	}
	if archivedInventory.RawReference == "" {
		t.Fatal("archived inventory measurement is missing")
	}
	historicalCensus, err := goanalysis.DeriveRootedOperationCensus(context.Background(),
		*fixture.releaseBinding, archivedInventory, envelope.Data.Source, envelope.Data.Selectors)
	if err != nil {
		t.Fatalf("historical local-only derivation: %v", err)
	}
	if historicalCensus.Complete {
		t.Fatalf("historical local-only derivation unexpectedly closed: %+v", historicalCensus)
	}
	historical, historicalArchive := retamperCensusPayload(t, acq, archive, func(data *evidencetools.RootedOperationCensusData) {
		data.Census = historicalCensus
	})
	if _, _, _, err := reduceOperationCensusWitnesses(operationWitnessInputForArchive(fixture, historical, historicalArchive)); err != nil {
		t.Fatalf("historical v2 receipt was not readable: %v", err)
	}

	// Mutating an authenticated ZIP member is rejected by the archived h1.
	zipTampered, zipArchive := retamperCensusPayload(t, acq, archive, func(data *evidencetools.RootedOperationCensusData) {
		dep := module.Version{Path: "example.test/remote", Version: "v1.0.0"}
		data.ArchivedModules.Modules[0].ZIP = operationArchiveWitnessZip(t, dep, map[string][]byte{
			"go.mod":     []byte("module example.test/remote\n\ngo 1.21\n"),
			"pkg/dep.go": []byte("package pkg\n\nfunc Changed() {}\n"),
		})
	})
	if err := ValidateAcquisitionArchive(zipTampered, zipArchive); err != nil {
		t.Fatalf("recomputed hashes should stay structurally valid: %v", err)
	}
	if _, err := RederiveAcquisitionFindings(zipTampered, zipArchive, fixture.replayInput()); err == nil {
		t.Fatal("tampered ZIP was admitted")
	}

	// Changing the ZIP and go.sum together still fails the independently
	// anchored snapshot manifest.
	bothTampered, bothArchive := retamperCensusPayload(t, acq, archive, func(data *evidencetools.RootedOperationCensusData) {
		dep := module.Version{Path: "example.test/remote", Version: "v1.0.0"}
		changedGoMod := []byte("module example.test/remote\n\ngo 1.21\n")
		changedSource := []byte("package pkg\n\nfunc Changed() {}\n")
		changedZip := operationArchiveWitnessZip(t, dep, map[string][]byte{
			"go.mod":     changedGoMod,
			"pkg/dep.go": changedSource,
		})
		data.ArchivedModules.Modules[0].ZIP = changedZip
		data.ArchivedModules.GoSum = []byte(
			dep.Path + " " + dep.Version + " " + operationArchiveWitnessH1(t, changedZip) + "\n" +
				dep.Path + " " + dep.Version + "/go.mod " +
				operationArchiveWitnessSingleH1(t, dep, "go.mod", changedGoMod) + "\n")
	})
	if err := ValidateAcquisitionArchive(bothTampered, bothArchive); err != nil {
		t.Fatalf("recomputed hashes should stay structurally valid: %v", err)
	}
	if _, err := RederiveAcquisitionFindings(bothTampered, bothArchive, fixture.replayInput()); err == nil {
		t.Fatal("paired ZIP and go.sum tamper was admitted")
	}

	// A foreign selection reference is rejected by the planner.
	selectionTampered, selectionArchive := retamperCensusPayload(t, acq, archive, func(data *evidencetools.RootedOperationCensusData) {
		data.ArchivedModules.SelectionReference = "sha256:" + strings.Repeat("0", 64)
	})
	if _, err := RederiveAcquisitionFindings(selectionTampered, selectionArchive, fixture.replayInput()); err == nil {
		t.Fatal("foreign selection reference was admitted")
	}

	// Removing the archive from a v2 receipt is a schema/pairing failure.
	missing, missingArchive := retamperCensusPayload(t, acq, archive, func(data *evidencetools.RootedOperationCensusData) {
		data.ArchivedModules.Modules = nil
	})
	if _, err := RederiveAcquisitionFindings(missing, missingArchive, fixture.replayInput()); err == nil {
		t.Fatal("v2 receipt without an archive was admitted")
	}

	// Mutating the recorded complete result cannot survive semantic
	// recomputation from the archived bytes.
	forged, forgedArchive := retamperCensusPayload(t, acq, archive, func(data *evidencetools.RootedOperationCensusData) {
		data.Census.Subjects[0].Status = "UNRESOLVED"
		data.Census.Subjects[0].Reason = "forged"
	})
	if _, err := RederiveAcquisitionFindings(forged, forgedArchive, fixture.replayInput()); err == nil {
		t.Fatal("forged complete census was admitted")
	}
}
