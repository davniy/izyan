package triage

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	canonicaldomain "github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	domain "github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/productb/vulnerability"
)

// kernelSession runs the real unreachability tool against the mini fixture:
// the observation and its archive record come from the production code
// paths, not from a hand-built payload.
func kernelSession(t *testing.T) (*evidencetools.Session, string) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "unreachability-session"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := evidencetools.NewSession(evidencetools.SessionConfig{
		SnapshotRoot: root, Audit: evidencetools.NopAudit{}, GOOS: "darwin", GOARCH: "arm64",
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, root
}

// kernelObservation records the tool's observation the way the attempt
// archive does and returns the record.
func kernelObservation(t *testing.T, s *evidencetools.Session, args json.RawMessage) RecordedObservation {
	t.Helper()
	return kernelObservationAttempt(t, s, "run-1", 1, args)
}

// kernelObservationAttempt records one production-path observation under the
// supplied run/attempt identity.
func kernelObservationAttempt(t *testing.T, s *evidencetools.Session, runID string, attempt int, args json.RawMessage) RecordedObservation {
	t.Helper()
	ctx := context.Background()
	client, err := s.Connect(ctx)
	if err != nil {
		t.Fatalf("session connect: %v", err)
	}
	defer client.Close()
	d := &DeterministicTools{
		Caller:  ClientCaller{Client: client},
		Catalog: CatalogFromCheckCatalog(evidencetools.DefaultCheckCatalog()),
	}
	store := NewRunObservationStore(runID, attempt)
	d.ObservationStore = store
	obs := d.Call(ctx, evidencetools.SymbolUnreachabilityTool, args)
	if obs.Status != ToolStatusOK {
		t.Fatalf("tool call = %+v", obs)
	}
	recorded := store.Observations()
	if len(recorded) != 1 || recorded[0].Tool != evidencetools.SymbolUnreachabilityTool {
		t.Fatalf("archive = %+v", recorded)
	}
	return recorded[0]
}

// unreachSubjects is the fixture advisory's declared vulnerable symbol set.
func unreachSubjects() []FalsifierSubject {
	return []FalsifierSubject{
		{Package: "example.com/sessiondep/vulnlib", Symbol: "OrphanA"},
		{Package: "example.com/sessiondep/vulnlib", Symbol: "OrphanB"},
	}
}

// unreachArgs renders the read-only symbol-unreachability request the
// fixture session answers.
func unreachArgs(t *testing.T) json.RawMessage {
	t.Helper()
	type ref struct {
		Package string `json:"package"`
		Symbol  string `json:"symbol"`
	}
	subjects := make([]ref, 0, len(unreachSubjects()))
	for _, s := range unreachSubjects() {
		subjects = append(subjects, ref{Package: s.Package, Symbol: s.Symbol})
	}
	raw, err := json.Marshal(struct {
		Module   string `json:"module"`
		Subjects []ref  `json:"subjects"`
	}{Module: "example.com/sessiondep", Subjects: subjects})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// stage0ForKernel grounds a Stage 0 result on the snapshot the session
// recorded: the module is present at an affected version and the advisory
// declares the two orphan symbols.
func stage0ForKernel(obs RecordedObservation, s *evidencetools.Session) Stage0Result {
	s0 := goodStage0()
	// The deadness question is evaluated without a deployment perimeter: a
	// lowering rule firing on unrelated exposure would obscure whether the
	// observation itself minted a reduction.
	s0.Materials.Deploy = nil
	s0.Snapshot.ContentHash = obs.SnapshotHash
	build := canonicaldomain.EffectiveBuildContext(s.Build)
	s0.Materials.PackageBuild = &build
	s0.PackageCheck.Class = CheckAffectedRange
	s0.PackageCheck.ResolvedPath = "example.com/sessiondep"
	s0.PackageCheck.ClaimedVersion = "v0.5.0"
	s0.PackageCheck.ResolvedVersion = "v0.5.0"
	vuln := domain.Vulnerability{
		ID:      "CVE-2099-0001",
		Module:  "example.com/sessiondep",
		Package: "example.com/sessiondep/vulnlib",
		AffectedSymbols: []domain.SymbolRef{
			{Package: "example.com/sessiondep/vulnlib", Symbol: "OrphanA"},
			{Package: "example.com/sessiondep/vulnlib", Symbol: "OrphanB"},
		},
	}
	projection := AdvisoryProjectionFromVulnerability(vuln)
	s0.Resolution = &AdvisoryResolution{
		Vulnerability: &vuln,
		Projection:    projection,
		Record: vulnerability.FrozenAdvisory{
			Source: "osv", SHA256: strings.Repeat("ab", 32), ResolvedID: "CVE-2099-0001",
		},
	}
	return s0
}

// TestUnreachabilityObservationApprovalRequiresClosedKernel: every way the
// kernel can stay open — limitations, partial completeness, an error
// status, a foreign snapshot, a missing build context, an unclosed
// checklist or a foreign tool — is rejected by the observation contract the
// proposal verifier still applies. No proof exists without a complete,
// run-bound observation.
func TestUnreachabilityObservationApprovalRequiresClosedKernel(t *testing.T) {
	s, _ := kernelSession(t)
	base := kernelObservation(t, s, unreachArgs(t))
	s0 := stage0ForKernel(base, s)
	if approved, why := UnreachabilityObservationApproved(base, s0); !approved {
		t.Fatalf("complete fixture observation rejected: %s", why)
	}

	cases := []struct {
		name   string
		mutate func(o *RecordedObservation)
	}{
		{name: "open gap in the kernel", mutate: func(o *RecordedObservation) {
			o.Payload = json.RawMessage(`{"data":{"result":{"complete":true,"declaration_complete":true,"limitations":["dep call site unverified"]}}}`)
		}},
		{name: "partial", mutate: func(o *RecordedObservation) { o.Completeness = evidencetools.CompletenessPartial }},
		{name: "error status", mutate: func(o *RecordedObservation) { o.Status = ToolStatusError }},
		{name: "other snapshot", mutate: func(o *RecordedObservation) { o.SnapshotHash = "sha256:another" }},
		{name: "no build context", mutate: func(o *RecordedObservation) { o.BuildContextHash = "" }},
		{name: "kernel did not close", mutate: func(o *RecordedObservation) {
			o.Payload = json.RawMessage(`{"data":{"result":{"complete":false,"declaration_complete":true}}}`)
		}},
		{name: "declarations unresolved", mutate: func(o *RecordedObservation) {
			o.Payload = json.RawMessage(`{"data":{"result":{"complete":true,"declaration_complete":false}}}`)
		}},
		{name: "unparseable payload", mutate: func(o *RecordedObservation) { o.Payload = json.RawMessage(`not-json`) }},
		{name: "foreign tool", mutate: func(o *RecordedObservation) { o.Tool = "verify_code_absence" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs := base
			obs.EvidenceRefs = append([]string(nil), base.EvidenceRefs...)
			tc.mutate(&obs)
			approved, why := UnreachabilityObservationApproved(obs, s0)
			if approved {
				t.Fatalf("open observation approved: %+v", obs)
			}
			if why == "" {
				t.Fatalf("open observation carries no rejection reason: %+v", obs)
			}
		})
	}
}

// TestFalsifierVerifierAdmitsKernelBackedLocusFunction: an agent proposal of
// the unreachability kind is admissible exactly when the kernel's own
// complete observation backs it — the proposal shapes the claim, the checker
// decides it.
func TestFalsifierVerifierAdmitsKernelBackedLocusFunction(t *testing.T) {
	s, _ := kernelSession(t)
	obs := kernelObservation(t, s, unreachArgs(t))
	s0 := stage0ForKernel(obs, s)
	subjects := unreachSubjects()

	src := sourceFixture()
	src.condition.Kind = FalsifierLocusFunctionAbsent
	src.condition.ExpectedSubjects = append([]FalsifierSubject(nil), subjects...)
	src.condition.SnapshotHash = obs.SnapshotHash
	src.condition.BuildContextHash = obs.BuildContextHash
	src.condition.DefectSemantics = &canonicaldomain.DefectSemanticsContract{Mode: canonicaldomain.DefectSemanticsDefectiveCheck, RecordID: "CVE-2099-0001", Check: canonicaldomain.SymbolRef{Package: subjects[0].Package, Symbol: subjects[0].Symbol}}

	in, _ := verifierFixture(FalsifierLocusFunctionAbsent, src)
	in.Stage0 = s0
	in.Observations = []RecordedObservation{obs}
	in.Proposals[0].EvidenceRefs = []string{obs.ID}
	in.Proposals[0].Subjects = append([]FalsifierSubject(nil), subjects...)
	in.Assessment.Claims[0].EvidenceRefs = []string{obs.ID}
	in.FactValidation.References = []ReferenceCheck{{EvidenceID: obs.ID, Status: FactValid, SnapshotHash: obs.SnapshotHash}}
	proof := runProof(t, in, src)
	if proof.Status != FalsifierVerified || proof.Basis != BasisCheckerVerified {
		t.Fatalf("kernel-backed proposal not admitted: %+v", proof)
	}
	encoded, err := json.Marshal(proof.Coverage)
	if err != nil {
		t.Fatal(err)
	}
	var replay FalsifierCoverage
	if err := json.Unmarshal(encoded, &replay); err != nil {
		t.Fatal(err)
	}
	if err := validateAdmittingUnreachabilityCoverage(replay); err != nil {
		t.Fatalf("full persisted replay: %v", err)
	}
	if err := validateAdmittingUnreachabilityCoverageWithStage0(replay, s0); err != nil {
		t.Fatalf("independent Stage 0 replay: %v", err)
	}
	foreign := s0
	foreign.Snapshot.ContentHash = "foreign-snapshot"
	if err := validateAdmittingUnreachabilityCoverageWithStage0(replay, foreign); err == nil {
		t.Fatal("unreachability proof was accepted against a foreign Stage 0 snapshot")
	}
	foreignBuild := s0
	if foreignBuild.Materials.PackageBuild != nil {
		build := *foreignBuild.Materials.PackageBuild
		build.GOOS = "foreign"
		foreignBuild.Materials.PackageBuild = &build
	}
	if err := validateAdmittingUnreachabilityCoverageWithStage0(replay, foreignBuild); err == nil {
		t.Fatal("unreachability proof was accepted against a foreign Stage 0 build")
	}
	certificate := FalsifierProof{
		ID: "proof-stage0", ConditionID: "condition-stage0",
		Kind: FalsifierLocusFunctionAbsent, Status: FalsifierVerified,
		Basis: BasisCheckerVerified, Mandatory: true, RuleID: "rule-1",
		EvidenceRefs: []string{obs.ID}, Coverage: replay,
	}
	for _, violation := range ValidateProofCertificateWithStage0(certificate, nil, s0) {
		if violation.Class == ViolationCapability {
			t.Fatalf("valid unreachability certificate was rejected by Stage 0: %+v", violation)
		}
	}
	for _, violation := range ValidateProofCertificateWithStage0(certificate, nil, foreign) {
		if violation.Class == ViolationCapability {
			return
		}
	}
	t.Fatal("foreign-Stage-0 unreachability certificate passed the capability validator")
	for _, name := range []string{"missing-payload", "foreign-build", "missing-contract", "omitted-check"} {
		t.Run(name, func(t *testing.T) {
			var bad FalsifierCoverage
			_ = json.Unmarshal(encoded, &bad)
			switch name {
			case "missing-payload":
				bad.UnreachabilityPayloads = nil
			case "foreign-build":
				bad.UnreachabilityBuild.GOOS = "foreign"
			case "missing-contract":
				bad.DeadnessContract = nil
			case "omitted-check":
				bad.DeadnessContract.Mode = canonicaldomain.DefectSemanticsOmittedCheck
				bad.DeadnessContract.Pipeline = &canonicaldomain.SymbolRef{Package: subjects[0].Package, Symbol: "LiveOmissionSite"}
			}
			if err := validateAdmittingUnreachabilityCoverage(bad); err == nil {
				t.Fatal("invalid persisted proof admitted")
			}
		})
	}

	// Without the kernel observation the same proposal stays unanswered.
	in.Observations = nil
	proof = runProof(t, in, src)
	if proof.Status == FalsifierVerified {
		t.Fatalf("proposal admitted without the kernel observation: %+v", proof)
	}
}

// TestDeadnessObservationDoesNotMintProof: a complete symbol-unreachability
// observation is a valid read-only deadness observation, so the human action
// stands. Nothing in the product converts it into a falsifier proof on its
// own: without an admitted proposal carrying it, the machine disposition
// stays UNCHANGED and the package publishes no reduction.
func TestDeadnessObservationDoesNotMintProof(t *testing.T) {
	s, _ := kernelSession(t)
	obs := kernelObservation(t, s, unreachArgs(t))
	s0 := stage0ForKernel(obs, s)

	approved, why := UnreachabilityObservationApproved(obs, s0)
	if !approved {
		t.Fatalf("complete deadness observation was rejected: %s", why)
	}

	pkg, err := Composer{}.ComposeWithEvidence(context.Background(), s0, goodAssessment(), completeValidation(),
		EvidenceInput{Observations: []RecordedObservation{obs}})
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	if pkg.ProposedAction.Kind != HumanActionClose {
		t.Fatalf("human action = %s, want CLOSE", pkg.ProposedAction.Kind)
	}
	if pkg.MachineDisposition.Recommendation != RecommendationUnchanged || pkg.MachineDisposition.Automation == AutomationAllow {
		t.Fatalf("complete deadness observation minted a machine reduction: %+v", pkg.MachineDisposition)
	}
	if len(pkg.FalsifierProofs) != 0 {
		t.Fatalf("deadness observation produced falsifier proofs: %+v", pkg.FalsifierProofs)
	}
}

// ---- checker-owned unreachability certificate ----

const (
	checkerProofAdvisoryID      = "GO-TEST-CHECKER-PROOF-0001"
	checkerProofInvocationQuote = "Claims.VerifyAudience is called with req set to false"
)

const checkerProofAdvisoryTemplate = `{
  "schema_version": "1.3.1",
  "id": "GO-TEST-CHECKER-PROOF-0001",
  "aliases": ["CVE-TEST-CHECKER-PROOF-0001"],
  "summary": "Audience verification bypass in example.com/sessiondep",
  "details": "__DETAILS__",
  "affected": [
    {
      "package": {"name": "example.com/sessiondep", "ecosystem": "Go"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0"}]}],
      "ecosystem_specific": {"imports": [{"path": "example.com/sessiondep/vulnlib", "symbols": ["Claims.VerifyAudience"]}]}
    }
  ]
}`

func checkerProofAdvisory() []byte {
	details := checkerProofInvocationQuote + ", bypassing the mandatory audience policy."
	return []byte(strings.Replace(checkerProofAdvisoryTemplate, "__DETAILS__", details, 1))
}

func checkerProofMechanismText(t *testing.T, raw []byte) string {
	t.Helper()
	parsed, err := vulnerability.ParseAdvisoryDoc(raw)
	if err != nil {
		t.Fatalf("parse checker-proof advisory: %v", err)
	}
	text := canonicaldomain.CheckMechanismText(*parsed)
	if strings.TrimSpace(text) == "" {
		t.Fatal("checker-proof advisory carries no mechanism text")
	}
	return text
}

func checkerProofTarget() *domain.ProductTarget {
	return &domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64",
		Source: domain.ProductTargetSourceOperatorDeclared,
		Scope:  domain.ProductTargetScopeOperator,
	}
}

func checkerProofSession(t *testing.T) (*evidencetools.Session, *domain.ProductTarget) {
	t.Helper()
	target := checkerProofTarget()
	root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "unreachability-session"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := evidencetools.NewSession(evidencetools.SessionConfig{
		SnapshotRoot: root, Audit: evidencetools.NopAudit{},
		GOOS: target.GOOS, GOARCH: target.GOARCH, Target: target,
	})
	if err != nil {
		t.Fatalf("checker proof session: %v", err)
	}
	return s, target
}

// checkerProofArtifacts produces the production-path pair the constructor
// consumes: a real COMPLETE symbol-unreachability observation over the exact
// reviewed Echo-shaped locus and the validated mandatory binding built from
// the same pinned Stage 0.
func checkerProofArtifacts(t *testing.T) (MandatoryConditionBinding, Stage0Result, RecordedObservation) {
	t.Helper()
	s, target := checkerProofSession(t)
	subject := domain.SymbolRef{Package: "example.com/sessiondep/vulnlib", Symbol: "Claims.VerifyAudience"}
	args, err := json.Marshal(evidencetools.SymbolUnreachabilityArgs{
		Module: "example.com/sessiondep", Subjects: []domain.SymbolRef{subject},
	})
	if err != nil {
		t.Fatal(err)
	}
	obs := kernelObservationAttempt(t, s, "checker-run", 1, args)
	if ok, why := UnreachabilityObservationApproved(obs, Stage0Result{
		Snapshot:  SnapshotManifest{ContentHash: obs.SnapshotHash},
		Materials: MaterialSet{PackageBuild: checkerProofBuildPtr(canonicaldomain.EffectiveBuildContext(s.Build))},
	}); !ok {
		t.Fatalf("fixture observation is not approved: %s", why)
	}

	advisory := checkerProofAdvisory()
	advisoryDigest := hashBytes(advisory)
	findingRaw := []byte("checker-proof fixture")
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion,
			FindingID:     "checker-proof-finding",
			Vulnerability: Vulnerability{IDs: []string{checkerProofAdvisoryID}},
			Component:     Component{Package: "example.com/sessionprod", Version: "v1.0.0"},
			Target:        Target{Repository: "example.com/sessionprod", Revision: "deadbeef"},
		},
		Raw: findingRaw,
	}
	finding.SHA256 = hashBytes(findingRaw)
	profileValue := NewTriageProfile(TriageProfile{
		ID: "checker-proof-profile", Kind: TriageProfileSource, Source: "test",
	})
	profile := &profileValue
	index := 0
	requirement := PrerequisiteRequirement{
		Kind:               PrerequisiteRequirementOperation,
		Branch:             "reviewed:" + subject.Symbol,
		Subject:            subject.Package + "." + subject.Symbol,
		Package:            subject.Package,
		Symbol:             subject.Symbol,
		Receiver:           "Claims",
		Operation:          "VerifyAudience",
		AffectedEntry:      "affected[0]",
		AffectedEntryIndex: &index,
		Provenance:         PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "checker-proof-locus", Source: "advisory",
			Locator: "affected[0].ecosystem_specific.imports[0].symbols[0]",
		},
	}
	build := canonicaldomain.EffectiveBuildContext(s.Build)
	s0 := Stage0Result{
		Input: finding,
		Snapshot: SnapshotManifest{
			ContentHash: obs.SnapshotHash,
		},
		Materials: MaterialSet{PackageBuild: &build},
		Advisory: vulnerability.FrozenAdvisory{
			ID: checkerProofAdvisoryID, ResolvedID: checkerProofAdvisoryID,
			SHA256: advisoryDigest, Size: int64(len(advisory)),
		},
		Investigation: InvestigationInputs{
			Records: []CapturedRecord{{
				RecordID: checkerProofAdvisoryID,
				Aliases:  []string{"CVE-TEST-CHECKER-PROOF-0001"},
				SHA256:   advisoryDigest, Size: int64(len(advisory)), Raw: advisory,
			}},
			Profile:     profile,
			BuildTarget: target,
			Requirements: []PrerequisiteRequirement{
				requirement,
			},
		},
	}
	if err := EnsureRequirementBinding(&s0); err != nil {
		t.Fatalf("derive requirement binding: %v", err)
	}
	var requirementHash string
	for _, derived := range s0.Investigation.RequirementBinding.Requirements {
		if derived.Package == subject.Package && derived.Symbol == subject.Symbol &&
			derived.Provenance == PrerequisiteRequirementReviewed {
			requirementHash = CanonicalPrerequisiteRequirementHash(derived)
			break
		}
	}
	if requirementHash == "" {
		t.Fatalf("reviewed requirement not derived: %+v", s0.Investigation.RequirementBinding.Requirements)
	}
	check := canonicaldomain.SymbolRef{Package: subject.Package, Symbol: subject.Symbol}
	mechanismText := checkerProofMechanismText(t, advisory)
	contract := &canonicaldomain.DefectSemanticsContract{
		Mode:         canonicaldomain.DefectSemanticsDefectiveCheck,
		RecordID:     checkerProofAdvisoryID,
		RecordDigest: "sha256:" + advisoryDigest,
		Check:        check,
		Grounds: []canonicaldomain.DefectSemanticsGround{{
			Claim:          canonicaldomain.SemanticsGroundAdvisoryInvocation,
			EvidenceID:     "record:" + checkerProofAdvisoryID,
			EvidenceKind:   canonicaldomain.EvidenceAdvisory,
			EvidenceDigest: canonicaldomain.EvidenceContentDigest(mechanismText),
			Quote:          checkerProofInvocationQuote,
			Symbol:         &check,
		}},
	}
	mechanism := &MandatoryConditionReviewedMechanism{
		SchemaVersion:      MandatoryConditionReviewedMechanismSchemaVersion,
		AdvisoryDigest:     advisoryDigest,
		AffectedEntry:      "affected[0]",
		AffectedEntryIndex: 0,
		Check: MandatoryConditionReviewedSymbol{
			Package: subject.Package, Receiver: "Claims", Member: "VerifyAudience",
		},
		Descriptor: ReviewedRequirementDescriptor{
			ID: "checker-proof-mechanism", Source: "reviewed", Locator: "advisory#mechanism",
		},
	}
	binding, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
		Stage0: s0, RequirementHash: requirementHash,
		DefectSemantics: contract, ReviewedMechanism: mechanism,
	})
	if err != nil {
		t.Fatalf("bind mandatory condition: %v", err)
	}
	if err := ValidateMandatoryConditionBinding(binding); err != nil {
		t.Fatalf("fixture binding does not validate: %v", err)
	}
	return binding, s0, obs
}

func checkerProofBuildPtr(build canonicaldomain.BuildContext) *canonicaldomain.BuildContext {
	return &build
}

func checkerProofInput(binding MandatoryConditionBinding, s0 Stage0Result, obs RecordedObservation) CheckerUnreachabilityProofInput {
	return CheckerUnreachabilityProofInput{
		Binding: binding, Stage0: s0, RunID: obs.RunID, Attempt: obs.Attempt,
		Observations: []RecordedObservation{obs},
	}
}

func mutateCheckerPayload(t *testing.T, obs RecordedObservation, mutate func(*unreachabilityPayload)) RecordedObservation {
	t.Helper()
	var payload unreachabilityPayload
	if err := json.Unmarshal(obs.Payload, &payload); err != nil {
		t.Fatalf("decode observation payload: %v", err)
	}
	mutate(&payload)
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode observation payload: %v", err)
	}
	obs.Payload = raw
	obs.DataSHA256 = ""
	return obs
}

func TestUnreachabilityCheckerMintedProofFromCompleteObservation(t *testing.T) {
	binding, s0, obs := checkerProofArtifacts(t)
	proof, ok := MintCheckerUnreachabilityProof(checkerProofInput(binding, s0, obs))
	if !ok {
		t.Fatal("valid exact binding and complete observation yielded no proof")
	}
	if proof.ProposalID != "" {
		t.Fatalf("checker proof invented a proposal id %q", proof.ProposalID)
	}
	if proof.ClaimID != "" {
		t.Fatalf("checker proof invented a claim id %q without a binding claim", proof.ClaimID)
	}
	if proof.Kind != FalsifierLocusFunctionAbsent ||
		proof.Status != FalsifierVerified ||
		proof.Basis != BasisCheckerVerified ||
		!proof.Mandatory {
		t.Fatalf("proof contract = %+v", proof)
	}
	if !CheckerMintedProof(proof) {
		t.Fatalf("proof is not recognized as checker-minted: %+v", proof)
	}
	if proof.ConditionID != binding.ConditionID {
		t.Fatalf("proof condition %q != binding condition %q", proof.ConditionID, binding.ConditionID)
	}
	if proof.RuleID != MandatoryLocusConditionRuleID || proof.RuleVersion != MandatoryLocusConditionRuleVersion {
		t.Fatalf("proof rule = %s@%s", proof.RuleID, proof.RuleVersion)
	}
	if len(proof.EvidenceRefs) != 1 || proof.EvidenceRefs[0] != obs.ID {
		t.Fatalf("proof evidence refs = %+v, want the archived observation %q", proof.EvidenceRefs, obs.ID)
	}
	if proof.Coverage.SnapshotHash != s0.Snapshot.ContentHash ||
		proof.Coverage.BuildContextHash != binding.Scope.MeasuredBuildHash ||
		proof.Coverage.UnreachabilityBuild == nil {
		t.Fatalf("proof coverage is not bound to the measured build: %+v", proof.Coverage)
	}
	if !sameSubjects([]FalsifierSubject{{Package: binding.Locus.Package, Symbol: binding.Locus.Symbol}},
		proof.Coverage.ExpectedSubjects) {
		t.Fatalf("proof expected subjects = %+v", proof.Coverage.ExpectedSubjects)
	}
	if violations := ValidateProofCertificateWithStage0(proof, nil, s0); len(violations) != 0 {
		t.Fatalf("checker proof failed the certificate validator: %+v", violations)
	}
	if err := validateAdmittingUnreachabilityCoverage(proof.Coverage); err != nil {
		t.Fatalf("checker proof coverage failed persisted admission: %v", err)
	}
	if report := NewFalsifierReport("rules-1", proof); len(report.Proofs) != 1 || report.Hash == "" {
		t.Fatalf("checker proof did not persist into one canonical report: %+v", report)
	}

	// The certificate identity is deterministic over the same artifacts.
	replayed, ok := MintCheckerUnreachabilityProof(checkerProofInput(binding, s0, obs))
	if !ok || replayed.ID != proof.ID {
		t.Fatalf("replay minted %q/%v, want %q", replayed.ID, ok, proof.ID)
	}
}

func TestUnreachabilityCheckerMintedProofRejectsOpenEvidence(t *testing.T) {
	binding, s0, base := checkerProofArtifacts(t)
	input := func() CheckerUnreachabilityProofInput { return checkerProofInput(binding, s0, base) }

	cases := []struct {
		name   string
		mutate func(t *testing.T, in *CheckerUnreachabilityProofInput)
	}{
		{name: "partial completeness", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0].Completeness = evidencetools.CompletenessPartial
		}},
		{name: "error status", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0].Status = ToolStatusError
		}},
		{name: "unknown tool", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0].Tool = "verify_code_absence"
		}},
		{name: "wrong symbol", mutate: func(t *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0] = mutateCheckerPayload(t, in.Observations[0], func(p *unreachabilityPayload) {
				p.Data.Result.Subjects[0].Symbol = "OrphanA"
			})
			// The mutated payload is still an approved COMPLETE kernel
			// observation; only the exact binding locus no longer matches.
			if approved, why := UnreachabilityObservationApproved(in.Observations[0], in.Stage0); !approved {
				t.Fatalf("wrong-symbol fixture is not an approved observation: %s", why)
			}
		}},
		{name: "foreign run", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0].RunID = "foreign-run"
		}},
		{name: "foreign attempt", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0].Attempt = 2
		}},
		{name: "foreign observation snapshot", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0].SnapshotHash = "sha256:foreign"
		}},
		{name: "foreign observation build", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0].BuildContextHash = "sha256:foreign-build"
		}},
		{name: "foreign stage0 snapshot", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Stage0.Snapshot.ContentHash = "sha256:foreign-stage0"
		}},
		{name: "missing stage0 measured build", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Stage0.Materials.PackageBuild = nil
		}},
		{name: "foreign stage0 measured build", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			foreign := *in.Stage0.Materials.PackageBuild
			foreign.GOOS = "windows"
			foreign.GOARCH = "arm64"
			in.Stage0.Materials.PackageBuild = &foreign
		}},
		{name: "missing evidence id", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0].ID = ""
		}},
		{name: "corrupt evidence digest", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations[0].DataSHA256 = "corrupt"
		}},
		{name: "missing current run binding", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.RunID = ""
		}},
		{name: "missing current attempt binding", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Attempt = 0
		}},
		{name: "duplicate admitting observation", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Observations = append(in.Observations, in.Observations[0])
		}},
		{name: "foreign binding snapshot", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Binding.Scope.SnapshotHash = "sha256:foreign-binding"
			in.Binding.Hash = CanonicalMandatoryConditionBindingHash(in.Binding)
		}},
		{name: "binding without target identity", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Binding.Key.TargetIdentity = ""
			in.Binding.Scope.TargetIdentity = ""
			in.Binding.Hash = CanonicalMandatoryConditionBindingHash(in.Binding)
		}},
		{name: "binding without profile identity", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Binding.Key.ProfileDigest = ""
			in.Binding.Scope.ProfileDigest = ""
			in.Binding.Hash = CanonicalMandatoryConditionBindingHash(in.Binding)
		}},
		{name: "zero binding", mutate: func(_ *testing.T, in *CheckerUnreachabilityProofInput) {
			in.Binding = MandatoryConditionBinding{}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := input()
			tc.mutate(t, &in)
			if _, ok := MintCheckerUnreachabilityProof(in); ok {
				t.Fatalf("open evidence minted a proof: %+v", in)
			}
		})
	}
}
