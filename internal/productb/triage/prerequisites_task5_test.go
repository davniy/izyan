package triage

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	canonicaldomain "github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
)

func task5Profile(id string, kind TriageProfileKind, verified bool) *TriageProfile {
	profile := NewTriageProfile(TriageProfile{
		ID: id, Kind: kind, Source: "operator-declared",
		ConfigurationDigest: "cfg-" + id, MaterialDigest: "material-" + id, Verified: verified,
	})
	return &profile
}

func task5Fact(subject string, kind ReachabilityFactKind, qualified bool) ReachabilityFact {
	return ReachabilityFact{
		Kind: kind, Subject: subject, Qualified: qualified,
		TargetProvenance: ReachabilityTargetAdvisoryDefined,
		FindingID:        "vex-task5", SnapshotHash: "snap-task5",
		AdvisoryDigest: "sha256:task5", Coverage: evidencetools.CompletenessComplete,
		PathKind: ReachabilityPathResolvedEntrypoint,
	}
}

func TestV7PrerequisiteTypedAlternativesAndEntries(t *testing.T) {
	profile := task5Profile("linux-default", TriageProfileRelease, true)
	input := PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		AffectedEntry: "affected[0]", Profile: profile,
		AffectedSymbols: []AffectedSymbol{
			{Package: "example.com/vuln", Symbol: "Parse"},
			{Package: "example.com/vuln", Symbol: "ParseFragment"},
		},
		Facts: []ReachabilityFact{
			task5Fact("example.com/vuln.Parse", ReachabilityFactStaticPathObserved, true),
			{
				Kind: ReachabilityFactStaticPathAbsent, PathKind: ReachabilityPathClosedGraphAbsence,
				Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
				FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
				ProfileDigest: profile.SHA256, Subject: "example.com/vuln.ParseFragment",
				Coverage: evidencetools.CompletenessComplete,
			},
		},
	}
	eval := EvaluatePrerequisites(input)
	if eval.Status != PrerequisiteEstablished || eval.Exploitability != ExploitabilityExploitable {
		t.Fatalf("one eligible alternative did not establish YES: %+v", eval)
	}
	if len(eval.Branches) != 2 || len(eval.Premises) != 2 {
		t.Fatalf("typed branches/premises missing: %+v", eval)
	}
	parseKey := task5Key(profile, "example.com/vuln.Parse")
	if eval.PremiseStatus(parseKey) != PrerequisitePremiseEstablished {
		t.Fatalf("parse premise = %s", eval.PremiseStatus(parseKey))
	}
}

func task5Key(profile *TriageProfile, subject string) PrerequisiteKey {
	return PrerequisiteKey{
		AdvisoryDigest: "sha256:task5", AffectedEntry: "affected[0]",
		ProfileDigest: profile.SHA256, Branch: subject,
		Premise: PrerequisitePremiseReachability, Subject: subject,
	}
}

func TestV7PrerequisiteNegativeNeedsEveryRelevantBranch(t *testing.T) {
	subjects := []string{"example.com/vuln.One", "example.com/vuln.Two", "example.com/vuln.Three"}
	blocked := func(subject string) ReachabilityFact {
		return ReachabilityFact{
			Kind: ReachabilityFactStaticPathAbsent, PathKind: ReachabilityPathClosedGraphAbsence,
			Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
			FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
			Subject: subject, Coverage: evidencetools.CompletenessComplete,
		}
	}
	input := PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		AdvisorySymbols: subjects,
		Facts:           []ReachabilityFact{blocked(subjects[0]), blocked(subjects[1]), blocked(subjects[2])},
	}
	if eval := EvaluatePrerequisites(input); eval.Status != PrerequisiteBlocked || !eval.Justified() {
		t.Fatalf("all blocked branches must establish NO: %+v", eval)
	}

	open := input
	open.Facts = []ReachabilityFact{blocked(subjects[0]), blocked(subjects[1])}
	eval := EvaluatePrerequisites(open)
	if eval.Justified() || eval.Status != PrerequisiteUnknown {
		t.Fatalf("an unmeasured branch was promoted to a negative: %+v", eval)
	}
	if len(eval.Missing) == 0 || len(eval.Obligations) == 0 {
		t.Fatalf("open branch lacks a typed obligation: %+v", eval)
	}

	empty := PrerequisiteInput{FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5"}
	eval = EvaluatePrerequisites(empty)
	if eval.Justified() || eval.Status != PrerequisiteUnknown || len(eval.UnknownRelevantBranches) == 0 {
		t.Fatalf("an empty enumerated set was treated as proof: %+v", eval)
	}
}

func TestV7PrerequisiteUnrelatedSameNameAndReplacement(t *testing.T) {
	// A same-named API in an unrelated package is not the advisory subject.
	input := PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		AffectedSymbols: []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}},
		Facts: []ReachabilityFact{
			task5Fact("example.com/other.Parse", ReachabilityFactStaticPathObserved, true),
		},
	}
	eval := EvaluatePrerequisites(input)
	if eval.Justified() || eval.Status != PrerequisiteUnknown {
		t.Fatalf("same-name unrelated API was pooled: %+v", eval)
	}

	// The requirement names the replacement implementation; a witness for
	// the replaced module is not a witness for it.
	replacement := PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		Dependency: &DependencyApplicability{ModulePath: "example.com/replacement"},
		Requirements: []PrerequisiteRequirement{{
			Kind: PrerequisiteRequirementReachability, Package: "example.com/replacement", Symbol: "Parse",
		}},
		Facts: []ReachabilityFact{task5Fact("example.com/vuln.Parse", ReachabilityFactStaticPathObserved, true)},
	}
	if eval := EvaluatePrerequisites(replacement); eval.Justified() {
		t.Fatalf("replaced-module witness closed the replacement subject: %+v", eval)
	}

	// Missing effective stdlib evidence is UNKNOWN, not inherited from the
	// analyzer host or go.mod.
	stdlib := PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		Requirements: []PrerequisiteRequirement{{
			Kind: PrerequisiteRequirementReleaseClosure, Subject: "net/http",
			Package: "net/http",
		}},
	}
	if eval := EvaluatePrerequisites(stdlib); eval.Justified() || eval.Status != PrerequisiteUnknown {
		t.Fatalf("missing effective stdlib measurement was closed: %+v", eval)
	}
}

func TestV7PrerequisiteDynamicEdgeAndAlternateReceiver(t *testing.T) {
	dynamic := PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		AffectedSymbols: []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}},
		Facts: []ReachabilityFact{{
			Kind: ReachabilityFactUnresolved, TargetProvenance: ReachabilityTargetAdvisoryDefined,
			FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
			Subject: "example.com/vuln.Parse", Reason: "interface dispatch is unresolved",
			NextMeasurement: "resolve the dynamic edge", Conflict: false,
		}},
	}
	if eval := EvaluatePrerequisites(dynamic); eval.Justified() || eval.Status != PrerequisiteUnknown {
		t.Fatalf("an unresolved dynamic edge was closed: %+v", eval)
	}

	// A custom receiver is an alternative branch; one reachable alternative
	// is enough for YES.
	const module = "example.com/jwt"
	alternatives := PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		Dependency: &DependencyApplicability{ModulePath: module},
		Requirements: []PrerequisiteRequirement{
			{Kind: PrerequisiteRequirementOperation, Branch: "default", Subject: module + ".MapClaims.VerifyAudience", Package: module, Symbol: "MapClaims.VerifyAudience"},
			{Kind: PrerequisiteRequirementOperation, Branch: "custom", Subject: module + ".CustomClaims.VerifyAudience", Package: module, Symbol: "CustomClaims.VerifyAudience"},
		},
		Acquisition: &EvidenceAcquisition{
			SchemaVersion: EvidenceAcquisitionSchemaVersionV3, FindingID: "vex-task5", SnapshotHash: "snap-task5",
			AcquisitionOwner: VerificationRoleAcquisition, AcquisitionSessionID: "acq-task5",
			AdvisoryDigest: "sha256:task5",
			Findings: []AcquisitionFinding{{
				Kind:    AcquisitionFindingExactOperationPresent,
				Subject: module + ".CustomClaims.VerifyAudience", Qualified: true,
				Coverage: evidencetools.CompletenessComplete,
			}},
		},
	}
	eval := EvaluatePrerequisites(alternatives)
	if eval.Status != PrerequisiteEstablished || eval.Exploitability != ExploitabilityExploitable {
		t.Fatalf("one reachable receiver alternative did not decide YES: %+v", eval)
	}
}

func TestV7AcquisitionPlannerStableAllowlist(t *testing.T) {
	profile := task5Profile("source-default", TriageProfileSource, false)
	input := PrerequisitePlanInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		Profile: profile, EffectiveBuildHash: "build-task5",
		AffectedSymbols: []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}},
	}
	plan := PlanAcquisitionPass(input, 1, nil)
	if len(plan.Requests) != 1 || plan.Requests[0].Tool != "trace_call_path" {
		t.Fatalf("pass 1 plan = %+v", plan)
	}
	args := string(plan.Requests[0].Arguments)
	if strings.Contains(args, "vex-task5") || strings.Contains(args, "CVE-") || strings.Contains(args, "GHSA-") ||
		strings.Contains(args, "/Users/") || strings.Contains(args, "testdata") {
		t.Fatalf("planner request leaked a product/advisory/fixture identity: %s", args)
	}
	again := PlanAcquisitionPass(input, 1, nil)
	if len(again.Requests) != 1 || string(again.Requests[0].Arguments) != args {
		t.Fatalf("planner is not deterministic: %+v vs %+v", plan, again)
	}
	executed := []AcquisitionCall{{Tool: "trace_call_path", Arguments: plan.Requests[0].Arguments, Executed: true}}
	if deduped := PlanAcquisitionPass(input, 1, executed); len(deduped.Requests) != 0 {
		t.Fatalf("executed request was planned again: %+v", deduped)
	}

	established := input
	established.Facts = []ReachabilityFact{task5Fact("example.com/vuln.Parse", ReachabilityFactStaticPathObserved, true)}
	established.Facts[0].ProfileDigest = profile.SHA256
	if stopped := PlanAcquisitionPass(established, 1, nil); !stopped.Sufficient || len(stopped.Requests) != 0 {
		t.Fatalf("planner did not stop on sufficient evidence: %+v", stopped)
	}

	launcher := PrerequisitePlanInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		Requirements: []PrerequisiteRequirement{{
			Kind: PrerequisiteRequirementLauncherCensus, Subject: "launcher",
			ConfigurationSubjects: []string{"example.com/app.Config.Enabled"},
		}},
	}
	pass1 := PlanAcquisitionPass(launcher, 1, nil)
	var tools []string
	for _, request := range pass1.Requests {
		tools = append(tools, request.Tool)
	}
	if !strings.Contains(strings.Join(tools, ","), "find_listeners") || !strings.Contains(strings.Join(tools, ","), "field_assignments") {
		t.Fatalf("launcher pass 1 tools = %v", tools)
	}
	launcher.LauncherSites = []PrerequisiteLauncherSite{{
		Subject: "net/http.ListenAndServe", Package: "example.com/app", Function: "serve",
		File: "cmd/serve.go", Line: 42,
	}}
	pass2 := PlanAcquisitionPass(launcher, 2, nil)
	if len(pass2.Requests) != 1 || pass2.Requests[0].Tool != "check_call_site_guard" {
		t.Fatalf("launcher pass 2 = %+v", pass2)
	}
}

func TestV7ProfileIdentityCoverageAndKeys(t *testing.T) {
	profile := task5Profile("release-linux", TriageProfileRelease, true)
	source := &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap-task5", Profile: profile}
	base := TriageAnswerInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", Profile: profile,
		RequestedTarget: source,
	}
	acq := &EvidenceAcquisition{
		SchemaVersion: EvidenceAcquisitionSchemaVersionV3, FindingID: "vex-task5", SnapshotHash: "snap-task5",
		AcquisitionOwner: VerificationRoleAcquisition, AcquisitionSessionID: "acq-task5",
		AdvisoryDigest: "sha256:task5", RequestedProfileIdentity: profile,
	}
	answer, err := BuildTriageAnswerV7(TriageAnswerV7Input{TriageAnswerInput: base, Acquisition: acq})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusUnresolved {
		t.Fatalf("covered profile with a missing prerequisite = %+v", answer)
	}

	missing := base
	missing.Profile = nil
	missing.RequestedTarget = &TriageTarget{Kind: TriageTargetDeployment, DeploymentID: "instance-a"}
	answer, err = BuildTriageAnswerV7(TriageAnswerV7Input{TriageAnswerInput: missing, Acquisition: acq})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusNotCovered {
		t.Fatalf("deployment without a profile identity = %+v", answer)
	}

	// Same facts under two profiles must not produce the same key state.
	a := task5Profile("profile-a", TriageProfileRelease, true)
	b := task5Profile("profile-b", TriageProfileRelease, true)
	if a.SHA256 == b.SHA256 {
		t.Fatal("distinct profiles produced the same digest")
	}
	input := PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		Profile: b, AffectedSymbols: []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}},
		Facts: []ReachabilityFact{task5Fact("example.com/vuln.Parse", ReachabilityFactStaticPathObserved, true)},
	}
	input.Facts[0].ProfileDigest = a.SHA256
	if eval := EvaluatePrerequisites(input); eval.Justified() {
		t.Fatalf("profile-A witness closed profile B: %+v", eval)
	}
}

func TestV7InvestigationProfileRoundTrip(t *testing.T) {
	profile := task5Profile("release-linux", TriageProfileRelease, true)
	in := InvestigationInputs{
		Profile: profile,
		Requirements: []PrerequisiteRequirement{{
			Kind: PrerequisiteRequirementLauncherCensus, Subject: "launcher",
		}},
	}
	projection := in.Projection()
	raw, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "profile-a") {
		t.Fatal("unexpected profile label")
	}
	rebuilt, err := projection.Inputs()
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt.Profile == nil || rebuilt.Profile.SHA256 != profile.SHA256 ||
		len(rebuilt.Requirements) != 1 || rebuilt.Requirements[0].Subject != "launcher" {
		t.Fatalf("profile round trip = %+v", rebuilt)
	}
}

func TestV7DependencyOnlyAcquisitionLocatorEstablishesInferred(t *testing.T) {
	const module = "example.com/serverdep"
	acq := &EvidenceAcquisition{
		SchemaVersion: EvidenceAcquisitionSchemaVersionV3, FindingID: "vex-task5", SnapshotHash: "snap-task5",
		AcquisitionOwner: VerificationRoleAcquisition, AcquisitionSessionID: "acq-task5",
		AdvisoryDigest: "sha256:task5",
		Findings: []AcquisitionFinding{
			{Kind: AcquisitionFindingProductModuleUse, Subject: module, Qualified: true, Coverage: evidencetools.CompletenessPartial, Detail: "product uses the module"},
			{Kind: AcquisitionFindingProductServerRole, Subject: module, Qualified: true, Coverage: evidencetools.CompletenessPartial, Detail: "product calls the module server API"},
		},
	}
	eval := EvaluatePrerequisites(PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		Dependency: &DependencyApplicability{ModulePath: module}, Acquisition: acq,
	})
	if eval.Status != PrerequisiteEstablished || eval.Exploitability != ExploitabilityExploitable ||
		eval.EvidenceClass != TriageEvidenceInferred {
		t.Fatalf("dependency-only locator evaluation = %+v", eval)
	}
	answer, err := BuildTriageAnswerV7(TriageAnswerV7Input{
		TriageAnswerInput: TriageAnswerInput{
			FindingID: "vex-task5", Scope: DecisionScope{SnapshotHash: "snap-task5"},
			SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
			Dependency: &DependencyApplicability{ModulePath: module},
		},
		Acquisition: acq,
	})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusAnswered || answer.EvidenceClass != TriageEvidenceInferred {
		t.Fatalf("dependency-only writer answer = %+v", answer)
	}
}

func boundLocusPrerequisiteFixture(t *testing.T) (PrerequisiteInput, PrerequisiteKey, FalsifierProof) {
	t.Helper()
	subjects := []string{"example.com/vuln.One", "example.com/vuln.Two"}
	profile := task5Profile("bound-locus", TriageProfileSource, true)
	proof := FalsifierProof{
		ID: "fp-bound", ProposalID: "fp-bound", ClaimID: "c1", ConditionID: "cond-bound",
		Kind: FalsifierLocusFunctionAbsent, Status: FalsifierVerified,
		Basis: BasisCheckerVerified, Mandatory: true, RuleID: "rule-1", RuleVersion: "v1",
		EvidenceRefs: []string{"det:proof"},
		Coverage: FalsifierCoverage{
			Scope: "symbol-unreachability", Completeness: "COMPLETE",
			SnapshotHash: "snap-task5", BuildContextHash: "measured-task5",
			ExpectedSubjects: []FalsifierSubject{{Package: "example.com/vuln", Symbol: "One"}},
			CheckedSubjects:  []FalsifierSubject{{Package: "example.com/vuln", Symbol: "One"}},
		},
	}
	key := task5Key(profile, subjects[0])
	binding := MandatoryConditionBinding{
		ConditionID: proof.ConditionID,
		Key:         key,
		Scope: PrerequisiteScope{
			FindingID: "vex-task5", SnapshotHash: "snap-task5",
			EffectiveBuildHash: "build-task5", MeasuredBuildHash: "measured-task5",
			AdvisoryDigest: "sha256:task5", AffectedEntry: "affected[0]",
			ProfileDigest: profile.SHA256,
		},
		Locus: canonicaldomain.SymbolRef{Package: "example.com/vuln", Symbol: "One"},
	}
	sibling := ReachabilityFact{
		Kind: ReachabilityFactStaticPathAbsent, PathKind: ReachabilityPathClosedGraphAbsence,
		Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
		FindingID: "vex-task5", SnapshotHash: "snap-task5", AdvisoryDigest: "sha256:task5",
		ProfileDigest: profile.SHA256, EffectiveBuildHash: "measured-task5",
		BuildContextHash: "build-task5", Subject: subjects[1],
		Coverage: evidencetools.CompletenessComplete, EvidenceRefs: []string{"fact-sibling"},
	}
	input := PrerequisiteInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5",
		EffectiveBuildHash: "build-task5", MeasuredBuildHash: "measured-task5",
		AdvisoryDigest: "sha256:task5", AffectedEntry: "affected[0]",
		Profile: profile, AdvisorySymbols: subjects,
		Facts:         []ReachabilityFact{sibling},
		ProofOverride: &ProofOverrideInput{Proof: proof, Binding: &binding},
	}
	return input, key, proof
}

// TestBoundLocusPrerequisiteReduction proves the proposal-bound mandatory
// proof reduces exactly the Task 1 binding key: the sibling branch keeps its
// own evidence veto, a missing/foreign binding changes nothing, and the
// proof's evidence refs land on the reduced premise.
func TestBoundLocusPrerequisiteReduction(t *testing.T) {
	input, key, proof := boundLocusPrerequisiteFixture(t)
	eval := EvaluatePrerequisites(input)
	if eval.Status != PrerequisiteBlocked || !eval.Justified() ||
		eval.Exploitability != ExploitabilityNotExploitable {
		t.Fatalf("fully supported bound locus = %+v, want BLOCKED/NO", eval)
	}
	if got := eval.PremiseStatus(key); got != PrerequisitePremiseBlocked {
		t.Fatalf("bound premise = %s, want BLOCKED", got)
	}
	for _, ref := range proof.EvidenceRefs {
		if !slices.Contains(eval.EvidenceRefs, ref) {
			t.Fatalf("evaluation evidence refs %v do not include proof ref %q", eval.EvidenceRefs, ref)
		}
	}

	open := input
	open.Facts = nil
	eval = EvaluatePrerequisites(open)
	if eval.Justified() || eval.Status != PrerequisiteUnknown {
		t.Fatalf("open sibling branch was promoted to a negative: %+v", eval)
	}
	if got := eval.PremiseStatus(key); got != PrerequisitePremiseBlocked {
		t.Fatalf("bound premise with open sibling = %s, want BLOCKED", got)
	}

	withoutProof := input
	withoutProof.ProofOverride = nil
	eval = EvaluatePrerequisites(withoutProof)
	if eval.Justified() || eval.Status != PrerequisiteUnknown {
		t.Fatalf("sibling evidence alone closed the bound key: %+v", eval)
	}

	foreign := input
	foreignOverride := *input.ProofOverride
	foreignBinding := *input.ProofOverride.Binding
	foreignBinding.Scope.MeasuredBuildHash = "foreign-build"
	foreignOverride.Binding = &foreignBinding
	foreign.ProofOverride = &foreignOverride
	eval = EvaluatePrerequisites(foreign)
	if eval.Justified() || eval.Status != PrerequisiteUnknown {
		t.Fatalf("foreign binding scope reduced the key: %+v", eval)
	}
}

// TestBoundLocusPrerequisiteAnswer exercises the same reduction through the
// V7 answer writer: ONLY a fully supported mandatory key plus an
// independently blocked sibling yields ANSWERED/SUPPORTED/COVERED.
func TestBoundLocusPrerequisiteAnswer(t *testing.T) {
	input, _, _ := boundLocusPrerequisiteFixture(t)
	target := &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap-task5", Profile: input.Profile}
	base := TriageAnswerInput{
		FindingID: "vex-task5", SnapshotHash: "snap-task5",
		EffectiveBuildHash: "build-task5", MeasuredBuildHash: "measured-task5",
		AdvisoryDigest: "sha256:task5", AffectedEntry: "affected[0]",
		Profile:           input.Profile,
		RequestedTarget:   target,
		AdvisorySymbols:   input.AdvisorySymbols,
		ReachabilityFacts: input.Facts,
	}
	binding := *input.ProofOverride.Binding
	binding.Key.TargetIdentity = hashCanonical(*target)
	binding.Scope.TargetIdentity = binding.Key.TargetIdentity
	override := *input.ProofOverride
	override.Binding = &binding
	v7 := TriageAnswerV7Input{
		TriageAnswerInput: base,
		RootedCensus:      &RootedCensusAdmission{},
		ProofOverride:     &override,
	}
	answer, err := BuildTriageAnswerV7(v7)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusAnswered ||
		answer.Exploitability != ExploitabilityNotExploitable ||
		answer.EvidenceClass != TriageEvidenceSupported ||
		answer.Scope.Coverage != TriageCoverageCovered {
		t.Fatalf("fully supported answer = %+v, want ANSWERED/SUPPORTED/COVERED", answer)
	}

	withoutSibling := v7
	withoutSibling.ReachabilityFacts = nil
	answer, err = BuildTriageAnswerV7(withoutSibling)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusUnresolved {
		t.Fatalf("open sibling answer = %+v, want UNRESOLVED", answer)
	}

	withoutProof := v7
	withoutProof.ProofOverride = nil
	answer, err = BuildTriageAnswerV7(withoutProof)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusUnresolved {
		t.Fatalf("answer without the proof = %+v, want UNRESOLVED", answer)
	}
}
