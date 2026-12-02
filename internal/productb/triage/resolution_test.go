package triage

import (
	"errors"
	"strings"
	"testing"

	domain "github.com/davniy/izyan/internal/productb/domain"
)

// resolutionTestRebind updates every hash-bearing artifact after a fixture
// mutation: the review binds the frozen candidate and blind assessments, and
// the verification report is re-issued with the requested per-assertion
// status. It mirrors what the runtime does after a role report is sealed.
func resolutionTestRebind(in *ResolutionInput, status ClaimCheckStatus) {
	candidate := in.Investigator
	blind := *in.BlindAssessment
	if in.Review != nil {
		in.Review.CandidateAssessmentHash = CanonicalAgentAssessmentHash(candidate)
		in.Review.BlindAssessmentHash = CanonicalAgentAssessmentHash(blind)
	}
	in.Verification = resolutionTestVerificationReport(candidate, blind, in.FindingID, in.Scope.SnapshotHash, in.BuildContext, status)
}

// resolutionTestVerificationReport builds one report answering every
// claim-check assertion declared by both role assessments.
func resolutionTestVerificationReport(
	candidate, blind AgentAssessment,
	findingID, snapshotHash, buildContext string,
	status ClaimCheckStatus,
) VerificationReport {
	var checks []ClaimCheckResult
	add := func(role VerificationRole, session string, a AgentAssessment) {
		for _, assertion := range a.ClaimCheckAssertions {
			result := ClaimCheckResult{
				Owner: VerificationOwner{
					Role:           role,
					AssessmentHash: CanonicalAgentAssessmentHash(a),
					SessionID:      session,
				},
				Assertion: agentContractCloneAssertion(assertion),
				Status:    status,
				Reason:    "resolution gate fixture",
			}
			switch status {
			case ClaimCheckConfirmed:
				result.Observed = assertion.Expected
				result.EvidenceRefs = append([]string(nil), assertion.EvidenceRefs...)
			case ClaimCheckContradicted:
				if assertion.Expected == ClaimCheckHolds {
					result.Observed = ClaimCheckDisproved
				} else {
					result.Observed = ClaimCheckHolds
				}
				result.EvidenceRefs = append([]string(nil), assertion.EvidenceRefs...)
			case ClaimCheckUnverified, ClaimCheckInvalid:
				result.Observed = ""
				result.EvidenceRefs = nil
			}
			checks = append(checks, result)
		}
	}
	add(VerificationRoleInvestigator, agentContractInvestigatorSession, candidate)
	add(VerificationRoleBlindReviewer, agentContractBlindReviewerSession, blind)
	return NewVerificationReport(findingID, snapshotHash, buildContext, checks, nil)
}

// resolutionTestInput is a complete agent_auto negative fixture whose only
// deterministic assertion results are UNVERIFIED. No falsifier proposal and
// no catalog entry exists.
func resolutionTestInput(t *testing.T) ResolutionInput {
	t.Helper()
	in := agentContractValidInput()
	resolutionTestRebind(&in, ClaimCheckUnverified)
	return in
}

func requireResolutionContains(t *testing.T, r FinalResolution, code string) {
	t.Helper()
	for _, got := range r.ReasonCodes {
		if got == code {
			return
		}
	}
	t.Fatalf("resolution reason codes %v do not contain %q", r.ReasonCodes, code)
}

func requireResolutionValid(t *testing.T, r FinalResolution) {
	t.Helper()
	if err := r.Validate(); err != nil {
		t.Fatalf("resolution violates its contract: %v", err)
	}
}

// TestAgentAutoWithoutFalsifier is the central positive case of contract B:
// both agents agree on a grounded negative, the decisive semantic assertion
// is deterministically UNVERIFIED, no falsifier/catalog exists, and
// agent_auto nevertheless authorizes the closure.
func TestAgentAutoWithoutFalsifier(t *testing.T) {
	in := resolutionTestInput(t)
	if len(in.Investigator.FalsifierProposals) != 0 {
		t.Fatal("fixture must not rely on a falsifier proposal")
	}
	if in.Verification.HasConcreteContradiction() {
		t.Fatal("fixture must not contain a contradiction")
	}
	unverified := 0
	for _, check := range in.Verification.Checks {
		if check.Status == ClaimCheckUnverified {
			unverified++
		}
	}
	if unverified == 0 {
		t.Fatal("fixture must represent a deterministically UNVERIFIED semantic claim")
	}

	got, err := ResolveAgentDecision(in)
	if err != nil {
		t.Fatalf("ResolveAgentDecision: %v", err)
	}
	requireResolutionValid(t, got)
	if got.Outcome != ResolutionOutcomeDecided || got.Verdict != ResolutionVerdictNotExploitable {
		t.Fatalf("outcome/verdict = %s/%s, want DECIDED/NOT_EXPLOITABLE", got.Outcome, got.Verdict)
	}
	if got.Action != ResolutionActionClose {
		t.Fatalf("action = %s, want CLOSE", got.Action)
	}
	if got.Authority != ResolutionAuthorityAgentAuto || !got.Authorized {
		t.Fatalf("authority/authorized = %s/%t, want AGENT_AUTO/true", got.Authority, got.Authorized)
	}
	if len(got.DecisiveClaimIDs) != 1 || got.DecisiveClaimIDs[0] != "c1" {
		t.Fatalf("decisive claims = %v", got.DecisiveClaimIDs)
	}
	for _, hash := range []string{
		got.InvestigatorAssessmentHash,
		got.BlindAssessmentHash,
		got.AdversarialReviewHash,
		got.VerificationReportHash,
	} {
		if strings.TrimSpace(hash) == "" {
			t.Fatal("decided resolution carries an empty artifact hash")
		}
	}
	requireResolutionContains(t, got, ReasonAutomaticResolutionAuthorized)
	requireResolutionContains(t, got, ReasonAgentsAgree)
}

// TestAgentAutoContradiction pins the asymmetric veto: two confident,
// agreeing agents plus a concrete contradictory observation cannot
// authorize any closure.
func TestAgentAutoContradiction(t *testing.T) {
	in := resolutionTestInput(t)
	resolutionTestRebind(&in, ClaimCheckContradicted)
	if !in.Verification.HasConcreteContradiction() {
		t.Fatal("fixture must retain a concrete contradiction")
	}

	got, err := ResolveAgentDecision(in)
	if err != nil {
		t.Fatalf("ResolveAgentDecision: %v", err)
	}
	requireResolutionValid(t, got)
	if got.Outcome != ResolutionOutcomeHumanRequired {
		t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
	}
	if got.Verdict != "" || got.Authority != ResolutionAuthorityNone || got.Authorized {
		t.Fatalf("non-decided resolution published verdict/authority/authorization: %+v", got)
	}
	requireResolutionContains(t, got, ReasonConcreteContradiction)
	requireResolutionContains(t, got, ReasonHumanReviewRequired)
}

// TestResolveAgentDecision covers the remaining abstention and terminal
// branches of the pure gate.
func TestResolveAgentDecision(t *testing.T) {
	t.Run("blind dissent", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.BlindAssessment.Verdict = VerdictExploitable
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired || got.Verdict != "" || got.Authorized {
			t.Fatalf("blind dissent resolved: %+v", got)
		}
		requireResolutionContains(t, got, ReasonBlindDisagreement)
	})

	t.Run("blind low confidence", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.BlindAssessment.Confidence.Level = DecisionConfidenceMedium
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonBlindConfidence)
	})

	t.Run("investigator low confidence", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Investigator.Confidence.Level = DecisionConfidenceMedium
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonInvestigatorConfidence)
	})

	t.Run("investigator inconclusive", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Investigator.Verdict = VerdictInconclusive
		in.Investigator.Confidence.MaterialUncertainties = []string{"the captured build is incomplete"}
		in.Investigator.NegativeArgument = nil
		in.BlindAssessment.Verdict = VerdictInconclusive
		in.BlindAssessment.Confidence.MaterialUncertainties = []string{"the captured build is incomplete"}
		in.BlindAssessment.NegativeArgument = nil
		in.Review.Verdict = VerdictInconclusive
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonInvestigatorInconclusive)
	})

	t.Run("material uncertainty", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Investigator.Confidence.MaterialUncertainties = []string{"a generated binding may add an entrypoint"}
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonMaterialUncertainty)
	})

	t.Run("reviewer material uncertainty", func(t *testing.T) {
		in := resolutionTestInput(t)
		// ACCEPT + HIGH confidence is not enough when the reviewer itself
		// records a material unresolved uncertainty.
		in.Review.Confidence.MaterialUncertainties = []string{"a generated binding may add a reviewer-visible entrypoint"}
		if err := in.Review.Validate(); err != nil {
			t.Fatalf("fixture review must stay structurally valid: %v", err)
		}
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s, want HUMAN_REQUIRED", got.Outcome)
		}
		if got.Verdict != "" || got.Authorized {
			t.Fatalf("reviewer uncertainty published an authorized verdict: %+v", got)
		}
		requireResolutionContains(t, got, ReasonMaterialUncertainty)
	})

	t.Run("negative argument unresolved remainder", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Investigator.NegativeArgument.UnresolvedRemainder = []string{"a generated artifact was not fully inspected"}
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonMaterialUncertainty)
	})

	t.Run("runtime unresolved premise", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.UnresolvedPremises = []string{"the deployment configuration is unknown"}
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonUnresolvedPremise)
	})

	t.Run("decisive claim basis unresolved", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Investigator.Claims[0].Basis = PremiseUnresolved
		in.Investigator.Claims[0].Reason = "the captured graph was only partially inspected"
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonUnresolvedPremise)
	})

	t.Run("open counterargument", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Investigator.Counterarguments = []Counterargument{{
			ID:        "ca-1",
			Statement: "an alternative dispatch path may reach the affected implementation",
		}}
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonUnresolvedCounterargument)
	})

	t.Run("reviewer did not accept", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Review.Decision = AdversarialReviewDisagree
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonReviewerNotAccept)
	})

	t.Run("reviewer low confidence", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Review.Confidence.Level = DecisionConfidenceMedium
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonReviewerConfidence)
	})

	t.Run("reviewer disconfirmation misses the decisive closure", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Investigator.Claims = append(in.Investigator.Claims, Claim{
			ID:               "c2",
			Statement:        "secondary context is unrelated to the decision",
			Basis:            PremiseInterpreted,
			Subject:          "secondary context",
			Scope:            "captured source",
			DecisionRelevant: false,
		})
		in.Review.DisconfirmationAttempts[0].ClaimID = "c2"
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonDisconfirmationMissing)
	})

	t.Run("reviewer found a counterexample", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Review.DisconfirmationAttempts[0].Outcome = DisconfirmationCounterexampleFound
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeHumanRequired {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonResidualCounterexample)
	})

	t.Run("missing reviewer configuration is a technical failure", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.ReviewerConfigured = false
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeFailed || got.Authorized || got.Verdict != "" {
			t.Fatalf("missing reviewer did not fail closed: %+v", got)
		}
		requireResolutionContains(t, got, ReasonReviewerNotConfigured)
	})

	t.Run("artifact persistence failure", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.ArtifactsPersisted = false
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeFailed {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonArtifactsNotPersisted)
	})

	t.Run("invalid evidence integrity is a provenance failure", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.EvidenceIntegrityValid = false
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeFailed {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonEvidenceIntegrityInvalid)
	})

	t.Run("invalid decisive evidence is input-unavailable", func(t *testing.T) {
		in := resolutionTestInput(t)
		resolutionTestRebind(&in, ClaimCheckInvalid)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeInputUnavailable || got.Verdict != "" || got.Authorized {
			t.Fatalf("invalid decisive evidence did not fail closed: %+v", got)
		}
		requireResolutionContains(t, got, ReasonDecisiveEvidenceInvalid)
	})

	t.Run("explicit technical failure", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.TechnicalFailureReason = "provider refused the final response"
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeFailed {
			t.Fatalf("outcome = %s", got.Outcome)
		}
		requireResolutionContains(t, got, ReasonTechnicalFailure)
	})

	t.Run("explicit input unavailable", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.InputUnavailableReason = "the exact source snapshot is missing"
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != ResolutionOutcomeInputUnavailable || got.Authorized {
			t.Fatalf("input-unavailable outcome = %+v", got)
		}
		requireResolutionContains(t, got, ReasonInputUnavailable)
	})

	t.Run("closure cap withholds dispatch but keeps the decision", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.ClosureCapReached = true
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		requireResolutionValid(t, got)
		if got.Outcome != ResolutionOutcomeDecided || got.Authority != ResolutionAuthorityAgentAuto || got.Authorized {
			t.Fatalf("cap result = %+v", got)
		}
		requireResolutionContains(t, got, ReasonClosureCapReached)
	})

	t.Run("shadow computes without authorization", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Mode = DecisionModeShadow
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		requireResolutionValid(t, got)
		if got.Outcome != ResolutionOutcomeDecided || got.Authority != ResolutionAuthorityShadow || got.Authorized {
			t.Fatalf("shadow result = %+v", got)
		}
		requireResolutionContains(t, got, ReasonShadowOnly)
	})

	t.Run("positive exploitability survives an UNVERIFIED semantic path", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.Investigator.Verdict = VerdictExploitable
		in.Investigator.NegativeArgument = nil
		in.Investigator.ProposedAction.Kind = HumanActionRemediate
		in.BlindAssessment.Verdict = VerdictExploitable
		in.BlindAssessment.NegativeArgument = nil
		in.BlindAssessment.ProposedAction.Kind = HumanActionRemediate
		in.Review.Verdict = VerdictExploitable
		resolutionTestRebind(&in, ClaimCheckUnverified)
		got, err := ResolveAgentDecision(in)
		if err != nil {
			t.Fatal(err)
		}
		requireResolutionValid(t, got)
		if got.Outcome != ResolutionOutcomeDecided || got.Verdict != ResolutionVerdictExploitable {
			t.Fatalf("positive outcome/verdict = %s/%s", got.Outcome, got.Verdict)
		}
		if got.Action != ResolutionActionRemediate || got.Authority != ResolutionAuthorityAgentAuto || !got.Authorized {
			t.Fatalf("positive authorization = %+v", got)
		}
	})

	t.Run("invalid input bindings return an error", func(t *testing.T) {
		in := resolutionTestInput(t)
		in.BlindReviewerSessionID = in.InvestigatorSessionID
		if _, err := ResolveAgentDecision(in); err == nil {
			t.Fatal("mismatched role sessions accepted")
		}
		in = resolutionTestInput(t)
		in.BlindAssessment = nil
		if _, err := ResolveAgentDecision(in); err == nil {
			t.Fatal("missing blind assessment accepted")
		}
		in = resolutionTestInput(t)
		in.Mode = ""
		if _, err := ResolveAgentDecision(in); err == nil {
			t.Fatal("invalid decision mode accepted")
		}
	})
}

// TestAgentAutoVEXBoundary keeps the proof-bound VEX projection separate
// from agent-auto triage resolution.
func TestAgentAutoVEXBoundary(t *testing.T) {
	pkg := agentContractValidPackage()
	if pkg.Resolution.Authority != ResolutionAuthorityAgentAuto || !pkg.Resolution.Authorized {
		t.Fatal("fixture must be an authorized agent_auto closure")
	}
	_, err := ProjectAgentVEX(pkg)
	if !errors.Is(err, ErrVEXProjectionDenied) {
		t.Fatalf("authorized agent_auto closure was not denied a VEX proof: %v", err)
	}
	if !strings.Contains(err.Error(), "not a checker-proved") {
		t.Fatalf("boundary denial is not explicit: %v", err)
	}

	// The proof-bound legacy projection remains separately available; the
	// denial above does not remove the deterministic checker path.
	proofBound, err := ProjectVEX(dismissedPackage(t))
	if err != nil {
		t.Fatalf("proof-bound VEX projection was removed: %v", err)
	}
	if proofBound.Status != vexStatusNotAffected || !proofBound.TriageOnly {
		t.Fatalf("proof-bound projection = %+v", proofBound)
	}
}

// TestReleasePackageAbsenceGate pins the narrow premise rule: a CLOSE that
// rests on package-import absence needs a CONFIRMED typed assertion and the
// finding's exact release scope. Unrelated negative premises are unchanged.
func TestReleasePackageAbsenceGate(t *testing.T) {
	scope := ReleasePackageScope{
		Target: domain.ProductTarget{
			GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
			Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
		},
		RecipeRef: ".goreleaser.yml#builds[id=headscale]", RecipeSHA256: strings.Repeat("a", 64),
		RecipeBuildID: "headscale", ModuleRoot: ".", Entrypoint: "./cmd/headscale",
	}
	input := func(t *testing.T, assertion ClaimCheckAssertion, withScope bool, status ClaimCheckStatus) ResolutionInput {
		t.Helper()
		in := resolutionTestInput(t)
		in.Investigator.ClaimCheckAssertions = []ClaimCheckAssertion{assertion}
		in.BlindAssessment.ClaimCheckAssertions = nil
		if withScope {
			in.ReleaseScope = &scope
		}
		resolutionTestRebind(&in, status)
		return in
	}
	assertion := func(entrypoint string) ClaimCheckAssertion {
		return ClaimCheckAssertion{
			ID: "check-release", ClaimID: "c1",
			Predicate: "build.package_in_import_closure",
			Subject:   ClaimCheckSubject{Kind: "package", Name: "golang.org/x/net/html"},
			Parameters: map[string]string{
				"entrypoint": entrypoint, "module_root": ".",
				"recipe_ref": scope.RecipeRef, "recipe_sha256": scope.RecipeSHA256, "recipe_build_id": scope.RecipeBuildID, "scope_hash": "scope-hash-1",
			},
			Expected: ClaimCheckDisproved, Scope: "release entrypoint",
			EvidenceRefs: []string{"ev-1"},
		}
	}

	got, err := ResolveAgentDecision(input(t, assertion("./cmd/headscale"), true, ClaimCheckUnverified))
	if err != nil {
		t.Fatal(err)
	}
	requireResolutionContains(t, got, ReasonReleaseScopeAbsenceUnverified)
	if got.Outcome != ResolutionOutcomeHumanRequired || got.Action != ResolutionActionObtainEvidence {
		t.Fatalf("unverified package absence = %+v", got)
	}

	got, err = ResolveAgentDecision(input(t, assertion("./cmd/headscale"), true, ClaimCheckConfirmed))
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != ResolutionOutcomeDecided || got.Action != ResolutionActionClose {
		t.Fatalf("confirmed package absence did not close: %+v", got)
	}

	got, err = ResolveAgentDecision(input(t, assertion("./cmd/other"), true, ClaimCheckConfirmed))
	if err != nil {
		t.Fatal(err)
	}
	requireResolutionContains(t, got, ReasonReleaseScopeMismatch)
	if got.Outcome != ResolutionOutcomeHumanRequired {
		t.Fatalf("mismatched release scope = %+v", got)
	}

	got, err = ResolveAgentDecision(input(t, assertion("./cmd/headscale"), false, ClaimCheckConfirmed))
	if err != nil {
		t.Fatal(err)
	}
	requireResolutionContains(t, got, ReasonReleaseScopeAbsenceUnverified)
	if got.Outcome != ResolutionOutcomeHumanRequired {
		t.Fatalf("missing release scope = %+v", got)
	}
}

// v7ResolutionAnswer builds the minimal v7 primary answer for the resolution
// gate. It is not a full recommendation fixture; the gate reads status,
// evidence class, target coverage and the binary verdict.
func v7ResolutionAnswer(in ResolutionInput, class TriageEvidenceClass) TriageAnswer {
	return TriageAnswer{
		Status:         TriageStatusAnswered,
		Exploitability: ExploitabilityNotExploitable,
		EvidenceClass:  class,
		Scope: TriageScope{
			Requested: TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: in.Scope.SnapshotHash},
			Analyzed:  TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: in.Scope.SnapshotHash},
			Coverage:  TriageCoverageCovered,
		},
		Confidence:       DecisionConfidenceHigh,
		ConfidenceReason: "fixture",
		Reason:           "fixture answer",
		EvidenceRefs:     []string{"investigator:ev-1"},
		Basis:            TriageBasisCallPathAbsent,
	}
}

func TestResolutionGateV7RequiresSupportedAnswered(t *testing.T) {
	in := resolutionTestInput(t)
	supported := v7ResolutionAnswer(in, TriageEvidenceSupported)
	in.Triage = &supported
	got, err := ResolveAgentDecision(in)
	if err != nil {
		t.Fatalf("supported v7 answer: %v", err)
	}
	if got.Outcome != ResolutionOutcomeDecided || !got.Authorized {
		t.Fatalf("supported v7 resolution = %+v", got)
	}

	in = resolutionTestInput(t)
	inferred := v7ResolutionAnswer(in, TriageEvidenceInferred)
	in.Triage = &inferred
	got, err = ResolveAgentDecision(in)
	if err != nil {
		t.Fatalf("inferred v7 answer: %v", err)
	}
	if got.Outcome == ResolutionOutcomeDecided || got.Authorized {
		t.Fatalf("inferred answer authorized an action: %+v", got)
	}
	requireResolutionContains(t, got, ReasonTriageEvidenceInferred)
	requireResolutionContains(t, got, ReasonHumanReviewRequired)
}

func TestResolutionGateV7UnresolvedCannotAuthorizeOrClose(t *testing.T) {
	in := resolutionTestInput(t)
	answer := v7ResolutionAnswer(in, "")
	answer.Status = TriageStatusUnresolved
	answer.Exploitability = ""
	answer.MissingMeasurements = []string{"the selected claims type and its validation path"}
	answer.StopReason = "no probe could distinguish"
	in.Triage = &answer
	got, err := ResolveAgentDecision(in)
	if err != nil {
		t.Fatalf("unresolved v7 answer: %v", err)
	}
	if got.Outcome == ResolutionOutcomeDecided || got.Authorized || got.Verdict != "" {
		t.Fatalf("unresolved answer produced a decided verdict: %+v", got)
	}
	requireResolutionContains(t, got, ReasonTriageAnswerUnresolved)
}
