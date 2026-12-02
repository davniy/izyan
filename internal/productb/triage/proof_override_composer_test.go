package triage

import (
	"context"
	"testing"

	canonicaldomain "github.com/davniy/izyan/internal/domain"
)

// These constants mirror the production mandatory-condition source wired in
// cmd/izyan. They are deliberately not read from the certificate.
const (
	composerProofRuleID      = "advisory-code-absence"
	composerProofRuleVersion = "1"
)

// composerProofOverrideFixture builds the exact override scenario at the
// composer boundary: a real proposal-bound mandatory locus-function-absent
// certificate, its independent kernel Stage 0 and Task 1 binding, an
// acquisition-backed sibling exclusion, and a reviewer pair that disagrees
// with the investigator. The blind/reviewer disagreement is the only blocker
// the resolution may lift; the primary answer itself remains a supported
// negative only because the proof supplies the missing mandatory key.
func composerProofOverrideFixture(t *testing.T, ruleID, ruleVersion string) (Stage0Result, AgentAssessment, AgentEvidenceInput) {
	t.Helper()
	pair := resolverProofOverridePairWithRuleAt(t, resolverProofOverrideKernelRoot(t), ruleID, ruleVersion)
	s0 := pair.Stage0
	findingID := s0.Input.Finding.FindingID
	canonicalBuild := s0.Materials.PrerequisiteBuildHash(s0.Snapshot.ContentHash)
	if canonicalBuild == "" {
		t.Fatal("kernel fixture has no canonical Stage 0 prerequisite build hash")
	}

	_, candidate, evidence := agentCompositionFixture(t)
	if candidate.FindingID != findingID {
		t.Fatalf("candidate finding %q does not match kernel Stage 0 finding %q", candidate.FindingID, findingID)
	}
	proposal := resolverProofOverrideProposalFor(pair.Proof)
	resolverProofOverrideDeclareProposalEvidence(&candidate, proposal)
	candidate.FalsifierProposals = []FalsifierProposal{proposal}

	subjects := unreachSubjects()
	advisorySubjects := make([]string, 0, len(subjects))
	var findings []AcquisitionFinding
	for i, subject := range subjects {
		name := subject.Package + "." + subject.Symbol
		advisorySubjects = append(advisorySubjects, name)
		if i == 0 {
			// The proof, not acquisition, supplies the primary mandatory
			// key. The sibling still needs its own existing module/reverse
			// graph evidence.
			continue
		}
		findings = append(findings, AcquisitionFinding{
			Kind:         AcquisitionFindingClosedAbsence,
			Subject:      name,
			Qualified:    true,
			Detail:       "the closed reverse caller graph records no resolved product-entrypoint path",
			EvidenceRefs: []string{"acq-ev-1"},
		})
	}
	acquisition := EvidenceAcquisition{
		SchemaVersion:    EvidenceAcquisitionSchemaVersionV1,
		FindingID:        findingID,
		AdvisorySubjects: advisorySubjects,
		Findings:         findings,
	}
	acquisition.Hash = CanonicalAcquisitionHash(acquisition)

	report := NewFalsifierReport(pair.RuleSetHash, pair.Proof)
	binding := composerProofBinding(t, s0, pair.Proof, composerProofEffectiveBuild)
	blind := *evidence.BlindAssessment
	blind.Verdict = VerdictExploitable
	review := *evidence.Review
	review.Decision = AdversarialReviewDisagree
	review.Verdict = VerdictExploitable
	review.CandidateAssessmentHash = CanonicalAgentAssessmentHash(candidate)
	review.BlindAssessmentHash = CanonicalAgentAssessmentHash(blind)

	return s0, candidate, AgentEvidenceInput{
		EvidenceInput:          EvidenceInput{Falsifiers: &report},
		BlindAssessment:        &blind,
		Review:                 &review,
		Verification:           NewVerificationReport(findingID, s0.Snapshot.ContentHash, canonicalBuild, nil, nil),
		InvestigatorSessionID:  "composer-proof-investigator",
		BlindReviewerSessionID: "composer-proof-blind",
		// The non-override resolution keeps this recorded string; the
		// override path must substitute the canonical Stage 0 build identity.
		BuildContext:           canonicalBuild,
		EvidenceIntegrityValid: true,
		ArtifactsPersisted:     true,
		ReviewerConfigured:     true,
		Acquisition:            &acquisition,
		RootedCensus:           &RootedCensusAdmission{},
		MandatoryCondition:     &binding,
	}
}

// composerProofEffectiveBuild is the independently pinned target build the
// composer carries into the prerequisite scope. It is distinct from the
// measured package build in BuildContext.
const composerProofEffectiveBuild = "composer-proof-target-build"

// composerProofBinding builds the Task 1 binding shape the production binder
// emits for the first fixture subject: the exact plan key, scope and locus the
// admitted proof is allowed to reduce. It is deliberately not derived from
// the certificate.
func composerProofBinding(t *testing.T, s0 Stage0Result, proof FalsifierProof, effectiveBuild string) MandatoryConditionBinding {
	t.Helper()
	subject := unreachSubjects()[0]
	subjectName := subject.Package + "." + subject.Symbol
	measuredBuild := s0.Materials.PrerequisiteBuildHash(s0.Snapshot.ContentHash)
	if measuredBuild == "" {
		t.Fatal("kernel Stage 0 has no measured build identity")
	}
	key := PrerequisiteKey{
		AdvisoryDigest: s0.Advisory.SHA256,
		Branch:         subjectName,
		Premise:        PrerequisitePremiseReachability,
		Subject:        subjectName,
	}
	return MandatoryConditionBinding{
		ConditionID: proof.ConditionID,
		Key:         key,
		Scope: PrerequisiteScope{
			FindingID:          s0.Snapshot.FindingID,
			SnapshotHash:       s0.Snapshot.ContentHash,
			EffectiveBuildHash: effectiveBuild,
			MeasuredBuildHash:  measuredBuild,
			AdvisoryDigest:     s0.Advisory.SHA256,
		},
		Locus: canonicaldomain.SymbolRef{Package: subject.Package, Symbol: subject.Symbol},
	}
}

// composerProofValidation binds the candidate's cited evidence to the kernel
// snapshot. The value only feeds the deterministic diagnostic path; the
// resolution is decided by the certificate and the acquisition answer.
func composerProofValidation(s0 Stage0Result) FactValidation {
	return FactValidation{
		Status: ValidationComplete,
		References: []ReferenceCheck{{
			EvidenceID: "ev-1", Status: FactValid, Subject: "det:obs-1",
			Scope: "observation", SnapshotHash: s0.Snapshot.ContentHash,
		}},
	}
}

func composerProofComposer(ruleID, ruleVersion string) Composer {
	return Composer{
		DecisionMode:             DecisionModeAgentAuto,
		RulesetHash:              "composer-proof-ruleset",
		EffectiveBuildHash:       composerProofEffectiveBuild,
		ProofOverrideRuleID:      ruleID,
		ProofOverrideRuleVersion: ruleVersion,
	}
}

func requireComposerProofHumanRequired(t *testing.T, pkg AgentDecisionPackage) {
	t.Helper()
	if pkg.Resolution.Outcome != ResolutionOutcomeHumanRequired ||
		pkg.Resolution.Authority != ResolutionAuthorityNone ||
		pkg.Resolution.Authorized || pkg.Resolution.Verdict != "" {
		t.Fatalf("resolution = %+v, want an unauthorized HUMAN_REQUIRED gate", pkg.Resolution)
	}
	requireResolutionContains(t, pkg.Resolution, ReasonHumanReviewRequired)
	requireResolutionLacks(t, pkg.Resolution, ReasonVerifiedMandatoryFalsifier)
	requireResolutionLacks(t, pkg.Resolution, ReasonProofOverridesDisagreement)
}

func TestComposeAgentDecisionProofOverride(t *testing.T) {
	t.Run("verified kernel proof lifts reviewer disagreement", func(t *testing.T) {
		s0, candidate, evidence := composerProofOverrideFixture(t, composerProofRuleID, composerProofRuleVersion)
		// The override must not reuse this pre-existing recorded string: the
		// verification report is bound to the canonical Stage 0 build hash,
		// so composition can only succeed through the canonical substitution.
		evidence.BuildContext = "legacy-target-json"
		composer := composerProofComposer(composerProofRuleID, composerProofRuleVersion)
		canonical := s0.Materials.PrerequisiteBuildHash(s0.Snapshot.ContentHash)
		if got := composer.proofOverrideFromEvidence(s0, candidate, evidence.Falsifiers,
			s0.Snapshot.ContentHash, canonical, evidence.MandatoryCondition); got == nil {
			t.Fatalf("fixture proof was not admitted: candidate proposals=%+v proof=%+v", candidate.FalsifierProposals, evidence.Falsifiers.Proofs)
		}
		pkg, err := composer.ComposeAgentDecision(
			context.Background(), s0, candidate, composerProofValidation(s0), evidence)
		if err != nil {
			t.Fatalf("ComposeAgentDecision: %v", err)
		}
		if pkg.Resolution.Outcome != ResolutionOutcomeDecided ||
			pkg.Resolution.Verdict != ResolutionVerdictNotExploitable ||
			pkg.Resolution.Action != ResolutionActionClose {
			t.Fatalf("resolution = %+v reasons=%v triage=%+v, want DECIDED/NOT_EXPLOITABLE/CLOSE",
				pkg.Resolution, pkg.Resolution.ReasonCodes, pkg.Triage)
		}
		if pkg.Resolution.Authority != ResolutionAuthorityAgentAuto || !pkg.Resolution.Authorized {
			t.Fatalf("resolution authority = %s/%t, want AGENT_AUTO/true", pkg.Resolution.Authority, pkg.Resolution.Authorized)
		}
		requireResolutionContains(t, pkg.Resolution, ReasonVerifiedMandatoryFalsifier)
		requireResolutionContains(t, pkg.Resolution, ReasonProofOverridesDisagreement)
		if pkg.Triage == nil || pkg.Triage.Status != TriageStatusAnswered ||
			pkg.Triage.Exploitability != ExploitabilityNotExploitable ||
			pkg.Triage.EvidenceClass != TriageEvidenceSupported ||
			pkg.Triage.Scope.Coverage != TriageCoverageCovered {
			t.Fatalf("triage answer = %+v, want a covered supported negative", pkg.Triage)
		}
	})

	t.Run("proposal-bound proof keeps the model path without a binding", func(t *testing.T) {
		s0, candidate, evidence := composerProofOverrideFixture(t, composerProofRuleID, composerProofRuleVersion)
		composer := composerProofComposer(composerProofRuleID, composerProofRuleVersion)
		canonical := s0.Materials.PrerequisiteBuildHash(s0.Snapshot.ContentHash)
		// The proposal-bound lane is admitted from the sealed proposal index;
		// the mandatory binding is not its admission source.
		if got := composer.proofOverrideFromEvidence(s0, candidate, evidence.Falsifiers,
			s0.Snapshot.ContentHash, canonical, nil); got == nil {
			t.Fatal("proposal-bound certificate was not admitted without a binding")
		}
	})

	t.Run("checker-minted proof without the exact binding stays unresolved", func(t *testing.T) {
		s0, candidate, evidence := composerProofOverrideFixture(t, composerProofRuleID, composerProofRuleVersion)
		proofs := append([]FalsifierProof(nil), evidence.Falsifiers.Proofs...)
		proofs[0].ProposalID = ""
		proofs[0].ClaimID = ""
		report := NewFalsifierReport(evidence.Falsifiers.RuleSetHash, proofs...)
		evidence.Falsifiers = &report
		// The certificate names the current condition and the advisory
		// subject set, and the investigator proposed nothing for it. The old
		// advisory-subject fallback would have admitted it; the checker lane
		// requires the exact reviewed binding instead.
		candidate.FalsifierProposals = nil
		review := *evidence.Review
		review.CandidateAssessmentHash = CanonicalAgentAssessmentHash(candidate)
		evidence.Review = &review
		evidence.MandatoryCondition = nil
		pkg, err := composerProofComposer(composerProofRuleID, composerProofRuleVersion).ComposeAgentDecision(
			context.Background(), s0, candidate, composerProofValidation(s0), evidence)
		if err != nil {
			t.Fatalf("ComposeAgentDecision: %v", err)
		}
		requireComposerProofHumanRequired(t, pkg)
	})

	t.Run("checker-minted proof with a foreign condition stays unresolved", func(t *testing.T) {
		s0, candidate, evidence := composerProofOverrideFixture(t, composerProofRuleID, composerProofRuleVersion)
		proofs := append([]FalsifierProof(nil), evidence.Falsifiers.Proofs...)
		proofs[0].ProposalID = ""
		proofs[0].ClaimID = ""
		proofs[0].ConditionID = "cond-foreign"
		report := NewFalsifierReport(evidence.Falsifiers.RuleSetHash, proofs...)
		evidence.Falsifiers = &report
		candidate.FalsifierProposals = nil
		review := *evidence.Review
		review.CandidateAssessmentHash = CanonicalAgentAssessmentHash(candidate)
		evidence.Review = &review
		pkg, err := composerProofComposer(composerProofRuleID, composerProofRuleVersion).ComposeAgentDecision(
			context.Background(), s0, candidate, composerProofValidation(s0), evidence)
		if err != nil {
			t.Fatalf("ComposeAgentDecision: %v", err)
		}
		requireComposerProofHumanRequired(t, pkg)
	})

	t.Run("missing proof leaves the primary answer unresolved", func(t *testing.T) {
		s0, candidate, evidence := composerProofOverrideFixture(t, composerProofRuleID, composerProofRuleVersion)
		evidence.Falsifiers = nil
		pkg, err := composerProofComposer(composerProofRuleID, composerProofRuleVersion).ComposeAgentDecision(
			context.Background(), s0, candidate, composerProofValidation(s0), evidence)
		if err != nil {
			t.Fatalf("ComposeAgentDecision: %v", err)
		}
		if pkg.Triage == nil || pkg.Triage.Status != TriageStatusUnresolved {
			t.Fatalf("triage answer without the proof = %+v, want UNRESOLVED", pkg.Triage)
		}
		requireComposerProofHumanRequired(t, pkg)
	})

	t.Run("open sibling branch retains unresolved", func(t *testing.T) {
		s0, candidate, evidence := composerProofOverrideFixture(t, composerProofRuleID, composerProofRuleVersion)
		evidence.Acquisition.Findings = nil
		evidence.Acquisition.Hash = CanonicalAcquisitionHash(*evidence.Acquisition)
		pkg, err := composerProofComposer(composerProofRuleID, composerProofRuleVersion).ComposeAgentDecision(
			context.Background(), s0, candidate, composerProofValidation(s0), evidence)
		if err != nil {
			t.Fatalf("ComposeAgentDecision: %v", err)
		}
		if pkg.Triage == nil || pkg.Triage.Status != TriageStatusUnresolved {
			t.Fatalf("triage answer with an open sibling = %+v, want UNRESOLVED", pkg.Triage)
		}
		requireComposerProofHumanRequired(t, pkg)
	})

	t.Run("foreign proof claim stays human required", func(t *testing.T) {
		s0, candidate, evidence := composerProofOverrideFixture(t, composerProofRuleID, composerProofRuleVersion)
		proofs := append([]FalsifierProof(nil), evidence.Falsifiers.Proofs...)
		// Keep this a checker-minted certificate so the deterministic
		// diagnostic path still composes; the composer must refuse to hand
		// the foreign claim to the resolution override.
		proofs[0].ProposalID = ""
		proofs[0].ClaimID = "c-foreign"
		foreign := NewFalsifierReport(evidence.Falsifiers.RuleSetHash, proofs...)
		evidence.Falsifiers = &foreign
		pkg, err := composerProofComposer(composerProofRuleID, composerProofRuleVersion).ComposeAgentDecision(
			context.Background(), s0, candidate, composerProofValidation(s0), evidence)
		if err != nil {
			t.Fatalf("ComposeAgentDecision: %v", err)
		}
		requireComposerProofHumanRequired(t, pkg)
	})

	t.Run("untrusted rule identity stays human required", func(t *testing.T) {
		s0, candidate, evidence := composerProofOverrideFixture(t, composerProofRuleID, composerProofRuleVersion)
		pkg, err := composerProofComposer("foreign-rule", composerProofRuleVersion).ComposeAgentDecision(
			context.Background(), s0, candidate, composerProofValidation(s0), evidence)
		if err != nil {
			t.Fatalf("ComposeAgentDecision: %v", err)
		}
		requireComposerProofHumanRequired(t, pkg)
	})

	t.Run("foreign proof rule identity cannot nominate itself", func(t *testing.T) {
		// The certificate names a rule, but the trusted configuration does
		// not. The composer must not read the expected identity from the
		// proof, so this remains a human-required gate.
		s0, candidate, evidence := composerProofOverrideFixture(t, "foreign-rule", composerProofRuleVersion)
		pkg, err := composerProofComposer(composerProofRuleID, composerProofRuleVersion).ComposeAgentDecision(
			context.Background(), s0, candidate, composerProofValidation(s0), evidence)
		if err != nil {
			t.Fatalf("ComposeAgentDecision: %v", err)
		}
		requireComposerProofHumanRequired(t, pkg)
	})

	t.Run("missing trusted rule identity stays human required", func(t *testing.T) {
		s0, candidate, evidence := composerProofOverrideFixture(t, composerProofRuleID, composerProofRuleVersion)
		pkg, err := composerProofComposer("", "").ComposeAgentDecision(
			context.Background(), s0, candidate, composerProofValidation(s0), evidence)
		if err != nil {
			t.Fatalf("ComposeAgentDecision: %v", err)
		}
		requireComposerProofHumanRequired(t, pkg)
	})
}
