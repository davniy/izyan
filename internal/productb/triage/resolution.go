package triage

// This file implements the single final-resolution gate of the LLM-first
// triage authority. It is deliberately pure: it receives frozen, already
// validated artifacts plus runtime policy flags and returns the one
// code-composed FinalResolution. It performs no I/O, no model call and no
// retry/repair.
//
// The gate implements decision contract B. Automatic resolution needs valid
// exact evidence, a definite HIGH-confidence investigator conclusion, a
// sealed HIGH-confidence blind assessment that agrees, a mandatory
// HIGH-confidence adversarial ACCEPT with evidence-bound disconfirmation, full
// decisive-claim review coverage, no unresolved concrete contradiction and no
// material unresolved premise. A semantic claim may remain deterministically
// UNVERIFIED: the deterministic verifier is not a mandatory falsifier gate.
// Conversely, a concrete contradiction or broken evidence blocks automatic
// closure regardless of how confident the two agents are.
//
// Running in shadow mode computes the same gate but never authorizes an
// action. A closure cap withholds authorization while retaining the decided
// outcome. Technical failures and missing exact inputs are not agent
// abstentions and never publish a verdict.
//
// One narrow exception exists: a checker-minted mandatory falsifier may
// replace only the reviewer-pairing blockers (blind disagreement, reviewer
// not-accept and reviewer verdict mismatch). The proof must be VERIFIED for
// a mandatory locus-function-absent condition, must match the run's
// independently established rule identity, must be replayed against an
// independent Stage 0, and must belong to the same finding, pinned snapshot,
// build identity and mandatory condition as the resolution. The primary
// answer must be ANSWERED, SUPPORTED, COVERED and NOT_EXPLOITABLE. Material
// uncertainty, unresolved premises or counterarguments, residual
// counterexamples, concrete contradictions, target-coverage failures and
// every technical/integrity failure still veto.

import (
	"fmt"
	"sort"
	"strings"
)

// Stable reason codes attached to a FinalResolution. They describe why the
// gate reached its outcome; they are diagnostics, never model input.
const (
	// ReasonAutomaticResolutionAuthorized marks a live agent_auto action.
	ReasonAutomaticResolutionAuthorized = "AUTO_RESOLUTION_AUTHORIZED"
	// ReasonShadowOnly marks a decided would-be outcome computed in shadow
	// mode; it is never dispatchable.
	ReasonShadowOnly = "SHADOW_ONLY"
	// ReasonClosureCapReached marks a decided outcome whose dispatch was
	// withheld by the configured closure cap.
	ReasonClosureCapReached = "CLOSURE_CAP_REACHED"
	// ReasonAgentsAgree marks matching definite investigator and blind
	// verdicts.
	ReasonAgentsAgree = "AGENTS_AGREE"
	// ReasonHighConfidence marks the required HIGH-confidence pairing.
	ReasonHighConfidence = "HIGH_CONFIDENCE"
	// ReasonReviewerAccepted marks the mandatory adversarial ACCEPT.
	ReasonReviewerAccepted = "REVIEWER_ACCEPTED"
	// ReasonEvidenceBoundDisconfirmation marks the reviewer's independent,
	// evidence-bound attempt on a decisive claim.
	ReasonEvidenceBoundDisconfirmation = "EVIDENCE_BOUND_DISCONFIRMATION"
	// ReasonNoConcreteContradiction marks the absence of an unresolved
	// concrete contradiction.
	ReasonNoConcreteContradiction = "NO_CONCRETE_CONTRADICTION"
	// ReasonHumanReviewRequired marks an abstention to a human packet.
	ReasonHumanReviewRequired = "HUMAN_REVIEW_REQUIRED"
	// ReasonTechnicalFailure marks a technical failure. It is never a safe
	// answer and never a human abstention.
	ReasonTechnicalFailure = "TECHNICAL_FAILURE"
	// ReasonInputUnavailable marks missing exact required inputs.
	ReasonInputUnavailable = "INPUT_UNAVAILABLE"
	// ReasonReviewerNotConfigured marks absent reviewer infrastructure. Per
	// the design this is a technical failure, not permission to skip review.
	ReasonReviewerNotConfigured = "REVIEWER_NOT_CONFIGURED"
	// ReasonArtifactsNotPersisted marks a persistence failure.
	ReasonArtifactsNotPersisted = "ARTIFACTS_NOT_PERSISTED"
	// ReasonEvidenceIntegrityInvalid marks broken exact evidence/provenance.
	ReasonEvidenceIntegrityInvalid = "EVIDENCE_INTEGRITY_INVALID"
	// ReasonDecisiveEvidenceInvalid marks a deterministic INVALID result on a
	// decisive claim.
	ReasonDecisiveEvidenceInvalid = "DECISIVE_EVIDENCE_INVALID"
	// ReasonInvestigatorInconclusive marks an investigator that did not state
	// a definite conclusion.
	ReasonInvestigatorInconclusive = "INVESTIGATOR_INCONCLUSIVE"
	// ReasonInvestigatorConfidence marks confidence below HIGH.
	ReasonInvestigatorConfidence = "INVESTIGATOR_CONFIDENCE_NOT_HIGH"
	// ReasonBlindDisagreement marks a material blind-assessment verdict
	// disagreement.
	ReasonBlindDisagreement = "BLIND_DISAGREEMENT"
	// ReasonBlindConfidence marks blind confidence below HIGH.
	ReasonBlindConfidence = "BLIND_CONFIDENCE_NOT_HIGH"
	// ReasonMaterialUncertainty marks a declared material uncertainty,
	// unresolved remainder or open reviewer finding.
	ReasonMaterialUncertainty = "MATERIAL_UNCERTAINTY"
	// ReasonUnresolvedPremise marks a materially unresolved premise.
	ReasonUnresolvedPremise = "UNRESOLVED_PREMISE"
	// ReasonNegativeArgumentMissing marks a negative conclusion without the
	// required structured negative argument.
	ReasonNegativeArgumentMissing = "NEGATIVE_ARGUMENT_MISSING"
	// ReasonReviewerNotAccept marks a reviewer decision other than ACCEPT.
	ReasonReviewerNotAccept = "REVIEWER_NOT_ACCEPT"
	// ReasonReviewerConfidence marks reviewer confidence below HIGH.
	ReasonReviewerConfidence = "REVIEWER_CONFIDENCE_NOT_HIGH"
	// ReasonReviewerVerdictMismatch marks a reviewer verdict that disagrees
	// with the frozen investigator conclusion.
	ReasonReviewerVerdictMismatch = "REVIEWER_VERDICT_MISMATCH"
	// ReasonDisconfirmationMissing marks the absence of an independent,
	// evidence-bound no-counterexample attempt on a decisive claim.
	ReasonDisconfirmationMissing = "DISCONFIRMATION_MISSING"
	// ReasonConcreteContradiction marks a retained concrete contradiction.
	ReasonConcreteContradiction = "CONCRETE_CONTRADICTION"
	// ReasonTargetCoverageUnverified marks a resolution whose primary answer
	// does not cover the requested target.
	ReasonTargetCoverageUnverified = "TRIAGE_TARGET_NOT_COVERED"
	// ReasonCloseRequiresCoveredNegative marks a CLOSE proposal that the
	// primary answer cannot support.
	ReasonCloseRequiresCoveredNegative = "CLOSE_REQUIRES_COVERED_NEGATIVE"
	ReasonTriageVerdictMismatch        = "TRIAGE_ANSWER_DOES_NOT_SUPPORT_RESOLUTION"
	// ReasonTriageAnswerUnresolved marks a v7 answer that stayed UNRESOLVED
	// after bounded acquisition.
	ReasonTriageAnswerUnresolved = "TRIAGE_ANSWER_UNRESOLVED"
	// ReasonTriageAnswerNotCovered marks a v7 answer about another target.
	ReasonTriageAnswerNotCovered = "TRIAGE_ANSWER_NOT_COVERED"
	// ReasonTriageAnswerNotAssessed marks a v7 answer blocked by an
	// operational failure.
	ReasonTriageAnswerNotAssessed = "TRIAGE_ANSWER_NOT_ASSESSED"
	// ReasonTriageEvidenceInferred marks a definite answer that follows
	// from related evidence without a direct decisive measurement. It may
	// be published but cannot authorize an action.
	ReasonTriageEvidenceInferred = "TRIAGE_EVIDENCE_INFERRED"
	// ReasonResidualCounterexample marks a reviewer disconfirmation attempt
	// that found a counterexample or remained inconclusive.
	ReasonResidualCounterexample = "RESIDUAL_COUNTEREXAMPLE"
	// ReasonVerifiedMandatoryFalsifier marks a decided resolution that rests
	// on a checker-minted mandatory falsifier rather than the agent pairing.
	ReasonVerifiedMandatoryFalsifier = "VERIFIED_MANDATORY_FALSIFIER"
	// ReasonProofOverridesDisagreement marks the audited substitution of that
	// falsifier for blind/reviewer disagreement.
	ReasonProofOverridesDisagreement = "PROOF_OVERRIDES_DISAGREEMENT"
	// ReasonUnresolvedCounterargument marks a declared counterargument
	// without a recorded response.
	ReasonUnresolvedCounterargument = "UNRESOLVED_COUNTERARGUMENT"
	// ReasonReleaseScopeAbsenceUnverified marks a decisive package-absence
	// premise whose release-scope assertion was not confirmed.
	ReasonReleaseScopeAbsenceUnverified = "RELEASE_SCOPE_ABSENCE_UNVERIFIED"
	// ReasonReleaseScopeMismatch marks a decisive package-absence assertion
	// that does not name the finding's pinned release scope.
	ReasonReleaseScopeMismatch = "RELEASE_SCOPE_MISMATCH"
)

// ProofOverrideInput is the narrow evidence exception the resolution gate
// may accept: one verified mandatory falsifier — proposal-bound or
// checker-minted — the independent Stage 0 result that must re-admit it, and
// the independently established mandatory rule identity the certificate must
// name. It is validated here, not by the generic binding pass, so an invalid
// certificate, a foreign finding/snapshot/build, or a stale rule can never
// authorize an override; the ordinary gate stays in charge.
type ProofOverrideInput struct {
	Proof FalsifierProof `json:"proof"`
	// Binding is the Task 1 mandatory-condition binding the run established
	// for this proof. The primary answer reduces exactly Binding.Key from
	// the admitted proof's evidence; it never derives a new key from the
	// certificate. Nil keeps the reduction inert.
	Binding *MandatoryConditionBinding `json:"binding,omitempty"`
	// Stage0 is held in memory only: it carries materialized-source cleanup
	// state and is not part of the persisted resolution input. The resolver
	// replays the proof certificate against it on every call.
	Stage0 Stage0Result `json:"-"`
	// RuleID and RuleVersion are the mandatory-condition rule identity the
	// run independently established (for example from the configured
	// mandatory-condition source). The proof must match both; the resolver
	// never trusts a rule identity that exists only inside the certificate.
	RuleID      string `json:"rule_id"`
	RuleVersion string `json:"rule_version"`
	// RuleSetHash optionally records the ruleset the identity came from. It
	// is carried for audit; the current certificate contract has no separate
	// ruleset field to compare.
	RuleSetHash string `json:"rule_set_hash,omitempty"`
}

// ResolveAgentDecision composes the one live triage authority from a frozen
// ResolutionInput. It is pure and deterministic.
//
// It returns an error only when the input itself violates the structural
// contract (invalid mode, missing fields, foreign hashes, malformed report,
// dangling review coverage, mismatched sessions, and so on). Runtime
// technical failures and missing exact inputs are ResolutionInput state and
// produce FAILED / INPUT_UNAVAILABLE outcomes, never errors.
//
// Automatic authorization is decided by the B contract: UNVERIFIED semantic
// claims do not veto; concrete contradictions, invalid decisive evidence,
// blind dissent and material uncertainty do.
func ResolveAgentDecision(in ResolutionInput) (FinalResolution, error) {
	if !in.Mode.Valid() {
		return FinalResolution{}, fmt.Errorf("resolve agent decision: invalid decision mode %q", in.Mode)
	}
	if err := in.ValidateBindings(); err != nil {
		return FinalResolution{}, fmt.Errorf("resolve agent decision: %w", err)
	}

	// Technical failures and missing exact inputs are terminal states, not
	// abstentions. They publish no verdict, no authority and no decisive
	// claim set.
	if reason := strings.TrimSpace(in.TechnicalFailureReason); reason != "" {
		return nonDecidedResolution(in, ResolutionOutcomeFailed, ResolutionActionKeepOpen,
			[]string{ReasonTechnicalFailure, reason}, FinalResolution{}), nil
	}
	if reason := strings.TrimSpace(in.InputUnavailableReason); reason != "" {
		return nonDecidedResolution(in, ResolutionOutcomeInputUnavailable, ResolutionActionObtainEvidence,
			[]string{ReasonInputUnavailable, reason}, FinalResolution{}), nil
	}

	// Infrastructure required for any reviewed decision. Missing reviewer
	// configuration and failed artifact persistence are technical failures;
	// broken exact evidence is a provenance failure. None is an agent
	// abstention.
	if !in.ReviewerConfigured {
		return nonDecidedResolution(in, ResolutionOutcomeFailed, ResolutionActionKeepOpen,
			[]string{ReasonReviewerNotConfigured}, FinalResolution{}), nil
	}
	if !in.ArtifactsPersisted {
		return nonDecidedResolution(in, ResolutionOutcomeFailed, ResolutionActionKeepOpen,
			[]string{ReasonArtifactsNotPersisted}, FinalResolution{}), nil
	}
	if !in.EvidenceIntegrityValid {
		return nonDecidedResolution(in, ResolutionOutcomeFailed, ResolutionActionKeepOpen,
			[]string{ReasonEvidenceIntegrityInvalid}, FinalResolution{}), nil
	}

	investigator := in.Investigator
	blind := *in.BlindAssessment
	review := *in.Review

	// Compute the decisive closure once for the resolution payload and for
	// the per-owner invalid-evidence check.
	investigatorClosure := assessmentDecisiveClaimSet(investigator)
	blindClosure := assessmentDecisiveClaimSet(blind)

	// An INVALID deterministic result on a decisive claim means the exact
	// assertion/evidence binding was not usable. It is an input-evidence
	// limitation, not uncertainty and not a contradiction. A concrete
	// contradiction stays the stronger human-required signal below.
	if !in.Verification.HasConcreteContradiction() && invalidDecisiveEvidence(in, investigatorClosure, blindClosure) {
		// The terminal state keeps the frozen artifact binding so a package
		// that also carries an acquisition-supported ANSWERED headline can
		// publish a coherent recommendation and audit trail.
		decided := decidedResolutionFields(in, investigator, investigatorClosure, *in.Review)
		return nonDecidedResolution(in, ResolutionOutcomeInputUnavailable, ResolutionActionObtainEvidence,
			[]string{ReasonDecisiveEvidenceInvalid, ReasonInputUnavailable}, decided), nil
	}

	var reasons []string
	needEvidence := false
	block := func(code string, evidence bool) {
		reasons = append(reasons, code)
		if evidence {
			needEvidence = true
		}
	}
	if reason := releasePackageAbsenceGate(in, investigatorClosure, blindClosure); reason != "" {
		block(reason, true)
	}
	if in.Triage != nil {
		// The primary answer and the dispatch authority share the
		// target-coverage check. A narrower or unverified answer cannot
		// authorize an action for the requested target, and CLOSE cannot be
		// dispatched on the strength of a partial result.
		if in.Triage.Status != "" {
			// decision-package.v7: only ANSWERED + COVERED + SUPPORTED may
			// authorize. INFERRED is publishable as a headline but is not an
			// independent review pass and cannot dispatch.
			if in.Triage.Scope.Coverage != TriageCoverageCovered {
				block(ReasonTargetCoverageUnverified, true)
			}
			switch in.Triage.Status {
			case TriageStatusUnresolved:
				block(ReasonTriageAnswerUnresolved, true)
			case TriageStatusNotCovered:
				block(ReasonTriageAnswerNotCovered, true)
			case TriageStatusNotAssessed:
				block(ReasonTriageAnswerNotAssessed, true)
			case TriageStatusAnswered:
				if in.Triage.EvidenceClass != TriageEvidenceSupported {
					block(ReasonTriageEvidenceInferred, true)
				}
				if investigator.Verdict != VerdictInconclusive &&
					string(investigator.Verdict) != string(in.Triage.Exploitability) {
					block(ReasonTriageVerdictMismatch, true)
				}
			}
			if resolutionAction(investigator) == ResolutionActionClose {
				if in.Triage.Status != TriageStatusAnswered ||
					in.Triage.Exploitability != ExploitabilityNotExploitable ||
					in.Triage.EvidenceClass != TriageEvidenceSupported ||
					in.Triage.Scope.Coverage != TriageCoverageCovered {
					block(ReasonCloseRequiresCoveredNegative, true)
				}
			}
		} else {
			// Historical v6 semantics remain unchanged.
			if in.Triage.Scope.Coverage != TriageCoverageCovered {
				block(ReasonTargetCoverageUnverified, true)
			}
			if investigator.Verdict != VerdictInconclusive && string(investigator.Verdict) != string(in.Triage.Exploitability) {
				block(ReasonTriageVerdictMismatch, true)
			}
			if resolutionAction(investigator) == ResolutionActionClose &&
				(in.Triage.Exploitability != ExploitabilityNotExploitable ||
					in.Triage.Scope.Coverage != TriageCoverageCovered) {
				block(ReasonCloseRequiresCoveredNegative, true)
			}
		}
	}

	// 1. The investigator must state a definite HIGH-confidence conclusion.
	switch investigator.Verdict {
	case VerdictExploitable, VerdictNotExploitable:
		if investigator.Confidence.Level != DecisionConfidenceHigh {
			block(ReasonInvestigatorConfidence, false)
		}
	case VerdictInconclusive:
		block(ReasonInvestigatorInconclusive, true)
	default:
		// ValidateAgentAssessment already rejects unknown verdicts; this is
		// defensive and still fails closed.
		block(ReasonInvestigatorInconclusive, true)
	}
	if investigator.Verdict == VerdictNotExploitable && investigator.NegativeArgument == nil {
		block(ReasonNegativeArgumentMissing, true)
	}

	// 2. The sealed blind assessment must independently agree with HIGH
	// confidence. A dissent is material until a human resolves it; the
	// reviewer's ACCEPT cannot silently overwrite the sealed blind opinion.
	if blind.Verdict != investigator.Verdict {
		block(ReasonBlindDisagreement, false)
	}
	if blind.Confidence.Level != DecisionConfidenceHigh {
		block(ReasonBlindConfidence, false)
	}

	// 3. Neither agent may declare a material unresolved premise. UNVERIFIED
	// deterministic semantics are deliberately not on this list.
	if len(in.UnresolvedPremises) > 0 {
		block(ReasonUnresolvedPremise, true)
	}
	if len(investigator.Confidence.MaterialUncertainties) > 0 ||
		len(blind.Confidence.MaterialUncertainties) > 0 {
		block(ReasonMaterialUncertainty, true)
	}
	if len(review.Confidence.MaterialUncertainties) > 0 {
		// A reviewer that records a material uncertainty has not delivered the
		// clean adversarial challenge contract B requires, even when its
		// structured decision is ACCEPT and its confidence is HIGH.
		block(ReasonMaterialUncertainty, true)
	}
	if unresolvedNegativeRemainder(investigator.NegativeArgument) ||
		unresolvedNegativeRemainder(blind.NegativeArgument) {
		block(ReasonMaterialUncertainty, true)
	}
	if unresolvedDecisiveClaims(investigator, investigatorClosure) ||
		unresolvedDecisiveClaims(blind, blindClosure) {
		block(ReasonUnresolvedPremise, true)
	}
	if unresolvedCounterarguments(investigator) || unresolvedCounterarguments(blind) {
		block(ReasonUnresolvedCounterargument, false)
	}

	// 4. The mandatory adversarial challenge must ACCEPT the frozen
	// conclusion with HIGH confidence and cover every decisive claim. The
	// binding validator already checked hash identity and complete coverage;
	// these checks keep the resolution gate honest even if binding rules
	// evolve.
	if review.Decision != AdversarialReviewAccept {
		block(ReasonReviewerNotAccept, false)
	}
	if review.Confidence.Level != DecisionConfidenceHigh {
		block(ReasonReviewerConfidence, false)
	}
	if review.Verdict != investigator.Verdict {
		block(ReasonReviewerVerdictMismatch, false)
	}
	if len(review.RemainingUncertainties) > 0 {
		block(ReasonMaterialUncertainty, true)
	}
	for _, finding := range review.Findings {
		if finding.MaterialUnresolved {
			block(ReasonMaterialUncertainty, true)
		}
	}
	if !reviewDisconfirmsDecisiveClaim(review, investigatorClosure) {
		block(ReasonDisconfirmationMissing, true)
	}
	if residualReviewCounterexample(review, investigatorClosure) {
		block(ReasonResidualCounterexample, true)
	}

	// 5. A concrete contradiction blocks automatic closure even when both
	// agents agree. UNVERIFIED does not: HasConcreteContradiction only reports
	// CONTRADICTED results and retained contradiction entries.
	if in.Verification.HasConcreteContradiction() {
		block(ReasonConcreteContradiction, true)
	}

	// 6. A verified checker-minted mandatory falsifier may replace only the
	// reviewer-pairing blockers. It is an audited exception, never a silent
	// bypass: when any non-pairing reason remains, the ordinary human gate
	// still governs.
	if override, ok := proofOverrideResolution(in, investigatorClosure, reasons); ok {
		if err := override.Validate(); err != nil {
			return FinalResolution{}, fmt.Errorf("resolve agent decision: composed proof override violates its contract: %w", err)
		}
		return override, nil
	}

	if len(reasons) > 0 {
		action := ResolutionActionKeepOpen
		if needEvidence {
			action = ResolutionActionObtainEvidence
		}
		decided := decidedResolutionFields(in, investigator, investigatorClosure, review)
		return nonDecidedResolution(in, ResolutionOutcomeHumanRequired, action,
			append(reasons, ReasonHumanReviewRequired), decided), nil
	}

	// Every automatic-resolution condition holds. The deterministic
	// verifier may still report UNVERIFIED semantics; that is recorded in the
	// verification report and never converted into a veto here.
	decided := decidedResolutionFields(in, investigator, investigatorClosure, review)
	decided.Outcome = ResolutionOutcomeDecided
	decided.Verdict = resolutionVerdict(investigator.Verdict)
	decided.Action = resolutionAction(investigator)
	decided.ReasonCodes = append(decided.ReasonCodes,
		ReasonAgentsAgree,
		ReasonHighConfidence,
		ReasonReviewerAccepted,
		ReasonEvidenceBoundDisconfirmation,
		ReasonNoConcreteContradiction,
	)
	switch {
	case in.Mode == DecisionModeShadow:
		decided.Authority = ResolutionAuthorityShadow
		decided.Authorized = false
		decided.ReasonCodes = append(decided.ReasonCodes, ReasonShadowOnly)
	case in.ClosureCapReached:
		// A cap withholds dispatch but does not relabel the substantive
		// decision as uncertain.
		decided.Authority = ResolutionAuthorityAgentAuto
		decided.Authorized = false
		decided.ReasonCodes = append(decided.ReasonCodes, ReasonClosureCapReached)
	default:
		decided.Authority = ResolutionAuthorityAgentAuto
		decided.Authorized = true
		decided.ReasonCodes = append(decided.ReasonCodes, ReasonAutomaticResolutionAuthorized)
	}
	decided.ResidualRisks = append(decided.ResidualRisks,
		"AGENT_AUTO is an operational triage authority, not a deterministic proof")
	decided.ResidualRisks = dedupeStrings(decided.ResidualRisks)
	decided.ReasonCodes = dedupeStrings(decided.ReasonCodes)
	if err := decided.Validate(); err != nil {
		return FinalResolution{}, fmt.Errorf("resolve agent decision: composed resolution violates its contract: %w", err)
	}
	return decided, nil
}

// nonDecidedResolution builds a HUMAN_REQUIRED/FAILED/INPUT_UNAVAILABLE
// resolution. decided may carry the audit fields of an otherwise complete
// decision (hashes, scope, decisive claim ids, residual risks and triggers);
// the terminal fields are always overwritten here so no non-decided outcome
// can publish a verdict, an authority or an authorization bit.
func nonDecidedResolution(
	in ResolutionInput,
	outcome ResolutionOutcome,
	action ResolutionAction,
	reasonCodes []string,
	decided FinalResolution,
) FinalResolution {
	r := decided
	r.SchemaVersion = FinalResolutionSchemaVersion
	r.DecisionMode = in.Mode
	r.Basis = ResolutionBasisNone
	r.Outcome = outcome
	r.Verdict = ""
	r.Action = action
	r.Authority = ResolutionAuthorityNone
	r.Authorized = false
	r.Scope = in.Scope
	r.ReasonCodes = dedupeStrings(reasonCodes)
	return r
}

// decidedResolutionFields returns the artifact-binding fields a decided or
// human-required resolution shares: the pinned scope, complete decisive
// closure and the four artifact hashes.
func decidedResolutionFields(
	in ResolutionInput,
	investigator AgentAssessment,
	closure map[string]bool,
	review AdversarialReview,
) FinalResolution {
	r := FinalResolution{
		SchemaVersion:              FinalResolutionSchemaVersion,
		DecisionMode:               in.Mode,
		Scope:                      in.Scope,
		DecisiveClaimIDs:           sortedStringSet(closure),
		InvestigatorAssessmentHash: CanonicalAgentAssessmentHash(investigator),
		BlindAssessmentHash:        CanonicalAgentAssessmentHash(*in.BlindAssessment),
		AdversarialReviewHash:      CanonicalAdversarialReviewHash(review),
		VerificationReportHash:     CanonicalVerificationReportHash(in.Verification),
	}
	if investigator.NegativeArgument != nil {
		r.ResidualRisks = append(r.ResidualRisks, negativeArgumentResiduals(*investigator.NegativeArgument)...)
	}
	for _, finding := range review.Findings {
		if strings.TrimSpace(finding.Statement) != "" {
			r.ResidualRisks = append(r.ResidualRisks, finding.Statement)
		}
	}
	r.ResidualRisks = append(r.ResidualRisks, unknownResiduals(investigator.Unknowns)...)
	r.ResidualRisks = append(r.ResidualRisks, in.UnresolvedPremises...)
	r.ResidualRisks = dedupeStrings(r.ResidualRisks)
	for _, trigger := range investigator.ProposedAction.ReconsiderWhen {
		if strings.TrimSpace(trigger) != "" {
			r.ReassessmentTriggers = append(r.ReassessmentTriggers, trigger)
		}
	}
	r.ReassessmentTriggers = dedupeStrings(r.ReassessmentTriggers)
	return r
}

// proofOverrideResolution composes the narrow decided outcome a verified
// checker-minted mandatory falsifier authorizes. It returns false unless the
// ordinary gate's blocking reasons are exactly the reviewer-pairing set:
// blind disagreement, reviewer verdict mismatch and reviewer not-accept.
// Every other blocker — confidence, disconfirmation, residual counterexample,
// material uncertainty, unresolved premise/counterargument, target coverage,
// evidence integrity or a triage mismatch — keeps its veto. Low blind or
// reviewer confidence is not removable: the confidence field is independent
// evidence of uncertainty, not a provable consequence of the pairing.
func proofOverrideResolution(
	in ResolutionInput,
	investigatorClosure map[string]bool,
	reasons []string,
) (FinalResolution, bool) {
	if len(reasons) == 0 || !proofOverrideEligible(in) {
		return FinalResolution{}, false
	}
	for _, code := range reasons {
		switch code {
		case ReasonBlindDisagreement, ReasonReviewerVerdictMismatch, ReasonReviewerNotAccept:
		default:
			return FinalResolution{}, false
		}
	}
	return composeProofOverrideResolution(in, investigatorClosure), true
}

// proofOverrideCandidateAdmitted is the one candidate-admission contract
// shared by composition selection and the resolution gate. It admits a
// VERIFIED mandatory locus-function-absent certificate under the trusted
// rule identity, re-admits its coverage against the independent Stage 0, and
// binds it either to the sealed investigator's exact proposal index or to the
// exact reviewed mandatory-condition binding. A proposal-bound certificate
// whose proposal is absent, whose claim is not decisive, or whose subjects
// differ is never admitted. A checker-minted certificate without the exact
// binding — or whose binding condition, locus subjects, snapshot or measured
// build differ — is never admitted either; the advisory subject set is not a
// fallback for it.
func proofOverrideCandidateAdmitted(p FalsifierProof, investigator AgentAssessment,
	s0 Stage0Result, binding *MandatoryConditionBinding,
	ruleID, ruleVersion, snapshotHash, buildHash string) bool {
	if strings.TrimSpace(ruleID) == "" || strings.TrimSpace(ruleVersion) == "" {
		return false
	}
	if p.Status != FalsifierVerified ||
		p.Basis != BasisCheckerVerified ||
		!p.Mandatory ||
		p.Kind != FalsifierLocusFunctionAbsent ||
		strings.TrimSpace(p.RuleID) == "" ||
		p.RuleID != ruleID ||
		p.RuleVersion != ruleVersion {
		return false
	}
	if strings.TrimSpace(snapshotHash) != "" && p.Coverage.SnapshotHash != snapshotHash {
		return false
	}
	if strings.TrimSpace(buildHash) != "" && p.Coverage.BuildContextHash != buildHash {
		return false
	}
	proposals := IndexFalsifierProposals(investigator.FalsifierProposals)
	if len(ValidateProofCertificateWithStage0(p, proposals, s0)) != 0 {
		return false
	}
	if p.ProposalID != "" {
		// A proposal-bound certificate must answer a decisive claim of the
		// sealed investigator assessment; it cannot borrow another claim.
		if p.ClaimID == "" || !assessmentDecisiveClaimSet(investigator)[p.ClaimID] {
			return false
		}
	} else if !checkerProofBindingAdmitted(p, binding) {
		// A checker-minted certificate is not a model proposal: its only
		// authority is the exact reviewed condition binding the run
		// established. Without it the certificate cannot be admitted.
		return false
	}
	return proofOverrideMatchesCurrentCondition(investigator, p, binding)
}

// checkerProofBindingAdmitted ties a checker-minted certificate to the exact
// reviewed mandatory-condition binding: the same condition identity, the same
// single locus subject set, the same pinned snapshot and the same measured
// build. The binding must itself be self-validating, so a partial or foreign
// record can never stand in for the reviewed condition.
func checkerProofBindingAdmitted(p FalsifierProof, binding *MandatoryConditionBinding) bool {
	if binding == nil {
		return false
	}
	if err := ValidateMandatoryConditionBinding(*binding); err != nil {
		return false
	}
	if strings.TrimSpace(binding.ConditionID) == "" || binding.ConditionID != p.ConditionID {
		return false
	}
	if strings.TrimSpace(binding.Scope.SnapshotHash) == "" ||
		binding.Scope.SnapshotHash != p.Coverage.SnapshotHash {
		return false
	}
	if strings.TrimSpace(binding.Scope.MeasuredBuildHash) == "" ||
		binding.Scope.MeasuredBuildHash != p.Coverage.BuildContextHash {
		return false
	}
	if strings.TrimSpace(binding.Scope.EffectiveBuildHash) == "" {
		return false
	}
	claimID := ""
	if binding.Claim != nil {
		claimID = binding.Claim.ClaimID
	}
	if p.ClaimID != claimID {
		return false
	}
	expected := []FalsifierSubject{{
		Package: strings.TrimSpace(binding.Locus.Package),
		Symbol:  strings.TrimSpace(binding.Locus.Symbol),
	}}
	if expected[0].Package == "" || expected[0].Symbol == "" {
		return false
	}
	return sameSubjects(expected, p.Coverage.ExpectedSubjects)
}

// proofOverrideEligible enforces the input-side preconditions of the override.
// The terminal technical/integrity states have already returned before this
// point; they are repeated here so the predicate stays honest if called from
// another path later.
func proofOverrideEligible(in ResolutionInput) bool {
	override := in.ProofOverride
	if override == nil || in.Review == nil || in.BlindAssessment == nil {
		return false
	}
	if strings.TrimSpace(in.TechnicalFailureReason) != "" ||
		strings.TrimSpace(in.InputUnavailableReason) != "" ||
		!in.ReviewerConfigured ||
		!in.ArtifactsPersisted ||
		!in.EvidenceIntegrityValid {
		return false
	}
	answer := in.Triage
	if answer == nil ||
		answer.Status != TriageStatusAnswered ||
		answer.Exploitability != ExploitabilityNotExploitable ||
		answer.Scope.Coverage != TriageCoverageCovered ||
		answer.EvidenceClass != TriageEvidenceSupported {
		return false
	}
	if !proofOverrideCandidateAdmitted(override.Proof, in.Investigator, override.Stage0,
		override.Binding, override.RuleID, override.RuleVersion, in.Scope.SnapshotHash, in.BuildContext) {
		return false
	}
	return proofOverrideBindsResolution(in)
}

// proofOverrideBindsResolution rejects a certificate that is internally
// valid but belongs to another finding, snapshot or build. The certificate is
// re-admitted against the supplied Stage 0 above; this pass ties that Stage 0
// and the certificate to the frozen resolution: the same pinned snapshot and
// build identity, the same finding, the same decisive claim and the same
// mandatory condition/subject locus.
func proofOverrideBindsResolution(in ResolutionInput) bool {
	override := in.ProofOverride
	if override == nil || in.Triage == nil {
		return false
	}
	s0 := override.Stage0
	proof := override.Proof
	if strings.TrimSpace(in.Scope.SnapshotHash) == "" ||
		s0.Snapshot.ContentHash != in.Scope.SnapshotHash {
		return false
	}
	answer := in.Triage
	if answer.Scope.Analyzed.SnapshotHash != in.Scope.SnapshotHash {
		return false
	}
	if requested := answer.Scope.Requested.SnapshotHash; requested != "" && requested != in.Scope.SnapshotHash {
		return false
	}
	if proof.Coverage.SnapshotHash != in.Scope.SnapshotHash {
		return false
	}
	if strings.TrimSpace(in.BuildContext) == "" || proof.Coverage.BuildContextHash != in.BuildContext {
		return false
	}
	build := s0.Materials.PackageBuild
	if build == nil || build.ContentHash != in.Scope.SnapshotHash {
		return false
	}
	if s0.Materials.PrerequisiteBuildHash(in.Scope.SnapshotHash) != in.BuildContext {
		return false
	}
	if proof.Coverage.UnreachabilityBuild == nil ||
		hashCanonical(*proof.Coverage.UnreachabilityBuild) != hashCanonical(*build) {
		return false
	}
	stageFinding := firstNonEmpty(s0.Snapshot.FindingID, s0.Input.Finding.FindingID)
	if stageFinding == "" || stageFinding != in.FindingID {
		return false
	}
	return proofOverrideMatchesCurrentCondition(in.Investigator, proof, override.Binding)
}

// proofOverrideMatchesCurrentCondition ties the proof to the resolution's own
// decisive claim and mandatory condition. A proposal-bound proof must name
// exactly one sealed investigator proposal with the same id, claim,
// condition, kind and subject set; a missing proposal is a rejection, not an
// occasion to borrow the advisory subject set or synthesize one. A
// checker-minted proof binds only to the exact reviewed condition binding and
// never to the advisory subject list.
func proofOverrideMatchesCurrentCondition(investigator AgentAssessment, proof FalsifierProof, binding *MandatoryConditionBinding) bool {
	if strings.TrimSpace(proof.ConditionID) == "" ||
		len(proof.Coverage.ExpectedSubjects) == 0 {
		return false
	}
	closure := assessmentDecisiveClaimSet(investigator)
	if proof.ClaimID != "" && !closure[proof.ClaimID] {
		return false
	}
	proposals := IndexFalsifierProposals(investigator.FalsifierProposals)
	if proof.ProposalID != "" {
		proposal, ok := proposals[proof.ProposalID]
		if !ok {
			return false
		}
		return proposal.ID == proof.ID && proposal.ClaimID == proof.ClaimID &&
			proposal.ConditionID == proof.ConditionID && proposal.Kind == proof.Kind &&
			sameSubjects(proposal.Subjects, proof.Coverage.ExpectedSubjects)
	}
	if !CheckerMintedProof(proof) {
		return false
	}
	return checkerProofBindingAdmitted(proof, binding)
}

// composeProofOverrideResolution emits the decided override. The verdict and
// action come from the primary verified answer and the falsifier, never from
// the investigator's proposal or the reviewer's pairing. The three model
// opinions remain in the audit hashes and are restated as residual risks.
func composeProofOverrideResolution(in ResolutionInput, investigatorClosure map[string]bool) FinalResolution {
	review := *in.Review
	proof := in.ProofOverride.Proof
	decided := decidedResolutionFields(in, in.Investigator, investigatorClosure, review)
	decided.Outcome = ResolutionOutcomeDecided
	decided.Verdict = ResolutionVerdict(in.Triage.Exploitability)
	decided.Action = ResolutionActionClose
	decided.ReasonCodes = append(decided.ReasonCodes,
		ReasonVerifiedMandatoryFalsifier,
		ReasonProofOverridesDisagreement,
	)
	proofIdentity := fmt.Sprintf("proof override rests on checker-minted mandatory falsifier %s (kind %s, condition %s, rule %s@%s)",
		proof.ID, proof.Kind, proof.ConditionID, in.ProofOverride.RuleID, in.ProofOverride.RuleVersion)
	if in.ProofOverride.RuleSetHash != "" {
		proofIdentity += ", ruleset " + in.ProofOverride.RuleSetHash
	}
	decided.ResidualRisks = append(decided.ResidualRisks,
		fmt.Sprintf("proof override preserved investigator verdict %s (confidence %s)", in.Investigator.Verdict, in.Investigator.Confidence.Level),
		fmt.Sprintf("proof override preserved blind verdict %s (confidence %s)", in.BlindAssessment.Verdict, in.BlindAssessment.Confidence.Level),
		fmt.Sprintf("proof override preserved reviewer decision %s (verdict %s, confidence %s)", review.Decision, review.Verdict, review.Confidence.Level),
		proofIdentity,
	)
	switch {
	case in.Mode == DecisionModeShadow:
		decided.Authority = ResolutionAuthorityShadow
		decided.Authorized = false
		decided.ReasonCodes = append(decided.ReasonCodes, ReasonShadowOnly)
	case in.ClosureCapReached:
		decided.Authority = ResolutionAuthorityAgentAuto
		decided.Authorized = false
		decided.ReasonCodes = append(decided.ReasonCodes, ReasonClosureCapReached)
	default:
		decided.Authority = ResolutionAuthorityAgentAuto
		decided.Authorized = true
		decided.ReasonCodes = append(decided.ReasonCodes, ReasonAutomaticResolutionAuthorized)
	}
	decided.ResidualRisks = dedupeStrings(decided.ResidualRisks)
	decided.ReasonCodes = dedupeStrings(decided.ReasonCodes)
	return decided
}

// releasePackageAbsenceGate enforces the narrow premise requirement for a
// CLOSE that rests on package-import absence: when a decisive typed assertion
// claims package absence, it must be CONFIRMED and its pinned release scope
// must exactly match the finding's frozen release selection. It does not
// require any deterministic confirmation for unrelated negative premises.
func releasePackageAbsenceGate(in ResolutionInput, investigatorClosure, blindClosure map[string]bool) string {
	type roleView struct {
		role       VerificationRole
		assessment AgentAssessment
		closure    map[string]bool
	}
	roles := []roleView{{VerificationRoleInvestigator, in.Investigator, investigatorClosure}}
	if in.BlindAssessment != nil {
		roles = append(roles, roleView{VerificationRoleBlindReviewer, *in.BlindAssessment, blindClosure})
	}
	for _, view := range roles {
		for _, assertion := range view.assessment.ClaimCheckAssertions {
			if assertion.Predicate != "build.package_in_import_closure" ||
				assertion.Expected != ClaimCheckDisproved || !view.closure[assertion.ClaimID] {
				continue
			}
			if in.ReleaseScope == nil {
				return ReasonReleaseScopeAbsenceUnverified
			}
			if !releaseScopeMatchesAssertion(*in.ReleaseScope, assertion) {
				return ReasonReleaseScopeMismatch
			}
			confirmed := false
			for _, check := range in.Verification.Checks {
				if check.Owner.Role != view.role || check.Assertion.ID != assertion.ID {
					continue
				}
				if check.Status == ClaimCheckConfirmed && check.Observed == ClaimCheckDisproved {
					confirmed = true
					break
				}
			}
			if !confirmed {
				return ReasonReleaseScopeAbsenceUnverified
			}
		}
	}
	return ""
}

// releaseScopeMatchesAssertion requires every pinned release field the
// assertion carries to equal the finding's prepared selection.
func releaseScopeMatchesAssertion(scope ReleasePackageScope, assertion ClaimCheckAssertion) bool {
	params := assertion.Parameters
	return params["entrypoint"] == scope.Entrypoint &&
		params["module_root"] == scope.ModuleRoot &&
		params["recipe_ref"] == scope.RecipeRef &&
		strings.EqualFold(params["recipe_sha256"], scope.RecipeSHA256) &&
		params["recipe_build_id"] == scope.RecipeBuildID &&
		strings.TrimSpace(params["scope_hash"]) != ""
}

// resolutionVerdict maps the model verdict onto the final resolution
// vocabulary. The caller only invokes it after a definite conclusion.
func resolutionVerdict(v Verdict) ResolutionVerdict {
	switch v {
	case VerdictExploitable:
		return ResolutionVerdictExploitable
	case VerdictNotExploitable:
		return ResolutionVerdictNotExploitable
	default:
		return ""
	}
}

// resolutionAction projects the investigator's proposal onto the narrower
// resolution action set. A negative conclusion may close or stay open; an
// exploitable conclusion may remediate or stay open. CLOSE is never derived
// from an exploitable verdict.
func resolutionAction(a AgentAssessment) ResolutionAction {
	switch a.Verdict {
	case VerdictNotExploitable:
		if a.ProposedAction.Kind == HumanActionClose {
			return ResolutionActionClose
		}
		return ResolutionActionKeepOpen
	case VerdictExploitable:
		if a.ProposedAction.Kind == HumanActionRemediate {
			return ResolutionActionRemediate
		}
		return ResolutionActionKeepOpen
	default:
		return ResolutionActionKeepOpen
	}
}

// assessmentDecisiveClaimSet returns the decisive closure of one assessment.
func assessmentDecisiveClaimSet(a AgentAssessment) map[string]bool {
	claims := make(map[string]*Claim, len(a.Claims))
	for i := range a.Claims {
		claims[a.Claims[i].ID] = &a.Claims[i]
	}
	return decisiveClaimClosure(a.ProposedAction, claims)
}

// invalidDecisiveEvidence reports whether the deterministic verifier marked a
// decisive claim's assertion INVALID for either role owner. UNVERIFIED is not
// invalid and never triggers this check.
func invalidDecisiveEvidence(in ResolutionInput, investigatorClosure, blindClosure map[string]bool) bool {
	closures := map[string]map[string]bool{
		(VerificationOwner{
			Role:           VerificationRoleInvestigator,
			AssessmentHash: CanonicalAgentAssessmentHash(in.Investigator),
			SessionID:      in.InvestigatorSessionID,
		}).key(): investigatorClosure,
	}
	if in.BlindAssessment != nil {
		closures[(VerificationOwner{
			Role:           VerificationRoleBlindReviewer,
			AssessmentHash: CanonicalAgentAssessmentHash(*in.BlindAssessment),
			SessionID:      in.BlindReviewerSessionID,
		}).key()] = blindClosure
	}
	for _, check := range in.Verification.Checks {
		if check.Status != ClaimCheckInvalid {
			continue
		}
		closure, ok := closures[check.Owner.key()]
		if !ok {
			continue
		}
		if closure[check.Assertion.ClaimID] {
			return true
		}
	}
	return false
}

// unresolvedNegativeRemainder reports a materially unresolved remainder in a
// negative argument. A NoCounterexample-only argument has none.
func unresolvedNegativeRemainder(n *NegativeArgument) bool {
	return n != nil && len(n.UnresolvedRemainder) > 0
}

// unresolvedDecisiveClaims reports decisive claims whose recorded basis is
// unresolved/conflicting or that declare a conflict with another claim. A
// MEASURED/PROVED/INTERPRETED/ASSUMED claim is not automatically blocked:
// ASSUMED premises are explicit external facts, while INTERPRETED claims are
// exactly the semantic inference B permits.
func unresolvedDecisiveClaims(a AgentAssessment, closure map[string]bool) bool {
	for _, claim := range a.Claims {
		if !closure[claim.ID] {
			continue
		}
		switch claim.Basis {
		case PremiseUnresolved, PremiseConflicting:
			return true
		}
		if len(claim.ConflictsWith) > 0 {
			return true
		}
	}
	return false
}

// unresolvedCounterarguments reports a declared objection without a recorded
// response. An open objection is a material unresolved challenge for
// automatic closure.
func unresolvedCounterarguments(a AgentAssessment) bool {
	for _, ca := range a.Counterarguments {
		if strings.TrimSpace(ca.Response) == "" {
			return true
		}
	}
	return false
}

// reviewDisconfirmsDecisiveClaim reports whether the reviewer performed at
// least one independent, evidence-bound attempt on a decisive claim and found
// no counterexample. The review contract already enforces method and
// evidence/tool binding; the resolution gate additionally requires that the
// attempt targets the actual decisive closure.
func reviewDisconfirmsDecisiveClaim(review AdversarialReview, closure map[string]bool) bool {
	for _, attempt := range review.DisconfirmationAttempts {
		if !closure[attempt.ClaimID] {
			continue
		}
		if attempt.Outcome != DisconfirmationNoCounterexample {
			continue
		}
		if strings.TrimSpace(attempt.ToolCallID) != "" || len(attempt.EvidenceRefs) > 0 {
			return true
		}
	}
	return false
}

// residualReviewCounterexample reports a decisive-claim disconfirmation that
// found a counterexample or stayed inconclusive. Such a challenge is
// unresolved even if the report prose says ACCEPT.
func residualReviewCounterexample(review AdversarialReview, closure map[string]bool) bool {
	for _, attempt := range review.DisconfirmationAttempts {
		if !closure[attempt.ClaimID] {
			continue
		}
		if attempt.Outcome != DisconfirmationNoCounterexample {
			return true
		}
	}
	return false
}

// negativeArgumentResiduals derives bounded residual-risk notes from the
// investigator's structured negative argument. The strongest counterexample
// and any alternatives considered remain visible to the human reader without
// being relabelled as proofs.
func negativeArgumentResiduals(n NegativeArgument) []string {
	var out []string
	if strings.TrimSpace(n.StrongestCounterexample) != "" {
		out = append(out, "strongest counterexample considered: "+n.StrongestCounterexample)
	}
	for _, alternative := range n.AlternativeImplementations {
		if strings.TrimSpace(alternative) != "" {
			out = append(out, "alternative implementation considered: "+alternative)
		}
	}
	for _, alternative := range n.AlternativeEntrypoints {
		if strings.TrimSpace(alternative) != "" {
			out = append(out, "alternative entrypoint considered: "+alternative)
		}
	}
	for _, alternative := range n.AlternativeDispatchPaths {
		if strings.TrimSpace(alternative) != "" {
			out = append(out, "alternative dispatch path considered: "+alternative)
		}
	}
	for _, alternative := range n.AlternativeConfigurationPaths {
		if strings.TrimSpace(alternative) != "" {
			out = append(out, "alternative configuration path considered: "+alternative)
		}
	}
	for _, artifact := range n.GeneratedArtifactsConsidered {
		if strings.TrimSpace(artifact) != "" {
			out = append(out, "generated artifact considered: "+artifact)
		}
	}
	return out
}

// unknownResiduals makes the agents' recorded unknowns visible as residual
// risks. Non-empty Unknowns do not veto automatic resolution; the declared
// material-uncertainty lists do.
func unknownResiduals(unknowns []Unknown) []string {
	out := make([]string, 0, len(unknowns))
	for _, unknown := range unknowns {
		if text := strings.TrimSpace(unknown.Description); text != "" {
			out = append(out, text)
		}
	}
	return out
}

// sortedStringSet returns a deterministic, duplicate-free slice of a set.
func sortedStringSet(set map[string]bool) []string {
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
