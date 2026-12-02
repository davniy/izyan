package triage

// This file owns the decision-package.v7 primary answer state. Version 6
// conflated "the analysis could not decide" with an exploitability value
// (INCONCLUSIVE). Version 7 separates the two axes: Status says whether an
// answer exists, and Exploitability is a binary YES/NO only for ANSWERED.
// A non-answered object never carries a default polarity.
//
// The builder is pure. Live runs give it the observations and the recorded
// evidence-acquisition result; replay gives it exactly the archived versions
// of the same inputs and never executes a probe.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
)

// TriageAnswerStatus is the v7 answer state.
type TriageAnswerStatus string

const (
	// TriageStatusAnswered means the evidence supports a binary answer for
	// the requested target.
	TriageStatusAnswered TriageAnswerStatus = "ANSWERED"
	// TriageStatusUnresolved means the target is covered but a decisive
	// unknown or an unresolved contradiction remains after bounded
	// acquisition. It carries no exploitability polarity.
	TriageStatusUnresolved TriageAnswerStatus = "UNRESOLVED"
	// TriageStatusNotCovered means the analysis is about another target or
	// the requested build/deployment/profile identity was not established.
	TriageStatusNotCovered TriageAnswerStatus = "NOT_COVERED"
	// TriageStatusNotAssessed means a fatal operational failure prevented the
	// assessment (for example pinned-input integrity could not be verified).
	TriageStatusNotAssessed TriageAnswerStatus = "NOT_ASSESSED"
)

func (s TriageAnswerStatus) Valid() bool {
	switch s {
	case TriageStatusAnswered, TriageStatusUnresolved, TriageStatusNotCovered, TriageStatusNotAssessed:
		return true
	}
	return false
}

// TriageEvidenceClass names how a definite answer was established.
type TriageEvidenceClass string

const (
	// TriageEvidenceSupported is a direct measurement or a qualified,
	// independently verified argument that closes every decisive premise.
	TriageEvidenceSupported TriageEvidenceClass = "SUPPORTED"
	// TriageEvidenceInferred follows from related observations and a fixed
	// advisory without measuring the internal transition. The unobserved
	// transition must stay visible in the limitations.
	TriageEvidenceInferred TriageEvidenceClass = "INFERRED"
)

func (c TriageEvidenceClass) Valid() bool {
	return c == TriageEvidenceSupported || c == TriageEvidenceInferred
}

// StatusLabel is the first-screen headline for a v7 answer. ANSWERED shows
// the binary exploitability; every other state shows the assessment status
// and no implied polarity.
func StatusLabel(a TriageAnswer) string {
	if a.Status == TriageStatusAnswered {
		return "Exploitability: " + ExploitabilityLabel(a.Exploitability)
	}
	return "Assessment: " + string(a.Status)
}

// ValidateV7 checks the decision-package.v7 answer contract. Historical v6
// answers do not call it.
func (a TriageAnswer) ValidateV7() error {
	if !a.Status.Valid() {
		return fmt.Errorf("invalid triage status %q", a.Status)
	}
	if err := a.Scope.Validate(); err != nil {
		return fmt.Errorf("scope: %w", err)
	}
	if !a.Confidence.Valid() {
		return fmt.Errorf("invalid confidence %q", a.Confidence)
	}
	if strings.TrimSpace(a.ConfidenceReason) == "" {
		return fmt.Errorf("confidence_reason is required")
	}
	if strings.TrimSpace(a.Reason) == "" {
		return fmt.Errorf("reason is required")
	}
	if !a.Basis.Valid() {
		return fmt.Errorf("invalid basis %q", a.Basis)
	}
	if err := validateStringList("limitations", a.Limitations, true); err != nil {
		return err
	}
	switch a.Status {
	case TriageStatusAnswered:
		if a.Exploitability != ExploitabilityExploitable && a.Exploitability != ExploitabilityNotExploitable {
			return fmt.Errorf("ANSWERED requires a binary exploitability answer, got %q", a.Exploitability)
		}
		if !a.EvidenceClass.Valid() {
			return fmt.Errorf("ANSWERED requires an evidence class SUPPORTED or INFERRED, got %q", a.EvidenceClass)
		}
		if len(a.EvidenceRefs) == 0 {
			return fmt.Errorf("ANSWERED requires evidence references")
		}
		if len(a.MissingMeasurements) > 0 || strings.TrimSpace(a.StopReason) != "" {
			return fmt.Errorf("ANSWERED cannot carry unresolved missing measurements or a stop reason")
		}
		if a.Exploitability == ExploitabilityNotExploitable {
			if a.Scope.Coverage != TriageCoverageCovered {
				return fmt.Errorf("NOT_EXPLOITABLE requires COVERED analysis of the requested target")
			}
			if len(a.Scope.Mismatches) > 0 {
				return fmt.Errorf("NOT_EXPLOITABLE cannot carry a target mismatch")
			}
			for i, assumption := range a.Assumptions {
				if assumption.Status != TriageAssumptionEstablished {
					return fmt.Errorf("assumptions[%d]: NOT_EXPLOITABLE requires every material assumption to be ESTABLISHED", i)
				}
			}
		}
		if a.Exploitability == ExploitabilityExploitable &&
			a.Scope.Requested.Kind == TriageTargetDeployment &&
			a.Scope.Coverage != TriageCoverageCovered {
			return fmt.Errorf("a deployment-specific EXPLOITABLE answer requires COVERED analysis")
		}
	default:
		if a.Exploitability != "" {
			return fmt.Errorf("%s answer must not carry an exploitability value", a.Status)
		}
		if a.EvidenceClass != "" {
			return fmt.Errorf("%s answer must not carry an evidence class", a.Status)
		}
		switch a.Status {
		case TriageStatusUnresolved:
			if len(a.MissingMeasurements) == 0 {
				return fmt.Errorf("UNRESOLVED requires the missing decisive measurements")
			}
			if strings.TrimSpace(a.StopReason) == "" {
				return fmt.Errorf("UNRESOLVED requires the reason the bounded acquisition stopped")
			}
		case TriageStatusNotCovered:
			if strings.TrimSpace(a.Scope.CoverageReason) == "" && len(a.Scope.Mismatches) == 0 {
				return fmt.Errorf("NOT_COVERED requires a coverage reason or target mismatch")
			}
		case TriageStatusNotAssessed:
			if strings.TrimSpace(a.StopReason) == "" {
				return fmt.Errorf("NOT_ASSESSED requires the operational failure reason")
			}
		}
	}
	for i, assumption := range a.Assumptions {
		if strings.TrimSpace(assumption.Condition) == "" {
			return fmt.Errorf("assumptions[%d]: condition is required", i)
		}
		if !assumption.Status.Valid() {
			return fmt.Errorf("assumptions[%d]: invalid status %q", i, assumption.Status)
		}
	}
	return nil
}

// TriageAnswerV7Input is the v7 builder input. It embeds the v6 input so the
// same target/evidence derivation is reused, and adds the recorded
// acquisition result plus advisory text used only to choose generic probes.
type TriageAnswerV7Input struct {
	TriageAnswerInput
	Acquisition        *EvidenceAcquisition
	RequirementBinding *PrerequisiteRequirementBinding
	// RootedCensus is the qualifier-owned in-memory two-pass admission.
	RootedCensus *RootedCensusAdmission
	// AdvisorySummary and AdvisoryDetails are the frozen advisory text. They
	// never become evidence; acquisition uses them only to select a generic
	// mechanism class.
	AdvisorySummary string
	AdvisoryDetails string
	// ProofOverride is the admitted proposal-bound (or checker-minted)
	// mandatory falsifier. The prerequisite writer reduces exactly its bound
	// Key; the proof never sets a verdict directly.
	ProofOverride *ProofOverrideInput
}

// BuildTriageAnswerV7 derives the one v7 primary answer. It is pure and
// deterministic: the same observations plus the same acquisition record
// produce the same answer live and in replay. A v2 acquisition record selects
// the prerequisite-evaluation writer; historical v1/nil records keep the
// already-recorded v7 semantics.
func BuildTriageAnswerV7(in TriageAnswerV7Input) (TriageAnswer, error) {
	if in.RootedCensus != nil ||
		(in.Acquisition != nil && acquisitionSchemaUsesPrerequisiteWriter(in.Acquisition.SchemaVersion)) {
		return buildTriageAnswerV7FromPrerequisites(in)
	}
	return buildTriageAnswerV7Historical(in)
}

// buildTriageAnswerV7Historical preserves the recorded v7/v1 derivation
// exactly. It is used for already-published packages and replay of them.
func buildTriageAnswerV7Historical(in TriageAnswerV7Input) (TriageAnswer, error) {
	base, err := BuildTriageAnswer(in.TriageAnswerInput)
	if err != nil {
		return TriageAnswer{}, err
	}
	answer := TriageAnswer{
		Status:           "",
		Scope:            base.Scope,
		Assumptions:      append([]TriageAssumption(nil), base.Assumptions...),
		Limitations:      append([]string(nil), base.Limitations...),
		Confidence:       base.Confidence,
		ConfidenceReason: base.ConfidenceReason,
		Reason:           base.Reason,
		EvidenceRefs:     append([]string(nil), base.EvidenceRefs...),
		Basis:            base.Basis,
	}

	// Terminal operational states are not an exploitability answer. A
	// technical failure or unavailable exact input has its own status and
	// error exit.
	if strings.TrimSpace(in.TechnicalFailureReason) != "" ||
		strings.TrimSpace(in.InputUnavailableReason) != "" ||
		in.TerminalOutcome == ResolutionOutcomeFailed ||
		in.TerminalOutcome == ResolutionOutcomeInputUnavailable {
		answer.Status = TriageStatusNotAssessed
		answer.StopReason = firstNonEmpty(in.TechnicalFailureReason, in.InputUnavailableReason, in.TerminalReason, "the run ended in a technical failure")
		answer.Reason = "No assessment is published for this run: " + answer.StopReason
		answer.Confidence = DecisionConfidenceLow
		answer.ConfidenceReason = "The run ended before a bounded assessment could be completed."
		answer.Basis = TriageBasisInsufficientEvidence
		answer.Assumptions = nil
		if err := answer.ValidateV7(); err != nil {
			return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
		}
		return answer, nil
	}

	// Coverage is its own status. A release answer is not inherited by an
	// unverified deployment, and a narrower analysis is not the requested
	// target's answer.
	if base.Scope.Coverage != TriageCoverageCovered {
		answer.Status = TriageStatusNotCovered
		answer.Reason = "The available evidence does not answer the requested target: " + firstNonEmpty(base.Scope.CoverageReason, "target coverage is not established")
		answer.Confidence = DecisionConfidenceLow
		answer.ConfidenceReason = "The requested target is not covered by the available evidence."
		answer.Basis = TriageBasisInsufficientEvidence
		answer.Assumptions = nil
		answer.Limitations = dedupeStrings(append(answer.Limitations, firstNonEmpty(base.Scope.CoverageReason, "target coverage is not established")))
		if err := answer.ValidateV7(); err != nil {
			return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
		}
		return answer, nil
	}

	// Acquisition evidence can decide a case the v6 derivation could not
	// close, and it can also establish a narrower operation-level negative.
	if in.Acquisition != nil {
		if decided, ok := acquisitionAnswer(*in.Acquisition, in, base); ok {
			decided.Scope = base.Scope
			decided.Basis = acquisitionBasis(*in.Acquisition, decided.Exploitability)
			if decided.Basis == "" {
				decided.Basis = base.Basis
			}
			decided.Assumptions = acquisitionAssumptions(*in.Acquisition, decided, in)
			if err := decided.ValidateV7(); err != nil {
				return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
			}
			return decided, nil
		}
	}

	// A complete closed caller graph or a resolved entrypoint path is a
	// direct measurement even when a duplicate failed probe exists for the
	// same subject. A failed neighbour does not erase a complete measurement.
	if measured, ok := answeredFromReachabilityFacts(in); ok {
		if err := measured.ValidateV7(); err != nil {
			return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
		}
		return measured, nil
	}

	// A v6 definite answer remains usable when its evidence class is
	// explicit. AGENT_CONSENSUS is an inference from reviewed evidence, not a
	// direct measurement; the missing internal transition stays named.
	if base.Exploitability == ExploitabilityExploitable || base.Exploitability == ExploitabilityNotExploitable {
		answer.Status = TriageStatusAnswered
		answer.Exploitability = base.Exploitability
		answer.EvidenceClass = evidenceClassForBasis(base.Basis)
		if answer.EvidenceClass == TriageEvidenceInferred {
			answer.Limitations = dedupeStrings(append(answer.Limitations,
				"the answer follows from related pinned observations and the fixed advisory; the internal transition was not measured"))
		}
		if err := answer.ValidateV7(); err != nil {
			return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
		}
		return answer, nil
	}

	// No answer. UNRESOLVED is only after bounded acquisition could not
	// distinguish; the missing measurement and the stop reason stay exact.
	answer.Status = TriageStatusUnresolved
	answer.Basis = TriageBasisInsufficientEvidence
	if base.Basis == TriageBasisContradictoryEvidence {
		answer.Basis = TriageBasisContradictoryEvidence
	}
	missing := acquisitionMissingMeasurements(in.Acquisition)
	if len(missing) == 0 {
		missing = unresolvedNextMeasurements(base)
	}
	if len(missing) == 0 {
		missing = []string{"record the missing exact-subject measurement under the frozen build and snapshot"}
	}
	answer.MissingMeasurements = dedupeStrings(missing)
	answer.StopReason = acquisitionStopReason(in.Acquisition)
	if answer.StopReason == "" {
		answer.StopReason = "no bounded read-only probe could establish either answer for the requested target"
	}
	answer.Reason = "The evidence does not establish either answer for the requested target."
	answer.Limitations = dedupeStrings(append(answer.Limitations, answer.MissingMeasurements...))
	answer.Confidence = DecisionConfidenceLow
	answer.ConfidenceReason = "The available measurements leave the requested question open."
	if err := answer.ValidateV7(); err != nil {
		return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
	}
	return answer, nil
}

// buildTriageAnswerV7FromPrerequisites is the new writer. It evaluates typed
// prerequisites once and answers only from that evaluation; a legacy
// qualification verdict or FinalResolution polarity is never a premise.
func buildTriageAnswerV7FromPrerequisites(in TriageAnswerV7Input) (TriageAnswer, error) {
	// The v6 compatibility builder is used only for scope and presentation
	// inputs. Its reviewedVerdict hook is explicitly cleared: the new writer
	// must not derive polarity from a resolution decision.
	in.TriageAnswerInput.reviewedVerdict = ""
	facts := in.ReachabilityFacts
	if facts == nil {
		var binding *PrerequisiteRequirementBinding
		if in.Acquisition != nil && acquisitionSchemaIsV4(in.Acquisition.SchemaVersion) {
			binding = in.RequirementBinding
		}
		facts = BuildReachabilityFacts(ReachabilityFactInput{
			FindingID:             in.FindingID,
			Scope:                 in.Scope,
			SnapshotHash:          firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
			ProfileDigest:         profileDigestOf(in.Profile),
			ReleaseScope:          in.ReleaseScope,
			Dependency:            in.Dependency,
			AdvisorySymbols:       in.AdvisorySymbols,
			AffectedSymbols:       in.AffectedSymbols,
			RequirementBinding:    binding,
			Observations:          in.Observations,
			BlindObservations:     in.BlindObservations,
			ChallengeObservations: in.ChallengeObservations,
			Verification:          in.Verification,
			Assessment:            &in.InvestigatorAssessment,
		})
	}
	base, err := BuildTriageAnswer(in.TriageAnswerInput)
	if err != nil {
		return TriageAnswer{}, err
	}
	answer := TriageAnswer{
		Scope:            base.Scope,
		Assumptions:      append([]TriageAssumption(nil), base.Assumptions...),
		Limitations:      append([]string(nil), base.Limitations...),
		Confidence:       base.Confidence,
		ConfidenceReason: base.ConfidenceReason,
		Reason:           base.Reason,
		EvidenceRefs:     append([]string(nil), base.EvidenceRefs...),
		Basis:            base.Basis,
	}

	if strings.TrimSpace(in.TechnicalFailureReason) != "" ||
		strings.TrimSpace(in.InputUnavailableReason) != "" ||
		in.TerminalOutcome == ResolutionOutcomeFailed ||
		in.TerminalOutcome == ResolutionOutcomeInputUnavailable {
		answer.Status = TriageStatusNotAssessed
		answer.StopReason = firstNonEmpty(in.TechnicalFailureReason, in.InputUnavailableReason, in.TerminalReason, "the run ended in a technical failure")
		answer.Reason = "No assessment is published for this run: " + answer.StopReason
		answer.Confidence = DecisionConfidenceLow
		answer.ConfidenceReason = "The run ended before a bounded assessment could be completed."
		answer.Basis = TriageBasisInsufficientEvidence
		answer.Assumptions = nil
		if err := answer.ValidateV7(); err != nil {
			return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
		}
		return answer, nil
	}

	if base.Scope.Coverage != TriageCoverageCovered {
		answer.Status = TriageStatusNotCovered
		answer.Reason = "The available evidence does not answer the requested target: " + firstNonEmpty(base.Scope.CoverageReason, "target coverage is not established")
		answer.Confidence = DecisionConfidenceLow
		answer.ConfidenceReason = "The requested target is not covered by the available evidence."
		answer.Basis = TriageBasisInsufficientEvidence
		answer.Assumptions = nil
		answer.Limitations = dedupeStrings(append(answer.Limitations, firstNonEmpty(base.Scope.CoverageReason, "target coverage is not established")))
		if err := answer.ValidateV7(); err != nil {
			return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
		}
		return answer, nil
	}

	prerequisiteTarget := in.RequestedTarget
	if in.Acquisition != nil && acquisitionSchemaIsV4(in.Acquisition.SchemaVersion) && in.RequirementBinding != nil {
		prerequisiteTarget = in.RequirementBinding.RequestedTarget
	}
	evaluated := EvaluatePrerequisites(PrerequisiteInput{
		FindingID:            in.FindingID,
		SnapshotHash:         firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
		EffectiveBuildHash:   in.EffectiveBuildHash,
		MeasuredBuildHash:    in.MeasuredBuildHash,
		AdvisoryDigest:       firstNonEmpty(in.AdvisoryDigest, dependencyAdvisoryDigest(in.Dependency)),
		AffectedEntry:        firstNonEmpty(in.AffectedEntry, dependencyAffectedEntry(in.Dependency)),
		Target:               prerequisiteTarget,
		Profile:              in.Profile,
		ReleaseScope:         in.ReleaseScope,
		ReleaseScopeComplete: releaseInventoryComplete(in),
		Dependency:           in.Dependency,
		AdvisorySymbols:      in.AdvisorySymbols,
		AffectedSymbols:      in.AffectedSymbols,
		Requirements:         in.Requirements,
		RequirementBinding:   in.RequirementBinding,
		Facts:                facts,
		Acquisition:          in.Acquisition,
		RootedCensus:         in.RootedCensus,
		ProofOverride:        in.ProofOverride,
		AdmittedOperationKeys: func() map[string]bool {
			if in.Acquisition == nil {
				return nil
			}
			return in.Acquisition.admittedOperationKeys
		}(),
	})
	if evaluated.Justified() {
		answer.Status = TriageStatusAnswered
		answer.Exploitability = evaluated.Exploitability
		answer.EvidenceClass = evaluated.EvidenceClass
		answer.Basis = evaluated.Basis
		answer.Confidence = evaluated.Confidence
		answer.ConfidenceReason = evaluated.ConfidenceReason
		answer.Reason = evaluated.Reason
		answer.Limitations = dedupeStrings(append(answer.Limitations, evaluated.Limitations...))
		answer.EvidenceRefs = dedupeSortedStrings(append(append([]string(nil), answer.EvidenceRefs...), evaluated.EvidenceRefs...))
		answer.EvidenceRefs = dedupeSortedStrings(append(answer.EvidenceRefs, decisiveRefsForAnswer(in.TriageAnswerInput)...))
		if len(answer.EvidenceRefs) == 0 {
			return TriageAnswer{}, fmt.Errorf("triage answer v7: %s answer has no evidence reference", evaluated.Status)
		}
		answer.Assumptions = dedupeAssumptions(append(evaluated.Assumptions, answer.Assumptions...))
		if answer.Exploitability == ExploitabilityExploitable {
			answer.Assumptions = dedupeAssumptions(append(answer.Assumptions, acquisitionAssumptions(*in.Acquisition, answer, in)...))
		}
		if err := answer.ValidateV7(); err != nil {
			return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
		}
		return answer, nil
	}

	if reviewed, ok := reviewedNegativePrerequisite(in); ok &&
		(in.Acquisition == nil || !acquisitionSchemaIsV4(in.Acquisition.SchemaVersion)) {
		reviewed.Scope = base.Scope
		if err := reviewed.ValidateV7(); err != nil {
			return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
		}
		return reviewed, nil
	}

	answer.Status = TriageStatusUnresolved
	answer.Basis = TriageBasisInsufficientEvidence
	if evaluated.Status == PrerequisiteConflict {
		answer.Basis = TriageBasisContradictoryEvidence
	}
	missing := append([]string(nil), evaluated.Missing...)
	missing = append(missing, acquisitionMissingMeasurements(in.Acquisition)...)
	answer.MissingMeasurements = dedupeStrings(missing)
	if len(answer.MissingMeasurements) == 0 {
		answer.MissingMeasurements = []string{"record the missing exact-subject measurement under the frozen build and snapshot"}
	}
	answer.StopReason = firstNonEmpty(evaluated.StopReason, acquisitionStopReason(in.Acquisition),
		"no bounded read-only probe could establish either answer for the requested target")
	answer.Reason = "The evidence does not establish either answer for the requested target."
	answer.Limitations = dedupeStrings(append(append(answer.Limitations, evaluated.Limitations...), answer.MissingMeasurements...))
	answer.Confidence = DecisionConfidenceLow
	answer.ConfidenceReason = "The available measurements leave the requested question open."
	if err := answer.ValidateV7(); err != nil {
		return TriageAnswer{}, fmt.Errorf("triage answer v7: %w", err)
	}
	return answer, nil
}

func releaseInventoryComplete(in TriageAnswerV7Input) bool {
	for _, observations := range [][]RecordedObservation{in.Observations, in.BlindObservations, in.ChallengeObservations} {
		for _, observation := range observations {
			if observation.Tool == "package-inventory" && observation.Status == string(ToolStatusOK) &&
				observation.Completeness == evidencetools.CompletenessComplete {
				return true
			}
		}
	}
	return false
}

// reviewedNegativePrerequisite admits a genuinely verified reviewed negative
// argument as a scoped witness. It is not a resolution verdict: the review
// must accept the bound candidate, the blind assessment must agree on the
// negative, and the deterministic report must not contradict or invalidate any
// check. The reviewer's opinion alone never decides.
func reviewedNegativePrerequisite(in TriageAnswerV7Input) (TriageAnswer, bool) {
	if in.Review == nil || in.BlindAssessment == nil || in.Verification == nil {
		return TriageAnswer{}, false
	}
	review := *in.Review
	if review.Decision != AdversarialReviewAccept || review.Verdict != VerdictNotExploitable ||
		review.Confidence.Level != DecisionConfidenceHigh {
		return TriageAnswer{}, false
	}
	if review.CandidateAssessmentHash != CanonicalAgentAssessmentHash(in.InvestigatorAssessment) ||
		review.BlindAssessmentHash != CanonicalAgentAssessmentHash(*in.BlindAssessment) {
		return TriageAnswer{}, false
	}
	if in.BlindAssessment.Verdict != VerdictNotExploitable || in.BlindAssessment.Confidence.Level != DecisionConfidenceHigh {
		return TriageAnswer{}, false
	}
	if len(review.RemainingUncertainties) > 0 {
		return TriageAnswer{}, false
	}
	for _, finding := range review.Findings {
		if finding.MaterialUnresolved {
			return TriageAnswer{}, false
		}
	}
	for _, result := range in.Verification.Checks {
		switch result.Status {
		case ClaimCheckContradicted, ClaimCheckInvalid:
			return TriageAnswer{}, false
		}
		if result.Observed == ClaimCheckDisproved {
			return TriageAnswer{}, false
		}
	}
	refs := decisiveRefsForAnswer(in.TriageAnswerInput)
	if len(refs) == 0 {
		return TriageAnswer{}, false
	}
	return TriageAnswer{
		Status:           TriageStatusAnswered,
		Exploitability:   ExploitabilityNotExploitable,
		EvidenceClass:    TriageEvidenceSupported,
		Basis:            TriageBasisReviewedNegative,
		Confidence:       DecisionConfidenceHigh,
		ConfidenceReason: "An independent review disconfirmed the decisive counterexample under the recorded scope.",
		Reason:           "The reviewed negative argument rules out a necessary prerequisite for the requested target.",
		Limitations: []string{
			"the conclusion rests on an evidence-bound reviewed argument, not a deterministic proof",
			"no shipped binary or deployed listener was verified",
		},
		EvidenceRefs: refs,
	}, true
}

func dedupeAssumptions(in []TriageAssumption) []TriageAssumption {
	seen := map[string]bool{}
	out := make([]TriageAssumption, 0, len(in))
	for _, assumption := range in {
		key := assumption.Condition + "\x00" + string(assumption.Status)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, assumption)
	}
	return out
}

func evidenceClassForBasis(basis TriageDecisionBasis) TriageEvidenceClass {
	switch basis {
	case TriageBasisCallPath, TriageBasisCallPathAbsent, TriageBasisPrerequisiteAbsent,
		TriageBasisObservedCallSite, TriageBasisReviewedNegative:
		return TriageEvidenceSupported
	case TriageBasisAgentConsensus, TriageBasisNoObservedCallSite:
		return TriageEvidenceInferred
	}
	return TriageEvidenceInferred
}

func unresolvedNextMeasurements(answer TriageAnswer) []string {
	var out []string
	for _, limitation := range answer.Limitations {
		const prefix = "next measurement: "
		if strings.HasPrefix(limitation, prefix) {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(limitation, prefix)))
		}
	}
	return dedupeStrings(out)
}

func acquisitionMissingMeasurements(acq *EvidenceAcquisition) []string {
	if acq == nil {
		return nil
	}
	return dedupeStrings(append([]string(nil), acq.MissingMeasurements...))
}

func acquisitionStopReason(acq *EvidenceAcquisition) string {
	if acq == nil {
		return ""
	}
	if strings.TrimSpace(acq.StopReason) != "" {
		return acq.StopReason
	}
	switch {
	case acq.Calls >= AcquisitionMaxCalls:
		return "the bounded acquisition exhausted its call budget"
	case acq.ElapsedMillis >= AcquisitionMaxDuration.Milliseconds():
		return "the bounded acquisition exhausted its time budget"
	case acq.SourceBytes >= AcquisitionMaxSourceBytes:
		return "the bounded acquisition exhausted its source-byte budget"
	}
	return ""
}

// acquisitionAnswer derives a definite answer from the recorded acquisition
// findings. It never upgrades a failed probe or a missing measurement.
func acquisitionAnswer(acq EvidenceAcquisition, in TriageAnswerV7Input, base TriageAnswer) (TriageAnswer, bool) {
	evidenceRefs := acquisitionEvidenceRefs(acq)
	if len(evidenceRefs) == 0 {
		return TriageAnswer{}, false
	}
	limitations := append([]string(nil), base.Limitations...)
	for _, finding := range acq.Findings {
		if strings.TrimSpace(finding.Detail) != "" && finding.Kind != AcquisitionFindingUnresolved {
			limitations = append(limitations, finding.Detail)
		}
	}

	// A negative can be established by a complete census of the relevant
	// entrypoints or a closed static absence for every advisory subject.
	if census, ok := acquisitionNegativeCensus(acq); ok {
		return TriageAnswer{
			Status:           TriageStatusAnswered,
			Exploitability:   ExploitabilityNotExploitable,
			EvidenceClass:    TriageEvidenceSupported,
			Limitations:      dedupeStrings(append(limitations, census.Limitations...)),
			Confidence:       DecisionConfidenceMedium,
			ConfidenceReason: census.ConfidenceReason,
			Reason:           census.Reason,
			EvidenceRefs:     evidenceRefs,
			Basis:            TriageBasisReviewedNegative,
			Assumptions:      census.Assumptions,
		}, true
	}

	// A positive exact path is a direct measurement.
	if path, ok := acquisitionPositivePath(acq); ok {
		class := TriageEvidenceSupported
		if path.Inferred {
			class = TriageEvidenceInferred
		}
		return TriageAnswer{
			Status:           TriageStatusAnswered,
			Exploitability:   ExploitabilityExploitable,
			EvidenceClass:    class,
			Limitations:      dedupeStrings(append(limitations, path.Limitations...)),
			Confidence:       path.Confidence,
			ConfidenceReason: path.ConfidenceReason,
			Reason:           path.Reason,
			EvidenceRefs:     evidenceRefs,
			Basis:            TriageBasisObservedCallSite,
			Assumptions:      path.Assumptions,
		}, true
	}

	// A product use of the affected mechanism plus source evidence that the
	// defect operation is absent supports a narrow negative. The reverse
	// (the operation executes and its result gates token acceptance) is a
	// supported positive.
	if operation, ok := acquisitionOperationFinding(acq); ok {
		class := TriageEvidenceSupported
		return TriageAnswer{
			Status:           TriageStatusAnswered,
			Exploitability:   operation.Verdict,
			EvidenceClass:    class,
			Limitations:      dedupeStrings(append(limitations, operation.Limitations...)),
			Confidence:       DecisionConfidenceMedium,
			ConfidenceReason: operation.ConfidenceReason,
			Reason:           operation.Reason,
			EvidenceRefs:     evidenceRefs,
			Basis:            TriageBasisPrerequisiteAbsent,
			Assumptions:      operation.Assumptions,
		}, true
	}
	return TriageAnswer{}, false
}

type acquisitionCensus struct {
	Reason           string
	ConfidenceReason string
	Limitations      []string
	Assumptions      []TriageAssumption
}

func acquisitionNegativeCensus(acq EvidenceAcquisition) (acquisitionCensus, bool) {
	closed := map[string]bool{}
	var closedDetail []string
	gated := map[string]bool{}
	var gatedDetail []string
	for _, finding := range acq.Findings {
		switch finding.Kind {
		case AcquisitionFindingClosedAbsence:
			if finding.Qualified {
				closed[finding.Subject] = true
				closedDetail = append(closedDetail, finding.Detail)
			}
		case AcquisitionFindingHTTPEntrypointGated:
			if finding.Qualified {
				gated[finding.Subject] = true
				gatedDetail = append(gatedDetail, finding.Detail)
			}
		}
	}
	if len(closed) > 0 && acq.AllAdvisorySubjectsCovered(closed) {
		return acquisitionCensus{
			Reason:           "Every advisory-defined subject has a closed static caller graph with no resolved product-entrypoint path.",
			ConfidenceReason: "A release-bound closed reverse call graph covers every advisory subject.",
			Limitations: dedupeStrings(append(closedDetail,
				"the closed graph covers the analyzed release import closure only; plugins, reflection and runtime-loaded code are outside it")),
			Assumptions: []TriageAssumption{{
				Condition:    "The selected release build is the analyzed import closure and every advisory subject is in it.",
				Status:       TriageAssumptionEstablished,
				EvidenceRefs: acquisitionEvidenceRefs(acq),
			}},
		}, true
	}
	if len(gated) > 0 && len(acq.Findings) > 0 {
		exposed := false
		for _, finding := range acq.Findings {
			if finding.Kind == AcquisitionFindingHTTPEntrypointExposed {
				exposed = true
			}
		}
		if !exposed {
			return acquisitionCensus{
				Reason:           "Every observed net/http server entrypoint is behind a configuration gate that is disabled in the standard profile.",
				ConfidenceReason: "A typed entrypoint census plus source inspection of each launch path found no ungated server entrypoint.",
				Limitations: dedupeStrings(append(gatedDetail,
					"the census covers statically named product server launches; dynamic or external server processes are outside it")),
				Assumptions: []TriageAssumption{{
					Condition:    "The standard product profile is the analyzed CLI/default profile; an explicitly enabled diagnostics profile is a separate target.",
					Status:       TriageAssumptionEstablished,
					EvidenceRefs: acquisitionEvidenceRefs(acq),
				}},
			}, true
		}
	}
	return acquisitionCensus{}, false
}

type acquisitionPositive struct {
	Inferred         bool
	Reason           string
	ConfidenceReason string
	Confidence       DecisionConfidenceLevel
	Limitations      []string
	Assumptions      []TriageAssumption
}

func acquisitionPositivePath(acq EvidenceAcquisition) (acquisitionPositive, bool) {
	for _, finding := range acq.Findings {
		switch finding.Kind {
		case AcquisitionFindingExactPath:
			if !finding.Qualified {
				continue
			}
			return acquisitionPositive{
				Reason:           "A complete static call path from a product entrypoint to the advisory subject was measured.",
				ConfidenceReason: "The reverse call graph resolved every hop from a recognized product entrypoint.",
				Confidence:       DecisionConfidenceHigh,
				Limitations:      []string{finding.Detail},
			}, true
		case AcquisitionFindingProductServerRole, AcquisitionFindingExactOperationPresent:
			if !finding.Qualified {
				continue
			}
			return acquisitionPositive{
				Inferred:         finding.Kind == AcquisitionFindingProductServerRole,
				Reason:           positiveReason(finding),
				ConfidenceReason: "The product source calls the affected dependency's server/parser entrypoint; the fixed advisory describes the mechanism there.",
				Confidence:       DecisionConfidenceMedium,
				Limitations:      positiveLimitations(finding),
			}, true
		case AcquisitionFindingHTTPEntrypointExposed:
			if !finding.Qualified {
				continue
			}
			return acquisitionPositive{
				Inferred:         true,
				Reason:           "An observed net/http server entrypoint is exposed without a disabling configuration gate.",
				ConfidenceReason: "The entrypoint census found a live server launch path in the standard profile.",
				Confidence:       DecisionConfidenceMedium,
				Limitations: dedupeStrings([]string{
					finding.Detail,
					"the observed server is a source-level launch path; the actual deployed topology and fronting proxy were not verified",
				}),
			}, true
		}
	}
	return acquisitionPositive{}, false
}

func positiveReason(f AcquisitionFinding) string {
	if f.Kind == AcquisitionFindingExactOperationPresent {
		return "The selected dependency implementation executes the advisory operation and the product uses its result on the token-acceptance path."
	}
	return "The product source uses the affected dependency's server-side entrypoint, and the fixed advisory describes the defect in that server role."
}

func positiveLimitations(f AcquisitionFinding) []string {
	if f.Kind == AcquisitionFindingExactOperationPresent {
		return []string{f.Detail, "the internal transition was followed through the selected dependency source; deployment exposure was not verified"}
	}
	return []string{f.Detail,
		"the product call reaches the dependency's public server API; the internal library trace was not measured",
		"no deployed listener or runtime attacker control was verified"}
}

type acquisitionOperation struct {
	Verdict          ExploitabilityVerdict
	Reason           string
	ConfidenceReason string
	Limitations      []string
	Assumptions      []TriageAssumption
}

func acquisitionOperationFinding(acq EvidenceAcquisition) (acquisitionOperation, bool) {
	for _, finding := range acq.Findings {
		switch finding.Kind {
		case AcquisitionFindingDefectOperationAbsent:
			if !finding.Qualified {
				continue
			}
			return acquisitionOperation{
				Verdict:          ExploitabilityNotExploitable,
				Reason:           "The selected dependency implementation does not execute the advisory operation on the product's token-acceptance path.",
				ConfidenceReason: "The pinned dependency source and the product call sites establish that the defective operation is absent in the analyzed profile.",
				Limitations:      []string{finding.Detail, "a non-default custom claims type or runtime plugin can add its own audience check; that is a different profile"},
				Assumptions: []TriageAssumption{{
					Condition:    "The analyzed profile is the product's default claims configuration.",
					Status:       TriageAssumptionEstablished,
					EvidenceRefs: acquisitionEvidenceRefs(acq),
				}},
			}, true
		case AcquisitionFindingExactOperationPresent:
			if !finding.Qualified {
				continue
			}
			return acquisitionOperation{
				Verdict:          ExploitabilityExploitable,
				Reason:           "The selected dependency implementation executes the advisory operation and the product uses its result on the token-acceptance path.",
				ConfidenceReason: "The pinned dependency source and the product call path establish the defective transition.",
				Limitations:      []string{finding.Detail, "token acceptance was established statically; no token was submitted to a running service"},
			}, true
		}
	}
	return acquisitionOperation{}, false
}

func acquisitionBasis(acq EvidenceAcquisition, verdict ExploitabilityVerdict) TriageDecisionBasis {
	for _, finding := range acq.Findings {
		if finding.Kind == AcquisitionFindingClosedAbsence && finding.Qualified && verdict == ExploitabilityNotExploitable {
			return TriageBasisCallPathAbsent
		}
		if finding.Kind == AcquisitionFindingDefectOperationAbsent && finding.Qualified && verdict == ExploitabilityNotExploitable {
			return TriageBasisPrerequisiteAbsent
		}
	}
	if verdict == ExploitabilityExploitable {
		return TriageBasisObservedCallSite
	}
	return TriageBasisPrerequisiteAbsent
}

func acquisitionAssumptions(acq EvidenceAcquisition, answer TriageAnswer, in TriageAnswerV7Input) []TriageAssumption {
	if answer.Exploitability == ExploitabilityExploitable {
		out := acquisitionPositiveAssumptions(acq)
		if in.Dependency != nil && strings.TrimSpace(in.Dependency.ModulePath) != "" {
			out = append(out, TriageAssumption{
				Condition:    "The analyzed source uses " + in.Dependency.ModulePath + "@" + in.Dependency.ObservedVersion + ".",
				Status:       TriageAssumptionEstablished,
				EvidenceRefs: append([]string(nil), in.Dependency.EvidenceRefs...),
			})
		}
		if in.RequestedTarget == nil || in.RequestedTarget.Kind != TriageTargetDeployment {
			out = append(out, TriageAssumption{
				Condition: "A deployed product exposes the analyzed path to untrusted input.",
				Status:    TriageAssumptionUnverified,
			})
		}
		return out
	}
	return nil
}

func acquisitionPositiveAssumptions(acq EvidenceAcquisition) []TriageAssumption {
	var out []TriageAssumption
	for _, finding := range acq.Findings {
		if finding.Kind == AcquisitionFindingProductServerRole || finding.Kind == AcquisitionFindingExactOperationPresent {
			out = append(out, TriageAssumption{
				Condition:    finding.Detail,
				Status:       TriageAssumptionEstablished,
				EvidenceRefs: append([]string(nil), finding.EvidenceRefs...),
			})
		}
	}
	return out
}

func acquisitionEvidenceRefs(acq EvidenceAcquisition) []string {
	var refs []string
	for _, finding := range acq.Findings {
		refs = append(refs, finding.EvidenceRefs...)
		for _, ref := range finding.ObservationRefs {
			refs = append(refs, fmt.Sprintf("%s:%s:%s", ref.Owner, "", ref.ID))
		}
	}
	refs = dedupeStrings(refs)
	sort.Strings(refs)
	return refs
}

// answeredFromReachabilityFacts derives a binary answer from complete typed
// measurements, ignoring duplicate UNRESOLVED probes for a subject that also
// carries a complete measurement. This is the v7 rule that a failed adjacent
// probe does not defeat a closed graph, while a new credible caller does
// defeat a negative.
func answeredFromReachabilityFacts(in TriageAnswerV7Input) (TriageAnswer, bool) {
	// A deployment is a different question. Source/release measurements are
	// never inherited by an unverified deployment target.
	if in.Deployment != nil || (in.RequestedTarget != nil && in.RequestedTarget.Kind == TriageTargetDeployment) {
		return TriageAnswer{}, false
	}
	exact := exactAdvisorySubjects(in)
	if len(exact) == 0 {
		return TriageAnswer{}, false
	}
	scopeHash := ""
	if in.ReleaseScope != nil {
		scopeHash = hashCanonical(*in.ReleaseScope)
	}
	type subjectState struct {
		positive     bool
		absent       bool
		conflict     bool
		absentDetail []string
		absentRefs   []string
		absentSource string
	}
	states := map[string]*subjectState{}
	for _, subject := range exact {
		states[subject] = &subjectState{}
	}
	for _, fact := range in.ReachabilityFacts {
		state, ok := states[fact.Subject]
		if !ok || fact.TargetProvenance != ReachabilityTargetAdvisoryDefined {
			continue
		}
		switch fact.Kind {
		case ReachabilityFactStaticPathObserved:
			if fact.Qualified && fact.PathKind == ReachabilityPathResolvedEntrypoint {
				state.positive = true
			}
			if fact.Qualified && fact.PathKind == ReachabilityPathProductStaticSite {
				state.positive = true
			}
		case ReachabilityFactStaticPathAbsent:
			if !fact.Qualified || fact.Coverage != evidencetools.CompletenessComplete {
				continue
			}
			if in.ReleaseScope != nil {
				if !fact.ReleaseBound || fact.ReleaseScopeHash != scopeHash || fact.EffectiveBuildHash == "" {
					continue
				}
			}
			state.absent = true
			state.absentDetail = append(state.absentDetail, fact.Reason, fact.ScanScope)
			state.absentDetail = append(state.absentDetail, fact.Limitations...)
			state.absentRefs = append(state.absentRefs, reachabilityFactEvidenceRefs(fact)...)
		case ReachabilityFactUnresolved:
			if fact.Conflict {
				state.conflict = true
			}
		}
	}
	allPositive := true
	allAbsent := true
	var refs []string
	var limitations []string
	for _, subject := range exact {
		state := states[subject]
		if state.conflict {
			return TriageAnswer{}, false
		}
		if !state.positive {
			allPositive = false
		}
		if !state.absent {
			allAbsent = false
		}
		refs = append(refs, state.absentRefs...)
		limitations = append(limitations, state.absentDetail...)
	}
	answer := TriageAnswer{
		Status:           TriageStatusAnswered,
		Scope:            TriageScope{Requested: defaultTargetForV7(in), Analyzed: analyzedTargetForV7(in)},
		Confidence:       DecisionConfidenceMedium,
		ConfidenceReason: "Typed measurements under the pinned scope cover every advisory subject.",
		Limitations: dedupeStrings(append(limitations,
			"static source analysis is not a claim that exploitation occurred",
			"plugins, dynamic dispatch, reflection and runtime-loaded code are outside the analyzed static graph",
		)),
		EvidenceRefs: dedupeStrings(append(refs, decisiveRefsForAnswer(in.TriageAnswerInput)...)),
	}
	if answer.Scope.Requested == (TriageTarget{}) {
		answer.Scope.Requested = baseScopeRequested(in)
	}
	if answer.Scope.Analyzed == (TriageTarget{}) {
		answer.Scope.Analyzed = baseScopeAnalyzed(in)
	}
	answer.Scope.Coverage = TriageCoverageCovered
	answer.Scope.CoverageReason = "the analysis covers the requested pinned target"
	switch {
	case allPositive:
		answer.Exploitability = ExploitabilityExploitable
		answer.EvidenceClass = TriageEvidenceSupported
		answer.Basis = TriageBasisCallPath
		answer.Reason = "A complete static call path from a product entrypoint reaches every advisory-defined subject."
		answer.Confidence = DecisionConfidenceHigh
		answer.ConfidenceReason = "Every hop of each resolved entrypoint path is statically resolved under the pinned target."
	case allAbsent:
		answer.Exploitability = ExploitabilityNotExploitable
		answer.EvidenceClass = TriageEvidenceSupported
		answer.Basis = TriageBasisCallPathAbsent
		answer.Reason = "Every advisory-defined subject has a closed static caller graph with no resolved product-entrypoint path."
		answer.ConfidenceReason = "A closed reverse call graph covers every advisory subject under the pinned target."
		answer.Assumptions = []TriageAssumption{{
			Condition:    "The closed graph covers the analyzed static source and every advisory subject is in its scope.",
			Status:       TriageAssumptionEstablished,
			EvidenceRefs: dedupeStrings(refs),
		}}
	default:
		return TriageAnswer{}, false
	}
	if len(answer.EvidenceRefs) == 0 {
		return TriageAnswer{}, false
	}
	return answer, true
}

// ExactAdvisorySubjects is the exported projection of the advisory-defined
// subject set. It is data, never a verdict.
func ExactAdvisorySubjects(advisorySymbols []string, affected []AffectedSymbol) []string {
	return exactAdvisorySubjects(TriageAnswerV7Input{TriageAnswerInput: TriageAnswerInput{
		AdvisorySymbols: advisorySymbols, AffectedSymbols: affected,
	}})
}

func exactAdvisorySubjects(in TriageAnswerV7Input) []string {
	var out []string
	for _, symbol := range in.AffectedSymbols {
		if strings.TrimSpace(symbol.Package) != "" && strings.TrimSpace(symbol.Symbol) != "" {
			out = append(out, symbol.Package+"."+symbol.Symbol)
		}
	}
	for _, name := range in.AdvisorySymbols {
		if strings.TrimSpace(name) != "" {
			out = append(out, name)
		}
	}
	return dedupeStrings(out)
}

func reachabilityFactEvidenceRefs(fact ReachabilityFact) []string {
	var out []string
	for _, ref := range fact.ObservationRefs {
		out = append(out, fmt.Sprintf("%s:%s:%s", ref.Owner, ref.SessionID, ref.ID))
	}
	out = append(out, fact.VerificationRefs...)
	out = append(out, fact.EvidenceRefs...)
	return dedupeStrings(out)
}

func baseScopeRequested(in TriageAnswerV7Input) TriageTarget {
	if in.RequestedTarget != nil {
		return *in.RequestedTarget
	}
	if in.ReleaseScope != nil {
		return analyzedTargetForV7(in)
	}
	return TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash)}
}

func baseScopeAnalyzed(in TriageAnswerV7Input) TriageTarget {
	return analyzedTargetForV7(in)
}

func analyzedTargetForV7(in TriageAnswerV7Input) TriageTarget {
	if in.ReleaseScope != nil {
		if in.ReleaseScope.IsLibraryRoot() {
			return TriageTarget{
				Kind: TriageTargetSourceSnapshot, SnapshotHash: firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
				Entrypoint: in.ReleaseScope.Entrypoint, Build: &in.ReleaseScope.Target,
				ModuleRoot: in.ReleaseScope.ModuleRoot,
				Source:     firstNonEmpty(in.ReleaseScope.Target.Source, "library-root"),
				Profile:    cloneTriageProfile(in.Profile),
			}
		}
		return TriageTarget{
			Kind:          TriageTargetReleaseBuild,
			SnapshotHash:  firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
			Entrypoint:    in.ReleaseScope.Entrypoint,
			Build:         &in.ReleaseScope.Target,
			RecipeRef:     in.ReleaseScope.RecipeRef,
			RecipeSHA256:  in.ReleaseScope.RecipeSHA256,
			RecipeBuildID: in.ReleaseScope.RecipeBuildID,
			ModuleRoot:    in.ReleaseScope.ModuleRoot,
			Source:        firstNonEmpty(in.ReleaseScope.Target.Source, "release-recipe"),
			Profile:       cloneTriageProfile(in.Profile),
		}
	}
	return TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash)}
}

func defaultTargetForV7(in TriageAnswerV7Input) TriageTarget { return baseScopeRequested(in) }
