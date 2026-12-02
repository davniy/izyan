package triage

// This file owns the primary, code-owned exploitability answer. It is the one
// answer a person or a machine sees first: a binary EXPLOITABLE /
// NOT_EXPLOITABLE / INCONCLUSIVE enum bound to a requested and an analyzed
// target, with coverage, assumptions, limitations, confidence, reason and
// owner-qualified evidence references.
//
// Scope is an input to the answer, not a caveat appended to it. A negative is
// published only when the analysis covers the requested target and every
// material assumption is established. A mismatch or an unverified deployment
// is INCONCLUSIVE for that target; the narrower release result stays history.
// The answer carries no action, no authorization and no dispatch authority.

import (
	"fmt"
	"strings"

	domain "github.com/davniy/izyan/internal/productb/domain"
)

// TriageTargetKind identifies the boundary a triage question is about.
type TriageTargetKind string

const (
	TriageTargetSourceSnapshot TriageTargetKind = "SOURCE_SNAPSHOT"
	TriageTargetReleaseBuild   TriageTargetKind = "RELEASE_BUILD"
	TriageTargetDeployment     TriageTargetKind = "DEPLOYMENT"
)

func (k TriageTargetKind) Valid() bool {
	switch k {
	case TriageTargetSourceSnapshot, TriageTargetReleaseBuild, TriageTargetDeployment:
		return true
	}
	return false
}

// TriageCoverage states whether the analyzed target answers the requested
// target's question. It is not a confidence label.
type TriageCoverage string

const (
	TriageCoverageCovered    TriageCoverage = "COVERED"
	TriageCoverageNotCovered TriageCoverage = "NOT_COVERED"
	TriageCoverageUnverified TriageCoverage = "UNVERIFIED"
)

func (c TriageCoverage) Valid() bool {
	switch c {
	case TriageCoverageCovered, TriageCoverageNotCovered, TriageCoverageUnverified:
		return true
	}
	return false
}

// TriageTarget is one requested or analyzed boundary. Build and recipe fields
// are optional for a source snapshot and required for a release build or a
// deployment comparison.
type TriageTarget struct {
	Kind          TriageTargetKind      `json:"kind"`
	SnapshotHash  string                `json:"snapshot_hash,omitempty"`
	Entrypoint    string                `json:"entrypoint,omitempty"`
	Build         *domain.ProductTarget `json:"build,omitempty"`
	RecipeRef     string                `json:"recipe_ref,omitempty"`
	RecipeSHA256  string                `json:"recipe_sha256,omitempty"`
	RecipeBuildID string                `json:"recipe_build_id,omitempty"`
	ModuleRoot    string                `json:"module_root,omitempty"`
	Source        string                `json:"source,omitempty"`
	DeploymentID  string                `json:"deployment_id,omitempty"`
	// Profile is the explicit selected profile identity and digest. A
	// source/release profile is an assumption surface, not a deployed
	// instance; a deployment question requires a verified matching profile.
	Profile *TriageProfile `json:"profile,omitempty"`
}

// Validate checks the target's closed shape.
func (t TriageTarget) Validate() error {
	if !t.Kind.Valid() {
		return fmt.Errorf("invalid target kind %q", t.Kind)
	}
	if t.Profile != nil {
		if err := t.Profile.Validate(); err != nil {
			return fmt.Errorf("target profile: %w", err)
		}
	}
	if t.Kind == TriageTargetDeployment {
		if t.Build != nil {
			return t.Build.Validate()
		}
		return nil
	}
	if t.Kind == TriageTargetSourceSnapshot {
		return nil
	}
	if strings.TrimSpace(t.SnapshotHash) == "" {
		return fmt.Errorf("%s target requires a snapshot hash", t.Kind)
	}
	if strings.TrimSpace(t.Entrypoint) == "" {
		return fmt.Errorf("%s target requires an entrypoint", t.Kind)
	}
	if strings.TrimSpace(t.RecipeRef) == "" || strings.TrimSpace(t.RecipeSHA256) == "" ||
		strings.TrimSpace(t.RecipeBuildID) == "" {
		return fmt.Errorf("%s target requires the release recipe identity", t.Kind)
	}
	if t.Build == nil {
		return fmt.Errorf("%s target requires build provenance", t.Kind)
	}
	if err := t.Build.Validate(); err != nil {
		return fmt.Errorf("%s build: %w", t.Kind, err)
	}
	return nil
}

func requestedDeploymentTarget(target Target) *TriageTarget {
	if strings.TrimSpace(target.Deployment) == "" {
		return nil
	}
	return &TriageTarget{Kind: TriageTargetDeployment, DeploymentID: target.Deployment, Build: target.Build}
}

// TriageAssumptionStatus records whether a material condition required for the
// evidence to apply was established, not established, or contradicted.
type TriageAssumptionStatus string

const (
	TriageAssumptionEstablished TriageAssumptionStatus = "ESTABLISHED"
	TriageAssumptionUnverified  TriageAssumptionStatus = "UNVERIFIED"
	TriageAssumptionFalse       TriageAssumptionStatus = "FALSE"
)

func (s TriageAssumptionStatus) Valid() bool {
	switch s {
	case TriageAssumptionEstablished, TriageAssumptionUnverified, TriageAssumptionFalse:
		return true
	}
	return false
}

// TriageAssumption is one material condition the answer depends on.
type TriageAssumption struct {
	Condition    string                 `json:"condition"`
	Status       TriageAssumptionStatus `json:"status"`
	EvidenceRefs []string               `json:"evidence_refs,omitempty"`
}

// TriageScope binds the answer to the question. Requested and analyzed are
// separate on purpose: a narrower analyzed target never inherits the
// requested target's scope.
type TriageScope struct {
	Requested      TriageTarget   `json:"requested"`
	Analyzed       TriageTarget   `json:"analyzed"`
	Coverage       TriageCoverage `json:"coverage"`
	CoverageReason string         `json:"coverage_reason,omitempty"`
	Mismatches     []string       `json:"mismatches,omitempty"`
}

// TriageAnswer is the one code-owned primary answer. decision-package.v6
// requires Exploitability; decision-package.v7 requires Status and carries a
// binary Exploitability only when Status is ANSWERED. The v7 fields are empty
// on a v6 object, so historical v6 bytes decode and re-encode unchanged.
type TriageAnswer struct {
	// Status is the v7 answer state. It is empty on a historical v6 answer.
	Status TriageAnswerStatus `json:"status,omitempty"`
	// Exploitability is the binary YES/NO answer. It is present only for a
	// v7 ANSWERED answer; a non-answered v7 object leaves it empty instead of
	// defaulting to YES or NO.
	Exploitability ExploitabilityVerdict `json:"exploitability,omitempty"`
	// EvidenceClass distinguishes a directly measured answer from one that
	// follows from related observations and a fixed advisory. It is present
	// only for ANSWERED.
	EvidenceClass       TriageEvidenceClass     `json:"evidence_class,omitempty"`
	Scope               TriageScope             `json:"scope"`
	Assumptions         []TriageAssumption      `json:"assumptions,omitempty"`
	Limitations         []string                `json:"limitations"`
	Confidence          DecisionConfidenceLevel `json:"confidence"`
	ConfidenceReason    string                  `json:"confidence_reason"`
	Reason              string                  `json:"reason"`
	EvidenceRefs        []string                `json:"evidence_refs"`
	MissingMeasurements []string                `json:"missing_measurements,omitempty"`
	StopReason          string                  `json:"stop_reason,omitempty"`
	// Basis is typed diagnostic provenance for audit. It is not a second
	// verdict and cannot contradict Exploitability.
	Basis TriageDecisionBasis `json:"basis"`
}

// CanonicalTriageAnswerHash is the identity a recommendation.v3 binds.
func CanonicalTriageAnswerHash(a TriageAnswer) string {
	return hashCanonical(a)
}

// ExploitabilityLabel is the exact first-screen label for an answer.
func ExploitabilityLabel(v ExploitabilityVerdict) string {
	switch v {
	case ExploitabilityExploitable:
		return "EXPLOITABLE (YES)"
	case ExploitabilityNotExploitable:
		return "NOT_EXPLOITABLE (NO)"
	case ExploitabilityInconclusive:
		return "INCONCLUSIVE"
	}
	return string(v)
}

// Validate checks the answer's shape and the negative coverage rule.
func (a TriageAnswer) Validate() error {
	if !a.Exploitability.Valid() {
		return fmt.Errorf("invalid exploitability %q", a.Exploitability)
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
	if err := validateStringList("evidence_refs", a.EvidenceRefs, a.Exploitability != ExploitabilityInconclusive); err != nil {
		return err
	}
	for i, assumption := range a.Assumptions {
		if strings.TrimSpace(assumption.Condition) == "" {
			return fmt.Errorf("assumptions[%d]: condition is required", i)
		}
		if !assumption.Status.Valid() {
			return fmt.Errorf("assumptions[%d]: invalid status %q", i, assumption.Status)
		}
	}
	switch a.Exploitability {
	case ExploitabilityNotExploitable:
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
	case ExploitabilityExploitable:
		if a.Scope.Requested.Kind == TriageTargetDeployment && a.Scope.Coverage != TriageCoverageCovered {
			return fmt.Errorf("a deployment-specific EXPLOITABLE answer requires COVERED analysis")
		}
	}
	return nil
}

// Validate checks the scope shape.
func (s TriageScope) Validate() error {
	if err := s.Requested.Validate(); err != nil {
		return fmt.Errorf("requested target: %w", err)
	}
	if err := s.Analyzed.Validate(); err != nil {
		return fmt.Errorf("analyzed target: %w", err)
	}
	if !s.Coverage.Valid() {
		return fmt.Errorf("invalid coverage %q", s.Coverage)
	}
	if s.Coverage != TriageCoverageCovered && strings.TrimSpace(s.CoverageReason) == "" {
		return fmt.Errorf("%s coverage requires a coverage_reason", s.Coverage)
	}
	return nil
}

// TriageDeployment is the observed deployment evidence a deployment-specific
// question needs. It is input to derivation, not part of the persisted
// answer: the answer records the concluded coverage and mismatch.
type TriageDeployment struct {
	Target TriageTarget `json:"target"`
	// BuildVerified records that the deployed binary's build identity and
	// release recipe were actually observed (not inferred from a platform
	// string).
	BuildVerified bool `json:"build_verified"`
	// RuntimeVerified records that the runtime mechanisms which could bypass
	// a static negative (plugins, reflection, generated/loaded code) were
	// checked for this deployment.
	RuntimeVerified bool     `json:"runtime_verified"`
	EvidenceRefs    []string `json:"evidence_refs,omitempty"`
}

// TriageAnswerInput is everything the primary-answer builder consumes. It is
// pure: the same archived inputs produce the same answer live and offline.
type TriageAnswerInput struct {
	FindingID    string
	Scope        DecisionScope
	SnapshotHash string
	ReleaseScope *ReleasePackageScope
	Dependency   *DependencyApplicability
	// AdvisoryDigest and AffectedEntry pin the advisory record bytes and
	// matching entry every prerequisite key is scoped to. Empty values fall
	// back to the typed dependency record only.
	AdvisoryDigest  string
	AffectedEntry   string
	AdvisorySymbols []string
	AffectedSymbols []AffectedSymbol
	// Profile is the explicit selected profile identity. It is carried into
	// the analyzed/requested target projection and prerequisite keys.
	Profile *TriageProfile
	// EffectiveBuildHash binds the analysis target used by probe metadata.
	// MeasuredBuildHash independently binds the actual Stage 0 package build.
	EffectiveBuildHash     string
	MeasuredBuildHash      string
	Requirements           []PrerequisiteRequirement
	Observations           []RecordedObservation
	BlindObservations      []RecordedObservation
	ChallengeObservations  []RecordedObservation
	Verification           *VerificationReport
	InvestigatorAssessment AgentAssessment
	BlindAssessment        *AgentAssessment
	Review                 *AdversarialReview
	// ReachabilityFacts optionally supplies the already-derived projection.
	// When empty the builder derives it from the same observations.
	ReachabilityFacts []ReachabilityFact
	// reviewedVerdict is set only by the code-owned §9 qualification gate.
	reviewedVerdict ResolutionVerdict
	// RequestedTarget overrides the default question. Nil means: the
	// explicitly selected release build when ReleaseScope is present,
	// otherwise the pinned source snapshot.
	RequestedTarget *TriageTarget
	// Deployment is the observed deployment evidence for a deployment
	// question. Nil means no deployment was observed.
	Deployment *TriageDeployment
	// TechnicalFailureReason and InputUnavailableReason preserve a terminal
	// operational status. The answer stays INCONCLUSIVE; it is never a
	// fabricated assessment.
	TechnicalFailureReason string
	InputUnavailableReason string
	// TerminalOutcome propagates a terminal resolution state discovered
	// after the first qualification pass. FAILED and INPUT_UNAVAILABLE are
	// operational states; the primary answer is then INCONCLUSIVE.
	TerminalOutcome ResolutionOutcome
	TerminalReason  string
}

// BuildTriageAnswer derives the primary answer once from validated target
// identity and the typed evidence facts. It never mutates its inputs and
// never sets an action or authority.
func BuildTriageAnswer(in TriageAnswerInput) (TriageAnswer, error) {
	if strings.TrimSpace(in.FindingID) == "" {
		return TriageAnswer{}, fmt.Errorf("triage answer: finding_id is required")
	}
	facts := in.ReachabilityFacts
	if facts == nil {
		facts = BuildReachabilityFacts(ReachabilityFactInput{
			FindingID:             in.FindingID,
			Scope:                 in.Scope,
			SnapshotHash:          firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
			ProfileDigest:         profileDigestOf(in.Profile),
			ReleaseScope:          in.ReleaseScope,
			Dependency:            in.Dependency,
			AdvisorySymbols:       in.AdvisorySymbols,
			AffectedSymbols:       in.AffectedSymbols,
			Observations:          in.Observations,
			BlindObservations:     in.BlindObservations,
			ChallengeObservations: in.ChallengeObservations,
			Verification:          in.Verification,
			Assessment:            &in.InvestigatorAssessment,
		})
	}
	analyzed, err := analyzedTriageTarget(in, facts)
	if err != nil {
		return TriageAnswer{}, fmt.Errorf("triage answer: %w", err)
	}
	requested := defaultRequestedTarget(in, analyzed)
	if in.RequestedTarget != nil {
		requested = *in.RequestedTarget
		if requested.Profile == nil {
			requested.Profile = cloneTriageProfile(in.Profile)
		}
	}
	if err := requested.Validate(); err != nil {
		return TriageAnswer{}, fmt.Errorf("triage answer: requested target: %w", err)
	}
	coverage, coverageReason, mismatches := compareTriageTargets(requested, analyzed, in.Deployment)
	scope := TriageScope{
		Requested:      requested,
		Analyzed:       analyzed,
		Coverage:       coverage,
		CoverageReason: coverageReason,
		Mismatches:     mismatches,
	}

	decided := deriveTriageVerdict(in, facts)
	answer := TriageAnswer{
		Exploitability:   decided.Verdict,
		Scope:            scope,
		Limitations:      triageAnswerLimitations(decided, in, requested, scope),
		Confidence:       decided.Confidence,
		ConfidenceReason: decided.ConfidenceReason,
		Reason:           decided.Reason,
		EvidenceRefs:     decided.EvidenceRefs,
		Basis:            decided.Basis,
		Assumptions:      triageAnswerAssumptions(decided, in, requested, scope),
	}

	// A definite answer is only valid for a covered target. Coverage
	// mismatch is an input to the answer: it downgrades to INCONCLUSIVE
	// instead of qualifying the headline.
	if coverage != TriageCoverageCovered {
		missing := strings.TrimSpace(scope.CoverageReason)
		if missing == "" {
			missing = "the analyzed target does not cover the requested target"
		}
		if len(mismatches) > 0 && coverage == TriageCoverageNotCovered {
			missing = strings.Join(mismatches, "; ")
		}
		answer.Exploitability = ExploitabilityInconclusive
		answer.Reason = "The evidence does not answer the requested question: " + missing
		answer.Confidence = DecisionConfidenceLow
		answer.ConfidenceReason = "The requested target is not covered by the available evidence."
		answer.Basis = TriageBasisInsufficientEvidence
		answer.Assumptions = nil
		answer.Limitations = dedupeStrings(append(answer.Limitations, missing))
	}
	// A material assumption that is false or unverified cannot support NO.
	if answer.Exploitability == ExploitabilityNotExploitable {
		for _, assumption := range answer.Assumptions {
			if assumption.Status != TriageAssumptionEstablished {
				answer.Exploitability = ExploitabilityInconclusive
				answer.Reason = fmt.Sprintf("The negative relies on an unestablished assumption (%s): %s", assumption.Status, assumption.Condition)
				answer.Confidence = DecisionConfidenceLow
				answer.ConfidenceReason = "A material condition for the negative is not established."
				answer.Basis = TriageBasisInsufficientEvidence
				break
			}
		}
	}
	if err := answer.Validate(); err != nil {
		return TriageAnswer{}, fmt.Errorf("triage answer: %w", err)
	}
	return answer, nil
}

type triageVerdict struct {
	Verdict          ExploitabilityVerdict
	Basis            TriageDecisionBasis
	Confidence       DecisionConfidenceLevel
	ConfidenceReason string
	Reason           string
	Limitations      []string
	EvidenceRefs     []string
	NextMeasurement  string
}

func deriveTriageVerdict(in TriageAnswerInput, facts []ReachabilityFact) triageVerdict {
	advisorySymbols := mergeAdvisorySymbols(in.AdvisorySymbols, AffectedSymbolNames(in.AffectedSymbols), advisorySymbolsFromObservations(in.Observations))
	targets := advisoryTargetsForDecision(RecommendationBuildInput{
		FindingID:             in.FindingID,
		Scope:                 in.Scope,
		SnapshotHash:          in.SnapshotHash,
		Dependency:            in.Dependency,
		AdvisorySymbols:       in.AdvisorySymbols,
		AffectedSymbols:       in.AffectedSymbols,
		Observations:          in.Observations,
		BlindObservations:     in.BlindObservations,
		ChallengeObservations: in.ChallengeObservations,
	}, advisorySymbols)
	refs := decisiveRefsForAnswer(in)
	commonLimitations := []string{
		"static source analysis is not a claim that exploitation occurred",
	}
	if in.TechnicalFailureReason != "" || in.InputUnavailableReason != "" ||
		in.TerminalOutcome == ResolutionOutcomeFailed || in.TerminalOutcome == ResolutionOutcomeInputUnavailable {
		reason := firstNonEmpty(in.TechnicalFailureReason, in.TerminalReason)
		if in.InputUnavailableReason != "" || in.TerminalOutcome == ResolutionOutcomeInputUnavailable {
			reason = firstNonEmpty(in.InputUnavailableReason, in.TerminalReason, "required inputs were unavailable")
		}
		if reason == "" {
			reason = "the run ended in a technical failure"
		}
		return triageVerdict{
			Verdict:          ExploitabilityInconclusive,
			Basis:            TriageBasisInsufficientEvidence,
			Confidence:       DecisionConfidenceLow,
			ConfidenceReason: "The run ended in an operational failure before an assessment could be established.",
			Reason:           "No assessment is published for this run: " + reason,
			Limitations:      append(commonLimitations, "technical failure or unavailable input has its own operational status and error exit"),
			NextMeasurement:  "restore the missing operational input and rerun the assessment",
		}
	}

	switch {
	case hasTargetConflict(facts):
		return triageVerdict{
			Verdict:          ExploitabilityInconclusive,
			Basis:            TriageBasisContradictoryEvidence,
			Confidence:       DecisionConfidenceLow,
			ConfidenceReason: "Recorded reachability facts contain a concrete conflict.",
			Reason:           "Recorded evidence contains a concrete contradiction; no exploitability answer follows from it.",
			Limitations:      append(commonLimitations, "the conflicting measurements must be resolved in the same scope"),
			EvidenceRefs:     triageEvidenceRefs(facts, refs),
			NextMeasurement:  "resolve the contradictory reachability observations for the same subject and scope",
		}
	case hasReleaseBoundPositivePath(facts, in.ReleaseScope, ReachabilityPathResolvedEntrypoint, targets) &&
		(in.reviewedVerdict == ResolutionVerdictExploitable || in.Dependency != nil && in.Dependency.Result == DependencyRangeInRange):
		return triageVerdict{
			Verdict:          ExploitabilityExploitable,
			Basis:            TriageBasisCallPath,
			Confidence:       DecisionConfidenceHigh,
			ConfidenceReason: "A complete static call path from a product entrypoint to the exact advisory subject was recorded.",
			Reason:           "A resolved static call path from a recognized product entrypoint reaches an exact advisory subject.",
			Limitations:      dedupeStrings(append(commonLimitations, "the resolved path is static source only; attacker control and runtime execution were not verified", "no shipped binary or deployed listener was verified")),
			EvidenceRefs:     triageEvidenceRefs(facts, refs, ReachabilityFactStaticPathObserved),
		}
	case hasReleaseBoundPositivePath(facts, in.ReleaseScope, ReachabilityPathProductStaticSite, targets):
		fact := firstFactWithKindAndPath(facts, ReachabilityFactStaticPathObserved, ReachabilityPathProductStaticSite)
		limitations := append(commonLimitations, fact.Limitations...)
		if fact.TargetProvenance == ReachabilityTargetInvestigativeCandidate {
			limitations = append(limitations, "the target is an investigator-chosen candidate, not an advisory-defined symbol; the observed site proves source reachability to that candidate only")
		}
		return triageVerdict{
			Verdict:          ExploitabilityExploitable,
			Basis:            TriageBasisObservedCallSite,
			Confidence:       DecisionConfidenceHigh,
			ConfidenceReason: "A product-scope call or reference site to the exact advisory subject was recorded.",
			Reason:           "An observed product source call/reference site reaches an exact advisory subject.",
			Limitations:      dedupeStrings(limitations),
			EvidenceRefs:     triageEvidenceRefs(facts, refs, ReachabilityFactStaticPathObserved),
		}
	case in.ReleaseScope != nil && len(targets) > 0 && admittedNegativeCoversTargets(facts, targets) && absenceReleaseBoundForTargets(facts, in.ReleaseScope):
		return triageVerdict{
			Verdict:          ExploitabilityNotExploitable,
			Basis:            TriageBasisPrerequisiteAbsent,
			Confidence:       DecisionConfidenceMedium,
			ConfidenceReason: "A replay-admitted, complete release import closure establishes the absent prerequisite for every advisory subject.",
			Reason:           "The necessary advisory packages are absent from the complete release import closure.",
			Limitations:      dedupeStrings(append(commonLimitations, "the absence covers the replay-admitted release import closure only", "plugins, dynamic loading and code outside the closure are outside the analysis", "no shipped binary was verified")),
			EvidenceRefs:     triageEvidenceRefs(facts, refs, ReachabilityFactPrerequisiteAbsent),
		}
	case in.ReleaseScope != nil && admittedStaticPathAbsenceCoversTargets(facts, targets) && absenceReleaseBoundForTargets(facts, in.ReleaseScope):
		return triageVerdict{
			Verdict:          ExploitabilityNotExploitable,
			Basis:            TriageBasisCallPathAbsent,
			Confidence:       DecisionConfidenceMedium,
			ConfidenceReason: "Every advisory-defined symbol has a closed, release-bound static caller graph with no resolved product path to it.",
			Reason:           "No resolved product-entrypoint path reaches any advisory-defined symbol in the closed, release-bound static caller graph.",
			Limitations:      dedupeStrings(append(commonLimitations, "plugins, dynamic dispatch, reflection, and other runtime-loaded code are outside the analyzed static graph", "no deployed binary was verified")),
			EvidenceRefs:     triageEvidenceRefs(facts, refs, ReachabilityFactStaticPathAbsent, ReachabilityFactPrerequisiteAbsent),
		}
	case in.reviewedVerdict == ResolutionVerdictNotExploitable && len(refs) > 0:
		return triageVerdict{Verdict: ExploitabilityNotExploitable, Basis: TriageBasisReviewedNegative,
			Confidence: DecisionConfidenceHigh, ConfidenceReason: "An independent review disconfirmed the decisive counterexample under the recorded scope.",
			Reason:      "The reviewed negative argument rules out a necessary prerequisite for the requested target.",
			Limitations: []string{"the conclusion rests on an evidence-bound reviewed argument, not a deterministic proof"}, EvidenceRefs: refs}
	case in.ReleaseScope == nil &&
		hasCitedProductSourceEvidence(in.InvestigatorAssessment) &&
		unanimousExploitableConsensus(RecommendationBuildInput{
			InvestigatorAssessment: in.InvestigatorAssessment,
			BlindAssessment:        in.BlindAssessment,
			Review:                 in.Review,
		}, facts, targets):
		missing := "no symbol-level call path was recorded; the answer rests on independent reviewed analysis of the cited source and advisory evidence"
		return triageVerdict{
			Verdict: ExploitabilityExploitable,
			Basis:   TriageBasisAgentConsensus,
			Confidence: consensusConfidence(RecommendationBuildInput{
				InvestigatorAssessment: in.InvestigatorAssessment,
				BlindAssessment:        in.BlindAssessment,
				Review:                 in.Review,
			}),
			ConfidenceReason: "The investigator, blind reviewer and challenge reviewer independently agree on the cited source evidence.",
			Reason:           "The pinned affected dependency is in the analyzed source scope and the reviewed evidence establishes the advisory's vulnerable path there.",
			Limitations:      dedupeStrings(append(commonLimitations, missing, "no shipped binary or deployed listener was verified")),
			EvidenceRefs:     decisionRefs(nil, refs),
		}
	}

	if unresolved := unresolvedFacts(facts); len(unresolved) > 0 {
		reason := "The evidence does not establish either answer for the requested target."
		next := ""
		for _, fact := range unresolved {
			if next == "" && strings.TrimSpace(fact.NextMeasurement) != "" {
				next = fact.NextMeasurement
			}
		}
		limitations := append(commonLimitations, "no admitted closed-scope negative fact and no typed product positive fact were recorded")
		for _, fact := range unresolved {
			if strings.TrimSpace(fact.Reason) != "" {
				limitations = append(limitations, fact.Reason)
			}
		}
		if next == "" {
			next = "record the missing exact-subject measurement under the frozen build and snapshot"
		}
		return triageVerdict{
			Verdict:          ExploitabilityInconclusive,
			Basis:            TriageBasisInsufficientEvidence,
			Confidence:       DecisionConfidenceLow,
			ConfidenceReason: "The available measurements leave the requested question open.",
			Reason:           reason,
			Limitations:      dedupeStrings(limitations),
			EvidenceRefs:     triageEvidenceRefs(facts, refs),
			NextMeasurement:  next,
		}
	}
	if verdict, _, ok := unanimousEvidenceBackedVerdict(RecommendationBuildInput{
		InvestigatorAssessment: in.InvestigatorAssessment,
		BlindAssessment:        in.BlindAssessment,
		Review:                 in.Review,
	}); ok && verdict == ExploitabilityNotExploitable {
		return triageVerdict{
			Verdict:          ExploitabilityInconclusive,
			Basis:            TriageBasisInsufficientEvidence,
			Confidence:       DecisionConfidenceLow,
			ConfidenceReason: "Model agreement is not a complete negative measurement.",
			Reason:           "The independent opinions agreed on a negative, but no admitted closed-scope absence fact covers every advisory subject.",
			Limitations:      append(commonLimitations, "model agreement and confidence labels cannot fill a coverage gap"),
			EvidenceRefs:     decisionRefs(nil, refs),
			NextMeasurement:  "establish the missing closed-scope absence or positive path for the advisory subjects",
		}
	}
	return triageVerdict{
		Verdict:          ExploitabilityInconclusive,
		Basis:            TriageBasisInsufficientEvidence,
		Confidence:       DecisionConfidenceLow,
		ConfidenceReason: "No admitted negative fact, typed positive fact or unanimous evidence-backed positive opinion was recorded.",
		Reason:           "The evidence does not establish either answer for the requested target.",
		Limitations:      append(commonLimitations, "no admitted negative fact and no typed product positive fact were recorded"),
		EvidenceRefs:     triageEvidenceRefs(facts, refs),
		NextMeasurement:  "record the missing exact-subject measurement under the frozen build and snapshot",
	}
}

func decisiveRefsForAnswer(in TriageAnswerInput) []string {
	var refs []string
	for _, claim := range in.InvestigatorAssessment.Claims {
		if !claim.DecisionRelevant {
			continue
		}
		for _, ref := range claim.EvidenceRefs {
			refs = append(refs, "investigator:"+ref)
		}
	}
	if in.Dependency != nil {
		refs = append(refs, in.Dependency.EvidenceRefs...)
	}
	return dedupeStrings(refs)
}

func triageEvidenceRefs(facts []ReachabilityFact, refs []string, kinds ...ReachabilityFactKind) []string {
	var observed []string
	for _, fact := range facts {
		if len(kinds) != 0 {
			matched := false
			for _, kind := range kinds {
				matched = matched || kind == fact.Kind
			}
			if !matched || !fact.Qualified {
				continue
			}
		}
		for _, ref := range fact.ObservationRefs {
			observed = append(observed, fmt.Sprintf("%s:%s:%s", ref.Owner, ref.SessionID, ref.ID))
		}
		observed = append(observed, fact.VerificationRefs...)
	}
	return decisionRefs(observed, refs)
}

// hasReleaseBoundPositivePath accepts a positive source fact only for the
// selected release. A path from another command, or a product site without a
// release binding, proves reachability to a different target and cannot make
// the selected release exploitable.
func hasReleaseBoundPositivePath(facts []ReachabilityFact, release *ReleasePackageScope, pathKind string, targets []reachabilityTarget) bool {
	allowCandidate := pathKind == ReachabilityPathProductStaticSite && !hasAdvisorySymbolTargets(targets)
	for _, fact := range facts {
		if fact.Kind != ReachabilityFactStaticPathObserved || fact.PathKind != pathKind {
			continue
		}
		if pathKind == ReachabilityPathResolvedEntrypoint {
			if !fact.Qualified || fact.TargetProvenance != ReachabilityTargetAdvisoryDefined {
				continue
			}
		} else if fact.TargetProvenance != ReachabilityTargetAdvisoryDefined && !allowCandidate {
			continue
		}
		if release == nil {
			return true
		}
		if !fact.Qualified || !fact.ReleaseBound || fact.ReleaseScopeHash != hashCanonical(*release) || fact.EffectiveBuildHash == "" {
			continue
		}
		if fact.SourcePackage == "" {
			continue
		}
		if !sameReleaseEntrypoint(fact.Entrypoint, release.Entrypoint) {
			continue
		}
		return true
	}
	return false
}

func sameReleaseEntrypoint(observed, selected string) bool {
	norm := func(s string) string {
		s = strings.ReplaceAll(strings.TrimSpace(s), "\\", "/")
		s = strings.TrimPrefix(s, "./")
		return s
	}
	o, s := norm(observed), norm(selected)
	if o == "" || s == "" {
		return false
	}
	return o == s || strings.HasSuffix(o, "/"+s) || strings.HasSuffix(s, "/"+o)
}

// hasTargetConflict keeps a broader deployment/patch contradiction from
// erasing an independently established, same-target reachability answer. A
// conflict defeats the answer only when it carries a concrete observation or
// names a subject that the reachability facts also measure.
func hasTargetConflict(facts []ReachabilityFact) bool {
	for _, fact := range facts {
		if !fact.Conflict {
			continue
		}
		if len(fact.ObservationRefs) > 0 {
			return true
		}
		for _, other := range facts {
			if other.Subject != fact.Subject {
				continue
			}
			switch other.Kind {
			case ReachabilityFactStaticPathObserved, ReachabilityFactStaticPathAbsent, ReachabilityFactPrerequisiteAbsent:
				return true
			}
		}
	}
	return false
}

// hasCitedProductSourceEvidence requires a decision-relevant claim whose
// cited evidence is product source, not only an affected-version, go.mod,
// advisory or component declaration. Reviewed consensus for the advisory
// mechanism needs the former.
func hasCitedProductSourceEvidence(a AgentAssessment) bool {
	byID := map[string]EvidenceRef{}
	for _, ev := range a.Evidence {
		byID[ev.ID] = ev
	}
	for _, claim := range a.Claims {
		if !claim.DecisionRelevant {
			continue
		}
		for _, ref := range claim.EvidenceRefs {
			ev, ok := byID[ref]
			if !ok {
				continue
			}
			kind := strings.ToLower(strings.TrimSpace(ev.Kind))
			locator := strings.ToLower(strings.TrimSpace(ev.Locator))
			locator = strings.TrimPrefix(locator, "./")
			if kind == "source_span" || kind == "file" || strings.Contains(locator, ".go") {
				if strings.Contains(locator, "go.mod") || strings.Contains(locator, "go.sum") ||
					strings.Contains(locator, "go.work") || strings.Contains(locator, "modules.txt") ||
					strings.HasPrefix(locator, "vendor/") || strings.HasPrefix(locator, "third_party/") ||
					strings.HasPrefix(locator, "node_modules/") ||
					strings.HasPrefix(locator, "advisory:") || strings.HasPrefix(locator, "component:") {
					continue
				}
				return true
			}
		}
	}
	return false
}

// absenceReleaseBoundForTargets requires every absence fact that supports the
// negative to be release-bound. When a release scope was selected, the fact
// must also name that exact release recipe/scope.
func absenceReleaseBoundForTargets(facts []ReachabilityFact, release *ReleasePackageScope) bool {
	scopeHash := ""
	if release != nil {
		scopeHash = hashCanonical(*release)
	}
	found := false
	build := ""
	for _, fact := range facts {
		if fact.Kind != ReachabilityFactStaticPathAbsent && fact.Kind != ReachabilityFactPrerequisiteAbsent {
			continue
		}
		if !fact.Qualified {
			continue
		}
		found = true
		if !fact.ReleaseBound || fact.ReleaseScopeHash == "" || fact.EffectiveBuildHash == "" {
			return false
		}
		if build != "" && build != fact.EffectiveBuildHash {
			return false
		}
		build = fact.EffectiveBuildHash
		if scopeHash != "" && fact.ReleaseScopeHash != scopeHash {
			return false
		}
	}
	return found
}

func analyzedTriageTarget(in TriageAnswerInput, facts []ReachabilityFact) (TriageTarget, error) {
	snapshot := firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash)
	if in.ReleaseScope != nil {
		if in.ReleaseScope.IsLibraryRoot() {
			return TriageTarget{
				Kind: TriageTargetSourceSnapshot, SnapshotHash: snapshot,
				Entrypoint: in.ReleaseScope.Entrypoint, Build: &in.ReleaseScope.Target,
				ModuleRoot: in.ReleaseScope.ModuleRoot,
				Source:     firstNonEmpty(in.ReleaseScope.Target.Source, "library-root"),
				Profile:    cloneTriageProfile(in.Profile),
			}, nil
		}
		return TriageTarget{
			Kind:          TriageTargetReleaseBuild,
			SnapshotHash:  snapshot,
			Entrypoint:    in.ReleaseScope.Entrypoint,
			Build:         &in.ReleaseScope.Target,
			RecipeRef:     in.ReleaseScope.RecipeRef,
			RecipeSHA256:  in.ReleaseScope.RecipeSHA256,
			RecipeBuildID: in.ReleaseScope.RecipeBuildID,
			ModuleRoot:    in.ReleaseScope.ModuleRoot,
			Source:        firstNonEmpty(in.ReleaseScope.Target.Source, "release-recipe"),
			Profile:       cloneTriageProfile(in.Profile),
		}, nil
	}
	// A terminal failure may be published before a snapshot was pinned. The
	// empty source target stays explicitly UNVERIFIED rather than borrowing a
	// host default.
	return TriageTarget{
		Kind:         TriageTargetSourceSnapshot,
		SnapshotHash: snapshot,
		Profile:      cloneTriageProfile(in.Profile),
	}, nil
}

func defaultRequestedTarget(in TriageAnswerInput, analyzed TriageTarget) TriageTarget {
	if in.ReleaseScope != nil {
		return analyzed
	}
	return TriageTarget{
		Kind:         TriageTargetSourceSnapshot,
		SnapshotHash: firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
		Profile:      cloneTriageProfile(in.Profile),
	}
}

// sourceTargetScoped reports whether a source snapshot target names an
// exact library entrypoint/module root/build scope. Historical source targets
// carry only the snapshot and keep their snapshot-only coverage rule.
func sourceTargetScoped(t TriageTarget) bool {
	return strings.TrimSpace(t.Entrypoint) != "" || strings.TrimSpace(t.ModuleRoot) != "" || t.Build != nil
}

// compareTriageTargets computes whether the analyzed target answers the
// requested target's question. Requested source is covered by a release build
// of the same snapshot; a release build is never covered by source-only
// analysis; a deployment needs observed deployment evidence.
func compareTriageTargets(requested, analyzed TriageTarget, deployment *TriageDeployment) (TriageCoverage, string, []string) {
	if coverage, reason, mismatches, decided := compareTriageProfiles(requested, analyzed); decided {
		return coverage, reason, mismatches
	}
	switch requested.Kind {
	case TriageTargetSourceSnapshot:
		if analyzed.Kind != TriageTargetSourceSnapshot {
			return TriageCoverageNotCovered, "the analyzed release build does not cover the full source snapshot", nil
		}
		if requested.SnapshotHash == "" {
			return TriageCoverageUnverified, "the requested source snapshot is not identified", []string{"requested snapshot hash is missing"}
		}
		if analyzed.SnapshotHash != requested.SnapshotHash {
			return TriageCoverageNotCovered, "the analyzed snapshot differs from the requested source snapshot", []string{
				fmt.Sprintf("requested snapshot %s, analyzed snapshot %s", requested.SnapshotHash, analyzed.SnapshotHash),
			}
		}
		if sourceTargetScoped(requested) || sourceTargetScoped(analyzed) {
			var mismatches []string
			for _, field := range []struct {
				name string
				a, b string
			}{
				{"entrypoint", requested.Entrypoint, analyzed.Entrypoint},
				{"module_root", requested.ModuleRoot, analyzed.ModuleRoot},
			} {
				if strings.TrimSpace(field.a) == "" || strings.TrimSpace(field.b) == "" {
					return TriageCoverageUnverified, "the analyzed source target does not record the full requested library root", []string{field.name + " is missing on one side"}
				}
				if field.a != field.b {
					mismatches = append(mismatches, fmt.Sprintf("%s %q != %q", field.name, field.a, field.b))
				}
			}
			if requested.Build == nil || analyzed.Build == nil {
				return TriageCoverageUnverified, "the analyzed source target does not record the requested build", []string{"build is missing on one side"}
			}
			if !sameBuildTarget(requested.Build, analyzed.Build) {
				mismatches = append(mismatches, "build settings differ ("+buildTargetSummary(requested.Build)+" != "+buildTargetSummary(analyzed.Build)+")")
			}
			if len(mismatches) > 0 {
				return TriageCoverageNotCovered, "the analyzed source target differs from the requested library root", mismatches
			}
			return TriageCoverageCovered, "the analysis covers the requested pinned source snapshot, library root and build", nil
		}
		return TriageCoverageCovered, "the analysis covers the requested pinned source snapshot", nil
	case TriageTargetReleaseBuild:
		if analyzed.Kind != TriageTargetReleaseBuild {
			return TriageCoverageNotCovered, "the analysis covers only a source snapshot, not the requested release build", []string{"no release build was analyzed"}
		}
		var mismatches []string
		if requested.SnapshotHash == "" || analyzed.SnapshotHash == "" {
			return TriageCoverageUnverified, "the release snapshot identity is not recorded on both sides", []string{"release snapshot identity is incomplete"}
		}
		if requested.SnapshotHash != analyzed.SnapshotHash {
			mismatches = append(mismatches, fmt.Sprintf("snapshot %s != %s", requested.SnapshotHash, analyzed.SnapshotHash))
		}
		for _, field := range []struct {
			name string
			a, b string
		}{
			{"recipe_ref", requested.RecipeRef, analyzed.RecipeRef},
			{"recipe_sha256", requested.RecipeSHA256, analyzed.RecipeSHA256},
			{"recipe_build_id", requested.RecipeBuildID, analyzed.RecipeBuildID},
			{"entrypoint", requested.Entrypoint, analyzed.Entrypoint},
			{"module_root", requested.ModuleRoot, analyzed.ModuleRoot},
		} {
			if field.a == "" || field.b == "" {
				return TriageCoverageUnverified, "the analyzed release build does not record the full requested recipe identity", []string{field.name + " is missing on one side"}
			}
			if field.a != field.b {
				mismatches = append(mismatches, fmt.Sprintf("%s %q != %q", field.name, field.a, field.b))
			}
		}
		if !sameBuildTarget(requested.Build, analyzed.Build) {
			mismatches = append(mismatches, "build settings differ ("+buildTargetSummary(requested.Build)+" != "+buildTargetSummary(analyzed.Build)+")")
		}
		if len(mismatches) > 0 {
			return TriageCoverageNotCovered, "the analyzed release build differs from the requested release build", mismatches
		}
		return TriageCoverageCovered, "the analysis covers the requested release build and build settings", nil
	case TriageTargetDeployment:
		if deployment == nil {
			return TriageCoverageUnverified, "no deployed build or runtime configuration was observed", []string{"deployment evidence is missing"}
		}
		if coverage, reason, mismatches, decided := compareTriageProfiles(requested, deployment.Target); decided {
			return coverage, reason, mismatches
		}
		if err := deployment.Target.Validate(); err != nil {
			return TriageCoverageUnverified, "the observed deployment identity is incomplete: " + err.Error(), []string{err.Error()}
		}
		if !deployment.BuildVerified {
			return TriageCoverageUnverified, "the deployed build has not been verified against the analyzed release build", []string{"deployed build identity is unverified"}
		}
		if requested.DeploymentID != deployment.Target.DeploymentID {
			return TriageCoverageNotCovered, "the observed deployment is not the requested instance", []string{"deployment identity differs"}
		}
		var mismatches []string
		if deployment.Target.SnapshotHash != analyzed.SnapshotHash {
			mismatches = append(mismatches, fmt.Sprintf("snapshot %s != %s", deployment.Target.SnapshotHash, analyzed.SnapshotHash))
		}
		if deployment.Target.RecipeSHA256 != analyzed.RecipeSHA256 {
			mismatches = append(mismatches, fmt.Sprintf("recipe_sha256 %q != %q", deployment.Target.RecipeSHA256, analyzed.RecipeSHA256))
		}
		for _, field := range []struct {
			name string
			a, b string
		}{
			{"recipe_build_id", deployment.Target.RecipeBuildID, analyzed.RecipeBuildID},
			{"module_root", deployment.Target.ModuleRoot, analyzed.ModuleRoot},
			{"entrypoint", deployment.Target.Entrypoint, analyzed.Entrypoint},
		} {
			if field.a == "" || field.b == "" {
				return TriageCoverageUnverified, "the deployment identity is missing " + field.name, []string{field.name + " is missing on one side"}
			}
			if field.a != field.b {
				mismatches = append(mismatches, fmt.Sprintf("%s %q != %q", field.name, field.a, field.b))
			}
		}
		if !sameBuildTarget(deployment.Target.Build, analyzed.Build) {
			mismatches = append(mismatches, "build settings differ ("+buildTargetSummary(deployment.Target.Build)+" != "+buildTargetSummary(analyzed.Build)+")")
		}
		if deployment.Target.Build == nil || analyzed.Build == nil {
			return TriageCoverageUnverified, "the deployed build identity is missing on one side; the release answer is not inherited",
				[]string{"build identity is missing on one side"}
		}
		if err := compareBuildTargets(*deployment.Target.Build, *analyzed.Build); err != nil {
			mismatches = append(mismatches, "build identity differs: "+err.Error())
		}
		if deployment.Target.Build.ArtifactSHA256 == "" || analyzed.Build.ArtifactSHA256 == "" {
			return TriageCoverageUnverified, "the deployed artifact digest is missing on one side; the release answer is not inherited",
				[]string{"artifact_sha256 is missing on one side"}
		}
		if deployment.Target.Build.ArtifactSHA256 != analyzed.Build.ArtifactSHA256 {
			mismatches = append(mismatches, fmt.Sprintf("artifact_sha256 %q != %q", deployment.Target.Build.ArtifactSHA256, analyzed.Build.ArtifactSHA256))
		}
		if len(mismatches) > 0 {
			return TriageCoverageNotCovered, "the observed deployment differs from the analyzed target", mismatches
		}
		if !deployment.RuntimeVerified || len(deployment.EvidenceRefs) == 0 {
			return TriageCoverageUnverified, "the deployment's runtime mechanisms that could bypass the static analysis were not verified", []string{"runtime behavior is unverified"}
		}
		return TriageCoverageCovered, "the observed deployment matches the analyzed build and its runtime mechanisms were verified", nil
	}
	return TriageCoverageUnverified, "no requested target was recorded", []string{"requested target is missing"}
}

// compareTriageProfiles decides profile identity before target-kind
// comparison. A deployment question always needs a verified profile; a
// source/release profile is optional on both sides, but if either side names
// one both must match exactly.
func compareTriageProfiles(requested, analyzed TriageTarget) (TriageCoverage, string, []string, bool) {
	// Profiles are opt-in identity. Historical deployment evidence that
	// predates explicit profiles keeps its existing build/runtime coverage
	// rules; once either side names a profile, both must match and a
	// requested deployment profile must be verified.
	if requested.Profile == nil && analyzed.Profile == nil {
		return TriageCoverageUnverified, "", nil, false
	}
	if requested.Profile == nil {
		return TriageCoverageNotCovered, "the requested target does not identify the analyzed profile", []string{"requested profile identity is missing"}, true
	}
	if err := requested.Profile.Validate(); err != nil {
		return TriageCoverageNotCovered, "the requested profile is invalid: " + err.Error(), []string{err.Error()}, true
	}
	if requested.Kind == TriageTargetDeployment && !requested.Profile.Verified {
		return TriageCoverageNotCovered, "the requested deployment profile is not verified", []string{"deployment profile is unverified"}, true
	}
	if analyzed.Profile == nil {
		return TriageCoverageNotCovered, "the analyzed target does not identify the requested profile", []string{"analyzed profile identity is missing"}, true
	}
	if requested.Profile.SHA256 != analyzed.Profile.SHA256 || requested.Profile.ID != analyzed.Profile.ID ||
		requested.Profile.Kind != analyzed.Profile.Kind {
		return TriageCoverageNotCovered, "the analyzed profile differs from the requested profile", []string{
			fmt.Sprintf("profile %s/%s != %s/%s", requested.Profile.ID, requested.Profile.SHA256, analyzed.Profile.ID, analyzed.Profile.SHA256),
		}, true
	}
	if requested.Kind == TriageTargetDeployment && !analyzed.Profile.Verified {
		return TriageCoverageNotCovered, "the analyzed deployment profile is not verified", []string{"deployment profile is unverified"}, true
	}
	return TriageCoverageUnverified, "", nil, false
}

func sameBuildTarget(a, b *domain.ProductTarget) bool {
	if a == nil || b == nil {
		return false
	}
	if a.GOOS != b.GOOS || a.GOARCH != b.GOARCH || a.CGOEnabled != b.CGOEnabled {
		return false
	}
	return sameStringSetList(a.BuildTags, b.BuildTags)
}

func buildTargetSummary(t *domain.ProductTarget) string {
	if t == nil {
		return "no build provenance"
	}
	tags := "no tags"
	if len(t.BuildTags) > 0 {
		tags = "tags " + strings.Join(t.BuildTags, ",")
	}
	return fmt.Sprintf("%s/%s, %s, cgo=%t", t.GOOS, t.GOARCH, tags, t.CGOEnabled)
}

func triageAnswerAssumptions(decided triageVerdict, in TriageAnswerInput, requested TriageTarget, scope TriageScope) []TriageAssumption {
	switch decided.Verdict {
	case ExploitabilityExploitable:
		var out []TriageAssumption
		if in.Dependency != nil && strings.TrimSpace(in.Dependency.ModulePath) != "" {
			out = append(out, TriageAssumption{
				Condition: fmt.Sprintf("The analyzed source uses %s@%s on the vulnerable mechanism's path.",
					in.Dependency.ModulePath, in.Dependency.ObservedVersion),
				Status:       TriageAssumptionEstablished,
				EvidenceRefs: append([]string(nil), in.Dependency.EvidenceRefs...),
			})
		}
		if requested.Kind != TriageTargetDeployment || scope.Coverage != TriageCoverageCovered {
			out = append(out, TriageAssumption{
				Condition: "A deployed product exposes the analyzed path to untrusted input.",
				Status:    TriageAssumptionUnverified,
			})
		}
		return out
	case ExploitabilityNotExploitable:
		if decided.Basis == TriageBasisReviewedNegative {
			return nil
		}
		return []TriageAssumption{{
			Condition:    "This answer applies to the analyzed release build and to execution covered by the analyzed static call graph.",
			Status:       TriageAssumptionEstablished,
			EvidenceRefs: append([]string(nil), scopeEvidence(scope)...),
		}}
	}
	return nil
}

func scopeEvidence(scope TriageScope) []string {
	var out []string
	if scope.Analyzed.Entrypoint != "" {
		out = append(out, "entrypoint:"+scope.Analyzed.Entrypoint)
	}
	if scope.Analyzed.RecipeSHA256 != "" {
		out = append(out, "recipe:"+scope.Analyzed.RecipeSHA256)
	}
	return out
}

func triageAnswerLimitations(decided triageVerdict, in TriageAnswerInput, requested TriageTarget, scope TriageScope) []string {
	out := append([]string(nil), decided.Limitations...)
	if decided.Verdict == ExploitabilityInconclusive && decided.NextMeasurement != "" {
		out = append(out, "next measurement: "+decided.NextMeasurement)
	}
	if requested.Kind != TriageTargetDeployment && in.Deployment == nil {
		out = append(out, "no deployed binary was verified")
	}
	return dedupeStrings(out)
}
