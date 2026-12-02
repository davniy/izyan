package triage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// RecommendationSchemaVersion identifies the non-dispatchable recommendation
// artifact. v3 is advice and diagnostics only: the primary exploitability
// answer lives in decision-package.v6's required triage object, and this
// artifact carries at most one optional action plus the typed basis and facts
// used for audit. It never carries a verdict, authority or dispatch action.
const RecommendationSchemaVersion = "recommendation.v3"

// RecommendationSchemaVersionV4 is the decision-package.v7 advice contract.
// It binds the v7 status/evidence-class answer and carries no second verdict.
const RecommendationSchemaVersionV4 = "recommendation.v4"

// RecommendationSchemaVersionV2 is the historical recommendation contract
// that carried the primary decision itself. It is read and replayed exactly
// as recorded; v3 semantics are never applied retroactively.
const RecommendationSchemaVersionV2 = "recommendation.v2"

// RecommendationSchemaVersionV1 is the historical recommendation contract.
// It is read as recorded and is never re-derived with v2/v3 semantics.
const RecommendationSchemaVersionV1 = "recommendation.v1"

// RecommendationAlternativePredicate is the closed allowlist of conditional
// deployment predicates a recommendation may present. Alternatives stay
// hypothetical until an instance observation establishes one.
type RecommendationAlternativePredicate string

const (
	RecommendationAlternativeAffectedReachable    RecommendationAlternativePredicate = "BUILD_AFFECTED_LISTENER_REACHABLE"
	RecommendationAlternativeAffectedInaccessible RecommendationAlternativePredicate = "BUILD_AFFECTED_LISTENER_DISABLED_OR_INACCESSIBLE"
	RecommendationAlternativeFixedOrUnknown       RecommendationAlternativePredicate = "BUILD_FIXED_OR_LISTENER_UNKNOWN"
)

func (p RecommendationAlternativePredicate) Valid() bool {
	switch p {
	case RecommendationAlternativeAffectedReachable,
		RecommendationAlternativeAffectedInaccessible,
		RecommendationAlternativeFixedOrUnknown:
		return true
	}
	return false
}

// RecommendationAlternative is one hypothetical deployment branch. It is a
// presentation aid, never a verdict or authorization; Hypothetical must remain
// true because the instance predicates are not observed by this artifact.
type RecommendationAlternative struct {
	ID             string                             `json:"id"`
	Predicate      RecommendationAlternativePredicate `json:"predicate"`
	Hypothetical   bool                               `json:"hypothetical"`
	ActionKind     HumanActionKind                    `json:"action_kind"`
	Instruction    string                             `json:"instruction"`
	Rationale      string                             `json:"rationale"`
	EvidenceRefs   []string                           `json:"evidence_refs"`
	ReconsiderWhen []string                           `json:"reconsider_when,omitempty"`
}

// RecommendationArtifact is the versioned, recommendation-only output of the
// shared investigator/verifier boundary. It carries the productive top-level
// exploitability decision and the investigator's proposed action; it never
// overwrites the signed assessment, the resolution verdict or the resolution
// authority, and it grants no dispatch authority.
type RecommendationArtifact struct {
	SchemaVersion              string        `json:"schema_version"`
	FindingID                  string        `json:"finding_id"`
	RunID                      string        `json:"run_id"`
	SnapshotHash               string        `json:"snapshot_hash"`
	Scope                      DecisionScope `json:"scope"`
	InvestigatorAssessmentHash string        `json:"investigator_assessment_hash"`
	VerificationReportHash     string        `json:"verification_report_hash"`
	// TriageHash binds recommendation.v3 to the decision-package.v6 triage
	// answer it advises on. Historic v1/v2 artifacts do not carry it.
	TriageHash string `json:"triage_hash,omitempty"`
	// AnswerStatus, EvidenceClass and MissingMeasurements are the v4
	// projection of the primary answer. They never duplicate the verdict.
	AnswerStatus        TriageAnswerStatus  `json:"answer_status,omitempty"`
	EvidenceClass       TriageEvidenceClass `json:"evidence_class,omitempty"`
	MissingMeasurements []string            `json:"missing_measurements,omitempty"`
	// The fields below are the historical recommendation.v1/v2 shape. They
	// carried a second verdict and action; v3 leaves them empty, and v1/v2
	// replay still reads them exactly as recorded.
	Exploitability             ExploitabilityVerdict   `json:"exploitability,omitempty"`
	ExploitabilityScope        string                  `json:"exploitability_scope,omitempty"`
	ExploitabilityConfidence   DecisionConfidenceLevel `json:"exploitability_confidence,omitempty"`
	ExploitabilityLimitations  []string                `json:"exploitability_limitations,omitempty"`
	ExploitabilityEvidenceRefs []string                `json:"exploitability_evidence_refs,omitempty"`
	DecisionAction             HumanActionKind         `json:"decision_action,omitempty"`
	DecisionBasis              TriageDecisionBasis     `json:"decision_basis"`
	RawOpinions                *TriageRawOpinions      `json:"raw_opinions,omitempty"`
	// ReachabilityFacts are the typed read-only measurements the answer
	// consumed. They are audit diagnostics, not verdicts.
	ReachabilityFacts []ReachabilityFact `json:"reachability_facts,omitempty"`
	// RecommendationKind is the single optional action. It is empty for a
	// NOT_EXPLOITABLE answer: the organization decides whether to patch.
	RecommendationKind      HumanActionKind             `json:"recommendation_kind,omitempty"`
	Instruction             string                      `json:"instruction,omitempty"`
	Rationale               string                      `json:"rationale,omitempty"`
	DecisiveEvidenceRefs    []string                    `json:"decisive_evidence_refs"`
	ReassessmentTriggers    []string                    `json:"reassessment_triggers"`
	ConditionalAlternatives []RecommendationAlternative `json:"conditional_alternatives,omitempty"`
	Dependency              *DependencyApplicability    `json:"dependency_applicability,omitempty"`
	Hash                    string                      `json:"hash"`
}

var recommendationForbiddenFields = map[string]string{
	"verdict":       "a recommendation carries no verdict",
	"authority":     "a recommendation carries no authority",
	"authorized":    "a recommendation is never authorized",
	"authorization": "a recommendation carries no authorization",
	"resolution":    "the final resolution is a separate code-owned artifact",
	"dispatch":      "a recommendation never creates dispatch authority",
	"outbox":        "a recommendation has no outbox representation",
}

// UnmarshalJSON decodes the artifact strictly and rejects authority fields
// before validation.
func (r *RecommendationArtifact) UnmarshalJSON(data []byte) error {
	if err := rejectForbiddenObjectFields(data, recommendationForbiddenFields); err != nil {
		return err
	}
	type plain RecommendationArtifact
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return err
	}
	*r = RecommendationArtifact(x)
	return r.Validate()
}

// CanonicalRecommendationHash excludes the stored hash field.
func CanonicalRecommendationHash(r RecommendationArtifact) string {
	r.Hash = ""
	return hashCanonical(r)
}

// Validate checks the non-dispatchable recommendation contract.
func (r RecommendationArtifact) Validate() error {
	if r.SchemaVersion != RecommendationSchemaVersionV4 &&
		r.SchemaVersion != RecommendationSchemaVersion &&
		r.SchemaVersion != RecommendationSchemaVersionV2 &&
		r.SchemaVersion != RecommendationSchemaVersionV1 {
		return fmt.Errorf("invalid recommendation schema_version %q", r.SchemaVersion)
	}
	if r.SchemaVersion == RecommendationSchemaVersionV4 {
		return r.validateV4()
	}
	if r.SchemaVersion == RecommendationSchemaVersion {
		return r.validateV3()
	}
	if strings.TrimSpace(r.FindingID) == "" || strings.TrimSpace(r.RunID) == "" {
		return fmt.Errorf("recommendation finding_id and run_id are required")
	}
	if strings.TrimSpace(r.SnapshotHash) == "" {
		return fmt.Errorf("recommendation snapshot_hash is required")
	}
	if err := validateDecisionScope(r.Scope); err != nil {
		return fmt.Errorf("recommendation scope: %w", err)
	}
	if r.Scope.SnapshotHash != "" && r.Scope.SnapshotHash != r.SnapshotHash {
		return fmt.Errorf("recommendation scope snapshot_hash does not match snapshot_hash")
	}
	if strings.TrimSpace(r.InvestigatorAssessmentHash) == "" || strings.TrimSpace(r.VerificationReportHash) == "" {
		return fmt.Errorf("recommendation requires investigator and verification report hashes")
	}
	if !r.RecommendationKind.Valid() {
		return fmt.Errorf("invalid recommendation kind %q", r.RecommendationKind)
	}
	if err := r.validateTriageDecision(); err != nil {
		return err
	}
	if strings.TrimSpace(r.Instruction) == "" || strings.TrimSpace(r.Rationale) == "" {
		return fmt.Errorf("recommendation instruction and rationale are required")
	}
	if len(r.DecisiveEvidenceRefs) == 0 {
		return fmt.Errorf("recommendation requires decisive evidence references")
	}
	if len(r.ReassessmentTriggers) == 0 {
		return fmt.Errorf("recommendation requires reassessment triggers")
	}
	if r.Dependency != nil {
		if r.Dependency.SchemaVersion != DependencyApplicabilitySchemaVersion {
			return fmt.Errorf("recommendation dependency schema %q is invalid", r.Dependency.SchemaVersion)
		}
		if !r.Dependency.Result.Valid() {
			return fmt.Errorf("recommendation dependency result %q is invalid", r.Dependency.Result)
		}
		if r.Dependency.SnapshotHash != "" && r.Dependency.SnapshotHash != r.SnapshotHash {
			return fmt.Errorf("recommendation dependency snapshot does not match recommendation snapshot")
		}
	}
	seen := map[string]bool{}
	for i, alt := range r.ConditionalAlternatives {
		if err := validateRecommendationAlternative(alt); err != nil {
			return fmt.Errorf("conditional_alternatives[%d]: %w", i, err)
		}
		if seen[alt.ID] {
			return fmt.Errorf("conditional_alternatives[%d]: duplicate id %q", i, alt.ID)
		}
		seen[alt.ID] = true
	}
	if r.SchemaVersion == RecommendationSchemaVersionV2 {
		if len(r.ReachabilityFacts) == 0 {
			return fmt.Errorf("recommendation v2 requires the typed reachability facts it consumed")
		}
		admittedAbsence := false
		for i := range r.ReachabilityFacts {
			if err := r.ReachabilityFacts[i].Validate(); err != nil {
				return fmt.Errorf("reachability_facts[%d]: %w", i, err)
			}
			if (r.ReachabilityFacts[i].Kind == ReachabilityFactPrerequisiteAbsent ||
				r.ReachabilityFacts[i].Kind == ReachabilityFactStaticPathAbsent) && r.ReachabilityFacts[i].Qualified {
				admittedAbsence = true
			}
		}
		if r.Exploitability == ExploitabilityNotExploitable && !admittedAbsence {
			return fmt.Errorf("NOT_EXPLOITABLE requires an admitted PREREQUISITE_ABSENT or STATIC_PATH_ABSENT fact")
		}
		if r.Exploitability == ExploitabilityNotExploitable &&
			r.DecisionBasis != TriageBasisPrerequisiteAbsent && r.DecisionBasis != TriageBasisCallPathAbsent {
			return fmt.Errorf("NOT_EXPLOITABLE requires an admitted PREREQUISITE_ABSENT or STATIC_PATH_ABSENT fact; %s is not a negative basis", r.DecisionBasis)
		}
		if (r.DecisionBasis == TriageBasisPrerequisiteAbsent || r.DecisionBasis == TriageBasisCallPathAbsent) &&
			r.Exploitability != ExploitabilityNotExploitable {
			return fmt.Errorf("%s basis requires a scoped NOT_EXPLOITABLE decision", r.DecisionBasis)
		}
	}
	if strings.TrimSpace(r.Hash) == "" || r.Hash != CanonicalRecommendationHash(r) {
		return fmt.Errorf("recommendation hash does not match its content")
	}
	return nil
}

// validateV3 checks the advice-only recommendation. It cannot carry a
// verdict, a second scope, raw opinions or a dispatch action; it binds to the
// primary triage answer by hash and offers at most one next step.
func (r RecommendationArtifact) validateV3() error {
	if strings.TrimSpace(r.FindingID) == "" || strings.TrimSpace(r.RunID) == "" {
		return fmt.Errorf("recommendation finding_id and run_id are required")
	}
	if strings.TrimSpace(r.SnapshotHash) == "" {
		return fmt.Errorf("recommendation snapshot_hash is required")
	}
	if err := validateDecisionScope(r.Scope); err != nil {
		return fmt.Errorf("recommendation scope: %w", err)
	}
	if r.Scope.SnapshotHash != "" && r.Scope.SnapshotHash != r.SnapshotHash {
		return fmt.Errorf("recommendation scope snapshot_hash does not match snapshot_hash")
	}
	if strings.TrimSpace(r.InvestigatorAssessmentHash) == "" || strings.TrimSpace(r.VerificationReportHash) == "" {
		return fmt.Errorf("recommendation requires investigator and verification report hashes")
	}
	if strings.TrimSpace(r.TriageHash) == "" {
		return fmt.Errorf("recommendation v3 requires the triage_hash of the primary answer it advises on")
	}
	if !r.DecisionBasis.Valid() {
		return fmt.Errorf("invalid decision_basis %q", r.DecisionBasis)
	}
	if r.Exploitability != "" || r.ExploitabilityScope != "" || r.ExploitabilityConfidence != "" ||
		len(r.ExploitabilityLimitations) > 0 || len(r.ExploitabilityEvidenceRefs) > 0 ||
		r.DecisionAction != "" || r.RawOpinions != nil {
		return fmt.Errorf("recommendation v3 must not duplicate the primary exploitability answer or raw opinions")
	}
	if len(r.ConditionalAlternatives) > 0 {
		return fmt.Errorf("recommendation v3 carries at most one optional action, not conditional alternatives")
	}
	// An INCONCLUSIVE answer may have no typed fact or decisive reference:
	// its advice is precisely to obtain the missing measurement. The other
	// answers must carry the evidence their recommendation rests on.
	requiresEvidence := r.RecommendationKind != HumanActionObtainEvidence
	if requiresEvidence && len(r.ReachabilityFacts) == 0 {
		return fmt.Errorf("recommendation v3 requires the typed reachability facts it consumed for audit")
	}
	for i := range r.ReachabilityFacts {
		if err := r.ReachabilityFacts[i].Validate(); err != nil {
			return fmt.Errorf("reachability_facts[%d]: %w", i, err)
		}
	}
	switch r.RecommendationKind {
	case "":
		if strings.TrimSpace(r.Instruction) != "" || strings.TrimSpace(r.Rationale) != "" {
			return fmt.Errorf("an omitted recommendation must not carry instruction or rationale")
		}
	case HumanActionRemediate, HumanActionObtainEvidence:
		if strings.TrimSpace(r.Instruction) == "" || strings.TrimSpace(r.Rationale) == "" {
			return fmt.Errorf("recommendation %s requires instruction and rationale", r.RecommendationKind)
		}
	default:
		return fmt.Errorf("recommendation v3 action %q is not an optional advice action", r.RecommendationKind)
	}
	if requiresEvidence && len(r.DecisiveEvidenceRefs) == 0 {
		return fmt.Errorf("recommendation requires decisive evidence references")
	}
	if len(r.ReassessmentTriggers) == 0 {
		return fmt.Errorf("recommendation requires reassessment triggers")
	}
	if r.Dependency != nil {
		if r.Dependency.SchemaVersion != DependencyApplicabilitySchemaVersion {
			return fmt.Errorf("recommendation dependency schema %q is invalid", r.Dependency.SchemaVersion)
		}
		if !r.Dependency.Result.Valid() {
			return fmt.Errorf("recommendation dependency result %q is invalid", r.Dependency.Result)
		}
		if r.Dependency.SnapshotHash != "" && r.Dependency.SnapshotHash != r.SnapshotHash {
			return fmt.Errorf("recommendation dependency snapshot does not match recommendation snapshot")
		}
	}
	if strings.TrimSpace(r.Hash) == "" || r.Hash != CanonicalRecommendationHash(r) {
		return fmt.Errorf("recommendation hash does not match its content")
	}
	return nil
}

func validateRecommendationAlternative(alt RecommendationAlternative) error {
	if strings.TrimSpace(alt.ID) == "" {
		return fmt.Errorf("id is required")
	}
	if !alt.Predicate.Valid() {
		return fmt.Errorf("predicate %q is not in the structured allowlist", alt.Predicate)
	}
	if !alt.Hypothetical {
		return fmt.Errorf("alternative %q must stay hypothetical until observed", alt.ID)
	}
	if !alt.ActionKind.Valid() {
		return fmt.Errorf("invalid action kind %q", alt.ActionKind)
	}
	if strings.TrimSpace(alt.Instruction) == "" || strings.TrimSpace(alt.Rationale) == "" {
		return fmt.Errorf("instruction and rationale are required")
	}
	if len(alt.EvidenceRefs) == 0 {
		return fmt.Errorf("evidence_refs are required")
	}
	return nil
}

// RecommendationBuildInput is everything the recommendation builder consumes.
// It never sees a resolution, authority or outbox action; it derives the
// productive exploitability decision from the frozen opinions and evidence.
type RecommendationBuildInput struct {
	FindingID                  string
	RunID                      string
	SnapshotHash               string
	Scope                      DecisionScope
	InvestigatorAssessment     AgentAssessment
	InvestigatorAssessmentHash string
	VerificationReportHash     string
	Dependency                 *DependencyApplicability
	// BlindAssessment and Review are the other two independent opinions. They
	// are preserved raw and only used for the missing-AST consensus fallback.
	BlindAssessment *AgentAssessment
	Review          *AdversarialReview
	// Observations are the investigator's role-local recorded evidence-tool
	// observations. The exploitability derivation reads only typed
	// reachability facts derived from them.
	Observations []RecordedObservation
	// BlindObservations and ChallengeObservations are matching
	// counterevidence from the other roles. They keep their owner/session
	// identity and can defeat an absence assertion; they are never merged
	// into the investigator namespace.
	BlindObservations     []RecordedObservation
	ChallengeObservations []RecordedObservation
	// AdvisorySymbols are the advisory's declared affected symbols. Empty
	// means the advisory declared none (or the caller could not supply them).
	AdvisorySymbols []string
	// AffectedSymbols is the run's frozen pinned subject list. It is merged
	// with AdvisorySymbols for probe relevance; the list itself is data and
	// never an exploitability fact.
	AffectedSymbols []AffectedSymbol
	// Verification is the final deterministic report. When supplied, a
	// contradiction to a source premise (the affected module/version fact)
	// blocks publication; unrelated listener uncertainty does not.
	Verification *VerificationReport
	// ReachabilityFacts optionally supplies the already-derived projection.
	// When empty the builder derives it from the same observations. Live and
	// replay derivation must produce identical facts.
	ReachabilityFacts []ReachabilityFact
	// The fields below drive recommendation.v3. Triage is the already-derived
	// primary answer; when nil the builder derives it from the same inputs.
	Triage                 *TriageAnswer
	RequestedTarget        *TriageTarget
	Deployment             *TriageDeployment
	ReleaseScope           *ReleasePackageScope
	TechnicalFailureReason string
	InputUnavailableReason string
}

// BuildTriageRecommendation derives recommendation.v3 from the already
// derived primary triage answer. The answer is the one verdict; this artifact
// offers at most one optional next step and keeps the typed basis and facts
// for audit. It never derives a second verdict and never maps NOT_EXPLOITABLE
// to LOWER_PRIORITY or CLOSE.
func BuildTriageRecommendation(in RecommendationBuildInput) (RecommendationArtifact, error) {
	if err := validateAffectedSymbols(in.AffectedSymbols); err != nil {
		return RecommendationArtifact{}, fmt.Errorf("recommendation: %w", err)
	}
	facts := in.ReachabilityFacts
	if facts == nil {
		facts = BuildReachabilityFacts(ReachabilityFactInput{
			FindingID:             in.FindingID,
			Scope:                 in.Scope,
			SnapshotHash:          firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
			ReleaseScope:          in.ReleaseScope,
			Dependency:            in.Dependency,
			AdvisorySymbols:       in.AdvisorySymbols,
			AffectedSymbols:       in.AffectedSymbols,
			Observations:          in.Observations,
			BlindObservations:     in.BlindObservations,
			ChallengeObservations: in.ChallengeObservations,
			Verification:          in.Verification,
		})
	}
	triageAnswer := in.Triage
	if triageAnswer == nil {
		built, err := BuildTriageAnswer(TriageAnswerInput{
			FindingID:              in.FindingID,
			Scope:                  in.Scope,
			SnapshotHash:           firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
			ReleaseScope:           in.ReleaseScope,
			Dependency:             in.Dependency,
			AdvisorySymbols:        in.AdvisorySymbols,
			AffectedSymbols:        in.AffectedSymbols,
			Observations:           in.Observations,
			BlindObservations:      in.BlindObservations,
			ChallengeObservations:  in.ChallengeObservations,
			Verification:           in.Verification,
			InvestigatorAssessment: in.InvestigatorAssessment,
			BlindAssessment:        in.BlindAssessment,
			Review:                 in.Review,
			ReachabilityFacts:      facts,
			RequestedTarget:        in.RequestedTarget,
			Deployment:             in.Deployment,
			TechnicalFailureReason: in.TechnicalFailureReason,
			InputUnavailableReason: in.InputUnavailableReason,
		})
		if err != nil {
			return RecommendationArtifact{}, fmt.Errorf("recommendation: %w", err)
		}
		triageAnswer = &built
	}
	if triageAnswer.Status != "" {
		if err := triageAnswer.ValidateV7(); err != nil {
			return RecommendationArtifact{}, fmt.Errorf("recommendation triage: %w", err)
		}
	} else if err := triageAnswer.Validate(); err != nil {
		return RecommendationArtifact{}, fmt.Errorf("recommendation triage: %w", err)
	}
	version := RecommendationSchemaVersionV4
	if triageAnswer.Status == "" {
		version = RecommendationSchemaVersion
	}
	rec := RecommendationArtifact{
		SchemaVersion:              version,
		FindingID:                  in.FindingID,
		RunID:                      in.RunID,
		SnapshotHash:               firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
		Scope:                      in.Scope,
		InvestigatorAssessmentHash: in.InvestigatorAssessmentHash,
		VerificationReportHash:     in.VerificationReportHash,
		TriageHash:                 CanonicalTriageAnswerHash(*triageAnswer),
		DecisionBasis:              triageAnswer.Basis,
		ReachabilityFacts:          append([]ReachabilityFact(nil), facts...),
		DecisiveEvidenceRefs:       append([]string(nil), triageAnswer.EvidenceRefs...),
		Dependency:                 in.Dependency,
	}
	if rec.InvestigatorAssessmentHash == "" {
		rec.InvestigatorAssessmentHash = CanonicalAgentAssessmentHash(in.InvestigatorAssessment)
	}
	if rec.VerificationReportHash == "" && in.Verification != nil {
		rec.VerificationReportHash = in.Verification.Hash
	}
	rec.ReassessmentTriggers = dedupeStrings(append([]string(nil), in.InvestigatorAssessment.ProposedAction.ReconsiderWhen...))
	if version == RecommendationSchemaVersionV4 {
		rec.AnswerStatus = triageAnswer.Status
		rec.EvidenceClass = triageAnswer.EvidenceClass
		rec.MissingMeasurements = append([]string(nil), triageAnswer.MissingMeasurements...)
		switch triageAnswer.Status {
		case TriageStatusAnswered:
			switch triageAnswer.Exploitability {
			case ExploitabilityExploitable:
				rec.RecommendationKind = HumanActionRemediate
				rec.Instruction, rec.Rationale = exploitableAdvice(in)
			case ExploitabilityNotExploitable:
				// No action by default. The organization owns patch policy;
				// the absence of a recommendation is not "do not patch".
			}
		case TriageStatusUnresolved:
			rec.RecommendationKind = HumanActionObtainEvidence
			rec.Instruction, rec.Rationale = unresolvedAdvice(*triageAnswer)
		case TriageStatusNotCovered:
			rec.RecommendationKind = HumanActionObtainEvidence
			rec.Instruction, rec.Rationale = notCoveredAdvice(*triageAnswer)
		case TriageStatusNotAssessed:
			rec.RecommendationKind = HumanActionObtainEvidence
			rec.Instruction, rec.Rationale = "Restore the missing operational input and rerun the assessment.",
				"The primary assessment did not run: "+triageAnswer.StopReason
		}
	} else {
		// Historical v6 replay reproduces recommendation.v3 exactly.
		switch triageAnswer.Exploitability {
		case ExploitabilityExploitable:
			rec.RecommendationKind = HumanActionRemediate
			rec.Instruction, rec.Rationale = exploitableAdvice(in)
		case ExploitabilityInconclusive:
			rec.RecommendationKind = HumanActionObtainEvidence
			rec.Instruction, rec.Rationale = inconclusiveAdvice(*triageAnswer)
		}
	}
	if len(rec.ReassessmentTriggers) == 0 {
		rec.ReassessmentTriggers = []string{"a new recorded fact changes the primary answer for the requested target"}
	}
	rec.Hash = CanonicalRecommendationHash(rec)
	if err := rec.Validate(); err != nil {
		return RecommendationArtifact{}, err
	}
	return rec, nil
}

func exploitableAdvice(in RecommendationBuildInput) (string, string) {
	if in.Dependency != nil && in.Dependency.Result == DependencyRangeInRange {
		return dependencyRemediationInstruction(*in.Dependency, "") + " Your organization sets urgency.",
			dependencyRemediationRationale(*in.Dependency, "Fixing the vulnerable dependency is expected; the organization sets urgency.")
	}
	return "Fix the vulnerable path, then rebuild and redeploy. Your organization sets urgency.",
		"The primary answer establishes a viable vulnerable path; fixing it is expected and the organization sets urgency."
}

func inconclusiveAdvice(answer TriageAnswer) (string, string) {
	if answer.Scope.Requested.Kind == TriageTargetDeployment && answer.Scope.Coverage != TriageCoverageCovered {
		reason := strings.TrimSpace(answer.Scope.CoverageReason)
		if reason == "" {
			reason = "the deployed build and runtime configuration have not been verified"
		}
		return "Confirm the deployed build and runtime configuration, or assess that deployment directly.",
			"The answer is INCONCLUSIVE for the requested deployment: " + reason + "."
	}
	return "Record the missing measurement named in the primary answer's limitations, then reassess.",
		"The answer is INCONCLUSIVE: " + answer.Reason
}

// BuildRecommendationArtifact is the frozen historical v2 builder. It
// reproduces recommendation.v1/v2 artifacts exactly as recorded; v3 semantics
// are never applied retroactively.
func BuildRecommendationArtifact(in RecommendationBuildInput) (RecommendationArtifact, error) {
	if err := validateAffectedSymbols(in.AffectedSymbols); err != nil {
		return RecommendationArtifact{}, fmt.Errorf("recommendation: %w", err)
	}
	action := in.InvestigatorAssessment.ProposedAction
	if !action.Kind.Valid() {
		return RecommendationArtifact{}, fmt.Errorf("recommendation: investigator proposed action kind %q is invalid", action.Kind)
	}
	rec := RecommendationArtifact{
		SchemaVersion:              RecommendationSchemaVersionV2,
		FindingID:                  in.FindingID,
		RunID:                      in.RunID,
		SnapshotHash:               in.SnapshotHash,
		Scope:                      in.Scope,
		InvestigatorAssessmentHash: in.InvestigatorAssessmentHash,
		VerificationReportHash:     in.VerificationReportHash,
		RecommendationKind:         action.Kind,
		Instruction:                action.Instruction,
		Rationale:                  action.Rationale,
		Dependency:                 in.Dependency,
	}
	if rec.InvestigatorAssessmentHash == "" {
		rec.InvestigatorAssessmentHash = CanonicalAgentAssessmentHash(in.InvestigatorAssessment)
	}
	if rec.SnapshotHash == "" {
		rec.SnapshotHash = in.Scope.SnapshotHash
	}
	refs := append([]string(nil), action.DecisiveClaimIDs...)
	if len(refs) == 0 {
		for _, claim := range in.InvestigatorAssessment.Claims {
			if claim.DecisionRelevant {
				refs = append(refs, claim.ID)
			}
		}
	}
	refs = dedupeStrings(refs)
	if len(refs) == 0 {
		return RecommendationArtifact{}, fmt.Errorf("recommendation: the investigator action has no decisive evidence reference")
	}
	if reason := recommendationSourceContradiction(in.InvestigatorAssessment, in.Dependency, in.Verification, refs); reason != "" {
		return RecommendationArtifact{}, fmt.Errorf("recommendation: %s", reason)
	}
	facts := in.ReachabilityFacts
	if facts == nil {
		facts = BuildReachabilityFacts(ReachabilityFactInput{
			FindingID:             in.FindingID,
			Scope:                 in.Scope,
			SnapshotHash:          firstNonEmpty(in.SnapshotHash, in.Scope.SnapshotHash),
			Dependency:            in.Dependency,
			AdvisorySymbols:       in.AdvisorySymbols,
			AffectedSymbols:       in.AffectedSymbols,
			Observations:          in.Observations,
			BlindObservations:     in.BlindObservations,
			ChallengeObservations: in.ChallengeObservations,
			Verification:          in.Verification,
		})
	}
	decision := deriveTriageDecision(in, refs, facts)
	rec.Exploitability = decision.Verdict
	rec.ExploitabilityScope = decision.Scope
	rec.ExploitabilityConfidence = decision.Confidence
	rec.ExploitabilityLimitations = decision.Limitations
	rec.ExploitabilityEvidenceRefs = decision.EvidenceRefs
	rec.DecisionAction = decision.Action
	rec.DecisionBasis = decision.Basis
	rec.RawOpinions = &decision.Raw
	rec.ReachabilityFacts = append([]ReachabilityFact(nil), facts...)
	rec.DecisiveEvidenceRefs = refs
	rec.ReassessmentTriggers = dedupeStrings(action.ReconsiderWhen)

	inRange := in.Dependency != nil && in.Dependency.Result == DependencyRangeInRange
	if inRange {
		switch action.Kind {
		case HumanActionClose, HumanActionLowerPriority, HumanActionAcceptEnvironmentalMitigation:
			return RecommendationArtifact{}, fmt.Errorf("recommendation: proposed action %s contradicts the declared affected dependency %s@%s", action.Kind, in.Dependency.ModulePath, in.Dependency.ObservedVersion)
		}
		// The source recommendation is REMEDIATE even when the investigator
		// abstained on instance facts: a declared affected dependency is
		// enough to recommend an update; it is not enough to declare a
		// particular deployment exploitable.
		rec.RecommendationKind = HumanActionRemediate
		rec.Instruction = dependencyRemediationInstruction(*in.Dependency, action.Instruction)
		rec.Rationale = dependencyRemediationRationale(*in.Dependency, action.Rationale)
		if len(rec.ReassessmentTriggers) == 0 {
			rec.ReassessmentTriggers = dependencyReassessmentTriggers(*in.Dependency)
		}
		rec.ConditionalAlternatives = dependencyAlternatives(*in.Dependency, rec.DecisiveEvidenceRefs)
	}
	if strings.TrimSpace(rec.Instruction) == "" || strings.TrimSpace(rec.Rationale) == "" {
		return RecommendationArtifact{}, fmt.Errorf("recommendation: the investigator action lacks instruction or rationale")
	}
	if len(rec.ReassessmentTriggers) == 0 {
		rec.ReassessmentTriggers = []string{"a new recorded fact changes the dependency or its affected range"}
	}
	known := knownRecommendationRefs(in.InvestigatorAssessment)
	for i := range rec.ConditionalAlternatives {
		for _, ref := range rec.ConditionalAlternatives[i].EvidenceRefs {
			if !known[ref] {
				return RecommendationArtifact{}, fmt.Errorf("recommendation: alternative %q cites undeclared evidence reference %q", rec.ConditionalAlternatives[i].ID, ref)
			}
		}
	}
	rec.Hash = CanonicalRecommendationHash(rec)
	if err := rec.Validate(); err != nil {
		return RecommendationArtifact{}, err
	}
	return rec, nil
}

func dependencyRemediationInstruction(dep DependencyApplicability, fallback string) string {
	target := "a later fixed version"
	if len(dep.FixedVersions) > 0 {
		fixed := append([]string(nil), dep.FixedVersions...)
		sort.Strings(fixed)
		target = fixed[len(fixed)-1] + " or a later unaffected version"
	}
	module := firstNonEmpty(dep.ModulePath, "the affected dependency")
	if strings.TrimSpace(fallback) == "" {
		return fmt.Sprintf("Update %s to %s, refresh the module checksums, rebuild and redeploy the affected artifact.", module, target)
	}
	return fmt.Sprintf("Update %s to %s, refresh the module checksums, rebuild and redeploy the affected artifact. %s", module, target, fallback)
}

func dependencyRemediationRationale(dep DependencyApplicability, fallback string) string {
	base := fmt.Sprintf("%s@%s is inside the advisory affected range %s; the observed version basis is %s.", dep.ModulePath, dep.ObservedVersion, DependencyVersionRangeString(dep.AffectedRanges), dep.VersionBasis)
	if strings.TrimSpace(fallback) == "" {
		return base
	}
	return base + " " + fallback
}

func dependencyReassessmentTriggers(dep DependencyApplicability) []string {
	module := firstNonEmpty(dep.ModulePath, "the affected dependency")
	fixed := "outside the advisory affected range"
	if len(dep.FixedVersions) > 0 {
		fixed = strings.Join(dep.FixedVersions, " or ")
	}
	return []string{
		fmt.Sprintf("a build-scoped measurement shows the shipped artifact resolves %s at %s", module, fixed),
		fmt.Sprintf("go.mod no longer declares an affected %s version", module),
		"the advisory affected ranges or fixed version change",
	}
}

func dependencyAlternatives(dep DependencyApplicability, refs []string) []RecommendationAlternative {
	module := firstNonEmpty(dep.ModulePath, "the affected dependency")
	fixed := "a later fixed version"
	if len(dep.FixedVersions) > 0 {
		fixed = strings.Join(dep.FixedVersions, " or ")
	}
	baseReconsider := dependencyReassessmentTriggers(dep)
	return []RecommendationAlternative{
		{
			ID:             "alt-affected-listener-reachable",
			Predicate:      RecommendationAlternativeAffectedReachable,
			Hypothetical:   true,
			ActionKind:     HumanActionRemediate,
			Instruction:    fmt.Sprintf("If a recorded build includes an affected %s version and an effective listener is reachable by untrusted clients, prioritize updating to %s and redeploy that artifact.", module, fixed),
			Rationale:      "This hypothetical branch combines an affected build with an observed reachable listener; it increases urgency but adds no authority.",
			EvidenceRefs:   append([]string(nil), refs...),
			ReconsiderWhen: append([]string(nil), baseReconsider...),
		},
		{
			ID:             "alt-affected-listener-disabled",
			Predicate:      RecommendationAlternativeAffectedInaccessible,
			Hypothetical:   true,
			ActionKind:     HumanActionRemediate,
			Instruction:    fmt.Sprintf("If a recorded build includes an affected %s version but the effective listener is disabled or verified inaccessible to the relevant untrusted clients, still update to %s and record reduced urgency for that deployment; do not record a negative verdict.", module, fixed),
			Rationale:      "A disabled or inaccessible listener lowers urgency for that deployment, not the source recommendation; internal placement alone is not proof of inaccessibility.",
			EvidenceRefs:   append([]string(nil), refs...),
			ReconsiderWhen: append([]string(nil), baseReconsider...),
		},
		{
			ID:             "alt-fixed-or-unknown",
			Predicate:      RecommendationAlternativeFixedOrUnknown,
			Hypothetical:   true,
			ActionKind:     HumanActionRemediate,
			Instruction:    fmt.Sprintf("Update the pinned source to %s, then verify the delivered artifact and the effective listener before an instance-level judgment. If that artifact is verified fixed, no patch is needed for it.", fixed),
			Rationale:      "A different, fixed or unverified build and an unknown listener leave the instance question open; the pinned source update and follow-up measurement remain the conservative next step.",
			EvidenceRefs:   append([]string(nil), refs...),
			ReconsiderWhen: append([]string(nil), baseReconsider...),
		},
	}
}

// recommendationSourceContradiction checks only the recommendation's own
// source premises. When the typed fact is in range, contradictions about the
// affected module/version block publication; a listener/exposure contradiction
// is instance uncertainty and must not erase REMEDIATE.
func recommendationSourceContradiction(assessment AgentAssessment, dep *DependencyApplicability, verification *VerificationReport, refs []string) string {
	if verification == nil || dep == nil || dep.Result != DependencyRangeInRange || dep.ModulePath == "" {
		return ""
	}
	decisive := map[string]bool{}
	for _, ref := range refs {
		decisive[ref] = true
	}
	investigatorHash := CanonicalAgentAssessmentHash(assessment)
	assertions := map[string]ClaimCheckAssertion{}
	for _, assertion := range assessment.ClaimCheckAssertions {
		assertions[assertion.ID] = assertion
	}
	investigatorOwned := func(owner *VerificationOwner) bool {
		if owner == nil {
			// Merged challenge contradictions carry the checked
			// investigator assertion link and no challenge owner.
			return true
		}
		if owner.Role != VerificationRoleInvestigator {
			return false
		}
		return owner.AssessmentHash == "" || owner.AssessmentHash == investigatorHash
	}
	sourceAssertion := func(assertion ClaimCheckAssertion) bool {
		if !decisive[assertion.ClaimID] || assertion.Predicate != "applicability.version_in_range" {
			return false
		}
		module := strings.TrimSpace(assertion.Subject.Name)
		if module == "" {
			module = strings.TrimSpace(assertion.Parameters["module"])
		}
		if module == "" || !sameRecommendationModule(module, dep.ModulePath) {
			return false
		}
		basis := strings.TrimSpace(assertion.Parameters["version_basis"])
		return basis != "" && strings.EqualFold(basis, string(dep.VersionBasis))
	}
	for _, check := range verification.Checks {
		if check.Status != ClaimCheckContradicted || !investigatorOwned(&check.Owner) {
			continue
		}
		if sourceAssertion(check.Assertion) {
			return fmt.Sprintf("decisive source premise %s is contradicted", check.Assertion.ClaimID)
		}
	}
	for _, contradiction := range verification.Contradictions {
		if !investigatorOwned(contradiction.Owner) {
			continue
		}
		assertion, ok := assertions[contradiction.AssertionID]
		if !ok {
			continue
		}
		if sourceAssertion(assertion) {
			return fmt.Sprintf("decisive source premise %s is contradicted", assertion.ClaimID)
		}
	}
	return ""
}

func sameRecommendationModule(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	return strings.EqualFold(a, b) || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func knownRecommendationRefs(a AgentAssessment) map[string]bool {
	known := map[string]bool{}
	for _, claim := range a.Claims {
		if claim.ID != "" {
			known[claim.ID] = true
		}
	}
	for _, ev := range a.Evidence {
		if ev.ID != "" {
			known[ev.ID] = true
		}
	}
	return known
}

// validateV4 checks the decision-package.v7 advice contract. It binds the
// status/evidence class of the primary answer and never carries a second
// verdict or dispatch action.
func (r RecommendationArtifact) validateV4() error {
	if strings.TrimSpace(r.FindingID) == "" || strings.TrimSpace(r.RunID) == "" {
		return fmt.Errorf("recommendation finding_id and run_id are required")
	}
	if strings.TrimSpace(r.SnapshotHash) == "" {
		return fmt.Errorf("recommendation snapshot_hash is required")
	}
	if err := validateDecisionScope(r.Scope); err != nil {
		return fmt.Errorf("recommendation scope: %w", err)
	}
	if r.Scope.SnapshotHash != "" && r.Scope.SnapshotHash != r.SnapshotHash {
		return fmt.Errorf("recommendation scope snapshot_hash does not match snapshot_hash")
	}
	if strings.TrimSpace(r.InvestigatorAssessmentHash) == "" || strings.TrimSpace(r.VerificationReportHash) == "" {
		return fmt.Errorf("recommendation requires investigator and verification report hashes")
	}
	if strings.TrimSpace(r.TriageHash) == "" {
		return fmt.Errorf("recommendation v4 requires the triage_hash of the primary answer it advises on")
	}
	if !r.AnswerStatus.Valid() {
		return fmt.Errorf("invalid answer_status %q", r.AnswerStatus)
	}
	if !r.DecisionBasis.Valid() {
		return fmt.Errorf("invalid decision_basis %q", r.DecisionBasis)
	}
	if r.Exploitability != "" || r.ExploitabilityScope != "" || r.ExploitabilityConfidence != "" ||
		len(r.ExploitabilityLimitations) > 0 || len(r.ExploitabilityEvidenceRefs) > 0 ||
		r.DecisionAction != "" || r.RawOpinions != nil {
		return fmt.Errorf("recommendation v4 must not duplicate the primary exploitability answer or raw opinions")
	}
	if len(r.ConditionalAlternatives) > 0 {
		return fmt.Errorf("recommendation v4 carries at most one optional action, not conditional alternatives")
	}
	if r.AnswerStatus == TriageStatusAnswered {
		if !r.EvidenceClass.Valid() {
			return fmt.Errorf("ANSWERED recommendation requires evidence_class")
		}
	} else if r.EvidenceClass != "" {
		return fmt.Errorf("%s recommendation must not carry an evidence class", r.AnswerStatus)
	}
	if r.AnswerStatus == TriageStatusUnresolved && len(r.MissingMeasurements) == 0 {
		return fmt.Errorf("UNRESOLVED recommendation requires the missing measurements")
	}
	switch r.RecommendationKind {
	case "":
		if strings.TrimSpace(r.Instruction) != "" || strings.TrimSpace(r.Rationale) != "" {
			return fmt.Errorf("an omitted recommendation must not carry instruction or rationale")
		}
		if r.AnswerStatus == TriageStatusAnswered && r.EvidenceClass == TriageEvidenceSupported &&
			len(r.DecisiveEvidenceRefs) == 0 {
			return fmt.Errorf("recommendation requires decisive evidence references")
		}
	case HumanActionRemediate, HumanActionObtainEvidence:
		if strings.TrimSpace(r.Instruction) == "" || strings.TrimSpace(r.Rationale) == "" {
			return fmt.Errorf("recommendation %s requires instruction and rationale", r.RecommendationKind)
		}
	default:
		return fmt.Errorf("recommendation v4 action %q is not an optional advice action", r.RecommendationKind)
	}
	if len(r.ReassessmentTriggers) == 0 {
		return fmt.Errorf("recommendation requires reassessment triggers")
	}
	if r.Dependency != nil {
		if r.Dependency.SchemaVersion != DependencyApplicabilitySchemaVersion {
			return fmt.Errorf("recommendation dependency schema %q is invalid", r.Dependency.SchemaVersion)
		}
		if !r.Dependency.Result.Valid() {
			return fmt.Errorf("recommendation dependency result %q is invalid", r.Dependency.Result)
		}
		if r.Dependency.SnapshotHash != "" && r.Dependency.SnapshotHash != r.SnapshotHash {
			return fmt.Errorf("recommendation dependency snapshot does not match recommendation snapshot")
		}
	}
	if strings.TrimSpace(r.Hash) == "" || r.Hash != CanonicalRecommendationHash(r) {
		return fmt.Errorf("recommendation hash does not match its content")
	}
	return nil
}

func unresolvedAdvice(answer TriageAnswer) (string, string) {
	missing := strings.Join(answer.MissingMeasurements, "; ")
	if missing == "" {
		missing = "the missing measurement named in the primary answer"
	}
	return "Record the missing measurement (" + missing + "), then reassess.",
		"The answer is UNRESOLVED after bounded acquisition: " + answer.StopReason
}

func notCoveredAdvice(answer TriageAnswer) (string, string) {
	reason := firstNonEmpty(answer.Scope.CoverageReason, strings.Join(answer.Scope.Mismatches, "; "), "the analyzed target does not cover the requested target")
	return "Assess the requested target directly, or confirm the deployed build and profile.",
		"The answer is NOT_COVERED for the requested target: " + reason
}
