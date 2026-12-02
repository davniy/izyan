package triage

// This file defines the LLM-first agent_auto contract: the assessment.v4
// model ingress, the independent adversarial-review report, the deterministic
// verification report, the code-owned FinalResolution and the
// decision-package.v5 publication envelope.
//
// The authority boundary is deliberately explicit:
//
//   - an assessment and a review are model opinions; they may carry
//     confidence, a negative argument, claim-check requests and a review
//     decision, but they cannot carry a verification status, a resolution,
//     an authority label or an authorization bit;
//   - a VerificationReport is produced by the deterministic verifier and is
//     hash-verified before it can support a resolution;
//   - a FinalResolution is composed by code from a ResolutionInput and is the
//     only live triage automation authority. It never becomes a Product A
//     Claim, NegativeVerification, VerdictResult or VEX proof.
//
// No predicate list, case id or product rule lives here. ClaimCheckAssertion
// carries the verifier registry predicate name and structured parameters;
// the registry validates their meaning.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Schema versions of the new live agent_auto contracts.
const (
	// AssessmentV4SchemaVersion is the model-owned investigator/reviewer
	// assessment. It is separate from the legacy assessment.v3 constant in
	// types.go so historical v3 bytes are never decoded as v4.
	AssessmentV4SchemaVersion = "assessment.v4"
	// DecisionPackageV5SchemaVersion is the historical result envelope with
	// one code-owned resolution and a diagnostic deterministic assessment.
	// It is read and replayed exactly as recorded.
	DecisionPackageV5SchemaVersion = "decision-package.v5"
	// DecisionPackageV6SchemaVersion is the historical envelope that
	// carried an INCONCLUSIVE exploitability value. It is read and replayed
	// exactly as recorded.
	DecisionPackageV6SchemaVersion = "decision-package.v6"
	// DecisionPackageV7SchemaVersion is the live envelope. The primary answer
	// is ANSWERED with a binary exploitability, or UNRESOLVED/NOT_COVERED/
	// NOT_ASSESSED without one. It also carries the bounded evidence-
	// acquisition record and recommendation.v4 advice.
	DecisionPackageV7SchemaVersion = "decision-package.v7"
	// FinalResolutionSchemaVersion is the code-composed triage authority.
	FinalResolutionSchemaVersion = "final-resolution.v1"
	// AdversarialReviewSchemaVersion is the reviewer's structured report.
	AdversarialReviewSchemaVersion = "adversarial-review.v1"
	// VerificationReportSchemaVersion is the deterministic verifier report.
	VerificationReportSchemaVersion = "verification-report.v1"
)

// DecisionMode selects whether a computed resolution may authorize a live
// action. The zero value is invalid: a caller must choose a mode explicitly.
type DecisionMode string

const (
	DecisionModeShadow    DecisionMode = "shadow"
	DecisionModeAgentAuto DecisionMode = "agent_auto"
)

func (m DecisionMode) Valid() bool {
	return m == DecisionModeShadow || m == DecisionModeAgentAuto
}

// DecisionConfidenceLevel is qualitative, not a calibrated probability.
type DecisionConfidenceLevel string

const (
	DecisionConfidenceHigh   DecisionConfidenceLevel = "HIGH"
	DecisionConfidenceMedium DecisionConfidenceLevel = "MEDIUM"
	DecisionConfidenceLow    DecisionConfidenceLevel = "LOW"
)

func (l DecisionConfidenceLevel) Valid() bool {
	return l == DecisionConfidenceHigh || l == DecisionConfidenceMedium || l == DecisionConfidenceLow
}

// DecisionConfidence records a model's own confidence plus the reasons and
// material uncertainties behind it. High confidence is necessary but never
// sufficient for automatic resolution.
type DecisionConfidence struct {
	Level                 DecisionConfidenceLevel `json:"level"`
	Reason                string                  `json:"reason"`
	MaterialUncertainties []string                `json:"material_uncertainties,omitempty"`
}

func (c DecisionConfidence) Validate() error {
	if !c.Level.Valid() {
		return fmt.Errorf("invalid confidence level %q", c.Level)
	}
	if strings.TrimSpace(c.Reason) == "" {
		return fmt.Errorf("confidence reason is required")
	}
	if err := validateStringList("confidence material_uncertainties", c.MaterialUncertainties, false); err != nil {
		return err
	}
	return nil
}

// ClaimCheckPolarity is the value the agent asks the verifier to establish
// for the narrow typed assertion. HOLDS asserts the predicate; DISPROVED
// asserts its negation. UNVERIFIED is a verifier outcome, never an agent
// expectation.
type ClaimCheckPolarity string

const (
	ClaimCheckHolds     ClaimCheckPolarity = "HOLDS"
	ClaimCheckDisproved ClaimCheckPolarity = "DISPROVED"
)

func (p ClaimCheckPolarity) Valid() bool {
	return p == ClaimCheckHolds || p == ClaimCheckDisproved
}

// ClaimCheckSubject is the verifier-facing subject wire DTO. Kind values and
// their meaning belong to the verifier capability registry; triage only
// requires that the subject is named.
type ClaimCheckSubject struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Package string `json:"package,omitempty"`
	Symbol  string `json:"symbol,omitempty"`
}

func (s ClaimCheckSubject) Validate() error {
	if strings.TrimSpace(s.Kind) == "" {
		return fmt.Errorf("claim check subject kind is required")
	}
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("claim check subject name is required")
	}
	return nil
}

// ClaimCheckAssertion is the agent's structured request to check one narrow
// proposition. It is a request only: status, observed value and verification
// outcome belong to VerificationReport and are rejected here.
//
// Predicate and Parameters are registry-owned. This package deliberately
// ships no predicate allowlist; ClaimCheckRegistry validates them so the
// prompt/tool schema and triage cannot drift into two catalogs.
type ClaimCheckAssertion struct {
	ID           string             `json:"id"`
	ClaimID      string             `json:"claim_id"`
	Predicate    string             `json:"predicate"`
	Subject      ClaimCheckSubject  `json:"subject"`
	Parameters   map[string]string  `json:"parameters,omitempty"`
	Expected     ClaimCheckPolarity `json:"expected"`
	Scope        string             `json:"scope"`
	EvidenceRefs []string           `json:"evidence_refs"`
}

// claimCheckForbiddenFields are verifier-owned fields an agent may never
// self-declare inside an assertion.
var claimCheckForbiddenFields = map[string]string{
	"status":       "the deterministic verifier owns assertion status",
	"verified":     "the deterministic verifier owns assertion status",
	"verification": "the deterministic verifier owns assertion status",
	"outcome":      "the deterministic verifier owns the observed outcome",
	"result":       "the deterministic verifier owns the observed outcome",
	"observed":     "the deterministic verifier owns the observed value",
	"confirmed":    "the deterministic verifier owns assertion status",
	"contradicted": "the deterministic verifier owns assertion status",
	"authorized":   "only code-composed FinalResolution carries authorization",
	"authority":    "only code-composed FinalResolution carries authority",
}

// UnmarshalJSON decodes an assertion strictly and rejects every
// verifier-owned or authority field before checking the request shape.
func (a *ClaimCheckAssertion) UnmarshalJSON(data []byte) error {
	if err := rejectForbiddenObjectFields(data, claimCheckForbiddenFields); err != nil {
		return err
	}
	type plain ClaimCheckAssertion
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return err
	}
	*a = ClaimCheckAssertion(x)
	return a.ValidateShape()
}

// ValidateShape checks the assertion request independently of the enclosing
// assessment's claim/evidence namespaces.
func (a ClaimCheckAssertion) ValidateShape() error {
	if strings.TrimSpace(a.ID) == "" {
		return fmt.Errorf("claim_check_assertion id is required")
	}
	if strings.TrimSpace(a.ClaimID) == "" {
		return fmt.Errorf("claim_check_assertion %q requires claim_id", a.ID)
	}
	if strings.TrimSpace(a.Predicate) == "" {
		return fmt.Errorf("claim_check_assertion %q requires predicate", a.ID)
	}
	if err := a.Subject.Validate(); err != nil {
		return fmt.Errorf("claim_check_assertion %q: %w", a.ID, err)
	}
	if !a.Expected.Valid() {
		return fmt.Errorf("claim_check_assertion %q has invalid expected polarity %q", a.ID, a.Expected)
	}
	if strings.TrimSpace(a.Scope) == "" {
		return fmt.Errorf("claim_check_assertion %q requires scope", a.ID)
	}
	for key, value := range a.Parameters {
		if strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
			return fmt.Errorf("claim_check_assertion %q parameters require non-empty keys and values", a.ID)
		}
	}
	if err := validateStringList("claim_check_assertion "+a.ID+" evidence_refs", a.EvidenceRefs, true); err != nil {
		return err
	}
	return nil
}

// ClaimCheckRegistry is implemented by the existing verifier registry. Triage
// calls it to validate predicate names and structured parameter schemas; it
// never duplicates that registry here.
type ClaimCheckRegistry interface {
	ValidateClaimCheck(predicate string, subject ClaimCheckSubject, parameters map[string]string) error
}

// ValidateAgentAssessmentClaimChecks applies the verifier-owned predicate and
// parameter schema to every assertion in an assessment.
func ValidateAgentAssessmentClaimChecks(a AgentAssessment, registry ClaimCheckRegistry) error {
	if registry == nil {
		return fmt.Errorf("claim check registry is required")
	}
	for _, assertion := range a.ClaimCheckAssertions {
		if err := registry.ValidateClaimCheck(assertion.Predicate, assertion.Subject, assertion.Parameters); err != nil {
			return fmt.Errorf("claim_check_assertion %q: %w", assertion.ID, err)
		}
	}
	return nil
}

// DisconfirmationMethod names how an agent tried to falsify its own
// exclusion. A bare statement that the reasoning sounds convincing is not a
// method.
type DisconfirmationMethod string

const (
	DisconfirmationSourceInspection     DisconfirmationMethod = "SOURCE_INSPECTION"
	DisconfirmationTargetedToolCall     DisconfirmationMethod = "TARGETED_TOOL_CALL"
	DisconfirmationCounterexampleSearch DisconfirmationMethod = "COUNTEREXAMPLE_SEARCH"
)

func (m DisconfirmationMethod) Valid() bool {
	return m == DisconfirmationSourceInspection || m == DisconfirmationTargetedToolCall || m == DisconfirmationCounterexampleSearch
}

// DisconfirmationOutcome is what the attempt established. A found
// counterexample or an inconclusive attempt must leave a materially
// unresolved remainder in the enclosing negative argument.
type DisconfirmationOutcome string

const (
	DisconfirmationNoCounterexample    DisconfirmationOutcome = "NO_COUNTEREXAMPLE_FOUND"
	DisconfirmationCounterexampleFound DisconfirmationOutcome = "COUNTEREXAMPLE_FOUND"
	DisconfirmationInconclusive        DisconfirmationOutcome = "INCONCLUSIVE"
)

func (o DisconfirmationOutcome) Valid() bool {
	return o == DisconfirmationNoCounterexample || o == DisconfirmationCounterexampleFound || o == DisconfirmationInconclusive
}

// DisconfirmationAttempt is one evidence-bound attempt to falsify a decisive
// claim or exclusion. EvidenceRefs are role-local observation/evidence ids;
// ToolCallID names the independent targeted call when one was made.
type DisconfirmationAttempt struct {
	ClaimID      string                 `json:"claim_id"`
	Method       DisconfirmationMethod  `json:"method"`
	Description  string                 `json:"description"`
	ToolCallID   string                 `json:"tool_call_id,omitempty"`
	EvidenceRefs []string               `json:"evidence_refs,omitempty"`
	Outcome      DisconfirmationOutcome `json:"outcome"`
	Detail       string                 `json:"detail,omitempty"`
}

// ValidateDisconfirmationAttempt checks that the attempt is an actual
// inspection/tool-backed try, not prose.
func ValidateDisconfirmationAttempt(a DisconfirmationAttempt) error {
	if strings.TrimSpace(a.ClaimID) == "" {
		return fmt.Errorf("disconfirmation attempt requires claim_id")
	}
	if !a.Method.Valid() {
		return fmt.Errorf("disconfirmation attempt for claim %q has invalid method %q", a.ClaimID, a.Method)
	}
	if strings.TrimSpace(a.Description) == "" {
		return fmt.Errorf("disconfirmation attempt for claim %q requires description", a.ClaimID)
	}
	if !a.Outcome.Valid() {
		return fmt.Errorf("disconfirmation attempt for claim %q has invalid outcome %q", a.ClaimID, a.Outcome)
	}
	if strings.TrimSpace(a.ToolCallID) == "" && len(a.EvidenceRefs) == 0 {
		return fmt.Errorf("disconfirmation attempt for claim %q requires an independent tool call or evidence reference", a.ClaimID)
	}
	if err := validateStringList("disconfirmation attempt evidence_refs", a.EvidenceRefs, false); err != nil {
		return err
	}
	return nil
}

// NegativeArgument is the investigator's structured explanation for a
// NOT_EXPLOITABLE conclusion. It is not a proof and does not become one by
// passing validation: it names the absent prerequisite, why it is necessary,
// the supporting claims/evidence, the alternatives considered, the strongest
// counterexample, the disconfirmation attempts and any unresolved remainder.
type NegativeArgument struct {
	Prerequisite                  string                   `json:"prerequisite"`
	Necessity                     string                   `json:"necessity"`
	SupportingClaimIDs            []string                 `json:"supporting_claim_ids"`
	SupportingEvidenceRefs        []string                 `json:"supporting_evidence_refs,omitempty"`
	AlternativeImplementations    []string                 `json:"alternative_implementations,omitempty"`
	AlternativeEntrypoints        []string                 `json:"alternative_entrypoints,omitempty"`
	AlternativeDispatchPaths      []string                 `json:"alternative_dispatch_paths,omitempty"`
	AlternativeConfigurationPaths []string                 `json:"alternative_configuration_paths,omitempty"`
	GeneratedArtifactsConsidered  []string                 `json:"generated_artifacts_considered,omitempty"`
	StrongestCounterexample       string                   `json:"strongest_counterexample"`
	DisconfirmationAttempts       []DisconfirmationAttempt `json:"disconfirmation_attempts"`
	UnresolvedRemainder           []string                 `json:"unresolved_remainder,omitempty"`
}

var negativeArgumentForbiddenFields = map[string]string{
	"verified":      "a negative argument is an explanation; only the deterministic verifier states verification",
	"verified_safe": "a negative argument cannot self-certify safety",
	"proved":        "a negative argument is not a proof",
	"proof":         "a negative argument is not a proof",
	"status":        "verification status is not model-owned",
	"outcome":       "resolution outcome is code-owned",
	"authorized":    "authorization is code-owned",
	"authority":     "authority is code-owned",
}

// UnmarshalJSON decodes a negative argument strictly and rejects
// self-certification fields. Representation tolerance lives only in the
// versioned raw-assessment ingress policy; this decoder is strict.
func (n *NegativeArgument) UnmarshalJSON(data []byte) error {
	if err := rejectForbiddenObjectFields(data, negativeArgumentForbiddenFields); err != nil {
		return err
	}
	type plain NegativeArgument
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return err
	}
	*n = NegativeArgument(x)
	return n.ValidateShape()
}

// ValidateShape checks the explanation independently of the enclosing
// assessment namespaces. Cross-references are checked by
// ValidateAgentAssessment.
func (n NegativeArgument) ValidateShape() error {
	if strings.TrimSpace(n.Prerequisite) == "" {
		return fmt.Errorf("negative_argument prerequisite is required")
	}
	if strings.TrimSpace(n.Necessity) == "" {
		return fmt.Errorf("negative_argument necessity is required")
	}
	if err := validateStringList("negative_argument supporting_claim_ids", n.SupportingClaimIDs, true); err != nil {
		return err
	}
	if err := validateStringList("negative_argument supporting_evidence_refs", n.SupportingEvidenceRefs, false); err != nil {
		return err
	}
	optionalLists := []struct {
		name   string
		values []string
	}{
		{"alternative_implementations", n.AlternativeImplementations},
		{"alternative_entrypoints", n.AlternativeEntrypoints},
		{"alternative_dispatch_paths", n.AlternativeDispatchPaths},
		{"alternative_configuration_paths", n.AlternativeConfigurationPaths},
		{"generated_artifacts_considered", n.GeneratedArtifactsConsidered},
	}
	for _, l := range optionalLists {
		if err := validateStringList("negative_argument "+l.name, l.values, false); err != nil {
			return err
		}
	}
	if strings.TrimSpace(n.StrongestCounterexample) == "" {
		return fmt.Errorf("negative_argument strongest_counterexample is required")
	}
	if len(n.DisconfirmationAttempts) == 0 {
		return fmt.Errorf("negative_argument requires at least one disconfirmation attempt")
	}
	unresolvedFound := false
	for _, attempt := range n.DisconfirmationAttempts {
		if err := ValidateDisconfirmationAttempt(attempt); err != nil {
			return err
		}
		if attempt.Outcome != DisconfirmationNoCounterexample {
			unresolvedFound = true
		}
	}
	if err := validateStringList("negative_argument unresolved_remainder", n.UnresolvedRemainder, false); err != nil {
		return err
	}
	if unresolvedFound && len(n.UnresolvedRemainder) == 0 {
		return fmt.Errorf("negative_argument records an unresolved or counterexample disconfirmation outcome without an unresolved_remainder")
	}
	return nil
}

// AdversarialReviewDecision is the reviewer's structured verdict about the
// investigator's conclusion. ACCEPT is an opinion, not authorization: the
// final resolution gate still checks evidence, coverage, confidence and
// contradictions.
type AdversarialReviewDecision string

const (
	AdversarialReviewAccept    AdversarialReviewDecision = "ACCEPT"
	AdversarialReviewDisagree  AdversarialReviewDecision = "DISAGREE"
	AdversarialReviewUncertain AdversarialReviewDecision = "UNCERTAIN"
)

func (d AdversarialReviewDecision) Valid() bool {
	return d == AdversarialReviewAccept || d == AdversarialReviewDisagree || d == AdversarialReviewUncertain
}

// ReviewFinding is one structured reviewer finding. MaterialUnresolved marks
// an issue that prevents automatic resolution even if the prose decision was
// ACCEPT.
type ReviewFinding struct {
	ID                 string   `json:"id"`
	ClaimID            string   `json:"claim_id,omitempty"`
	Statement          string   `json:"statement"`
	MaterialUnresolved bool     `json:"material_unresolved,omitempty"`
	EvidenceRefs       []string `json:"evidence_refs"`
}

// AdversarialReview is the reviewer's report after the blind assessment and
// the forced challenge phase. Hashes bind it to the sealed blind assessment
// and the frozen investigator assessment; code verifies both before use.
type AdversarialReview struct {
	SchemaVersion           string                    `json:"schema_version"`
	CandidateAssessmentHash string                    `json:"candidate_assessment_hash"`
	BlindAssessmentHash     string                    `json:"blind_assessment_hash"`
	ReviewedClaimIDs        []string                  `json:"reviewed_claim_ids"`
	Decision                AdversarialReviewDecision `json:"decision"`
	Verdict                 Verdict                   `json:"verdict"`
	Confidence              DecisionConfidence        `json:"confidence"`
	DisconfirmationAttempts []DisconfirmationAttempt  `json:"disconfirmation_attempts"`
	Findings                []ReviewFinding           `json:"findings,omitempty"`
	RemainingUncertainties  []string                  `json:"remaining_uncertainties,omitempty"`
	EvidenceRefs            []string                  `json:"evidence_refs,omitempty"`
}

var adversarialReviewForbiddenFields = map[string]string{
	"authorized":          "only code-composed FinalResolution carries authorization",
	"authority":           "only code-composed FinalResolution carries authority",
	"resolution":          "the final resolution is composed by code",
	"final_resolution":    "the final resolution is composed by code",
	"verification_report": "the deterministic verifier owns the verification report",
	"verification_status": "the deterministic verifier owns verification status",
	"verified":            "the deterministic verifier owns verification status",
	"automation":          "deterministic policy no longer authorizes triage",
	"machine_disposition": "deterministic policy is diagnostic, not authority",
	"decision_mode":       "the runtime policy owns the decision mode",
}

// UnmarshalJSON decodes a review strictly, rejects authority/verifier fields
// and validates the reviewer's own report shape.
// decodeRawAdversarialReview decodes the reviewer's raw final content
// shape without applying the ACCEPT-only contract. Raw output may retain
// remaining uncertainties or a material unresolved finding; those are
// preserved for provenance and normalized into the effective review by
// deriveEffectiveChallengeReview. Effective-review decoding still uses
// UnmarshalJSON/Validate.
func decodeRawAdversarialReview(data []byte) (AdversarialReview, error) {
	if err := rejectForbiddenObjectFields(data, adversarialReviewForbiddenFields); err != nil {
		return AdversarialReview{}, err
	}
	type plain AdversarialReview
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return AdversarialReview{}, err
	}
	out := AdversarialReview(x)
	if out.SchemaVersion != AdversarialReviewSchemaVersion || !out.Decision.Valid() || !out.Verdict.Valid() {
		return AdversarialReview{}, fmt.Errorf("raw adversarial review is not a valid adversarial-review.v1 decision")
	}
	return out, nil
}

func (r *AdversarialReview) UnmarshalJSON(data []byte) error {
	if err := rejectForbiddenObjectFields(data, adversarialReviewForbiddenFields); err != nil {
		return err
	}
	type plain AdversarialReview
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return err
	}
	*r = AdversarialReview(x)
	return r.Validate()
}

// Validate checks the reviewer report independently of the candidate it
// reviewed. Cross-artifact hash and coverage checks live in
// ValidateAdversarialReviewBinding.
func (r AdversarialReview) Validate() error {
	if r.SchemaVersion != AdversarialReviewSchemaVersion {
		return fmt.Errorf("invalid adversarial review schema_version %q", r.SchemaVersion)
	}
	if strings.TrimSpace(r.CandidateAssessmentHash) == "" {
		return fmt.Errorf("adversarial review candidate_assessment_hash is required")
	}
	if strings.TrimSpace(r.BlindAssessmentHash) == "" {
		return fmt.Errorf("adversarial review blind_assessment_hash is required")
	}
	if err := validateStringList("reviewed_claim_ids", r.ReviewedClaimIDs, true); err != nil {
		return err
	}
	if !r.Decision.Valid() {
		return fmt.Errorf("invalid adversarial review decision %q", r.Decision)
	}
	if !r.Verdict.Valid() {
		return fmt.Errorf("invalid adversarial review verdict %q", r.Verdict)
	}
	if err := r.Confidence.Validate(); err != nil {
		return fmt.Errorf("adversarial review confidence: %w", err)
	}
	if len(r.DisconfirmationAttempts) == 0 {
		return fmt.Errorf("adversarial review requires at least one disconfirmation attempt")
	}
	for _, attempt := range r.DisconfirmationAttempts {
		if err := ValidateDisconfirmationAttempt(attempt); err != nil {
			return err
		}
	}
	seenFindings := make(map[string]bool, len(r.Findings))
	for _, finding := range r.Findings {
		if strings.TrimSpace(finding.ID) == "" {
			return fmt.Errorf("adversarial review finding requires id")
		}
		if seenFindings[finding.ID] {
			return fmt.Errorf("duplicate adversarial review finding id %q", finding.ID)
		}
		seenFindings[finding.ID] = true
		if strings.TrimSpace(finding.Statement) == "" {
			return fmt.Errorf("adversarial review finding %q requires statement", finding.ID)
		}
		if err := validateStringList("adversarial review finding "+finding.ID+" evidence_refs", finding.EvidenceRefs, true); err != nil {
			return err
		}
		if r.Decision == AdversarialReviewAccept && finding.MaterialUnresolved {
			return fmt.Errorf("adversarial review cannot ACCEPT with material unresolved finding %q", finding.ID)
		}
	}
	if err := validateStringList("remaining_uncertainties", r.RemainingUncertainties, false); err != nil {
		return err
	}
	if r.Decision == AdversarialReviewAccept && len(r.RemainingUncertainties) != 0 {
		return fmt.Errorf("adversarial review cannot ACCEPT with remaining_uncertainties")
	}
	if r.Decision == AdversarialReviewUncertain && len(r.RemainingUncertainties) == 0 {
		return fmt.Errorf("UNCERTAIN adversarial review requires remaining_uncertainties")
	}
	if err := validateStringList("adversarial review evidence_refs", r.EvidenceRefs, false); err != nil {
		return err
	}
	return nil
}

// CanonicalAdversarialReviewHash is the content hash a FinalResolution binds.
func CanonicalAdversarialReviewHash(r AdversarialReview) string {
	return hashCanonical(r)
}

// ValidateAdversarialReviewBinding checks that the review actually covers the
// frozen candidate and the sealed blind assessment. A matching-looking review
// with foreign hashes or an incomplete decisive-claim set is a contract
// failure, never a stylistic one.
func ValidateAdversarialReviewBinding(review AdversarialReview, candidate, blind AgentAssessment) error {
	if err := review.Validate(); err != nil {
		return err
	}
	if err := ValidateAgentAssessment(candidate); err != nil {
		return fmt.Errorf("candidate assessment: %w", err)
	}
	if err := ValidateAgentAssessment(blind); err != nil {
		return fmt.Errorf("blind assessment: %w", err)
	}
	if candidate.FindingID != blind.FindingID {
		return fmt.Errorf("candidate finding %q and blind finding %q are not the same case", candidate.FindingID, blind.FindingID)
	}
	if review.CandidateAssessmentHash != CanonicalAgentAssessmentHash(candidate) {
		return fmt.Errorf("adversarial review candidate_assessment_hash does not match the frozen investigator assessment")
	}
	if review.BlindAssessmentHash != CanonicalAgentAssessmentHash(blind) {
		return fmt.Errorf("adversarial review blind_assessment_hash does not match the sealed blind assessment")
	}
	claims := make(map[string]*Claim, len(candidate.Claims))
	for i := range candidate.Claims {
		claims[candidate.Claims[i].ID] = &candidate.Claims[i]
	}
	closure := decisiveClaimClosure(candidate.ProposedAction, claims)
	if !sameStringSetList(review.ReviewedClaimIDs, mapKeys(closure)) {
		return fmt.Errorf("adversarial review did not cover the complete decisive claim closure")
	}
	for _, finding := range review.Findings {
		if finding.ClaimID != "" {
			if _, ok := claims[finding.ClaimID]; !ok {
				return fmt.Errorf("adversarial review finding %q cites claim %q outside the candidate assessment", finding.ID, finding.ClaimID)
			}
		}
	}
	for _, attempt := range review.DisconfirmationAttempts {
		if _, ok := claims[attempt.ClaimID]; !ok {
			return fmt.Errorf("adversarial review disconfirmation attempt cites claim %q outside the candidate assessment", attempt.ClaimID)
		}
	}
	if review.Decision == AdversarialReviewAccept && review.Verdict != candidate.Verdict {
		return fmt.Errorf("adversarial review ACCEPT verdict %q does not match candidate verdict %q", review.Verdict, candidate.Verdict)
	}
	return nil
}

// ClaimCheckStatus is the deterministic verifier's result for one narrow
// assertion. It applies to the typed assertion, never to arbitrary claim
// prose.
type ClaimCheckStatus string

const (
	ClaimCheckConfirmed    ClaimCheckStatus = "CONFIRMED"
	ClaimCheckContradicted ClaimCheckStatus = "CONTRADICTED"
	ClaimCheckUnverified   ClaimCheckStatus = "UNVERIFIED"
	ClaimCheckInvalid      ClaimCheckStatus = "INVALID"
)

func (s ClaimCheckStatus) Valid() bool {
	return s == ClaimCheckConfirmed || s == ClaimCheckContradicted || s == ClaimCheckUnverified || s == ClaimCheckInvalid
}

// VerificationRole names which model assessment owns an assertion/result.
// Local assertion ids and evidence ids are role- and session-local: the same
// id may legitimately exist on both sides and must never be merged.
type VerificationRole string

const (
	VerificationRoleInvestigator  VerificationRole = "INVESTIGATOR"
	VerificationRoleBlindReviewer VerificationRole = "BLIND_REVIEWER"
	// VerificationRoleAcquisition owns code-side bounded probe observations.
	// It is deliberately not valid in a model verification report; it only
	// names the provenance of acquisition witnesses.
	VerificationRoleAcquisition VerificationRole = "ACQUISITION"
	// VerificationRoleChallengeReviewer owns challenge-review observations.
	// It is a reviewer-side namespace, not a model verification-report role.
	VerificationRoleChallengeReviewer VerificationRole = "CHALLENGE_REVIEWER"
)

// verificationRoleChallengeReviewer keeps the historical package-internal
// spelling used by the fact projection.
const verificationRoleChallengeReviewer = VerificationRoleChallengeReviewer

func (r VerificationRole) Valid() bool {
	return r == VerificationRoleInvestigator || r == VerificationRoleBlindReviewer
}

// VerificationOwner qualifies one verification result by the frozen
// assessment that declared the assertion and the role-local session whose
// observation namespace produced the evidence. AssessmentHash is the
// canonical AgentAssessment hash; SessionID is the sealed role session.
type VerificationOwner struct {
	Role           VerificationRole `json:"role"`
	AssessmentHash string           `json:"assessment_hash"`
	SessionID      string           `json:"session_id"`
}

func (o VerificationOwner) Validate() error {
	if !o.Role.Valid() {
		return fmt.Errorf("invalid verification owner role %q", o.Role)
	}
	if strings.TrimSpace(o.AssessmentHash) == "" {
		return fmt.Errorf("verification owner assessment_hash is required")
	}
	if strings.TrimSpace(o.SessionID) == "" {
		return fmt.Errorf("verification owner session_id is required")
	}
	return nil
}

func (o VerificationOwner) key() string {
	return string(o.Role) + "\x00" + o.AssessmentHash + "\x00" + o.SessionID
}

// ClaimCheckResult is one verifier answer bound to the complete assertion
// content the owner declared, not merely an assertion id. Assertion carries
// predicate, subject, parameters, expected polarity, scope and the owner-local
// assertion evidence refs; Owner carries role/assessment/session. Observed
// and EvidenceRefs belong to the verifier and are qualified by the same owner
// session.
type ClaimCheckResult struct {
	Owner        VerificationOwner   `json:"owner"`
	Assertion    ClaimCheckAssertion `json:"assertion"`
	Observed     ClaimCheckPolarity  `json:"observed,omitempty"`
	Status       ClaimCheckStatus    `json:"status"`
	Reason       string              `json:"reason"`
	EvidenceRefs []string            `json:"evidence_refs,omitempty"`
}

// VerificationContradiction is a concrete contradiction retained by the
// verifier. A CONTRADICTED ClaimCheckResult is itself a concrete
// contradiction; this list carries contradictions that are not one assertion
// result (for example disagreeing observations on the same predicate).
// Owner is required whenever ClaimID/AssertionID are present; a truly global
// note may omit it.
type VerificationContradiction struct {
	ID           string             `json:"id"`
	Owner        *VerificationOwner `json:"owner,omitempty"`
	ClaimID      string             `json:"claim_id,omitempty"`
	AssertionID  string             `json:"assertion_id,omitempty"`
	Summary      string             `json:"summary"`
	EvidenceRefs []string           `json:"evidence_refs"`
}

// VerificationReport is the deterministic verifier's persisted report. It is
// hash-bound and code-owned: a model may not provide it, and an unsupported
// or unverified check is recorded honestly rather than converted into a
// negative. FindingID/SnapshotHash/BuildContext pin the report to one exact
// case; Checks can carry results for both role owners.
type VerificationReport struct {
	SchemaVersion  string                      `json:"schema_version"`
	FindingID      string                      `json:"finding_id"`
	SnapshotHash   string                      `json:"snapshot_hash"`
	BuildContext   string                      `json:"build_context"`
	Checks         []ClaimCheckResult          `json:"checks,omitempty"`
	Contradictions []VerificationContradiction `json:"contradictions,omitempty"`
	Hash           string                      `json:"hash"`
}

// NewVerificationReport builds a canonical report and pins its hash.
func NewVerificationReport(findingID, snapshotHash, buildContext string, checks []ClaimCheckResult, contradictions []VerificationContradiction) VerificationReport {
	r := VerificationReport{
		SchemaVersion:  VerificationReportSchemaVersion,
		FindingID:      findingID,
		SnapshotHash:   snapshotHash,
		BuildContext:   buildContext,
		Checks:         append([]ClaimCheckResult(nil), checks...),
		Contradictions: append([]VerificationContradiction(nil), contradictions...),
	}
	r.Hash = CanonicalVerificationReportHash(r)
	return r
}

// CanonicalVerificationReportHash excludes the stored Hash field so a
// tampered report cannot keep a valid identity.
func CanonicalVerificationReportHash(r VerificationReport) string {
	r.Hash = ""
	return hashCanonical(r)
}

// UnmarshalJSON decodes a report strictly and refuses a stale or missing
// content hash.
func (r *VerificationReport) UnmarshalJSON(data []byte) error {
	type plain VerificationReport
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return err
	}
	*r = VerificationReport(x)
	return r.Validate()
}

// Validate checks the report's context, owner-qualified completeness and
// content hash. Assertion ids are role/session-local: the same local id may
// appear once per owner, but never twice inside one owner.
func (r VerificationReport) Validate() error {
	if r.SchemaVersion != VerificationReportSchemaVersion {
		return fmt.Errorf("invalid verification report schema_version %q", r.SchemaVersion)
	}
	if strings.TrimSpace(r.FindingID) == "" {
		return fmt.Errorf("verification report finding_id is required")
	}
	if strings.TrimSpace(r.SnapshotHash) == "" {
		return fmt.Errorf("verification report snapshot_hash is required")
	}
	if strings.TrimSpace(r.BuildContext) == "" {
		return fmt.Errorf("verification report build_context is required")
	}
	if strings.TrimSpace(r.Hash) == "" {
		return fmt.Errorf("verification report hash is required")
	}
	if r.Hash != CanonicalVerificationReportHash(r) {
		return fmt.Errorf("verification report hash does not match its content")
	}
	checks := make(map[string]bool, len(r.Checks))
	for _, check := range r.Checks {
		if err := check.Owner.Validate(); err != nil {
			return err
		}
		if err := check.Assertion.ValidateShape(); err != nil {
			return err
		}
		id := check.Assertion.ID
		key := check.Owner.key() + "\x00" + id
		if checks[key] {
			return fmt.Errorf("duplicate verification check for owner %s/%s assertion %q", check.Owner.Role, check.Owner.SessionID, id)
		}
		checks[key] = true
		if !check.Status.Valid() {
			return fmt.Errorf("verification check %q has invalid status %q", id, check.Status)
		}
		if strings.TrimSpace(check.Reason) == "" {
			return fmt.Errorf("verification check %q requires reason", id)
		}
		switch check.Status {
		case ClaimCheckConfirmed:
			if check.Observed != check.Assertion.Expected {
				return fmt.Errorf("verification check %q CONFIRMED but observed %q does not match expected %q", id, check.Observed, check.Assertion.Expected)
			}
			if err := validateStringList("verification check "+id+" evidence_refs", check.EvidenceRefs, true); err != nil {
				return err
			}
		case ClaimCheckContradicted:
			if !check.Observed.Valid() || check.Observed == check.Assertion.Expected {
				return fmt.Errorf("verification check %q CONTRADICTED but observed %q does not establish the opposite of expected %q", id, check.Observed, check.Assertion.Expected)
			}
			if err := validateStringList("verification check "+id+" evidence_refs", check.EvidenceRefs, true); err != nil {
				return err
			}
		case ClaimCheckUnverified, ClaimCheckInvalid:
			if check.Observed != "" && !check.Observed.Valid() {
				return fmt.Errorf("verification check %q has invalid observed polarity %q", id, check.Observed)
			}
			if err := validateStringList("verification check "+id+" evidence_refs", check.EvidenceRefs, false); err != nil {
				return err
			}
		}
	}
	contradictions := make(map[string]bool, len(r.Contradictions))
	for _, c := range r.Contradictions {
		if strings.TrimSpace(c.ID) == "" {
			return fmt.Errorf("verification contradiction requires id")
		}
		ownerKey := ""
		if c.Owner != nil {
			if err := c.Owner.Validate(); err != nil {
				return fmt.Errorf("verification contradiction %q: %w", c.ID, err)
			}
			ownerKey = c.Owner.key()
		} else if c.ClaimID != "" || c.AssertionID != "" {
			return fmt.Errorf("verification contradiction %q cites an assessment object without an owner", c.ID)
		}
		key := ownerKey + "\x00" + c.ID
		if contradictions[key] {
			return fmt.Errorf("duplicate verification contradiction id %q for owner", c.ID)
		}
		contradictions[key] = true
		if strings.TrimSpace(c.Summary) == "" {
			return fmt.Errorf("verification contradiction %q requires summary", c.ID)
		}
		if err := validateStringList("verification contradiction "+c.ID+" evidence_refs", c.EvidenceRefs, true); err != nil {
			return err
		}
		if c.AssertionID != "" {
			checkKey := ownerKey + "\x00" + c.AssertionID
			if !checks[checkKey] {
				return fmt.Errorf("verification contradiction %q cites unknown assertion %q for its owner", c.ID, c.AssertionID)
			}
			if c.ClaimID != "" {
				found := false
				for _, check := range r.Checks {
					if check.Owner.key() == ownerKey && check.Assertion.ID == c.AssertionID {
						found = check.Assertion.ClaimID == c.ClaimID
						break
					}
				}
				if !found {
					return fmt.Errorf("verification contradiction %q claim_id %q does not match its assertion", c.ID, c.ClaimID)
				}
			}
		}
	}
	return nil
}

// HasConcreteContradiction reports whether the report retains a concrete
// opposite observation. UNVERIFIED alone is not a contradiction.
func (r VerificationReport) HasConcreteContradiction() bool {
	if len(r.Contradictions) > 0 {
		return true
	}
	for _, check := range r.Checks {
		if check.Status == ClaimCheckContradicted {
			return true
		}
	}
	return false
}

// ResolutionOutcome is the single terminal classification of an agent_auto
// attempt. Only DECIDED carries a verdict.
type ResolutionOutcome string

const (
	ResolutionOutcomeDecided          ResolutionOutcome = "DECIDED"
	ResolutionOutcomeHumanRequired    ResolutionOutcome = "HUMAN_REQUIRED"
	ResolutionOutcomeFailed           ResolutionOutcome = "FAILED"
	ResolutionOutcomeInputUnavailable ResolutionOutcome = "INPUT_UNAVAILABLE"
)

func (o ResolutionOutcome) Valid() bool {
	return o == ResolutionOutcomeDecided || o == ResolutionOutcomeHumanRequired || o == ResolutionOutcomeFailed || o == ResolutionOutcomeInputUnavailable
}

// ResolutionVerdict is the final triage verdict. INCONCLUSIVE is deliberately
// not a member: an inconclusive attempt is HUMAN_REQUIRED with no verdict.
type ResolutionVerdict string

const (
	ResolutionVerdictExploitable    ResolutionVerdict = "EXPLOITABLE"
	ResolutionVerdictNotExploitable ResolutionVerdict = "NOT_EXPLOITABLE"
)

func (v ResolutionVerdict) Valid() bool {
	return v == ResolutionVerdictExploitable || v == ResolutionVerdictNotExploitable
}

// ResolutionAction is the operational action the resolution authorizes or
// proposes. The set is narrower than HumanActionKind: LOWER_PRIORITY and
// environment-specific mitigation remain human-package actions.
type ResolutionAction string

const (
	ResolutionActionClose          ResolutionAction = "CLOSE"
	ResolutionActionRemediate      ResolutionAction = "REMEDIATE"
	ResolutionActionKeepOpen       ResolutionAction = "KEEP_OPEN"
	ResolutionActionObtainEvidence ResolutionAction = "OBTAIN_EVIDENCE"
)

func (a ResolutionAction) Valid() bool {
	return a == ResolutionActionClose || a == ResolutionActionRemediate || a == ResolutionActionKeepOpen || a == ResolutionActionObtainEvidence
}

// ResolutionBasis names where the final resolution's authority came from.
// REVIEWED is the LLM-first investigator/blind/challenge pairing; FORMAL is
// the deterministic checker-negative contract, which carries no model
// assessment. NONE is a non-decided outcome. Historical artifacts without a
// basis decode as REVIEWED.
type ResolutionBasis string

const (
	ResolutionBasisNone     ResolutionBasis = "NONE"
	ResolutionBasisReviewed ResolutionBasis = "REVIEWED"
	ResolutionBasisFormal   ResolutionBasis = "FORMAL"
)

func (b ResolutionBasis) Valid() bool {
	return b == ResolutionBasisNone || b == ResolutionBasisReviewed || b == ResolutionBasisFormal
}

// ResolutionAuthority names who is operationally responsible for the
// outcome. AGENT_AUTO is authoritative for triage but explicitly not a
// deterministic proof. SHADOW records the computed outcome without action.
type ResolutionAuthority string

const (
	ResolutionAuthorityAgentAuto ResolutionAuthority = "AGENT_AUTO"
	ResolutionAuthorityHuman     ResolutionAuthority = "HUMAN"
	ResolutionAuthorityShadow    ResolutionAuthority = "SHADOW"
	ResolutionAuthorityNone      ResolutionAuthority = "NONE"
)

func (a ResolutionAuthority) Valid() bool {
	return a == ResolutionAuthorityAgentAuto || a == ResolutionAuthorityHuman || a == ResolutionAuthorityShadow || a == ResolutionAuthorityNone
}

// FinalResolution is the one code-composed triage authority. Every field that
// grants action is populated by code from a validated ResolutionInput; no
// model response has these fields. A human, failed or unavailable outcome
// carries no final verdict.
type FinalResolution struct {
	SchemaVersion string              `json:"schema_version"`
	DecisionMode  DecisionMode        `json:"decision_mode"`
	Outcome       ResolutionOutcome   `json:"outcome"`
	Verdict       ResolutionVerdict   `json:"verdict,omitempty"`
	Action        ResolutionAction    `json:"action"`
	Authority     ResolutionAuthority `json:"authority"`
	Authorized    bool                `json:"authorized"`
	// Basis distinguishes the reviewed model pairing from the deterministic
	// formal checker contract. Empty on historical artifacts means REVIEWED.
	Basis                      ResolutionBasis `json:"basis,omitempty"`
	FormalVerificationHash     string          `json:"formal_verification_hash,omitempty"`
	FormalProofID              string          `json:"formal_proof_id,omitempty"`
	FormalProofHash            string          `json:"formal_proof_hash,omitempty"`
	Scope                      DecisionScope   `json:"scope"`
	DecisiveClaimIDs           []string        `json:"decisive_claim_ids,omitempty"`
	InvestigatorAssessmentHash string          `json:"investigator_assessment_hash,omitempty"`
	BlindAssessmentHash        string          `json:"blind_assessment_hash,omitempty"`
	AdversarialReviewHash      string          `json:"adversarial_review_hash,omitempty"`
	VerificationReportHash     string          `json:"verification_report_hash,omitempty"`
	ReasonCodes                []string        `json:"reason_codes,omitempty"`
	ResidualRisks              []string        `json:"residual_risks,omitempty"`
	ReassessmentTriggers       []string        `json:"reassessment_triggers,omitempty"`
}

// UnmarshalJSON decodes a resolution strictly and validates its authority
// combinations. Direct decoding is for audit/replay tools; live publication
// composes the value in code.
func (r *FinalResolution) UnmarshalJSON(data []byte) error {
	type plain FinalResolution
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return err
	}
	*r = FinalResolution(x)
	return r.Validate()
}

// Validate enforces the code-owned authority contract. It cannot verify that
// referenced artifact hashes exist; that binding belongs to input/artifact
// validation and replay.
func (r FinalResolution) Validate() error {
	if r.SchemaVersion != FinalResolutionSchemaVersion {
		return fmt.Errorf("invalid final resolution schema_version %q", r.SchemaVersion)
	}
	if !r.DecisionMode.Valid() {
		return fmt.Errorf("invalid resolution decision_mode %q", r.DecisionMode)
	}
	if !r.Outcome.Valid() {
		return fmt.Errorf("invalid resolution outcome %q", r.Outcome)
	}
	if !r.Action.Valid() {
		return fmt.Errorf("invalid resolution action %q", r.Action)
	}
	if !r.Authority.Valid() {
		return fmt.Errorf("invalid resolution authority %q", r.Authority)
	}
	if err := validateStringList("resolution reason_codes", r.ReasonCodes, true); err != nil {
		return err
	}
	if err := validateStringList("resolution residual_risks", r.ResidualRisks, false); err != nil {
		return err
	}
	if err := validateStringList("resolution reassessment_triggers", r.ReassessmentTriggers, false); err != nil {
		return err
	}
	if len(r.DecisiveClaimIDs) > 0 {
		if err := validateStringList("resolution decisive_claim_ids", r.DecisiveClaimIDs, true); err != nil {
			return err
		}
	}
	basis := r.Basis
	if basis == "" {
		// Historical reviewed artifacts predate the explicit basis field.
		basis = ResolutionBasisReviewed
	} else if !basis.Valid() {
		return fmt.Errorf("invalid resolution basis %q", r.Basis)
	}
	if r.Outcome == ResolutionOutcomeDecided {
		if !r.Verdict.Valid() {
			return fmt.Errorf("DECIDED resolution requires a valid verdict")
		}
		if strings.TrimSpace(r.Scope.SnapshotHash) == "" {
			return fmt.Errorf("DECIDED resolution requires a pinned snapshot in scope")
		}
		if err := validateDecisionScope(r.Scope); err != nil {
			return fmt.Errorf("resolution scope: %w", err)
		}
		if r.Action == ResolutionActionObtainEvidence {
			return fmt.Errorf("DECIDED resolution cannot carry OBTAIN_EVIDENCE")
		}
		switch basis {
		case ResolutionBasisFormal:
			if r.Verdict != ResolutionVerdictNotExploitable || r.Action != ResolutionActionClose {
				return fmt.Errorf("FORMAL resolution must be NOT_EXPLOITABLE/CLOSE")
			}
			if strings.TrimSpace(r.FormalVerificationHash) == "" ||
				strings.TrimSpace(r.FormalProofID) == "" || strings.TrimSpace(r.FormalProofHash) == "" {
				return fmt.Errorf("FORMAL resolution requires the formal verification hash and checker proof identity")
			}
			if strings.TrimSpace(r.InvestigatorAssessmentHash) != "" ||
				strings.TrimSpace(r.BlindAssessmentHash) != "" ||
				strings.TrimSpace(r.AdversarialReviewHash) != "" ||
				strings.TrimSpace(r.VerificationReportHash) != "" {
				return fmt.Errorf("FORMAL resolution must not carry model assessment hashes")
			}
			if len(r.DecisiveClaimIDs) != 0 {
				return fmt.Errorf("FORMAL resolution must not synthesize decisive model claim ids")
			}
		case ResolutionBasisReviewed:
			if len(r.DecisiveClaimIDs) == 0 {
				return fmt.Errorf("DECIDED resolution requires decisive_claim_ids")
			}
			if strings.TrimSpace(r.InvestigatorAssessmentHash) == "" ||
				strings.TrimSpace(r.BlindAssessmentHash) == "" ||
				strings.TrimSpace(r.AdversarialReviewHash) == "" ||
				strings.TrimSpace(r.VerificationReportHash) == "" {
				return fmt.Errorf("DECIDED resolution requires investigator, blind, adversarial-review and verification-report hashes")
			}
		default:
			return fmt.Errorf("DECIDED resolution requires REVIEWED or FORMAL basis")
		}
		switch r.Verdict {
		case ResolutionVerdictNotExploitable:
			if r.Action != ResolutionActionClose && r.Action != ResolutionActionKeepOpen {
				return fmt.Errorf("NOT_EXPLOITABLE resolution must CLOSE or KEEP_OPEN")
			}
		case ResolutionVerdictExploitable:
			if r.Action != ResolutionActionRemediate && r.Action != ResolutionActionKeepOpen {
				return fmt.Errorf("EXPLOITABLE resolution must REMEDIATE or KEEP_OPEN")
			}
		}
	} else {
		if r.Verdict != "" {
			return fmt.Errorf("%s resolution must not publish a verdict", r.Outcome)
		}
		if r.Authority != ResolutionAuthorityNone {
			return fmt.Errorf("%s resolution must have authority NONE", r.Outcome)
		}
		if r.Authorized {
			return fmt.Errorf("%s resolution cannot be authorized", r.Outcome)
		}
		if r.Action != ResolutionActionKeepOpen && r.Action != ResolutionActionObtainEvidence {
			return fmt.Errorf("%s resolution must KEEP_OPEN or OBTAIN_EVIDENCE", r.Outcome)
		}
		if r.Scope.Boundary != "" {
			if err := validateDecisionScope(r.Scope); err != nil {
				return fmt.Errorf("resolution scope: %w", err)
			}
		}
		if r.Basis != "" && basis != ResolutionBasisNone {
			return fmt.Errorf("%s resolution must carry basis NONE", r.Outcome)
		}
	}
	switch r.Authority {
	case ResolutionAuthorityAgentAuto:
		if r.DecisionMode != DecisionModeAgentAuto {
			return fmt.Errorf("AGENT_AUTO resolution requires agent_auto decision mode")
		}
		if r.Outcome != ResolutionOutcomeDecided {
			return fmt.Errorf("AGENT_AUTO resolution requires DECIDED outcome")
		}
	case ResolutionAuthorityShadow:
		if r.DecisionMode != DecisionModeShadow {
			return fmt.Errorf("SHADOW resolution requires shadow decision mode")
		}
		if r.Outcome != ResolutionOutcomeDecided {
			return fmt.Errorf("SHADOW resolution requires DECIDED outcome")
		}
		if r.Authorized {
			return fmt.Errorf("SHADOW resolution cannot be authorized")
		}
	case ResolutionAuthorityHuman:
		if r.Outcome != ResolutionOutcomeDecided {
			return fmt.Errorf("HUMAN resolution requires DECIDED outcome")
		}
		if !r.Authorized {
			return fmt.Errorf("HUMAN resolution must be authorized by the human decision record")
		}
	case ResolutionAuthorityNone:
		if r.Authorized {
			return fmt.Errorf("NONE resolution cannot be authorized")
		}
		if r.Outcome == ResolutionOutcomeDecided {
			return fmt.Errorf("DECIDED resolution requires an authority")
		}
	}
	if r.Authorized {
		if r.Outcome != ResolutionOutcomeDecided {
			return fmt.Errorf("only a DECIDED resolution can be authorized")
		}
		if r.DecisionMode != DecisionModeAgentAuto {
			return fmt.Errorf("shadow resolution cannot be authorized")
		}
		if r.Authority != ResolutionAuthorityAgentAuto && r.Authority != ResolutionAuthorityHuman {
			return fmt.Errorf("authorized resolution requires AGENT_AUTO or HUMAN authority")
		}
	}
	return nil
}

// ResolutionInput is everything the pure resolution composer receives. The
// assessments and review are model opinions; the verification report is
// deterministic; the remaining flags are runtime policy/failure state. The
// composer, not this type, decides the outcome.
type ResolutionInput struct {
	Mode         DecisionMode  `json:"mode"`
	FindingID    string        `json:"finding_id"`
	Scope        DecisionScope `json:"scope"`
	BuildContext string        `json:"build_context"`
	// ReleaseScope is the prepared release selection the finding binds. It is
	// required when a package-import absence is decisive; unrelated premises
	// never need it.
	ReleaseScope           *ReleasePackageScope `json:"release_scope,omitempty"`
	InvestigatorSessionID  string               `json:"investigator_session_id"`
	BlindReviewerSessionID string               `json:"blind_reviewer_session_id"`
	Investigator           AgentAssessment      `json:"investigator"`
	BlindAssessment        *AgentAssessment     `json:"blind_assessment,omitempty"`
	Review                 *AdversarialReview   `json:"review,omitempty"`
	Verification           VerificationReport   `json:"verification"`
	EvidenceIntegrityValid bool                 `json:"evidence_integrity_valid"`
	ArtifactsPersisted     bool                 `json:"artifacts_persisted"`
	ReviewerConfigured     bool                 `json:"reviewer_configured"`
	ClosureCapReached      bool                 `json:"closure_cap_reached,omitempty"`
	UnresolvedPremises     []string             `json:"unresolved_premises,omitempty"`
	InputUnavailableReason string               `json:"input_unavailable_reason,omitempty"`
	TechnicalFailureReason string               `json:"technical_failure_reason,omitempty"`
	// Triage is the primary answer derived from the same target and evidence.
	// The resolution shares its target-coverage check: an uncovered or
	// contradicted answer cannot authorize an action, and CLOSE requires a
	// covered NOT_EXPLOITABLE answer.
	Triage *TriageAnswer `json:"-"`
	// ProofOverride optionally carries a checker-minted mandatory falsifier
	// with the independent Stage 0 it must replay against. The resolver
	// consumes it only as the narrow reviewer-pairing exception described in
	// resolution.go; it never lifts evidence, uncertainty, target-coverage or
	// integrity blockers.
	ProofOverride *ProofOverrideInput `json:"proof_override,omitempty"`
}

// ValidateBindings checks the structural contract between the input
// artifacts: identity, review coverage/hashes and verification integrity.
// It intentionally does not decide the outcome; that is the final-resolution
// composer's job.
func (in ResolutionInput) ValidateBindings() error {
	if !in.Mode.Valid() {
		return fmt.Errorf("invalid resolution input mode %q", in.Mode)
	}
	if strings.TrimSpace(in.InputUnavailableReason) != "" && strings.TrimSpace(in.TechnicalFailureReason) != "" {
		return fmt.Errorf("resolution input cannot be both input-unavailable and a technical failure")
	}
	if err := validateStringList("unresolved_premises", in.UnresolvedPremises, false); err != nil {
		return err
	}
	if in.Scope.Boundary != "" {
		if err := validateDecisionScope(in.Scope); err != nil {
			return fmt.Errorf("resolution input scope: %w", err)
		}
	}
	if strings.TrimSpace(in.InputUnavailableReason) != "" || strings.TrimSpace(in.TechnicalFailureReason) != "" {
		return nil
	}
	if strings.TrimSpace(in.FindingID) == "" {
		return fmt.Errorf("resolution input finding_id is required")
	}
	if in.ReleaseScope != nil {
		if err := in.ReleaseScope.Validate(); err != nil {
			return fmt.Errorf("resolution input release scope: %w", err)
		}
	}
	if in.Scope.Boundary == "" {
		return fmt.Errorf("resolution input scope boundary is required")
	}
	if err := ValidateAgentAssessment(in.Investigator); err != nil {
		return fmt.Errorf("investigator assessment: %w", err)
	}
	if in.Investigator.FindingID != in.FindingID {
		return fmt.Errorf("investigator finding %q does not match input finding %q", in.Investigator.FindingID, in.FindingID)
	}
	if in.BlindAssessment == nil {
		return fmt.Errorf("resolution input requires a sealed blind assessment")
	}
	if err := ValidateAgentAssessment(*in.BlindAssessment); err != nil {
		return fmt.Errorf("blind assessment: %w", err)
	}
	if in.BlindAssessment.FindingID != in.FindingID {
		return fmt.Errorf("blind finding %q does not match input finding %q", in.BlindAssessment.FindingID, in.FindingID)
	}
	if in.Review == nil {
		return fmt.Errorf("resolution input requires an adversarial review")
	}
	if err := ValidateAdversarialReviewBinding(*in.Review, in.Investigator, *in.BlindAssessment); err != nil {
		return err
	}
	if err := in.Verification.Validate(); err != nil {
		return fmt.Errorf("verification report: %w", err)
	}
	if err := validateVerificationBindings(in); err != nil {
		return err
	}
	return nil
}

// validateVerificationBindings ensures the deterministic report answers the
// claim-check requests actually declared by the two model assessments, with
// complete assertion content and role/session ownership. A correctly hashed
// report about another assessment, snapshot, build or assertion content is a
// foreign artifact even when local assertion ids collide.
func validateVerificationBindings(in ResolutionInput) error {
	if strings.TrimSpace(in.BuildContext) == "" {
		return fmt.Errorf("resolution input build_context is required")
	}
	if strings.TrimSpace(in.InvestigatorSessionID) == "" {
		return fmt.Errorf("resolution input investigator_session_id is required")
	}
	if strings.TrimSpace(in.BlindReviewerSessionID) == "" {
		return fmt.Errorf("resolution input blind_reviewer_session_id is required")
	}
	if in.InvestigatorSessionID == in.BlindReviewerSessionID {
		return fmt.Errorf("investigator and blind reviewer must use distinct sessions")
	}
	if in.Verification.FindingID != in.FindingID {
		return fmt.Errorf("verification report finding_id %q does not match input finding %q", in.Verification.FindingID, in.FindingID)
	}
	if strings.TrimSpace(in.Scope.SnapshotHash) == "" {
		return fmt.Errorf("resolution input scope snapshot_hash is required")
	}
	if in.Verification.SnapshotHash != in.Scope.SnapshotHash {
		return fmt.Errorf("verification report snapshot_hash %q does not match the pinned snapshot %q", in.Verification.SnapshotHash, in.Scope.SnapshotHash)
	}
	if in.Verification.BuildContext != in.BuildContext {
		return fmt.Errorf("verification report build_context %q does not match the pinned build context %q", in.Verification.BuildContext, in.BuildContext)
	}

	type assertionSet struct {
		owner      VerificationOwner
		assertions map[string]ClaimCheckAssertion
		claims     map[string]bool
	}
	sets := make([]*assertionSet, 0, 2)
	byOwner := make(map[string]*assertionSet, 2)
	add := func(role VerificationRole, assessment AgentAssessment, sessionID string) {
		owner := VerificationOwner{
			Role:           role,
			AssessmentHash: CanonicalAgentAssessmentHash(assessment),
			SessionID:      sessionID,
		}
		set := &assertionSet{
			owner:      owner,
			assertions: make(map[string]ClaimCheckAssertion, len(assessment.ClaimCheckAssertions)),
			claims:     make(map[string]bool, len(assessment.Claims)),
		}
		for _, claim := range assessment.Claims {
			set.claims[claim.ID] = true
		}
		for _, assertion := range assessment.ClaimCheckAssertions {
			set.assertions[assertion.ID] = assertion
		}
		sets = append(sets, set)
		byOwner[owner.key()] = set
	}
	add(VerificationRoleInvestigator, in.Investigator, in.InvestigatorSessionID)
	if in.BlindAssessment != nil {
		add(VerificationRoleBlindReviewer, *in.BlindAssessment, in.BlindReviewerSessionID)
	}

	seen := make(map[string]bool, len(in.Verification.Checks))
	for _, check := range in.Verification.Checks {
		set, ok := byOwner[check.Owner.key()]
		if !ok {
			return fmt.Errorf("verification report owner %s/%s does not match the pinned assessments", check.Owner.Role, check.Owner.SessionID)
		}
		assertion, ok := set.assertions[check.Assertion.ID]
		if !ok {
			return fmt.Errorf("verification report check %q has no declared claim_check_assertion for owner %s/%s", check.Assertion.ID, check.Owner.Role, check.Owner.SessionID)
		}
		if !sameClaimCheckAssertion(check.Assertion, assertion) {
			return fmt.Errorf("verification report check %q does not match the complete declared assertion content", check.Assertion.ID)
		}
		key := check.Owner.key() + "\x00" + check.Assertion.ID
		if seen[key] {
			return fmt.Errorf("verification report repeats assertion %q for owner %s/%s", check.Assertion.ID, check.Owner.Role, check.Owner.SessionID)
		}
		seen[key] = true
	}
	for _, contradiction := range in.Verification.Contradictions {
		if contradiction.Owner == nil {
			// Global note: it names no owner-local claim or assertion, so
			// there is nothing to resolve in either assessment namespace.
			continue
		}
		set, ok := byOwner[contradiction.Owner.key()]
		if !ok {
			return fmt.Errorf("verification contradiction %q owner %s/%s does not match the pinned assessments", contradiction.ID, contradiction.Owner.Role, contradiction.Owner.SessionID)
		}
		if contradiction.ClaimID != "" && !set.claims[contradiction.ClaimID] {
			return fmt.Errorf("verification contradiction %q cites undeclared owner-local claim %q", contradiction.ID, contradiction.ClaimID)
		}
		if contradiction.AssertionID != "" {
			assertion, ok := set.assertions[contradiction.AssertionID]
			if !ok {
				return fmt.Errorf("verification contradiction %q cites undeclared owner-local assertion %q", contradiction.ID, contradiction.AssertionID)
			}
			if !set.claims[assertion.ClaimID] {
				return fmt.Errorf("verification contradiction %q assertion %q cites undeclared owner-local claim %q", contradiction.ID, contradiction.AssertionID, assertion.ClaimID)
			}
			if contradiction.ClaimID != "" && contradiction.ClaimID != assertion.ClaimID {
				return fmt.Errorf("verification contradiction %q claim_id %q does not match its assertion claim %q", contradiction.ID, contradiction.ClaimID, assertion.ClaimID)
			}
		}
	}
	for _, set := range sets {
		for id := range set.assertions {
			if !seen[set.owner.key()+"\x00"+id] {
				return fmt.Errorf("verification report has no result for owner %s/%s assertion %q", set.owner.Role, set.owner.SessionID, id)
			}
		}
	}
	return nil
}

// sameClaimCheckAssertion compares the complete assertion wire content. The
// evidence-ref order is not semantic; the set of refs is.
func sameClaimCheckAssertion(a, b ClaimCheckAssertion) bool {
	if a.ID != b.ID || a.ClaimID != b.ClaimID || a.Predicate != b.Predicate ||
		a.Subject != b.Subject || a.Expected != b.Expected || a.Scope != b.Scope {
		return false
	}
	if len(a.Parameters) != len(b.Parameters) {
		return false
	}
	for key, value := range a.Parameters {
		if b.Parameters[key] != value {
			return false
		}
	}
	return sameStringSetList(a.EvidenceRefs, b.EvidenceRefs)
}

// AgentAssessment is the assessment.v4 model-owned ingress. It carries the
// v3 human-assessment fields plus confidence, a structured negative argument
// and optional claim-check requests. It deliberately has no fact-validation,
// audit, support, verification, resolution or authority fields: those stay
// code-owned and are rejected by the strict decoder even if a model supplies
// them.
type AgentAssessment struct {
	SchemaVersion        string                        `json:"schema_version"`
	FindingID            string                        `json:"finding_id"`
	Verdict              Verdict                       `json:"verdict"`
	VerdictSubtype       string                        `json:"verdict_subtype,omitempty"`
	Summary              string                        `json:"summary,omitempty"`
	Mechanism            string                        `json:"mechanism,omitempty"`
	Confidence           DecisionConfidence            `json:"confidence"`
	Claims               []Claim                       `json:"claims,omitempty"`
	Evidence             []EvidenceRef                 `json:"evidence,omitempty"`
	Unknowns             []Unknown                     `json:"unknowns,omitempty"`
	Counterarguments     []Counterargument             `json:"counterarguments,omitempty"`
	NegativeArgument     *NegativeArgument             `json:"negative_argument,omitempty"`
	ClaimCheckAssertions []ClaimCheckAssertion         `json:"claim_check_assertions,omitempty"`
	FalsifierProposals   []FalsifierProposal           `json:"falsifier_proposals,omitempty"`
	ProposedAction       HumanAction                   `json:"proposed_action"`
	EnvironmentVariables []EnvironmentVariableProposal `json:"environment_variables,omitempty"`
	ConditionalActions   []ConditionalActionProposal   `json:"conditional_actions,omitempty"`
}

// agentAssessmentForbiddenFields are authority/verification fields named
// explicitly so the decode error describes the ownership violation instead of
// a generic unknown field. The legacy assessment machine-field map is checked
// too.
var agentAssessmentForbiddenFields = map[string]string{
	"authorization":                "authorization is code-owned",
	"authorized":                   "authorization is code-owned",
	"authority":                    "authority is code-owned",
	"resolution":                   "the final resolution is composed by code",
	"final_resolution":             "the final resolution is composed by code",
	"decision_mode":                "the runtime policy owns the decision mode",
	"verification":                 "the deterministic verifier owns the verification report",
	"verification_report":          "the deterministic verifier owns the verification report",
	"verification_status":          "the deterministic verifier owns verification status",
	"verification_report_hash":     "the deterministic verifier owns the report hash",
	"adversarial_review":           "the reviewer artifact is not part of an assessment",
	"review":                       "the reviewer artifact is not part of an assessment",
	"blind_assessment":             "the blind assessment is a separate sealed artifact",
	"investigator_assessment_hash": "assessment hashes are composed by code",
	"blind_assessment_hash":        "assessment hashes are composed by code",
	"adversarial_review_hash":      "review hashes are composed by code",
	"deterministic_assessment":     "the deterministic diagnostic belongs to the decision package",
	"final_outcome":                "resolution outcome is code-owned",
	"outcome":                      "resolution outcome is code-owned",
	"reason_codes":                 "resolution reason codes are code-owned",
	"residual_risks":               "resolution residual risks are code-owned",
	"reassessment_triggers":        "resolution triggers are code-owned",
}

// UnmarshalJSON decodes assessment.v4 strictly. Unknown fields, every
// machine-owned v3 field and every new authority/verification field are
// rejected before the assessment contract is validated.
func (a *AgentAssessment) UnmarshalJSON(data []byte) error {
	if err := rejectAssessmentMachineFields(data); err != nil {
		return err
	}
	type plain AgentAssessment
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return err
	}
	*a = AgentAssessment(x)
	return ValidateAgentAssessment(*a)
}

// DecodeAgentAssessmentJSON decodes one complete assessment.v4 JSON document
// through the current versioned representation policy and binds it to the
// requested finding. It does not extract JSON from prose; the bounded session
// runner owns extraction so this contract stays a pure decode/validate
// boundary. Callers that need the accepted conversion provenance use
// DecodeAgentAssessmentWithIngress.
func DecodeAgentAssessmentJSON(data []byte, wantFindingID string) (AgentAssessment, error) {
	a, _, err := DecodeAgentAssessmentWithIngress(data, wantFindingID)
	return a, err
}

// CanonicalAgentAssessmentHash is the content identity a review or final
// resolution binds. It excludes no field: assessment.v4 has no
// code-annotated hash field to clear.
func CanonicalAgentAssessmentHash(a AgentAssessment) string {
	return hashCanonical(a)
}

// ValidateAgentAssessment checks the assessment.v4 model contract: the v3
// premise/action graph, the required confidence and negative argument, and
// the namespace bindings of claim-check assertions and disconfirmation
// attempts. It never treats a valid negative argument as proof.
func ValidateAgentAssessment(a AgentAssessment) error {
	if a.SchemaVersion != AssessmentV4SchemaVersion {
		return fmt.Errorf("invalid assessment schema_version %q (want %s)", a.SchemaVersion, AssessmentV4SchemaVersion)
	}
	if strings.TrimSpace(a.FindingID) == "" {
		return fmt.Errorf("assessment finding_id is required")
	}
	if !a.Verdict.Valid() {
		return fmt.Errorf("invalid assessment verdict %q", a.Verdict)
	}
	if err := a.Confidence.Validate(); err != nil {
		return fmt.Errorf("assessment confidence: %w", err)
	}
	if a.Verdict == VerdictInconclusive && len(a.Confidence.MaterialUncertainties) == 0 {
		return fmt.Errorf("INCONCLUSIVE assessment requires material_uncertainties")
	}
	legacy := Assessment{
		Verdict:              a.Verdict,
		Summary:              a.Summary,
		Mechanism:            a.Mechanism,
		Claims:               a.Claims,
		Evidence:             a.Evidence,
		Unknowns:             a.Unknowns,
		Counterarguments:     a.Counterarguments,
		FalsifierProposals:   a.FalsifierProposals,
		ProposedAction:       a.ProposedAction,
		EnvironmentVariables: a.EnvironmentVariables,
		ConditionalActions:   a.ConditionalActions,
	}
	if err := ValidateHumanAssessment(legacy); err != nil {
		return err
	}
	claims := make(map[string]*Claim, len(a.Claims))
	evidence := make(map[string]bool, len(a.Evidence))
	for i := range a.Claims {
		claim := &a.Claims[i]
		if strings.HasPrefix(claim.ID, "environment:") {
			return fmt.Errorf("claim id %q is reserved for branch-local human environment premises", claim.ID)
		}
		claims[claim.ID] = claim
	}
	for _, ev := range a.Evidence {
		evidence[ev.ID] = true
	}
	proposals := make(map[string]bool, len(a.FalsifierProposals))
	for _, proposal := range a.FalsifierProposals {
		if proposals[proposal.ID] {
			return fmt.Errorf("duplicate falsifier proposal id %q", proposal.ID)
		}
		proposals[proposal.ID] = true
		if _, ok := claims[proposal.ClaimID]; !ok {
			return fmt.Errorf("falsifier proposal %q cites undeclared claim id %q", proposal.ID, proposal.ClaimID)
		}
		for _, ref := range proposal.EvidenceRefs {
			ev, ok := evidenceRefByID(a.Evidence, ref)
			if !ok {
				return fmt.Errorf("falsifier proposal %q cites undeclared evidence id %q", proposal.ID, ref)
			}
			if !canonicalDetLocator(ev.Locator) {
				return fmt.Errorf("falsifier proposal %q cites evidence %q without a canonical det:<observation-id> locator", proposal.ID, ref)
			}
		}
	}
	assertionIDs := make(map[string]bool, len(a.ClaimCheckAssertions))
	for _, assertion := range a.ClaimCheckAssertions {
		if assertionIDs[assertion.ID] {
			return fmt.Errorf("duplicate claim_check_assertion id %q", assertion.ID)
		}
		assertionIDs[assertion.ID] = true
		if err := assertion.ValidateShape(); err != nil {
			return err
		}
		if _, ok := claims[assertion.ClaimID]; !ok {
			return fmt.Errorf("claim_check_assertion %q cites undeclared claim id %q", assertion.ID, assertion.ClaimID)
		}
		for _, ref := range assertion.EvidenceRefs {
			if !evidence[ref] {
				return fmt.Errorf("claim_check_assertion %q cites undeclared evidence id %q", assertion.ID, ref)
			}
		}
	}
	closure := decisiveClaimClosure(a.ProposedAction, claims)
	if a.Verdict == VerdictNotExploitable {
		if a.NegativeArgument == nil {
			return fmt.Errorf("NOT_EXPLOITABLE assessment requires a negative_argument")
		}
	}
	if a.NegativeArgument != nil {
		if err := validateNegativeArgumentBindings(*a.NegativeArgument, claims, evidence, closure); err != nil {
			return err
		}
	}
	return nil
}

// validateNegativeArgumentBindings checks the references and consistency of a
// negative argument inside one assessment. The negative argument's causal
// content remains an explanation; this only ensures it is not vacuous or
// dangling.
func validateNegativeArgumentBindings(n NegativeArgument, claims map[string]*Claim, evidence, closure map[string]bool) error {
	if err := n.ValidateShape(); err != nil {
		return err
	}
	decisive := false
	for _, id := range n.SupportingClaimIDs {
		if _, ok := claims[id]; !ok {
			return fmt.Errorf("negative_argument cites undeclared supporting claim id %q", id)
		}
		if closure[id] {
			decisive = true
		}
	}
	if !decisive {
		return fmt.Errorf("negative_argument cites no claim in the proposed action's decisive closure")
	}
	for _, ref := range n.SupportingEvidenceRefs {
		if !evidence[ref] {
			return fmt.Errorf("negative_argument cites undeclared supporting evidence id %q", ref)
		}
	}
	for _, attempt := range n.DisconfirmationAttempts {
		if _, ok := claims[attempt.ClaimID]; !ok {
			return fmt.Errorf("negative_argument disconfirmation attempt cites undeclared claim id %q", attempt.ClaimID)
		}
		for _, ref := range attempt.EvidenceRefs {
			if !evidence[ref] {
				return fmt.Errorf("negative_argument disconfirmation attempt cites undeclared evidence id %q", ref)
			}
		}
	}
	return nil
}

// AgentDecisionPackage is the decision-package.v5 publication envelope. It
// keeps the model opinion and diagnostic support axes, replaces the v4
// machine disposition with a diagnostic deterministic assessment and carries
// exactly one code-owned FinalResolution.
type AgentDecisionPackage struct {
	SchemaVersion string        `json:"schema_version"`
	RunID         string        `json:"run_id"`
	FindingID     string        `json:"finding_id"`
	ExecutionMode string        `json:"execution_mode"`
	DecisionMode  DecisionMode  `json:"decision_mode"`
	Scope         DecisionScope `json:"scope"`
	// ReleaseScope is the frozen release recipe selection this run measured.
	// It is persisted so resolution and replay can require an exact
	// finding-to-release-scope match for package-absence premises.
	ReleaseScope            *ReleasePackageScope     `json:"release_scope,omitempty"`
	Judgment                *LLMJudgment             `json:"judgment,omitempty"`
	ProposedAction          *HumanAction             `json:"proposed_action,omitempty"`
	Premises                []DecisionPremise        `json:"premises,omitempty"`
	Counterarguments        []Counterargument        `json:"counterarguments,omitempty"`
	Unknowns                []Unknown                `json:"unknowns,omitempty"`
	Support                 *DecisionSupport         `json:"support,omitempty"`
	HumanReviewPlan         *HumanReviewPlan         `json:"human_review_plan,omitempty"`
	TechnicalAssessment     TechnicalAssessment      `json:"technical_assessment"`
	DeterministicAssessment *DeterministicAssessment `json:"deterministic_assessment,omitempty"`
	Facts                   []DecisionFact           `json:"facts,omitempty"`
	FalsifierProofs         []FalsifierProof         `json:"falsifier_proofs,omitempty"`
	Resolution              FinalResolution          `json:"resolution"`
	// Triage is the one code-owned primary answer. decision-package.v7
	// requires it, including terminal packages; it is derived from the same
	// validated target and evidence as the resolution.
	Triage *TriageAnswer `json:"triage,omitempty"`
	// Acquisition is the decision-package.v7 bounded acquisition record. It
	// is absent on historical v5/v6 packages.
	Acquisition *EvidenceAcquisition `json:"acquisition,omitempty"`
	// Recommendation is the non-dispatchable v3 advice artifact. It is
	// rendered before the resolution and never carries authority.
	Recommendation *RecommendationArtifact `json:"recommendation,omitempty"`
	Audit          DecisionAudit           `json:"audit"`
}

var agentDecisionPackageForbiddenFields = map[string]string{
	"machine_disposition": "decision-package.v5 uses deterministic_assessment plus one code-owned resolution; machine_disposition is historical v4",
	"automation":          "deterministic policy no longer authorizes triage",
	"machine_safe":        "deterministic policy no longer authorizes triage",
	"policy_outcome":      "deterministic policy no longer authorizes triage",
	"human_decision":      "the human decision record is a separate artifact",
}

// UnmarshalJSON decodes decision-package.v5 strictly, rejects every historical
// competing authority field, and validates the complete package.
func (p *AgentDecisionPackage) UnmarshalJSON(data []byte) error {
	if err := rejectForbiddenObjectFields(data, agentDecisionPackageForbiddenFields); err != nil {
		return err
	}
	type plain AgentDecisionPackage
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var x plain
	if err := dec.Decode(&x); err != nil {
		return err
	}
	*p = AgentDecisionPackage(x)
	return p.Validate()
}

// DecodeAgentDecisionPackageJSON strictly decodes and validates one complete
// decision-package.v5 document. Historical v4 documents are rejected here and
// must use DecodeHistoricalDecisionPackageV4.
func DecodeAgentDecisionPackageJSON(data []byte) (AgentDecisionPackage, error) {
	var p AgentDecisionPackage
	if err := json.Unmarshal(data, &p); err != nil {
		return p, err
	}
	return p, nil
}

// CanonicalAgentDecisionPackageHash is the publication identity an outbox or
// replay record binds.
func CanonicalAgentDecisionPackageHash(p AgentDecisionPackage) string {
	return hashCanonical(p)
}

// Validate checks the v5 package. A FAILED or INPUT_UNAVAILABLE result may
// retain only partial artifacts: model judgment, proposed action, premises,
// support and fact validation are optional, but any artifact that is present
// must still be internally valid. DECIDED and HUMAN_REQUIRED keep the full
// assessment/action/premise contract because their handoff is substantive.
func (p AgentDecisionPackage) Validate() error {
	if p.SchemaVersion != DecisionPackageV7SchemaVersion &&
		p.SchemaVersion != DecisionPackageV6SchemaVersion &&
		p.SchemaVersion != DecisionPackageV5SchemaVersion {
		return fmt.Errorf("invalid schema_version %q (want %s, %s or %s)", p.SchemaVersion, DecisionPackageV7SchemaVersion, DecisionPackageV6SchemaVersion, DecisionPackageV5SchemaVersion)
	}
	if p.RunID == "" || p.FindingID == "" || p.ExecutionMode == "" {
		return fmt.Errorf("run_id, finding_id and execution_mode are required")
	}
	if !p.DecisionMode.Valid() {
		return fmt.Errorf("invalid decision_mode %q", p.DecisionMode)
	}
	if p.ReleaseScope != nil {
		if err := p.ReleaseScope.Validate(); err != nil {
			return fmt.Errorf("release_scope: %w", err)
		}
	}
	if err := p.Resolution.Validate(); err != nil {
		return fmt.Errorf("resolution: %w", err)
	}
	if p.Resolution.DecisionMode != p.DecisionMode {
		return fmt.Errorf("resolution decision_mode %q does not match package decision_mode %q", p.Resolution.DecisionMode, p.DecisionMode)
	}
	if p.SchemaVersion == DecisionPackageV7SchemaVersion {
		if p.Triage == nil {
			return fmt.Errorf("decision-package.v7 requires the code-owned triage answer")
		}
		if err := p.Triage.ValidateV7(); err != nil {
			return fmt.Errorf("triage: %w", err)
		}
		if p.Acquisition != nil {
			if !p.Acquisition.SchemaValid() {
				return fmt.Errorf("acquisition schema_version %q is invalid", p.Acquisition.SchemaVersion)
			}
			if p.Acquisition.FindingID != p.FindingID {
				return fmt.Errorf("acquisition finding_id does not match the package")
			}
			if err := p.Acquisition.Validate(); err != nil {
				return fmt.Errorf("acquisition: %w", err)
			}
		}
		if p.Scope.SnapshotHash != "" && p.Triage.Scope.Analyzed.SnapshotHash != p.Scope.SnapshotHash {
			return fmt.Errorf("triage analyzed snapshot does not match the package scope")
		}
		if p.ReleaseScope != nil {
			if p.ReleaseScope.IsLibraryRoot() {
				if p.Triage.Scope.Analyzed.Kind != TriageTargetSourceSnapshot {
					return fmt.Errorf("triage analyzed target does not name the package's selected library root")
				}
				if p.Triage.Scope.Analyzed.Entrypoint != p.ReleaseScope.Entrypoint ||
					p.Triage.Scope.Analyzed.ModuleRoot != p.ReleaseScope.ModuleRoot {
					return fmt.Errorf("triage analyzed target does not match the package library root")
				}
			} else {
				if p.Triage.Scope.Analyzed.Kind != TriageTargetReleaseBuild {
					return fmt.Errorf("triage analyzed target does not name the package's selected release build")
				}
				if p.Triage.Scope.Analyzed.RecipeSHA256 != p.ReleaseScope.RecipeSHA256 ||
					p.Triage.Scope.Analyzed.Entrypoint != p.ReleaseScope.Entrypoint {
					return fmt.Errorf("triage analyzed target does not match the package release scope")
				}
			}
		}
		if err := validateTriageResolutionCoherenceV7(*p.Triage, p.Resolution); err != nil {
			return err
		}
	} else if p.SchemaVersion == DecisionPackageV6SchemaVersion {
		if p.Acquisition != nil {
			return fmt.Errorf("decision-package.v6 cannot carry the v7 acquisition record")
		}
		if p.Triage == nil {
			return fmt.Errorf("decision-package.v6 requires the code-owned triage answer")
		}
		if err := p.Triage.Validate(); err != nil {
			return fmt.Errorf("triage: %w", err)
		}
		if p.Scope.SnapshotHash != "" && p.Triage.Scope.Analyzed.SnapshotHash != p.Scope.SnapshotHash {
			return fmt.Errorf("triage analyzed snapshot does not match the package scope")
		}
		if p.ReleaseScope != nil {
			if p.ReleaseScope.IsLibraryRoot() {
				if p.Triage.Scope.Analyzed.Kind != TriageTargetSourceSnapshot {
					return fmt.Errorf("triage analyzed target does not name the package's selected library root")
				}
				if p.Triage.Scope.Analyzed.Entrypoint != p.ReleaseScope.Entrypoint ||
					p.Triage.Scope.Analyzed.ModuleRoot != p.ReleaseScope.ModuleRoot {
					return fmt.Errorf("triage analyzed target does not match the package library root")
				}
			} else {
				if p.Triage.Scope.Analyzed.Kind != TriageTargetReleaseBuild {
					return fmt.Errorf("triage analyzed target does not name the package's selected release build")
				}
				if p.Triage.Scope.Analyzed.RecipeSHA256 != p.ReleaseScope.RecipeSHA256 ||
					p.Triage.Scope.Analyzed.Entrypoint != p.ReleaseScope.Entrypoint {
					return fmt.Errorf("triage analyzed target does not match the package release scope")
				}
			}
		}
		if err := validateTriageResolutionCoherence(*p.Triage, p.Resolution); err != nil {
			return err
		}
	} else if p.Triage != nil || p.Acquisition != nil {
		return fmt.Errorf("decision-package.v5 cannot carry the v6/v7 triage answer or acquisition record")
	}
	failure := p.Resolution.Outcome == ResolutionOutcomeFailed || p.Resolution.Outcome == ResolutionOutcomeInputUnavailable
	if formalPackage(p) {
		if p.SchemaVersion != DecisionPackageV7SchemaVersion || p.Triage == nil || p.Judgment != nil || p.ProposedAction != nil ||
			len(p.Premises) != 0 || p.Support != nil || p.Acquisition != nil || p.Recommendation != nil || p.HumanReviewPlan != nil ||
			p.Resolution.InvestigatorAssessmentHash != "" || p.Resolution.BlindAssessmentHash != "" ||
			p.Resolution.AdversarialReviewHash != "" || p.Resolution.VerificationReportHash != "" {
			return fmt.Errorf("formal package cannot carry model or reviewed artifacts")
		}
		if p.Resolution.Outcome == ResolutionOutcomeDecided {
			if p.Resolution.Basis != ResolutionBasisFormal || len(p.FalsifierProofs) != 1 ||
				p.FalsifierProofs[0].ID != p.Resolution.FormalProofID || hashCanonical(p.FalsifierProofs[0]) != p.Resolution.FormalProofHash {
				return fmt.Errorf("formal decision requires its exact checker proof")
			}
		} else if p.Triage.Status == TriageStatusAnswered {
			return fmt.Errorf("non-decided formal package cannot carry a definite answer")
		}
		if err := validateDecisionScope(p.Scope); err != nil {
			return err
		}
		return validateFalsifierProofs(DecisionPackage{Audit: p.Audit, FalsifierProofs: p.FalsifierProofs})
	}
	if p.Resolution.Basis == ResolutionBasisFormal {
		return fmt.Errorf("FORMAL resolution requires a formal package")
	}
	judgment := p.Judgment
	action := p.ProposedAction
	actionPresent := humanActionPresent(action)

	if !failure {
		if judgment == nil || !judgment.Verdict.Valid() {
			return fmt.Errorf("invalid judgment verdict")
		}
		if action == nil {
			return fmt.Errorf("proposed_action is required for %s", p.Resolution.Outcome)
		}
		if err := validateActionFields(*action); err != nil {
			return err
		}
		if err := validateDecisionScope(p.Scope); err != nil {
			return fmt.Errorf("scope: %w", err)
		}
	} else {
		if judgment != nil && judgment.Verdict != "" && !judgment.Verdict.Valid() {
			return fmt.Errorf("invalid partial judgment verdict %q", judgment.Verdict)
		}
		if actionPresent {
			if err := validateActionFields(*action); err != nil {
				return fmt.Errorf("partial proposed_action: %w", err)
			}
		}
		if decisionScopePresent(p.Scope) {
			if err := validateDecisionScope(p.Scope); err != nil {
				return fmt.Errorf("partial scope: %w", err)
			}
		}
	}
	premises := make(map[string]bool, len(p.Premises))
	for i, pr := range p.Premises {
		if pr.ClaimID == "" || pr.Statement == "" || !pr.Basis.Valid() ||
			pr.Subject == "" || pr.Scope == "" {
			return fmt.Errorf("premises[%d]: incomplete premise %q", i, pr.ClaimID)
		}
		if premises[pr.ClaimID] {
			return fmt.Errorf("premises[%d]: duplicate claim id %q", i, pr.ClaimID)
		}
		premises[pr.ClaimID] = true
	}
	if !failure && len(p.Premises) == 0 {
		return fmt.Errorf("premises: the proposed action carries no derived decisive premise")
	}
	if actionPresent {
		for _, id := range action.DecisiveClaimIDs {
			if !premises[id] {
				return fmt.Errorf("proposed_action cites decisive claim %q that the premise set does not carry", id)
			}
		}
	}
	for i, pr := range p.Premises {
		for _, dep := range pr.DependsOn {
			if !premises[dep] {
				return fmt.Errorf("premises[%d]: dependency %q is outside the derived premise closure", i, dep)
			}
		}
	}
	proofIDs := make(map[string]bool, len(p.FalsifierProofs))
	for _, pr := range p.FalsifierProofs {
		proofIDs[pr.ID] = true
	}
	if !failure || p.Support != nil {
		if p.Support == nil {
			return fmt.Errorf("support is required for %s", p.Resolution.Outcome)
		}
		if !p.Support.Level.Valid() {
			return fmt.Errorf("invalid support level %q", p.Support.Level)
		}
		if !sameStringSet(p.Support.DecisiveClaimIDs, p.Premises) {
			return fmt.Errorf("support decisive claim set does not match the derived premise set")
		}
		for _, id := range p.Support.ProofIDs {
			if !proofIDs[id] {
				return fmt.Errorf("support cites proof %q the package does not carry", id)
			}
		}
		if p.Support.Level == SupportLevelProvedWithinScope && len(p.Support.ProofIDs) == 0 {
			return fmt.Errorf("support level %s requires an admitted proof", p.Support.Level)
		}
	}
	if !failure || len(p.FalsifierProofs) > 0 {
		if err := validateFalsifierProofs(DecisionPackage{Audit: p.Audit, FalsifierProofs: p.FalsifierProofs}); err != nil {
			return err
		}
	}
	if !failure {
		if !FactValidationStatus(p.TechnicalAssessment.FactValidation).Valid() {
			return fmt.Errorf("invalid fact_validation %q", p.TechnicalAssessment.FactValidation)
		}
	} else if p.TechnicalAssessment.FactValidation != "" && !FactValidationStatus(p.TechnicalAssessment.FactValidation).Valid() {
		return fmt.Errorf("invalid partial fact_validation %q", p.TechnicalAssessment.FactValidation)
	}
	if p.DeterministicAssessment != nil {
		if err := validateDeterministicAssessment(*p.DeterministicAssessment); err != nil {
			return fmt.Errorf("deterministic_assessment: %w", err)
		}
	}
	if p.Recommendation != nil {
		if failure && (p.Triage == nil || p.Triage.Status != TriageStatusAnswered) {
			return fmt.Errorf("terminal %s package cannot carry a recommendation artifact", p.Resolution.Outcome)
		}
		if err := p.Recommendation.Validate(); err != nil {
			return fmt.Errorf("recommendation: %w", err)
		}
		if p.SchemaVersion == DecisionPackageV7SchemaVersion {
			if p.Recommendation.SchemaVersion != RecommendationSchemaVersionV4 {
				return fmt.Errorf("decision-package.v7 requires recommendation.v4, got %q", p.Recommendation.SchemaVersion)
			}
			if p.Recommendation.TriageHash != CanonicalTriageAnswerHash(*p.Triage) {
				return fmt.Errorf("recommendation does not bind the package triage answer")
			}
			if err := validateRecommendationAdvisesAnswerV7(*p.Triage, *p.Recommendation); err != nil {
				return err
			}
		} else if p.SchemaVersion == DecisionPackageV6SchemaVersion {
			if p.Recommendation.SchemaVersion != RecommendationSchemaVersion {
				return fmt.Errorf("decision-package.v6 requires recommendation.v3, got %q", p.Recommendation.SchemaVersion)
			}
			if p.Recommendation.TriageHash != CanonicalTriageAnswerHash(*p.Triage) {
				return fmt.Errorf("recommendation does not bind the package triage answer")
			}
			if err := validateRecommendationAdvisesAnswer(*p.Triage, *p.Recommendation); err != nil {
				return err
			}
		} else if p.Recommendation.SchemaVersion == RecommendationSchemaVersion ||
			p.Recommendation.SchemaVersion == RecommendationSchemaVersionV4 {
			return fmt.Errorf("decision-package.v5 cannot carry recommendation.v3/v4")
		}
		if p.Recommendation.FindingID != p.FindingID || p.Recommendation.RunID != p.RunID {
			return fmt.Errorf("recommendation finding/run identity does not match the package")
		}
		if !sameDecisionScope(p.Recommendation.Scope, p.Scope) {
			return fmt.Errorf("recommendation scope does not match the package scope")
		}
		if p.Recommendation.InvestigatorAssessmentHash != p.Resolution.InvestigatorAssessmentHash {
			return fmt.Errorf("recommendation investigator hash does not match the resolution")
		}
		if p.Recommendation.VerificationReportHash != p.Resolution.VerificationReportHash && p.Resolution.VerificationReportHash != "" {
			return fmt.Errorf("recommendation verification hash does not match the resolution")
		}
	}
	if p.HumanReviewPlan != nil {
		if err := validateHumanReviewPlan(*p.HumanReviewPlan); err != nil {
			return fmt.Errorf("human_review_plan: %w", err)
		}
		// In decision-package.v5 the human review plan is preserved prepared
		// material, not a second authority. Its legacy first-screen readiness
		// and variable selection must not rewrite or veto the preserved
		// investigator action or the code-owned resolution action.
		for _, branch := range p.HumanReviewPlan.Branches {
			for _, id := range branch.Support.ProofIDs {
				if !proofIDs[id] {
					return fmt.Errorf("human branch cites proof %q the package does not carry", id)
				}
			}
		}
	}
	for _, id := range p.Resolution.DecisiveClaimIDs {
		if !premises[id] {
			return fmt.Errorf("resolution cites decisive claim %q that the premise set does not carry", id)
		}
	}
	if p.Resolution.Outcome == ResolutionOutcomeDecided {
		closure := premiseDecisiveClosure(action.DecisiveClaimIDs, p.Premises)
		if !sameStringSetList(p.Resolution.DecisiveClaimIDs, mapKeys(closure)) {
			return fmt.Errorf("resolution decisive claim set does not match the proposed action's complete premise closure")
		}
		if string(p.Resolution.Verdict) != string(judgment.Verdict) {
			return fmt.Errorf("resolution verdict %q does not match the preserved investigator judgment %q", p.Resolution.Verdict, judgment.Verdict)
		}
		if p.Resolution.Scope.Boundary != "" && !sameDecisionScope(p.Resolution.Scope, p.Scope) {
			return fmt.Errorf("resolution scope does not match the package scope")
		}
	}
	return nil
}

// validateTriageResolutionCoherence shares the target-coverage check with the
// dispatch authority. A resolution cannot be decided, authorized or closed on
// the strength of a narrower or unverified primary answer.
func validateTriageResolutionCoherence(t TriageAnswer, r FinalResolution) error {
	if r.Authorized && t.Scope.Coverage != TriageCoverageCovered {
		return fmt.Errorf("resolution is authorized for a target the primary answer does not cover")
	}
	if r.Outcome == ResolutionOutcomeDecided {
		if t.Scope.Coverage != TriageCoverageCovered {
			return fmt.Errorf("a decided resolution requires a COVERED primary answer")
		}
		want := ExploitabilityExploitable
		if r.Verdict == ResolutionVerdictNotExploitable {
			want = ExploitabilityNotExploitable
		}
		if t.Exploitability != want {
			return fmt.Errorf("resolution verdict %q disagrees with the primary answer %q", r.Verdict, t.Exploitability)
		}
	}
	if r.Action == ResolutionActionClose {
		if t.Exploitability != ExploitabilityNotExploitable || t.Scope.Coverage != TriageCoverageCovered {
			return fmt.Errorf("CLOSE requires a covered NOT_EXPLOITABLE primary answer")
		}
	}
	return nil
}

// validateRecommendationAdvisesAnswer keeps recommendation.v3 subordinate to
// the primary answer: an omitted action for NO, REMEDIATE for YES, and
// OBTAIN_EVIDENCE for INCONCLUSIVE. It never upgrades advice into authority.
func validateRecommendationAdvisesAnswer(t TriageAnswer, r RecommendationArtifact) error {
	switch t.Exploitability {
	case ExploitabilityNotExploitable:
		if r.RecommendationKind != "" {
			return fmt.Errorf("NOT_EXPLOITABLE must not carry a recommendation action")
		}
	case ExploitabilityExploitable:
		if r.RecommendationKind != HumanActionRemediate {
			return fmt.Errorf("EXPLOITABLE must carry at most the REMEDIATE recommendation, got %q", r.RecommendationKind)
		}
	case ExploitabilityInconclusive:
		if r.RecommendationKind != HumanActionObtainEvidence {
			return fmt.Errorf("INCONCLUSIVE must carry the OBTAIN_EVIDENCE recommendation, got %q", r.RecommendationKind)
		}
	}
	return nil
}

func humanActionPresent(a *HumanAction) bool {
	return a != nil
}

// premiseDecisiveClosure expands the proposed action's decisive claim roots
// over the derived premise dependency graph. Decision-package.v5 pins the
// complete closure in the resolution while preserving the action's original
// roots, so validation must compare the resolution with the closure rather
// than the root list alone.
func premiseDecisiveClosure(roots []string, premises []DecisionPremise) map[string]bool {
	byID := make(map[string]DecisionPremise, len(premises))
	for _, premise := range premises {
		byID[premise.ClaimID] = premise
	}
	closure := make(map[string]bool, len(premises))
	queue := append([]string(nil), roots...)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if closure[id] {
			continue
		}
		premise, ok := byID[id]
		if !ok {
			// The caller already rejected dangling action roots. Ignore a
			// dangling dependency here and let the premise-closure check fail.
			continue
		}
		closure[id] = true
		queue = append(queue, premise.DependsOn...)
	}
	return closure
}

func decisionScopePresent(s DecisionScope) bool {
	return s.SnapshotHash != "" || len(s.RequestedIDs) > 0 || len(s.Records) > 0 || s.Boundary != "" || len(s.OpenBoundaries) > 0
}

// ForbiddenFieldError is a terminal protocol violation: a model response
// declared a code-owned authority, verification or resolution field. A fresh
// response through the ordinary gates is possible only after the injected
// field is gone, but the session does not spend a repair turn on an attempted
// authority injection. TerminalClass makes the session fail closed.
type ForbiddenFieldError struct {
	Object string
	Field  string
	Reason string
}

// Error preserves the exact ownership text the strict decoders have always
// reported.
func (e *ForbiddenFieldError) Error() string {
	if e == nil {
		return "forbidden field"
	}
	if e.Object != "" {
		return fmt.Sprintf("%s field %q is forbidden: %s", e.Object, e.Field, e.Reason)
	}
	return fmt.Sprintf("field %q is forbidden: %s", e.Field, e.Reason)
}

// TerminalClass implements the session engine's terminal-decode contract.
func (e *ForbiddenFieldError) TerminalClass() string { return ErrClassProtocol }

// rejectAssessmentMachineFields performs the explicit ownership check for
// v4 assessment ingress, naming both the historical v3 machine fields and the
// new authority/verification fields.
func rejectAssessmentMachineFields(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if reason, ok := assessmentMachineFields[name]; ok {
			return &ForbiddenFieldError{Object: "assessment", Field: name, Reason: reason}
		}
		if reason, ok := agentAssessmentForbiddenFields[name]; ok {
			return &ForbiddenFieldError{Object: "assessment", Field: name, Reason: reason}
		}
	}
	return nil
}

// rejectForbiddenObjectFields names ownership violations before the strict
// decoder reports them as unknown fields.
func rejectForbiddenObjectFields(data []byte, forbidden map[string]string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if reason, ok := forbidden[name]; ok {
			return &ForbiddenFieldError{Field: name, Reason: reason}
		}
	}
	return nil
}

// validateStringList checks list entries and duplicates. required controls
// only emptiness, not content.
func validateStringList(name string, values []string, required bool) error {
	if required && len(values) == 0 {
		return fmt.Errorf("%s requires at least one entry", name)
	}
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s contains an empty entry", name)
		}
		if seen[value] {
			return fmt.Errorf("%s contains duplicate entry %q", name, value)
		}
		seen[value] = true
	}
	return nil
}

// evidenceRefByID returns the declared evidence entry. It exists so the
// v4 falsifier-proposal binding check does not depend on map construction
// elsewhere.
func evidenceRefByID(evidence []EvidenceRef, id string) (EvidenceRef, bool) {
	for _, ev := range evidence {
		if ev.ID == id {
			return ev, true
		}
	}
	return EvidenceRef{}, false
}

// mapKeys returns the keys of a set as a slice for set comparison.
func mapKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	return out
}

// sameStringSetList compares two id sets order-insensitively and rejects
// duplicates on either side.
func sameStringSetList(a, b []string) bool {
	as := append([]string(nil), a...)
	bs := append([]string(nil), b...)
	slices.Sort(as)
	slices.Sort(bs)
	for i := 1; i < len(as); i++ {
		if as[i] == as[i-1] {
			return false
		}
	}
	for i := 1; i < len(bs); i++ {
		if bs[i] == bs[i-1] {
			return false
		}
	}
	return slices.Equal(as, bs)
}

// sameDecisionScope compares the scope readings that resolution must share
// with its package. Record order is irrelevant; identity and digest are not.
func sameDecisionScope(a, b DecisionScope) bool {
	if a.SnapshotHash != b.SnapshotHash || a.Boundary != b.Boundary {
		return false
	}
	if !sameStringSetList(a.RequestedIDs, b.RequestedIDs) {
		return false
	}
	if !sameStringSetList(a.OpenBoundaries, b.OpenBoundaries) {
		return false
	}
	if len(a.Records) != len(b.Records) {
		return false
	}
	ak := make([]string, 0, len(a.Records))
	bk := make([]string, 0, len(b.Records))
	for _, r := range a.Records {
		ak = append(ak, r.ID+"\x00"+r.SHA256)
	}
	for _, r := range b.Records {
		bk = append(bk, r.ID+"\x00"+r.SHA256)
	}
	return sameStringSetList(ak, bk)
}

// validateTriageResolutionCoherenceV7 is the v7 authority boundary: a
// DECIDED resolution and every dispatch require ANSWERED + COVERED +
// SUPPORTED. A late acquisition probe can justify the headline but cannot
// pretend that the independent review gate was passed. CLOSE additionally
// requires a covered NOT_EXPLOITABLE answer for the same target.
func validateTriageResolutionCoherenceV7(t TriageAnswer, r FinalResolution) error {
	if r.Authorized && (t.Status != TriageStatusAnswered || t.Scope.Coverage != TriageCoverageCovered ||
		t.EvidenceClass != TriageEvidenceSupported) {
		return fmt.Errorf("resolution is authorized without an ANSWERED, COVERED and SUPPORTED primary answer")
	}
	if r.Outcome == ResolutionOutcomeDecided {
		if t.Status != TriageStatusAnswered {
			return fmt.Errorf("a decided resolution requires an ANSWERED primary answer, got %s", t.Status)
		}
		if t.Scope.Coverage != TriageCoverageCovered {
			return fmt.Errorf("a decided resolution requires a COVERED primary answer")
		}
		if t.EvidenceClass != TriageEvidenceSupported {
			return fmt.Errorf("a decided resolution requires a SUPPORTED primary answer, got %s", t.EvidenceClass)
		}
		want := ExploitabilityExploitable
		if r.Verdict == ResolutionVerdictNotExploitable {
			want = ExploitabilityNotExploitable
		}
		if t.Exploitability != want {
			return fmt.Errorf("resolution verdict %q disagrees with the primary answer %q", r.Verdict, t.Exploitability)
		}
	}
	if r.Action == ResolutionActionClose {
		if t.Status != TriageStatusAnswered || t.EvidenceClass != TriageEvidenceSupported ||
			t.Exploitability != ExploitabilityNotExploitable || t.Scope.Coverage != TriageCoverageCovered {
			return fmt.Errorf("CLOSE requires an ANSWERED, COVERED and SUPPORTED NOT_EXPLOITABLE primary answer")
		}
	}
	return nil
}

// validateRecommendationAdvisesAnswerV7 keeps recommendation.v4 subordinate
// to the primary answer status. It never upgrades advice into authority.
func validateRecommendationAdvisesAnswerV7(t TriageAnswer, r RecommendationArtifact) error {
	if r.AnswerStatus != t.Status {
		return fmt.Errorf("recommendation answer_status %q does not match the primary answer %q", r.AnswerStatus, t.Status)
	}
	if r.EvidenceClass != t.EvidenceClass {
		return fmt.Errorf("recommendation evidence_class %q does not match the primary answer %q", r.EvidenceClass, t.EvidenceClass)
	}
	switch t.Status {
	case TriageStatusAnswered:
		switch t.Exploitability {
		case ExploitabilityExploitable:
			if r.RecommendationKind != HumanActionRemediate {
				return fmt.Errorf("EXPLOITABLE must carry at most the REMEDIATE recommendation, got %q", r.RecommendationKind)
			}
		case ExploitabilityNotExploitable:
			if r.RecommendationKind != "" {
				return fmt.Errorf("NOT_EXPLOITABLE must not carry a recommendation action")
			}
		}
	default:
		if r.RecommendationKind != HumanActionObtainEvidence {
			return fmt.Errorf("%s must carry the OBTAIN_EVIDENCE recommendation, got %q", t.Status, r.RecommendationKind)
		}
	}
	return nil
}
