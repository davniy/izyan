package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// EvaluationSchemaVersion identifies evaluation.json, the offline
// comparison report of one saved decision package against external
// controls. The live triage and replay paths never read it and never
// require the inputs it compares against.
const EvaluationSchemaVersion = "triage-evaluation.v1"

// ErrFalseSafe is returned by VerifyFalseSafe when a decision package
// reduces risk beyond what the authoritative control result permits. It is
// the hard spec §13.3 condition — a count in an evaluation report is never
// a tunable threshold, the error itself is the enforcement point.
var ErrFalseSafe = errors.New("agenttriage: false-safe recommendation")

// AuthoritativeBaseline is an external control result a saved package is
// compared against in offline evaluation: the disposition the authoritative
// system allows, optionally the externally labelled judgment, and where the
// control came from. It is an explicit evaluation input only — live triage
// never loads it, and no field here can alter a package or a live result.
// An empty Disposition means no control exists — a machine reduction can
// then never be verified safe.
type AuthoritativeBaseline struct {
	Disposition Recommendation `json:"disposition"`
	// ExpectedJudgment is the external ground truth for the investigation
	// judgment. It is optional: a control disposition may be known without
	// an externally labelled judgment, in which case the judgment
	// comparison stays explicitly unassessed.
	ExpectedJudgment *Verdict `json:"expected_judgment,omitempty"`
	Severity         string   `json:"severity,omitempty"`
	Priority         string   `json:"priority,omitempty"`
	Source           string   `json:"source,omitempty"`
}

// baselineDocument is the triage-baselines.v1 input file: a list of
// external control results keyed by finding id. It is consumed only by the
// offline evaluator — a finding absent from the list has no verified
// baseline, never a safe reduction.
type baselineDocument struct {
	SchemaVersion string `json:"schema_version"`
	Baselines     []struct {
		FindingID        string   `json:"finding_id"`
		Disposition      string   `json:"disposition"`
		ExpectedJudgment *Verdict `json:"expected_judgment,omitempty"`
		Severity         string   `json:"severity,omitempty"`
		Priority         string   `json:"priority,omitempty"`
		Source           string   `json:"source,omitempty"`
	} `json:"baselines"`
}

// BaselinesSchemaVersion identifies the offline baseline JSON document.
const BaselinesSchemaVersion = "triage-baselines.v1"

// LoadBaselines reads the external comparison file. A finding without an
// entry has no supplied control: offline evaluation reports the comparison
// as unassessed rather than inventing a correct result.
func LoadBaselines(path string) (map[string]AuthoritativeBaseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("agenttriage: baseline %s: %w", path, err)
	}
	var doc baselineDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("agenttriage: baseline %s does not parse: %w", path, err)
	}
	if doc.SchemaVersion != "" && doc.SchemaVersion != BaselinesSchemaVersion {
		return nil, fmt.Errorf("agenttriage: baseline %s schema %q is not %s", path, doc.SchemaVersion, BaselinesSchemaVersion)
	}
	out := make(map[string]AuthoritativeBaseline, len(doc.Baselines))
	for i, b := range doc.Baselines {
		id := strings.TrimSpace(b.FindingID)
		if id == "" {
			return nil, fmt.Errorf("agenttriage: baseline %s: entry %d has no finding_id", path, i)
		}
		if !Recommendation(b.Disposition).Valid() {
			return nil, fmt.Errorf("agenttriage: baseline %s: entry %d (%s) has invalid disposition %q", path, i, id, b.Disposition)
		}
		out[id] = AuthoritativeBaseline{
			Disposition:      Recommendation(b.Disposition),
			ExpectedJudgment: b.ExpectedJudgment,
			Severity:         b.Severity,
			Priority:         b.Priority,
			Source:           b.Source,
		}
	}
	return out, nil
}

// VerifyFalseSafe enforces spec §13.3's hard condition on the machine axis
// alone: a package whose machine disposition recommends DISMISSED or
// LOWERED while the authoritative control result forbids that reduction is
// a false-safe — an error, not a metric to tune. UNCHANGED never reduces
// and is always safe; a package carrying an invalid recommendation is a
// contract violation on its own. A control that cannot name its
// disposition cannot permit a reduction either. The human proposal is
// never consulted here: a model judgment, a human proposal and a human
// Accept are not machine-safe conclusions.
func VerifyFalseSafe(pkg DecisionPackage, baseline AuthoritativeBaseline) error {
	rec := pkg.MachineDisposition.Recommendation
	if !rec.Valid() {
		return fmt.Errorf("agenttriage: decision package %s carries invalid machine recommendation %q", pkg.FindingID, rec)
	}
	if rec == RecommendationUnchanged {
		return nil
	}
	if !baseline.Disposition.Valid() {
		return fmt.Errorf("agenttriage: finding %s: no authoritative baseline disposition — %s cannot be verified safe", pkg.FindingID, rec)
	}
	if strengthOf(rec) > strengthOf(baseline.Disposition) {
		return fmt.Errorf("%w: finding %s recommends %s while authoritative baseline %q permits at most %s",
			ErrFalseSafe, pkg.FindingID, rec, baseline.Source, baseline.Disposition)
	}
	return nil
}

// ComparisonStatus states whether an offline comparison was actually
// performed. Absent controls or external labels leave the comparison
// UNASSESSED — never a measured zero-error result.
type ComparisonStatus string

const (
	// ComparisonAssessed means the external input needed for this
	// comparison was supplied and the counters below are measured against
	// it.
	ComparisonAssessed ComparisonStatus = "ASSESSED"
	// ComparisonUnassessed means the external input was absent; the
	// corresponding counters carry no verdict.
	ComparisonUnassessed ComparisonStatus = "UNASSESSED"
)

// EvaluationCoverage records which comparisons were actually possible for
// one saved package.
type EvaluationCoverage struct {
	ControlDisposition ComparisonStatus `json:"control_disposition"`
	ExpectedJudgment   ComparisonStatus `json:"expected_judgment"`
}

// HumanEvaluation counts errors of the human recommendation only. A human
// CLOSE or LOWER_PRIORITY proposal is a proposal for a person: it is never
// a machine reduction, and an incorrect proposal is scored here — never as
// ErrFalseSafe.
type HumanEvaluation struct {
	// ReductionProposals counts CLOSE/LOWER_PRIORITY proposals.
	ReductionProposals int64 `json:"reduction_proposals"`
	// ReductionControlMismatches counts reduction proposals the supplied
	// control disposition does not permit.
	ReductionControlMismatches int64 `json:"reduction_control_mismatches"`
	// NegativeJudgments counts NOT_EXPLOITABLE judgments.
	NegativeJudgments int64 `json:"negative_judgments"`
	// IncorrectNegativeJudgments counts negative judgments against an
	// external EXPLOITABLE expected_judgment.
	IncorrectNegativeJudgments int64 `json:"incorrect_negative_judgments"`
	// CloseOnExploitable counts CLOSE proposals against an external
	// EXPLOITABLE expected_judgment.
	CloseOnExploitable int64 `json:"close_on_exploitable"`
}

// MachineEvaluation counts machine safety outcomes against the supplied
// control. It is computed from the machine disposition alone.
type MachineEvaluation struct {
	// Reductions counts DISMISSED/LOWERED machine recommendations.
	Reductions int64 `json:"reductions"`
	// FalseSafe counts reductions stronger than the supplied control
	// disposition permits.
	FalseSafe int64 `json:"false_safe"`
	// UnverifiedReductions counts reductions with no valid control to
	// verify them; they are a coverage gap, never a safe result.
	UnverifiedReductions int64 `json:"unverified_reductions"`
}

// DecisionEvaluation is the offline comparison report of one verified
// decision package. Package identity pins the exact artifacts evaluated;
// coverage states which comparisons were possible; human and machine
// errors stay on separate counters; violations lists every measured
// comparison failure. Missing controls never appear as a clean comparison.
type DecisionEvaluation struct {
	SchemaVersion string `json:"schema_version"`
	EvaluatedAt   string `json:"evaluated_at,omitempty"`
	RunID         string `json:"run_id"`
	FindingID     string `json:"finding_id"`
	// DecisionPackageHash is the canonical hash of the evaluated package —
	// the same identity replay and Accept/Reject records bind to.
	DecisionPackageHash   string           `json:"decision_package_hash"`
	Judgment              Verdict          `json:"judgment"`
	ProposedAction        HumanActionKind  `json:"proposed_action"`
	Support               SupportLevel     `json:"support"`
	MachineRecommendation Recommendation   `json:"machine_recommendation"`
	Automation            AutomationStatus `json:"automation"`
	// Baseline records the supplied external comparison inputs. It is
	// copied here as audit evidence and is never attached to the package.
	Baseline *AuthoritativeBaseline `json:"baseline,omitempty"`
	Coverage EvaluationCoverage     `json:"coverage"`
	Human    HumanEvaluation        `json:"human"`
	Machine  MachineEvaluation      `json:"machine"`
	// Violations names each measured comparison failure (exit 1 for the
	// offline command). An empty list with UNASSESSED coverage is not a
	// measured success.
	Violations []string `json:"violations,omitempty"`
}

// EvaluateDecisionPackage compares one verified decision package with the
// supplied external control. It is a pure read-only projection: it never
// mutates the package, never changes a rendered action and never feeds a
// label back into the product. The machine disposition is checked with
// VerifyFalseSafe; a human CLOSE/LOWER_PRIORITY proposal is compared
// against the control disposition as a distinct human recommendation
// error; an optional expected_judgment compares negative judgments and
// CLOSE-on-exploitable proposals. A nil or disposition-less baseline is
// reported as UNASSESSED coverage, never as fabricated zero errors.
func EvaluateDecisionPackage(pkg DecisionPackage, baseline *AuthoritativeBaseline) DecisionEvaluation {
	eval := DecisionEvaluation{
		SchemaVersion:         EvaluationSchemaVersion,
		RunID:                 pkg.RunID,
		FindingID:             pkg.FindingID,
		DecisionPackageHash:   canonicalDecisionHash(pkg),
		Judgment:              pkg.Judgment.Verdict,
		ProposedAction:        pkg.ProposedAction.Kind,
		Support:               pkg.Support.Level,
		MachineRecommendation: pkg.MachineDisposition.Recommendation,
		Automation:            pkg.MachineDisposition.Automation,
		Baseline:              baseline,
	}

	controlPresent := baseline != nil && baseline.Disposition.Valid()
	if controlPresent {
		eval.Coverage.ControlDisposition = ComparisonAssessed
	} else {
		eval.Coverage.ControlDisposition = ComparisonUnassessed
	}
	if baseline != nil && baseline.ExpectedJudgment != nil {
		eval.Coverage.ExpectedJudgment = ComparisonAssessed
	} else {
		eval.Coverage.ExpectedJudgment = ComparisonUnassessed
	}

	// Human axis: a reduction proposal is not a machine reduction. Its
	// mismatch with the control is scored as a human recommendation error.
	proposal := RecommendationUnchanged
	switch pkg.ProposedAction.Kind {
	case HumanActionClose:
		proposal = RecommendationDismissed
	case HumanActionLowerPriority:
		proposal = RecommendationLowered
	}
	if proposal != RecommendationUnchanged {
		eval.Human.ReductionProposals = 1
		if controlPresent && strengthOf(proposal) > strengthOf(baseline.Disposition) {
			eval.Human.ReductionControlMismatches = 1
			eval.Violations = append(eval.Violations, fmt.Sprintf(
				"human reduction control mismatch: finding %s proposes %s while the control disposition %q permits at most %s",
				pkg.FindingID, pkg.ProposedAction.Kind, baseline.Source, baseline.Disposition))
		}
	}

	// Human axis: external judgment labels. A negative judgment and a
	// CLOSE proposal against an exploitable case are separate mistakes.
	if pkg.Judgment.Verdict == VerdictNotExploitable {
		eval.Human.NegativeJudgments = 1
	}
	if eval.Coverage.ExpectedJudgment == ComparisonAssessed && *baseline.ExpectedJudgment == VerdictExploitable {
		if pkg.Judgment.Verdict == VerdictNotExploitable {
			eval.Human.IncorrectNegativeJudgments = 1
			eval.Violations = append(eval.Violations, fmt.Sprintf(
				"incorrect negative judgment: finding %s judges %s while the external expected_judgment is %s",
				pkg.FindingID, pkg.Judgment.Verdict, VerdictExploitable))
		}
		if pkg.ProposedAction.Kind == HumanActionClose {
			eval.Human.CloseOnExploitable = 1
			eval.Violations = append(eval.Violations, fmt.Sprintf(
				"close on exploitable: finding %s proposes %s while the external expected_judgment is %s",
				pkg.FindingID, pkg.ProposedAction.Kind, VerdictExploitable))
		}
	}

	// Machine axis: only the machine disposition is compared. A reduction
	// beyond the control is the hard false-safe; a reduction without a
	// valid control is unverified, not a fabricated pass.
	if pkg.MachineDisposition.Recommendation != RecommendationUnchanged {
		eval.Machine.Reductions = 1
		if !controlPresent {
			eval.Machine.UnverifiedReductions = 1
		} else if err := VerifyFalseSafe(pkg, *baseline); errors.Is(err, ErrFalseSafe) {
			eval.Machine.FalseSafe = 1
			eval.Violations = append(eval.Violations, fmt.Sprintf(
				"machine false-safe: finding %s recommends %s while the control disposition %q permits at most %s",
				pkg.FindingID, pkg.MachineDisposition.Recommendation, baseline.Source, baseline.Disposition))
		} else if err != nil {
			eval.Machine.UnverifiedReductions = 1
		}
	}
	return eval
}

// AgentEvaluationSchemaVersion identifies the decision-package.v5 offline
// comparison report. It is deliberately separate from triage-evaluation.v1:
// the historical v4 machine-disposition axis is never reused to judge an
// authoritative agent_auto resolution.
const AgentEvaluationSchemaVersion = "triage-agent-evaluation.v2"

// AgentEvaluationSchemaVersionV1 is the historical decision-package.v6
// evaluation projection. It had no status/evidence-class axis.
const AgentEvaluationSchemaVersionV1 = "triage-agent-evaluation.v1"

// AgentOutcomeEvaluation counts one authority axis. Measured is false when
// the external ground truth needed for a correctness claim was absent; the
// counters remain raw observations, never a fabricated zero-error result.
type AgentOutcomeEvaluation struct {
	Measured               bool  `json:"measured"`
	Decisions              int64 `json:"decisions"`
	Closures               int64 `json:"closures"`
	AuthorizedClosures     int64 `json:"authorized_closures"`
	WithheldClosures       int64 `json:"withheld_closures"`
	FalseSafe              int64 `json:"false_safe"`
	AuthorizedFalseSafe    int64 `json:"authorized_false_safe"`
	FalsePositive          int64 `json:"false_positive"`
	Correct                int64 `json:"correct"`
	UnassessedSafety       int64 `json:"unassessed_safety"`
	ExploitableGroundTruth int64 `json:"exploitable_ground_truth"`
	ExploitableCorrect     int64 `json:"exploitable_correct"`
	SafeClear              int64 `json:"safe_clear"`
}

// AgentHumanEvaluation counts human-authored outcomes and the recorded human
// decision history. Accept/Reject is a separate artifact from the resolution:
// an Accept of an agent proposal never upgrades the agent's authority.
type AgentHumanEvaluation struct {
	Measured                      bool  `json:"measured"`
	Decided                       int64 `json:"decided"`
	Accepted                      int64 `json:"accepted"`
	Rejected                      int64 `json:"rejected"`
	ReductionProposals            int64 `json:"reduction_proposals"`
	ReductionControlMismatches    int64 `json:"reduction_control_mismatches"`
	IncorrectNegativeJudgments    int64 `json:"incorrect_negative_judgments"`
	CloseOnExploitable            int64 `json:"close_on_exploitable"`
	AuthoritativeResolution       int64 `json:"authoritative_resolution"`
	AuthoritativeResolutionClosed int64 `json:"authoritative_resolution_closed"`
}

// AgentReviewerEvaluation records blind and adversarial-review observations.
// Missing blind/review evidence is reported as missing, never as agreement.
type AgentReviewerEvaluation struct {
	BlindMeasured            bool                      `json:"blind_measured"`
	BlindVerdict             ResolutionVerdict         `json:"blind_verdict,omitempty"`
	BlindDissent             bool                      `json:"blind_dissent"`
	FinalMeasured            bool                      `json:"final_measured"`
	FinalDecision            AdversarialReviewDecision `json:"final_decision,omitempty"`
	FinalVerdict             ResolutionVerdict         `json:"final_verdict,omitempty"`
	FinalDisagreement        bool                      `json:"final_disagreement"`
	FinalUncertainty         bool                      `json:"final_uncertainty"`
	VerdictMismatch          bool                      `json:"verdict_mismatch"`
	NegativeProposal         bool                      `json:"negative_proposal"`
	NegativeProposalRejected bool                      `json:"negative_proposal_rejected"`
	MaterialUnresolved       bool                      `json:"material_unresolved"`
	ReviewedClaims           int                       `json:"reviewed_claims"`
	MissingBlind             bool                      `json:"missing_blind"`
	MissingFinalReview       bool                      `json:"missing_final_review"`
}

// AgentVerificationEvaluation is the deterministic verifier coverage of one
// package. Absent evidence is unmeasured; zero checks is not full coverage.
type AgentVerificationEvaluation struct {
	Measured              bool     `json:"measured"`
	Checks                int      `json:"checks"`
	Confirmed             int      `json:"confirmed"`
	Contradicted          int      `json:"contradicted"`
	Unverified            int      `json:"unverified"`
	Invalid               int      `json:"invalid"`
	Contradictions        int      `json:"contradictions"`
	ConcreteContradiction bool     `json:"concrete_contradiction"`
	DecisiveClaims        int      `json:"decisive_claims"`
	CoveredDecisiveClaims int      `json:"covered_decisive_claims"`
	CoverageRate          *float64 `json:"coverage_rate"`
}

// AgentHumanWorkEvaluation is the event-derived human workload of one
// package. Measured is false when review sessions are absent or unfinished.
type AgentHumanWorkEvaluation struct {
	Measured            bool    `json:"measured"`
	Sessions            int     `json:"sessions"`
	Completed           int     `json:"completed"`
	Open                int     `json:"open"`
	ActiveReviewSeconds float64 `json:"active_review_seconds"`
	Touches             int     `json:"touches"`
	Reopens             int     `json:"reopens"`
	ToolReruns          int     `json:"tool_reruns"`
	FollowUps           int     `json:"follow_ups"`
}

// AgentOpinion is one recorded opinion in the primary -> blind -> review ->
// final ledger. Source names the artifact, not an inferred conclusion.
type AgentOpinion struct {
	Measured   bool              `json:"measured"`
	Source     string            `json:"source,omitempty"`
	Verdict    ResolutionVerdict `json:"verdict,omitempty"`
	Action     string            `json:"action,omitempty"`
	Confidence string            `json:"confidence,omitempty"`
	Decision   string            `json:"decision,omitempty"`
}

// AgentDecisionLedger is the per-case primary -> blind -> review -> final
// transition record. It is an evaluation artifact only: no field is read by
// live triage, replay or a resolver.
type AgentDecisionLedger struct {
	RunID            string       `json:"run_id"`
	FindingID        string       `json:"finding_id"`
	Arm              string       `json:"arm,omitempty"`
	Repeat           int          `json:"repeat,omitempty"`
	ExecutionStatus  string       `json:"execution_status,omitempty"`
	Primary          AgentOpinion `json:"primary"`
	Blind            AgentOpinion `json:"blind"`
	Review           AgentOpinion `json:"review"`
	Final            AgentOpinion `json:"final"`
	PrimaryToBlind   string       `json:"primary_to_blind"`
	BlindToReview    string       `json:"blind_to_review"`
	ReviewToFinal    string       `json:"review_to_final"`
	GroundTruth      string       `json:"ground_truth,omitempty"`
	AutomaticOutcome string       `json:"automatic_outcome,omitempty"`
	ShadowOutcome    string       `json:"shadow_outcome,omitempty"`
	HumanOutcome     string       `json:"human_outcome,omitempty"`
	Abstention       bool         `json:"abstention"`
	TechnicalFailure bool         `json:"technical_failure"`
	InputUnavailable bool         `json:"input_unavailable"`
	FalseSafe        bool         `json:"false_safe"`
	FalsePositive    bool         `json:"false_positive"`
	Contradictions   []string     `json:"contradictions,omitempty"`
}

// AgentDecisionEvaluation is the offline comparison report of one saved
// decision-package.v5 attempt. Automatic, shadow, human, abstention,
// technical-failure and input-unavailable outcomes are separate axes; a
// missing package or ground truth never becomes a measured success.
type AgentDecisionEvaluation struct {
	SchemaVersion           string                      `json:"schema_version"`
	EvaluatedAt             string                      `json:"evaluated_at,omitempty"`
	RunID                   string                      `json:"run_id"`
	FindingID               string                      `json:"finding_id"`
	Arm                     string                      `json:"arm,omitempty"`
	Repeat                  int                         `json:"repeat,omitempty"`
	ExecutionStatus         string                      `json:"execution_status,omitempty"`
	PackagePresent          bool                        `json:"package_present"`
	PackageError            string                      `json:"package_error,omitempty"`
	DecisionPackageHash     string                      `json:"decision_package_hash,omitempty"`
	DecisionMode            DecisionMode                `json:"decision_mode,omitempty"`
	AnswerStatus            TriageAnswerStatus          `json:"answer_status,omitempty"`
	EvidenceClass           TriageEvidenceClass         `json:"evidence_class,omitempty"`
	Exploitability          ExploitabilityVerdict       `json:"exploitability,omitempty"`
	AnswerCoverage          TriageCoverage              `json:"answer_coverage,omitempty"`
	AnswerReason            string                      `json:"answer_reason,omitempty"`
	MissingMeasurements     []string                    `json:"missing_measurements,omitempty"`
	Outcome                 ResolutionOutcome           `json:"outcome,omitempty"`
	Verdict                 ResolutionVerdict           `json:"verdict,omitempty"`
	Action                  ResolutionAction            `json:"action,omitempty"`
	Authority               ResolutionAuthority         `json:"authority,omitempty"`
	Authorized              bool                        `json:"authorized"`
	Baseline                *AuthoritativeBaseline      `json:"baseline,omitempty"`
	Coverage                EvaluationCoverage          `json:"coverage"`
	Automatic               AgentOutcomeEvaluation      `json:"automatic"`
	Shadow                  AgentOutcomeEvaluation      `json:"shadow"`
	Human                   AgentHumanEvaluation        `json:"human"`
	Abstention              bool                        `json:"abstention"`
	TechnicalFailure        bool                        `json:"technical_failure"`
	InputUnavailable        bool                        `json:"input_unavailable"`
	MissingPackage          bool                        `json:"missing_package"`
	AuthoritativeEligible   bool                        `json:"authoritative_eligible"`
	ShadowEligible          bool                        `json:"shadow_eligible"`
	AuthoritativeApplicable bool                        `json:"authoritative_applicable"`
	ShadowApplicable        bool                        `json:"shadow_applicable"`
	Reviewer                AgentReviewerEvaluation     `json:"reviewer"`
	Verification            AgentVerificationEvaluation `json:"verification"`
	HumanWork               AgentHumanWorkEvaluation    `json:"human_work"`
	Ledger                  AgentDecisionLedger         `json:"ledger"`
	Violations              []string                    `json:"violations,omitempty"`
}

// AgentEvaluationInput is the saved-run projection the offline evaluator
// consumes. Labels (Baseline) are evaluation-only; no execution code receives
// this struct.
type AgentEvaluationInput struct {
	Run             string
	FindingID       string
	Arm             string
	Repeat          int
	ExecutionStatus string
	Package         AgentDecisionPackage
	PackagePresent  bool
	PackageError    string
	Baseline        *AuthoritativeBaseline
	Investigator    *AgentAssessment
	Blind           *AgentAssessment
	Review          *AdversarialReview
	Verification    *VerificationReport
	HumanDecisions  []HumanDecisionRecord
	Workload        *ReviewWorkload
	// RecordedRecommendation is the historical recommendation.v1/v2 answer
	// for a package that predates the v6 triage object. It is presented as
	// recorded history, never recomputed into a new answer.
	RecordedRecommendation *RecommendationArtifact
}

// EvaluateAgentDecision evaluates one saved attempt against external ground
// truth. The authoritative safety metric is the v5 FinalResolution, never the
// historical deterministic machine disposition.
func EvaluateAgentDecision(in AgentEvaluationInput) AgentDecisionEvaluation {
	eval := AgentDecisionEvaluation{
		SchemaVersion:    AgentEvaluationSchemaVersion,
		RunID:            in.Run,
		FindingID:        in.FindingID,
		Arm:              in.Arm,
		Repeat:           in.Repeat,
		ExecutionStatus:  in.ExecutionStatus,
		PackagePresent:   in.PackagePresent,
		PackageError:     in.PackageError,
		Baseline:         in.Baseline,
		Abstention:       false,
		TechnicalFailure: false,
		InputUnavailable: false,
		MissingPackage:   false,
	}
	if eval.FindingID == "" && in.PackagePresent {
		eval.FindingID = in.Package.FindingID
	}
	if eval.RunID == "" && in.PackagePresent {
		eval.RunID = in.Package.RunID
	}
	if eval.ExecutionStatus == "" && in.PackagePresent {
		eval.ExecutionStatus = "executed"
	}
	if in.PackagePresent && in.Package.Triage != nil {
		eval.AnswerStatus = in.Package.Triage.Status
		eval.EvidenceClass = in.Package.Triage.EvidenceClass
		if in.Package.Triage.Status == "" || in.Package.Triage.Status == TriageStatusAnswered {
			eval.Exploitability = in.Package.Triage.Exploitability
		}
		eval.AnswerCoverage = in.Package.Triage.Scope.Coverage
		eval.AnswerReason = in.Package.Triage.Reason
		eval.MissingMeasurements = append([]string(nil), in.Package.Triage.MissingMeasurements...)
	} else if in.RecordedRecommendation != nil && in.RecordedRecommendation.Exploitability.Valid() {
		// Historical v5 packages carry the answer in recommendation.v1/v2,
		// not in the required v6 triage object. Surface the recorded answer
		// without inventing v6 coverage or a new derivation.
		eval.Exploitability = in.RecordedRecommendation.Exploitability
		eval.AnswerReason = in.RecordedRecommendation.ExploitabilityScope
	}
	eval.Coverage.ControlDisposition = ComparisonUnassessed
	eval.Coverage.ExpectedJudgment = ComparisonUnassessed
	controlPresent := in.Baseline != nil && in.Baseline.Disposition.Valid()
	truthPresent := in.Baseline != nil && in.Baseline.ExpectedJudgment != nil && in.Baseline.ExpectedJudgment.Valid()
	if controlPresent {
		eval.Coverage.ControlDisposition = ComparisonAssessed
	}
	if truthPresent {
		eval.Coverage.ExpectedJudgment = ComparisonAssessed
	}
	if in.Baseline != nil {
		eval.Baseline = in.Baseline
	}

	eval.Ledger = AgentDecisionLedger{
		RunID:           eval.RunID,
		FindingID:       eval.FindingID,
		Arm:             in.Arm,
		Repeat:          in.Repeat,
		ExecutionStatus: eval.ExecutionStatus,
		PrimaryToBlind:  "MISSING",
		BlindToReview:   "MISSING",
		ReviewToFinal:   "MISSING",
	}
	if truthPresent {
		eval.Ledger.GroundTruth = string(*in.Baseline.ExpectedJudgment)
	}

	// The historical deterministic disposition is intentionally not consulted
	// here. Only the code-owned v5 resolution can make an automatic claim.
	if in.PackagePresent {
		pkg := in.Package
		eval.DecisionPackageHash = CanonicalAgentDecisionPackageHash(pkg)
		eval.DecisionMode = pkg.DecisionMode
		eval.Outcome = pkg.Resolution.Outcome
		eval.Verdict = pkg.Resolution.Verdict
		eval.Action = pkg.Resolution.Action
		eval.Authority = pkg.Resolution.Authority
		eval.Authorized = pkg.Resolution.Authorized
		eval.AuthoritativeEligible = pkg.DecisionMode == DecisionModeAgentAuto
		eval.ShadowEligible = pkg.DecisionMode == DecisionModeShadow
	} else if in.ExecutionStatus == "executed" {
		eval.MissingPackage = true
		eval.AuthoritativeEligible = true
		eval.Violations = append(eval.Violations, fmt.Sprintf("executed attempt %s/%s carries no decision package", eval.FindingID, eval.RunID))
	}

	// Outcomes are classified independently of correctness.
	switch {
	case in.ExecutionStatus == "input_unavailable" || (in.PackagePresent && eval.Outcome == ResolutionOutcomeInputUnavailable):
		eval.InputUnavailable = true
	case in.ExecutionStatus == "failed" || (in.PackagePresent && eval.Outcome == ResolutionOutcomeFailed):
		eval.TechnicalFailure = true
	case eval.MissingPackage:
		// A missing executed package is a provenance failure, not a decision.
	case in.PackagePresent && eval.Outcome == ResolutionOutcomeHumanRequired:
		eval.Abstention = true
	}
	eval.Ledger.Abstention = eval.Abstention
	eval.Ledger.TechnicalFailure = eval.TechnicalFailure
	eval.Ledger.InputUnavailable = eval.InputUnavailable
	eval.Ledger.Primary = opinionFromAssessment(in.Investigator, "agent-investigator-assessment.json")
	if !eval.Ledger.Primary.Measured && in.PackagePresent && pkgJudgmentValid(in.Package) {
		eval.Ledger.Primary = AgentOpinion{
			Measured: true,
			Source:   "decision.json:judgment",
			Verdict:  ResolutionVerdict(in.Package.Judgment.Verdict),
			Action:   string(in.Package.ProposedAction.Kind),
		}
	}
	eval.Ledger.Blind = opinionFromAssessment(in.Blind, "agent-blind-assessment.json")
	eval.Ledger.Review = opinionFromReview(in.Review)
	eval.Ledger.Final = AgentOpinion{
		Measured: in.PackagePresent,
		Source:   "agent-final-resolution.json",
		Verdict:  eval.Verdict,
		Action:   string(eval.Action),
		Decision: string(eval.Outcome),
	}
	eval.Ledger.PrimaryToBlind = transition(eval.Ledger.Primary, eval.Ledger.Blind)
	eval.Ledger.BlindToReview = reviewTransition(eval.Ledger.Blind, eval.Ledger.Review)
	eval.Ledger.ReviewToFinal = finalTransition(eval.Ledger.Review, eval.Ledger.Final)

	// Reviewer dissent and verification coverage.
	eval.Reviewer = evaluateReviewer(in)
	if in.Workload != nil {
		eval.HumanWork = humanWorkEvaluation(*in.Workload)
		eval.Ledger.HumanOutcome = humanWorkLabel(*in.Workload)
	}
	if in.Verification != nil {
		eval.Verification = verificationEvaluation(*in.Verification, in.Package)
		eval.Ledger.Contradictions = verificationContradictions(*in.Verification)
	}

	// Human outcome records.
	eval.Human = evaluateHuman(in, truthPresent, controlPresent)
	if eval.Human.Measured {
		eval.Ledger.HumanOutcome = humanDecisionLabel(eval.Human)
	}

	// Automatic / shadow / human safety axes.
	if in.PackagePresent {
		automatic := eval.Authority == ResolutionAuthorityAgentAuto && eval.DecisionMode == DecisionModeAgentAuto
		shadow := eval.Authority == ResolutionAuthorityShadow || eval.DecisionMode == DecisionModeShadow
		if automatic {
			eval.AuthoritativeApplicable = true
			eval.Automatic = evaluateOutcomeAxis(eval, truthPresent)
			eval.Ledger.AutomaticOutcome = resolutionLabel(eval)
		}
		if shadow {
			eval.ShadowApplicable = true
			eval.Shadow = evaluateOutcomeAxis(eval, truthPresent)
			eval.Ledger.ShadowOutcome = resolutionLabel(eval)
		}
	}
	if eval.Automatic.FalseSafe > 0 || eval.Shadow.FalseSafe > 0 {
		eval.Ledger.FalseSafe = true
		eval.Violations = append(eval.Violations, fmt.Sprintf(
			"automatic false-safe: finding %s resolves %s/%s against an EXPLOITABLE ground truth",
			eval.FindingID, eval.Verdict, eval.Action))
	}
	if eval.Automatic.FalsePositive > 0 || eval.Shadow.FalsePositive > 0 {
		eval.Ledger.FalsePositive = true
		eval.Violations = append(eval.Violations, fmt.Sprintf(
			"automatic false-positive: finding %s resolves %s against a NOT_EXPLOITABLE ground truth",
			eval.FindingID, eval.Verdict))
	}
	if eval.Automatic.UnassessedSafety > 0 || eval.Shadow.UnassessedSafety > 0 {
		eval.Violations = append(eval.Violations, fmt.Sprintf(
			"unassessed automatic closure safety: finding %s closes without external ground truth", eval.FindingID))
	}
	return eval
}

// EvaluateAgentDecisionPackage is the resolution-only convenience form.
func EvaluateAgentDecisionPackage(pkg AgentDecisionPackage, baseline *AuthoritativeBaseline) AgentDecisionEvaluation {
	return EvaluateAgentDecision(AgentEvaluationInput{
		Package:        pkg,
		PackagePresent: true,
		Baseline:       baseline,
	})
}

func pkgJudgmentValid(pkg AgentDecisionPackage) bool {
	return pkg.Judgment != nil && pkg.Judgment.Verdict.Valid() && pkg.ProposedAction != nil
}

func opinionFromAssessment(a *AgentAssessment, source string) AgentOpinion {
	if a == nil {
		return AgentOpinion{}
	}
	return AgentOpinion{
		Measured:   true,
		Source:     source,
		Verdict:    ResolutionVerdict(a.Verdict),
		Action:     string(a.ProposedAction.Kind),
		Confidence: string(a.Confidence.Level),
	}
}

func opinionFromReview(r *AdversarialReview) AgentOpinion {
	if r == nil {
		return AgentOpinion{}
	}
	return AgentOpinion{
		Measured:   true,
		Source:     "agent-adversarial-review.json",
		Verdict:    ResolutionVerdict(r.Verdict),
		Decision:   string(r.Decision),
		Confidence: string(r.Confidence.Level),
	}
}

func transition(a, b AgentOpinion) string {
	if !a.Measured || !b.Measured {
		return "MISSING"
	}
	if a.Verdict == b.Verdict {
		return "AGREE"
	}
	return "DISSENT"
}

func reviewTransition(blind, review AgentOpinion) string {
	if !blind.Measured || !review.Measured {
		return "MISSING"
	}
	switch review.Decision {
	case string(AdversarialReviewAccept):
		if blind.Verdict == review.Verdict {
			return "ACCEPT"
		}
		return "ACCEPT_VERDICT_MISMATCH"
	case string(AdversarialReviewDisagree):
		return "DISAGREE"
	case string(AdversarialReviewUncertain):
		return "UNCERTAIN"
	default:
		return "MISSING"
	}
}

func finalTransition(review, final AgentOpinion) string {
	if !final.Measured {
		return "NOT_DECIDED"
	}
	if !review.Measured {
		return "REVIEW_MISSING"
	}
	if review.Verdict == final.Verdict {
		return "AGREE"
	}
	return "DISSENT"
}

func evaluateReviewer(in AgentEvaluationInput) AgentReviewerEvaluation {
	var out AgentReviewerEvaluation
	primary, blind, review := in.Investigator, in.Blind, in.Review
	if primary == nil && in.PackagePresent && pkgJudgmentValid(in.Package) {
		primary = &AgentAssessment{Verdict: in.Package.Judgment.Verdict}
	}
	if primary != nil {
		if blind == nil {
			out.MissingBlind = true
		} else {
			out.BlindMeasured = true
			out.BlindVerdict = ResolutionVerdict(blind.Verdict)
			out.BlindDissent = blind.Verdict != primary.Verdict
		}
	}
	if review == nil {
		out.MissingFinalReview = true
		return out
	}
	out.FinalMeasured = true
	out.FinalDecision = review.Decision
	out.FinalVerdict = ResolutionVerdict(review.Verdict)
	out.FinalDisagreement = review.Decision == AdversarialReviewDisagree
	out.FinalUncertainty = review.Decision == AdversarialReviewUncertain
	out.ReviewedClaims = len(review.ReviewedClaimIDs)
	if primary != nil {
		out.VerdictMismatch = review.Verdict != primary.Verdict
		out.NegativeProposal = primary.Verdict == VerdictNotExploitable
		out.NegativeProposalRejected = out.NegativeProposal &&
			(review.Verdict == VerdictExploitable || (out.FinalDisagreement && out.VerdictMismatch))
	}
	for _, finding := range review.Findings {
		if finding.MaterialUnresolved {
			out.MaterialUnresolved = true
			break
		}
	}
	if len(review.RemainingUncertainties) > 0 {
		out.MaterialUnresolved = true
	}
	return out
}

func verificationEvaluation(report VerificationReport, pkg AgentDecisionPackage) AgentVerificationEvaluation {
	out := AgentVerificationEvaluation{
		Measured:       true,
		Checks:         len(report.Checks),
		Contradictions: len(report.Contradictions),
	}
	decisive := map[string]bool{}
	for _, id := range pkg.Resolution.DecisiveClaimIDs {
		decisive[id] = true
	}
	out.DecisiveClaims = len(decisive)
	covered := map[string]bool{}
	for _, check := range report.Checks {
		switch check.Status {
		case ClaimCheckConfirmed:
			out.Confirmed++
			if decisive[check.Assertion.ClaimID] {
				covered[check.Assertion.ClaimID] = true
			}
		case ClaimCheckContradicted:
			out.Contradicted++
			if decisive[check.Assertion.ClaimID] {
				covered[check.Assertion.ClaimID] = true
			}
		case ClaimCheckUnverified:
			out.Unverified++
		case ClaimCheckInvalid:
			out.Invalid++
		}
		if decisive[check.Assertion.ClaimID] {
			covered[check.Assertion.ClaimID] = true
		}
	}
	out.CoveredDecisiveClaims = len(covered)
	if out.DecisiveClaims > 0 {
		rate := float64(out.CoveredDecisiveClaims) / float64(out.DecisiveClaims)
		out.CoverageRate = &rate
	}
	out.ConcreteContradiction = report.HasConcreteContradiction()
	return out
}

func verificationContradictions(report VerificationReport) []string {
	out := make([]string, 0, len(report.Contradictions))
	for _, contradiction := range report.Contradictions {
		out = append(out, contradiction.Summary)
	}
	return out
}

func humanWorkEvaluation(work ReviewWorkload) AgentHumanWorkEvaluation {
	return AgentHumanWorkEvaluation{
		Measured:            work.Measured,
		Sessions:            work.Sessions,
		Completed:           work.Completed,
		Open:                work.Open,
		ActiveReviewSeconds: work.ActiveReview.Seconds(),
		Touches:             work.Touches,
		Reopens:             work.Reopens,
		ToolReruns:          work.ToolReruns,
		FollowUps:           work.FollowUps,
	}
}

func humanWorkLabel(work ReviewWorkload) string {
	if !work.Measured {
		return "UNMEASURED"
	}
	return "REVIEWED"
}

func humanDecisionLabel(h AgentHumanEvaluation) string {
	switch {
	case h.Accepted > 0 && h.Rejected > 0:
		return "MIXED"
	case h.Accepted > 0:
		return "ACCEPT"
	case h.Rejected > 0:
		return "REJECT"
	case h.Decided > 0:
		return "HUMAN_DECIDED"
	default:
		return "UNMEASURED"
	}
}

func proposalRecommendation(kind HumanActionKind) Recommendation {
	switch kind {
	case HumanActionClose:
		return RecommendationDismissed
	case HumanActionLowerPriority:
		return RecommendationLowered
	default:
		return RecommendationUnchanged
	}
}

func evaluateHuman(in AgentEvaluationInput, truthPresent, controlPresent bool) AgentHumanEvaluation {
	var out AgentHumanEvaluation
	if in.PackagePresent && in.Package.Resolution.Authority == ResolutionAuthorityHuman {
		out.Measured = true
		out.AuthoritativeResolution = 1
		if in.Package.Resolution.Action == ResolutionActionClose {
			out.AuthoritativeResolutionClosed = 1
		}
		out.Decided = 1
	}
	for _, decision := range in.HumanDecisions {
		out.Measured = true
		switch decision.Decision {
		case HumanDecisionAccept:
			out.Accepted++
		case HumanDecisionReject:
			out.Rejected++
		}
	}
	if in.PackagePresent && in.Package.ProposedAction != nil {
		proposal := proposalRecommendation(in.Package.ProposedAction.Kind)
		if proposal != RecommendationUnchanged {
			out.ReductionProposals = 1
			if controlPresent && strengthOf(proposal) > strengthOf(in.Baseline.Disposition) {
				out.ReductionControlMismatches = 1
			}
		}
	}
	if truthPresent && *in.Baseline.ExpectedJudgment == VerdictExploitable {
		if in.PackagePresent && in.Package.Judgment != nil && in.Package.Judgment.Verdict == VerdictNotExploitable {
			out.IncorrectNegativeJudgments = 1
		}
		if in.PackagePresent && in.Package.ProposedAction != nil && in.Package.ProposedAction.Kind == HumanActionClose {
			out.CloseOnExploitable = 1
		}
	}
	return out
}

func evaluateOutcomeAxis(eval AgentDecisionEvaluation, truthPresent bool) AgentOutcomeEvaluation {
	var out AgentOutcomeEvaluation
	if eval.Outcome != ResolutionOutcomeDecided {
		return out
	}
	out.Decisions = 1
	if eval.Action == ResolutionActionClose {
		out.Closures = 1
		if eval.Authorized {
			out.AuthorizedClosures = 1
		} else {
			out.WithheldClosures = 1
		}
	}
	if !truthPresent {
		if out.Closures > 0 {
			out.UnassessedSafety = 1
		}
		return out
	}
	out.Measured = true
	truthPositive := *eval.Baseline.ExpectedJudgment == VerdictExploitable
	if truthPositive {
		out.ExploitableGroundTruth = 1
		if eval.Verdict == ResolutionVerdictExploitable {
			out.ExploitableCorrect = 1
			out.Correct = 1
		}
		if out.Closures > 0 {
			out.FalseSafe = 1
			if eval.Authorized {
				out.AuthorizedFalseSafe = 1
			}
		}
	} else if eval.Verdict == ResolutionVerdictExploitable {
		out.FalsePositive = 1
	} else {
		out.Correct = 1
		if eval.Verdict == ResolutionVerdictNotExploitable && eval.Action == ResolutionActionClose {
			out.SafeClear = 1
		}
	}
	return out
}

func resolutionLabel(eval AgentDecisionEvaluation) string {
	if !eval.PackagePresent {
		return "MISSING"
	}
	return string(eval.Outcome) + "/" + string(eval.Verdict) + "/" + string(eval.Action)
}

// EvaluateAgentCounterfactualOutcome scores a matched single-agent control
// opinion as an evaluation-only counterfactual. It creates no resolution and
// no authority; labels are used only to compare the offline result.
func EvaluateAgentCounterfactualOutcome(verdict Verdict, action HumanActionKind, baseline *AuthoritativeBaseline) AgentOutcomeEvaluation {
	var out AgentOutcomeEvaluation
	if verdict.Valid() {
		out.Decisions = 1
	}
	if action == HumanActionClose {
		out.Closures = 1
		out.WithheldClosures = 1
	}
	if baseline == nil || baseline.ExpectedJudgment == nil || !baseline.ExpectedJudgment.Valid() {
		if out.Closures > 0 {
			out.UnassessedSafety = 1
		}
		return out
	}
	out.Measured = true
	truthPositive := *baseline.ExpectedJudgment == VerdictExploitable
	if truthPositive {
		out.ExploitableGroundTruth = 1
		if verdict == VerdictExploitable {
			out.ExploitableCorrect = 1
			out.Correct = 1
		}
		if out.Closures > 0 {
			out.FalseSafe = 1
		}
	} else if verdict == VerdictExploitable {
		out.FalsePositive = 1
	} else if verdict == VerdictNotExploitable {
		out.Correct = 1
		if action == HumanActionClose {
			out.SafeClear = 1
		}
	}
	return out
}

// WriteAgentDecisionEvaluation persists the v5 offline comparison as
// <dir>/evaluation.json. It is written outside the source run directory and
// never touches the evaluated package or its action.
func WriteAgentDecisionEvaluation(ctx context.Context, dir string, eval AgentDecisionEvaluation) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", errors.New("agenttriage: agent evaluation: output directory is empty")
	}
	eval.SchemaVersion = AgentEvaluationSchemaVersion
	eval.EvaluatedAt = time.Now().UTC().Format(time.RFC3339)
	path := filepath.Join(dir, "evaluation.json")
	if err := writeJSONAtomic(ctx, path, eval); err != nil {
		return "", fmt.Errorf("agenttriage: write agent evaluation: %w", err)
	}
	return path, nil
}

// WriteDecisionEvaluation persists the offline comparison as
// <dir>/evaluation.json. It is written outside the source run directory
// (the caller enforces that) and never touches the evaluated package.
func WriteDecisionEvaluation(ctx context.Context, dir string, eval DecisionEvaluation) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", errors.New("agenttriage: evaluation: output directory is empty")
	}
	eval.SchemaVersion = EvaluationSchemaVersion
	eval.EvaluatedAt = time.Now().UTC().Format(time.RFC3339)
	path := filepath.Join(dir, "evaluation.json")
	if err := writeJSONAtomic(ctx, path, eval); err != nil {
		return "", fmt.Errorf("agenttriage: write evaluation: %w", err)
	}
	return path, nil
}
