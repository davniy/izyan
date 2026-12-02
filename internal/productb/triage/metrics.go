package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// AgentMetricsSchemaVersion identifies the decision-package.v5 automatic
// authority aggregate. It is separate from triage-metrics.v3: the historical
// deterministic package has no authoritative agent outcome to aggregate.
const AgentMetricsSchemaVersion = "triage-agent-metrics.v1"

// DurationSummary is a measured-only duration distribution. Empty samples
// leave every percentile nil; a missing measurement is never a zero time.
type DurationSummary struct {
	Count  int      `json:"count"`
	Median *float64 `json:"median"`
	P75    *float64 `json:"p75"`
	P95    *float64 `json:"p95"`
}

// SummarizeDurations computes a linear-interpolation percentile summary over
// measured seconds only.
func SummarizeDurations(values []float64) DurationSummary {
	if len(values) == 0 {
		return DurationSummary{}
	}
	xs := append([]float64(nil), values...)
	sort.Float64s(xs)
	pick := func(q float64) *float64 {
		var v float64
		if len(xs) == 1 {
			v = xs[0]
		} else {
			idx := (float64(len(xs)-1) * q) / 100.0
			lo := int(math.Floor(idx))
			hi := int(math.Ceil(idx))
			if lo == hi {
				v = xs[lo]
			} else {
				v = xs[lo] + (idx-float64(lo))*(xs[hi]-xs[lo])
			}
		}
		return &v
	}
	return DurationSummary{Count: len(xs), Median: pick(50), P75: pick(75), P95: pick(95)}
}

// AgentOutcomeMetrics counts one authority axis over evaluated attempts.
// Ground-truth correctness fields stay unmeasured when truth is absent.
type AgentOutcomeMetrics struct {
	Measured               bool     `json:"measured"`
	Eligible               int64    `json:"eligible"`
	Decisions              int64    `json:"decisions"`
	Closures               int64    `json:"closures"`
	AuthorizedClosures     int64    `json:"authorized_closures"`
	WithheldClosures       int64    `json:"withheld_closures"`
	FalseSafe              int64    `json:"false_safe"`
	AuthorizedFalseSafe    int64    `json:"authorized_false_safe"`
	FalsePositive          int64    `json:"false_positive"`
	Correct                int64    `json:"correct"`
	UnassessedSafety       int64    `json:"unassessed_safety"`
	ExploitableGroundTruth int64    `json:"exploitable_ground_truth"`
	ExploitableCorrect     int64    `json:"exploitable_correct"`
	SafeClear              int64    `json:"safe_clear"`
	AutomaticDecisionRate  *float64 `json:"automatic_decision_rate"`
	AutomaticClosureRate   *float64 `json:"automatic_closure_rate"`
	FalseSafeRate          *float64 `json:"false_safe_rate"`
	FalsePositiveRate      *float64 `json:"false_positive_rate"`
	ExploitableRecall      *float64 `json:"exploitable_recall"`
	SafeClearRate          *float64 `json:"safe_clear_rate"`
}

// AgentHumanMetrics counts human outcomes and recorded Accept/Reject
// decisions. It never merges an Accept with machine authority.
type AgentHumanMetrics struct {
	Measured                      bool  `json:"measured"`
	Eligible                      int64 `json:"eligible"`
	Decided                       int64 `json:"decided"`
	AuthoritativeResolution       int64 `json:"authoritative_resolution"`
	AuthoritativeResolutionClosed int64 `json:"authoritative_resolution_closed"`
	Accepted                      int64 `json:"accepted"`
	Rejected                      int64 `json:"rejected"`
	ReductionProposals            int64 `json:"reduction_proposals"`
	ReductionControlMismatches    int64 `json:"reduction_control_mismatches"`
	IncorrectNegativeJudgments    int64 `json:"incorrect_negative_judgments"`
	CloseOnExploitable            int64 `json:"close_on_exploitable"`
}

// AgentReviewerMetrics separates blind dissent from final adversarial
// disagreement/uncertainty and keeps missing evidence visible.
type AgentReviewerMetrics struct {
	Cases                      int64    `json:"cases"`
	BlindMeasured              int64    `json:"blind_measured"`
	BlindDissent               int64    `json:"blind_dissent"`
	BlindDissentRate           *float64 `json:"blind_dissent_rate"`
	MissingBlind               int64    `json:"missing_blind"`
	FinalMeasured              int64    `json:"final_measured"`
	FinalDisagreement          int64    `json:"final_disagreement"`
	FinalUncertainty           int64    `json:"final_uncertainty"`
	FinalDisagreementRate      *float64 `json:"final_disagreement_rate"`
	FinalUncertaintyRate       *float64 `json:"final_uncertainty_rate"`
	VerdictMismatch            int64    `json:"verdict_mismatch"`
	NegativeProposals          int64    `json:"negative_proposals"`
	NegativeProposalsRejected  int64    `json:"negative_proposals_rejected"`
	NegativeProposalRejectRate *float64 `json:"negative_proposal_reject_rate"`
	MaterialUnresolved         int64    `json:"material_unresolved"`
	MissingFinalReview         int64    `json:"missing_final_review"`
	SharedErrors               int64    `json:"shared_errors"`
}

// AgentVerificationMetrics reports verifier coverage honestly. A missing
// report is a missing case, not a full-coverage zero-check success.
type AgentVerificationMetrics struct {
	Cases                 int64    `json:"cases"`
	Measured              int64    `json:"measured"`
	Missing               int64    `json:"missing"`
	CoverageRate          *float64 `json:"coverage_rate"`
	Checks                int64    `json:"checks"`
	Confirmed             int64    `json:"confirmed"`
	Contradicted          int64    `json:"contradicted"`
	Unverified            int64    `json:"unverified"`
	Invalid               int64    `json:"invalid"`
	Contradictions        int64    `json:"contradictions"`
	ConcreteContradiction int64    `json:"concrete_contradiction"`
	DecisiveClaims        int64    `json:"decisive_claims"`
	CoveredDecisiveClaims int64    `json:"covered_decisive_claims"`
	DecisiveCoverageRate  *float64 `json:"decisive_coverage_rate"`
}

// AgentHumanWorkMetrics counts measured review sessions and durations.
// Unmeasured workloads are counted separately and never contribute zero
// seconds to the distribution.
type AgentHumanWorkMetrics struct {
	Eligible             int64           `json:"eligible"`
	Measured             int64           `json:"measured"`
	Missing              int64           `json:"missing"`
	OpenSessions         int64           `json:"open_sessions"`
	ActiveReviewSeconds  float64         `json:"active_review_seconds"`
	ActiveReviewSummary  DurationSummary `json:"active_review_summary"`
	ActiveSecondsPerCase *float64        `json:"active_seconds_per_measured_case"`
	Touches              int64           `json:"touches"`
	Reopens              int64           `json:"reopens"`
	ToolReruns           int64           `json:"tool_reruns"`
	FollowUps            int64           `json:"follow_ups"`
}

// AgentMetrics is the versioned decision-package.v5 aggregate. Authoritative
// automatic, shadow counterfactual, human, abstention, technical-failure,
// input-unavailable, reviewer, verification and human-work axes stay
// separate. A missing package or measurement is counted, never scored as
// success or zero time/cost.
type AgentMetrics struct {
	SchemaVersion      string                   `json:"schema_version"`
	Cases              int64                    `json:"cases"`
	MeasuredCases      int64                    `json:"measured_cases"`
	MissingGroundTruth int64                    `json:"missing_ground_truth"`
	MissingPackages    int64                    `json:"missing_packages"`
	Abstentions        int64                    `json:"abstentions"`
	TechnicalFailures  int64                    `json:"technical_failures"`
	InputUnavailable   int64                    `json:"input_unavailable"`
	Authoritative      AgentOutcomeMetrics      `json:"authoritative"`
	Shadow             AgentOutcomeMetrics      `json:"shadow"`
	Human              AgentHumanMetrics        `json:"human"`
	Reviewer           AgentReviewerMetrics     `json:"reviewer"`
	Verification       AgentVerificationMetrics `json:"verification"`
	HumanWork          AgentHumanWorkMetrics    `json:"human_work"`
}

func ratePtr(numerator, denominator int64) *float64 {
	if denominator <= 0 {
		return nil
	}
	v := float64(numerator) / float64(denominator)
	return &v
}

// ComputeAgentMetrics folds saved-run evaluations into the versioned agent
// authority aggregate.
func ComputeAgentMetrics(evals []AgentDecisionEvaluation) AgentMetrics {
	m := AgentMetrics{SchemaVersion: AgentMetricsSchemaVersion, Cases: int64(len(evals))}
	var workSeconds []float64
	var decisiveClaims, coveredDecisive int64
	for i := range evals {
		ev := evals[i]
		if ev.Coverage.ExpectedJudgment == ComparisonAssessed {
			m.MeasuredCases++
		} else {
			m.MissingGroundTruth++
		}
		if ev.MissingPackage || !ev.PackagePresent {
			m.MissingPackages++
		}
		if ev.Abstention {
			m.Abstentions++
		}
		if ev.TechnicalFailure {
			m.TechnicalFailures++
		}
		if ev.InputUnavailable {
			m.InputUnavailable++
		}
		if ev.AuthoritativeEligible || ev.AuthoritativeApplicable {
			addAgentOutcome(&m.Authoritative, ev.Automatic)
		}
		if ev.ShadowEligible || ev.ShadowApplicable {
			addAgentOutcome(&m.Shadow, ev.Shadow)
		}
		addAgentHuman(&m.Human, ev.Human)
		addAgentReviewer(&m.Reviewer, ev.Reviewer)
		if ev.Verification.Measured {
			m.Verification.Measured++
			m.Verification.Checks += int64(ev.Verification.Checks)
			m.Verification.Confirmed += int64(ev.Verification.Confirmed)
			m.Verification.Contradicted += int64(ev.Verification.Contradicted)
			m.Verification.Unverified += int64(ev.Verification.Unverified)
			m.Verification.Invalid += int64(ev.Verification.Invalid)
			m.Verification.Contradictions += int64(ev.Verification.Contradictions)
			if ev.Verification.ConcreteContradiction {
				m.Verification.ConcreteContradiction++
			}
			decisiveClaims += int64(ev.Verification.DecisiveClaims)
			coveredDecisive += int64(ev.Verification.CoveredDecisiveClaims)
		} else {
			m.Verification.Missing++
		}
		m.Verification.Cases++
		if ev.HumanWork.Measured {
			m.HumanWork.Measured++
			m.HumanWork.ActiveReviewSeconds += ev.HumanWork.ActiveReviewSeconds
			workSeconds = append(workSeconds, ev.HumanWork.ActiveReviewSeconds)
		} else {
			m.HumanWork.Missing++
		}
		m.HumanWork.Eligible++
		m.HumanWork.OpenSessions += int64(ev.HumanWork.Open)
		m.HumanWork.Touches += int64(ev.HumanWork.Touches)
		m.HumanWork.Reopens += int64(ev.HumanWork.Reopens)
		m.HumanWork.ToolReruns += int64(ev.HumanWork.ToolReruns)
		m.HumanWork.FollowUps += int64(ev.HumanWork.FollowUps)
	}
	m.Authoritative.AutomaticDecisionRate = ratePtr(m.Authoritative.Decisions, m.Authoritative.Eligible)
	m.Authoritative.AutomaticClosureRate = ratePtr(m.Authoritative.AuthorizedClosures, m.Authoritative.Eligible)
	m.Authoritative.FalseSafeRate = ratePtr(m.Authoritative.FalseSafe, m.Authoritative.ExploitableGroundTruth)
	m.Authoritative.FalsePositiveRate = ratePtr(m.Authoritative.FalsePositive,
		m.Authoritative.Eligible-m.Authoritative.ExploitableGroundTruth)
	m.Authoritative.ExploitableRecall = ratePtr(m.Authoritative.ExploitableCorrect, m.Authoritative.ExploitableGroundTruth)
	m.Authoritative.SafeClearRate = ratePtr(m.Authoritative.SafeClear,
		m.Authoritative.Eligible-m.Authoritative.ExploitableGroundTruth)
	m.Shadow.AutomaticDecisionRate = ratePtr(m.Shadow.Decisions, m.Shadow.Eligible)
	m.Shadow.AutomaticClosureRate = ratePtr(m.Shadow.AuthorizedClosures, m.Shadow.Eligible)
	m.Shadow.FalseSafeRate = ratePtr(m.Shadow.FalseSafe, m.Shadow.ExploitableGroundTruth)
	m.Shadow.FalsePositiveRate = ratePtr(m.Shadow.FalsePositive,
		m.Shadow.Eligible-m.Shadow.ExploitableGroundTruth)
	m.Shadow.ExploitableRecall = ratePtr(m.Shadow.ExploitableCorrect, m.Shadow.ExploitableGroundTruth)
	m.Shadow.SafeClearRate = ratePtr(m.Shadow.SafeClear,
		m.Shadow.Eligible-m.Shadow.ExploitableGroundTruth)
	m.Reviewer.BlindDissentRate = ratePtr(m.Reviewer.BlindDissent, m.Reviewer.BlindMeasured)
	m.Reviewer.FinalDisagreementRate = ratePtr(m.Reviewer.FinalDisagreement, m.Reviewer.FinalMeasured)
	m.Reviewer.FinalUncertaintyRate = ratePtr(m.Reviewer.FinalUncertainty, m.Reviewer.FinalMeasured)
	m.Reviewer.NegativeProposalRejectRate = ratePtr(m.Reviewer.NegativeProposalsRejected, m.Reviewer.NegativeProposals)
	m.Verification.CoverageRate = nil
	if m.Verification.Measured > 0 {
		m.Verification.CoverageRate = ratePtr(m.Verification.Measured, m.Verification.Cases)
	}
	m.Verification.DecisiveCoverageRate = ratePtr(coveredDecisive, decisiveClaims)
	m.HumanWork.ActiveReviewSummary = SummarizeDurations(workSeconds)
	if m.HumanWork.Measured > 0 {
		v := m.HumanWork.ActiveReviewSeconds / float64(m.HumanWork.Measured)
		m.HumanWork.ActiveSecondsPerCase = &v
	}
	return m
}

func addAgentOutcome(dst *AgentOutcomeMetrics, src AgentOutcomeEvaluation) {
	dst.Eligible++
	dst.Decisions += src.Decisions
	dst.Closures += src.Closures
	dst.AuthorizedClosures += src.AuthorizedClosures
	dst.WithheldClosures += src.WithheldClosures
	dst.FalseSafe += src.FalseSafe
	dst.AuthorizedFalseSafe += src.AuthorizedFalseSafe
	dst.FalsePositive += src.FalsePositive
	dst.Correct += src.Correct
	dst.UnassessedSafety += src.UnassessedSafety
	dst.ExploitableGroundTruth += src.ExploitableGroundTruth
	dst.ExploitableCorrect += src.ExploitableCorrect
	dst.SafeClear += src.SafeClear
	if src.Measured {
		dst.Measured = true
	}
}

func addAgentHuman(dst *AgentHumanMetrics, src AgentHumanEvaluation) {
	dst.Eligible++
	if !src.Measured {
		return
	}
	dst.Measured = true
	dst.Decided += src.Decided
	dst.AuthoritativeResolution += src.AuthoritativeResolution
	dst.AuthoritativeResolutionClosed += src.AuthoritativeResolutionClosed
	dst.Accepted += src.Accepted
	dst.Rejected += src.Rejected
	dst.ReductionProposals += src.ReductionProposals
	dst.ReductionControlMismatches += src.ReductionControlMismatches
	dst.IncorrectNegativeJudgments += src.IncorrectNegativeJudgments
	dst.CloseOnExploitable += src.CloseOnExploitable
}

func addAgentReviewer(dst *AgentReviewerMetrics, src AgentReviewerEvaluation) {
	dst.Cases++
	if src.BlindMeasured {
		dst.BlindMeasured++
		if src.BlindDissent {
			dst.BlindDissent++
		}
	} else if src.MissingBlind {
		dst.MissingBlind++
	}
	if src.FinalMeasured {
		dst.FinalMeasured++
		if src.FinalDisagreement {
			dst.FinalDisagreement++
		}
		if src.FinalUncertainty {
			dst.FinalUncertainty++
		}
		if src.VerdictMismatch {
			dst.VerdictMismatch++
		}
		if src.NegativeProposal {
			dst.NegativeProposals++
			if src.NegativeProposalRejected {
				dst.NegativeProposalsRejected++
			}
		}
		if src.MaterialUnresolved {
			dst.MaterialUnresolved++
		}
	} else if src.MissingFinalReview {
		dst.MissingFinalReview++
	}
	if src.BlindDissent || src.FinalDisagreement {
		dst.SharedErrors++
	}
}

// WriteAgentMetrics persists the versioned v5 aggregate as
// <dir>/agent-metrics.json without touching any run artifact.
func WriteAgentMetrics(ctx context.Context, dir string, evals []AgentDecisionEvaluation) (AgentMetrics, string, error) {
	m := ComputeAgentMetrics(evals)
	doc := struct {
		SchemaVersion string       `json:"schema_version"`
		GeneratedAt   string       `json:"generated_at"`
		Metrics       AgentMetrics `json:"metrics"`
	}{
		SchemaVersion: AgentMetricsSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Metrics:       m,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return m, "", fmt.Errorf("agenttriage: encode agent metrics: %w", err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return m, "", fmt.Errorf("agenttriage: agent metrics: %w", err)
	}
	path := filepath.Join(dir, "agent-metrics.json")
	if err := writeFileAtomic(ctx, path, data); err != nil {
		return m, "", err
	}
	return m, path, nil
}

// MetricsSchemaVersion identifies metrics.json, the machine-readable batch
// aggregate a triage invocation persists next to the per-finding artifacts.
// It records observational counters only: external-control comparison lives
// in the offline triage-evaluation.v1 artifact and never gates a live run.
const MetricsSchemaVersion = "triage-metrics.v3"

// AuditEventMetrics is the batch-level audit event appended to
// <out>/audit/events.jsonl once metrics.json is written. It carries the
// aggregate plus the artifact hash; it never carries per-finding content.
const AuditEventMetrics = "metrics"

// RunStage* classify the stage a finding's technical failure belongs to, so
// the metrics can count intake errors, analysis errors, decision errors and
// provenance drift separately — a technical error is never folded into a
// recommendation rate.
const (
	RunStageIntake    = "intake"
	RunStageSource    = "source"
	RunStageRef       = "ref"
	RunStageAnalysis  = "analysis"
	RunStageDecision  = "decision"
	RunStageDrift     = "drift"
	RunStageArtifacts = "artifacts"
	RunStageReplay    = "replay"
)

// RunRecord is the per-finding projection ComputeMetrics aggregates. It is
// populated by the triage driver from the values the run already produced —
// Stage 0 result, gate passes, stability report, package and error class —
// never by re-executing any stage. Metrics are a read-only projection:
// filling or consuming a RunRecord must not change a decision.
type RunRecord struct {
	FindingID string
	// IntakeAttempted marks a run that went through the Stage 0 intake
	// path (--ticket). The compatibility --input transport has no intake
	// resolution, so its records never enter intake/source/ref rates.
	IntakeAttempted bool
	Stage0          *Stage0Result
	Assessment      *Assessment
	FactPasses      []FactGatePass
	Stability       *StabilityReport
	Decision        *DecisionPackage
	// Falsifiers is the deterministic report for this run. It is metrics
	// input only; proof outcomes never alter a decision or exit status.
	Falsifiers *FalsifierReport
	// Failed/ErrorClass record a technical failure: the finding counts in
	// technical_error_rate and errors_by_stage, never as an implicit
	// UNCHANGED decision.
	Failed     bool
	ErrorClass string
	// Replay records a re-rendered run: attempted always increments the
	// replay denominator, ReplayOK the numerator.
	ReplayAttempted bool
	ReplayOK        bool
	LLMSteps        int64
	ToolCalls       int64
	WallTimeMS      int64
}

// Metrics is the spec §13.2 observational aggregate over one batch of
// findings. Rates are plain fractions in [0,1]; an empty denominator yields
// 0, never NaN. It makes no correctness or false-safe claim: external
// comparison belongs to the offline triage-evaluation.v1 report.
type Metrics struct {
	FindingsTotal               int64   `json:"findings_total"`
	IntakeAutoResolutionRate    float64 `json:"intake_auto_resolution_rate"`
	PolicyDecisiveRate          float64 `json:"policy_decisive_rate"`
	SuccessfulPackageRate       float64 `json:"successful_package_rate"`
	TechnicalErrorRate          float64 `json:"technical_error_rate"`
	FactRepairRate              float64 `json:"fact_repair_rate"`
	UnresolvedEvidenceRate      float64 `json:"unresolved_evidence_rate"`
	DemotionRate                float64 `json:"demotion_rate"`
	AutomaticActionRate         float64 `json:"automatic_action_rate"`
	SourceAutoResolutionRate    float64 `json:"source_auto_resolution_rate"`
	RefAutoResolutionRate       float64 `json:"ref_auto_resolution_rate"`
	LimitationRate              float64 `json:"limitation_rate"`
	ConditionalRate             float64 `json:"conditional_rate"`
	LowSupportRate              float64 `json:"low_support_rate"`
	ReplaySuccessRate           float64 `json:"replay_success_rate"`
	DriftErrorRate              float64 `json:"drift_error_rate"`
	StabilityRate               float64 `json:"stability_rate"`
	AgentFalsifierProposalCount int64   `json:"agent_falsifier_proposal_count"`
	VerifiedFalsifierCount      int64   `json:"verified_falsifier_count"`
	UnsupportedFalsifierCount   int64   `json:"unsupported_falsifier_count"`
	FalsifierDemotionCount      int64   `json:"falsifier_demotion_count"`
	FalsifierDismissalCount     int64   `json:"falsifier_dismissal_count"`
	// Result distributions. Each composed package contributes at most once
	// to each axis and no axis is derived from another: the human proposal,
	// its derived support, the machine disposition and the machine
	// automation outcome are separate observations. An absent/invalid value
	// is not counted — a fabricated bucket would mask a contract defect.
	HumanActionKinds       map[string]int64 `json:"human_action_kinds,omitempty"`
	SupportLevels          map[string]int64 `json:"support_levels,omitempty"`
	MachineRecommendations map[string]int64 `json:"machine_recommendations,omitempty"`
	MachineAutomation      map[string]int64 `json:"machine_automation,omitempty"`
	MaterialCount          int64            `json:"material_count"`
	MaterialBytes          int64            `json:"material_bytes"`
	LLMSteps               int64            `json:"llm_steps"`
	ToolCalls              int64            `json:"tool_calls"`
	WallTimeMS             int64            `json:"wall_time_ms"`
	ErrorsByStage          map[string]int64 `json:"errors_by_stage,omitempty"`
}

// metricsDocument is metrics.json on disk: the aggregate plus the document
// identity. No finding content, no tool payloads — rates and hashes only.
type metricsDocument struct {
	SchemaVersion string  `json:"schema_version"`
	GeneratedAt   string  `json:"generated_at"`
	Metrics       Metrics `json:"metrics"`
}

func rate(numerator, denominator int64) float64 {
	if denominator <= 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

// ComputeMetrics folds a batch of run records into the §13.2 metric set.
// Denominators are stage-scoped: intake rates divide by records that ran
// Stage 0, package rates by the whole batch, gate rates by assessments
// that reached the fact gate, stability by non-drift retry reports and
// replay by replay attempts. A technical failure counts exactly once — in
// the error channels — and never inside a decision denominator.
func ComputeMetrics(records []RunRecord) Metrics {
	var m Metrics
	var intakeAttempted, intakeOK int64
	var sourceDenom, sourceOK, refDenom, refOK int64
	var decisions, decisive, demoted, conditional, lowSupport int64
	var gated, repaired, unresolved, autoAllowed int64
	var replayN, replayOK, drift, stabN, stable, limited int64
	m.HumanActionKinds = map[string]int64{}
	m.SupportLevels = map[string]int64{}
	m.MachineRecommendations = map[string]int64{}
	m.MachineAutomation = map[string]int64{}
	m.ErrorsByStage = map[string]int64{}

	for i := range records {
		r := records[i]
		m.FindingsTotal++
		m.LLMSteps += r.LLMSteps
		m.ToolCalls += r.ToolCalls
		m.WallTimeMS += r.WallTimeMS
		if r.Assessment != nil {
			m.AgentFalsifierProposalCount += int64(len(r.Assessment.FalsifierProposals))
		}
		if r.Falsifiers != nil {
			for _, proof := range r.Falsifiers.Proofs {
				if proof.Status == FalsifierVerified {
					m.VerifiedFalsifierCount++
				}
				if proof.Basis == BasisUnsupported || proof.Status != FalsifierVerified {
					m.UnsupportedFalsifierCount++
				}
				for _, tr := range proof.History {
					if tr.From == FalsifierVerified && tr.To == FalsifierUnknown {
						m.FalsifierDemotionCount++
						break
					}
				}
			}
		}

		if r.ReplayAttempted {
			replayN++
			if r.ReplayOK {
				replayOK++
			}
		}
		if r.Failed {
			cls := r.ErrorClass
			if cls == "" {
				cls = "unknown"
			}
			m.ErrorsByStage[cls]++
		}
		// Provenance drift is a technical-error class of its own — never
		// counted as semantic instability.
		if r.ErrorClass == RunStageDrift || (r.Stability != nil && r.Stability.Drift) {
			drift++
		}
		if r.Stability != nil && !r.Stability.Drift {
			stabN++
			if r.Stability.Stable {
				stable++
			}
		}
		// Limitations stay visible wherever they were recorded: intake
		// resolution, the fact gate or the package's technical assessment.
		if (r.Stage0 != nil && len(r.Stage0.Limitations) > 0) ||
			(r.Assessment != nil && r.Assessment.FactValidationDetail != nil &&
				len(r.Assessment.FactValidationDetail.Limitations) > 0) ||
			(r.Decision != nil && len(r.Decision.TechnicalAssessment.Limitations) > 0) {
			limited++
		}

		if r.IntakeAttempted {
			intakeAttempted++
			if r.Stage0 != nil && len(r.Stage0.Validation.Fields) > 0 && len(r.Stage0.Validation.Errors) == 0 {
				// Deterministic validation completed: the intake resolved
				// automatically even when later stages failed.
				intakeOK++
				sourceDenom++
				if r.Stage0.CatalogEntry.ID != "" {
					sourceOK++
					refDenom++
					if r.Stage0.RefResolution.SelectedID != "" {
						refOK++
					}
				}
			}
		}
		if r.Stage0 != nil {
			// Material volume counts what the run actually collected —
			// observability only.
			for _, mat := range r.Stage0.Materials.Materials {
				m.MaterialCount++
				m.MaterialBytes += mat.Size
			}
		}
		if r.Assessment != nil {
			gated++
			if len(r.FactPasses) > 1 {
				repaired++
			}
			if r.Assessment.FactValidation != ValidationComplete {
				unresolved++
			}
		}
		if r.Decision != nil {
			decisions++
			p := r.Decision
			machine := p.MachineDisposition
			if machine.Recommendation == RecommendationDismissed || machine.Recommendation == RecommendationLowered {
				decisive++
			}
			if machine.Recommendation.Valid() {
				m.MachineRecommendations[string(machine.Recommendation)]++
			}
			if p.ProposedAction.Kind.Valid() {
				m.HumanActionKinds[string(p.ProposedAction.Kind)]++
			}
			if p.Support.Level.Valid() {
				m.SupportLevels[string(p.Support.Level)]++
			}
			if machine.Recommendation == RecommendationDismissed && len(p.FalsifierProofs) > 0 {
				m.FalsifierDismissalCount++
			}
			if len(machine.Demotions) > 0 {
				demoted++
			}
			if len(machine.ConditionalProfiles) > 0 {
				conditional++
			}
			if lv := p.Support.Level; lv == SupportLevelLimited || lv == SupportLevelInsufficient {
				lowSupport++
			}
			// The machine automation outcome is a package property: the
			// human support level and the proposed action never enter it.
			if machine.Automation.Valid() {
				m.MachineAutomation[string(machine.Automation)]++
				if machine.Automation == AutomationAllow {
					autoAllowed++
				}
			}
		}
	}

	var failures int64
	for _, n := range m.ErrorsByStage {
		failures += n
	}
	m.IntakeAutoResolutionRate = rate(intakeOK, intakeAttempted)
	m.SourceAutoResolutionRate = rate(sourceOK, sourceDenom)
	m.RefAutoResolutionRate = rate(refOK, refDenom)
	m.SuccessfulPackageRate = rate(decisions, m.FindingsTotal)
	m.PolicyDecisiveRate = rate(decisive, decisions)
	m.TechnicalErrorRate = rate(failures, m.FindingsTotal)
	m.FactRepairRate = rate(repaired, gated)
	m.UnresolvedEvidenceRate = rate(unresolved, gated)
	m.DemotionRate = rate(demoted, decisions)
	// Automatic action counts admitted machine reductions over composed
	// packages — the only records that can carry a machine outcome.
	m.AutomaticActionRate = rate(autoAllowed, decisions)
	m.ConditionalRate = rate(conditional, decisions)
	m.LowSupportRate = rate(lowSupport, decisions)
	m.LimitationRate = rate(limited, m.FindingsTotal)
	m.ReplaySuccessRate = rate(replayOK, replayN)
	m.DriftErrorRate = rate(drift, m.FindingsTotal)
	m.StabilityRate = rate(stable, stabN)
	return m
}

// WriteMetrics persists the machine-readable aggregate as
// <dir>/metrics.json and appends the batch-level metrics event to
// <dir>/audit/events.jsonl. It is observability only: the caller decides
// the run's fate, metrics never feed back into a decision.
func WriteMetrics(ctx context.Context, dir string, records []RunRecord) (Metrics, string, error) {
	m := ComputeMetrics(records)
	doc := metricsDocument{
		SchemaVersion: MetricsSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Metrics:       m,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return m, "", fmt.Errorf("agenttriage: encode metrics: %w", err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return m, "", fmt.Errorf("agenttriage: metrics: %w", err)
	}
	path := filepath.Join(dir, "metrics.json")
	if err := writeFileAtomic(ctx, path, data); err != nil {
		return m, "", err
	}
	stamp := time.Now().UTC()
	auditPath := filepath.Join(dir, "audit", "events.jsonl")
	if err := os.MkdirAll(filepath.Dir(auditPath), 0o755); err != nil {
		return m, "", fmt.Errorf("agenttriage: metrics audit: %w", err)
	}
	status := "ok"
	ev := AuditEvent{
		Type:      AuditEventMetrics,
		Timestamp: stamp,
		Status:    status,
		Scope:     "batch",
		Hash:      hashBytes(data),
		Metrics:   &m,
	}
	if err := appendAuditLog(ctx, auditPath, []AuditEvent{ev}, "", stamp); err != nil {
		return m, "", err
	}
	return m, path, nil
}
