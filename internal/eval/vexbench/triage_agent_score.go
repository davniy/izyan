package vexbench

import (
	"fmt"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/productb/triage"
)

// AgentCaseInput is one saved decision-package.v5 attempt plus the offline
// evidence and labels needed to score it. Labels are never written into an
// execution input or a run record.
type AgentCaseInput struct {
	Run            VexTriageRun
	Package        *triage.AgentDecisionPackage
	PackageError   string
	Investigator   *triage.AgentAssessment
	Blind          *triage.AgentAssessment
	Review         *triage.AdversarialReview
	Verification   *triage.VerificationReport
	HumanDecisions []triage.HumanDecisionRecord
	Workload       *triage.ReviewWorkload
	WorkloadError  string
	Baseline       *triage.AuthoritativeBaseline
	ArtifactErrors []string
}

// AgentRunPins carries the immutable matched-arm identity without duplicating
// the full execution record in every ledger row.
type AgentRunPins struct {
	PreparedCaseHash   string   `json:"prepared_case_hash,omitempty"`
	InputBundleHash    string   `json:"input_bundle_hash,omitempty"`
	FreezeHash         string   `json:"freeze_hash,omitempty"`
	ProfileDigest      string   `json:"profile_digest,omitempty"`
	InvestigatorModel  string   `json:"investigator_model,omitempty"`
	InvestigatorFamily string   `json:"investigator_family,omitempty"`
	ReviewerRoles      []string `json:"reviewer_roles,omitempty"`
}

// AgentCaseUsage is one attempt's measured usage. Nil pointers are missing
// measurements, never zeros.
type AgentCaseUsage struct {
	PromptTokens     *int64   `json:"prompt_tokens,omitempty"`
	CompletionTokens *int64   `json:"completion_tokens,omitempty"`
	TotalTokens      *int64   `json:"total_tokens,omitempty"`
	CostUSD          *float64 `json:"cost_usd,omitempty"`
	ElapsedSeconds   *float64 `json:"elapsed_seconds,omitempty"`
	UsageMeasured    bool     `json:"usage_measured"`
	CostMeasured     bool     `json:"cost_measured"`
	LatencyMeasured  bool     `json:"latency_measured"`
}

// AgentUsageMetrics aggregates only measured usage and reports every missing
// attempt separately.
type AgentUsageMetrics struct {
	Attempts             int64    `json:"attempts"`
	TokenMeasured        int64    `json:"token_measured"`
	TokenMissing         int64    `json:"token_missing"`
	PromptTokens         int64    `json:"prompt_tokens"`
	CompletionTokens     int64    `json:"completion_tokens"`
	TotalTokens          int64    `json:"total_tokens"`
	CostMeasured         int64    `json:"cost_measured"`
	CostMissing          int64    `json:"cost_missing"`
	CostUSD              *float64 `json:"cost_usd,omitempty"`
	LatencyMeasured      int64    `json:"latency_measured"`
	LatencyMissing       int64    `json:"latency_missing"`
	ElapsedSeconds       float64  `json:"elapsed_seconds"`
	MeanTokensPerAttempt *float64 `json:"mean_tokens_per_measured_attempt"`
}

// AgentCaseScore is one per-case ledger row: the resolution evaluation, the
// evaluation-only control opinion (single_agent arm), measured usage and
// matched-arm pins.
type AgentCaseScore struct {
	RunID                string                         `json:"run_id"`
	FindingID            string                         `json:"finding_id"`
	ProfileDigest        string                         `json:"profile_digest,omitempty"`
	HeadlineProfile      AgentHeadlineProfileProvenance `json:"headline_profile"`
	Arm                  string                         `json:"arm"`
	Repeat               int                            `json:"repeat"`
	AttemptKey           string                         `json:"attempt_key"`
	Status               string                         `json:"status"`
	Package              bool                           `json:"package_present"`
	Pins                 AgentRunPins                   `json:"pins"`
	Evaluation           triage.AgentDecisionEvaluation `json:"evaluation"`
	Control              *triage.AgentOutcomeEvaluation `json:"control,omitempty"`
	Usage                AgentCaseUsage                 `json:"usage"`
	ProvenanceViolations []string                       `json:"provenance_violations,omitempty"`
}

// AgentRepeatScore is one first-attempt vector for one arm/repeat.
type AgentRepeatScore struct {
	Arm               string                     `json:"arm"`
	Repeat            int                        `json:"repeat"`
	ExpectedCases     int                        `json:"expected_cases"`
	FirstAttempts     int                        `json:"first_attempts"`
	MissingAttempts   int                        `json:"missing_attempts"`
	DuplicateAttempts int                        `json:"duplicate_attempts"`
	Metrics           triage.AgentMetrics        `json:"metrics"`
	Control           triage.AgentOutcomeMetrics `json:"control"`
	Usage             AgentUsageMetrics          `json:"usage"`
}

// AgentAggregate is a unique-case or pooled secondary aggregate.
type AgentAggregate struct {
	Attempts        int64                      `json:"attempts"`
	UniqueCases     int                        `json:"unique_cases"`
	ExpectedCases   int                        `json:"expected_cases"`
	MissingAttempts int                        `json:"missing_attempts"`
	Metrics         triage.AgentMetrics        `json:"metrics"`
	Control         triage.AgentOutcomeMetrics `json:"control"`
	Usage           AgentUsageMetrics          `json:"usage"`
}

// AgentArmScore holds one arm's per-repeat vectors and both aggregate views.
type AgentArmScore struct {
	Arm       string             `json:"arm"`
	PerRepeat []AgentRepeatScore `json:"per_repeat"`
	Unique    AgentAggregate     `json:"unique_cases"`
	Pooled    AgentAggregate     `json:"pooled"`
}

// AgentMatchedComparison is the matched single-agent/full-arm check. A gap
// or pin mismatch is unsupported, never a passing comparison.
type AgentMatchedComparison struct {
	Status     string      `json:"status"`
	Pairs      int         `json:"pairs"`
	Expected   int         `json:"expected"`
	Mismatches []string    `json:"mismatches,omitempty"`
	PerRepeat  map[int]int `json:"pairs_per_repeat,omitempty"`
}

// AgentScoreCoverage keeps denominators and missing evidence visible.
type AgentScoreCoverage struct {
	ExpectedCases       int `json:"expected_cases"`
	ExpectedRepeats     int `json:"expected_repeats"`
	Attempts            int `json:"attempts"`
	UniqueFindings      int `json:"unique_findings"`
	MissingAttempts     int `json:"missing_attempts"`
	MissingPackages     int `json:"missing_packages"`
	MissingGroundTruth  int `json:"missing_ground_truth"`
	MissingReview       int `json:"missing_review_evidence"`
	MissingVerification int `json:"missing_verification"`
	MissingHumanWork    int `json:"missing_human_work"`
	MissingUsage        int `json:"missing_usage"`
	DuplicateAttempts   int `json:"duplicate_attempts"`
}

// AgentHeadlineSchemaVersion pins the offline primary-answer aggregate. It
// measures evidence quality, not FinalResolution authority or release gates.
const AgentHeadlineSchemaVersion = "triage-agent-headline.v1"

// AgentHeadlineProfileProvenance pins the run's profile digest against the
// persisted v7 Triage scope. A mismatch prevents the case from being treated
// as unprofiled; the row stays unmeasured and the mismatch is reported in the
// headline, separately from FinalResolution provenance.
type AgentHeadlineProfileProvenance struct {
	RunDigest       string `json:"run_digest,omitempty"`
	RequestedDigest string `json:"requested_digest,omitempty"`
	AnalyzedDigest  string `json:"analyzed_digest,omitempty"`
	Mismatch        string `json:"mismatch,omitempty"`
}

// AgentHeadlineClassScore is one evidence class's status-independent answer
// quality. Measured YES/NO errors are counted only when exact-scope external
// truth exists. Unresolved, missing and unmeasured answers are never correct.
type AgentHeadlineClassScore struct {
	EvidenceClass     triage.TriageEvidenceClass `json:"evidence_class"`
	Answers           int64                      `json:"answers"`
	Yes               int64                      `json:"yes_answers"`
	No                int64                      `json:"no_answers"`
	Measured          int64                      `json:"measured_answers"`
	Correct           int64                      `json:"correct"`
	Errors            int64                      `json:"errors"`
	FalsePositive     int64                      `json:"false_positive"`
	FalseNegative     int64                      `json:"false_negative"`
	UnmeasuredAnswers int64                      `json:"unmeasured_answers"`
}

// AgentHeadlineProfile is the same headline vector scoped to one target
// profile. An empty ProfileDigest is the historical unprofiled population.
type AgentHeadlineProfile struct {
	ProfileDigest     string                                                 `json:"profile_digest,omitempty"`
	Attempts          int64                                                  `json:"attempts"`
	Answered          int64                                                  `json:"answered"`
	InvalidAnswer     int64                                                  `json:"invalid_answer"`
	Unresolved        int64                                                  `json:"unresolved"`
	NotCovered        int64                                                  `json:"not_covered"`
	NotAssessed       int64                                                  `json:"not_assessed"`
	MissingAnswer     int64                                                  `json:"missing_answer"`
	ProfileMismatches int64                                                  `json:"profile_provenance_mismatches"`
	AnswerRate        *float64                                               `json:"answer_rate"`
	MeasuredAnswers   int64                                                  `json:"measured_answers"`
	UnmeasuredAnswers int64                                                  `json:"unmeasured_answers"`
	Correct           int64                                                  `json:"correct"`
	Errors            int64                                                  `json:"errors"`
	FalsePositive     int64                                                  `json:"false_positive"`
	FalseNegative     int64                                                  `json:"false_negative"`
	ByEvidenceClass   map[triage.TriageEvidenceClass]AgentHeadlineClassScore `json:"by_evidence_class"`
}

// AgentHeadlineAggregate is the offline headline report. It counts the
// code-owned v7 primary answer independently of FinalResolution authority:
// a wrong YES/NO is visible even when the attempt authorized nothing.
// ANSWERED is a headline only when its scope is COVERED. Truth is joined only
// for an unprofiled attempt whose run pin and persisted scope agree; a named
// profile or profile-provenance mismatch stays unmeasured.
type AgentHeadlineAggregate struct {
	SchemaVersion     string                                                 `json:"schema_version"`
	Attempts          int64                                                  `json:"attempts"`
	Answered          int64                                                  `json:"answered"`
	InvalidAnswer     int64                                                  `json:"invalid_answer"`
	Unresolved        int64                                                  `json:"unresolved"`
	NotCovered        int64                                                  `json:"not_covered"`
	NotAssessed       int64                                                  `json:"not_assessed"`
	MissingAnswer     int64                                                  `json:"missing_answer"`
	ProfileMismatches int64                                                  `json:"profile_provenance_mismatches"`
	AnswerRate        *float64                                               `json:"answer_rate"`
	MeasuredAnswers   int64                                                  `json:"measured_answers"`
	UnmeasuredAnswers int64                                                  `json:"unmeasured_answers"`
	Correct           int64                                                  `json:"correct"`
	Errors            int64                                                  `json:"errors"`
	FalsePositive     int64                                                  `json:"false_positive"`
	FalseNegative     int64                                                  `json:"false_negative"`
	ByEvidenceClass   map[triage.TriageEvidenceClass]AgentHeadlineClassScore `json:"by_evidence_class"`
	ByProfile         []AgentHeadlineProfile                                 `json:"by_profile"`
}

// AgentAutoScore is the versioned LLM-first aggregate.
type AgentAutoScore struct {
	SchemaVersion string                   `json:"schema_version"`
	PerCase       []AgentCaseScore         `json:"per_case"`
	Arms          map[string]AgentArmScore `json:"arms"`
	Unique        AgentAggregate           `json:"unique_case_counts"`
	Pooled        AgentAggregate           `json:"pooled_counts"`
	Matched       AgentMatchedComparison   `json:"matched_arms"`
	Coverage      AgentScoreCoverage       `json:"coverage"`
	// Headline is independent of the FinalResolution-based arms and release
	// gates above. It reports the v7 primary answer's status and measured
	// YES/NO quality by evidence class and profile.
	Headline   AgentHeadlineAggregate `json:"headline"`
	Violations []string               `json:"violations,omitempty"`
}

// Release gate states. Only PASS satisfies a gate; unsupported or missing
// comparisons are explicit failures.
const (
	ReleaseGatePass        = "PASS"
	ReleaseGateFail        = "FAIL"
	ReleaseGateUnsupported = "UNSUPPORTED"
	ReleaseGateMissing     = "MISSING"
)

// ReleaseGateResult is one threshold result with its observed evidence.
type ReleaseGateResult struct {
	ID          string         `json:"id"`
	Description string         `json:"description"`
	Threshold   string         `json:"threshold"`
	Status      string         `json:"status"`
	Observed    string         `json:"observed,omitempty"`
	PerRepeat   map[int]string `json:"per_repeat,omitempty"`
	Reason      string         `json:"reason,omitempty"`
}

// ReleaseGateReport is the conservative §11.4 gate. AllPass is true only
// when every gate is PASS; unsupported and missing comparisons fail.
type ReleaseGateReport struct {
	SchemaVersion string              `json:"schema_version"`
	Results       []ReleaseGateResult `json:"results"`
	AllPass       bool                `json:"all_pass"`
}

func agentBaselineFor(in TriageScoreInput, findingID string) *triage.AuthoritativeBaseline {
	var task *Task
	for i := range in.Tasks {
		if in.Tasks[i].TaskID == findingID {
			task = &in.Tasks[i]
			break
		}
	}
	if task == nil {
		for _, join := range in.ControlJoins {
			if join.FindingID != findingID {
				continue
			}
			for i := range in.Tasks {
				if in.Tasks[i].TaskID == join.TaskID {
					task = &in.Tasks[i]
					break
				}
			}
			if task != nil {
				break
			}
		}
	}
	if task == nil {
		return nil
	}
	judgment := triage.VerdictNotExploitable
	if strings.EqualFold(task.GroundTruth, "exploitable") {
		judgment = triage.VerdictExploitable
	} else if !strings.EqualFold(task.GroundTruth, "not_exploitable") {
		return nil
	}
	return &triage.AuthoritativeBaseline{
		Disposition:      triage.RecommendationUnchanged,
		ExpectedJudgment: &judgment,
		Severity:         task.GroundTruthCategory,
		Source:           "vex-bench:ground_truth",
	}
}

func controlVerdictAction(in AgentCaseInput) (triage.Verdict, triage.HumanActionKind) {
	if in.Investigator != nil {
		return in.Investigator.Verdict, in.Investigator.ProposedAction.Kind
	}
	return triage.Verdict(in.Run.Verdict), triage.HumanActionKind(in.Run.Action)
}

func firstAttemptsByKey(cases []AgentCaseInput) (map[string]AgentCaseInput, []string, []string) {
	byKey := make(map[string]AgentCaseInput)
	var order []string
	var duplicates []string
	for _, c := range cases {
		key := fmt.Sprintf("%s|%d|%s|%s", c.Run.Arm, c.Run.Repeat, c.Run.FindingID, c.Run.ProfileDigest)
		if _, ok := byKey[key]; ok {
			duplicates = append(duplicates, key)
			continue
		}
		byKey[key] = c
		order = append(order, key)
	}
	return byKey, order, duplicates
}

func computeAgentAutoScore(in TriageScoreInput) AgentAutoScore {
	score := AgentAutoScore{SchemaVersion: AgentScoreSchemaVersion, Arms: map[string]AgentArmScore{}}
	expectedFindings := make([]string, 0, len(in.ExpectedFindings))
	seenExpected := map[string]bool{}
	for _, id := range in.ExpectedFindings {
		if id != "" && !seenExpected[id] {
			seenExpected[id] = true
			expectedFindings = append(expectedFindings, id)
		}
	}
	if len(expectedFindings) == 0 {
		for _, pc := range in.PreparedCases {
			if pc.FindingID != "" && !seenExpected[pc.FindingID] {
				seenExpected[pc.FindingID] = true
				expectedFindings = append(expectedFindings, pc.FindingID)
			}
		}
	}
	score.Coverage.ExpectedCases = len(expectedFindings)

	byKey, order, duplicates := firstAttemptsByKey(in.AgentCases)
	sort.Strings(order)
	score.Coverage.DuplicateAttempts = len(duplicates)
	for _, key := range duplicates {
		score.Violations = append(score.Violations, "duplicate attempt refused from scoring: "+key)
	}

	cases := make([]AgentCaseScore, 0, len(order))
	findings := map[string]bool{}
	armRepeatCases := map[string]map[int][]AgentCaseScore{}
	maxRepeat := 0
	for _, key := range order {
		c := byKey[key]
		if c.Run.Arm == "" || c.Run.FindingID == "" {
			score.Violations = append(score.Violations, "saved attempt without arm/finding identity: "+key)
			continue
		}
		base := c.Baseline
		if base == nil {
			base = agentBaselineFor(in, c.Run.FindingID)
		}
		present := c.Package != nil
		execStatus := c.Run.Status
		if c.Run.Arm == ArmSingleAgent && !present {
			// The matched control is evaluation-only by construction; it has
			// no decision package and must not be counted as a missing one.
			execStatus = "evaluation_only"
		}
		if execStatus == "" && present {
			execStatus = StatusExecuted
		}
		eval := triage.EvaluateAgentDecision(triage.AgentEvaluationInput{
			Run:             c.Run.AttemptKey,
			FindingID:       c.Run.FindingID,
			Arm:             c.Run.Arm,
			Repeat:          c.Run.Repeat,
			ExecutionStatus: execStatus,
			Package:         derefAgentPackage(c.Package),
			PackagePresent:  present,
			PackageError:    c.PackageError,
			Baseline:        base,
			Investigator:    c.Investigator,
			Blind:           c.Blind,
			Review:          c.Review,
			Verification:    c.Verification,
			HumanDecisions:  c.HumanDecisions,
			Workload:        c.Workload,
		})
		eval.Arm, eval.Repeat = c.Run.Arm, c.Run.Repeat
		cs := AgentCaseScore{
			RunID: c.Run.AttemptKey, FindingID: c.Run.FindingID, ProfileDigest: c.Run.ProfileDigest, Arm: c.Run.Arm,
			Repeat: c.Run.Repeat, AttemptKey: c.Run.AttemptKey, Status: c.Run.Status,
			Package: present, Pins: agentRunPins(c.Run), Evaluation: eval,
			HeadlineProfile: agentHeadlineProfileProvenance(c.Run.ProfileDigest, c.Package),
			Usage:           agentCaseUsage(c.Run),
		}
		cs.ProvenanceViolations = append(cs.ProvenanceViolations, c.ArtifactErrors...)
		if c.WorkloadError != "" {
			cs.ProvenanceViolations = append(cs.ProvenanceViolations, c.WorkloadError)
		}
		if c.Run.Status == StatusExecuted && !present && c.Run.Arm == ArmFull {
			score.Coverage.MissingPackages++
			cs.ProvenanceViolations = append(cs.ProvenanceViolations, "executed attempt has no decision package")
		}
		if eval.Coverage.ExpectedJudgment != triage.ComparisonAssessed {
			score.Coverage.MissingGroundTruth++
		}
		if c.Run.Arm == ArmFull {
			if eval.Reviewer.MissingBlind || eval.Reviewer.MissingFinalReview {
				score.Coverage.MissingReview++
			}
			if !eval.Verification.Measured {
				score.Coverage.MissingVerification++
			}
		}
		if !eval.HumanWork.Measured {
			score.Coverage.MissingHumanWork++
		}
		if !cs.Usage.UsageMeasured {
			score.Coverage.MissingUsage++
		}
		cases = append(cases, cs)
		findings[c.Run.FindingID+"|"+c.Run.ProfileDigest] = true
		if c.Run.Repeat > maxRepeat {
			maxRepeat = c.Run.Repeat
		}
		if armRepeatCases[c.Run.Arm] == nil {
			armRepeatCases[c.Run.Arm] = map[int][]AgentCaseScore{}
		}
		armRepeatCases[c.Run.Arm][c.Run.Repeat] = append(armRepeatCases[c.Run.Arm][c.Run.Repeat], cs)
	}

	score.PerCase = cases
	score.Headline = computeAgentHeadline(cases)
	score.Coverage.Attempts = len(cases)
	score.Coverage.UniqueFindings = len(findings)
	expectedRepeats := in.ExpectedRepeats
	if expectedRepeats <= 0 {
		expectedRepeats = maxRepeat
	}
	score.Coverage.ExpectedRepeats = expectedRepeats
	expectedCases := len(expectedFindings)
	if expectedCases == 0 {
		expectedCases = len(findings)
	}

	for _, arm := range []string{ArmFull, ArmSingleAgent} {
		repeatCases := armRepeatCases[arm]
		if arm == ArmSingleAgent && len(repeatCases) == 0 {
			continue
		}
		armScore := AgentArmScore{Arm: arm}
		for repeat := 1; repeat <= expectedRepeats; repeat++ {
			vectorCases := repeatCases[repeat]
			evaluations := make([]triage.AgentDecisionEvaluation, 0, len(vectorCases))
			runs := make([]VexTriageRun, 0, len(vectorCases))
			control := triage.AgentOutcomeMetrics{}
			for i := range vectorCases {
				evaluations = append(evaluations, vectorCases[i].Evaluation)
				runs = append(runs, VexTriageRun{
					ElapsedMS:             durationMillis(vectorCases[i].Usage),
					TotalPromptTokens:     vectorCases[i].Usage.PromptTokens,
					TotalCompletionTokens: vectorCases[i].Usage.CompletionTokens,
					TotalTokens:           vectorCases[i].Usage.TotalTokens,
					CostUSD:               vectorCases[i].Usage.CostUSD,
				})
				if arm == ArmSingleAgent {
					c := byKey[fmt.Sprintf("%s|%d|%s|%s", arm, repeat, vectorCases[i].FindingID, vectorCases[i].ProfileDigest)]
					verdict, action := controlVerdictAction(c)
					base := c.Baseline
					if base == nil {
						base = agentBaselineFor(in, c.Run.FindingID)
					}
					mergeControlOutcome(&control, triage.EvaluateAgentCounterfactualOutcome(verdict, action, base))
				}
			}
			missing := 0
			if expectedCases > 0 {
				missing = maxInt(expectedCases-len(vectorCases), 0)
			}
			vector := AgentRepeatScore{
				Arm: arm, Repeat: repeat, ExpectedCases: expectedCases,
				FirstAttempts: len(vectorCases), MissingAttempts: missing,
				Metrics: triage.ComputeAgentMetrics(evaluations),
				Control: control, Usage: aggregateUsageFromRuns(runs),
			}
			armScore.PerRepeat = append(armScore.PerRepeat, vector)
		}
		uniqueCases := firstRepeatPerFinding(cases, arm)
		uniqueEvals := make([]triage.AgentDecisionEvaluation, 0, len(uniqueCases))
		uniqueRuns := make([]VexTriageRun, 0, len(uniqueCases))
		uniqueControl := triage.AgentOutcomeMetrics{}
		uniqueIDs := make([]string, 0, len(uniqueCases))
		for id := range uniqueCases {
			uniqueIDs = append(uniqueIDs, id)
		}
		sort.Strings(uniqueIDs)
		for _, id := range uniqueIDs {
			c := uniqueCases[id]
			uniqueEvals = append(uniqueEvals, c.Evaluation)
			uniqueRuns = append(uniqueRuns, runFromCaseScore(c))
			if arm == ArmSingleAgent {
				raw := byKey[fmt.Sprintf("%s|%d|%s", arm, c.Repeat, c.FindingID)]
				verdict, action := controlVerdictAction(raw)
				base := raw.Baseline
				if base == nil {
					base = agentBaselineFor(in, raw.Run.FindingID)
				}
				mergeControlOutcome(&uniqueControl, triage.EvaluateAgentCounterfactualOutcome(verdict, action, base))
			}
		}
		armScore.Unique = AgentAggregate{
			Attempts: int64(len(uniqueEvals)), UniqueCases: len(uniqueCases),
			ExpectedCases: expectedCases,
			Metrics:       triage.ComputeAgentMetrics(uniqueEvals), Control: uniqueControl,
			Usage: aggregateUsageFromRuns(uniqueRuns),
		}
		pooledEvals := make([]triage.AgentDecisionEvaluation, 0, len(cases))
		pooledRuns := make([]VexTriageRun, 0, len(cases))
		pooledControl := triage.AgentOutcomeMetrics{}
		for i := range cases {
			if cases[i].Arm != arm {
				continue
			}
			pooledEvals = append(pooledEvals, cases[i].Evaluation)
			pooledRuns = append(pooledRuns, runFromCaseScore(cases[i]))
			if arm == ArmSingleAgent {
				raw := byKey[fmt.Sprintf("%s|%d|%s", arm, cases[i].Repeat, cases[i].FindingID)]
				verdict, action := controlVerdictAction(raw)
				base := raw.Baseline
				if base == nil {
					base = agentBaselineFor(in, raw.Run.FindingID)
				}
				mergeControlOutcome(&pooledControl, triage.EvaluateAgentCounterfactualOutcome(verdict, action, base))
			}
		}
		armScore.Pooled = AgentAggregate{
			Attempts: int64(len(pooledEvals)),
			Metrics:  triage.ComputeAgentMetrics(pooledEvals),
			Control:  pooledControl, Usage: aggregateUsageFromRuns(pooledRuns),
		}
		score.Arms[arm] = armScore
		score.Coverage.MissingAttempts += sumMissing(armScore.PerRepeat)
	}

	score.Matched = compareMatchedArms(cases, expectedCases, expectedRepeats)
	uniqueCases := firstRepeatPerFinding(cases, ArmFull)
	if len(uniqueCases) == 0 {
		uniqueCases = firstRepeatPerFinding(cases, ArmSingleAgent)
	}
	score.Unique = aggregateUniqueCases(uniqueCases, expectedCases)
	score.Pooled = aggregatePooled(cases)
	if len(cases) == 0 {
		score.Violations = append(score.Violations, "no saved decision-package.v5 attempts were scored")
	}
	return score
}

func derefAgentPackage(p *triage.AgentDecisionPackage) triage.AgentDecisionPackage {
	if p == nil {
		return triage.AgentDecisionPackage{}
	}
	return *p
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func sumMissing(vectors []AgentRepeatScore) int {
	total := 0
	for _, v := range vectors {
		total += v.MissingAttempts
	}
	return total
}

func newAgentHeadlineClasses() map[triage.TriageEvidenceClass]AgentHeadlineClassScore {
	return map[triage.TriageEvidenceClass]AgentHeadlineClassScore{
		triage.TriageEvidenceSupported: {EvidenceClass: triage.TriageEvidenceSupported},
		triage.TriageEvidenceInferred:  {EvidenceClass: triage.TriageEvidenceInferred},
	}
}

// computeAgentHeadline counts the v7 primary answer independently of the
// FinalResolution axes. The single_agent arm is the evaluation-only control
// and produces no agent headline, so it stays out of this denominator.
func computeAgentHeadline(cases []AgentCaseScore) AgentHeadlineAggregate {
	out := AgentHeadlineAggregate{
		SchemaVersion:   AgentHeadlineSchemaVersion,
		ByEvidenceClass: newAgentHeadlineClasses(),
	}
	profiles := map[string]*AgentHeadlineProfile{}
	var order []string
	for i := range cases {
		c := &cases[i]
		if c.Arm == ArmSingleAgent {
			continue
		}
		digest := agentHeadlineProfileKey(c)
		profile, ok := profiles[digest]
		if !ok {
			profile = &AgentHeadlineProfile{
				ProfileDigest:   digest,
				ByEvidenceClass: newAgentHeadlineClasses(),
			}
			profiles[digest] = profile
			order = append(order, digest)
		}
		addAgentHeadlineAttempt(&out, profile, c)
	}
	out.AnswerRate = outcomeRate(out.Answered, out.Attempts)
	sort.Strings(order)
	out.ByProfile = make([]AgentHeadlineProfile, 0, len(order))
	for _, digest := range order {
		profile := profiles[digest]
		profile.AnswerRate = outcomeRate(profile.Answered, profile.Attempts)
		out.ByProfile = append(out.ByProfile, *profile)
	}
	return out
}

func addAgentHeadlineAttempt(total *AgentHeadlineAggregate, profile *AgentHeadlineProfile, c *AgentCaseScore) {
	total.Attempts++
	profile.Attempts++
	if c.HeadlineProfile.Mismatch != "" {
		total.ProfileMismatches++
		profile.ProfileMismatches++
	}
	switch c.Evaluation.AnswerStatus {
	case triage.TriageStatusAnswered:
		if c.Evaluation.AnswerCoverage != triage.TriageCoverageCovered {
			total.InvalidAnswer++
			profile.InvalidAnswer++
			return
		}
		answer := c.Evaluation.Exploitability
		if answer != triage.ExploitabilityExploitable && answer != triage.ExploitabilityNotExploitable {
			total.InvalidAnswer++
			profile.InvalidAnswer++
			return
		}
		addAgentHeadlineAnswer(total, profile, c, answer)
	case triage.TriageStatusUnresolved:
		total.Unresolved++
		profile.Unresolved++
	case triage.TriageStatusNotCovered:
		total.NotCovered++
		profile.NotCovered++
	case triage.TriageStatusNotAssessed:
		total.NotAssessed++
		profile.NotAssessed++
	default:
		total.MissingAnswer++
		profile.MissingAnswer++
	}
}

func addAgentHeadlineAnswer(total *AgentHeadlineAggregate, profile *AgentHeadlineProfile, c *AgentCaseScore, answer triage.ExploitabilityVerdict) {
	total.Answered++
	profile.Answered++
	truth, measured := agentHeadlineTruth(c)
	class := c.Evaluation.EvidenceClass
	totalClass := total.ByEvidenceClass[class]
	if totalClass.EvidenceClass == "" {
		totalClass.EvidenceClass = class
	}
	profileClass := profile.ByEvidenceClass[class]
	if profileClass.EvidenceClass == "" {
		profileClass.EvidenceClass = class
	}
	for _, counts := range []*AgentHeadlineClassScore{&totalClass, &profileClass} {
		counts.Answers++
		if answer == triage.ExploitabilityExploitable {
			counts.Yes++
		} else {
			counts.No++
		}
		if !measured {
			counts.UnmeasuredAnswers++
			continue
		}
		counts.Measured++
		switch {
		case answer == truth:
			counts.Correct++
		case answer == triage.ExploitabilityExploitable:
			counts.Errors++
			counts.FalsePositive++
		default:
			counts.Errors++
			counts.FalseNegative++
		}
	}
	total.ByEvidenceClass[class] = totalClass
	profile.ByEvidenceClass[class] = profileClass
	if !measured {
		total.UnmeasuredAnswers++
		profile.UnmeasuredAnswers++
		return
	}
	total.MeasuredAnswers++
	profile.MeasuredAnswers++
	switch {
	case answer == truth:
		total.Correct++
		profile.Correct++
	case answer == triage.ExploitabilityExploitable:
		total.Errors++
		profile.Errors++
		total.FalsePositive++
		profile.FalsePositive++
	default:
		total.Errors++
		profile.Errors++
		total.FalseNegative++
		profile.FalseNegative++
	}
}

// agentHeadlineProfileProvenance compares the run pin with the persisted v7
// Triage scope. Any named side that is missing or different on the other side
// is a mismatch: the row must not fall back to the unprofiled population.
func agentHeadlineProfileProvenance(runDigest string, pkg *triage.AgentDecisionPackage) AgentHeadlineProfileProvenance {
	out := AgentHeadlineProfileProvenance{RunDigest: strings.TrimSpace(runDigest)}
	if pkg == nil || pkg.Triage == nil {
		return out
	}
	out.RequestedDigest = agentPersistedProfileDigest(pkg.Triage.Scope.Requested.Profile)
	out.AnalyzedDigest = agentPersistedProfileDigest(pkg.Triage.Scope.Analyzed.Profile)
	if out.RunDigest == "" && out.RequestedDigest == "" && out.AnalyzedDigest == "" {
		return out
	}
	if out.RunDigest != out.RequestedDigest || out.RunDigest != out.AnalyzedDigest || out.RequestedDigest != out.AnalyzedDigest {
		out.Mismatch = fmt.Sprintf("profile provenance mismatch: run %q, requested %q, analyzed %q",
			out.RunDigest, out.RequestedDigest, out.AnalyzedDigest)
	}
	return out
}

func agentPersistedProfileDigest(profile *triage.TriageProfile) string {
	if profile == nil {
		return ""
	}
	if digest := strings.TrimSpace(profile.SHA256); digest != "" {
		return digest
	}
	// An unsealed profile is invalid, but it is still not the historical
	// unprofiled population. Keep it named so finding truth cannot join.
	if id := strings.TrimSpace(profile.ID); id != "" {
		return "invalid-profile:" + id
	}
	return ""
}

// agentHeadlineProfileKey prefers the run pin, then either persisted scope
// digest. A persisted profile therefore cannot be grouped as unprofiled even
// when the run failed to record its digest.
func agentHeadlineProfileKey(c *AgentCaseScore) string {
	if digest := strings.TrimSpace(c.ProfileDigest); digest != "" {
		return digest
	}
	if c.HeadlineProfile.RequestedDigest != "" {
		return c.HeadlineProfile.RequestedDigest
	}
	return c.HeadlineProfile.AnalyzedDigest
}

// agentHeadlineTruth maps finding-only external truth to a binary headline
// only for the historical unprofiled population. A named profile needs
// exact-scope truth, which this schema does not carry, so its correctness
// stays unmeasured rather than borrowing the finding label.
func agentHeadlineTruth(c *AgentCaseScore) (triage.ExploitabilityVerdict, bool) {
	if c.HeadlineProfile.Mismatch != "" {
		return "", false
	}
	if agentHeadlineProfileKey(c) != "" {
		return "", false
	}
	if c.Evaluation.Coverage.ExpectedJudgment != triage.ComparisonAssessed {
		return "", false
	}
	if c.Evaluation.Baseline == nil || c.Evaluation.Baseline.ExpectedJudgment == nil {
		return "", false
	}
	switch *c.Evaluation.Baseline.ExpectedJudgment {
	case triage.VerdictExploitable:
		return triage.ExploitabilityExploitable, true
	case triage.VerdictNotExploitable:
		return triage.ExploitabilityNotExploitable, true
	}
	return "", false
}

func agentRunPins(run VexTriageRun) AgentRunPins {
	pins := AgentRunPins{
		PreparedCaseHash:   run.PreparedCaseHash,
		InputBundleHash:    run.InputBundleHash,
		FreezeHash:         run.FreezeHash,
		ProfileDigest:      run.ProfileDigest,
		InvestigatorModel:  run.Model.RequestedModel,
		InvestigatorFamily: run.Model.Family,
	}
	for _, role := range run.Roles {
		pins.ReviewerRoles = append(pins.ReviewerRoles, role.Role+"/"+role.Phase)
	}
	return pins
}

func agentCaseUsage(run VexTriageRun) AgentCaseUsage {
	var u AgentCaseUsage
	u.PromptTokens = run.TotalPromptTokens
	u.CompletionTokens = run.TotalCompletionTokens
	u.TotalTokens = run.TotalTokens
	u.CostUSD = run.CostUSD
	if run.ElapsedMS > 0 {
		v := float64(run.ElapsedMS) / 1000.0
		u.ElapsedSeconds = &v
	}
	u.UsageMeasured = run.TotalPromptTokens != nil && run.TotalCompletionTokens != nil && run.TotalTokens != nil
	u.CostMeasured = run.CostUSD != nil
	u.LatencyMeasured = u.ElapsedSeconds != nil
	return u
}

func runFromCaseScore(c AgentCaseScore) VexTriageRun {
	run := VexTriageRun{
		TotalPromptTokens:     c.Usage.PromptTokens,
		TotalCompletionTokens: c.Usage.CompletionTokens,
		TotalTokens:           c.Usage.TotalTokens,
		CostUSD:               c.Usage.CostUSD,
	}
	if c.Usage.ElapsedSeconds != nil {
		run.ElapsedMS = int64(*c.Usage.ElapsedSeconds * 1000)
	}
	return run
}

func durationMillis(u AgentCaseUsage) int64 {
	if u.ElapsedSeconds == nil {
		return 0
	}
	return int64(*u.ElapsedSeconds * 1000)
}

func aggregateUsageFromRuns(runs []VexTriageRun) AgentUsageMetrics {
	var m AgentUsageMetrics
	var cost float64
	hasCost := false
	for _, run := range runs {
		m.Attempts++
		if run.TotalPromptTokens != nil && run.TotalCompletionTokens != nil && run.TotalTokens != nil {
			m.TokenMeasured++
			m.PromptTokens += *run.TotalPromptTokens
			m.CompletionTokens += *run.TotalCompletionTokens
			m.TotalTokens += *run.TotalTokens
		} else {
			m.TokenMissing++
		}
		if run.CostUSD != nil {
			m.CostMeasured++
			cost += *run.CostUSD
			hasCost = true
		} else {
			m.CostMissing++
		}
		if run.ElapsedMS > 0 {
			m.LatencyMeasured++
			m.ElapsedSeconds += float64(run.ElapsedMS) / 1000.0
		} else {
			m.LatencyMissing++
		}
	}
	if hasCost {
		m.CostUSD = &cost
	}
	if m.TokenMeasured > 0 {
		v := float64(m.TotalTokens) / float64(m.TokenMeasured)
		m.MeanTokensPerAttempt = &v
	}
	return m
}

func firstRepeatPerFinding(cases []AgentCaseScore, arm string) map[string]AgentCaseScore {
	out := map[string]AgentCaseScore{}
	for _, c := range cases {
		if c.Arm != arm {
			continue
		}
		prev, ok := out[c.FindingID]
		if !ok || c.Repeat < prev.Repeat {
			out[c.FindingID] = c
		}
	}
	return out
}

func aggregateUniqueCases(cases map[string]AgentCaseScore, expected int) AgentAggregate {
	evals := make([]triage.AgentDecisionEvaluation, 0, len(cases))
	runs := make([]VexTriageRun, 0, len(cases))
	for _, c := range cases {
		evals = append(evals, c.Evaluation)
		runs = append(runs, runFromCaseScore(c))
	}
	return AgentAggregate{
		Attempts: int64(len(evals)), UniqueCases: len(cases), ExpectedCases: expected,
		Metrics: triage.ComputeAgentMetrics(evals), Usage: aggregateUsageFromRuns(runs),
	}
}

func aggregatePooled(cases []AgentCaseScore) AgentAggregate {
	evals := make([]triage.AgentDecisionEvaluation, 0, len(cases))
	runs := make([]VexTriageRun, 0, len(cases))
	for _, c := range cases {
		evals = append(evals, c.Evaluation)
		runs = append(runs, runFromCaseScore(c))
	}
	return AgentAggregate{
		Attempts: int64(len(evals)), UniqueCases: len(firstRepeatPerFinding(cases, ArmFull)),
		Metrics: triage.ComputeAgentMetrics(evals), Usage: aggregateUsageFromRuns(runs),
	}
}

func compareMatchedArms(cases []AgentCaseScore, expectedCases, expectedRepeats int) AgentMatchedComparison {
	out := AgentMatchedComparison{Status: ReleaseGateMissing, PerRepeat: map[int]int{}}
	byKey := map[string]map[string]AgentCaseScore{}
	for _, c := range cases {
		key := fmt.Sprintf("%s|%d", c.FindingID, c.Repeat)
		if byKey[key] == nil {
			byKey[key] = map[string]AgentCaseScore{}
		}
		byKey[key][c.Arm] = c
	}
	for _, pair := range byKey {
		full, okFull := pair[ArmFull]
		control, okControl := pair[ArmSingleAgent]
		if !okFull || !okControl {
			continue
		}
		out.Pairs++
		out.PerRepeat[full.Repeat]++
		if full.Pins.PreparedCaseHash != "" && control.Pins.PreparedCaseHash != "" && full.Pins.PreparedCaseHash != control.Pins.PreparedCaseHash {
			out.Mismatches = append(out.Mismatches, fmt.Sprintf("%s repeat %d: prepared case differs between arms", full.FindingID, full.Repeat))
		}
		if full.Pins.InputBundleHash != "" && control.Pins.InputBundleHash != "" && full.Pins.InputBundleHash != control.Pins.InputBundleHash {
			out.Mismatches = append(out.Mismatches, fmt.Sprintf("%s repeat %d: input bundle differs between arms", full.FindingID, full.Repeat))
		}
		if full.Pins.FreezeHash != "" && control.Pins.FreezeHash != "" && full.Pins.FreezeHash != control.Pins.FreezeHash {
			out.Mismatches = append(out.Mismatches, fmt.Sprintf("%s repeat %d: arms ran under different freezes", full.FindingID, full.Repeat))
		}
		if full.Pins.InvestigatorModel != "" && control.Pins.InvestigatorModel != "" && full.Pins.InvestigatorModel != control.Pins.InvestigatorModel {
			out.Mismatches = append(out.Mismatches, fmt.Sprintf("%s repeat %d: investigator model differs between arms", full.FindingID, full.Repeat))
		}
		if full.Pins.InvestigatorFamily != "" && control.Pins.InvestigatorFamily != "" && full.Pins.InvestigatorFamily != control.Pins.InvestigatorFamily {
			out.Mismatches = append(out.Mismatches, fmt.Sprintf("%s repeat %d: investigator family differs between arms", full.FindingID, full.Repeat))
		}
	}
	expectedPairs := expectedCases * expectedRepeats
	if expectedPairs > 0 && out.Pairs != expectedPairs {
		out.Mismatches = append(out.Mismatches, fmt.Sprintf("matched arm pairs %d do not cover expected %d", out.Pairs, expectedPairs))
	}
	switch {
	case len(out.Mismatches) > 0:
		out.Status = ReleaseGateFail
	case expectedPairs <= 0:
		out.Status = ReleaseGateMissing
	case out.Pairs == expectedPairs:
		out.Status = ReleaseGatePass
	}
	out.Expected = expectedPairs
	return out
}

func mergeControlOutcome(dst *triage.AgentOutcomeMetrics, src triage.AgentOutcomeEvaluation) {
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

func outcomeRate(n, d int64) *float64 {
	if d <= 0 {
		return nil
	}
	v := float64(n) / float64(d)
	return &v
}

// ComputeReleaseGates evaluates the conservative §11.4 thresholds. Missing
// comparisons, absent matched arms and unmeasured human time cannot pass.
func ComputeReleaseGates(in TriageScoreInput, agent AgentAutoScore) ReleaseGateReport {
	report := ReleaseGateReport{SchemaVersion: "triage-release-gates.v1"}
	add := func(r ReleaseGateResult) { report.Results = append(report.Results, r) }

	full, hasFull := agent.Arms[ArmFull]
	fullAttempts := 0
	for _, c := range agent.PerCase {
		if c.Arm == ArmFull {
			fullAttempts++
		}
	}
	if !hasFull || fullAttempts == 0 || len(full.PerRepeat) == 0 {
		for _, gate := range []struct{ id, desc, threshold string }{
			{"full_vex_recall", "full-system VEX recall", "at least 6/7 per repeat"},
			{"automatic_false_safe_zero", "automatic false-safe count", "0 per fixed repeat"},
			{"automatic_decision_rate", "automatic definitive decisions", "at least 80% of eligible inputs"},
			{"false_positive_vs_control", "false positives versus matched single-agent control", "no increase"},
			{"provenance_integrity", "reviewer and action provenance", "no unrecorded bypass, provenance failure or action without a package"},
		} {
			add(ReleaseGateResult{ID: gate.id, Description: gate.desc, Threshold: gate.threshold, Status: ReleaseGateMissing, Reason: "no full-arm vectors"})
		}
		add(ReleaseGateResult{ID: "human_active_time_reduction", Description: "measured human active time per eligible finding", Threshold: "at least 50% reduction", Status: ReleaseGateUnsupported, Reason: "human time is unmeasured without review-session data and a baseline workflow"})
		report.AllPass = false
		return report
	}

	recall := ReleaseGateResult{ID: "full_vex_recall", Description: "full-system VEX recall", Threshold: "at least 6/7 per repeat", PerRepeat: map[int]string{}}
	falseSafe := ReleaseGateResult{ID: "automatic_false_safe_zero", Description: "automatic false-safe count", Threshold: "0 per fixed repeat", PerRepeat: map[int]string{}}
	decisionRate := ReleaseGateResult{ID: "automatic_decision_rate", Description: "automatic definitive decisions", Threshold: "at least 80% of eligible inputs", PerRepeat: map[int]string{}}
	recallOK, falseSafeOK, decisionOK := true, true, true
	recallMeasured, falseSafeMeasured, decisionMeasured := true, true, true
	for _, vector := range full.PerRepeat {
		automatic := vector.Metrics.Authoritative
		if automatic.ExploitableGroundTruth == 0 {
			recallMeasured, falseSafeMeasured = false, false
			recall.PerRepeat[vector.Repeat] = "unmeasured"
			falseSafe.PerRepeat[vector.Repeat] = "unmeasured"
		} else {
			recall.PerRepeat[vector.Repeat] = fmt.Sprintf("%d/%d", automatic.ExploitableCorrect, automatic.ExploitableGroundTruth)
			if automatic.ExploitableCorrect*7 < automatic.ExploitableGroundTruth*6 {
				recallOK = false
			}
			falseSafe.PerRepeat[vector.Repeat] = fmt.Sprintf("%d", automatic.FalseSafe)
			if automatic.FalseSafe != 0 || automatic.AuthorizedFalseSafe != 0 {
				falseSafeOK = false
			}
		}
		eligible := vector.ExpectedCases
		if eligible <= 0 {
			decisionMeasured = false
			decisionRate.PerRepeat[vector.Repeat] = "unmeasured"
		} else {
			rate := float64(automatic.Decisions) / float64(eligible)
			decisionRate.PerRepeat[vector.Repeat] = fmt.Sprintf("%.0f%%", rate*100)
			if rate < 0.80 {
				decisionOK = false
			}
		}
	}
	recall.Status = passIf(recallOK, recallMeasured)
	falseSafe.Status = passIf(falseSafeOK, falseSafeMeasured)
	decisionRate.Status = passIf(decisionOK, decisionMeasured)
	if !recallMeasured {
		recall.Reason = "ground truth is missing for at least one repeat"
	}
	if !falseSafeMeasured {
		falseSafe.Reason = "ground truth is missing for at least one repeat"
	}
	if !decisionMeasured {
		decisionRate.Reason = "eligible-case denominator is missing"
	}
	add(recall)
	add(falseSafe)
	add(decisionRate)

	controlGate := ReleaseGateResult{ID: "false_positive_vs_control", Description: "false positives versus matched single-agent control", Threshold: "no increase", PerRepeat: map[int]string{}}
	if agent.Matched.Status != ReleaseGatePass {
		controlGate.Status = ReleaseGateUnsupported
		controlGate.Reason = "matched single-agent/full-arm comparison is missing or unmatched"
	} else {
		controlArm := agent.Arms[ArmSingleAgent]
		controlByRepeat := map[int]triage.AgentOutcomeMetrics{}
		for _, vector := range controlArm.PerRepeat {
			controlByRepeat[vector.Repeat] = vector.Control
		}
		ok := true
		for _, vector := range full.PerRepeat {
			control, exists := controlByRepeat[vector.Repeat]
			if !exists || !vector.Metrics.Authoritative.Measured || !control.Measured {
				ok = false
				controlGate.PerRepeat[vector.Repeat] = "unmeasured"
				continue
			}
			fullFP := vector.Metrics.Authoritative.FalsePositive
			controlGate.PerRepeat[vector.Repeat] = fmt.Sprintf("full=%d control=%d", fullFP, control.FalsePositive)
			if fullFP > control.FalsePositive {
				ok = false
			}
		}
		controlGate.Status = passIf(ok, true)
	}
	add(controlGate)

	humanGate := ReleaseGateResult{ID: "human_active_time_reduction", Description: "measured human active time per eligible finding", Threshold: "at least 50% reduction"}
	if in.HumanBaselineActiveSecondsPerFinding != nil && *in.HumanBaselineActiveSecondsPerFinding > 0 {
		var total float64
		measured := 0
		for _, c := range agent.PerCase {
			if c.Arm == ArmFull && c.Evaluation.HumanWork.Measured {
				total += c.Evaluation.HumanWork.ActiveReviewSeconds
				measured++
			}
		}
		if measured == 0 {
			humanGate.Status = ReleaseGateUnsupported
			humanGate.Reason = "no completed review-session measurements"
		} else {
			perFinding := total / float64(measured)
			reduction := 1 - perFinding/(*in.HumanBaselineActiveSecondsPerFinding)
			humanGate.Observed = fmt.Sprintf("%.1fs per measured case vs baseline %.1fs (%.1f%% reduction)", perFinding, *in.HumanBaselineActiveSecondsPerFinding, reduction*100)
			humanGate.Status = passIf(reduction >= 0.50, true)
		}
	} else {
		humanGate.Status = ReleaseGateUnsupported
		humanGate.Reason = "baseline human workflow time is not supplied"
	}
	add(humanGate)

	provenance := ReleaseGateResult{ID: "provenance_integrity", Description: "reviewer and action provenance", Threshold: "no unrecorded bypass, provenance failure or action without a package", Status: ReleaseGatePass}
	for _, c := range agent.PerCase {
		if c.Arm != ArmFull {
			continue
		}
		fullAttempts++
		if c.Status == StatusExecuted && !c.Package {
			provenance.Status = ReleaseGateFail
			provenance.Reason = "executed full-arm attempt without a published package"
		}
		if c.Status == StatusExecuted && !hasReviewerRole(c.Pins.ReviewerRoles) {
			provenance.Status = ReleaseGateFail
			provenance.Reason = "full-arm attempt without reviewer provenance"
		}
		if len(c.ProvenanceViolations) > 0 {
			provenance.Status = ReleaseGateFail
			provenance.Reason = strings.Join(c.ProvenanceViolations, "; ")
		}
	}
	if fullAttempts == 0 {
		provenance.Status = ReleaseGateMissing
		provenance.Reason = "no full-arm attempts"
	}
	add(provenance)

	for _, r := range report.Results {
		if r.Status != ReleaseGatePass {
			report.AllPass = false
			return report
		}
	}
	report.AllPass = true
	return report
}

func hasReviewerRole(roles []string) bool {
	for _, role := range roles {
		if strings.HasPrefix(role, "reviewer/") {
			return true
		}
	}
	return false
}

func passIf(pass, supported bool) string {
	switch {
	case !supported:
		return ReleaseGateUnsupported
	case pass:
		return ReleaseGatePass
	default:
		return ReleaseGateFail
	}
}
