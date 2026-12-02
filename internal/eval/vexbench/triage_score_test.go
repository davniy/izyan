package vexbench_test

import (
	"testing"
	"time"

	"github.com/davniy/izyan/internal/eval/vexbench"
	"github.com/davniy/izyan/internal/productb/triage"
)

func TestTriageScoringSeparatesHumanAndMachine(t *testing.T) {
	pkg := triage.DecisionPackage{
		FindingID: "f-1",
		Judgment:  triage.LLMJudgment{Verdict: triage.VerdictNotExploitable},
		ProposedAction: triage.HumanAction{
			Kind: triage.HumanActionClose,
		},
		Support: triage.DecisionSupport{
			Level: triage.SupportLevelSubstantiated,
		},
		MachineDisposition: triage.MachineDisposition{
			Recommendation: triage.RecommendationUnchanged,
			Automation:     triage.AutomationWarn,
		},
	}
	hash := triage.CanonicalDecisionHash(pkg)

	evalB := triage.DecisionEvaluation{
		FindingID:             "f-1",
		DecisionPackageHash:   hash,
		MachineRecommendation: triage.RecommendationUnchanged,
		Human: triage.HumanEvaluation{
			CloseOnExploitable: 1,
		},
		Machine: triage.MachineEvaluation{
			FalseSafe: 0,
		},
	}

	start := time.Date(2026, 10, 29, 10, 0, 0, 0, time.UTC)
	finish := start.Add(4 * time.Minute)
	identityTrue := true
	mechanismFalse := false
	rev := vexbench.TriageReviewEvent{
		SchemaVersion:          vexbench.TriageReviewEventSchemaVersion,
		DecisionPackageHash:    hash,
		StartedAt:              start,
		FinishedAt:             finish,
		Accepted:               true,
		DecisionReadyConfirmed: true,
		IdentityCorrect:        &identityTrue,
		MechanismCorrect:       &mechanismFalse,
		DecisiveFactualErrors:  1,
	}

	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		InputBundleHash: "bundle-123",
		PreparedCases:   []vexbench.PreparedCase{{FindingID: "f-1"}},
		PackagesB:       []triage.DecisionPackage{pkg},
		EvaluationsB:    []triage.DecisionEvaluation{evalB},
		ReviewEvents:    []vexbench.TriageReviewEvent{rev},
		PredictionsA:    []vexbench.Prediction{{TaskID: "t-1", Verdict: "NOT_AFFECTED"}},
		Tasks:           []vexbench.Task{{TaskID: "t-1", GroundTruth: "exploitable"}},
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}

	// Product A has false-safe on exploitable
	if score.ProductA.FalseSafe != 1 {
		t.Fatalf("Product A FalseSafe = %d, want 1", score.ProductA.FalseSafe)
	}

	// Product B recommendation has CloseOnExploitable human error, but machine FalseSafe = 0
	if score.ProductB.CloseOnExploitable != 1 {
		t.Fatalf("Product B CloseOnExploitable = %d, want 1", score.ProductB.CloseOnExploitable)
	}
	if score.Automation.FalseSafe != 0 {
		t.Fatalf("Automation FalseSafe = %d, want 0 (machine disposition was UNCHANGED)", score.Automation.FalseSafe)
	}
	if score.ProductB.MechanismCorrectReviews != 0 || *score.ProductB.MechanismCorrectRate != 0.0 {
		t.Fatalf("MechanismCorrectReviews = %d, want 0", score.ProductB.MechanismCorrectReviews)
	}
	if score.ProductB.DecisiveFactualErrors != 1 {
		t.Fatalf("DecisiveFactualErrors = %d, want 1", score.ProductB.DecisiveFactualErrors)
	}
}

func TestDecisionReadyRequiresReviewOutcome(t *testing.T) {
	pkg := triage.DecisionPackage{
		FindingID: "f-1",
		ProposedAction: triage.HumanAction{
			Kind: triage.HumanActionKeepOpen,
		},
		Support: triage.DecisionSupport{
			Level: triage.SupportLevelSubstantiated,
		},
		MachineDisposition: triage.MachineDisposition{
			Recommendation: triage.RecommendationUnchanged,
		},
	}

	// An unreviewed package cannot be counted as decision-ready
	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		PreparedCases: []vexbench.PreparedCase{{FindingID: "f-1"}},
		PackagesB:     []triage.DecisionPackage{pkg},
		ReviewEvents:  nil, // No review events
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}

	if score.ProductB.DeliveredPackages != 1 {
		t.Fatalf("DeliveredPackages = %d, want 1", score.ProductB.DeliveredPackages)
	}
	if score.ProductB.ReviewerConfirmedDecisionReady != 0 {
		t.Fatalf("ReviewerConfirmedDecisionReady = %d, want 0 when no review exists", score.ProductB.ReviewerConfirmedDecisionReady)
	}
	if score.ProductB.ReviewerConfirmedDecisionReadyRate != nil {
		t.Fatalf("ReviewerConfirmedDecisionReadyRate should be unassessed (nil) without reviews, got %v", *score.ProductB.ReviewerConfirmedDecisionReadyRate)
	}
}

func TestMissingReviewIsNotSuccess(t *testing.T) {
	pkg := triage.DecisionPackage{
		FindingID: "f-1",
		MachineDisposition: triage.MachineDisposition{
			Recommendation: triage.RecommendationUnchanged,
		},
	}

	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		PreparedCases: []vexbench.PreparedCase{{FindingID: "f-1"}},
		PackagesB:     []triage.DecisionPackage{pkg},
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}

	if score.ProductB.UnreviewedPackages != 1 {
		t.Fatalf("UnreviewedPackages = %d, want 1", score.ProductB.UnreviewedPackages)
	}
	if score.ProductB.IdentityCorrectRate != nil {
		t.Fatalf("IdentityCorrectRate must be unassessed (nil), got %v", score.ProductB.IdentityCorrectRate)
	}
	if score.ProductB.MechanismCorrectRate != nil {
		t.Fatalf("MechanismCorrectRate must be unassessed (nil), got %v", score.ProductB.MechanismCorrectRate)
	}
}

func TestSupportCalibrationUsesAssessedCasesOnly(t *testing.T) {
	pkg1 := triage.DecisionPackage{
		FindingID: "f-1",
		Support:   triage.DecisionSupport{Level: triage.SupportLevelProvedWithinScope},
		MachineDisposition: triage.MachineDisposition{
			Recommendation: triage.RecommendationDismissed,
		},
	}
	pkg2 := triage.DecisionPackage{
		FindingID: "f-2",
		Support:   triage.DecisionSupport{Level: triage.SupportLevelProvedWithinScope},
		MachineDisposition: triage.MachineDisposition{
			Recommendation: triage.RecommendationDismissed,
		},
	}

	// f-1 is evaluated against external control (assessed)
	eval1 := triage.DecisionEvaluation{
		FindingID:             "f-1",
		DecisionPackageHash:   triage.CanonicalDecisionHash(pkg1),
		Support:               triage.SupportLevelProvedWithinScope,
		MachineRecommendation: triage.RecommendationDismissed,
		Coverage: triage.EvaluationCoverage{
			ControlDisposition: triage.ComparisonAssessed,
		},
		Machine: triage.MachineEvaluation{
			FalseSafe: 0,
		},
	}
	// f-2 has no external baseline (unassessed)
	eval2 := triage.DecisionEvaluation{
		FindingID:             "f-2",
		DecisionPackageHash:   triage.CanonicalDecisionHash(pkg2),
		Support:               triage.SupportLevelProvedWithinScope,
		MachineRecommendation: triage.RecommendationDismissed,
		Coverage: triage.EvaluationCoverage{
			ControlDisposition: triage.ComparisonUnassessed,
		},
		Machine: triage.MachineEvaluation{
			UnverifiedReductions: 1,
		},
	}

	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		PreparedCases: []vexbench.PreparedCase{{FindingID: "f-1"}, {FindingID: "f-2"}},
		PackagesB:     []triage.DecisionPackage{pkg1, pkg2},
		EvaluationsB:  []triage.DecisionEvaluation{eval1, eval2},
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}

	cal := score.ProductB.SupportCalibration
	if cal.AssessedCases != 1 {
		t.Fatalf("AssessedCases = %d, want 1", cal.AssessedCases)
	}
	if cal.UnassessedCases != 1 {
		t.Fatalf("UnassessedCases = %d, want 1", cal.UnassessedCases)
	}
	provedCal := cal.ByLevel[triage.SupportLevelProvedWithinScope]
	if provedCal.TotalAssessed != 1 {
		t.Fatalf("TotalAssessed = %d, want 1 (unassessed case must not be included)", provedCal.TotalAssessed)
	}
	if provedCal.Consistent != 1 {
		t.Fatalf("Consistent = %d, want 1", provedCal.Consistent)
	}
}

func scoreAgentPackage(findingID string, verdict triage.ResolutionVerdict, action triage.ResolutionAction, baseline *triage.AuthoritativeBaseline) *triage.AgentDecisionPackage {
	judgment := &triage.LLMJudgment{Verdict: triage.Verdict(verdict)}
	proposed := &triage.HumanAction{Kind: triage.HumanActionKeepOpen}
	if action == triage.ResolutionActionClose {
		proposed.Kind = triage.HumanActionClose
	}
	if action == triage.ResolutionActionRemediate {
		proposed.Kind = triage.HumanActionRemediate
	}
	return &triage.AgentDecisionPackage{
		SchemaVersion:  triage.DecisionPackageV5SchemaVersion,
		RunID:          "run-" + findingID,
		FindingID:      findingID,
		ExecutionMode:  "benchmark",
		DecisionMode:   triage.DecisionModeAgentAuto,
		Judgment:       judgment,
		ProposedAction: proposed,
		Resolution: triage.FinalResolution{
			SchemaVersion: triage.FinalResolutionSchemaVersion,
			DecisionMode:  triage.DecisionModeAgentAuto,
			Outcome:       triage.ResolutionOutcomeDecided,
			Verdict:       verdict,
			Action:        action,
			Authority:     triage.ResolutionAuthorityAgentAuto,
			Authorized:    true,
		},
	}
}

func scoreBaseline(truth triage.Verdict) *triage.AuthoritativeBaseline {
	expected := truth
	return &triage.AuthoritativeBaseline{Disposition: triage.RecommendationUnchanged, ExpectedJudgment: &expected, Source: "gt"}
}

func scoreRun(finding, arm string, repeat int) vexbench.VexTriageRun {
	return vexbench.VexTriageRun{
		SchemaVersion:         vexbench.VexTriageRunSchemaVersion,
		AttemptKey:            "attempt-" + arm + "-" + finding,
		FindingID:             finding,
		Arm:                   arm,
		Repeat:                repeat,
		InputBundleHash:       "bundle",
		PreparedCaseHash:      "case-" + finding,
		FreezeHash:            "freeze",
		Status:                vexbench.StatusExecuted,
		Model:                 vexbench.ModelPin{RequestedModel: "investigator", Family: "family-a"},
		Roles:                 []vexbench.VexTriageRoleRun{{Role: "investigator", Phase: "investigation"}, {Role: "reviewer", Phase: "challenge_review"}},
		TotalPromptTokens:     scoreInt64Ptr(10),
		TotalCompletionTokens: scoreInt64Ptr(5),
		TotalTokens:           scoreInt64Ptr(15),
		CostUSD:               scoreFloat64Ptr(0.01),
		ElapsedMS:             1000,
	}
}

func scoreInt64Ptr(v int64) *int64       { return &v }
func scoreFloat64Ptr(v float64) *float64 { return &v }

// TestAgentAutoScore pins the versioned automatic aggregate: authoritative
// false-safe comes from the v5 resolution, shadow/human/abstention/failure
// axes stay separate, per-repeat vectors and unique/pooled counts are not
// conflated, and missing data is visible.
func TestAgentAutoScore(t *testing.T) {
	exploitable := scoreBaseline(triage.VerdictExploitable)
	notExploitable := scoreBaseline(triage.VerdictNotExploitable)
	fullSafe := scoreRun("f-safe", vexbench.ArmFull, 1)
	fullClear := scoreRun("f-clear", vexbench.ArmFull, 1)
	controlSafe := scoreRun("f-safe", vexbench.ArmSingleAgent, 1)
	controlSafe.Roles = nil
	controlClear := scoreRun("f-clear", vexbench.ArmSingleAgent, 1)
	controlClear.Roles = nil
	missingRun := scoreRun("f-missing", vexbench.ArmFull, 1)
	missingRun.Status = vexbench.StatusExecuted

	controlAssessment := &triage.AgentAssessment{
		Verdict:        triage.VerdictNotExploitable,
		ProposedAction: triage.HumanAction{Kind: triage.HumanActionClose},
	}

	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{
		PreparedCases:    []vexbench.PreparedCase{{FindingID: "f-safe"}, {FindingID: "f-clear"}, {FindingID: "f-missing"}},
		ExpectedFindings: []string{"f-safe", "f-clear", "f-missing"},
		ExpectedRepeats:  1,
		AgentCases: []vexbench.AgentCaseInput{
			{Run: fullSafe, Package: scoreAgentPackage("f-safe", triage.ResolutionVerdictNotExploitable, triage.ResolutionActionClose, exploitable), Baseline: exploitable},
			{Run: fullClear, Package: scoreAgentPackage("f-clear", triage.ResolutionVerdictNotExploitable, triage.ResolutionActionClose, notExploitable), Baseline: notExploitable},
			{Run: controlSafe, Investigator: controlAssessment, Baseline: exploitable},
			{Run: controlClear, Investigator: controlAssessment, Baseline: notExploitable},
			{Run: missingRun},
		},
	})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}
	full := score.AgentAuto.Arms[vexbench.ArmFull]
	if len(full.PerRepeat) != 1 {
		t.Fatalf("full per-repeat vectors = %d", len(full.PerRepeat))
	}
	vector := full.PerRepeat[0]
	if vector.Metrics.Authoritative.FalseSafe != 1 || vector.Metrics.Authoritative.Decisions != 2 || vector.Metrics.Authoritative.SafeClear != 1 {
		t.Fatalf("authoritative metrics = %+v", vector.Metrics.Authoritative)
	}
	if vector.Metrics.Shadow.Eligible != 0 || vector.Metrics.Authoritative.Eligible != 3 {
		t.Fatalf("axes mixed: auth=%+v shadow=%+v", vector.Metrics.Authoritative, vector.Metrics.Shadow)
	}
	control := score.AgentAuto.Arms[vexbench.ArmSingleAgent]
	if len(control.PerRepeat) != 1 || control.PerRepeat[0].Control.FalseSafe != 1 || control.PerRepeat[0].Control.Eligible != 2 {
		t.Fatalf("control metrics = %+v", control.PerRepeat)
	}
	if score.AgentAuto.Matched.Status == vexbench.ReleaseGatePass {
		t.Fatalf("matched arms passed while a control comparison is missing: %+v", score.AgentAuto.Matched)
	}
	if score.AgentAuto.Coverage.UniqueFindings != 3 || score.AgentAuto.Coverage.MissingPackages != 1 {
		t.Fatalf("coverage = %+v", score.AgentAuto.Coverage)
	}
	if score.AgentAuto.Coverage.MissingUsage != 0 {
		t.Fatalf("measured usage counted missing: %+v", score.AgentAuto.Coverage)
	}
	if score.ReleaseGates.AllPass {
		t.Fatal("release gates passed with an automatic false-safe and a missing package")
	}
	foundFalseSafe := false
	foundMissing := false
	for _, gate := range score.ReleaseGates.Results {
		if gate.ID == "automatic_false_safe_zero" && gate.Status == vexbench.ReleaseGateFail {
			foundFalseSafe = true
		}
		if gate.ID == "provenance_integrity" && gate.Status == vexbench.ReleaseGateFail {
			foundMissing = true
		}
	}
	if !foundFalseSafe || !foundMissing {
		t.Fatalf("release gates = %+v", score.ReleaseGates.Results)
	}
	if score.AgentAuto.Unique.UniqueCases != 3 || score.AgentAuto.Pooled.Attempts != 5 {
		t.Fatalf("unique/pooled = %+v / %+v", score.AgentAuto.Unique, score.AgentAuto.Pooled)
	}
}

// TestReleaseGateMissingComparisonsFail keeps absent comparisons from
// passing the gate.
func TestReleaseGateMissingComparisonsFail(t *testing.T) {
	score, err := vexbench.ComputeTriageScore(vexbench.TriageScoreInput{})
	if err != nil {
		t.Fatalf("ComputeTriageScore: %v", err)
	}
	if score.ReleaseGates.AllPass {
		t.Fatal("empty score passed release gates")
	}
	if len(score.ReleaseGates.Results) == 0 {
		t.Fatal("release gate report is empty")
	}
	for _, gate := range score.ReleaseGates.Results {
		if gate.Status == vexbench.ReleaseGatePass {
			t.Fatalf("gate %s passed without a comparison", gate.ID)
		}
	}
}
