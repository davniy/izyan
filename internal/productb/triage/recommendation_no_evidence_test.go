package triage

import (
	"testing"
)

func TestInconclusiveRecommendationWithoutEvidence(t *testing.T) {
	answer := TriageAnswer{
		Exploitability: ExploitabilityInconclusive,
		Scope: TriageScope{
			Requested: TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap"},
			Analyzed:  TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap"},
			Coverage:  TriageCoverageCovered,
		},
		Limitations:      []string{"no measurement was recorded"},
		Confidence:       DecisionConfidenceLow,
		ConfidenceReason: "no measurement was recorded",
		Reason:           "The evidence does not establish either answer.",
		Basis:            TriageBasisInsufficientEvidence,
	}
	rec, err := BuildTriageRecommendation(RecommendationBuildInput{
		FindingID:                  "f",
		RunID:                      "r",
		SnapshotHash:               "snap",
		Scope:                      DecisionScope{Boundary: DecisionBoundaryExactRecords, SnapshotHash: "snap"},
		InvestigatorAssessmentHash: "i",
		VerificationReportHash:     "v",
		Triage:                     &answer,
		ReachabilityFacts:          []ReachabilityFact{},
	})
	if err != nil {
		t.Fatalf("no-evidence INCONCLUSIVE must publish advice, got %v", err)
	}
	if rec.RecommendationKind != HumanActionObtainEvidence {
		t.Fatalf("recommendation = %+v", rec)
	}
	if len(rec.ReachabilityFacts) != 0 || len(rec.DecisiveEvidenceRefs) != 0 {
		t.Fatalf("no-evidence advice invented facts or refs: %+v", rec)
	}
}
