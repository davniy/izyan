package triage

import "testing"

func TestSemanticAnswerAllowsFreeformEvidence(t *testing.T) {
	answer := &finalAnswer{
		Category: CategoryRuntimeProtected,
		Summary:  "The input is constrained by a product-specific control.",
		Claims:   []Claim{{Statement: "The control normalizes the input.", Observations: []string{"obs-1"}}},
	}
	obs := map[string]Observation{"obs-1": {ID: "obs-1", Result: "source snippet"}}
	if problem := semanticAnswerProblem(answer, obs); problem != "" {
		t.Fatal(problem)
	}
	answer.Claims[0].Observations = []string{"invented"}
	if problem := semanticAnswerProblem(answer, obs); problem == "" {
		t.Fatal("invented citation was accepted")
	}
	answer.Claims[0].Observations = []string{"obs-1"}
	obs["obs-1"] = Observation{ID: "obs-1", Error: "unavailable"}
	if problem := semanticAnswerProblem(answer, obs); problem == "" {
		t.Fatal("failed observation was accepted")
	}
}

func TestSemanticBenchProjectionDoesNotChangeDecision(t *testing.T) {
	d := &Decision{
		Verdict:  VerdictUnknown,
		Category: CategoryUncertain,
		Semantic: &SemanticReview{Recommendation: CategoryRuntimeProtected},
	}
	projected := semanticBenchProjection(map[string]*Decision{"case": d})["case"]
	if projected.Verdict != VerdictNotAffected || !projected.Policy.Accepted {
		t.Fatal("agreed recommendation not scored")
	}
	if d.Verdict != VerdictUnknown || d.Policy.Accepted {
		t.Fatal("authoritative decision was modified")
	}
	if got := vexDocumentFor(d).Statements[0].Status; got != "under_investigation" {
		t.Fatalf("experimental VEX status = %s", got)
	}
}
