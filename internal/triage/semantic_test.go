package triage

import (
	"context"
	"strings"
	"testing"
)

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

func TestSemanticInvestigationAndReview(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatal(err)
	}
	adv := &Advisory{ID: "CVE-2024-0001", Summary: "vulnlib vulnerability"}
	for _, tc := range []struct {
		name     string
		category Category
		want     Category
	}{
		{"agree", CategoryRuntimeProtected, CategoryRuntimeProtected},
		{"disagree", CategoryVulnerable, CategoryUncertain},
		{"abstain", CategoryUncertain, CategoryUncertain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &scriptedTriageCompleter{replies: []Reply{
				{Content: `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"}}`},
				{Content: `{"final":{"category":"runtime_protected","summary":"Product-specific analysis","claims":[{"statement":"ServeAgent is declared","observations":["obs-1"]}]}}`},
			}}
			reviewer := &scriptedTriageCompleter{replies: []Reply{
				{Content: `{"tool":"search","args":{"subject":"vulnlib.Run","scope":"first_party"}}`},
				{Content: `{"final":{"category":"` + string(tc.category) + `","summary":"Independent analysis","claims":[{"statement":"Call site exists","observations":["review-obs-1","obs-1"]}]}}`},
			}}
			cfg := Config{
				Case:      Case{CVE: adv.ID, RepoPath: repo},
				Completer: primary,

				SemanticReviewer: &FallbackSpec{Model: "reviewer", Completer: reviewer},
			}
			d := &Decision{Verdict: VerdictUnknown, Category: CategoryUncertain, Semantic: &SemanticReview{}}
			runSemantic(context.Background(), cfg, Env{Repo: repo, Advisory: adv}, g, nil, d)
			if d.Error != "" || d.Semantic.Recommendation != tc.want {
				t.Fatalf("recommendation = %s, error = %s, reason = %s", d.Semantic.Recommendation, d.Error, d.Semantic.Reason)
			}
			if d.Verdict != VerdictUnknown || d.Policy.Accepted {
				t.Fatal("experimental result changed official verdict")
			}
			if len(reviewer.calls) != 2 || !strings.Contains(lastUserMessage(t, reviewer.calls[0]), "obs-1") {
				t.Fatal("reviewer did not receive primary evidence")
			}
			if strings.Contains(primary.calls[0].System, "Decision table") {
				t.Fatal("formal policy leaked into the semantic prompt")
			}
		})
	}
}
