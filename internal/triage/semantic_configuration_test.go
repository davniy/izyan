package triage

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestSemanticConfigurationRecommendation(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatal(err)
	}
	advisory := &Advisory{ID: "CVE-2024-0001", Summary: "Example advisory"}
	env := Env{Repo: repo, Graph: graph, Advisory: advisory}
	configArgs := map[string]any{"path": "main.go", "start": 1, "end": 8}
	source, hash, err := ExecuteObservation(context.Background(), env, KindRead, configArgs)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		category    Category
		scope       string
		reviewScope string
		condition   string
		stale       bool
		repair      bool
		narrow      bool
		measure     string
		want        Verdict
	}{
		{"verified defaults", CategoryRequiresConfiguration, "default_configuration", "default_configuration", "", false, false, false, "", VerdictNotAffected},
		{"verified wiring", CategoryCodeNotReachable, "shipped_code", "shipped_code", "", false, false, false, "", VerdictNotAffected},
		{"different scope", CategoryRequiresConfiguration, "default_configuration", "shipped_code", "", false, false, false, "", VerdictUnknown},
		{"unmeasured setting", CategoryRequiresConfiguration, "default_configuration", "default_configuration", "a remote switch is disabled", false, false, false, "", VerdictUnknown},
		{"stale evidence", CategoryRequiresConfiguration, "default_configuration", "default_configuration", "", true, false, false, "", VerdictUnknown},
		{"perimeter remains unconfirmed", CategoryPerimeterProtected, "shipped_code", "shipped_code", "", false, false, false, "", VerdictUnknown},
		{"reviewer clarifies scope", CategoryRequiresConfiguration, "default_configuration", "default_configuration", "", false, true, false, "", VerdictNotAffected},
		{"reviewer narrows unscoped conclusion", CategoryCodeNotReachable, "default_configuration", "default_configuration", "", false, false, true, "", VerdictNotAffected},
		{"investigator measures during profile repair", CategoryCodeNotReachable, "shipped_code", "shipped_code", "", false, false, false, "investigator", VerdictNotAffected},
		{"reviewer measures during profile repair", CategoryCodeNotReachable, "shipped_code", "shipped_code", "", false, false, true, "reviewer", VerdictNotAffected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := Observation{ID: "profile-1", Kind: KindRead, Args: configArgs, Result: source, Hash: hash}
			if tc.stale {
				obs.Result = "different contents"
				obs.Hash = obsHashText(obs.Result)
			}
			configuration := semanticConfiguration{
				Scope: tc.scope, Prerequisite: "An optional route requires a configured handler.",
				Exclusion: "That handler is absent from the source profile.", Boundary: "The default execution of this snapshot.",
				Observations: []string{obs.ID},
			}
			var reviewed *semanticConfiguration
			proposed := &configuration
			if tc.narrow {
				proposed = nil
				reviewed = &configuration
			} else if tc.scope != tc.reviewScope {
				reviewed = &semanticConfiguration{Scope: tc.reviewScope, Observations: []string{obs.ID}}
			}
			reply := func(answer finalAnswer) Reply {
				body, err := json.Marshal(map[string]finalAnswer{"final": answer})
				if err != nil {
					t.Fatal(err)
				}
				return Reply{Content: string(body)}
			}
			initial := finalAnswer{
				Category: tc.category, Summary: "Review the source configuration.",
				DeploymentCondition: tc.condition, Configuration: proposed,
				Claims: []Claim{{Statement: "The product's own wiring.", Observations: []string{obs.ID}}},
			}
			confirmed := finalAnswer{
				Assessment: assessmentAccept, Summary: "The scoped exclusion holds.",
				Configuration: reviewed, Claims: []Claim{{Statement: "I verified the configuration.", Observations: []string{obs.ID}}},
			}
			proposal := &scriptedTriageCompleter{replies: []Reply{reply(initial)}}
			if tc.measure == "investigator" {
				confirmed.Claims[0].Observations = []string{"obs-1"}
			}
			replies := []Reply{reply(confirmed)}
			if tc.repair {
				initial := confirmed
				initial.DeploymentCondition = "The invocation uses the stated defaults."
				replies = append([]Reply{reply(initial)}, replies...)
			}
			review := &scriptedTriageCompleter{replies: replies}
			if tc.measure != "" {
				completer, answer, id := proposal, initial, "obs-1"
				if tc.measure == "reviewer" {
					completer, answer, id = review, confirmed, "review-obs-1"
				}
				profile := *answer.Configuration
				answer.Configuration = &profile
				profile.Observations = nil
				missingRead := reply(answer)
				profile.Observations = []string{id}
				completer.replies = []Reply{
					missingRead, {Content: `{"tool":"read","args":{"path":"main.go","start":1,"end":8}}`}, reply(answer),
				}
			}
			d := &Decision{Category: CategoryUncertain, Verdict: VerdictUnknown, Semantic: &SemanticReview{}}
			cfg := Config{Case: Case{CVE: advisory.ID, RepoPath: repo}, Completer: proposal,
				SemanticReviewer: &FallbackSpec{Completer: review}}
			runSemantic(context.Background(), cfg, env, graph, []Observation{obs}, d)
			if d.Semantic.RecommendationVerdict != tc.want {
				t.Fatalf("recommendation = %v, want %s", d.Semantic, tc.want)
			}
			if tc.repair && len(review.calls) != 2 {
				t.Fatal("reviewer did not clarify the scope")
			}
			if tc.measure != "" && d.Usage.ToolCalls != 1 {
				t.Fatalf("tool calls = %d, want the single profile read", d.Usage.ToolCalls)
			}
			if tc.want == VerdictNotAffected {
				if d.Semantic.Configuration == nil || !strings.Contains(d.Semantic.RecommendationLabel(), configuration.scopeLabel()) {
					t.Fatal("accepted recommendation lost its scope")
				}
				var report strings.Builder
				writeSemanticMarkdown(&report, d.Semantic)
				if !strings.Contains(report.String(), configuration.Boundary) {
					t.Fatal("report omitted the scope boundary")
				}
			} else if d.Semantic.Configuration != nil {
				t.Fatal("unconfirmed scope was published")
			}
			if got := vexDocumentFor(d).Statements[0].Status; got != "under_investigation" {
				t.Fatalf("official VEX status = %s", got)
			}
		})
	}
}
