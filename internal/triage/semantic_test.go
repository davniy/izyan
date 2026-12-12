package triage

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/affected"
)

func TestSemanticPackageGraphReportsDirectImporters(t *testing.T) {
	packages := []affected.Package{
		{ImportPath: "example.com/app", Imports: []string{"example.com/wrapper"}},
		{ImportPath: "example.com/wrapper", Imports: []string{"example.com/lib/parser"}},
		{ImportPath: "example.com/lib/parser", GoFiles: []string{"parser_linux.go"}, IgnoredGoFiles: []string{"parser_windows.go"}},
	}
	paths := []string{"example.com/lib/parser", "example.com/lib/other", "example.com/lib"}
	result := renderSemanticPackageGraph(packages, packageGraphProfile{Packages: paths, SelectedGoFiles: true, PackageInventory: true})
	for _, want := range []string{
		"example.com/lib/parser: in_graph=true direct_importers=example.com/wrapper",
		"example.com/lib/other: in_graph=false",
		"example.com/lib: in_graph=true direct_importers=example.com/wrapper",
		`go_files=["parser_linux.go"] ignored_go_files=["parser_windows.go"]`,
		`matched_packages=["example.com/lib/parser"] package_count=1 inventory_complete=true`,
		`matched_packages=[] package_count=0 inventory_complete=true`,
	} {
		if !strings.Contains(result, want) {
			t.Errorf("missing %q in %s", want, result)
		}
	}
	if previous := renderSemanticPackageGraph(packages, packageGraphProfile{Packages: paths, Tests: true}); !strings.Contains(previous, "go list -deps -test ./...") || strings.Contains(previous, "go_files=") || strings.Contains(previous, "matched_packages=") {
		t.Fatalf("old package graph changed: %s", previous)
	}
}

func TestSemanticPackageGraphReplaysRootModule(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n\nrequire example.com/vulnlib v0.0.0\nreplace example.com/vulnlib => ./nested\n")
	writeLeanTriageFile(t, repo, "main.go", "package product\n")
	writeLeanTriageFile(t, repo, "main_test.go", "package product\n\nimport _ \"example.com/vulnlib/lang\"\n")
	writeLeanTriageFile(t, repo, "go.work", "go 1.22\n\nuse (\n.\n./nested\n)\n")
	writeLeanTriageFile(t, repo, "nested/go.mod", "module example.com/vulnlib\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "nested/lang/lib.go", "package lang\n")
	ctx := context.Background()
	env := Env{Repo: repo, Advisory: releaseClosureAdvisory("Run")}
	env.Advisory.Affected[0].ImportPaths = []string{"example.com/vulnlib/lang"}
	graph := measureSemanticPackageGraph(ctx, env, Config{})
	if graph.Error != "" || !strings.Contains(graph.Result, "example.com/vulnlib/lang: in_graph=false") {
		t.Fatalf("test dependency entered the production measurement: %+v", graph)
	}
	graph.Args["tests"] = true
	legacy, err := replayPackageGraph(ctx, env, graph.Args)
	if err != nil || !strings.Contains(legacy, "example.com/vulnlib/lang: in_graph=true") {
		t.Fatalf("test-inclusive replay = %q, err = %v", legacy, err)
	}
	graph.Args["tests"] = false
	data, err := json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	var saved Observation
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	read := Observation{ID: "obs-1", Kind: KindRead, Args: map[string]any{"path": "main.go", "start": 1, "end": 1}}
	read.Result, read.Hash, err = ExecuteObservation(ctx, env, read.Kind, read.Args)
	if err != nil {
		t.Fatal(err)
	}
	answer := &finalAnswer{Configuration: &semanticConfiguration{Scope: "shipped_code",
		Prerequisite: "The dependency enters the build", Exclusion: "The root graph excludes the dependency", Boundary: "Root module only",
		Observations: []string{read.ID, saved.ID}}}
	obs := map[string]Observation{read.ID: read, saved.ID: saved}
	if problem := replaySemanticConfiguration(ctx, env, answer, obs); problem != "" {
		t.Fatal(problem)
	}
	answer.Configuration.Scope = "default_configuration"
	if _, problem := semanticConfigurationMeasurements(answer, obs); problem == "" {
		t.Fatal("build graph was accepted as evidence of configuration defaults")
	}
	answer.Configuration.Scope = "shipped_code"
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n\nrequire example.com/vulnlib v1.0.0\nreplace example.com/vulnlib => ./nested\n")
	writeLeanTriageFile(t, repo, "use.go", "package product\nimport _ \"example.com/vulnlib/lang\"\n")
	if problem := replaySemanticConfiguration(ctx, env, answer, obs); !strings.Contains(problem, saved.ID) {
		t.Fatalf("changed package graph was accepted: %q", problem)
	}
}

func TestSemanticAnswerAllowsFreeformEvidence(t *testing.T) {
	answer := &finalAnswer{
		Category: CategoryRuntimeProtected,
		Summary:  "The input is constrained by a product-specific control.",
		Claims:   []Claim{{Statement: "The control normalizes the input.", Observations: []string{"obs-1"}}},
	}
	obs := map[string]Observation{"obs-1": {ID: "obs-1", Result: "source snippet"}}
	if problem, _ := semanticAnswerProblem(answer, obs); problem != "" {
		t.Fatal(problem)
	}
	answer.Claims[0].Observations = []string{"invented"}
	if problem, badCitation := semanticAnswerProblem(answer, obs); problem == "" || !badCitation {
		t.Fatal("invented citation was accepted")
	}
	answer.Claims[0].Observations = []string{"obs-1"}
	obs["obs-1"] = Observation{ID: "obs-1", Error: "unavailable"}
	if problem, badCitation := semanticAnswerProblem(answer, obs); problem == "" || !badCitation {
		t.Fatal("failed observation was accepted")
	}
	for _, status := range []string{govulncheckStatusFailed, govulncheckStatusUnavailable, govulncheckStatusTimeout, govulncheckStatusOK} {
		obs["obs-1"] = govulncheckObservation("obs-1", nil, &GovulncheckScan{Status: status})
		problem, badCitation := semanticAnswerProblem(answer, obs)
		if accepted := problem == "" && !badCitation; accepted != (status == govulncheckStatusOK) {
			t.Errorf("scan status %s: accepted=%t, problem=%q", status, accepted, problem)
		}
	}
}

func TestSemanticBenchProjectionDoesNotChangeDecision(t *testing.T) {
	d := &Decision{
		Verdict:  VerdictUnknown,
		Category: CategoryUncertain,
		Semantic: &SemanticReview{RecommendationVerdict: VerdictNotAffected},
	}
	projected := semanticBenchProjection(map[string]*Decision{"case": d})
	bench := ScoreBench([]BenchCase{{
		TaskID: "case", GroundTruth: "not_exploitable", GroundTruthCategory: string(CategoryRuntimeProtected),
	}}, projected)
	if bench.Correct != 1 || bench.CategoryCorrect != 0 || !projected["case"].Policy.Accepted {
		t.Fatalf("binary-only agreement scored incorrectly: %+v", bench)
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
		name        string
		assessment  semanticAssessment
		issue       string
		want        Category
		wantVerdict Verdict
	}{
		{"accepts a bare assessment without classifying", assessmentAccept, "", CategoryRuntimeProtected, VerdictNotAffected},
		{"identifies a decisive missing fact", assessmentNeedsEvidence, "Check whether the deployment enables the feature.", CategoryUncertain, VerdictUnknown},
		{"identifies a contradiction", assessmentContradicted, "The cited call bypasses the proposed control.", CategoryUncertain, VerdictUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &scriptedTriageCompleter{replies: []Reply{
				{Content: `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"}}`},
				{Content: `{"final":{"category":"runtime_protected","summary":"Product-specific analysis","claims":[{"statement":"ServeAgent is declared","observations":["obs-1"]}]}}`},
			}}
			claims := `[{"statement":"Call site exists","observations":["review-obs-1","obs-1"]}]`
			if tc.assessment == assessmentNeedsEvidence {
				claims = "[]"
			}
			assessment := `{"assessment":"` + string(tc.assessment) + `","summary":"Independent review","decisive_issue":"` + tc.issue + `","claims":` + claims + `}`
			if tc.assessment != assessmentAccept {
				assessment = `{"final":` + assessment + `}`
			}
			reviewer := &scriptedTriageCompleter{replies: []Reply{
				{Content: `{"tool":"search","args":{"subject":"vulnlib.Run","scope":"first_party"}}`},
				{Content: assessment},
			}}
			cfg := Config{
				Case:      Case{CVE: adv.ID, RepoPath: repo},
				Completer: primary,
				Model:     "investigator",

				SemanticReviewer: &FallbackSpec{Model: "reviewer", Completer: reviewer},
			}
			d := &Decision{Verdict: VerdictUnknown, Category: CategoryUncertain, Semantic: &SemanticReview{}}
			runSemantic(context.Background(), cfg, Env{Repo: repo, Advisory: adv}, g, nil, d)
			if d.Error != "" || d.Semantic.Recommendation != tc.want || d.Semantic.RecommendationVerdict != tc.wantVerdict {
				t.Fatalf("recommendation = %s, error = %s, reason = %s", d.Semantic.RecommendationLabel(), d.Error, d.Semantic.Reason)
			}
			if d.Verdict != VerdictUnknown || d.Policy.Accepted {
				t.Fatal("experimental result changed official verdict")
			}
			if got := vexDocumentFor(d).Statements[0].Status; got != "under_investigation" {
				t.Fatalf("official VEX status = %s", got)
			}
			if tc.issue != "" && d.Semantic.Reason != tc.issue {
				t.Fatalf("analyst did not receive the decisive issue: %q", d.Semantic.Reason)
			}
			if d.Model.Requested != cfg.Model || d.Semantic.ReviewerModel.Requested != cfg.SemanticReviewer.Model {
				t.Fatal("configured model identities were lost")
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

func TestSemanticRecommendationsRequireDeploymentEvidence(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatal(err)
	}
	advisory := &Advisory{ID: "CVE-2024-0001", Summary: "Example advisory"}
	claims := []Claim{{Statement: "The snapshot ships a default profile.", Observations: []string{"profile-1"}}}
	seed := []Observation{{ID: "profile-1", Kind: KindRead, Result: "A default profile is present in the source tree."}}
	for _, tc := range []struct {
		category          Category
		proposalCondition string
		reviewCondition   string
		want              Verdict
		wantCheck         string
	}{
		{category: CategoryPerimeterProtected, want: VerdictUnknown, wantCheck: "effective network exposure"},
		{category: CategoryRequiresConfiguration, want: VerdictUnknown, wantCheck: "effective configuration"},
		{category: CategoryRequiresEnvironment, want: VerdictUnknown, wantCheck: "runtime environment"},
		{category: CategoryCodeNotReachable, proposalCondition: "the deployed profile keeps the feature disabled", want: VerdictUnknown, wantCheck: "deployed profile"},
		{category: CategoryRuntimeProtected, reviewCondition: "the production policy applies the filter", want: VerdictUnknown, wantCheck: "production policy"},
		{category: CategoryRuntimeProtected, want: VerdictNotAffected},
		{category: CategoryVulnerable, reviewCondition: "a feature flag is set", want: VerdictExploitable},
	} {
		t.Run(string(tc.category)+"/"+tc.wantCheck, func(t *testing.T) {
			completer := func(answer finalAnswer) *scriptedTriageCompleter {
				t.Helper()
				payload, err := json.Marshal(map[string]finalAnswer{"final": answer})
				if err != nil {
					t.Fatal(err)
				}
				return &scriptedTriageCompleter{replies: []Reply{{Content: string(payload)}}}
			}
			cfg := Config{
				Case: Case{CVE: advisory.ID, RepoPath: repo},
				Completer: completer(finalAnswer{
					Category: tc.category, Summary: "The proposed assessment.",
					DeploymentCondition: tc.proposalCondition, Claims: claims,
				}),
				SemanticReviewer: &FallbackSpec{Completer: completer(finalAnswer{
					Assessment: assessmentAccept, Summary: "Evidence review.",
					DeploymentCondition: tc.reviewCondition, Claims: claims,
				})},
			}
			d := &Decision{Category: CategoryUncertain, Verdict: VerdictUnknown, Semantic: &SemanticReview{}}
			runSemantic(context.Background(), cfg, Env{Repo: repo, Advisory: advisory}, graph, seed, d)

			if d.Error != "" || d.Semantic.RecommendationVerdict != tc.want {
				t.Fatalf("recommendation = %s, error = %s", d.Semantic.RecommendationLabel(), d.Error)
			}
			if tc.want == VerdictUnknown {
				if d.Semantic.Recommendation != CategoryUncertain || !strings.Contains(d.Semantic.NextCheck, tc.wantCheck) {
					t.Fatalf("unexpected conditional recommendation: %+v", d.Semantic)
				}
				var report strings.Builder
				writeSemanticMarkdown(&report, d.Semantic)
				if !strings.Contains(report.String(), "**Next check**\n\n"+d.Semantic.NextCheck) {
					t.Fatal("deployment check missing from the analyst report")
				}
			} else if d.Semantic.NextCheck != "" {
				t.Fatalf("unexpected next check: %q", d.Semantic.NextCheck)
			}
			if d.Semantic.Proposal.Category != tc.category {
				t.Fatal("original proposal was lost")
			}
			blockedBeforeReview := semanticDeploymentCheck(d.Semantic.Proposal, nil) != ""
			if blockedBeforeReview && d.Semantic.Review != nil ||
				!blockedBeforeReview && (d.Semantic.Review == nil || d.Semantic.Review.Assessment != assessmentAccept) {
				t.Fatal("independent review did not follow the expected branch")
			}
			if got := vexDocumentFor(d).Statements[0].Status; got != "under_investigation" {
				t.Fatalf("official VEX status = %s", got)
			}
		})
	}
}

func TestSemanticAbstentionReturnsNextCheck(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatal(err)
	}
	advisory := &Advisory{ID: "CVE-2024-0001", Summary: "Example advisory"}
	reviewer := &scriptedTriageCompleter{}
	cfg := Config{
		Case:             Case{CVE: advisory.ID, RepoPath: repo},
		Completer:        &scriptedTriageCompleter{replies: []Reply{{Content: `{"final":{"category":"uncertain","summary":"The build target is unknown","open_questions":[" ", "Confirm the shipped build target.", "Check the running version."]}}`}}},
		SemanticReviewer: &FallbackSpec{Completer: reviewer},
	}
	d := &Decision{Category: CategoryUncertain, Verdict: VerdictUnknown, Semantic: &SemanticReview{}}
	runSemantic(context.Background(), cfg, Env{Repo: repo, Advisory: advisory}, graph, nil, d)
	if d.Error != "" || d.Semantic.RecommendationVerdict != VerdictUnknown || len(reviewer.calls) != 0 {
		t.Fatalf("unexpected decision after investigator abstained: %+v", d.Semantic)
	}
	if d.Semantic.NextCheck != "Confirm the shipped build target." {
		t.Fatalf("next check = %q", d.Semantic.NextCheck)
	}
}

func TestSemanticAbstentionResolvesFromSnapshot(t *testing.T) {
	repo := releaseClosureRepo(t)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatal(err)
	}
	advisory := releaseClosureAdvisory("Run")
	investigator := &scriptedTriageCompleter{replies: []Reply{{Content: fallbackUncertainFinal}}}
	reviewer := &scriptedTriageCompleter{}
	cfg := Config{
		Case: Case{CVE: advisory.ID, RepoPath: repo}, Completer: investigator,
		SemanticReviewer: &FallbackSpec{Completer: reviewer},
	}
	d := &Decision{Category: CategoryUncertain, Verdict: VerdictUnknown, Semantic: &SemanticReview{}}
	runSemantic(context.Background(), cfg, Env{Repo: repo, Advisory: advisory, Graph: graph}, graph, nil, d)

	result := d.Semantic
	if result.RecommendationVerdict != VerdictNotAffected || result.Recommendation != CategoryCodeNotPresent {
		t.Fatalf("snapshot recommendation = %s, reason = %s", result.RecommendationLabel(), result.Reason)
	}
	if result.Verification == nil || !result.Verification.Policy.Accepted ||
		!basisContains(result.Verification.Policy.Basis, "module_version:not_affected") || len(result.Evidence) == 0 {
		t.Fatalf("missing accepted, auditable snapshot proof: %+v", result)
	}
	if len(investigator.calls) != 1 || len(reviewer.calls) != 0 {
		t.Fatal("snapshot verification used another model turn")
	}
	if got := vexDocumentFor(d).Statements[0].Status; got != "under_investigation" {
		t.Fatalf("official VEX status = %s", got)
	}
}

func TestSemanticVerificationResolvesDeploymentDependentProposal(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatal(err)
	}
	advisory := releaseClosureAdvisory("Run")
	replies := []Reply{
		{Content: `{"final":{"category":"requires_environment","summary":"This might depend on the deployment profile.","claims":[{"statement":"A default profile is present","observations":["profile-1"]}]}}`},
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"}}`},
		{Content: `{"final":{"category":"uncertain","summary":"The affected dependency is used.","claims":[
			{"id":"c1","statement":"Run occurs in first-party code","role":"supporting","check":"occurrence","subject":"Run","scope":"first_party","observations":["verify-obs-1"]},
			{"id":"c2","statement":"The installed release is affected","role":"supporting","check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["verify-obs-2"]}
		],"open_questions":["Confirm the deployment boundary."]}}`},
	}
	investigator := &scriptedTriageCompleter{replies: replies}
	reviewer := &scriptedTriageCompleter{}
	cfg := Config{
		Case: Case{CVE: advisory.ID, RepoPath: repo}, Completer: investigator,
		MaxToolCalls: 2, MaxLLMCalls: 3, SemanticReviewer: &FallbackSpec{Completer: reviewer},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	d := &Decision{Category: CategoryUncertain, Verdict: VerdictUnknown, Semantic: &SemanticReview{}}
	seed := []Observation{{ID: "profile-1", Kind: KindRead, Result: "A default profile is present in the source tree."}}
	runSemantic(ctx, cfg, Env{Repo: repo, Advisory: advisory, Graph: graph}, graph, seed, d)

	result := d.Semantic
	if result.RecommendationVerdict != VerdictExploitable || result.Verification == nil || !result.Verification.Policy.Accepted {
		t.Fatalf("continuation recommendation = %+v", result)
	}
	if d.Usage.LLMCalls != 4 || d.Usage.ToolCalls != 2 || len(result.Evidence) != 3 || len(reviewer.calls) != 0 {
		t.Fatalf("usage or citations from the continuation were lost: %+v, %+v", d.Usage, result.Evidence)
	}
	if result.Proposal.Category != CategoryRequiresEnvironment || result.Verification.InitialReason == "" || d.Verdict != VerdictUnknown {
		t.Fatal("the initial assessment or official status was replaced")
	}
	if !basisContains(result.Verification.OpenQuestions, "Confirm the deployment boundary.") {
		t.Fatal("the continuation lost an open deployment question")
	}

	t.Run("a reviewer found a decisive evidence gap", func(t *testing.T) {
		cfg.Completer = &scriptedTriageCompleter{replies: append([]Reply{{Content: `{"final":{"category":"code_not_reachable","summary":"Review the shipped code.","claims":[{"statement":"The source shows the use site","observations":["profile-1"]}]}}`}}, replies[1:]...)}
		cfg.SemanticReviewer = &FallbackSpec{Completer: &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"final":{"assessment":"needs_evidence","summary":"The shipped code still needs measurement.","decisive_issue":"Check the build that is distributed."}}`},
		}}}
		d := &Decision{Category: CategoryUncertain, Verdict: VerdictUnknown, Semantic: &SemanticReview{}}
		runSemantic(ctx, cfg, Env{Repo: repo, Advisory: advisory, Graph: graph}, graph, seed, d)
		if d.Semantic.RecommendationVerdict != VerdictUnknown || d.Semantic.Verification == nil || d.Semantic.Verification.Policy.Accepted {
			t.Fatalf("uncertainty overrode the reviewer's evidence gap: %+v", d.Semantic)
		}
	})
}

func TestSemanticVerificationRepairsRejectedPositive(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatal(err)
	}
	advisory := releaseClosureAdvisory("Run")
	const proof = `{"id":"use","statement":"Run is used in the product","role":"decisive","check":"occurrence","subject":"Run","scope":"first_party","observations":["verify-obs-1"]},
{"id":"version","statement":"The installed version is affected","role":"decisive","check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["verify-obs-2"]}`
	final := func(claims string) Reply {
		return Reply{Content: `{"final":{"category":"vulnerable","summary":"Verified use of the affected dependency.","claims":[` + claims + `]}}`}
	}
	const extra = `,{"id":"extra","statement":"Another use was measured","role":"decisive","check":"occurrence","subject":"Run","scope":"first_party","observations":["missing"]}`
	model := &scriptedTriageCompleter{replies: []Reply{
		{Content: fallbackUncertainFinal},
		{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
		{Content: `{"tool":"modules","args":{"path":"example.com/vulnlib"}}`},
		final(proof + extra), final(proof),
	}}
	cfg := Config{Case: Case{CVE: advisory.ID, RepoPath: repo}, Completer: model, MaxToolCalls: 2, MaxLLMCalls: 4,
		SemanticReviewer: &FallbackSpec{Completer: &scriptedTriageCompleter{}}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	d := &Decision{Category: CategoryUncertain, Verdict: VerdictUnknown, Semantic: &SemanticReview{}}
	runSemantic(ctx, cfg, Env{Repo: repo, Graph: graph, Advisory: advisory}, graph, nil, d)
	if d.Semantic.RecommendationVerdict != VerdictExploitable || len(model.calls) != 5 || d.Usage.LLMCalls != 5 {
		t.Fatalf("repair was not verified and recorded: %+v, calls=%d", d.Semantic, len(model.calls))
	}
	if !strings.Contains(lastUserMessage(t, model.calls[4]), `"id":"extra"`) {
		t.Fatal("the verifier did not identify the failed claim")
	}
	if !strings.Contains(lastUserMessage(t, model.calls[3]), forcedFinalCalls) {
		t.Fatal("the initial answer could consume the correction slot")
	}
}

func TestSemanticVerificationDoesNotAssumeDeploymentControls(t *testing.T) {
	answer := verifiedAnswer{
		Category: CategoryRequiresConfiguration,
		Policy:   PolicyResult{Accepted: true, Basis: []string{"lexical:quote+presence"}},
	}
	if semanticPolicyAccepts(answer, &ModuleGraph{}, "") {
		t.Fatal("a quoted configuration default cannot close the case")
	}
	answer.Policy.Basis = []string{"precondition_not_used"}
	if !semanticPolicyAccepts(answer, &ModuleGraph{}, "") {
		t.Fatal("a verified missing build prerequisite should close the case")
	}
	if semanticPolicyAccepts(answer, &ModuleGraph{}, "the deployed service disables the optional component") {
		t.Fatal("a deployment assumption survived snapshot verification")
	}
	answer.Category = CategoryCodeNotReachable
	answer.Policy.Basis = []string{"lexical:import_absence_all_go (checkout only)"}
	if semanticPolicyAccepts(answer, &ModuleGraph{}, "") {
		t.Fatal("an incomplete source scope cannot prove non-reachability")
	}
}

func TestSemanticCitationRepair(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatal(err)
	}
	adv := &Advisory{ID: "CVE-2024-0001", Summary: "vulnlib vulnerability"}
	env := Env{Repo: repo, Advisory: adv}
	seed := []Observation{{ID: "scan-1", Kind: KindGovulncheck, Error: "scan unavailable"}}
	answer := func(id string) Reply {
		return Reply{Content: `{"final":{"category":"runtime_protected","summary":"Measured source","claims":[{"statement":"A call site exists","observations":["` + id + `"]}]}}`}
	}
	reviewAnswer := func(id string) Reply {
		return Reply{Content: `{"final":{"assessment":"accept","summary":"Measured source supports the proposal","claims":[{"statement":"A call site exists","observations":["` + id + `"]}]}}`}
	}
	for _, tt := range []struct {
		name      string
		badID     string
		corrected string
		want      Verdict
		primary   bool
	}{
		{"reviewer corrects failed scan citation", "scan-1", "review-obs-1", VerdictNotAffected, false},
		{"reviewer corrects missing citation", "obs-4", "review-obs-1", VerdictNotAffected, false},
		{"reviewer keeps missing citation", "obs-4", "obs-4", VerdictUnknown, false},
		{"investigator corrects failed observation citation", "scan-1", "obs-1", VerdictNotAffected, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			search := Reply{Content: `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"}}`}
			investigator := &scriptedTriageCompleter{replies: []Reply{search, answer("obs-1")}}
			reviewer := &scriptedTriageCompleter{replies: []Reply{search, reviewAnswer(tt.badID), reviewAnswer(tt.corrected)}}
			repairing := reviewer
			successfulIDs := `IDs: ["obs-1" "review-obs-1"]`
			if tt.primary {
				investigator.replies = []Reply{search, answer(tt.badID), answer(tt.corrected)}
				reviewer.replies = []Reply{search, reviewAnswer("review-obs-1")}
				repairing = investigator
				successfulIDs = `IDs: ["obs-1"]`
			}
			cfg := Config{
				Case:             Case{CVE: adv.ID, RepoPath: repo},
				Completer:        investigator,
				Govulncheck:      GovulncheckConfig{Mode: GovulncheckModeOff},
				SemanticReviewer: &FallbackSpec{Model: "reviewer", Completer: reviewer},
			}
			d := &Decision{Verdict: VerdictUnknown, Category: CategoryUncertain, Semantic: &SemanticReview{}}
			runSemantic(context.Background(), cfg, env, g, seed, d)

			if len(repairing.calls) != 3 || d.Usage.LLMCalls != 5 {
				t.Fatalf("repairing session calls=%d, total=%d, want one correction", len(repairing.calls), d.Usage.LLMCalls)
			}
			if feedback := lastUserMessage(t, repairing.calls[2]); !strings.Contains(feedback, tt.badID) ||
				!strings.Contains(feedback, successfulIDs) {
				t.Fatalf("correction feedback = %q", feedback)
			}
			if d.Semantic.RecommendationVerdict != tt.want || d.Verdict != VerdictUnknown || d.Error != "" {
				t.Fatalf("unexpected decision after repair: %+v, error=%q", d.Semantic, d.Error)
			}
			if !strings.Contains(d.Semantic.InvestigatorCitationIssue+d.Semantic.ReviewCitationIssue, tt.badID) {
				t.Fatalf("initial citation error missing: %+v", d.Semantic)
			}
			if prompt := lastUserMessage(t, investigator.calls[0]); !strings.Contains(prompt, "govulncheck is disabled") {
				t.Fatal("disabled scan was advertised as available")
			}
		})
	}
}
