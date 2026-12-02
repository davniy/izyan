package triage

import (
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
)

func binaryReleaseScope() ReleasePackageScope {
	return ReleasePackageScope{
		Target: domain.ProductTarget{
			GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"},
			CGOEnabled: false, Source: "artifact-build-info", Scope: "artifact",
			ArtifactSHA256: strings.Repeat("a", 64), BuildInfoSHA256: strings.Repeat("b", 64),
		},
		RecipeRef:     ".goreleaser.yml#builds[id=headscale]",
		RecipeSHA256:  "9c252b5e2eb0d84feaf00d0912c207c2a0c8b0a8613210389b575d2d92612249",
		RecipeBuildID: "headscale",
		ModuleRoot:    ".",
		Entrypoint:    "./cmd/headscale",
	}
}

func releasePathFact(scope ReleasePackageScope, entrypoint string) ReachabilityFact {
	return ReachabilityFact{
		Kind: ReachabilityFactStaticPathObserved, PathKind: ReachabilityPathResolvedEntrypoint,
		Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
		Subject: "golang.org/x/net/html.Parse", Entrypoint: entrypoint,
		SourcePackage: "github.com/example/cmd/headscale",
		ReleaseBound:  true, ReleaseScopeHash: hashCanonical(scope), EffectiveBuildHash: "effective-build-1",
	}
}

func binaryAnswerInput(scope ReleasePackageScope, facts []ReachabilityFact) TriageAnswerInput {
	return TriageAnswerInput{
		FindingID: "vex-binary", Scope: DecisionScope{SnapshotHash: "snap", Boundary: DecisionBoundaryExactRecords},
		SnapshotHash: "snap", ReleaseScope: &scope, ReachabilityFacts: facts,
		Dependency: &DependencyApplicability{
			SchemaVersion: DependencyApplicabilitySchemaVersion, ModulePath: "golang.org/x/net",
			ObservedVersion: "v0.32.0", VersionBasis: DependencyBasisDeclaredRequirement,
			Result: DependencyRangeInRange, SnapshotHash: "snap",
		},
		AffectedSymbols: []AffectedSymbol{{Package: "golang.org/x/net/html", Symbol: "Parse"}},
	}
}

func TestTriageAnswerReleaseEntrypointBinding(t *testing.T) {
	scope := binaryReleaseScope()
	answer, err := BuildTriageAnswer(binaryAnswerInput(scope, []ReachabilityFact{releasePathFact(scope, "./cmd/headscale")}))
	if err != nil {
		t.Fatal(err)
	}
	if answer.Exploitability != ExploitabilityExploitable || answer.Scope.Coverage != TriageCoverageCovered {
		t.Fatalf("same-release path = %+v", answer)
	}

	other := binaryAnswerInput(scope, []ReachabilityFact{releasePathFact(scope, "./cmd/other")})
	answer, err = BuildTriageAnswer(other)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Exploitability != ExploitabilityInconclusive {
		t.Fatalf("other-command path = %+v", answer)
	}

	foreignScope := scope
	foreignScope.RecipeBuildID = "headscale-other"
	fact := releasePathFact(scope, "./cmd/headscale")
	foreign := binaryAnswerInput(scope, []ReachabilityFact{fact})
	foreign.ReleaseScope = &foreignScope
	answer, err = BuildTriageAnswer(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Exploitability != ExploitabilityInconclusive {
		t.Fatalf("other-release path = %+v", answer)
	}

	withUnrelatedConflict := binaryAnswerInput(scope, []ReachabilityFact{
		releasePathFact(scope, "./cmd/headscale"),
		{Kind: ReachabilityFactUnresolved, TargetProvenance: ReachabilityTargetInvestigativeCandidate,
			Subject: "deployment-patch-claim", Conflict: true, Reason: "a broader patch premise is unverified"},
	})
	answer, err = BuildTriageAnswer(withUnrelatedConflict)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Exploitability != ExploitabilityExploitable {
		t.Fatalf("unrelated contradiction erased the release answer: %+v", answer)
	}
}

func TestTriageAnswerReviewedNegativeUsesCoveredRelease(t *testing.T) {
	scope := binaryReleaseScope()
	assessment := AgentAssessment{
		SchemaVersion: AssessmentV4SchemaVersion, FindingID: "vex-binary", Verdict: VerdictNotExploitable,
		Confidence: DecisionConfidence{Level: DecisionConfidenceHigh},
		Claims:     []Claim{{ID: "c1", DecisionRelevant: true, EvidenceRefs: []string{"ev-1"}}},
		Evidence: []EvidenceRef{{
			ID: "ev-1", Kind: "source_span", Locator: "cmd/headscale/main.go:10",
		}},
	}
	in := binaryAnswerInput(scope, nil)
	in.InvestigatorAssessment = assessment
	in.reviewedVerdict = ResolutionVerdictNotExploitable
	answer, err := BuildTriageAnswer(in)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Exploitability != ExploitabilityNotExploitable || answer.Scope.Coverage != TriageCoverageCovered {
		t.Fatalf("reviewed negative on the release target = %+v", answer)
	}
}

func TestTriageAnswerConsensusRequiresCitedSource(t *testing.T) {
	assessment := AgentAssessment{
		SchemaVersion: AssessmentV4SchemaVersion, FindingID: "vex-version", Verdict: VerdictExploitable,
		Confidence: DecisionConfidence{Level: DecisionConfidenceHigh},
		Claims:     []Claim{{ID: "c1", DecisionRelevant: true, EvidenceRefs: []string{"ev-1"}}},
		Evidence:   []EvidenceRef{{ID: "ev-1", Kind: "source_span", Locator: "go.mod:22"}},
	}
	review := AdversarialReview{
		Decision: AdversarialReviewAccept, Verdict: VerdictExploitable,
		Confidence: DecisionConfidence{Level: DecisionConfidenceHigh},
	}
	blind := assessment
	in := TriageAnswerInput{
		FindingID: "vex-version", Scope: DecisionScope{SnapshotHash: "snap", Boundary: DecisionBoundaryExactRecords},
		SnapshotHash: "snap", InvestigatorAssessment: assessment, BlindAssessment: &blind, Review: &review,
		Dependency: &DependencyApplicability{
			SchemaVersion: DependencyApplicabilitySchemaVersion, ModulePath: "golang.org/x/net",
			ObservedVersion: "v0.32.0", VersionBasis: DependencyBasisDeclaredRequirement,
			Result: DependencyRangeInRange, SnapshotHash: "snap",
		},
	}
	answer, err := BuildTriageAnswer(in)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Exploitability != ExploitabilityInconclusive {
		t.Fatalf("version-only consensus = %+v", answer)
	}

	assessment.Evidence[0] = EvidenceRef{ID: "ev-1", Kind: "source_span", Locator: "modules/caddyhttp/server.go:610"}
	blind = assessment
	answer, err = BuildTriageAnswer(in)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Exploitability != ExploitabilityExploitable {
		t.Fatalf("cited source consensus = %+v", answer)
	}
}

func TestTriageAnswerDeploymentFullIdentity(t *testing.T) {
	analyzed := TriageTarget{
		Kind: TriageTargetReleaseBuild, SnapshotHash: "snap", Entrypoint: "./cmd/headscale",
		Build: &domain.ProductTarget{GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
			Source: "artifact-build-info", Scope: "artifact", ArtifactSHA256: strings.Repeat("a", 64), BuildInfoSHA256: strings.Repeat("b", 64)},
		RecipeRef: ".goreleaser.yml", RecipeSHA256: "recipe-sha", RecipeBuildID: "headscale", ModuleRoot: ".",
	}
	requested := TriageTarget{Kind: TriageTargetDeployment, DeploymentID: "prod", SnapshotHash: analyzed.SnapshotHash,
		Entrypoint: analyzed.Entrypoint, Build: analyzed.Build, RecipeRef: analyzed.RecipeRef,
		RecipeSHA256: analyzed.RecipeSHA256, RecipeBuildID: analyzed.RecipeBuildID, ModuleRoot: analyzed.ModuleRoot}
	covered := TriageDeployment{Target: requested, BuildVerified: true, RuntimeVerified: true,
		EvidenceRefs: []string{"deploy:1"}}
	if coverage, _, _ := compareTriageTargets(requested, analyzed, &covered); coverage != TriageCoverageCovered {
		t.Fatalf("matching deployment coverage = %s", coverage)
	}
	missingDigest := covered
	missingDigest.Target.Build = &domain.ProductTarget{GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: "operator-declared", Scope: "operator"}
	if coverage, _, _ := compareTriageTargets(requested, analyzed, &missingDigest); coverage != TriageCoverageUnverified {
		t.Fatalf("missing deployment digest coverage = %s", coverage)
	}
	mismatchedDigest := covered
	mismatchedDigest.Target.Build = &domain.ProductTarget{GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: "artifact-build-info", Scope: "artifact", ArtifactSHA256: strings.Repeat("c", 64), BuildInfoSHA256: strings.Repeat("b", 64)}
	if coverage, _, _ := compareTriageTargets(requested, analyzed, &mismatchedDigest); coverage != TriageCoverageNotCovered {
		t.Fatalf("mismatched deployment digest coverage = %s", coverage)
	}
	wrongBuild := covered
	wrongBuild.Target.RecipeBuildID = "other"
	if coverage, _, _ := compareTriageTargets(requested, analyzed, &wrongBuild); coverage != TriageCoverageNotCovered {
		t.Fatalf("wrong recipe build coverage = %s", coverage)
	}
}

func TestTriageAnswerTerminalOutcomeIsInconclusive(t *testing.T) {
	scope := binaryReleaseScope()
	in := binaryAnswerInput(scope, []ReachabilityFact{releasePathFact(scope, "./cmd/headscale")})
	in.TerminalOutcome = ResolutionOutcomeInputUnavailable
	in.TerminalReason = "DECISIVE_EVIDENCE_INVALID"
	answer, err := BuildTriageAnswer(in)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Exploitability != ExploitabilityInconclusive || answer.Basis != TriageBasisInsufficientEvidence {
		t.Fatalf("terminal answer = %+v", answer)
	}
}

func TestTriageTraceOtherCommandUnresolved(t *testing.T) {
	scope := binaryReleaseScope()
	payload := func(entrypoint string) []byte {
		return []byte(`{"tool":"trace_call_path","fact":"resolved","scope":"release entrypoint","completeness":"COMPLETE","tool_status":"OK","scope_details":{"snapshot_hash":"snap","subject":"golang.org/x/net/html.Parse","extra":{"entrypoint":"` + entrypoint + `"}},"data":{"resolved":true,"closure":"CLOSED","static_path_absent":false,"release_bound":true,"path":{"complete":true,"entrypoint_qualified":true,"source":{"package":"` + entrypoint + `","symbol":"main","product":true,"entrypoint":true},"edges":[{"completeness":"COMPLETE","possible":false}]}}}`)
	}
	facts := BuildReachabilityFacts(ReachabilityFactInput{
		FindingID: "vex-binary", SnapshotHash: "snap", ReleaseScope: &scope,
		AdvisorySymbols: []string{"golang.org/x/net/html.Parse"},
		Observations: []RecordedObservation{{
			ID: "det-1", Tool: "trace_call_path", Status: string(ToolStatusOK),
			Completeness: "COMPLETE", Payload: payload("github.com/example/cmd/other"),
		}},
	})
	for _, fact := range facts {
		if fact.Kind == ReachabilityFactStaticPathObserved {
			t.Fatalf("other-command trace became a positive path: %+v", fact)
		}
	}
	facts = BuildReachabilityFacts(ReachabilityFactInput{
		FindingID: "vex-binary", SnapshotHash: "snap", ReleaseScope: &scope,
		AdvisorySymbols: []string{"golang.org/x/net/html.Parse"},
		Observations: []RecordedObservation{{
			ID: "det-2", Tool: "trace_call_path", Status: string(ToolStatusOK),
			Completeness: "COMPLETE", Payload: payload("github.com/example/cmd/headscale"),
		}},
	})
	// Without an admitted inventory binding, even a same-command trace is
	// not release-qualified. The positive binding path is covered with an
	// explicit release fact above.
	for _, fact := range facts {
		if fact.Kind == ReachabilityFactStaticPathObserved && fact.Qualified && fact.ReleaseBound {
			t.Fatalf("unbound trace became a release-qualified path: %+v", fact)
		}
	}
}
