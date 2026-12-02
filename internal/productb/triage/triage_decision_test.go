package triage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func triageDecisionTestScope() DecisionScope {
	return DecisionScope{
		Boundary:     DecisionBoundaryExactRecords,
		SnapshotHash: "snap",
		Records:      []AdvisoryRecordRef{{ID: "GHSA-test", SHA256: strings.Repeat("b", 64)}},
	}
}

// savedRecommendationInputs loads the role artifacts and the dependency fact
// from one saved agent-auto run directory. It never calls a model or network.
type savedRecommendationInputs struct {
	Dir                   string
	Investigator          AgentRoleAssessmentDocument
	Blind                 AgentSealedBlindDocument
	Review                AdversarialReview
	Dependency            *DependencyApplicability
	Observations          []RecordedObservation
	BlindObservations     []RecordedObservation
	ChallengeObservations []RecordedObservation
	Verification          *VerificationReport
	Scope                 DecisionScope
}

func loadSavedRecommendationInputs(t *testing.T, runDir, observationDir string) savedRecommendationInputs {
	t.Helper()
	readJSON := func(path string, out any) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
	}
	var in savedRecommendationInputs
	in.Dir = runDir
	readJSON(filepath.Join(runDir, "agent-investigator-assessment.json"), &in.Investigator)
	if err := in.Investigator.Validate(); err != nil {
		t.Fatalf("saved investigator assessment: %v", err)
	}
	readJSON(filepath.Join(runDir, "agent-blind-assessment.json"), &in.Blind)
	if err := in.Blind.Validate(); err != nil {
		t.Fatalf("saved blind assessment: %v", err)
	}
	readJSON(filepath.Join(runDir, "agent-adversarial-review.json"), &in.Review)
	if err := in.Review.Validate(); err != nil {
		t.Fatalf("saved adversarial review: %v", err)
	}
	dep, err := readStage0Dependency(runDir)
	if err != nil {
		t.Fatalf("saved stage0 dependency: %v", err)
	}
	in.Dependency = dep
	archive, err := ReadObservationArchive(filepath.Join(observationDir, "agent-observations-investigator.json"))
	if err != nil {
		t.Fatalf("saved observations: %v", err)
	}
	in.Observations = archive.Observations
	readObservations := func(name string) []RecordedObservation {
		path := filepath.Join(observationDir, name)
		if _, err := os.Stat(path); err != nil {
			return nil
		}
		archive, err := ReadObservationArchive(path)
		if err != nil {
			t.Fatalf("saved %s: %v", name, err)
		}
		return archive.Observations
	}
	in.BlindObservations = readObservations("agent-observations-blind-reviewer.json")
	in.ChallengeObservations = readObservations("agent-observations-challenge-reviewer.json")
	if _, err := os.Stat(filepath.Join(runDir, "agent-verification-report.json")); err == nil {
		var report VerificationReport
		readJSON(filepath.Join(runDir, "agent-verification-report.json"), &report)
		if err := report.Validate(); err != nil {
			t.Fatalf("saved verification report: %v", err)
		}
		in.Verification = &report
	}
	decisionRaw, err := os.ReadFile(filepath.Join(runDir, "decision.json"))
	if err != nil {
		t.Fatalf("read decision.json: %v", err)
	}
	var decision struct {
		Scope DecisionScope `json:"scope"`
	}
	if err := json.Unmarshal(decisionRaw, &decision); err != nil {
		t.Fatalf("decode decision.json scope: %v", err)
	}
	in.Scope = decision.Scope
	return in
}

func buildSavedRecommendation(t *testing.T, in savedRecommendationInputs, symbols []string) RecommendationArtifact {
	t.Helper()
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  in.Investigator.FindingID,
		RunID:                      in.Investigator.RunID,
		SnapshotHash:               in.Scope.SnapshotHash,
		Scope:                      in.Scope,
		InvestigatorAssessment:     in.Investigator.Assessment,
		InvestigatorAssessmentHash: in.Investigator.AssessmentHash,
		VerificationReportHash:     strings.Repeat("a", 64),
		Dependency:                 in.Dependency,
		BlindAssessment:            &in.Blind.Assessment,
		Review:                     &in.Review,
		Observations:               in.Observations,
		BlindObservations:          in.BlindObservations,
		ChallengeObservations:      in.ChallengeObservations,
		AdvisorySymbols:            symbols,
	})
	if err != nil {
		t.Fatalf("build recommendation: %v", err)
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("recommendation invalid: %v", err)
	}
	return rec
}

func findSavedRun(t *testing.T, run string) (runDir, observationDir string) {
	t.Helper()
	root := filepath.Join("..", "..", "..", "eval", "agent_auto", "runs", run)
	attempts, err := filepath.Glob(filepath.Join(root, "attempts", "*", "run"))
	if err != nil || len(attempts) == 0 {
		t.Skipf("optional saved %s run not present: %v", run, err)
	}
	return attempts[0], attempts[0]
}

// TestTriageDecisionCaddySavedArtifact pins the productive Caddy outcome:
// the three independent opinions agree on EXPLOITABLE with cited evidence, so
// the top-level decision is EXPLOITABLE/REMEDIATE even though the historical
// resolution remained HUMAN_REQUIRED/OBTAIN_EVIDENCE.
func TestTriageDecisionCaddySavedArtifact(t *testing.T) {
	runDir, observationDir := findSavedRun(t, "caddy-aihub-recommendation-3")
	in := loadSavedRecommendationInputs(t, runDir, observationDir)
	rec := buildSavedRecommendation(t, in, nil)
	t.Logf("saved Caddy triage decision: exploitability=%s action=%s basis=%s confidence=%s recommendation=%s",
		rec.Exploitability, rec.DecisionAction, rec.DecisionBasis, rec.ExploitabilityConfidence, rec.RecommendationKind)
	for _, fact := range rec.ReachabilityFacts {
		t.Logf("caddy fact: kind=%s subject=%q package=%q provenance=%s scope=%q coverage=%s qualified=%t reason=%q",
			fact.Kind, fact.Subject, fact.Package, fact.TargetProvenance, fact.ScanScope, fact.Coverage, fact.Qualified, fact.Reason)
	}

	if rec.Exploitability != ExploitabilityExploitable {
		t.Fatalf("exploitability = %s, want EXPLOITABLE", rec.Exploitability)
	}
	if rec.DecisionAction != HumanActionRemediate {
		t.Fatalf("decision action = %s, want REMEDIATE", rec.DecisionAction)
	}
	if rec.DecisionBasis != TriageBasisAgentConsensus {
		t.Fatalf("basis = %s, want AGENT_CONSENSUS", rec.DecisionBasis)
	}
	if rec.ExploitabilityConfidence != DecisionConfidenceMedium {
		t.Fatalf("confidence = %s, want the minimum of the recorded opinions (MEDIUM)", rec.ExploitabilityConfidence)
	}
	if rec.RawOpinions.InvestigatorVerdict != VerdictExploitable ||
		rec.RawOpinions.BlindVerdict != VerdictExploitable ||
		rec.RawOpinions.ChallengeDecision != AdversarialReviewAccept ||
		rec.RawOpinions.ChallengeVerdict != VerdictExploitable {
		t.Fatalf("raw opinions were rewritten: %+v", rec.RawOpinions)
	}
	if rec.RecommendationKind != HumanActionRemediate {
		t.Fatalf("recommendation kind = %s, want REMEDIATE", rec.RecommendationKind)
	}
	if rec.ExploitabilityScope == "" || len(rec.ExploitabilityLimitations) == 0 || len(rec.ExploitabilityEvidenceRefs) == 0 {
		t.Fatalf("decision lacks scope/limitations/evidence: %+v", rec)
	}
	md := string(RenderAgentDecisionMarkdown(AgentDecisionPackage{
		SchemaVersion: DecisionPackageV5SchemaVersion,
		FindingID:     in.Investigator.FindingID,
		RunID:         in.Investigator.RunID,
		ExecutionMode: "ci",
		DecisionMode:  DecisionModeAgentAuto,
		Scope:         in.Scope,
		Resolution: FinalResolution{
			SchemaVersion: FinalResolutionSchemaVersion,
			DecisionMode:  DecisionModeAgentAuto,
			Outcome:       ResolutionOutcomeHumanRequired,
			Action:        ResolutionActionObtainEvidence,
			Authority:     ResolutionAuthorityNone,
			Scope:         in.Scope,
			ReasonCodes:   []string{ReasonHumanReviewRequired},
		},
		Recommendation: &rec,
	}))
	if !strings.Contains(md, "Exploitability: **EXPLOITABLE**") ||
		!strings.Contains(md, "Decision action: **REMEDIATE**") {
		t.Fatalf("report does not render the primary decision:\n%s", md)
	}
	exploitIndex := strings.Index(md, "Exploitability: **EXPLOITABLE**")
	actionIndex := strings.Index(md, "Decision action: **REMEDIATE**")
	recommendationIndex := strings.Index(md, "## Recommendation (non-dispatchable)")
	resolutionIndex := strings.Index(md, "## Final resolution (code-owned)")
	if exploitIndex < 0 || actionIndex < exploitIndex || recommendationIndex < actionIndex || resolutionIndex < recommendationIndex {
		t.Fatalf("triage decision is not rendered before the action/recommendation:\n%s", md)
	}
}

// TestTriageDecisionHeadscaleSavedASTObservations pins the fact-based
// Headscale outcome: the affected package is present, no advisory symbol set
// defines an exhaustive target, the product/dependency probes observed zero
// sites only for their exact subjects, and the trace failed. NO_SITES facts
// and model dissent cannot produce a negative, so the decision stays
// INCONCLUSIVE / OBTAIN_EVIDENCE while the separate update recommendation
// remains REMEDIATE.
func TestTriageDecisionHeadscaleSavedASTObservations(t *testing.T) {
	runDir, observationDir := findSavedRun(t, "headscale-deepseek-qwen38-final")
	in := loadSavedRecommendationInputs(t, runDir, observationDir)
	rec := buildSavedRecommendation(t, in, nil)
	t.Logf("saved Headscale triage decision: exploitability=%s action=%s basis=%s confidence=%s recommendation=%s",
		rec.Exploitability, rec.DecisionAction, rec.DecisionBasis, rec.ExploitabilityConfidence, rec.RecommendationKind)
	for _, fact := range rec.ReachabilityFacts {
		t.Logf("headscale fact: kind=%s subject=%q package=%q provenance=%s scope=%q coverage=%s qualified=%t reason=%q",
			fact.Kind, fact.Subject, fact.Package, fact.TargetProvenance, fact.ScanScope, fact.Coverage, fact.Qualified, fact.Reason)
	}

	if rec.Exploitability != ExploitabilityInconclusive {
		t.Fatalf("exploitability = %s, want INCONCLUSIVE", rec.Exploitability)
	}
	if rec.DecisionAction != HumanActionObtainEvidence {
		t.Fatalf("decision action = %s, want OBTAIN_EVIDENCE", rec.DecisionAction)
	}
	if rec.DecisionBasis != TriageBasisInsufficientEvidence {
		t.Fatalf("basis = %s, want INSUFFICIENT_EVIDENCE", rec.DecisionBasis)
	}
	if rec.ExploitabilityConfidence != DecisionConfidenceLow {
		t.Fatalf("confidence = %s, want LOW for unresolved reachability", rec.ExploitabilityConfidence)
	}
	if rec.RawOpinions.InvestigatorVerdict != VerdictInconclusive ||
		rec.RawOpinions.BlindVerdict != VerdictInconclusive ||
		rec.RawOpinions.ChallengeDecision != AdversarialReviewUncertain {
		t.Fatalf("raw opinions were not preserved: %+v", rec.RawOpinions)
	}
	if rec.RecommendationKind != HumanActionRemediate {
		t.Fatalf("dependency maintenance recommendation = %s, want REMEDIATE", rec.RecommendationKind)
	}

	var noSites, unresolved int
	for _, fact := range rec.ReachabilityFacts {
		switch fact.Kind {
		case ReachabilityFactNoSitesObserved:
			noSites++
		case ReachabilityFactUnresolved:
			unresolved++
		case ReachabilityFactPrerequisiteAbsent:
			t.Fatalf("Headscale must not admit a negative fact: %+v", fact)
		case ReachabilityFactStaticPathObserved:
			t.Fatalf("Headscale has no recorded static path fact: %+v", fact)
		}
	}
	if noSites == 0 || unresolved == 0 {
		t.Fatalf("facts lack exact zero-site measurements or unresolved coverage: no_sites=%d unresolved=%d", noSites, unresolved)
	}
	joinedLimitations := strings.Join(rec.ExploitabilityLimitations, "\n")
	for _, want := range []string{
		"advisory declares no authoritative affected symbol set",
		"package is present in the replay-admitted release import closure",
		"trace_call_path did not complete",
	} {
		if !strings.Contains(joinedLimitations, want) {
			t.Fatalf("Headscale limitations do not name %q:\n%s", want, joinedLimitations)
		}
	}
	if strings.Contains(strings.Join(rec.ExploitabilityLimitations, "\n"), "cross-module callers of exported symbols and dynamically dispatched callers were not enumerable") {
		// The old heuristic limitation must not appear as the basis for a
		// scoped negative; exact NO_SITES facts carry their own exclusions.
		t.Fatalf("historical negative limitation survived")
	}
	joinedRefs := strings.Join(rec.ExploitabilityEvidenceRefs, ",")
	if !strings.Contains(joinedRefs, "obs:det-0002") || !strings.Contains(joinedRefs, "obs:det-0006") {
		t.Fatalf("decision does not cite the exact-subject probes: %s", joinedRefs)
	}
	if !strings.Contains(rec.ExploitabilityScope, "./cmd/headscale") && !strings.Contains(rec.ExploitabilityScope, "headscale") {
		t.Fatalf("scope does not name the analyzed entrypoint: %s", rec.ExploitabilityScope)
	}
}

// TestTriageDecisionLiveHeadscaleBatchAbsence is the live-run regression:
// all four advisory-defined Go DB symbols have a qualified closed-graph
// STATIC_PATH_ABSENT fact. Two failed trace probes cannot be tied to an
// advisory subject, so they are limitations only; the decision is a scoped
// negative, not INCONCLUSIVE.
func TestTriageDecisionLiveHeadscaleBatchAbsence(t *testing.T) {
	runDir, observationDir := findSavedRun(t, "headscale-live-deepseek-final")
	in := loadSavedRecommendationInputs(t, runDir, observationDir)
	projection, err := ReadInvestigationProjection(runDir)
	if err != nil {
		t.Fatalf("live investigation projection: %v", err)
	}
	if projection == nil || len(projection.AffectedSymbols) == 0 {
		t.Fatalf("live run carries no pinned advisory symbols")
	}
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  in.Investigator.FindingID,
		RunID:                      in.Investigator.RunID,
		SnapshotHash:               in.Scope.SnapshotHash,
		Scope:                      in.Scope,
		InvestigatorAssessment:     in.Investigator.Assessment,
		InvestigatorAssessmentHash: in.Investigator.AssessmentHash,
		VerificationReportHash:     firstNonEmpty(verificationHashOf(in.Verification), "verification-hash"),
		Dependency:                 in.Dependency,
		Verification:               in.Verification,
		BlindAssessment:            &in.Blind.Assessment,
		Review:                     &in.Review,
		Observations:               in.Observations,
		BlindObservations:          in.BlindObservations,
		ChallengeObservations:      in.ChallengeObservations,
		AffectedSymbols:            projection.AffectedSymbols,
	})
	if err != nil {
		t.Fatalf("live recommendation: %v", err)
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("live recommendation invalid: %v", err)
	}
	t.Logf("live Headscale decision: exploitability=%s action=%s basis=%s recommendation=%s",
		rec.Exploitability, rec.DecisionAction, rec.DecisionBasis, rec.RecommendationKind)
	for _, fact := range rec.ReachabilityFacts {
		t.Logf("live fact: kind=%s subject=%q package=%q symbol=%q provenance=%s qualified=%t conflict=%t reason=%q",
			fact.Kind, fact.Subject, fact.Package, fact.Symbol, fact.TargetProvenance, fact.Qualified, fact.Conflict, fact.Reason)
	}
	if rec.Exploitability != ExploitabilityNotExploitable || rec.DecisionAction != HumanActionLowerPriority {
		t.Fatalf("live batch absence = %s/%s, want NOT_EXPLOITABLE/LOWER_PRIORITY", rec.Exploitability, rec.DecisionAction)
	}
	if rec.DecisionBasis != TriageBasisCallPathAbsent {
		t.Fatalf("basis = %s, want AST_CALL_PATH_ABSENT", rec.DecisionBasis)
	}
	absent := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent)
	covered := map[string]bool{}
	for _, fact := range absent {
		if fact.Qualified {
			covered[fact.Subject] = true
		}
	}
	for _, symbol := range projection.AffectedSymbols {
		subject := symbol.Package + "." + symbol.Symbol
		if !covered[subject] {
			t.Fatalf("live run lacks a qualified closed-graph absence for %s: %+v", subject, rec.ReachabilityFacts)
		}
	}
	emptyUnattributable := 0
	for _, fact := range rec.ReachabilityFacts {
		if fact.Kind == ReachabilityFactUnresolved && strings.TrimSpace(fact.Subject) == "" &&
			fact.TargetProvenance == ReachabilityTargetInvestigativeCandidate {
			emptyUnattributable++
		}
	}
	if emptyUnattributable == 0 {
		t.Fatalf("live regression lost the failed empty-subject trace facts: %+v", rec.ReachabilityFacts)
	}
	assertNoRecommendationAuthority(t, rec)
}

func verificationHashOf(report *VerificationReport) string {
	if report == nil {
		return ""
	}
	return report.Hash
}

// TestTriageDecisionObservedCallSite pins the positive AST rule.
func TestTriageDecisionObservedCallSite(t *testing.T) {
	dep := &DependencyApplicability{
		SchemaVersion:   DependencyApplicabilitySchemaVersion,
		ModulePath:      "example.com/vuln",
		ObservedVersion: "v1.0.0",
		VersionBasis:    DependencyBasisDeclaredRequirement,
		Result:          DependencyRangeInRange,
		SnapshotHash:    "snap",
	}
	assessment := recommendationAssessment(HumanActionRemediate)
	assessment.Verdict = VerdictExploitable
	assessment.Confidence.Level = DecisionConfidenceHigh
	payload := json.RawMessage(`{"id":"det-1","tool":"find_callers","fact":"1 statically-named call site(s) of example.com/vuln.Parse in product packages","scope":"product packages","completeness":"PARTIAL","tool_status":"OK","scope_details":{"snapshot_hash":"snap","subject":"example.com/vuln.Parse"},"evidence_refs":["sha256:abc"],"limitations":["statically named calls in product packages only: interface-dispatched, function-value, dependency-internal and reflection calls are NOT covered"],"data":{"call_sites":[{"file":"main.go","line":7}],"count":1}}`)
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  "vex-synthetic",
		RunID:                      "run-synthetic",
		SnapshotHash:               "snap",
		Scope:                      triageDecisionTestScope(),
		InvestigatorAssessment:     assessment,
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Dependency:                 dep,
		Observations: []RecordedObservation{{
			ID: "det-1", Tool: "find_callers", Status: string(ToolStatusOK),
			Completeness: "PARTIAL", Payload: payload,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Exploitability != ExploitabilityExploitable || rec.DecisionAction != HumanActionRemediate {
		t.Fatalf("observed call site = %s/%s, want EXPLOITABLE/REMEDIATE", rec.Exploitability, rec.DecisionAction)
	}
	if rec.DecisionBasis != TriageBasisObservedCallSite || rec.ExploitabilityConfidence != DecisionConfidenceHigh {
		t.Fatalf("basis/confidence = %s/%s", rec.DecisionBasis, rec.ExploitabilityConfidence)
	}
	if !strings.Contains(rec.ExploitabilityScope, "observed call/reference site") {
		t.Fatalf("positive scope does not name the observed site: %s", rec.ExploitabilityScope)
	}
}

// TestTriageDecisionInconclusiveEvidence pins the non-productive fallbacks:
// absent, unsettled and contradictory AST evidence never produce an
// automatic exploitability decision.
func TestTriageDecisionInconclusiveEvidence(t *testing.T) {
	dep := &DependencyApplicability{
		SchemaVersion: DependencyApplicabilitySchemaVersion, ModulePath: "example.com/vuln",
		ObservedVersion: "v1.0.0", VersionBasis: DependencyBasisDeclaredRequirement,
		Result: DependencyRangeInRange, SnapshotHash: "snap",
	}
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture", MaterialUncertainties: []string{"reachability unknown"}}
	base := RecommendationBuildInput{
		FindingID: "vex-synthetic", RunID: "run-synthetic", SnapshotHash: "snap",
		Scope: triageDecisionTestScope(), InvestigatorAssessment: assessment,
		InvestigatorAssessmentHash: "investigator-hash", VerificationReportHash: "verification-hash",
		Dependency: dep,
	}

	rec, err := BuildRecommendationArtifact(base)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Exploitability != ExploitabilityInconclusive || rec.DecisionAction != HumanActionObtainEvidence {
		t.Fatalf("absent evidence = %s/%s, want INCONCLUSIVE/OBTAIN_EVIDENCE", rec.Exploitability, rec.DecisionAction)
	}

	partial := base
	partial.Observations = []RecordedObservation{{
		ID: "det-1", Tool: "find_callers", Status: string(ToolStatusOK),
		Completeness: "PARTIAL",
		Payload:      json.RawMessage(`{"id":"det-1","tool":"find_callers","fact":"0 statically-named call site(s) of example.com/vuln.Parse in product packages","completeness":"PARTIAL","tool_status":"OK","scope_details":{"snapshot_hash":"snap","subject":"example.com/vuln.Parse"},"limitations":["call enumeration inside the loaded scope is incomplete (candidate sets open or extras generation changed mid-scan)"],"data":{"call_sites":[],"count":0}}`),
	}}
	rec, err = BuildRecommendationArtifact(partial)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Exploitability != ExploitabilityInconclusive || rec.DecisionAction != HumanActionObtainEvidence {
		t.Fatalf("partial evidence = %s/%s, want INCONCLUSIVE/OBTAIN_EVIDENCE", rec.Exploitability, rec.DecisionAction)
	}
	if rec.DecisionBasis != TriageBasisInsufficientEvidence {
		t.Fatalf("partial evidence basis = %s", rec.DecisionBasis)
	}

	contradictory := base
	contradictory.Observations = []RecordedObservation{
		{
			ID: "det-1", Tool: "package-inventory", Status: string(ToolStatusOK),
			Completeness: "COMPLETE",
			Payload:      json.RawMessage(`{"id":"det-1","tool":"package-inventory","completeness":"COMPLETE","tool_status":"OK","data":{"entrypoint":"./cmd/app","affected_packages":[{"import_path":"example.com/vuln","status":"present"}]}}`),
		},
		{
			ID: "det-2", Tool: "find_symbol", Status: string(ToolStatusOK),
			Completeness: "COMPLETE",
			Payload:      json.RawMessage(`{"id":"det-2","tool":"find_symbol","fact":"example.com/vuln.Parse not found","completeness":"COMPLETE","tool_status":"OK","scope_details":{"snapshot_hash":"snap","subject":"example.com/vuln.Parse"},"data":{"found":false}}`),
		},
	}
	rec, err = BuildRecommendationArtifact(contradictory)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Exploitability != ExploitabilityInconclusive || rec.DecisionBasis != TriageBasisContradictoryEvidence {
		t.Fatalf("contradictory evidence = %s/%s, want INCONCLUSIVE/CONTRADICTORY_EVIDENCE", rec.Exploitability, rec.DecisionBasis)
	}
}

// TestTriageDecisionNoAuthorityLeak pins the separation from FinalResolution.
func TestTriageDecisionNoAuthorityLeak(t *testing.T) {
	dep := &DependencyApplicability{
		SchemaVersion: DependencyApplicabilitySchemaVersion, ModulePath: "example.com/vuln",
		ObservedVersion: "v1.0.0", VersionBasis: DependencyBasisDeclaredRequirement,
		Result: DependencyRangeInRange, SnapshotHash: "snap",
	}
	assessment := recommendationAssessment(HumanActionRemediate)
	assessment.Verdict = VerdictExploitable
	assessment.Confidence.Level = DecisionConfidenceHigh
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID: "vex-synthetic", RunID: "run-synthetic", SnapshotHash: "snap",
		Scope: triageDecisionTestScope(), InvestigatorAssessment: assessment,
		InvestigatorAssessmentHash: "investigator-hash", VerificationReportHash: "verification-hash",
		Dependency: dep,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"authority", "authorized", "authorization", "dispatch", "outbox", "resolution", "verdict"} {
		if _, ok := doc[forbidden]; ok {
			t.Fatalf("recommendation leaked top-level %q", forbidden)
		}
	}
	doc["authority"] = "NONE"
	bad, _ := json.Marshal(doc)
	var decoded RecommendationArtifact
	if err := json.Unmarshal(bad, &decoded); err == nil || !strings.Contains(err.Error(), "authority") {
		t.Fatalf("authority injection was accepted: %v", err)
	}

	rec.Exploitability = ExploitabilityNotExploitable
	rec.DecisionAction = HumanActionClose
	rec.Hash = CanonicalRecommendationHash(rec)
	if err := rec.Validate(); err == nil || !strings.Contains(err.Error(), "negative-closure") {
		t.Fatalf("automatic CLOSE was accepted: %v", err)
	}
}
