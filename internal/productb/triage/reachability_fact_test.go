package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
)

const reachabilityTestSnapshot = "snap"

func reachabilityRecommendationInput(assessment AgentAssessment, affectedSymbols []AffectedSymbol, observations, blind, challenge []RecordedObservation) RecommendationBuildInput {
	dep := &DependencyApplicability{
		SchemaVersion:   DependencyApplicabilitySchemaVersion,
		ModulePath:      "example.com/vuln",
		ObservedVersion: "v1.0.0",
		VersionBasis:    DependencyBasisDeclaredRequirement,
		Result:          DependencyRangeUnknown,
		SnapshotHash:    reachabilityTestSnapshot,
	}
	return RecommendationBuildInput{
		FindingID:                  "vex-reachability",
		RunID:                      "run-reachability",
		SnapshotHash:               reachabilityTestSnapshot,
		Scope:                      triageDecisionTestScope(),
		InvestigatorAssessment:     assessment,
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Dependency:                 dep,
		AffectedSymbols:            affectedSymbols,
		Observations:               observations,
		BlindObservations:          blind,
		ChallengeObservations:      challenge,
	}
}

func reachabilityObservation(t *testing.T, id, tool, completeness, subject, data string) RecordedObservation {
	t.Helper()
	payload := map[string]any{
		"id": id, "tool": tool, "scope": "test scope", "completeness": completeness,
		"tool_status": "OK", "scope_details": map[string]any{
			"snapshot_hash": reachabilityTestSnapshot, "subject": subject,
		},
	}
	var dataDoc any
	if err := json.Unmarshal([]byte(data), &dataDoc); err != nil {
		t.Fatalf("observation data: %v", err)
	}
	payload["data"] = dataDoc
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return RecordedObservation{
		ID: id, Tool: tool, Status: string(ToolStatusOK),
		Completeness: evidencetools.Completeness(completeness),
		Payload:      raw, SnapshotHash: reachabilityTestSnapshot,
	}
}

func reachabilityBuild(t *testing.T, in RecommendationBuildInput) RecommendationArtifact {
	t.Helper()
	rec, err := BuildRecommendationArtifact(in)
	if err != nil {
		t.Fatalf("build recommendation: %v", err)
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("recommendation invalid: %v", err)
	}
	return rec
}

func reachabilityFactsOfKind(facts []ReachabilityFact, kind ReachabilityFactKind) []ReachabilityFact {
	var out []ReachabilityFact
	for _, fact := range facts {
		if fact.Kind == kind {
			out = append(out, fact)
		}
	}
	return out
}

func TestReachabilityFactExactSubjectRejectsWrongPackageAndReceiver(t *testing.T) {
	symbols := []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Type.Parse"}}
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}

	wrongPackage := reachabilityObservation(t, "det-1", "find_callers", "PARTIAL", "example.com/other.Parse",
		`{"count":1,"call_sites":[{"package":"example.com/other","function":"caller"}]}`)
	wrongReceiver := reachabilityObservation(t, "det-2", "find_callers", "PARTIAL", "example.com/vuln.Other.Parse",
		`{"count":1,"call_sites":[{"package":"example.com/other","function":"caller"}]}`)
	rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, symbols,
		[]RecordedObservation{wrongPackage, wrongReceiver}, nil, nil))

	if rec.Exploitability != ExploitabilityInconclusive || rec.DecisionAction != HumanActionObtainEvidence {
		t.Fatalf("wrong-package/receiver probes decided %s/%s", rec.Exploitability, rec.DecisionAction)
	}
	for _, fact := range rec.ReachabilityFacts {
		if fact.Kind == ReachabilityFactStaticPathObserved && fact.TargetProvenance == ReachabilityTargetAdvisoryDefined {
			t.Fatalf("a colliding short name was admitted as advisory-defined: %+v", fact)
		}
	}
	for _, fact := range rec.ReachabilityFacts {
		if fact.Subject == "example.com/vuln.Type.Parse" && fact.Kind != ReachabilityFactUnresolved {
			t.Fatalf("advisory target gained a measurement from a different exact subject: %+v", fact)
		}
	}
}

func TestReachabilityFactMismatchedBuildOrRootIsUnresolved(t *testing.T) {
	snapshot, binding := reachabilityClosureFixture(t)
	inventory := reachabilityClosureInventory(snapshot, binding, false, nil)
	pkg := "example.com/vuln"
	cases := []struct {
		name   string
		scope  map[string]any
		mutate func(*affected.PackageInventoryMeasurement)
	}{
		{name: "mismatched snapshot", scope: map[string]any{"snapshot_hash": "other", "release_scope_hash": binding.ScopeHash}},
		{name: "mismatched build", scope: map[string]any{"snapshot_hash": snapshot.ContentHash, "release_scope_hash": binding.ScopeHash},
			mutate: func(m *affected.PackageInventoryMeasurement) { m.Build.GOOS = "windows" }},
	}
	symbols := []AffectedSymbol{{Package: pkg, Symbol: "Vulnerable"}}
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := inventory
			if tc.mutate != nil {
				tc.mutate(&m)
			}
			obs := reachabilityClosureObservation(t, snapshot, binding, m, pkg, "absent")
			if tc.scope != nil {
				var payload map[string]any
				if err := json.Unmarshal(obs.Payload, &payload); err != nil {
					t.Fatal(err)
				}
				payload["scope_details"] = tc.scope
				obs.Payload, _ = json.Marshal(payload)
			}
			facts := BuildReachabilityFacts(ReachabilityFactInput{
				FindingID: "vex-reachability", SnapshotHash: snapshot.ContentHash,
				AffectedSymbols: symbols, Observations: []RecordedObservation{obs},
			})
			if got := reachabilityFactsOfKind(facts, ReachabilityFactPrerequisiteAbsent); len(got) != 0 {
				t.Fatalf("mismatched closure admitted a negative: %+v", got)
			}
			rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, symbols, []RecordedObservation{obs}, nil, nil))
			if rec.Exploitability == ExploitabilityNotExploitable || rec.DecisionAction == HumanActionLowerPriority {
				t.Fatalf("mismatched closure produced a negative recommendation: %s/%s", rec.Exploitability, rec.DecisionAction)
			}
		})
	}
}

func TestReachabilityFactDisjointSubjectsAreNeverPooled(t *testing.T) {
	symbols := []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}}
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}

	zeroParse := reachabilityObservation(t, "det-1", "find_callers", "PARTIAL", "example.com/vuln.Parse", `{"count":0,"call_sites":[]}`)
	mayTokenizer := reachabilityObservation(t, "det-2", "find_may_callers", "PARTIAL", "example.com/vuln.NewTokenizer",
		`{"count":5,"possible_count":0,"partial_enumeration":false,"call_sites":[{"package":"example.com/vuln","function":"uses"}]}`)
	rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, symbols,
		[]RecordedObservation{zeroParse, mayTokenizer}, nil, nil))

	if rec.Exploitability == ExploitabilityNotExploitable || rec.DecisionAction == HumanActionLowerPriority {
		t.Fatalf("disjoint zero plus may-call positive produced a negative: %s/%s", rec.Exploitability, rec.DecisionAction)
	}
	var zero, lead int
	for _, fact := range rec.ReachabilityFacts {
		switch {
		case fact.Subject == "example.com/vuln.Parse" && fact.Kind == ReachabilityFactNoSitesObserved:
			zero++
		case fact.Subject == "example.com/vuln.NewTokenizer" && fact.Kind == ReachabilityFactUnresolved && len(fact.Witnesses) > 0:
			lead++
		}
	}
	if zero == 0 || lead == 0 {
		t.Fatalf("subject facts were pooled or erased: zero=%d lead=%d %+v", zero, lead, rec.ReachabilityFacts)
	}
}

func TestReachabilityFactMayCallAndDependencyHitsAreLeadsNotPaths(t *testing.T) {
	symbols := []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}}
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}

	dep := reachabilityObservation(t, "det-1", "find_dep_callers", "PARTIAL", "example.com/vuln.Parse",
		`{"count":1,"call_sites":[{"package":"example.com/vuln","function":"internal"}]}`)
	may := reachabilityObservation(t, "det-2", "find_may_callers", "PARTIAL", "example.com/vuln.Parse",
		`{"count":2,"possible_count":1,"partial_enumeration":false,"call_sites":[{"package":"example.com/vuln","function":"dispatch"},{"package":"example.com/other","function":"iface"}]}`)
	rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, symbols,
		[]RecordedObservation{dep, may}, nil, nil))

	if rec.Exploitability != ExploitabilityInconclusive {
		t.Fatalf("dependency/may-call leads decided %s, want INCONCLUSIVE", rec.Exploitability)
	}
	for _, fact := range reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathObserved) {
		t.Fatalf("a lead became a path: %+v", fact)
	}
	joined := strings.Join(rec.ExploitabilityLimitations, "\n")
	for _, want := range []string{"dependency-internal call sites were observed", "may-call sites, including direct targets"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("lead limitation %q missing:\n%s", want, joined)
		}
	}
}

func TestReachabilityFactAbsentAdvisorySubjectIsUnresolved(t *testing.T) {
	symbols := []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}}
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}
	rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, symbols, nil, nil, nil))
	if rec.Exploitability != ExploitabilityInconclusive {
		t.Fatalf("absent advisory subject decided %s", rec.Exploitability)
	}
	found := false
	for _, fact := range rec.ReachabilityFacts {
		if fact.Kind == ReachabilityFactUnresolved && fact.Subject == "example.com/vuln.Parse" &&
			strings.Contains(fact.Reason, "no recorded observation targeted this exact advisory subject") {
			found = true
		}
	}
	if !found {
		t.Fatalf("absent advisory subject was treated as covered: %+v", rec.ReachabilityFacts)
	}
}

func TestReachabilityFactMalformedAndCappedTraceStayUnresolved(t *testing.T) {
	symbols := []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}}
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}
	malformed := RecordedObservation{
		ID: "det-1", Tool: "trace_call_path", Status: string(ToolStatusOK),
		Completeness: evidencetools.CompletenessPartial,
		Payload:      json.RawMessage(`{"tool":"trace_call_path","tool_status":"OK","scope_details":{"snapshot_hash":"snap","subject":"example.com/vuln.Parse"},"data":`),
		SnapshotHash: reachabilityTestSnapshot,
	}
	capped := RecordedObservation{
		ID: "det-2", Tool: "trace_call_path", Status: string(ToolStatusOK),
		Completeness: evidencetools.CompletenessUnknown,
		Payload:      json.RawMessage(`{"tool":"trace_call_path","tool_status":"OK","scope_details":{"snapshot_hash":"snap","subject":"example.com/vuln.Parse"},"data":{"truncated":true}}`),
		SnapshotHash: reachabilityTestSnapshot,
	}
	for _, obs := range []RecordedObservation{malformed, capped} {
		rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, symbols, []RecordedObservation{obs}, nil, nil))
		if rec.Exploitability != ExploitabilityInconclusive {
			t.Fatalf("%s trace decided %s", obs.ID, rec.Exploitability)
		}
		for _, fact := range reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathObserved) {
			t.Fatalf("%s trace became a path: %+v", obs.ID, fact)
		}
	}
}

func TestReachabilityFactCounterexampleWithCollidingIDDefeatsAbsence(t *testing.T) {
	snapshot, binding := reachabilityClosureFixture(t)
	inventory := reachabilityClosureInventory(snapshot, binding, false, nil)
	pkg := "example.com/vuln"
	absence := reachabilityClosureObservation(t, snapshot, binding, inventory, pkg, "absent")
	absence.ID = "det-1"
	positive := reachabilityObservation(t, "det-1", "find_callers", "PARTIAL", "example.com/vuln.Other.Parse",
		`{"count":1,"call_sites":[{"package":"example.com/vuln","function":"caller"}]}`)
	positive.Role = verificationRoleChallengeReviewer
	positive.SessionID = "challenge-session"

	symbols := []AffectedSymbol{{Package: pkg, Symbol: "Parse"}}
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}
	rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, symbols,
		[]RecordedObservation{absence}, nil, []RecordedObservation{positive}))

	if rec.Exploitability == ExploitabilityNotExploitable || rec.DecisionAction == HumanActionLowerPriority {
		t.Fatalf("counterexample did not defeat absence: %s/%s", rec.Exploitability, rec.DecisionAction)
	}
	if got := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactPrerequisiteAbsent); len(got) != 0 {
		t.Fatalf("absence survived a same-package counterexample: %+v", got)
	}
	var conflict *ReachabilityFact
	for i := range rec.ReachabilityFacts {
		if rec.ReachabilityFacts[i].Conflict {
			conflict = &rec.ReachabilityFacts[i]
			break
		}
	}
	if conflict == nil {
		t.Fatalf("counterevidence did not preserve a conflict: %+v", rec.ReachabilityFacts)
	}
	seenOwners := map[VerificationRole]bool{}
	for _, ref := range conflict.ObservationRefs {
		seenOwners[ref.Owner] = true
	}
	if !seenOwners[VerificationRoleInvestigator] || !seenOwners[verificationRoleChallengeReviewer] {
		t.Fatalf("colliding observation id was merged across owners: %+v", conflict.ObservationRefs)
	}
}

func TestReachabilityFactAdmittedClosedScopeAbsenceAllowsScopedNegative(t *testing.T) {
	snapshot, binding := reachabilityClosureFixture(t)
	inventory := reachabilityClosureInventory(snapshot, binding, false, nil)
	pkg := "example.com/vuln"
	obs := reachabilityClosureObservation(t, snapshot, binding, inventory, pkg, "absent")
	symbols := []AffectedSymbol{{Package: pkg, Symbol: "Parse"}}
	assessment := recommendationAssessment(HumanActionLowerPriority)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}
	rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, symbols, []RecordedObservation{obs}, nil, nil))

	if rec.Exploitability != ExploitabilityNotExploitable || rec.DecisionAction != HumanActionLowerPriority {
		t.Fatalf("admitted absence = %s/%s, want NOT_EXPLOITABLE/LOWER_PRIORITY", rec.Exploitability, rec.DecisionAction)
	}
	if rec.DecisionBasis != TriageBasisPrerequisiteAbsent {
		t.Fatalf("basis = %s, want PREREQUISITE_ABSENT", rec.DecisionBasis)
	}
	facts := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactPrerequisiteAbsent)
	if len(facts) == 0 || !facts[0].Qualified {
		t.Fatalf("admitted absence fact missing: %+v", rec.ReachabilityFacts)
	}
	if !strings.Contains(rec.ExploitabilityScope, "replay-admitted, complete release import closure") {
		t.Fatalf("negative scope does not name the closed closure: %s", rec.ExploitabilityScope)
	}
	assertNoRecommendationAuthority(t, rec)
}

func TestReachabilityFactQualifiedStaticPathIsExploitable(t *testing.T) {
	symbols := []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}}
	subject := "example.com/vuln.Parse"
	path := `{"resolved":true,"target":{"package":"example.com/vuln","symbol":"Parse"},"path":{"complete":true,"entrypoint_qualified":true,"partial_edges":0,"source":{"package":"example.com/app","symbol":"main","product":true,"entrypoint":true},"edges":[{"completeness":"COMPLETE","possible":false},{"completeness":"COMPLETE","possible":false}]}}`
	obs := reachabilityObservation(t, "det-path", "trace_call_path", "COMPLETE", subject, path)
	assessment := recommendationAssessment(HumanActionRemediate)
	assessment.Verdict = VerdictExploitable
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceHigh, Reason: "fixture"}
	rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, symbols, []RecordedObservation{obs}, nil, nil))

	if rec.Exploitability != ExploitabilityExploitable || rec.DecisionBasis != TriageBasisCallPath {
		t.Fatalf("qualified path = %s/%s, want EXPLOITABLE/AST_CALL_PATH", rec.Exploitability, rec.DecisionBasis)
	}
	facts := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathObserved)
	if len(facts) != 1 || !facts[0].Qualified || facts[0].PathKind != ReachabilityPathResolvedEntrypoint {
		t.Fatalf("qualified path fact = %+v", facts)
	}
	if !strings.Contains(strings.Join(rec.ExploitabilityLimitations, "\n"), "attacker control, runtime configuration and execution in a shipped binary remain separate proof obligations") {
		t.Fatalf("qualified path lost its limitation:\n%s", strings.Join(rec.ExploitabilityLimitations, "\n"))
	}
}

func TestReachabilityFactsReplayStableAndCarryNoAuthority(t *testing.T) {
	snapshot, binding := reachabilityClosureFixture(t)
	inventory := reachabilityClosureInventory(snapshot, binding, false, nil)
	obs := reachabilityClosureObservation(t, snapshot, binding, inventory, "example.com/vuln", "absent")
	input := ReachabilityFactInput{
		FindingID: "vex-reachability", SnapshotHash: snapshot.ContentHash,
		AffectedSymbols: []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}},
		Observations:    []RecordedObservation{obs},
	}
	first := BuildReachabilityFacts(input)
	second := BuildReachabilityFacts(input)
	firstRaw, _ := json.Marshal(first)
	secondRaw, _ := json.Marshal(second)
	if string(firstRaw) != string(secondRaw) {
		t.Fatalf("fact derivation is not replay-stable:\n%s\n%s", firstRaw, secondRaw)
	}
	for _, forbidden := range []string{"authority", "authorized", "authorization", "dispatch", "outbox", "verdict"} {
		if strings.Contains(strings.ToLower(string(firstRaw)), `"`+forbidden+`"`) {
			t.Fatalf("fact projection carries forbidden field %q: %s", forbidden, firstRaw)
		}
	}
}

func TestReachabilityFactIsFedToChallengeNotAsVerdict(t *testing.T) {
	candidate := agentContractValidAssessment()
	blindAssessment := agentContractValidBlindAssessment()
	pinned := pinnedForBlind(t, candidate)
	blind := BlindResult{
		Assessment:     blindAssessment,
		SealedHash:     CanonicalAgentAssessmentHash(blindAssessment),
		SessionID:      "blind-session",
		PinnedCaseHash: pinned.Hash(),
	}
	facts := []ReachabilityFact{{
		Kind: ReachabilityFactNoSitesObserved, FindingID: candidate.FindingID,
		Subject: "example.org/library.Vulnerable", Package: "example.org/library",
		TargetProvenance: ReachabilityTargetAdvisoryDefined,
		SnapshotHash:     adversarySnapshotHash, ScanScope: "product", Coverage: evidencetools.CompletenessPartial,
		ObservationRefs: []ReachabilityObservationRef{{ID: "det-1", Tool: "find_callers", Owner: VerificationRoleInvestigator, SessionID: "investigator-session"}},
		Reason:          "a successful product-scope probe recorded zero sites for this exact subject",
	}}
	packet, err := BuildAdversaryChallengePacket(pinned, candidate, blind, adversaryReport(candidate), facts)
	if err != nil {
		t.Fatalf("challenge packet: %v", err)
	}
	if !strings.Contains(packet, "TYPED REACHABILITY FACTS — READ-ONLY MEASUREMENTS, NOT A VERDICT") {
		t.Fatalf("challenge packet omits typed facts")
	}
	if !strings.Contains(packet, "NO_SITES_OBSERVED") || !strings.Contains(packet, "NO_SITES_OBSERVED is not proof of absence") {
		t.Fatalf("challenge packet does not describe the fact boundary")
	}
	var decoded []map[string]any
	for _, line := range strings.Split(packet, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "[{") {
			if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &decoded); err == nil {
				break
			}
		}
	}
	for _, fact := range decoded {
		for _, forbidden := range []string{"exploitability", "recommendation", "authority", "verdict"} {
			if _, ok := fact[forbidden]; ok {
				t.Fatalf("challenge fact carries %q: %+v", forbidden, fact)
			}
		}
	}
}

func TestReachabilityFactWrongNegativeBasisRejected(t *testing.T) {
	// recommendation.v2 is the historical contract that carries a second
	// verdict; the negative-basis invariant it pins must still reject a
	// NO_SITES measurement. v3/v4 advice no longer carries a verdict, so
	// this rejected shape is only expressible in the v2 contract.
	rec := RecommendationArtifact{
		SchemaVersion:              RecommendationSchemaVersionV2,
		FindingID:                  "vex-reachability",
		RunID:                      "run-reachability",
		SnapshotHash:               reachabilityTestSnapshot,
		Scope:                      triageDecisionTestScope(),
		InvestigatorAssessmentHash: "inv",
		VerificationReportHash:     "ver",
		Exploitability:             ExploitabilityNotExploitable,
		ExploitabilityScope:        "scope",
		ExploitabilityConfidence:   DecisionConfidenceMedium,
		ExploitabilityLimitations:  []string{"limitation"},
		ExploitabilityEvidenceRefs: []string{"obs:det-1"},
		DecisionAction:             HumanActionLowerPriority,
		DecisionBasis:              TriageBasisNoObservedCallSite,
		RawOpinions:                &TriageRawOpinions{InvestigatorVerdict: VerdictInconclusive, InvestigatorConfidence: DecisionConfidenceLow},
		ReachabilityFacts: []ReachabilityFact{{
			Kind: ReachabilityFactNoSitesObserved, FindingID: "vex-reachability",
			Subject: "example.com/vuln.Parse", Package: "example.com/vuln",
			TargetProvenance: ReachabilityTargetAdvisoryDefined, ScanScope: "product",
			ObservationRefs: []ReachabilityObservationRef{{ID: "det-1", Tool: "find_callers"}},
		}},
		RecommendationKind:   HumanActionObtainEvidence,
		Instruction:          "keep open",
		Rationale:            "unresolved",
		DecisiveEvidenceRefs: []string{"obs:det-1"},
		ReassessmentTriggers: []string{"new fact"},
	}
	rec.Hash = CanonicalRecommendationHash(rec)
	if err := rec.Validate(); err == nil || !strings.Contains(err.Error(), "PREREQUISITE_ABSENT") {
		t.Fatalf("NO_SITES negative basis accepted: %v", err)
	}
}

// reachabilityClosureFixture builds the same single-root, edge-closed release
// closure the deterministic verifier admits.
func reachabilityClosureFixture(t *testing.T) (domain.ProductSnapshot, affected.ReleasePackageScopeBinding) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/release\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "cmd", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cmd", "app", "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipe := []byte("version: 2\nbuilds:\n  - id: release\n    main: ./cmd/app\n")
	if err := os.WriteFile(filepath.Join(root, ".goreleaser.yml"), recipe, 0o644); err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256(recipe)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"}, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "abc123", ContentHash: "snap",
		GoVersion: "go version go1.26.1 linux/amd64", GoModDirective: "1.23.1",
		GOOS: target.GOOS, GOARCH: target.GOARCH, BuildTags: target.BuildTags,
		CGOEnabled: target.CGOEnabled, Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "release",
		ModuleRoot: ".", Entrypoint: "./cmd/app",
	}
	binding, err := affected.BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot, binding
}

func reachabilityClosureInventory(snapshot domain.ProductSnapshot, binding affected.ReleasePackageScopeBinding, includePackage bool, mutate func(*affected.PackageInventoryMeasurement)) affected.PackageInventoryMeasurement {
	root := `{"ImportPath":"example.com/release/cmd/app","Name":"main"`
	if includePackage {
		root += `,"Imports":["example.com/vuln"],"Deps":["example.com/vuln"]`
	}
	root += "}"
	raw := []byte(root + "\n")
	if includePackage {
		raw = append(raw, []byte(`{"ImportPath":"example.com/vuln","Name":"vuln","DepOnly":true,"Module":{"Path":"example.com/vuln"}}`+"\n")...)
	}
	m := affected.RecordEntrypointPackageInventory(raw, nil, snapshot, binding)
	if mutate != nil {
		mutate(&m)
	}
	return m
}

func reachabilityClosureObservation(t *testing.T, snapshot domain.ProductSnapshot, binding affected.ReleasePackageScopeBinding, m affected.PackageInventoryMeasurement, pkg, status string) RecordedObservation {
	t.Helper()
	payload := map[string]any{
		"tool": "package-inventory", "scope": "release_entrypoint", "completeness": "COMPLETE",
		"tool_status": "OK", "scope_details": map[string]any{
			"snapshot_hash": snapshot.ContentHash,
			"extra":         map[string]string{"release_scope_hash": binding.ScopeHash},
		},
		"data": map[string]any{
			"scope": "release_entrypoint", "closure_complete": true,
			"affected_packages": []map[string]string{{"import_path": pkg, "status": status}},
			"binding":           binding, "inventory": m,
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return RecordedObservation{
		ID: "det-closure", Tool: "package-inventory", Status: string(ToolStatusOK),
		Completeness: evidencetools.CompletenessComplete,
		Payload:      raw, SnapshotHash: snapshot.ContentHash,
	}
}
