package triage

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/evidencetools"
)

const traceCallPathPkg = "github.com/quic-go/quic-go/internal/ackhandler"

func traceCallPathObservation(id, completeness string, payload string) RecordedObservation {
	return syntheticCaddyObservation(id, "trace_call_path", completeness,
		"call path for "+traceCallPathPkg+".sentPacketHandler.detectAndRemoveAckedPackets", payload)
}

func resolvedTracePayload() string {
	return `{"resolved":true,"target":{"package":"` + traceCallPathPkg + `","symbol":"sentPacketHandler.detectAndRemoveAckedPackets"},"path":{"complete":true,"entrypoint_qualified":true,"partial_edges":0,"source":{"package":"github.com/caddyserver/caddy/v2","symbol":"main","product":true,"entrypoint":true,"entrypoint_kind":"main"},"edges":[{"completeness":"COMPLETE","possible":false},{"completeness":"COMPLETE","possible":false}]}}`
}

func partialTracePayload() string {
	return `{"resolved":false,"target":{"package":"` + traceCallPathPkg + `","symbol":"sentPacketHandler.detectAndRemoveAckedPackets"},"path":{"complete":false,"entrypoint_qualified":true,"partial_edges":1,"source":{"package":"github.com/caddyserver/caddy/v2","symbol":"main","product":true,"entrypoint":true,"entrypoint_kind":"main"},"edges":[{"completeness":"COMPLETE","possible":false},{"completeness":"PARTIAL","possible":true}]}}`
}

func closedAbsenceTracePayload(symbol string) string {
	return `{"resolved":false,"closure":"CLOSED","static_path_absent":true,"release_bound":true,"truncated":false,"open":false,"target":{"package":"` + traceCallPathPkg + `","symbol":"` + symbol + `"},"frontier":[{"package":"` + traceCallPathPkg + `","symbol":"` + symbol + `","product":false,"entrypoint":false}],"edges":[]}`
}

func partialClosureTracePayload() string {
	return `{"resolved":false,"closure":"PARTIAL","static_path_absent":false,"truncated":false,"open":false,"target":{"package":"` + traceCallPathPkg + `","symbol":"sentPacketHandler.detectAndRemoveAckedPackets"},"frontier":[{"package":"` + traceCallPathPkg + `","symbol":"sentPacketHandler.detectAndRemoveAckedPackets"}],"edges":[{"from":{"package":"` + traceCallPathPkg + `","symbol":"sentPacketHandler.ReceivedAck"},"to":{"package":"` + traceCallPathPkg + `","symbol":"sentPacketHandler.detectAndRemoveAckedPackets"},"kind":"interface_dispatch","completeness":"PARTIAL","possible":true,"alternatives":["a","b"]}]}`
}

func closedAbsenceObservations(t *testing.T, ids ...string) []RecordedObservation {
	t.Helper()
	in := loadCaddyAffectedSymbolsFixture(t)
	if len(ids) != len(in.AffectedSymbols) {
		t.Fatalf("closed-absence fixture wants one id per affected symbol: %d ids, %d symbols", len(ids), len(in.AffectedSymbols))
	}
	out := make([]RecordedObservation, 0, len(ids))
	for i, symbol := range in.AffectedSymbols {
		out = append(out, traceCallPathObservation(ids[i], "COMPLETE", closedAbsenceTracePayload(symbol.Symbol)))
	}
	return out
}

func TestTriageResolvedCallPathProducesASTCallPath(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	obs := traceCallPathObservation("det-0100", "COMPLETE", resolvedTracePayload())
	rec := caddyDecision(t, in, []RecordedObservation{obs}, true)
	if rec.DecisionBasis != TriageBasisCallPath ||
		rec.Exploitability != ExploitabilityExploitable ||
		rec.DecisionAction != HumanActionRemediate {
		t.Fatalf("decision = %s/%s/%s, want EXPLOITABLE/REMEDIATE/AST_CALL_PATH",
			rec.Exploitability, rec.DecisionAction, rec.DecisionBasis)
	}
	if rec.ExploitabilityConfidence != DecisionConfidenceHigh {
		t.Fatalf("confidence = %s, want HIGH for a fully resolved path", rec.ExploitabilityConfidence)
	}
	if !strings.Contains(rec.ExploitabilityScope, "resolved, fully static call path from a product entrypoint") {
		t.Fatalf("scope = %s", rec.ExploitabilityScope)
	}
	joined := strings.Join(rec.ExploitabilityEvidenceRefs, "\n")
	if !strings.Contains(joined, "obs:det-0100") {
		t.Fatalf("evidence refs lost the trace observation: %v", rec.ExploitabilityEvidenceRefs)
	}
	assertNoRecommendationAuthority(t, rec)
}

func TestTriagePartialCallPathNeverProducesASTCallPath(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	obs := traceCallPathObservation("det-0101", "PARTIAL", partialTracePayload())
	rec := caddyDecision(t, in, []RecordedObservation{obs}, true)
	if rec.DecisionBasis != TriageBasisAgentConsensus {
		t.Fatalf("basis = %s, want AGENT_CONSENSUS for a partial path", rec.DecisionBasis)
	}
	joined := strings.Join(rec.ExploitabilityLimitations, "\n")
	if !strings.Contains(joined, "partial chain") || !strings.Contains(joined, "not a proven source call path") {
		t.Fatalf("partial-path limitation absent:\n%s", joined)
	}

	// Without unanimous agent opinions the same partial evidence is
	// INCONCLUSIVE, never EXPLOITABLE.
	noConsensus := caddyDecision(t, in, []RecordedObservation{obs}, false)
	if noConsensus.Exploitability != ExploitabilityInconclusive ||
		noConsensus.DecisionBasis != TriageBasisInsufficientEvidence {
		t.Fatalf("no-consensus decision = %s/%s, want INCONCLUSIVE/INSUFFICIENT_EVIDENCE",
			noConsensus.Exploitability, noConsensus.DecisionBasis)
	}
}

func TestTriageCompleteChainFromNonEntrypointStaysConsensus(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	payload := strings.Replace(resolvedTracePayload(), `"resolved":true`, `"resolved":false`, 1)
	payload = strings.Replace(payload, `"entrypoint_qualified":true`, `"entrypoint_qualified":false`, 1)
	payload = strings.Replace(payload, `"source":{"package":"github.com/caddyserver/caddy/v2","symbol":"main","product":true,"entrypoint":true,"entrypoint_kind":"main"}`,
		`"source":{"package":"github.com/caddyserver/caddy/v2/modules/caddyhttp","symbol":"Server.serveHTTP3","product":true,"entrypoint":false}`, 1)
	obs := traceCallPathObservation("det-0102", "PARTIAL", payload)
	rec := caddyDecision(t, in, []RecordedObservation{obs}, true)
	if rec.DecisionBasis != TriageBasisAgentConsensus {
		t.Fatalf("basis = %s, want AGENT_CONSENSUS when the source is not an entrypoint", rec.DecisionBasis)
	}
	joined := strings.Join(rec.ExploitabilityLimitations, "\n")
	if !strings.Contains(joined, "not a recognized product entrypoint") {
		t.Fatalf("missing non-entrypoint limitation:\n%s", joined)
	}
}

func TestTriageResolvedFlagWithoutProvenEdgesIsNotPositive(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	payload := strings.Replace(resolvedTracePayload(), `{"completeness":"COMPLETE","possible":false}`, `{"completeness":"PARTIAL","possible":true}`, 1)
	obs := traceCallPathObservation("det-0103", "PARTIAL", payload)
	rec := caddyDecision(t, in, []RecordedObservation{obs}, true)
	if rec.DecisionBasis == TriageBasisCallPath || rec.DecisionBasis == TriageBasisObservedCallSite {
		t.Fatalf("a resolved flag with a PARTIAL edge must not become a positive basis: %s", rec.DecisionBasis)
	}
}

func TestTriageCallPathBasisValid(t *testing.T) {
	if !TriageBasisCallPath.Valid() {
		t.Fatal("AST_CALL_PATH is not a valid decision basis")
	}
	data := map[string]any{"decision_basis": string(TriageBasisCallPath)}
	raw, _ := json.Marshal(data)
	if !strings.Contains(string(raw), "AST_CALL_PATH") {
		t.Fatalf("basis does not serialize: %s", raw)
	}
}

func TestTriageClosedStaticAbsenceProducesScopedNegative(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	obs := closedAbsenceObservations(t, "det-0200", "det-0201")
	rec := caddyDecision(t, in, obs, false)
	if rec.Exploitability != ExploitabilityNotExploitable || rec.DecisionAction != HumanActionLowerPriority {
		t.Fatalf("closed absence = %s/%s, want NOT_EXPLOITABLE/LOWER_PRIORITY", rec.Exploitability, rec.DecisionAction)
	}
	if rec.DecisionBasis != TriageBasisCallPathAbsent {
		t.Fatalf("basis = %s, want AST_CALL_PATH_ABSENT", rec.DecisionBasis)
	}
	if rec.ExploitabilityConfidence != DecisionConfidenceMedium {
		t.Fatalf("confidence = %s, want MEDIUM for a scoped static absence", rec.ExploitabilityConfidence)
	}
	facts := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent)
	if len(facts) != len(in.AffectedSymbols) {
		t.Fatalf("closed-absence facts = %d, want one per exact subject: %+v", len(facts), rec.ReachabilityFacts)
	}
	for _, fact := range facts {
		if !fact.Qualified || fact.PathKind != ReachabilityPathClosedGraphAbsence {
			t.Fatalf("absence fact is not qualified by a closed graph: %+v", fact)
		}
	}
	joined := strings.Join(rec.ExploitabilityLimitations, "\n")
	if !strings.Contains(rec.ExploitabilityScope, "scoped to the closed reverse static caller graph") {
		t.Fatalf("negative scope does not name the closed graph: %s", rec.ExploitabilityScope)
	}
	for _, want := range []string{
		"not a product-wide safety verdict",
		"reflection, plugin loading, runtime registration",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("negative limitation %q missing:\n%s", want, joined)
		}
	}
	assertNoRecommendationAuthority(t, rec)
}

func unattributableFailedTrace(id string) RecordedObservation {
	payload := json.RawMessage(`{"id":"` + id + `","tool":"trace_call_path","scope":"check not performed","completeness":"UNKNOWN","tool_status":"ERROR","data":{"error":"entrypoint does not name a loaded package.symbol"}}`)
	return RecordedObservation{
		ID: id, Tool: "trace_call_path", Status: "ERROR",
		Completeness: evidencetools.CompletenessUnknown,
		Payload:      payload,
	}
}

// TestTriageClosedStaticAbsenceIgnoresEmptySubjectFailedTraces pins the
// attribution rule: a failed probe with no exact subject is a limitation, not
// a blocker, when every advisory-defined symbol has a qualified closed-graph
// absence.
func TestTriageClosedStaticAbsenceIgnoresEmptySubjectFailedTraces(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	obs := closedAbsenceObservations(t, "det-0400", "det-0401")
	obs = append(obs, unattributableFailedTrace("det-0402"), unattributableFailedTrace("det-0403"))
	rec := caddyDecision(t, in, obs, false)
	if rec.Exploitability != ExploitabilityNotExploitable || rec.DecisionAction != HumanActionLowerPriority ||
		rec.DecisionBasis != TriageBasisCallPathAbsent {
		t.Fatalf("empty-subject failed traces blocked the batch absence: %s/%s/%s",
			rec.Exploitability, rec.DecisionAction, rec.DecisionBasis)
	}
	empty := 0
	for _, fact := range rec.ReachabilityFacts {
		if fact.Kind == ReachabilityFactUnresolved && strings.TrimSpace(fact.Subject) == "" &&
			fact.TargetProvenance == ReachabilityTargetInvestigativeCandidate {
			empty++
		}
	}
	if empty != 2 {
		t.Fatalf("empty-subject failed traces were not preserved as limitations: %+v", rec.ReachabilityFacts)
	}
	assertNoRecommendationAuthority(t, rec)
}

// TestTriageClosedStaticAbsenceBlockedByAdvisoryFailedTrace pins the other
// side: a failed probe tied to an advisory exact subject still blocks the
// closed absence, because its missing measurement is attributable.
func TestTriageClosedStaticAbsenceBlockedByAdvisoryFailedTrace(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	obs := closedAbsenceObservations(t, "det-0404", "det-0405")
	subject := traceCallPathPkg + "." + in.AffectedSymbols[0].Symbol
	failed := reachabilityObservation(t, "det-0406", "trace_call_path", "UNKNOWN", subject,
		`{"error":"entrypoint does not name a loaded package.symbol"}`)
	failed.Status = string(ToolStatusError)
	rec := caddyDecision(t, in, append(obs, failed), false)
	if rec.Exploitability != ExploitabilityInconclusive || rec.DecisionAction != HumanActionObtainEvidence {
		t.Fatalf("advisory-tied failed trace = %s/%s, want INCONCLUSIVE/OBTAIN_EVIDENCE",
			rec.Exploitability, rec.DecisionAction)
	}
	if rec.DecisionBasis != TriageBasisInsufficientEvidence {
		t.Fatalf("basis = %s, want INSUFFICIENT_EVIDENCE", rec.DecisionBasis)
	}
	assertNoRecommendationAuthority(t, rec)
}

func TestTriagePartialClosureAbsenceStaysInconclusive(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	obs := traceCallPathObservation("det-0202", "PARTIAL", partialClosureTracePayload())
	rec := caddyDecision(t, in, []RecordedObservation{obs}, false)
	if rec.Exploitability != ExploitabilityInconclusive || rec.DecisionAction != HumanActionObtainEvidence {
		t.Fatalf("partial closure = %s/%s, want INCONCLUSIVE/OBTAIN_EVIDENCE", rec.Exploitability, rec.DecisionAction)
	}
	if rec.DecisionBasis != TriageBasisInsufficientEvidence {
		t.Fatalf("basis = %s, want INSUFFICIENT_EVIDENCE", rec.DecisionBasis)
	}
	if got := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent); len(got) != 0 {
		t.Fatalf("a partial closure became an absence: %+v", got)
	}
	joined := strings.Join(rec.ExploitabilityLimitations, "\n")
	if !strings.Contains(joined, "closed-graph negative") && !strings.Contains(joined, "not a closed result") {
		t.Fatalf("partial closure did not name the missing closure:\n%s", joined)
	}
}

func TestTriageClosedAbsenceWithTruncationStaysUnresolved(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	payload := strings.Replace(closedAbsenceTracePayload(in.AffectedSymbols[0].Symbol), `"truncated":false`, `"truncated":true`, 1)
	obs := traceCallPathObservation("det-0203", "PARTIAL", payload)
	facts := BuildReachabilityFacts(ReachabilityFactInput{
		FindingID:       "vex-9c95f558b7007c91330a8be6",
		AffectedSymbols: in.AffectedSymbols,
		Observations:    []RecordedObservation{obs},
	})
	if got := reachabilityFactsOfKind(facts, ReachabilityFactStaticPathAbsent); len(got) != 0 {
		t.Fatalf("a truncated search became an absence: %+v", got)
	}
}

func TestTriageClosedAbsenceDefeatedBySameSubjectStaticPath(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	absence := closedAbsenceObservations(t, "det-0204", "det-0205")
	positive := traceCallPathObservation("det-0206", "COMPLETE", resolvedTracePayload())
	rec := caddyDecision(t, in, append(absence, positive), false)
	if rec.Exploitability != ExploitabilityExploitable || rec.DecisionBasis != TriageBasisCallPath {
		t.Fatalf("positive path did not defeat the absence: %s/%s", rec.Exploitability, rec.DecisionBasis)
	}
	for _, fact := range reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent) {
		if fact.Subject == traceCallPathPkg+".sentPacketHandler.detectAndRemoveAckedPackets" {
			t.Fatalf("absence survived a same-subject positive path: %+v", fact)
		}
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
}

func TestTriageLegacyTraceWithoutClosureNeverBecomesAbsence(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	legacy := `{"resolved":false,"target":{"package":"` + traceCallPathPkg + `","symbol":"sentPacketHandler.detectAndRemoveAckedPackets"},"edges":[],"frontier":[{"package":"` + traceCallPathPkg + `","symbol":"sentPacketHandler.detectAndRemoveAckedPackets"}],"truncated":false,"open":false}`
	obs := traceCallPathObservation("det-0207", "COMPLETE", legacy)
	rec := caddyDecision(t, in, []RecordedObservation{obs}, false)
	if rec.Exploitability != ExploitabilityInconclusive || rec.DecisionBasis != TriageBasisInsufficientEvidence {
		t.Fatalf("legacy empty trace = %s/%s, want INCONCLUSIVE/INSUFFICIENT_EVIDENCE", rec.Exploitability, rec.DecisionBasis)
	}
	if got := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent); len(got) != 0 {
		t.Fatalf("legacy payload without closure became an absence: %+v", got)
	}
}

func TestTriageClosedAbsenceWithoutReleaseCensusStaysUnresolved(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	payloads := make([]RecordedObservation, 0, len(in.AffectedSymbols))
	for i, symbol := range in.AffectedSymbols {
		payload := strings.Replace(closedAbsenceTracePayload(symbol.Symbol), `"release_bound":true`, `"release_bound":false`, 1)
		payloads = append(payloads, traceCallPathObservation(fmt.Sprintf("det-021%d", i), "COMPLETE", payload))
	}
	rec := caddyDecision(t, in, payloads, false)
	if rec.Exploitability == ExploitabilityNotExploitable {
		t.Fatalf("a resident-only closure produced NOT_EXPLOITABLE: %s/%s", rec.Exploitability, rec.DecisionBasis)
	}
	if got := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent); len(got) != 0 {
		t.Fatalf("a resident-only closure became an absence: %+v", got)
	}
}

func TestTriageInvestigativeCandidatePathDoesNotBecomeASTCallPath(t *testing.T) {
	subject := "example.com/vuln.Parse"
	path := `{"resolved":true,"target":{"package":"example.com/vuln","symbol":"Parse"},"path":{"complete":true,"entrypoint_qualified":true,"partial_edges":0,"source":{"package":"example.com/app","symbol":"main","product":true,"entrypoint":true},"edges":[{"completeness":"COMPLETE","possible":false}]}}`
	obs := reachabilityObservation(t, "det-investigative", "trace_call_path", "COMPLETE", subject, path)
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}
	rec := reachabilityBuild(t, reachabilityRecommendationInput(assessment, nil, []RecordedObservation{obs}, nil, nil))
	if rec.DecisionBasis == TriageBasisCallPath || rec.Exploitability == ExploitabilityExploitable {
		t.Fatalf("an investigative candidate path became a positive advisory decision: %s/%s", rec.Exploitability, rec.DecisionBasis)
	}
	for _, fact := range reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathObserved) {
		if fact.TargetProvenance != ReachabilityTargetInvestigativeCandidate {
			t.Fatalf("candidate provenance was promoted to advisory-defined: %+v", fact)
		}
	}
}

func TestTriageStaticAbsenceNeedsIndependentPackageCoverage(t *testing.T) {
	subject := "example.com/vuln.Parse"
	path := `{"resolved":false,"closure":"CLOSED","static_path_absent":true,"release_bound":true,"truncated":false,"target":{"package":"example.com/vuln","symbol":"Parse"},"edges":[]}`
	obs := reachabilityObservation(t, "det-pkg-gap", "trace_call_path", "COMPLETE", subject, path)
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "fixture"}
	in := reachabilityRecommendationInput(assessment,
		[]AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}},
		[]RecordedObservation{obs}, nil, nil)
	in.AdvisorySymbols = []string{"example.com/other"}
	rec := reachabilityBuild(t, in)
	if rec.Exploitability == ExploitabilityNotExploitable || rec.DecisionBasis == TriageBasisCallPathAbsent {
		t.Fatalf("a symbol absence covered an independently affected package: %s/%s", rec.Exploitability, rec.DecisionBasis)
	}
}

// batchedTracePayload wraps per-target result objects into the batched
// trace_call_path container the evidence tool emits.
func batchedTracePayload(results ...string) string {
	return `{"package":"` + traceCallPathPkg + `","symbols":["a","b"],"stats":{"graph_walks":1,"batched_caller_scans":1},"targets":[` +
		strings.Join(results, ",") + `]}`
}

func batchTarget(pkg, symbol, completeness, result string) string {
	return `{"package":"` + pkg + `","symbol":"` + symbol + `","completeness":"` + completeness + `","result":` + result + `}`
}

func TestTriageBatchedClosedAbsenceProjectsPerSubjectFacts(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	var entries []string
	for _, symbol := range in.AffectedSymbols {
		entries = append(entries, batchTarget(traceCallPathPkg, symbol.Symbol, "COMPLETE", closedAbsenceTracePayload(symbol.Symbol)))
	}
	obs := traceCallPathObservation("det-batch-absent", "COMPLETE", batchedTracePayload(entries...))
	rec := caddyDecision(t, in, []RecordedObservation{obs}, false)
	if rec.Exploitability != ExploitabilityNotExploitable || rec.DecisionAction != HumanActionLowerPriority {
		t.Fatalf("batched closed absence = %s/%s, want NOT_EXPLOITABLE/LOWER_PRIORITY", rec.Exploitability, rec.DecisionAction)
	}
	facts := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent)
	if len(facts) != len(in.AffectedSymbols) {
		t.Fatalf("batched absence facts = %d, want one per subject: %+v", len(facts), rec.ReachabilityFacts)
	}
	seen := map[string]bool{}
	for _, fact := range facts {
		if !fact.Qualified || strings.TrimSpace(fact.Subject) == "" {
			t.Fatalf("batched absence fact lacks an exact qualified subject: %+v", fact)
		}
		seen[fact.Subject] = true
	}
	for _, symbol := range in.AffectedSymbols {
		if !seen[traceCallPathPkg+"."+symbol.Symbol] {
			t.Fatalf("missing per-target absence fact for %s; facts=%+v", symbol.Symbol, rec.ReachabilityFacts)
		}
	}
	assertNoRecommendationAuthority(t, rec)
}

func TestTriageBatchedPartialTargetNeverBorrowsAbsence(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	if len(in.AffectedSymbols) < 2 {
		t.Fatalf("fixture needs at least two affected symbols, got %d", len(in.AffectedSymbols))
	}
	absentSymbol := in.AffectedSymbols[0].Symbol
	partialSymbol := in.AffectedSymbols[1].Symbol
	payload := batchedTracePayload(
		batchTarget(traceCallPathPkg, absentSymbol, "COMPLETE", closedAbsenceTracePayload(absentSymbol)),
		batchTarget(traceCallPathPkg, partialSymbol, "PARTIAL", partialClosureTracePayload()),
	)
	obs := traceCallPathObservation("det-batch-mixed", "PARTIAL", payload)
	rec := caddyDecision(t, in, []RecordedObservation{obs}, false)
	if rec.Exploitability == ExploitabilityNotExploitable {
		t.Fatalf("one closed target made the whole batch NOT_EXPLOITABLE: %s/%s", rec.Exploitability, rec.DecisionBasis)
	}
	absent := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent)
	if len(absent) != 1 || absent[0].Subject != traceCallPathPkg+"."+absentSymbol {
		t.Fatalf("absence leaked across targets: %+v", absent)
	}
	for _, fact := range rec.ReachabilityFacts {
		if fact.Subject == traceCallPathPkg+"."+partialSymbol && fact.Kind == ReachabilityFactStaticPathAbsent {
			t.Fatalf("partial target inherited an absence: %+v", fact)
		}
	}
	if rec.DecisionBasis == TriageBasisCallPath {
		t.Fatalf("a partial target became an AST_CALL_PATH basis: %+v", rec)
	}
	assertNoRecommendationAuthority(t, rec)
}

func TestTriageBatchedErrorTargetIsNeverPromoted(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	if len(in.AffectedSymbols) < 2 {
		t.Fatalf("fixture needs at least two affected symbols, got %d", len(in.AffectedSymbols))
	}
	absentSymbol := in.AffectedSymbols[0].Symbol
	failedSymbol := in.AffectedSymbols[1].Symbol
	payload := batchedTracePayload(
		batchTarget(traceCallPathPkg, absentSymbol, "COMPLETE", closedAbsenceTracePayload(absentSymbol)),
		`{"package":"`+traceCallPathPkg+`","symbol":"`+failedSymbol+`","completeness":"UNKNOWN","error":"symbol not found"}`,
	)
	obs := traceCallPathObservation("det-batch-error", "PARTIAL", payload)
	facts := BuildReachabilityFacts(ReachabilityFactInput{
		FindingID:       "vex-9c95f558b7007c91330a8be6",
		AffectedSymbols: in.AffectedSymbols,
		Observations:    []RecordedObservation{obs},
	})
	for _, fact := range facts {
		if fact.Subject == traceCallPathPkg+"."+failedSymbol && fact.Kind != ReachabilityFactUnresolved {
			t.Fatalf("an errored batch target produced %s: %+v", fact.Kind, fact)
		}
	}
}
