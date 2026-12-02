package triage

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
)

// TestHeadscaleGoDBSymbolsProduceScopedAbsence exercises the authoritative
// GO-2024-3333 symbol set against the closed release graph in one batched
// trace request. It is the deterministic counterpart to a live reviewer run:
// no model is involved. The batch must perform one shared graph walk while
// every symbol keeps its own closed absence and its own recommendation fact.
func TestHeadscaleGoDBSymbolsProduceScopedAbsence(t *testing.T) {
	sessionStart := time.Now()
	client := headscaleTraceClient(t)
	defer client.Close()
	t.Logf("Headscale evidence session ready in %s", time.Since(sessionStart))

	symbols := []string{
		"Parse",
		"ParseFragment",
		"ParseFragmentWithOptions",
		"ParseWithOptions",
	}
	args, err := json.Marshal(map[string]any{
		"package":   "golang.org/x/net/html",
		"symbols":   symbols,
		"max_depth": 10,
		"max_nodes": 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("starting batched trace_call_path for %d symbols", len(symbols))
	started := time.Now()
	obs := headscaleCall(t, client, "trace_call_path", string(args))
	elapsed := time.Since(started)
	if obs.ToolStatus != evidencetools.StatusOK {
		t.Fatalf("batched trace status=%s error=%s", obs.ToolStatus, obs.Error)
	}
	raw, err := json.Marshal(obs.Data)
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		Package string `json:"package"`
		Targets []struct {
			Package      string                         `json:"package"`
			Symbol       string                         `json:"symbol"`
			Error        string                         `json:"error"`
			Completeness evidencetools.Completeness     `json:"completeness"`
			Result       goanalysis.TraceCallPathResult `json:"result"`
		} `json:"targets"`
		Stats goanalysis.TraceCallPathsStats `json:"stats"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("batched trace payload decode: %v", err)
	}
	t.Logf("batched 8-symbol Headscale trace: elapsed=%s completeness=%s fact=%q stats=%+v",
		elapsed, obs.Completeness, obs.Fact, data.Stats)
	if len(data.Targets) != len(symbols) {
		t.Fatalf("batched targets = %d, want %d: %s", len(data.Targets), len(symbols), raw)
	}
	if data.Stats.GraphWalks != 1 {
		t.Fatalf("graph walks = %d, want one shared walk: %+v", data.Stats.GraphWalks, data.Stats)
	}
	if data.Stats.BatchedCallerScans < 1 || data.Stats.BatchedTargets < len(symbols) {
		t.Fatalf("first-level caller scan was not batched across all symbols: %+v", data.Stats)
	}
	bySymbol := map[string]struct {
		Error        string
		Completeness evidencetools.Completeness
		Result       goanalysis.TraceCallPathResult
	}{}
	for _, target := range data.Targets {
		bySymbol[target.Symbol] = struct {
			Error        string
			Completeness evidencetools.Completeness
			Result       goanalysis.TraceCallPathResult
		}{target.Error, target.Completeness, target.Result}
	}
	for _, symbol := range symbols {
		target, ok := bySymbol[symbol]
		if !ok {
			t.Fatalf("batched payload lost symbol %s", symbol)
		}
		if target.Error != "" {
			t.Fatalf("symbol %s failed in the batch: %s", symbol, target.Error)
		}
		if target.Completeness != evidencetools.CompletenessComplete {
			t.Fatalf("symbol %s completeness = %s, want COMPLETE", symbol, target.Completeness)
		}
		res := target.Result
		if res.Resolved || res.Path != nil {
			t.Fatalf("symbol %s resolved a path in an unreachable graph: %+v", symbol, res.Path)
		}
		if !res.ReleaseBound {
			t.Fatalf("symbol %s absence is not release-bound: closure=%s unscanned=%v", symbol, res.Closure, res.ReleaseUnscanned)
		}
		if res.Closure != goanalysis.CallGraphClosureClosed {
			t.Fatalf("symbol %s closure = %s, want CLOSED", symbol, res.Closure)
		}
		if !res.StaticPathAbsent {
			t.Fatalf("symbol %s did not produce a scoped static-path absence: %+v", symbol, res)
		}
		if res.Truncated || res.Open {
			t.Fatalf("symbol %s absence came from a truncated/open walk: truncated=%t open=%t", symbol, res.Truncated, res.Open)
		}
		t.Logf("symbol %s: closure=%s release_bound=%t static_path_absent=%t edges=%d frontier=%d",
			symbol, res.Closure, res.ReleaseBound, res.StaticPathAbsent, len(res.Edges), len(res.Frontier))
	}

	snapshot := ""
	if obs.ScopeDetails != nil {
		snapshot = obs.ScopeDetails.SnapshotHash
	}
	payload, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	recorded := RecordedObservation{
		ID: "det-headscale-go-db-batch", Tool: "trace_call_path", Status: "OK",
		Completeness: obs.Completeness, Payload: payload, SnapshotHash: snapshot,
	}
	scope := recommendationScope()
	scope.SnapshotHash = snapshot
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceMedium, Reason: "GO DB symbol set"}
	var affected []AffectedSymbol
	for _, symbol := range symbols {
		affected = append(affected, AffectedSymbol{Package: "golang.org/x/net/html", Symbol: symbol})
	}
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  "vex-f4de04efe5b8a9153502047c",
		RunID:                      "run-headscale-go-db-batch",
		SnapshotHash:               snapshot,
		Scope:                      scope,
		InvestigatorAssessment:     assessment,
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Observations:               []RecordedObservation{recorded},
		AffectedSymbols:            affected,
	})
	if err != nil {
		t.Fatalf("Headscale recommendation: %v", err)
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("Headscale recommendation invalid: %v", err)
	}
	if rec.Exploitability != ExploitabilityNotExploitable || rec.DecisionAction != HumanActionLowerPriority {
		t.Fatalf("Headscale decision = %s/%s, want NOT_EXPLOITABLE/LOWER_PRIORITY; facts=%+v",
			rec.Exploitability, rec.DecisionAction, rec.ReachabilityFacts)
	}
	facts := reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent)
	if len(facts) != len(symbols) {
		t.Fatalf("closed-absence facts = %d, want one per symbol: %+v", len(facts), rec.ReachabilityFacts)
	}
	for _, symbol := range symbols {
		subject := "golang.org/x/net/html." + symbol
		found := false
		for _, fact := range facts {
			if fact.Subject != subject {
				continue
			}
			found = true
			if !fact.Qualified || fact.TargetProvenance != ReachabilityTargetAdvisoryDefined {
				t.Fatalf("symbol %s fact is not an advisory-defined qualified absence: %+v", symbol, fact)
			}
		}
		if !found {
			t.Fatalf("no per-symbol absence fact for %s; facts=%+v", symbol, facts)
		}
	}
	assertNoRecommendationAuthority(t, rec)
}
