package triage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/toolchain"
)

// headscaleTraceClient is the prepared Headscale checkout from the tracked
// fixture inventory. The required lane fails when the snapshot, commit,
// advisory or content digest is absent or drifted; it never calls a model or
// the network.
func headscaleTraceClient(t *testing.T) *evidencetools.Client {
	t.Helper()
	fixture := requireTriageFixture(t, "headscale")
	raw, err := os.ReadFile(filepath.Join("testdata", "headscale-release-scope.json"))
	if err != nil {
		t.Fatal(err)
	}
	var scope affected.ReleasePackageScope
	if err := json.Unmarshal(raw, &scope); err != nil {
		t.Fatalf("release scope fixture: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), fixtureSessionTimeout)
	defer cancel()
	tc, notes := toolchain.Resolve(ctx, "")
	if tc.Mismatch {
		t.Fatalf("Headscale fixture toolchain mismatch: %v", notes)
	}
	target := scope.Target
	session, err := evidencetools.NewSession(evidencetools.SessionConfig{
		CVEID:        fixture.CVEID,
		SnapshotRoot: fixture.Root,
		ExternalSHA:  fixture.CommitSHA,
		GOOS:         target.GOOS,
		GOARCH:       target.GOARCH,
		BuildTags:    append([]string(nil), target.BuildTags...),
		CGOEnabled:   target.CGOEnabled,
		Target:       &target,
		ReleaseScope: &scope,
		ToolchainBin: tc.GoBin,
		ToolchainEnv: tc.Env,
		ToolchainVer: tc.Version,
		AllowExec:    false,
		AllowNet:     false,
		Audit:        evidencetools.NopAudit{},
	})
	if err != nil {
		t.Fatalf("Headscale evidence session: %v", err)
	}
	client, err := session.Connect(ctx)
	if err != nil {
		t.Fatalf("Headscale session connect: %v", err)
	}
	return client
}

func headscaleCall(t *testing.T, client *evidencetools.Client, tool, args string) *evidencetools.Observation {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), fixtureCallTimeout)
	defer cancel()
	obs, err := client.Call(ctx, tool, json.RawMessage(args))
	if err != nil {
		t.Fatalf("%s %s on Headscale fixture: %v", tool, args, err)
	}
	return obs
}

// TestHeadscaleHTMLTraceClosure runs the bounded reverse trace for the
// advisory's html.Parse subject under the prepared release snapshot and
// records what the graph establishes. A closed graph with no path becomes a
// scoped STATIC_PATH_ABSENT negative; anything else stays INCONCLUSIVE.
func TestHeadscaleHTMLTraceClosure(t *testing.T) {
	client := headscaleTraceClient(t)
	defer client.Close()

	obs := headscaleCall(t, client, "trace_call_path",
		`{"package":"golang.org/x/net/html","symbol":"Parse","max_depth":10,"max_nodes":256}`)
	if obs.ToolStatus != evidencetools.StatusOK {
		t.Fatalf("trace status = %s error=%s", obs.ToolStatus, obs.Error)
	}
	res := goanalysis.TraceCallPathResult{}
	{
		raw, err := json.Marshal(obs.Data)
		if err != nil {
			t.Fatalf("trace data: %v", err)
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("trace payload decode: %v", err)
		}
	}
	t.Logf("closure=%s static_path_absent=%t release_bound=%t release_unscanned=%v resolved=%t open=%t truncated=%t edges=%d frontier=%d fact=%q",
		res.Closure, res.StaticPathAbsent, res.ReleaseBound, res.ReleaseUnscanned, res.Resolved, res.Open, res.Truncated,
		len(res.Edges), len(res.Frontier), obs.Fact)
	for _, edge := range res.Edges {
		t.Logf("edge: %s.%s -> %s.%s kind=%s completeness=%s possible=%t alternatives=%v detail=%s",
			edge.From.Package, edge.From.Symbol, edge.To.Package, edge.To.Symbol,
			edge.Kind, edge.Completeness, edge.Possible, edge.Alternatives, edge.Detail)
	}
	if res.Resolved && (res.Path == nil || !res.Path.Complete) {
		t.Fatalf("resolved trace carries no complete path: %+v", res)
	}
	if res.Closure == goanalysis.CallGraphClosureClosed && len(res.ReleaseUnscanned) != 0 {
		t.Fatalf("CLOSED closure still names unscanned release packages: %v", res.ReleaseUnscanned)
	}
	for _, pkg := range res.ReleaseUnscanned {
		if pkg == "github.com/tcnksm/go-latest" && res.Closure == goanalysis.CallGraphClosureClosed {
			t.Fatalf("the release importer go-latest was not scanned before closure")
		}
	}
	if res.StaticPathAbsent {
		if res.Closure != goanalysis.CallGraphClosureClosed || res.Truncated || res.Open || res.Resolved {
			t.Fatalf("static-path absence reported on a non-closed graph: %+v", res)
		}
	}

	payload, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := ""
	if obs.ScopeDetails != nil {
		snapshot = obs.ScopeDetails.SnapshotHash
	}
	recorded := RecordedObservation{
		ID: "det-headscale-trace", Tool: "trace_call_path", Status: "OK",
		Completeness: obs.Completeness, Payload: payload,
		SnapshotHash: snapshot,
		RunID:        "headscale-prepared", Attempt: 1,
	}
	scope := recommendationScope()
	scope.SnapshotHash = snapshot
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "no instance evidence"}
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  "vex-f4de04efe5b8a9153502047c",
		RunID:                      "run-headscale-trace",
		SnapshotHash:               snapshot,
		Scope:                      scope,
		InvestigatorAssessment:     assessment,
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Observations:               []RecordedObservation{recorded},
	})
	if err != nil {
		t.Fatalf("Headscale recommendation: %v", err)
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("Headscale recommendation invalid: %v", err)
	}
	assertNoRecommendationAuthority(t, rec)

	// The frozen advisory declares no affected symbol, so html.Parse remains
	// an investigative candidate. Even a release-bound closed absence for a
	// candidate must not carry the advisory-defined negative.
	if rec.Exploitability != ExploitabilityInconclusive || rec.DecisionAction != HumanActionObtainEvidence {
		t.Fatalf("investigative candidate decided %s/%s, want INCONCLUSIVE/OBTAIN_EVIDENCE", rec.Exploitability, rec.DecisionAction)
	}
	for _, fact := range reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathAbsent) {
		if fact.TargetProvenance != ReachabilityTargetInvestigativeCandidate {
			t.Fatalf("an investigative candidate was promoted to advisory-defined: %+v", fact)
		}
	}
	for _, fact := range reachabilityFactsOfKind(rec.ReachabilityFacts, ReachabilityFactStaticPathObserved) {
		if fact.TargetProvenance == ReachabilityTargetAdvisoryDefined {
			t.Fatalf("an investigative path became an advisory-defined positive: %+v", fact)
		}
	}
}

// TestHeadscaleSavedTraceStillNeedsClosure replays the archived probe that
// predates the closure field. A bounded empty search without a closed-graph
// measurement must never become a negative.
func TestHeadscaleSavedTraceStillNeedsClosure(t *testing.T) {
	archivePath := filepath.Join("..", "..", "..", "eval", "agent_auto", "runs",
		"headscale-deepseek-qwen38-decision", "attempts",
		"vex-attempt-b5abfcfb18f7131548a8749bcacfb0ad19efee2456e48c019a76db1e92972672",
		"run", "agent-observations-investigator.json")
	raw, err := os.ReadFile(archivePath)
	if err != nil {
		t.Skipf("optional saved Headscale observation archive not present: %v", err)
	}
	var archive struct {
		Payloads map[string]json.RawMessage `json:"payloads"`
	}
	if err := json.Unmarshal(raw, &archive); err != nil {
		t.Fatalf("observation archive: %v", err)
	}
	var saved []RecordedObservation
	for _, payload := range archive.Payloads {
		var meta struct {
			ID           string `json:"id"`
			Tool         string `json:"tool"`
			ToolStatus   string `json:"tool_status"`
			Completeness string `json:"completeness"`
			ScopeDetails *struct {
				SnapshotHash string `json:"snapshot_hash"`
			} `json:"scope_details"`
		}
		if err := json.Unmarshal(payload, &meta); err != nil {
			continue
		}
		if meta.Tool != "trace_call_path" || meta.ToolStatus != "OK" {
			continue
		}
		snapshot := ""
		if meta.ScopeDetails != nil {
			snapshot = meta.ScopeDetails.SnapshotHash
		}
		saved = append(saved, RecordedObservation{
			ID: meta.ID, Tool: meta.Tool, Status: meta.ToolStatus,
			Completeness: evidencetools.Completeness(meta.Completeness),
			Payload:      payload, SnapshotHash: snapshot,
		})
	}
	if len(saved) == 0 {
		t.Skip("optional saved archive carries no successful trace_call_path payload")
	}
	scope := recommendationScope()
	assessment := recommendationAssessment(HumanActionObtainEvidence)
	assessment.Verdict = VerdictInconclusive
	assessment.Confidence = DecisionConfidence{Level: DecisionConfidenceLow, Reason: "saved replay"}
	input := ReachabilityFactInput{
		FindingID:       "vex-f4de04efe5b8a9153502047c",
		Scope:           scope,
		AffectedSymbols: []AffectedSymbol{{Package: "golang.org/x/net/html", Symbol: "Parse"}},
		Observations:    saved,
	}
	first := BuildReachabilityFacts(input)
	second := BuildReachabilityFacts(input)
	firstRaw, _ := json.Marshal(first)
	secondRaw, _ := json.Marshal(second)
	if string(firstRaw) != string(secondRaw) {
		t.Fatalf("saved-payload fact derivation is not replay-stable:\n%s\n%s", firstRaw, secondRaw)
	}
	if got := reachabilityFactsOfKind(first, ReachabilityFactStaticPathAbsent); len(got) != 0 {
		t.Fatalf("a closure-less saved trace became an absence: %+v", got)
	}
	rec, err := BuildRecommendationArtifact(RecommendationBuildInput{
		FindingID:                  "vex-f4de04efe5b8a9153502047c",
		RunID:                      "run-headscale-replay",
		SnapshotHash:               scope.SnapshotHash,
		Scope:                      scope,
		InvestigatorAssessment:     assessment,
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		AffectedSymbols:            []AffectedSymbol{{Package: "golang.org/x/net/html", Symbol: "Parse"}},
		Observations:               saved,
	})
	if err != nil {
		t.Fatalf("saved replay recommendation: %v", err)
	}
	if rec.Exploitability != ExploitabilityInconclusive || rec.DecisionAction != HumanActionObtainEvidence {
		t.Fatalf("saved replay = %s/%s, want INCONCLUSIVE/OBTAIN_EVIDENCE", rec.Exploitability, rec.DecisionAction)
	}
	assertNoRecommendationAuthority(t, rec)
}
