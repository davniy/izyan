package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/toolchain"
)

// caddyQUICCase is the prepared Caddy case whose pinned dependency is
// github.com/quic-go/quic-go v0.50.0. The checkout, commit, advisory and
// content digest come from the tracked fixture inventory; the required lane
// fails when they are absent or drifted.
func caddyQUICCase(t *testing.T) (root, commit string) {
	t.Helper()
	fixture := requireTriageFixture(t, "caddy")
	return fixture.Root, fixture.CommitSHA
}

func caddyASTSession(t *testing.T, root, commit string) *evidencetools.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), fixtureSessionTimeout)
	defer cancel()
	tc, notes := toolchain.Resolve(ctx, "")
	if tc.Mismatch {
		t.Fatalf("Caddy fixture toolchain mismatch: %v", notes)
	}
	sess, err := evidencetools.NewSession(evidencetools.SessionConfig{
		CVEID:        "CVE-2025-29785",
		SnapshotRoot: root,
		ExternalSHA:  commit,
		ToolchainBin: tc.GoBin,
		ToolchainEnv: tc.Env,
		ToolchainVer: tc.Version,
		AllowExec:    false,
		AllowNet:     false,
		Audit:        evidencetools.NopAudit{},
	})
	if err != nil {
		t.Fatalf("Caddy AST session: %v", err)
	}
	client, err := sess.Connect(ctx)
	if err != nil {
		t.Fatalf("Caddy AST session connect: %v", err)
	}
	return client
}

type caddyProbe struct {
	Tool    string
	Args    string
	Obs     *evidencetools.Observation
	Payload json.RawMessage
}

func runCaddyProbe(t *testing.T, client *evidencetools.Client, tool, args string) caddyProbe {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), fixtureCallTimeout)
	defer cancel()
	obs, err := client.Call(ctx, tool, json.RawMessage(args))
	if err != nil {
		t.Fatalf("%s %s on Caddy fixture: %v", tool, args, err)
	}
	payload, err := json.Marshal(obs)
	if err != nil {
		t.Fatalf("%s payload: %v", tool, err)
	}
	return caddyProbe{Tool: tool, Args: args, Obs: obs, Payload: payload}
}

func probeData(t *testing.T, p caddyProbe) map[string]any {
	t.Helper()
	var doc struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(p.Payload, &doc); err != nil {
		t.Fatalf("%s data: %v", p.Tool, err)
	}
	return doc.Data
}

func probeCount(t *testing.T, p caddyProbe) int {
	t.Helper()
	count, _ := probeData(t, p)["count"].(float64)
	return int(count)
}

func probeSiteFunctions(t *testing.T, p caddyProbe) []string {
	t.Helper()
	data := probeData(t, p)
	var sites []struct {
		Package  string `json:"package"`
		Function string `json:"function"`
		Line     int    `json:"line"`
	}
	raw, _ := json.Marshal(data["call_sites"])
	_ = json.Unmarshal(raw, &sites)
	if len(sites) == 0 && data["call_sites"] == nil {
		var refs []struct {
			Package  string `json:"package"`
			Function string `json:"function"`
			Line     int    `json:"line"`
		}
		raw, _ := json.Marshal(data["references"])
		_ = json.Unmarshal(raw, &refs)
		sites = refs
	}
	var out []string
	for _, site := range sites {
		out = append(out, site.Package+"."+site.Function)
	}
	return out
}

// TestCaddyQUICGoASTProbe pins what the existing AST tools can and cannot
// establish for the prepared Caddy case. It is the evidence behind keeping
// the Caddy decision on AGENT_CONSENSUS rather than forcing EXPLOITABLE.
func TestCaddyQUICGoASTProbe(t *testing.T) {
	root, commit := caddyQUICCase(t)
	client := caddyASTSession(t, root, commit)
	defer client.Close()

	in := loadCaddyAffectedSymbolsFixture(t)
	pkg := "github.com/quic-go/quic-go/internal/ackhandler"
	first := pkg + "." + in.AffectedSymbols[0].Symbol
	second := pkg + "." + in.AffectedSymbols[1].Symbol

	decl1 := runCaddyProbe(t, client, "find_symbol", `{"package":"`+pkg+`","symbol":"`+in.AffectedSymbols[0].Symbol+`"}`)
	decl2 := runCaddyProbe(t, client, "find_symbol", `{"package":"`+pkg+`","symbol":"`+in.AffectedSymbols[1].Symbol+`"}`)
	for i, decl := range []caddyProbe{decl1, decl2} {
		if decl.Obs.ToolStatus != evidencetools.StatusOK || decl.Obs.Completeness != evidencetools.CompletenessComplete {
			t.Fatalf("%s declaration status = %s/%s", in.AffectedSymbols[i].Symbol, decl.Obs.ToolStatus, decl.Obs.Completeness)
		}
		data := probeData(t, decl)
		if found, _ := data["found"].(bool); !found {
			t.Fatalf("%s declaration not found: %s", in.AffectedSymbols[i].Symbol, decl.Obs.Fact)
		}
		if !strings.Contains(decl.Obs.Fact, "sent_packet_handler.go:") {
			t.Fatalf("%s declaration fact = %q", in.AffectedSymbols[i].Symbol, decl.Obs.Fact)
		}
	}

	dep1 := runCaddyProbe(t, client, "find_dep_callers", `{"package":"`+pkg+`","symbol":"`+in.AffectedSymbols[0].Symbol+`"}`)
	dep2 := runCaddyProbe(t, client, "find_dep_callers", `{"package":"`+pkg+`","symbol":"`+in.AffectedSymbols[1].Symbol+`"}`)
	if got := probeCount(t, dep1); got != 1 {
		t.Fatalf("%s dep callers = %d, want the pinned immediate caller", first, got)
	}
	if got := probeSiteFunctions(t, dep1); len(got) != 1 || !strings.HasSuffix(got[0], ".ReceivedAck") {
		t.Fatalf("%s dep sites = %v", first, got)
	}
	if got := probeCount(t, dep2); got != 2 {
		t.Fatalf("%s dep callers = %d, want the pinned immediate callers", second, got)
	}
	secondSites := probeSiteFunctions(t, dep2)
	if len(secondSites) != 2 || !strings.HasSuffix(secondSites[0], ".ReceivedAck") || !strings.HasSuffix(secondSites[1], ".OnLossDetectionTimeout") {
		t.Fatalf("%s dep sites = %v", second, secondSites)
	}
	for _, dep := range []caddyProbe{dep1, dep2} {
		if dep.Obs.Completeness != evidencetools.CompletenessPartial {
			t.Fatalf("%s dep completeness = %s", dep.Obs.Fact, dep.Obs.Completeness)
		}
		if !hasLimitationString(dep.Obs.Limitations, "call sites inside the subject's own package/module only") {
			t.Fatalf("%s dep limitations = %v", dep.Obs.Fact, dep.Obs.Limitations)
		}
	}

	product1 := runCaddyProbe(t, client, "find_callers", `{"package":"`+pkg+`","symbol":"`+in.AffectedSymbols[0].Symbol+`"}`)
	product2 := runCaddyProbe(t, client, "find_callers", `{"package":"`+pkg+`","symbol":"`+in.AffectedSymbols[1].Symbol+`"}`)
	for _, product := range []caddyProbe{product1, product2} {
		if got := probeCount(t, product); got != 0 {
			t.Fatalf("%s product callers = %d, want no product callers", product.Obs.Fact, got)
		}
		if !hasLimitationString(product.Obs.Limitations, "statically named calls in product packages only") {
			t.Fatalf("%s product limitations = %v", product.Obs.Fact, product.Obs.Limitations)
		}
	}

	// Caddy does call the exported HTTP/3 entrypoint. That is a product
	// source call to quic-go's public API, not a recorded call path into the
	// unexported ackhandler methods.
	public := runCaddyProbe(t, client, "find_callers", `{"package":"github.com/quic-go/quic-go/http3","symbol":"Server.ServeListener"}`)
	if got := probeCount(t, public); got != 1 {
		t.Fatalf("http3.Server.ServeListener product callers = %d", got)
	}
	if sites := probeSiteFunctions(t, public); len(sites) != 1 || !strings.Contains(sites[0], "caddyserver/caddy") || !strings.HasSuffix(sites[0], ".serveHTTP3") {
		t.Fatalf("http3.Server.ServeListener sites = %v", sites)
	}
	may := runCaddyProbe(t, client, "find_may_callers", `{"package":"github.com/quic-go/quic-go/http3","symbol":"Server.ServeListener"}`)
	if got := probeCount(t, may); got < 1 {
		t.Fatalf("http3.Server.ServeListener may-callers = %d", got)
	}
	mayInternal := runCaddyProbe(t, client, "find_may_callers", `{"package":"`+pkg+`","symbol":"`+in.AffectedSymbols[0].Symbol+`"}`)
	if mayInternal.Obs.Completeness != evidencetools.CompletenessPartial {
		t.Fatalf("internal may-callers completeness = %s", mayInternal.Obs.Completeness)
	}
	if !strings.Contains(mayInternal.Obs.Fact, "detectAndRemoveAckedPackets") {
		t.Fatalf("internal may-callers fact = %q", mayInternal.Obs.Fact)
	}

	// The bounded reverse call-path probe is the decisive observation: it
	// may find a complete entrypoint path, or it may report the exact
	// frontier and partial chain where static resolution stops. The test
	// follows whichever answer the pinned source actually supports.
	trace := runCaddyProbe(t, client, "trace_call_path",
		`{"package":"`+pkg+`","symbol":"`+in.AffectedSymbols[0].Symbol+`","max_depth":18,"max_nodes":128}`)
	if trace.Obs.ToolStatus != evidencetools.StatusOK {
		t.Fatalf("trace_call_path status = %s error=%s limitations=%v", trace.Obs.ToolStatus, trace.Obs.Error, trace.Obs.Limitations)
	}
	traceData := probeData(t, trace)
	resolved, _ := traceData["resolved"].(bool)
	t.Logf("trace_call_path -> status=%s completeness=%s resolved=%t closure=%v static_path_absent=%v fact=%q limitations=%v",
		trace.Obs.ToolStatus, trace.Obs.Completeness, resolved, traceData["closure"], traceData["static_path_absent"], trace.Obs.Fact, trace.Obs.Limitations)
	if rawPath, ok := traceData["path"].(map[string]any); ok {
		source, _ := rawPath["source"].(map[string]any)
		t.Logf("trace path: source=%v.%v entrypoint=%v complete=%v partial_edges=%v",
			source["package"], source["symbol"], source["entrypoint"], rawPath["complete"], rawPath["partial_edges"])
		if edges, ok := rawPath["edges"].([]any); ok {
			for i, raw := range edges {
				edge, _ := raw.(map[string]any)
				from, _ := edge["from"].(map[string]any)
				to, _ := edge["to"].(map[string]any)
				t.Logf("  edge %d: %v.%v -> %v.%v kind=%v completeness=%v possible=%v alternatives=%v detail=%v",
					i, from["package"], from["symbol"], to["package"], to["symbol"],
					edge["kind"], edge["completeness"], edge["possible"], edge["alternatives"], edge["detail"])
			}
		}
	}
	if rawEdges, ok := traceData["edges"].([]any); ok {
		counts := map[string]int{}
		for _, raw := range rawEdges {
			edge, _ := raw.(map[string]any)
			counts[fmt.Sprintf("%v/%v", edge["kind"], edge["completeness"])]++
		}
		t.Logf("trace edge summary (%d edges): %v", len(rawEdges), counts)
		for _, raw := range rawEdges {
			edge, _ := raw.(map[string]any)
			from, _ := edge["from"].(map[string]any)
			to, _ := edge["to"].(map[string]any)
			interesting := fmt.Sprint(to["symbol"]) == "run" ||
				strings.Contains(fmt.Sprint(from["symbol"]), "ServeListener") ||
				strings.Contains(fmt.Sprint(to["symbol"]), "ServeListener") ||
				strings.Contains(fmt.Sprint(from["symbol"]), "serveListener") ||
				strings.Contains(fmt.Sprint(to["symbol"]), "serveListener")
			if !interesting {
				continue
			}
			t.Logf("trace interesting edge: %v.%v -> %v.%v kind=%v completeness=%v possible=%v alternatives=%v",
				from["package"], from["symbol"], to["package"], to["symbol"],
				edge["kind"], edge["completeness"], edge["possible"], edge["alternatives"])
		}
	}
	if rawPath, ok := traceData["path"].(map[string]any); ok && resolved {
		if complete, _ := rawPath["complete"].(bool); !complete {
			t.Fatalf("resolved trace path is not complete: %+v", rawPath)
		}
		if qualified, _ := rawPath["entrypoint_qualified"].(bool); !qualified {
			t.Fatalf("resolved trace path is not entrypoint-qualified: %+v", rawPath)
		}
		source, _ := rawPath["source"].(map[string]any)
		if source["product"] != true || source["entrypoint"] != true {
			t.Fatalf("resolved trace path does not start at a product entrypoint: %+v", source)
		}
		edges, _ := rawPath["edges"].([]any)
		for _, raw := range edges {
			edge, _ := raw.(map[string]any)
			if edge["completeness"] != "COMPLETE" || edge["possible"] == true {
				t.Fatalf("resolved trace path contains an unresolved edge: %+v", edge)
			}
		}
	}

	// The decisive negative: no typed observation records a path from the
	// Caddy product packages to either internal method, and the
	// dependency-internal callers stop at unexported quic-go peers.
	featured := []caddyProbe{decl1, decl2, dep1, dep2, product1, product2, public, may, mayInternal, trace}
	for _, probe := range featured {
		t.Logf("%s %s -> status=%s completeness=%s count=%d fact=%q limitations=%v",
			probe.Tool, probe.Args, probe.Obs.ToolStatus, probe.Obs.Completeness, probeCount(t, probe), probe.Obs.Fact, probe.Obs.Limitations)
	}
	rec := caddyDecision(t, in, observationsFromProbes(featured), true)
	wantBasis := TriageBasisAgentConsensus
	if resolved {
		wantBasis = TriageBasisCallPath
	}
	if rec.DecisionBasis != wantBasis {
		t.Fatalf("Caddy basis = %s, want %s (resolved=%t)", rec.DecisionBasis, wantBasis, resolved)
	}
	joined := strings.Join(rec.ExploitabilityLimitations, "\n")
	if !resolved {
		if !strings.Contains(joined, "dependency-internal call sites were observed but no product source call path") {
			t.Fatalf("Caddy limitations do not report the missing link:\n%s", joined)
		}
		if !strings.Contains(rec.ExploitabilityScope, "no product source call path") {
			t.Fatalf("Caddy scope does not report the missing link: %s", rec.ExploitabilityScope)
		}
	}

	// A declaration-only record is not exploitation: it falls back to the
	// conservative insufficient-evidence path, never OBSERVED_CALL_SITE.
	declOnly := caddyDecision(t, in, observationsFromProbes([]caddyProbe{decl1, decl2}), true)
	if declOnly.DecisionBasis == TriageBasisObservedCallSite || declOnly.Exploitability == ExploitabilityExploitable {
		t.Fatalf("declaration-only decision = %s/%s", declOnly.Exploitability, declOnly.DecisionBasis)
	}
	if declOnly.DecisionBasis != TriageBasisInsufficientEvidence {
		t.Fatalf("declaration-only basis = %s, want INSUFFICIENT_EVIDENCE", declOnly.DecisionBasis)
	}
}

func observationsFromProbes(probes []caddyProbe) []RecordedObservation {
	out := make([]RecordedObservation, 0, len(probes))
	for i, probe := range probes {
		out = append(out, RecordedObservation{
			ID:           fmt.Sprintf("det-%04d", i+1),
			Tool:         probe.Obs.Tool,
			Status:       string(probe.Obs.ToolStatus),
			Completeness: probe.Obs.Completeness,
			Payload:      probe.Payload,
			EvidenceRefs: probe.Obs.EvidenceRefs,
			Limitations:  probe.Obs.Limitations,
		})
	}
	return out
}

const syntheticCaddySnapshot = "d361247533c02147d40f8485c3f5adc7c6522fc9f9f81e06f0cd1448f6ccee83"

func syntheticCaddySubject(data, fact string) string {
	var doc struct {
		Target struct {
			Package string `json:"package"`
			Symbol  string `json:"symbol"`
		} `json:"target"`
		Site struct {
			Package  string `json:"package"`
			Function string `json:"function"`
		} `json:"site"`
	}
	if json.Unmarshal([]byte(data), &doc) == nil && doc.Target.Package != "" && doc.Target.Symbol != "" {
		return doc.Target.Package + "." + doc.Target.Symbol
	}
	if doc.Site.Package != "" && doc.Site.Function != "" {
		return doc.Site.Package + "." + doc.Site.Function
	}
	// A batched trace is a container whose scope is the package; its
	// per-target subjects live under data.targets, never in this field.
	var batch struct {
		Package string            `json:"package"`
		Targets []json.RawMessage `json:"targets"`
	}
	if json.Unmarshal([]byte(data), &batch) == nil && batch.Package != "" && len(batch.Targets) > 0 {
		return batch.Package
	}
	for _, marker := range []string{" of ", " to "} {
		if i := strings.LastIndex(fact, marker); i >= 0 {
			return strings.TrimSpace(fact[i+len(marker):])
		}
	}
	if i := strings.Index(fact, " declared at "); i > 0 {
		return strings.TrimSpace(fact[:i])
	}
	return ""
}

func syntheticCaddyObservation(id, tool, completeness, fact, data string) RecordedObservation {
	payload := fmt.Sprintf(`{"id":%q,"tool":%q,"fact":%q,"completeness":%q,"tool_status":"OK","data":%s}`,
		id, tool, fact, completeness, data)
	var doc map[string]any
	if err := json.Unmarshal([]byte(payload), &doc); err == nil {
		if subject := syntheticCaddySubject(data, fact); subject != "" {
			doc["scope_details"] = map[string]any{
				"snapshot_hash": syntheticCaddySnapshot,
				"subject":       subject,
			}
		}
		if encoded, err := json.Marshal(doc); err == nil {
			payload = string(encoded)
		}
	}
	return RecordedObservation{
		ID:           id,
		Tool:         tool,
		Status:       string(ToolStatusOK),
		Completeness: evidencetools.Completeness(completeness),
		Payload:      json.RawMessage(payload),
		SnapshotHash: syntheticCaddySnapshot,
	}
}

// TestCaddyPinnedSymbolsKeepAgentConsensusWithoutCallPath is the CI-stable
// decision contract for the probe above: declaration, dependency-internal
// caller and may-call evidence never rewrite the model opinions into an AST
// positive, and the missing product source call path is recorded. It uses the
// exact probe facts and needs no external checkout.
func TestCaddyPinnedSymbolsKeepAgentConsensusWithoutCallPath(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	pkg := "github.com/quic-go/quic-go/internal/ackhandler"
	decl1 := syntheticCaddyObservation("det-0001", "find_symbol", "COMPLETE",
		"sentPacketHandler.detectAndRemoveAckedPackets declared at sent_packet_handler.go:425",
		`{"found":true,"site":{"package":"`+pkg+`","function":"detectAndRemoveAckedPackets"}}`)
	decl2 := syntheticCaddyObservation("det-0002", "find_symbol", "COMPLETE",
		"sentPacketHandler.detectLostPathProbes declared at sent_packet_handler.go:645",
		`{"found":true,"site":{"package":"`+pkg+`","function":"detectLostPathProbes"}}`)
	dep1 := syntheticCaddyObservation("det-0003", "find_dep_callers", "PARTIAL",
		"1 dependency-internal call site(s) of "+pkg+".sentPacketHandler.detectAndRemoveAckedPackets",
		`{"call_sites":[{"package":"`+pkg+`","function":"ReceivedAck","line":352}],"count":1}`)
	dep1.Limitations = []string{"call sites inside the subject's own package/module only; callers in other modules and product code are separate scopes (find_callers / find_may_callers)"}
	dep2 := syntheticCaddyObservation("det-0004", "find_dep_callers", "PARTIAL",
		"2 dependency-internal call site(s) of "+pkg+".sentPacketHandler.detectLostPathProbes",
		`{"call_sites":[{"package":"`+pkg+`","function":"ReceivedAck","line":384},{"package":"`+pkg+`","function":"OnLossDetectionTimeout","line":736}],"count":2}`)
	dep2.Limitations = dep1.Limitations
	prod1 := syntheticCaddyObservation("det-0005", "find_callers", "PARTIAL",
		"0 statically-named call site(s) of "+pkg+".sentPacketHandler.detectAndRemoveAckedPackets in product packages",
		`{"call_sites":[],"count":0}`)
	prod1.Limitations = []string{"statically named calls in product packages only: interface-dispatched, function-value, dependency-internal and reflection calls are NOT covered — use find_may_callers / scan_dynamic / find_dep_callers for those"}
	prod2 := syntheticCaddyObservation("det-0006", "find_callers", "PARTIAL",
		"0 statically-named call site(s) of "+pkg+".sentPacketHandler.detectLostPathProbes in product packages",
		`{"call_sites":[],"count":0}`)
	prod2.Limitations = prod1.Limitations
	may := syntheticCaddyObservation("det-0007", "find_may_callers", "PARTIAL",
		"0 may-call site(s) of "+pkg+".sentPacketHandler.detectAndRemoveAckedPackets (0 with unproven targets)",
		`{"call_sites":[],"count":0,"possible_count":0,"partial_enumeration":false}`)
	may.Limitations = []string{"may-call scan covers direct, interface-dispatch and function-value sites in the loaded scope (product roots + retained dependency extras); unbounded cross-module callers of exported symbols are not enumerable"}
	mayPositive := syntheticCaddyObservation("det-0008", "find_may_callers", "PARTIAL",
		"2 may-call site(s) of "+pkg+".sentPacketHandler.detectAndRemoveAckedPackets (0 with unproven targets)",
		`{"call_sites":[{"package":"`+pkg+`","function":"ReceivedAck","line":352}],"count":2,"possible_count":0,"partial_enumeration":false}`)
	mayPositive.Limitations = may.Limitations

	rec := caddyDecision(t, in, []RecordedObservation{decl1, decl2, dep1, dep2, prod1, prod2, may, mayPositive}, true)
	replayed, err := in.Projection().Inputs()
	if err != nil {
		t.Fatalf("replay affected symbols: %v", err)
	}
	replayedRec := caddyDecision(t, replayed, []RecordedObservation{decl1, decl2, dep1, dep2, prod1, prod2, may, mayPositive}, true)
	if CanonicalRecommendationHash(rec) != CanonicalRecommendationHash(replayedRec) {
		t.Fatalf("pinned-symbol decision does not replay: %s vs %s",
			CanonicalRecommendationHash(rec), CanonicalRecommendationHash(replayedRec))
	}
	if rec.DecisionBasis != TriageBasisAgentConsensus {
		t.Fatalf("basis = %s, want AGENT_CONSENSUS", rec.DecisionBasis)
	}
	if rec.Exploitability != ExploitabilityExploitable || rec.DecisionAction != HumanActionRemediate {
		t.Fatalf("decision = %s/%s, want the unanimous consensus REMEDIATE", rec.Exploitability, rec.DecisionAction)
	}
	joined := strings.Join(rec.ExploitabilityLimitations, "\n")
	if !strings.Contains(joined, "dependency-internal call sites were observed but no product source call path") ||
		!strings.Contains(joined, "may-call sites, including direct targets in retained dependency scopes, are not a product source call path") ||
		!strings.Contains(joined, "no product source call path to the frozen affected symbols") {
		t.Fatalf("missing-link limitation absent:\n%s", joined)
	}
	if !strings.Contains(rec.ExploitabilityScope, "no product source call path") {
		t.Fatalf("scope does not name the missing link: %s", rec.ExploitabilityScope)
	}
	assertNoRecommendationAuthority(t, rec)

	declOnly := caddyDecision(t, in, []RecordedObservation{decl1, decl2}, true)
	if declOnly.DecisionBasis != TriageBasisInsufficientEvidence ||
		declOnly.Exploitability != ExploitabilityInconclusive ||
		declOnly.DecisionAction != HumanActionObtainEvidence {
		t.Fatalf("declaration-only = %s/%s/%s, want INCONCLUSIVE/OBTAIN_EVIDENCE/INSUFFICIENT_EVIDENCE",
			declOnly.Exploitability, declOnly.DecisionAction, declOnly.DecisionBasis)
	}

	// Without a frozen symbol list the derivation is unchanged: the same
	// unanimous opinions fall back to AGENT_CONSENSUS and the historical
	// limitation text.
	noSymbols := caddyDecision(t, InvestigationInputs{}, nil, true)
	if noSymbols.DecisionBasis != TriageBasisAgentConsensus {
		t.Fatalf("no-symbol basis = %s, want AGENT_CONSENSUS", noSymbols.DecisionBasis)
	}
	if !strings.Contains(strings.Join(noSymbols.ExploitabilityLimitations, "\n"), "no typed AST call/reference probe was recorded") {
		t.Fatalf("no-symbol limitation changed: %v", noSymbols.ExploitabilityLimitations)
	}
}

func assertNoRecommendationAuthority(t *testing.T, rec RecommendationArtifact) {
	t.Helper()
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
			t.Fatalf("recommendation leaked authority field %q: %s", forbidden, raw)
		}
	}
}

// caddyDecision builds the non-dispatchable recommendation for the pinned
// Caddy dependency. unanimous selects the three-opinion fallback used by the
// prepared Caddy case.
func caddyDecision(t *testing.T, in InvestigationInputs, observations []RecordedObservation, unanimous bool) RecommendationArtifact {
	t.Helper()
	dep := &DependencyApplicability{
		SchemaVersion:   DependencyApplicabilitySchemaVersion,
		ModulePath:      "github.com/quic-go/quic-go",
		ObservedVersion: "v0.50.0",
		VersionBasis:    DependencyBasisDeclaredRequirement,
		Result:          DependencyRangeInRange,
		SnapshotHash:    "d361247533c02147d40f8485c3f5adc7c6522fc9f9f81e06f0cd1448f6ccee83",
	}
	investigator := recommendationAssessment(HumanActionRemediate)
	investigator.FindingID = "vex-9c95f558b7007c91330a8be6"
	investigator.Verdict = VerdictExploitable
	investigator.Confidence.Level = DecisionConfidenceMedium
	scope := recommendationScope()
	scope.SnapshotHash = dep.SnapshotHash
	input := RecommendationBuildInput{
		FindingID:                  "vex-9c95f558b7007c91330a8be6",
		RunID:                      "run-caddy-ast",
		SnapshotHash:               dep.SnapshotHash,
		Scope:                      scope,
		InvestigatorAssessment:     investigator,
		InvestigatorAssessmentHash: "investigator-hash",
		VerificationReportHash:     "verification-hash",
		Dependency:                 dep,
		Observations:               observations,
		AffectedSymbols:            in.AffectedSymbols,
	}
	if unanimous {
		blind := investigator
		blind.FindingID = investigator.FindingID
		blind.Verdict = VerdictExploitable
		blind.Confidence.Level = DecisionConfidenceMedium
		review := AdversarialReview{
			SchemaVersion: AdversarialReviewSchemaVersion,
			Decision:      AdversarialReviewAccept,
			Verdict:       VerdictExploitable,
			Confidence:    DecisionConfidence{Level: DecisionConfidenceMedium, Reason: "pinned advisory and dependency range"},
		}
		input.BlindAssessment = &blind
		input.Review = &review
	}
	rec, err := BuildRecommendationArtifact(input)
	if err != nil {
		t.Fatalf("build Caddy recommendation: %v", err)
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("Caddy recommendation invalid: %v", err)
	}
	return rec
}
