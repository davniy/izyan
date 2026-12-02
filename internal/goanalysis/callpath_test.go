package goanalysis

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
)

func traceFixture(t *testing.T) *Index {
	t.Helper()
	return fixture(t, "tracepathprod")
}

func TestTraceCallPathCompleteProductEntrypoint(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target: domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "Vulnerable"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Resolved || res.Path == nil {
		t.Fatalf("expected a resolved complete path, got %+v", res)
	}
	p := *res.Path
	if !p.Complete || !p.EntrypointQualified || p.PartialEdges != 0 {
		t.Fatalf("path flags = complete:%t entrypoint:%t partial:%d", p.Complete, p.EntrypointQualified, p.PartialEdges)
	}
	if p.Source.Package != "example.com/tracepathprod" || p.Source.Symbol != "main" ||
		p.Source.EntrypointKind != "main" || !p.Source.Product {
		t.Fatalf("path source = %+v, want product main entrypoint", p.Source)
	}
	if p.Target.Package != "example.com/tracepathdep/internal/core" || p.Target.Symbol != "Vulnerable" {
		t.Fatalf("path target = %+v", p.Target)
	}
	if len(p.Edges) != 2 {
		t.Fatalf("path edges = %d, want product main -> api.Run -> core.Vulnerable: %+v", len(p.Edges), p.Edges)
	}
	for i, edge := range p.Edges {
		if edge.Completeness != CallPathEdgeComplete || edge.Possible {
			t.Fatalf("edge %d is not complete/proven: %+v", i, edge)
		}
		if edge.Kind != "direct_call" {
			t.Fatalf("edge %d kind = %s, want direct_call", i, edge.Kind)
		}
		if edge.File == "" || edge.Line == 0 || edge.CallerPackage == "" || edge.CallerFunction == "" {
			t.Fatalf("edge %d lacks function/file/line/package: %+v", i, edge)
		}
	}
	if !strings.Contains(p.Edges[0].File, "main.go") || p.Edges[0].Line == 0 {
		t.Fatalf("first edge site = %s:%d", p.Edges[0].File, p.Edges[0].Line)
	}
	if got := res.Edges; len(got) < 2 {
		t.Fatalf("explicit edge list = %d, want at least the path edges", len(got))
	}
}

func TestTraceCallPathsSharedWalkKeepsTargetsIndependent(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPaths(context.Background(), TraceCallPathsQuery{
		Targets: []domain.SymbolRef{
			{Package: "example.com/tracepathdep/internal/core", Symbol: "Vulnerable"},
			{Package: "example.com/tracepathdep/internal/core", Symbol: "Dead"},
			{Package: "example.com/tracepathdep/internal/core", Symbol: "AmbiguousOnly"},
			{Package: "example.com/tracepathdep/internal/core", Symbol: "NotThere"},
			// A duplicate must not create a second entry or a second walk.
			{Package: "example.com/tracepathdep/internal/core", Symbol: "Vulnerable"},
		},
		Release: traceFixtureCensus(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Targets) != 4 {
		t.Fatalf("target entries = %d, want 4 deduplicated targets: %+v", len(res.Targets), res.Targets)
	}
	if res.Stats.GraphWalks != 1 {
		t.Fatalf("graph walks = %d, want 1 shared walk", res.Stats.GraphWalks)
	}
	if res.Stats.BatchedCallerScans == 0 || res.Stats.BatchedTargets != 3 {
		t.Fatalf("batch scan stats = %+v, want one multi-ref scan covering the three resolvable targets", res.Stats)
	}
	if res.Stats.ReusedExpansions == 0 {
		t.Fatalf("shared walk reused no expansion: %+v", res.Stats)
	}
	if res.Stats.NodesExpanded < len(res.Targets) {
		t.Fatalf("nodes expanded = %d for %d targets", res.Stats.NodesExpanded, len(res.Targets))
	}

	bySymbol := map[string]TraceCallPathTargetResult{}
	for _, entry := range res.Targets {
		bySymbol[entry.Target.Symbol] = entry
	}

	vulnerable := bySymbol["Vulnerable"]
	if vulnerable.Error != "" || !vulnerable.Result.Resolved || vulnerable.Result.Path == nil ||
		!vulnerable.Result.Path.Complete {
		t.Fatalf("Vulnerable lost its resolved path in the batch: %+v", vulnerable)
	}
	if vulnerable.Result.StaticPathAbsent {
		t.Fatalf("Vulnerable is both resolved and statically absent: %+v", vulnerable.Result)
	}

	dead := bySymbol["Dead"]
	if dead.Error != "" || !dead.Result.ReleaseBound || dead.Result.Closure != CallGraphClosureClosed ||
		!dead.Result.StaticPathAbsent || dead.Result.Resolved || dead.Result.Path != nil {
		t.Fatalf("Dead absence is not independently closed: %+v", dead.Result)
	}
	if len(dead.Result.Edges) != 0 {
		t.Fatalf("Dead borrowed edges from another target: %+v", dead.Result.Edges)
	}

	ambiguous := bySymbol["AmbiguousOnly"]
	if ambiguous.Result.Resolved || ambiguous.Result.StaticPathAbsent {
		t.Fatalf("AmbiguousOnly was promoted into a path or absence: %+v", ambiguous.Result)
	}
	if ambiguous.Result.Closure != CallGraphClosurePartial {
		t.Fatalf("AmbiguousOnly closure = %s, want PARTIAL", ambiguous.Result.Closure)
	}
	if ambiguous.Result.Path == nil || ambiguous.Result.Path.Complete {
		t.Fatalf("AmbiguousOnly should keep an incomplete investigation chain: %+v", ambiguous.Result.Path)
	}
	partialEdges := 0
	for _, edge := range ambiguous.Result.Path.Edges {
		if edge.Completeness != CallPathEdgeComplete || edge.Possible {
			partialEdges++
		}
	}
	if partialEdges == 0 {
		t.Fatalf("an incomplete path carries no PARTIAL edge: %+v", ambiguous.Result.Path)
	}

	missing := bySymbol["NotThere"]
	if missing.Error == "" {
		t.Fatalf("an unknown target must carry a per-target error, not a result: %+v", missing)
	}
	if missing.Result.Resolved || missing.Result.StaticPathAbsent || missing.Result.Closure != "" {
		t.Fatalf("an errored target fabricated a measurement: %+v", missing.Result)
	}
}

func TestTraceCallPathsRejectsUnboundedTargetSet(t *testing.T) {
	ix := traceFixture(t)
	targets := make([]domain.SymbolRef, MaxTraceCallPathTargets+1)
	for i := range targets {
		targets[i] = domain.SymbolRef{
			Package: "example.com/tracepathdep/internal/core",
			Symbol:  fmt.Sprintf("Target%d", i),
		}
	}
	if _, err := ix.TraceCallPaths(context.Background(), TraceCallPathsQuery{Targets: targets}); err == nil {
		t.Fatal("a target set over the bound must be rejected")
	}
}

func TestTraceCallPathUniqueInterfaceDispatchResolves(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target: domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "InterfaceOnly"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Resolved || res.Path == nil {
		t.Fatalf("unique interface dispatch must resolve: %+v", res)
	}
	if res.Closure != CallGraphClosureClosed {
		t.Fatalf("closure = %s, want CLOSED for the fully resolved fixture graph", res.Closure)
	}
	if res.Path.PartialEdges != 0 || !res.Path.Complete {
		t.Fatalf("unique interface path is not complete: %+v", res.Path)
	}
	found := false
	for _, edge := range res.Path.Edges {
		if edge.Kind != "interface_dispatch" {
			continue
		}
		found = true
		if edge.Completeness != CallPathEdgeComplete || edge.Possible {
			t.Fatalf("unique interface edge is not complete: %+v", edge)
		}
		if len(edge.Alternatives) != 1 || edge.Alternatives[0] != "example.com/tracepathdep/api|Impl.Safe" {
			t.Fatalf("interface alternatives = %v, want the single concrete implementation", edge.Alternatives)
		}
		if edge.File == "" || edge.Line == 0 {
			t.Fatalf("interface edge lacks source position: %+v", edge)
		}
	}
	if !found {
		t.Fatalf("no interface_dispatch edge in %+v", res.Path.Edges)
	}
}

func TestTraceCallPathAmbiguousInterfaceStaysPartial(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target: domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "AmbiguousOnly"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Resolved {
		t.Fatalf("ambiguous interface dispatch must not resolve: %+v", res)
	}
	if res.Closure != CallGraphClosurePartial {
		t.Fatalf("closure = %s, want PARTIAL for an ambiguous dispatch", res.Closure)
	}
	if res.StaticPathAbsent {
		t.Fatal("an ambiguous graph must never report a static-path absence")
	}
	if res.Path == nil || res.Path.Complete {
		t.Fatalf("expected an incomplete investigation chain, got %+v", res.Path)
	}
	found := false
	for _, edge := range res.Edges {
		if edge.Kind == "interface_dispatch" && edge.Completeness == CallPathEdgePartial && edge.Possible {
			found = true
			if len(edge.Alternatives) != 2 {
				t.Fatalf("ambiguous alternatives = %v, want both implementations", edge.Alternatives)
			}
		}
	}
	if !found {
		t.Fatalf("no PARTIAL interface_dispatch edge with alternatives: %+v", res.Edges)
	}
}

func TestTraceCallPathGoroutineFunctionValueResolves(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target: domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "GoroutineOnly"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Resolved || res.Path == nil || !res.Path.Complete {
		t.Fatalf("uniquely resolved goroutine function value must resolve: %+v", res)
	}
	found := false
	for _, edge := range res.Path.Edges {
		if edge.Kind != "goroutine" {
			continue
		}
		found = true
		if edge.Completeness != CallPathEdgeComplete || edge.Possible {
			t.Fatalf("goroutine edge is not complete: %+v", edge)
		}
		if edge.To.Symbol != "GoroutineOnly" {
			t.Fatalf("goroutine edge target = %+v", edge.To)
		}
	}
	if !found {
		t.Fatalf("no goroutine edge in %+v", res.Path.Edges)
	}
}

func TestTraceCallPathDeferredDirectCallResolves(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target: domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "DeferredOnly"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Resolved || res.Path == nil || !res.Path.Complete {
		t.Fatalf("deferred direct call must resolve: %+v", res)
	}
	found := false
	for _, edge := range res.Path.Edges {
		if edge.Kind == "deferred_call" && edge.Completeness == CallPathEdgeComplete {
			found = true
		}
	}
	if !found {
		t.Fatalf("no complete deferred_call edge in %+v", res.Path.Edges)
	}
}

func TestTraceCallPathClosedUnreachableIsScopedAbsence(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target:  domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "Dead"},
		Release: traceFixtureCensus(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Resolved || res.Path != nil {
		t.Fatalf("Dead must not resolve: %+v", res)
	}
	if !res.ReleaseBound {
		t.Fatalf("closed absence must be bound to the release census: %+v", res)
	}
	if res.Closure != CallGraphClosureClosed {
		t.Fatalf("closure = %s, want CLOSED (the fixture graph is fully enumerable)", res.Closure)
	}
	if !res.StaticPathAbsent {
		t.Fatalf("closed unreachable target must report a static-path absence: %+v", res)
	}
	joined := strings.Join(res.Limitations, "\n")
	for _, want := range []string{"scoped static-source absence", "reflection, plugin loading, runtime registration"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("absence limitation %q missing:\n%s", want, joined)
		}
	}
}

func TestTraceCallPathExplicitNonEntrypointSource(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target: domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "Vulnerable"},
		Source: &domain.SymbolRef{Package: "example.com/tracepathdep/api", Symbol: "Run"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Resolved {
		t.Fatalf("dependency-function source must not be entrypoint-qualified: %+v", res)
	}
	if res.Path == nil || !res.Path.Complete {
		t.Fatalf("explicit source should still yield a complete chain: %+v", res)
	}
	if res.Path.EntrypointQualified {
		t.Fatalf("dependency source marked entrypoint-qualified: %+v", res.Path.Source)
	}
	if res.Path.Source.Package != "example.com/tracepathdep/api" || res.Path.Source.Symbol != "Run" {
		t.Fatalf("source = %+v", res.Path.Source)
	}
}

func TestTraceCallPathDepthCapStopsSearch(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target:   domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "Vulnerable"},
		MaxDepth: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Resolved || res.Path != nil {
		t.Fatalf("depth cap of 1 must not establish the 2-hop path: %+v", res)
	}
	if !res.Truncated {
		t.Fatalf("depth-cap result did not report truncation: %+v", res)
	}
	if res.Closure != CallGraphClosureCapped {
		t.Fatalf("closure = %s, want CAPPED for a capped search", res.Closure)
	}
	if res.StaticPathAbsent {
		t.Fatal("a capped search must never report a static-path absence")
	}
	if res.MaxDepth != 1 || res.MaxNodes != DefaultTraceCallPathNodes {
		t.Fatalf("caps = depth %d nodes %d", res.MaxDepth, res.MaxNodes)
	}
	joined := strings.Join(res.Limitations, "\n")
	if !strings.Contains(joined, "max_depth=1") || !strings.Contains(joined, "not proof") {
		t.Fatalf("limitations do not name the cap and the non-proof:\n%s", joined)
	}
}

func TestTraceCallPathUnknownTarget(t *testing.T) {
	ix := traceFixture(t)
	_, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target: domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "NotThere"},
	})
	if err == nil {
		t.Fatal("unknown target must be a tool error, not an empty path")
	}
}

func TestTraceCallPathEntrypointTargetIsNeverAbsent(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target: domain.SymbolRef{Package: "example.com/tracepathprod", Symbol: "main"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Target.Entrypoint || res.Target.EntrypointKind != "main" {
		t.Fatalf("target main is not marked as an entrypoint: %+v", res.Target)
	}
	if res.StaticPathAbsent {
		t.Fatalf("an entrypoint target must never be reported as statically absent: %+v", res)
	}
}

// traceFixtureCensus models the selected release import closure: product main
// imports api, api imports internal/core.
func traceFixtureCensus() *TraceReleaseCensus {
	return &TraceReleaseCensus{
		Root: "example.com/tracepathprod",
		Packages: []string{
			"example.com/tracepathprod",
			"example.com/tracepathdep/api",
			"example.com/tracepathdep/internal/core",
		},
		Deps: map[string][]string{
			"example.com/tracepathprod": {
				"example.com/tracepathdep/api",
				"example.com/tracepathdep/internal/core",
			},
			"example.com/tracepathdep/api": {
				"example.com/tracepathdep/internal/core",
			},
			"example.com/tracepathdep/internal/core": nil,
		},
		Complete: true,
	}
}

func TestTraceCallPathReleaseUnscannedAncestorStaysOpen(t *testing.T) {
	ix := traceFixture(t)
	census := traceFixtureCensus()
	census.Packages = append(census.Packages, "example.com/tracepathdep/unloaded")
	census.Deps["example.com/tracepathdep/unloaded"] = []string{"example.com/tracepathdep/internal/core"}
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target:  domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "Dead"},
		Release: census,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Closure != CallGraphClosureOpen {
		t.Fatalf("closure = %s, want OPEN because an unloaded release package imports the target package", res.Closure)
	}
	if res.StaticPathAbsent {
		t.Fatalf("an unscanned release ancestor must withhold the absence: %+v", res)
	}
	if len(res.ReleaseUnscanned) != 1 || res.ReleaseUnscanned[0] != "example.com/tracepathdep/unloaded" {
		t.Fatalf("unscanned release packages = %v", res.ReleaseUnscanned)
	}
}

func TestTraceCallPathResidentOnlyClosureIsNeverAbsent(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target: domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "Dead"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Closure != CallGraphClosureClosed {
		t.Fatalf("closure = %s, want CLOSED over resident packages", res.Closure)
	}
	if res.ReleaseBound || res.StaticPathAbsent {
		t.Fatalf("a resident-only closure must not be release-bound or an absence: %+v", res)
	}
}

func TestTraceCallPathDependencyInitIsReleaseEntrypoint(t *testing.T) {
	ix := traceFixture(t)
	target := domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "InitOnly"}

	unbound, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	if unbound.Resolved {
		t.Fatalf("a dependency init must not qualify without a release census: %+v", unbound.Path)
	}

	bound, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target:  target,
		Release: traceFixtureCensus(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bound.Resolved || bound.Path == nil || !bound.Path.EntrypointQualified {
		t.Fatalf("a release-closure dependency init must qualify as an entrypoint: %+v", bound)
	}
	if bound.Path.Source.Package != "example.com/tracepathdep/api" ||
		bound.Path.Source.EntrypointKind != "init" || !bound.Path.Source.Entrypoint {
		t.Fatalf("path source = %+v, want api.init", bound.Path.Source)
	}
}

func TestTraceCallPathPackageVarWriteKeepsFunctionValuePartial(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target:  domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "HookOnly"},
		Release: traceFixtureCensus(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Resolved {
		t.Fatalf("a package variable with a reaching write must not promote: %+v", res.Path)
	}
	found := false
	for _, edge := range res.Edges {
		if edge.Kind == "goroutine" && edge.To.Symbol == "HookOnly" {
			found = true
			if edge.Completeness != CallPathEdgePartial || !edge.Possible {
				t.Fatalf("goroutine edge over the package variable is not PARTIAL: %+v", edge)
			}
		}
	}
	if !found {
		t.Fatalf("no goroutine edge to HookOnly: %+v", res.Edges)
	}
}

func TestTraceCallPathGoInsideUninvokedClosureStaysPartial(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target:  domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "ClosureOnly"},
		Release: traceFixtureCensus(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Resolved {
		t.Fatalf("a go statement inside an uninvoked literal must not resolve: %+v", res.Path)
	}
	found := false
	for _, edge := range res.Edges {
		if edge.To.Symbol != "ClosureOnly" {
			continue
		}
		found = true
		if edge.Completeness != CallPathEdgePartial || !edge.Possible {
			t.Fatalf("uninvoked-closure edge is not PARTIAL: %+v", edge)
		}
	}
	if !found {
		t.Fatalf("no edge to ClosureOnly: %+v", res.Edges)
	}
}

func TestTraceCallPathAnonymousInterfaceDispatchResolves(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target:  domain.SymbolRef{Package: "example.com/tracepathdep/internal/core", Symbol: "AnonymousOnly"},
		Release: traceFixtureCensus(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Resolved || res.Path == nil || !res.Path.Complete {
		t.Fatalf("anonymous interface dispatch with a concrete candidate must resolve: %+v", res)
	}
	found := false
	for _, edge := range res.Edges {
		if edge.Kind == "interface_dispatch" && edge.To.Symbol == "anonImpl.Anon" {
			found = true
			if edge.Completeness != CallPathEdgeComplete {
				t.Fatalf("anonymous dispatch edge is not complete: %+v", edge)
			}
		}
	}
	if !found {
		t.Fatalf("no anonymous interface_dispatch edge: %+v", res.Edges)
	}
}

func TestTraceCallPathUnnamedReceiverDoesNotPromoteNamedImplementation(t *testing.T) {
	ix := traceFixture(t)
	res, err := ix.TraceCallPath(context.Background(), TraceCallPathQuery{
		Target:  domain.SymbolRef{Package: "example.com/tracepathdep/api", Symbol: "unnamedA.UM"},
		Release: traceFixtureCensus(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, edge := range res.Edges {
		if edge.To.Package == "example.com/tracepathdep/api" && edge.To.Symbol == "unnamedA.UM" {
			if edge.Completeness == CallPathEdgeComplete && !edge.Possible {
				t.Fatalf("the unnamed struct receiver must not be promoted to unnamedA.UM: %+v", edge)
			}
		}
	}
	if res.Resolved {
		t.Fatalf("unnamedA.UM is not the dispatched method: %+v", res.Path)
	}
}

func TestTraceWalkRefreshEdgesRebuildsBestPath(t *testing.T) {
	ix := traceFixture(t)
	source := TracePathNode{
		Package: "example.com/tracepathprod", Symbol: "main",
		Product: true, Entrypoint: true, EntrypointKind: "main",
	}
	target := TracePathNode{
		Package: "example.com/tracepathdep/internal/core", Symbol: "Dead",
	}
	edge := TracePathEdge{
		From: source, To: target, File: "synthetic.go", Line: 1,
		Kind: "direct_call", Completeness: CallPathEdgeComplete,
	}
	key := traceEdgeKey(edge)
	w := &traceWalk{
		ix:         ix,
		targetKey:  target.key(),
		links:      map[string]traceLink{source.key(): {to: target.key(), edgeKey: key, edge: edge}},
		edges:      map[string]TracePathEdge{key: edge},
		edgeCtx:    map[string]traceEdgeContext{key: {callee: target, ref: domain.SymbolRef{Package: target.Package, Symbol: target.Symbol}}},
		sourceKeys: []string{source.key()},
	}
	w.refreshEdges()
	if got := w.edges[key].Completeness; got != CallPathEdgePartial {
		t.Fatalf("refreshed edge = %s, want PARTIAL for an untyped site", got)
	}
	path := w.bestPath()
	if path == nil {
		t.Fatal("the chain disappeared instead of being reclassified")
	}
	if path.Complete {
		t.Fatalf("best path kept a stale COMPLETE edge: %+v", path.Edges)
	}
}

func TestFindCallSitesInManyMatchesPerRefScans(t *testing.T) {
	ix := traceFixture(t)
	if err := ix.Loaded(context.Background()); err != nil {
		t.Fatal(err)
	}
	refs := []domain.SymbolRef{
		{Package: "example.com/tracepathdep/internal/core", Symbol: "Vulnerable"},
		{Package: "example.com/tracepathdep/internal/core", Symbol: "Dead"},
		{Package: "example.com/tracepathdep/internal/core", Symbol: "AmbiguousOnly"},
		{Package: "example.com/tracepathdep/api", Symbol: "Run"},
	}
	batched := ix.findCallSitesInMany(ix.pkgs, refs)
	for i, ref := range refs {
		want := ix.findCallSitesIn(ix.pkgs, ref)
		if len(batched[i]) != len(want) {
			t.Fatalf("ref %s batched sites = %d, per-ref = %d", ref.Symbol, len(batched[i]), len(want))
		}
		for j := range want {
			if batched[i][j].Site != want[j].Site {
				t.Fatalf("ref %s site %d = %+v, want %+v", ref.Symbol, j, batched[i][j].Site, want[j].Site)
			}
			if batched[i][j].call != want[j].call {
				t.Fatalf("ref %s site %d resolved a different AST call", ref.Symbol, j)
			}
		}
	}
}
