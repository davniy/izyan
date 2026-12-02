package goanalysis

// trace_call_path: a bounded reverse call-path search over the loaded
// product scope, the target symbol's dependency module and any retained
// dependency packages the traversal reaches. The search is deliberately
// honest about its edges: a statically named call is COMPLETE, and an
// interface-dispatch or function-value hop is COMPLETE only when the loaded
// closure resolves the receiver/function to exactly one concrete target —
// the target itself — with the whole loaded type universe covered.
// Ambiguous dispatches stay PARTIAL with their alternatives named. A path is
// never reported as resolved if any of its edges is PARTIAL or if it does not
// start at a recognized product entrypoint.
//
// The same walk reports its coverage: Closure==CLOSED means every caller
// scope was fully enumerated, no cap truncated the search, and no dynamic hop
// was left unresolved. Only a CLOSED walk with no resolved path may support a
// scoped static-path absence.

import (
	"context"
	"fmt"
	"go/ast"
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/davniy/izyan/internal/domain"
)

const (
	// DefaultTraceCallPathDepth is the reverse-search hop cap when the
	// caller does not name one.
	DefaultTraceCallPathDepth = 12
	// MaxTraceCallPathDepth bounds the caller-supplied hop cap so one
	// request cannot turn into an unbounded whole-repository walk.
	MaxTraceCallPathDepth = 32
	// DefaultTraceCallPathNodes is the default node-expansion cap.
	DefaultTraceCallPathNodes = 64
	// MaxTraceCallPathNodes bounds the caller-supplied node cap.
	MaxTraceCallPathNodes = 256

	maxTraceCallPathFrontier     = 16
	maxTraceCallPathPartialPaths = 5
	maxTraceCallPathModuleLoads  = 4
	maxTraceCallPathEdges        = 512
	maxTraceCallPathAlternatives = 8
	// maxTraceCallPathCensusLoads bounds the release-census packages one
	// trace may load with source. A larger relevant set leaves the closure
	// OPEN instead of paying an unbounded package load.
	maxTraceCallPathCensusLoads = 48
)

// CallGraphClosure is the coverage state of the bounded reverse call graph.
// CLOSED means every expanded caller scope was fully enumerated, no cap
// truncated the search, and no interface-dispatch/function-value hop stayed
// ambiguous. Only CLOSED may support a scoped static-path absence.
type CallGraphClosure string

const (
	// CallGraphClosureClosed: the loaded caller closure was enumerated to
	// its roots with every traversed hop resolved.
	CallGraphClosureClosed CallGraphClosure = "CLOSED"
	// CallGraphClosurePartial: at least one hop is interface-dispatch or
	// function-value dispatch that is not uniquely resolved in the loaded
	// closure; alternatives are named on the edges.
	CallGraphClosurePartial CallGraphClosure = "PARTIAL"
	// CallGraphClosureCapped: the depth/node/edge cap stopped the walk.
	CallGraphClosureCapped CallGraphClosure = "CAPPED"
	// CallGraphClosureOpen: caller enumeration reported open coverage or a
	// dependency module could not be loaded.
	CallGraphClosureOpen CallGraphClosure = "OPEN"
)

// TraceReleaseCensus pins the selected release import closure. Closure is
// bound to it: a package the release imports but the trace never scanned can
// call the target, so an absence over resident packages alone is not closed.
type TraceReleaseCensus struct {
	// Root is the selected release entrypoint import path.
	Root string `json:"root,omitempty"`
	// ScopeHash identifies the admitted recipe and effective build.
	ScopeHash string `json:"scope_hash,omitempty"`
	// Packages lists every package in the selected release import closure.
	Packages []string `json:"packages,omitempty"`
	// Deps maps each closure package to its transitive dependency paths.
	Deps map[string][]string `json:"deps,omitempty"`
	// Complete is true only when the census command and decoding completed
	// and no member package carried load errors.
	Complete bool `json:"complete"`
}

// TraceCallPathQuery identifies one bounded reverse call-path request.
// Source and Entrypoint are alternative ways to pin the caller end; when both
// are empty, every recognized product entrypoint (main/init/net/http handler)
// is an admissible path start. Root optionally restricts entrypoint-qualified
// sources to one product import-path prefix.
type TraceCallPathQuery struct {
	Target     domain.SymbolRef
	Source     *domain.SymbolRef
	Entrypoint string
	Root       string
	MaxDepth   int
	MaxNodes   int
	// Release optionally binds the closure measurement to the selected
	// release import census. Without it a CLOSED walk is scoped to resident
	// packages and must not support a static-path absence.
	Release *TraceReleaseCensus
}

// CallPathEdgeCompleteness is the per-edge resolution state. COMPLETE means
// the call expression statically names the target symbol and executes only
// when the enclosing function executes. PARTIAL means the hop depends on
// interface dispatch, a function value, an enclosing function literal whose
// invocation is not proven, or open enumeration coverage.
type CallPathEdgeCompleteness string

const (
	CallPathEdgeComplete CallPathEdgeCompleteness = "COMPLETE"
	CallPathEdgePartial  CallPathEdgeCompleteness = "PARTIAL"
)

// TracePathNode is one function in a traced path.
type TracePathNode struct {
	Package        string `json:"package"`
	Symbol         string `json:"symbol"`
	Function       string `json:"function,omitempty"`
	Receiver       string `json:"receiver,omitempty"`
	File           string `json:"file,omitempty"`
	Line           int    `json:"line,omitempty"`
	Module         string `json:"module,omitempty"`
	Product        bool   `json:"product"`
	Entrypoint     bool   `json:"entrypoint"`
	EntrypointKind string `json:"entrypoint_kind,omitempty"`
	RootMatch      bool   `json:"root_match,omitempty"`
}

func (n TracePathNode) key() string {
	return n.Package + "\x00" + n.Symbol
}

// TracePathEdge is one explicit caller -> callee hop. From is the caller
// function; To is the callee whose callers were being enumerated. File/Line
// name the call expression.
type TracePathEdge struct {
	From           TracePathNode            `json:"from"`
	To             TracePathNode            `json:"to"`
	File           string                   `json:"file"`
	Line           int                      `json:"line,omitempty"`
	Column         int                      `json:"column,omitempty"`
	CallerPackage  string                   `json:"caller_package"`
	CallerFunction string                   `json:"caller_function"`
	Callee         string                   `json:"callee"`
	Kind           string                   `json:"kind"`
	Completeness   CallPathEdgeCompleteness `json:"completeness"`
	Possible       bool                     `json:"possible"`
	Detail         string                   `json:"detail,omitempty"`
	// Alternatives names the concrete methods/functions the call could
	// dispatch to when it is not uniquely resolved. A COMPLETE edge has at
	// most the resolved target here.
	Alternatives []string `json:"alternatives,omitempty"`
	Limitations  []string `json:"limitations,omitempty"`
}

// TracePath is one discovered chain from Source to Target. Complete means
// every edge is statically resolved; EntrypointQualified means the source is
// a recognized product entrypoint (and under Root when one was requested).
// A path may be Complete without being entrypoint-qualified (an explicit
// non-entrypoint source), and entrypoint-qualified without being Complete
// (an interface-dispatch hop).
type TracePath struct {
	Source              TracePathNode   `json:"source"`
	Target              TracePathNode   `json:"target"`
	Edges               []TracePathEdge `json:"edges"`
	Depth               int             `json:"depth"`
	Complete            bool            `json:"complete"`
	EntrypointQualified bool            `json:"entrypoint_qualified"`
	PartialEdges        int             `json:"partial_edges,omitempty"`
	Limitations         []string        `json:"limitations,omitempty"`
}

// TraceCallPathResult is the full bounded result. Resolved is true only for
// a path that is Complete, starts at a recognized product entrypoint and
// stays under Root when one was given; that is the only shape a consumer may
// treat as proven exploitability reachability. PartialPaths carry the best
// partial chains for investigation, never as proof.
type TraceCallPathResult struct {
	Target       TracePathNode   `json:"target"`
	Source       *TracePathNode  `json:"source,omitempty"`
	Entrypoint   string          `json:"entrypoint,omitempty"`
	Root         string          `json:"root,omitempty"`
	Resolved     bool            `json:"resolved"`
	Path         *TracePath      `json:"path,omitempty"`
	PartialPaths []TracePath     `json:"partial_paths,omitempty"`
	Edges        []TracePathEdge `json:"edges"`
	Frontier     []TracePathNode `json:"frontier,omitempty"`
	// Closure is the coverage state of the reverse walk. StaticPathAbsent is
	// true only when Closure is CLOSED, no path was resolved, and the target
	// is not itself an entrypoint. It is a scoped static-source fact, never
	// a product-wide safety verdict.
	Closure          CallGraphClosure `json:"closure"`
	StaticPathAbsent bool             `json:"static_path_absent"`
	// ReleaseBound is true only when Closure was evaluated against a complete
	// selected-release import census. Without it a CLOSED result is scoped to
	// resident packages and may not support a static-path absence.
	ReleaseBound bool `json:"release_bound"`
	// ReleaseUnscanned names release-closure packages that could reach the
	// target but were never loaded with source. Non-empty keeps the result
	// non-closed.
	ReleaseUnscanned []string `json:"release_unscanned,omitempty"`
	NodesExpanded    int      `json:"nodes_expanded"`
	DepthReached     int      `json:"depth_reached"`
	MaxDepth         int      `json:"max_depth"`
	MaxNodes         int      `json:"max_nodes"`
	Truncated        bool     `json:"truncated"`
	Open             bool     `json:"open"`
	Limitations      []string `json:"limitations"`
}

// MaxTraceCallPathTargets bounds one multi-target trace request so a single
// call cannot turn into an unbounded all-symbol audit.
const MaxTraceCallPathTargets = 16

// TraceCallPathsQuery identifies one bounded multi-target reverse search.
// Every target is measured independently under the shared scope, caps and
// release census; the loaded caller graph is expanded once for the whole
// target set. Source and Entrypoint are alternatives, exactly as in the
// single-target query.
type TraceCallPathsQuery struct {
	Targets    []domain.SymbolRef
	Source     *domain.SymbolRef
	Entrypoint string
	Root       string
	MaxDepth   int
	MaxNodes   int
	Release    *TraceReleaseCensus
}

// TraceCallPathTargetResult is one target's independent measurement. Result
// is zero when Error names a per-target resolution failure; a failed target
// never borrows another target's closure, path or absence.
type TraceCallPathTargetResult struct {
	Target domain.SymbolRef    `json:"target"`
	Result TraceCallPathResult `json:"result"`
	Error  string              `json:"error,omitempty"`
}

// TraceCallPathsStats records the work the shared walk actually performed.
// GraphWalks is 1 for a multi-target call: every target is answered by one
// reverse traversal over a shared loaded scope. Expansions counts distinct
// callee nodes expanded; ReusedExpansions counts target demands answered
// from an expansion another target already performed.
type TraceCallPathsStats struct {
	Targets            int `json:"targets"`
	GraphWalks         int `json:"graph_walks"`
	CallerScans        int `json:"caller_scans"`
	BatchedCallerScans int `json:"batched_caller_scans"`
	BatchedTargets     int `json:"batched_targets"`
	Expansions         int `json:"expansions"`
	ReusedExpansions   int `json:"reused_expansions"`
	EdgeResolutions    int `json:"edge_resolutions"`
	ReusedResolutions  int `json:"reused_resolutions"`
	NodesExpanded      int `json:"nodes_expanded"`
}

// TraceCallPathsResult is the bounded multi-target result. Each target keeps
// its own closure, path, absence and limitations; nothing is pooled across
// subjects.
type TraceCallPathsResult struct {
	Targets     []TraceCallPathTargetResult `json:"targets"`
	Stats       TraceCallPathsStats         `json:"stats"`
	MaxDepth    int                         `json:"max_depth"`
	MaxNodes    int                         `json:"max_nodes"`
	Limitations []string                    `json:"limitations,omitempty"`
}

// TraceCallPath performs one bounded reverse search from the target symbol
// towards its callers. It holds the index lock for the whole walk so the
// caller scopes and loaded extras it reads cannot change under it.
func (ix *Index) TraceCallPath(ctx context.Context, q TraceCallPathQuery) (TraceCallPathResult, error) {
	var out TraceCallPathResult
	if ix == nil {
		return out, fmt.Errorf("nil index")
	}
	if strings.TrimSpace(q.Target.Package) == "" || strings.TrimSpace(q.Target.Symbol) == "" {
		return out, fmt.Errorf("target package and symbol are required")
	}
	if q.Source != nil && (strings.TrimSpace(q.Source.Package) == "" || strings.TrimSpace(q.Source.Symbol) == "") {
		return out, fmt.Errorf("source package and symbol must both be set")
	}
	if q.Source != nil && strings.TrimSpace(q.Entrypoint) != "" {
		return out, fmt.Errorf("source and entrypoint are mutually exclusive")
	}
	q.MaxDepth = clampTraceCap(q.MaxDepth, DefaultTraceCallPathDepth, MaxTraceCallPathDepth)
	q.MaxNodes = clampTraceCap(q.MaxNodes, DefaultTraceCallPathNodes, MaxTraceCallPathNodes)
	if strings.TrimSpace(q.Entrypoint) != "" {
		q.Entrypoint = strings.TrimSpace(q.Entrypoint)
	}
	if strings.TrimSpace(q.Root) != "" {
		q.Root = strings.TrimSpace(q.Root)
		if strings.ContainsAny(q.Root, " \t\r\n\x00*?[]") || strings.HasPrefix(q.Root, "/") || strings.Contains(q.Root, "..") {
			return out, fmt.Errorf("root %q is not a clean import-path prefix", q.Root)
		}
	}

	ix.mu.Lock()
	defer ix.mu.Unlock()
	if err := ix.load(ctx); err != nil {
		return out, err
	}
	if err := ix.traceValidateQueryLocked(q); err != nil {
		return out, err
	}

	targetSite, err := ix.findSymbol(ctx, q.Target)
	if err != nil {
		return out, err
	}
	targetPkg := ix.pkgByPath(ctx, q.Target.Package)
	if targetPkg == nil {
		return out, fmt.Errorf("target package %s is not loadable in this snapshot", q.Target.Package)
	}

	var sourceRef *domain.SymbolRef
	if q.Source != nil {
		ref := *q.Source
		sourceRef = &ref
	} else if q.Entrypoint != "" {
		ref, rerr := ix.resolveTraceEntrypointLocked(q.Entrypoint)
		if rerr != nil {
			return out, rerr
		}
		sourceRef = &ref
	}

	pins := &traceModulePins{ix: ix, loaded: map[string]bool{}}
	defer pins.release()
	if !ix.isProductPkg(targetPkg) {
		pins.ensure(ctx, targetPkg)
	}
	// Release-scoped traces must scan every census package that can reach
	// the target before closure is measured. Loading them here keeps their
	// call sites and init edges inside the walk; anything over the load cap
	// is left unscanned so the closure stays OPEN, never CLOSED.
	if q.Release != nil && q.Release.Complete {
		load, _ := ix.traceCensusLoadPackages(q.Release, q.Target)
		if len(load) > 0 {
			pattern := strings.Join(load, "|")
			if _, lerr := ix.loadExtra(ctx, load...); lerr == nil {
				pins.releases = append(pins.releases, ix.pinExtraScoped(pattern))
			}
		}
	}

	targetNode := ix.traceNodeForPackage(targetPkg, q.Target.Symbol)
	if targetSite != nil {
		targetNode.File, targetNode.Line = targetSite.File, targetSite.Line
	}
	start := traceState{key: targetNode.key(), node: targetNode, pkg: targetPkg, ref: q.Target}

	// Phase one follows only statically resolved edges. Re-classify its edges
	// before selecting a path: a module loaded later in the walk can add
	// interface implementations and downgrade a previously COMPLETE hop.
	direct := ix.traceWalkLocked(ctx, q, sourceRef, start, true, pins, nil)
	direct.refreshEdges()
	best := direct.bestPath()
	walk := direct
	if best == nil {
		// No complete path after reclassification: widen to the may-call
		// graph (the widest caller scope) for a partial chain and for the
		// closure measurement.
		walk = ix.traceWalkLocked(ctx, q, sourceRef, start, false, pins, nil)
		walk.refreshEdges()
		best = walk.bestPath()
		if best == nil {
			best = walk.bestProductPath()
		}
	}

	return ix.traceResultLocked(q, targetNode, sourceRef, direct, walk, best), nil
}

// traceResultLocked projects one completed walk (or the direct phase that
// preceded it) into the public result shape. Every target of a multi-target
// trace runs through this same projection, so per-target facts cannot pool
// closure, paths or absence.
func (ix *Index) traceResultLocked(q TraceCallPathQuery, targetNode TracePathNode, sourceRef *domain.SymbolRef, direct, walk *traceWalk, best *TracePath) TraceCallPathResult {
	out := TraceCallPathResult{
		Target:        targetNode,
		Source:        sourceRefNode(sourceRef),
		Entrypoint:    q.Entrypoint,
		Root:          q.Root,
		Edges:         walk.sortedEdges(),
		Frontier:      walk.sortedFrontier(),
		NodesExpanded: walk.nodes,
		DepthReached:  walk.depthReached,
		MaxDepth:      q.MaxDepth,
		MaxNodes:      q.MaxNodes,
		Truncated:     direct.truncated || walk.truncated,
		Open:          direct.open || walk.open,
		Limitations:   dedupeTraceStrings(walk.limitations),
	}
	if best != nil {
		path := *best
		path.Source.RootMatch = traceRootMatch(path.Source, q.Root)
		path.EntrypointQualified = path.Source.Entrypoint &&
			(path.Source.Product || traceReleaseHasPackage(q.Release, path.Source.Package)) &&
			path.Source.RootMatch
		path.Complete = tracePathComplete(path.Edges)
		path.PartialEdges = tracePartialEdges(path.Edges)
		path.Limitations = tracePathLimitations(path)
		out.Path = &path
		out.Resolved = path.Complete && path.EntrypointQualified
		out.Limitations = append(out.Limitations, path.Limitations...)
	}
	out.PartialPaths = walk.partialPaths(best)
	out.Closure, out.ReleaseUnscanned = walk.releaseClosureState()
	out.ReleaseBound = q.Release != nil && q.Release.Complete
	out.StaticPathAbsent = out.ReleaseBound && out.Closure == CallGraphClosureClosed && !out.Resolved &&
		!targetNode.Entrypoint && (sourceRef == nil || !traceNodeMatchesRef(targetNode, *sourceRef))

	out.Limitations = append(out.Limitations,
		"the reverse search is static and bounded: interface dispatch, function values, reflection, plugins and runtime registration appear only as explicitly PARTIAL/Possible edges, never as proven calls",
		fmt.Sprintf("search caps: max_depth=%d, max_nodes=%d (depth counts caller hops; a depth-0 result is the target itself)", q.MaxDepth, q.MaxNodes),
		"coverage is the loaded product package set plus the target's dependency module and retained dependency packages; callers in other modules that were not loaded are not enumerable",
	)
	if q.Root != "" {
		out.Limitations = append(out.Limitations,
			fmt.Sprintf("entrypoint-qualified sources are restricted to product packages under %q", q.Root))
	}
	if sourceRef == nil {
		out.Limitations = append(out.Limitations,
			"without an explicit source/entrypoint, only recognized product entrypoints (main/init/net/http handler) qualify as path starts; an exported product helper is not an entrypoint")
	}
	if !out.Resolved {
		if out.StaticPathAbsent {
			out.Limitations = append(out.Limitations,
				"the loaded static caller closure is complete and no resolved path from a recognized product entrypoint reaches the target; this is a scoped static-source absence, not a product-wide safety verdict",
				"the static absence excludes reflection, plugin loading, runtime registration, generated code loaded at runtime and cgo-external code; it covers the loaded product packages, the target's dependency module and retained dependency packages only")
		} else {
			out.Limitations = append(out.Limitations,
				"no complete product-entrypoint path to the target was established within the caps; this is not proof that no path exists")
		}
	}
	if out.Truncated {
		out.Limitations = append(out.Limitations,
			"the depth or node cap truncated the search; unexplored callers remain outside the reported graph")
	}
	if out.Open {
		out.Limitations = append(out.Limitations,
			"call enumeration reported open coverage (extras churn, unresolved function-value candidates or a scan re-entry); some callers may be missing")
	}
	if out.Closure == CallGraphClosurePartial {
		out.Limitations = append(out.Limitations,
			"at least one traversed hop is an ambiguous interface-dispatch or function-value call; its alternatives are listed on the edge and the graph is not closed")
	}
	switch {
	case q.Release == nil:
		out.Limitations = append(out.Limitations,
			"closure was measured over resident packages only: no selected release import census was supplied, so this result cannot support a static-path absence")
	case !q.Release.Complete:
		out.Limitations = append(out.Limitations,
			"the selected release import census is incomplete (load or decode errors); a static-path absence is not decisive")
	case len(out.ReleaseUnscanned) > 0:
		out.Limitations = append(out.Limitations,
			"release-closure packages that could reach the target were never loaded with source: "+strings.Join(out.ReleaseUnscanned, ", ")+"; a static-path absence is not decisive")
	}
	for _, mod := range walk.skippedModules {
		out.Limitations = append(out.Limitations,
			fmt.Sprintf("module %s could not be loaded for caller enumeration within the load budget; its callers are not covered", mod))
	}
	out.Limitations = dedupeTraceStrings(out.Limitations)
	return out
}

// TraceCallPaths performs one bounded reverse search for several targets in
// the same release scope. It holds the index lock once, loads and pins the
// release census/dependency scope once, and answers every target from one
// shared traversal: a callee node another target already expanded is reused,
// while each target keeps its own visited set, edges, path, closure and
// absence. A per-target resolution failure is reported on that target only.
func (ix *Index) TraceCallPaths(ctx context.Context, q TraceCallPathsQuery) (TraceCallPathsResult, error) {
	var out TraceCallPathsResult
	if ix == nil {
		return out, fmt.Errorf("nil index")
	}
	if len(q.Targets) == 0 {
		return out, fmt.Errorf("at least one target is required")
	}
	if len(q.Targets) > MaxTraceCallPathTargets {
		return out, fmt.Errorf("at most %d targets are accepted per trace", MaxTraceCallPathTargets)
	}
	seenTarget := map[string]bool{}
	var targets []domain.SymbolRef
	for _, target := range q.Targets {
		if strings.TrimSpace(target.Package) == "" || strings.TrimSpace(target.Symbol) == "" {
			return out, fmt.Errorf("target package and symbol are required")
		}
		key := target.Package + "\x00" + target.Symbol
		if seenTarget[key] {
			continue
		}
		seenTarget[key] = true
		targets = append(targets, target)
	}
	if q.Source != nil && (strings.TrimSpace(q.Source.Package) == "" || strings.TrimSpace(q.Source.Symbol) == "") {
		return out, fmt.Errorf("source package and symbol must both be set")
	}
	if q.Source != nil && strings.TrimSpace(q.Entrypoint) != "" {
		return out, fmt.Errorf("source and entrypoint are mutually exclusive")
	}
	q.MaxDepth = clampTraceCap(q.MaxDepth, DefaultTraceCallPathDepth, MaxTraceCallPathDepth)
	q.MaxNodes = clampTraceCap(q.MaxNodes, DefaultTraceCallPathNodes, MaxTraceCallPathNodes)
	if strings.TrimSpace(q.Entrypoint) != "" {
		q.Entrypoint = strings.TrimSpace(q.Entrypoint)
	}
	if strings.TrimSpace(q.Root) != "" {
		q.Root = strings.TrimSpace(q.Root)
		if strings.ContainsAny(q.Root, " \t\r\n\x00*?[]") || strings.HasPrefix(q.Root, "/") || strings.Contains(q.Root, "..") {
			return out, fmt.Errorf("root %q is not a clean import-path prefix", q.Root)
		}
	}

	ix.mu.Lock()
	defer ix.mu.Unlock()
	if err := ix.load(ctx); err != nil {
		return out, err
	}
	if err := ix.traceValidateQueryLocked(TraceCallPathQuery{Root: q.Root}); err != nil {
		return out, err
	}

	var sourceRef *domain.SymbolRef
	if q.Source != nil {
		ref := *q.Source
		sourceRef = &ref
	} else if q.Entrypoint != "" {
		ref, rerr := ix.resolveTraceEntrypointLocked(q.Entrypoint)
		if rerr != nil {
			return out, rerr
		}
		sourceRef = &ref
	}

	type preparedTraceTarget struct {
		index int
		ref   domain.SymbolRef
		pkg   *packages.Package
		node  TracePathNode
	}
	entries := make([]TraceCallPathTargetResult, len(targets))
	var prepared []preparedTraceTarget
	for i, ref := range targets {
		targetSite, err := ix.findSymbol(ctx, ref)
		if err != nil {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			entries[i] = TraceCallPathTargetResult{Target: ref, Error: err.Error()}
			continue
		}
		targetPkg := ix.pkgByPath(ctx, ref.Package)
		if targetPkg == nil {
			entries[i] = TraceCallPathTargetResult{Target: ref,
				Error: fmt.Sprintf("target package %s is not loadable in this snapshot", ref.Package)}
			continue
		}
		node := ix.traceNodeForPackage(targetPkg, ref.Symbol)
		if targetSite != nil {
			node.File, node.Line = targetSite.File, targetSite.Line
		}
		prepared = append(prepared, preparedTraceTarget{index: i, ref: ref, pkg: targetPkg, node: node})
	}

	pins := &traceModulePins{ix: ix, loaded: map[string]bool{}}
	defer pins.release()
	pinnedTargets := map[string]bool{}
	for _, target := range prepared {
		if ix.isProductPkg(target.pkg) || pinnedTargets[target.pkg.PkgPath] {
			continue
		}
		pinnedTargets[target.pkg.PkgPath] = true
		pins.ensure(ctx, target.pkg)
	}
	// Load every release-census package that can reach any target once, so
	// one shared closure measurement covers the whole batch. Packages beyond
	// the cap stay unscanned and keep their targets OPEN, never CLOSED.
	if q.Release != nil && q.Release.Complete {
		loadSet := map[string]bool{}
		for _, target := range prepared {
			load, _ := ix.traceCensusLoadPackages(q.Release, target.ref)
			for _, pkgPath := range load {
				loadSet[pkgPath] = true
			}
		}
		var load []string
		for pkgPath := range loadSet {
			load = append(load, pkgPath)
		}
		sort.Strings(load)
		if len(load) > maxTraceCallPathCensusLoads {
			load = load[:maxTraceCallPathCensusLoads]
		}
		if len(load) > 0 {
			pattern := strings.Join(load, "|")
			if _, lerr := ix.loadExtra(ctx, load...); lerr == nil {
				pins.releases = append(pins.releases, ix.pinExtraScoped(pattern))
			}
		}
	}

	shared := &traceWalkShared{
		expansions:         map[string]traceSharedExpansion{},
		resolutions:        map[string]traceSharedResolution{},
		receiverCandidates: map[string]traceReceiverCandidateResult{},
		stats:              TraceCallPathsStats{Targets: len(targets)},
	}
	if q.Release != nil && q.Release.Complete {
		shared.allowed = make(map[string]bool, len(q.Release.Packages))
		for _, pkgPath := range q.Release.Packages {
			shared.allowed[pkgPath] = true
		}
	}
	// Seed the shared expansion cache with one multi-ref caller scan per
	// target package: the first (target) level of the reverse walk costs one
	// file pass for the whole batch instead of one pass per symbol.
	batchedPackages := map[string]*packages.Package{}
	batchedRefs := map[string][]domain.SymbolRef{}
	for _, target := range prepared {
		path := target.pkg.PkgPath
		batchedPackages[path] = target.pkg
		batchedRefs[path] = append(batchedRefs[path], target.ref)
	}
	for path, pkg := range batchedPackages {
		shared.seedBatch(ix, pkg, batchedRefs[path])
	}

	for _, target := range prepared {
		query := TraceCallPathQuery{
			Target:     target.ref,
			Source:     q.Source,
			Entrypoint: q.Entrypoint,
			Root:       q.Root,
			MaxDepth:   q.MaxDepth,
			MaxNodes:   q.MaxNodes,
			Release:    q.Release,
		}
		start := traceState{key: target.node.key(), node: target.node, pkg: target.pkg, ref: target.ref}
		// A single wide traversal per target is enough: it discovers every
		// direct and may-call caller the direct phase would, and bestPath
		// still prefers complete chains. This is what lets the batch pay one
		// graph walk instead of a direct pass plus a wide pass per symbol.
		walk := ix.traceWalkLocked(ctx, query, sourceRef, start, false, pins, shared)
		walk.refreshEdges()
		best := walk.bestPath()
		if best == nil {
			best = walk.bestProductPath()
		}
		entries[target.index] = TraceCallPathTargetResult{
			Target: target.ref,
			Result: ix.traceResultLocked(query, target.node, sourceRef, walk, walk, best),
		}
		shared.stats.NodesExpanded += walk.nodes
	}

	if len(prepared) > 0 {
		shared.stats.GraphWalks = 1
	}
	out = TraceCallPathsResult{
		Targets:  entries,
		Stats:    shared.stats,
		MaxDepth: q.MaxDepth,
		MaxNodes: q.MaxNodes,
	}
	failed := 0
	for _, entry := range entries {
		if entry.Error != "" {
			failed++
		}
	}
	out.Limitations = append(out.Limitations,
		"one shared reverse traversal answered every target; each target keeps its own closure, path, absence and limitations, and nothing is pooled across subjects",
		fmt.Sprintf("search caps: max_depth=%d, max_nodes=%d per target (depth counts caller hops)", q.MaxDepth, q.MaxNodes),
	)
	if failed > 0 {
		out.Limitations = append(out.Limitations,
			fmt.Sprintf("%d of %d target(s) could not be resolved and carry a per-target error; an errored target contributes no reachability fact", failed, len(entries)))
	}
	out.Limitations = dedupeTraceStrings(out.Limitations)
	return out, nil
}

// traceSharedExpansion is one cached caller enumeration for a
// (package, callee, scope) node of the shared reverse walk.
type traceSharedExpansion struct {
	gen  int
	refs []CallSiteRef
}

// traceWalkShared is the per-batch expansion cache and work counter. Walks
// run sequentially under Index.mu, so no additional synchronization is
// needed.
type traceWalkShared struct {
	expansions map[string]traceSharedExpansion
	// resolutions memoizes indirect-call classification per (callee ref,
	// call AST), tagged with the extras generation that produced it. The
	// resolution depends only on the call site, the callee ref and the
	// loaded closure, never on which target's walk discovered the edge;
	// sharing it keeps a multi-target walk from re-resolving the same
	// expensive interface/function-value hops once per symbol. The
	// generation tag keeps a lazily loaded module from leaving a stale
	// PARTIAL/COMPLETE classification in place.
	resolutions map[string]traceSharedResolution
	// receiverCandidates memoizes typed call-site receiver resolution per
	// (interface call site, method), generation-tagged. Receiver typing is
	// target-independent and is the dominant cost of classifying interface
	// dispatches in a large dependency graph.
	receiverCandidates map[string]traceReceiverCandidateResult
	// allowed, when non-nil, is the selected release import closure for a
	// batch trace. Only packages in the shipped release can execute, so
	// enumerating callers outside it would grow the graph without changing
	// the release-bound answer.
	allowed map[string]bool
	stats   TraceCallPathsStats
}

type traceSharedResolution struct {
	gen int
	res traceCallResolution
}

type traceReceiverCandidateResult struct {
	gen        int
	candidates map[string]bool
	closed     bool
}

func traceExpansionKey(pkg *packages.Package, ref domain.SymbolRef, wide bool) string {
	path := ""
	if pkg != nil {
		path = pkg.PkgPath
	}
	return fmt.Sprintf("%s\x00%s\x00%s\x00%t", path, ref.Package, ref.Symbol, wide)
}

// seedBatch answers the first expansion level of every target with one
// multi-ref caller scan per package and stores the results as normal shared
// expansions.
func (x *traceWalkShared) seedBatch(ix *Index, pkg *packages.Package, refs []domain.SymbolRef) {
	if len(refs) == 0 {
		return
	}
	scanned := ix.traceCallersBatch(x, pkg, refs)
	x.stats.BatchedCallerScans++
	x.stats.BatchedTargets += len(refs)
	x.stats.CallerScans++
	for i, ref := range refs {
		x.stats.Expansions++
		x.expansions[traceExpansionKey(pkg, ref, true)] = traceSharedExpansion{
			gen:  ix.extrasGen,
			refs: scanned[i],
		}
	}
}

// sharedCallers returns the caller enumeration for one walk state, reusing
// an expansion another target already performed when the loaded extras
// generation still matches. A generation change falls back to a fresh scan.
func (ix *Index) sharedCallers(shared *traceWalkShared, state traceState, wide bool) []CallSiteRef {
	if shared == nil {
		return ix.callersOfTrace(state.pkg, state.ref, wide)
	}
	key := traceExpansionKey(state.pkg, state.ref, wide)
	if expansion, ok := shared.expansions[key]; ok && expansion.gen == ix.extrasGen {
		shared.stats.ReusedExpansions++
		return expansion.refs
	}
	refs := ix.traceCallersForState(shared, state.pkg, state.ref, wide)
	shared.stats.Expansions++
	shared.stats.CallerScans++
	shared.expansions[key] = traceSharedExpansion{gen: ix.extrasGen, refs: refs}
	return refs
}

// traceCallersForState selects the caller scope of one trace expansion. A
// release-bound batch enumerates only packages in the shipped release import
// closure: a package outside it cannot execute in the release, so it cannot
// be a caller of the target in that release. Single-target traces and
// unbound batches keep the historical full scope.
func (ix *Index) traceCallersForState(shared *traceWalkShared, pkg *packages.Package, ref domain.SymbolRef, wide bool) []CallSiteRef {
	if shared == nil || shared.allowed == nil {
		return ix.callersOfTrace(pkg, ref, wide)
	}
	return ix.traceCallersWithin(pkg, ref, wide, shared.allowed)
}

// traceCallersWithin is a caller scan restricted to the allowed package set.
// It runs the same static/interface/function-value enumeration as
// callersOfScope; a mid-scan extras-generation change falls back to the full
// settle-aware scan rather than publishing a filtered scope that missed a
// nested load.
func (ix *Index) traceCallersWithin(pkg *packages.Package, ref domain.SymbolRef, wide bool, allowed map[string]bool) []CallSiteRef {
	scope := filterTraceScope(ix.callerScanPackages(pkg, wide), allowed)
	gen := ix.extrasGen
	refs := ix.findCallSitesIn(directCallScope(scope, ref), ref)
	refs = ix.callerScanAdditions(scope, ref, refs)
	if ix.extrasGen != gen {
		return ix.callersOfTrace(pkg, ref, wide)
	}
	return refs
}

func filterTraceScope(scope []*packages.Package, allowed map[string]bool) []*packages.Package {
	out := make([]*packages.Package, 0, len(scope))
	for _, pkg := range scope {
		if pkg != nil && allowed[pkg.PkgPath] {
			out = append(out, pkg)
		}
	}
	return out
}

// traceCallersBatch enumerates callers of several symbols under one wide
// caller scope. Static call sites are found in one file pass; the dynamic
// additions stay per-ref so interface/function-value resolution is never
// shared. A churned extras generation falls back to the settle-aware
// per-ref scan rather than publishing a batch result that missed a load.
func (ix *Index) traceCallersBatch(shared *traceWalkShared, pkg *packages.Package, refs []domain.SymbolRef) [][]CallSiteRef {
	scope := ix.callerScanPackages(pkg, true)
	if shared != nil && shared.allowed != nil {
		scope = filterTraceScope(scope, shared.allowed)
	}
	gen := ix.extrasGen
	sites := ix.findCallSitesInMany(scope, refs)
	out := make([][]CallSiteRef, len(refs))
	for i, ref := range refs {
		out[i] = ix.callerScanAdditions(scope, ref, sites[i])
	}
	if ix.extrasGen != gen {
		for i, ref := range refs {
			out[i] = ix.traceCallersForState(shared, pkg, ref, true)
		}
	}
	return out
}

func clampTraceCap(value, def, max int) int {
	if value <= 0 {
		return def
	}
	if value > max {
		return max
	}
	return value
}

func (ix *Index) traceValidateQueryLocked(q TraceCallPathQuery) error {
	if q.Root == "" {
		return nil
	}
	for _, pkg := range ix.pkgs {
		if pkg.PkgPath == q.Root || strings.HasPrefix(pkg.PkgPath, q.Root+"/") {
			return nil
		}
	}
	return fmt.Errorf("root %q names no loaded product package or package prefix", q.Root)
}

// resolveTraceEntrypointLocked turns "package.path.Symbol" into a symbol
// reference by matching the longest loaded package-path prefix. The symbol
// part may be "Func", "Type.Method" or "(*Type).Method".
func (ix *Index) resolveTraceEntrypointLocked(entry string) (domain.SymbolRef, error) {
	best := ""
	consider := func(pkgPath string) {
		if pkgPath != "" && strings.HasPrefix(entry, pkgPath+".") && len(pkgPath) > len(best) {
			best = pkgPath
		}
	}
	for _, pkg := range ix.pkgs {
		consider(pkg.PkgPath)
	}
	for _, pkg := range ix.allExtras() {
		consider(pkg.PkgPath)
	}
	if best == "" {
		return domain.SymbolRef{}, fmt.Errorf("entrypoint %q does not name a loaded package.symbol", entry)
	}
	return domain.SymbolRef{Package: best, Symbol: strings.TrimPrefix(entry, best+".")}, nil
}

// traceNodeForPackage builds the target node. It marks the target as an
// entrypoint when it is one (main/init/http handler), so a trivial
// self-reachable target can never be reported as a static-path absence.
func (ix *Index) traceNodeForPackage(pkg *packages.Package, symbol string) TracePathNode {
	module := ""
	if pkg.Module != nil {
		module = pkg.Module.Path
	}
	node := TracePathNode{
		Package: pkg.PkgPath,
		Symbol:  symbol,
		Module:  module,
		Product: ix.isProductPkg(pkg),
	}
	if _, decl := findFuncDecl([]*packages.Package{pkg}, domain.SymbolRef{Package: pkg.PkgPath, Symbol: symbol}); decl != nil {
		if kind := entrypointKind(pkg, decl); kind != "" {
			node.Entrypoint = true
			node.EntrypointKind = kind
		}
	}
	return node
}

func sourceRefNode(ref *domain.SymbolRef) *TracePathNode {
	if ref == nil {
		return nil
	}
	return &TracePathNode{Package: ref.Package, Symbol: ref.Symbol}
}

type traceModulePins struct {
	ix       *Index
	loaded   map[string]bool
	skipped  map[string]bool
	releases []func()
}

// ensure loads and pins one dependency module so its AST stays resident for
// the whole walk. A module over the pin budget or beyond the load bound is
// reported as skipped (its callers are then an open part of the result).
func (p *traceModulePins) ensure(ctx context.Context, pkg *packages.Package) bool {
	if pkg == nil || pkg.Module == nil || pkg.Module.Path == "" {
		return true
	}
	mod := pkg.Module.Path
	if p.loaded[mod] {
		return true
	}
	if len(p.loaded) >= maxTraceCallPathModuleLoads {
		if p.skipped == nil {
			p.skipped = map[string]bool{}
		}
		p.skipped[mod] = true
		return false
	}
	pattern := mod + "/..."
	if _, err := p.ix.loadExtra(ctx, pattern); err != nil {
		if p.skipped == nil {
			p.skipped = map[string]bool{}
		}
		p.skipped[mod] = true
		return false
	}
	p.loaded[mod] = true
	p.releases = append(p.releases, p.ix.pinExtraScoped(pattern))
	return true
}

func (p *traceModulePins) release() {
	for _, release := range p.releases {
		release()
	}
}

type traceState struct {
	key   string
	node  TracePathNode
	pkg   *packages.Package
	ref   domain.SymbolRef
	depth int
}

type traceLink struct {
	to      string
	edgeKey string
	edge    TracePathEdge
}

// traceEdgeContext carries the AST site a collected edge came from so the
// edge can be re-classified after the walk finishes (lazily loaded modules
// may add interface implementations while the walk is still expanding).
type traceEdgeContext struct {
	callee TracePathNode
	ref    domain.SymbolRef
	site   CallSiteRef
}

type traceWalk struct {
	ix             *Index
	q              TraceCallPathQuery
	source         *domain.SymbolRef
	directOnly     bool
	wide           bool
	targetKey      string
	visited        map[string]bool
	links          map[string]traceLink
	edges          map[string]TracePathEdge
	edgeCtx        map[string]traceEdgeContext
	sourceKeys     []string
	nodes          int
	depthReached   int
	truncated      bool
	open           bool
	skippedModules []string
	frontier       []TracePathNode
	limitations    []string
	// shared is the per-batch expansion cache. Nil for a single-target walk,
	// which keeps the historical locally-scoped traversal.
	shared *traceWalkShared
}

func (ix *Index) traceWalkLocked(ctx context.Context, q TraceCallPathQuery, source *domain.SymbolRef, start traceState, directOnly bool, pins *traceModulePins, shared *traceWalkShared) *traceWalk {
	w := &traceWalk{
		ix:         ix,
		q:          q,
		source:     source,
		directOnly: directOnly,
		wide:       !directOnly,
		targetKey:  start.key,
		visited:    map[string]bool{start.key: true},
		links:      map[string]traceLink{},
		edges:      map[string]TracePathEdge{},
		edgeCtx:    map[string]traceEdgeContext{},
		shared:     shared,
	}
	queue := []traceState{start}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		if state.depth >= q.MaxDepth {
			w.truncated = true
			w.addFrontier(state.node)
			continue
		}
		if w.nodes >= q.MaxNodes {
			w.truncated = true
			w.addFrontier(state.node)
			for i := 1; i < len(queue) && i < maxTraceCallPathFrontier; i++ {
				w.addFrontier(queue[i].node)
			}
			break
		}
		w.nodes++
		if state.depth > w.depthReached {
			w.depthReached = state.depth
		}
		if !ix.isProductPkg(state.pkg) {
			if !pins.ensure(ctx, state.pkg) {
				if state.pkg.Module != nil && state.pkg.Module.Path != "" && !containsTraceString(w.skippedModules, state.pkg.Module.Path) {
					w.skippedModules = append(w.skippedModules, state.pkg.Module.Path)
					sort.Strings(w.skippedModules)
				}
			}
		}
		if state.pkg != nil && len(state.pkg.Syntax) > 0 && state.pkg.TypesInfo == nil {
			// The node's own file set was never type-checked: its call
			// sites are invisible to the scan, so coverage is open.
			w.open = true
		}
		refs := ix.sharedCallers(w.shared, state, w.wide)
		callers := 0
		for _, r := range refs {
			if r.call == nil {
				w.open = true
				continue
			}
			if traceImmediateFuncLitCall(r.call) {
				// An immediately-invoked function literal is not a
				// function-value dispatch: its body is already attributed
				// to the enclosing function. Signature-compatible may-call
				// candidates for the invocation itself are false edges.
				continue
			}
			callerNode := ix.traceNodeForCall(r)
			w.releaseInitEntrypoint(&callerNode, r)
			if callerNode.key() == state.key {
				continue
			}
			edge := ix.traceEdgeForCall(w.shared, state.node, state.ref, r)
			edge.From = callerNode
			edge.CallerPackage = callerNode.Package
			edge.CallerFunction = callerNode.Function
			w.addEdge(edge, traceEdgeContext{callee: state.node, ref: state.ref, site: r})
			if w.directOnly && edge.Completeness != CallPathEdgeComplete {
				continue
			}
			callers++
			if _, ok := w.links[callerNode.key()]; !ok {
				w.links[callerNode.key()] = traceLink{to: state.key, edgeKey: traceEdgeKey(edge), edge: edge}
			}
			if w.isSource(callerNode) {
				w.addSourceKey(callerNode.key())
				continue
			}
			if w.visited[callerNode.key()] {
				continue
			}
			w.visited[callerNode.key()] = true
			queue = append(queue, traceState{
				key:   callerNode.key(),
				node:  callerNode,
				pkg:   r.pkg,
				ref:   domain.SymbolRef{Package: callerNode.Package, Symbol: callerNode.Symbol},
				depth: state.depth + 1,
			})
		}
		if callers == 0 && len(refs) == 0 {
			w.addFrontier(state.node)
		}
	}
	if len(w.limitations) == 0 {
		w.limitations = append(w.limitations,
			fmt.Sprintf("phase %s expanded %d node(s)", map[bool]string{true: "direct", false: "may-call"}[directOnly], w.nodes))
	}
	return w
}

func (w *traceWalk) addEdge(edge TracePathEdge, ctx traceEdgeContext) {
	key := traceEdgeKey(edge)
	if existing, ok := w.edges[key]; !ok || (existing.Completeness == CallPathEdgePartial && edge.Completeness == CallPathEdgeComplete) {
		w.edges[key] = edge
		w.edgeCtx[key] = ctx
	}
	if len(w.edges) > maxTraceCallPathEdges {
		w.truncated = true
	}
}

func traceEdgeKey(edge TracePathEdge) string {
	return edge.From.key() + "\x00" + edge.To.key() + "\x00" + edge.File + fmt.Sprintf(":%d:%d", edge.Line, edge.Column)
}

func (w *traceWalk) addSourceKey(key string) {
	for _, existing := range w.sourceKeys {
		if existing == key {
			return
		}
	}
	w.sourceKeys = append(w.sourceKeys, key)
}

// refreshEdges re-classifies every collected edge against the final loaded
// closure. The walk may lazily load dependency modules while it expands, and
// a module loaded after an edge was first classified can add interface
// implementations; a stale COMPLETE edge must never survive that growth.
func (w *traceWalk) refreshEdges() {
	for key, ctx := range w.edgeCtx {
		edge := w.edges[key]
		applyTraceResolution(&edge, ctx.callee, ctx.ref, ctx.site, w.ix.traceResolveCallShared(w.shared, ctx.callee, ctx.ref, ctx.site))
		w.edges[key] = edge
	}
	for key, link := range w.links {
		if edge, ok := w.edges[link.edgeKey]; ok {
			link.edge = edge
			w.links[key] = link
		}
	}
}

// closureState reduces the walk's coverage bookkeeping to the reported
// closure vocabulary. A partial edge anywhere in the collected caller graph
// keeps the closure PARTIAL even when the best chain itself looks complete:
// an unresolved alternative can still reach the target.
func (w *traceWalk) closureState() CallGraphClosure {
	if w.truncated {
		return CallGraphClosureCapped
	}
	if w.open || len(w.skippedModules) > 0 || len(w.ix.skipped) > 0 {
		return CallGraphClosureOpen
	}
	for _, edge := range w.edges {
		if edge.Completeness != CallPathEdgeComplete || edge.Possible {
			return CallGraphClosurePartial
		}
	}
	return CallGraphClosureClosed
}

func traceNodeMatchesRef(node TracePathNode, ref domain.SymbolRef) bool {
	return node.Package == ref.Package && traceSymbolEqual(node.Symbol, ref.Symbol)
}

// traceInvocationContext is the execution context of one call expression:
// a goroutine statement, a deferred statement, or a function literal whose
// invocation may not be proven.
type traceInvocationContext struct {
	kind   string // "goroutine", "deferred" or "" for a plain call
	proven bool
	detail string
}

// traceScannedPackages is the set of loaded packages with type information
// and source. A census package outside this set has call sites the trace
// cannot see.
func (ix *Index) traceScannedPackages() map[string]bool {
	scanned := map[string]bool{}
	for _, pkg := range append(ix.allExtras(), ix.pkgs...) {
		if pkg != nil && pkg.TypesInfo != nil && len(pkg.Syntax) > 0 {
			scanned[pkg.PkgPath] = true
		}
	}
	return scanned
}

// traceCensusLoadPackages selects the release-census packages that can reach
// the target and are not loaded with source yet. Importers of the target
// package and of the interface packages the target type implements are
// relevant; anything beyond the load cap leaves the closure OPEN.
func (ix *Index) traceCensusLoadPackages(release *TraceReleaseCensus, ref domain.SymbolRef) ([]string, bool) {
	if release == nil || !release.Complete {
		return nil, false
	}
	scanned := ix.traceScannedPackages()
	related := map[string]bool{ref.Package: true}
	if typeName, _ := splitSymbol(ref.Symbol); typeName != "" {
		for _, iref := range ix.ifaceCallerRefs(ref) {
			related[iref.Package] = true
		}
	}
	var load []string
	for _, pkgPath := range release.Packages {
		if pkgPath == "" || pkgPath == ref.Package || scanned[pkgPath] {
			continue
		}
		deps := release.Deps[pkgPath]
		if deps == nil {
			// No dependency list means the census cannot classify the
			// package; leave it unscanned so the closure stays open.
			continue
		}
		for _, dep := range deps {
			if related[dep] {
				load = append(load, pkgPath)
				break
			}
		}
	}
	sort.Strings(load)
	if len(load) > maxTraceCallPathCensusLoads {
		return load[:maxTraceCallPathCensusLoads], true
	}
	return load, false
}

// releaseClosureState binds the resident-package closure to the selected
// release import census. A census package that could reach the target but was
// never loaded with source can contain an unseen caller, so its presence
// keeps the walk OPEN. init call sites in census packages are covered by the
// wide caller scan because those packages are loaded.
func (w *traceWalk) releaseClosureState() (CallGraphClosure, []string) {
	base := w.closureState()
	if w.q.Release == nil {
		return base, nil
	}
	if !w.q.Release.Complete {
		return CallGraphClosureOpen, nil
	}
	if !traceReleaseHasPackage(w.q.Release, w.q.Target.Package) {
		// A target outside the selected release import closure has no
		// release-bound caller graph; absence must stay non-decisive.
		return CallGraphClosureOpen, nil
	}
	scanned := w.ix.traceScannedPackages()
	if !w.ix.isProductPath(w.q.Target.Package) && !scanned[w.q.Target.Package] {
		return CallGraphClosureOpen, []string{w.q.Target.Package}
	}
	// A package can call into the target only if it imports the target's
	// package or an interface package the target type implements. For a
	// package-level function target the interface set is empty, so the
	// importer relation is exact.
	related := map[string]bool{w.q.Target.Package: true}
	typeName, _ := splitSymbol(w.q.Target.Symbol)
	if typeName != "" {
		for _, iref := range w.ix.ifaceCallerRefs(w.q.Target) {
			related[iref.Package] = true
		}
	}
	var unscanned []string
	for _, pkgPath := range w.q.Release.Packages {
		if pkgPath == "" || scanned[pkgPath] {
			continue
		}
		for _, dep := range w.q.Release.Deps[pkgPath] {
			if related[dep] {
				unscanned = append(unscanned, pkgPath)
				break
			}
		}
	}
	if len(unscanned) > 0 {
		sort.Strings(unscanned)
		if len(unscanned) > maxTraceCallPathFrontier {
			unscanned = unscanned[:maxTraceCallPathFrontier]
		}
		return CallGraphClosureOpen, unscanned
	}
	return base, nil
}

func traceReleaseHasPackage(release *TraceReleaseCensus, pkgPath string) bool {
	if release == nil || pkgPath == "" {
		return false
	}
	for _, pkg := range release.Packages {
		if pkg == pkgPath {
			return true
		}
	}
	return false
}

func (w *traceWalk) releaseInitEntrypoint(node *TracePathNode, r CallSiteRef) {
	if node.Entrypoint || !traceReleaseHasPackage(w.q.Release, node.Package) {
		return
	}
	if r.enclosing == nil ||
		(r.enclosing.Recv == nil && r.enclosing.Name != nil && r.enclosing.Name.Name == "init") {
		node.Entrypoint = true
		node.EntrypointKind = "init"
	}
}

func (w *traceWalk) isReleaseEntrypoint(node TracePathNode) bool {
	return node.Entrypoint && (node.Product || traceReleaseHasPackage(w.q.Release, node.Package))
}

func (w *traceWalk) addFrontier(node TracePathNode) {
	if len(w.frontier) >= maxTraceCallPathFrontier {
		return
	}
	for _, n := range w.frontier {
		if n.key() == node.key() {
			return
		}
	}
	w.frontier = append(w.frontier, node)
}

func (w *traceWalk) isSource(node TracePathNode) bool {
	if w.source != nil {
		return node.Package == w.source.Package && traceSymbolEqual(node.Symbol, w.source.Symbol)
	}
	return w.isReleaseEntrypoint(node) && traceRootMatch(node, w.q.Root)
}

func traceRootMatch(node TracePathNode, root string) bool {
	if root == "" {
		return true
	}
	return node.Package == root || strings.HasPrefix(node.Package, root+"/")
}

func traceSymbolEqual(a, b string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, "(")
		s = strings.TrimSuffix(s, ")")
		s = strings.TrimPrefix(s, "*")
		return s
	}
	return norm(a) == norm(b)
}

// reconstruct follows the caller -> callee links from sourceKey to the
// target. Links are recorded when the caller is first discovered, so the
// chain is exactly the BFS discovery chain.
func (w *traceWalk) reconstruct(sourceKey string) *TracePath {
	var rev []TracePathEdge
	cur := sourceKey
	for cur != w.targetKey {
		link, ok := w.links[cur]
		if !ok || len(rev) > MaxTraceCallPathDepth+2 {
			return nil
		}
		rev = append(rev, link.edge)
		cur = link.to
	}
	edges := append([]TracePathEdge(nil), rev...)
	if len(edges) == 0 {
		return nil
	}
	return &TracePath{
		Source:              edges[0].From,
		Target:              edges[len(edges)-1].To,
		Edges:               edges,
		Depth:               len(edges),
		Complete:            tracePathComplete(edges),
		EntrypointQualified: edges[0].From.Product && edges[0].From.Entrypoint && traceRootMatch(edges[0].From, w.q.Root),
	}
}

func (w *traceWalk) bestPath() *TracePath {
	candidates := w.discoveredPaths()
	if len(candidates) == 0 {
		return nil
	}
	sortTracePaths(candidates)
	best := candidates[0]
	return &best
}

// discoveredPaths reconstructs every chain that reached an admissible
// source. Reconstruction happens after refreshEdges, so path completeness is
// always derived from the final edge classification.
func (w *traceWalk) discoveredPaths() []TracePath {
	var out []TracePath
	for _, key := range w.sourceKeys {
		if path := w.reconstruct(key); path != nil {
			out = append(out, *path)
		}
	}
	return out
}

// bestProductPath returns the shortest discovered chain whose source is
// product code even when it is not a recognized entrypoint. It makes the
// investigation frontier explicit without promoting it to a resolved path.
func (w *traceWalk) bestProductPath() *TracePath {
	var candidates []TracePath
	for key, link := range w.links {
		if link.edge.From.Product {
			if path := w.reconstruct(key); path != nil {
				candidates = append(candidates, *path)
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sortTracePaths(candidates)
	best := candidates[0]
	return &best
}

func (w *traceWalk) partialPaths(best *TracePath) []TracePath {
	bestKey := ""
	if best != nil {
		bestKey = tracePathKey(*best)
	}
	var candidates []TracePath
	seen := map[string]bool{}
	for _, path := range w.discoveredPaths() {
		key := tracePathKey(path)
		if key == bestKey || seen[key] {
			continue
		}
		seen[key] = true
		candidates = append(candidates, path)
	}
	sortTracePaths(candidates)
	if len(candidates) > maxTraceCallPathPartialPaths {
		candidates = candidates[:maxTraceCallPathPartialPaths]
	}
	return candidates
}

func tracePathKey(p TracePath) string {
	return p.Source.key() + "->" + p.Target.key() + fmt.Sprintf("@%d", p.Depth)
}

func sortTracePaths(paths []TracePath) {
	sort.SliceStable(paths, func(i, j int) bool {
		a, b := paths[i], paths[j]
		// Fewer unresolved hops first: a short chain built from several
		// signature-compatible may-call guesses is weaker evidence than a
		// longer chain with one interface hop.
		if pa, pb := tracePartialEdges(a.Edges), tracePartialEdges(b.Edges); pa != pb {
			return pa < pb
		}
		if ra, rb := traceEntrypointRank(a.Source), traceEntrypointRank(b.Source); ra != rb {
			return ra < rb
		}
		if a.Depth != b.Depth {
			return a.Depth < b.Depth
		}
		if a.Source.Package != b.Source.Package {
			return a.Source.Package < b.Source.Package
		}
		if a.Source.Symbol != b.Source.Symbol {
			return a.Source.Symbol < b.Source.Symbol
		}
		return tracePathKey(a) < tracePathKey(b)
	})
}

// traceEntrypointRank orders path starts by how strongly they represent a
// product release entrypoint: main, then HTTP handlers, then package init,
// then non-entrypoint sources.
func traceEntrypointRank(node TracePathNode) int {
	if !node.Product {
		return 4
	}
	if !node.Entrypoint {
		return 3
	}
	switch node.EntrypointKind {
	case "main":
		return 0
	case "http":
		return 1
	case "init":
		return 2
	}
	return 3
}

func (w *traceWalk) sortedEdges() []TracePathEdge {
	out := make([]TracePathEdge, 0, len(w.edges))
	for _, edge := range w.edges {
		out = append(out, edge)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.From.Package != b.From.Package {
			return a.From.Package < b.From.Package
		}
		if a.From.Symbol != b.From.Symbol {
			return a.From.Symbol < b.From.Symbol
		}
		return a.To.Symbol < b.To.Symbol
	})
	return out
}

func (w *traceWalk) sortedFrontier() []TracePathNode {
	out := append([]TracePathNode(nil), w.frontier...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].Symbol < out[j].Symbol
	})
	return out
}

func tracePathComplete(edges []TracePathEdge) bool {
	for _, edge := range edges {
		if edge.Completeness != CallPathEdgeComplete || edge.Possible {
			return false
		}
	}
	return true
}

func tracePartialEdges(edges []TracePathEdge) int {
	n := 0
	for _, edge := range edges {
		if edge.Completeness != CallPathEdgeComplete || edge.Possible {
			n++
		}
	}
	return n
}

func tracePathLimitations(path TracePath) []string {
	var out []string
	for _, edge := range path.Edges {
		out = append(out, edge.Limitations...)
	}
	if !path.EntrypointQualified {
		out = append(out, fmt.Sprintf("path source %s.%s is not a recognized product entrypoint", path.Source.Package, path.Source.Symbol))
	}
	return dedupeTraceStrings(out)
}

func dedupeTraceStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func containsTraceString(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// traceNodeForCall builds the caller node for one discovered call site. A
// call in a package-level initializer has no enclosing FuncDecl; it is
// attributed to the package initializer "init", which is also the entrypoint
// kind the product-scope machinery recognizes.
func (ix *Index) traceNodeForCall(r CallSiteRef) TracePathNode {
	pkg := r.pkg
	name := "init"
	recv := ""
	if r.enclosing != nil && r.enclosing.Name != nil {
		name = r.enclosing.Name.Name
		if r.enclosing.Recv != nil && len(r.enclosing.Recv.List) > 0 && pkg != nil && pkg.TypesInfo != nil {
			if t := pkg.TypesInfo.TypeOf(r.enclosing.Recv.List[0].Type); t != nil {
				recv = recvTypeName(t)
			}
		}
	}
	symbol := name
	if recv != "" {
		symbol = recv + "." + name
	}
	module := ""
	if pkg != nil && pkg.Module != nil {
		module = pkg.Module.Path
	}
	product := ix.isProductPkg(pkg)
	kind := ""
	if product && r.enclosing != nil {
		kind = entrypointKind(pkg, r.enclosing)
	} else if product && r.enclosing == nil {
		kind = "init"
	}
	node := TracePathNode{
		Package:        pkg.PkgPath,
		Symbol:         symbol,
		Function:       name,
		Receiver:       recv,
		Module:         module,
		Product:        product,
		Entrypoint:     kind != "",
		EntrypointKind: kind,
	}
	if r.call != nil && ix.fset != nil {
		pos := ix.fset.Position(r.call.Lparen)
		node.File, node.Line = pos.Filename, pos.Line
	}
	return node
}

// traceEdgeForCall classifies one caller relationship. A statically named
// call is COMPLETE. An interface-dispatch or function-value call is COMPLETE
// only when the loaded closure resolves it to exactly the target with every
// relevant implementation covered; otherwise it stays PARTIAL/Possible with
// its alternatives named. Signature-compatible may-call sites are never
// upgraded: their candidate set is not closed by construction.
func (ix *Index) traceEdgeForCall(shared *traceWalkShared, callee TracePathNode, ref domain.SymbolRef, r CallSiteRef) TracePathEdge {
	caller := ix.traceNodeForCall(r)
	edge := TracePathEdge{
		From:           caller,
		To:             callee,
		CallerPackage:  caller.Package,
		CallerFunction: caller.Function,
		Callee:         ref.Package + "." + ref.Symbol,
		Completeness:   CallPathEdgeComplete,
	}
	if r.call != nil && ix.fset != nil {
		pos := ix.fset.Position(r.call.Lparen)
		edge.File, edge.Line, edge.Column = pos.Filename, pos.Line, pos.Column
	}
	applyTraceResolution(&edge, callee, ref, r, ix.traceResolveCallShared(shared, callee, ref, r))
	return edge
}

// traceResolutionKey identifies one call-site/callee classification. The
// AST call pointer is stable for the loaded index and unique per site.
func traceResolutionKey(ref domain.SymbolRef, r CallSiteRef) string {
	call := "nil"
	if r.call != nil {
		call = fmt.Sprintf("%p", r.call)
	}
	return ref.Package + "\x00" + ref.Symbol + "\x00" + call
}

// traceResolveCallShared resolves one call site through the batch cache when
// the loaded extras generation still matches. A generation change recomputes:
// a newly loaded module can add implementations and invalidate an earlier
// COMPLETE classification.
func (ix *Index) traceResolveCallShared(shared *traceWalkShared, callee TracePathNode, ref domain.SymbolRef, r CallSiteRef) traceCallResolution {
	if shared == nil {
		return ix.traceResolveCall(nil, callee, ref, r)
	}
	key := traceResolutionKey(ref, r)
	if cached, ok := shared.resolutions[key]; ok && cached.gen == ix.extrasGen {
		shared.stats.ReusedResolutions++
		return cached.res
	}
	res := ix.traceResolveCall(shared, callee, ref, r)
	shared.stats.EdgeResolutions++
	shared.resolutions[key] = traceSharedResolution{gen: ix.extrasGen, res: res}
	return res
}

// traceReceiverCandidateMethodsShared memoizes the typed receiver candidate
// resolution of one interface call site. The result is independent of the
// concrete target being classified, so two targets that reach the same site
// pay for it once.
func (ix *Index) traceReceiverCandidateMethodsShared(shared *traceWalkShared, pkg *packages.Package, enc *ast.FuncDecl, call *ast.CallExpr, method string) (map[string]bool, bool) {
	if shared == nil || call == nil {
		return ix.traceReceiverCandidateMethods(shared, pkg, enc, call, method)
	}
	key := fmt.Sprintf("%p\x00%s", call, method)
	if cached, ok := shared.receiverCandidates[key]; ok && cached.gen == ix.extrasGen {
		return cached.candidates, cached.closed
	}
	candidates, closed := ix.traceReceiverCandidateMethods(shared, pkg, enc, call, method)
	shared.receiverCandidates[key] = traceReceiverCandidateResult{
		gen:        ix.extrasGen,
		candidates: candidates,
		closed:     closed,
	}
	return candidates, closed
}

// traceCallResolution is the outcome of resolving one indirect call site.
type traceCallResolution struct {
	complete     bool
	kind         string
	detail       string
	alternatives []string
	limitations  []string
}

func applyTraceResolution(edge *TracePathEdge, callee TracePathNode, ref domain.SymbolRef, r CallSiteRef, res traceCallResolution) {
	edge.Kind = res.kind
	edge.Detail = res.detail
	edge.Alternatives = res.alternatives
	var limitations []string
	limitations = append(limitations, res.limitations...)
	if res.complete && !r.possible {
		edge.Completeness = CallPathEdgeComplete
		edge.Possible = false
	} else {
		edge.Completeness = CallPathEdgePartial
		edge.Possible = true
		if strings.TrimSpace(res.detail) != "" {
			limitations = append(limitations, fmt.Sprintf("%s at %s:%d: the concrete target %s.%s is not statically proven (%s)",
				res.kind, edge.File, edge.Line, ref.Package, ref.Symbol, res.detail))
		} else {
			limitations = append(limitations, fmt.Sprintf("%s at %s:%d: the concrete target %s.%s is not statically proven",
				res.kind, edge.File, edge.Line, ref.Package, ref.Symbol))
		}
	}
	edge.Limitations = dedupeTraceStrings(limitations)
}

// traceResolveCall resolves one call site against the loaded closure.
func (ix *Index) traceResolveCall(shared *traceWalkShared, callee TracePathNode, ref domain.SymbolRef, r CallSiteRef) traceCallResolution {
	res := traceCallResolution{kind: "indirect_call"}
	if r.pkg == nil || r.pkg.TypesInfo == nil || r.call == nil {
		res.kind = "function_value"
		res.detail = "the call site carries no typed AST expression"
		return res
	}
	inv := traceInvocationOf(r.enclosing, r.call)
	if !inv.proven {
		res.kind = "closure_call"
		res.detail = fmt.Sprintf("call is %s", inv.detail)
		return res
	}
	if callIsSymbol(r.pkg.TypesInfo, r.call.Fun, ref) {
		res.complete = true
		res.kind = "direct_call"
		switch inv.kind {
		case "goroutine":
			res.kind = "goroutine"
			res.detail = "direct call executed by a goroutine statement"
		case "deferred":
			res.kind = "deferred_call"
			res.detail = "direct call executed by a deferred statement"
		}
		return res
	}
	if fn, ok := calleeObject(r.pkg.TypesInfo, r.call.Fun).(*types.Func); ok {
		if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
			if iface, ok := sig.Recv().Type().Underlying().(*types.Interface); ok {
				res = ix.traceResolveInterfaceDispatch(shared, iface, fn.Name(), r, ref)
				ix.applyInvocationKind(&res, inv)
				return res
			}
		}
	}
	res = ix.traceResolveFunctionValue(r, ref)
	ix.applyInvocationKind(&res, inv)
	return res
}

func (ix *Index) applyInvocationKind(res *traceCallResolution, inv traceInvocationContext) {
	switch inv.kind {
	case "goroutine":
		res.kind = "goroutine"
		if res.detail == "" {
			res.detail = "call executes in an immediately-started goroutine"
		} else {
			res.detail = "goroutine; " + res.detail
		}
	case "deferred":
		res.kind = "deferred_call"
		if res.detail == "" {
			res.detail = "call executes from a deferred statement"
		} else {
			res.detail = "deferred; " + res.detail
		}
	}
}

// traceInterfaceImpl is one concrete implementation of an interface method.
type traceInterfaceImpl struct {
	key      string
	typeName string
}

// traceResolveInterfaceDispatch resolves `x.M()` where the static method is
// an interface method. Promotion uses the typed call-site receiver candidates:
// a package-scope implementation inventory alone can miss anonymous
// interfaces and unnamed receiver structs. Without closed receiver candidates
// a narrowed registry dispatch may still promote, but a bare global inventory
// never can.
func (ix *Index) traceResolveInterfaceDispatch(shared *traceWalkShared, iface *types.Interface, method string, r CallSiteRef, ref domain.SymbolRef) traceCallResolution {
	res := traceCallResolution{kind: "interface_dispatch"}
	if iface == nil {
		res.detail = "the static callee is an interface method but its interface type did not resolve"
		return res
	}
	target := traceFuncKeyForRef(ref)
	if candidates, closed := ix.traceReceiverCandidateMethodsShared(shared, r.pkg, r.enclosing, r.call, method); closed {
		keys := sortedKeys(candidates)
		res.alternatives = keys
		if len(keys) == 1 && keys[0] == target {
			res.complete = true
			res.detail = "interface dispatch uniquely resolved to " + target + " from the typed call-site receiver"
			res.limitations = append(res.limitations,
				"resolved from the typed call-site receiver candidates in the loaded closure; reflection and runtime-generated values are not enumerated")
			return res
		}
		res.detail = fmt.Sprintf("the call-site receiver has %d concrete candidate method(s) in the loaded closure", len(keys))
		return res
	}
	impls, open, why := ix.traceConcreteInterfaceImpls(iface, method)
	narrowed := ix.dispatchImpls(r.pkg, r.enclosing, r.call)
	if narrowed != nil {
		filtered := map[string]traceInterfaceImpl{}
		for key, impl := range impls {
			if narrowed[impl.typeName] {
				filtered[key] = impl
			}
		}
		impls = filtered
		if len(impls) == 0 {
			res.detail = "the call site's narrowed dispatch set does not contain a concrete implementation in the loaded closure"
			return res
		}
	}
	res.alternatives = traceImplKeys(impls)
	if open {
		res.detail = firstNonEmptyTrace(why, "the loaded type universe is not closed")
		return res
	}
	if narrowed == nil {
		res.detail = "the call-site receiver candidates are not closed; a package-scope implementation inventory alone cannot prove the dispatch target"
		return res
	}
	if len(impls) != 1 || impls[target].key == "" {
		res.detail = fmt.Sprintf("interface method %s has %d concrete implementation(s) in the narrowed registry dispatch", method, len(impls))
		return res
	}
	res.complete = true
	res.detail = "interface dispatch uniquely resolved to " + target + " in the narrowed registry dispatch"
	return res
}

// methodFuncForRef resolves the declared concrete method object for a
// Type.Method symbol reference.
func (ix *Index) methodFuncForRef(ref domain.SymbolRef) *types.Func {
	typeName, name := splitSymbol(ref.Symbol)
	if typeName == "" {
		return nil
	}
	for _, p := range append(ix.pkgs, ix.allExtras()...) {
		if p == nil || p.PkgPath != ref.Package || p.Types == nil {
			continue
		}
		tn, ok := p.Types.Scope().Lookup(typeName).(*types.TypeName)
		if !ok {
			continue
		}
		named, ok := tn.Type().(*types.Named)
		if !ok {
			continue
		}
		for i := range named.NumMethods() {
			if m := named.Method(i); m.Name() == name {
				return m
			}
		}
	}
	return nil
}

// ifaceCallSite is one typed call through an interface method, indexed by
// method name and path-qualified signature.
type ifaceCallSite struct {
	site   CallSiteRef
	method string
	sig    string
}

// ifaceCallSitesFor builds (and caches) the interface-method call index of
// one loaded package. The index survives extras growth and is invalidated with
// the extras generation, like the func-value index.
func (ix *Index) ifaceCallSitesFor(pkg *packages.Package) []ifaceCallSite {
	if pkg == nil || pkg.TypesInfo == nil {
		return nil
	}
	if ix.ifaceCallIdxGen != ix.extrasGen {
		ix.ifaceCallIdx = map[*packages.Package][]ifaceCallSite{}
		ix.ifaceCallIdxGen = ix.extrasGen
	}
	if idx, ok := ix.ifaceCallIdx[pkg]; ok {
		return idx
	}
	var idx []ifaceCallSite
	for _, file := range pkg.Syntax {
		inspectDecls(file, func(n ast.Node, enc *ast.FuncDecl) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fn, ok := calleeObject(pkg.TypesInfo, call.Fun).(*types.Func)
			if !ok {
				return true
			}
			sig, ok := fn.Type().(*types.Signature)
			if !ok || sig.Recv() == nil {
				return true
			}
			if _, ok := sig.Recv().Type().Underlying().(*types.Interface); !ok {
				return true
			}
			idx = append(idx, ifaceCallSite{
				site: CallSiteRef{
					Site:      ix.siteOf(pkg, enc, call),
					call:      call,
					enclosing: enc,
					pkg:       pkg,
				},
				method: fn.Name(),
				sig:    traceSignatureKey(fn.Type()),
			})
			return true
		})
	}
	if ix.ifaceCallIdx == nil {
		ix.ifaceCallIdx = map[*packages.Package][]ifaceCallSite{}
	}
	ix.ifaceCallIdx[pkg] = idx
	return idx
}

// anonymousInterfaceCallSites finds calls through interface methods that are
// not package-scope named interfaces. A call through
// `var x interface{ M() }` is invisible to the named-interface scan, so
// without this pass a real dispatch would leave the graph falsely CLOSED.
func (ix *Index) anonymousInterfaceCallSites(scope []*packages.Package, ref domain.SymbolRef) []CallSiteRef {
	target := ix.methodFuncForRef(ref)
	if target == nil {
		return nil
	}
	_, method := splitSymbol(ref.Symbol)
	wantSig := traceSignatureKey(target.Type())
	var out []CallSiteRef
	for _, pkg := range scope {
		for _, site := range ix.ifaceCallSitesFor(pkg) {
			if site.method == method && site.sig == wantSig {
				out = append(out, site.site)
			}
		}
	}
	return out
}

// traceReceiverCandidateMethods resolves the concrete method targets the
// receiver expression in `x.M()` may hold. closed=false means some producer
// was unenumerated; the caller must not promote the hop in that case.
func (ix *Index) traceReceiverCandidateMethods(shared *traceWalkShared, pkg *packages.Package, enc *ast.FuncDecl, call *ast.CallExpr, method string) (map[string]bool, bool) {
	if pkg == nil || pkg.TypesInfo == nil || call == nil {
		return nil, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	candidates, closed := ix.traceExprTypes(shared, pkg, enc, sel.X, 0, map[types.Object]bool{})
	if !closed || len(candidates) == 0 {
		return nil, false
	}
	out := map[string]bool{}
	for typ := range candidates {
		if typ == nil {
			return nil, false
		}
		if _, isIface := typ.Underlying().(*types.Interface); isIface {
			return nil, false
		}
		fn := methodSetFuncType(typ, method)
		key := fvFuncKey(fn)
		if key == "" {
			return nil, false
		}
		out[key] = true
	}
	return out, true
}

// traceExprTypes resolves the concrete types an expression may hold. A
// closed empty set (e.g. new(T) with no initializer) is reported as
// incomplete because it cannot prove the receiver shape.
func (ix *Index) traceExprTypes(shared *traceWalkShared, pkg *packages.Package, enc *ast.FuncDecl, expr ast.Expr, depth int, seen map[types.Object]bool) (map[types.Type]bool, bool) {
	if expr == nil || depth > 8 || pkg == nil || pkg.TypesInfo == nil {
		return nil, false
	}
	info := pkg.TypesInfo
	addType := func(out map[types.Type]bool, t types.Type) bool {
		if t == nil {
			return false
		}
		if _, isIface := t.Underlying().(*types.Interface); isIface {
			return false
		}
		out[t] = true
		return true
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.CompositeLit:
		out := map[types.Type]bool{}
		return out, addType(out, info.TypeOf(e))
	case *ast.UnaryExpr:
		out := map[types.Type]bool{}
		return out, addType(out, info.TypeOf(e))
	case *ast.CallExpr:
		if tv, ok := info.Types[e.Fun]; ok && tv.IsType() {
			out := map[types.Type]bool{}
			return out, addType(out, info.TypeOf(e))
		}
		fn, ok := calleeObject(info, e.Fun).(*types.Func)
		if !ok || fn.Pkg() == nil {
			return nil, false
		}
		return ix.traceFuncReturnTypes(shared, fn, depth+1, seen)
	case *ast.Ident:
		v, ok := info.ObjectOf(e).(*types.Var)
		if !ok {
			return nil, false
		}
		if seen[v] {
			return nil, true
		}
		seen[v] = true
		defer delete(seen, v)
		out := map[types.Type]bool{}
		open := false
		// A declared non-interface type is one candidate.
		if t := info.TypeOf(e); t != nil {
			if _, isIface := t.Underlying().(*types.Interface); !isIface {
				out[t] = true
			}
		}
		writes := assignRHS(info, enc, v)
		for _, w := range writes {
			sub, ok := ix.traceExprTypes(shared, pkg, enc, w.expr, depth+1, seen)
			open = open || !ok
			for t := range sub {
				out[t] = true
			}
		}
		if enc != nil && len(writes) == 0 && (isParam(enc, v) || recvVar(enc, v)) {
			sub, ok := ix.traceParamTypes(shared, pkg, enc, v, depth+1, seen)
			open = open || !ok
			for t := range sub {
				out[t] = true
			}
		}
		if len(out) == 0 {
			if init := findVarInit(pkg, v); init != nil {
				sub, ok := ix.traceExprTypes(shared, pkg, nil, init, depth+1, seen)
				open = open || !ok
				for t := range sub {
					out[t] = true
				}
			}
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, !open
	case *ast.SelectorExpr:
		out := map[types.Type]bool{}
		if v, ok := info.ObjectOf(e.Sel).(*types.Var); ok && v.IsField() {
			exprs, complete := ix.fieldValueExprs(pkg, enc, e, 0, map[types.Object]bool{})
			if !complete {
				return nil, false
			}
			for _, fv := range exprs {
				sub, ok := ix.traceExprTypes(shared, fv.pkg, fv.enc, fv.expr, depth+1, seen)
				if !ok {
					return nil, false
				}
				for t := range sub {
					out[t] = true
				}
			}
		} else if ok {
			// A package-qualified function variable: resolve its initializer.
			if init := findVarInit(pkg, v); init != nil {
				sub, ok := ix.traceExprTypes(shared, pkg, nil, init, depth+1, seen)
				if !ok {
					return nil, false
				}
				for t := range sub {
					out[t] = true
				}
			}
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	}
	return nil, false
}

// traceParamTypes resolves a parameter or receiver from its callers' argument
// expressions. Any may-call or unresolvable argument keeps the set open.
func (ix *Index) traceParamTypes(shared *traceWalkShared, pkg *packages.Package, enc *ast.FuncDecl, v *types.Var, depth int, seen map[types.Object]bool) (map[types.Type]bool, bool) {
	out := map[types.Type]bool{}
	complete := true
	for _, r := range ix.traceCallersForState(shared, pkg, funcSymbolRef(pkg, enc), false) {
		if r.possible || r.call == nil {
			complete = false
			continue
		}
		expr := ast.Expr(nil)
		if recvVar(enc, v) {
			if sel, ok := r.call.Fun.(*ast.SelectorExpr); ok {
				expr = sel.X
			}
		} else if idx := paramIndexOf(enc, v.Name()); idx >= 0 && idx < len(r.call.Args) {
			expr = r.call.Args[idx]
		}
		if expr == nil {
			complete = false
			continue
		}
		sub, ok := ix.traceExprTypes(shared, r.pkg, r.enclosing, expr, depth+1, seen)
		if !ok {
			complete = false
		}
		for t := range sub {
			out[t] = true
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, complete
}

// traceFuncReturnTypes resolves the concrete types a function's return
// statements produce. Multi-result functions and interface-typed returns are
// unresolved for call-site receiver purposes.
func (ix *Index) traceFuncReturnTypes(shared *traceWalkShared, fn *types.Func, depth int, seen map[types.Object]bool) (map[types.Type]bool, bool) {
	decl, declPkg := ix.funcDecl(fn)
	if decl == nil || decl.Body == nil || declPkg == nil {
		return nil, false
	}
	out := map[types.Type]bool{}
	complete := true
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		rs, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		if len(rs.Results) != 1 {
			complete = false
			return true
		}
		sub, ok := ix.traceExprTypes(shared, declPkg, decl, rs.Results[0], depth+1, seen)
		if !ok {
			complete = false
		}
		for t := range sub {
			out[t] = true
		}
		return true
	})
	if len(out) == 0 {
		return nil, false
	}
	return out, complete
}

func methodSetFuncType(t types.Type, method string) *types.Func {
	if t == nil {
		return nil
	}
	variants := []types.Type{t}
	if p, ok := t.(*types.Pointer); ok {
		variants = append(variants, p.Elem())
	} else {
		variants = append(variants, types.NewPointer(t))
	}
	for _, typ := range variants {
		set := types.NewMethodSet(typ)
		for i := range set.Len() {
			sel := set.At(i)
			if sel.Obj() == nil || sel.Obj().Name() != method {
				continue
			}
			if fn, ok := sel.Obj().(*types.Func); ok {
				return fn
			}
		}
	}
	return nil
}

func firstNonEmptyTrace(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// traceInterfaceMethods reduces an interface to method-name -> signature-key.
// The key is path-qualified so two independently loaded types.Package copies
// of the same source compare equal; types.Identical would treat their named
// types as different objects.
func traceInterfaceMethods(iface *types.Interface) map[string]string {
	if iface == nil {
		return nil
	}
	iface.Complete()
	out := make(map[string]string, iface.NumMethods())
	for i := range iface.NumMethods() {
		m := iface.Method(i)
		out[m.Name()] = traceSignatureKey(m.Type())
	}
	return out
}

func traceTypeSatisfiesInterface(named *types.Named, want map[string]string) bool {
	if len(want) == 0 {
		return false
	}
	for name, key := range want {
		fn := methodSetFunc(named, name)
		if fn == nil || traceSignatureKey(fn.Type()) != key {
			return false
		}
	}
	return true
}

func traceSignatureKey(t types.Type) string {
	sig, ok := t.(*types.Signature)
	if !ok {
		return types.TypeString(t, traceTypeQualifier)
	}
	qual := traceTypeQualifier
	var b strings.Builder
	b.WriteByte('(')
	for i := range sig.Params().Len() {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(types.TypeString(sig.Params().At(i).Type(), qual))
	}
	if sig.Variadic() {
		b.WriteString("...")
	}
	b.WriteString(")->(")
	for i := range sig.Results().Len() {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(types.TypeString(sig.Results().At(i).Type(), qual))
	}
	b.WriteByte(')')
	return b.String()
}

func traceTypeQualifier(p *types.Package) string {
	if p == nil {
		return ""
	}
	return p.Path()
}

// traceConcreteInterfaceImpls enumerates every concrete method a loaded type
// contributes to iface's method set. open=true means the loaded type universe
// is incomplete (dropped product packages, untyped source, generic types that
// declare the method, or an extras-generation change mid-scan).
func (ix *Index) traceConcreteInterfaceImpls(iface *types.Interface, method string) (map[string]traceInterfaceImpl, bool, string) {
	out := map[string]traceInterfaceImpl{}
	open := len(ix.skipped) > 0
	reason := ""
	if open {
		reason = "some product packages did not type-check, so the implementation universe is open"
	}
	gen := ix.extrasGen
	wantMethods := traceInterfaceMethods(iface)
	for _, pkg := range append(ix.allExtras(), ix.pkgs...) {
		if pkg == nil || pkg.Types == nil {
			if pkg != nil && len(pkg.Syntax) > 0 {
				open = true
				reason = firstNonEmptyTrace(reason, fmt.Sprintf("package %s has source but no typed universe", pkg.PkgPath))
			}
			continue
		}
		if pkg.TypesInfo == nil {
			if len(pkg.Syntax) > 0 {
				open = true
				reason = firstNonEmptyTrace(reason, fmt.Sprintf("package %s has source but no type information", pkg.PkgPath))
			}
			continue
		}
		for _, name := range pkg.Types.Scope().Names() {
			tn, ok := pkg.Types.Scope().Lookup(name).(*types.TypeName)
			if !ok || tn.IsAlias() {
				continue
			}
			named, ok := tn.Type().(*types.Named)
			if !ok || named.Underlying() == nil {
				continue
			}
			if _, isIface := named.Underlying().(*types.Interface); isIface {
				continue
			}
			if named.TypeParams().Len() > 0 {
				if namedDeclaresMethod(named, method) {
					open = true
					reason = firstNonEmptyTrace(reason, fmt.Sprintf("generic type %s declares method %s; its instantiations are not enumerated", name, method))
				}
				continue
			}
			if !traceTypeSatisfiesInterface(named, wantMethods) {
				continue
			}
			fn := methodSetFunc(named, method)
			if fn == nil {
				open = true
				reason = firstNonEmptyTrace(reason, fmt.Sprintf("type %s implements the interface but its method %s could not be resolved", name, method))
				continue
			}
			key := fvFuncKey(fn)
			if key == "" {
				continue
			}
			out[key] = traceInterfaceImpl{key: key, typeName: name}
		}
	}
	if ix.extrasGen != gen {
		open = true
		reason = firstNonEmptyTrace(reason, "the retained dependency set changed while enumerating interface implementations")
	}
	return out, open, reason
}

func namedDeclaresMethod(named *types.Named, method string) bool {
	if named == nil {
		return false
	}
	for i := range named.NumMethods() {
		if named.Method(i).Name() == method {
			return true
		}
	}
	return false
}

func methodSetFunc(named *types.Named, method string) *types.Func {
	for _, typ := range []types.Type{named, types.NewPointer(named)} {
		set := types.NewMethodSet(typ)
		for i := range set.Len() {
			sel := set.At(i)
			if sel.Obj() == nil || sel.Obj().Name() != method {
				continue
			}
			if fn, ok := sel.Obj().(*types.Func); ok {
				return fn
			}
		}
	}
	return nil
}

func traceImplKeys(impls map[string]traceInterfaceImpl) []string {
	out := make([]string, 0, len(impls))
	for key := range impls {
		out = append(out, key)
	}
	sort.Strings(out)
	if len(out) > maxTraceCallPathAlternatives {
		out = out[:maxTraceCallPathAlternatives]
	}
	return out
}

// traceResolveFunctionValue resolves a call through a func-typed expression.
// The hop is COMPLETE only when the candidate set is closed and contains
// exactly the target. possible may-call sites are never upgraded.
func (ix *Index) traceResolveFunctionValue(r CallSiteRef, ref domain.SymbolRef) traceCallResolution {
	res := traceCallResolution{kind: "function_value"}
	if r.possible {
		res.detail = "signature-compatible may-call site; its candidate set is not closed"
		return res
	}
	funcs, open := ix.funcCandidates(r.pkg, r.enclosing, r.call.Fun, map[ast.Expr]bool{}, 0)
	seen := map[string]bool{}
	var keys []string
	for _, fn := range funcs {
		key := fvFuncKey(fn)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		keys = append(keys, key)
	}
	extra, exported, writesOpen := ix.tracePackageVarWrites(r)
	open = open || writesOpen
	for _, key := range extra {
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		keys = append(keys, key)
	}
	if exported && (len(keys) > 0 || len(extra) > 0) {
		// An exported package variable can also be written by a module the
		// trace never loaded; the reaching write set is not closed.
		open = true
	}
	sort.Strings(keys)
	if len(keys) > maxTraceCallPathAlternatives {
		keys = keys[:maxTraceCallPathAlternatives]
	}
	res.alternatives = keys
	if open {
		res.detail = "the function-value candidate set is open (an unenumerated assignment or unbounded caller exists)"
		return res
	}
	if len(keys) == 0 {
		res.detail = "no function-value candidate resolved"
		return res
	}
	if len(keys) != 1 || keys[0] != traceFuncKeyForRef(ref) {
		res.detail = fmt.Sprintf("function value has %d candidate target(s) in the loaded closure", len(keys))
		return res
	}
	res.complete = true
	res.detail = "function value uniquely resolved to " + keys[0] + " in the loaded closure"
	return res
}

// tracePackageVarWrites resolves writes to a package-level function variable
// from every loaded function. funcCandidates sees the initializer and local
// assignments only; a write from another function would otherwise be invisible
// and a goroutine dispatch could be promoted to the wrong target.
func (ix *Index) tracePackageVarWrites(r CallSiteRef) (extra []string, exported bool, open bool) {
	if r.pkg == nil || r.pkg.TypesInfo == nil || r.call == nil {
		return nil, false, false
	}
	var obj types.Object
	switch e := ast.Unparen(r.call.Fun).(type) {
	case *ast.Ident:
		obj = r.pkg.TypesInfo.ObjectOf(e)
	case *ast.SelectorExpr:
		if sel, ok := r.pkg.TypesInfo.Selections[e]; ok {
			obj = sel.Obj()
		} else {
			obj = r.pkg.TypesInfo.ObjectOf(e.Sel)
		}
	default:
		return nil, false, false
	}
	v, ok := obj.(*types.Var)
	if !ok || v.IsField() || v.Pkg() == nil || v.Parent() != v.Pkg().Scope() {
		return nil, false, false
	}
	exported = v.Exported()
	match := func(o types.Object) bool {
		vv, ok := o.(*types.Var)
		return ok && vv.Pkg() != nil && vv.Pkg().Path() == v.Pkg().Path() && vv.Name() == v.Name()
	}
	wrote := false
	for _, pkg := range append(ix.allExtras(), ix.pkgs...) {
		if pkg == nil || pkg.TypesInfo == nil {
			continue
		}
		for _, file := range pkg.Syntax {
			var enc *ast.FuncDecl
			ast.Inspect(file, func(n ast.Node) bool {
				if fn, ok := n.(*ast.FuncDecl); ok {
					enc = fn
				}
				as, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for i, lhs := range as.Lhs {
					id, ok := ast.Unparen(lhs).(*ast.Ident)
					if !ok || !match(pkg.TypesInfo.ObjectOf(id)) {
						continue
					}
					wrote = true
					if i >= len(as.Rhs) {
						open = true
						continue
					}
					fs, op := ix.funcCandidates(pkg, enc, as.Rhs[i], map[ast.Expr]bool{}, 0)
					open = open || op
					for _, fn := range fs {
						if key := fvFuncKey(fn); key != "" {
							extra = append(extra, key)
						}
					}
				}
				return true
			})
		}
	}
	if !wrote {
		return nil, exported, false
	}
	return extra, exported, open
}

func traceFuncKeyForRef(ref domain.SymbolRef) string {
	sym := strings.TrimSpace(ref.Symbol)
	sym = strings.TrimPrefix(sym, "(")
	sym = strings.TrimSuffix(sym, ")")
	sym = strings.TrimPrefix(sym, "*")
	return ref.Package + "|" + sym
}

// traceInvocationOf reports whether a call is directly executed by a go or
// defer statement, or lexically inside a chain of function literals where
// every literal has proven invocation evidence.
func traceInvocationOf(enc *ast.FuncDecl, call *ast.CallExpr) traceInvocationContext {
	if enc == nil || enc.Body == nil || call == nil {
		return traceInvocationContext{proven: true}
	}
	chain := enclosingFuncLitChain(enc.Body, call)
	if len(chain) == 0 {
		switch traceStatementKind(enc.Body, call) {
		case "goroutine":
			return traceInvocationContext{kind: "goroutine", proven: true}
		case "deferred":
			return traceInvocationContext{kind: "deferred", proven: true}
		}
		return traceInvocationContext{proven: true}
	}
	parent := enc.Body
	invocation := ""
	for _, lit := range chain {
		kind := funcLitInvocationKind(parent, lit)
		if kind == "" {
			return traceInvocationContext{
				proven: false,
				detail: "inside a function literal whose invocation is not proven by the call expression",
			}
		}
		invocation = kind
		parent = lit.Body
	}
	switch traceStatementKind(chain[len(chain)-1].Body, call) {
	case "goroutine":
		return traceInvocationContext{kind: "goroutine", proven: true}
	case "deferred":
		return traceInvocationContext{kind: "deferred", proven: true}
	}
	switch invocation {
	case "goroutine":
		return traceInvocationContext{kind: "goroutine", proven: true}
	case "deferred":
		return traceInvocationContext{kind: "deferred", proven: true}
	}
	return traceInvocationContext{proven: true}
}

// traceStatementKind reports whether call is the Call of a GoStmt/DeferStmt.
func traceStatementKind(body *ast.BlockStmt, call *ast.CallExpr) string {
	kind := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if kind != "" || n == nil {
			return false
		}
		switch stmt := n.(type) {
		case *ast.GoStmt:
			if stmt.Call == call {
				kind = "goroutine"
				return false
			}
		case *ast.DeferStmt:
			if stmt.Call == call {
				kind = "deferred"
				return false
			}
		}
		return true
	})
	return kind
}

// enclosingFuncLitChain returns every function literal containing call,
// ordered outermost to innermost.
func enclosingFuncLitChain(body *ast.BlockStmt, call *ast.CallExpr) []*ast.FuncLit {
	start, end := call.Pos(), call.End()
	var lits []*ast.FuncLit
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		lit, ok := n.(*ast.FuncLit)
		if !ok {
			return true
		}
		if lit.Pos() <= start && end <= lit.End() {
			lits = append(lits, lit)
		}
		return true
	})
	sort.SliceStable(lits, func(i, j int) bool { return lits[i].Pos() < lits[j].Pos() })
	return lits
}

// funcLitInvocationKind reports "goroutine", "deferred" or "immediate" when
// lit is the callee of a call expression in body, and "" when its invocation
// is not proven there.
func funcLitInvocationKind(body *ast.BlockStmt, lit *ast.FuncLit) string {
	kind := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if kind != "" || n == nil {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		fun := ast.Unparen(call.Fun)
		if fun != lit {
			return true
		}
		switch traceStatementKind(body, call) {
		case "goroutine":
			kind = "goroutine"
		case "deferred":
			kind = "deferred"
		default:
			kind = "immediate"
		}
		return false
	})
	return kind
}

func traceImmediateFuncLitCall(call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	fun := call.Fun
	for {
		paren, ok := fun.(*ast.ParenExpr)
		if !ok {
			break
		}
		fun = paren.X
	}
	_, ok := fun.(*ast.FuncLit)
	return ok
}
