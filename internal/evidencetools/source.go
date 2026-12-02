package evidencetools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
)

// ---- find_symbol ----

type symbolRefArgs struct {
	Package string `json:"package"`
	Symbol  string `json:"symbol"`
}

func (a symbolRefArgs) ref() domain.SymbolRef {
	return domain.SymbolRef{Package: a.Package, Symbol: a.Symbol}
}

func (a symbolRefArgs) valid() error {
	if a.Package == "" || a.Symbol == "" {
		return fmt.Errorf("package and symbol are required")
	}
	return nil
}

type findSymbolData struct {
	Found bool             `json:"found"`
	Site  *domain.CallSite `json:"site,omitempty"`
}

func (s *Session) findSymbol(ctx context.Context, a symbolRefArgs) (*Observation, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	if _, perr := s.probeSnapshot(ctx); perr != nil {
		return nil, perr
	}
	ref := a.ref()
	site, err := s.Source.FindSymbol(ctx, ref)
	sd, lims, serr := s.sourceScope(ctx, ref.Package+"."+ref.Symbol)
	if serr != nil && err == nil {
		err = serr
	}
	if sd != nil {
		sd.CoverageRule = fmt.Sprintf("declaration lookup in package %s (loaded and type-checked)", ref.Package)
	}
	if errors.Is(err, goanalysis.ErrSymbolNotFoundInPackage) {
		return s.ok("find_symbol",
			fmt.Sprintf("%s is not declared in package %s (package loaded, symbol absent)", ref.Symbol, ref.Package),
			fmt.Sprintf("declarations of package %s in the loaded index", ref.Package),
			CompletenessComplete,
			findSymbolData{Found: false}, sd, lims), nil
	}
	if err != nil {
		return nil, err
	}
	return s.ok("find_symbol",
		fmt.Sprintf("%s.%s declared at %s:%d", ref.Package, ref.Symbol, site.File, site.Line),
		fmt.Sprintf("declarations of package %s in the loaded index", ref.Package),
		CompletenessComplete,
		findSymbolData{Found: true, Site: site}, sd, lims), nil
}

// ---- find_references ----

type referencesData struct {
	References []domain.CallSite `json:"references"`
	Count      int               `json:"count"`
}

func (s *Session) findReferences(ctx context.Context, a symbolRefArgs) (*Observation, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	if _, perr := s.probeSnapshot(ctx); perr != nil {
		return nil, perr
	}
	ref := a.ref()
	sites, err := s.Source.SearchSymbol(ctx, ref)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, ref.Package+"."+ref.Symbol)
	if serr != nil {
		return nil, serr
	}
	lims = append(lims,
		"references enumerated in product packages only; dependency-internal and dynamically-dispatched references are out of scope",
		"call sites, value references and field selections are included; this is reference presence, not proof of execution")
	return s.ok("find_references",
		fmt.Sprintf("%d reference(s) to %s.%s in product packages", len(sites), ref.Package, ref.Symbol),
		fmt.Sprintf("product packages of %s (loaded ./... roots)", s.SnapshotRoot),
		CompletenessPartial,
		referencesData{References: sites, Count: len(sites)}, sd, lims), nil
}

// ---- find_callers ----

type callersData struct {
	CallSites []domain.CallSite `json:"call_sites"`
	Count     int               `json:"count"`
}

func (s *Session) findCallers(ctx context.Context, a symbolRefArgs) (*Observation, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	if _, perr := s.probeSnapshot(ctx); perr != nil {
		return nil, perr
	}
	ref := a.ref()
	sites, err := s.Source.FindCallers(ctx, ref)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, ref.Package+"."+ref.Symbol)
	if serr != nil {
		return nil, serr
	}
	lims = append(lims,
		"statically named calls in product packages only: interface-dispatched, function-value, dependency-internal and reflection calls are NOT covered — use find_may_callers / scan_dynamic / find_dep_callers for those")
	return s.ok("find_callers",
		fmt.Sprintf("%d statically-named call site(s) of %s.%s in product packages", len(sites), ref.Package, ref.Symbol),
		fmt.Sprintf("product packages of %s (loaded ./... roots)", s.SnapshotRoot),
		CompletenessPartial,
		callersData{CallSites: sites, Count: len(sites)}, sd, lims), nil
}

// ---- find_may_callers ----

type mayCallersData struct {
	CallSites []goanalysis.MayCallSite `json:"call_sites"`
	Count     int                      `json:"count"`
	// PossibleCount counts sites whose target set is incomplete
	// (signature-compatible may-callers rather than proven callers).
	PossibleCount int `json:"possible_count"`
	// PartialEnumeration is true when extras churn made the scan itself
	// non-closed inside the loaded scope.
	PartialEnumeration bool `json:"partial_enumeration"`
}

func (s *Session) findMayCallers(ctx context.Context, a symbolRefArgs) (*Observation, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	if _, perr := s.probeSnapshot(ctx); perr != nil {
		return nil, perr
	}
	ref := a.ref()
	sites, partial, err := s.Source.MayCallSites(ctx, ref)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, ref.Package+"."+ref.Symbol)
	if serr != nil {
		return nil, serr
	}
	possible := 0
	for _, c := range sites {
		if c.Possible {
			possible++
		}
	}
	lims = append(lims,
		"may-call scan covers direct, interface-dispatch and function-value sites in the loaded scope (product roots + retained dependency extras); unbounded cross-module callers of exported symbols are not enumerable")
	if partial {
		lims = append(lims, "call enumeration inside the loaded scope is incomplete (candidate sets open or extras generation changed mid-scan)")
	}
	c := CompletenessPartial
	if partial {
		c = CompletenessUnknown
	}
	return s.ok("find_may_callers",
		fmt.Sprintf("%d may-call site(s) of %s.%s (%d with unproven targets)", len(sites), ref.Package, ref.Symbol, possible),
		fmt.Sprintf("loaded scope of %s (product roots + retained dependency packages)", s.SnapshotRoot),
		c,
		mayCallersData{CallSites: sites, Count: len(sites), PossibleCount: possible, PartialEnumeration: partial},
		sd, lims), nil
}

// ---- find_dep_callers ----

func (s *Session) findDepCallers(ctx context.Context, a symbolRefArgs) (*Observation, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	if _, perr := s.probeSnapshot(ctx); perr != nil {
		return nil, perr
	}
	ref := a.ref()
	sites, err := s.Source.FindDepCallers(ctx, ref)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, ref.Package+"."+ref.Symbol)
	if serr != nil {
		return nil, serr
	}
	lims = append(lims,
		"call sites inside the subject's own package/module only; callers in other modules and product code are separate scopes (find_callers / find_may_callers)")
	return s.ok("find_dep_callers",
		fmt.Sprintf("%d dependency-internal call site(s) of %s.%s", len(sites), ref.Package, ref.Symbol),
		fmt.Sprintf("module containing package %s (dependency-internal scope)", ref.Package),
		CompletenessPartial,
		callersData{CallSites: sites, Count: len(sites)}, sd, lims), nil
}

// ---- trace_call_path ----

type traceCallPathArgs struct {
	Package       string   `json:"package"`
	Symbol        string   `json:"symbol,omitempty"`
	Symbols       []string `json:"symbols,omitempty"`
	SourcePackage string   `json:"source_package,omitempty"`
	SourceSymbol  string   `json:"source_symbol,omitempty"`
	Entrypoint    string   `json:"entrypoint,omitempty"`
	Root          string   `json:"root,omitempty"`
	MaxDepth      int      `json:"max_depth,omitempty"`
	MaxNodes      int      `json:"max_nodes,omitempty"`
}

func (a traceCallPathArgs) valid() error {
	if strings.TrimSpace(a.Package) == "" {
		return fmt.Errorf("package is required")
	}
	hasSymbol := strings.TrimSpace(a.Symbol) != ""
	hasSymbols := len(a.Symbols) > 0
	if hasSymbol == hasSymbols {
		return fmt.Errorf("exactly one of symbol or symbols is required")
	}
	if hasSymbols {
		if len(a.Symbols) > goanalysis.MaxTraceCallPathTargets {
			return fmt.Errorf("at most %d symbols are accepted per trace", goanalysis.MaxTraceCallPathTargets)
		}
		seen := map[string]bool{}
		for _, symbol := range a.Symbols {
			if strings.TrimSpace(symbol) == "" {
				return fmt.Errorf("symbols must not contain empty symbols")
			}
			if seen[symbol] {
				return fmt.Errorf("symbols contains duplicate %q", symbol)
			}
			seen[symbol] = true
		}
	}
	if (a.SourcePackage == "") != (a.SourceSymbol == "") {
		return fmt.Errorf("source_package and source_symbol must both be set or both omitted")
	}
	if a.SourcePackage != "" && strings.TrimSpace(a.Entrypoint) != "" {
		return fmt.Errorf("source_package/source_symbol and entrypoint are mutually exclusive")
	}
	if a.MaxDepth < 0 || a.MaxNodes < 0 {
		return fmt.Errorf("max_depth and max_nodes must be non-negative")
	}
	return nil
}

func (s *Session) traceCallPath(ctx context.Context, a traceCallPathArgs) (*Observation, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	if len(a.Symbols) == 1 {
		// A one-symbol symbols list is the historical single-target request;
		// keep its data shape and closure semantics byte-compatible.
		a.Symbol = a.Symbols[0]
	}
	if len(a.Symbols) > 1 {
		return s.traceCallPaths(ctx, a)
	}
	if _, perr := s.probeSnapshot(ctx); perr != nil {
		return nil, perr
	}
	census, censusLims := s.traceReleaseCensus(ctx)
	q := goanalysis.TraceCallPathQuery{
		Target:     domain.SymbolRef{Package: a.Package, Symbol: a.Symbol},
		Entrypoint: a.Entrypoint,
		Root:       a.Root,
		MaxDepth:   a.MaxDepth,
		MaxNodes:   a.MaxNodes,
		Release:    census,
	}
	if a.SourcePackage != "" {
		q.Source = &domain.SymbolRef{Package: a.SourcePackage, Symbol: a.SourceSymbol}
	}
	res, err := s.Source.TraceCallPath(ctx, q)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, a.Package+"."+a.Symbol)
	if serr != nil {
		return nil, serr
	}
	lims = append(lims, censusLims...)
	if census != nil && census.Complete {
		sd.ReleaseScopeHash = census.ScopeHash
	}
	lims = append(lims, res.Limitations...)
	sd.CoverageRule = "resolved reverse call path from a product entrypoint to the target, with every edge statically resolved"
	if res.Closure == goanalysis.CallGraphClosureClosed {
		sd.CoverageRule = "closed reverse static caller graph over the loaded product and dependency scope; every traversed hop is resolved"
	}
	if res.Closure == goanalysis.CallGraphClosureClosed && res.ReleaseBound {
		sd.CoverageRule = "closed reverse static caller graph bound to the selected release import census; every traversed hop is resolved"
	}
	sd.Limits = &ScopeLimits{HopBudget: res.MaxDepth, OutputTruncated: res.Truncated && !res.Resolved && res.Closure != goanalysis.CallGraphClosureClosed}
	lims = append(lims,
		"trace_call_path reports a source call chain, not attacker control, runtime configuration, or execution in a shipped binary; a PARTIAL hop is a candidate relationship and never a proven call")

	fact, completeness := traceCallPathFact(a.Package+"."+a.Symbol, res)
	return s.ok("trace_call_path", fact,
		fmt.Sprintf("bounded reverse call graph over product packages of %s, the target's dependency module and retained dependency packages", s.SnapshotRoot),
		completeness, res, sd, lims), nil
}

// traceCallPathFact renders one target's measurement. It is shared by the
// single and batched handlers so a target's fact is identical in either
// request shape and no target inherits another target's outcome.
func traceCallPathFact(target string, res goanalysis.TraceCallPathResult) (string, Completeness) {
	completeness := CompletenessPartial
	fact := ""
	switch {
	case res.Resolved && res.Path != nil:
		completeness = CompletenessComplete
		fact = fmt.Sprintf("COMPLETE call path from product entrypoint %s.%s to %s (%d edge(s))",
			res.Path.Source.Package, res.Path.Source.Symbol, target, len(res.Path.Edges))
	case res.StaticPathAbsent:
		// A closed walk with no resolved path is a complete negative
		// measurement of the loaded static caller graph, never a
		// product-wide safety verdict.
		completeness = CompletenessComplete
		fact = fmt.Sprintf("CLOSED static caller graph: no path from a recognized product entrypoint to %s (%d edge(s) discovered, %d frontier node(s))",
			target, len(res.Edges), len(res.Frontier))
	case res.Path != nil && res.Path.Complete:
		fact = fmt.Sprintf("COMPLETE call chain from %s.%s to %s (%d edge(s)); source is not a recognized product entrypoint",
			res.Path.Source.Package, res.Path.Source.Symbol, target, len(res.Path.Edges))
	case res.Path != nil:
		fact = fmt.Sprintf("PARTIAL call chain from %s.%s to %s (%d edge(s), %d unresolved hop(s))",
			res.Path.Source.Package, res.Path.Source.Symbol, target, len(res.Path.Edges), res.Path.PartialEdges)
	default:
		fact = fmt.Sprintf("no call path from a product entrypoint to %s within the caps (closure %s, %d edge(s) discovered, %d frontier node(s))",
			target, res.Closure, len(res.Edges), len(res.Frontier))
	}
	return fact, completeness
}

// traceCallPathTargetData is one target of a batched trace. It embeds the
// complete per-target result so downstream projections read each subject's
// closure/path/absence independently instead of parsing a shared summary.
type traceCallPathTargetData struct {
	Package      string                          `json:"package"`
	Symbol       string                          `json:"symbol"`
	Fact         string                          `json:"fact,omitempty"`
	Completeness Completeness                    `json:"completeness,omitempty"`
	Error        string                          `json:"error,omitempty"`
	Limitations  []string                        `json:"limitations,omitempty"`
	Result       *goanalysis.TraceCallPathResult `json:"result,omitempty"`
}

type traceCallPathsData struct {
	Package  string                         `json:"package"`
	Symbols  []string                       `json:"symbols"`
	Targets  []traceCallPathTargetData      `json:"targets"`
	Stats    goanalysis.TraceCallPathsStats `json:"stats"`
	MaxDepth int                            `json:"max_depth"`
	MaxNodes int                            `json:"max_nodes"`
}

// traceCallPaths answers a multi-symbol request with one shared graph walk.
// Every target keeps its own result, closure and limitations; the observation
// is a container and must never be read as a single subject's fact.
func (s *Session) traceCallPaths(ctx context.Context, a traceCallPathArgs) (*Observation, error) {
	if _, perr := s.probeSnapshot(ctx); perr != nil {
		return nil, perr
	}
	census, censusLims := s.traceReleaseCensus(ctx)
	targets := make([]domain.SymbolRef, 0, len(a.Symbols))
	for _, symbol := range a.Symbols {
		targets = append(targets, domain.SymbolRef{Package: a.Package, Symbol: symbol})
	}
	q := goanalysis.TraceCallPathsQuery{
		Targets:    targets,
		Entrypoint: a.Entrypoint,
		Root:       a.Root,
		MaxDepth:   a.MaxDepth,
		MaxNodes:   a.MaxNodes,
		Release:    census,
	}
	if a.SourcePackage != "" {
		q.Source = &domain.SymbolRef{Package: a.SourcePackage, Symbol: a.SourceSymbol}
	}
	res, err := s.Source.TraceCallPaths(ctx, q)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, a.Package)
	if serr != nil {
		return nil, serr
	}
	lims = append(lims, censusLims...)
	if census != nil && census.Complete {
		sd.ReleaseScopeHash = census.ScopeHash
	}
	lims = append(lims,
		"this batched trace is a container: every target in data.targets carries its own closure/path/absence and limitations; a fact must never be derived across targets",
		"trace_call_path reports a source call chain, not attacker control, runtime configuration, or execution in a shipped binary; a PARTIAL hop is a candidate relationship and never a proven call")

	data := traceCallPathsData{
		Package:  a.Package,
		Symbols:  append([]string(nil), a.Symbols...),
		Stats:    res.Stats,
		MaxDepth: res.MaxDepth,
		MaxNodes: res.MaxNodes,
	}
	resolved, absent, errored, completeEntries := 0, 0, 0, 0
	for _, target := range res.Targets {
		entry := traceCallPathTargetData{
			Package: target.Target.Package,
			Symbol:  target.Target.Symbol,
		}
		entry.Limitations = append([]string(nil), censusLims...)
		if target.Error != "" {
			errored++
			entry.Error = target.Error
			entry.Completeness = CompletenessUnknown
			entry.Limitations = append(entry.Limitations,
				"target resolution failed; this target contributes no reachability fact: "+target.Error)
			data.Targets = append(data.Targets, entry)
			continue
		}
		result := target.Result
		entry.Fact, entry.Completeness = traceCallPathFact(entry.Package+"."+entry.Symbol, result)
		entry.Result = &result
		entry.Limitations = append(entry.Limitations, result.Limitations...)
		if result.Resolved {
			resolved++
		}
		if result.StaticPathAbsent {
			absent++
		}
		if entry.Completeness == CompletenessComplete {
			completeEntries++
		}
		data.Targets = append(data.Targets, entry)
	}
	completeness := CompletenessPartial
	switch {
	case len(data.Targets) > 0 && completeEntries == len(data.Targets):
		completeness = CompletenessComplete
	case completeEntries == 0:
		completeness = CompletenessUnknown
	}
	truncated := false
	for _, entry := range data.Targets {
		if entry.Result != nil && entry.Result.Truncated && !entry.Result.Resolved &&
			entry.Result.Closure != goanalysis.CallGraphClosureClosed {
			truncated = true
		}
	}
	sd.CoverageRule = "per-target reverse static caller measurements over one shared loaded release scope; each target carries its own closure and path/absence"
	if len(data.Targets) > 0 && completeEntries == len(data.Targets) {
		sd.CoverageRule = "per-target closed reverse static caller measurements over one shared loaded release scope; each target carries its own resolved path or scoped absence"
	}
	sd.Limits = &ScopeLimits{HopBudget: res.MaxDepth, OutputTruncated: truncated}
	if sd.Extra == nil {
		sd.Extra = map[string]string{}
	}
	sd.Extra["batch_package"] = a.Package
	sd.Extra["batch_symbols"] = strings.Join(a.Symbols, ",")
	sd.Extra["batch_graph_walks"] = fmt.Sprint(res.Stats.GraphWalks)

	fact := fmt.Sprintf("batched reverse trace for %d symbol(s) in %s: %d resolved complete path(s), %d closed static absence(s), %d unresolved or errored; one shared caller walk (%d expansion(s), %d reused, %d batched scan(s))",
		len(data.Targets), a.Package, resolved, absent, len(data.Targets)-resolved-absent,
		res.Stats.Expansions, res.Stats.ReusedExpansions, res.Stats.BatchedCallerScans)
	if errored > 0 {
		lims = append(lims, fmt.Sprintf("%d target(s) failed to resolve; their entries carry explicit errors and no fact", errored))
	}
	lims = append(lims, res.Limitations...)
	return s.ok("trace_call_path", fact,
		fmt.Sprintf("shared reverse call graph over product packages of %s, the targets' dependency scope and retained dependency packages", s.SnapshotRoot),
		completeness, data, sd, lims), nil
}

// ---- find_entrypoints ----

type entrypointsData struct {
	Entrypoints []domain.Entrypoint `json:"entrypoints"`
	Count       int                 `json:"count"`
}

func (s *Session) findEntrypoints(ctx context.Context) (*Observation, error) {
	if _, perr := s.probeSnapshot(ctx); perr != nil {
		return nil, perr
	}
	eps, err := s.Source.FindEntrypoints(ctx)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, "")
	if serr != nil {
		return nil, serr
	}
	lims = append(lims,
		"entrypoint recognition covers main/init functions, exported symbols and net/http handlers; other transports (gRPC, message queues, CLI) are not enumerated by this scan")
	return s.ok("find_entrypoints",
		fmt.Sprintf("%d entrypoint(s) recognized in product packages", len(eps)),
		fmt.Sprintf("product packages of %s", s.SnapshotRoot),
		CompletenessPartial,
		entrypointsData{Entrypoints: eps, Count: len(eps)}, sd, lims), nil
}

// ---- find_listeners ----

type listenerSitesData struct {
	Sites []domain.ExposureFact `json:"sites"`
	Count int                   `json:"count"`
}

// findListeners enumerates every product-side network listener/server launch
// as a typed call site. It is a census input: the caller still has to inspect
// each launch path's guard/default/override evidence before a negative.
func (s *Session) findListeners(ctx context.Context) (*Observation, error) {
	if _, perr := s.probeSnapshot(ctx); perr != nil {
		return nil, perr
	}
	sites, err := s.Source.ListenSites(ctx)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, "")
	if serr != nil {
		return nil, serr
	}
	completeness := CompletenessComplete
	if len(sd.SkippedPackages) > 0 {
		completeness = CompletenessPartial
	}
	lims = append(lims,
		"listener census covers loaded product packages only; dynamic or external server processes are outside this static census",
		"a listener call site is not proof of deployment exposure or of an enabled configuration")
	return s.ok("find_listeners",
		fmt.Sprintf("%d product listener/server launch site(s) found", len(sites)),
		fmt.Sprintf("loaded product packages of %s", s.SnapshotRoot),
		completeness,
		listenerSitesData{Sites: sites, Count: len(sites)}, sd, lims), nil
}

// ---- read_function ----

type readFunctionArgs struct {
	File     string `json:"file"`
	Function string `json:"function,omitempty"`
}

type sourceData struct {
	File   string `json:"file"`
	Source string `json:"source"`
	Start  int    `json:"start,omitempty"`
	End    int    `json:"end,omitempty"`
	Func   string `json:"function,omitempty"`
	SHA256 string `json:"sha256"`
}

func (s *Session) readFunction(ctx context.Context, a readFunctionArgs) (*Observation, error) {
	if a.File == "" {
		return nil, fmt.Errorf("file is required")
	}
	src, err := s.Source.ReadFunction(ctx, a.File, a.Function)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, a.Function)
	if serr != nil {
		return nil, serr
	}
	data := sourceData{File: a.File, Func: a.Function, Source: src, SHA256: sha256Of([]byte(src))}
	return s.ok("read_function",
		fmt.Sprintf("source of %s in %s (%d bytes)", a.Function, a.File, len(src)),
		fmt.Sprintf("function %s in file %s of the snapshot", a.Function, a.File),
		CompletenessComplete, data, sd, lims), nil
}

// ---- read_source ----

type readSourceArgs struct {
	File  string `json:"file"`
	Start int    `json:"start,omitempty"`
	End   int    `json:"end,omitempty"`
}

func (s *Session) readSource(ctx context.Context, a readSourceArgs) (*Observation, error) {
	if a.File == "" {
		return nil, fmt.Errorf("file is required")
	}
	if a.Start < 0 || a.End < 0 || (a.End > 0 && a.Start > a.End) {
		return nil, fmt.Errorf("invalid line range [%d, %d]", a.Start, a.End)
	}
	src, err := s.Source.ReadSource(ctx, a.File, a.Start, a.End)
	if err != nil {
		return nil, err
	}
	data := sourceData{File: a.File, Source: src, Start: a.Start, End: a.End, SHA256: sha256Of([]byte(src))}
	return s.ok("read_source",
		fmt.Sprintf("%d bytes read from %s lines [%d,%d]", len(src), a.File, a.Start, a.End),
		fmt.Sprintf("file %s lines [%d,%d] under snapshot root / module cache", a.File, a.Start, a.End),
		CompletenessComplete, data,
		&ScopeDetails{
			SnapshotHash: s.SnapshotHash,
			Subject:      a.File,
			CoverageRule: fmt.Sprintf("verbatim bytes of the requested line range of %s", a.File),
		}, nil), nil
}

// ---- search_source ----

type searchSourceArgs struct {
	Pattern string `json:"pattern"`
}

type searchSourceData struct {
	Matches   []string `json:"matches"`
	Count     int      `json:"count"`
	Truncated bool     `json:"truncated"`
}

func (s *Session) searchSource(ctx context.Context, a searchSourceArgs) (*Observation, error) {
	if strings.TrimSpace(a.Pattern) == "" {
		return nil, fmt.Errorf("pattern is required")
	}
	matches, err := s.Source.SearchSource(ctx, a.Pattern)
	if err != nil {
		return nil, err
	}
	sd, lims, serr := s.sourceScope(ctx, a.Pattern)
	if serr != nil {
		return nil, serr
	}
	truncated := len(matches) >= goanalysis.MaxSearchMatches
	lims = append(lims,
		fmt.Sprintf("lexical regex search over loaded Go source files; result capped at %d matches; files that fail to read are skipped silently by the backend", goanalysis.MaxSearchMatches))
	if truncated {
		lims = append(lims, "result list hit the match cap — further matches exist but are not shown")
	}
	sd.Limits = &ScopeLimits{MaxMatches: goanalysis.MaxSearchMatches, Truncated: truncated}
	return s.ok("search_source",
		fmt.Sprintf("%d match(es) for %q in loaded Go sources%s", len(matches), a.Pattern, map[bool]string{true: " (truncated at cap)", false: ""}[truncated]),
		fmt.Sprintf("loaded Go files of %s (product roots + loaded dependency packages)", s.SnapshotRoot),
		CompletenessPartial,
		searchSourceData{Matches: matches, Count: len(matches), Truncated: truncated}, sd, lims), nil
}
