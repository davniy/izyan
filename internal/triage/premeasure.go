package triage

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

const (
	// preMeasureMaxPackages bounds the advisory packages measured up front.
	preMeasureMaxPackages = 4
	// preMeasureMaxImports bounds the import paths measured per package.
	preMeasureMaxImports = 6
	// preMeasureMaxSymbols bounds the symbols measured per package.
	preMeasureMaxSymbols = 10
	// preMeasureMaxFixChecks bounds the fixed-release comparisons seeded when
	// an installed module classifies as affected.
	preMeasureMaxFixChecks = 4
	// preMeasureMaxObservations bounds the whole seed list so the prompt and
	// the verification map stay small.
	preMeasureMaxObservations = 40
	// preMeasureWorkers is the largest number of scans in flight at once.
	preMeasureWorkers = 4
)

// preMeasurePackage is one advisory package with the caps already applied and
// the module that provides it resolved as far as the snapshot allows.
type preMeasurePackage struct {
	modulePath    string
	inGraph       bool
	resolved      bool
	version       string
	versionStatus VersionStatus
	imports       []string
	symbols       []string
}

// preMeasureSpec is one planned scan. Identifiers are assigned only after the
// scans finish, so the seed ids follow build order, not completion order.
type preMeasureSpec struct {
	kind ObservationKind
	args map[string]any
	// readMeta is the presentation context of a seeded reaching read. It is
	// attached to the observation only when the read succeeds.
	readMeta *reachingReadMeta
}

// preMeasureResult is one finished scan; done is false when the context
// stopped the scan before it produced a measurement.
type preMeasureResult struct {
	obs  Observation
	done bool
}

// PreMeasure runs the deterministic first pass an analyst would run: in always
// mode the govulncheck scan (the authoritative call-graph measurement, one per
// case), then for every Go affected package the advisory names the installed
// module, the first-party and whole-snapshot occurrences of each import path,
// and the declarations and callers of each listed symbol. The lexical pass runs
// in every mode; only always pays for the scan here. Results are ordinary
// observations with canonical text and hash, so the model can cite them and the
// verifier can replay them.
func PreMeasure(ctx context.Context, env Env, adv *Advisory, gv GovulncheckConfig, log func(format string, args ...any)) ([]Observation, *GovulncheckScan) {
	if adv == nil {
		return nil, nil
	}
	var scan *GovulncheckScan
	if gv.Mode.effective() == GovulncheckModeAlways {
		scan = RunGovulncheck(ctx, env, gv, GovulncheckDeciding, log)
	}
	out := make([]Observation, 0, 1+preMeasureMaxObservations)
	if scan != nil {
		out = append(out, govulncheckObservation("pre-1", adv, scan))
	}
	packages := preMeasurePackages(env, adv)
	var prerequisites []string
	var controls []string
	var reaching []preMeasureSpec
	var generated []string
	if len(adv.GoPackages()) > 0 {
		prerequisites = advisoryPrerequisiteTokens(adv)
		controls = advisoryControlTokens(adv)
		if sites, err := reachingSites(ctx, env, adv); err != nil {
			if ctx.Err() == nil && log != nil {
				log("triage: pre-measure reaching sites: %v", err)
			}
		} else {
			reaching = reachingReadSpecs(sites)
		}
		if advisoryNeedsGenerated(adv) {
			if edges, err := vendoredAdvisoryEdges(ctx, env, adv); err != nil {
				if ctx.Err() == nil && log != nil {
					log("triage: pre-measure generated dependencies: %v", err)
				}
			} else if deps, err := generatedDependencies(ctx, env, edges); err != nil {
				if ctx.Err() == nil && log != nil {
					log("triage: pre-measure generated dependencies: %v", err)
				}
			} else {
				generated = deps
			}
		}
	}
	specs := preMeasureSpecs(packages, advisoryHasStdlibEntry(adv), prerequisites, controls, reaching, generated)
	if limit := preMeasureMaxObservations - len(out); len(specs) > limit {
		specs = specs[:limit]
	}
	if len(specs) == 0 {
		return out, scan
	}

	results := runPreMeasureSpecs(ctx, env, specs)

	for i := range results {
		if !results[i].done {
			continue
		}
		obs := results[i].obs
		obs.ID = fmt.Sprintf("pre-%d", len(out)+1)
		out = append(out, obs)
		if obs.Error != "" && log != nil {
			log("triage: pre-measure %s %v: %s", obs.Kind, obs.Args, obs.Error)
		}
	}
	return out, scan
}

// runPreMeasureSpecs executes the planned scans with the fixed worker pool.
// Identifiers are assigned by the caller in plan order, not completion order.
// A read's presentation metadata is attached only when the read produced a
// measurement: an error or a cancelled scan is never argument evidence.
func runPreMeasureSpecs(ctx context.Context, env Env, specs []preMeasureSpec) []preMeasureResult {
	results := make([]preMeasureResult, len(specs))
	if len(specs) == 0 {
		return results
	}
	jobs := make(chan int, len(specs))
	for i := range specs {
		jobs <- i
	}
	close(jobs)

	workers := preMeasureWorkers
	if len(specs) < workers {
		workers = len(specs)
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				spec := specs[i]
				obs := Observation{Kind: spec.kind, Args: spec.args}
				focus := spec.readMeta.readFocus()
				result, hash, err := executeObservation(ctx, env, spec.kind, spec.args, focus)
				if err != nil {
					// A context that ended mid-scan did not measure anything;
					// only a completed scan (with a real error) is observable.
					if ctx.Err() != nil {
						continue
					}
					obs.Error = err.Error()
				} else {
					obs.Result = result
					obs.Hash = hash
					obs.Focus = focus
					obs.readMeta = spec.readMeta
				}
				results[i] = preMeasureResult{obs: obs, done: true}
			}
		}()
	}
	wg.Wait()
	return results
}

// advisoryGoPackagePaths lists the Go package paths the advisory names, sorted
// and deduplicated: the arguments of the govulncheck observation.
func advisoryGoPackagePaths(adv *Advisory) []string {
	set := map[string]bool{}
	for _, p := range adv.GoPackages() {
		pkg := strings.TrimSpace(p.Package)
		if pkg != "" {
			set[pkg] = true
		}
	}
	out := make([]string, 0, len(set))
	for pkg := range set {
		out = append(out, pkg)
	}
	sort.Strings(out)
	return out
}

// preMeasurePackages applies the per-advisory caps and resolves each package's
// module through the graph and the readable dependency sources.
func preMeasurePackages(env Env, adv *Advisory) []preMeasurePackage {
	graph, graphErr := LoadModuleGraph(env.Repo)
	var out []preMeasurePackage
	for _, p := range adv.GoPackages() {
		if len(out) >= preMeasureMaxPackages {
			break
		}
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" {
			continue
		}
		var plan preMeasurePackage
		if graphErr == nil && graph != nil {
			if m, ok := moduleForPackage(graph, pkg); ok && m.Path != "" {
				plan.modulePath = m.Path
				plan.inGraph = true
				plan.version = m.Version
			}
		}
		if plan.modulePath == "" {
			if mod, ok := sourceModuleForPackage(env.Sources, pkg); ok {
				plan.modulePath = mod
				if env.Sources != nil {
					plan.version = strings.TrimSpace(env.Sources.Versions[mod])
				}
			}
		}
		if plan.modulePath != "" {
			if _, _, ok := env.Sources.Resolve(plan.modulePath); ok {
				plan.resolved = true
			}
		}
		if plan.modulePath != "" && plan.version != "" {
			plan.versionStatus = moduleVersionStatus(adv, graph, plan.modulePath, plan.version)
		}
		for _, ip := range p.ImportPaths {
			if ip = strings.TrimSpace(ip); ip == "" {
				continue
			}
			plan.imports = append(plan.imports, ip)
			if len(plan.imports) >= preMeasureMaxImports {
				break
			}
		}
		for _, sym := range p.Symbols {
			if sym = strings.TrimSpace(sym); sym == "" {
				continue
			}
			plan.symbols = append(plan.symbols, sym)
			if len(plan.symbols) >= preMeasureMaxSymbols {
				break
			}
		}
		out = append(out, plan)
	}
	return out
}

// preMeasureSpecs orders the stdlib toolchain fact, then the plan modules,
// then the advisory-named prerequisites, then the control searches, then the
// reaching-site reads, then the generated-code measurements, then import
// paths, then symbols, so the most decisive facts survive the observation cap.
// The prerequisite and control searches follow the first modules observation;
// when no module observation exists they open the lexical work. A search seed
// is added once per subject and scope.
func preMeasureSpecs(packages []preMeasurePackage, hasStdlib bool, prerequisites, controls []string, reaching []preMeasureSpec, generated []string) []preMeasureSpec {
	var specs []preMeasureSpec
	add := func(kind ObservationKind, args map[string]any) bool {
		if len(specs) >= preMeasureMaxObservations {
			return false
		}
		specs = append(specs, preMeasureSpec{kind: kind, args: args})
		return true
	}
	// The standard library's version fact is the snapshot's measured
	// toolchain, not a selected module. Seed it once at the head of lexical
	// work so the observation cap can never drop it; the eager govulncheck
	// observation remains earlier in the whole seed list.
	if hasStdlib {
		add(KindToolchain, map[string]any{})
	}
	searchSeen := map[string]bool{}
	addSearch := func(subject string, scope Scope) bool {
		key := subject + "\x00" + string(scope)
		if searchSeen[key] {
			return true
		}
		if !add(KindSearch, map[string]any{"subject": subject, "scope": string(scope)}) {
			return false
		}
		searchSeen[key] = true
		return true
	}
	scopeFor := func(p preMeasurePackage) Scope {
		if p.resolved {
			return Scope(moduleScopePrefix + p.modulePath)
		}
		return ScopeVendor
	}
	prerequisitesAdded := false
	addPrerequisites := func() {
		if prerequisitesAdded {
			return
		}
		prerequisitesAdded = true
		for _, token := range prerequisites {
			addSearch(token, ScopeFirstParty)
			addSearch(token, ScopeAllGo)
		}
		// Control identifiers are prose, not structured advisory data: one
		// first-party search is enough to nominate a question.
		for _, token := range controls {
			addSearch(token, ScopeFirstParty)
		}
	}

	comparisons := 0
	modulesAdded := false
	fixChecked := map[string]bool{}
	releaseChecked := map[string]bool{}
	for _, p := range packages {
		if !p.inGraph {
			continue
		}
		add(KindModules, map[string]any{"path": p.modulePath})
		if !modulesAdded {
			modulesAdded = true
			addPrerequisites()
		}
		if comparisons >= preMeasureMaxFixChecks {
			continue
		}
		switch p.versionStatus {
		case VersionNotAffected:
			// The vendor/release comparison is the code half of the
			// "release not affected" form; it is seeded even when the
			// published copy is unavailable, so the model sees why.
			if releaseChecked[p.modulePath] {
				continue
			}
			if add(KindReleaseCheck, map[string]any{"module": p.modulePath}) {
				releaseChecked[p.modulePath] = true
				comparisons++
			}
		case VersionAffected:
			if fixChecked[p.modulePath] {
				continue
			}
			if add(KindFixCheck, map[string]any{"module": p.modulePath}) {
				fixChecked[p.modulePath] = true
				comparisons++
			}
		}
	}
	if !modulesAdded {
		addPrerequisites()
	}
	for _, spec := range reaching {
		if len(specs) >= preMeasureMaxObservations {
			break
		}
		// Keep the planned metadata: a reaching read carries its call line and
		// traced argument headers from here to the prompt.
		specs = append(specs, spec)
	}
	generatedSeen := map[string]bool{}
	for _, dependency := range generated {
		if dependency == "" || generatedSeen[dependency] {
			continue
		}
		generatedSeen[dependency] = true
		if !add(KindGenerated, map[string]any{"dependency": dependency}) {
			break
		}
		// The paired first-party occurrence of the wrapper package.
		addSearch(dependency, ScopeFirstParty)
	}
	for _, p := range packages {
		for _, ip := range p.imports {
			addSearch(ip, ScopeFirstParty)
			addSearch(ip, ScopeAllGo)
			// Third-party references live in the vendor tree; without this
			// scan a first-party import absence looks like unreachability.
			addSearch(ip, ScopeVendor)
		}
	}
	for _, p := range packages {
		scope := scopeFor(p)
		for _, sym := range p.symbols {
			add(KindSymbols, map[string]any{"subject": sym, "scope": string(scope)})
			name := lastSegment(sym, ".")
			add(KindSearch, map[string]any{"subject": name + "(", "scope": string(scope)})
			add(KindSearch, map[string]any{"subject": name + "(", "scope": string(ScopeAllGo)})
			add(KindSearch, map[string]any{"subject": name, "scope": string(ScopeFirstParty)})
			add(KindSearch, map[string]any{"subject": name, "scope": string(scope)})
		}
	}
	return specs
}
