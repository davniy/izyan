package triage

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// VerifyClaims replays every observation a claim cites and then evaluates the
// claim's predicate itself. A claim can only become VERIFIED through
// CheckClaim; a failed replay makes it UNVERIFIED, never REFUTED. A claim also
// needs at least one cited observation that actually measured its subject:
// evidence for some other fact never supports this claim.
//
// It is safe for concurrent use: every call builds its own declaration binder
// and memo maps, CheckClaim keeps no package-level cache, and the shared Env,
// Advisory and ModuleSources values are read-only. Callers must not mutate the
// observations map while a verification reads it.
func VerifyClaims(ctx context.Context, env Env, claims []Claim, obs map[string]Observation) []Claim {
	// The binder runs in this replay; the claims it stamps may trust that
	// measurement. A direct CheckClaim caller leaves the flag false.
	env.binderTrusted = true
	binder := &declarationBinder{env: env, memo: map[string]binderBinding{}, pkgMemo: map[string]binderBinding{}}
	out := make([]Claim, 0, len(claims))
	for _, claim := range claims {
		c := claim
		c.Status = StatusUnverified
		c.Reason = ""
		// The version annotations are measurements, not model input: clear
		// them before any early return so a forged value never survives.
		c.VersionStatus = ""
		c.ReplacedBy = ""
		// Bound is a measurement of this replay. The final answer's JSON tag
		// ignores a model value, and clearing here also protects direct
		// callers: binder.bind must never trust a pre-set flag.
		c.Bound = false
		// Gate classifications are measurements of this replay too; the
		// category-aware verifier sets them after CheckClaim has run.
		clearDerivedClaimAnnotations(&c)
		// Graph coverage is also a measurement of this replay. gate.go's
		// annotation clear does not know these fields, so clear them here
		// before any early return.
		c.graphEntries = nil
		c.graphRecord = ""
		c.graphPackage = ""
		c.graphModule = ""
		c.fixedCodeComplete = false
		c.boundPackage = ""
		c.boundDeclaration = ""
		c.OwnerModule = ""
		// A quoted subject is the source spelling of the same path or
		// identifier. Normalise it before the citation gate and the predicate,
		// so either spelling cites the same observation and an imported path
		// is never mistaken for an absent one.
		switch c.Check {
		case CheckAbsence, CheckOccurrence, CheckSymbolAbsent, CheckSymbolPresent:
			c.Subject = normalizeSubject(c.Subject)
		}
		// No measured scan is a property of the case, not a failed citation:
		// the graph claim is UNVERIFIED for the reason the model and the report
		// both need, before the generic replay/support errors can mask it.
		if (c.Check == CheckGovulncheckReachable || c.Check == CheckGovulncheckUnreachable) &&
			env.GovulncheckScan == nil && govulncheckAdvisoryID(env.Advisory, strings.TrimSpace(c.Subject)) {
			c.Reason = govulncheckUnavailableReason
			out = append(out, c)
			continue
		}
		if !citedObservationsReplay(ctx, env, c.Observations, obs) {
			c.Status = StatusUnverified
			c.Reason = "observation does not replay"
			out = append(out, c)
			continue
		}
		if !citedObservationSupports(env, c, obs) {
			// The cited observations replay but measure another fact. The
			// claim may be re-cited to one that supports it and replays; the
			// status still comes from CheckClaim, never from the citation.
			id := replayingSupportID(ctx, env, c, obs)
			if id == "" {
				c.Status = StatusUnverified
				c.Reason = "no cited observation supports this check"
				out = append(out, c)
				continue
			}
			c.Observations = []string{id}
		}
		binder.bind(ctx, &c)
		status, reason := CheckClaim(ctx, env, &c)
		if status == StatusVerified {
			if guard, why := thirdPartyReachabilityRefutation(ctx, env, &c); guard != StatusVerified {
				status = guard
				reason = why
			}
		}
		switch status {
		case StatusVerified, StatusRefuted, StatusUnverified:
			c.Status = status
		default:
			c.Status = StatusUnverified
		}
		c.Reason = reason
		out = append(out, c)
	}
	return out
}

// verifyClaimsAtEntry re-verifies claims against one concrete advisory entry.
// The target restricts eligible witnesses; a predicate that measures another
// entry never inherits the target index. It is used for runtime-synthesized
// release obligations, where one shared observation may support several
// entry-local claims that each need their own obligation and claim id.
func verifyClaimsAtEntry(ctx context.Context, env Env, claims []Claim, obs map[string]Observation, entry int) []Claim {
	scoped := env
	scoped.entryScoped = true
	scoped.entryTarget = entry
	verified := VerifyClaims(ctx, scoped, claims, obs)
	for i := range verified {
		c := &verified[i]
		if c.Status != StatusVerified || !entryBoundCheck(c.Check) {
			continue
		}
		if c.Entry != entry {
			c.Status = StatusUnverified
			c.Reason = entryVerificationReason(scoped)
			c.Entry = noAdvisoryEntry
		}
	}
	return verified
}

// entryBoundCheck reports whether a check's predicate is a fact about one
// advisory entry and therefore needs an entry stamp to carry a form.
func entryBoundCheck(check CheckKind) bool {
	switch check {
	case CheckAbsence, CheckSymbolAbsent, CheckOccurrence, CheckSymbolPresent,
		CheckSymbolLive, CheckSymbolNotLive, CheckModuleVersion, CheckTransitiveImport,
		CheckFixedCodePresent, CheckReleaseCodeMatches, CheckGeneratedCode,
		CheckPreconditionNotUsed,
		CheckGovulncheckReachable, CheckGovulncheckUnreachable:
		return true
	}
	return false
}

// bindTransitiveUseEntries resolves the wrapper-use half of the transitive
// form after every explicit and synthesized transitive edge is available: a
// first-party occurrence of dependency D inherits every entry a verified
// transitive_import of that exact D measured. A transitive claim may import
// paths owned by several entries, so the occurrence is bound to all of them.
// Conflicting edges leave the occurrence unbound rather than choosing one.
func bindTransitiveUseEntries(claims []Claim) {
	type edgeOwner struct {
		entries []int
		owner   string
	}
	edges := map[string]edgeOwner{}
	conflict := map[string]bool{}
	for _, c := range claims {
		if c.Status != StatusVerified || c.Check != CheckTransitiveImport {
			continue
		}
		subject := strings.TrimSpace(c.Subject)
		if subject == "" {
			continue
		}
		entries := append([]int(nil), claimEntryOwners(c)...)
		slices.Sort(entries)
		if len(entries) == 0 {
			continue
		}
		next := edgeOwner{entries: entries, owner: strings.TrimSpace(c.OwnerModule)}
		if existing, ok := edges[subject]; ok && (!slices.Equal(existing.entries, next.entries) || existing.owner != next.owner) {
			conflict[subject] = true
			continue
		}
		edges[subject] = next
	}
	for i := range claims {
		c := &claims[i]
		if c.Status != StatusVerified || c.Check != CheckOccurrence || c.Scope != ScopeFirstParty {
			continue
		}
		subject := strings.TrimSpace(c.Subject)
		edge, ok := edges[subject]
		if !ok || conflict[subject] {
			continue
		}
		if c.Entry == noAdvisoryEntry {
			if len(edge.entries) == 1 {
				c.Entry = edge.entries[0]
			} else {
				c.entryOwners = append(c.entryOwners[:0], edge.entries...)
			}
			c.OwnerModule = edge.owner
			continue
		}
		if !containsEntry(edge.entries, c.Entry) {
			// A wrapper edge for the same subject must not overwrite a
			// different measured owner: keep the conflict visible.
			c.Entry = noAdvisoryEntry
			continue
		}
		if len(edge.entries) > 1 {
			// The dependency's source imports paths owned by every one of
			// these entries; the use inherits that full binding.
			c.Entry = noAdvisoryEntry
			c.entryOwners = append(c.entryOwners[:0], edge.entries...)
			c.OwnerModule = edge.owner
			continue
		}
		if owner := strings.TrimSpace(c.OwnerModule); owner == "" {
			c.OwnerModule = edge.owner
		} else if edge.owner != "" && owner != edge.owner {
			c.Entry = noAdvisoryEntry
		}
	}
}

func citedObservationsReplay(ctx context.Context, env Env, ids []string, obs map[string]Observation) bool {
	for _, id := range ids {
		o, ok := obs[id]
		if !ok {
			return false
		}
		canonical, err := ReplayObservation(ctx, env, o)
		if err != nil {
			return false
		}
		if obsHashText(canonical) != o.Hash {
			return false
		}
	}
	return true
}

// replayingSupportID returns the lowest-id observation that measures the claim
// and replays to its recorded hash. A candidate that fails replay is skipped;
// an original citation that fails replay is rejected before this is reached,
// so recovery never hides a broken citation.
func replayingSupportID(ctx context.Context, env Env, c Claim, obs map[string]Observation) string {
	best := ""
	for id, o := range obs {
		if o.Error != "" || !observationSupportsAdvisory(env, c, o) {
			continue
		}
		if best != "" && !observationIDLess(id, best) {
			continue
		}
		canonical, err := ReplayObservation(ctx, env, o)
		if err != nil || obsHashText(canonical) != o.Hash {
			continue
		}
		best = id
	}
	return best
}

// citedObservationSupports reports whether one cited, replayed observation
// measured the fact the claim re-states.
func citedObservationSupports(env Env, c Claim, obs map[string]Observation) bool {
	for _, id := range c.Observations {
		o, ok := obs[id]
		if !ok {
			continue
		}
		if observationSupportsAdvisory(env, c, o) {
			return true
		}
	}
	return false
}

// observationSupports is the advisory-free support check used by the evidence
// repair pass, which has no Env at hand. Transitive-import support through an
// advisory import path is only visible to the verifier, which passes Env.
func observationSupports(c Claim, o Observation) bool {
	return observationSupportsAdvisory(Env{}, c, o)
}

func observationSupportsAdvisory(env Env, c Claim, o Observation) bool {
	switch c.Check {
	case CheckAbsence, CheckOccurrence:
		return o.Kind == KindSearch &&
			observationSubjectMatches(o, c.Subject) &&
			obsStringArg(o.Args, "scope") == string(c.Scope)
	case CheckSymbolAbsent, CheckSymbolPresent:
		return o.Kind == KindSymbols &&
			observationSubjectMatches(o, c.Subject) &&
			obsStringArg(o.Args, "scope") == string(c.Scope)
	case CheckSymbolLive, CheckSymbolNotLive:
		return o.Kind == KindSearch &&
			obsStringArg(o.Args, "subject") == lastSegment(c.Subject, ".")+"(" &&
			obsStringArg(o.Args, "scope") == string(c.Scope)
	case CheckTransitiveImport:
		if o.Kind != KindSearch {
			return false
		}
		subject := obsStringArg(o.Args, "subject")
		if subject == strings.TrimSpace(c.Subject) {
			return true
		}
		return obsStringArg(o.Args, "scope") == string(ScopeVendor) &&
			advisoryImportPaths(env.Advisory)[subject]
	case CheckFixedCodePresent:
		return o.Kind == KindFixCheck &&
			strings.TrimSpace(obsStringArg(o.Args, "module")) == strings.TrimSpace(c.Subject)
	case CheckReleaseCodeMatches:
		return o.Kind == KindReleaseCheck &&
			strings.TrimSpace(obsStringArg(o.Args, "module")) == strings.TrimSpace(c.Subject)
	case CheckGeneratedCode:
		return o.Kind == KindGenerated &&
			strings.TrimSpace(obsStringArg(o.Args, "dependency")) == strings.TrimSpace(c.Subject)
	case CheckGovulncheckReachable, CheckGovulncheckUnreachable:
		return o.Kind == KindGovulncheck &&
			govulncheckResultHasLevel(o.Result, strings.TrimSpace(c.Subject))
	case CheckModuleVersion:
		if strings.TrimSpace(c.Subject) == stdlibPackage {
			// The standard library has no selected module: only the measured
			// toolchain observation supports its version fact, and it takes
			// no arguments.
			return o.Kind == KindToolchain && len(o.Args) == 0
		}
		return o.Kind == KindModules && obsStringArg(o.Args, "path") == c.Subject
	case CheckQuote:
		if o.Kind != KindRead {
			return false
		}
		path := obsStringArg(o.Args, "path")
		module := obsStringArg(o.Args, "module")
		subject := path
		if module != "" {
			subject = module + "/" + path
		}
		return subject == c.Subject && strings.Contains(o.Result, c.Quote)
	case CheckPreconditionNotUsed:
		// The quote and the binding are runtime-owned; the model's citation
		// proves it measured the token the advisory names. A literal search
		// for the exact spelling or the callable name, or a declaration
		// lookup of the callable in a dependency source, is that measurement.
		subject := normalizeSubject(c.Subject)
		name := lastSegment(subject, ".")
		switch o.Kind {
		case KindSearch:
			got := normalizeSubject(obsStringArg(o.Args, "subject"))
			if got == subject {
				return true
			}
			return got == name || got == name+"("
		case KindSymbols:
			got := normalizeSubject(obsStringArg(o.Args, "subject"))
			if got != subject && got != name {
				return false
			}
			scope := Scope(obsStringArg(o.Args, "scope"))
			return scope == ScopeVendor || scope == ScopeAllGo || dependencySourceScope(scope)
		}
		return false
	default:
		return false
	}
}

// observationSubjectMatches accepts the exact subject or its single
// equivalent spelling, the subject wrapped in double quotes. Only the search
// and symbols branches use it; kind, scope and every other check stay exact.
func observationSubjectMatches(o Observation, subject string) bool {
	got := obsStringArg(o.Args, "subject")
	return got == subject || got == `"`+subject+`"`
}

// declarationBinder ties claim subjects the advisory text does not name to
// the advisory by measurement: a symbol declared inside an affected module's
// own source is a fact about the affected code, even when the record only
// names the package. A package-level advisory therefore still supports a
// code_not_reachable answer built on that symbol. Module scopes and per-subject
// results are cached, so several claims about one symbol measure once.
type declarationBinder struct {
	env    Env
	scopes []declarationScope
	loaded bool
	memo   map[string]binderBinding
	// pkgMemo caches the source-layout binding of relative sub-package
	// names per scope; moduleDirs holds the readable source roots it measures.
	pkgMemo    map[string]binderBinding
	moduleDirs []moduleSourceRoot
	dirsLoaded bool
}

// binderBinding is one measured binding: whether the subject was found in
// affected source and which advisory entry owns the declaration or root.
type binderBinding struct {
	bound       bool
	entry       int
	pkg         string
	declaration string
}

// declarationScope is one dependency source scope and the advisory entries
// whose source it anchors. The vendor tree can anchor several entries; a
// declaration found there is narrowed by the measured hit path.
type declarationScope struct {
	scope   Scope
	entries []int
}

// moduleSourceRoot is a readable module source root and the module-level
// advisory entries it belongs to.
type moduleSourceRoot struct {
	dir     string
	entries []int
}

func (b *declarationBinder) bind(ctx context.Context, c *Claim) {
	if c == nil || c.Bound {
		return
	}
	switch c.Check {
	case CheckAbsence, CheckSymbolAbsent, CheckOccurrence, CheckSymbolPresent,
		CheckSymbolLive, CheckSymbolNotLive, CheckTransitiveImport:
	default:
		return
	}
	adv := b.env.Advisory
	if adv == nil || len(adv.GoPackages()) == 0 {
		return
	}
	if boundToAdvisory(*c, adv) {
		return
	}
	subject := strings.TrimSpace(c.Subject)
	if subject == "" {
		return
	}
	if binding, ok := b.memo[subject]; ok {
		c.Bound = binding.bound
		if binding.bound {
			c.boundEntry = binding.entry
			c.boundEntrySet = true
			c.boundPackage = binding.pkg
			c.boundDeclaration = binding.declaration
		}
		return
	}
	if !b.loaded {
		b.scopes = advisoryDeclarationScopes(b.env, adv)
		b.loaded = true
	}
	binding := binderBinding{entry: noAdvisoryEntry}
	// A declaration lookup binds a symbol, never a path. A slash-containing
	// subject is an import/path candidate; it binds only through its exact
	// advisory spelling or the module-level source-layout check below.
	if !strings.Contains(subject, "/") {
		forms := []string{subject}
		if last := lastSegment(subject, "."); last != subject && last != "" {
			forms = append(forms, last)
		}
		for _, scope := range b.scopes {
			var foundHits []Hit
			for _, form := range forms {
				hits, _, err := DeclarationHits(ctx, b.env, scope.scope, form)
				if err == nil && len(hits) > 0 {
					foundHits = hits
					break
				}
			}
			if len(foundHits) == 0 {
				continue
			}
			entry, witness, eligible := b.scopeOwner(ctx, scope, subject, foundHits)
			if !eligible {
				continue
			}
			binding = binderBinding{
				bound:       true,
				entry:       entry,
				pkg:         witness.packagePath,
				declaration: witness.declaration,
			}
			break
		}
	}
	if !binding.bound && c.Check == CheckAbsence {
		binding = b.bindPackageSource(ctx, c, subject)
	}
	b.memo[subject] = binding
	c.Bound = binding.bound
	if binding.bound {
		c.boundEntry = binding.entry
		c.boundEntrySet = true
		c.boundPackage = binding.pkg
		c.boundDeclaration = binding.declaration
	}
}

// scopeOwner picks the entry a declaration in scope can bind. The measured
// hits decide first: the module that actually holds the declaration must be
// provided by the entry. A scoped verification then accepts only its target;
// otherwise an entry that names the symbol wins, and an unnamed declaration in
// one affected entry's own module binds that entry. A vendor scope serving
// several entries without a located owner stays ambiguous.
func (b *declarationBinder) scopeOwner(ctx context.Context, scope declarationScope, subject string, hits []Hit) (int, symbolWitness, bool) {
	graph := moduleGraphForEnv(b.env)
	entries := advisoryEntries(b.env.Advisory)
	type witnessEntry struct {
		witness symbolWitness
		ok      bool
	}
	witnesses := map[int]witnessEntry{}
	var measuredOwners []int
	for _, entry := range scope.entries {
		var matched []int
		for i, hit := range hits {
			pkg := hitPackagePath(graph, hit.Path)
			if pkg != "" && entryMatchesHitPackage(entries[entry], []string{pkg}) {
				matched = append(matched, i)
			}
		}
		if len(matched) == 0 {
			continue
		}
		measuredOwners = append(measuredOwners, entry)
		ownersSeen := map[string]bool{}
		for _, i := range matched {
			ownersSeen[pathOwnerModule(b.env, entries[entry], hitPackagePath(graph, hits[i].Path))] = true
		}
		if len(ownersSeen) == 1 {
			first := hits[matched[0]]
			witnesses[entry] = witnessEntry{
				witness: symbolWitness{
					packagePath: hitPackagePath(graph, first.Path),
					declaration: fmt.Sprintf("%s:%d", first.Path, first.Line),
				},
				ok: true,
			}
		}
	}
	if len(measuredOwners) == 0 {
		// A hit in a package none of the entries names, or an unlocated hit,
		// is no ownership witness.
		return noAdvisoryEntry, symbolWitness{}, false
	}
	if b.env.entryScoped {
		if containsEntry(measuredOwners, b.env.entryTarget) {
			return b.env.entryTarget, witnesses[b.env.entryTarget].witness, true
		}
		return noAdvisoryEntry, symbolWitness{}, false
	}
	candidates := advisoryEntriesForSymbol(b.env.Advisory, subject)
	var named []int
	for _, entry := range measuredOwners {
		if containsEntry(candidates, entry) {
			named = append(named, entry)
		}
	}
	if len(named) == 1 {
		return named[0], witnesses[named[0]].witness, true
	}
	if len(named) > 1 || len(measuredOwners) > 1 {
		// The declaration sits in affected source, but several entries claim
		// it: keep the measured binding with no single owner.
		return noAdvisoryEntry, symbolWitness{}, true
	}
	return measuredOwners[0], witnesses[measuredOwners[0]].witness, true
}

// bindPackageSource ties a relative sub-package subject to the advisory by
// source layout: a directory with that path under an affected module's own
// source names a real sub-package of the affected code even when the advisory
// text stops at the module root. Absence claims only, and only for path-like
// subjects: the shorter string must not occur at all, because only then does
// its absence imply the full path's absence.
func (b *declarationBinder) bindPackageSource(ctx context.Context, c *Claim, subject string) binderBinding {
	if !strings.Contains(subject, "/") || !importable(subject) || !validModulePath(subject) ||
		slashDottedSubject(subject) {
		return binderBinding{entry: noAdvisoryEntry}
	}
	memoKey := string(c.Scope) + "\x00" + subject
	if binding, ok := b.pkgMemo[memoKey]; ok {
		return binding
	}
	// The quoted predicate only proves the complete literal absent: a longer
	// import such as example.org/m/pkg/verification still contains
	// pkg/verification. Using the relative name as evidence of the package's
	// absence is sound only when the raw string never occurs in this scope.
	if !rawAbsentInScope(ctx, b.env, c.Scope, subject) {
		binding := binderBinding{entry: noAdvisoryEntry}
		b.pkgMemo[memoKey] = binding
		return binding
	}
	if !b.dirsLoaded {
		b.moduleDirs = moduleLevelAdvisorySourceDirs(b.env)
		b.dirsLoaded = true
	}
	binding := binderBinding{entry: noAdvisoryEntry}
	for _, root := range b.moduleDirs {
		if ctx.Err() != nil {
			break
		}
		if !sourceBindsRelativePackage(ctx, root.dir, subject) {
			continue
		}
		for _, entry := range root.entries {
			if b.env.entryScoped && entry != b.env.entryTarget {
				continue
			}
			if binding.bound && binding.entry != entry {
				binding.entry = noAdvisoryEntry
				binding.bound = true
				b.pkgMemo[memoKey] = binding
				return binding
			}
			binding = binderBinding{bound: true, entry: entry}
		}
	}
	b.pkgMemo[memoKey] = binding
	return binding
}

// rawAbsentInScope reports whether the complete literal subject occurs
// nowhere in scope and the scan skipped nothing. A relative spelling can stand
// for the full advisory path only when the shorter string itself never occurs.
func rawAbsentInScope(ctx context.Context, env Env, scope Scope, subject string) bool {
	hits, cov, err := SearchHits(ctx, env, scope, subject)
	return err == nil && cov.Skipped == 0 && len(hits) == 0
}

// sourceBindsRelativePackage reports whether dir, a dependency module's source
// root, holds subject as a directory at the exact relative path or at a
// path-segment suffix. The claim binder and the third-party guard share this
// one directory test so both bind the same relative spellings.
func sourceBindsRelativePackage(ctx context.Context, dir, subject string) bool {
	if dir == "" || subject == "" {
		return false
	}
	if isSourceDir(filepath.Join(dir, filepath.FromSlash(subject))) {
		return true
	}
	return dirHasSuffixPath(ctx, dir, subject)
}

// advisoryModuleDir resolves one advisory package or import path to the
// readable source root of the module that owns it.
func advisoryModuleDir(env Env, graph *ModuleGraph, key string) string {
	key = strings.TrimSpace(key)
	if key == "" || env.Sources == nil {
		return ""
	}
	modPath := ""
	if mod, ok := advisoryModuleFor(graph, key); ok {
		modPath = mod.Path
	}
	if modPath == "" {
		modPath = sourceModulePath(env.Sources, key)
	}
	if modPath == "" {
		return ""
	}
	dir, _, ok := env.Sources.Resolve(modPath)
	if !ok {
		return ""
	}
	return dir
}

// moduleLevelAdvisorySourceDirs lists the readable source roots of the
// advisory entries that name neither symbols nor import paths, with the entry
// each root belongs to. Only those entries admit a relative child path as an
// absence subject.
func moduleLevelAdvisorySourceDirs(env Env) []moduleSourceRoot {
	adv := env.Advisory
	if adv == nil || env.Sources == nil {
		return nil
	}
	graph, _ := LoadModuleGraph(env.Repo)
	roots := map[string]*moduleSourceRoot{}
	var order []string
	for i, p := range advisoryEntries(adv) {
		if len(p.Symbols) > 0 || len(p.ImportPaths) > 0 {
			continue
		}
		dir := advisoryModuleDir(env, graph, strings.TrimSpace(p.Package))
		if dir == "" {
			continue
		}
		root, ok := roots[dir]
		if !ok {
			root = &moduleSourceRoot{dir: dir}
			roots[dir] = root
			order = append(order, dir)
		}
		root.entries = append(root.entries, i)
	}
	out := make([]moduleSourceRoot, 0, len(order))
	for _, dir := range order {
		out = append(out, *roots[dir])
	}
	return out
}

// advisorySourceDirs lists the readable source roots of the modules the
// advisory names, either by an affected package or by an import path.
func advisorySourceDirs(env Env) []string {
	adv := env.Advisory
	if adv == nil || env.Sources == nil {
		return nil
	}
	graph, _ := LoadModuleGraph(env.Repo)
	seen := map[string]bool{}
	var dirs []string
	for _, p := range adv.GoPackages() {
		keys := []string{strings.TrimSpace(p.Package)}
		for _, ip := range p.ImportPaths {
			keys = append(keys, strings.TrimSpace(ip))
		}
		for _, key := range keys {
			dir := advisoryModuleDir(env, graph, key)
			if dir == "" || seen[dir] {
				continue
			}
			seen[dir] = true
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// maxSourceBindWalk bounds the suffix walk: binding must never turn one claim
// into an unbounded scan of a large dependency tree.
const maxSourceBindWalk = 20000

// dirHasSuffixPath reports whether root holds a directory whose relative path
// ends with /subject, at a path-segment boundary, and stops the walk as soon
// as one is found or the walk budget is spent.
func dirHasSuffixPath(ctx context.Context, root, subject string) bool {
	suffix := "/" + subject
	seen := 0
	found := false
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if seen%64 == 0 {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
		}
		seen++
		if seen > maxSourceBindWalk {
			return filepath.SkipAll
		}
		if !d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel != "." && strings.HasSuffix("/"+rel, suffix) {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// advisoryDeclarationScopes lists the dependency source scopes binding may
// measure: one module scope per affected module whose source is readable, and
// the vendor tree when it is not. Each scope records the entries it anchors so
// a found declaration can stamp its owner instead of only a boolean.
func advisoryDeclarationScopes(env Env, adv *Advisory) []declarationScope {
	graph, _ := LoadModuleGraph(env.Repo)
	index := map[Scope]int{}
	var scopes []declarationScope
	add := func(scope Scope, entry int) {
		if i, ok := index[scope]; ok {
			for _, existing := range scopes[i].entries {
				if existing == entry {
					return
				}
			}
			scopes[i].entries = append(scopes[i].entries, entry)
			return
		}
		index[scope] = len(scopes)
		scopes = append(scopes, declarationScope{scope: scope, entries: []int{entry}})
	}
	for i, p := range advisoryEntries(adv) {
		keys := []string{strings.TrimSpace(p.Package)}
		if keys[0] == "" {
			for _, ip := range p.ImportPaths {
				keys = append(keys, strings.TrimSpace(ip))
			}
		}
		anchored := false
		for _, key := range keys {
			if key == "" {
				continue
			}
			modPath := ""
			if mod, ok := advisoryModuleFor(graph, key); ok {
				modPath = mod.Path
			}
			if modPath == "" {
				modPath = sourceModulePath(env.Sources, key)
			}
			if modPath == "" {
				continue
			}
			if _, _, found := env.Sources.Resolve(modPath); found {
				add(Scope(moduleScopePrefix+modPath), i)
				anchored = true
				break
			}
		}
		if !anchored {
			add(ScopeVendor, i)
		}
	}
	return scopes
}

// thirdPartyReachabilityRefutation applies the vendor guard to a verified
// first-party absence of an advisory package. The subject may name the
// advisory package exactly, by its last segment, as a child or parent path, as
// a relative tail, or as a relative sub-package bound by source layout; each
// denoted advisory path is searched, so a shortened spelling cannot escape the
// guard. When a vendored third-party package imports the vulnerable package
// and first-party code imports that third party, the absence is not a
// reachability fact; the claim is refuted so the answer cannot become a
// false-safe NOT_AFFECTED. A required scan that did not complete cannot
// establish "no refutation": it returns UNVERIFIED. StatusVerified with an
// empty reason leaves the measured absence unchanged.
func thirdPartyReachabilityRefutation(ctx context.Context, env Env, c *Claim) (VerifyStatus, string) {
	// A supporting absence can still carry a negative form, so the guard runs
	// for every verified absence. The one exception is an exact R1 prose
	// token: it is a report fact, and the parent-package guard must not turn
	// it into a refutation.
	if c == nil || c.Check != CheckAbsence {
		return StatusVerified, ""
	}
	if isUnstructuredPrerequisiteSubject(env.Advisory, c.Subject) {
		return StatusVerified, ""
	}
	if c.Scope != ScopeFirstParty && c.Scope != ScopeAllGo {
		return StatusVerified, ""
	}
	adv := env.Advisory
	if adv == nil {
		return StatusVerified, ""
	}
	info, err := os.Stat(filepath.Join(env.Repo, "vendor"))
	if err != nil || !info.IsDir() {
		return StatusVerified, ""
	}
	graph, err := LoadModuleGraph(env.Repo)
	if err != nil || graph == nil {
		return StatusVerified, ""
	}
	paths := guardPackagePathsWithGraph(ctx, env, graph, *c)
	if len(paths) == 0 {
		return StatusVerified, ""
	}
	excluded := advisoryVendorPrefixes(env, graph, adv)
	for _, advisoryPath := range paths {
		hits, cov, err := SearchHits(ctx, env, ScopeVendor, advisoryPath)
		if err != nil {
			return StatusUnverified, "third-party guard: " + err.Error()
		}
		if cov.Skipped > 0 {
			return StatusUnverified, fmt.Sprintf("third-party guard incomplete: %d files skipped", cov.Skipped)
		}
		for _, hit := range quotedPathHits(hits, advisoryPath) {
			if underVendorPrefixes(hit.Path, excluded) {
				continue
			}
			mod := longestGraphModule(graph, strings.TrimPrefix(hit.Path, "vendor/"))
			if mod == "" {
				continue
			}
			firstParty, fcov, err := SearchHits(ctx, env, ScopeFirstParty, mod)
			if err != nil {
				return StatusUnverified, "third-party guard: " + err.Error()
			}
			if fcov.Skipped > 0 {
				return StatusUnverified, fmt.Sprintf("third-party guard incomplete: %d files skipped", fcov.Skipped)
			}
			uses := quotedModuleRootHits(firstParty, mod)
			if len(uses) == 0 {
				continue
			}
			return StatusRefuted, fmt.Sprintf(
				"third-party %s imports %s (%s:%d) and first-party code imports %s (%s:%d): reachability through %s must be shown or excluded",
				mod, advisoryPath, hit.Path, hit.Line, mod, uses[0].Path, uses[0].Line, mod)
		}
	}
	return StatusVerified, ""
}

// guardPackagePaths lists the advisory package paths the claim's subject
// denotes under the policy's binding: the exact path, its last segment, a
// child or parent path, a relative tail, or a relative sub-package whose
// directory source layout places in that candidate's owning module. The guard
// searches these canonical paths rather than the model's spelling.
func guardPackagePaths(ctx context.Context, env Env, c Claim) []string {
	graph, _ := LoadModuleGraph(env.Repo)
	return guardPackagePathsWithGraph(ctx, env, graph, c)
}

func guardPackagePathsWithGraph(ctx context.Context, env Env, graph *ModuleGraph, c Claim) []string {
	adv := env.Advisory
	paths := advisoryPackagePaths(adv)
	if len(paths) == 0 {
		return nil
	}
	subject := normalizeSubject(c.Subject)
	if subject == "" {
		return nil
	}
	moduleLevel := moduleLevelAdvisoryPaths(adv)
	candidates := map[string]bool{}
	for p := range paths {
		// The exact advisory path stays guarded even when it is not
		// importable: the policy cannot use that spelling as a negative, but
		// the vendor fact still refutes the claimed absence.
		if p == subject {
			candidates[p] = true
			continue
		}
		if importable(subject) && importSubjectDenotes(c, p, moduleLevel[p]) {
			candidates[p] = true
		}
	}
	// A relative sub-package bound by source layout names no advisory path
	// textually. Map it through the owning module's source root, restricted to
	// each candidate's own module, and only while the complete raw-zero
	// measurement the binder required still holds. A model-supplied Bound flag
	// alone never maps a relative subject to a path.
	if c.Bound && importable(subject) && strings.Contains(subject, "/") && validModulePath(subject) &&
		!slashDottedSubject(subject) && rawAbsentInScope(ctx, env, c.Scope, subject) {
		for p := range paths {
			if !moduleLevel[p] {
				continue
			}
			dir := advisoryModuleDir(env, graph, p)
			if dir == "" {
				continue
			}
			if sourceBindsRelativePackage(ctx, dir, subject) {
				candidates[p] = true
			}
		}
	}
	return sortedClaimSubjects(candidates)
}

// quotedModuleRootHits keeps the hits whose line quotes mod itself or a
// package below it at a `/` boundary, in either quote style. A sibling whose
// path only shares the prefix is not a use of mod.
func quotedModuleRootHits(hits []Hit, mod string) []Hit {
	var out []Hit
	for _, hit := range hits {
		if lineQuotesModuleRoot(hit.Text, mod) {
			out = append(out, hit)
		}
	}
	return out
}

func lineQuotesModuleRoot(text, mod string) bool {
	for _, quote := range [...]byte{'"', '`'} {
		needle := string(quote) + mod
		for offset := 0; ; {
			i := strings.Index(text[offset:], needle)
			if i < 0 {
				break
			}
			rest := text[offset+i+len(needle):]
			if rest != "" && (rest[0] == quote || rest[0] == '/') {
				return true
			}
			offset += i + 1
		}
	}
	return false
}

// advisoryVendorPrefixes is the set of vendored module directories that hold
// the advisory's own code: a reference from there is not third-party evidence.
func advisoryVendorPrefixes(env Env, graph *ModuleGraph, adv *Advisory) []string {
	seen := map[string]bool{}
	var prefixes []string
	add := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" {
			return
		}
		prefix := "vendor/" + path
		if seen[prefix] {
			return
		}
		seen[prefix] = true
		prefixes = append(prefixes, prefix)
	}
	for _, p := range adv.GoPackages() {
		keys := make([]string, 0, 1+len(p.ImportPaths))
		if pkg := strings.TrimSpace(p.Package); pkg != "" {
			keys = append(keys, pkg)
		}
		for _, ip := range p.ImportPaths {
			if ip = strings.TrimSpace(ip); ip != "" {
				keys = append(keys, ip)
			}
		}
		for _, key := range keys {
			if mod, ok := advisoryModuleFor(graph, key); ok {
				add(mod.Path)
			}
		}
	}
	if env.Sources != nil {
		for path, vendored := range env.Sources.Vendored {
			if vendored {
				add(path)
			}
		}
	}
	return prefixes
}

// underVendorPrefixes reports whether a vendor-relative display path sits in
// one of the excluded module directories.
func underVendorPrefixes(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

// longestGraphModule returns the module path that owns a vendor-relative file
// path: the longest module in the graph with a segment-boundary prefix.
func longestGraphModule(graph *ModuleGraph, rel string) string {
	if graph == nil {
		return ""
	}
	best := ""
	for _, m := range graph.Modules {
		if m.Path == "" {
			continue
		}
		if rel != m.Path && !strings.HasPrefix(rel, m.Path+"/") {
			continue
		}
		if len(m.Path) > len(best) {
			best = m.Path
		}
	}
	return best
}

func obsStringArg(args map[string]any, key string) string {
	s, _ := obsArgString(args, key)
	return s
}
