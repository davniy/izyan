package triage

import (
	"context"
	"fmt"
	pathpkg "path"
	"strings"
)

// noAdvisoryEntry is the Claim.Entry value when no advisory Go entry matches
// the measured predicate, or when the match is ambiguous. Zero is a real
// entry: the first normalized Go affected entry of the advisory.
const noAdvisoryEntry = -1

// stdlibPackage is the pseudo-module name an advisory stdlib entry carries.
// The standard library has no go.mod and is never a selected module; its
// version fact is the snapshot's measured toolchain.
const stdlibPackage = "stdlib"

// advisoryEntries is the stable entry index: the zero-based position in the
// normalized Go affected entries, in advisory order after the merge/filter
// and before any pre-measurement cap. The slice shares the advisory's data;
// callers must not mutate it.
func advisoryEntries(adv *Advisory) []AffectedPackage {
	return adv.GoPackages()
}

// advisoryEntryCount reports how many Go entries the advisory has.
func advisoryEntryCount(adv *Advisory) int {
	return len(advisoryEntries(adv))
}

// advisoryHasStdlibEntry reports whether any normalized entry names the
// standard library pseudo-module.
func advisoryHasStdlibEntry(adv *Advisory) bool {
	for _, p := range advisoryEntries(adv) {
		if strings.TrimSpace(p.Package) == stdlibPackage {
			return true
		}
	}
	return false
}

// advisoryStdlibEntries lists every stdlib entry in advisory order.
func advisoryStdlibEntries(adv *Advisory) []int {
	var out []int
	for i, p := range advisoryEntries(adv) {
		if strings.TrimSpace(p.Package) == stdlibPackage {
			out = append(out, i)
		}
	}
	return out
}

// stdlibEntryNamesPackage reports whether subject is a package or import path
// the advisory's stdlib entry names. The standard library is not a module:
// such a subject has no module version and is never an absent module.
func stdlibEntryNamesPackage(adv *Advisory, subject string) bool {
	subject = strings.TrimSpace(subject)
	if subject == "" || subject == stdlibPackage {
		return false
	}
	for _, entry := range advisoryStdlibEntries(adv) {
		p, ok := advisoryEntryAt(adv, entry)
		if !ok {
			continue
		}
		for _, ip := range p.ImportPaths {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			if subject == ip || strings.HasPrefix(subject, ip+"/") {
				return true
			}
		}
	}
	return false
}

// entryPackageLabel names an advisory entry in a reason. The package path is
// the record's primary identity; an entry that names only import paths is
// labelled by the first of them so no entry is reported as empty.
func entryPackageLabel(p AffectedPackage) string {
	if pkg := strings.TrimSpace(p.Package); pkg != "" {
		return pkg
	}
	for _, ip := range p.ImportPaths {
		if ip = strings.TrimSpace(ip); ip != "" {
			return ip
		}
	}
	return "(unnamed package)"
}

// entryKeys is the import surface an entry names: its package path and every
// listed import path, trimmed and in record order.
func entryKeys(p AffectedPackage) []string {
	keys := make([]string, 0, 1+len(p.ImportPaths))
	if pkg := strings.TrimSpace(p.Package); pkg != "" {
		keys = append(keys, pkg)
	}
	for _, ip := range p.ImportPaths {
		if ip = strings.TrimSpace(ip); ip != "" {
			keys = append(keys, ip)
		}
	}
	return keys
}

// entryPresentInProduct reports whether the product contains any code the
// advisory entry names. A stdlib entry is always present: the standard
// library ships with every Go build and has no selected module. With no
// measured graph (nil or no selected module) nothing can be called absent, so
// every entry counts as present. Otherwise an entry is present when one of
// its package or import paths is the product's own module or lies under it,
// or resolves to a selected module. A path with a major-version suffix is its
// own module and is present only when that module is selected.
func entryPresentInProduct(adv *Advisory, graph *ModuleGraph, entry int) bool {
	p, ok := advisoryEntryAt(adv, entry)
	if !ok {
		return false
	}
	if strings.TrimSpace(p.Package) == stdlibPackage {
		return true
	}
	if graph == nil || len(graph.Modules) == 0 {
		return true
	}
	main := strings.TrimSpace(graph.MainPath)
	for _, key := range entryKeys(p) {
		if main != "" && (key == main || strings.HasPrefix(key, main+"/")) {
			return true
		}
		if majorVersionPath(key) {
			if _, ok := graph.Lookup(key); ok {
				return true
			}
			continue
		}
		if _, ok := advisoryModuleFor(graph, key); ok {
			return true
		}
	}
	return false
}

// majorVersionPath reports whether an import path ends in a module
// major-version suffix (v2, v10, …): such a path belongs to the module of
// that name, never to the module of its parent path.
func majorVersionPath(path string) bool {
	i := strings.LastIndexByte(path, '/')
	if i < 0 || i+2 >= len(path) || path[i+1] != 'v' {
		return false
	}
	digits := path[i+2:]
	for j := range digits {
		if digits[j] < '0' || digits[j] > '9' {
			return false
		}
	}
	return digits[0] >= '2' || len(digits) > 1
}

// presentEntryOwners keeps the candidate owners the product actually
// contains. An entry whose module is not selected can neither be reached nor
// measured, so it is not a stamp the claim can carry.
func presentEntryOwners(env Env, owners []int) []int {
	if len(owners) == 0 {
		return nil
	}
	present := make([]int, 0, len(owners))
	for _, owner := range owners {
		if entryPresentInProduct(env.Advisory, env.Graph, owner) {
			present = append(present, owner)
		}
	}
	return present
}

// claimEntryOwners lists every entry a claim's measurement named: the recorded
// owner list when verification measured one, otherwise the single stamped
// entry. An empty result means the claim names no entry.
func claimEntryOwners(c Claim) []int {
	if len(c.entryOwners) > 0 {
		return c.entryOwners
	}
	if c.Entry >= 0 {
		return []int{c.Entry}
	}
	return nil
}

// chooseEntry turns the candidate owners of a measurement into the claim's
// runtime entry. Owners the product does not contain are dropped first: they
// are not candidates at all. A scoped verification only accepts its target: an
// owner list that does not contain it is ineligible, never silently
// re-stamped. With several present candidates the claim covers no single entry
// and stays -1.
func chooseEntry(env Env, owners []int) (int, bool) {
	return choosePresentEntry(env, presentEntryOwners(env, owners))
}

// choosePresentEntry is chooseEntry over an already filtered owner list.
func choosePresentEntry(env Env, owners []int) (int, bool) {
	if len(owners) == 0 {
		return noAdvisoryEntry, true
	}
	if env.entryScoped {
		for _, owner := range owners {
			if owner == env.entryTarget {
				return owner, true
			}
		}
		return noAdvisoryEntry, false
	}
	if len(owners) == 1 {
		return owners[0], true
	}
	return noAdvisoryEntry, true
}

// stampEntry records the measured owners on the claim. It reports false when a
// scoped verification measured a different entry: the caller must leave the
// claim UNVERIFIED rather than stamping a target the predicate did not reach.
// The full present-owner list is retained even when the match is ambiguous, so
// the policy can tell that the claim is a fact about every one of them.
func stampEntry(env Env, c *Claim, owners []int) bool {
	owners = presentEntryOwners(env, owners)
	entry, ok := choosePresentEntry(env, owners)
	if !ok {
		c.Entry = noAdvisoryEntry
		c.entryOwners = nil
		return false
	}
	if entry == noAdvisoryEntry && c.boundEntrySet {
		// A symbol or relative path the advisory text does not name can still
		// be bound by the measured declaration/root. The binder only sets an
		// owner this replay measured.
		if env.entryScoped && c.boundEntry != env.entryTarget {
			c.Entry = noAdvisoryEntry
			c.entryOwners = nil
			return false
		}
		entry = c.boundEntry
	}
	c.Entry = entry
	c.entryOwners = append(c.entryOwners[:0], owners...)
	return true
}

// advisoryEntriesForModule lists the entries whose package or import paths the
// module provides. Ownership is the longest selected-module prefix, so a
// nested module never answers for its parent. An absent module is still
// matched textually: a version claim about a module the advisory names must
// name that entry even when the product does not select it.
func advisoryEntriesForModule(adv *Advisory, graph *ModuleGraph, module string) []int {
	module = strings.TrimSpace(module)
	if module == "" {
		return nil
	}
	var owners []int
	for i, p := range advisoryEntries(adv) {
		if affectedPackageProvidedBy(p, graph, module) {
			owners = append(owners, i)
		}
	}
	return owners
}

// advisoryEntriesForImportPath lists the entries whose import surface matches
// one actual terminal import. A listed import path is matched exactly; only an
// entry with no listed import paths falls back to its package path and the
// packages below it, the rule the transitive-import matcher already uses.
func advisoryEntriesForImportPath(adv *Advisory, path string) []int {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	entries := advisoryEntries(adv)
	// A package path can appear in several merged entries; one entry listing
	// import paths narrows the package-level fallback for every entry of it.
	listed := map[string]bool{}
	for _, p := range entries {
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" {
			continue
		}
		for _, ip := range p.ImportPaths {
			if strings.TrimSpace(ip) != "" {
				listed[pkg] = true
				break
			}
		}
	}
	var owners []int
	for i, p := range entries {
		matched := false
		for _, ip := range p.ImportPaths {
			if strings.TrimSpace(ip) == path {
				matched = true
				break
			}
		}
		if !matched {
			pkg := strings.TrimSpace(p.Package)
			if pkg != "" && !listed[pkg] && (path == pkg || strings.HasPrefix(path, pkg+"/")) {
				matched = true
			}
		}
		if matched {
			owners = append(owners, i)
		}
	}
	return owners
}

// advisoryEntriesForSymbol lists the entries that name a symbol or its last
// dot segment. A package-wide entry (no symbol list) owns every symbol its
// packages can declare, so it is a candidate too.
func advisoryEntriesForSymbol(adv *Advisory, subject string) []int {
	subject = normalizeSubject(subject)
	if subject == "" {
		return nil
	}
	last := lastSegment(subject, ".")
	var owners []int
	for i, p := range advisoryEntries(adv) {
		if len(p.Symbols) == 0 || affectedPackageNamesSymbol(p, subject, last) {
			owners = append(owners, i)
		}
	}
	return owners
}

// advisoryEntriesForPathSubject lists the entries a path-like claim subject
// denotes under the existing policy binding: the exact package or import path,
// and — for an absence — the module-level child, parent and relative-tail
// forms. Importability is part of the binding, so a plugin/ or internal/ path
// never becomes an absence owner.
func advisoryEntriesForPathSubject(adv *Advisory, c Claim, subject string) []int {
	subject = normalizeSubject(subject)
	if subject == "" {
		return nil
	}
	moduleLevel := moduleLevelAdvisoryPaths(adv)
	var owners []int
	for i, p := range advisoryEntries(adv) {
		matched := false
		for _, key := range entryKeys(p) {
			if key == subject || importSubjectDenotes(c, key, moduleLevel[key]) {
				matched = true
				break
			}
		}
		if matched {
			owners = append(owners, i)
		}
	}
	return owners
}

// symbolWitness is the located hit that made an entry eligible: the hit's Go
// package path and declaration.
type symbolWitness struct {
	packagePath string
	declaration string
}

// advisoryEntriesForSymbolMeasurement narrows symbol owners by the measured
// witness and keeps the hit that established each entry. The hit's Go package
// must be the entry's package or one of its listed import paths; module
// membership alone is not ownership. A first-party symbol_present hit can only
// name an entry that explicitly lists the symbol. With no locatable package
// the hit is ineligible for measured binding.
func advisoryEntriesForSymbolMeasurement(ctx context.Context, env Env, scope Scope, check CheckKind, subject string, hits []Hit) ([]int, map[int]symbolWitness) {
	owners := advisoryEntriesForSymbol(env.Advisory, subject)
	if len(owners) == 0 || env.Advisory == nil {
		return owners, nil
	}
	if len(hits) == 0 {
		// An absence has no declaration to locate; only the advisory's own
		// names can own it, and the policy still requires a binding or a
		// listed symbol.
		return owners, nil
	}
	graph, _ := LoadModuleGraph(env.Repo)
	hitPackages := make([]string, len(hits))
	for i, hit := range hits {
		hitPackages[i] = hitPackagePath(graph, hit.Path)
	}
	if check == CheckSymbolPresent && (scope == ScopeFirstParty || allFirstPartyPackages(graph, hitPackages)) {
		return advisoryEntriesListingSymbol(env.Advisory, subject), nil
	}
	entries := advisoryEntries(env.Advisory)
	var narrowed []int
	witnesses := map[int]symbolWitness{}
	for _, owner := range owners {
		var matched []int
		for i, pkg := range hitPackages {
			if pkg != "" && entryMatchesHitPackage(entries[owner], []string{pkg}) {
				matched = append(matched, i)
			}
		}
		if len(matched) == 0 {
			continue
		}
		narrowed = append(narrowed, owner)
		// Several located hits of the same entry may belong to different
		// owners (an entry spanning modules). Keep the witness only when the
		// owner is unambiguous; otherwise the caller leaves OwnerModule empty.
		ownersSeen := map[string]bool{}
		for _, i := range matched {
			ownersSeen[pathOwnerModule(env, entries[owner], hitPackages[i])] = true
		}
		if len(ownersSeen) == 1 {
			first := hits[matched[0]]
			witnesses[owner] = symbolWitness{
				packagePath: hitPackages[matched[0]],
				declaration: fmt.Sprintf("%s:%d", first.Path, first.Line),
			}
		}
	}
	return narrowed, witnesses
}

// pathOwnerModule resolves one entry path to the module or stdlib owner. An
// unresolved path returns the empty owner.
func pathOwnerModule(env Env, p AffectedPackage, path string) string {
	if strings.TrimSpace(p.Package) == stdlibPackage {
		return stdlibPackage
	}
	graph := moduleGraphForEnv(env)
	if mod, ok := advisoryModuleFor(graph, path); ok && strings.TrimSpace(mod.Path) != "" {
		return strings.TrimSpace(mod.Path)
	}
	return sourceModulePath(env.Sources, path)
}

// allFirstPartyPackages reports whether every measured package belongs to the
// main module (or no package was locatable).
func allFirstPartyPackages(graph *ModuleGraph, packages []string) bool {
	if graph == nil || strings.TrimSpace(graph.MainPath) == "" || len(packages) == 0 {
		return false
	}
	for _, pkg := range packages {
		if pkg == "" {
			continue
		}
		if pkg != graph.MainPath && !strings.HasPrefix(pkg, graph.MainPath+"/") {
			return false
		}
	}
	return true
}

// advisoryEntriesListingSymbol lists entries that explicitly list the symbol
// or its last dot segment. A package-wide entry does not list it and cannot
// own an unlocated first-party hit by name alone.
func advisoryEntriesListingSymbol(adv *Advisory, subject string) []int {
	subject = normalizeSubject(subject)
	if subject == "" {
		return nil
	}
	last := lastSegment(subject, ".")
	var owners []int
	for i, p := range advisoryEntries(adv) {
		if len(p.Symbols) == 0 {
			continue
		}
		if affectedPackageNamesSymbol(p, subject, last) {
			owners = append(owners, i)
		}
	}
	return owners
}

// measuredHitPackages lists the Go package paths of a measurement's winning
// hits: the hit file's directory under its module, first-party or vendored.
// An unresolvable hit contributes nothing.
func measuredHitPackages(ctx context.Context, graph *ModuleGraph, hits []Hit) []string {
	seen := map[string]bool{}
	var out []string
	for _, hit := range hits {
		if ctx.Err() != nil {
			return out
		}
		pkg := hitPackagePath(graph, hit.Path)
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		out = append(out, pkg)
	}
	return out
}

// hitPackagePath turns a display path into the Go package path of its
// directory: mod:<module>@<version>/<rel>, vendor/<module>/<rel>, or a
// first-party path below the main module. A path with no module or main
// module is unlocated and returns "".
func hitPackagePath(graph *ModuleGraph, display string) string {
	display = strings.TrimSpace(display)
	if strings.HasPrefix(display, "mod:") {
		rest := strings.TrimPrefix(display, "mod:")
		at := strings.IndexByte(rest, '@')
		if at <= 0 {
			return ""
		}
		module := rest[:at]
		tail := rest[at+1:]
		slash := strings.IndexByte(tail, '/')
		if slash < 0 {
			return module
		}
		return packagePathForDir(module, tail[slash+1:])
	}
	if strings.HasPrefix(display, "vendor/") {
		rel := strings.TrimPrefix(display, "vendor/")
		module := longestGraphModule(graph, rel)
		if module == "" {
			return ""
		}
		if rel == module {
			return module
		}
		return packagePathForDir(module, strings.TrimPrefix(rel, module+"/"))
	}
	if graph == nil || strings.TrimSpace(graph.MainPath) == "" {
		return ""
	}
	return packagePathForDir(graph.MainPath, display)
}

// packagePathForDir appends a file's directory to a module root.
func packagePathForDir(module, file string) string {
	module = strings.TrimSpace(module)
	file = strings.TrimSpace(file)
	if module == "" || file == "" {
		return ""
	}
	dir := pathpkg.Dir(file)
	if dir == "." || dir == "" {
		return module
	}
	return module + "/" + dir
}

// entryMatchesHitPackage reports whether a measured package is the entry's
// package or one of its listed import paths. A package in the same module but
// outside that set is a different package and owns nothing.
func entryMatchesHitPackage(p AffectedPackage, packages []string) bool {
	for _, pkg := range packages {
		if pkg == "" {
			continue
		}
		if strings.TrimSpace(p.Package) == pkg {
			return true
		}
		for _, ip := range p.ImportPaths {
			if strings.TrimSpace(ip) == pkg {
				return true
			}
		}
	}
	return false
}

// claimCoversEntry reports whether one verified measurement is a fact about
// the advisory entry. A claim stamped with the entry covers it; a claim whose
// measured subject named several present entries covers every one of them; a
// module-scoped companion covers every entry that module provides; a complete
// outside-build-graph negative covers them all. A claim with no entry covers
// none.
func claimCoversEntry(c Claim, entry int, adv *Advisory, graph *ModuleGraph) bool {
	if entry < 0 || entry >= advisoryEntryCount(adv) {
		return false
	}
	if c.Entry == entry {
		return true
	}
	for _, covered := range c.entryOwners {
		if covered == entry {
			return true
		}
	}
	for _, covered := range c.graphEntries {
		if covered == entry {
			return true
		}
	}
	if module := strings.TrimSpace(c.coverageModule); module != "" {
		return affectedPackageProvidedBy(advisoryEntries(adv)[entry], graph, module)
	}
	return false
}

// advisoryEntryAt returns one entry by index.
func advisoryEntryAt(adv *Advisory, entry int) (AffectedPackage, bool) {
	entries := advisoryEntries(adv)
	if entry < 0 || entry >= len(entries) {
		return AffectedPackage{}, false
	}
	return entries[entry], true
}

// advisoryEntriesForSubject lists the entry owners of a search subject: a
// path spelling matches the entries that name that path, otherwise the subject
// matches the entries that name it as a symbol. Keeping the two kinds apart
// stops a package path from standing in for a symbol of another package.
func advisoryEntriesForSubject(adv *Advisory, c Claim, subject string) []int {
	if owners := advisoryEntriesForPathSubject(adv, c, subject); len(owners) > 0 {
		return owners
	}
	return advisoryEntriesForSymbol(adv, subject)
}

// entryVerificationReason names an entry-scoped verification whose measured
// predicate belongs to a different advisory entry. It never stamps the
// caller's target: the predicate did not reach it.
func entryVerificationReason(env Env) string {
	if !env.entryScoped {
		return "claim does not measure an advisory entry"
	}
	return "claim does not measure advisory entry " + itoa(env.entryTarget)
}

// itoa is a tiny integer spelling for reasons; it keeps entries.go free of a
// formatting dependency for the one place that needs it.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// setClaimOwnerModule records the selected module (or stdlib) that owns the
// measured entry path. A preferred key lets a transitive edge, matched import
// or located hit name the exact nested module. Without a measured key, an
// entry that spans several modules has no single owner and stays empty.
func setClaimOwnerModule(env Env, c *Claim, entry int, preferred string) {
	if c == nil || entry < 0 {
		return
	}
	p, ok := advisoryEntryAt(env.Advisory, entry)
	if !ok {
		return
	}
	if strings.TrimSpace(p.Package) == stdlibPackage {
		c.OwnerModule = stdlibPackage
		return
	}
	graph := moduleGraphForEnv(env)
	resolve := func(key string) string {
		key = strings.TrimSpace(key)
		if key == "" || key == stdlibPackage {
			return ""
		}
		if mod, ok := advisoryModuleFor(graph, key); ok && strings.TrimSpace(mod.Path) != "" {
			return strings.TrimSpace(mod.Path)
		}
		return sourceModulePath(env.Sources, key)
	}
	if mod := resolve(preferred); mod != "" {
		c.OwnerModule = mod
		return
	}
	owners := map[string]bool{}
	for _, key := range entryKeys(p) {
		if mod := resolve(key); mod != "" {
			owners[mod] = true
		}
	}
	if len(owners) != 1 {
		return
	}
	for mod := range owners {
		c.OwnerModule = mod
	}
}
