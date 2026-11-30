package triage

import (
	"context"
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

// advisoryStdlibEntry returns the first stdlib entry's index.
func advisoryStdlibEntry(adv *Advisory) int {
	for i, p := range advisoryEntries(adv) {
		if strings.TrimSpace(p.Package) == stdlibPackage {
			return i
		}
	}
	return noAdvisoryEntry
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

// chooseEntry turns the candidate owners of a measurement into the claim's
// runtime entry. A scoped verification only accepts its target: an owner list
// that does not contain it is ineligible, never silently re-stamped. With
// several candidates the claim covers no single entry and stays -1.
func chooseEntry(env Env, owners []int) (int, bool) {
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

// stampEntry records the measured owner on the claim. It reports false when a
// scoped verification measured a different entry: the caller must leave the
// claim UNVERIFIED rather than stamping a target the predicate did not reach.
func stampEntry(env Env, c *Claim, owners []int) bool {
	entry, ok := chooseEntry(env, owners)
	if !ok {
		c.Entry = noAdvisoryEntry
		return false
	}
	if entry == noAdvisoryEntry && c.boundEntrySet {
		// A symbol or relative path the advisory text does not name can still
		// be bound by the measured declaration/root. The binder only sets an
		// owner this replay measured.
		if env.entryScoped && c.boundEntry != env.entryTarget {
			c.Entry = noAdvisoryEntry
			return false
		}
		entry = c.boundEntry
	}
	c.Entry = entry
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

// advisoryEntriesForSymbolMeasurement narrows symbol owners by the module
// whose source the winning declaration or call site actually lives in. The
// measured location breaks a name collision; a repository-wide name alone
// does not.
func advisoryEntriesForSymbolMeasurement(ctx context.Context, env Env, scope Scope, subject string, hits []Hit) []int {
	owners := advisoryEntriesForSymbol(env.Advisory, subject)
	if len(owners) <= 1 || env.Advisory == nil {
		return owners
	}
	modules := measuredHitModules(ctx, env, scope, hits)
	if len(modules) == 0 {
		return owners
	}
	graph, _ := LoadModuleGraph(env.Repo)
	var narrowed []int
	entries := advisoryEntries(env.Advisory)
	for _, owner := range owners {
		for _, module := range modules {
			if affectedPackageProvidedBy(entries[owner], graph, module) {
				narrowed = append(narrowed, owner)
				break
			}
		}
	}
	return narrowed
}

// measuredHitModules lists the dependency modules a measurement's winning
// hits belong to. A module scope names its module directly; vendor paths map
// through the graph; first-party paths name no dependency module.
func measuredHitModules(ctx context.Context, env Env, scope Scope, hits []Hit) []string {
	seen := map[string]bool{}
	var out []string
	add := func(module string) {
		module = strings.TrimSpace(module)
		if module == "" || seen[module] {
			return
		}
		seen[module] = true
		out = append(out, module)
	}
	if module, ok := moduleScopePath(scope); ok {
		add(module)
	}
	graph, _ := LoadModuleGraph(env.Repo)
	for _, hit := range hits {
		if ctx.Err() != nil {
			return out
		}
		add(hitModulePath(graph, hit.Path))
	}
	return out
}

// hitModulePath extracts the dependency module of a display path: the
// module:<path>@<version>/ prefix of a materialized source, or the selected
// module owning a vendor/ path. A first-party or repository path names none.
func hitModulePath(graph *ModuleGraph, display string) string {
	display = strings.TrimSpace(display)
	if strings.HasPrefix(display, "mod:") {
		rest := strings.TrimPrefix(display, "mod:")
		if at := strings.IndexByte(rest, '@'); at >= 0 {
			return rest[:at]
		}
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			return rest[:slash]
		}
		return rest
	}
	if strings.HasPrefix(display, "vendor/") {
		return longestGraphModule(graph, strings.TrimPrefix(display, "vendor/"))
	}
	return ""
}

// claimCoversEntry reports whether one verified measurement is a fact about
// the advisory entry. A claim stamped with the entry covers it; a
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
	if c.graphAllEntries {
		return true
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
