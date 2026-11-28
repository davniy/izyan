package triage

import (
	"bufio"
	"context"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
)

// CheckClaim re-measures a claim's predicate against the snapshot. Observations
// are not consulted: the model declares subject, scope, want and quote, and the
// runtime measures those. The returned reason explains both the measured fact
// and, for module claims, the advisory's classification of the installed
// version.
func CheckClaim(ctx context.Context, env Env, c *Claim) (VerifyStatus, string) {
	if c == nil {
		return StatusUnverified, "claim is nil"
	}
	subject := strings.TrimSpace(c.Subject)
	switch c.Check {
	case CheckSymbolPresent, CheckSymbolAbsent:
		if subject == "" {
			return StatusUnverified, "subject is empty"
		}
		if !validScope(c.Scope) {
			return StatusUnverified, fmt.Sprintf("invalid scope %q", c.Scope)
		}
		hits, cov, err := DeclarationHits(ctx, env, c.Scope, c.Subject)
		if err != nil {
			return StatusUnverified, err.Error()
		}
		present := len(hits) > 0
		if c.Check == CheckSymbolPresent {
			if present {
				return StatusVerified, describeHits(hits, "declaration", "declarations", c.Subject, c.Scope)
			}
			return StatusRefuted, fmt.Sprintf("0 declarations of %q in %s", c.Subject, c.Scope)
		}
		if present {
			return StatusRefuted, describeHits(hits, "declaration", "declarations", c.Subject, c.Scope)
		}
		if cov.Skipped > 0 {
			return StatusUnverified, fmt.Sprintf("scan incomplete: %d files skipped", cov.Skipped)
		}
		return StatusVerified, fmt.Sprintf("0 declarations of %q in %s", c.Subject, c.Scope)

	case CheckSymbolLive, CheckSymbolNotLive:
		if subject == "" {
			return StatusUnverified, "subject is empty"
		}
		if !dependencySourceScope(c.Scope) {
			return StatusUnverified, "symbol_live needs a dependency source scope (module:<path> or vendor)"
		}
		return checkSymbolCallSites(ctx, env, c, subject)

	case CheckOccurrence, CheckAbsence:
		if subject == "" {
			return StatusUnverified, "subject is empty"
		}
		if !validScope(c.Scope) {
			return StatusUnverified, fmt.Sprintf("invalid scope %q", c.Scope)
		}
		hits, cov, err := SearchHits(ctx, env, c.Scope, c.Subject)
		if err != nil {
			return StatusUnverified, err.Error()
		}
		if c.Check == CheckOccurrence && c.Scope == ScopeFirstParty && occurrenceIsAdvisorySymbol(env.Advisory, subject) {
			return checkImportScopedOccurrence(env, subject, hits, cov)
		}
		found := len(hits) > 0
		if c.Check == CheckOccurrence {
			if found {
				return StatusVerified, describeHits(hits, "occurrence", "occurrences", c.Subject, c.Scope)
			}
			return StatusRefuted, fmt.Sprintf("0 occurrences of %q in %s", c.Subject, c.Scope)
		}
		if found {
			return StatusRefuted, describeHits(hits, "occurrence", "occurrences", c.Subject, c.Scope)
		}
		if cov.Skipped > 0 {
			return StatusUnverified, fmt.Sprintf("scan incomplete: %d files skipped", cov.Skipped)
		}
		return StatusVerified, fmt.Sprintf("0 occurrences of %q in %s", c.Subject, c.Scope)

	case CheckTransitiveImport:
		if subject == "" {
			return StatusUnverified, "subject is empty"
		}
		return checkTransitiveImport(ctx, env, subject)

	case CheckFixedCodePresent:
		return checkFixedCodePresent(ctx, env, c, subject)

	case CheckGovulncheckReachable, CheckGovulncheckUnreachable:
		return checkGovulncheckFinding(env, c)

	case CheckModuleVersion:
		return checkModuleVersion(env, c, subject)

	case CheckQuote:
		return checkQuote(env, c, subject)

	case CheckOther:
		return StatusUnverified, `check "other" is supporting only`

	default:
		return StatusUnverified, fmt.Sprintf("unknown check %q", c.Check)
	}
}

// dependencySourceScope reports whether scope names dependency source code:
// the vendored tree, one module's source, or the whole build closure (all_go,
// where vendored third-party callers of a symbol are visible).
func dependencySourceScope(scope Scope) bool {
	if scope == ScopeVendor || scope == ScopeAllGo {
		return true
	}
	_, ok := moduleScopePath(scope)
	return ok
}

// checkSymbolCallSites decides symbol_live and symbol_not_live from the call
// sites of the symbol's last name segment inside the packages that declare it.
// A comment mention, the symbol's own declaration and a same-named call in
// another package never make it live: the question is whether the library's
// code in the declaring package invokes it.
func checkSymbolCallSites(ctx context.Context, env Env, c *Claim, subject string) (VerifyStatus, string) {
	name := lastSegment(subject, ".")
	hits, cov, err := SearchHits(ctx, env, c.Scope, name+"(")
	if err != nil {
		return StatusUnverified, err.Error()
	}
	// Every declaration line of the name is excluded, on any receiver and
	// including interface method sets: `StandardClaims.VerifyAudience` declared
	// in claims.go is not a call site of `MapClaims.VerifyAudience`.
	decls, declCov, err := DeclarationHits(ctx, env, c.Scope, name)
	if err != nil {
		return StatusUnverified, err.Error()
	}
	skipped := cov.Skipped
	if declCov.Skipped > skipped {
		skipped = declCov.Skipped
	}
	if skipped > 0 {
		return StatusUnverified, fmt.Sprintf("scan incomplete: %d files skipped", skipped)
	}
	wholeTree := c.Scope == ScopeAllGo
	if wholeTree && c.Check == CheckSymbolLive {
		return StatusUnverified, "symbol_live needs a dependency source scope (module:<path> or vendor)"
	}
	declaredIn := ""
	if len(decls) == 0 {
		// Over the whole closure the declaring source may live outside the
		// snapshot (a materialized module): the symbol must still be a real
		// declaration of the affected module.
		if !wholeTree {
			return StatusUnverified, fmt.Sprintf("symbol not declared in %s: %s", c.Scope, name)
		}
		found := false
		for _, mod := range sourceModuleKeys(env) {
			if d, _, err := DeclarationHits(ctx, env, Scope("module:"+mod), name); err == nil && len(d) > 0 {
				declaredIn, found = mod, true
				break
			}
		}
		if !found {
			return StatusUnverified, fmt.Sprintf("symbol not declared in %s nor in an affected module source: %s", c.Scope, name)
		}
	}
	declared := make(map[string]struct{}, len(decls))
	dirs := make(map[string]bool, len(decls))
	for _, h := range decls {
		declared[fmt.Sprintf("%s:%d", h.Path, h.Line)] = struct{}{}
		dirs[hitDir(h.Path)] = true
	}
	if declaredIn != "" {
		dirs["mod:"+declaredIn] = true
	}
	callSites := make([]Hit, 0, len(hits))
	for _, h := range hits {
		// Inside one dependency source only the declaring package counts:
		// a same-named call elsewhere in the module proves nothing. Over the
		// whole closure every caller counts, including vendored third parties.
		if !wholeTree && !dirs[hitDir(h.Path)] {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(h.Text), "//") {
			continue
		}
		if _, ok := declared[fmt.Sprintf("%s:%d", h.Path, h.Line)]; ok {
			continue
		}
		if !strings.Contains(h.Text, name+"(") {
			continue
		}
		callSites = append(callSites, h)
	}
	dirList := make([]string, 0, len(dirs))
	for dir := range dirs {
		dirList = append(dirList, dir)
	}
	sort.Strings(dirList)
	live := len(callSites) > 0
	if c.Check == CheckSymbolLive {
		if live {
			return StatusVerified, describeCallSites(callSites, name, c.Scope, dirList)
		}
		return StatusRefuted, fmt.Sprintf("no call site of %q in %s (declaring package %s)", name, c.Scope, strings.Join(dirList, ", "))
	}
	if live {
		return StatusRefuted, describeCallSites(callSites, name, c.Scope, dirList)
	}
	return StatusVerified, fmt.Sprintf("0 call sites of %q in %s (declaring package %s)", name, c.Scope, strings.Join(dirList, ", "))
}

// hitDir is the package directory of a hit, the empty string for the root.
func hitDir(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[:i]
	}
	return ""
}

// describeCallSites names the measured call sites, at most three, so the
// reason carries evidence without growing with the library.
func describeCallSites(sites []Hit, name string, scope Scope, dirs []string) string {
	noun := "call site"
	if len(sites) != 1 {
		noun = "call sites"
	}
	parts := make([]string, 0, 3)
	for _, h := range sites {
		if len(parts) == 3 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s:%d", h.Path, h.Line))
	}
	return fmt.Sprintf("%d %s of %q in %s (declaring package %s: %s)",
		len(sites), noun, name, scope, strings.Join(dirs, ", "), strings.Join(parts, ", "))
}

// occurrenceIsAdvisorySymbol reports whether an occurrence subject names an
// advisory symbol rather than an import or package path. A symbol occurrence
// in first-party code only proves reachability when the file that contains it
// imports the vulnerable package; an import-path occurrence is the import
// itself and keeps the plain count.
func occurrenceIsAdvisorySymbol(adv *Advisory, subject string) bool {
	subject = strings.TrimSpace(subject)
	if adv == nil || subject == "" {
		return false
	}
	packages := advisoryPackagePaths(adv)
	imports := advisoryImportPaths(adv)
	names := advisoryNames(adv)
	for _, candidate := range []string{subject, lastSegment(subject, ".")} {
		if candidate == "" {
			continue
		}
		pathSubject := false
		for path := range packages {
			if candidate == path || lastSegment(path, "/") == candidate {
				pathSubject = true
				break
			}
		}
		if !pathSubject {
			for path := range imports {
				if candidate == path || lastSegment(path, "/") == candidate {
					pathSubject = true
					break
				}
			}
		}
		if pathSubject {
			return false
		}
		if names[candidate] {
			return true
		}
	}
	return false
}

// checkImportScopedOccurrence counts only the occurrences that sit in a file
// importing the vulnerable package. A generic symbol name such as New or Decode
// occurs all over a product; only the occurrences inside importers of the
// package the advisory names for that symbol say anything about reachability.
func checkImportScopedOccurrence(env Env, subject string, hits []Hit, cov Coverage) (VerifyStatus, string) {
	exact, prefixes := advisorySymbolImportScope(env.Advisory, subject)
	label := advisoryImportScopeLabel(exact, prefixes)
	counts := make(map[string]int, len(hits))
	for _, h := range hits {
		counts[h.Path]++
	}
	kept := 0
	skipped := cov.Skipped
	for path, n := range counts {
		matched, ok := fileImportsAdvisoryPackage(env, path, exact, prefixes)
		if !ok {
			skipped++
			continue
		}
		if matched {
			kept += n
		}
	}
	if kept == 0 {
		reason := fmt.Sprintf("no occurrence in files importing the vulnerable package (%s; symbol %q)", label, subject)
		if skipped > 0 {
			reason += fmt.Sprintf("; %d files skipped", skipped)
		}
		return StatusRefuted, reason
	}
	reason := fmt.Sprintf("%d of %d occurrences are in files importing %s (%q)", kept, len(hits), label, subject)
	if skipped > 0 {
		reason += fmt.Sprintf("; %d files skipped", skipped)
	}
	return StatusVerified, reason
}

// advisorySymbolImportScope scopes an advisory symbol occurrence to the import
// paths the advisory lists for the symbol's package. A listed import path is
// matched exactly: a symbol New in a package whose vulnerable path is
// sdk/resource must not count in files importing sdk/trace. Only a package
// with no listed import paths falls back to its path and the packages below
// it.
func advisorySymbolImportScope(adv *Advisory, subject string) (exact map[string]bool, prefixes []string) {
	exact = map[string]bool{}
	if adv == nil {
		return exact, nil
	}
	subject = strings.TrimSpace(subject)
	last := lastSegment(subject, ".")
	// A package path can appear in several merged advisory entries; one entry
	// listing import paths must narrow the scope for every entry of it.
	listed := map[string]bool{}
	for _, p := range adv.GoPackages() {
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
	matched := map[string]bool{}
	for _, p := range adv.GoPackages() {
		if !affectedPackageNamesSymbol(p, subject, last) {
			continue
		}
		if pkg := strings.TrimSpace(p.Package); pkg != "" {
			matched[pkg] = true
		}
		for _, ip := range p.ImportPaths {
			if ip = strings.TrimSpace(ip); ip != "" {
				exact[ip] = true
			}
		}
	}
	for pkg := range matched {
		if listed[pkg] {
			for _, p := range adv.GoPackages() {
				if strings.TrimSpace(p.Package) != pkg {
					continue
				}
				for _, ip := range p.ImportPaths {
					if ip = strings.TrimSpace(ip); ip != "" {
						exact[ip] = true
					}
				}
			}
			continue
		}
		exact[pkg] = true
		prefixes = append(prefixes, pkg)
	}
	sort.Strings(prefixes)
	if len(exact) == 0 {
		return advisoryImportMatchers(adv)
	}
	return exact, prefixes
}

// affectedPackageNamesSymbol reports whether one advisory entry names subject,
// either exactly or by its last dot segment.
func affectedPackageNamesSymbol(p AffectedPackage, subject, last string) bool {
	for _, sym := range p.Symbols {
		sym = strings.TrimSpace(sym)
		if sym == "" {
			continue
		}
		symLast := lastSegment(sym, ".")
		if sym == subject || symLast == subject || sym == last || symLast == last {
			return true
		}
	}
	return false
}

// advisoryImportMatchers splits the advisory's import surface into exact
// import paths and package prefixes. A package with listed import paths is
// matched by those paths exactly: a sibling package such as protobuf/proto
// does not stand in for the vulnerable protobuf/encoding/protojson. A package
// with no listed import paths falls back to its path and the packages below
// it.
func advisoryImportMatchers(adv *Advisory) (exact map[string]bool, prefixes []string) {
	exact = map[string]bool{}
	if adv == nil {
		return exact, nil
	}
	// A package path can appear in several merged advisory entries; one entry
	// listing import paths must narrow the scope for every entry of it.
	listed := map[string]bool{}
	for _, p := range adv.GoPackages() {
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
	pkgs := map[string]bool{}
	for _, p := range adv.GoPackages() {
		if pkg := strings.TrimSpace(p.Package); pkg != "" {
			pkgs[pkg] = true
		}
		for _, ip := range p.ImportPaths {
			if ip = strings.TrimSpace(ip); ip != "" {
				exact[ip] = true
			}
		}
	}
	for pkg := range pkgs {
		if listed[pkg] {
			continue
		}
		exact[pkg] = true
		prefixes = append(prefixes, pkg)
	}
	sort.Strings(prefixes)
	return exact, prefixes
}

// advisoryImportScopeLabel names the import scope of a reason. A package path
// that stands for its children is marked as such so a reader sees why a child
// import counted.
func advisoryImportScopeLabel(exact map[string]bool, prefixes []string) string {
	prefixSet := map[string]bool{}
	parts := make([]string, 0, len(exact)+len(prefixes))
	for _, p := range prefixes {
		p = strings.TrimSpace(p)
		if p == "" || prefixSet[p] {
			continue
		}
		prefixSet[p] = true
		parts = append(parts, p+" and its subpackages")
	}
	var exactPaths []string
	for p := range exact {
		if p == "" || prefixSet[p] {
			continue
		}
		exactPaths = append(exactPaths, p)
	}
	sort.Strings(exactPaths)
	parts = append(parts, exactPaths...)
	if len(parts) == 0 {
		return "(no advisory import path)"
	}
	return strings.Join(parts, ", ")
}

// fileImportsAdvisoryPackage reports whether one snapshot file imports an
// advisory path. ok is false when the file cannot be read or parsed; such a
// file is skipped, never counted against the file.
func fileImportsAdvisoryPackage(env Env, path string, exact map[string]bool, prefixes []string) (matched, ok bool) {
	_, full, err := snapshotPath(env.Repo, path)
	if err != nil {
		return false, false
	}
	info, err := os.Stat(full)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return false, false
	}
	f, err := parser.ParseFile(token.NewFileSet(), full, nil, parser.ImportsOnly)
	if err != nil || f == nil {
		return false, false
	}
	for _, spec := range f.Imports {
		importPath, uerr := strconv.Unquote(spec.Path.Value)
		if uerr != nil {
			continue
		}
		if matchesAdvisoryImport(importPath, exact, prefixes) {
			return true, true
		}
	}
	return false, true
}

// matchesAdvisoryImport reports whether an import path names the vulnerable
// package: an exact advisory path or a package below an advisory package.
func matchesAdvisoryImport(importPath string, exact map[string]bool, prefixes []string) bool {
	if exact[importPath] {
		return true
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(importPath, prefix+"/") {
			return true
		}
	}
	return false
}

// checkTransitiveImport measures whether the third-party source named by
// subject reaches an advisory package, directly or through one more vendored
// module import hop. A first-party import absence does not close the case when
// a dependency reaches the vulnerable package.
func checkTransitiveImport(ctx context.Context, env Env, subject string) (VerifyStatus, string) {
	exact, prefixes := advisoryImportMatchers(env.Advisory)
	if len(exact) == 0 {
		return StatusUnverified, "advisory names no import path or package"
	}
	graph, graphErr := LoadModuleGraph(env.Repo)
	dir, display, ok := thirdPartySourceDir(env, graph, subject)
	if !ok {
		return StatusUnverified, fmt.Sprintf("source of %s is unavailable", subject)
	}
	var direct map[string]string
	walkSkipped := 0
	var walkErr error
	if graphErr == nil {
		direct, walkSkipped, walkErr = directAdvisoryImporters(ctx, env, graph, exact, prefixes)
	} else if vendorTreeExists(env.Repo) {
		// A vendored snapshot without a readable module graph has no measurable
		// direct set; a direct edge can still verify below, but a negative
		// result would not be complete.
		walkErr = fmt.Errorf("module graph: %w", graphErr)
	}
	match, sourceSkipped, err := scanTransitiveImports(ctx, dir, display, exact, prefixes, direct, graph)
	if err != nil {
		return StatusUnverified, err.Error()
	}
	if match.file != "" {
		if match.advisoryPath != "" {
			return StatusVerified, fmt.Sprintf("%s:%d imports %s, which imports %s",
				match.file, match.line, match.importPath, match.advisoryPath)
		}
		return StatusVerified, fmt.Sprintf("%s:%d imports %s", match.file, match.line, match.importPath)
	}
	if walkErr != nil {
		return StatusUnverified, walkErr.Error()
	}
	if skipped := walkSkipped + sourceSkipped; skipped > 0 {
		return StatusUnverified, fmt.Sprintf("scan incomplete: %d files skipped", skipped)
	}
	return StatusRefuted, fmt.Sprintf("no file under %s imports an advisory package", subject)
}

// checkFixedCodePresent compares the vulnerable packages of the module named
// by subject between the installed version and the first fixed release.
// Byte-identical packages are a code fact: the installed version already
// carries the fix, even when its semver lies inside the affected range.
func checkFixedCodePresent(ctx context.Context, env Env, c *Claim, subject string) (VerifyStatus, string) {
	if subject == "" {
		return StatusUnverified, "subject is empty"
	}
	if !validModulePath(subject) {
		return StatusUnverified, fmt.Sprintf("subject %q is not a module path", subject)
	}
	if c.Scope != "" && c.Scope != Scope(moduleScopePrefix+subject) {
		return StatusUnverified, fmt.Sprintf("fixed_code_present scope must be empty or module:%s", subject)
	}
	res, err := measureFixCheck(ctx, env, subject)
	if err != nil {
		return StatusUnverified, err.Error()
	}
	switch res.status {
	case fixCheckIdentical:
		return StatusVerified, fmt.Sprintf("installed %s and fixed %s carry byte-identical vulnerable packages (%d): %s",
			res.installed, res.fixed, len(res.symbols), fixCheckSymbolList(res, func(s fixCheckSymbolResult) bool {
				return s.status == fixCheckIdentical
			}))
	case fixCheckDiffers:
		differing := 0
		for _, sym := range res.symbols {
			if sym.status == fixCheckDiffers {
				differing++
			}
		}
		return StatusRefuted, fmt.Sprintf("installed %s and fixed %s differ in %d of %d vulnerable packages: %s",
			res.installed, res.fixed, differing, len(res.symbols), fixCheckSymbolList(res, func(s fixCheckSymbolResult) bool {
				return s.status == fixCheckDiffers
			}))
	default:
		reason := fmt.Sprintf("fixcheck for %s is unknown", subject)
		if res.note != "" {
			reason += ": " + res.note
		}
		return StatusUnverified, reason
	}
}

// fixCheckSymbolList names the symbols whose comparison status matches keep.
func fixCheckSymbolList(res fixCheckResult, keep func(fixCheckSymbolResult) bool) string {
	list := make([]string, 0, len(res.symbols))
	for _, sym := range res.symbols {
		if keep(sym) {
			list = append(list, sym.symbol)
		}
	}
	return strings.Join(list, ", ")
}

// thirdPartySourceDir finds the readable source of a dependency module or
// package path: the vendor tree first, then the materialized module sources.
func thirdPartySourceDir(env Env, graph *ModuleGraph, subject string) (dir, display string, ok bool) {
	subject = strings.TrimSpace(subject)
	if !validModulePath(subject) {
		return "", "", false
	}
	if strings.TrimSpace(env.Repo) != "" {
		if d := filepath.Join(env.Repo, "vendor", filepath.FromSlash(subject)); isSourceDir(d) {
			return d, "vendor/" + subject, true
		}
	}
	if mod, found := advisoryModuleFor(graph, subject); found && mod.Path != "" {
		if strings.TrimSpace(env.Repo) != "" {
			if d := filepath.Join(env.Repo, "vendor", filepath.FromSlash(mod.Path)); isSourceDir(d) {
				return d, "vendor/" + mod.Path, true
			}
		}
		if dir, version, found := env.Sources.Resolve(mod.Path); found {
			return dir, "mod:" + mod.Path + "@" + version, true
		}
	}
	if dir, version, modPath, found := resolveSourceModule(env.Sources, subject); found {
		return dir, "mod:" + modPath + "@" + version, true
	}
	return "", "", false
}

// vendorTreeExists reports whether repo has a vendor directory to walk.
func vendorTreeExists(repo string) bool {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return false
	}
	return isSourceDir(filepath.Join(repo, "vendor"))
}

// resolveSourceModule resolves an exact module or the longest module prefix of
// a package path to a readable source directory.
func resolveSourceModule(sources *ModuleSources, subject string) (dir, version, modPath string, ok bool) {
	modPath = sourceModulePath(sources, subject)
	if modPath == "" {
		return "", "", "", false
	}
	dir, version, ok = sources.Resolve(modPath)
	return dir, version, modPath, ok
}

// sourceModulePath names the dependency module that owns a path: the exact
// module when the sources hold it, else the longest module prefix.
func sourceModulePath(sources *ModuleSources, subject string) string {
	if sources == nil || subject == "" {
		return ""
	}
	if _, _, ok := sources.Resolve(subject); ok {
		return subject
	}
	best := ""
	for path := range sources.Dirs {
		if path == "" || !strings.HasPrefix(subject, path+"/") {
			continue
		}
		if len(path) > len(best) {
			best = path
		}
	}
	for path := range sources.Vendored {
		if path == "" || !strings.HasPrefix(subject, path+"/") {
			continue
		}
		if len(path) > len(best) {
			best = path
		}
	}
	return best
}

// validModulePath rejects a subject that is not a relative import path: an
// absolute path or a parent segment could escape the source root.
func validModulePath(subject string) bool {
	if subject == "" || strings.HasPrefix(subject, "/") || filepath.IsAbs(subject) {
		return false
	}
	for _, seg := range strings.Split(subject, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// transitiveImportMatch is one concrete import edge found under a dependency's
// source. advisoryPath is set only for a two-hop edge: the imported package
// belongs to a vendored module that directly imports an advisory package.
type transitiveImportMatch struct {
	file         string
	line         int
	importPath   string
	advisoryPath string
}

// directAdvisoryImporters walks vendor/ once and returns every vendored module
// that a non-test .go file shows importing an advisory import path or a child
// of an advisory package. The value is the import path that made the module
// direct. The advisory modules' own vendor directories are excluded: their
// internal imports are not third-party reachability evidence.
func directAdvisoryImporters(ctx context.Context, env Env, graph *ModuleGraph, exact map[string]bool, prefixes []string) (map[string]string, int, error) {
	direct := map[string]string{}
	repo := strings.TrimSpace(env.Repo)
	if repo == "" {
		return direct, 0, nil
	}
	vendorRoot := filepath.Join(repo, "vendor")
	if !isSourceDir(vendorRoot) {
		return direct, 0, nil
	}
	if graph == nil {
		return direct, 0, fmt.Errorf("transitive import %s: module graph unavailable", vendorRoot)
	}
	vendored := make(map[string]bool, len(graph.Modules))
	for _, mod := range graph.Modules {
		if mod.Path == "" {
			continue
		}
		if isSourceDir(filepath.Join(vendorRoot, filepath.FromSlash(mod.Path))) {
			vendored[mod.Path] = true
		}
	}
	excluded := advisoryVendorPrefixes(env, graph, env.Advisory)
	skipped := 0
	seen := 0
	walkErr := filepath.WalkDir(vendorRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == vendorRoot {
			return nil
		}
		if seen%scanCtxCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		seen++
		if d.Type()&fs.ModeSymlink != 0 || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, relErr := filepath.Rel(repo, path)
		if relErr != nil {
			skipped++
			return nil
		}
		rel = filepath.ToSlash(rel)
		if underVendorPrefixes(rel, excluded) {
			return nil
		}
		mod := longestGraphModule(graph, strings.TrimPrefix(rel, "vendor/"))
		if mod == "" || !vendored[mod] {
			return nil
		}
		if _, found := direct[mod]; found {
			return nil
		}
		importPath, ok := fileAdvisoryImportLine(path, exact, prefixes)
		if !ok {
			skipped++
			return nil
		}
		if importPath != "" {
			direct[mod] = importPath
		}
		return nil
	})
	if walkErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return direct, skipped, ctxErr
		}
		return direct, skipped, fmt.Errorf("transitive import %s: %w", vendorRoot, walkErr)
	}
	return direct, skipped, nil
}

// fileAdvisoryImportLine scans one vendored file for a literal quoted advisory
// import path. ok is false when the file cannot be read or scanned within the
// search limits; such a file makes the direct set incomplete.
func fileAdvisoryImportLine(path string, exact map[string]bool, prefixes []string) (importPath string, ok bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), scanMaxLineBytes)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if p := quotedAdvisoryImport(line, exact, prefixes); p != "" {
			return p, true
		}
	}
	if err := scanner.Err(); err != nil {
		return "", false
	}
	return "", true
}

// quotedAdvisoryImport returns the first double-quoted advisory import path on
// one line: the literal `"<import path>"` occurrence a search would measure.
func quotedAdvisoryImport(line string, exact map[string]bool, prefixes []string) string {
	for i := 0; i < len(line); i++ {
		if line[i] != '"' {
			continue
		}
		end := strings.IndexByte(line[i+1:], '"')
		if end < 0 {
			return ""
		}
		candidate := line[i+1 : i+1+end]
		if matchesAdvisoryImport(candidate, exact, prefixes) {
			return candidate
		}
		i += end + 1
	}
	return ""
}

// scanTransitiveImports walks the dependency source for the first file that
// imports an advisory package, directly or through a module in the direct set.
// A direct edge wins over a two-hop edge so the reason names the shorter path.
func scanTransitiveImports(ctx context.Context, root, display string, exact map[string]bool, prefixes []string, direct map[string]string, graph *ModuleGraph) (transitiveImportMatch, int, error) {
	var match transitiveImportMatch
	skipped := 0
	seen := 0
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		if seen%scanCtxCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		seen++
		if d.Type()&fs.ModeSymlink != 0 || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		edges, ok := fileImportEdges(path)
		if !ok {
			skipped++
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = name
		}
		file := display + "/" + filepath.ToSlash(rel)
		for _, edge := range edges {
			if matchesAdvisoryImport(edge.path, exact, prefixes) {
				match = transitiveImportMatch{file: file, line: edge.line, importPath: edge.path}
				return fs.SkipAll
			}
		}
		if match.file != "" || len(direct) == 0 || graph == nil {
			return nil
		}
		for _, edge := range edges {
			mod := longestGraphModule(graph, edge.path)
			if mod == "" {
				continue
			}
			if advisoryPath := direct[mod]; advisoryPath != "" {
				match = transitiveImportMatch{
					file:         file,
					line:         edge.line,
					importPath:   edge.path,
					advisoryPath: advisoryPath,
				}
				break
			}
		}
		return nil
	})
	if walkErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return transitiveImportMatch{}, 0, ctxErr
		}
		return transitiveImportMatch{}, 0, fmt.Errorf("transitive import %s: %w", root, walkErr)
	}
	return match, skipped, nil
}

// importEdge is one import path and the line that declares it.
type importEdge struct {
	path string
	line int
}

// fileImportEdges reads one dependency file's import block. ok is false when
// the file cannot be read or parsed.
func fileImportEdges(path string) ([]importEdge, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return nil, false
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
	if err != nil || f == nil {
		return nil, false
	}
	edges := make([]importEdge, 0, len(f.Imports))
	for _, spec := range f.Imports {
		p, uerr := strconv.Unquote(spec.Path.Value)
		if uerr != nil {
			continue
		}
		edges = append(edges, importEdge{path: p, line: fset.Position(spec.Pos()).Line})
	}
	return edges, true
}

func checkModuleVersion(env Env, c *Claim, subject string) (VerifyStatus, string) {
	if subject == "" {
		return StatusUnverified, "subject is empty"
	}
	want := strings.TrimSpace(c.Want)
	if want == "" {
		return StatusUnverified, "want is empty"
	}
	graph, err := LoadModuleGraph(env.Repo)
	if err != nil {
		return StatusUnverified, "module graph: " + err.Error()
	}
	mod, found := lookupClaimModule(graph, subject)
	advisoryStatus := ClassifyVersion(env.Advisory, subject, mod.Version)
	if strings.EqualFold(want, "absent") {
		if !found {
			return StatusVerified, fmt.Sprintf("module %s is absent; advisory: %s", subject, ClassifyVersion(env.Advisory, subject, ""))
		}
		return StatusRefuted, fmt.Sprintf("module %s is present at %s; advisory: %s", subject, claimVersion(mod), advisoryStatus)
	}
	if !found {
		return StatusRefuted, fmt.Sprintf("module %s is absent; want %s; advisory: %s", subject, want, ClassifyVersion(env.Advisory, subject, ""))
	}
	if versionEqual(mod.Version, want) {
		return StatusVerified, fmt.Sprintf("module %s is %s; want %s; advisory: %s", subject, claimVersion(mod), want, advisoryStatus)
	}
	return StatusRefuted, fmt.Sprintf("module %s is %s; want %s; advisory: %s", subject, claimVersion(mod), want, advisoryStatus)
}

func checkQuote(env Env, c *Claim, subject string) (VerifyStatus, string) {
	if subject == "" {
		return StatusUnverified, "subject is empty"
	}
	if c.Quote == "" {
		return StatusUnverified, "quote is empty"
	}
	full, display, err := resolveEnvFile(env, c.Subject)
	if err != nil {
		return StatusUnverified, "quote: " + err.Error()
	}
	// Quote verification reads the file's real bytes: the read observation's
	// 512-byte line view never decides a quote claim.
	data, err := os.ReadFile(full)
	if err != nil {
		if os.IsNotExist(err) {
			return StatusRefuted, fmt.Sprintf("file %s not found", display)
		}
		return StatusUnverified, fmt.Sprintf("quote: read %s: %v", display, err)
	}
	if strings.Contains(string(data), c.Quote) {
		return StatusVerified, fmt.Sprintf("quote found verbatim in %s", display)
	}
	return StatusRefuted, fmt.Sprintf("quote not found in %s", display)
}

// resolveEnvFile resolves a claim's file subject. A subject that starts with a
// materialized module path is read from that module's source; everything else
// is snapshot-relative.
func resolveEnvFile(env Env, subject string) (full, display string, err error) {
	if modPath, rel, ok := env.Sources.fileSubject(subject); ok {
		if dir, version, found := env.Sources.Resolve(modPath); found {
			root := dir
			if resolved, rerr := filepath.EvalSymlinks(dir); rerr == nil {
				root = resolved
			}
			clean, fullPath, cerr := containedPath(root, rel)
			if cerr == nil {
				return fullPath, "mod:" + modPath + "@" + version + "/" + filepath.ToSlash(clean), nil
			}
		}
	}
	clean, fullPath, err := snapshotPath(env.Repo, subject)
	if err != nil {
		return "", "", err
	}
	return fullPath, filepath.ToSlash(clean), nil
}

func (s *ModuleSources) fileSubject(subject string) (modPath, rel string, ok bool) {
	if s == nil {
		return "", "", false
	}
	for path := range s.Dirs {
		if path == "" || !strings.HasPrefix(subject, path+"/") {
			continue
		}
		if len(path) > len(modPath) {
			modPath = path
		}
	}
	if modPath == "" {
		return "", "", false
	}
	return modPath, subject[len(modPath)+1:], true
}

func lookupClaimModule(graph *ModuleGraph, path string) (Module, bool) {
	if graph == nil {
		return Module{}, false
	}
	if mod, ok := graph.Lookup(path); ok {
		return mod, true
	}
	if graph.MainPath != "" && graph.MainPath == path {
		return Module{Path: path}, true
	}
	return Module{}, false
}

func claimVersion(mod Module) string {
	if strings.TrimSpace(mod.Version) == "" {
		return "(main module)"
	}
	return mod.Version
}

func describeHits(hits []Hit, singular, plural, subject string, scope Scope) string {
	noun := singular
	if len(hits) != 1 {
		noun = plural
	}
	first := hits[0]
	return fmt.Sprintf("%d %s of %q in %s (%s:%d)", len(hits), noun, subject, scope, first.Path, first.Line)
}

// ClassifyVersion applies the advisory's Go-ecosystem ranges to one installed
// module version. Only affected entries naming pkg participate. An entry with
// no usable semantic-version facts is unknown, never not_affected.
func ClassifyVersion(a *Advisory, pkg, version string) VersionStatus {
	if a == nil || strings.TrimSpace(pkg) == "" || strings.TrimSpace(version) == "" {
		return VersionUnknown
	}
	matched := false
	affected := false
	unknown := false
	notAffected := false
	for _, p := range a.GoPackages() {
		if p.Package != pkg {
			continue
		}
		matched = true
		switch classifyPackageVersion(p, version) {
		case VersionAffected:
			affected = true
		case VersionUnknown:
			unknown = true
		case VersionNotAffected:
			notAffected = true
		}
	}
	switch {
	case !matched:
		return VersionUnknown
	case affected:
		return VersionAffected
	case unknown:
		return VersionUnknown
	case notAffected:
		return VersionNotAffected
	default:
		return VersionUnknown
	}
}

func classifyPackageVersion(p AffectedPackage, version string) VersionStatus {
	v := normalizeModuleVersion(version)
	if v == "" {
		return VersionUnknown
	}
	for _, candidate := range p.Versions {
		if versionEqual(v, candidate) {
			return VersionAffected
		}
	}
	if len(p.Intervals) == 0 {
		if len(p.Versions) > 0 {
			return VersionNotAffected
		}
		return VersionUnknown
	}

	indeterminate := false
	for _, iv := range p.Intervals {
		if !isOpenStart(iv.Introduced) {
			lo := normalizeModuleVersion(iv.Introduced)
			if lo == "" {
				indeterminate = true
				continue
			}
			if semver.Compare(v, lo) < 0 {
				continue
			}
		}
		upper := iv.Fixed
		inclusive := false
		if upper == "" && iv.LastAffected != "" {
			upper = iv.LastAffected
			inclusive = true
		}
		if upper == "" {
			return VersionAffected
		}
		hi := normalizeModuleVersion(upper)
		if hi == "" {
			indeterminate = true
			continue
		}
		cmp := semver.Compare(v, hi)
		if inclusive {
			if cmp <= 0 {
				return VersionAffected
			}
		} else if cmp < 0 {
			return VersionAffected
		}
	}
	if indeterminate {
		return VersionUnknown
	}
	return VersionNotAffected
}

func normalizeModuleVersion(version string) string {
	v := strings.TrimSpace(version)
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return ""
	}
	return semver.Canonical(v)
}

// versionEqual compares two module versions canonically and falls back to raw
// string equality when either side is not semantic-version syntax.
func versionEqual(a, b string) bool {
	av := normalizeModuleVersion(a)
	bv := normalizeModuleVersion(b)
	if av == "" || bv == "" {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	return semver.Compare(av, bv) == 0
}

func isOpenStart(introduced string) bool {
	s := strings.TrimSpace(introduced)
	return s == "" || s == "0" || s == "0.0.0"
}

// sourceModuleKeys lists the modules whose source is readable for this run,
// sorted so a lookup order is stable across runs.
func sourceModuleKeys(env Env) []string {
	if env.Sources == nil {
		return nil
	}
	keys := make([]string, 0, len(env.Sources.Dirs))
	for k := range env.Sources.Dirs {
		if _, _, ok := env.Sources.Resolve(k); ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}
