package triage

import (
	"bufio"
	"context"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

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
	// Entry, Bound and the companion coverage fields are measurements of this
	// run. A direct caller may have authored any value; never trust it.
	c.Entry = noAdvisoryEntry
	if !env.binderTrusted {
		c.boundEntry = noAdvisoryEntry
		c.boundEntrySet = false
	}
	c.coverageModule = ""
	c.graphAllEntries = false
	c.graphEntries = nil
	c.graphRecord = ""
	c.graphPackage = ""
	c.graphModule = ""
	c.entryOwners = nil
	if !env.binderTrusted {
		c.boundPackage = ""
		c.boundDeclaration = ""
	}
	c.OwnerModule = ""
	c.generatedModules = nil
	c.generatedPackages = nil
	c.fixedCodeComplete = false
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
		owners, witnesses := advisoryEntriesForSymbolMeasurement(ctx, env, c.Scope, c.Check, c.Subject, hits)
		if !stampEntry(env, c, owners) {
			return StatusUnverified, entryVerificationReason(env)
		}
		preferred := ""
		if witness, ok := witnesses[c.Entry]; ok {
			preferred = witness.packagePath
		}
		setClaimOwnerModule(env, c, c.Entry, preferred)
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
			return checkImportScopedOccurrence(env, c, subject, hits, cov)
		}
		owners := advisoryEntriesForSubject(env.Advisory, *c, subject)
		if !stampEntry(env, c, owners) {
			return StatusUnverified, entryVerificationReason(env)
		}
		setClaimOwnerModule(env, c, c.Entry, subject)
		if c.Check == CheckOccurrence {
			if len(hits) > 0 {
				return StatusVerified, describeHits(hits, "occurrence", "occurrences", c.Subject, c.Scope)
			}
			return StatusRefuted, fmt.Sprintf("0 occurrences of %q in %s", c.Subject, c.Scope)
		}
		// An absence of an import path is measured on complete string
		// literals: a child import or a bare mention of the same text is not
		// the package's usage. The raw occurrence keeps the whole search.
		pathSubject := importPathSubject(subject)
		quoted := hits
		if pathSubject {
			quoted = quotedPathHits(hits, subject)
		}
		if len(quoted) > 0 {
			if pathSubject {
				return StatusRefuted, describeHits(quoted, "quoted occurrence", "quoted occurrences", c.Subject, c.Scope)
			}
			return StatusRefuted, describeHits(quoted, "occurrence", "occurrences", c.Subject, c.Scope)
		}
		if cov.Skipped > 0 {
			return StatusUnverified, fmt.Sprintf("scan incomplete: %d files skipped", cov.Skipped)
		}
		if pathSubject {
			return StatusVerified, fmt.Sprintf("0 quoted occurrences of %q in %s", c.Subject, c.Scope)
		}
		return StatusVerified, fmt.Sprintf("0 occurrences of %q in %s", c.Subject, c.Scope)

	case CheckTransitiveImport:
		if subject == "" {
			return StatusUnverified, "subject is empty"
		}
		return checkTransitiveImport(ctx, env, c, subject)

	case CheckFixedCodePresent:
		return checkFixedCodePresent(ctx, env, c, subject)

	case CheckReleaseCodeMatches:
		return checkReleaseCodeMatches(ctx, env, c, subject)

	case CheckGeneratedCode:
		return checkGeneratedCode(ctx, env, c, subject)

	case CheckGovulncheckReachable, CheckGovulncheckUnreachable:
		return checkGovulncheckFinding(ctx, env, c)

	case CheckModuleVersion:
		return checkModuleVersion(env, c, subject)

	case CheckQuote:
		return checkQuote(env, c, subject)

	case CheckPreconditionNotUsed:
		return checkPreconditionNotUsed(ctx, env, c, subject)

	case CheckOther:
		return StatusUnverified, `check "other" is supporting only`

	default:
		return StatusUnverified, fmt.Sprintf("unknown check %q", c.Check)
	}
}

// importPathSubject reports whether subject names an import path rather than
// an identifier or free text: it contains a slash and no whitespace. Only such
// a subject can be measured as a complete quoted import.
func importPathSubject(subject string) bool {
	return strings.Contains(subject, "/") && !strings.ContainsFunc(subject, unicode.IsSpace)
}

// quotedPathHits keeps the hits whose line holds subject as a complete Go
// string literal, in either quote style. Each matching line counts once.
func quotedPathHits(hits []Hit, subject string) []Hit {
	var out []Hit
	for _, hit := range hits {
		if strings.Contains(hit.Text, `"`+subject+`"`) || strings.Contains(hit.Text, "`"+subject+"`") {
			out = append(out, hit)
		}
	}
	return out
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
// A comment mention, the symbol's own declaration and a call on another
// explicit receiver type never make it live: the question is whether the
// library's code in the declaring package invokes that method. A qualified
// subject is searched by the bare method name so a method value is visible;
// individual AST selectors decide the receiver.
func checkSymbolCallSites(ctx context.Context, env Env, c *Claim, subject string) (VerifyStatus, string) {
	name := lastSegment(subject, ".")
	search := name + "("
	if strings.Contains(subject, ".") {
		search = name
	}
	hits, cov, err := SearchHits(ctx, env, c.Scope, search)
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
	wholeTree := c.Scope == ScopeAllGo
	if wholeTree && c.Check == CheckSymbolLive {
		return StatusUnverified, "symbol_live needs a dependency source scope (module:<path> or vendor)"
	}
	// Over the whole build closure the declaring source may live outside the
	// snapshot: a module the product requires but does not vendor. Its every
	// package is part of the negative's closure, and without its source the
	// measurement is incomplete rather than zero.
	var closure symbolClosureMeasurement
	if wholeTree && c.Check == CheckSymbolNotLive {
		closure, err = measureSymbolClosure(ctx, env, subject, name)
		if err != nil {
			return StatusUnverified, err.Error()
		}
		if closure.unavailable != "" {
			return StatusUnverified, fmt.Sprintf("build closure incomplete: source of %s unavailable", closure.unavailable)
		}
		if closure.skipped > skipped {
			skipped = closure.skipped
		}
	}
	if skipped > 0 {
		return StatusUnverified, fmt.Sprintf("scan incomplete: %d files skipped", skipped)
	}
	if len(decls) == 0 && !wholeTree {
		return StatusUnverified, fmt.Sprintf("symbol not declared in %s: %s", c.Scope, name)
	}
	hits = append(hits, closure.hits...)
	decls = append(decls, closure.decls...)
	if len(decls) == 0 {
		return StatusUnverified, fmt.Sprintf("symbol not declared in %s nor in an affected module source: %s", c.Scope, name)
	}
	sortHits(hits)
	dirs := make(map[string]bool, len(decls))
	for _, h := range decls {
		dirs[hitDir(h.Path)] = true
	}
	classifier := newSymbolHitClassifier(env, subject, name)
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
		if classifier.classify(h) == symbolCallNone {
			continue
		}
		callSites = append(callSites, h)
	}
	dirList := make([]string, 0, len(dirs))
	for dir := range dirs {
		dirList = append(dirList, dir)
	}
	sort.Strings(dirList)
	measured := callSites
	if c.Check == CheckSymbolNotLive {
		measured = decls
	}
	owners, witnesses := advisoryEntriesForSymbolMeasurement(ctx, env, c.Scope, c.Check, subject, measured)
	if !stampEntry(env, c, owners) {
		return StatusUnverified, entryVerificationReason(env)
	}
	preferred := ""
	if witness, ok := witnesses[c.Entry]; ok {
		preferred = witness.packagePath
	}
	setClaimOwnerModule(env, c, c.Entry, preferred)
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

// symbolClosureModule is one dependency module whose packages can contain the
// claimed symbol and therefore belong to an all_go symbol_not_live closure.
// inSnapshot marks source the all_go walk already covers (vendor or another
// directory below the product root); scanning it again would double-count.
type symbolClosureModule struct {
	path       string
	available  bool
	inSnapshot bool
}

// symbolClosureMeasurement is what the declaring modules outside the snapshot
// contribute to an all_go symbol_not_live measurement: their declaration
// lines, their call sites, and the incompleteness facts that veto a zero.
type symbolClosureMeasurement struct {
	hits        []Hit
	decls       []Hit
	skipped     int
	unavailable string
}

// measureSymbolClosure searches every package of the modules that can declare
// the symbol for declarations and call sites. A module whose source all_go
// already walks is skipped so its files count once. A required module without
// readable source makes the closure incomplete; that is never a zero.
func measureSymbolClosure(ctx context.Context, env Env, subject, name string) (symbolClosureMeasurement, error) {
	var m symbolClosureMeasurement
	mods, err := symbolClosureModules(env, subject, name)
	if err != nil {
		return m, err
	}
	for _, mod := range mods {
		if err := ctx.Err(); err != nil {
			return m, err
		}
		if mod.inSnapshot {
			continue
		}
		if !mod.available {
			m.unavailable = mod.path
			return m, nil
		}
		scope := Scope(moduleScopePrefix + mod.path)
		decls, declCov, err := DeclarationHits(ctx, env, scope, name)
		if err != nil {
			return m, err
		}
		search := name + "("
		if strings.Contains(subject, ".") {
			search = name
		}
		hits, hitCov, err := SearchHits(ctx, env, scope, search)
		if err != nil {
			return m, err
		}
		m.decls = append(m.decls, decls...)
		m.hits = append(m.hits, hits...)
		if declCov.Skipped > m.skipped {
			m.skipped = declCov.Skipped
		}
		if hitCov.Skipped > m.skipped {
			m.skipped = hitCov.Skipped
		}
	}
	sortHits(m.decls)
	sortHits(m.hits)
	return m, nil
}

// symbolClosureModules lists the dependency modules that can declare subject:
// the advisory Go entries that name the symbol, or name none at all (a
// package-wide record). Every advisory package and import path is resolved to
// the longest module prefix over the product graph and over the source keys,
// so a module the graph lists but the sources omit becomes a candidate with
// available=false. An advisory path no module claims is still part of the
// closure: its source is unknown, never zero.
func symbolClosureModules(env Env, subject, name string) ([]symbolClosureModule, error) {
	adv := env.Advisory
	if adv == nil || len(adv.GoPackages()) == 0 {
		return readableSourceModules(env), nil
	}
	entries := make([]AffectedPackage, 0, len(adv.GoPackages()))
	for _, p := range adv.GoPackages() {
		if advisoryEntryNamesSymbol(p, subject, name) {
			entries = append(entries, p)
		}
	}
	if len(entries) == 0 {
		return readableSourceModules(env), nil
	}
	graph, err := LoadModuleGraph(env.Repo)
	if err != nil {
		return nil, fmt.Errorf("build closure incomplete: %w", err)
	}
	seen := map[string]bool{}
	var mods []symbolClosureModule
	add := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		dir, _, available := env.Sources.Resolve(path)
		inSnapshot := available && pathWithinRoot(env.Repo, dir)
		// A vendored module is already walked by all_go even when no
		// ModuleSources entry records it: its files are under the product.
		if !inSnapshot && isSourceDir(filepath.Join(env.Repo, "vendor", filepath.FromSlash(path))) {
			inSnapshot = true
		}
		mods = append(mods, symbolClosureModule{
			path:       path,
			available:  available,
			inSnapshot: inSnapshot,
		})
	}
	for _, p := range entries {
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
			if mod, ok := advisoryPathModule(env, graph, key); ok {
				add(mod)
				continue
			}
			// A module-shaped advisory path that neither the graph nor any
			// source claims cannot be excluded from the build closure: the
			// unlisted module's source is unavailable, which is never a zero.
			if strings.Contains(key, "/") {
				add(key)
			}
		}
	}
	if len(mods) == 0 {
		return readableSourceModules(env), nil
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].path < mods[j].path })
	return mods, nil
}

// advisoryPathModule resolves an advisory package or import path to the
// selected module that provides it: the longest module path over both the
// product graph and every recorded source key that is the path itself or a
// `/`-boundary prefix of it. A nested module wins over its parent, and a
// sibling that only shares a string prefix (example.com/x against
// example.com/x2/pkg) does not match.
func advisoryPathModule(env Env, graph *ModuleGraph, key string) (string, bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", false
	}
	best := ""
	consider := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" || len(path) <= len(best) {
			return
		}
		if key == path || strings.HasPrefix(key, path+"/") {
			best = path
		}
	}
	if graph != nil {
		for _, m := range graph.Modules {
			consider(m.Path)
		}
	}
	if env.Sources != nil {
		for path := range env.Sources.Dirs {
			consider(path)
		}
		for path := range env.Sources.Vendored {
			consider(path)
		}
		for path := range env.Sources.Versions {
			consider(path)
		}
	}
	return best, best != ""
}

// readableSourceModules lists the modules whose source MaterializeAdvisoryModules
// recorded for this run. It is the fallback only when no advisory entry for
// the symbol names a path that a module can claim: only source the runtime can
// read can be measured.
func readableSourceModules(env Env) []symbolClosureModule {
	var mods []symbolClosureModule
	for _, path := range sourceModuleKeys(env) {
		dir, _, _ := env.Sources.Resolve(path)
		mods = append(mods, symbolClosureModule{
			path:       path,
			available:  dir != "",
			inSnapshot: pathWithinRoot(env.Repo, dir),
		})
	}
	return mods
}

// advisoryEntryNamesSymbol reports whether an advisory Go entry can declare
// the claimed symbol: it lists the symbol, compared by the last dot segment
// the check measures, or lists no symbols at all, which is a package-wide
// record.
func advisoryEntryNamesSymbol(p AffectedPackage, subject, name string) bool {
	if len(p.Symbols) == 0 {
		return true
	}
	subject = strings.TrimSpace(subject)
	for _, sym := range p.Symbols {
		sym = strings.TrimSpace(sym)
		if sym == "" {
			continue
		}
		if sym == subject || lastSegment(sym, ".") == name {
			return true
		}
	}
	return false
}

// pathWithinRoot reports whether path is root itself or lies below it. Both
// sides are made absolute and symlink-resolved so a vendor tree reached
// through a different spelling is still recognized as part of the snapshot.
func pathWithinRoot(root, path string) bool {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(path) == "" {
		return false
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}
	if resolved, err := filepath.EvalSymlinks(absPath); err == nil {
		absPath = resolved
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// hitDir is the package directory of a hit, the empty string for the root.
func hitDir(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[:i]
	}
	return ""
}

// symbolCallClass is how one hit line uses a method name.
type symbolCallClass int

const (
	symbolCallNone symbolCallClass = iota
	symbolCallAmbiguous
	symbolCallMatch
)

// symbolHitClassifier resolves the receiver of every selector expression that
// names the subject's method on a hit line. A method is live when a selector
// or method expression names it on the advisory receiver type. A selector is
// not live only on a receiver the hit file and its package establish as
// another type: a plain struct the file declares, bound to that declaration
// at the selector, that the advisory receiver is not aliased or promoted to.
// Everything else (a variable, a parameter, an index, a call result, a field,
// an import, a type declared elsewhere, an interface, a struct that embeds
// something, an identity the package does not settle) is ambiguous and stays
// live, so a negative never turns an unproven receiver into absence.
type symbolHitClassifier struct {
	env       Env
	name      string
	receiver  string
	qualified bool
	declPkg   string
	mainPath  string
	pkgTypes  map[string]pkgTypeTable
	fset      *token.FileSet
	files     map[string]map[int]symbolCallClass
	failed    map[string]bool
}

func newSymbolHitClassifier(env Env, subject, name string) *symbolHitClassifier {
	parts := strings.Split(subject, ".")
	c := &symbolHitClassifier{
		env:       env,
		name:      name,
		qualified: len(parts) > 1,
		fset:      token.NewFileSet(),
		files:     map[string]map[int]symbolCallClass{},
		pkgTypes:  map[string]pkgTypeTable{},
		failed:    map[string]bool{},
	}
	if c.qualified {
		c.receiver = strings.Trim(parts[len(parts)-2], "()*[] \t")
	}
	c.declPkg = advisorySymbolPackage(env.Advisory, subject)
	if env.Graph != nil {
		c.mainPath = env.Graph.MainPath
	}
	return c
}

// classify reports how one hit line uses the symbol. An unreadable or
// unparseable hit file is ambiguous, never a negative.
func (c *symbolHitClassifier) classify(hit Hit) symbolCallClass {
	lines, cached := c.files[hit.Path]
	if !cached {
		parsed := false
		lines, parsed = c.classifyFile(hit.Path)
		c.files[hit.Path] = lines
		c.failed[hit.Path] = !parsed
	}
	if c.failed[hit.Path] {
		return symbolCallAmbiguous
	}
	return lines[hit.Line]
}

func (c *symbolHitClassifier) classifyFile(display string) (map[int]symbolCallClass, bool) {
	full := c.filePath(display)
	if full == "" {
		return nil, false
	}
	src, err := os.ReadFile(full)
	if err != nil || len(src) > scanMaxFileBytes {
		return nil, false
	}
	// Object resolution stays on: a receiver identifier is trusted only when
	// it resolves at the selector, so a local binding that shadows a type or an
	// import is never mistaken for it.
	file, err := parser.ParseFile(c.fset, display, src, 0)
	if err != nil || file == nil {
		return nil, false
	}
	lines := map[int]symbolCallClass{}
	record := func(line int, class symbolCallClass) {
		if line <= 0 {
			return
		}
		if class > lines[line] {
			lines[line] = class
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.SelectorExpr:
			if n.Sel == nil || n.Sel.Name != c.name {
				return true
			}
			class := symbolCallMatch
			if c.qualified {
				class = c.receiverClass(n.X, filepath.Dir(full), c.packagePath(display))
			}
			record(c.fset.Position(n.Pos()).Line, class)
			record(c.fset.Position(n.Sel.Pos()).Line, class)
		case *ast.CallExpr:
			fun, ok := n.Fun.(*ast.Ident)
			if !ok || fun.Name != c.name {
				return true
			}
			if c.qualified {
				// A bare call can name a promoted method of an embedded
				// field; its receiver is not established by the syntax.
				record(c.fset.Position(n.Pos()).Line, symbolCallAmbiguous)
				return true
			}
			record(c.fset.Position(n.Pos()).Line, symbolCallMatch)
		}
		return true
	})
	return lines, true
}

// receiverClass compares one selector's X expression with the subject's
// receiver. The receiver is another type only when its identifier is
// established at that selector as a declaration the hit file makes: a struct
// with no embedded field that the package shows to be a different type from
// the receiver. Every other spelling (a local binding, an index, a call
// result, a field, an import — which may re-export the method as a value — a
// type declared in another file, an identity the package does not settle)
// proves nothing.
func (c *symbolHitClassifier) receiverClass(expr ast.Expr, dir, pkgPath string) symbolCallClass {
	if c.receiver == "" {
		return symbolCallAmbiguous
	}
	id, plain := receiverIdent(expr)
	if !plain || id == nil {
		return symbolCallAmbiguous
	}
	if id.Name == c.receiver {
		return symbolCallMatch
	}
	// The parser binds every identifier a declaration of this file reaches,
	// including a local binding that shadows a type. An unbound identifier is
	// an import of this file or a declaration of another file; what it denotes
	// is not resolved here.
	if id.Obj == nil {
		return symbolCallAmbiguous
	}
	if spec, ok := id.Obj.Decl.(*ast.TypeSpec); ok && plainStructType(spec, c.name) {
		return c.receiverDiffersFrom(spec.Name.Name, dir, pkgPath)
	}
	return symbolCallAmbiguous
}

// aliasMaxDepth bounds the chain of type aliases one identifier is followed
// through; a longer chain, or a cycle, leaves the identity unresolved.
const aliasMaxDepth = 8

// pkgTypeTable is what one package directory declares at package scope. A
// name declared in more than one file is kept as a conflict: build
// constraints and test files decide which declaration is active, and the
// table reads every file alike. methods counts, per type, the methods
// declared in files without a build constraint: a method declared only under
// one is not known to exist in the build.
type pkgTypeTable struct {
	specs    map[string][]*ast.TypeSpec
	methods  map[string]map[string]int
	complete bool
}

// packageTypes reads every Go file of the directory once. complete is false
// when a file could not be read or parsed: a type missing from the table is
// then unresolved rather than declared elsewhere.
func (c *symbolHitClassifier) packageTypes(dir string) pkgTypeTable {
	if table, ok := c.pkgTypes[dir]; ok {
		return table
	}
	table := pkgTypeTable{
		specs:    map[string][]*ast.TypeSpec{},
		methods:  map[string]map[string]int{},
		complete: true,
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		table.complete = false
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		path := filepath.Join(dir, name)
		info, err := entry.Info()
		if err != nil || info.Size() > scanMaxFileBytes {
			table.complete = false
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			table.complete = false
			continue
		}
		// Comments are kept: a build constraint is read from them.
		parsed, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil || parsed == nil {
			table.complete = false
			continue
		}
		// A method counts only when its file is in the package under every
		// platform: without a build constraint, a platform suffix or a test
		// name. It is checked once per file, when a method is met.
		neutral, checked := false, false
		for _, decl := range parsed.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok != token.TYPE {
					continue
				}
				for _, spec := range d.Specs {
					if ts, ok := spec.(*ast.TypeSpec); ok {
						table.specs[ts.Name.Name] = append(table.specs[ts.Name.Name], ts)
					}
				}
			case *ast.FuncDecl:
				if d.Recv == nil || len(d.Recv.List) != 1 {
					continue
				}
				receiver, ok := methodReceiverName(d.Recv.List[0].Type)
				if !ok {
					continue
				}
				if !checked {
					neutral = !hasBuildConstraint(parsed) && !importsC(parsed) && platformNeutral(dir, name)
					checked = true
				}
				if !neutral || strings.HasSuffix(name, "_test.go") {
					continue
				}
				if table.methods[receiver] == nil {
					table.methods[receiver] = map[string]int{}
				}
				table.methods[receiver][d.Name.Name]++
			}
		}
	}
	c.pkgTypes[dir] = table
	return table
}

// hasBuildConstraint reports whether a file carries a build constraint: the
// active set of its declarations then depends on the build.
func hasBuildConstraint(file *ast.File) bool {
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if constraint.IsGoBuild(comment.Text) || constraint.IsPlusBuild(comment.Text) {
				return true
			}
		}
	}
	return false
}

// importsC reports whether a file is a cgo file: the toolchain leaves it out
// of a build with cgo disabled.
func importsC(file *ast.File) bool {
	for _, spec := range file.Imports {
		if spec.Path == nil {
			continue
		}
		if path, err := strconv.Unquote(spec.Path.Value); err == nil && path == "C" {
			return true
		}
	}
	return false
}

// platformNeutral reports whether the toolchain includes a file in its package
// under every platform: an implicit filename constraint such as _windows or
// _amd64, a name starting with an underscore or a dot, or a build constraint
// selects it for some platforms only.
func platformNeutral(dir, name string) bool {
	for _, platform := range [][2]string{{"linux", "amd64"}, {"windows", "arm64"}, {"darwin", "amd64"}, {"js", "wasm"}} {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH = platform[0], platform[1]
		if match, err := ctx.MatchFile(dir, name); err != nil || !match {
			return false
		}
	}
	return true
}

// methodReceiverName is the type name a method is declared on, under a star,
// parentheses or a type parameter list.
func methodReceiverName(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.IndexExpr:
		return methodReceiverName(e.X)
	case *ast.IndexListExpr:
		return methodReceiverName(e.X)
	}
	id, plain := receiverIdent(expr)
	if !plain {
		return "", false
	}
	return id.Name, true
}

// receiverDiffersFrom reports whether the advisory receiver is a type other
// than the plain struct a selector is called on. The identity is settled only
// inside the package the advisory names for the symbol, by a declaration that
// package makes exactly once in files that were all read: a same-named type
// in another package is not the receiver, and a receiver the package does not
// declare may be a public alias another package gives to the struct. When
// the receiver is another type, its method may still be the called struct's,
// promoted through an embedded field, unless the receiver's own declaration
// settles it. Anything unsettled is ambiguous.
func (c *symbolHitClassifier) receiverDiffersFrom(structName, dir, pkgPath string) symbolCallClass {
	if pkgPath == "" || pkgPath != c.declPkg {
		return symbolCallAmbiguous
	}
	table := c.packageTypes(dir)
	if !table.complete || len(table.specs[c.receiver]) != 1 {
		return symbolCallAmbiguous
	}
	name, ok := resolveTypeAlias(table, table.specs[c.receiver][0], 0)
	if !ok {
		return symbolCallAmbiguous
	}
	if name == structName {
		return symbolCallMatch
	}
	return receiverImplementationDiffers(table, name, c.name)
}

// receiverImplementationDiffers reports whether the method name reached
// through a receiver type is an implementation other than the called
// struct's. A receiver whose underlying structure embeds nothing promotes
// nothing; one that declares the method itself shadows any promoted one; every
// other receiver may promote the called struct's method and stays live.
func receiverImplementationDiffers(table pkgTypeTable, receiver, name string) symbolCallClass {
	specs := table.specs[receiver]
	if len(specs) != 1 {
		return symbolCallAmbiguous
	}
	settled, embeds := underlyingEmbeds(table, specs[0], 0)
	if !settled || (embeds && table.methods[receiver][name] == 0) {
		return symbolCallAmbiguous
	}
	return symbolCallNone
}

// underlyingEmbeds follows a defined type's underlying structure and reports
// whether it can promote a method: a struct with an embedded field, or an
// interface. settled is false when the structure cannot be followed to the
// end.
func underlyingEmbeds(table pkgTypeTable, spec *ast.TypeSpec, depth int) (settled, embeds bool) {
	return underlyingExprEmbeds(table, spec.Type, depth)
}

func underlyingExprEmbeds(table pkgTypeTable, expr ast.Expr, depth int) (settled, embeds bool) {
	if depth >= aliasMaxDepth {
		return false, false
	}
	switch t := expr.(type) {
	case *ast.StructType:
		if t.Fields != nil {
			for _, field := range t.Fields.List {
				if len(field.Names) == 0 {
					return true, true
				}
			}
		}
		return true, false
	case *ast.InterfaceType:
		return true, true
	case *ast.ParenExpr:
		return underlyingExprEmbeds(table, t.X, depth+1)
	case *ast.Ident:
		switch len(table.specs[t.Name]) {
		case 0:
			// A basic type can promote nothing; any other name the package
			// does not declare may be a dot-imported interface.
			if basicGoType(t.Name) {
				return true, false
			}
			return false, false
		case 1:
			return underlyingEmbeds(table, table.specs[t.Name][0], depth+1)
		}
		return false, false
	case *ast.SelectorExpr:
		// A type of another package may be an interface the called struct
		// implements; its structure is not read here.
		return false, false
	case *ast.IndexExpr:
		return underlyingInstantiationEmbeds(table, t.X, depth)
	case *ast.IndexListExpr:
		return underlyingInstantiationEmbeds(table, t.X, depth)
	}
	return true, false
}

// underlyingInstantiationEmbeds follows the generic type an instantiation
// names to its declaration.
func underlyingInstantiationEmbeds(table pkgTypeTable, expr ast.Expr, depth int) (settled, embeds bool) {
	id, ok := expr.(*ast.Ident)
	if !ok || len(table.specs[id.Name]) != 1 {
		return false, false
	}
	return underlyingEmbeds(table, table.specs[id.Name][0], depth+1)
}

// packagePath is the Go package path of a hit: a module source's module path
// and the file's directory, a vendored package's directory, or the product's
// module path and the file's directory. It is empty when it cannot be
// established.
func (c *symbolHitClassifier) packagePath(display string) string {
	display = strings.TrimSpace(display)
	if rest, ok := strings.CutPrefix(display, "mod:"); ok {
		at := strings.IndexByte(rest, '@')
		if at <= 0 {
			return ""
		}
		module, tail := rest[:at], rest[at+1:]
		// tail is <version>/<file>.
		slash := strings.IndexByte(tail, '/')
		if slash < 0 {
			return ""
		}
		file := tail[slash+1:]
		if dir := strings.LastIndexByte(file, '/'); dir >= 0 {
			return module + "/" + file[:dir]
		}
		return module
	}
	if rest, ok := strings.CutPrefix(display, "vendor/"); ok {
		if slash := strings.LastIndexByte(rest, '/'); slash >= 0 {
			return rest[:slash]
		}
		return ""
	}
	if c.mainPath == "" {
		return ""
	}
	if slash := strings.LastIndexByte(display, '/'); slash >= 0 {
		return c.mainPath + "/" + display[:slash]
	}
	return c.mainPath
}

// advisorySymbolPackage is the import path that declares a symbol, when the
// advisory names exactly one for it. Several import paths leave the package
// unknown: the advisory keeps one symbol list for all of them.
func advisorySymbolPackage(adv *Advisory, subject string) string {
	if adv == nil {
		return ""
	}
	found := ""
	for _, pkg := range adv.Affected {
		declared := false
		for _, symbol := range pkg.Symbols {
			if symbol == subject {
				declared = true
				break
			}
		}
		if !declared {
			continue
		}
		if len(pkg.ImportPaths) > 1 {
			return ""
		}
		path := pkg.Package
		if len(pkg.ImportPaths) == 1 {
			path = pkg.ImportPaths[0]
		}
		if found != "" && found != path {
			return ""
		}
		found = path
	}
	return found
}

// resolveTypeAlias follows a chain of type aliases declared in the package to
// the type it denotes. ok is false unless the chain ends at a type this
// package declares once: a type outside it may be an interface the called
// struct implements, a cycle or a name declared in several files settles
// nothing, and an unnamed or instantiated target is not followed.
func resolveTypeAlias(table pkgTypeTable, spec *ast.TypeSpec, depth int) (name string, ok bool) {
	if !spec.Assign.IsValid() {
		return spec.Name.Name, true
	}
	if depth >= aliasMaxDepth {
		return "", false
	}
	id, isIdent := unwrapType(spec.Type).(*ast.Ident)
	if !isIdent || len(table.specs[id.Name]) != 1 {
		return "", false
	}
	return resolveTypeAlias(table, table.specs[id.Name][0], depth+1)
}

// basicGoType reports whether a name is one of Go's predeclared basic types,
// whose method sets are always empty.
func basicGoType(name string) bool {
	switch name {
	case "bool", "string",
		"int", "int8", "int16", "int32", "int64",
		"uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
		"byte", "rune", "float32", "float64", "complex64", "complex128":
		return true
	}
	return false
}

// plainStructType reports whether a type specification declares a
// non-generic, non-alias struct with no embedded field and no field of the
// selector's name: the one kind of declared type whose selector of that name
// can neither promote the receiver's method nor hold it as a value.
func plainStructType(ts *ast.TypeSpec, name string) bool {
	if ts.TypeParams != nil || ts.Assign.IsValid() {
		return false
	}
	st, ok := ts.Type.(*ast.StructType)
	if !ok || st.Fields == nil {
		return ok
	}
	for _, field := range st.Fields.List {
		if len(field.Names) == 0 {
			return false
		}
		for _, id := range field.Names {
			if id.Name == name {
				return false
			}
		}
	}
	return true
}

// unwrapType strips parentheses and stars from a type expression.
func unwrapType(expr ast.Expr) ast.Expr {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		default:
			return expr
		}
	}
}

// receiverIdent unwraps a receiver expression to its type identifier, under
// a star, parentheses or a composite literal's type. plain is false for
// everything else: an index into a value, a call result, a field, a
// qualified name.
func receiverIdent(expr ast.Expr) (id *ast.Ident, plain bool) {
	if lit, ok := expr.(*ast.CompositeLit); ok {
		expr = unwrapType(lit.Type)
	}
	switch expr.(type) {
	case *ast.Ident, *ast.ParenExpr, *ast.StarExpr:
		id, _ := unwrapType(expr).(*ast.Ident)
		return id, id != nil
	}
	return nil, false
}

// filePath resolves a hit's display path to the file the scan read: a module
// source (mod:<module>@<version>/<file>) or a snapshot-relative path.
func (c *symbolHitClassifier) filePath(display string) string {
	display = strings.TrimSpace(display)
	if strings.HasPrefix(display, "mod:") {
		if c.env.Sources == nil {
			return ""
		}
		rest := strings.TrimPrefix(display, "mod:")
		at := strings.IndexByte(rest, '@')
		if at <= 0 {
			return ""
		}
		module := rest[:at]
		tail := rest[at+1:]
		slash := strings.IndexByte(tail, '/')
		if slash < 0 {
			return ""
		}
		tail = tail[slash+1:]
		dir, _, ok := c.env.Sources.Resolve(module)
		if !ok || dir == "" {
			return ""
		}
		return filepath.Join(dir, filepath.FromSlash(tail))
	}
	_, full, err := snapshotPath(c.env.Repo, display)
	if err != nil {
		return ""
	}
	return full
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
// importing the vulnerable package, and pairs the symbol with the entry whose
// import surface that file actually imports. A generic symbol name such as New
// or Decode occurs all over a product; only the occurrences inside importers
// of the package the advisory names for that symbol say anything about
// reachability. “symbol in A, importing B” from two unioned sets never counts.
func checkImportScopedOccurrence(env Env, c *Claim, subject string, hits []Hit, cov Coverage) (VerifyStatus, string) {
	exact, prefixes := advisorySymbolImportScope(env.Advisory, subject)
	label := advisoryImportScopeLabel(exact, prefixes)
	counts := make(map[string]int, len(hits))
	for _, h := range hits {
		counts[h.Path]++
	}
	kept := 0
	skipped := cov.Skipped
	ownerSet := map[int]bool{}
	ownerImports := map[int]map[string]bool{}
	paths := make([]string, 0, len(counts))
	for path := range counts {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		n := counts[path]
		owners, matchedImports, ok := fileImportsAdvisoryEntries(env, path, subject)
		if !ok {
			skipped++
			continue
		}
		if env.entryScoped {
			matched := false
			for _, owner := range owners {
				if owner == env.entryTarget {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		} else if len(owners) == 0 {
			continue
		}
		kept += n
		for _, owner := range owners {
			ownerSet[owner] = true
			if ownerImports[owner] == nil {
				ownerImports[owner] = map[string]bool{}
			}
			for _, importPath := range matchedImports[owner] {
				ownerImports[owner][importPath] = true
			}
		}
	}
	if kept == 0 {
		reason := fmt.Sprintf("no occurrence in files importing the vulnerable package (%s; symbol %q)", label, subject)
		if skipped > 0 {
			reason += fmt.Sprintf("; %d files skipped", skipped)
		}
		return StatusRefuted, reason
	}
	var owners []int
	for owner := range ownerSet {
		owners = append(owners, owner)
	}
	sort.Ints(owners)
	if !stampEntry(env, c, owners) {
		return StatusUnverified, entryVerificationReason(env)
	}
	selectedOwners := owners
	if env.entryScoped {
		selectedOwners = []int{env.entryTarget}
	}
	entryOwners := map[string]bool{}
	for _, owner := range selectedOwners {
		p, found := advisoryEntryAt(env.Advisory, owner)
		if !found {
			continue
		}
		for importPath := range ownerImports[owner] {
			entryOwners[pathOwnerModule(env, p, importPath)] = true
		}
	}
	if len(selectedOwners) != 1 || len(entryOwners) != 1 {
		// Several entries, or several modules of one entry, supplied the
		// matching imports: the owner is ambiguous, not the first import.
		c.Entry = noAdvisoryEntry
		c.OwnerModule = ""
	} else {
		// The matched import itself is the witness. Pick a deterministic
		// spelling when several imports share the one owner module.
		chosen := ""
		for importPath := range ownerImports[selectedOwners[0]] {
			if chosen == "" || importPath < chosen {
				chosen = importPath
			}
		}
		setClaimOwnerModule(env, c, c.Entry, chosen)
	}
	reason := fmt.Sprintf("%d of %d occurrences are in files importing %s (%q)", kept, len(hits), label, subject)
	if skipped > 0 {
		reason += fmt.Sprintf("; %d files skipped", skipped)
	}
	return StatusVerified, reason
}

// fileImportsAdvisoryEntries parses one file's imports and returns the
// advisory entries that both own an imported path and name the symbol. ok is
// false when the file cannot be read or parsed; such a file is skipped, never
// counted against the file.
func fileImportsAdvisoryEntries(env Env, path, subject string) (owners []int, matchedImports map[int][]string, ok bool) {
	matchedImports = map[int][]string{}
	_, full, err := snapshotPath(env.Repo, path)
	if err != nil {
		return nil, matchedImports, false
	}
	info, err := os.Stat(full)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return nil, matchedImports, false
	}
	f, err := parser.ParseFile(token.NewFileSet(), full, nil, parser.ImportsOnly)
	if err != nil || f == nil {
		return nil, matchedImports, false
	}
	last := lastSegment(subject, ".")
	seen := map[int]bool{}
	for _, spec := range f.Imports {
		importPath, uerr := strconv.Unquote(spec.Path.Value)
		if uerr != nil {
			continue
		}
		for _, owner := range advisoryEntriesForImportPath(env.Advisory, importPath) {
			p, found := advisoryEntryAt(env.Advisory, owner)
			if !found {
				continue
			}
			if len(p.Symbols) > 0 && !affectedPackageNamesSymbol(p, subject, last) {
				continue
			}
			if !seen[owner] {
				seen[owner] = true
				owners = append(owners, owner)
			}
			matchedImports[owner] = appendUniqueString(matchedImports[owner], importPath)
		}
	}
	sort.Ints(owners)
	return owners, matchedImports, true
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
func checkTransitiveImport(ctx context.Context, env Env, c *Claim, subject string) (VerifyStatus, string) {
	exact, prefixes := advisoryImportMatchers(env.Advisory)
	if len(exact) == 0 {
		return StatusUnverified, "advisory names no import path or package"
	}
	graph, graphErr := LoadModuleGraph(env.Repo)
	dir, display, ok := thirdPartySourceDir(env, graph, subject)
	if !ok {
		return StatusUnverified, fmt.Sprintf("source of %s is unavailable", subject)
	}
	var direct map[string][]string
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
	matches, sourceSkipped, err := scanTransitiveImports(ctx, dir, display, exact, prefixes, direct, graph)
	if err != nil {
		return StatusUnverified, err.Error()
	}
	if len(matches) > 0 {
		// Every verified edge names a terminal advisory path. The claim belongs
		// to every entry owning one of them; a path only the model named is not
		// in this set and binds nothing. The wrapper subject and an
		// intermediate module are not entry owners.
		ownersSet := map[int]bool{}
		terminals := map[string]bool{}
		reasons := make([]string, 0, len(matches))
		for _, match := range matches {
			terminal := match.advisoryPath
			if terminal == "" {
				terminal = match.importPath
			}
			terminals[terminal] = true
			for _, entry := range advisoryEntriesForImportPath(env.Advisory, terminal) {
				ownersSet[entry] = true
			}
			if match.advisoryPath != "" {
				reasons = append(reasons, fmt.Sprintf("%s:%d imports %s, which imports %s",
					match.file, match.line, match.importPath, match.advisoryPath))
			} else {
				reasons = append(reasons, fmt.Sprintf("%s:%d imports %s", match.file, match.line, match.importPath))
			}
		}
		owners := make([]int, 0, len(ownersSet))
		for entry := range ownersSet {
			owners = append(owners, entry)
		}
		sort.Ints(owners)
		if !stampEntry(env, c, owners) {
			return StatusUnverified, entryVerificationReason(env)
		}
		c.OwnerModule = ""
		if c.Entry != noAdvisoryEntry {
			if p, found := advisoryEntryAt(env.Advisory, c.Entry); found {
				ownersSeen := map[string]bool{}
				for terminal := range terminals {
					if owner := pathOwnerModule(env, p, terminal); owner != "" {
						ownersSeen[owner] = true
					}
				}
				if len(ownersSeen) == 1 {
					for owner := range ownersSeen {
						c.OwnerModule = owner
					}
				}
			}
		}
		return StatusVerified, strings.Join(reasons, "; ")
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
		if status, reason := stampModuleCompanion(env, c, subject); status != "" {
			return status, reason
		}
		graph := env.Graph
		if graph == nil {
			graph, _ = LoadModuleGraph(env.Repo)
		}
		c.fixedCodeCompared, c.fixedCodeExpected = fixCheckCoverage(env.Advisory, graph, subject, res)
		c.fixedCodeComplete = c.fixedCodeExpected > 0 && c.fixedCodeCompared == c.fixedCodeExpected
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

// checkReleaseCodeMatches compares the advisory packages of the module named
// by subject between the snapshot's vendor tree and the published release at
// the installed version. Byte-identical packages are a code fact about the
// release the product installed; a missing or partial comparison is unknown.
func checkReleaseCodeMatches(ctx context.Context, env Env, c *Claim, subject string) (VerifyStatus, string) {
	if subject == "" {
		return StatusUnverified, "subject is empty"
	}
	if !validModulePath(subject) {
		return StatusUnverified, fmt.Sprintf("subject %q is not a module path", subject)
	}
	if c.Scope != "" && c.Scope != Scope(moduleScopePrefix+subject) {
		return StatusUnverified, fmt.Sprintf("release_code_matches scope must be empty or module:%s", subject)
	}
	if releaseWorkspaceUnmeasured(env.Repo) {
		return StatusUnverified, workspaceSelectionReason
	}
	res, err := measureReleaseCheck(ctx, env, subject)
	if err != nil {
		return StatusUnverified, err.Error()
	}
	switch res.status {
	case fixCheckIdentical:
		if status, reason := stampModuleCompanion(env, c, subject); status != "" {
			return status, reason
		}
		return StatusVerified, fmt.Sprintf("vendor %s and the published %s release carry byte-identical packages (%d): %s",
			subject, res.installed, len(res.symbols), fixCheckSymbolList(res, func(pkg fixCheckSymbolResult) bool {
				return pkg.status == fixCheckIdentical
			}))
	case fixCheckDiffers:
		differing := 0
		for _, pkg := range res.symbols {
			if pkg.status == fixCheckDiffers {
				differing++
			}
		}
		return StatusRefuted, fmt.Sprintf("vendor %s differs from the published %s release in %d of %d packages: %s",
			subject, res.installed, differing, len(res.symbols), fixCheckSymbolList(res, func(pkg fixCheckSymbolResult) bool {
				return pkg.status == fixCheckDiffers
			}))
	default:
		reason := fmt.Sprintf("releasecheck for %s is unknown", subject)
		if res.note != "" {
			reason += ": " + res.note
		}
		return StatusUnverified, reason
	}
}

// stampModuleCompanion records the entry ownership of a fixed-code or
// release-code comparison. The comparison covers every advisory entry the
// module provides; its claim also carries the module for the policy's
// entry-coverage test. A scoped verification whose target the module does not
// provide is ineligible.
func stampModuleCompanion(env Env, c *Claim, module string) (VerifyStatus, string) {
	graph := env.Graph
	if graph == nil {
		graph, _ = LoadModuleGraph(env.Repo)
	}
	owners := advisoryEntriesForModule(env.Advisory, graph, module)
	if !stampEntry(env, c, owners) {
		return StatusUnverified, entryVerificationReason(env)
	}
	c.coverageModule = module
	return "", ""
}

// fixCheckCoverage counts the distinct advisory closure paths the module
// provides and how many of them the identical comparison covered. Each entry
// requires its listed import paths, or its package path when it lists none. A
// package the comparison skipped keeps the runtime fixed-code closure off even
// though the policy form still accepts the claim.
func fixCheckCoverage(adv *Advisory, graph *ModuleGraph, module string, res fixCheckResult) (compared, expected int) {
	if res.status != fixCheckIdentical {
		return 0, 0
	}
	covered := map[string]bool{}
	for _, pkg := range res.symbols {
		if pkg.status == fixCheckIdentical {
			covered[pkg.symbol] = true
		}
	}
	wanted := map[string]bool{}
	for entry := range advisoryEntries(adv) {
		p, ok := advisoryEntryAt(adv, entry)
		if !ok || !affectedPackageProvidedBy(p, graph, module) {
			continue
		}
		for _, path := range entryClosurePaths(adv, entry) {
			wanted[path] = true
		}
	}
	for path := range wanted {
		expected++
		if covered[path] {
			compared++
		}
	}
	return compared, expected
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
// of an advisory package, with every advisory path that made it direct. The
// advisory modules' own vendor directories are excluded: their internal
// imports are not third-party reachability evidence.
func directAdvisoryImporters(ctx context.Context, env Env, graph *ModuleGraph, exact map[string]bool, prefixes []string) (map[string][]string, int, error) {
	direct := map[string][]string{}
	sets := map[string]map[string]bool{}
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
		importPaths, ok := fileAdvisoryImportLines(path, exact, prefixes)
		if !ok {
			skipped++
			return nil
		}
		if len(importPaths) > 0 {
			if sets[mod] == nil {
				sets[mod] = map[string]bool{}
			}
			for _, importPath := range importPaths {
				sets[mod][importPath] = true
			}
		}
		return nil
	})
	if walkErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return direct, skipped, ctxErr
		}
		return direct, skipped, fmt.Errorf("transitive import %s: %w", vendorRoot, walkErr)
	}
	for mod, set := range sets {
		paths := make([]string, 0, len(set))
		for path := range set {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		direct[mod] = paths
	}
	return direct, skipped, nil
}

// fileAdvisoryImportLines scans one vendored file for every literal quoted
// advisory import path, in source order. ok is false when the file cannot be
// read or scanned within the search limits; such a file makes the direct set
// incomplete.
func fileAdvisoryImportLines(path string, exact map[string]bool, prefixes []string) (importPaths []string, ok bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), scanMaxLineBytes)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		importPaths = append(importPaths, quotedAdvisoryImports(line, exact, prefixes)...)
	}
	if err := scanner.Err(); err != nil {
		return nil, false
	}
	return importPaths, true
}

// quotedAdvisoryImports returns every double-quoted advisory import path on
// one line: the literal `"<import path>"` occurrences a search would measure.
func quotedAdvisoryImports(line string, exact map[string]bool, prefixes []string) []string {
	var paths []string
	for i := 0; i < len(line); i++ {
		if line[i] != '"' {
			continue
		}
		end := strings.IndexByte(line[i+1:], '"')
		if end < 0 {
			return paths
		}
		candidate := line[i+1 : i+1+end]
		if matchesAdvisoryImport(candidate, exact, prefixes) {
			paths = append(paths, candidate)
		}
		i += end + 1
	}
	return paths
}

// scanTransitiveImports walks the dependency source and records every import
// edge that reaches an advisory package, directly or through a module in the
// direct set. A direct edge names the shorter path; all verified edges are
// kept so the claim binds every advisory entry one of them owns.
func scanTransitiveImports(ctx context.Context, root, display string, exact map[string]bool, prefixes []string, direct map[string][]string, graph *ModuleGraph) ([]transitiveImportMatch, int, error) {
	var matches []transitiveImportMatch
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
				matches = append(matches, transitiveImportMatch{file: file, line: edge.line, importPath: edge.path})
				continue
			}
			if len(direct) == 0 || graph == nil {
				continue
			}
			mod := longestGraphModule(graph, edge.path)
			if mod == "" {
				continue
			}
			for _, advisoryPath := range direct[mod] {
				matches = append(matches, transitiveImportMatch{
					file:         file,
					line:         edge.line,
					importPath:   edge.path,
					advisoryPath: advisoryPath,
				})
			}
		}
		return nil
	})
	if walkErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		return nil, 0, fmt.Errorf("transitive import %s: %w", root, walkErr)
	}
	return matches, skipped, nil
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

// workspaceSelectionReason is the claim reason when the build's module
// selection is not measured. go.mod/vendor/modules.txt cannot carry an active
// workspace's replacements or exclusions, so every version and release-byte
// fact that a release proof rests on is unknown.
const workspaceSelectionReason = "go.work present: the build's module selection is not measured"

// releaseWorkspaceUnmeasured reports whether the snapshot or the environment
// selects a Go workspace. The root go.work file is the measured snapshot's
// signal; GOWORK names a file outside it. GOWORK=off/auto do not name one.
func releaseWorkspaceUnmeasured(repo string) bool {
	repo = strings.TrimSpace(repo)
	if repo != "" {
		if info, err := os.Stat(filepath.Join(repo, "go.work")); err == nil && !info.IsDir() {
			return true
		}
	}
	gowork := strings.TrimSpace(os.Getenv("GOWORK"))
	if gowork == "" || gowork == "off" || gowork == "auto" {
		return false
	}
	candidates := []string{gowork}
	if !filepath.IsAbs(gowork) && repo != "" {
		candidates = append(candidates, filepath.Join(repo, gowork))
	}
	for _, path := range candidates {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func checkModuleVersion(env Env, c *Claim, subject string) (VerifyStatus, string) {
	c.VersionStatus = ""
	c.ReplacedBy = ""
	if subject == "" {
		return StatusUnverified, "subject is empty"
	}
	want := strings.TrimSpace(c.Want)
	if want == "" {
		return StatusUnverified, "want is empty"
	}
	if releaseWorkspaceUnmeasured(env.Repo) {
		return StatusUnverified, workspaceSelectionReason
	}
	if subject == stdlibPackage {
		return checkStdlibModuleVersion(env, c, want)
	}
	if stdlibEntryNamesPackage(env.Advisory, subject) {
		if strings.EqualFold(want, "absent") {
			return StatusRefuted, fmt.Sprintf("%s is a standard-library package named by the advisory's stdlib entry, never an absent module; the stdlib entry is closed by the go language minimum or measured code evidence", subject)
		}
		return StatusUnverified, fmt.Sprintf("%s is a standard-library package named by the advisory's stdlib entry; stdlib version claims use subject %s", subject, stdlibPackage)
	}
	c.OwnerModule = subject
	graph, err := LoadModuleGraph(env.Repo)
	if err != nil {
		return StatusUnverified, "module graph: " + err.Error()
	}
	mod, found := lookupClaimModule(graph, subject)
	// Entry ownership is measured before the version comparison, so an absent
	// module still names a provider of the entry the claim is about.
	owners := advisoryEntriesForModule(env.Advisory, graph, subject)
	if !stampEntry(env, c, owners) {
		return StatusUnverified, entryVerificationReason(env)
	}
	entryStatus := VersionUnknown
	if c.Entry != noAdvisoryEntry {
		if entry, ok := advisoryEntryAt(env.Advisory, c.Entry); ok {
			installed := mod.Version
			if !found {
				installed = ""
			}
			entryStatus = classifyPackageVersion(entry, installed)
		}
	}
	advisoryStatus := ClassifyVersion(env.Advisory, subject, mod.Version)
	if strings.EqualFold(want, "absent") {
		if !found {
			c.VersionStatus = entryStatus
			return StatusVerified, fmt.Sprintf("module %s is absent; %s", subject, moduleVersionSuffix(c.VersionStatus, ""))
		}
		return StatusRefuted, fmt.Sprintf("module %s is present at %s; advisory: %s", subject, claimVersion(mod), advisoryStatus)
	}
	if !found {
		return StatusRefuted, fmt.Sprintf("module %s is absent; want %s; advisory: %s", subject, want, ClassifyVersion(env.Advisory, subject, ""))
	}
	if versionEqual(mod.Version, want) {
		c.VersionStatus = entryStatus
		c.ReplacedBy = graph.Replacements[subject]
		return StatusVerified, fmt.Sprintf("module %s is %s; want %s; %s", subject, claimVersion(mod), want, moduleVersionSuffix(c.VersionStatus, c.ReplacedBy))
	}
	return StatusRefuted, fmt.Sprintf("module %s is %s; want %s; advisory: %s", subject, claimVersion(mod), want, advisoryStatus)
}

// checkStdlibModuleVersion verifies a module_version claim whose subject is
// the standard library pseudo-module. The fact has three sources: the typed
// caller value, one release stated verbatim in the ticket, then the go.mod
// directives. A ticket-sourced release is exact, so the scoped entry's ranges
// classify it as affected or not_affected. Without one, the only enforced fact
// is the go directive's language minimum: a toolchain directive is a
// suggestion, not a measurement of the toolchain that built the product, and
// the claim verifies not_affected only when the enforced minimum is at or
// above every fixed bound under Go's own version ordering.
func checkStdlibModuleVersion(env Env, c *Claim, want string) (VerifyStatus, string) {
	owners := advisoryStdlibEntries(env.Advisory)
	if len(owners) == 0 {
		return StatusUnverified, "the advisory names no stdlib entry"
	}
	c.OwnerModule = stdlibPackage
	selected := owners
	if env.entryScoped {
		if !containsEntry(owners, env.entryTarget) {
			return StatusUnverified, entryVerificationReason(env)
		}
		selected = []int{env.entryTarget}
		c.Entry = env.entryTarget
	} else if len(owners) == 1 {
		c.Entry = owners[0]
	} else {
		// Several stdlib entries share the pseudo-module name: an unscoped
		// claim owns no single entry.
		c.Entry = noAdvisoryEntry
	}
	fact := envToolchainFact(env)
	if strings.EqualFold(want, "absent") {
		return StatusRefuted, "stdlib is the standard library, never an absent module; use the toolchain version"
	}
	first, _ := advisoryEntryAt(env.Advisory, selected[0])
	if fact.ticket != "" {
		return checkStdlibTicketModuleVersion(env, c, want, fact, selected)
	}
	note := stdlibVersionNote(fact, VersionUnknown)
	if !strings.EqualFold(want, string(VersionNotAffected)) {
		// Only want not_affected has a proof. An exact Go release or an
		// affected classification would need the toolchain that built the
		// product; the directive is not that measurement.
		limitation := stdlibNotAffectedLimitation(first, fact)
		if limitation == "" {
			limitation = toolchainMinimumLimitation
		}
		return StatusUnverified, fmt.Sprintf("stdlib: %s; limitation %s", note, limitation)
	}
	agreed := true
	for _, entryIndex := range selected {
		entry, _ := advisoryEntryAt(env.Advisory, entryIndex)
		if stdlibVersionStatus(entry, fact) != VersionNotAffected {
			agreed = false
			break
		}
	}
	if !agreed {
		limitation := stdlibNotAffectedLimitation(first, fact)
		if limitation == "" {
			limitation = toolchainMinimumLimitation
		}
		if len(selected) > 1 {
			return StatusUnverified, fmt.Sprintf("stdlib: %s; the stdlib entries disagree; limitation %s", note, limitation)
		}
		return StatusUnverified, fmt.Sprintf("stdlib: %s; limitation %s", note, limitation)
	}
	c.VersionStatus = VersionNotAffected
	c.ReplacedBy = ""
	c.entryOwners = append(c.entryOwners[:0], selected...)
	return StatusVerified, fmt.Sprintf("stdlib: %s", stdlibVersionNote(fact, VersionNotAffected))
}

// checkStdlibTicketModuleVersion verifies a stdlib claim against the exact
// release the ticket, the caller, or a distribution binary supplies. The
// scoped entries' advisory ranges classify it directly; affected and
// not_affected are both decidable,
// while an exact-release want stays unmeasured and an unclassifiable range
// stays UNVERIFIED.
func checkStdlibTicketModuleVersion(env Env, c *Claim, want string, fact toolchainFact, selected []int) (VerifyStatus, string) {
	source := "ticket states the release"
	if fact.binary {
		source = "distribution binary states the release"
	} else if fact.build {
		source = "measured build uses the release"
	}
	wantStatus := VersionStatus(strings.ToLower(want))
	if wantStatus != VersionAffected && wantStatus != VersionNotAffected {
		return StatusUnverified, fmt.Sprintf("stdlib: %s; the %s go%s, but only affected and not_affected are decided from it",
			stdlibVersionNote(fact, VersionUnknown), source, fact.ticket)
	}
	affected, notAffected := false, false
	for _, entryIndex := range selected {
		entry, _ := advisoryEntryAt(env.Advisory, entryIndex)
		switch classifyPackageVersion(entry, fact.ticket) {
		case VersionAffected:
			affected = true
		case VersionNotAffected:
			notAffected = true
		default:
			return StatusUnverified, fmt.Sprintf("stdlib: %s; the measured release go%s is not classified by the advisory ranges",
				stdlibVersionNote(fact, VersionUnknown), fact.ticket)
		}
	}
	if affected && notAffected {
		return StatusUnverified, fmt.Sprintf("stdlib: %s; the stdlib entries disagree", stdlibVersionNote(fact, VersionUnknown))
	}
	measured := VersionNotAffected
	if affected {
		measured = VersionAffected
	}
	note := stdlibVersionNote(fact, measured)
	if wantStatus != measured {
		return StatusRefuted, fmt.Sprintf("stdlib: %s; advisory: %s", note, measured)
	}
	c.VersionStatus = measured
	c.ReplacedBy = ""
	c.entryOwners = append(c.entryOwners[:0], selected...)
	reason := fmt.Sprintf("stdlib: %s", note)
	if measured == VersionNotAffected {
		switch {
		case fact.binary:
			reason += "; the release is the one the distribution binary states"
		case fact.build:
			reason += "; the release is the one measured in this build"
		default:
			reason += "; the release is the one the ticket states"
		}
	}
	return StatusVerified, reason
}

// containsEntry reports whether entries contains one index.
func containsEntry(entries []int, want int) bool {
	for _, entry := range entries {
		if entry == want {
			return true
		}
	}
	return false
}

// moduleVersionSuffix is the tail of every verified module_version reason: the
// advisory verdict on the installed release and the recorded replacement, if
// any.
func moduleVersionSuffix(status VersionStatus, replacedBy string) string {
	return fmt.Sprintf("version_status=%s replaced_by=%s", status, replacedBy)
}

// moduleVersionStatus classifies an installed module version across the
// advisory Go entries the module provides. Any affected entry wins; otherwise
// any unknown entry wins; only a nonempty all-not-affected set yields
// VersionNotAffected. An absent or unclassifiable version is VersionUnknown.
func moduleVersionStatus(adv *Advisory, g *ModuleGraph, module, installed string) VersionStatus {
	module = strings.TrimSpace(module)
	installed = strings.TrimSpace(installed)
	if module == "" {
		return VersionUnknown
	}
	if g != nil {
		if m, ok := g.Lookup(module); ok {
			if installed == "" {
				installed = strings.TrimSpace(m.Version)
			}
		}
	}
	if adv == nil || installed == "" {
		return VersionUnknown
	}
	matched := false
	affected := false
	unknown := false
	for _, p := range adv.GoPackages() {
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" || (pkg != module && !strings.HasPrefix(pkg, module+"/")) {
			continue
		}
		matched = true
		switch ClassifyVersion(adv, pkg, installed) {
		case VersionAffected:
			affected = true
		case VersionUnknown:
			unknown = true
		}
	}
	switch {
	case !matched:
		return VersionUnknown
	case affected:
		return VersionAffected
	case unknown:
		return VersionUnknown
	default:
		return VersionNotAffected
	}
}

// checkPreconditionNotUsed verifies the one composite claim of the
// requires_configuration precondition_not_used basis. The advisory text is
// trusted runtime input: the claim must quote it verbatim, and the check then
// measures the token's unique declaration inside the affected module source,
// the exact token's absence from first-party code and the callable's
// references over the whole build closure. The citation only proves the model
// measured the token; the quote itself is never model-authored evidence.
func checkPreconditionNotUsed(ctx context.Context, env Env, c *Claim, subject string) (VerifyStatus, string) {
	token := strings.TrimSpace(subject)
	if token == "" {
		return StatusUnverified, "subject is empty"
	}
	if !validPreconditionToken(token) {
		return StatusUnverified, preconditionTokenReason(token)
	}
	if env.Advisory == nil {
		return StatusUnverified, "precondition_not_used needs the resolved advisory text"
	}
	if strings.TrimSpace(c.Quote) == "" {
		return StatusUnverified, "requires_configuration precondition form requires a verified advisory quote naming the precondition token"
	}
	field, status, reason := advisoryPreconditionQuote(env.Advisory, token, c.Want, c.Quote)
	if status != StatusVerified {
		return status, reason
	}
	// The advisory's own names are the code the record already identifies:
	// a vulnerable symbol, package name or import-path segment is not the
	// callable the advisory says is required to reach them, however it reads
	// in prose.
	if names := advisoryNames(env.Advisory); len(names) > 0 && boundToNames(token, names) {
		return StatusRefuted, preconditionTokenReason(token)
	}
	name := lastSegment(token, ".")
	graph := moduleGraphForEnv(env)
	modules := map[string][]int{}
	var order []string
	for entry := range advisoryEntries(env.Advisory) {
		if !entryPresentInProduct(env.Advisory, graph, entry) {
			continue
		}
		module, ok := advisoryEntryModule(env, graph, entry)
		if !ok {
			return StatusUnverified, preconditionCoverageReason(token)
		}
		if _, seen := modules[module]; !seen {
			order = append(order, module)
		}
		modules[module] = append(modules[module], entry)
	}
	if len(order) == 0 {
		return StatusRefuted, preconditionTokenReason(token)
	}
	sort.Strings(order)
	type moduleHit struct {
		module string
		hit    Hit
	}
	var located []moduleHit
	// A vendored product keeps only the packages it imports: a callable the
	// product never imports is declared only in the published copy of the
	// installed version. Without that copy the binding is unmeasured, not
	// refuted.
	unmeasured := false
	for _, module := range order {
		if env.Sources == nil {
			return StatusUnverified, preconditionCoverageReason(token)
		}
		_, version, ok := env.Sources.Resolve(module)
		if !ok {
			return StatusUnverified, preconditionCoverageReason(token)
		}
		hits, cov, err := DeclarationHits(ctx, env, Scope(moduleScopePrefix+module), name)
		if err != nil {
			return StatusUnverified, "precondition declaration: " + err.Error()
		}
		if cov.Skipped > 0 {
			return StatusUnverified, fmt.Sprintf("scan incomplete: %d files skipped", cov.Skipped)
		}
		if len(hits) == 0 && env.Graph != nil && env.Graph.Vendored {
			dir, ok := env.Sources.ReleaseDir(module, version)
			if !ok {
				unmeasured = true
				continue
			}
			hits, cov, err = releaseDeclarationHits(ctx, dir, module, version, name)
			if err != nil {
				return StatusUnverified, "precondition declaration: " + err.Error()
			}
			if cov.Skipped > 0 {
				return StatusUnverified, fmt.Sprintf("scan incomplete: %d files skipped", cov.Skipped)
			}
		}
		for _, hit := range hits {
			located = append(located, moduleHit{module: module, hit: hit})
		}
	}
	// A token must name exactly one callable in the affected module source;
	// anything else is prose, a package or an unrelated symbol, and guessing
	// which declaration the advisory meant is what this form refuses to do.
	if len(located) == 0 && unmeasured {
		return StatusUnverified, preconditionCoverageReason(token)
	}
	if len(located) != 1 || !strings.HasPrefix(strings.TrimSpace(located[0].hit.Text), "func ") {
		return StatusRefuted, preconditionTokenReason(token)
	}
	declaring := located[0]
	pkgDir := preconditionHitPackageDir(declaring.hit.Path)
	if qualifier, _, qualified := preconditionTokenParts(token); qualified {
		pkgName := preconditionDeclarationPackage(env, declaring.module, declaring.hit.Path)
		if pkgName == "" {
			pkgName = pkgDir
			if pkgName == "" {
				pkgName = lastSegment(declaring.module, "/")
			}
		}
		if pkgName != qualifier {
			return StatusRefuted, preconditionTokenReason(token)
		}
	}
	owners := modules[declaring.module]
	if len(owners) != 1 {
		return StatusRefuted, preconditionTokenReason(token)
	}
	entry, ok := chooseEntry(env, []int{owners[0]})
	if !ok {
		return StatusUnverified, entryVerificationReason(env)
	}
	c.Entry = entry
	c.entryOwners = []int{owners[0]}

	hits, cov, err := SearchHits(ctx, env, ScopeFirstParty, token)
	if err != nil {
		return StatusUnverified, "precondition absence: " + err.Error()
	}
	if len(hits) > 0 {
		return StatusRefuted, fmt.Sprintf("advisory precondition token %s occurs in first_party", token)
	}
	if cov.Skipped > 0 {
		return StatusUnverified, fmt.Sprintf("scan incomplete: %d files skipped", cov.Skipped)
	}

	// Any reference in the build closure can use the callable: a call, a
	// wrapper, an alias or a function value. Only the callable's own
	// declaration line and comments name it without using it.
	refs, refCov, err := SearchHits(ctx, env, ScopeAllGo, name)
	if err != nil {
		return StatusUnverified, preconditionCoverageReason(token)
	}
	if refCov.Skipped > 0 {
		return StatusUnverified, preconditionCoverageReason(token)
	}
	if ref, ok := preconditionClosureReference(refs, name); ok {
		return StatusRefuted, fmt.Sprintf(
			"advisory precondition token %s is referenced in the build closure (%s:%d); a wrapper, alias or function value may use it",
			token, ref.Path, ref.Line)
	}
	declaredAt := declaring.module
	if pkgDir != "" {
		declaredAt += "/" + pkgDir
	}
	return StatusVerified, fmt.Sprintf(
		"advisory precondition %s: quoted in %s; declared in %s; absent from first_party; %s not live in all_go",
		token, field, declaredAt, name)
}

// preconditionClosureReference reports the first build-closure hit that
// references name as a whole identifier. The callable's own func declaration
// line and comment lines name it without using it; every other hit, including
// a wrapper, alias or function value, is a reference.
func preconditionClosureReference(hits []Hit, name string) (Hit, bool) {
	for _, h := range hits {
		trimmed := strings.TrimSpace(h.Text)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if strings.HasPrefix(trimmed, "func ") && wholeIdentifier(h.Text, name) {
			continue
		}
		if wholeIdentifier(h.Text, name) {
			return h, true
		}
	}
	return Hit{}, false
}

// wholeIdentifier reports whether line contains name bounded by non-identifier
// characters: NewGRPCServerWithOptions does not reference NewGRPCServer.
func wholeIdentifier(line, name string) bool {
	for from := 0; from < len(line); {
		i := strings.Index(line[from:], name)
		if i < 0 {
			return false
		}
		i += from
		before := i == 0 || !identifierRune(lastRune(line[:i]))
		after := i+len(name) == len(line) || !identifierRune(firstRune(line[i+len(name):]))
		if before && after {
			return true
		}
		from = i + 1
	}
	return false
}

func identifierRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func firstRune(s string) rune {
	r, _ := utf8.DecodeRuneInString(s)
	return r
}

func lastRune(s string) rune {
	r, _ := utf8.DecodeLastRuneInString(s)
	return r
}

// advisoryPreconditionQuote reports which advisory field verbatim contains
// the claim's quote and whether the quote names the token. Whitespace is
// normalised so a wrapped advisory sentence is one contiguous span.
func advisoryPreconditionQuote(adv *Advisory, token, want, quote string) (string, VerifyStatus, string) {
	type field struct {
		name string
		text string
	}
	fields := []field{{"summary", adv.Summary}, {"details", adv.Details}}
	switch strings.ToLower(strings.TrimSpace(want)) {
	case "":
	case "summary":
		fields = fields[:1]
	case "details":
		fields = fields[1:]
	default:
		return "", StatusUnverified, `precondition_not_used want must be "summary", "details" or empty`
	}
	normalized := collapseSpaces(quote)
	for _, f := range fields {
		if !strings.Contains(collapseSpaces(f.text), normalized) {
			continue
		}
		if !strings.Contains(normalized, token) || nonCausalPreconditionQuote(normalized) {
			return f.name, StatusRefuted, fmt.Sprintf(
				"advisory quote for %s does not state a supported causal precondition", token)
		}
		return f.name, StatusVerified, ""
	}
	return "", StatusRefuted, fmt.Sprintf("advisory quote for %s is not a verbatim span of the advisory", token)
}

// preconditionNonCausalPhrases are the advisory statements that point away
// from a callable precondition: the callable is unaffected, safe, mitigated,
// replaced, deprecated or the recommended migration target. Its absence from
// the product then proves nothing.
var preconditionNonCausalPhrases = []string{
	"unaffected", "not affected", "not vulnerable", "not impacted", "no impact",
	"are safe", "is safe", "mitigat", "migrate", "instead of", "upgrade to",
	"switch to", "replaced by", "deprecated",
}

// nonCausalPreconditionQuote reports whether the whitespace-normalised quote
// states the opposite of a precondition. The match is case-insensitive.
func nonCausalPreconditionQuote(quote string) bool {
	lower := strings.ToLower(quote)
	for _, phrase := range preconditionNonCausalPhrases {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

// collapseSpaces folds every whitespace run to one space so a quote copied
// across line breaks is still a verbatim span of the advisory text.
func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// advisoryPreconditionSentence returns the whitespace-normalised advisory
// sentence naming the token: a contiguous span of the normalized field, which
// is exactly what advisoryPreconditionQuote verifies. A sentence break is a
// terminator followed by whitespace and an uppercase letter, digit or opening
// bracket, so version numbers, file names and selectors stay inside the
// sentence. A sentence longer than 600 characters is narrowed to the window
// around the token.
func advisoryPreconditionSentence(adv *Advisory, token string) (string, bool) {
	for _, text := range []string{adv.Summary, adv.Details} {
		normalized := collapseSpaces(text)
		i := strings.Index(normalized, token)
		if i < 0 {
			continue
		}
		start, end := 0, len(normalized)
		for _, br := range sentenceBreak.FindAllStringIndex(normalized, -1) {
			// The break spans the terminator, the whitespace and the first
			// character of the next sentence.
			if br[0] < i {
				start = br[1] - 1
				continue
			}
			end = br[0] + 1
			break
		}
		if end-start > 600 {
			if s := strings.LastIndex(normalized[max(start, i-220):i], " "); s > 0 {
				start = max(start, i-220) + s + 1
			}
			if e := strings.Index(normalized[i+len(token):min(end, i+len(token)+220)], " "); e >= 0 {
				end = i + len(token) + e
			}
		}
		return strings.TrimSpace(normalized[start:end]), true
	}
	return "", false
}

var sentenceBreak = regexp.MustCompile(`[.!?]\s+[A-Z0-9"(\[*]`)

var (
	advisoryCallSpelling  = regexp.MustCompile(`(?:[A-Za-z_]\w*\.)?[A-Za-z_]\w*\(`)
	advisoryQualifiedSpel = regexp.MustCompile(`\b(?:[A-Za-z_]\w*\.)+[A-Z]\w*\b`)
)

// preconditionCandidates runs the precondition check on every callable the
// advisory text names, without waiting for the model to propose one: the
// continuation hint when the model reached for a symbol-level negative while
// the advisory's precondition sits unused. Only VERIFIED candidates return,
// at most three; whether the sentence makes the callable a precondition stays
// the model's judgement, the runtime verifies the measurable parts.
func preconditionCandidates(ctx context.Context, env Env) []Claim {
	if env.Advisory == nil {
		return nil
	}
	text := collapseSpaces(env.Advisory.Summary + " " + env.Advisory.Details)
	var tokens []string
	seen := map[string]bool{}
	for _, re := range []*regexp.Regexp{advisoryCallSpelling, advisoryQualifiedSpel} {
		for _, m := range re.FindAllString(text, -1) {
			t := strings.TrimSuffix(m, "(")
			if !seen[t] {
				seen[t] = true
				tokens = append(tokens, t)
			}
		}
	}
	if len(tokens) > 24 {
		tokens = tokens[:24]
	}
	var out []Claim
	for _, token := range tokens {
		c := Claim{Check: CheckPreconditionNotUsed, Subject: token, Role: RoleDecisive}
		c.Quote, _ = advisoryPreconditionSentence(env.Advisory, token)
		if st, reason := checkPreconditionNotUsed(ctx, env, &c, token); st == StatusVerified {
			c.Status, c.Reason = st, reason
			out = append(out, c)
			if len(out) == 3 {
				break
			}
		}
	}
	return out
}

// validPreconditionToken reports whether spelling is a Go identifier or a
// pkg.Ident selector: the only spellings the precondition form can resolve to
// one declaration.
func validPreconditionToken(spelling string) bool {
	spelling = strings.TrimSpace(spelling)
	if token.IsIdentifier(spelling) {
		return true
	}
	_, _, qualified := preconditionTokenParts(spelling)
	return qualified
}

// preconditionTokenParts splits a pkg.Ident selector. A plain identifier has
// no qualifier.
func preconditionTokenParts(spelling string) (qualifier, name string, qualified bool) {
	parts := strings.Split(strings.TrimSpace(spelling), ".")
	if len(parts) == 2 && token.IsIdentifier(parts[0]) && token.IsIdentifier(parts[1]) {
		return parts[0], parts[1], true
	}
	return "", strings.TrimSpace(spelling), false
}

// preconditionTokenReason is the E8 refusal for a token that cannot be bound
// to one callable in an advisory-named dependency.
func preconditionTokenReason(token string) string {
	return fmt.Sprintf("precondition token %s is not a uniquely resolved callable in an advisory-named dependency", token)
}

// preconditionCoverageReason is the E8 refusal when the dependency source or
// the call graph cannot prove the precondition unused. Incompleteness is never
// treated as absence.
func preconditionCoverageReason(token string) string {
	return fmt.Sprintf("cannot prove advisory precondition %s unused: call-graph/source coverage is incomplete", token)
}

// advisoryEntryModule resolves the selected module that provides one advisory
// entry: the graph's longest provider first, then the recorded source key.
func advisoryEntryModule(env Env, graph *ModuleGraph, entry int) (string, bool) {
	p, ok := advisoryEntryAt(env.Advisory, entry)
	if !ok {
		return "", false
	}
	keys := []string{strings.TrimSpace(p.Package)}
	for _, ip := range p.ImportPaths {
		keys = append(keys, strings.TrimSpace(ip))
	}
	for _, key := range keys {
		if key == "" || key == stdlibPackage {
			continue
		}
		if mod, ok := advisoryModuleFor(graph, key); ok && strings.TrimSpace(mod.Path) != "" {
			return strings.TrimSpace(mod.Path), true
		}
		if mod := sourceModulePath(env.Sources, key); mod != "" {
			return mod, true
		}
	}
	return "", false
}

// preconditionHitPackageDir is the declaration's package directory relative to
// a module scope display path ("mod:<module>@<version>/xds/server.go" -> "xds").
func preconditionHitPackageDir(display string) string {
	rel := preconditionModuleRel(display)
	if rel == "" {
		return ""
	}
	return lastSegment(hitDir(rel), "/")
}

// preconditionModuleRel strips a module scope display prefix down to the file
// path relative to the module root.
func preconditionModuleRel(display string) string {
	rel := strings.TrimPrefix(display, "mod:")
	i := strings.IndexByte(rel, '@')
	if i < 0 {
		return ""
	}
	rel = rel[i+1:]
	j := strings.IndexByte(rel, '/')
	if j < 0 || j+1 >= len(rel) {
		return ""
	}
	return rel[j+1:]
}

// preconditionDeclarationPackage reads the declaring file's package clause.
// The qualifier of a pkg.Ident token must equal this package name, not the
// directory name: the module root package is not a directory below itself.
func preconditionDeclarationPackage(env Env, module, display string) string {
	if env.Sources == nil {
		return ""
	}
	dir, _, ok := env.Sources.Resolve(module)
	if !ok {
		return ""
	}
	rel := preconditionModuleRel(display)
	if rel == "" {
		return ""
	}
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, filepath.FromSlash(rel)), nil, parser.PackageClauseOnly)
	if err != nil || file == nil || file.Name == nil {
		return ""
	}
	return file.Name.Name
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
