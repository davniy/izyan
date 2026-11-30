package triage

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// preMeasureMaxPrerequisites bounds the advisory-named prerequisite
	// tokens measured before the session.
	preMeasureMaxPrerequisites = 6
	// preMeasureMaxReachingFunctions bounds the reaching functions whose
	// extent is seeded as a read.
	preMeasureMaxReachingFunctions = 3
	// preMeasureMaxCallerDepth bounds how many caller frames a reaching
	// function is followed through.
	preMeasureMaxCallerDepth = 2
	// preMeasureMaxReachingReads bounds the seeded reaching-site reads.
	preMeasureMaxReachingReads = 6
	// preMeasureMaxControlTokens bounds the prose control identifiers seeded
	// as first-party searches.
	preMeasureMaxControlTokens = 6
	// preMeasureMaxBuilderReads bounds the argument-builder declaration reads
	// inside the reaching-site budget.
	preMeasureMaxBuilderReads = 4
	// reachingReadLookback is how far above the first qualifying call a
	// reaching-site read starts.
	reachingReadLookback = 25
	// reachingReadMaxLines bounds one reaching-site read in lines.
	reachingReadMaxLines = 80
)

// vendorImportEdge is one confirmed import edge inside vendor/: the vendored
// package directory that imports an advisory path and the module that owns
// that directory.
type vendorImportEdge struct {
	module       string
	dependency   string
	advisoryPath string
}

// reachingSite is one first-party function in the reaching analysis. A depth
// of zero is a reaching function: its body contains a call into an advisory
// package (or into a vendored module that imports one). A deeper site is a
// caller frame. A frame is proven only when every call edge from it down to a
// reaching function is proven; a name-only match leaves the whole frame as
// context.
type reachingSite struct {
	path     string
	pkg      string
	name     string
	receiver string
	declLine int
	endLine  int
	// srcStart and srcEnd are the physical byte offsets of the declaration in
	// its file: FuncDecl.Pos() through FuncDecl.End(), half-open. They let a
	// quote check intersect the actual declaration rather than its lines; a
	// synthetic site leaves them zero and falls back to the line extent.
	srcStart int
	srcEnd   int
	// callStart and callEnd are the byte offsets of the first qualifying call
	// in the file, used to keep a long call line focused in the read preview.
	callStart int
	callEnd   int
	depth     int
	callLines []int
	// callPos holds the exact AST position of every qualifying call node, so
	// two calls on one line stay distinct. It is not deduplicated by line.
	// Each file is parsed into its own FileSet whose first file starts at the
	// same base as a single-file parse, so a consumer that re-parses the same
	// bytes into a fresh FileSet can compare the positions directly.
	callPos []token.Pos
	proven  bool
	// roots lists the reaching-function keys this frame descends from. It is
	// empty on a reaching function itself and on a synthetic site, which the
	// read selector never filters.
	roots []string
	// args holds the traced arguments of every reaching call in this
	// function, in call source order. It is populated for reaching functions
	// only; a caller frame carries none.
	args []reachingArg
}

// advisoryPrerequisiteTokens extracts the backticked prerequisites of the
// advisory text: whole tokens over the spec alphabet that look like import
// paths or dotted identifiers, excluding the advisory's own package paths and
// advisory ids. Summary is scanned before Details; the order of appearance is
// preserved and at most preMeasureMaxPrerequisites distinct tokens are kept.
func advisoryPrerequisiteTokens(adv *Advisory) []string {
	if adv == nil {
		return nil
	}
	excluded := advisoryPackagePaths(adv)
	out := make([]string, 0, preMeasureMaxPrerequisites)
	seen := map[string]bool{}
	for _, text := range []string{adv.Summary, adv.Details} {
		for _, span := range prerequisiteBacktickSpans(text) {
			if seen[span] || !prerequisiteToken(span, excluded) {
				continue
			}
			seen[span] = true
			out = append(out, span)
			if len(out) == preMeasureMaxPrerequisites {
				return out
			}
		}
	}
	return out
}

// prerequisiteBacktickSpans returns the paired backtick spans of one text, in
// order of appearance. An unpaired trailing backtick is ignored.
func prerequisiteBacktickSpans(text string) []string {
	var spans []string
	for i := 0; i < len(text); i++ {
		if text[i] != '`' {
			continue
		}
		end := strings.IndexByte(text[i+1:], '`')
		if end < 0 {
			break
		}
		spans = append(spans, text[i+1:i+1+end])
		i += end + 1
	}
	return spans
}

// prerequisiteToken reports whether a backtick span is a prerequisite token:
// letters, digits, '_', '.', '/' and '-' only, with at least one '.' or '/',
// and neither an advisory package path nor an advisory id.
func prerequisiteToken(token string, excluded map[string]bool) bool {
	if token == "" || excluded[token] {
		return false
	}
	for _, prefix := range []string{"CVE-", "GHSA-", "GO-"} {
		if strings.HasPrefix(token, prefix) {
			return false
		}
	}
	dotted := false
	for i := range len(token) {
		switch c := token[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		case c == '.', c == '/':
			dotted = true
		default:
			return false
		}
	}
	return dotted
}

// advisoryControlTokens extracts the Go-looking identifiers the advisory's
// prose names as controls: tokens of letters, digits, '_' and internal dots
// that either carry a dot between identifier characters (tls.Config,
// tls.VersionTLS12) or two uppercase humps (MinVersion, GetBool). Backtick
// spans, advisory ids, advisory package paths, import paths and symbols are
// not control tokens: the prerequisite seeds already measure them. Summary is
// scanned before Details; the order of appearance is preserved, duplicates
// are dropped and at most preMeasureMaxControlTokens tokens are kept.
func advisoryControlTokens(adv *Advisory) []string {
	if adv == nil {
		return nil
	}
	excluded := advisoryControlExclusions(adv)
	entries := advisoryControlEntries(adv)
	out := make([]string, 0, preMeasureMaxControlTokens)
	seen := map[string]bool{}
	for _, text := range []string{adv.Summary, adv.Details} {
		for _, token := range advisoryProseTokens(text) {
			if seen[token] || excluded[token] || advisoryQualifiedSymbol(token, entries) || !controlToken(token) {
				continue
			}
			seen[token] = true
			out = append(out, token)
			if len(out) == preMeasureMaxControlTokens {
				return out
			}
		}
	}
	return out
}

// advisoryControlEntry is one advisory Go entry's symbol and package-name
// spellings. A qualified symbol only belongs to an entry when both the symbol
// and the qualifier were listed by that same entry.
type advisoryControlEntry struct {
	symbols    map[string]bool
	qualifiers map[string]bool
}

// advisoryControlEntries pairs each entry's symbols with its plausible package
// names: the basename of its package and import paths (or a bare package path
// such as tls). A symbol in one entry and a path segment in another entry are
// not evidence about each other.
func advisoryControlEntries(adv *Advisory) []advisoryControlEntry {
	var entries []advisoryControlEntry
	for _, p := range adv.GoPackages() {
		entry := advisoryControlEntry{
			symbols:    map[string]bool{},
			qualifiers: map[string]bool{},
		}
		for _, sym := range p.Symbols {
			if sym = strings.TrimSpace(sym); sym != "" {
				entry.symbols[sym] = true
			}
		}
		add := func(path string) {
			path = strings.TrimSpace(path)
			if path == "" {
				return
			}
			name := path
			if strings.Contains(path, "/") {
				name = lastSegment(path, "/")
			}
			if controlIdentifier(name) {
				entry.qualifiers[name] = true
			}
		}
		add(p.Package)
		for _, importPath := range p.ImportPaths {
			add(importPath)
		}
		entries = append(entries, entry)
	}
	return entries
}

// advisoryQualifiedSymbol reports a package-qualified spelling of an advisory
// symbol when the qualifier is a plausible package name of the same entry:
// `pkg.Run` for that entry's `Run`. It matches the full symbol suffix, so a
// listed `Config` in one entry cannot suppress `tls.Config` from another.
func advisoryQualifiedSymbol(token string, entries []advisoryControlEntry) bool {
	for _, entry := range entries {
		for sym := range entry.symbols {
			suffix := "." + sym
			if !strings.HasSuffix(token, suffix) {
				continue
			}
			qualifier := strings.TrimSuffix(token, suffix)
			if qualifier == "" {
				continue
			}
			if qdot := strings.LastIndexByte(qualifier, '.'); qdot >= 0 {
				qualifier = qualifier[qdot+1:]
			}
			if entry.qualifiers[qualifier] {
				return true
			}
		}
	}
	return false
}

// controlIdentifier reports a Go identifier spelling, so a path domain such as
// example.com is never a package qualifier.
func controlIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if i == 0 {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_') {
				return false
			}
			continue
		}
		if !isControlIdentChar(c) {
			return false
		}
	}
	return true
}

// advisoryControlExclusions is the set of advisory-owned spellings a prose
// token may not repeat: package paths, import paths, symbols and their
// searched spellings, the package basename and the advisory ids.
func advisoryControlExclusions(adv *Advisory) map[string]bool {
	excluded := advisoryPackagePaths(adv)
	for _, p := range adv.GoPackages() {
		for _, sym := range p.Symbols {
			sym = strings.TrimSpace(sym)
			if sym == "" {
				continue
			}
			excluded[sym] = true
			excluded[lastSegment(sym, ".")] = true
		}
		paths := append([]string{p.Package}, p.ImportPaths...)
		for _, path := range paths {
			path = strings.TrimSpace(path)
			if path == "" || !strings.Contains(path, "/") {
				continue
			}
			// The package basename is the advisory's own package too; a
			// prose mention of it must not become a control search.
			excluded[lastSegment(path, "/")] = true
		}
	}
	if adv.ID != "" {
		excluded[adv.ID] = true
	}
	for _, alias := range adv.Aliases {
		if alias != "" {
			excluded[alias] = true
		}
	}
	return excluded
}

// advisoryProseTokens returns the identifier-shaped tokens of one advisory
// text outside backticks, in appearance order. An advisory id or a slash-
// containing path spelling is consumed whole before tokenizing, so its
// fragments (CVE-, GO-, or the domain of an excluded path) never leak.
func advisoryProseTokens(text string) []string {
	var out []string
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '`':
			end := strings.IndexByte(text[i+1:], '`')
			if end < 0 {
				// An unpaired backtick leaves the rest of the text open; the
				// conservative reading is that it is still code.
				return out
			}
			i += end + 2
		case controlIDAt(text, i):
			i = scanProseSpelling(text, i)
		case isControlSpellingChar(c):
			end := scanProseSpelling(text, i)
			if strings.ContainsRune(text[i:end], '/') {
				i = end
				continue
			}
			if !isControlIdentChar(c) || !isControlIdentStart(c) {
				i = end
				continue
			}
			token, next := scanControlToken(text, i)
			if token != "" {
				out = append(out, token)
			}
			i = next
		default:
			i++
		}
	}
	return out
}

// controlIDAt reports an advisory id prefix at i: CVE-, GHSA- or GO-
// followed by an id character.
func controlIDAt(text string, i int) bool {
	for _, prefix := range []string{"CVE-", "GHSA-", "GO-"} {
		if !strings.HasPrefix(text[i:], prefix) {
			continue
		}
		next := i + len(prefix)
		if next < len(text) && isControlIdentChar(text[next]) {
			return true
		}
	}
	return false
}

// scanProseSpelling consumes one word, path or id spelling: letters, digits,
// '_', '.', '/', '@', '+' and '-'. It is the pre-tokenizer that keeps a path
// or an id from being split into fragments.
func scanProseSpelling(text string, i int) int {
	for i < len(text) && isControlSpellingChar(text[i]) {
		i++
	}
	return i
}

func isControlSpellingChar(c byte) bool {
	return isControlIdentChar(c) || c == '.' || c == '/' || c == '@' || c == '+' || c == '-'
}

func isControlIdentChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func isControlIdentStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// scanControlToken consumes one Go-looking token: an identifier, optionally
// dotted at identifier boundaries. A trailing sentence dot is left out
// because the character after it is not an identifier character.
func scanControlToken(text string, i int) (string, int) {
	j := i
	for j < len(text) && isControlIdentChar(text[j]) {
		j++
	}
	for j+1 < len(text) && text[j] == '.' && isControlIdentChar(text[j+1]) {
		j++
		for j < len(text) && isControlIdentChar(text[j]) {
			j++
		}
	}
	return text[i:j], j
}

// controlToken reports whether one token shape is a control identifier: it
// has an internal dot between identifier characters, or two uppercase humps.
// The initial capital counts as the first hump, so MinVersion (M, V) and
// GetBool (G, B) qualify; a lowercase-leading getBoolValue (B, V) does too.
// A dotted token whose segments are all one letter (e.g. "e.g") is prose, not
// a Go spelling.
func controlToken(token string) bool {
	if token == "" {
		return false
	}
	for _, prefix := range []string{"CVE-", "GHSA-", "GO-"} {
		if strings.HasPrefix(token, prefix) {
			return false
		}
	}
	dotted := false
	uppers := 0
	longSegment := false
	segment := 0
	for i := range len(token) {
		switch c := token[i]; {
		case c >= 'A' && c <= 'Z':
			uppers++
			segment++
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
			segment++
		case c == '.':
			dotted = true
			if segment > 1 {
				longSegment = true
			}
			segment = 0
		default:
			return false
		}
	}
	if segment > 1 {
		longSegment = true
	}
	if dotted {
		return longSegment
	}
	return uppers >= 2
}

// vendoredAdvisoryEdges finds the vendored package directories that import an
// advisory path and the modules that own them. It confirms an actual
// ast.ImportSpec (a blank import included) rather than a quoted string that
// only looks like an import, and it keeps every package directory: two
// packages of the same module are distinct edges. The advisory module's own
// vendored packages are included, because a sibling package there can be the
// bridge to a generator.
//
// The byte prefilter cannot discard a valid import: a raw-string import keeps
// the decoded path verbatim, and an interpreted import that spells part of the
// path with an escape contains a backslash, so that file is parsed too. The
// AST import specification is always the authority.
func vendoredAdvisoryEdges(ctx context.Context, env Env, adv *Advisory) ([]vendorImportEdge, error) {
	exact := advisoryImportPaths(adv)
	if len(exact) == 0 {
		return nil, nil
	}
	repo := strings.TrimSpace(env.Repo)
	if repo == "" || !isSourceDir(filepath.Join(repo, "vendor")) {
		return nil, nil
	}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		// An edge without its owning module cannot qualify a reaching call;
		// exact advisory imports still produce roots.
		return nil, nil
	}
	targets, err := scopeTargets(ctx, env, ScopeVendor, "reaching")
	if err != nil {
		return nil, err
	}
	paths := make([][]byte, 0, len(exact))
	for advisoryPath := range exact {
		paths = append(paths, []byte(advisoryPath))
	}
	seen := map[vendorImportEdge]bool{}
	var edges []vendorImportEdge
	for _, target := range targets {
		if strings.HasSuffix(target.display, "_test.go") {
			continue
		}
		info, err := os.Stat(target.path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
			continue
		}
		data, err := os.ReadFile(target.path)
		if err != nil {
			continue
		}
		if !reachingAdvisoryPrefilter(data, paths) {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), target.path, data, parser.ImportsOnly)
		if err != nil || file == nil {
			continue
		}
		dependency := pathpkg.Dir(strings.TrimPrefix(target.display, "vendor/"))
		if dependency == "." || dependency == "" {
			continue
		}
		module := longestGraphModule(graph, dependency)
		if module == "" {
			continue
		}
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil || !exact[importPath] {
				continue
			}
			edge := vendorImportEdge{module: module, dependency: dependency, advisoryPath: importPath}
			if seen[edge] {
				continue
			}
			seen[edge] = true
			edges = append(edges, edge)
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].module != edges[j].module {
			return edges[i].module < edges[j].module
		}
		if edges[i].dependency != edges[j].dependency {
			return edges[i].dependency < edges[j].dependency
		}
		return edges[i].advisoryPath < edges[j].advisoryPath
	})
	return edges, nil
}

// reachingAdvisoryPrefilter reports whether a file may contain a quoted
// advisory import path. A literal path keeps the decoded bytes; an escaped
// interpreted spelling introduces a backslash, which admits the file to the
// AST check. The prefilter therefore never discards a valid import.
func reachingAdvisoryPrefilter(data []byte, paths [][]byte) bool {
	if bytes.IndexByte(data, '\\') >= 0 {
		return true
	}
	for _, path := range paths {
		if bytes.Contains(data, path) {
			return true
		}
	}
	return false
}

// reachingTypeRef is the syntactic name of a declared value type. pkg is the
// caller file's import binding when the type is qualified (pkg.Name); an
// empty pkg means a type of the file's own package.
type reachingTypeRef struct {
	name string
	pkg  string
}

// reachingTypeID identifies a type declaration by directory and name.
type reachingTypeID struct {
	dir  string
	name string
}

// reachingReceiverKind says how a selector base resolved at one call site.
type reachingReceiverKind uint8

const (
	// reachingRecvNone is a call without a selector base.
	reachingRecvNone reachingReceiverKind = iota
	// reachingRecvLocal is a selector base declared in the enclosing function
	// scope (receiver, parameter, result or local variable).
	reachingRecvLocal
	// reachingRecvImport is a selector base bound to a file import.
	reachingRecvImport
	// reachingRecvPackage is a selector base that is neither a local binding
	// nor an import: a package-scope identifier such as a type name.
	reachingRecvPackage
	// reachingRecvUnknown is a selector base whose binding the syntax does not
	// establish.
	reachingRecvUnknown
)

// reachingReceiver is the call-site binding of one selector base. fields is
// the field selection path between the base and the called method, so
// a.b.M records fields ["b"] against the binding of a. typeShadowed says a
// local type or type parameter hides the package-level type named by the
// binding's declared type.
type reachingReceiver struct {
	kind         reachingReceiverKind
	name         string
	typ          reachingTypeRef
	typKnown     bool
	typeShadowed bool
	fields       []string
	importPath   string
}

// reachingCall is one call expression inside a first-party function with the
// binding its selector base had at that exact call site.
type reachingCall struct {
	name     string
	line     int
	pos      token.Pos
	recv     reachingReceiver
	shadowed bool
}

// reachingCallMatch is one match between a reaching target and a call in a
// candidate caller. proven says the call edge itself resolves to the target's
// declaration; the chain to the reaching function is decided by the walk.
type reachingCallMatch struct {
	line   int
	pos    token.Pos
	proven bool
}

// reachingBinding is one identifier declared in a function scope. typeOnly
// marks a local type name or type parameter, which hides a package-level type
// of the same name in a type expression but has no value type.
type reachingBinding struct {
	typ      reachingTypeRef
	typKnown bool
	typeOnly bool
}

// reachingScope is one lexical block of a function body.
type reachingScope struct {
	parent *reachingScope
	names  map[string]reachingBinding
}

// reachingScopes walks a function body with its lexical scopes so every call
// site resolves the identifier binding visible there, not a per-function
// spelling collected from the whole body.
type reachingScopes struct {
	top *reachingScope
}

func (s *reachingScopes) push() {
	s.top = &reachingScope{parent: s.top, names: map[string]reachingBinding{}}
}

func (s *reachingScopes) pop() {
	if s.top != nil {
		s.top = s.top.parent
	}
}

func (s *reachingScopes) declare(name string, binding reachingBinding) {
	if s.top == nil || name == "" || name == "_" {
		return
	}
	s.top.names[name] = binding
}

func (s *reachingScopes) lookup(name string) (reachingBinding, bool) {
	for scope := s.top; scope != nil; scope = scope.parent {
		if binding, ok := scope.names[name]; ok {
			return binding, true
		}
	}
	return reachingBinding{}, false
}

func (s *reachingScopes) declaredHere(name string) bool {
	if s.top == nil {
		return false
	}
	_, ok := s.top.names[name]
	return ok
}

// reachingDecl is one first-party function declaration with a body and the
// calls its body makes itself. A nested function literal is not attributed to
// the enclosing declaration.
type reachingDecl struct {
	file     int
	name     string
	receiver string
	declLine int
	endLine  int
	srcStart int
	srcEnd   int
	calls    []reachingCall
}

// reachingFile is one parsed first-party file: its canonical path, directory,
// package clause and the import bindings the file establishes.
type reachingFile struct {
	path    string
	display string
	dir     string
	pkg     string
	imports map[string]string
	// shadowedNew records a package-level declaration named new, which hides
	// the builtin used by new(T) type inference.
	shadowedNew bool
}

// reachingAnalysis is the compact index of first-party declarations, calls and
// type declarations. Files are parsed once; their ASTs are discarded after the
// walk.
type reachingAnalysis struct {
	files        []reachingFile
	decls        []reachingDecl
	declsByName  map[string][]int // declared name -> declarations, including leaf functions
	callers      map[string][]int // invoked name -> declarations that call it
	graph        *ModuleGraph
	mainPath     string
	env          Env
	packageTypes map[string]map[string]bool
	structFields map[reachingTypeID]map[string]reachingTypeID
	// configFields marks the struct fields that carry a yaml, json or
	// mapstructure tag. A tag is a marker, not a claim about who writes the
	// value.
	configFields map[reachingTypeID]map[string]bool
	importDirs   map[string]reachingImportDir
}

// reachingSites finds the first-party functions that reach an advisory package
// and follows their callers breadth-first. The analysis is complete for the
// caller depth it is asked for; the display caps are applied by
// reachingReadSpecs. A frame is proven only when the whole chain from it to a
// reaching function consists of proven call edges.
func reachingSites(ctx context.Context, env Env, adv *Advisory) ([]reachingSite, error) {
	analysis, exact, modules, err := reachingFirstParty(ctx, env, adv)
	if err != nil {
		return nil, err
	}
	sites := make([]reachingSite, 0, len(analysis.decls))
	siteDirs := map[string]string{}
	for i := range analysis.decls {
		decl := &analysis.decls[i]
		file := analysis.files[decl.file]
		var matches []reachingCallMatch
		for _, call := range decl.calls {
			if reachingRootCall(call, exact, modules) {
				matches = append(matches, reachingCallMatch{line: call.line, pos: call.pos, proven: true})
			}
		}
		if len(matches) == 0 {
			continue
		}
		site := reachingSite{
			path:     file.display,
			pkg:      file.pkg,
			name:     decl.name,
			receiver: decl.receiver,
			declLine: decl.declLine,
			endLine:  decl.endLine,
			srcStart: decl.srcStart,
			srcEnd:   decl.srcEnd,
			depth:    0,
			proven:   true,
		}
		site.callLines, site.callPos = reachingCallRefs(matches)
		siteDirs[reachingSiteKey(site)] = file.dir
		sites = append(sites, site)
	}
	sort.SliceStable(sites, func(i, j int) bool {
		if sites[i].path != sites[j].path {
			return sites[i].path < sites[j].path
		}
		return reachingFirstCall(sites[i]) < reachingFirstCall(sites[j])
	})
	if len(sites) == 0 {
		return nil, nil
	}

	seen := make(map[string]int, len(sites))
	for i := range sites {
		seen[reachingSiteKey(sites[i])] = i
	}
	for head := 0; head < len(sites); head++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target := sites[head]
		if target.depth >= preMeasureMaxCallerDepth {
			continue
		}
		targetDir := siteDirs[reachingSiteKey(target)]
		rootKeys := target.roots
		if target.depth == 0 {
			rootKeys = []string{reachingSiteKey(target)}
		}
		for _, declIndex := range analysis.callers[target.name] {
			decl := &analysis.decls[declIndex]
			file := analysis.files[decl.file]
			matches := analysis.frameMatches(target, targetDir, decl, file)
			if len(matches) == 0 {
				continue
			}
			site := reachingSite{
				path:     file.display,
				pkg:      file.pkg,
				name:     decl.name,
				receiver: decl.receiver,
				declLine: decl.declLine,
				endLine:  decl.endLine,
				srcStart: decl.srcStart,
				srcEnd:   decl.srcEnd,
				depth:    target.depth + 1,
				roots:    reachingRootUnion(nil, rootKeys),
			}
			// A frame is proven only when the whole chain is: every edge from
			// this frame down to the reaching function must be a bound call.
			// Context edges stay display-only and never enter a proven set.
			refs := matches
			if target.proven {
				if proven := reachingProvenMatches(matches); len(proven) > 0 {
					site.proven = true
					refs = proven
				}
			}
			site.callLines, site.callPos = reachingCallRefs(refs)
			key := reachingDeclKey(file.display, decl.declLine)
			if existing, found := seen[key]; found {
				reachingMergeSite(&sites[existing], site)
				continue
			}
			seen[key] = len(sites)
			siteDirs[key] = file.dir
			sites = append(sites, site)
		}
	}
	analysis.attachReachingArgs(sites)
	return sites, nil
}

// reachingMergeSite folds a second discovery of one caller declaration into
// the first. A proven frame keeps only proven calls: an unproven discovery
// never adds its calls to a proven set. An unproven frame is upgraded when a
// later discovery proves the whole chain, and its call set becomes the proven
// one. Depth keeps the shallowest discovery for ordering.
func reachingMergeSite(existing *reachingSite, found reachingSite) {
	if existing.depth > 0 {
		existing.roots = reachingRootUnion(existing.roots, found.roots)
	}
	switch {
	case found.proven && !existing.proven:
		existing.proven = true
		existing.callLines = found.callLines
		existing.callPos = found.callPos
	case found.proven && existing.proven:
		if existing.depth == found.depth {
			existing.callLines = reachingLines(append(existing.callLines, found.callLines...))
			existing.callPos = reachingPositions(append(existing.callPos, found.callPos...))
		}
	case !found.proven && !existing.proven:
		if existing.depth == found.depth {
			existing.callLines = reachingLines(append(existing.callLines, found.callLines...))
			existing.callPos = reachingPositions(append(existing.callPos, found.callPos...))
		}
	}
}

// reachingProvenMatches returns the matches whose call edge is proven.
func reachingProvenMatches(matches []reachingCallMatch) []reachingCallMatch {
	var proven []reachingCallMatch
	for _, match := range matches {
		if match.proven {
			proven = append(proven, match)
		}
	}
	return proven
}

// reachingCallRefs orders matches by source position and returns the distinct
// display lines plus every distinct call position. callPos is not deduplicated
// by line: two calls on one line keep both positions.
func reachingCallRefs(matches []reachingCallMatch) ([]int, []token.Pos) {
	if len(matches) == 0 {
		return nil, nil
	}
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].pos < matches[j].pos })
	var lines []int
	var positions []token.Pos
	seenPos := map[token.Pos]bool{}
	for _, match := range matches {
		if seenPos[match.pos] {
			continue
		}
		seenPos[match.pos] = true
		positions = append(positions, match.pos)
		if len(lines) == 0 || lines[len(lines)-1] != match.line {
			lines = append(lines, match.line)
		}
	}
	return lines, positions
}

// reachingRootUnion unions two root-key lists in order, without duplicates.
func reachingRootUnion(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, group := range [][]string{a, b} {
		for _, key := range group {
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

// reachingFirstParty parses first-party source once and indexes its
// declarations, calls, package types and struct fields. It returns the exact
// advisory import paths and the modules of the vendor edges that qualify a
// root call.
func reachingFirstParty(ctx context.Context, env Env, adv *Advisory) (*reachingAnalysis, map[string]bool, map[string]bool, error) {
	edges, err := vendoredAdvisoryEdges(ctx, env, adv)
	if err != nil {
		return nil, nil, nil, err
	}
	exact := advisoryImportPaths(adv)
	modules := map[string]bool{}
	for _, edge := range edges {
		modules[edge.module] = true
	}
	targets, err := scopeTargets(ctx, env, ScopeFirstParty, "reaching")
	if err != nil {
		return nil, nil, nil, err
	}
	graph, _ := LoadModuleGraph(env.Repo)
	analysis := &reachingAnalysis{
		declsByName:  map[string][]int{},
		callers:      map[string][]int{},
		graph:        graph,
		env:          env,
		mainPath:     reachingMainModulePath(env.Repo, graph),
		packageTypes: map[string]map[string]bool{},
		structFields: map[reachingTypeID]map[string]reachingTypeID{},
		configFields: map[reachingTypeID]map[string]bool{},
		importDirs:   map[string]reachingImportDir{},
	}
	packageNames := map[string]string{}
	for _, target := range targets {
		info, err := os.Stat(target.path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
			continue
		}
		data, err := os.ReadFile(target.path)
		if err != nil {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, target.path, data, 0)
		if err != nil || file == nil {
			continue
		}
		fileIndex := len(analysis.files)
		fi := reachingFile{
			path:    target.path,
			display: target.display,
			dir:     filepath.Dir(target.path),
			pkg:     file.Name.Name,
			imports: map[string]string{},
		}
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil || importPath == "" {
				continue
			}
			local := ""
			if spec.Name != nil {
				local = spec.Name.Name
				if local == "_" || local == "." {
					continue
				}
			} else {
				name, known := packageNames[importPath]
				if !known {
					name, _ = reachingPackageName(env, graph, analysis.mainPath, importPath)
					packageNames[importPath] = name
				}
				local = name
				if local == "" {
					// The import's package name is unknown: do not guess it
					// from the path.
					continue
				}
			}
			if _, exists := fi.imports[local]; exists {
				continue
			}
			fi.imports[local] = importPath
		}
		for _, raw := range file.Decls {
			switch d := raw.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name != nil && d.Name.Name == "new" {
					fi.shadowedNew = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if value, ok := spec.(*ast.ValueSpec); ok {
						for _, name := range value.Names {
							if name.Name == "new" {
								fi.shadowedNew = true
							}
						}
					}
					if typ, ok := spec.(*ast.TypeSpec); ok && typ.Name != nil && typ.Name.Name == "new" {
						fi.shadowedNew = true
					}
				}
			}
		}
		analysis.files = append(analysis.files, fi)
		analysis.indexTypes(fi, file)
		for _, raw := range file.Decls {
			fd, ok := raw.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			decl := reachingDecl{
				file:     fileIndex,
				name:     fd.Name.Name,
				declLine: fset.PositionFor(fd.Pos(), false).Line,
				endLine:  fset.PositionFor(fd.End(), false).Line,
				// Each file is parsed into its own FileSet whose first file
				// starts at base 1, so the position minus one is the byte
				// offset into the parsed file.
				srcStart: int(fd.Pos()) - 1,
				srcEnd:   int(fd.End()) - 1,
			}
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				decl.receiver = receiverBase(fd.Recv.List[0].Type)
			}
			decl.calls = reachingBodyCalls(fset, fd, fi)
			analysis.decls = append(analysis.decls, decl)
			declIndex := len(analysis.decls) - 1
			analysis.declsByName[decl.name] = append(analysis.declsByName[decl.name], declIndex)
			// A leaf function still declares a name: it can be the builder of
			// an argument, but it contributes no caller edge.
			if len(decl.calls) == 0 {
				continue
			}
			indexed := map[string]bool{}
			for _, call := range decl.calls {
				if indexed[call.name] {
					continue
				}
				indexed[call.name] = true
				analysis.callers[call.name] = append(analysis.callers[call.name], declIndex)
			}
		}
	}
	return analysis, exact, modules, nil
}

// indexTypes records the package's type names and the field types of its
// struct declarations, resolving a qualified field type through the declaring
// file's own import binding.
func (a *reachingAnalysis) indexTypes(file reachingFile, parsed *ast.File) {
	for _, raw := range parsed.Decls {
		gen, ok := raw.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name == nil {
				continue
			}
			if a.packageTypes[file.dir] == nil {
				a.packageTypes[file.dir] = map[string]bool{}
			}
			a.packageTypes[file.dir][ts.Name.Name] = true
			structType, ok := ts.Type.(*ast.StructType)
			if !ok || structType.Fields == nil {
				continue
			}
			var fields map[string]reachingTypeID
			var config map[string]bool
			markConfig := func(name string) {
				if name == "" || name == "_" {
					return
				}
				if config == nil {
					config = map[string]bool{}
				}
				config[name] = true
			}
			for _, field := range structType.Fields.List {
				ref := reachingTypeRefOf(field.Type)
				if ref.name == "" {
					continue
				}
				fieldID, ok := a.resolveTypeRef(ref, file)
				if !ok {
					continue
				}
				tagged := field.Tag != nil && configOriginTag(field.Tag.Value)
				if len(field.Names) == 0 {
					if fields == nil {
						fields = map[string]reachingTypeID{}
					}
					fields[ref.name] = fieldID
					if tagged {
						markConfig(ref.name)
					}
					continue
				}
				for _, name := range field.Names {
					if name.Name == "" || name.Name == "_" {
						continue
					}
					if fields == nil {
						fields = map[string]reachingTypeID{}
					}
					fields[name.Name] = fieldID
					if tagged {
						markConfig(name.Name)
					}
				}
			}
			if len(fields) > 0 {
				a.structFields[reachingTypeID{dir: file.dir, name: ts.Name.Name}] = fields
			}
			if len(config) > 0 {
				a.configFields[reachingTypeID{dir: file.dir, name: ts.Name.Name}] = config
			}
		}
	}
}

// reachingRootCall reports whether one call of a first-party function is a
// reaching call: a selector on the file's own binding for an exact advisory
// import path, or for an import inside the module of a vendored edge. A
// selector whose base a local declaration shadows is never a package call.
func reachingRootCall(call reachingCall, exact, modules map[string]bool) bool {
	if call.recv.kind != reachingRecvImport || len(call.recv.fields) > 0 {
		return false
	}
	importPath := call.recv.importPath
	if exact[importPath] {
		return true
	}
	for module := range modules {
		if importPath == module || strings.HasPrefix(importPath, module+"/") {
			return true
		}
	}
	return false
}

// frameMatches resolves one candidate caller declaration against a target
// site at each call site's own binding. The returned matches say whether the
// edge itself is a proven call into the target; the caller decides whether
// the whole chain is proven.
func (a *reachingAnalysis) frameMatches(target reachingSite, targetDir string, decl *reachingDecl, file reachingFile) []reachingCallMatch {
	sameDir := reachingSameDir(targetDir, file.dir)
	var matches []reachingCallMatch
	for _, call := range decl.calls {
		if call.name != target.name {
			continue
		}
		proven, matched := a.frameCallProven(target, targetDir, sameDir, call, file)
		if !matched {
			continue
		}
		matches = append(matches, reachingCallMatch{line: call.line, pos: call.pos, proven: proven})
	}
	return matches
}

// frameCallProven decides one call edge. matched is false when the call
// cannot denote the target at all; proven is true only when the binding
// resolves to the target's declaration.
func (a *reachingAnalysis) frameCallProven(target reachingSite, targetDir string, sameDir bool, call reachingCall, file reachingFile) (proven, matched bool) {
	switch call.recv.kind {
	case reachingRecvNone:
		// A bare call is package-scoped: it can only name the target in the
		// target's own directory, and never a method.
		if target.receiver != "" || !sameDir {
			return false, false
		}
		// A local binding of the same name shadows the package function.
		return !call.shadowed, true
	case reachingRecvImport:
		// A package selector calls a package-level function, never a method
		// and never a field of an imported type.
		if target.receiver != "" || len(call.recv.fields) > 0 {
			return false, false
		}
		dir := reachingImportDirFor(a.env, a.graph, a.mainPath, call.recv.importPath, a.importDirs)
		if !dir.ok {
			// The imported package's source is unavailable, so the base
			// cannot be bound to a directory: context, not proof.
			return false, true
		}
		if reachingSameDir(dir.dir, targetDir) {
			return true, true
		}
		// The selector calls another package.
		return false, false
	case reachingRecvLocal:
		if target.receiver == "" {
			// A method call on a local value is not a package function.
			return false, false
		}
		if call.recv.typeShadowed {
			// A local type or type parameter hides the package type of that
			// name, so the receiver is not the target declaration.
			return false, false
		}
		if !call.recv.typKnown {
			// The declared type is not syntactically available; a same-package
			// call stays context, never proof.
			return false, sameDir
		}
		typeID, ok := a.resolveTypeRef(call.recv.typ, file)
		if ok {
			typeID, ok = a.applyFields(typeID, call.recv.fields)
		}
		if !ok {
			return false, sameDir
		}
		if typeID.name == target.receiver && reachingSameDir(typeID.dir, targetDir) {
			return true, true
		}
		return false, false
	case reachingRecvPackage:
		if target.receiver == "" {
			// A selector on an unresolved package-scope name is the spec's
			// name heuristic: context, never a bound edge.
			return false, true
		}
		if !sameDir {
			// A method is never identified in another package by name alone.
			return false, false
		}
		if len(call.recv.fields) == 0 && call.recv.name == target.receiver &&
			a.packageTypes[file.dir][target.receiver] {
			// A method expression T.M names the receiver type declared in
			// this package.
			return true, true
		}
		return false, true
	default:
		if target.receiver == "" {
			return false, true
		}
		return false, sameDir
	}
}

// resolveTypeRef resolves a syntactic type reference against the file where it
// appears to its declaration directory and name.
func (a *reachingAnalysis) resolveTypeRef(ref reachingTypeRef, file reachingFile) (reachingTypeID, bool) {
	if ref.name == "" {
		return reachingTypeID{}, false
	}
	if ref.pkg == "" {
		return reachingTypeID{dir: file.dir, name: ref.name}, true
	}
	importPath, bound := file.imports[ref.pkg]
	if !bound {
		return reachingTypeID{}, false
	}
	dir := reachingImportDirFor(a.env, a.graph, a.mainPath, importPath, a.importDirs)
	if !dir.ok {
		return reachingTypeID{}, false
	}
	return reachingTypeID{dir: dir.dir, name: ref.name}, true
}

// applyFields walks a field selection path through the indexed struct
// declarations. An unknown field makes the receiver type unknown.
func (a *reachingAnalysis) applyFields(id reachingTypeID, fields []string) (reachingTypeID, bool) {
	for _, name := range fields {
		next, ok := a.structFields[id][name]
		if !ok {
			return reachingTypeID{}, false
		}
		id = next
	}
	return id, true
}

// reachingImportDir is the resolved directory of one import path, cached per
// analysis.
type reachingImportDir struct {
	dir string
	ok  bool
}

// reachingImportDirFor resolves an import path to the directory the import
// would compile against, preferring the vendor tree.
func reachingImportDirFor(env Env, graph *ModuleGraph, mainPath, importPath string, cache map[string]reachingImportDir) reachingImportDir {
	if resolved, hit := cache[importPath]; hit {
		return resolved
	}
	resolved := reachingImportDirResolve(env, graph, mainPath, importPath)
	cache[importPath] = resolved
	return resolved
}

func reachingImportDirResolve(env Env, graph *ModuleGraph, mainPath, importPath string) reachingImportDir {
	importPath = strings.TrimSpace(importPath)
	if importPath == "" {
		return reachingImportDir{}
	}
	repo := strings.TrimSpace(env.Repo)
	if repo != "" {
		// scopeTargets walks the resolved root; the same spelling keeps the
		// type directories of first-party imports comparable with file.dir.
		if resolved, err := filepath.EvalSymlinks(repo); err == nil {
			repo = resolved
		}
		vendorDir := filepath.Join(repo, "vendor", filepath.FromSlash(importPath))
		if isSourceDir(vendorDir) {
			return reachingImportDir{dir: vendorDir, ok: true}
		}
		if mainPath != "" {
			rel := ""
			if importPath == mainPath {
				rel = "."
			} else if strings.HasPrefix(importPath, mainPath+"/") {
				rel = strings.TrimPrefix(importPath, mainPath+"/")
			}
			if rel != "" {
				dir := filepath.Join(repo, filepath.FromSlash(rel))
				if isSourceDir(dir) {
					return reachingImportDir{dir: dir, ok: true}
				}
			}
		}
	}
	if module, found := moduleForPackage(graph, importPath); found && module.Path != "" {
		if dir, _, ok := env.Sources.Resolve(module.Path); ok {
			rel := strings.TrimPrefix(importPath, module.Path)
			rel = strings.TrimPrefix(rel, "/")
			candidate := dir
			if rel != "" {
				candidate = filepath.Join(dir, filepath.FromSlash(rel))
			}
			if isSourceDir(candidate) {
				return reachingImportDir{dir: candidate, ok: true}
			}
		}
	}
	if dir, _, ok := env.Sources.Resolve(importPath); ok {
		return reachingImportDir{dir: dir, ok: true}
	}
	return reachingImportDir{}
}

// reachingPackageName resolves the package clause name of an import path.
// Without the source there is no name and the import stays unbound.
func reachingPackageName(env Env, graph *ModuleGraph, mainPath, importPath string) (string, bool) {
	dir := reachingImportDirResolve(env, graph, mainPath, importPath)
	if !dir.ok {
		return "", false
	}
	return reachingDirPackageName(dir.dir)
}

// reachingMainModulePath returns the product's own module path. A vendored
// module graph does not carry it, so go.mod is read directly in that case.
func reachingMainModulePath(repo string, graph *ModuleGraph) string {
	if graph != nil && graph.MainPath != "" {
		return graph.MainPath
	}
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(repo, "go.mod"))
	if err != nil {
		return ""
	}
	for _, raw := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) >= 2 && fields[0] == "module" {
			return unquoteGoModToken(fields[1])
		}
	}
	return ""
}

// reachingDirPackageName reads the package clause of the non-test Go files
// directly inside one directory. Files with conflicting names make the
// package ambiguous and resolve nothing.
func reachingDirPackageName(dir string) (string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	name := ""
	for _, entry := range entries {
		entryName := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasSuffix(entryName, ".go") || strings.HasSuffix(entryName, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, entryName), nil, parser.PackageClauseOnly)
		if err != nil || file == nil || file.Name == nil {
			continue
		}
		if name == "" {
			name = file.Name.Name
			continue
		}
		if name != file.Name.Name {
			return "", false
		}
	}
	return name, name != ""
}

// reachingBodyCalls returns the calls the declaration's body executes itself
// with the selector binding visible at each call site. A nested function
// literal is skipped: it may never run as part of the enclosing call statement.
func reachingBodyCalls(fset *token.FileSet, fd *ast.FuncDecl, file reachingFile) []reachingCall {
	walker := &reachingWalker{
		fset:   fset,
		file:   file,
		scopes: reachingScopes{},
	}
	walker.scopes.push()
	walker.declareFields(fd.Recv)
	walker.declareTypeParams(fd.Type.TypeParams)
	walker.declareFields(fd.Type.Params)
	walker.declareFields(fd.Type.Results)
	walker.walkBlock(fd.Body)
	return walker.calls
}

// reachingWalker records calls while walking one function body's lexical
// scopes in source order.
type reachingWalker struct {
	fset   *token.FileSet
	file   reachingFile
	scopes reachingScopes
	calls  []reachingCall
}

func (w *reachingWalker) declareFields(fields *ast.FieldList) {
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		ref := reachingTypeRefOf(field.Type)
		for _, ident := range field.Names {
			if ident.Name == "" || ident.Name == "_" {
				continue
			}
			w.scopes.declare(ident.Name, reachingBinding{typ: ref, typKnown: ref.name != ""})
		}
	}
}

// declareTypeParams marks a generic function's type parameters as local names
// with no value type, so a type-parameter selector is never promoted to a
// package-level type method expression.
func (w *reachingWalker) declareTypeParams(params *ast.FieldList) {
	if params == nil {
		return
	}
	for _, field := range params.List {
		for _, ident := range field.Names {
			if ident.Name == "" || ident.Name == "_" {
				continue
			}
			w.scopes.declare(ident.Name, reachingBinding{typeOnly: true})
		}
	}
}

func (w *reachingWalker) walkBlock(block *ast.BlockStmt) {
	if block == nil {
		return
	}
	w.scopes.push()
	w.walkStmts(block.List)
	w.scopes.pop()
}

func (w *reachingWalker) walkStmts(stmts []ast.Stmt) {
	for _, stmt := range stmts {
		w.walkStmt(stmt)
	}
}

func (w *reachingWalker) walkStmt(stmt ast.Stmt) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		w.walkBlock(s)
	case *ast.IfStmt:
		w.scopes.push()
		w.walkStmt(s.Init)
		w.walkExpr(s.Cond)
		w.walkBlock(s.Body)
		w.walkStmt(s.Else)
		w.scopes.pop()
	case *ast.ForStmt:
		w.scopes.push()
		w.walkStmt(s.Init)
		w.walkExpr(s.Cond)
		w.walkBlock(s.Body)
		w.walkStmt(s.Post)
		w.scopes.pop()
	case *ast.RangeStmt:
		w.scopes.push()
		w.walkExpr(s.X)
		if s.Tok == token.DEFINE {
			for _, expr := range []ast.Expr{s.Key, s.Value} {
				if ident, ok := expr.(*ast.Ident); ok {
					w.scopes.declare(ident.Name, reachingBinding{})
				}
			}
		} else {
			w.walkExpr(s.Key)
			w.walkExpr(s.Value)
		}
		w.walkBlock(s.Body)
		w.scopes.pop()
	case *ast.SwitchStmt:
		w.scopes.push()
		w.walkStmt(s.Init)
		w.walkExpr(s.Tag)
		w.walkClauses(s.Body)
		w.scopes.pop()
	case *ast.TypeSwitchStmt:
		w.scopes.push()
		w.walkStmt(s.Init)
		w.walkStmt(s.Assign)
		w.walkClauses(s.Body)
		w.scopes.pop()
	case *ast.SelectStmt:
		w.scopes.push()
		if s.Body != nil {
			for _, raw := range s.Body.List {
				clause, ok := raw.(*ast.CommClause)
				if !ok {
					continue
				}
				w.scopes.push()
				w.walkStmt(clause.Comm)
				w.walkStmts(clause.Body)
				w.scopes.pop()
			}
		}
		w.scopes.pop()
	case *ast.CaseClause:
		// Only reachable through walkClauses; walked there.
	case *ast.CommClause:
		// Only reachable through SelectStmt; walked there.
	case *ast.LabeledStmt:
		w.walkStmt(s.Stmt)
	case *ast.DeclStmt:
		w.walkDecl(s.Decl)
	case *ast.AssignStmt:
		w.walkExpr(s.Rhs...)
		w.walkExpr(s.Lhs...)
		if s.Tok == token.DEFINE {
			w.declareAssign(s)
		}
	case *ast.ExprStmt:
		w.walkExpr(s.X)
	case *ast.SendStmt:
		w.walkExpr(s.Chan)
		w.walkExpr(s.Value)
	case *ast.IncDecStmt:
		w.walkExpr(s.X)
	case *ast.ReturnStmt:
		w.walkExpr(s.Results...)
	case *ast.GoStmt:
		w.walkExpr(s.Call)
	case *ast.DeferStmt:
		w.walkExpr(s.Call)
	}
}

// walkClauses walks a switch body's case clauses, each in its own implicit
// block.
func (w *reachingWalker) walkClauses(body *ast.BlockStmt) {
	if body == nil {
		return
	}
	for _, raw := range body.List {
		clause, ok := raw.(*ast.CaseClause)
		if !ok {
			continue
		}
		w.scopes.push()
		for _, expr := range clause.List {
			w.walkExpr(expr)
		}
		w.walkStmts(clause.Body)
		w.scopes.pop()
	}
}

// walkDecl declares the names a var, const or local type statement introduces
// and records calls in the initializers. The initializer is evaluated before
// the declared names are visible.
func (w *reachingWalker) walkDecl(decl ast.Decl) {
	gen, ok := decl.(*ast.GenDecl)
	if !ok {
		return
	}
	switch gen.Tok {
	case token.VAR, token.CONST:
		for _, spec := range gen.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			w.walkExpr(value.Values...)
			for i, ident := range value.Names {
				if ident.Name == "" || ident.Name == "_" {
					continue
				}
				binding := reachingBinding{}
				if value.Type != nil {
					ref := reachingTypeRefOf(value.Type)
					binding = reachingBinding{typ: ref, typKnown: ref.name != ""}
				} else if len(value.Values) == len(value.Names) {
					binding = w.bindingForExpr(value.Values[i])
				}
				w.scopes.declare(ident.Name, binding)
			}
		}
	case token.TYPE:
		for _, spec := range gen.Specs {
			if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name != nil {
				// A local type name shadows a package type; treat it as a
				// type-only binding so a later T.M is context, not proof.
				w.scopes.declare(ts.Name.Name, reachingBinding{typeOnly: true})
			}
		}
	}
}

// declareAssign declares the new names of a short variable declaration. A
// name already declared in the current block is assigned, not redeclared, so
// its static type is kept.
func (w *reachingWalker) declareAssign(assign *ast.AssignStmt) {
	for i, lhs := range assign.Lhs {
		ident, ok := lhs.(*ast.Ident)
		if !ok || ident.Name == "" || ident.Name == "_" {
			continue
		}
		if w.scopes.declaredHere(ident.Name) {
			continue
		}
		binding := reachingBinding{}
		if len(assign.Rhs) == len(assign.Lhs) {
			binding = w.bindingForExpr(assign.Rhs[i])
		}
		w.scopes.declare(ident.Name, binding)
	}
}

// bindingForExpr infers a local binding's type only when the syntax makes it
// unambiguous: a visible identifier keeps its static type, a composite literal
// and new(T) name it directly. A function call does not establish a type.
func (w *reachingWalker) bindingForExpr(expr ast.Expr) reachingBinding {
	expr = reachingUnwrapParen(expr)
	if ident, ok := expr.(*ast.Ident); ok {
		if binding, found := w.scopes.lookup(ident.Name); found {
			return binding
		}
		return reachingBinding{}
	}
	ref := w.valueType(expr)
	return reachingBinding{typ: ref, typKnown: ref.name != ""}
}

// walkExpr records every call in one expression tree in preorder and skips
// nested function literal bodies. The scope does not change inside an
// expression.
func (w *reachingWalker) walkExpr(exprs ...ast.Expr) {
	for _, expr := range exprs {
		if expr == nil {
			continue
		}
		ast.Inspect(expr, func(node ast.Node) bool {
			switch n := node.(type) {
			case nil:
				return false
			case *ast.FuncLit:
				return false
			case *ast.CallExpr:
				w.recordCall(n)
			}
			return true
		})
	}
}

// recordCall resolves one call's callee binding at the current scope.
func (w *reachingWalker) recordCall(call *ast.CallExpr) {
	name, receiver, ok := reachingCallee(call.Fun)
	if !ok {
		return
	}
	record := reachingCall{
		name: name,
		line: w.fset.PositionFor(call.Pos(), false).Line,
		pos:  call.Pos(),
	}
	if receiver == nil {
		_, shadowed := w.scopes.lookup(name)
		record.shadowed = shadowed
	} else {
		record.recv = w.resolveReceiver(receiver)
	}
	w.calls = append(w.calls, record)
}

// resolveReceiver resolves the selector base of one call to the binding that
// is visible at that call site.
func (w *reachingWalker) resolveReceiver(expr ast.Expr) reachingReceiver {
	base, fields := reachingReceiverBase(expr)
	ident, ok := base.(*ast.Ident)
	if !ok {
		return reachingReceiver{kind: reachingRecvUnknown, fields: fields}
	}
	if binding, found := w.scopes.lookup(ident.Name); found {
		recv := reachingReceiver{
			kind:     reachingRecvLocal,
			name:     ident.Name,
			typ:      binding.typ,
			typKnown: binding.typKnown,
			fields:   fields,
		}
		if binding.typKnown && binding.typ.pkg == "" {
			if shadow, ok := w.scopes.lookup(binding.typ.name); ok && shadow.typeOnly {
				recv.typeShadowed = true
			}
		}
		return recv
	}
	if importPath, found := w.file.imports[ident.Name]; found {
		return reachingReceiver{
			kind:       reachingRecvImport,
			name:       ident.Name,
			importPath: importPath,
			fields:     fields,
		}
	}
	return reachingReceiver{kind: reachingRecvPackage, name: ident.Name, fields: fields}
}

// reachingReceiverBase strips parentheses and dereferences and collects the
// field selection path down to the base identifier expression.
func reachingReceiverBase(expr ast.Expr) (ast.Expr, []string) {
	var fields []string
	for {
		expr = reachingUnwrapParen(expr)
		switch e := expr.(type) {
		case *ast.StarExpr:
			expr = e.X
		case *ast.SelectorExpr:
			fields = append([]string{e.Sel.Name}, fields...)
			expr = e.X
		default:
			return expr, fields
		}
	}
}

// reachingCallee unwraps parentheses and generic instantiation and returns the
// simple callee name plus the selector base expression; ok is false for a
// callee shape this analysis does not resolve.
func reachingCallee(expr ast.Expr) (name string, receiver ast.Expr, ok bool) {
	fun := reachingUnwrap(expr)
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name, nil, true
	case *ast.SelectorExpr:
		return f.Sel.Name, f.X, true
	}
	return "", nil, false
}

func reachingUnwrap(expr ast.Expr) ast.Expr {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		default:
			return expr
		}
	}
}

func reachingUnwrapParen(expr ast.Expr) ast.Expr {
	for {
		e, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = e.X
	}
}

// reachingTypeRefOf returns the type an expression names: pointer,
// parentheses, ellipsis and generic instantiation are stripped, and a
// qualified type keeps the file's import binding of its package.
func reachingTypeRefOf(expr ast.Expr) reachingTypeRef {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return reachingTypeRefOf(e.X)
	case *ast.StarExpr:
		return reachingTypeRefOf(e.X)
	case *ast.Ellipsis:
		return reachingTypeRefOf(e.Elt)
	case *ast.IndexExpr:
		return reachingTypeRefOf(e.X)
	case *ast.IndexListExpr:
		return reachingTypeRefOf(e.X)
	case *ast.Ident:
		return reachingTypeRef{name: e.Name}
	case *ast.SelectorExpr:
		if ident, ok := e.X.(*ast.Ident); ok {
			return reachingTypeRef{name: e.Sel.Name, pkg: ident.Name}
		}
	}
	return reachingTypeRef{}
}

// valueType returns the type of a short-declaration value when the syntax
// exposes it: a composite literal, its address, or new(T). new(T) is trusted
// only when the builtin is unshadowed and T is syntactically a type name that
// the call site does not bind to a value.
func (w *reachingWalker) valueType(expr ast.Expr) reachingTypeRef {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return w.valueType(e.X)
	case *ast.CompositeLit:
		return reachingTypeRefOf(e.Type)
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return w.valueType(e.X)
		}
	case *ast.CallExpr:
		ident, ok := e.Fun.(*ast.Ident)
		if !ok || ident.Name != "new" || len(e.Args) != 1 {
			return reachingTypeRef{}
		}
		if w.file.shadowedNew {
			return reachingTypeRef{}
		}
		if _, shadowed := w.scopes.lookup("new"); shadowed {
			return reachingTypeRef{}
		}
		if _, imported := w.file.imports["new"]; imported {
			return reachingTypeRef{}
		}
		ref := reachingTypeRefOf(e.Args[0])
		if ref.name == "" {
			return reachingTypeRef{}
		}
		if ref.pkg != "" {
			if _, shadowed := w.scopes.lookup(ref.pkg); shadowed {
				return reachingTypeRef{}
			}
			if _, imported := w.file.imports[ref.pkg]; !imported {
				return reachingTypeRef{}
			}
			return ref
		}
		if binding, found := w.scopes.lookup(ref.name); found && !binding.typeOnly {
			return reachingTypeRef{}
		}
		return ref
	}
	return reachingTypeRef{}
}

func reachingSameDir(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	resolvedA, errA := filepath.EvalSymlinks(a)
	resolvedB, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && resolvedA == resolvedB
}

func reachingFirstCall(site reachingSite) int {
	if len(site.callLines) == 0 {
		return site.declLine
	}
	return site.callLines[0]
}

// reachingLines orders and deduplicates call lines.
func reachingLines(lines []int) []int {
	if len(lines) == 0 {
		return nil
	}
	sort.Ints(lines)
	out := lines[:1]
	for _, line := range lines[1:] {
		if line != out[len(out)-1] {
			out = append(out, line)
		}
	}
	return out
}

// reachingPositions orders and deduplicates call positions.
func reachingPositions(positions []token.Pos) []token.Pos {
	if len(positions) == 0 {
		return nil
	}
	sort.Slice(positions, func(i, j int) bool { return positions[i] < positions[j] })
	out := positions[:1]
	for _, pos := range positions[1:] {
		if pos != out[len(out)-1] {
			out = append(out, pos)
		}
	}
	return out
}

func reachingSiteKey(site reachingSite) string {
	return reachingDeclKey(site.path, site.declLine)
}

func reachingDeclKey(path string, declLine int) string {
	return path + ":" + strconv.Itoa(declLine)
}

// reachingReadSpecs turns the analysis into the seeded read plan: all selected
// reaching-function reads first, then caller frames of those reaching
// functions breadth-first, at most six distinct reads. A frame whose chain
// starts only at an unselected reaching function is never read. A read starts
// at the first qualifying call minus the lookback, never above the declaration,
// and spans at most 80 lines up to the function's end.
func reachingReadSpecs(sites []reachingSite) []preMeasureSpec {
	if len(sites) == 0 {
		return nil
	}
	roots := make([]reachingSite, 0, len(sites))
	frames := make([]reachingSite, 0, len(sites))
	for _, site := range sites {
		if site.depth == 0 {
			roots = append(roots, site)
			continue
		}
		frames = append(frames, site)
	}
	sort.SliceStable(roots, func(i, j int) bool {
		if roots[i].path != roots[j].path {
			return roots[i].path < roots[j].path
		}
		return reachingFirstCall(roots[i]) < reachingFirstCall(roots[j])
	})
	if len(roots) > preMeasureMaxReachingFunctions {
		roots = roots[:preMeasureMaxReachingFunctions]
	}
	if len(roots) == 0 {
		return nil
	}
	selected := make(map[string]bool, len(roots))
	for _, root := range roots {
		selected[reachingSiteKey(root)] = true
	}
	specs := make([]preMeasureSpec, 0, preMeasureMaxReachingReads)
	seen := map[string]bool{}
	add := func(site reachingSite) {
		if len(specs) >= preMeasureMaxReachingReads {
			return
		}
		key := reachingSiteKey(site)
		if seen[key] {
			return
		}
		spec, ok := reachingReadSpec(site)
		if !ok {
			return
		}
		seen[key] = true
		specs = append(specs, spec)
	}
	for _, site := range roots {
		add(site)
	}
	// One hop only: the declaration that builds a selected argument, in
	// root/call/argument order, deduplicated by declaration and bounded by the
	// builder cap. A builder that does not fit leaves the argument origin
	// intact.
	builders := 0
	for _, root := range roots {
		for _, arg := range root.args {
			if builders >= preMeasureMaxBuilderReads || len(specs) >= preMeasureMaxReachingReads {
				break
			}
			if arg.builder == nil {
				continue
			}
			key := reachingDeclKey(arg.builder.path, arg.builder.declLine)
			if seen[key] {
				continue
			}
			seen[key] = true
			specs = append(specs, reachingBuilderReadSpec(*arg.builder, arg))
			builders++
		}
	}
	for _, site := range frames {
		if len(specs) >= preMeasureMaxReachingReads {
			break
		}
		if !reachingFrameSelected(site, selected) {
			continue
		}
		add(site)
	}
	return specs
}

// reachingFrameSelected reports whether a caller frame descends from one of
// the selected reaching functions. A synthetic site with no recorded ancestry
// is never filtered.
func reachingFrameSelected(site reachingSite, selected map[string]bool) bool {
	if len(site.roots) == 0 {
		return true
	}
	for _, root := range site.roots {
		if selected[root] {
			return true
		}
	}
	return false
}

// reachingReadSpec builds the read arguments of one site and the presentation
// metadata of its reaching call and traced arguments.
func reachingReadSpec(site reachingSite) (preMeasureSpec, bool) {
	start := reachingFirstCall(site) - reachingReadLookback
	if start < site.declLine {
		start = site.declLine
	}
	if start < 1 {
		start = 1
	}
	end := start + reachingReadMaxLines - 1
	if site.endLine > 0 && end > site.endLine {
		end = site.endLine
	}
	if end < reachingFirstCall(site) {
		// The window always shows the reaching call; moving the start up is
		// the last resort when the declaration is far above the call.
		start = reachingFirstCall(site)
		end = start + reachingReadMaxLines - 1
		if site.endLine > 0 && end > site.endLine {
			end = site.endLine
		}
	}
	if end < start {
		end = start
	}
	return preMeasureSpec{
		kind: KindRead,
		args: map[string]any{"path": site.path, "start": start, "end": end},
		readMeta: &reachingReadMeta{
			callLine:  reachingFirstCall(site),
			context:   site.depth > 0 && !site.proven,
			args:      site.args,
			callStart: site.callStart,
			callEnd:   site.callEnd,
		},
	}, true
}

// reachingBuilderReadSpec plans the ordinary numbered declaration read of one
// argument builder: from its declaration line through at most 80 lines. The
// metadata names the argument the declaration builds, so the prompt block
// explains why the read exists.
func reachingBuilderReadSpec(builder reachingDeclRef, arg reachingArg) preMeasureSpec {
	start := builder.declLine
	if start < 1 {
		start = 1
	}
	end := start + reachingReadMaxLines - 1
	if builder.endLine > 0 && end > builder.endLine {
		end = builder.endLine
	}
	if end < start {
		end = start
	}
	built := arg
	return preMeasureSpec{
		kind:     KindRead,
		args:     map[string]any{"path": builder.path, "start": start, "end": end},
		readMeta: &reachingReadMeta{args: []reachingArg{built}, built: true},
	}
}
