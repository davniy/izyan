package triage

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// requiresGate reports whether category is one of the requires_* categories
// whose decisive quote must be a verified opt-in gate. The four protected
// categories and false_positive keep the generic quote rule.
func requiresGate(category Category) bool {
	switch category {
	case CategoryRequiresConfiguration, CategoryRequiresDependency, CategoryRequiresEnvironment:
		return true
	}
	return false
}

// prerequisiteTokenSet returns the exact R1 tokens the advisory names.
func prerequisiteTokenSet(adv *Advisory) map[string]bool {
	tokens := map[string]bool{}
	for _, token := range advisoryPrerequisiteTokens(adv) {
		tokens[token] = true
	}
	return tokens
}

// advisoryStructuredNameSet is the exact set of names the advisory's structured
// data lists: package paths, import paths and symbols. An R1 token that also
// appears here is an ordinary evidence subject, not a prose-only fact.
func advisoryStructuredNameSet(adv *Advisory) map[string]bool {
	names := map[string]bool{}
	if adv == nil {
		return names
	}
	add := func(name string) {
		if name = strings.TrimSpace(name); name != "" {
			names[name] = true
		}
	}
	for _, p := range adv.GoPackages() {
		add(p.Package)
		for _, ip := range p.ImportPaths {
			add(ip)
		}
		for _, sym := range p.Symbols {
			add(sym)
		}
	}
	return names
}

// unstructuredPrerequisiteTokenSet is the set of R1 prose tokens that the
// advisory's structured data does not name. Claims about these tokens are
// facts for the report: they keep their submitted role, count for no negative
// form, and their failure neither counts nor vetoes.
func unstructuredPrerequisiteTokenSet(adv *Advisory) map[string]bool {
	tokens := prerequisiteTokenSet(adv)
	if len(tokens) == 0 {
		return nil
	}
	structured := advisoryStructuredNameSet(adv)
	facts := map[string]bool{}
	for token := range tokens {
		if !structured[token] {
			facts[token] = true
		}
	}
	return facts
}

// isUnstructuredPrerequisiteSubject reports whether subject is an R1 prose
// token the advisory's structured data does not name.
func isUnstructuredPrerequisiteSubject(adv *Advisory, subject string) bool {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return false
	}
	return unstructuredPrerequisiteTokenSet(adv)[subject]
}

// dropUnstructuredPrerequisiteClaims returns a copy without claims about R1
// prose tokens. Their role is never changed; policy simply gives them no
// verdict and no veto.
func dropUnstructuredPrerequisiteClaims(claims []Claim, adv *Advisory) []Claim {
	facts := unstructuredPrerequisiteTokenSet(adv)
	if len(facts) == 0 {
		return claims
	}
	out := make([]Claim, 0, len(claims))
	for _, c := range claims {
		// The composite precondition claim may name a backticked advisory
		// token; it is verdict evidence, never an R1 report fact.
		if c.Check == CheckPreconditionNotUsed {
			out = append(out, c)
			continue
		}
		if facts[strings.TrimSpace(c.Subject)] {
			continue
		}
		out = append(out, c)
	}
	return out
}

// verifyClaimsForCategory is the category-aware verification used by answers.
// It runs ordinary verification and then derives the narrow literal-key gate
// classification the policy reads. The reaching analysis is built at most
// once per call and only when a verified quote can use it.
func verifyClaimsForCategory(ctx context.Context, env Env, category Category, claims []Claim, obs map[string]Observation) []Claim {
	for i := range claims {
		clearDerivedClaimAnnotations(&claims[i])
		claims[i].prerequisiteFact = false
	}
	verified := VerifyClaims(ctx, env, claims, obs)
	facts := unstructuredPrerequisiteTokenSet(env.Advisory)
	for i := range verified {
		// A backticked token may be the advisory's callable precondition: the
		// composite claim measures the advisory itself, so the R1 prose-token
		// demotion must not turn its decisive proof into a report fact.
		if verified[i].Check == CheckPreconditionNotUsed {
			continue
		}
		if facts[strings.TrimSpace(verified[i].Subject)] {
			// The answer keeps the model's role; the runtime marks the claim
			// as a report fact so its failure cannot veto or trigger repair.
			verified[i].prerequisiteFact = true
		}
	}
	if category.Negative() {
		// The generated-code check is positive evidence only. A decisive
		// claim offered for a negative category is refused here, even when the
		// predicate itself measured true: it never means the code is absent.
		for i := range verified {
			c := &verified[i]
			if !isDecisive(*c) || c.Check != CheckGeneratedCode {
				continue
			}
			c.Status = StatusUnverified
			c.Reason = "generated_code supports no negative category"
			c.generatedModules = nil
		}
	}
	gateQuotes := requiresGate(category)
	controlQuotes := annotatesControlQuote(category)
	if !gateQuotes && !controlQuotes {
		return verified
	}
	var sites []reachingSite
	sitesLoaded := false
	var sitesErr error
	loadSites := func() {
		if sitesLoaded {
			return
		}
		sites, sitesErr = reachingSites(ctx, env, env.Advisory)
		sitesLoaded = true
	}
	for i := range verified {
		c := &verified[i]
		if c.Status != StatusVerified || c.Check != CheckQuote {
			continue
		}
		// The reaching analysis is built once per verification, independently
		// of prompt truncation; both annotations reuse it.
		loadSites()
		if gateQuotes {
			if sitesErr == nil {
				c.GateVerified = classifyGateQuote(ctx, env, *c, obs, sites)
			} else {
				c.GateVerified = false
			}
			if c.GateVerified {
				c.Reason += "; runtime: opt-in flag gate verified"
			} else {
				c.Reason += "; runtime: quote verified; the gate is not machine-verified"
			}
		}
		if controlQuotes {
			if sitesErr == nil {
				c.ControlOnPath = classifyControlQuote(ctx, env, *c, obs, sites)
			} else {
				c.ControlOnPath = false
			}
		}
	}
	return verified
}

// annotatesControlQuote reports whether a category's answer rests on a control
// quote the runtime should locate on the measured reaching path. The annotation
// covers the protected categories and all requires_* answers; it never changes
// admission and the policy never reads it.
func annotatesControlQuote(category Category) bool {
	if requiresGate(category) {
		return true
	}
	switch category {
	case CategoryCompilerProtected, CategoryRuntimeProtected,
		CategoryPerimeterProtected, CategoryMitigatingControlProtected:
		return true
	}
	return false
}

// clearDerivedClaimAnnotations drops every runtime-derived classification. The
// annotations are measurements of the current replay; a value carried in from
// an earlier verification or a caller must never influence this one.
func clearDerivedClaimAnnotations(c *Claim) {
	if c == nil {
		return
	}
	c.GateVerified = false
	c.ControlOnPath = false
	c.generatedModules = nil
	c.generatedPackages = nil
	c.Entry = noAdvisoryEntry
	c.entryOwners = nil
	c.boundEntry = noAdvisoryEntry
	c.boundEntrySet = false
	c.coverageModule = ""
	c.graphAllEntries = false
}

// classifyGateQuote decides whether a verified quote is one of the narrow
// literal-key gates. The quote must occur physically inside one of the accepted
// read citations, in snapshot bytes.
func classifyGateQuote(ctx context.Context, env Env, c Claim, obs map[string]Observation, sites []reachingSite) bool {
	if ctx.Err() != nil || c.Quote == "" || !quoteSubjectOK(c.Subject) {
		return false
	}
	clean, full, err := snapshotPath(env.Repo, c.Subject)
	if err != nil {
		return false
	}
	subject := normalizeGatePath(filepath.ToSlash(clean))
	info, err := os.Stat(full)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return false
	}
	tree, err := buildGateTree(ctx, env)
	if err != nil || tree.incomplete {
		return false
	}
	file := tree.files[subject]
	if file == nil {
		return false
	}
	for _, id := range c.Observations {
		if ctx.Err() != nil {
			return false
		}
		o, ok := obs[id]
		if !ok || o.Kind != KindRead || o.Error != "" {
			continue
		}
		if module, _ := obsArgString(o.Args, "module"); strings.TrimSpace(module) != "" {
			continue
		}
		path, _ := obsArgString(o.Args, "path")
		if normalizeGatePath(path) != subject {
			continue
		}
		start, startOK := obsArgInt(o.Args, "start")
		end, endOK := obsArgInt(o.Args, "end")
		if !startOK || !endOK || start < 1 || end < start {
			continue
		}
		low, high, ok := file.readBounds(start, end)
		if !ok {
			continue
		}
		for _, span := range gateQuoteSpans(file.data, c.Quote, low, high) {
			if file.spanInComment(span) {
				continue
			}
			if tree.gateAtSpan(file, span, sites) {
				return true
			}
		}
	}
	return false
}

// controlPathExtent is one declaration the reaching analysis proved on the
// path: a reaching function (depth zero), a proven caller frame, or a
// first-party function that builds one of a reaching call's arguments. start
// and end are the physical byte offsets of the declaration when the analysis
// measured them; a synthetic extent leaves them zero for the line fallback.
type controlPathExtent struct {
	path     string
	declLine int
	endLine  int
	start    int
	end      int
}

// controlPathExtents collects the on-path declaration extents from the
// reaching sites. A name-only caller frame is context, never an extent.
func controlPathExtents(sites []reachingSite) []controlPathExtent {
	var out []controlPathExtent
	seen := map[controlPathExtent]bool{}
	add := func(path string, declLine, endLine, start, end int) {
		path = normalizeGatePath(path)
		if path == "" || declLine < 1 || endLine < declLine {
			return
		}
		extent := controlPathExtent{path: path, declLine: declLine, endLine: endLine, start: start, end: end}
		if seen[extent] {
			return
		}
		seen[extent] = true
		out = append(out, extent)
	}
	for _, site := range sites {
		if site.depth == 0 || site.proven {
			add(site.path, site.declLine, site.endLine, site.srcStart, site.srcEnd)
		}
		if site.depth != 0 {
			continue
		}
		for _, arg := range site.args {
			if arg.builder == nil {
				continue
			}
			add(arg.builder.path, arg.builder.declLine, arg.builder.endLine, arg.builder.srcStart, arg.builder.srcEnd)
		}
	}
	return out
}

// classifyControlQuote decides whether a verified control quote lies on the
// measured reaching path: inside the declaration of a reaching function, a
// proven caller frame, or a first-party function that builds one of the
// reaching call's arguments. The quote must occur inside the cited first-party
// read, and the matched span — not the first occurrence in the file — must lie
// in the declaration extent. A non-Go subject, an off-path file, a context-only
// frame or a missing source is false.
func classifyControlQuote(ctx context.Context, env Env, c Claim, obs map[string]Observation, sites []reachingSite) bool {
	if ctx.Err() != nil || c.Quote == "" || !quoteSubjectOK(c.Subject) {
		return false
	}
	clean, full, err := snapshotPath(env.Repo, c.Subject)
	if err != nil {
		return false
	}
	subject := normalizeGatePath(filepath.ToSlash(clean))
	if !strings.HasSuffix(subject, ".go") {
		return false
	}
	info, err := os.Stat(full)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return false
	}
	extents := controlPathExtents(sites)
	fileExtents := make([]controlPathExtent, 0, len(extents))
	for _, extent := range extents {
		if extent.path == subject {
			fileExtents = append(fileExtents, extent)
		}
	}
	if len(fileExtents) == 0 {
		return false
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return false
	}
	index := &gateFileIndex{data: data, starts: gateLineStarts(data)}
	extentSpans := make([]gateSpan, 0, len(fileExtents))
	for _, extent := range fileExtents {
		start, end := extent.start, extent.end
		if start < 0 || end <= start || end > len(data) {
			// A synthetic site carries no physical extent; its declaration
			// lines are the best available bound.
			low, high, ok := index.readBounds(extent.declLine, extent.endLine)
			if !ok {
				continue
			}
			start, end = low, high
		}
		extentSpans = append(extentSpans, gateSpan{start: start, end: end})
	}
	if len(extentSpans) == 0 {
		return false
	}
	for _, id := range c.Observations {
		if ctx.Err() != nil {
			return false
		}
		o, ok := obs[id]
		if !ok || o.Kind != KindRead || o.Error != "" {
			continue
		}
		if module, _ := obsArgString(o.Args, "module"); strings.TrimSpace(module) != "" {
			continue
		}
		path, _ := obsArgString(o.Args, "path")
		if normalizeGatePath(path) != subject {
			continue
		}
		start, startOK := obsArgInt(o.Args, "start")
		end, endOK := obsArgInt(o.Args, "end")
		if !startOK || !endOK || start < 1 || end < start {
			continue
		}
		low, high, ok := index.readBounds(start, end)
		if !ok {
			continue
		}
		for _, span := range gateQuoteSpans(data, c.Quote, low, high) {
			for _, extent := range extentSpans {
				if span.start >= extent.start && span.end <= extent.end {
					return true
				}
			}
		}
	}
	return false
}

func normalizeGatePath(p string) string {
	p = strings.TrimSpace(filepath.ToSlash(p))
	if p == "" {
		return ""
	}
	p = filepath.ToSlash(filepath.Clean(filepath.FromSlash(p)))
	if p == "." {
		return ""
	}
	return p
}

// gateTree is the parsed first-party syntax for one gate check. It holds only
// literal Bool/BoolP registrations and if conditions that call GetBool with a
// literal key; nothing is resolved through identifiers or variables.
type gateTree struct {
	files      map[string]*gateFileIndex
	regs       []*gateRegistration
	ifs        []*gateIf
	incomplete bool
}

type gateFileIndex struct {
	display string
	fset    *token.FileSet
	file    *ast.File
	data    []byte
	starts  []int
	regs    []*gateRegistration
	ifs     []*gateIf
}

type gateRegistration struct {
	file         *gateFileIndex
	key          string
	call         *ast.CallExpr
	keyPos       token.Pos
	falseDefault bool
}

type gateGetBool struct {
	key     string
	callPos token.Pos
	namePos token.Pos
	callEnd token.Pos
}

type gateIf struct {
	file  *gateFileIndex
	stmt  *ast.IfStmt
	span  gateSpan
	calls []gateGetBool
	keys  map[string]bool
}

type gateSpan struct {
	start int
	end   int
}

func buildGateTree(ctx context.Context, env Env) (*gateTree, error) {
	t := &gateTree{files: map[string]*gateFileIndex{}}
	targets, err := scopeTargets(ctx, env, ScopeFirstParty, "gate")
	if err != nil {
		return nil, err
	}
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		info, err := os.Stat(target.path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
			t.incomplete = true
			continue
		}
		data, err := os.ReadFile(target.path)
		if err != nil {
			t.incomplete = true
			continue
		}
		file, err := parseGateFile(target.display, target.path, data)
		if err != nil {
			t.incomplete = true
			continue
		}
		file.collectGateSyntax(t)
		t.files[normalizeGatePath(target.display)] = file
	}
	return t, nil
}

func parseGateFile(display, name string, data []byte) (*gateFileIndex, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, data, parser.ParseComments)
	if err != nil || file == nil {
		return nil, err
	}
	return &gateFileIndex{
		display: display,
		fset:    fset,
		file:    file,
		data:    data,
		starts:  gateLineStarts(data),
	}, nil
}

func gateLineStarts(data []byte) []int {
	starts := []int{0}
	for i, b := range data {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

func (g *gateFileIndex) lineAt(offset int) int {
	if offset < 0 {
		offset = 0
	}
	line := sort.Search(len(g.starts), func(i int) bool { return g.starts[i] > offset })
	if line == 0 {
		return 1
	}
	return line
}

func (g *gateFileIndex) offset(pos token.Pos) int {
	return g.fset.PositionFor(pos, false).Offset
}

func (g *gateFileIndex) nodeSpan(n ast.Node) gateSpan {
	return gateSpan{start: g.offset(n.Pos()), end: g.offset(n.End())}
}

func (g *gateFileIndex) readBounds(start, end int) (int, int, bool) {
	lines := len(g.starts)
	if start < 1 || start > lines || end < start {
		return 0, 0, false
	}
	if end > lines {
		end = lines
	}
	low := g.starts[start-1]
	high := len(g.data)
	if end < lines {
		high = g.starts[end] - 1
	}
	if high < low {
		return 0, 0, false
	}
	if high > low && g.data[high-1] == '\r' {
		high--
	}
	return low, high, true
}

func gateQuoteSpans(data []byte, quote string, low, high int) []gateSpan {
	if quote == "" || low < 0 || high > len(data) || low >= high {
		return nil
	}
	window := data[low:high]
	var spans []gateSpan
	for offset := 0; offset <= len(window)-len(quote); {
		i := bytes.Index(window[offset:], []byte(quote))
		if i < 0 {
			break
		}
		at := offset + i
		spans = append(spans, gateSpan{start: low + at, end: low + at + len(quote)})
		offset = at + 1
	}
	return spans
}

func (g *gateFileIndex) spanInComment(span gateSpan) bool {
	for _, group := range g.file.Comments {
		low, high := g.offset(group.Pos()), g.offset(group.End())
		if span.start >= low && span.end <= high {
			return true
		}
	}
	return false
}

// collectGateSyntax indexes literal Bool/BoolP registrations and if statements
// with a literal-key GetBool call. Switch and case expressions are not gate
// syntax.
func (g *gateFileIndex) collectGateSyntax(t *gateTree) {
	ast.Inspect(g.file, func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.CallExpr:
			name, ok := gateBoolCallName(x.Fun)
			if !ok || name == "GetBool" {
				return true
			}
			key, keyPos, ok := gateStringArgPos(x, 0)
			if !ok {
				return true
			}
			reg := &gateRegistration{
				file:         g,
				key:          key,
				call:         x,
				keyPos:       keyPos,
				falseDefault: gatePositionalDefaultFalse(x, name),
			}
			t.regs = append(t.regs, reg)
			g.regs = append(g.regs, reg)
		case *ast.IfStmt:
			keys := map[string]bool{}
			var calls []gateGetBool
			ast.Inspect(x.Cond, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name, ok := gateBoolCallName(call.Fun)
				if !ok || name != "GetBool" || len(call.Args) != 1 {
					return true
				}
				key, _, ok := gateStringArgPos(call, 0)
				if !ok {
					return true
				}
				keys[key] = true
				namePos := call.Fun.Pos()
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					namePos = sel.Sel.Pos()
				}
				calls = append(calls, gateGetBool{key: key, callPos: call.Pos(), namePos: namePos, callEnd: call.End()})
				return true
			})
			if len(keys) == 0 {
				return true
			}
			gif := &gateIf{file: g, stmt: x, span: g.nodeSpan(x.Cond), calls: calls, keys: keys}
			t.ifs = append(t.ifs, gif)
			g.ifs = append(g.ifs, gif)
		}
		return true
	})
}

func gateBoolCallName(fun ast.Expr) (string, bool) {
	fun = reachingUnwrap(fun)
	name := ""
	switch f := fun.(type) {
	case *ast.Ident:
		name = f.Name
	case *ast.SelectorExpr:
		name = f.Sel.Name
	}
	switch name {
	case "Bool", "BoolP", "GetBool":
		return name, true
	}
	return "", false
}

func gateStringArgPos(call *ast.CallExpr, index int) (string, token.Pos, bool) {
	if index >= len(call.Args) {
		return "", 0, false
	}
	lit, ok := call.Args[index].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", 0, false
	}
	value, err := strconv.Unquote(lit.Value)
	return value, lit.Pos(), err == nil && value != ""
}

// gatePositionalDefaultFalse reads the default argument positionally: Bool's
// second argument or BoolP's third. Only the literal identifier false is
// accepted; every other expression makes the key ambiguous.
func gatePositionalDefaultFalse(call *ast.CallExpr, name string) bool {
	index := -1
	switch name {
	case "Bool":
		index = 1
	case "BoolP":
		index = 2
	}
	if index < 0 || index >= len(call.Args) {
		return false
	}
	ident, ok := call.Args[index].(*ast.Ident)
	return ok && ident.Name == "false"
}

// gateConditionOff evaluates a condition under the one fact the gate proves:
// the named GetBool key reads false. Other GetBool keys and unknown syntax stay
// unknown. The condition must be provably false, never merely contain the
// call: !GetBool("k") and GetBool("k") == false enable the branch by default.
func gateConditionOff(expr ast.Expr, key string) bool {
	truth, known := gateBoolUnderKey(expr, key)
	return known && !truth
}

func gateBoolUnderKey(expr ast.Expr, key string) (bool, bool) {
	switch x := expr.(type) {
	case *ast.ParenExpr:
		return gateBoolUnderKey(x.X, key)
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			truth, known := gateBoolUnderKey(x.X, key)
			return !truth, known
		}
	case *ast.Ident:
		switch x.Name {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	case *ast.CallExpr:
		name, ok := gateBoolCallName(x.Fun)
		if !ok || name != "GetBool" || len(x.Args) != 1 {
			return false, false
		}
		got, _, ok := gateStringArgPos(x, 0)
		if !ok {
			return false, false
		}
		if got == key {
			return false, true
		}
		return false, false
	case *ast.BinaryExpr:
		left, leftOK := gateBoolUnderKey(x.X, key)
		right, rightOK := gateBoolUnderKey(x.Y, key)
		switch x.Op {
		case token.LAND:
			if leftOK && !left {
				return false, true
			}
			if rightOK && !right {
				return false, true
			}
			if leftOK && rightOK {
				return left && right, true
			}
		case token.LOR:
			if leftOK && left {
				return true, true
			}
			if rightOK && right {
				return true, true
			}
			if leftOK && rightOK {
				return left || right, true
			}
		case token.EQL, token.NEQ:
			if leftOK && rightOK {
				return (left == right) == (x.Op == token.EQL), true
			}
		}
	}
	return false, false
}

func (t *gateTree) gateAtSpan(file *gateFileIndex, span gateSpan, sites []reachingSite) bool {
	// A registration quote proves a gate for every depth-zero reaching
	// function: there is no condition site to choose a target from.
	for _, reg := range file.regs {
		if !gateQuoteMatchesRegistration(file, span, reg) {
			continue
		}
		if !t.keyEligible(reg.key) {
			continue
		}
		if t.allSitesGated(reg.key, sites) {
			return true
		}
	}
	for _, gif := range file.ifs {
		if span.start < gif.span.start || span.end > gif.span.end {
			continue
		}
		site, ok := gateSiteFor(sites, file.display, file.lineAt(gif.span.start))
		if !ok || site.depth != 0 {
			continue
		}
		for _, call := range gif.calls {
			callStart := file.offset(call.callPos)
			callEnd := file.offset(call.callEnd)
			nameStart := file.offset(call.namePos)
			if span.end <= callStart || span.start >= callEnd {
				continue
			}
			if !(span.start <= callStart && span.end > callStart) &&
				!(span.start <= nameStart && span.end > nameStart) {
				continue
			}
			if !t.keyEligible(call.key) {
				continue
			}
			// The flag's default must make the whole condition false; an
			// inverted or otherwise enabling condition is not a gate.
			if !gateConditionOff(gif.stmt.Cond, call.key) {
				continue
			}
			// The quoted if itself must enclose every call node of its site;
			// a different if in the same function cannot stand in for it.
			if !gateBranchContains(gif.stmt.Body, site.callPos) {
				continue
			}
			if t.allSitesGated(call.key, sites) {
				return true
			}
		}
	}
	return false
}

func gateQuoteMatchesRegistration(file *gateFileIndex, span gateSpan, reg *gateRegistration) bool {
	fun := file.offset(reg.call.Fun.Pos())
	end := file.offset(reg.call.End())
	if span.start <= fun && span.end >= end {
		return true
	}
	key := file.offset(reg.keyPos)
	return span.start <= key && span.end > key
}

// keyEligible accepts a key only when every literal-key registration of it in
// first-party non-test code has the literal false default. One true, missing
// or computed default makes the key ambiguous: the reader may be looking at a
// different configuration.
func (t *gateTree) keyEligible(key string) bool {
	found := false
	for _, reg := range t.regs {
		if reg.key != key {
			continue
		}
		found = true
		if !reg.falseDefault {
			return false
		}
	}
	return found
}

// allSitesGated is the one coverage rule for both quote shapes: every
// depth-zero reaching function in the analysis, whether it calls an advisory
// package directly or through a vendored dependency route, must have all of
// its reaching calls inside one gating if.
func (t *gateTree) allSitesGated(key string, sites []reachingSite) bool {
	found := false
	for _, site := range sites {
		if site.depth != 0 {
			continue
		}
		found = true
		if !t.siteGated(site, key) {
			return false
		}
	}
	return found
}

// siteGated requires one if in the site's own file, testing the same literal
// GetBool key, whose then-branch contains every reaching call node of the
// site. A caller frame is never a gate.
func (t *gateTree) siteGated(site reachingSite, key string) bool {
	if site.depth != 0 || len(site.callPos) == 0 {
		return false
	}
	display := normalizeGatePath(site.path)
	for _, gif := range t.ifs {
		if normalizeGatePath(gif.file.display) != display || !gif.keys[key] {
			continue
		}
		if !gateConditionOff(gif.stmt.Cond, key) {
			continue
		}
		if gateBranchContains(gif.stmt.Body, site.callPos) {
			return true
		}
	}
	return false
}

func gateSiteFor(sites []reachingSite, display string, line int) (reachingSite, bool) {
	want := normalizeGatePath(display)
	for _, site := range sites {
		if normalizeGatePath(site.path) != want {
			continue
		}
		if line >= site.declLine && line <= site.endLine {
			return site, true
		}
	}
	return reachingSite{}, false
}

// gateBranchContains reports whether every call position in wanted is inside
// node. The map is not mutated.
func gateBranchContains(node ast.Node, wanted []token.Pos) bool {
	if node == nil || len(wanted) == 0 {
		return false
	}
	seen := make(map[token.Pos]bool, len(wanted))
	for _, pos := range wanted {
		seen[pos] = true
	}
	ast.Inspect(node, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			delete(seen, call.Pos())
		}
		return true
	})
	return len(seen) == 0
}
