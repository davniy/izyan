package triage

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"strings"
)

// The four argument origins a reaching-call header may name. kind is exactly
// one of these strings in every displayed arg line.
const (
	reachingArgCall    = "call"
	reachingArgField   = "field"
	reachingArgLiteral = "literal"
	reachingArgUnknown = "unknown"
)

// reachingArg is one traced argument of a reaching call. pos is one-based in
// the displayed arg line; callPos and callLine retain the enclosing call
// identity so two calls on one line stay distinct. config marks a field that
// resolves to a config-tagged struct field; the tag is a marker, not proof of
// who writes the value. builder names the unique proven first-party
// declaration that built a call argument.
type reachingArg struct {
	pos         int
	text        string
	kind        string
	description string
	config      bool
	builder     *reachingDeclRef
	callPos     token.Pos
	callLine    int
}

// reachingDeclRef identifies one first-party function declaration: the full
// declaration extent (for the path annotation) and the display path.
type reachingDeclRef struct {
	path     string
	name     string
	declLine int
	endLine  int
}

// argOrigin is the traced source of one expression inside a reaching function.
type argOrigin struct {
	kind        string
	description string
	config      bool
	builder     *reachingDeclRef
}

func unknownOrigin(description string) argOrigin {
	return argOrigin{kind: reachingArgUnknown, description: description}
}

func literalOrigin(description string) argOrigin {
	return argOrigin{kind: reachingArgLiteral, description: description}
}

// configOriginTag reports a struct tag that marks a configuration field. It
// is a lexical marker only: a tagged field does not establish who writes it.
func configOriginTag(raw string) bool {
	tag := strings.TrimSpace(raw)
	if len(tag) >= 2 && (tag[0] == '`' || tag[0] == '"') {
		tag = tag[1 : len(tag)-1]
	}
	for _, key := range []string{"yaml:", "json:", "mapstructure:"} {
		if strings.Contains(tag, key) {
			return true
		}
	}
	return false
}

// attachReachingArgs traces the arguments of every reaching call in each
// reaching function. Only a depth-zero site has advisory calls; a caller frame
// is a call to the reaching function itself. The file is reparsed into its own
// FileSet, whose first file starts at the same base as the analysis parse, so
// the recorded call positions compare directly.
func (a *reachingAnalysis) attachReachingArgs(sites []reachingSite) {
	type parsedRoot struct {
		fset *token.FileSet
		file *ast.File
	}
	parsed := map[int]*parsedRoot{}
	for i := range sites {
		site := &sites[i]
		if site.depth != 0 || len(site.callPos) == 0 {
			continue
		}
		declIndex, ok := a.reachingDeclaration(site)
		if !ok {
			continue
		}
		decl := &a.decls[declIndex]
		root, ok := parsed[decl.file]
		if !ok {
			data, err := os.ReadFile(a.files[decl.file].path)
			if err != nil {
				continue
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, a.files[decl.file].path, data, 0)
			if err != nil || file == nil {
				continue
			}
			root = &parsedRoot{fset: fset, file: file}
			parsed[decl.file] = root
		}
		fd := reachingFuncDeclAt(root.fset, root.file, decl)
		if fd == nil {
			continue
		}
		site.args = reachingCallArgs(a, a.files[decl.file], fd, root.fset, site.callPos)
	}
}

// reachingDeclaration finds the one recorded declaration a site names.
func (a *reachingAnalysis) reachingDeclaration(site *reachingSite) (int, bool) {
	found := -1
	for i := range a.decls {
		decl := &a.decls[i]
		file := a.files[decl.file]
		if file.display != site.path || decl.declLine != site.declLine ||
			decl.name != site.name || decl.receiver != site.receiver {
			continue
		}
		if found >= 0 {
			return 0, false
		}
		found = i
	}
	return found, found >= 0
}

// reachingFuncDeclAt finds the function declaration behind one recorded
// declaration in a reparse of the same file.
func reachingFuncDeclAt(fset *token.FileSet, file *ast.File, decl *reachingDecl) *ast.FuncDecl {
	for _, raw := range file.Decls {
		fd, ok := raw.(*ast.FuncDecl)
		if !ok || fd.Body == nil || fd.Name == nil || fd.Name.Name != decl.name {
			continue
		}
		receiver := ""
		if fd.Recv != nil && len(fd.Recv.List) > 0 {
			receiver = receiverBase(fd.Recv.List[0].Type)
		}
		if receiver != decl.receiver {
			continue
		}
		if fset.PositionFor(fd.Pos(), false).Line != decl.declLine {
			continue
		}
		return fd
	}
	return nil
}

// builderFor resolves a call to the unique first-party declaration it invokes.
// It uses the call-site receiver binding, the declaring directory and the
// existing frame proof; a name-only match, a same-spelled method on another
// receiver, a shadowed local or a dependency call yields no builder.
func (a *reachingAnalysis) builderFor(call reachingCall, file reachingFile) (reachingDeclRef, bool) {
	var proven []int
	for _, index := range a.declsByName[call.name] {
		decl := &a.decls[index]
		target := reachingSite{
			path:     a.files[decl.file].display,
			name:     decl.name,
			receiver: decl.receiver,
			declLine: decl.declLine,
			endLine:  decl.endLine,
		}
		targetDir := a.files[decl.file].dir
		ok, _ := a.frameCallProven(target, targetDir, reachingSameDir(targetDir, file.dir), call, file)
		if ok {
			proven = append(proven, index)
		}
	}
	if len(proven) != 1 {
		return reachingDeclRef{}, false
	}
	decl := &a.decls[proven[0]]
	return reachingDeclRef{
		path:     a.files[decl.file].display,
		name:     decl.name,
		declLine: decl.declLine,
		endLine:  decl.endLine,
	}, true
}

// reachingCallArgs traces the arguments of every reaching call in one
// reparsed function, in the exact call order the site recorded.
func reachingCallArgs(a *reachingAnalysis, file reachingFile, fd *ast.FuncDecl, fset *token.FileSet, positions []token.Pos) []reachingArg {
	tracer := &reachingArgTracer{
		analysis:  a,
		fset:      fset,
		file:      file,
		origins:   map[*reachingScope]map[string]argOrigin{},
		params:    map[string]bool{},
		rootCalls: make(map[token.Pos]bool, len(positions)),
		byCall:    map[token.Pos][]reachingArg{},
	}
	for _, pos := range positions {
		tracer.rootCalls[pos] = true
	}
	tracer.walker = &reachingWalker{fset: fset, file: file}
	tracer.walker.scopes.push()
	tracer.declareParams(fd.Recv)
	tracer.walker.declareTypeParams(fd.Type.TypeParams)
	tracer.declareParams(fd.Type.Params)
	tracer.walker.declareFields(fd.Type.Results)
	tracer.walkBlock(fd.Body)
	var out []reachingArg
	for _, pos := range positions {
		out = append(out, tracer.byCall[pos]...)
	}
	return out
}

// reachingArgTracer walks a function body in source order, mirroring the
// lexical scope and binding order of reachingWalker while carrying the origin
// of every local value. An assignment resolves its right-hand side before the
// write; branches merge to unknown when they disagree.
type reachingArgTracer struct {
	analysis  *reachingAnalysis
	fset      *token.FileSet
	file      reachingFile
	walker    *reachingWalker
	origins   map[*reachingScope]map[string]argOrigin
	params    map[string]bool
	rootCalls map[token.Pos]bool
	byCall    map[token.Pos][]reachingArg
}

func (t *reachingArgTracer) declareParams(fields *ast.FieldList) {
	t.walker.declareFields(fields)
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		for _, ident := range field.Names {
			if ident.Name == "" || ident.Name == "_" {
				continue
			}
			t.params[ident.Name] = true
		}
	}
}

func (t *reachingArgTracer) scopeOrigins(scope *reachingScope) map[string]argOrigin {
	if scope == nil {
		return nil
	}
	origins := t.origins[scope]
	if origins == nil {
		origins = map[string]argOrigin{}
		t.origins[scope] = origins
	}
	return origins
}

func (t *reachingArgTracer) lookupOrigin(name string) (argOrigin, bool) {
	for scope := t.walker.scopes.top; scope != nil; scope = scope.parent {
		if origins := t.origins[scope]; origins != nil {
			if origin, ok := origins[name]; ok {
				return origin, true
			}
		}
	}
	return argOrigin{}, false
}

// setOrigin records an origin on the innermost scope that declares the name.
func (t *reachingArgTracer) setOrigin(name string, origin argOrigin) {
	if name == "" || name == "_" {
		return
	}
	for scope := t.walker.scopes.top; scope != nil; scope = scope.parent {
		if _, ok := scope.names[name]; ok {
			t.scopeOrigins(scope)[name] = origin
			return
		}
	}
	t.scopeOrigins(t.walker.scopes.top)[name] = origin
}

// argState snapshots the origin maps of every live scope.
type argState map[*reachingScope]map[string]argOrigin

func (t *reachingArgTracer) snapshot() argState {
	state := make(argState, len(t.origins))
	for scope, origins := range t.origins {
		copied := make(map[string]argOrigin, len(origins))
		for name, origin := range origins {
			copied[name] = origin
		}
		state[scope] = copied
	}
	return state
}

func (t *reachingArgTracer) restore(state argState) {
	t.origins = make(map[*reachingScope]map[string]argOrigin, len(state))
	for scope, origins := range state {
		copied := make(map[string]argOrigin, len(origins))
		for name, origin := range origins {
			copied[name] = origin
		}
		t.origins[scope] = copied
	}
}

// mergeArgStates keeps an origin only when both branches agree; a name written
// on one branch becomes unknown, never the convenient last textual write.
func mergeArgStates(a, b argState) argState {
	merged := make(argState, len(a)+len(b))
	for scope, origins := range a {
		for name, origin := range origins {
			if other, ok := b[scope][name]; ok && sameArgOrigin(other, origin) {
				merged[scope] = ensureArgOrigins(merged[scope])
				merged[scope][name] = origin
				continue
			}
			merged[scope] = ensureArgOrigins(merged[scope])
			merged[scope][name] = unknownOrigin("ambiguous branch write")
		}
	}
	for scope, origins := range b {
		for name := range origins {
			if _, ok := a[scope][name]; ok {
				continue
			}
			merged[scope] = ensureArgOrigins(merged[scope])
			merged[scope][name] = unknownOrigin("ambiguous branch write")
		}
	}
	return merged
}

func ensureArgOrigins(origins map[string]argOrigin) map[string]argOrigin {
	if origins == nil {
		return map[string]argOrigin{}
	}
	return origins
}

// loopArgState makes every value the loop body may have written unknown after
// the loop: the body may run zero or several times.
func loopArgState(before, after argState) argState {
	merged := make(argState, len(before))
	for scope, origins := range before {
		for name, origin := range origins {
			if other, ok := after[scope][name]; ok && sameArgOrigin(other, origin) {
				merged[scope] = ensureArgOrigins(merged[scope])
				merged[scope][name] = origin
				continue
			}
			merged[scope] = ensureArgOrigins(merged[scope])
			merged[scope][name] = unknownOrigin("value written in a loop")
		}
	}
	return merged
}

// sameArgOrigin compares two origins by value: two evaluations of the same
// builder declaration agree even when they allocated separate references.
func sameArgOrigin(a, b argOrigin) bool {
	if a.kind != b.kind || a.description != b.description || a.config != b.config {
		return false
	}
	switch {
	case a.builder == nil && b.builder == nil:
		return true
	case a.builder == nil || b.builder == nil:
		return false
	}
	return *a.builder == *b.builder
}

func (t *reachingArgTracer) push() {
	t.walker.scopes.push()
	t.scopeOrigins(t.walker.scopes.top)
}

func (t *reachingArgTracer) pop() {
	scope := t.walker.scopes.top
	t.walker.scopes.pop()
	delete(t.origins, scope)
}

func (t *reachingArgTracer) walkBlock(block *ast.BlockStmt) {
	if block == nil {
		return
	}
	t.push()
	t.walkStmts(block.List)
	t.pop()
}

func (t *reachingArgTracer) walkStmts(stmts []ast.Stmt) {
	for _, stmt := range stmts {
		t.walkStmt(stmt)
	}
}

func (t *reachingArgTracer) walkStmt(stmt ast.Stmt) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		t.walkBlock(s)
	case *ast.IfStmt:
		t.push()
		t.walkStmt(s.Init)
		t.walkExpr(s.Cond)
		before := t.snapshot()
		t.restore(before)
		t.walkBlock(s.Body)
		thenState := t.snapshot()
		t.restore(before)
		if s.Else != nil {
			t.walkStmt(s.Else)
		}
		elseState := t.snapshot()
		t.restore(mergeArgStates(thenState, elseState))
		t.pop()
	case *ast.ForStmt:
		t.push()
		t.walkStmt(s.Init)
		t.walkExpr(s.Cond)
		before := t.snapshot()
		t.walkBlock(s.Body)
		t.walkStmt(s.Post)
		after := t.snapshot()
		t.restore(loopArgState(before, after))
		t.pop()
	case *ast.RangeStmt:
		t.push()
		t.walkExpr(s.X)
		element := t.rangeElementOrigin(s.X)
		if s.Tok == token.DEFINE {
			for _, expr := range []ast.Expr{s.Key, s.Value} {
				ident, ok := expr.(*ast.Ident)
				if !ok || ident.Name == "" || ident.Name == "_" {
					continue
				}
				t.walker.scopes.declare(ident.Name, reachingBinding{})
				if expr == s.Value {
					t.setOrigin(ident.Name, element)
				} else {
					t.setOrigin(ident.Name, unknownOrigin("range key"))
				}
			}
		} else {
			t.walkExpr(s.Key)
			t.walkExpr(s.Value)
			t.markAssigned(s.Key, unknownOrigin("range key"))
			t.markAssigned(s.Value, element)
		}
		before := t.snapshot()
		t.walkBlock(s.Body)
		after := t.snapshot()
		t.restore(loopArgState(before, after))
		t.pop()
	case *ast.SwitchStmt:
		t.push()
		t.walkStmt(s.Init)
		t.walkExpr(s.Tag)
		before := t.snapshot()
		t.restore(mergeClauseStates(t, s.Body, before))
		t.pop()
	case *ast.TypeSwitchStmt:
		t.push()
		t.walkStmt(s.Init)
		t.walkStmt(s.Assign)
		before := t.snapshot()
		t.restore(mergeClauseStates(t, s.Body, before))
		t.pop()
	case *ast.SelectStmt:
		t.push()
		before := t.snapshot()
		var states []argState
		if s.Body != nil {
			for _, raw := range s.Body.List {
				clause, ok := raw.(*ast.CommClause)
				if !ok {
					continue
				}
				t.restore(before)
				t.push()
				t.walkStmt(clause.Comm)
				t.walkStmts(clause.Body)
				states = append(states, t.snapshot())
				t.pop()
			}
		}
		t.restore(mergeStateList(before, states))
		t.pop()
	case *ast.CaseClause, *ast.CommClause:
		// Walked by their owner.
	case *ast.LabeledStmt:
		t.walkStmt(s.Stmt)
	case *ast.DeclStmt:
		t.walkDecl(s.Decl)
	case *ast.AssignStmt:
		t.walkAssign(s)
	case *ast.ExprStmt:
		t.walkExpr(s.X)
	case *ast.SendStmt:
		t.walkExpr(s.Chan, s.Value)
	case *ast.IncDecStmt:
		t.walkExpr(s.X)
		t.markMutated(s.X)
	case *ast.ReturnStmt:
		t.walkExpr(s.Results...)
	case *ast.GoStmt:
		t.walkExpr(s.Call)
	case *ast.DeferStmt:
		t.walkExpr(s.Call)
	}
}

// mergeClauseStates walks every case clause from the same state and merges the
// results: the switch executes exactly one clause, so any disagreement is
// unknown.
func mergeClauseStates(t *reachingArgTracer, body *ast.BlockStmt, before argState) argState {
	if body == nil {
		return before
	}
	var states []argState
	for _, raw := range body.List {
		clause, ok := raw.(*ast.CaseClause)
		if !ok {
			continue
		}
		t.restore(before)
		t.push()
		for _, expr := range clause.List {
			t.walkExpr(expr)
		}
		t.walkStmts(clause.Body)
		states = append(states, t.snapshot())
		t.pop()
	}
	return mergeStateList(before, states)
}

func mergeStateList(base argState, states []argState) argState {
	if len(states) == 0 {
		return base
	}
	merged := states[0]
	for _, state := range states[1:] {
		merged = mergeArgStates(merged, state)
	}
	return merged
}

// walkAssign resolves the right-hand side before any write, then records the
// origin of each named target. A selector or index target marks its root
// value unknown: the write mutated it.
func (t *reachingArgTracer) walkAssign(assign *ast.AssignStmt) {
	origins := make([]argOrigin, len(assign.Rhs))
	for i := range assign.Rhs {
		origins[i] = t.exprOrigin(assign.Rhs[i])
	}
	t.walkExpr(assign.Rhs...)
	t.walkExpr(assign.Lhs...)
	if assign.Tok == token.DEFINE {
		t.walker.declareAssign(assign)
	}
	for i, lhs := range assign.Lhs {
		origin := unknownOrigin("assigned expression")
		if len(origins) == len(assign.Lhs) {
			origin = origins[i]
		}
		switch assign.Tok {
		case token.DEFINE, token.ASSIGN:
			t.assignTo(lhs, origin)
		default:
			origin = unknownOrigin("compound assignment")
			t.assignTo(lhs, origin)
			t.markMutated(lhs)
		}
	}
}

func (t *reachingArgTracer) assignTo(lhs ast.Expr, origin argOrigin) {
	ident, ok := reachingUnwrapParen(lhs).(*ast.Ident)
	if !ok || ident.Name == "" || ident.Name == "_" {
		t.markMutated(lhs)
		return
	}
	t.setOrigin(ident.Name, origin)
}

// markAssigned records an origin for a plain identifier target and treats any
// selector or index target as a mutation of its root value.
func (t *reachingArgTracer) markAssigned(expr ast.Expr, origin argOrigin) {
	if expr == nil {
		return
	}
	t.assignTo(expr, origin)
}

// markMutated makes the root value of a selector or index target unknown.
func (t *reachingArgTracer) markMutated(expr ast.Expr) {
	expr = reachingUnwrapParen(expr)
	for {
		switch e := expr.(type) {
		case *ast.StarExpr:
			expr = e.X
		case *ast.SelectorExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		default:
			if ident, ok := expr.(*ast.Ident); ok {
				t.setOrigin(ident.Name, unknownOrigin("mutated "+ident.Name))
			}
			return
		}
	}
}

// walkDecl mirrors reachingWalker.walkDecl and records the initializer origin
// of each declared name.
func (t *reachingArgTracer) walkDecl(decl ast.Decl) {
	gen, ok := decl.(*ast.GenDecl)
	if !ok {
		return
	}
	switch gen.Tok {
	case token.VAR, token.CONST:
		originsBySpec := make([][]argOrigin, len(gen.Specs))
		for i, spec := range gen.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			origins := make([]argOrigin, len(value.Values))
			for j := range value.Values {
				origins[j] = t.exprOrigin(value.Values[j])
			}
			t.walkExpr(value.Values...)
			originsBySpec[i] = origins
		}
		t.walker.walkDecl(decl)
		for i, spec := range gen.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			origins := originsBySpec[i]
			for j, ident := range value.Names {
				if ident.Name == "" || ident.Name == "_" {
					continue
				}
				origin := unknownOrigin("var without an initializer")
				if len(origins) == len(value.Names) {
					origin = origins[j]
				}
				t.setOrigin(ident.Name, origin)
			}
		}
	case token.TYPE:
		t.walker.walkDecl(decl)
	}
}

// walkExpr records the argument origins of every reaching call in one
// expression tree, in preorder, and skips nested function literal bodies. An
// address taken from a local value escapes it: later uses are unknown.
func (t *reachingArgTracer) walkExpr(exprs ...ast.Expr) {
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
				if t.rootCalls[n.Pos()] {
					t.captureCall(n)
				}
			case *ast.UnaryExpr:
				if n.Op != token.AND {
					break
				}
				if ident, ok := reachingUnwrapParen(n.X).(*ast.Ident); ok {
					t.setOrigin(ident.Name, unknownOrigin("escaped "+ident.Name))
				}
			}
			return true
		})
	}
}

func (t *reachingArgTracer) captureCall(call *ast.CallExpr) {
	if _, seen := t.byCall[call.Pos()]; seen {
		return
	}
	line := t.fset.PositionFor(call.Pos(), false).Line
	args := make([]reachingArg, 0, len(call.Args))
	for i, expr := range call.Args {
		origin := t.exprOrigin(expr)
		args = append(args, reachingArg{
			pos:         i + 1,
			text:        reachingExprText(t.fset, expr),
			kind:        origin.kind,
			description: origin.description,
			config:      origin.config,
			builder:     origin.builder,
			callPos:     call.Pos(),
			callLine:    line,
		})
	}
	t.byCall[call.Pos()] = args
}

// exprOrigin traces one argument expression to its source. Only syntax is
// followed: a call is resolved to a unique proven first-party declaration, a
// selector to a typed field, a literal to itself. Everything else is unknown.
func (t *reachingArgTracer) exprOrigin(expr ast.Expr) argOrigin {
	expr = reachingUnwrapParen(expr)
	switch e := expr.(type) {
	case *ast.Ident:
		if origin, ok := t.lookupOrigin(e.Name); ok {
			return origin
		}
		if t.params[e.Name] {
			return unknownOrigin("parameter " + e.Name)
		}
		return unknownOrigin("local " + e.Name)
	case *ast.StarExpr:
		return t.exprOrigin(e.X)
	case *ast.SelectorExpr:
		return t.selectorOrigin(e)
	case *ast.BasicLit:
		return literalOrigin("basic literal")
	case *ast.CompositeLit:
		return literalOrigin("composite literal")
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return t.exprOrigin(e.X)
		}
		return unknownOrigin("unsupported expression")
	case *ast.CallExpr:
		return t.callOrigin(e)
	case *ast.IndexExpr:
		return unknownOrigin("index expression")
	case *ast.IndexListExpr:
		return unknownOrigin("index expression")
	case *ast.SliceExpr:
		return unknownOrigin("slice expression")
	case *ast.TypeAssertExpr:
		return unknownOrigin("type assertion")
	case *ast.FuncLit:
		return unknownOrigin("function literal")
	case *ast.BinaryExpr:
		return unknownOrigin("computed expression")
	case *ast.ChanType, *ast.ArrayType, *ast.MapType, *ast.StructType, *ast.InterfaceType, *ast.FuncType:
		return unknownOrigin("type expression")
	}
	return unknownOrigin("unsupported expression")
}

// selectorOrigin resolves a selector on a local, parameter or imported name.
// A field is config only when the field itself carries a config tag on its
// resolved first-party struct.
func (t *reachingArgTracer) selectorOrigin(expr *ast.SelectorExpr) argOrigin {
	base, fields := reachingReceiverBase(expr)
	if len(fields) == 0 {
		return unknownOrigin("selector expression")
	}
	ident, ok := base.(*ast.Ident)
	if !ok {
		return unknownOrigin("field of an unresolved expression")
	}
	if _, imported := t.file.imports[ident.Name]; imported {
		return unknownOrigin("imported value " + reachingExprText(t.fset, expr))
	}
	binding, bound := t.walker.scopes.lookup(ident.Name)
	if !bound {
		return unknownOrigin("package value " + reachingExprText(t.fset, expr))
	}
	text := reachingExprText(t.fset, expr)
	config := false
	if binding.typKnown {
		config = t.fieldConfig(binding.typ, fields)
	}
	description := "field " + text
	if config {
		description = "configuration field " + text
	}
	return argOrigin{kind: reachingArgField, description: description, config: config}
}

// fieldConfig walks a field selection path to the final field and reports
// whether that field carries a config tag. An unresolved type or field is not
// a configuration fact.
func (t *reachingArgTracer) fieldConfig(typ reachingTypeRef, fields []string) bool {
	id, ok := t.analysis.resolveTypeRef(typ, t.file)
	if !ok {
		return false
	}
	for i, name := range fields {
		if i == len(fields)-1 {
			return t.analysis.configFields[id][name]
		}
		id, ok = t.analysis.structFields[id][name]
		if !ok {
			return false
		}
	}
	return false
}

// callOrigin resolves a call expression to a first-party builder. An imported
// call is resolved through the file's import binding; a method through its
// receiver type. Only a unique proven declaration counts.
func (t *reachingArgTracer) callOrigin(call *ast.CallExpr) argOrigin {
	name, receiver, ok := reachingCallee(call.Fun)
	if !ok {
		return unknownOrigin("unsupported call")
	}
	record := reachingCall{
		name: name,
		pos:  call.Pos(),
		line: t.fset.PositionFor(call.Pos(), false).Line,
	}
	if receiver == nil {
		_, shadowed := t.walker.scopes.lookup(name)
		record.shadowed = shadowed
	} else {
		record.recv = t.walker.resolveReceiver(receiver)
	}
	ref, proven := t.analysis.builderFor(record, t.file)
	if !proven {
		return unknownOrigin("call " + name + " is not a proven first-party function")
	}
	return argOrigin{kind: reachingArgCall, description: "first-party call " + name, builder: &ref}
}

// rangeElementOrigin inherits the origin of a known range expression. The
// element is not the value of an index, so an index expression stays unknown.
func (t *reachingArgTracer) rangeElementOrigin(expr ast.Expr) argOrigin {
	origin := t.exprOrigin(expr)
	if origin.kind == reachingArgUnknown {
		return origin
	}
	return argOrigin{
		kind:        origin.kind,
		description: "element of " + origin.description,
		config:      origin.config,
	}
}

// reachingExprText renders one expression on one line, preserving its original
// spelling as far as the parser and printer do.
func reachingExprText(fset *token.FileSet, expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	var b strings.Builder
	if err := printer.Fprint(&b, fset, expr); err != nil {
		return ""
	}
	return strings.Join(strings.Fields(b.String()), " ")
}
