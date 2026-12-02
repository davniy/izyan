package goanalysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/affected"
)

// launcherGraphSchema versions the private, unpruned launcher graph. The
// public certificate built from it is versioned separately; this schema only
// covers the intermediate graph rows.
const launcherGraphSchema = "rooted-launcher-graph.v1"

const (
	// The catalogue is a reviewed, exact inventory. Budgets mirror the
	// operation census so one admitted source capture cannot produce a
	// truncated graph that looks empty.
	launcherCensusMaxCatalogue = 256
	launcherCensusMaxEdges     = 16384
	launcherCensusMaxSites     = 4096
	launcherCensusMaxCallSites = 4096
	launcherCensusMaxResiduals = 4096
	launcherCensusMaxVisits    = 8192
	launcherCensusMaxNodes     = 1 << 20
)

// LauncherSymbol is one exact declared service-launch entry. Receiver is
// optional: empty names a package function, nonempty names a declared named
// receiver type. Pointer distinguishes T from *T. A symbol never carries a
// package pattern, a selector string or a pointer/value union.
type LauncherSymbol struct {
	Package  string `json:"package"`
	Receiver string `json:"receiver,omitempty"`
	Pointer  bool   `json:"pointer,omitempty"`
	Member   string `json:"member"`
}

func (s LauncherSymbol) validate() error {
	if strings.TrimSpace(s.Package) == "" {
		return fmt.Errorf("launcher symbol package is required")
	}
	if len(s.Package) > 512 {
		return fmt.Errorf("launcher symbol package is longer than 512 bytes")
	}
	if s.Package != strings.TrimSpace(s.Package) || strings.ContainsAny(s.Package, " \t\r\n\x00") ||
		!launcherCanonicalPackagePath(s.Package) {
		return fmt.Errorf("launcher symbol package %q is not a canonical import path", s.Package)
	}
	if s.Receiver != "" {
		if len(s.Receiver) > 256 {
			return fmt.Errorf("launcher symbol receiver is longer than 256 bytes")
		}
		if !token.IsIdentifier(s.Receiver) {
			return fmt.Errorf("launcher symbol receiver %q is not a named receiver type", s.Receiver)
		}
	}
	if s.Pointer && s.Receiver == "" {
		return fmt.Errorf("launcher symbol %q marks a pointer without a declared receiver", s.Member)
	}
	if s.Member == "" {
		return fmt.Errorf("launcher symbol member is required")
	}
	if len(s.Member) > 256 {
		return fmt.Errorf("launcher symbol member is longer than 256 bytes")
	}
	if !token.IsIdentifier(s.Member) {
		return fmt.Errorf("launcher symbol member %q is not a declared member name", s.Member)
	}
	return nil
}

func launcherCanonicalPackagePath(path string) bool {
	if path == "" || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return false
	}
	if strings.ContainsAny(path, ":|\\\"`@") {
		return false
	}
	for _, element := range strings.Split(path, "/") {
		if element == "" || element == "." || element == ".." {
			return false
		}
	}
	return true
}

func (s LauncherSymbol) key() string {
	// Length prefixes keep the canonical identity unambiguous even for
	// coordinates that a malformed pin might place near a separator.
	return fmt.Sprintf("%d:%s|%d:%s|%t|%d:%s",
		len(s.Package), s.Package, len(s.Receiver), s.Receiver, s.Pointer, len(s.Member), s.Member)
}

// launcherLiteralDeclaration is the anchored declaration identity of one
// directly invoked or range-iterated function literal. It lets the graph and
// the polarity pass share the same edge key for literal bodies.
func launcherLiteralDeclaration(packagePath string, unit *operationUnit) OperationDeclaration {
	if unit == nil {
		return OperationDeclaration{}
	}
	return OperationDeclaration{
		Package: packagePath, Member: "func literal",
		File: unit.file.rel, Digest: unit.file.digest,
		ByteStart: unit.start, ByteEnd: unit.end,
	}
}

// String renders the exact declared identity, mirroring OperationDeclaration.
func (s LauncherSymbol) String() string {
	if s.Receiver == "" {
		return s.Package + "." + s.Member
	}
	pointer := ""
	if s.Pointer {
		pointer = "*"
	}
	return s.Package + "." + s.Receiver + pointer + "." + s.Member
}

func launcherSymbolLess(a, b LauncherSymbol) bool {
	if a.Package != b.Package {
		return a.Package < b.Package
	}
	if a.Receiver != b.Receiver {
		return a.Receiver < b.Receiver
	}
	if a.Pointer != b.Pointer {
		return !a.Pointer
	}
	return a.Member < b.Member
}

// LauncherCensusPins is the independent admission tuple for one rooted
// launcher graph: the release scope binding, the exact expected inventory
// reference, and a nonempty exact launcher catalogue.
type LauncherCensusPins struct {
	Binding              affected.ReleasePackageScopeBinding `json:"binding"`
	ExpectedInventoryRef string                              `json:"expected_inventory_reference"`
	Catalogue            []LauncherSymbol                    `json:"catalogue"`
}

func (p LauncherCensusPins) normalizedCatalogue() ([]LauncherSymbol, error) {
	if len(p.Catalogue) == 0 {
		return nil, fmt.Errorf("launcher census needs a nonempty exact catalogue")
	}
	if len(p.Catalogue) > launcherCensusMaxCatalogue {
		return nil, fmt.Errorf("launcher census budget exceeded: catalogue entries exceed %d", launcherCensusMaxCatalogue)
	}
	seen := map[string]bool{}
	out := make([]LauncherSymbol, 0, len(p.Catalogue))
	for _, symbol := range p.Catalogue {
		if err := symbol.validate(); err != nil {
			return nil, fmt.Errorf("launcher catalogue: %w", err)
		}
		key := symbol.key()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, symbol)
	}
	sort.Slice(out, func(i, j int) bool { return launcherSymbolLess(out[i], out[j]) })
	return out, nil
}

// launcherRoot is one root of the conservative rooted closure.
type launcherRoot struct {
	Package   string `json:"package"`
	Unit      string `json:"unit"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	File      string `json:"file"`
	Digest    string `json:"digest"`
	ByteStart int    `json:"byte_start"`
	ByteEnd   int    `json:"byte_end"`
}

// launcherSurveyedUnit is one executable unit surveyed under the rooted
// closure. Receiver-binding contexts are not collapsed because the launcher
// graph retains every caller route; it does not evaluate them.
type launcherSurveyedUnit struct {
	Package   string `json:"package"`
	Unit      string `json:"unit"`
	Name      string `json:"name"`
	Root      bool   `json:"root"`
	File      string `json:"file"`
	Digest    string `json:"digest"`
	ByteStart int    `json:"byte_start"`
	ByteEnd   int    `json:"byte_end"`
}

// launcherCallEdge is one potentially executed typed call. Unresolved calls
// keep CalleeText and Resolved=false; they also produce a residual.
type launcherCallEdge struct {
	CallerPackage string               `json:"caller_package"`
	CallerUnit    string               `json:"caller_unit"`
	Site          OperationCensusSite  `json:"site"`
	Callee        OperationDeclaration `json:"callee"`
	CalleeText    string               `json:"callee_text,omitempty"`
	Edge          string               `json:"edge"`
	Resolved      bool                 `json:"resolved"`
}

// launcherIncoming is one distinct route to a deduplicated launcher site.
type launcherIncoming struct {
	CallerPackage string              `json:"caller_package"`
	CallerUnit    string              `json:"caller_unit"`
	Site          OperationCensusSite `json:"site"`
	Edge          string              `json:"edge"`
}

// launcherSite is one exact declared launcher reached by at least one typed
// route. Sites are deduplicated by scope, file digest, byte span and callee;
// every distinct incoming route is retained separately. A catalogue
// declaration with no route is deliberately not a site.
type launcherSite struct {
	Symbol      LauncherSymbol       `json:"symbol"`
	Declaration OperationDeclaration `json:"declaration"`
	Incoming    []launcherIncoming   `json:"incoming"`
}

// launcherExclusion records a catalogue package that the admitted entrypoint
// import closure proves unlinked. It is never inferred from a missing call.
type launcherExclusion struct {
	Symbol  LauncherSymbol `json:"symbol"`
	Package string         `json:"package"`
	Reason  string         `json:"reason"`
}

// launcherResidualKind is the typed reason a coverage path stays open.
type launcherResidualKind string

const (
	launcherResidualUnresolvedDeclaration launcherResidualKind = "UNRESOLVED_DECLARATION"
	launcherResidualUncapturedPackage     launcherResidualKind = "UNCAPTURED_PACKAGE"
	launcherResidualNativeBody            launcherResidualKind = "NATIVE_OR_MISSING_BODY"
	launcherResidualInterfaceDispatch     launcherResidualKind = "INTERFACE_DISPATCH"
	launcherResidualIndirectCall          launcherResidualKind = "INDIRECT_CALL"
	launcherResidualCallback              launcherResidualKind = "CALLBACK"
	launcherResidualFunctionValue         launcherResidualKind = "FUNCTION_VALUE"
	launcherResidualGenericDispatch       launcherResidualKind = "GENERIC_DISPATCH"
	launcherResidualUnsupportedControl    launcherResidualKind = "UNSUPPORTED_CONTROL_FLOW"
	launcherResidualBudget                launcherResidualKind = "BUDGET"
	launcherResidualInterrupted           launcherResidualKind = "INTERRUPTED"
)

// launcherResidual is one typed open coverage obligation. No residual is
// ever discharged by an empty graph row.
type launcherResidual struct {
	Kind   launcherResidualKind `json:"kind"`
	Unit   string               `json:"unit,omitempty"`
	Site   OperationCensusSite  `json:"site"`
	Callee string               `json:"callee,omitempty"`
	Reason string               `json:"reason"`
}

// launcherGraph is an unpruned inventory of roots, surveyed units, typed call
// edges, deduplicated sites, exclusions and open residuals. It deliberately
// contains no guard polarity, value flow or verdict.
type launcherGraph struct {
	Schema             string                 `json:"schema"`
	ScopeHash          string                 `json:"scope_hash"`
	InventoryReference string                 `json:"inventory_reference"`
	ContentHash        string                 `json:"content_hash"`
	SnapshotRoot       string                 `json:"snapshot_root"`
	CatalogueDigest    string                 `json:"catalogue_digest"`
	Catalogue          []LauncherSymbol       `json:"catalogue"`
	Roots              []launcherRoot         `json:"roots"`
	Surveyed           []launcherSurveyedUnit `json:"surveyed"`
	Edges              []launcherCallEdge     `json:"edges"`
	Sites              []launcherSite         `json:"sites"`
	Exclusions         []launcherExclusion    `json:"exclusions"`
	Residuals          []launcherResidual     `json:"residuals"`

	// source is the already-admitted typed closure the graph was built from.
	// The route/polarity derivation reuses it instead of re-admitting bytes or
	// reading the checkout; it is never serialized as graph content.
	source *rootedSource
}

const (
	launcherEdgeDirect = "direct"
	launcherEdgeGo     = "go"
	launcherEdgeDefer  = "defer"
	launcherEdgeRange  = "range"
)

type launcherTarget struct {
	symbol      LauncherSymbol
	declaration OperationDeclaration
	unit        *operationUnit
}

type launcherGraphBuilder struct {
	source        *rootedSource
	graph         *launcherGraph
	targets       map[string]launcherTarget
	siteIndex     map[string]int
	edgeSeen      map[string]bool
	routeSeen     map[string]bool
	callSiteCount int
	residualSeen  map[string]bool
	exclusionSeen map[string]bool
	limitErr      error
}

type launcherVisit struct {
	unit *operationUnit
	pkg  *operationTypedPackage
	root bool
}

// buildLauncherGraph admits one pinned release entrypoint and source bundle,
// resolves the exact catalogue, and inventories the unpruned rooted launcher
// graph. Admission failures return no graph; coverage limits and unsupported
// mechanisms return typed residuals so they can never be mistaken for an
// empty census.
func buildLauncherGraph(
	ctx context.Context,
	pins LauncherCensusPins,
	inventory affected.PackageInventoryMeasurement,
	bundle OperationSourceBundle,
) (*launcherGraph, error) {
	catalogue, catalogueDigest, err := CanonicalLauncherCatalogue(pins.Catalogue)
	if err != nil {
		return nil, err
	}
	if err := pins.Binding.Validate(); err != nil {
		return nil, fmt.Errorf("release scope binding: %w", err)
	}
	expected := strings.TrimSpace(pins.ExpectedInventoryRef)
	if expected == "" {
		return nil, fmt.Errorf("launcher census expected inventory reference is required")
	}
	if expected != inventory.RawReference {
		return nil, fmt.Errorf("launcher census inventory reference %q disagrees with the expected %q", inventory.RawReference, expected)
	}
	source, err := prepareRootedSource(ctx, pins.Binding, inventory, bundle, "rooted launcher census")
	if err != nil {
		return nil, err
	}
	graph := &launcherGraph{
		Schema:             launcherGraphSchema,
		ScopeHash:          pins.Binding.ScopeHash,
		InventoryReference: inventory.RawReference,
		ContentHash:        source.contentHash,
		SnapshotRoot:       source.snapshotRoot,
		Catalogue:          append([]LauncherSymbol(nil), catalogue...),
		source:             source,
	}
	graph.CatalogueDigest = catalogueDigest
	builder := &launcherGraphBuilder{
		source:        source,
		graph:         graph,
		targets:       map[string]launcherTarget{},
		siteIndex:     map[string]int{},
		edgeSeen:      map[string]bool{},
		routeSeen:     map[string]bool{},
		residualSeen:  map[string]bool{},
		exclusionSeen: map[string]bool{},
	}
	if err := builder.resolveCatalogue(catalogue); err != nil {
		return graph, err
	}
	walkErr := builder.walk()
	builder.finalize()
	if walkErr != nil {
		return graph, walkErr
	}
	if builder.limitErr != nil {
		return graph, builder.limitErr
	}
	return graph, nil
}

func launcherCatalogueDigest(catalogue []LauncherSymbol) string {
	var canonical strings.Builder
	for _, symbol := range catalogue {
		canonical.WriteString(symbol.key())
		canonical.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(canonical.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// CanonicalLauncherCatalogue validates, deduplicates and orders one exact
// launcher catalogue and returns the shared catalogue digest encoding. The
// producer and the reviewed-authority reader use this one normalization so a
// catalogue pin means the same bytes everywhere. Callers that must reject
// duplicates compare the returned length with the input length.
func CanonicalLauncherCatalogue(catalogue []LauncherSymbol) ([]LauncherSymbol, string, error) {
	canonical, err := (LauncherCensusPins{Catalogue: catalogue}).normalizedCatalogue()
	if err != nil {
		return nil, "", err
	}
	return canonical, launcherCatalogueDigest(canonical), nil
}

func (b *launcherGraphBuilder) noteLimit(err error) {
	b.setLimit(err, launcherResidualInterrupted)
}

func (b *launcherGraphBuilder) noteBudget(err error) {
	b.setLimit(err, launcherResidualBudget)
}

func (b *launcherGraphBuilder) setLimit(err error, kind launcherResidualKind) {
	if err == nil || b.limitErr != nil {
		return
	}
	b.limitErr = err
	b.graph.Residuals = append(b.graph.Residuals, launcherResidual{
		Kind:   kind,
		Site:   OperationCensusSite{},
		Reason: err.Error(),
	})
}

func (b *launcherGraphBuilder) addResidual(kind launcherResidualKind, visit *launcherVisit, site OperationCensusSite, callee, reason string) {
	unit := ""
	if visit != nil && visit.unit != nil {
		unit = visit.unit.id
	}
	key := fmt.Sprintf("%s|%s|%s|%d|%d|%s|%s", kind, unit, site.File, site.ByteStart, site.ByteEnd, callee, reason)
	if b.residualSeen[key] {
		return
	}
	if len(b.graph.Residuals) >= launcherCensusMaxResiduals {
		b.noteBudget(fmt.Errorf("launcher census budget exceeded: residuals exceed %d", launcherCensusMaxResiduals))
		return
	}
	b.residualSeen[key] = true
	b.graph.Residuals = append(b.graph.Residuals, launcherResidual{
		Kind: kind, Unit: unit, Site: site, Callee: callee, Reason: reason,
	})
}

func (b *launcherGraphBuilder) addExclusion(symbol LauncherSymbol, reason string) {
	key := symbol.key()
	if b.exclusionSeen[key] {
		return
	}
	b.exclusionSeen[key] = true
	b.graph.Exclusions = append(b.graph.Exclusions, launcherExclusion{
		Symbol: symbol, Package: symbol.Package, Reason: reason,
	})
}

func (b *launcherGraphBuilder) resolveCatalogue(catalogue []LauncherSymbol) error {
	linked := map[string]bool{}
	for i := range b.source.inventory.Packages {
		linked[b.source.inventory.Packages[i].ImportPath] = true
	}
	for _, symbol := range catalogue {
		if err := b.source.checkContext(); err != nil {
			b.noteLimit(err)
			return err
		}
		pkg := b.source.packages[symbol.Package]
		if pkg == nil {
			declaration := OperationDeclaration{
				Package: symbol.Package, Receiver: symbol.Receiver,
				Pointer: symbol.Pointer, Member: symbol.Member,
			}
			if linked[symbol.Package] {
				b.addResidual(launcherResidualUncapturedPackage, nil, launcherDeclarationSite(declaration), symbol.String(),
					"catalogue package is linked but has no anchored captured body")
				continue
			}
			b.addExclusion(symbol, "catalogue package is outside the admitted entrypoint import closure")
			continue
		}
		fn, err := resolveLauncherDeclaration(pkg, symbol)
		if err != nil {
			declaration := OperationDeclaration{
				Package: symbol.Package, Receiver: symbol.Receiver,
				Pointer: symbol.Pointer, Member: symbol.Member,
			}
			b.addResidual(launcherResidualUnresolvedDeclaration, nil, launcherDeclarationSite(declaration), symbol.String(), err.Error())
			continue
		}
		fn = fn.Origin()
		declaration := b.source.declarationForFunc(fn)
		if launcherInterfaceReceiver(fn) {
			b.addResidual(launcherResidualInterfaceDispatch, nil, launcherDeclarationSite(declaration), symbol.String(),
				"catalogue launcher is an interface method with no concrete declaration")
			continue
		}
		if operationGenericFunction(fn) {
			b.addResidual(launcherResidualGenericDispatch, nil, launcherDeclarationSite(declaration), symbol.String(),
				"generic launcher declaration requires an instantiated dispatch")
			continue
		}
		b.targets[symbol.key()] = launcherTarget{
			symbol: symbol, declaration: declaration, unit: b.source.unitForFunc(fn),
		}
	}
	return nil
}

func resolveLauncherDeclaration(pkg *operationTypedPackage, symbol LauncherSymbol) (*types.Func, error) {
	if symbol.Receiver == "" {
		obj := pkg.pkg.Scope().Lookup(symbol.Member)
		fn, ok := obj.(*types.Func)
		if !ok {
			return nil, fmt.Errorf("launcher %s is not a declared package function in %s", symbol.String(), symbol.Package)
		}
		signature, _ := fn.Type().(*types.Signature)
		if signature == nil || signature.Recv() != nil {
			return nil, fmt.Errorf("launcher %s is not a declared package function in %s", symbol.String(), symbol.Package)
		}
		return fn, nil
	}
	obj := pkg.pkg.Scope().Lookup(symbol.Receiver)
	typeName, ok := obj.(*types.TypeName)
	if !ok {
		return nil, fmt.Errorf("launcher receiver %q is not a declared named type in %s", symbol.Receiver, symbol.Package)
	}
	named, ok := types.Unalias(typeName.Type()).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil ||
		named.Obj().Pkg().Path() != symbol.Package || named.Obj().Name() != symbol.Receiver {
		return nil, fmt.Errorf("launcher receiver %q does not resolve to a named type in %s", symbol.Receiver, symbol.Package)
	}
	var found *types.Func
	kindMismatch := false
	for i := range named.NumMethods() {
		method := named.Method(i)
		if method.Name() != symbol.Member {
			continue
		}
		signature, _ := method.Type().(*types.Signature)
		if signature == nil || signature.Recv() == nil {
			continue
		}
		_, pointer := signature.Recv().Type().(*types.Pointer)
		if pointer != symbol.Pointer {
			kindMismatch = true
			continue
		}
		found = method
		break
	}
	if found == nil {
		if kindMismatch {
			return nil, fmt.Errorf("launcher %s.%s declared receiver kind disagrees with pointer=%t", symbol.Receiver, symbol.Member, symbol.Pointer)
		}
		return nil, fmt.Errorf("launcher %s.%s is not declared in %s", symbol.Receiver, symbol.Member, symbol.Package)
	}
	return found, nil
}

func launcherInterfaceReceiver(fn *types.Func) bool {
	if fn == nil {
		return false
	}
	signature, _ := fn.Type().(*types.Signature)
	if signature == nil || signature.Recv() == nil {
		return false
	}
	return operationIsInterface(signature.Recv().Type())
}

func launcherDeclarationSite(declaration OperationDeclaration) OperationCensusSite {
	return OperationCensusSite{
		Package: declaration.Package, File: declaration.File, Digest: declaration.Digest,
		ByteStart: declaration.ByteStart, ByteEnd: declaration.ByteEnd,
	}
}

func (b *launcherGraphBuilder) ensureSite(target launcherTarget) {
	key := launcherSiteKey(target.symbol, target.declaration)
	if _, ok := b.siteIndex[key]; ok {
		return
	}
	if len(b.graph.Sites) >= launcherCensusMaxSites {
		b.noteBudget(fmt.Errorf("launcher census budget exceeded: sites exceed %d", launcherCensusMaxSites))
		return
	}
	b.siteIndex[key] = len(b.graph.Sites)
	b.graph.Sites = append(b.graph.Sites, launcherSite{
		Symbol: target.symbol, Declaration: target.declaration,
	})
}

func launcherSiteKey(symbol LauncherSymbol, declaration OperationDeclaration) string {
	return fmt.Sprintf("%s|%s|%s|%d|%d|%s", symbol.key(), declaration.File, declaration.Digest,
		declaration.ByteStart, declaration.ByteEnd, declaration.String())
}

func (b *launcherGraphBuilder) walk() error {
	visitor := &launcherVisitor{
		builder: b,
		visited: map[string]bool{},
	}
	for _, root := range b.source.roots {
		visitor.enqueue(&launcherVisit{unit: root, pkg: b.source.packages[root.packagePath], root: true})
	}
	for len(visitor.pending) > 0 {
		if err := b.source.checkContext(); err != nil {
			b.noteLimit(err)
			return err
		}
		visit := visitor.pending[0]
		visitor.pending = visitor.pending[1:]
		visitor.survey(visit)
		if b.limitErr != nil {
			return b.limitErr
		}
	}
	return b.limitErr
}

type launcherVisitor struct {
	builder     *launcherGraphBuilder
	pending     []*launcherVisit
	visited     map[string]bool
	allowed     map[*ast.Ident]bool
	allowedLits map[*ast.FuncLit]bool
	callKinds   map[*ast.CallExpr]string
	visitCount  int
	nodeCount   int
}

func (v *launcherVisitor) enqueue(visit *launcherVisit) {
	if visit == nil || visit.unit == nil || visit.pkg == nil {
		v.builder.noteLimit(fmt.Errorf("rooted launcher census lost a rooted unit"))
		return
	}
	if v.visited[visit.unit.id] {
		return
	}
	if v.visitCount >= launcherCensusMaxVisits {
		v.builder.noteBudget(fmt.Errorf("launcher census budget exceeded: visits exceed %d", launcherCensusMaxVisits))
		return
	}
	v.visited[visit.unit.id] = true
	v.visitCount++
	v.pending = append(v.pending, visit)
}

func (v *launcherVisitor) survey(visit *launcherVisit) {
	v.allowed = map[*ast.Ident]bool{}
	v.allowedLits = map[*ast.FuncLit]bool{}
	v.callKinds = map[*ast.CallExpr]string{}
	v.builder.graph.Surveyed = append(v.builder.graph.Surveyed, launcherSurveyedUnit{
		Package: visit.pkg.importPath, Unit: visit.unit.id, Name: visit.unit.name, Root: visit.root,
		File: visit.unit.file.rel, Digest: visit.unit.file.digest,
		ByteStart: visit.unit.start, ByteEnd: visit.unit.end,
	})
	if visit.unit.node != nil {
		v.collectCallKinds(visit.unit.node)
	}
	for _, value := range visit.unit.values {
		v.collectCallKinds(value)
	}
	if visit.unit.node != nil {
		v.inspect(visit, visit.unit.node)
	}
	for _, value := range visit.unit.values {
		v.inspect(visit, value)
	}
}

func (v *launcherVisitor) collectCallKinds(node ast.Node) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch statement := n.(type) {
		case *ast.GoStmt:
			v.callKinds[statement.Call] = launcherEdgeGo
		case *ast.DeferStmt:
			v.callKinds[statement.Call] = launcherEdgeDefer
		}
		return true
	})
}

func (v *launcherVisitor) inspect(visit *launcherVisit, node ast.Node) {
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		v.nodeCount++
		if v.nodeCount%4096 == 0 {
			if err := v.builder.source.ctx.Err(); err != nil {
				v.builder.noteLimit(fmt.Errorf("rooted launcher census canceled: %v", err))
				return false
			}
		}
		if v.nodeCount > launcherCensusMaxNodes {
			v.builder.noteBudget(fmt.Errorf("launcher census budget exceeded: AST nodes exceed %d", launcherCensusMaxNodes))
			return false
		}
		switch typed := n.(type) {
		case *ast.CallExpr:
			v.handleCall(visit, typed)
		case *ast.RangeStmt:
			v.handleRange(visit, typed)
		case *ast.Ident:
			v.handleFunctionValue(visit, typed, typed)
		case *ast.SelectorExpr:
			v.handleFunctionValue(visit, typed, typed.Sel)
		case *ast.FuncLit:
			if !v.allowedLits[typed] {
				v.builder.addResidual(launcherResidualCallback, visit,
					v.builder.source.site(visit.pkg.importPath, visit.unit.id, typed),
					"", "function literal can execute through an indirect callback route")
			}
			return false
		}
		return true
	})
}

func (v *launcherVisitor) handleFunctionValue(visit *launcherVisit, node ast.Expr, ident *ast.Ident) {
	if ident != nil && v.allowed[ident] {
		return
	}
	typ := visit.pkg.info.TypeOf(node)
	if typ == nil {
		return
	}
	if _, ok := types.Unalias(typ).Underlying().(*types.Signature); !ok {
		return
	}
	if ident != nil {
		v.allowed[ident] = true
	}
	v.builder.addResidual(launcherResidualFunctionValue, visit,
		v.builder.source.site(visit.pkg.importPath, visit.unit.id, node), "",
		"function value can execute through an indirect route")
}

func (v *launcherVisitor) allowDirectCallee(fun ast.Expr) {
	switch expression := fun.(type) {
	case *ast.Ident:
		v.allowed[expression] = true
	case *ast.SelectorExpr:
		v.allowed[expression.Sel] = true
	}
}

func (v *launcherVisitor) handleCall(visit *launcherVisit, call *ast.CallExpr) {
	kind := v.callKinds[call]
	if kind == "" {
		kind = launcherEdgeDirect
	}
	fun := operationCalleeExpr(call.Fun)
	if fun == nil {
		return
	}
	v.allowDirectCallee(fun)
	if typeAndValue, ok := visit.pkg.info.Types[fun]; ok && typeAndValue.IsType() {
		return
	}
	if literal, ok := fun.(*ast.FuncLit); ok {
		v.allowedLits[literal] = true
		unit := v.builder.source.closureUnit(visit.pkg, visit.unit.file, literal)
		if unit == nil {
			v.builder.addResidual(launcherResidualCallback, visit,
				v.builder.source.site(visit.pkg.importPath, visit.unit.id, call),
				"", "directly invoked function literal has no captured body")
			return
		}
		v.builder.addEdge(visit, v.builder.source.site(visit.pkg.importPath, visit.unit.id, call),
			launcherLiteralDeclaration(visit.pkg.importPath, unit), "", kind, true)
		v.enqueue(&launcherVisit{unit: unit, pkg: visit.pkg})
		return
	}
	obj := operationCalleeObject(visit.pkg.info, fun)
	switch callee := obj.(type) {
	case *types.Builtin, *types.TypeName:
		return
	case *types.Func:
		v.handleFunction(visit, call, callee, kind)
	default:
		text := ""
		if obj != nil {
			text = obj.String()
		}
		v.builder.addResidual(launcherResidualIndirectCall, visit,
			v.builder.source.site(visit.pkg.importPath, visit.unit.id, call), text,
			"call target cannot be resolved to one declared function")
	}
}

func (v *launcherVisitor) handleFunction(visit *launcherVisit, node ast.Node, callee *types.Func, kind string) {
	callee = callee.Origin()
	declaration := v.builder.source.declarationForFunc(callee)
	site := v.builder.source.site(visit.pkg.importPath, visit.unit.id, node)
	v.builder.addEdge(visit, site, declaration, "", kind, true)
	if launcherInterfaceReceiver(callee) {
		v.builder.addResidual(launcherResidualInterfaceDispatch, visit, site, declaration.String(),
			"interface dispatch has no admitted concrete receiver")
		return
	}
	if operationGenericFunction(callee) {
		v.builder.addResidual(launcherResidualGenericDispatch, visit, site, declaration.String(),
			"generic instantiation dispatch is unsupported")
	}
	symbol := launcherSymbolForFunc(callee)
	if target, ok := v.builder.targets[symbol.key()]; ok {
		v.builder.addIncoming(target, launcherIncoming{
			CallerPackage: visit.pkg.importPath, CallerUnit: visit.unit.id, Site: site, Edge: kind,
		})
	}
	unit := v.builder.source.unitForFunc(callee)
	if unit == nil {
		v.builder.addResidual(launcherResidualNativeBody, visit, site, declaration.String(),
			"resolved call target has no captured body")
		return
	}
	v.enqueue(&launcherVisit{unit: unit, pkg: v.builder.source.packages[unit.packagePath]})
}

func (v *launcherVisitor) handleRange(visit *launcherVisit, statement *ast.RangeStmt) {
	isFunction, unknown := operationRangeOperand(visit.pkg.info.TypeOf(statement.X))
	if unknown {
		v.builder.addResidual(launcherResidualUnsupportedControl, visit,
			v.builder.source.site(visit.pkg.importPath, visit.unit.id, statement.X), "",
			"range over a type-parameter operand is unsupported")
		return
	}
	if !isFunction {
		return
	}
	fun := operationCalleeExpr(statement.X)
	if fun == nil {
		return
	}
	v.allowDirectCallee(fun)
	if literal, ok := fun.(*ast.FuncLit); ok {
		v.allowedLits[literal] = true
		unit := v.builder.source.closureUnit(visit.pkg, visit.unit.file, literal)
		if unit == nil {
			v.builder.addResidual(launcherResidualUnsupportedControl, visit,
				v.builder.source.site(visit.pkg.importPath, visit.unit.id, statement.X), "",
				"range iterator literal has no captured body")
			return
		}
		v.builder.addEdge(visit, v.builder.source.site(visit.pkg.importPath, visit.unit.id, statement.X),
			launcherLiteralDeclaration(visit.pkg.importPath, unit), "", launcherEdgeRange, true)
		v.enqueue(&launcherVisit{unit: unit, pkg: visit.pkg})
		return
	}
	obj := operationCalleeObject(visit.pkg.info, fun)
	callee, ok := obj.(*types.Func)
	if !ok {
		text := ""
		if obj != nil {
			text = obj.String()
		}
		v.builder.addResidual(launcherResidualIndirectCall, visit,
			v.builder.source.site(visit.pkg.importPath, visit.unit.id, statement.X), text,
			"range over a function value is unsupported")
		return
	}
	v.handleFunction(visit, statement.X, callee, launcherEdgeRange)
}

func launcherSymbolForFunc(fn *types.Func) LauncherSymbol {
	symbol := LauncherSymbol{}
	if fn == nil {
		return symbol
	}
	fn = fn.Origin()
	if fn.Pkg() != nil {
		symbol.Package = fn.Pkg().Path()
	}
	symbol.Member = fn.Name()
	signature, _ := fn.Type().(*types.Signature)
	if signature == nil || signature.Recv() == nil {
		return symbol
	}
	recv := signature.Recv().Type()
	if pointer, ok := recv.(*types.Pointer); ok {
		symbol.Pointer = true
		recv = pointer.Elem()
	}
	if named, ok := types.Unalias(recv).(*types.Named); ok && named.Obj() != nil {
		symbol.Receiver = named.Obj().Name()
	}
	return symbol
}

func (b *launcherGraphBuilder) addEdge(visit *launcherVisit, site OperationCensusSite, callee OperationDeclaration, calleeText, kind string, resolved bool) {
	key := fmt.Sprintf("%s|%s|%s|%d|%d|%s|%s|%s|%t",
		visit.pkg.importPath, visit.unit.id, site.File, site.ByteStart, site.ByteEnd,
		callee.String(), calleeText, kind, resolved)
	if b.edgeSeen[key] {
		return
	}
	if len(b.graph.Edges) >= launcherCensusMaxEdges {
		b.noteBudget(fmt.Errorf("launcher census budget exceeded: call edges exceed %d", launcherCensusMaxEdges))
		return
	}
	b.edgeSeen[key] = true
	b.graph.Edges = append(b.graph.Edges, launcherCallEdge{
		CallerPackage: visit.pkg.importPath, CallerUnit: visit.unit.id, Site: site,
		Callee: callee, CalleeText: calleeText, Edge: kind, Resolved: resolved,
	})
}

func (b *launcherGraphBuilder) addIncoming(target launcherTarget, incoming launcherIncoming) {
	b.ensureSite(target)
	siteKey := launcherSiteKey(target.symbol, target.declaration)
	index, ok := b.siteIndex[siteKey]
	if !ok {
		return
	}
	key := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d|%s",
		siteKey, incoming.CallerPackage, incoming.CallerUnit,
		incoming.Site.File, incoming.Site.Digest, incoming.Site.ByteStart, incoming.Site.ByteEnd, incoming.Edge)
	if b.routeSeen[key] {
		return
	}
	if b.callSiteCount >= launcherCensusMaxCallSites {
		b.noteBudget(fmt.Errorf("launcher census budget exceeded: launch call sites exceed %d", launcherCensusMaxCallSites))
		return
	}
	b.callSiteCount++
	b.routeSeen[key] = true
	b.graph.Sites[index].Incoming = append(b.graph.Sites[index].Incoming, incoming)
}

func (b *launcherGraphBuilder) finalize() {
	roots := make([]launcherRoot, 0, len(b.source.roots))
	for _, root := range b.source.roots {
		roots = append(roots, launcherRoot{
			Package: root.packagePath, Unit: root.id, Name: root.name, Kind: root.kind,
			File: root.file.rel, Digest: root.file.digest, ByteStart: root.start, ByteEnd: root.end,
		})
	}
	sort.Slice(roots, func(i, j int) bool {
		if roots[i].Package != roots[j].Package {
			return roots[i].Package < roots[j].Package
		}
		if operationRootRank(roots[i].Kind) != operationRootRank(roots[j].Kind) {
			return operationRootRank(roots[i].Kind) < operationRootRank(roots[j].Kind)
		}
		if roots[i].File != roots[j].File {
			return roots[i].File < roots[j].File
		}
		return roots[i].ByteStart < roots[j].ByteStart
	})
	b.graph.Roots = roots
	sort.Slice(b.graph.Surveyed, func(i, j int) bool {
		if b.graph.Surveyed[i].File != b.graph.Surveyed[j].File {
			return b.graph.Surveyed[i].File < b.graph.Surveyed[j].File
		}
		return b.graph.Surveyed[i].ByteStart < b.graph.Surveyed[j].ByteStart
	})
	sort.SliceStable(b.graph.Edges, func(i, j int) bool {
		left, right := b.graph.Edges[i], b.graph.Edges[j]
		if left.Site.File != right.Site.File {
			return left.Site.File < right.Site.File
		}
		if left.Site.ByteStart != right.Site.ByteStart {
			return left.Site.ByteStart < right.Site.ByteStart
		}
		if left.Site.ByteEnd != right.Site.ByteEnd {
			return left.Site.ByteEnd < right.Site.ByteEnd
		}
		if left.CallerUnit != right.CallerUnit {
			return left.CallerUnit < right.CallerUnit
		}
		if left.Callee.String() != right.Callee.String() {
			return left.Callee.String() < right.Callee.String()
		}
		return left.Edge < right.Edge
	})
	sort.SliceStable(b.graph.Sites, func(i, j int) bool {
		left, right := b.graph.Sites[i], b.graph.Sites[j]
		if launcherSymbolLess(left.Symbol, right.Symbol) {
			return true
		}
		if launcherSymbolLess(right.Symbol, left.Symbol) {
			return false
		}
		if left.Declaration.File != right.Declaration.File {
			return left.Declaration.File < right.Declaration.File
		}
		return left.Declaration.ByteStart < right.Declaration.ByteStart
	})
	for i := range b.graph.Sites {
		sort.SliceStable(b.graph.Sites[i].Incoming, func(a, c int) bool {
			left, right := b.graph.Sites[i].Incoming[a], b.graph.Sites[i].Incoming[c]
			if left.CallerPackage != right.CallerPackage {
				return left.CallerPackage < right.CallerPackage
			}
			if left.CallerUnit != right.CallerUnit {
				return left.CallerUnit < right.CallerUnit
			}
			if left.Site.File != right.Site.File {
				return left.Site.File < right.Site.File
			}
			if left.Site.ByteStart != right.Site.ByteStart {
				return left.Site.ByteStart < right.Site.ByteStart
			}
			return left.Edge < right.Edge
		})
	}
	sort.SliceStable(b.graph.Exclusions, func(i, j int) bool {
		return launcherSymbolLess(b.graph.Exclusions[i].Symbol, b.graph.Exclusions[j].Symbol)
	})
	sort.SliceStable(b.graph.Residuals, func(i, j int) bool {
		left, right := b.graph.Residuals[i], b.graph.Residuals[j]
		if left.Kind != right.Kind {
			return left.Kind < right.Kind
		}
		if left.Site.File != right.Site.File {
			return left.Site.File < right.Site.File
		}
		if left.Site.ByteStart != right.Site.ByteStart {
			return left.Site.ByteStart < right.Site.ByteStart
		}
		if left.Unit != right.Unit {
			return left.Unit < right.Unit
		}
		if left.Callee != right.Callee {
			return left.Callee < right.Callee
		}
		return left.Reason < right.Reason
	})
}
