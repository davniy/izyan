package goanalysis

// This file is the source-backed pass-two normalizer. It parses and
// type-checks the exact selected files retained by the rooted worker and
// projects a stable function/site/event inventory onto the frozen census
// wire. It never uses the host module cache, host GOROOT or an ambient
// importer: every package must be supplied by the worker under its retained
// pass-one selection. Unsupported constructs are explicit events, never
// omitted obligations.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/rootedproof"
)

// RootedCensusFile is one pinned selected source file. Path is relative to the
// admitted tree; Bytes are private and never serialized.
type RootedCensusFile struct {
	Path   string
	Digest string
	Bytes  []byte
}

// RootedCensusPackage is one admitted package in the retained closure.
type RootedCensusPackage struct {
	ImportPath string
	Owner      string
	Name       string
	Files      []RootedCensusFile
	// TypeOnly packages participate in type-checking but contribute no signed
	// unit, root or selected-file fact. Linked stdlib bodies are installed
	// through reviewed exact-code summaries, not by signing the standard
	// library wholesale.
	TypeOnly bool
}

// RootedCensusSource is the complete private input to the pass-two
// normalizer. No field is supplied by a certificate or a proof.
type RootedCensusSource struct {
	Variant        rootedproof.Variant
	RootKind       rootedproof.BuildRootKind
	RootImportPath string
	Entrypoint     string
	GOARCH         string
	GoVersion      string
	// ToolchainVersion is the pinned compiler language version used to check
	// type-only stdlib packages. GoVersion is the module's own language
	// directive and is not a valid language level for the standard library.
	ToolchainVersion   string
	OperationSelectors []rootedproof.OperationSelector
	LauncherCatalogue  []rootedproof.LauncherCatalogueRow
	// Summaries are independently reviewed exact-code descriptors. A matching
	// function body is signed as an empty commitment and replaced by the
	// descriptor's complete effects; the bucket is not opened.
	Summaries []rootedproof.CensusSummaryDescriptor
	Packages  []RootedCensusPackage
}

// RootedCensusRootFacts is one signed root commitment input.
type RootedCensusRootFacts struct {
	Root   rootedproof.RootIdentity
	Events []rootedproof.EventRow
}

// RootedCensusUnitFacts is one signed unit commitment input.
type RootedCensusUnitFacts struct {
	Unit   rootedproof.UnitID
	Events []rootedproof.EventRow
	// Summarized units carry an empty signed bucket and are not opened; the
	// proof supplies the installed descriptor instead.
	Summarized bool
}

// RootedCensusInventory is the normalized, unsigned fact inventory. The
// worker fills the statement identity fields, commits every bucket and signs
// it; the normalizer never sees the census authority.
type RootedCensusInventory struct {
	Roots         []RootedCensusRootFacts
	Units         []RootedCensusUnitFacts
	SelectedFiles []rootedproof.SelectedFileBinding
	Proof         []rootedproof.ProofStep
}

type rootedCensusParsedPackage struct {
	importPath string
	owner      string
	name       string
	typeOnly   bool
	files      []*ast.File
	filesByAST map[*ast.File]RootedCensusFile
	info       *types.Info
	typesPkg   *types.Package
}

// DeriveRootedCensusInventory type-checks the supplied closure and returns a
// deterministic wire inventory. A parse, type or admission failure is a fixed
// error; the caller maps it to a typed refusal or gap.
func DeriveRootedCensusInventory(ctx context.Context, source RootedCensusSource) (RootedCensusInventory, error) {
	out := RootedCensusInventory{
		Roots: []RootedCensusRootFacts{}, Units: []RootedCensusUnitFacts{},
		SelectedFiles: []rootedproof.SelectedFileBinding{}, Proof: []rootedproof.ProofStep{},
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := source.validate(); err != nil {
		return out, err
	}
	parsed, fset, err := rootedCensusParse(ctx, source)
	if err != nil {
		return out, err
	}
	builder := &rootedCensusBuilder{
		source:       source,
		fset:         fset,
		packages:     parsed,
		units:        map[*types.Func]rootedproof.UnitID{},
		rootLiterals: map[string]bool{},
		summaries:    map[string]rootedproof.CensusSummaryDescriptor{},
		symbolUnits:  map[string]rootedproof.UnitID{},
		rootUnits:    map[string]rootedproof.UnitID{},
		siteFacts:    map[string]RootedCensusUnitFacts{},
		stdlibFacts:  map[string]RootedCensusUnitFacts{},
		stdlibProofs: map[string][]rootedproof.ProofStep{},
	}
	for _, summary := range source.Summaries {
		key := censusSummaryCodeKey(summary.Code.File, summary.Code.Span, summary.Code.Symbol)
		if _, exists := builder.summaries[key]; exists {
			return out, fmt.Errorf("rooted census summary code %s is repeated", summary.Code.Symbol)
		}
		builder.summaries[key] = summary
	}
	if err := builder.build(); err != nil {
		return out, err
	}
	out.Roots = builder.roots
	out.Units = builder.unitsOut
	if err := rootedCensusValidateUnits(out); err != nil {
		return out, err
	}
	out.SelectedFiles = builder.selectedFiles()
	out.Proof = append(append([]rootedproof.ProofStep{}, builder.proof...), builder.summaryProof...)
	sort.Slice(out.Roots, func(i, j int) bool { return rootedproof.RootIdentityLess(out.Roots[i].Root, out.Roots[j].Root) })
	sort.Slice(out.Units, func(i, j int) bool { return rootedproof.UnitIDLess(out.Units[i].Unit, out.Units[j].Unit) })
	return out, nil
}

func (s RootedCensusSource) validate() error {
	switch s.Variant {
	case rootedproof.VariantOperation, rootedproof.VariantLauncher:
	default:
		return fmt.Errorf("unsupported rooted census variant %q", s.Variant)
	}
	switch s.RootKind {
	case rootedproof.BuildRootReleaseMain, rootedproof.BuildRootLibraryAPI:
	default:
		return fmt.Errorf("unsupported rooted census root kind %q", s.RootKind)
	}
	if s.RootImportPath == "" {
		return fmt.Errorf("rooted census source requires the root import path")
	}
	if len(s.Packages) == 0 {
		return fmt.Errorf("rooted census source has no admitted packages")
	}
	seen := map[string]bool{}
	for _, pkg := range s.Packages {
		if pkg.ImportPath == "" || pkg.Owner == "" || pkg.Name == "" {
			return fmt.Errorf("rooted census package identity is incomplete")
		}
		if seen[pkg.ImportPath] {
			return fmt.Errorf("rooted census package %q is repeated", pkg.ImportPath)
		}
		seen[pkg.ImportPath] = true
		if len(pkg.Files) == 0 {
			return fmt.Errorf("rooted census package %q has no files", pkg.ImportPath)
		}
		seenFiles := map[string]bool{}
		for _, file := range pkg.Files {
			if file.Path == "" || len(file.Bytes) == 0 {
				return fmt.Errorf("rooted census file identity is incomplete")
			}
			if seenFiles[file.Path] {
				return fmt.Errorf("rooted census package %q repeats file %q", pkg.ImportPath, file.Path)
			}
			seenFiles[file.Path] = true
			sum := sha256.Sum256(file.Bytes)
			if hex.EncodeToString(sum[:]) != file.Digest {
				return fmt.Errorf("rooted census file %q does not match its retained digest", file.Path)
			}
		}
	}
	return nil
}

func rootedCensusParse(ctx context.Context, source RootedCensusSource) (map[string]*rootedCensusParsedPackage, *token.FileSet, error) {
	fset := token.NewFileSet()
	parsed := make(map[string]*rootedCensusParsedPackage, len(source.Packages))
	for _, pkg := range source.Packages {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		entry := &rootedCensusParsedPackage{
			importPath: pkg.ImportPath, owner: pkg.Owner, name: pkg.Name, typeOnly: pkg.TypeOnly,
			filesByAST: map[*ast.File]RootedCensusFile{},
			info: &types.Info{
				Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{},
				Selections: map[*ast.SelectorExpr]*types.Selection{}, Types: map[ast.Expr]types.TypeAndValue{},
			},
		}
		for _, file := range pkg.Files {
			parsedFile, err := parser.ParseFile(fset, file.Path, file.Bytes, parser.SkipObjectResolution)
			if err != nil {
				return nil, nil, fmt.Errorf("rooted census parse %s: %w", file.Path, err)
			}
			entry.files = append(entry.files, parsedFile)
			entry.filesByAST[parsedFile] = file
		}
		parsed[pkg.ImportPath] = entry
	}
	importer := rootedCensusImporter{packages: parsed}
	done := map[string]bool{}
	visiting := map[string]bool{}
	var check func(importPath string) error
	check = func(importPath string) error {
		if done[importPath] {
			return nil
		}
		if visiting[importPath] {
			return fmt.Errorf("rooted census import cycle at %q", importPath)
		}
		pkg := parsed[importPath]
		if pkg == nil {
			return fmt.Errorf("rooted census package %q is absent", importPath)
		}
		visiting[importPath] = true
		for _, file := range pkg.files {
			for _, imported := range file.Imports {
				target := strings.Trim(imported.Path.Value, "\"")
				if _, ok := parsed[target]; ok {
					if err := check(target); err != nil {
						return err
					}
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		config := types.Config{Importer: importer}
		if source.GOARCH != "" {
			config.Sizes = types.SizesFor("gc", source.GOARCH)
		}
		version := source.GoVersion
		if pkg.typeOnly && source.ToolchainVersion != "" {
			version = source.ToolchainVersion
		}
		if version != "" {
			config.GoVersion = "go" + strings.TrimPrefix(version, "go")
		}
		typesPkg, err := config.Check(pkg.importPath, fset, pkg.files, pkg.info)
		if err != nil {
			return fmt.Errorf("rooted census type-check %s (language %q): %w", pkg.importPath, config.GoVersion, err)
		}
		pkg.typesPkg = typesPkg
		done[importPath] = true
		delete(visiting, importPath)
		return nil
	}
	for importPath := range parsed {
		if err := check(importPath); err != nil {
			return nil, nil, err
		}
	}
	return parsed, fset, nil
}

type rootedCensusImporter struct {
	packages map[string]*rootedCensusParsedPackage
}

func (i rootedCensusImporter) Import(path string) (*types.Package, error) {
	if path == "unsafe" {
		return types.Unsafe, nil
	}
	pkg, ok := i.packages[path]
	if !ok || pkg.typesPkg == nil {
		return nil, fmt.Errorf("import %q is outside the retained rooted census closure", path)
	}
	return pkg.typesPkg, nil
}

type rootedCensusBuilder struct {
	source       RootedCensusSource
	fset         *token.FileSet
	packages     map[string]*rootedCensusParsedPackage
	units        map[*types.Func]rootedproof.UnitID
	roots        []RootedCensusRootFacts
	unitsOut     []RootedCensusUnitFacts
	rootLiterals map[string]bool
	proof        []rootedproof.ProofStep
	summaries    map[string]rootedproof.CensusSummaryDescriptor
	summaryProof []rootedproof.ProofStep
	symbolUnits  map[string]rootedproof.UnitID
	rootUnits    map[string]rootedproof.UnitID
	siteFacts    map[string]RootedCensusUnitFacts
	stdlibFacts  map[string]RootedCensusUnitFacts
	stdlibProofs map[string][]rootedproof.ProofStep
}

func (b *rootedCensusBuilder) build() error {
	paths := make([]string, 0, len(b.packages))
	for importPath := range b.packages {
		paths = append(paths, importPath)
	}
	sort.Strings(paths)
	for _, importPath := range paths {
		pkg := b.packages[importPath]
		if pkg.typeOnly {
			continue
		}
		for _, file := range pkg.files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				obj, _ := pkg.info.Defs[fn.Name].(*types.Func)
				if obj == nil {
					continue
				}
				unit, err := b.unitForFunc(pkg, file, fn)
				if err != nil {
					return err
				}
				b.units[obj] = unit
				if symbol, ok := rootedSymbolForFunc(obj); ok {
					b.symbolUnits[rootedCensusSymbolKey(symbol)] = unit
				}
				receiver := ""
				if fn.Recv != nil && len(fn.Recv.List) > 0 {
					receiver = strings.TrimPrefix(operationReceiverName(fn.Recv.List[0].Type), "*")
				}
				start, end := b.span(fn.Pos(), fn.End())
				b.rootUnits[rootedCensusRootMatch(pkg.importPath, receiver, fn.Name.Name, unit.File.Path, unit.File.Digest, start, end)] = unit
			}
		}
	}
	b.buildTypeOnlyTargets(paths)
	if err := b.buildRoots(); err != nil {
		return err
	}
	facts := map[string]RootedCensusUnitFacts{}
	proofs := map[string][]rootedproof.ProofStep{}
	var ordered []string
	for _, importPath := range paths {
		pkg := b.packages[importPath]
		if pkg.typeOnly {
			continue
		}
		for _, file := range pkg.files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				obj, _ := pkg.info.Defs[fn.Name].(*types.Func)
				unit, ok := b.units[obj]
				if !ok {
					continue
				}
				key := rootedCensusUnitKey(unit)
				summaryKey := censusSummaryCodeKey(unit.File, unit.Declaration.Span, unit.Declaration.Symbol)
				if summary, summarized := b.summaries[summaryKey]; summarized {
					marker := []rootedproof.EventRow{{
						Kind:        rootedproof.EventUnsupportedTransfer,
						Unsupported: &rootedproof.UnsupportedEvent{Reason: rootedproof.UnsupportedUnknownGuard},
					}}
					facts[key] = RootedCensusUnitFacts{Unit: unit, Events: rootedCensusIndexed(marker), Summarized: true}
					proofs[key] = []rootedproof.ProofStep{{
						Kind: rootedproof.ProofSummary,
						Summary: &rootedproof.SummaryStep{
							Rule: rootedproof.SummaryExactCode, SummaryDigest: summary.Digest,
							Code: summary.Code, Effects: summary.Effects,
						},
					}}
					ordered = append(ordered, key)
					continue
				}
				events, proof, err := b.functionEvents(pkg, file, fn, unit)
				if err != nil {
					return err
				}
				facts[key] = RootedCensusUnitFacts{Unit: unit, Events: events}
				proofs[key] = proof
				ordered = append(ordered, key)
			}
		}
	}
	stdKeys := make([]string, 0, len(b.stdlibFacts))
	for key := range b.stdlibFacts {
		stdKeys = append(stdKeys, key)
	}
	sort.Strings(stdKeys)
	for _, key := range stdKeys {
		if _, exists := facts[key]; exists {
			continue
		}
		facts[key] = b.stdlibFacts[key]
		if proof, ok := b.stdlibProofs[key]; ok {
			proofs[key] = proof
		}
		ordered = append(ordered, key)
	}
	siteKeys := make([]string, 0, len(b.siteFacts))
	for key := range b.siteFacts {
		siteKeys = append(siteKeys, key)
	}
	sort.Strings(siteKeys)
	for _, key := range siteKeys {
		if _, exists := facts[key]; exists {
			continue
		}
		facts[key] = b.siteFacts[key]
		ordered = append(ordered, key)
	}
	reachable := b.obligationReachableUnits(facts)
	if reachable == nil {
		reachable = b.forwardReachableUnits(facts)
	}
	for _, key := range ordered {
		if !reachable[key] {
			continue
		}
		b.unitsOut = append(b.unitsOut, facts[key])
		b.proof = append(b.proof, proofs[key]...)
	}
	return nil
}

// reachableUnits keeps only the fact buckets reachable from the admitted
// roots. The statement still signs every obligation it names; unreachable
// package bodies are not obligations and would otherwise dominate the
// bounded certificate.
func (b *rootedCensusBuilder) forwardReachableUnits(facts map[string]RootedCensusUnitFacts) map[string]bool {
	reachable := map[string]bool{}
	var addSymbol func(rootedproof.SymbolRef)
	var addUnit func(rootedproof.UnitID)
	var addValue func(rootedproof.ValueRef)
	var add func(string)
	add = func(key string) {
		if _, ok := facts[key]; !ok {
			return
		}
		if reachable[key] {
			return
		}
		reachable[key] = true
		if facts[key].Summarized {
			summaryKey := censusSummaryCodeKey(facts[key].Unit.File, facts[key].Unit.Declaration.Span, facts[key].Unit.Declaration.Symbol)
			if summary, ok := b.summaries[summaryKey]; ok {
				for _, callback := range summary.Effects.Callbacks {
					addUnit(callback)
				}
				for _, entry := range summary.Effects.SubjectEntries {
					addUnit(entry)
				}
				for _, ret := range summary.Effects.Returns {
					addValue(ret)
				}
				for _, write := range summary.Effects.Writes {
					addUnit(write.Site)
					addValue(write.Value)
				}
				for _, escape := range summary.Effects.Escapes {
					addValue(escape)
				}
			}
		}
		for _, event := range facts[key].Events {
			if event.Call != nil {
				addSymbol(event.Call.Callee)
				addUnit(event.Call.ReturnTo)
			}
			if event.Dispatch != nil {
				for _, target := range event.Dispatch.Targets {
					addSymbol(target)
				}
			}
			if event.Callable != nil {
				addSymbol(event.Callable.Target)
			}
			if event.Callback != nil {
				addUnit(event.Callback.Registration)
				addUnit(event.Callback.Target)
			}
			if event.Schedule != nil {
				addUnit(event.Schedule.Call)
			}
			if event.Successor != nil {
				addUnit(event.Successor.To)
			}
		}
	}
	addSymbol = func(symbol rootedproof.SymbolRef) {
		if unit, ok := b.symbolUnits[rootedCensusSymbolKey(symbol)]; ok {
			add(rootedCensusUnitKey(unit))
		}
	}
	addUnit = func(unit rootedproof.UnitID) {
		add(rootedCensusUnitKey(unit))
	}
	addValue = func(value rootedproof.ValueRef) {
		addUnit(value.Unit)
	}
	for _, root := range b.roots {
		key := rootedCensusRootMatch(root.Root.Package, root.Root.Receiver, root.Root.Symbol,
			root.Root.File.Path, root.Root.File.Digest, int(root.Root.DeclarationSpan.Start), int(root.Root.DeclarationSpan.End))
		if unit, ok := b.rootUnits[key]; ok {
			add(rootedCensusUnitKey(unit))
		}
		for _, event := range root.Events {
			if event.Call != nil {
				addSymbol(event.Call.Callee)
				addUnit(event.Call.ReturnTo)
			}
			if event.Callback != nil {
				addUnit(event.Callback.Registration)
				addUnit(event.Callback.Target)
			}
		}
	}
	return reachable
}

// obligationReachableUnits keeps the facts needed for the admitted obligation
// frontier: every root, every path backwards from the selected operation or
// launcher target, and the bodies of functions on those paths. A call target
// outside that slice is not invented; the checker must keep the affected
// branch open. It returns nil when no admitted target has a matching unit, so
// the caller can fall back to the conservative forward closure.
func (b *rootedCensusBuilder) obligationReachableUnits(facts map[string]RootedCensusUnitFacts) map[string]bool {
	var targets []rootedproof.UnitID
	for _, selector := range b.source.OperationSelectors {
		if unit, ok := b.symbolUnits[rootedCensusSymbolKey(rootedproof.SymbolRef{
			Package: selector.Package, Receiver: selector.Receiver,
			Pointer: selector.Pointer, Member: selector.Member,
		})]; ok {
			targets = append(targets, unit)
		}
	}
	for _, row := range b.source.LauncherCatalogue {
		if unit, ok := b.symbolUnits[rootedCensusSymbolKey(rootedproof.SymbolRef{
			Package: row.Package, Receiver: row.Receiver,
			Pointer: row.Pointer, Member: row.Member,
		})]; ok {
			targets = append(targets, unit)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	sitesByOwner := map[string][]string{}
	reverse := map[string]map[string]bool{}
	addReverse := func(target, caller string) {
		if reverse[target] == nil {
			reverse[target] = map[string]bool{}
		}
		reverse[target][caller] = true
	}
	for key, fact := range facts {
		caller := rootedCensusOwnerKey(fact.Unit)
		for _, target := range b.obligationEventTargets(fact, true) {
			addReverse(rootedCensusUnitKey(target), caller)
		}
		if fact.Summarized {
			for _, target := range b.summaryEffectTargets(fact) {
				addReverse(rootedCensusUnitKey(target), caller)
			}
		}
		if fact.Unit.Kind == rootedproof.UnitSite {
			sitesByOwner[caller] = append(sitesByOwner[caller], key)
		}
	}
	seen := map[string]bool{}
	var queue []string
	include := func(key string) {
		if _, ok := facts[key]; !ok || seen[key] {
			return
		}
		seen[key] = true
		queue = append(queue, key)
	}
	for _, target := range targets {
		include(rootedCensusUnitKey(target))
	}
	for _, root := range b.roots {
		key := rootedCensusRootMatch(root.Root.Package, root.Root.Receiver, root.Root.Symbol,
			root.Root.File.Path, root.Root.File.Digest, int(root.Root.DeclarationSpan.Start), int(root.Root.DeclarationSpan.End))
		if unit, ok := b.rootUnits[key]; ok {
			include(rootedCensusUnitKey(unit))
		}
		for _, event := range root.Events {
			for _, target := range b.obligationEventTargets(RootedCensusUnitFacts{Events: []rootedproof.EventRow{event}}, false) {
				include(rootedCensusUnitKey(target))
			}
		}
	}
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		fact := facts[key]
		owner := rootedCensusOwnerKey(fact.Unit)
		if owner != key {
			include(owner)
		}
		if fact.Unit.Kind == rootedproof.UnitFunction {
			for _, site := range sitesByOwner[key] {
				include(site)
			}
		}
		for _, target := range b.obligationEventTargets(fact, true) {
			targetKey := rootedCensusUnitKey(target)
			if targetFact, ok := facts[targetKey]; ok && targetFact.Summarized {
				include(targetKey)
			}
		}
		if fact.Summarized {
			for _, target := range b.summaryEffectTargets(fact) {
				include(rootedCensusUnitKey(target))
			}
		}
		for caller := range reverse[key] {
			include(caller)
		}
	}
	return seen
}

func rootedCensusOwnerKey(unit rootedproof.UnitID) string {
	if unit.Kind != rootedproof.UnitSite {
		return rootedCensusUnitKey(unit)
	}
	unit.Kind = rootedproof.UnitFunction
	unit.SiteSpan = nil
	unit.CallKind = rootedproof.CallKindNone
	return rootedCensusUnitKey(unit)
}

func (b *rootedCensusBuilder) obligationEventTargets(fact RootedCensusUnitFacts, includeReturnTo bool) []rootedproof.UnitID {
	var out []rootedproof.UnitID
	addSymbol := func(symbol rootedproof.SymbolRef) {
		if unit, ok := b.symbolUnits[rootedCensusSymbolKey(symbol)]; ok {
			out = append(out, unit)
		}
	}
	for _, event := range fact.Events {
		if event.Call != nil {
			addSymbol(event.Call.Callee)
			if includeReturnTo {
				out = append(out, event.Call.ReturnTo)
			}
		}
		if event.Dispatch != nil {
			for _, target := range event.Dispatch.Targets {
				addSymbol(target)
			}
		}
		if event.Callable != nil {
			addSymbol(event.Callable.Target)
		}
		if event.Callback != nil {
			out = append(out, event.Callback.Registration, event.Callback.Target)
		}
		if event.Schedule != nil {
			out = append(out, event.Schedule.Call)
		}
		if event.Successor != nil {
			out = append(out, event.Successor.To)
		}
	}
	return out
}

func (b *rootedCensusBuilder) summaryEffectTargets(fact RootedCensusUnitFacts) []rootedproof.UnitID {
	summaryKey := censusSummaryCodeKey(fact.Unit.File, fact.Unit.Declaration.Span, fact.Unit.Declaration.Symbol)
	summary, ok := b.summaries[summaryKey]
	if !ok {
		return nil
	}
	var out []rootedproof.UnitID
	out = append(out, summary.Effects.Callbacks...)
	out = append(out, summary.Effects.SubjectEntries...)
	for _, ret := range summary.Effects.Returns {
		out = append(out, ret.Unit)
	}
	for _, write := range summary.Effects.Writes {
		out = append(out, write.Site, write.Value.Unit)
	}
	for _, escape := range summary.Effects.Escapes {
		out = append(out, escape.Unit)
	}
	return out
}

func rootedCensusSymbolKey(symbol rootedproof.SymbolRef) string {
	return symbol.Package + "\x00" + symbol.Receiver + "\x00" + fmt.Sprint(symbol.Pointer) + "\x00" + symbol.Member
}

func rootedCensusRootMatch(pkg, receiver, symbol, filePath, fileDigest string, start, end int) string {
	return pkg + "\x00" + receiver + "\x00" + symbol + "\x00" + filePath + "\x00" + fileDigest + "\x00" + fmt.Sprint(start) + "\x00" + fmt.Sprint(end)
}

func (b *rootedCensusBuilder) unitForFunc(pkg *rootedCensusParsedPackage, file *ast.File, fn *ast.FuncDecl) (rootedproof.UnitID, error) {
	fileBinding := pkg.filesByAST[file]
	start, end := b.span(fn.Pos(), fn.End())
	receiver := ""
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		receiver = strings.TrimPrefix(operationReceiverName(fn.Recv.List[0].Type), "*")
	}
	return rootedproof.UnitID{
		Kind:    rootedproof.UnitFunction,
		Package: pkg.importPath,
		Owner:   pkg.owner,
		File:    rootedproof.SelectedFileBinding{Path: fileBinding.Path, Digest: fileBinding.Digest},
		Declaration: rootedproof.DeclarationRef{
			Symbol: fn.Name.Name, Span: rootedproof.ByteSpan{Start: start, End: end},
		},
		Receiver: receiver,
		CallKind: rootedproof.CallKindNone,
	}, nil
}

func (b *rootedCensusBuilder) span(start, end token.Pos) (int, int) {
	return b.fset.PositionFor(start, false).Offset, b.fset.PositionFor(end, false).Offset
}

func rootedCensusTargetSymbols(source RootedCensusSource) map[string]bool {
	out := map[string]bool{}
	for _, selector := range source.OperationSelectors {
		out[rootedCensusSymbolKey(rootedproof.SymbolRef{
			Package: selector.Package, Receiver: selector.Receiver,
			Pointer: selector.Pointer, Member: selector.Member,
		})] = true
	}
	for _, row := range source.LauncherCatalogue {
		out[rootedCensusSymbolKey(rootedproof.SymbolRef{
			Package: row.Package, Receiver: row.Receiver,
			Pointer: row.Pointer, Member: row.Member,
		})] = true
	}
	return out
}

// buildTypeOnlyTargets gives a selected stdlib launcher/operation target an
// explicit unknown fact. The body is not signed; the checker must keep the
// route open. Without this entry the target has no unit and the whole
// obligation falls back to the forward closure.
func (b *rootedCensusBuilder) buildTypeOnlyTargets(paths []string) {
	targets := rootedCensusTargetSymbols(b.source)
	if len(targets) == 0 {
		return
	}
	for _, importPath := range paths {
		pkg := b.packages[importPath]
		if !pkg.typeOnly {
			continue
		}
		for _, file := range pkg.files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				obj, _ := pkg.info.Defs[fn.Name].(*types.Func)
				if obj == nil {
					continue
				}
				symbol, ok := rootedSymbolForFunc(obj)
				if !ok || !targets[rootedCensusSymbolKey(symbol)] {
					continue
				}
				unit, err := b.unitForFunc(pkg, file, fn)
				if err != nil {
					continue
				}
				key := rootedCensusUnitKey(unit)
				b.symbolUnits[rootedCensusSymbolKey(symbol)] = unit
				summaryKey := censusSummaryCodeKey(unit.File, unit.Declaration.Span, unit.Declaration.Symbol)
				if summary, ok := b.summaries[summaryKey]; ok {
					b.stdlibFacts[key] = RootedCensusUnitFacts{
						Unit: unit, Summarized: true,
						Events: rootedCensusIndexed([]rootedproof.EventRow{{
							Kind:        rootedproof.EventUnsupportedTransfer,
							Unsupported: &rootedproof.UnsupportedEvent{Reason: rootedproof.UnsupportedUnknownGuard},
						}}),
					}
					b.stdlibProofs[key] = []rootedproof.ProofStep{{
						Kind: rootedproof.ProofSummary,
						Summary: &rootedproof.SummaryStep{
							Rule: rootedproof.SummaryExactCode, SummaryDigest: summary.Digest,
							Code: summary.Code, Effects: summary.Effects,
						},
					}}
				} else {
					b.stdlibFacts[key] = RootedCensusUnitFacts{
						Unit: unit,
						Events: rootedCensusIndexed([]rootedproof.EventRow{{
							Kind:        rootedproof.EventUnsupportedTransfer,
							Unsupported: &rootedproof.UnsupportedEvent{Reason: rootedproof.UnsupportedUnknownGuard},
						}}),
					}
				}
			}
		}
	}
}

func (b *rootedCensusBuilder) buildRoots() error {
	for _, pkg := range b.sortedPackages() {
		if pkg.typeOnly {
			continue
		}
		for _, file := range pkg.files {
			for _, decl := range file.Decls {
				switch node := decl.(type) {
				case *ast.FuncDecl:
					if node.Body == nil {
						continue
					}
					kind, ok := b.rootKindForFunc(pkg, node)
					if !ok {
						continue
					}
					root, err := b.rootForFunc(pkg, file, node, kind)
					if err != nil {
						return err
					}
					b.roots = append(b.roots, RootedCensusRootFacts{Root: root, Events: []rootedproof.EventRow{}})
				case *ast.GenDecl:
					if node.Tok != token.VAR {
						continue
					}
					for _, spec := range node.Specs {
						valueSpec, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						root, events, literals, err := b.rootForVar(pkg, file, node, valueSpec)
						if err != nil {
							return err
						}
						if root == nil {
							continue
						}
						b.roots = append(b.roots, RootedCensusRootFacts{Root: *root, Events: rootedCensusIndexed(events)})
						for value, truth := range literals {
							b.rootLiterals[value] = truth
						}
					}
				}
			}
		}
	}
	return nil
}

func (b *rootedCensusBuilder) sortedPackages() []*rootedCensusParsedPackage {
	paths := make([]string, 0, len(b.packages))
	for importPath := range b.packages {
		paths = append(paths, importPath)
	}
	sort.Strings(paths)
	out := make([]*rootedCensusParsedPackage, 0, len(paths))
	for _, path := range paths {
		out = append(out, b.packages[path])
	}
	return out
}

func (b *rootedCensusBuilder) rootKindForFunc(pkg *rootedCensusParsedPackage, fn *ast.FuncDecl) (rootedproof.RootEntryKind, bool) {
	if fn.Recv == nil && fn.Name.Name == "init" {
		return rootedproof.RootInitializer, true
	}
	if pkg.importPath != b.source.RootImportPath {
		return "", false
	}
	if b.source.RootKind == rootedproof.BuildRootReleaseMain {
		return rootedproof.RootEntry, fn.Recv == nil && fn.Name.Name == "main"
	}
	return rootedproof.RootAPI, fn.Name.IsExported()
}

func (b *rootedCensusBuilder) rootForFunc(pkg *rootedCensusParsedPackage, file *ast.File, fn *ast.FuncDecl, kind rootedproof.RootEntryKind) (rootedproof.RootIdentity, error) {
	fileBinding := pkg.filesByAST[file]
	start, end := b.span(fn.Pos(), fn.End())
	receiver := ""
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		receiver = strings.TrimPrefix(operationReceiverName(fn.Recv.List[0].Type), "*")
	}
	entrypoint := ""
	if kind == rootedproof.RootEntry {
		entrypoint = b.source.Entrypoint
	}
	return rootedproof.RootIdentity{
		Kind: kind, Package: pkg.importPath, Symbol: fn.Name.Name, Receiver: receiver,
		Entrypoint:      entrypoint,
		File:            rootedproof.SelectedFileBinding{Path: fileBinding.Path, Digest: fileBinding.Digest},
		DeclarationSpan: rootedproof.ByteSpan{Start: start, End: end},
	}, nil
}

func (b *rootedCensusBuilder) rootForVar(pkg *rootedCensusParsedPackage, file *ast.File, decl *ast.GenDecl, spec *ast.ValueSpec) (*rootedproof.RootIdentity, []rootedproof.EventRow, map[string]bool, error) {
	target, hasTarget := b.packageValueTarget(pkg)
	fileBinding := pkg.filesByAST[file]
	start, end := b.span(spec.Pos(), spec.End())
	names := make([]string, 0, len(spec.Names))
	for _, name := range spec.Names {
		names = append(names, name.Name)
	}
	if len(names) == 0 {
		return nil, nil, nil, nil
	}
	root := rootedproof.RootIdentity{
		Kind: rootedproof.RootInitializer, Package: pkg.importPath,
		Symbol:          names[0],
		File:            rootedproof.SelectedFileBinding{Path: fileBinding.Path, Digest: fileBinding.Digest},
		DeclarationSpan: rootedproof.ByteSpan{Start: start, End: end},
	}
	transfers := []rootedproof.ValueTransfer{}
	literals := map[string]bool{}
	if hasTarget && len(spec.Values) > 0 {
		tuple := len(spec.Values) == 1 && len(spec.Names) > 1
		for i, name := range spec.Names {
			if i >= len(spec.Values) && !tuple {
				continue
			}
			symbol := "pkg_" + name.Name
			if obj, ok := pkg.info.Defs[name].(*types.Var); ok {
				symbol = b.valueSymbol(obj)
			}
			value := rootedproof.ValueRef{Unit: target, Symbol: symbol}
			var literal bool
			ok := false
			if i < len(spec.Values) {
				literal, ok = b.rootBoolLiteral(pkg, spec.Values[i])
			}
			source := rootedproof.ValueSource{Kind: rootedproof.ValueSourceUnknown}
			if ok && !tuple {
				source = rootedproof.ValueSource{
					Kind:    rootedproof.ValueSourceLiteral,
					Literal: &rootedproof.TypedValue{Kind: rootedproof.TypedValueBoolean, Boolean: &literal},
				}
				literals[rootedproofValueKey(value)] = literal
			}
			transfers = append(transfers, rootedproof.ValueTransfer{Target: value, Source: source})
		}
	}
	events := []rootedproof.EventRow{{
		Kind: rootedproof.EventRootInitializer,
		Root: &rootedproof.RootEvent{Root: root, Initialization: transfers},
	}}
	if hasTarget {
		for _, value := range spec.Values {
			events = append(events, b.rootCallEvents(pkg, value, target)...)
		}
	} else if len(spec.Values) > 0 {
		// Without a declared function there is no signed unit to name as a
		// call continuation. Keep the initializer obligation open rather than
		// signing an empty fact that the kernel could read as zero.
		events = append(events, rootedproof.EventRow{
			Kind:        rootedproof.EventUnsupportedTransfer,
			Unsupported: &rootedproof.UnsupportedEvent{Reason: rootedproof.UnsupportedUnknownGuard},
		})
	}
	return &root, events, literals, nil
}

func (b *rootedCensusBuilder) rootCallEvents(pkg *rootedCensusParsedPackage, expr ast.Expr, returnTo rootedproof.UnitID) []rootedproof.EventRow {
	var events []rootedproof.EventRow
	var scan func(ast.Node, bool)
	scan = func(node ast.Node, guarded bool) {
		if node == nil {
			return
		}
		ast.Inspect(node, func(n ast.Node) bool {
			switch typed := n.(type) {
			case *ast.FuncLit:
				// A function literal body is not executed by the initializer.
				// Its calls are not root calls; keep the closure open until
				// callable units exist.
				events = append(events, rootedproof.EventRow{
					Kind:        rootedproof.EventUnsupportedTransfer,
					Unsupported: &rootedproof.UnsupportedEvent{Reason: rootedproof.UnsupportedUnresolvedCallback},
				})
				return false
			case *ast.BinaryExpr:
				if typed.Op == token.LAND || typed.Op == token.LOR {
					// An initializer's left operand is always evaluated; the
					// right operand only when the left result does not decide
					// the expression.
					scan(typed.X, guarded)
					scan(typed.Y, true)
					return false
				}
			case *ast.CallExpr:
				emitted, descend := b.rootCallEvent(pkg, typed, returnTo, guarded)
				events = append(events, emitted...)
				return descend
			}
			return true
		})
	}
	scan(expr, false)
	return events
}

func (b *rootedCensusBuilder) rootCallEvent(pkg *rootedCensusParsedPackage, call *ast.CallExpr,
	returnTo rootedproof.UnitID, guarded bool,
) ([]rootedproof.EventRow, bool) {
	fun := operationCalleeExpr(call.Fun)
	if fun == nil {
		return nil, true
	}
	if value, ok := pkg.info.Types[fun]; ok && value.IsType() {
		return nil, true
	}
	obj := operationCalleeObject(pkg.info, fun)
	callee, ok := obj.(*types.Func)
	if !ok {
		return []rootedproof.EventRow{{
			Kind:        rootedproof.EventUnsupportedTransfer,
			Unsupported: &rootedproof.UnsupportedEvent{Reason: rootedproof.UnsupportedUnresolvedCallback},
		}}, false
	}
	symbol, ok := rootedSymbolForFunc(callee.Origin())
	if !ok {
		return []rootedproof.EventRow{{
			Kind:        rootedproof.EventUnsupportedTransfer,
			Unsupported: &rootedproof.UnsupportedEvent{Reason: rootedproof.UnsupportedDynamicDispatch},
		}}, false
	}
	kind := rootedproof.CallKindStatic
	if signature, ok := callee.Type().(*types.Signature); ok && signature.Recv() != nil {
		kind = rootedproof.CallKindMethod
	}
	if guarded {
		kind = rootedproof.CallKindUnknown
	}
	return []rootedproof.EventRow{{Kind: rootedproof.EventCall, Call: &rootedproof.CallEvent{
		Callee: symbol, ReturnTo: returnTo, Kind: kind,
		Arguments: []rootedproof.ValueRef{}, FormalSlots: []rootedproof.FormalSlot{},
	}}}, true
}

func (b *rootedCensusBuilder) packageValueTarget(pkg *rootedCensusParsedPackage) (rootedproof.UnitID, bool) {
	for _, file := range pkg.files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			obj, _ := pkg.info.Defs[fn.Name].(*types.Func)
			if unit, ok := b.units[obj]; ok {
				return unit, true
			}
		}
	}
	return rootedproof.UnitID{}, false
}

func boolLiteral(expr ast.Expr) (bool, bool) {
	ident, ok := expr.(*ast.Ident)
	if !ok {
		return false, false
	}
	switch ident.Name {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func (b *rootedCensusBuilder) selectedFiles() []rootedproof.SelectedFileBinding {
	var out []rootedproof.SelectedFileBinding
	seen := map[string]bool{}
	add := func(binding rootedproof.SelectedFileBinding) {
		if binding.Path == "" || binding.Digest == "" {
			return
		}
		key := binding.Path + "\x00" + binding.Digest
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, binding)
	}
	for _, root := range b.roots {
		add(root.Root.File)
	}
	for _, unit := range b.unitsOut {
		add(unit.Unit.File)
	}
	for _, summary := range b.summaries {
		add(summary.Code.File)
	}
	sort.Slice(out, func(i, j int) bool { return rootedproof.SelectedFileBindingLess(out[i], out[j]) })
	return out
}

func (b *rootedCensusBuilder) valueSymbol(obj *types.Var) string {
	if obj == nil {
		return ""
	}
	if obj.Pkg() != nil && obj.Parent() == obj.Pkg().Scope() {
		return "pkg_" + obj.Name()
	}
	offset := b.fset.PositionFor(obj.Pos(), false).Offset
	return fmt.Sprintf("local_%s_%d", obj.Name(), offset)
}

func (b *rootedCensusBuilder) rootBoolLiteral(pkg *rootedCensusParsedPackage, expr ast.Expr) (bool, bool) {
	ident, ok := expr.(*ast.Ident)
	if !ok {
		return false, false
	}
	if constant, ok := pkg.info.Uses[ident].(*types.Const); ok && constant.Pkg() == nil {
		switch constant.Name() {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func rootedproofValueKey(value rootedproof.ValueRef) string {
	return value.Unit.Package + "\x00" + value.Unit.Declaration.Symbol + "\x00" + value.Symbol
}

func (b *rootedCensusBuilder) functionEvents(pkg *rootedCensusParsedPackage, file *ast.File, fn *ast.FuncDecl, unit rootedproof.UnitID) ([]rootedproof.EventRow, []rootedproof.ProofStep, error) {
	emit := &rootedCensusEmitter{
		builder: b, pkg: pkg, file: file, fn: fn, fnUnit: unit,
		events: map[string][]rootedproof.EventRow{}, units: map[string]rootedproof.UnitID{},
		seenCalls: map[*ast.CallExpr]bool{},
	}
	rootKey := rootedCensusUnitKey(unit)
	emit.units[rootKey] = unit
	emit.parameterWrites(rootKey)
	if _, _, err := emit.block(fn.Body.List, rootKey, false); err != nil {
		return nil, nil, err
	}
	return emit.finish()
}

type rootedCensusEmitter struct {
	builder   *rootedCensusBuilder
	pkg       *rootedCensusParsedPackage
	file      *ast.File
	fn        *ast.FuncDecl
	fnUnit    rootedproof.UnitID
	events    map[string][]rootedproof.EventRow
	units     map[string]rootedproof.UnitID
	proof     []rootedproof.ProofStep
	seenCalls map[*ast.CallExpr]bool
	// guardDepth counts enclosing unmodeled guards. A call below such a guard
	// executes only on an unproved branch, so it is signed as a possible
	// invocation instead of an unconditional direct call.
	guardDepth int
	// hasGoto records a goto in the lowered function. A forward goto may
	// target a statement after a return or panic, so such statements are
	// lowered as possible rather than dropped.
	hasGoto bool
}

// rootedCensusFlow describes how a lowered statement affects fall-through.
type rootedCensusFlow struct {
	// terminates is set when every path that reaches the statement leaves the
	// enclosing block before its end.
	terminates bool
	// maySkip is set when some path leaves the enclosing block early, so the
	// following statements are not guaranteed to execute.
	maySkip bool
}

// block lowers a statement list and stops at an unconditional terminator.
// Statements after a conditional terminator, goto or possibly non-returning
// call remain lowerable but are signed as possible calls. tail reports that
// fall-through out of this block reaches further code, so a call that is not
// proved to return must keep the following route possible.
func (e *rootedCensusEmitter) block(statements []ast.Stmt, anchor string, tail bool) (rootedCensusFlow, string, error) {
	var flow rootedCensusFlow
	guarded := false
	current := anchor
	for i, statement := range statements {
		continuationMatters := i+1 < len(statements) || tail
		if guarded {
			e.guardDepth++
		}
		currentFlow, next, err := e.statement(statement, current, continuationMatters)
		if guarded {
			e.guardDepth--
		}
		if err != nil {
			return flow, current, err
		}
		if next != "" {
			current = next
		}
		if currentFlow.terminates {
			if !e.hasGoto {
				flow.terminates = true
				return flow, current, nil
			}
			// A goto elsewhere may target a later statement in this block, so
			// the remainder is guarded instead of dropped.
			flow.maySkip = true
			if continuationMatters && !guarded {
				e.unsupported(current, rootedproof.UnsupportedUnknownGuard)
				guarded = true
			}
			continue
		}
		if currentFlow.maySkip {
			flow.maySkip = true
			if continuationMatters && !guarded {
				// The remaining statements are reachable only on a surviving
				// path; keep every call possible until continuation is modeled.
				e.unsupported(current, rootedproof.UnsupportedUnknownGuard)
				guarded = true
			}
		}
	}
	return flow, current, nil
}

func (e *rootedCensusEmitter) statement(statement ast.Stmt, anchor string, tail bool) (rootedCensusFlow, string, error) {
	switch node := statement.(type) {
	case *ast.ExprStmt:
		blocking := e.expressionMayBlock(node.X)
		next, may := e.lowerExprCalls(node.X, anchor, "", blocking)
		if call, ok := operationUnparen(node.X).(*ast.CallExpr); ok && e.isPanicCall(call) {
			return rootedCensusFlow{terminates: true, maySkip: true}, next, nil
		}
		return rootedCensusFlow{maySkip: (may || blocking) && tail}, next, nil
	case *ast.SendStmt:
		steps := e.collectExpressions(node.Chan, node.Value)
		next, _ := e.lowerSteps(steps, anchor, "", e.expressionMayBlock(node.Chan) || e.expressionMayBlock(node.Value))
		// A channel send can block after both operands are evaluated.
		return rootedCensusFlow{maySkip: tail}, next, nil
	case *ast.GoStmt:
		next, may := e.scheduled(node.Call, rootedproof.ScheduleGo, anchor)
		return rootedCensusFlow{maySkip: may && tail}, next, nil
	case *ast.DeferStmt:
		next, may := e.scheduled(node.Call, rootedproof.ScheduleDefer, anchor)
		return rootedCensusFlow{maySkip: may && tail}, next, nil
	case *ast.AssignStmt:
		blocking := e.expressionMayBlock(node)
		next, may := e.lowerSteps(e.collectNodeCalls(node), anchor, "", blocking)
		if next == "" {
			next = anchor
		}
		e.assign(node, next)
		return rootedCensusFlow{maySkip: (may || blocking) && tail}, next, nil
	case *ast.DeclStmt:
		blocking := e.expressionMayBlock(node)
		next, may := e.lowerSteps(e.collectNodeCalls(node), anchor, "", blocking)
		if next == "" {
			next = anchor
		}
		e.declaration(node, next)
		return rootedCensusFlow{maySkip: (may || blocking) && tail}, next, nil
	case *ast.ReturnStmt:
		steps := e.collectNodeCalls(node)
		next, _ := e.lowerSteps(steps, anchor, "", e.expressionMayBlock(node))
		return rootedCensusFlow{terminates: true, maySkip: true}, next, nil
	case *ast.IfStmt:
		flow, _, err := e.ifStatement(node, anchor, tail)
		return flow, anchor, err
	case *ast.BlockStmt:
		flow, _, err := e.block(node.List, anchor, tail)
		return flow, anchor, err
	case *ast.LabeledStmt:
		return e.statement(node.Stmt, anchor, tail)
	case *ast.BranchStmt:
		if node.Tok == token.GOTO {
			e.hasGoto = true
			return rootedCensusFlow{maySkip: true}, anchor, nil
		}
	case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
		e.fallbackRegion(node, anchor)
		// A loop may not exit; a select may block. A switch only skips the
		// continuation when one of its arms terminates.
		switch typed := node.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.SelectStmt:
			return rootedCensusFlow{maySkip: true}, anchor, nil
		case *ast.SwitchStmt:
			return rootedCensusFlow{maySkip: e.containsTerminatingConstruct(typed) || e.regionMayNotComplete(typed)}, anchor, nil
		case *ast.TypeSwitchStmt:
			return rootedCensusFlow{maySkip: e.containsTerminatingConstruct(typed) || e.regionMayNotComplete(typed)}, anchor, nil
		}
	}
	return rootedCensusFlow{}, anchor, nil
}

func (e *rootedCensusEmitter) ifStatement(node *ast.IfStmt, anchor string, tail bool) (rootedCensusFlow, string, error) {
	_, branchKey := e.newSite(node.Pos(), node.End(), rootedproof.CallKindNone)
	current := anchor
	initMaySkip := false
	if node.Init != nil {
		// The branch is reached only if every init expression returns, so ask
		// for the raw fall-through risk regardless of the outer continuation.
		initFlow, initNext, err := e.statement(node.Init, current, true)
		if err != nil {
			return rootedCensusFlow{}, "", err
		}
		if initFlow.terminates {
			return rootedCensusFlow{terminates: true, maySkip: true}, anchor, nil
		}
		initMaySkip = initFlow.maySkip
		if initNext != "" {
			current = initNext
		}
	}
	// The condition is evaluated before the branch decision. A call in the
	// condition can fail to return, so the branch is reached only possibly.
	condMaySkip := e.expressionMayBlock(node.Cond)
	_, condMay := e.lowerExprCalls(node.Cond, current, branchKey, condMaySkip)
	condMaySkip = condMaySkip || condMay
	predicate := e.predicate(node.Cond)
	// A comparison, call, non-boolean or selector-field predicate has no
	// exact signed boolean. Both arms then execute on an unproved guard, so
	// every call inside them is signed as possible and the guard is retained
	// as an explicit obligation. An init or condition that is not proved to
	// return likewise leaves the branch reachable only possibly.
	guarded := predicate == nil || initMaySkip || condMaySkip
	if guarded {
		e.unsupported(current, rootedproof.UnsupportedUnknownGuard)
	}
	thenEdge := rootedproof.EdgeUnconditional
	if predicate != nil {
		thenEdge = rootedproof.EdgeBranchTrue
	}
	thenUnit, thenKey := e.newSite(node.Body.Pos(), node.Body.End(), rootedproof.CallKindNone)
	e.addSuccessor(branchKey, thenEdge, predicate, thenUnit)
	if predicate != nil {
		e.maybeCutDecision(branchKey, thenUnit, thenEdge, predicate)
	}
	if guarded {
		e.guardDepth++
	}
	thenFlow, _, err := e.block(node.Body.List, thenKey, tail)
	if guarded {
		e.guardDepth--
	}
	if err != nil {
		return rootedCensusFlow{}, "", err
	}
	if node.Else == nil {
		return rootedCensusFlow{
			maySkip: thenFlow.maySkip || thenFlow.terminates || initMaySkip || condMaySkip,
		}, anchor, nil
	}
	elseEdge := rootedproof.EdgeUnconditional
	if predicate != nil {
		elseEdge = rootedproof.EdgeBranchFalse
	}
	elseUnit, elseKey := e.newSite(node.Else.Pos(), node.Else.End(), rootedproof.CallKindNone)
	e.addSuccessor(branchKey, elseEdge, predicate, elseUnit)
	if predicate != nil {
		e.maybeCutDecision(branchKey, elseUnit, elseEdge, predicate)
	}
	var elseFlow rootedCensusFlow
	switch elseNode := node.Else.(type) {
	case *ast.BlockStmt:
		if guarded {
			e.guardDepth++
		}
		elseFlow, _, err = e.block(elseNode.List, elseKey, tail)
		if guarded {
			e.guardDepth--
		}
		if err != nil {
			return rootedCensusFlow{}, "", err
		}
	case *ast.IfStmt:
		if guarded {
			e.guardDepth++
		}
		elseFlow, _, err = e.ifStatement(elseNode, elseKey, tail)
		if guarded {
			e.guardDepth--
		}
		if err != nil {
			return rootedCensusFlow{}, "", err
		}
	}
	return rootedCensusFlow{
		terminates: thenFlow.terminates && elseFlow.terminates,
		maySkip: thenFlow.maySkip || elseFlow.maySkip ||
			thenFlow.terminates || elseFlow.terminates ||
			initMaySkip || condMaySkip,
	}, anchor, nil
}

// isPanicCall reports whether call invokes the predeclared panic builtin.
// A panic at statement position terminates the enclosing block.
func (e *rootedCensusEmitter) isPanicCall(call *ast.CallExpr) bool {
	fun := operationCalleeExpr(call.Fun)
	builtin, ok := operationCalleeObject(e.pkg.info, fun).(*types.Builtin)
	return ok && builtin.Name() == "panic"
}

// containsTerminatingConstruct reports whether a loop/switch body contains a
// return, goto or statement-position panic. Function literals are skipped
// because their returns and gotos do not affect the enclosing function.
func (e *rootedCensusEmitter) containsTerminatingConstruct(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		switch typed := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			found = true
			return false
		case *ast.BranchStmt:
			if typed.Tok == token.GOTO {
				found = true
				return false
			}
		case *ast.ExprStmt:
			if call, ok := operationUnparen(typed.X).(*ast.CallExpr); ok && e.isPanicCall(call) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// rootedCensusEvalStep is one call or function-literal evaluation in Go
// evaluation order. A nil call is an unexecuted function literal that must
// remain an explicit unresolved-callback obligation.
type rootedCensusEvalStep struct {
	call        *ast.CallExpr
	literal     bool
	conditional bool
}

// rootedCensusResolvedCall is one evaluated call. A resolved static or method
// call has an exact site; every other callee form stays an explicit marker.
type rootedCensusResolvedCall struct {
	call    *ast.CallExpr
	site    rootedproof.UnitID
	key     string
	symbol  rootedproof.SymbolRef
	kind    rootedproof.CallKind
	marker  rootedproof.UnsupportedReason
	hasMark bool
	hasSite bool
}

func (e *rootedCensusEmitter) collectNodeCalls(node ast.Node) []rootedCensusEvalStep {
	var steps []rootedCensusEvalStep
	e.collectCalls(node, false, &steps)
	return steps
}

func (e *rootedCensusEmitter) collectExpressions(expressions ...ast.Expr) []rootedCensusEvalStep {
	var steps []rootedCensusEvalStep
	for _, expression := range expressions {
		e.collectCalls(expression, false, &steps)
	}
	return steps
}

// collectCalls returns every call in Go evaluation order. For a call it
// visits the callee expression, then the arguments, then the invocation. The
// right operand of &&/|| is conditional. Function-literal bodies are not
// executed here and become unresolved-callback obligations.
func (e *rootedCensusEmitter) collectCalls(node ast.Node, conditional bool, out *[]rootedCensusEvalStep) {
	if node == nil {
		return
	}
	switch typed := node.(type) {
	case *ast.FuncLit:
		*out = append(*out, rootedCensusEvalStep{literal: true})
		return
	case *ast.CallExpr:
		fun := operationCalleeExpr(typed.Fun)
		if _, literal := fun.(*ast.FuncLit); !literal {
			// Creating the invoked function literal has no effects of its own;
			// the outer step below records the unresolved callback once.
			e.collectCalls(typed.Fun, conditional, out)
		}
		for _, argument := range typed.Args {
			e.collectCalls(argument, conditional, out)
		}
		if fun != nil {
			if value, ok := e.pkg.info.Types[fun]; ok && value.IsType() {
				// A conversion evaluates its operand and is not a call.
				return
			}
		}
		*out = append(*out, rootedCensusEvalStep{call: typed, conditional: conditional})
		return
	case *ast.BinaryExpr:
		if typed.Op == token.LAND || typed.Op == token.LOR {
			e.collectCalls(typed.X, conditional, out)
			e.collectCalls(typed.Y, true, out)
			return
		}
	}
	ast.Inspect(node, func(child ast.Node) bool {
		if child == node {
			return true
		}
		e.collectCalls(child, conditional, out)
		return false
	})
}

func (e *rootedCensusEmitter) resolveCall(step rootedCensusEvalStep) rootedCensusResolvedCall {
	if step.call == nil {
		return rootedCensusResolvedCall{marker: rootedproof.UnsupportedUnresolvedCallback, hasMark: true}
	}
	call := step.call
	fun := operationCalleeExpr(call.Fun)
	if fun == nil {
		return rootedCensusResolvedCall{marker: rootedproof.UnsupportedDynamicDispatch, hasMark: true}
	}
	if value, ok := e.pkg.info.Types[fun]; ok && value.IsType() {
		return rootedCensusResolvedCall{}
	}
	if _, ok := fun.(*ast.FuncLit); ok {
		return rootedCensusResolvedCall{marker: rootedproof.UnsupportedUnresolvedCallback, hasMark: true}
	}
	obj := operationCalleeObject(e.pkg.info, fun)
	callee, ok := obj.(*types.Func)
	if !ok {
		return rootedCensusResolvedCall{marker: rootedproof.UnsupportedDynamicDispatch, hasMark: true}
	}
	if selector, ok := fun.(*ast.SelectorExpr); ok {
		if selection := e.pkg.info.Selections[selector]; selection != nil && operationIsInterface(selection.Recv()) {
			return rootedCensusResolvedCall{marker: rootedproof.UnsupportedDynamicDispatch, hasMark: true}
		}
	}
	callee = callee.Origin()
	symbol, ok := rootedSymbolForFunc(callee)
	if !ok {
		return rootedCensusResolvedCall{marker: rootedproof.UnsupportedDynamicDispatch, hasMark: true}
	}
	kind := rootedproof.CallKindStatic
	if signature, ok := callee.Type().(*types.Signature); ok && signature.Recv() != nil {
		kind = rootedproof.CallKindMethod
	}
	return rootedCensusResolvedCall{call: call, symbol: symbol, kind: kind, hasSite: true}
}

func (e *rootedCensusEmitter) continuationAt(pos token.Pos) (string, rootedproof.UnitID) {
	if pos <= 0 {
		pos = e.fn.End()
	}
	start := pos - 1
	if start <= 0 {
		start, pos = e.fn.Pos(), e.fn.Pos()+1
	}
	unit, key := e.newSite(start, pos, rootedproof.CallKindNone)
	return key, unit
}

func (e *rootedCensusEmitter) lowerExprCalls(node ast.Node, anchor, after string, forcePossible bool) (string, bool) {
	return e.lowerSteps(e.collectNodeCalls(node), anchor, after, forcePossible)
}

// lowerSteps lowers a complete evaluation sequence. The first invocation is
// incumbent on the caller's anchor; every later invocation is reached only
// through the preceding call's possible return edge. When after is empty, a
// continuation site is created for post-evaluation work and returned.
func (e *rootedCensusEmitter) lowerSteps(steps []rootedCensusEvalStep, anchor, after string, forcePossible bool) (string, bool) {
	var resolved []rootedCensusResolvedCall
	mayNotComplete := false
	possiblePrefix := forcePossible
	for _, step := range steps {
		if step.call == nil {
			resolved = append(resolved, rootedCensusResolvedCall{
				marker: rootedproof.UnsupportedUnresolvedCallback, hasMark: true,
			})
			if !step.literal {
				mayNotComplete = true
				possiblePrefix = true
			}
			continue
		}
		if e.seenCalls[step.call] {
			continue
		}
		e.seenCalls[step.call] = true
		call := step.call
		if fun := operationCalleeExpr(call.Fun); fun != nil {
			if value, ok := e.pkg.info.Types[fun]; ok && value.IsType() {
				continue
			}
		}
		item := e.resolveCall(step)
		if item.hasSite && (possiblePrefix || step.conditional || e.guardDepth > 0 || e.expressionMayBlock(call)) {
			item.kind = rootedproof.CallKindUnknown
		}
		if item.hasSite || item.hasMark {
			mayNotComplete = true
		}
		if item.hasMark {
			possiblePrefix = true
		}
		resolved = append(resolved, item)
	}
	firstSite, lastSite := -1, -1
	for i := range resolved {
		if !resolved[i].hasSite {
			continue
		}
		if firstSite < 0 {
			firstSite = i
		}
		lastSite = i
		resolved[i].site, resolved[i].key = e.newSite(
			resolved[i].call.Pos(), resolved[i].call.End(), resolved[i].kind)
	}
	if lastSite < 0 {
		for _, item := range resolved {
			if item.hasMark {
				e.unsupported(anchor, item.marker)
			}
		}
		if after != "" {
			if target, ok := e.units[after]; ok {
				e.addSuccessor(anchor, rootedproof.EdgeUnconditional, nil, target)
				return after, mayNotComplete
			}
		}
		return anchor, mayNotComplete
	}
	target := after
	if target == "" {
		target, _ = e.continuationAt(resolved[lastSite].call.End())
	}
	for i, item := range resolved {
		if item.hasMark {
			e.unsupported(anchor, item.marker)
		}
		if !item.hasSite {
			continue
		}
		returnTo := e.fnUnit
		if i < lastSite {
			for j := i + 1; j < len(resolved); j++ {
				if resolved[j].hasSite {
					returnTo = resolved[j].site
					break
				}
			}
		} else if unit, ok := e.units[target]; ok {
			returnTo = unit
		}
		e.events[item.key] = append(e.events[item.key], rootedproof.EventRow{Kind: rootedproof.EventCall, Call: &rootedproof.CallEvent{
			Callee: item.symbol, ReturnTo: returnTo, Kind: item.kind,
			Arguments: []rootedproof.ValueRef{}, FormalSlots: []rootedproof.FormalSlot{},
		}})
		if i == firstSite {
			// Only the first invocation hangs off the evaluation frontier.
			// Later invocations are reached through the preceding call's
			// possible return edge, so a predecessor that does not return
			// cannot leave a later site definitely reachable.
			e.addSuccessor(anchor, rootedproof.EdgeUnconditional, nil, item.site)
		}
	}
	return target, mayNotComplete
}

// scheduled lowers a go/defer invocation. Argument and callee evaluation is
// sequenced before the schedule point; the scheduled body is reached by the
// schedule edge, never by an ordinary return edge.
func (e *rootedCensusEmitter) scheduled(call *ast.CallExpr, mode rootedproof.ScheduleMode, anchor string) (string, bool) {
	var steps []rootedCensusEvalStep
	e.collectCalls(call, false, &steps)
	if len(steps) == 0 {
		return anchor, false
	}
	outer := steps[len(steps)-1]
	arguments := steps[:len(steps)-1]
	schedulePoint := anchor
	argumentMayNotComplete := false
	if len(arguments) > 0 {
		next, may := e.lowerSteps(arguments, anchor, "", false)
		if next != "" {
			schedulePoint = next
		}
		argumentMayNotComplete = may
	}
	if outer.call == nil {
		e.unsupported(schedulePoint, rootedproof.UnsupportedUnresolvedCallback)
		return schedulePoint, argumentMayNotComplete || e.expressionMayBlock(call)
	}
	if e.seenCalls[outer.call] {
		return schedulePoint, argumentMayNotComplete
	}
	e.seenCalls[outer.call] = true
	item := e.resolveCall(outer)
	if !item.hasSite {
		reason := item.marker
		if !item.hasMark {
			reason = rootedproof.UnsupportedUnresolvedCallback
		}
		e.unsupported(schedulePoint, reason)
		// The scheduled invocation itself does not block the source-side
		// fall-through; only its argument evaluation can.
		return schedulePoint, argumentMayNotComplete || e.expressionMayBlock(call)
	}
	kind := item.kind
	if mode == rootedproof.ScheduleDefer || e.guardDepth > 0 || outer.conditional ||
		argumentMayNotComplete || e.expressionMayBlock(call) {
		// A deferred body runs only if the surrounding function returns
		// normally. A guarded or blocked schedule is possible for the same
		// reason: argument evaluation may never reach the invocation.
		kind = rootedproof.CallKindUnknown
	}
	site, key := e.newSite(call.Pos(), call.End(), kind)
	e.events[key] = append(e.events[key], rootedproof.EventRow{Kind: rootedproof.EventCall, Call: &rootedproof.CallEvent{
		Callee: item.symbol, ReturnTo: e.fnUnit, Kind: kind,
		Arguments: []rootedproof.ValueRef{}, FormalSlots: []rootedproof.FormalSlot{},
	}})
	if mode == rootedproof.ScheduleGo {
		// Only the source-side launch is immediate; the goroutine body is a
		// separate schedule edge.
		e.addSuccessor(schedulePoint, rootedproof.EdgeUnconditional, nil, site)
	}
	e.addEvent(schedulePoint, rootedproof.EventRow{Kind: rootedproof.EventSchedule, Schedule: &rootedproof.ScheduleEvent{
		Mode: mode, Call: site, CapturedReads: []rootedproof.ValueRef{}, LaterReads: []rootedproof.ValueRef{},
	}})
	return schedulePoint, argumentMayNotComplete || e.expressionMayBlock(call)
}

// expressionMayBlock reports a receive operation that may never complete.
// Function literals are not executed by the enclosing expression.
func (e *rootedCensusEmitter) expressionMayBlock(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		switch typed := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.UnaryExpr:
			if typed.Op == token.ARROW {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// regionMayNotComplete reports an execution inside a switch region that can
// fail to reach the statement after the switch: a real call or a blocking
// receive. Function literal bodies are not executed here.
func (e *rootedCensusEmitter) regionMayNotComplete(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		switch typed := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			fun := operationCalleeExpr(typed.Fun)
			if fun != nil {
				if value, ok := e.pkg.info.Types[fun]; ok && value.IsType() {
					return true
				}
			}
			found = true
			return false
		case *ast.UnaryExpr:
			if typed.Op == token.ARROW {
				found = true
				return false
			}
		case *ast.SendStmt:
			// A channel send can block before the switch completes.
			found = true
			return false
		case *ast.ForStmt, *ast.RangeStmt, *ast.SelectStmt:
			// A nested loop or select may not exit; the switch then does not
			// fall through.
			found = true
			return false
		}
		return true
	})
	return found
}

// fallbackRegion lowers a loop/switch/select region whose selection and
// repetition are unmodeled. Every call in the region is possible, every
// assignment is an unknown write against its exact destination when one
// exists, and unnameable writes become an explicit unknown-writer obligation.
func (e *rootedCensusEmitter) fallbackRegion(node ast.Node, anchor string) {
	e.unsupported(anchor, rootedproof.UnsupportedUnknownGuard)
	e.guardDepth++
	_, _ = e.lowerSteps(e.collectNodeCalls(node), anchor, "", true)
	e.fallbackWrites(node, anchor)
	e.guardDepth--
}

func (e *rootedCensusEmitter) fallbackWrites(node ast.Node, anchor string) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch typed := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.AssignStmt:
			e.fallbackAssign(typed, anchor)
		case *ast.IncDecStmt:
			e.fallbackWriteExpr(typed.X, anchor)
		case *ast.DeclStmt:
			e.fallbackDeclaration(typed, anchor)
		case *ast.RangeStmt:
			if typed.Key != nil {
				e.fallbackWriteExpr(typed.Key, anchor)
			}
			if typed.Value != nil {
				e.fallbackWriteExpr(typed.Value, anchor)
			}
		case *ast.BranchStmt:
			if typed.Tok == token.GOTO {
				e.hasGoto = true
			}
		}
		return true
	})
}

func (e *rootedCensusEmitter) fallbackAssign(node *ast.AssignStmt, anchor string) {
	if len(node.Rhs) == 1 && len(node.Lhs) > 1 {
		for _, left := range node.Lhs {
			e.fallbackWriteExpr(left, anchor)
		}
		return
	}
	for i, left := range node.Lhs {
		if i >= len(node.Rhs) {
			continue
		}
		e.fallbackWriteExpr(left, anchor)
	}
}

func (e *rootedCensusEmitter) fallbackWriteExpr(expression ast.Expr, anchor string) {
	ident, ok := operationUnparen(expression).(*ast.Ident)
	if !ok {
		e.unsupported(anchor, rootedproof.UnsupportedUnknownWriter)
		return
	}
	e.fallbackWriteIdent(ident, anchor)
}

func (e *rootedCensusEmitter) fallbackWriteIdent(ident *ast.Ident, anchor string) {
	if ident == nil || ident.Name == "_" {
		return
	}
	target, ok := e.assignmentTarget(ident)
	if !ok {
		e.unsupported(anchor, rootedproof.UnsupportedUnknownWriter)
		return
	}
	e.addEvent(anchor, rootedproof.EventRow{Kind: rootedproof.EventWrite, Write: &rootedproof.WriteEvent{
		Target: target, Kind: rootedproof.WriteDirect,
		Value: rootedproof.ValueSource{Kind: rootedproof.ValueSourceUnknown},
	}})
}

func (e *rootedCensusEmitter) fallbackDeclaration(node *ast.DeclStmt, anchor string) {
	gen, ok := node.Decl.(*ast.GenDecl)
	if !ok || gen.Tok != token.VAR {
		return
	}
	for _, spec := range gen.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for _, name := range valueSpec.Names {
			e.fallbackWriteIdent(name, anchor)
		}
	}
}

func (e *rootedCensusEmitter) newSite(start, end token.Pos, kind rootedproof.CallKind) (rootedproof.UnitID, string) {
	startOffset, endOffset := e.builder.span(start, end)
	unit := rootedproof.UnitID{
		Kind: rootedproof.UnitSite, Package: e.pkg.importPath, Owner: e.pkg.owner,
		File:        e.fnUnit.File,
		Declaration: e.fnUnit.Declaration,
		SiteSpan:    &rootedproof.ByteSpan{Start: startOffset, End: endOffset},
		Receiver:    e.fnUnit.Receiver,
		CallKind:    kind,
	}
	key := rootedCensusUnitKey(unit)
	e.units[key] = unit
	if e.events[key] == nil {
		e.events[key] = []rootedproof.EventRow{}
	}
	return unit, key
}

func (e *rootedCensusEmitter) addSuccessor(anchor string, edge rootedproof.EdgeKind, predicate *rootedproof.ValueOperand, to rootedproof.UnitID) {
	successor := &rootedproof.SuccessorEvent{To: to, Edge: edge}
	if edge == rootedproof.EdgeBranchTrue || edge == rootedproof.EdgeBranchFalse {
		successor.Predicate = predicate
	}
	e.addEvent(anchor, rootedproof.EventRow{Kind: rootedproof.EventControlFlowSuccessor, Successor: successor})
}

func (e *rootedCensusEmitter) addEvent(anchor string, event rootedproof.EventRow) {
	e.events[anchor] = append(e.events[anchor], event)
}

func (e *rootedCensusEmitter) unsupported(anchor string, reason rootedproof.UnsupportedReason) {
	e.addEvent(anchor, rootedproof.EventRow{Kind: rootedproof.EventUnsupportedTransfer, Unsupported: &rootedproof.UnsupportedEvent{Reason: reason}})
}

func (e *rootedCensusEmitter) predicate(expr ast.Expr) *rootedproof.ValueOperand {
	var obj *types.Var
	switch typed := expr.(type) {
	case *ast.Ident:
		obj, _ = e.pkg.info.Uses[typed].(*types.Var)
	case *ast.SelectorExpr:
		obj, _ = e.pkg.info.Uses[typed.Sel].(*types.Var)
		if obj != nil && obj.IsField() {
			// v1 has no object identity or exact field transfer. A struct
			// selector must stay an unmodeled guard; treating it as a plain
			// boolean value would zero-default a read the producer never
			// signed.
			return nil
		}
	}
	if obj == nil {
		return nil
	}
	basic, ok := obj.Type().Underlying().(*types.Basic)
	if !ok || basic.Info()&types.IsBoolean == 0 {
		return nil
	}
	unit, ok := e.valueUnit(obj)
	if !ok {
		return nil
	}
	value := rootedproof.ValueRef{Unit: unit, Symbol: e.builder.valueSymbol(obj)}
	return &rootedproof.ValueOperand{Value: value}
}

func (e *rootedCensusEmitter) valueUnit(obj *types.Var) (rootedproof.UnitID, bool) {
	if obj.Pkg() != nil && obj.Parent() == obj.Pkg().Scope() {
		declaring := e.builder.packages[obj.Pkg().Path()]
		if declaring == nil {
			return rootedproof.UnitID{}, false
		}
		target, ok := e.builder.packageValueTarget(declaring)
		return target, ok
	}
	return e.fnUnit, true
}

func (e *rootedCensusEmitter) boolLiteral(expr ast.Expr) (bool, bool) {
	ident, ok := expr.(*ast.Ident)
	if !ok {
		return false, false
	}
	if constant, ok := e.pkg.info.Uses[ident].(*types.Const); ok && constant.Pkg() == nil {
		switch constant.Name() {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func (e *rootedCensusEmitter) parameterWrites(anchor string) {
	var lists []*ast.FieldList
	if e.fn.Recv != nil {
		lists = append(lists, e.fn.Recv)
	}
	lists = append(lists, e.fn.Type.Params)
	for _, list := range lists {
		for _, field := range list.List {
			for _, name := range field.Names {
				obj, _ := e.pkg.info.Defs[name].(*types.Var)
				if obj == nil {
					continue
				}
				value := rootedproof.ValueRef{Unit: e.fnUnit, Symbol: e.builder.valueSymbol(obj)}
				e.addEvent(anchor, rootedproof.EventRow{Kind: rootedproof.EventWrite, Write: &rootedproof.WriteEvent{
					Target: value, Kind: rootedproof.WriteDirect,
					Value: rootedproof.ValueSource{Kind: rootedproof.ValueSourceUnknown},
				}})
			}
		}
	}
}

func (e *rootedCensusEmitter) assignmentTarget(ident *ast.Ident) (rootedproof.ValueRef, bool) {
	obj, _ := e.pkg.info.Uses[ident].(*types.Var)
	if obj == nil {
		obj, _ = e.pkg.info.Defs[ident].(*types.Var)
	}
	if obj == nil {
		return rootedproof.ValueRef{Unit: e.fnUnit, Symbol: "local_" + ident.Name}, true
	}
	unit, ok := e.valueUnit(obj)
	if !ok {
		return rootedproof.ValueRef{}, false
	}
	return rootedproof.ValueRef{Unit: unit, Symbol: e.builder.valueSymbol(obj)}, true
}

func (e *rootedCensusEmitter) assign(node *ast.AssignStmt, anchor string) {
	if len(node.Rhs) == 1 && len(node.Lhs) > 1 {
		for _, left := range node.Lhs {
			ident, ok := left.(*ast.Ident)
			if !ok || ident.Name == "_" {
				continue
			}
			target, ok := e.assignmentTarget(ident)
			if !ok {
				e.unsupported(anchor, rootedproof.UnsupportedUnknownWriter)
				continue
			}
			e.addEvent(anchor, rootedproof.EventRow{Kind: rootedproof.EventWrite, Write: &rootedproof.WriteEvent{
				Target: target, Kind: rootedproof.WriteDirect,
				Value: rootedproof.ValueSource{Kind: rootedproof.ValueSourceUnknown},
			}})
		}
		return
	}
	for i, left := range node.Lhs {
		if i >= len(node.Rhs) {
			continue
		}
		var target rootedproof.ValueRef
		switch lvalue := left.(type) {
		case *ast.Ident:
			var ok bool
			target, ok = e.assignmentTarget(lvalue)
			if !ok {
				e.unsupported(anchor, rootedproof.UnsupportedUnknownWriter)
				continue
			}
		default:
			// A write through a pointer, selector or index has no exact
			// storage identity in v1. Record the unmodeled writer so no
			// constant cut can ignore it.
			e.unsupported(anchor, rootedproof.UnsupportedUnknownWriter)
			continue
		}
		literal, ok := e.boolLiteral(node.Rhs[i])
		source := rootedproof.ValueSource{Kind: rootedproof.ValueSourceUnknown}
		if ok {
			source = rootedproof.ValueSource{
				Kind:    rootedproof.ValueSourceLiteral,
				Literal: &rootedproof.TypedValue{Kind: rootedproof.TypedValueBoolean, Boolean: &literal},
			}
		}
		e.addEvent(anchor, rootedproof.EventRow{Kind: rootedproof.EventWrite, Write: &rootedproof.WriteEvent{
			Target: target, Kind: rootedproof.WriteDirect, Value: source,
		}})
	}
}

func (e *rootedCensusEmitter) declaration(node *ast.DeclStmt, anchor string) {
	gen, ok := node.Decl.(*ast.GenDecl)
	if !ok || gen.Tok != token.VAR {
		return
	}
	for _, spec := range gen.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		tuple := len(valueSpec.Values) == 1 && len(valueSpec.Names) > 1
		for i, name := range valueSpec.Names {
			if i >= len(valueSpec.Values) && !tuple {
				continue
			}
			obj, _ := e.pkg.info.Defs[name].(*types.Var)
			target := rootedproof.ValueRef{Unit: e.fnUnit, Symbol: "local_" + name.Name}
			if obj != nil {
				unit, ok := e.valueUnit(obj)
				if !ok {
					e.unsupported(anchor, rootedproof.UnsupportedUnknownWriter)
					continue
				}
				target = rootedproof.ValueRef{Unit: unit, Symbol: e.builder.valueSymbol(obj)}
			}
			var literal bool
			ok := false
			if i < len(valueSpec.Values) {
				literal, ok = e.boolLiteral(valueSpec.Values[i])
			}
			if tuple {
				ok = false
			}
			source := rootedproof.ValueSource{Kind: rootedproof.ValueSourceUnknown}
			if ok {
				source = rootedproof.ValueSource{
					Kind:    rootedproof.ValueSourceLiteral,
					Literal: &rootedproof.TypedValue{Kind: rootedproof.TypedValueBoolean, Boolean: &literal},
				}
			}
			e.addEvent(anchor, rootedproof.EventRow{Kind: rootedproof.EventWrite, Write: &rootedproof.WriteEvent{
				Target: target, Kind: rootedproof.WriteDirect, Value: source,
			}})
		}
	}
}

func (e *rootedCensusEmitter) isLauncher(symbol rootedproof.SymbolRef) bool {
	for _, row := range e.builder.source.LauncherCatalogue {
		if row.Package == symbol.Package && row.Member == symbol.Member && row.Receiver == symbol.Receiver && row.Pointer == symbol.Pointer {
			return true
		}
	}
	return false
}

func (e *rootedCensusEmitter) maybeCutDecision(anchor string, target rootedproof.UnitID, edge rootedproof.EdgeKind, predicate *rootedproof.ValueOperand) {
	if predicate == nil {
		return
	}
	truth, ok := e.builder.rootTruth(predicate.Value)
	if !ok {
		return
	}
	feasible := rootedproof.EdgeBranchFalse
	if truth {
		feasible = rootedproof.EdgeBranchTrue
	}
	if edge == feasible {
		return
	}
	from, ok := e.units[anchor]
	if !ok || from.Kind != rootedproof.UnitSite {
		return
	}
	e.proof = append(e.proof, rootedproof.ProofStep{Kind: rootedproof.ProofFalseCut, Cut: &rootedproof.FalseCutStep{
		Rule:   rootedproof.FalseCutConstantValue,
		Branch: rootedproof.EdgeRef{From: from, To: target, Kind: edge},
		Value:  predicate.Value, Initialization: predicate.Value,
		ReachingWrites: []rootedproof.WriteRef{}, Aliases: []rootedproof.ValueRef{},
		Invalidations: []rootedproof.ValueRef{},
		ProfileDigest: strings.Repeat("0", 64),
	}})
}

func (e *rootedCensusEmitter) finish() ([]rootedproof.EventRow, []rootedproof.ProofStep, error) {
	for key, unit := range e.units {
		if unit.Kind != rootedproof.UnitSite {
			continue
		}
		e.builder.siteFacts[key] = RootedCensusUnitFacts{Unit: unit, Events: rootedCensusIndexed(e.events[key])}
	}
	return rootedCensusIndexed(e.events[rootedCensusUnitKey(e.fnUnit)]), e.proof, nil
}

func censusSummaryCodeKey(file rootedproof.SelectedFileBinding, span rootedproof.ByteSpan, symbol string) string {
	return file.Path + "\x00" + file.Digest + "\x00" + fmt.Sprintf("%d:%d", span.Start, span.End) + "\x00" + symbol
}

func rootedCensusValidateUnits(inventory RootedCensusInventory) error {
	checkUnit := func(unit rootedproof.UnitID, where string) error {
		if unit.Kind != rootedproof.UnitFunction && unit.Kind != rootedproof.UnitSite {
			return fmt.Errorf("%s references a unit with kind %q", where, unit.Kind)
		}
		return nil
	}
	checkValue := func(value rootedproof.ValueRef, where string) error {
		return checkUnit(value.Unit, where)
	}
	checkSource := func(source rootedproof.ValueSource, where string) error {
		if source.Source != nil {
			return checkValue(*source.Source, where)
		}
		return nil
	}
	checkSlots := func(slots []rootedproof.FormalSlot, where string) error {
		for _, slot := range slots {
			if err := checkValue(slot.Source, where+" slot source"); err != nil {
				return err
			}
			if err := checkUnit(slot.Target, where+" slot target"); err != nil {
				return err
			}
			if err := checkValue(slot.Destination, where+" slot destination"); err != nil {
				return err
			}
		}
		return nil
	}
	checkEvent := func(event rootedproof.EventRow, where string) error {
		if event.Root != nil {
			for _, transfer := range event.Root.Initialization {
				if err := checkValue(transfer.Target, where+" root target"); err != nil {
					return err
				}
				if err := checkSource(transfer.Source, where+" root source"); err != nil {
					return err
				}
			}
		}
		if event.Successor != nil {
			if err := checkUnit(event.Successor.To, where+" successor"); err != nil {
				return err
			}
			if event.Successor.Predicate != nil {
				if err := checkValue(event.Successor.Predicate.Value, where+" predicate"); err != nil {
					return err
				}
			}
		}
		if event.Call != nil {
			if err := checkUnit(event.Call.ReturnTo, where+" return"); err != nil {
				return err
			}
			for _, argument := range event.Call.Arguments {
				if err := checkValue(argument, where+" argument"); err != nil {
					return err
				}
			}
			if err := checkSlots(event.Call.FormalSlots, where+" call"); err != nil {
				return err
			}
		}
		if event.Dispatch != nil {
			for _, argument := range event.Dispatch.Arguments {
				if err := checkValue(argument, where+" dispatch argument"); err != nil {
					return err
				}
			}
			if err := checkSlots(event.Dispatch.FormalSlots, where+" dispatch"); err != nil {
				return err
			}
		}
		if event.Callable != nil {
			if err := checkValue(event.Callable.Value, where+" callable"); err != nil {
				return err
			}
		}
		if event.Callback != nil {
			for _, target := range []rootedproof.UnitID{event.Callback.Registration, event.Callback.Value.Unit, event.Callback.Target} {
				if err := checkUnit(target, where+" callback"); err != nil {
					return err
				}
			}
			for _, argument := range event.Callback.Arguments {
				if err := checkValue(argument, where+" callback argument"); err != nil {
					return err
				}
			}
			if err := checkSlots(event.Callback.FormalSlots, where+" callback"); err != nil {
				return err
			}
		}
		if event.Schedule != nil {
			if err := checkUnit(event.Schedule.Call, where+" schedule"); err != nil {
				return err
			}
			for _, value := range append(append([]rootedproof.ValueRef{}, event.Schedule.CapturedReads...), event.Schedule.LaterReads...) {
				if err := checkValue(value, where+" schedule read"); err != nil {
					return err
				}
			}
		}
		if event.Write != nil {
			if err := checkValue(event.Write.Target, where+" write target"); err != nil {
				return err
			}
			if err := checkSource(event.Write.Value, where+" write source"); err != nil {
				return err
			}
		}
		if event.Escape != nil {
			if err := checkValue(event.Escape.Value, where+" escape"); err != nil {
				return err
			}
		}
		if event.Invalidation != nil {
			if err := checkValue(event.Invalidation.Value, where+" invalidation"); err != nil {
				return err
			}
		}
		return nil
	}
	for _, root := range inventory.Roots {
		for index, event := range root.Events {
			if err := checkEvent(event, fmt.Sprintf("root %s event %d", root.Root.Symbol, index)); err != nil {
				return err
			}
		}
	}
	for _, unit := range inventory.Units {
		for index, event := range unit.Events {
			if err := checkEvent(event, fmt.Sprintf("%s event %d", unit.Unit.Declaration.Symbol, index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func rootedCensusIndexed(events []rootedproof.EventRow) []rootedproof.EventRow {
	out := make([]rootedproof.EventRow, len(events))
	for i := range events {
		out[i] = events[i]
		out[i].Index = i
	}
	return out
}

func rootedCensusUnitKey(unit rootedproof.UnitID) string {
	key := string(unit.Kind) + "\x00" + unit.Package + "\x00" + unit.Owner + "\x00" + unit.File.Path + "\x00" + unit.File.Digest +
		"\x00" + unit.Declaration.Symbol + "\x00" + fmt.Sprint(unit.Declaration.Span.Start) + "\x00" + fmt.Sprint(unit.Declaration.Span.End)
	if unit.SiteSpan != nil {
		key += "\x00" + fmt.Sprint(unit.SiteSpan.Start) + "\x00" + fmt.Sprint(unit.SiteSpan.End)
	}
	return key + "\x00" + unit.Receiver + "\x00" + string(unit.CallKind)
}

func rootedSymbolForFunc(fn *types.Func) (rootedproof.SymbolRef, bool) {
	if fn == nil || fn.Pkg() == nil {
		return rootedproof.SymbolRef{}, false
	}
	receiver := ""
	pointer := false
	if signature, ok := fn.Type().(*types.Signature); ok && signature.Recv() != nil {
		recv := signature.Recv().Type()
		if star, ok := recv.(*types.Pointer); ok {
			pointer = true
			recv = star.Elem()
		}
		if named, ok := recv.(*types.Named); ok {
			receiver = named.Obj().Name()
		}
	}
	return rootedproof.SymbolRef{
		Package: fn.Pkg().Path(), Receiver: receiver, Pointer: pointer, Member: fn.Name(),
	}, true
}

func (b *rootedCensusBuilder) rootTruth(value rootedproof.ValueRef) (bool, bool) {
	truth, ok := b.rootLiterals[rootedproofValueKey(value)]
	return truth, ok
}
