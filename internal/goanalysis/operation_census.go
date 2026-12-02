package goanalysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"go/version"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/repository"
)

// OperationCensusSchema versions the replayable rooted operation census. Bump
// it whenever the admission or traversal rules change so old rows are never
// interpreted under a newer contract.
const OperationCensusSchema = "rooted-operation-census.v1"

// OperationSourceBundleSchema versions the archived source bytes a census is
// derived from. The bundle is byte-based on purpose: live and offline replay
// run the exact same derivation over the same admitted files.
const OperationSourceBundleSchema = "rooted-operation-census-source.v1"

const (
	// The acquisition budget is 256 KiB of returned source/payload. The census
	// refuses to parse or analyse a larger capture rather than emitting a
	// partial negative.
	operationCensusMaxSourceBytes   = 256 << 10
	operationCensusMaxManifestBytes = 1 << 20
	operationCensusMaxFiles         = 4096
	operationCensusMaxUnits         = 4096
	operationCensusMaxVisits        = 8192
	operationCensusMaxCalls         = 16384
	operationCensusMaxOpaque        = 4096
	operationCensusMaxNodes         = 1 << 20
	operationCensusMaxOutputBytes   = 128 << 10
	operationCensusMaxSubjects      = 256
	operationCensusMaxPackages      = 20000
)

// OperationSymbol is one exact declared Go operation. Receiver names the
// declared named receiver type and Pointer distinguishes T from *T. Member is
// the declared method name. A symbol never carries a package pattern, a
// selector string or a pointer/value union.
type OperationSymbol struct {
	Package  string `json:"package"`
	Receiver string `json:"receiver"`
	Pointer  bool   `json:"pointer"`
	Member   string `json:"member"`
}

func (s OperationSymbol) validate() error {
	if strings.TrimSpace(s.Package) == "" {
		return fmt.Errorf("operation symbol package is required")
	}
	if len(s.Package) > 512 {
		return fmt.Errorf("operation symbol package is longer than 512 bytes")
	}
	if s.Package != strings.TrimSpace(s.Package) || strings.ContainsAny(s.Package, " \t\r\n\x00") {
		return fmt.Errorf("operation symbol package %q is not a canonical import path", s.Package)
	}
	if s.Receiver == "" {
		return fmt.Errorf("operation symbol receiver is required")
	}
	if len(s.Receiver) > 256 {
		return fmt.Errorf("operation symbol receiver is longer than 256 bytes")
	}
	if strings.ContainsAny(s.Receiver, ".* \t\r\n\x00") {
		return fmt.Errorf("operation symbol receiver %q is not a named receiver type", s.Receiver)
	}
	if s.Member == "" {
		return fmt.Errorf("operation symbol member is required")
	}
	if len(s.Member) > 256 {
		return fmt.Errorf("operation symbol member is longer than 256 bytes")
	}
	if strings.ContainsAny(s.Member, ".* \t\r\n\x00") {
		return fmt.Errorf("operation symbol member %q is not a declared member name", s.Member)
	}
	return nil
}

// OperationSourceFile is one snapshot-relative regular file. Bytes are the
// admitted bytes; Path is never absolute.
type OperationSourceFile struct {
	Path  string `json:"path"`
	Bytes []byte `json:"bytes"`
}

// OperationSourcePackage is one captured non-standard package directory.
type OperationSourcePackage struct {
	ImportPath string                `json:"import_path"`
	Directory  string                `json:"directory"`
	Files      []OperationSourceFile `json:"files"`
}

// OperationSourceBundle is the versioned, archiveable source of truth for one
// census. SnapshotRoot and ContentHash are optional capture coordinates: when
// set they must equal the independent release binding, which remains the
// authority. Manifest is the canonical repository.ContentManifest bytes; every
// captured file must match it. Packages carry each admitted non-standard
// package's selected non-test Go files and may also carry the controlling
// go.mod bytes; module files are verified against the one global file set, so
// one copy is sufficient.
type OperationSourceBundle struct {
	Schema       string                   `json:"schema"`
	SnapshotRoot string                   `json:"snapshot_root"`
	ContentHash  string                   `json:"content_hash"`
	Manifest     []byte                   `json:"manifest"`
	Packages     []OperationSourcePackage `json:"packages"`
}

// OperationCensusStatus is the only outcome vocabulary of a rooted operation
// census. Only NO_INVOCATION_ROUTE is decisive; MAY_INVOKE and UNRESOLVED both
// defeat an absence claim.
type OperationCensusStatus string

const (
	OperationCensusNoInvocationRoute OperationCensusStatus = "NO_INVOCATION_ROUTE"
	OperationCensusMayInvoke         OperationCensusStatus = "MAY_INVOKE"
	OperationCensusUnresolved        OperationCensusStatus = "UNRESOLVED"
)

// OperationCensusSite identifies one exact source position by relative path,
// file digest and byte span. Line/Column are display aids only; byte spans
// distinguish same-line sites.
type OperationCensusSite struct {
	Package   string `json:"package"`
	Unit      string `json:"unit,omitempty"`
	File      string `json:"file"`
	Digest    string `json:"digest"`
	ByteStart int    `json:"byte_start"`
	ByteEnd   int    `json:"byte_end"`
	Line      int    `json:"line,omitempty"`
	Column    int    `json:"column,omitempty"`
}

// OperationDeclaration is the exact resolved declaration identity of a
// function or method, including its source span.
type OperationDeclaration struct {
	Package   string `json:"package"`
	Receiver  string `json:"receiver,omitempty"`
	Pointer   bool   `json:"pointer,omitempty"`
	Member    string `json:"member"`
	File      string `json:"file,omitempty"`
	Digest    string `json:"digest,omitempty"`
	ByteStart int    `json:"byte_start,omitempty"`
	ByteEnd   int    `json:"byte_end,omitempty"`
}

// OperationOwner records the declared module coordinate and the effective
// source tree separately. A local replacement never borrows an upstream
// version from local bytes.
type OperationOwner struct {
	Package          string `json:"package"`
	Directory        string `json:"directory"`
	DeclaredPath     string `json:"declared_path"`
	DeclaredVersion  string `json:"declared_version,omitempty"`
	EffectivePath    string `json:"effective_path"`
	EffectiveVersion string `json:"effective_version,omitempty"`
	LocalReplacement bool   `json:"local_replacement,omitempty"`
	ReplacementDir   string `json:"replacement_dir,omitempty"`
}

// OperationRoot is one potentially executed entry point of the conservative
// rooted closure. A release scope contributes exactly main.main, every
// explicit init and every package-variable initializer; a library scope
// contributes every explicit init and package-variable initializer plus each
// exported top-level function and method declared in the admitted API root.
type OperationRoot struct {
	Package   string `json:"package"`
	Unit      string `json:"unit"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	File      string `json:"file"`
	Digest    string `json:"digest"`
	ByteStart int    `json:"byte_start"`
	ByteEnd   int    `json:"byte_end"`
}

// OperationVisitedUnit is one executable unit visited under one incoming
// receiver-binding context. Alternate incoming contexts are never collapsed.
type OperationVisitedUnit struct {
	Package   string   `json:"package"`
	Unit      string   `json:"unit"`
	Name      string   `json:"name"`
	Root      bool     `json:"root"`
	File      string   `json:"file"`
	Digest    string   `json:"digest"`
	ByteStart int      `json:"byte_start"`
	ByteEnd   int      `json:"byte_end"`
	Bindings  []string `json:"bindings,omitempty"`
}

// OperationCallRow records every potentially executed resolved call in a
// visited unit, including calls whose result is ignored.
type OperationCallRow struct {
	CallerPackage string               `json:"caller_package"`
	CallerUnit    string               `json:"caller_unit"`
	Site          OperationCensusSite  `json:"site"`
	Callee        OperationDeclaration `json:"callee"`
	Dispatch      string               `json:"dispatch"`
	Bindings      []string             `json:"bindings,omitempty"`
}

// OperationReceiverAdoption records one interface dispatch that was resolved
// to an exact concrete method through an incoming receiver binding.
type OperationReceiverAdoption struct {
	Incoming OperationCensusSite  `json:"incoming"`
	Formal   string               `json:"formal,omitempty"`
	Concrete string               `json:"concrete"`
	Dispatch OperationCensusSite  `json:"dispatch"`
	Selected OperationDeclaration `json:"selected"`
	Bindings []string             `json:"bindings,omitempty"`
}

// OperationOpaqueEdge is one reachable call or function-value use whose target
// cannot be resolved exactly. Any reachable opaque edge defeats a negative.
type OperationOpaqueEdge struct {
	Unit     string              `json:"unit"`
	Site     OperationCensusSite `json:"site"`
	Callee   string              `json:"callee,omitempty"`
	Reason   string              `json:"reason"`
	Bindings []string            `json:"bindings,omitempty"`
}

// OperationSubjectCensus is the independent result for one exact subject.
type OperationSubjectCensus struct {
	Subject     OperationSymbol       `json:"subject"`
	Resolved    bool                  `json:"resolved"`
	Declaration OperationDeclaration  `json:"declaration"`
	Owner       OperationOwner        `json:"owner"`
	Status      OperationCensusStatus `json:"status"`
	Reason      string                `json:"reason,omitempty"`
	Site        *OperationCensusSite  `json:"site,omitempty"`
}

// RootedOperationCensus is a replayable census, not a finding. A caller may
// treat only NO_INVOCATION_ROUTE as a demonstration that the exact operation
// has no invocation route from the selected release roots.
type RootedOperationCensus struct {
	Schema             string `json:"schema"`
	ScopeHash          string `json:"scope_hash"`
	InventoryReference string `json:"inventory_reference"`
	ContentHash        string `json:"content_hash"`
	SnapshotRoot       string `json:"snapshot_root"`
	// Complete reports closed source coverage: every subject declaration
	// resolved and no reachable opaque edge or truncation remains. Status is
	// still the only decisive field.
	Complete  bool                        `json:"complete"`
	Status    OperationCensusStatus       `json:"status"`
	Reason    string                      `json:"reason,omitempty"`
	Site      *OperationCensusSite        `json:"site,omitempty"`
	Subjects  []OperationSubjectCensus    `json:"subjects"`
	Roots     []OperationRoot             `json:"roots"`
	Visited   []OperationVisitedUnit      `json:"visited"`
	Calls     []OperationCallRow          `json:"calls"`
	Adoptions []OperationReceiverAdoption `json:"adoptions"`
	Opaque    []OperationOpaqueEdge       `json:"opaque"`
}

// DeriveRootedOperationCensus replays one admitted package-scope inventory (a
// release main package or a library/API root) and one byte-anchored source
// bundle, resolves each subject before examining absence, and walks the
// conservative rooted closure. Verification failures and budget/timeout
// refusals are returned as UNRESOLVED censuses; only a context cancellation is
// also reported as an error.
func DeriveRootedOperationCensus(
	ctx context.Context,
	binding affected.ReleasePackageScopeBinding,
	inventory affected.PackageInventoryMeasurement,
	bundle OperationSourceBundle,
	subjects []OperationSymbol,
) (RootedOperationCensus, error) {
	return deriveRootedOperationCensus(ctx, binding, inventory, bundle, nil, subjects)
}

// DeriveRootedOperationCensusWithModuleSources replays the same admitted
// package-scope inventory and local source bundle as
// DeriveRootedOperationCensus, but admits remote-owned packages from verified
// module sources. The sources must be the in-memory result of
// OperationModuleArchivePlan.Verify over the archive attachment: a serialized
// package row alone is never sufficient. Local snapshot packages keep their
// manifest-anchored path; every remote package must match one verified row by
// exact import path, declared/effective coordinate, selected file set, import
// set, module language and authenticated bytes. Any missing, tampered or
// extra source makes the whole derivation UNRESOLVED.
func DeriveRootedOperationCensusWithModuleSources(
	ctx context.Context,
	binding affected.ReleasePackageScopeBinding,
	inventory affected.PackageInventoryMeasurement,
	bundle OperationSourceBundle,
	moduleSources VerifiedOperationModuleSources,
	subjects []OperationSymbol,
) (RootedOperationCensus, error) {
	return deriveRootedOperationCensus(ctx, binding, inventory, bundle, &moduleSources, subjects)
}

func deriveRootedOperationCensus(
	ctx context.Context,
	binding affected.ReleasePackageScopeBinding,
	inventory affected.PackageInventoryMeasurement,
	bundle OperationSourceBundle,
	moduleSources *VerifiedOperationModuleSources,
	subjects []OperationSymbol,
) (RootedOperationCensus, error) {
	out := RootedOperationCensus{
		Schema:             OperationCensusSchema,
		ScopeHash:          binding.ScopeHash,
		InventoryReference: inventory.RawReference,
		ContentHash:        binding.Build.ContentHash,
		SnapshotRoot:       binding.Build.Repository,
	}
	r := &operationCensusReplay{out: &out}
	if err := ctx.Err(); err != nil {
		return r.unresolved(subjects, "operation census canceled: %v", err), err
	}
	if err := r.prepare(ctx, binding, inventory, bundle, moduleSources, subjects); err != nil {
		return r.unresolved(subjects, "%v", err), nil
	}
	if err := r.walk(); err != nil {
		out.Complete = false
		return r.unresolved(subjects, "%v", err), nil
	}
	r.populate()
	if err := r.checkContext(); err != nil {
		return r.unresolved(subjects, "%v", err), nil
	}
	writer := &operationCensusOutputWriter{remaining: operationCensusMaxOutputBytes}
	if err := json.NewEncoder(writer).Encode(out); err != nil {
		if writer.limited {
			return r.unresolved(subjects, "operation census budget exceeded: output exceeds %d bytes", operationCensusMaxOutputBytes), nil
		}
		return r.unresolved(subjects, "operation census output: %v", err), nil
	}
	if err := r.checkContext(); err != nil {
		return r.unresolved(subjects, "%v", err), nil
	}
	return out, nil
}

type operationCensusOutputWriter struct {
	remaining int
	limited   bool
}

func (w *operationCensusOutputWriter) Write(data []byte) (int, error) {
	if len(data) > w.remaining {
		w.limited = true
		return 0, fmt.Errorf("operation census output limit")
	}
	w.remaining -= len(data)
	return len(data), nil
}

func (r *operationCensusReplay) unresolved(subjects []OperationSymbol, format string, args ...any) RootedOperationCensus {
	reason := fmt.Sprintf(format, args...)
	r.out.Status = OperationCensusUnresolved
	r.out.Reason = reason
	r.out.Complete = false
	r.out.Site = nil
	r.out.Roots = nil
	r.out.Visited = nil
	r.out.Calls = nil
	r.out.Adoptions = nil
	r.out.Opaque = nil
	r.out.Subjects = nil
	sorted := append([]OperationSymbol(nil), subjects...)
	sort.Slice(sorted, func(i, j int) bool { return operationSymbolLess(sorted[i], sorted[j]) })
	for _, subject := range sorted {
		r.out.Subjects = append(r.out.Subjects, OperationSubjectCensus{
			Subject: subject, Status: OperationCensusUnresolved, Reason: reason,
		})
	}
	return *r.out
}

// rootedSource is the admitted, typed, rooted source closure shared by the
// operation census and the launcher graph. It owns manifest, inventory,
// bundle, source and typecheck admission plus root discovery; it deliberately
// says nothing about any subject or launcher.
type rootedSource struct {
	ctx     context.Context
	binding affected.ReleasePackageScopeBinding
	bundle  OperationSourceBundle
	label   string

	inventory      affected.PackageInventory
	inventoryPkgs  map[string]*affected.Package
	manifest       map[string]repository.ContentManifestEntry
	dirGoFiles     map[string][]string
	dirBadGo       map[string]string
	bundleFiles    map[string][]byte
	bundlePkgs     map[string]*OperationSourcePackage
	modules        map[string]*operationCensusModule
	rootModule     *operationCensusModule
	rootModuleFile string
	snapshotRoot   string
	contentHash    string
	compilerLang   string

	fset      *token.FileSet
	sizes     types.Sizes
	packages  map[string]*operationTypedPackage
	files     map[string]*operationFile
	units     map[string]*operationUnit
	funcUnits map[*types.Func]*operationUnit
	closures  map[*ast.FuncLit]*operationUnit
	roots     []*operationUnit

	sourceBytes int

	// Verified remote ownership. These maps are populated only by the new
	// module-source derivation path; a nil moduleSources keeps the historical
	// local-only admission exactly as before.
	moduleSources  *VerifiedOperationModuleSources
	remoteTrees    map[module.Version]*VerifiedOperationModuleTree
	remoteFiles    map[module.Version]map[string]OperationModuleSourceFile
	remotePkgs     map[string]*VerifiedOperationModulePackage
	remoteModules  map[module.Version]*operationCensusModule
	remoteTreeUsed map[module.Version]bool
}

type operationCensusReplay struct {
	*rootedSource
	out *RootedOperationCensus

	subjects      []*operationResolvedSubject
	subjectByFunc map[*types.Func]int

	pending  []*operationVisit
	visits   map[string]bool
	hitSites map[int][]OperationCensusSite

	visitCount  int
	callCount   int
	opaqueCount int
	nodeCount   int

	visitedRows  []OperationVisitedUnit
	callRows     []OperationCallRow
	adoptionRows []OperationReceiverAdoption
	opaqueRows   []OperationOpaqueEdge
	limitErr     error
}

func (r *operationCensusReplay) setLimit(err error) {
	if err != nil && r.limitErr == nil {
		r.limitErr = err
	}
}

type operationCensusModule struct {
	file      *modfile.File
	goVersion string
}

type operationTypedPackage struct {
	importPath string
	goVersion  string
	syntax     []*ast.File
	info       *types.Info
	pkg        *types.Package
	loading    bool
	fileByAST  map[*ast.File]*operationFile
}

type operationFile struct {
	rel    string
	digest string
	ast    *ast.File
}

type operationUnit struct {
	id          string
	packagePath string
	name        string
	kind        string
	file        *operationFile
	start       int
	end         int
	values      []ast.Expr
	node        ast.Node
}

type operationBinding struct {
	concrete types.Type
	incoming OperationCensusSite
	formal   string
}

type operationVisit struct {
	unit     *operationUnit
	pkg      *operationTypedPackage
	bindings map[types.Object]operationBinding
	aliases  map[types.Object]ast.Expr
	mutable  map[types.Object]bool
	root     bool
}

type operationResolvedSubject struct {
	symbol      OperationSymbol
	fn          *types.Func
	declaration OperationDeclaration
	owner       OperationOwner
	status      OperationCensusStatus
	reason      string
	site        *OperationCensusSite
}

type operationConcrete struct {
	typ      types.Type
	incoming OperationCensusSite
	formal   string
}

// rootLabel names the admitted root boundary in error text. Release scopes
// keep their historical wording; a library scope is never described as a
// release entrypoint.
func (r *rootedSource) rootLabel() string {
	if r.binding.Scope.IsLibraryRoot() {
		return "library API root"
	}
	return "release entrypoint"
}

// prepareRootedSource admits one package-scope binding (a release main package
// or a library/API root), its inventory and byte-anchored source bundle, then
// types and roots the captured local closure. It keeps the historical
// local-only contract for callers without module sources.
func prepareRootedSource(
	ctx context.Context,
	binding affected.ReleasePackageScopeBinding,
	inventory affected.PackageInventoryMeasurement,
	bundle OperationSourceBundle,
	label string,
) (*rootedSource, error) {
	return prepareRootedSourceWithModuleSources(ctx, binding, inventory, bundle, nil, label)
}

// prepareRootedSourceWithModuleSources is the single
// manifest/inventory/source/typecheck/root entry point for both the operation
// census and the launcher graph. A nil module source set preserves the
// historical local-only path exactly; a non-nil set additionally admits
// remote-owned packages from verified module trees.
func prepareRootedSourceWithModuleSources(
	ctx context.Context,
	binding affected.ReleasePackageScopeBinding,
	inventory affected.PackageInventoryMeasurement,
	bundle OperationSourceBundle,
	moduleSources *VerifiedOperationModuleSources,
	label string,
) (*rootedSource, error) {
	r := &rootedSource{ctx: ctx, binding: binding, bundle: bundle, moduleSources: moduleSources, label: label}
	if err := r.checkContext(); err != nil {
		return nil, err
	}
	if err := r.binding.Validate(); err != nil {
		return nil, fmt.Errorf("package scope binding: %w", err)
	}
	if err := r.anchor(); err != nil {
		return nil, err
	}
	if err := r.checkContext(); err != nil {
		return nil, err
	}
	inv, err := inventory.AdmitScope(r.binding)
	if err != nil {
		return nil, fmt.Errorf("%s inventory: %w", r.rootLabel(), err)
	}
	r.inventory = inv
	r.fset = token.NewFileSet()
	if err := r.indexBundle(); err != nil {
		return nil, err
	}
	if err := r.checkContext(); err != nil {
		return nil, err
	}
	if err := r.indexModuleSources(); err != nil {
		return nil, err
	}
	if err := r.checkContext(); err != nil {
		return nil, err
	}
	if err := r.checkInventory(); err != nil {
		return nil, err
	}
	if err := r.checkContext(); err != nil {
		return nil, err
	}
	if err := r.loadSources(); err != nil {
		return nil, err
	}
	if err := r.checkContext(); err != nil {
		return nil, err
	}
	if err := r.typecheck(); err != nil {
		return nil, err
	}
	if err := r.checkContext(); err != nil {
		return nil, err
	}
	if err := r.buildUnits(); err != nil {
		return nil, err
	}
	if err := r.checkContext(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *operationCensusReplay) prepare(
	ctx context.Context,
	binding affected.ReleasePackageScopeBinding,
	inventory affected.PackageInventoryMeasurement,
	bundle OperationSourceBundle,
	moduleSources *VerifiedOperationModuleSources,
	subjects []OperationSymbol,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("operation census canceled: %v", err)
	}
	if len(subjects) == 0 {
		return fmt.Errorf("operation census needs at least one exact subject")
	}
	if len(subjects) > operationCensusMaxSubjects {
		return fmt.Errorf("operation census budget exceeded: subjects exceed %d", operationCensusMaxSubjects)
	}
	source, err := prepareRootedSourceWithModuleSources(ctx, binding, inventory, bundle, moduleSources, "operation census")
	if err != nil {
		return err
	}
	r.rootedSource = source
	r.out.ContentHash = source.contentHash
	r.out.SnapshotRoot = source.snapshotRoot
	if err := r.resolveSubjects(subjects); err != nil {
		return err
	}
	return r.checkContext()
}

func (r *rootedSource) checkContext() error {
	if err := r.ctx.Err(); err != nil {
		return fmt.Errorf("%s canceled: %v", r.label, err)
	}
	return nil
}

func (r *rootedSource) anchor() error {
	hash := strings.TrimSpace(r.binding.Build.ContentHash)
	if len(hash) != 64 {
		return fmt.Errorf("independent snapshot hash is missing or malformed")
	}
	for _, c := range hash {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("independent snapshot hash is not lowercase sha256 hex")
		}
	}
	if recorded := strings.TrimSpace(r.bundle.ContentHash); recorded != "" && recorded != hash {
		return fmt.Errorf("source bundle snapshot hash does not match the independent release build hash")
	}
	rawRoot := strings.TrimSpace(r.binding.Build.Repository)
	if rawRoot == "" || !filepath.IsAbs(rawRoot) {
		return fmt.Errorf("independent release build has no canonical absolute snapshot root")
	}
	root := filepath.Clean(rawRoot)
	if recorded := strings.TrimSpace(r.bundle.SnapshotRoot); recorded != "" {
		if !filepath.IsAbs(recorded) || filepath.Clean(recorded) != root {
			return fmt.Errorf("source bundle snapshot root does not match the independent release build root")
		}
	}
	r.snapshotRoot = root
	r.contentHash = hash
	if r.bundle.Schema != OperationSourceBundleSchema {
		return fmt.Errorf("unsupported source bundle schema %q", r.bundle.Schema)
	}
	if len(r.bundle.Manifest) > operationCensusMaxManifestBytes {
		return fmt.Errorf("%s budget exceeded: manifest exceeds %d bytes", r.label, operationCensusMaxManifestBytes)
	}
	entries, err := repository.ValidateContentManifest(r.bundle.Manifest, hash)
	if err != nil {
		return fmt.Errorf("snapshot manifest: %w", err)
	}
	r.manifest = make(map[string]repository.ContentManifestEntry, len(entries))
	r.dirGoFiles = map[string][]string{}
	r.dirBadGo = map[string]string{}
	for _, entry := range entries {
		if _, dup := r.manifest[entry.Path]; dup {
			return fmt.Errorf("duplicate snapshot manifest entry %q", entry.Path)
		}
		r.manifest[entry.Path] = entry
		if !strings.HasSuffix(entry.Path, ".go") || strings.HasSuffix(entry.Path, "_test.go") {
			continue
		}
		dir := path.Dir(entry.Path)
		if entry.Kind != "file" {
			r.dirBadGo[dir] = entry.Path
			continue
		}
		r.dirGoFiles[dir] = append(r.dirGoFiles[dir], entry.Path)
	}
	return nil
}

// indexBundle validates every captured byte against the canonical manifest and
// builds the unique file set. Source bytes are bounded before parsing.
func (r *rootedSource) indexBundle() error {
	r.bundleFiles = map[string][]byte{}
	r.bundlePkgs = map[string]*OperationSourcePackage{}
	for i := range r.bundle.Packages {
		if err := r.checkContext(); err != nil {
			return err
		}
		p := &r.bundle.Packages[i]
		if p.ImportPath == "" || p.Directory == "" {
			return fmt.Errorf("captured package identity or directory is empty")
		}
		if _, dup := r.bundlePkgs[p.ImportPath]; dup {
			return fmt.Errorf("duplicate captured package %q", p.ImportPath)
		}
		r.bundlePkgs[p.ImportPath] = p
		for _, file := range p.Files {
			if err := r.checkContext(); err != nil {
				return err
			}
			if file.Path == "" || filepath.IsAbs(file.Path) || strings.HasPrefix(file.Path, "/") {
				return fmt.Errorf("captured file path %q is not snapshot-relative", file.Path)
			}
			cleaned := path.Clean(file.Path)
			if cleaned != file.Path || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
				return fmt.Errorf("captured file path %q is not canonical", file.Path)
			}
			entry, ok := r.manifest[file.Path]
			if !ok || entry.Kind != "file" {
				return fmt.Errorf("captured file %q is not an anchored regular file", file.Path)
			}
			if int64(len(file.Bytes)) != entry.Size {
				return fmt.Errorf("captured file %q length disagrees with the snapshot manifest", file.Path)
			}
			if previous, ok := r.bundleFiles[file.Path]; ok {
				if !bytes.Equal(previous, file.Bytes) {
					return fmt.Errorf("captured file %q has conflicting bytes", file.Path)
				}
				continue
			}
			if len(r.bundleFiles) >= operationCensusMaxFiles {
				return fmt.Errorf("%s budget exceeded: captured files exceed %d", r.label, operationCensusMaxFiles)
			}
			if entry.Size > int64(operationCensusMaxSourceBytes-r.sourceBytes) {
				return fmt.Errorf("%s budget exceeded: captured source exceeds %d bytes", r.label, operationCensusMaxSourceBytes)
			}
			sum := sha256.Sum256(file.Bytes)
			if hex.EncodeToString(sum[:]) != entry.Payload {
				return fmt.Errorf("captured file %q bytes disagree with the snapshot manifest", file.Path)
			}
			r.bundleFiles[file.Path] = file.Bytes
			r.sourceBytes += len(file.Bytes)
		}
	}
	return nil
}

// indexModuleSources admits the in-memory verified module result before any
// inventory package may consume it. Every tree member is re-hashed, module
// language is decoded from the authenticated module file, and each measured
// package is checked against the exact eligible Go file set in its tree. The
// source and file budgets are shared with the local bundle. A nil attachment
// is the historical local-only path and does nothing here.
func (r *rootedSource) indexModuleSources() error {
	if r.moduleSources == nil {
		return nil
	}
	r.remoteTrees = map[module.Version]*VerifiedOperationModuleTree{}
	r.remoteFiles = map[module.Version]map[string]OperationModuleSourceFile{}
	r.remotePkgs = map[string]*VerifiedOperationModulePackage{}
	r.remoteModules = map[module.Version]*operationCensusModule{}
	r.remoteTreeUsed = map[module.Version]bool{}

	files := len(r.bundleFiles)
	bytesUsed := int64(r.sourceBytes)
	for i := range r.moduleSources.Trees {
		if err := r.checkContext(); err != nil {
			return err
		}
		tree := &r.moduleSources.Trees[i]
		if err := checkOperationArchiveCoordinate(tree.Module); err != nil {
			return fmt.Errorf("verified module tree: %w", err)
		}
		if _, dup := r.remoteTrees[tree.Module]; dup {
			return fmt.Errorf("duplicate verified module tree for %s@%s", tree.Module.Path, tree.Module.Version)
		}
		if _, err := decodeOperationArchiveH1(tree.H1); err != nil {
			return fmt.Errorf("verified module tree %s@%s: %w", tree.Module.Path, tree.Module.Version, err)
		}
		index := make(map[string]OperationModuleSourceFile, len(tree.Files))
		for _, file := range tree.Files {
			if file.Path == "" || path.Clean(file.Path) != file.Path {
				return fmt.Errorf("verified module tree %s@%s file %q is not canonical",
					tree.Module.Path, tree.Module.Version, file.Path)
			}
			if err := module.CheckFilePath(file.Path); err != nil {
				return fmt.Errorf("verified module tree %s@%s file %q: %w",
					tree.Module.Path, tree.Module.Version, file.Path, err)
			}
			if _, dup := index[file.Path]; dup {
				return fmt.Errorf("verified module tree %s@%s repeats file %q",
					tree.Module.Path, tree.Module.Version, file.Path)
			}
			if len(file.Digest) != len("sha256:")+64 || !strings.HasPrefix(file.Digest, "sha256:") {
				return fmt.Errorf("verified module tree %s@%s file %q has no canonical digest",
					tree.Module.Path, tree.Module.Version, file.Path)
			}
			sum := sha256.Sum256(file.Bytes)
			if file.Digest != "sha256:"+hex.EncodeToString(sum[:]) {
				return fmt.Errorf("verified module tree %s@%s file %q bytes disagree with their digest",
					tree.Module.Path, tree.Module.Version, file.Path)
			}
			if files >= operationCensusMaxFiles {
				return fmt.Errorf("%s budget exceeded: captured files exceed %d", r.label, operationCensusMaxFiles)
			}
			if int64(len(file.Bytes)) > int64(operationCensusMaxSourceBytes)-bytesUsed {
				return fmt.Errorf("%s budget exceeded: captured source exceeds %d bytes", r.label, operationCensusMaxSourceBytes)
			}
			files++
			bytesUsed += int64(len(file.Bytes))
			index[file.Path] = file
		}
		// Re-derive the module archive checksum from the authenticated member
		// bytes. A verified result cannot substitute a different tree under
		// the same go.sum coordinate.
		treePaths := make([]string, 0, len(index))
		for rel := range index {
			treePaths = append(treePaths, rel)
		}
		sort.Strings(treePaths)
		h := sha256.New()
		prefix := tree.Module.Path + "@" + tree.Module.Version + "/"
		for _, rel := range treePaths {
			digest := strings.TrimPrefix(index[rel].Digest, "sha256:")
			rawDigest, err := hex.DecodeString(digest)
			if err != nil {
				return fmt.Errorf("verified module tree %s@%s file %q digest: %w",
					tree.Module.Path, tree.Module.Version, rel, err)
			}
			fmt.Fprintf(h, "%x  %s\n", rawDigest, prefix+rel)
		}
		if got := "h1:" + base64.StdEncoding.EncodeToString(h.Sum(nil)); got != tree.H1 {
			return fmt.Errorf("verified module tree %s@%s checksum does not reproduce from its authenticated members",
				tree.Module.Path, tree.Module.Version)
		}

		var moduleFile *modfile.File
		var language string
		switch tree.ArchiveCase {
		case "":
			if tree.ModuleFile != nil || tree.GoLanguage != "" {
				return fmt.Errorf("verified module tree %s@%s carries legacy metadata without a legacy case",
					tree.Module.Path, tree.Module.Version)
			}
			root, ok := index["go.mod"]
			if !ok {
				return fmt.Errorf("verified module tree %s@%s has no authenticated root go.mod",
					tree.Module.Path, tree.Module.Version)
			}
			parsed, err := modfile.Parse("go.mod", root.Bytes, nil)
			if err != nil {
				return fmt.Errorf("verified module tree %s@%s root go.mod: %w",
					tree.Module.Path, tree.Module.Version, err)
			}
			language, err = operationModuleGoModLanguage(parsed)
			if err != nil {
				return fmt.Errorf("verified module tree %s@%s root go.mod: %w",
					tree.Module.Path, tree.Module.Version, err)
			}
			moduleFile = parsed
		case OperationModuleArchiveLegacyCaseV1:
			if len(tree.ModuleFile) == 0 {
				return fmt.Errorf("verified legacy module tree %s@%s has no module-only go.mod",
					tree.Module.Path, tree.Module.Version)
			}
			if _, ok := index["go.mod"]; ok {
				return fmt.Errorf("verified legacy module tree %s@%s also carries a root go.mod",
					tree.Module.Path, tree.Module.Version)
			}
			if !version.IsValid(tree.GoLanguage) {
				return fmt.Errorf("verified legacy module tree %s@%s has no valid module language",
					tree.Module.Path, tree.Module.Version)
			}
			parsed, err := modfile.Parse("go.mod", tree.ModuleFile, nil)
			if err != nil {
				return fmt.Errorf("verified legacy module tree %s@%s module-only go.mod: %w",
					tree.Module.Path, tree.Module.Version, err)
			}
			derived, err := operationModuleGoModLanguage(parsed)
			if err != nil {
				return fmt.Errorf("verified legacy module tree %s@%s module-only go.mod: %w",
					tree.Module.Path, tree.Module.Version, err)
			}
			if derived != tree.GoLanguage {
				return fmt.Errorf("verified legacy module tree %s@%s language %q disagrees with its module-only go.mod %q",
					tree.Module.Path, tree.Module.Version, tree.GoLanguage, derived)
			}
			if files >= operationCensusMaxFiles {
				return fmt.Errorf("%s budget exceeded: captured files exceed %d", r.label, operationCensusMaxFiles)
			}
			if int64(len(tree.ModuleFile)) > int64(operationCensusMaxSourceBytes)-bytesUsed {
				return fmt.Errorf("%s budget exceeded: captured source exceeds %d bytes", r.label, operationCensusMaxSourceBytes)
			}
			files++
			bytesUsed += int64(len(tree.ModuleFile))
			language = derived
			moduleFile = parsed
		default:
			return fmt.Errorf("verified module tree %s@%s has unsupported archive case %q",
				tree.Module.Path, tree.Module.Version, tree.ArchiveCase)
		}
		if moduleFile == nil || moduleFile.Module == nil || strings.TrimSpace(moduleFile.Module.Mod.Path) == "" {
			return fmt.Errorf("verified module tree %s@%s has no module declaration",
				tree.Module.Path, tree.Module.Version)
		}
		if err := module.CheckPath(moduleFile.Module.Mod.Path); err != nil {
			return fmt.Errorf("verified module tree %s@%s module declaration %q: %w",
				tree.Module.Path, tree.Module.Version, moduleFile.Module.Mod.Path, err)
		}
		r.remoteTrees[tree.Module] = tree
		r.remoteFiles[tree.Module] = index
		r.remoteModules[tree.Module] = &operationCensusModule{file: moduleFile, goVersion: language}
	}

	for i := range r.moduleSources.Packages {
		if err := r.checkContext(); err != nil {
			return err
		}
		pp := &r.moduleSources.Packages[i]
		if err := checkOperationArchiveCoordinate(pp.Declared); err != nil {
			return fmt.Errorf("verified module package %q declared coordinate: %w", pp.ImportPath, err)
		}
		if err := checkOperationArchiveCoordinate(pp.Effective); err != nil {
			return fmt.Errorf("verified module package %q effective coordinate: %w", pp.ImportPath, err)
		}
		if err := module.CheckImportPath(pp.ImportPath); err != nil {
			return fmt.Errorf("verified module package import path %q: %w", pp.ImportPath, err)
		}
		if _, dup := r.remotePkgs[pp.ImportPath]; dup {
			return fmt.Errorf("duplicate verified module package %q", pp.ImportPath)
		}
		tree := r.remoteFiles[pp.Effective]
		if tree == nil {
			return fmt.Errorf("verified module package %q effective coordinate %s@%s has no authenticated tree",
				pp.ImportPath, pp.Effective.Path, pp.Effective.Version)
		}
		if pp.Directory != "" {
			clean := path.Clean(pp.Directory)
			if clean != pp.Directory || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") ||
				strings.HasPrefix(pp.Directory, "/") || strings.ContainsAny(pp.Directory, "\\\x00") {
				return fmt.Errorf("verified module package %q directory %q is not canonical",
					pp.ImportPath, pp.Directory)
			}
		}
		if !sort.StringsAreSorted(pp.Files) {
			return fmt.Errorf("verified module package %q files are not path-sorted", pp.ImportPath)
		}
		selected := make(map[string]bool, len(pp.Files))
		for _, rel := range pp.Files {
			if rel == "" || path.Clean(rel) != rel {
				return fmt.Errorf("verified module package %q file %q is not canonical", pp.ImportPath, rel)
			}
			if err := module.CheckFilePath(rel); err != nil {
				return fmt.Errorf("verified module package %q file %q: %w", pp.ImportPath, rel, err)
			}
			if operationModuleFileDir(rel) != pp.Directory {
				return fmt.Errorf("verified module package %q file %q is outside directory %q",
					pp.ImportPath, rel, pp.Directory)
			}
			base := path.Base(rel)
			if !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go") {
				return fmt.Errorf("verified module package %q file %q is not selected non-test Go source",
					pp.ImportPath, rel)
			}
			if selected[rel] {
				return fmt.Errorf("verified module package %q repeats file %q", pp.ImportPath, rel)
			}
			selected[rel] = true
			if _, ok := tree[rel]; !ok {
				return fmt.Errorf("verified module package %q selected file %q is missing from the authenticated tree",
					pp.ImportPath, rel)
			}
		}
		var extra []string
		for rel := range tree {
			if operationModuleFileDir(rel) != pp.Directory {
				continue
			}
			ext := strings.ToLower(path.Ext(path.Base(rel)))
			if operationModuleNativeExtension(ext) {
				return fmt.Errorf("verified module package %q directory holds native or compiled input %q",
					pp.ImportPath, rel)
			}
			base := path.Base(rel)
			if !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go") {
				continue
			}
			if !selected[rel] {
				extra = append(extra, rel)
			}
		}
		if len(extra) > 0 {
			sort.Strings(extra)
			return fmt.Errorf("verified module package %q authenticated directory holds eligible file %q outside the measured selection",
				pp.ImportPath, extra[0])
		}
		if !sort.StringsAreSorted(pp.Imports) {
			return fmt.Errorf("verified module package %q imports are not path-sorted", pp.ImportPath)
		}
		seenImports := make(map[string]bool, len(pp.Imports))
		for _, imported := range pp.Imports {
			if err := module.CheckImportPath(imported); err != nil {
				return fmt.Errorf("verified module package %q import %q: %w", pp.ImportPath, imported, err)
			}
			if imported == "C" || imported == "unsafe" {
				return fmt.Errorf("verified module package %q imports forbidden package %q", pp.ImportPath, imported)
			}
			if seenImports[imported] {
				return fmt.Errorf("verified module package %q repeats import %q", pp.ImportPath, imported)
			}
			seenImports[imported] = true
		}
		r.remotePkgs[pp.ImportPath] = pp
	}
	return nil
}

func (r *rootedSource) checkInventory() error {
	if len(r.inventory.Packages) > operationCensusMaxPackages {
		return fmt.Errorf("%s budget exceeded: inventory packages exceed %d", r.label, operationCensusMaxPackages)
	}
	r.inventoryPkgs = map[string]*affected.Package{}
	for i := range r.inventory.Packages {
		p := &r.inventory.Packages[i]
		if p.Standard {
			if p.Dir != "" {
				if !filepath.IsAbs(p.Dir) {
					return fmt.Errorf("language runtime package %q has a non-absolute source directory", p.ImportPath)
				}
				if _, err := operationRelative(r.snapshotRoot, p.Dir); err == nil {
					return fmt.Errorf("snapshot source package %q is mislabeled as language runtime", p.ImportPath)
				}
			}
			continue
		}
		if p.ImportPath == "" {
			return fmt.Errorf("admitted inventory holds a non-standard package with no import path")
		}
		r.inventoryPkgs[p.ImportPath] = p
	}
	if len(r.inventoryPkgs) == 0 {
		return fmt.Errorf("admitted inventory holds no non-standard package")
	}
	var extraPackages []string
	for importPath := range r.bundlePkgs {
		if r.inventoryPkgs[importPath] == nil {
			extraPackages = append(extraPackages, importPath)
		}
	}
	if len(extraPackages) > 0 {
		sort.Strings(extraPackages)
		return fmt.Errorf("captured package %q is not in the admitted inventory", extraPackages[0])
	}
	rootModuleFile := path.Join(r.binding.Scope.ModuleRoot, "go.mod")
	r.rootModuleFile = rootModuleFile
	rootModule, err := r.moduleFor(rootModuleFile)
	if err != nil {
		return err
	}
	if rootModule.file.Module == nil || rootModule.file.Module.Mod.Path != r.binding.ModulePath {
		return fmt.Errorf("root module declaration disagrees with the release module path")
	}
	if r.binding.Build.GoModDirective == "" {
		return fmt.Errorf("independent language directive is missing")
	}
	if rootModule.file.Go == nil || rootModule.file.Go.Version != r.binding.Build.GoModDirective {
		return fmt.Errorf("root module language directive disagrees with the independent release build")
	}
	compiler, err := operationCompilerLanguage(r.binding.Compiler)
	if err != nil {
		return err
	}
	r.compilerLang = compiler
	r.rootModule = rootModule

	paths := make([]string, 0, len(r.inventoryPkgs))
	for importPath := range r.inventoryPkgs {
		paths = append(paths, importPath)
	}
	sort.Strings(paths)
	for _, importPath := range paths {
		if err := r.checkContext(); err != nil {
			return err
		}
		p := r.inventoryPkgs[importPath]
		bundlePkg := r.bundlePkgs[importPath]
		if r.moduleSources != nil {
			declared, effective, remote, err := r.remoteOwnedPackage(p)
			if err != nil {
				return err
			}
			if remote {
				if bundlePkg != nil {
					return fmt.Errorf("remote-owned inventory package %q carries snapshot-anchored source", importPath)
				}
				pp := r.remotePkgs[importPath]
				if pp == nil {
					return fmt.Errorf("inventory package %q is remote-owned but has no verified module source", importPath)
				}
				if err := r.checkRemotePackage(p, declared, effective, pp); err != nil {
					return err
				}
				continue
			}
		}
		if bundlePkg == nil {
			if r.moduleSources == nil {
				return fmt.Errorf("inventory package %q has no anchored captured source", importPath)
			}
			return fmt.Errorf("local inventory package %q has no anchored captured source", importPath)
		}
		if err := r.checkPackage(p, bundlePkg); err != nil {
			return err
		}
	}
	if r.moduleSources != nil {
		var extraPackages []string
		for importPath := range r.remotePkgs {
			p := r.inventoryPkgs[importPath]
			if p == nil || r.bundlePkgs[importPath] != nil {
				extraPackages = append(extraPackages, importPath)
			}
		}
		if len(extraPackages) > 0 {
			sort.Strings(extraPackages)
			return fmt.Errorf("verified module package %q is not an admitted remote-owned package", extraPackages[0])
		}
		var extraTrees []string
		for coord := range r.remoteTrees {
			if !r.remoteTreeUsed[coord] {
				extraTrees = append(extraTrees, coord.Path+"@"+coord.Version)
			}
		}
		if len(extraTrees) > 0 {
			sort.Strings(extraTrees)
			return fmt.Errorf("verified module tree %q covers no admitted remote-owned package", extraTrees[0])
		}
	}
	return nil
}

// remoteOwnedPackage classifies one inventory package by module ownership
// under the pinned root module. Main-module and local-replacement packages
// are local; a non-main package without a local replacement is remote-owned.
// The on-disk path is not used for this decision: a remote-owned package can
// never be routed to local snapshot source merely because its measured
// directory happens to lie inside the snapshot.
func (r *rootedSource) remoteOwnedPackage(p *affected.Package) (module.Version, module.Version, bool, error) {
	if p.Module == nil {
		return module.Version{}, module.Version{}, false, fmt.Errorf("inventory package %q has no module ownership", p.ImportPath)
	}
	if p.Module.Main {
		return module.Version{}, module.Version{}, false, nil
	}
	declared := module.Version{Path: p.Module.Path, Version: p.Module.Version}
	if err := checkOperationArchiveCoordinate(declared); err != nil {
		return module.Version{}, module.Version{}, false, fmt.Errorf("inventory package %q declared owner: %w", p.ImportPath, err)
	}
	replacement, err := operationRootReplacement(r.rootModule.file, declared)
	if err != nil {
		return module.Version{}, module.Version{}, false, fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
	}
	if replacement == nil {
		return declared, declared, true, nil
	}
	if replacement.New.Version == "" {
		// A local replacement tree is anchored source, not a remote module
		// archive. checkPackage validates its exact ownership and location.
		return declared, module.Version{}, false, nil
	}
	effective := module.Version{Path: replacement.New.Path, Version: replacement.New.Version}
	if err := operationReplacementRecordMatches(p.Module.Replace, &effective); err != nil {
		return module.Version{}, module.Version{}, false, fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
	}
	return declared, effective, true, nil
}

// operationModuleEffectiveCacheDirectory reconstructs the module-cache tree
// suffix for one verified effective coordinate and module-relative package
// directory. The inventory-recalled package directory must end at this exact
// suffix; a different measured directory cannot borrow the verified archive.
func operationModuleEffectiveCacheDirectory(coord module.Version, directory string) (string, error) {
	if err := checkOperationArchiveCoordinate(coord); err != nil {
		return "", err
	}
	escapedPath, err := module.EscapePath(coord.Path)
	if err != nil {
		return "", fmt.Errorf("effective module path: %w", err)
	}
	escapedVersion, err := module.EscapeVersion(coord.Version)
	if err != nil {
		return "", fmt.Errorf("effective module version: %w", err)
	}
	name := escapedPath + "@" + escapedVersion
	if directory == "" {
		return name, nil
	}
	cleaned := path.Clean(directory)
	if cleaned != directory || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") ||
		strings.HasPrefix(directory, "/") || strings.ContainsAny(directory, "\\\x00") {
		return "", fmt.Errorf("module-relative package directory %q is not canonical", directory)
	}
	return path.Join(name, directory), nil
}

// checkRemotePackage binds one remote-owned inventory package to exactly one
// verified module package. The inventory-recalled directory must end at the
// verified effective cache coordinate plus module-relative package directory;
// the coordinate is recomputed from the inventory row and the pinned root
// go.mod replacement, so a serialized verified row never supplies authority by
// itself.
func (r *rootedSource) checkRemotePackage(p *affected.Package, declared, effective module.Version,
	pp *VerifiedOperationModulePackage) error {
	if p.Module == nil {
		return fmt.Errorf("inventory package %q has no module ownership", p.ImportPath)
	}
	if !filepath.IsAbs(p.Dir) {
		return fmt.Errorf("inventory package %q does not carry an absolute source directory", p.ImportPath)
	}
	if p.Name == "" || !token.IsIdentifier(p.Name) {
		return fmt.Errorf("inventory package %q has an invalid package name %q", p.ImportPath, p.Name)
	}
	if len(p.CgoFiles)+len(p.SFiles)+len(p.SysoFiles) > 0 {
		return fmt.Errorf("inventory package %q carries native source", p.ImportPath)
	}
	if len(p.CompiledGoFiles) > 0 {
		return fmt.Errorf("inventory package %q carries compiled source substitutions", p.ImportPath)
	}
	if len(p.IgnoredGoFiles) > 0 {
		return fmt.Errorf("inventory package %q has build-sensitive alternative source", p.ImportPath)
	}
	if len(p.GoFiles) == 0 {
		return fmt.Errorf("inventory package %q has no selected source", p.ImportPath)
	}
	directory, err := operationModulePackageDirectory(p.ImportPath, declared.Path)
	if err != nil {
		return fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
	}
	if pp.Directory != directory {
		return fmt.Errorf("verified module package %q directory %q disagrees with the measured module directory %q",
			p.ImportPath, pp.Directory, directory)
	}
	expectedDir, err := operationModuleEffectiveCacheDirectory(effective, directory)
	if err != nil {
		return fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
	}
	measuredDir := filepath.ToSlash(filepath.Clean(p.Dir))
	if measuredDir != expectedDir && !strings.HasSuffix(measuredDir, "/"+expectedDir) {
		return fmt.Errorf("inventory package %q directory %q does not match the verified effective module coordinate %s@%s directory %q",
			p.ImportPath, p.Dir, effective.Path, effective.Version, expectedDir)
	}
	if pp.Declared != declared {
		return fmt.Errorf("verified module package %q declared coordinate %s@%s disagrees with the inventory %s@%s",
			p.ImportPath, pp.Declared.Path, pp.Declared.Version, declared.Path, declared.Version)
	}
	var replacementTarget *module.Version
	if declared != effective {
		replacementTarget = &effective
	}
	if err := operationReplacementRecordMatches(p.Module.Replace, replacementTarget); err != nil {
		return fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
	}
	if pp.Effective != effective {
		return fmt.Errorf("verified module package %q effective coordinate %s@%s disagrees with the pinned root replacement %s@%s",
			p.ImportPath, pp.Effective.Path, pp.Effective.Version, effective.Path, effective.Version)
	}
	expected := make([]string, 0, len(p.GoFiles))
	seen := make(map[string]bool, len(p.GoFiles))
	for _, name := range p.GoFiles {
		if name == "" || path.Base(name) != name || !strings.HasSuffix(name, ".go") ||
			strings.HasSuffix(name, "_test.go") || strings.ContainsAny(name, "\\/\x00") {
			return fmt.Errorf("inventory package %q has ambiguous selected source %q", p.ImportPath, name)
		}
		rel := path.Join(directory, name)
		if seen[rel] {
			return fmt.Errorf("inventory package %q repeats selected source %q", p.ImportPath, name)
		}
		seen[rel] = true
		expected = append(expected, rel)
	}
	sort.Strings(expected)
	if len(expected) != len(pp.Files) {
		return fmt.Errorf("verified module package %q file set disagrees with the inventory", p.ImportPath)
	}
	for i := range expected {
		if expected[i] != pp.Files[i] {
			return fmt.Errorf("verified module package %q file set disagrees with the inventory", p.ImportPath)
		}
	}
	imports := append([]string(nil), p.Imports...)
	for _, imported := range imports {
		if imported == "C" || imported == "unsafe" {
			return fmt.Errorf("inventory package %q records forbidden import %q", p.ImportPath, imported)
		}
	}
	sort.Strings(imports)
	if len(imports) != len(pp.Imports) {
		return fmt.Errorf("verified module package %q import set disagrees with the inventory", p.ImportPath)
	}
	for i := range imports {
		if imports[i] != pp.Imports[i] {
			return fmt.Errorf("verified module package %q import set disagrees with the inventory", p.ImportPath)
		}
	}
	module := r.remoteModules[pp.Effective]
	if module == nil {
		return fmt.Errorf("verified module package %q effective coordinate has no authenticated module language", p.ImportPath)
	}
	if module.file.Module == nil ||
		(module.file.Module.Mod.Path != pp.Declared.Path && module.file.Module.Mod.Path != pp.Effective.Path) {
		return fmt.Errorf("verified module package %q module declaration disagrees with its declared/effective owner", p.ImportPath)
	}
	r.remoteTreeUsed[pp.Effective] = true
	return nil
}

func (r *rootedSource) checkPackage(p *affected.Package, bundlePkg *OperationSourcePackage) error {
	if p.Module == nil {
		return fmt.Errorf("inventory package %q has no module ownership", p.ImportPath)
	}
	if !filepath.IsAbs(p.Dir) {
		return fmt.Errorf("inventory package %q does not carry an absolute source directory", p.ImportPath)
	}
	dir, err := operationRelative(r.snapshotRoot, p.Dir)
	if err != nil {
		return fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
	}
	if bundlePkg.Directory != dir {
		return fmt.Errorf("captured package %q directory %q disagrees with the inventory %q", p.ImportPath, bundlePkg.Directory, dir)
	}
	if err := r.checkAncestry(dir); err != nil {
		return fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
	}
	if len(p.CgoFiles)+len(p.SFiles)+len(p.SysoFiles) > 0 {
		return fmt.Errorf("inventory package %q carries native source", p.ImportPath)
	}
	if len(p.CompiledGoFiles) > 0 {
		return fmt.Errorf("inventory package %q carries compiled source substitutions", p.ImportPath)
	}
	if len(p.IgnoredGoFiles) > 0 {
		return fmt.Errorf("inventory package %q has build-sensitive alternative source", p.ImportPath)
	}
	if len(p.GoFiles) == 0 {
		return fmt.Errorf("inventory package %q has no selected source", p.ImportPath)
	}

	expected := map[string]bool{}
	for _, name := range p.GoFiles {
		if path.Base(name) != name || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return fmt.Errorf("inventory package %q has ambiguous selected source %q", p.ImportPath, name)
		}
		rel := path.Join(dir, name)
		if expected[rel] {
			return fmt.Errorf("inventory package %q repeats selected source %q", p.ImportPath, name)
		}
		expected[rel] = true
	}

	moduleFile := operationModuleFile(r.manifest, dir)
	if moduleFile == "" {
		return fmt.Errorf("inventory package %q has no anchored module declaration", p.ImportPath)
	}
	if _, err := r.moduleFor(moduleFile); err != nil {
		return err
	}
	if p.ImportPath == r.binding.RootImportPath {
		rootDir := path.Clean(r.binding.PackageDir)
		scopeDir := path.Clean(path.Join(r.binding.Scope.ModuleRoot, strings.TrimPrefix(r.binding.Scope.Entrypoint, "./")))
		// "." is the canonical relative path of a repo-root package; every
		// other spelling still has to be clean, relative and exact.
		if r.binding.PackageDir == "" || rootDir == ".." || strings.HasPrefix(rootDir, "../") {
			return fmt.Errorf("independent %s directory is not canonical", r.rootLabel())
		}
		if rootDir != scopeDir {
			return fmt.Errorf("independent %s directory %q disagrees with its scope %q", r.rootLabel(), rootDir, scopeDir)
		}
		if dir != rootDir {
			return fmt.Errorf("%s package directory %q does not match pinned %q", r.rootLabel(), dir, rootDir)
		}
		if moduleFile != r.rootModuleFile || !p.Module.Main {
			return fmt.Errorf("%s package %q is not owned by the main module", r.rootLabel(), p.ImportPath)
		}
	}

	captured := map[string]bool{}
	for _, file := range bundlePkg.Files {
		if captured[file.Path] {
			return fmt.Errorf("captured package %q repeats file %q", p.ImportPath, file.Path)
		}
		captured[file.Path] = true
		if expected[file.Path] || file.Path == moduleFile {
			continue
		}
		return fmt.Errorf("captured package %q carries unrelated file %q", p.ImportPath, file.Path)
	}
	var missing []string
	for rel := range expected {
		if !captured[rel] {
			missing = append(missing, rel)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("captured package %q omits source bytes for %q", p.ImportPath, missing[0])
	}

	if bad := r.dirBadGo[dir]; bad != "" {
		return fmt.Errorf("inventory package %q has a non-regular Go source %q", p.ImportPath, bad)
	}
	directoryFiles := r.dirGoFiles[dir]
	if len(directoryFiles) != len(expected) {
		return fmt.Errorf("inventory package %q has build-sensitive alternative source in its directory", p.ImportPath)
	}
	for _, rel := range directoryFiles {
		if !expected[rel] {
			return fmt.Errorf("inventory package %q has anchored source %q outside its build selection", p.ImportPath, rel)
		}
	}

	module, err := r.moduleFor(moduleFile)
	if err != nil {
		return err
	}
	moduleDir := path.Dir(moduleFile)
	suffix := ""
	if dir != moduleDir {
		if moduleDir == "." || moduleDir == "" {
			suffix = dir
		} else {
			suffix = strings.TrimPrefix(dir, moduleDir+"/")
		}
	}
	if suffix == "." {
		suffix = ""
	}
	wantImportPath := module.file.Module.Mod.Path
	if suffix != "" {
		wantImportPath += "/" + suffix
	}
	if p.ImportPath != wantImportPath {
		return fmt.Errorf("inventory package %q disagrees with captured module ownership %q", p.ImportPath, wantImportPath)
	}
	if moduleFile == r.rootModuleFile {
		if !p.Module.Main || p.Module.Version != "" || p.Module.Replace != nil || p.Module.Path != r.binding.ModulePath {
			return fmt.Errorf("inventory package %q is not owned by the release main module", p.ImportPath)
		}
		return nil
	}
	if p.Module.Main {
		return fmt.Errorf("inventory package %q claims main-module ownership but is controlled by %q", p.ImportPath, moduleFile)
	}
	if p.Module.Path != module.file.Module.Mod.Path {
		return fmt.Errorf("inventory package %q declared module %q disagrees with captured nested module %q", p.ImportPath, p.Module.Path, module.file.Module.Mod.Path)
	}
	if p.Module.Replace == nil || p.Module.Replace.Version != "" {
		return fmt.Errorf("inventory package %q is not an anchored local replacement", p.ImportPath)
	}
	replacement := p.Module.Replace.Path
	if replacement == "" || filepath.IsAbs(replacement) || strings.Contains(replacement, "://") {
		return fmt.Errorf("inventory package %q has an out-of-tree replacement %q", p.ImportPath, replacement)
	}
	replacementDir := path.Clean(path.Join(path.Dir(r.rootModuleFile), filepath.ToSlash(replacement)))
	if replacementDir == ".." || strings.HasPrefix(replacementDir, "../") {
		return fmt.Errorf("inventory package %q replacement %q escapes the snapshot", p.ImportPath, replacement)
	}
	if replacementDir != path.Dir(moduleFile) {
		return fmt.Errorf("inventory package %q replacement directory %q disagrees with captured module %q", p.ImportPath, replacementDir, moduleFile)
	}
	if !r.rootHasReplacement(p.Module.Path, p.Module.Version, replacement) {
		return fmt.Errorf("root module has no exact require/replace entry for %q", p.ImportPath)
	}
	return nil
}

func (r *rootedSource) rootHasReplacement(modulePath, version, replacement string) bool {
	if r.rootModule == nil || r.rootModule.file == nil {
		return false
	}
	required := false
	for _, req := range r.rootModule.file.Require {
		if req.Mod.Path == modulePath && req.Mod.Version == version {
			required = true
			break
		}
	}
	if !required {
		return false
	}
	matched := false
	for _, replace := range r.rootModule.file.Replace {
		if replace.Old.Path != modulePath || (replace.Old.Version != "" && replace.Old.Version != version) {
			continue
		}
		if replace.New.Version != "" || replace.New.Path != replacement {
			return false
		}
		matched = true
	}
	return matched
}

func (r *rootedSource) checkAncestry(dir string) error {
	for dir != "." && dir != "" {
		entry, ok := r.manifest[dir]
		if !ok || entry.Kind != "dir" {
			return fmt.Errorf("source directory %q is not an anchored directory entry", dir)
		}
		dir = path.Dir(dir)
	}
	return nil
}

func (r *rootedSource) moduleFor(file string) (*operationCensusModule, error) {
	if module := r.modules[file]; module != nil {
		return module, nil
	}
	if file == "" {
		return nil, fmt.Errorf("controlling module file is missing")
	}
	raw, ok := r.bundleFiles[file]
	if !ok {
		return nil, fmt.Errorf("controlling module %q is not captured", file)
	}
	entry, ok := r.manifest[file]
	if !ok || entry.Kind != "file" {
		return nil, fmt.Errorf("controlling module %q is not an anchored regular file", file)
	}
	sum := sha256.Sum256(raw)
	if int64(len(raw)) != entry.Size || hex.EncodeToString(sum[:]) != entry.Payload {
		return nil, fmt.Errorf("controlling module %q bytes disagree with the snapshot manifest", file)
	}
	parsed, err := modfile.Parse(file, raw, nil)
	if err != nil {
		return nil, fmt.Errorf("controlling module %q: %w", file, err)
	}
	if parsed.Module == nil || strings.TrimSpace(parsed.Module.Mod.Path) == "" {
		return nil, fmt.Errorf("controlling module %q has no module declaration", file)
	}
	if parsed.Go == nil || strings.TrimSpace(parsed.Go.Version) == "" {
		return nil, fmt.Errorf("controlling module %q has no language directive", file)
	}
	lang := version.Lang("go" + parsed.Go.Version)
	if !version.IsValid(lang) {
		return nil, fmt.Errorf("controlling module %q language directive %q is invalid", file, parsed.Go.Version)
	}
	if r.modules == nil {
		r.modules = map[string]*operationCensusModule{}
	}
	module := &operationCensusModule{file: parsed, goVersion: lang}
	r.modules[file] = module
	return module, nil
}

func (r *rootedSource) loadSources() error {
	if r.modules == nil {
		r.modules = map[string]*operationCensusModule{}
	}
	if _, err := r.moduleFor(r.rootModuleFile); err != nil {
		return err
	}
	paths := make([]string, 0, len(r.inventoryPkgs))
	for importPath := range r.inventoryPkgs {
		paths = append(paths, importPath)
	}
	sort.Strings(paths)
	r.packages = make(map[string]*operationTypedPackage, len(paths))
	r.files = map[string]*operationFile{}
	for _, importPath := range paths {
		if err := r.checkContext(); err != nil {
			return err
		}
		inventoryPkg := r.inventoryPkgs[importPath]
		if bundlePkg := r.bundlePkgs[importPath]; bundlePkg != nil {
			dir, err := operationRelative(r.snapshotRoot, inventoryPkg.Dir)
			if err != nil {
				return err
			}
			moduleFile := operationModuleFile(r.manifest, dir)
			module, err := r.moduleFor(moduleFile)
			if err != nil {
				return err
			}
			sources := make([]operationCapturedSource, 0, len(inventoryPkg.GoFiles))
			for _, name := range inventoryPkg.GoFiles {
				rel := path.Join(dir, name)
				raw, ok := r.bundleFiles[rel]
				if !ok {
					return fmt.Errorf("captured source %q is missing", rel)
				}
				entry := r.manifest[rel]
				if entry.Kind != "file" {
					return fmt.Errorf("captured source %q is not an anchored regular file", rel)
				}
				sources = append(sources, operationCapturedSource{rel: rel, raw: raw})
			}
			tp, err := r.loadCapturedPackage(inventoryPkg, module.goVersion, sources)
			if err != nil {
				return err
			}
			r.packages[importPath] = tp
			continue
		}
		pp := r.remotePkgs[importPath]
		if pp == nil {
			return fmt.Errorf("inventory package %q has no anchored captured source", importPath)
		}
		module := r.remoteModules[pp.Effective]
		if module == nil {
			return fmt.Errorf("verified module package %q has no authenticated module language", importPath)
		}
		tree := r.remoteFiles[pp.Effective]
		sources := make([]operationCapturedSource, 0, len(pp.Files))
		for _, rel := range pp.Files {
			file, ok := tree[rel]
			if !ok {
				return fmt.Errorf("verified module package %q selected file %q is missing from the authenticated tree",
					importPath, rel)
			}
			sources = append(sources, operationCapturedSource{
				rel: operationRemoteFile(pp.Effective, rel), raw: file.Bytes, digest: file.Digest,
			})
		}
		tp, err := r.loadCapturedPackage(inventoryPkg, module.goVersion, sources)
		if err != nil {
			return err
		}
		r.packages[importPath] = tp
	}
	return nil
}

// operationCapturedSource is one selected Go file already anchored either by
// the snapshot manifest (digest empty, recomputed here) or by a verified
// module tree (digest is the authenticated SHA-256 and is checked again).
type operationCapturedSource struct {
	rel    string
	raw    []byte
	digest string
}

func (r *rootedSource) loadCapturedPackage(
	inventoryPkg *affected.Package,
	goVersion string,
	sources []operationCapturedSource,
) (*operationTypedPackage, error) {
	importPath := inventoryPkg.ImportPath
	tp := &operationTypedPackage{
		importPath: importPath,
		goVersion:  goVersion,
		info: &types.Info{
			Types:      map[ast.Expr]types.TypeAndValue{},
			Defs:       map[*ast.Ident]types.Object{},
			Uses:       map[*ast.Ident]types.Object{},
			Selections: map[*ast.SelectorExpr]*types.Selection{},
		},
		fileByAST: map[*ast.File]*operationFile{},
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].rel < sources[j].rel })
	imports := map[string]bool{}
	for _, source := range sources {
		if err := r.checkContext(); err != nil {
			return nil, err
		}
		rel, raw := source.rel, source.raw
		if bytes.Contains(raw, []byte("//go:")) || bytes.Contains(raw, []byte("// +build")) ||
			bytes.Contains(raw, []byte("//line ")) || bytes.Contains(raw, []byte("/*line ")) {
			return nil, fmt.Errorf("captured source %q carries a compiler/build/source-coordinate directive", rel)
		}
		file, err := parser.ParseFile(r.fset, rel, raw, 0)
		if err != nil {
			return nil, fmt.Errorf("captured source %q: %w", rel, err)
		}
		if file.Name.Name != inventoryPkg.Name {
			return nil, fmt.Errorf("captured source %q package name %q disagrees with inventory %q", rel, file.Name.Name, inventoryPkg.Name)
		}
		sum := sha256.Sum256(raw)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		if source.digest != "" && source.digest != digest {
			return nil, fmt.Errorf("captured source %q bytes disagree with their digest", rel)
		}
		of := &operationFile{rel: rel, digest: digest, ast: file}
		if previous := r.files[rel]; previous != nil {
			return nil, fmt.Errorf("captured source %q belongs to more than one package", rel)
		}
		r.files[rel] = of
		tp.fileByAST[file] = of
		tp.syntax = append(tp.syntax, file)
		for _, spec := range file.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return nil, fmt.Errorf("captured source %q has an invalid import path", rel)
			}
			if imported == "C" {
				return nil, fmt.Errorf("captured source %q imports native code", rel)
			}
			if imported == "unsafe" {
				return nil, fmt.Errorf("captured source %q imports unsafe", rel)
			}
			if r.inventoryPkgs[imported] == nil {
				return nil, fmt.Errorf("captured source %q has an explicit import without an anchored body: %s", rel, imported)
			}
			imports[imported] = true
		}
	}
	inventoryImports := map[string]bool{}
	for _, imported := range inventoryPkg.Imports {
		if imported == "C" {
			return nil, fmt.Errorf("inventory package %q records native code", importPath)
		}
		inventoryImports[imported] = true
		if r.inventoryPkgs[imported] == nil {
			return nil, fmt.Errorf("inventory package %q imports %q without an anchored body", importPath, imported)
		}
	}
	if len(imports) != len(inventoryImports) {
		return nil, fmt.Errorf("captured package %q import edges disagree with the inventory", importPath)
	}
	var extraImports []string
	for imported := range imports {
		if !inventoryImports[imported] {
			extraImports = append(extraImports, imported)
		}
	}
	if len(extraImports) > 0 {
		sort.Strings(extraImports)
		return nil, fmt.Errorf("captured package %q import %q is absent from the inventory", importPath, extraImports[0])
	}
	return tp, nil
}

// operationRemoteFile names one authenticated module-relative file in the
// census namespace. The coordinate prefix keeps identical module-relative
// paths from different modules from colliding in one declaration namespace.
func operationRemoteFile(coord module.Version, rel string) string {
	return path.Join("module", coord.Path+"@"+coord.Version, rel)
}

func (r *rootedSource) Import(importPath string) (*types.Package, error) {
	tp := r.packages[importPath]
	if tp == nil {
		return nil, fmt.Errorf("import %q has no anchored package body", importPath)
	}
	if tp.pkg != nil {
		return tp.pkg, nil
	}
	if tp.loading {
		return nil, fmt.Errorf("cyclic captured imports at %q", importPath)
	}
	tp.loading = true
	if version.Compare(tp.goVersion, r.compilerLang) > 0 {
		return nil, fmt.Errorf("captured package %q language version %s exceeds the pinned compiler %s", importPath, tp.goVersion, r.compilerLang)
	}
	config := types.Config{Importer: r, Sizes: r.sizes, GoVersion: tp.goVersion}
	pkg, err := config.Check(importPath, r.fset, tp.syntax, tp.info)
	if err != nil {
		return nil, fmt.Errorf("captured typecheck %s: %w", importPath, err)
	}
	tp.pkg = pkg
	tp.loading = false
	return pkg, nil
}

func (r *rootedSource) typecheck() error {
	if r.binding.Build.GOARCH == "" {
		return fmt.Errorf("pinned architecture is missing")
	}
	r.sizes = types.SizesFor("gc", r.binding.Build.GOARCH)
	if r.sizes == nil {
		return fmt.Errorf("unsupported pinned architecture %q", r.binding.Build.GOARCH)
	}
	paths := make([]string, 0, len(r.packages))
	for importPath := range r.packages {
		paths = append(paths, importPath)
	}
	sort.Strings(paths)
	for _, importPath := range paths {
		if err := r.checkContext(); err != nil {
			return err
		}
		if _, err := r.Import(importPath); err != nil {
			return err
		}
	}
	return nil
}

func (r *rootedSource) buildUnits() error {
	r.units = map[string]*operationUnit{}
	r.funcUnits = map[*types.Func]*operationUnit{}
	r.closures = map[*ast.FuncLit]*operationUnit{}
	libraryRoot := r.binding.Scope.IsLibraryRoot()
	var roots []*operationUnit
	var mainRoots []*operationUnit
	paths := make([]string, 0, len(r.packages))
	for importPath := range r.packages {
		paths = append(paths, importPath)
	}
	sort.Strings(paths)
	for _, importPath := range paths {
		if err := r.checkContext(); err != nil {
			return err
		}
		tp := r.packages[importPath]
		for _, file := range sortedOperationFiles(tp.fileByAST) {
			for _, decl := range file.ast.Decls {
				switch node := decl.(type) {
				case *ast.FuncDecl:
					obj, _ := tp.info.Defs[node.Name].(*types.Func)
					if obj == nil {
						continue
					}
					if node.Body == nil {
						continue
					}
					unit := r.newUnit(tp, file, operationUnitKind(node), operationUnitName(node), node.Pos(), node.End(), node, nil, node.Body)
					if node.Name.Name == "init" && node.Recv == nil {
						roots = append(roots, unit)
					}
					if importPath == r.binding.RootImportPath {
						if libraryRoot {
							// A library has no main entry. External callers can
							// start at any exported top-level function or method
							// of the admitted API package, so every exported one
							// is a root.
							if node.Name.IsExported() {
								roots = append(roots, unit)
							}
						} else if node.Name.Name == "main" && node.Recv == nil {
							signature, _ := obj.Type().(*types.Signature)
							if signature == nil || signature.Params().Len() != 0 || signature.Results().Len() != 0 {
								return fmt.Errorf("release main has a non-canonical signature")
							}
							mainRoots = append(mainRoots, unit)
						}
					}
				case *ast.GenDecl:
					if node.Tok != token.VAR {
						continue
					}
					for _, spec := range node.Specs {
						valueSpec, ok := spec.(*ast.ValueSpec)
						if !ok || len(valueSpec.Values) == 0 {
							continue
						}
						unit := r.newUnit(tp, file, "initializer", operationInitializerName(valueSpec), valueSpec.Pos(), valueSpec.End(), nil, valueSpec.Values, nil)
						roots = append(roots, unit)
					}
				}
			}
		}
	}
	if !libraryRoot && len(mainRoots) != 1 {
		return fmt.Errorf("rooted closure has %d main roots; exactly one expected", len(mainRoots))
	}
	if len(r.units) > operationCensusMaxUnits {
		return fmt.Errorf("%s budget exceeded: units exceed %d", r.label, operationCensusMaxUnits)
	}
	if !libraryRoot {
		roots = append(roots, mainRoots[0])
	}
	sort.Slice(roots, func(i, j int) bool { return operationUnitLess(roots[i], roots[j]) })
	r.roots = roots
	return nil
}

func (r *rootedSource) newUnit(tp *operationTypedPackage, file *operationFile, kind, name string, pos, end token.Pos, fn *ast.FuncDecl, values []ast.Expr, node ast.Node) *operationUnit {
	start := r.fset.PositionFor(pos, false).Offset
	stop := r.fset.PositionFor(end, false).Offset
	id := fmt.Sprintf("%s:%s@%s:%d-%d", tp.importPath, name, file.rel, start, stop)
	unit := &operationUnit{
		id: id, packagePath: tp.importPath, name: name, kind: kind,
		file: file, start: start, end: stop, values: values, node: node,
	}
	r.units[id] = unit
	if fn != nil {
		if obj, ok := tp.info.Defs[fn.Name].(*types.Func); ok {
			r.funcUnits[obj] = unit
		}
	}
	return unit
}

func operationUnitKind(fn *ast.FuncDecl) string {
	switch {
	case fn.Recv != nil:
		return "method"
	case fn.Name.Name == "init":
		return "init"
	case fn.Name.Name == "main":
		return "main"
	default:
		return "func"
	}
}

func operationUnitName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := operationReceiverName(fn.Recv.List[0].Type)
	if recv == "" {
		return fn.Name.Name
	}
	return recv + "." + fn.Name.Name
}

func operationReceiverName(expr ast.Expr) string {
	star := false
	for {
		switch e := expr.(type) {
		case *ast.StarExpr:
			star = !star
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		case *ast.Ident:
			if star {
				return "*" + e.Name
			}
			return e.Name
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		default:
			return ""
		}
	}
}

func operationInitializerName(spec *ast.ValueSpec) string {
	names := make([]string, 0, len(spec.Names))
	for _, name := range spec.Names {
		names = append(names, name.Name)
	}
	return "var:" + strings.Join(names, ",")
}

func sortedOperationFiles(byAST map[*ast.File]*operationFile) []*operationFile {
	files := make([]*operationFile, 0, len(byAST))
	for _, file := range byAST {
		files = append(files, file)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	return files
}

func (r *operationCensusReplay) resolveSubjects(subjects []OperationSymbol) error {
	r.subjects = nil
	r.subjectByFunc = map[*types.Func]int{}
	seen := map[string]bool{}
	for _, symbol := range sortedOperationSymbols(subjects) {
		if err := r.checkContext(); err != nil {
			return err
		}
		key := operationSymbolKey(symbol)
		if seen[key] {
			continue
		}
		seen[key] = true
		subject := &operationResolvedSubject{symbol: symbol, status: OperationCensusUnresolved}
		r.subjects = append(r.subjects, subject)
		if err := r.resolveSubject(subject); err != nil {
			subject.reason = err.Error()
			continue
		}
		if unit := r.unitForFunc(subject.fn); unit != nil && r.libraryRootUnit(unit) {
			// An exported library/API root is directly reachable by an
			// external caller. Selecting it as a root is a possible invocation
			// and can never support NO_INVOCATION_ROUTE.
			subject.status = OperationCensusMayInvoke
			subject.reason = "the declared operation is an exported library/API root and may be invoked by an external caller"
			subject.site = &OperationCensusSite{
				Package: subject.symbol.Package, Unit: unit.id,
				File: subject.declaration.File, Digest: subject.declaration.Digest,
				ByteStart: subject.declaration.ByteStart, ByteEnd: subject.declaration.ByteEnd,
			}
		} else {
			subject.status = OperationCensusNoInvocationRoute
		}
		r.subjectByFunc[subject.fn.Origin()] = len(r.subjects) - 1
	}
	return nil
}

// libraryRootUnit reports whether this unit is one of the admitted library/API
// boundary units. Release scopes return false: their roots are main, init and
// package initializers, not arbitrary exported API methods.
func (r *operationCensusReplay) libraryRootUnit(unit *operationUnit) bool {
	if unit == nil || !r.binding.Scope.IsLibraryRoot() {
		return false
	}
	for _, root := range r.roots {
		if root == unit {
			return true
		}
	}
	return false
}

func (r *operationCensusReplay) resolveSubject(subject *operationResolvedSubject) error {
	symbol := subject.symbol
	if err := symbol.validate(); err != nil {
		return err
	}
	tp := r.packages[symbol.Package]
	if tp == nil {
		return fmt.Errorf("operation package %q is not in the admitted captured closure", symbol.Package)
	}
	owner, ok := r.ownerFor(symbol.Package)
	if !ok {
		return fmt.Errorf("operation package %q has no admitted identity owner", symbol.Package)
	}
	subject.owner = owner
	obj := tp.pkg.Scope().Lookup(symbol.Receiver)
	typeName, ok := obj.(*types.TypeName)
	if !ok {
		return fmt.Errorf("operation receiver %q is not a declared named type", symbol.Receiver)
	}
	named, ok := types.Unalias(typeName.Type()).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != symbol.Package || named.Obj().Name() != symbol.Receiver {
		return fmt.Errorf("operation receiver %q does not resolve to a named type in %s", symbol.Receiver, symbol.Package)
	}
	var found *types.Func
	kindMismatch := false
	for i := 0; i < named.NumMethods(); i++ {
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
			return fmt.Errorf("operation %s.%s declared receiver kind disagrees with pointer=%t", symbol.Receiver, symbol.Member, symbol.Pointer)
		}
		return fmt.Errorf("operation %s.%s is not declared in %s", symbol.Receiver, symbol.Member, symbol.Package)
	}
	if r.unitForFunc(found) == nil {
		return fmt.Errorf("declared operation %s.%s has no captured typed body", symbol.Receiver, symbol.Member)
	}
	declaration := r.declarationForFunc(found)
	if declaration.File == "" {
		return fmt.Errorf("declared operation %s.%s has no anchored source span", symbol.Receiver, symbol.Member)
	}
	subject.fn = found
	subject.declaration = declaration
	return nil
}

func (r *rootedSource) unitForFunc(fn *types.Func) *operationUnit {
	if fn == nil {
		return nil
	}
	return r.funcUnits[fn.Origin()]
}

func (r *operationCensusReplay) ownerFor(importPath string) (OperationOwner, bool) {
	pkg := r.inventoryPkgs[importPath]
	if pkg == nil || pkg.Module == nil {
		return OperationOwner{}, false
	}
	module := *pkg.Module
	owner := OperationOwner{
		Package:          importPath,
		DeclaredPath:     module.Path,
		DeclaredVersion:  module.Version,
		EffectivePath:    module.EffectivePath(),
		EffectiveVersion: module.EffectiveVersion(),
	}
	if bundlePkg := r.bundlePkgs[importPath]; bundlePkg != nil {
		owner.Directory = bundlePkg.Directory
	} else if remotePkg := r.remotePkgs[importPath]; remotePkg != nil {
		owner.Directory = operationRemoteFile(remotePkg.Effective, remotePkg.Directory)
		owner.EffectivePath = remotePkg.Effective.Path
		owner.EffectiveVersion = remotePkg.Effective.Version
		return owner, true
	} else {
		return OperationOwner{}, false
	}
	if module.Replace != nil {
		owner.EffectivePath = module.Replace.Path
		owner.EffectiveVersion = ""
		owner.LocalReplacement = module.Replace.Version == "" && !filepath.IsAbs(module.Replace.Path)
		if owner.LocalReplacement {
			owner.ReplacementDir = path.Clean(path.Join(path.Dir(r.rootModuleFile), filepath.ToSlash(module.Replace.Path)))
		}
	}
	return owner, true
}

func (r *rootedSource) declarationForFunc(fn *types.Func) OperationDeclaration {
	declaration := OperationDeclaration{}
	if fn == nil {
		return declaration
	}
	fn = fn.Origin()
	if fn.Pkg() != nil {
		declaration.Package = fn.Pkg().Path()
	}
	declaration.Member = fn.Name()
	if signature, ok := fn.Type().(*types.Signature); ok && signature.Recv() != nil {
		recv := signature.Recv().Type()
		if pointer, ok := recv.(*types.Pointer); ok {
			declaration.Pointer = true
			recv = pointer.Elem()
		}
		if named, ok := types.Unalias(recv).(*types.Named); ok && named.Obj() != nil {
			declaration.Receiver = named.Obj().Name()
		}
	}
	pos := r.fset.PositionFor(fn.Pos(), false)
	if file := r.files[pos.Filename]; file != nil {
		declaration.File = file.rel
		declaration.Digest = file.digest
		declaration.ByteStart = pos.Offset
		declaration.ByteEnd = pos.Offset
		if unit := r.unitForFunc(fn); unit != nil && unit.file == file {
			declaration.ByteStart = unit.start
			declaration.ByteEnd = unit.end
		}
	}
	return declaration
}

func (r *operationCensusReplay) walk() error {
	r.visits = map[string]bool{}
	r.hitSites = map[int][]OperationCensusSite{}
	for _, root := range r.roots {
		if err := r.enqueue(&operationVisit{unit: root, pkg: r.packages[root.packagePath], bindings: map[types.Object]operationBinding{}, root: true}); err != nil {
			return err
		}
	}
	for len(r.pending) > 0 {
		if err := r.ctx.Err(); err != nil {
			return fmt.Errorf("operation census canceled: %v", err)
		}
		visit := r.pending[0]
		r.pending = r.pending[1:]
		if err := r.visit(visit); err != nil {
			return err
		}
	}
	return nil
}

func (r *operationCensusReplay) enqueue(visit *operationVisit) error {
	if visit == nil || visit.unit == nil || visit.pkg == nil {
		return fmt.Errorf("operation census lost a rooted unit")
	}
	key := operationVisitKey(visit)
	if r.visits[key] {
		return nil
	}
	if r.visitCount >= operationCensusMaxVisits {
		return fmt.Errorf("operation census budget exceeded: visits exceed %d", operationCensusMaxVisits)
	}
	r.visits[key] = true
	r.visitCount++
	visit.aliases = r.localAliases(visit)
	visit.mutable = r.mutableBindings(visit)
	r.pending = append(r.pending, visit)
	return nil
}

func operationVisitKey(visit *operationVisit) string {
	bindings := operationBindingStrings(visit.bindings)
	return visit.unit.id + "|" + strings.Join(bindings, ",")
}

func operationBindingStrings(bindings map[types.Object]operationBinding) []string {
	if len(bindings) == 0 {
		return nil
	}
	out := make([]string, 0, len(bindings))
	for object, binding := range bindings {
		out = append(out, fmt.Sprintf("%s=%s@%s:%d", object.Name(), types.TypeString(binding.concrete, nil), binding.incoming.File, binding.incoming.ByteStart))
	}
	sort.Strings(out)
	return out
}

func (r *operationCensusReplay) visit(visit *operationVisit) error {
	if r.nodeCount > operationCensusMaxNodes {
		return fmt.Errorf("operation census budget exceeded: AST nodes exceed %d", operationCensusMaxNodes)
	}
	r.visitedRows = append(r.visitedRows, OperationVisitedUnit{
		Package: visit.pkg.importPath, Unit: visit.unit.id, Name: visit.unit.name, Root: visit.root,
		File: visit.unit.file.rel, Digest: visit.unit.file.digest,
		ByteStart: visit.unit.start, ByteEnd: visit.unit.end,
		Bindings: operationBindingStrings(visit.bindings),
	})
	allowed := map[*ast.Ident]bool{}
	allowedLits := map[*ast.FuncLit]bool{}
	inspect := func(node ast.Node) {
		if node == nil {
			return
		}
		ast.Inspect(node, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			r.nodeCount++
			if r.nodeCount%4096 == 0 {
				if err := r.ctx.Err(); err != nil {
					r.setLimit(fmt.Errorf("operation census canceled: %v", err))
					return false
				}
			}
			if r.nodeCount > operationCensusMaxNodes {
				r.setLimit(fmt.Errorf("operation census budget exceeded: AST nodes exceed %d", operationCensusMaxNodes))
				return false
			}
			switch x := n.(type) {
			case *ast.CallExpr:
				r.handleCall(visit, x, allowed, allowedLits)
			case *ast.RangeStmt:
				r.handleRange(visit, x, allowed, allowedLits)
			case *ast.Ident:
				if index, ok := r.subjectIndex(visit.pkg.info.Uses[x]); ok && !allowed[x] {
					r.addOpaque(visit, x, fmt.Sprintf("subject %s is referenced as a function value", r.subjects[index].symbolString()), "")
				}
			case *ast.SelectorExpr:
				selection := visit.pkg.info.Selections[x]
				if selection == nil || selection.Kind() != types.MethodExpr {
					return true
				}
				if index, ok := r.subjectIndex(selection.Obj()); ok && !allowed[x.Sel] {
					r.addOpaque(visit, x, fmt.Sprintf("subject %s is referenced as a method expression", r.subjects[index].symbolString()), "")
				}
			case *ast.FuncLit:
				if !allowedLits[x] {
					r.addOpaque(visit, x, "function literal can execute through an indirect route", "")
				}
				return false
			}
			return true
		})
	}
	if visit.unit.node != nil {
		inspect(visit.unit.node)
	}
	for _, value := range visit.unit.values {
		inspect(value)
	}
	return r.limitErr
}

func (s *operationResolvedSubject) symbolString() string {
	pointer := ""
	if s.symbol.Pointer {
		pointer = "*"
	}
	return s.symbol.Package + "." + s.symbol.Receiver + pointer + "." + s.symbol.Member
}

func (r *operationCensusReplay) handleRange(visit *operationVisit, statement *ast.RangeStmt, allowed map[*ast.Ident]bool, allowedLits map[*ast.FuncLit]bool) {
	isFunction, unknown := operationRangeOperand(visit.pkg.info.TypeOf(statement.X))
	if unknown {
		r.addOpaque(visit, statement.X, "range over a type-parameter operand is unsupported", "")
		return
	}
	if !isFunction {
		return
	}
	fun := operationCalleeExpr(statement.X)
	if literal, ok := fun.(*ast.FuncLit); ok {
		allowedLits[literal] = true
		unit := r.rootedSource.closureUnit(visit.pkg, visit.unit.file, literal)
		if unit == nil {
			r.addOpaque(visit, statement.X, "range iterator has no captured body", "")
			return
		}
		if err := r.enqueue(&operationVisit{unit: unit, pkg: visit.pkg, bindings: map[types.Object]operationBinding{}}); err != nil {
			r.setLimit(err)
		}
		return
	}
	obj := operationCalleeObject(visit.pkg.info, fun)
	callee, ok := obj.(*types.Func)
	if !ok {
		r.addOpaque(visit, statement.X, "range over a function value is unsupported", "")
		return
	}
	r.allowDirectCallee(fun, allowed)
	site := r.site(visit.pkg.importPath, visit.unit.id, statement.X)
	r.addCall(visit, callee, site, "range")
	if operationGenericFunction(callee) {
		r.addOpaque(visit, statement.X, "generic iterator instantiation is unsupported", callee.Name())
	}
	r.hit(callee, site)
	unit := r.unitForFunc(callee)
	if unit == nil {
		r.addOpaque(visit, statement.X, "range iterator has no captured body", callee.Name())
		return
	}
	if err := r.enqueue(&operationVisit{unit: unit, pkg: r.packages[unit.packagePath], bindings: map[types.Object]operationBinding{}}); err != nil {
		r.setLimit(err)
	}
}

func operationRangeOperand(t types.Type) (isFunction, unknown bool) {
	if t == nil {
		return false, false
	}
	t = types.Unalias(t)
	if _, ok := t.(*types.TypeParam); ok {
		return false, true
	}
	_, ok := t.Underlying().(*types.Signature)
	return ok, false
}

func operationGenericFunction(fn *types.Func) bool {
	if fn == nil {
		return false
	}
	signature, _ := fn.Origin().Type().(*types.Signature)
	if signature == nil {
		return false
	}
	return signature.TypeParams().Len() > 0 || (signature.Recv() != nil && operationContainsTypeParam(signature.Recv().Type()))
}

func (r *operationCensusReplay) handleCall(visit *operationVisit, call *ast.CallExpr, allowed map[*ast.Ident]bool, allowedLits map[*ast.FuncLit]bool) {
	fun := operationCalleeExpr(call.Fun)
	if typeAndValue, ok := visit.pkg.info.Types[fun]; ok && typeAndValue.IsType() {
		return
	}
	if literal, ok := fun.(*ast.FuncLit); ok {
		allowedLits[literal] = true
		unit := r.rootedSource.closureUnit(visit.pkg, visit.unit.file, literal)
		if unit != nil {
			bindings := r.closureBindings(visit, call, literal)
			if err := r.enqueue(&operationVisit{unit: unit, pkg: visit.pkg, bindings: bindings}); err != nil {
				r.setLimit(err)
			}
		}
		return
	}
	obj := operationCalleeObject(visit.pkg.info, fun)
	if obj == nil {
		r.addOpaque(visit, call, "call target cannot be resolved statically", "")
		return
	}
	switch callee := obj.(type) {
	case *types.Builtin:
		return
	case *types.TypeName:
		return
	case *types.Func:
		r.allowDirectCallee(fun, allowed)
		r.handleFunctionCall(visit, call, fun, callee)
	default:
		r.addOpaque(visit, call, "call through a function value", obj.String())
	}
}

func (r *operationCensusReplay) allowDirectCallee(fun ast.Expr, allowed map[*ast.Ident]bool) {
	switch expr := fun.(type) {
	case *ast.Ident:
		allowed[expr] = true
	case *ast.SelectorExpr:
		allowed[expr.Sel] = true
	}
}

func (r *operationCensusReplay) handleFunctionCall(visit *operationVisit, call *ast.CallExpr, fun ast.Expr, callee *types.Func) {
	callee = callee.Origin()
	site := r.site(visit.pkg.importPath, visit.unit.id, call)
	var selection *types.Selection
	var selector *ast.SelectorExpr
	if expr, ok := fun.(*ast.SelectorExpr); ok {
		selector = expr
		selection = visit.pkg.info.Selections[expr]
	}
	switch {
	case selection != nil && selection.Kind() == types.MethodExpr:
		var receiver ast.Expr
		if len(call.Args) > 0 {
			receiver = call.Args[0]
		}
		if operationIsInterface(selection.Recv()) {
			r.handleInterfaceDispatch(visit, call, callee, receiver, site, 1)
			return
		}
		r.addCall(visit, callee, site, "direct")
		r.hit(callee, site)
		r.enqueueCall(visit, call, callee, 1)
	case selection != nil && selection.Kind() == types.MethodVal && operationIsInterface(selection.Recv()):
		r.handleInterfaceDispatch(visit, call, callee, selector.X, site, 0)
	default:
		r.addCall(visit, callee, site, "direct")
		r.hit(callee, site)
		r.enqueueCall(visit, call, callee, 0)
	}
}

func (r *operationCensusReplay) handleInterfaceDispatch(visit *operationVisit, call *ast.CallExpr, iface *types.Func, receiver ast.Expr, site OperationCensusSite, argOffset int) {
	concrete, ok := r.resolveConcrete(receiver, visit, 0)
	if !ok || concrete.typ == nil {
		r.addCall(visit, iface, site, "interface-unresolved")
		r.addOpaque(visit, call, "interface dispatch has no admitted concrete receiver", iface.Name())
		return
	}
	selection := types.NewMethodSet(concrete.typ).Lookup(iface.Pkg(), iface.Name())
	if selection == nil {
		r.addCall(visit, iface, site, "interface-unresolved")
		r.addOpaque(visit, call, "concrete method set does not select the interface member", types.TypeString(concrete.typ, nil))
		return
	}
	selected, ok := selection.Obj().(*types.Func)
	if !ok {
		r.addCall(visit, iface, site, "interface-unresolved")
		r.addOpaque(visit, call, "interface selection did not resolve to a declared method", types.TypeString(concrete.typ, nil))
		return
	}
	selected = selected.Origin()
	incoming := concrete.incoming
	if incoming.File == "" {
		incoming = site
	}
	r.adoptionRows = append(r.adoptionRows, OperationReceiverAdoption{
		Incoming: incoming,
		Formal:   concrete.formal,
		Concrete: types.TypeString(concrete.typ, nil),
		Dispatch: site,
		Selected: r.declarationForFunc(selected),
		Bindings: operationBindingStrings(visit.bindings),
	})
	r.addCall(visit, selected, site, "interface")
	r.hit(selected, site)
	r.enqueueCall(visit, call, selected, argOffset)
}

func (r *operationCensusReplay) addCall(visit *operationVisit, callee *types.Func, site OperationCensusSite, dispatch string) {
	if r.callCount >= operationCensusMaxCalls {
		r.setLimit(fmt.Errorf("operation census budget exceeded: call rows exceed %d", operationCensusMaxCalls))
		return
	}
	r.callCount++
	r.callRows = append(r.callRows, OperationCallRow{
		CallerPackage: visit.pkg.importPath,
		CallerUnit:    visit.unit.id,
		Site:          site,
		Callee:        r.declarationForFunc(callee),
		Dispatch:      dispatch,
		Bindings:      operationBindingStrings(visit.bindings),
	})
}

func (r *operationCensusReplay) hit(callee *types.Func, site OperationCensusSite) {
	index, ok := r.subjectIndex(callee)
	if !ok {
		return
	}
	r.hitSites[index] = append(r.hitSites[index], site)
}

func (r *operationCensusReplay) subjectIndex(object types.Object) (int, bool) {
	fn, ok := object.(*types.Func)
	if !ok || fn == nil {
		return 0, false
	}
	index, ok := r.subjectByFunc[fn.Origin()]
	return index, ok
}

func (r *operationCensusReplay) enqueueCall(visit *operationVisit, call *ast.CallExpr, callee *types.Func, argOffset int) {
	unit := r.unitForFunc(callee)
	if unit == nil {
		r.addOpaque(visit, call, "resolved call target has no captured body", r.declarationForFunc(callee).String())
		return
	}
	bindings := map[types.Object]operationBinding{}
	signature, _ := callee.Type().(*types.Signature)
	if signature == nil {
		return
	}
	if operationGenericFunction(callee) {
		r.addOpaque(visit, call, "generic instantiation dispatch is unsupported", callee.Name())
	}
	params := signature.Params()
	for i := 0; i < params.Len(); i++ {
		formal := params.At(i)
		if operationContainsTypeParam(formal.Type()) {
			r.addOpaque(visit, call, "generic parameter dispatch is unsupported", formal.Name())
			continue
		}
		if !operationIsInterface(formal.Type()) {
			continue
		}
		argIndex := i + argOffset
		if argIndex >= len(call.Args) {
			continue
		}
		concrete, ok := r.resolveConcrete(call.Args[argIndex], visit, 0)
		if !ok {
			continue
		}
		bindings[formal] = operationBinding{
			concrete: concrete.typ,
			incoming: r.site(visit.pkg.importPath, visit.unit.id, call),
			formal:   formal.Name(),
		}
	}
	if err := r.enqueue(&operationVisit{unit: unit, pkg: r.packages[unit.packagePath], bindings: bindings}); err != nil {
		r.setLimit(err)
		return
	}
}

func (r *rootedSource) closureUnit(pkg *operationTypedPackage, file *operationFile, literal *ast.FuncLit) *operationUnit {
	if unit := r.closures[literal]; unit != nil {
		return unit
	}
	start := r.fset.PositionFor(literal.Pos(), false).Offset
	stop := r.fset.PositionFor(literal.End(), false).Offset
	id := fmt.Sprintf("%s:func literal@%s:%d-%d", pkg.importPath, file.rel, start, stop)
	if existing := r.units[id]; existing != nil {
		return existing
	}
	unit := &operationUnit{
		id: id, packagePath: pkg.importPath, name: "func literal", kind: "closure",
		file: file, start: start, end: stop, node: literal.Body,
	}
	r.units[id] = unit
	r.closures[literal] = unit
	return unit
}

func (r *operationCensusReplay) closureBindings(visit *operationVisit, call *ast.CallExpr, literal *ast.FuncLit) map[types.Object]operationBinding {
	bindings := map[types.Object]operationBinding{}
	if literal.Type.Params == nil {
		return bindings
	}
	index := 0
	for _, field := range literal.Type.Params.List {
		fieldType := visit.pkg.info.TypeOf(field.Type)
		if fieldType == nil {
			index += len(field.Names)
			continue
		}
		for _, name := range field.Names {
			formal, _ := visit.pkg.info.Defs[name].(*types.Var)
			if formal != nil && operationIsInterface(fieldType) && index < len(call.Args) && !call.Ellipsis.IsValid() {
				if concrete, ok := r.resolveConcrete(call.Args[index], visit, 0); ok {
					bindings[formal] = operationBinding{concrete: concrete.typ, incoming: r.site(visit.pkg.importPath, visit.unit.id, call), formal: formal.Name()}
				}
			}
			index++
		}
	}
	return bindings
}

func (r *operationCensusReplay) resolveConcrete(expr ast.Expr, visit *operationVisit, depth int) (operationConcrete, bool) {
	if expr == nil || depth > 8 {
		return operationConcrete{}, false
	}
	expr = operationUnparen(expr)
	if expr == nil {
		return operationConcrete{}, false
	}
	if typeAndValue, ok := visit.pkg.info.Types[expr]; ok && typeAndValue.Type != nil {
		concrete := types.Unalias(typeAndValue.Type)
		if operationIsConcreteType(concrete) {
			return operationConcrete{typ: concrete}, true
		}
	}
	switch node := expr.(type) {
	case *ast.Ident:
		object := visit.pkg.info.ObjectOf(node)
		if binding, ok := visit.bindings[object]; ok {
			if visit.mutable[object] {
				return operationConcrete{}, false
			}
			return operationConcrete{typ: binding.concrete, incoming: binding.incoming, formal: binding.formal}, true
		}
		if rhs, ok := visit.aliases[object]; ok {
			return r.resolveConcrete(rhs, visit, depth+1)
		}
	case *ast.CallExpr:
		if !operationIsInterface(visit.pkg.info.TypeOf(node)) || len(node.Args) != 1 {
			break
		}
		if typeAndValue, ok := visit.pkg.info.Types[node.Fun]; !ok || !typeAndValue.IsType() {
			break
		}
		if argType := visit.pkg.info.TypeOf(node.Args[0]); argType != nil && operationIsConcreteType(argType) {
			return operationConcrete{typ: types.Unalias(argType)}, true
		}
		return r.resolveConcrete(node.Args[0], visit, depth+1)
	case *ast.TypeAssertExpr:
		return operationConcrete{}, false
	}
	return operationConcrete{}, false
}

func operationIsConcreteType(t types.Type) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	switch t.(type) {
	case *types.TypeParam:
		return false
	}
	switch underlying := t.Underlying().(type) {
	case *types.Interface, *types.TypeParam:
		return false
	case *types.Basic:
		if underlying.Info()&types.IsUntyped != 0 {
			return false
		}
	}
	return true
}

func operationIsInterface(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := types.Unalias(t).Underlying().(*types.Interface)
	return ok
}

func operationContainsTypeParam(t types.Type) bool {
	return operationTypeHasParam(t, map[types.Type]bool{})
}

func operationTypeHasParam(t types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	if seen[t] {
		return false
	}
	seen[t] = true
	switch typed := t.(type) {
	case *types.TypeParam:
		return true
	case *types.Pointer:
		return operationTypeHasParam(typed.Elem(), seen)
	case *types.Slice:
		return operationTypeHasParam(typed.Elem(), seen)
	case *types.Array:
		return operationTypeHasParam(typed.Elem(), seen)
	case *types.Map:
		return operationTypeHasParam(typed.Key(), seen) || operationTypeHasParam(typed.Elem(), seen)
	case *types.Chan:
		return operationTypeHasParam(typed.Elem(), seen)
	case *types.Named:
		for i := 0; i < typed.TypeArgs().Len(); i++ {
			if operationTypeHasParam(typed.TypeArgs().At(i), seen) {
				return true
			}
		}
	case *types.Signature:
		if operationTypeHasParam(typed.Params(), seen) || operationTypeHasParam(typed.Results(), seen) {
			return true
		}
		if typed.Recv() != nil && operationTypeHasParam(typed.Recv().Type(), seen) {
			return true
		}
	case *types.Tuple:
		for i := 0; i < typed.Len(); i++ {
			if operationTypeHasParam(typed.At(i).Type(), seen) {
				return true
			}
		}
	case *types.Struct:
		for i := 0; i < typed.NumFields(); i++ {
			if operationTypeHasParam(typed.Field(i).Type(), seen) {
				return true
			}
		}
	case *types.Interface:
		for i := 0; i < typed.NumMethods(); i++ {
			if operationTypeHasParam(typed.Method(i).Type(), seen) {
				return true
			}
		}
		for i := 0; i < typed.NumEmbeddeds(); i++ {
			if operationTypeHasParam(typed.EmbeddedType(i), seen) {
				return true
			}
		}
	}
	return false
}

func (r *operationCensusReplay) mutableBindings(visit *operationVisit) map[types.Object]bool {
	out := map[types.Object]bool{}
	if visit.unit.node == nil || len(visit.bindings) == 0 {
		return out
	}
	bound := visit.bindings
	mark := func(object types.Object) {
		if object != nil {
			if _, ok := bound[object]; ok {
				out[object] = true
			}
		}
	}
	ast.Inspect(visit.unit.node, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			ast.Inspect(node, func(inner ast.Node) bool {
				if ident, ok := inner.(*ast.Ident); ok {
					object := visit.pkg.info.Uses[ident]
					if object == nil {
						object = visit.pkg.info.Defs[ident]
					}
					mark(object)
				}
				return true
			})
			return false
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if ident, ok := operationUnparen(lhs).(*ast.Ident); ok {
					object := visit.pkg.info.Uses[ident]
					if object == nil {
						object = visit.pkg.info.Defs[ident]
					}
					mark(object)
				}
			}
		case *ast.IncDecStmt:
			if ident, ok := operationUnparen(node.X).(*ast.Ident); ok {
				mark(visit.pkg.info.Uses[ident])
			}
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				if ident, ok := operationUnparen(node.X).(*ast.Ident); ok {
					mark(visit.pkg.info.Uses[ident])
				}
			}
		case *ast.RangeStmt:
			for _, expr := range []ast.Expr{node.Key, node.Value} {
				if expr == nil {
					continue
				}
				if ident, ok := operationUnparen(expr).(*ast.Ident); ok {
					object := visit.pkg.info.Uses[ident]
					if object == nil {
						object = visit.pkg.info.Defs[ident]
					}
					mark(object)
				}
			}
		}
		return true
	})
	return out
}

func (r *operationCensusReplay) localAliases(visit *operationVisit) map[types.Object]ast.Expr {
	out := map[types.Object]ast.Expr{}
	if visit.unit.node == nil {
		return out
	}
	writes := map[types.Object]int{}
	unsafe := map[types.Object]bool{}
	definitions := map[types.Object]ast.Expr{}
	ast.Inspect(visit.unit.node, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.FuncLit:
			ast.Inspect(node, func(inner ast.Node) bool {
				ident, ok := inner.(*ast.Ident)
				if !ok {
					return true
				}
				if v, ok := visit.pkg.info.Uses[ident].(*types.Var); ok && operationIsInterface(v.Type()) {
					unsafe[v] = true
				}
				return true
			})
			return false
		case *ast.AssignStmt:
			if len(node.Lhs) != len(node.Rhs) && node.Tok == token.DEFINE {
				for _, lhs := range node.Lhs {
					if ident, ok := operationUnparen(lhs).(*ast.Ident); ok {
						if object := visit.pkg.info.ObjectOf(ident); object != nil {
							unsafe[object] = true
						}
					}
				}
			}
			for i, lhs := range node.Lhs {
				ident, ok := operationUnparen(lhs).(*ast.Ident)
				if !ok {
					continue
				}
				if node.Tok == token.DEFINE {
					object := visit.pkg.info.Defs[ident]
					if object == nil {
						if reused := visit.pkg.info.Uses[ident]; reused != nil {
							writes[reused]++
						}
						continue
					}
					writes[object]++
					if i < len(node.Rhs) {
						definitions[object] = node.Rhs[i]
					} else {
						unsafe[object] = true
					}
					continue
				}
				if object := visit.pkg.info.Uses[ident]; object != nil {
					writes[object]++
				}
			}
		case *ast.ValueSpec:
			for i, name := range node.Names {
				object := visit.pkg.info.Defs[name]
				if object == nil {
					continue
				}
				writes[object]++
				if i < len(node.Values) {
					definitions[object] = node.Values[i]
				} else {
					unsafe[object] = true
				}
			}
		case *ast.UnaryExpr:
			if node.Op != token.AND {
				return true
			}
			if ident, ok := operationUnparen(node.X).(*ast.Ident); ok {
				if object := visit.pkg.info.Uses[ident]; object != nil {
					unsafe[object] = true
				}
			}
		case *ast.RangeStmt:
			for _, expr := range []ast.Expr{node.Key, node.Value} {
				if expr == nil {
					continue
				}
				if ident, ok := operationUnparen(expr).(*ast.Ident); ok {
					if object := visit.pkg.info.ObjectOf(ident); object != nil {
						unsafe[object] = true
					}
				}
			}
		}
		return true
	})
	for object, rhs := range definitions {
		if writes[object] != 1 || unsafe[object] || !operationIsInterface(object.Type()) {
			continue
		}
		if object.Parent() == nil || object.Parent() == visit.pkg.pkg.Scope() {
			continue
		}
		out[object] = rhs
	}
	return out
}

func (r *operationCensusReplay) addOpaque(visit *operationVisit, node ast.Node, reason, callee string) {
	if r.opaqueCount >= operationCensusMaxOpaque {
		r.setLimit(fmt.Errorf("operation census budget exceeded: opaque rows exceed %d", operationCensusMaxOpaque))
		return
	}
	r.opaqueCount++
	r.opaqueRows = append(r.opaqueRows, OperationOpaqueEdge{
		Unit: visit.unit.id, Site: r.site(visit.pkg.importPath, visit.unit.id, node), Callee: callee,
		Reason: reason, Bindings: operationBindingStrings(visit.bindings),
	})
}

func (r *rootedSource) site(pkgPath, unitID string, node ast.Node) OperationCensusSite {
	pos := r.fset.PositionFor(node.Pos(), false)
	end := r.fset.PositionFor(node.End(), false)
	digest := ""
	if file := r.files[pos.Filename]; file != nil {
		digest = file.digest
	}
	return OperationCensusSite{
		Package: pkgPath, Unit: unitID,
		File: pos.Filename, Digest: digest,
		ByteStart: pos.Offset, ByteEnd: end.Offset,
		Line: pos.Line, Column: pos.Column,
	}
}

func (r *operationCensusReplay) populate() {
	r.out.Roots = append([]OperationRoot(nil), r.rootRows()...)
	r.out.Visited = dedupeVisited(r.visitedRows)
	r.out.Calls = dedupeCalls(r.callRows)
	r.out.Adoptions = dedupeAdoptions(r.adoptionRows)
	r.out.Opaque = dedupeOpaque(r.opaqueRows)
	r.out.Subjects = nil
	overall := OperationCensusNoInvocationRoute
	var reason string
	var site *OperationCensusSite
	for index, subject := range r.subjects {
		row := OperationSubjectCensus{
			Subject: subject.symbol, Resolved: subject.fn != nil,
			Declaration: subject.declaration, Owner: subject.owner,
			Status: subject.status, Reason: subject.reason, Site: subject.site,
		}
		switch subject.status {
		case OperationCensusNoInvocationRoute:
		case OperationCensusMayInvoke:
			if overall != OperationCensusMayInvoke {
				overall = OperationCensusMayInvoke
			}
			if reason == "" {
				reason = subject.reason
				site = subject.site
			}
		default:
			if overall != OperationCensusMayInvoke {
				overall = OperationCensusUnresolved
			}
			if reason == "" {
				reason = subject.reason
				site = subject.site
			}
		}
		r.out.Subjects = append(r.out.Subjects, row)
		_ = index
	}
	for index := range r.subjects {
		hits := r.hitSites[index]
		subject := r.subjects[index]
		if len(hits) > 0 {
			sort.Slice(hits, func(i, j int) bool { return operationSiteLess(hits[i], hits[j]) })
			subject.status = OperationCensusMayInvoke
			subject.reason = "resolved invocation route to the declared operation"
			subject.site = &hits[0]
			r.out.Subjects[index].Status = subject.status
			r.out.Subjects[index].Reason = subject.reason
			r.out.Subjects[index].Site = subject.site
			if overall != OperationCensusMayInvoke {
				overall = OperationCensusMayInvoke
			}
			if reason == "" {
				reason = subject.reason
				site = subject.site
			}
			continue
		}
		if r.out.Subjects[index].Status != OperationCensusNoInvocationRoute {
			continue
		}
		if len(r.out.Opaque) > 0 {
			edge := r.out.Opaque[0]
			subject.status = OperationCensusUnresolved
			subject.reason = "reachable opaque edge: " + edge.Reason
			subject.site = &edge.Site
			r.out.Subjects[index].Status = subject.status
			r.out.Subjects[index].Reason = subject.reason
			r.out.Subjects[index].Site = subject.site
			if overall != OperationCensusMayInvoke {
				overall = OperationCensusUnresolved
			}
			if reason == "" {
				reason = subject.reason
				site = subject.site
			}
		}
	}
	r.out.Status = overall
	r.out.Reason = reason
	r.out.Site = site
	if overall == OperationCensusNoInvocationRoute {
		r.out.Reason = ""
		r.out.Site = nil
	}
	r.out.Complete = len(r.out.Opaque) == 0
	for _, subject := range r.out.Subjects {
		if !subject.Resolved || subject.Status == OperationCensusUnresolved {
			r.out.Complete = false
		}
	}
	sort.SliceStable(r.out.Subjects, func(i, j int) bool {
		return operationSymbolLess(r.out.Subjects[i].Subject, r.out.Subjects[j].Subject)
	})
}

func (r *operationCensusReplay) rootRows() []OperationRoot {
	rows := make([]OperationRoot, 0, len(r.roots))
	for _, root := range r.roots {
		rows = append(rows, OperationRoot{
			Package: root.packagePath, Unit: root.id, Name: root.name, Kind: root.kind,
			File: root.file.rel, Digest: root.file.digest, ByteStart: root.start, ByteEnd: root.end,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Package != rows[j].Package {
			return rows[i].Package < rows[j].Package
		}
		if operationRootRank(rows[i].Kind) != operationRootRank(rows[j].Kind) {
			return operationRootRank(rows[i].Kind) < operationRootRank(rows[j].Kind)
		}
		if rows[i].File != rows[j].File {
			return rows[i].File < rows[j].File
		}
		return rows[i].ByteStart < rows[j].ByteStart
	})
	return rows
}

func operationRootRank(kind string) int {
	switch kind {
	case "main":
		return 0
	case "init":
		return 1
	default:
		return 2
	}
}

func operationUnitLess(a, b *operationUnit) bool {
	if a.packagePath != b.packagePath {
		return a.packagePath < b.packagePath
	}
	if operationRootRank(a.kind) != operationRootRank(b.kind) {
		return operationRootRank(a.kind) < operationRootRank(b.kind)
	}
	if a.file.rel != b.file.rel {
		return a.file.rel < b.file.rel
	}
	return a.start < b.start
}

func operationSymbolLess(a, b OperationSymbol) bool {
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

func operationSymbolKey(symbol OperationSymbol) string {
	return fmt.Sprintf("%s:%s:%t:%s", symbol.Package, symbol.Receiver, symbol.Pointer, symbol.Member)
}

func sortedOperationSymbols(subjects []OperationSymbol) []OperationSymbol {
	out := append([]OperationSymbol(nil), subjects...)
	sort.Slice(out, func(i, j int) bool { return operationSymbolLess(out[i], out[j]) })
	return out
}

func operationSiteLess(a, b OperationCensusSite) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.ByteStart != b.ByteStart {
		return a.ByteStart < b.ByteStart
	}
	return a.ByteEnd < b.ByteEnd
}

func dedupeVisited(rows []OperationVisitedUnit) []OperationVisitedUnit {
	seen := map[string]bool{}
	out := make([]OperationVisitedUnit, 0, len(rows))
	for _, row := range rows {
		key := fmt.Sprintf("%s|%s|%s", row.Unit, row.File, strings.Join(row.Bindings, ","))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].ByteStart != out[j].ByteStart {
			return out[i].ByteStart < out[j].ByteStart
		}
		return strings.Join(out[i].Bindings, ",") < strings.Join(out[j].Bindings, ",")
	})
	return out
}

func dedupeCalls(rows []OperationCallRow) []OperationCallRow {
	seen := map[string]bool{}
	out := make([]OperationCallRow, 0, len(rows))
	for _, row := range rows {
		key := fmt.Sprintf("%s|%s|%d|%d|%s|%s|%s", row.Site.File, row.Site.Digest, row.Site.ByteStart, row.Site.ByteEnd, row.Callee.String(), row.Dispatch, strings.Join(row.Bindings, ","))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Site.File != out[j].Site.File {
			return out[i].Site.File < out[j].Site.File
		}
		if out[i].Site.ByteStart != out[j].Site.ByteStart {
			return out[i].Site.ByteStart < out[j].Site.ByteStart
		}
		if out[i].Site.ByteEnd != out[j].Site.ByteEnd {
			return out[i].Site.ByteEnd < out[j].Site.ByteEnd
		}
		if left, right := out[i].Callee.String(), out[j].Callee.String(); left != right {
			return left < right
		}
		if out[i].Dispatch != out[j].Dispatch {
			return out[i].Dispatch < out[j].Dispatch
		}
		return strings.Join(out[i].Bindings, ",") < strings.Join(out[j].Bindings, ",")
	})
	return out
}

func dedupeAdoptions(rows []OperationReceiverAdoption) []OperationReceiverAdoption {
	seen := map[string]bool{}
	out := make([]OperationReceiverAdoption, 0, len(rows))
	for _, row := range rows {
		key := fmt.Sprintf("%s|%s|%d|%d|%s|%s|%d|%d|%s|%s|%s|%s",
			row.Dispatch.File, row.Dispatch.Digest, row.Dispatch.ByteStart, row.Dispatch.ByteEnd,
			row.Incoming.File, row.Incoming.Digest, row.Incoming.ByteStart, row.Incoming.ByteEnd,
			row.Formal, row.Concrete, row.Selected.String(), strings.Join(row.Bindings, ","))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dispatch.File != out[j].Dispatch.File {
			return out[i].Dispatch.File < out[j].Dispatch.File
		}
		if out[i].Dispatch.ByteStart != out[j].Dispatch.ByteStart {
			return out[i].Dispatch.ByteStart < out[j].Dispatch.ByteStart
		}
		if out[i].Dispatch.ByteEnd != out[j].Dispatch.ByteEnd {
			return out[i].Dispatch.ByteEnd < out[j].Dispatch.ByteEnd
		}
		if out[i].Incoming.File != out[j].Incoming.File {
			return out[i].Incoming.File < out[j].Incoming.File
		}
		if out[i].Incoming.ByteStart != out[j].Incoming.ByteStart {
			return out[i].Incoming.ByteStart < out[j].Incoming.ByteStart
		}
		if out[i].Incoming.ByteEnd != out[j].Incoming.ByteEnd {
			return out[i].Incoming.ByteEnd < out[j].Incoming.ByteEnd
		}
		if out[i].Formal != out[j].Formal {
			return out[i].Formal < out[j].Formal
		}
		if out[i].Concrete != out[j].Concrete {
			return out[i].Concrete < out[j].Concrete
		}
		if left, right := out[i].Selected.String(), out[j].Selected.String(); left != right {
			return left < right
		}
		return strings.Join(out[i].Bindings, ",") < strings.Join(out[j].Bindings, ",")
	})
	return out
}

func dedupeOpaque(rows []OperationOpaqueEdge) []OperationOpaqueEdge {
	seen := map[string]bool{}
	out := make([]OperationOpaqueEdge, 0, len(rows))
	for _, row := range rows {
		key := fmt.Sprintf("%s|%d|%s|%s", row.Site.File, row.Site.ByteStart, row.Reason, strings.Join(row.Bindings, ","))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Site.File != out[j].Site.File {
			return out[i].Site.File < out[j].Site.File
		}
		if out[i].Site.ByteStart != out[j].Site.ByteStart {
			return out[i].Site.ByteStart < out[j].Site.ByteStart
		}
		if out[i].Reason != out[j].Reason {
			return out[i].Reason < out[j].Reason
		}
		return strings.Join(out[i].Bindings, ",") < strings.Join(out[j].Bindings, ",")
	})
	return out
}

func (d OperationDeclaration) String() string {
	if d.Receiver == "" {
		return d.Package + "." + d.Member
	}
	pointer := ""
	if d.Pointer {
		pointer = "*"
	}
	return d.Package + "." + d.Receiver + pointer + "." + d.Member
}

func operationRelative(root, filename string) (string, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(filename) {
		return "", fmt.Errorf("source paths must keep absolute snapshot coordinates")
	}
	rel, err := filepath.Rel(root, filename)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("source %s is outside the anchored snapshot", filename)
	}
	return filepath.ToSlash(rel), nil
}

func operationModuleFile(manifest map[string]repository.ContentManifestEntry, dir string) string {
	for {
		name := path.Join(dir, "go.mod")
		if dir == "." {
			name = "go.mod"
		}
		if entry, ok := manifest[name]; ok && entry.Kind == "file" {
			return name
		}
		if dir == "." || dir == "" {
			return ""
		}
		dir = path.Dir(dir)
	}
}

func operationCompilerLanguage(compiler string) (string, error) {
	for _, field := range strings.Fields(compiler) {
		if version.IsValid(field) {
			return version.Lang(field), nil
		}
	}
	return "", fmt.Errorf("pinned compiler identity %q has no valid Go language version", compiler)
}

func operationCalleeExpr(fun ast.Expr) ast.Expr {
	for {
		switch expr := fun.(type) {
		case *ast.ParenExpr:
			fun = expr.X
		case *ast.IndexExpr:
			fun = expr.X
		case *ast.IndexListExpr:
			fun = expr.X
		default:
			return fun
		}
	}
}

func operationCalleeObject(info *types.Info, fun ast.Expr) types.Object {
	switch expr := fun.(type) {
	case *ast.Ident:
		return info.ObjectOf(expr)
	case *ast.SelectorExpr:
		if selection := info.Selections[expr]; selection != nil {
			return selection.Obj()
		}
		return info.ObjectOf(expr.Sel)
	}
	return nil
}

func operationUnparen(expr ast.Expr) ast.Expr {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = paren.X
	}
}
