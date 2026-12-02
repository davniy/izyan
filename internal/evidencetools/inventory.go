package evidencetools

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
)

// PackageInventoryScopeReleaseEntrypoint selects the one prepared release
// entrypoint closure. It is a pinned mode, not a command: the agent cannot
// supply a package pattern, file list, flags or a different root.
const PackageInventoryScopeReleaseEntrypoint = "release_entrypoint"

// PackageInventoryArgs is the legacy repository-wide inventory request. It
// is deliberately separate from the agent-facing release contract: this mode
// can enumerate ./... but can never establish a release-scope absence.
type PackageInventoryArgs struct {
	// WithTests is optional: omitting it selects the product closure.
	WithTests *bool `json:"with_tests,omitempty"`
}

// ReleasePackageInventoryArgs selects the prepared release entrypoint
// closure. It is the only package-inventory contract exposed when a
// ReleasePackageScope is bound; an empty object still selects the pinned
// release scope and never falls back to ./... enumeration.
type ReleasePackageInventoryArgs struct {
	Scope string `json:"scope,omitempty"`
}

func (a PackageInventoryArgs) withTests() bool {
	return a.WithTests != nil && *a.WithTests
}

// PackageInventoryData preserves full digest-bound stdout and decoded package
// identities. Completeness never implies source/load or upstream completeness.
type PackageInventoryData = affected.PackageInventoryMeasurement

func (s *Session) packageInventory(ctx context.Context, a PackageInventoryArgs) (*Observation, error) {
	if s.toolchainDenied() || s.GoTool == nil {
		return s.unsupported("package-inventory", "package inventory requires the toolchain capability"), nil
	}
	if _, err := s.probeSnapshot(ctx); err != nil {
		return nil, err
	}
	data := affected.MeasurePackageInventory(ctx, s.GoTool, s.SnapshotRoot, s.Build, a.withTests())
	c := CompletenessPartial
	var lims []string
	if data.Run.Complete {
		c = CompletenessComplete
	} else {
		lims = append(lims, data.Run.Error)
	}
	return s.ok("package-inventory", fmt.Sprintf("%d witnessed package identities", len(data.Packages)), data.Scope, c, data,
		&ScopeDetails{SnapshotHash: s.SnapshotHash, SnapshotRoot: s.SnapshotRoot, BuildContext: s.buildContext(),
			CoverageRule: "successful edge-closed package stream for ./... under the identified effective build"}, lims), nil
}

// releaseEntrypointAffectedPackage is one advisory package and its membership
// in the admitted closure. Status is "present" only for a graph witness
// (direct or transitive), "absent" only when the complete closure was
// replayed and admitted, and "unknown" otherwise. An incomplete miss is never
// "absent".
type releaseEntrypointAffectedPackage struct {
	ImportPath string `json:"import_path"`
	Status     string `json:"status"`
}

// releaseEntrypointInventoryData is the bounded agent-facing summary of one
// release entrypoint closure. The complete, digest-bound measurement follows
// as the replayable inventory; the tool adapter truncates the agent-visible
// copy at its size cap while the run archive keeps the exact bytes.
type releaseEntrypointInventoryData struct {
	Scope            string                             `json:"scope"`
	ScopeHash        string                             `json:"scope_hash"`
	RootImportPath   string                             `json:"root_import_path"`
	Entrypoint       string                             `json:"entrypoint"`
	ModuleRoot       string                             `json:"module_root"`
	RecipeRef        string                             `json:"recipe_ref"`
	RecipeSHA256     string                             `json:"recipe_sha256"`
	RecipeBuildID    string                             `json:"recipe_build_id"`
	AffectedPackages []releaseEntrypointAffectedPackage `json:"affected_packages"`
	InventoryRef     string                             `json:"inventory_ref"`
	ClosureComplete  bool                               `json:"closure_complete"`
	Limitations      []string                           `json:"limitations,omitempty"`
	// ImportClosure is the summary the claim-shape/verifier machinery reads:
	// a complete closure is the only case that may ground a package-absence
	// conclusion. It is not a call-graph or symbol-reachability claim.
	ImportClosure struct {
		Hash      string `json:"hash"`
		ScopeHash string `json:"scope_hash"`
		Complete  bool   `json:"complete"`
	} `json:"import_closure"`
	Argv []string `json:"argv"`
	// Binding is the canonical admitted scope identity. A verifier replays
	// the measurement against this binding instead of trusting the summary.
	Binding affected.ReleasePackageScopeBinding `json:"binding"`
	// Selection is the exact `go list -m -json all` stream measured in the
	// pinned module root under the same build. Unlike the decoded display
	// graph it carries digest, command, directory and completion, so a
	// selected-list measurement (including NOT_SELECTED) can be replayed.
	Selection *affected.ModuleSelectionMeasurement `json:"selection,omitempty"`
	// Inventory carries the complete raw stream, decode result and build
	// binding for replay admission. It is last so an oversized agent-visible
	// payload still previews the summary fields first.
	Inventory affected.PackageInventoryMeasurement `json:"inventory"`
}

func (s *Session) releasePackageInventory(ctx context.Context, a ReleasePackageInventoryArgs) (*Observation, error) {
	if scope := strings.TrimSpace(strings.ToLower(a.Scope)); scope != "" && scope != PackageInventoryScopeReleaseEntrypoint {
		return s.errorObs("package-inventory", fmt.Errorf("release package-inventory accepts only the prepared release_entrypoint scope, got %q", a.Scope)), nil
	}
	return s.releaseEntrypointInventory(ctx)
}

// releaseInventoryCapture is one actual release entrypoint measurement taken
// by this session. The census producer consumes the exact measurement object;
// it never re-runs the toolchain or trusts a serialized completeness flag.
type releaseInventoryCapture struct {
	measurement affected.PackageInventoryMeasurement
	binding     affected.ReleasePackageScopeBinding
	// selection is the pass-one selected-module measurement archived in the
	// same inventory observation. It is retained with the measurement so a
	// later source attachment is planned against exactly the selection the
	// receipt names, never a second run or a foreign list.
	selection *affected.ModuleSelectionMeasurement
}

func (s *Session) rememberReleaseInventory(m affected.PackageInventoryMeasurement, binding affected.ReleasePackageScopeBinding,
	selection *affected.ModuleSelectionMeasurement) {
	ref := strings.TrimSpace(m.RawReference)
	if ref == "" {
		return
	}
	s.releaseInventoryMu.Lock()
	defer s.releaseInventoryMu.Unlock()
	if s.releaseInventory == nil {
		s.releaseInventory = map[string]releaseInventoryCapture{}
	}
	if len(s.releaseInventory) >= 4 {
		for key := range s.releaseInventory {
			delete(s.releaseInventory, key)
			break
		}
	}
	var retained *affected.ModuleSelectionMeasurement
	if selection != nil {
		copied := *selection
		copied.Argv = append([]string(nil), selection.Argv...)
		retained = &copied
	}
	s.releaseInventory[ref] = releaseInventoryCapture{measurement: m, binding: binding, selection: retained}
}

func (s *Session) releaseInventoryCapture(ref string) (releaseInventoryCapture, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return releaseInventoryCapture{}, false
	}
	s.releaseInventoryMu.Lock()
	defer s.releaseInventoryMu.Unlock()
	capture, ok := s.releaseInventory[ref]
	return capture, ok
}

func (s *Session) releaseEntrypointInventory(ctx context.Context) (*Observation, error) {
	if s.toolchainDenied() || s.GoTool == nil {
		return s.unsupported("package-inventory", "release entrypoint inventory requires the toolchain capability"), nil
	}
	if s.ReleaseScope == nil {
		return s.unsupported("package-inventory", "release_entrypoint scope is unavailable: no prepared ReleasePackageScope was bound to this session"), nil
	}
	if _, err := s.probeSnapshot(ctx); err != nil {
		return nil, err
	}
	binding, err := affected.BindReleasePackageScope(s.SnapshotRoot, s.Build, *s.ReleaseScope)
	if err != nil {
		obs := s.errorObs("package-inventory", fmt.Errorf("release package scope cannot be bound to this snapshot: %w", err))
		obs.Limitations = append(obs.Limitations,
			"release-scope inputs are not pinned to this snapshot/build; no package-absence conclusion is available")
		return obs, nil
	}
	v, err := s.sessionVulnerability(ctx)
	if err != nil {
		return s.errorObs("package-inventory", fmt.Errorf("release entrypoint inventory requires the bound advisory affected package set: %w", err)), nil
	}
	paths := advisoryAffectedPackages(v)
	// Measure the selected-module stream in the same literal module root and
	// effective build as the rooted closure. The measurement is archived even
	// when the command fails so replay can name the missing selection proof;
	// only a completed stream can ever support NOT_SELECTED.
	moduleDir := filepath.Join(s.SnapshotRoot, filepath.FromSlash(binding.Scope.ModuleRoot))
	moduleTool, moduleToolOK := s.GoTool.(affected.EntrypointModuleTool)
	var selection affected.ModuleSelectionMeasurement
	if moduleToolOK {
		selectionRaw, selectionErr := moduleTool.ListEntrypointModules(ctx, moduleDir, s.Build, binding)
		selection = affected.RecordReleaseModuleSelection(selectionRaw, selectionErr, moduleDir, s.Build, binding)
	} else {
		selection = affected.RecordReleaseModuleSelection(nil,
			fmt.Errorf("configured go tool does not support the release selected-module command"),
			moduleDir, s.Build, binding)
	}
	m := affected.MeasureEntrypointPackageInventory(ctx, s.GoTool, s.SnapshotRoot, s.Build, binding)
	// Cache the actual measurement and the selected-module stream from the
	// same pass-one observation under the inventory raw digest. The rooted
	// census consumes this object in pass 2; a digest-only summary is never
	// enough, and the selection must not be re-measured.
	s.rememberReleaseInventory(m, binding, &selection)
	inventory, admitErr := m.AdmitScope(binding)
	closed := admitErr == nil

	witnessed := make(map[string]bool, len(m.Packages))
	for _, p := range m.Packages {
		if p.ImportPath != "" {
			witnessed[p.ImportPath] = true
		}
	}
	statuses := make([]releaseEntrypointAffectedPackage, 0, len(paths))
	for _, p := range paths {
		status := "unknown"
		switch {
		case witnessed[p]:
			// Positive graph witness. A partial/failed stream may still
			// preserve a real import edge; it never establishes absence.
			status = "present"
		case closed && inventory.Paths[p]:
			status = "present"
		case closed:
			status = "absent"
		}
		statuses = append(statuses, releaseEntrypointAffectedPackage{ImportPath: p, Status: status})
	}

	lims := releaseEntrypointLimitations(m, binding, admitErr)
	c := CompletenessUnknown
	if m.Run.Completed && m.Run.Complete {
		c = CompletenessPartial
	}
	if closed {
		c = CompletenessComplete
	}
	if len(paths) == 0 {
		c = CompletenessPartial
		lims = append(lims, "the bound advisory declares no affected package path; package import-closure absence is not evaluated")
	}

	// The agent-visible frame must stay bounded: the raw stream is the one
	// replayable source of truth, so the decoded duplicate package list is
	// omitted from this payload. The verifier re-decodes the raw bytes.
	bounded := m
	bounded.Packages = nil
	data := releaseEntrypointInventoryData{
		Scope:            PackageInventoryScopeReleaseEntrypoint,
		ScopeHash:        binding.ScopeHash,
		RootImportPath:   binding.RootImportPath,
		Entrypoint:       binding.Scope.Entrypoint,
		ModuleRoot:       binding.Scope.ModuleRoot,
		RecipeRef:        binding.Scope.RecipeRef,
		RecipeSHA256:     binding.Scope.RecipeSHA256,
		RecipeBuildID:    binding.Scope.RecipeBuildID,
		AffectedPackages: statuses,
		InventoryRef:     m.RawReference,
		ClosureComplete:  closed,
		Limitations:      append([]string(nil), lims...),
		Argv:             append([]string(nil), binding.Argv...),
		Binding:          binding,
		Selection:        &selection,
		Inventory:        bounded,
	}
	data.ImportClosure.Hash = m.RawSHA256
	data.ImportClosure.ScopeHash = binding.ScopeHash
	data.ImportClosure.Complete = closed

	extra := map[string]string{
		"package_inventory_scope": PackageInventoryScopeReleaseEntrypoint,
		"release_scope_hash":      binding.ScopeHash,
		"root_import_path":        binding.RootImportPath,
		"entrypoint":              binding.Scope.Entrypoint,
		"module_root":             binding.Scope.ModuleRoot,
		"recipe_ref":              binding.Scope.RecipeRef,
		"recipe_sha256":           binding.Scope.RecipeSHA256,
		"recipe_build_id":         binding.Scope.RecipeBuildID,
		"argv":                    strings.Join(binding.Argv, " "),
		"closure_complete":        strconv.FormatBool(closed),
		"inventory_raw_sha256":    m.RawSHA256,
		"inventory_raw_size":      strconv.Itoa(m.RawSize),
	}
	scopeDetails := &ScopeDetails{
		SnapshotHash: s.SnapshotHash,
		SnapshotRoot: s.SnapshotRoot,
		ExternalSHA:  s.ExternalSHA,
		BuildContext: s.buildContext(),
		// The inventory reference names the full raw stream already kept in
		// Data; it is a digest handle, not a bounded prefix.
		InventoryRef: m.RawReference,
		CoverageRule: "successful edge-closed `go list -deps -json` stream for exactly one literal release entrypoint under the pinned recipe/build context; no tests; static Go import closure only",
		Extra:        extra,
	}
	summary := fmt.Sprintf("release entrypoint %s (%s): closure_complete=%t, %d affected package(s) checked",
		binding.RootImportPath, binding.Scope.Entrypoint, closed, len(statuses))
	return s.ok("package-inventory", summary, data.Scope, c, data, scopeDetails, lims), nil
}

func releaseEntrypointLimitations(m affected.PackageInventoryMeasurement, binding affected.ReleasePackageScopeBinding, admitErr error) []string {
	lims := []string{
		"recipe-based analysis: the frozen release recipe and snapshot select this static Go import closure; no shipped binary, container image or all-platform artifact was verified",
		"static Go import closure only: runtime reflection, dynamically loaded plugins, generated code loaded at runtime, cgo-external code and other GOOS/GOARCH/tag configurations are outside this scope",
	}
	if admitErr != nil {
		lims = append(lims, "the entrypoint closure is not admitted and cannot establish package absence: "+admitErr.Error())
	}
	if !m.Run.Completed {
		lims = append(lims, "the go list command did not complete; a witnessed import may remain, but absence cannot be established")
	}
	if m.Run.Error != "" && admitErr == nil {
		lims = append(lims, m.Run.Error)
	}
	lims = append(lims, fmt.Sprintf("compiler identity was recorded as %s from the resolved analysis toolchain; the frozen recipe does not establish a shipped-binary toolchain", binding.Compiler))
	return lims
}

// traceReleaseCensus measures and caches the selected release import closure.
// trace_call_path binds its closure to this census: a release package that was
// never loaded with source can contain an unseen caller. No release scope
// means no census, and the trace cannot support a static-path absence.
func (s *Session) traceReleaseCensus(ctx context.Context) (*goanalysis.TraceReleaseCensus, []string) {
	s.releaseCensusMu.Lock()
	defer s.releaseCensusMu.Unlock()
	if s.releaseCensusDone {
		return s.releaseCensus, append([]string(nil), s.releaseCensusLims...)
	}
	s.releaseCensusDone = true
	if s.ReleaseScope == nil {
		s.releaseCensusLims = append(s.releaseCensusLims,
			"no prepared release scope is bound; trace closure is limited to resident packages and cannot support a static-path absence")
		return nil, s.releaseCensusLims
	}
	if s.toolchainDenied() || s.GoTool == nil {
		s.releaseCensusLims = append(s.releaseCensusLims,
			"release import census requires the toolchain capability; trace closure is not release-bound")
		return nil, s.releaseCensusLims
	}
	binding, err := affected.BindReleasePackageScope(s.SnapshotRoot, s.Build, *s.ReleaseScope)
	if err != nil {
		s.releaseCensusLims = append(s.releaseCensusLims,
			"release import census could not bind the prepared scope to this snapshot: "+err.Error())
		return nil, s.releaseCensusLims
	}
	m := affected.MeasureEntrypointPackageInventory(ctx, s.GoTool, s.SnapshotRoot, s.Build, binding)
	complete := m.Run.Completed && m.Run.Complete
	if _, admitErr := m.AdmitScope(binding); admitErr != nil {
		complete = false
		s.releaseCensusLims = append(s.releaseCensusLims,
			"release import census did not replay-admit: "+admitErr.Error())
	}
	census := &goanalysis.TraceReleaseCensus{
		Root:      binding.RootImportPath,
		ScopeHash: binding.ScopeHash,
		Packages:  make([]string, 0, len(m.Packages)),
		Deps:      make(map[string][]string, len(m.Packages)),
		Complete:  complete,
	}
	for _, pkg := range m.Packages {
		if pkg.ImportPath == "" || pkg.ForTest != "" {
			continue
		}
		census.Packages = append(census.Packages, pkg.ImportPath)
		census.Deps[pkg.ImportPath] = append([]string(nil), pkg.Deps...)
		if pkg.Incomplete || pkg.Error != nil || len(pkg.DepsErrors) > 0 {
			census.Complete = false
		}
	}
	if len(census.Packages) == 0 {
		census.Complete = false
		s.releaseCensusLims = append(s.releaseCensusLims,
			"release import census decoded no packages; trace closure is not release-bound")
	}
	if census.Complete {
		s.releaseCensusLims = append(s.releaseCensusLims,
			"trace closure is bound to the selected release import census rooted at "+binding.RootImportPath)
	} else {
		s.releaseCensusLims = append(s.releaseCensusLims,
			"the selected release import census is incomplete; trace closure cannot support a static-path absence")
	}
	s.releaseCensus = census
	return census, append([]string(nil), s.releaseCensusLims...)
}

// advisoryAffectedPackages returns the advisory-declared package paths in
// declaration order, deduplicated. A module-only advisory yields no package
// path: the caller must not invent one.
func advisoryAffectedPackages(v *domain.Vulnerability) []string {
	if v == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, p := range v.AffectedPackages {
		add(p.Path)
	}
	add(v.Package)
	return out
}
