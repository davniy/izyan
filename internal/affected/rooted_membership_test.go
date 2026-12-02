package affected

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
)

// The membership fixture deliberately uses unrelated synthetic modules. A
// linked parent never counts as its /v2 sibling, and a replacement target is a
// different exact coordinate, not a prefix relation.

type rootedFixtureData struct {
	snapshot domain.ProductSnapshot
	binding  ReleasePackageScopeBinding
}

func newRootedFixture(t *testing.T) rootedFixtureData {
	t.Helper()
	_, snapshot, _, binding := releaseFixture(t)
	return rootedFixtureData{snapshot: snapshot, binding: binding}
}

func rootedRoot(t *testing.T, deps ...string) Package {
	t.Helper()
	if deps == nil {
		deps = []string{}
	}
	return Package{
		ImportPath: releaseFixtureRoot,
		Name:       "main",
		Imports:    deps,
		Deps:       deps,
		Module:     &Module{Path: "example.com/release", Main: true},
	}
}

func rootedDependency(t *testing.T, importPath, modulePath, version string, replace *Module, deps ...string) Package {
	t.Helper()
	if deps == nil {
		deps = []string{}
	}
	return Package{
		ImportPath: importPath,
		Name:       "dep",
		DepOnly:    true,
		Imports:    deps,
		Deps:       deps,
		Module:     &Module{Path: modulePath, Version: version, Replace: replace},
	}
}

func rootedStandard(importPath string) Package {
	return Package{
		ImportPath: importPath,
		Name:       "fmt",
		Standard:   true,
		DepOnly:    true,
		Imports:    []string{},
		Deps:       []string{},
	}
}

func rootedStream(t *testing.T, pkgs ...Package) []byte {
	t.Helper()
	lines := make([]string, 0, len(pkgs))
	for _, pkg := range pkgs {
		raw, err := json.Marshal(pkg)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func (f rootedFixtureData) measurement(t *testing.T, pkgs ...Package) PackageInventoryMeasurement {
	t.Helper()
	return RecordEntrypointPackageInventory(rootedStream(t, pkgs...), nil, f.snapshot, f.binding)
}

func (f rootedFixtureData) failedMeasurement(t *testing.T, runErr error, pkgs ...Package) PackageInventoryMeasurement {
	t.Helper()
	return RecordEntrypointPackageInventory(rootedStream(t, pkgs...), runErr, f.snapshot, f.binding)
}

func (f rootedFixtureData) selection(t *testing.T, mods ...Module) *ModuleSelectionMeasurement {
	t.Helper()
	lines := make([]string, 0, len(mods))
	for _, mod := range mods {
		raw, err := json.Marshal(mod)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
	}
	m := RecordModuleSelection([]byte(strings.Join(lines, "\n")+"\n"), ModuleSelectionCommand, nil, ".", f.snapshot)
	return &m
}

func rootedMainSelection() Module {
	return Module{Path: "example.com/release", Main: true}
}

func assertMembership(t *testing.T, m RootedModuleMembership, selection ModuleSelectionStatus, linkage ModuleLinkageStatus, exclusion bool) {
	t.Helper()
	if m.Selection != selection || m.Linkage != linkage {
		t.Fatalf("%s: selection/linkage = %s/%s, want %s/%s (membership %+v)", m.ModulePath, m.Selection, m.Linkage, selection, linkage, m)
	}
	got, reasons := m.QualifiedExclusion()
	if got != exclusion {
		t.Fatalf("%s: exclusion = %t, want %t (reasons %v; membership %+v)", m.ModulePath, got, exclusion, reasons, m)
	}
	if exclusion && len(reasons) != 0 {
		t.Fatalf("%s: admitted exclusion carries reasons: %v", m.ModulePath, reasons)
	}
	if !exclusion && len(reasons) == 0 {
		t.Fatalf("%s: refused exclusion names no missing proof", m.ModulePath)
	}
}

func assertUnknownContains(t *testing.T, m RootedModuleMembership, want string) {
	t.Helper()
	for _, unknown := range m.Unknowns {
		if strings.Contains(unknown, want) {
			return
		}
	}
	t.Fatalf("%s: unknowns %v do not name %q", m.ModulePath, m.Unknowns, want)
}

func TestRootedMembershipNotSelectedVersusSelectedButNotLinked(t *testing.T) {
	f := newRootedFixture(t)
	measurement := f.measurement(t, rootedRoot(t))

	notSelected := measurement.ProjectRootedModuleMembership(f.binding, f.selection(t, rootedMainSelection()), "example.test/lib/v2")
	assertMembership(t, notSelected, ModuleNotSelected, ModuleNotLinked, true)

	selected := measurement.ProjectRootedModuleMembership(f.binding,
		f.selection(t, rootedMainSelection(), Module{Path: "example.test/lib/v2", Version: "v2.0.0"}),
		"example.test/lib/v2")
	assertMembership(t, selected, ModuleSelected, ModuleNotLinked, true)
	if len(selected.Selected) != 1 || selected.Selected[0].EffectiveVersion != "v2.0.0" {
		t.Fatalf("selected coordinate lost: %+v", selected.Selected)
	}

	missing := measurement.ProjectRootedModuleMembership(f.binding, nil, "example.test/lib/v2")
	assertMembership(t, missing, ModuleSelectionUnknown, ModuleNotLinked, false)
	assertUnknownContains(t, missing, "no archived selected-module stream")
}

func TestRootedMembershipExactPathNeverUsesPrefix(t *testing.T) {
	f := newRootedFixture(t)
	measurement := f.measurement(t,
		rootedRoot(t, "example.test/lib/impl", "example.test/lib/v2x/impl"),
		rootedDependency(t, "example.test/lib/impl", "example.test/lib", "v1.0.0", nil),
		rootedDependency(t, "example.test/lib/v2x/impl", "example.test/lib/v2x", "v1.0.0", nil),
	)
	selection := f.selection(t, rootedMainSelection(),
		Module{Path: "example.test/lib", Version: "v1.0.0"},
		Module{Path: "example.test/lib/v2x", Version: "v1.0.0"},
	)

	parent := measurement.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, parent, ModuleSelected, ModuleLinked, false)
	if len(parent.Owners) != 1 || parent.Owners[0].ImportPath != "example.test/lib/impl" {
		t.Fatalf("parent ownership = %+v", parent.Owners)
	}

	sibling := measurement.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib/v2")
	assertMembership(t, sibling, ModuleNotSelected, ModuleNotLinked, true)
	if len(sibling.Owners) != 0 || len(sibling.Selected) != 0 {
		t.Fatalf("v2 sibling borrowed a parent record: %+v", sibling)
	}

	longest := measurement.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib/v2x")
	assertMembership(t, longest, ModuleSelected, ModuleLinked, false)
}

func TestRootedMembershipRemoteReplacementExactCoordinates(t *testing.T) {
	f := newRootedFixture(t)
	remote := &Module{Path: "example.test/lib/v2", Version: "v2.0.0"}
	measurement := f.measurement(t,
		rootedRoot(t, "example.test/lib/impl"),
		rootedDependency(t, "example.test/lib/impl", "example.test/lib", "v1.0.0", remote),
	)
	selection := f.selection(t, rootedMainSelection(),
		Module{Path: "example.test/lib", Version: "v1.0.0", Replace: remote},
	)

	declared := measurement.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, declared, ModuleSelected, ModuleLinked, false)
	if len(declared.Owners) != 1 {
		t.Fatalf("declared ownership = %+v", declared.Owners)
	}
	owner := declared.Owners[0].Module
	if owner.DeclaredPath != "example.test/lib" || owner.DeclaredVersion != "v1.0.0" ||
		owner.EffectivePath != "example.test/lib/v2" || owner.EffectiveVersion != "v2.0.0" {
		t.Fatalf("replacement coordinate collapsed: %+v", owner)
	}

	effective := measurement.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib/v2")
	assertMembership(t, effective, ModuleSelected, ModuleLinked, false)
	if len(effective.Selected) != 1 || effective.Selected[0].EffectiveVersion != "v2.0.0" {
		t.Fatalf("effective coordinate lost: %+v", effective.Selected)
	}

	for _, prefixOnly := range []string{"example.test/lib/v2x", "example.test/li", "example.test/lib/v"} {
		m := measurement.ProjectRootedModuleMembership(f.binding, selection, prefixOnly)
		assertMembership(t, m, ModuleNotSelected, ModuleNotLinked, true)
	}
}

func TestRootedMembershipMissingOwnershipStaysOpen(t *testing.T) {
	f := newRootedFixture(t)
	measurement := f.measurement(t,
		rootedRoot(t, "example.test/unowned"),
		Package{ImportPath: "example.test/unowned", Name: "unknown", DepOnly: true, Imports: []string{}, Deps: []string{}},
	)
	selection := f.selection(t, rootedMainSelection())

	m := measurement.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, m, ModuleNotSelected, ModuleLinkageUnknown, false)
	assertUnknownContains(t, m, "example.test/unowned")

	standard := f.measurement(t,
		rootedRoot(t, "fmt"),
		rootedStandard("fmt"),
	)
	m = standard.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, m, ModuleNotSelected, ModuleNotLinked, true)
}

func TestRootedMembershipLocalReplacementStaysOpen(t *testing.T) {
	f := newRootedFixture(t)
	local := &Module{Path: "../local"}
	selection := f.selection(t, rootedMainSelection(),
		Module{Path: "example.test/lib", Version: "v1.0.0", Replace: local},
	)

	unlinked := f.measurement(t, rootedRoot(t))
	m := unlinked.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, m, ModuleSelected, ModuleLinkageUnknown, false)
	assertUnknownContains(t, m, "local replacement")

	linked := f.measurement(t,
		rootedRoot(t, "example.test/lib/impl"),
		rootedDependency(t, "example.test/lib/impl", "example.test/lib", "v1.0.0", local),
	)
	m = linked.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, m, ModuleSelected, ModuleLinked, false)
	assertUnknownContains(t, m, "local replacement")
	if len(m.Owners) != 1 {
		t.Fatalf("local ownership = %+v", m.Owners)
	}
	if m.Owners[0].Module.EffectiveVersion != "" {
		t.Fatalf("declared version substituted for a local replacement: %+v", m.Owners[0].Module)
	}
}

func TestRootedMembershipIncompleteClosureStaysOpen(t *testing.T) {
	f := newRootedFixture(t)
	selection := f.selection(t, rootedMainSelection(), Module{Path: "example.test/lib", Version: "v1.0.0"})

	missingEdge := f.failedMeasurement(t, nil, rootedRoot(t, "example.test/lib/impl"))
	m := missingEdge.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, m, ModuleSelected, ModuleLinkageUnknown, false)
	assertUnknownContains(t, m, "incomplete")

	truncatedRaw := append(rootedStream(t, rootedRoot(t)), []byte(`{"ImportPath":`)...)
	truncated := RecordEntrypointPackageInventory(truncatedRaw, nil, f.snapshot, f.binding)
	m = truncated.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, m, ModuleSelected, ModuleLinkageUnknown, false)
	assertUnknownContains(t, m, "not admitted")

	failed := f.failedMeasurement(t, errors.New("exit status 1"),
		rootedRoot(t, "example.test/lib/impl"),
		rootedDependency(t, "example.test/lib/impl", "example.test/lib", "v1.0.0", nil),
	)
	linked := failed.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, linked, ModuleSelected, ModuleLinked, false)

	open := failed.ProjectRootedModuleMembership(f.binding, selection, "example.test/other")
	assertMembership(t, open, ModuleNotSelected, ModuleLinkageUnknown, false)
	assertUnknownContains(t, open, "incomplete")
}

func TestRootedMembershipSelectionAdmission(t *testing.T) {
	f := newRootedFixture(t)
	measurement := f.measurement(t, rootedRoot(t))
	valid := *f.selection(t, rootedMainSelection(), Module{Path: "example.test/lib", Version: "v1.0.0"})
	raw := []byte(valid.RawStream)

	mutations := []struct {
		name   string
		mutate func(*ModuleSelectionMeasurement)
	}{
		{"vendor fallback", func(m *ModuleSelectionMeasurement) { m.Source = "vendor/modules.txt" }},
		{"go.mod projection", func(m *ModuleSelectionMeasurement) { m.Source = "go.mod" }},
		{"go.sum projection", func(m *ModuleSelectionMeasurement) { m.Source = "go.sum" }},
		{"wrong command", func(m *ModuleSelectionMeasurement) { m.Command = "go list -m all" }},
		{"digest", func(m *ModuleSelectionMeasurement) { m.RawSHA256 = strings.Repeat("0", 64) }},
		{"size", func(m *ModuleSelectionMeasurement) { m.RawSize++ }},
		{"incomplete command", func(m *ModuleSelectionMeasurement) { m.Completed = false }},
		{"command error", func(m *ModuleSelectionMeasurement) { m.Error = "exit status 1" }},
		{"foreign build", func(m *ModuleSelectionMeasurement) { m.Build.GOOS = "darwin" }},
		{"foreign module dir", func(m *ModuleSelectionMeasurement) { m.ModuleDir = "submodule" }},
		{"no main module", func(m *ModuleSelectionMeasurement) {
			*m = *f.selection(t, Module{Path: "example.test/lib", Version: "v1.0.0"})
		}},
		{"foreign main module", func(m *ModuleSelectionMeasurement) {
			*m = *f.selection(t, Module{Path: "example.test/foreign", Main: true})
		}},
		{"duplicate main module", func(m *ModuleSelectionMeasurement) {
			*m = *f.selection(t, rootedMainSelection(), rootedMainSelection())
		}},
		{"empty stream", func(m *ModuleSelectionMeasurement) {
			empty := RecordModuleSelection(nil, ModuleSelectionCommand, nil, ".", f.snapshot)
			*m = empty
		}},
		{"truncated stream", func(m *ModuleSelectionMeasurement) {
			truncated := RecordModuleSelection([]byte(`{"Path":"example.test/lib"`), ModuleSelectionCommand, nil, ".", f.snapshot)
			*m = truncated
		}},
		{"array form", func(m *ModuleSelectionMeasurement) {
			array := RecordModuleSelection([]byte(`[{"Path":"example.test/lib"}]`), ModuleSelectionCommand, nil, ".", f.snapshot)
			*m = array
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			selection := valid
			tc.mutate(&selection)
			m := measurement.ProjectRootedModuleMembership(f.binding, &selection, "example.test/lib")
			assertMembership(t, m, ModuleSelectionUnknown, ModuleNotLinked, false)
			assertUnknownContains(t, m, "selected-module")
		})
	}

	t.Run("absolute module directory", func(t *testing.T) {
		absolute := RecordModuleSelection(raw, ModuleSelectionCommand, nil, f.snapshot.Repository, f.snapshot)
		m := measurement.ProjectRootedModuleMembership(f.binding, &absolute, "example.test/lib")
		assertMembership(t, m, ModuleSelected, ModuleNotLinked, true)
	})
}

func TestRootedMembershipSelectionConflictStaysOpen(t *testing.T) {
	f := newRootedFixture(t)
	measurement := f.measurement(t, rootedRoot(t))
	selection := f.selection(t, rootedMainSelection(),
		Module{Path: "example.test/lib", Version: "v1.0.0"},
		Module{Path: "example.test/other", Version: "v1.0.0", Replace: &Module{Path: "example.test/lib", Version: "v2.0.0"}},
	)

	m := measurement.ProjectRootedModuleMembership(f.binding, selection, "example.test/lib")
	assertMembership(t, m, ModuleSelectionUnknown, ModuleNotLinked, false)
	assertUnknownContains(t, m, "conflicting selected-module")
}

func TestRootedMembershipOwnershipMustAgreeWithSelection(t *testing.T) {
	f := newRootedFixture(t)
	linked := f.measurement(t,
		rootedRoot(t, "example.test/lib/impl"),
		rootedDependency(t, "example.test/lib/impl", "example.test/lib", "v1.0.0", nil),
	)

	notSelected := linked.ProjectRootedModuleMembership(f.binding, f.selection(t, rootedMainSelection()), "example.test/lib")
	assertMembership(t, notSelected, ModuleNotSelected, ModuleLinked, false)
	assertUnknownContains(t, notSelected, "does not select")

	versionConflict := linked.ProjectRootedModuleMembership(f.binding,
		f.selection(t, rootedMainSelection(), Module{Path: "example.test/lib", Version: "v2.0.0"}),
		"example.test/lib")
	assertMembership(t, versionConflict, ModuleSelected, ModuleLinked, false)
	assertUnknownContains(t, versionConflict, "conflicts with selected")

	// The selected record says the module was replaced, but the closure owner
	// carries no Replace metadata. The effective coordinate cannot be verified,
	// so a selected-but-unlinked reading would fabricate an exclusion.
	missingReplaceMetadata := linked.ProjectRootedModuleMembership(f.binding,
		f.selection(t, rootedMainSelection(),
			Module{Path: "example.test/lib", Version: "v1.0.0", Replace: &Module{Path: "example.test/lib/v2", Version: "v2.0.0"}}),
		"example.test/lib/v2")
	assertMembership(t, missingReplaceMetadata, ModuleSelected, ModuleLinkageUnknown, false)
	assertUnknownContains(t, missingReplaceMetadata, "conflicts with selected")

	// An owner that names only the replacement target (no Replace record) is
	// not interchangeable with the selected declared coordinate: treating it
	// as unlinked would fabricate an exclusion for the declared module.
	normalized := f.measurement(t,
		rootedRoot(t, "example.test/lib/v2/impl"),
		rootedDependency(t, "example.test/lib/v2/impl", "example.test/lib/v2", "v2.0.0", nil),
	)
	replacedSelection := f.selection(t, rootedMainSelection(),
		Module{Path: "example.test/lib", Version: "v1.0.0", Replace: &Module{Path: "example.test/lib/v2", Version: "v2.0.0"}})
	normalizedOwner := normalized.ProjectRootedModuleMembership(f.binding, replacedSelection, "example.test/lib")
	assertMembership(t, normalizedOwner, ModuleSelected, ModuleLinkageUnknown, false)
	assertUnknownContains(t, normalizedOwner, "attributes that effective path")
}

func TestRootedMembershipUsesRawStreamNotCachedPackages(t *testing.T) {
	f := newRootedFixture(t)
	measurement := f.measurement(t, rootedRoot(t))
	measurement.Packages = []Package{
		{
			ImportPath: "example.test/lib/impl",
			Name:       "dep",
			DepOnly:    true,
			Module:     &Module{Path: "example.test/lib", Version: "v1.0.0"},
		},
	}

	m := measurement.ProjectRootedModuleMembership(f.binding, f.selection(t, rootedMainSelection()), "example.test/lib")
	assertMembership(t, m, ModuleNotSelected, ModuleNotLinked, true)
	if len(m.Owners) != 0 {
		t.Fatalf("cached Packages supplied ownership: %+v", m.Owners)
	}
}

func TestRootedMembershipBatchPreservesOrder(t *testing.T) {
	f := newRootedFixture(t)
	measurement := f.measurement(t,
		rootedRoot(t, "example.test/lib/impl"),
		rootedDependency(t, "example.test/lib/impl", "example.test/lib", "v1.0.0", nil),
	)
	selection := f.selection(t, rootedMainSelection(), Module{Path: "example.test/lib", Version: "v1.0.0"})
	got := measurement.ProjectRootedModuleMemberships(f.binding, selection,
		[]string{"example.test/lib", "example.test/lib/v2", "example.test/lib"})
	if len(got) != 3 || got[0].ModulePath != "example.test/lib" || got[1].ModulePath != "example.test/lib/v2" || got[2].ModulePath != "example.test/lib" {
		t.Fatalf("batch order lost: %+v", got)
	}
	if got[0].Linkage != ModuleLinked || got[1].Linkage != ModuleNotLinked {
		t.Fatalf("batch projections = %+v", got)
	}
}
