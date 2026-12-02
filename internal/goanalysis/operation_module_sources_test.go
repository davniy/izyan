package goanalysis

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/repository"
)

const (
	operationSourcesTestRepoModule      = "example.test/repository"
	operationSourcesTestReleaseModule   = "example.test/release"
	operationSourcesTestEntrypoint      = "./cmd/app"
	operationSourcesTestModuleRoot      = "release"
	operationSourcesTestGoVersion       = "go1.23.4"
	operationSourcesTestGoDirective     = "1.23"
	operationSourcesTestGoOS            = "linux"
	operationSourcesTestGoArch          = "amd64"
	operationSourcesTestRecipe          = "builds:\n  - id: app\n"
	operationSourcesTestReleaseGoModTpl = "module %s\n\ngo %s\n"
)

var operationSourcesTestZeroH1 = "h1:" + base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))

var (
	operationSourcesTestDirect     = module.Version{Path: "example.test/direct", Version: "v1.1.0"}
	operationSourcesTestTransitive = module.Version{Path: "example.test/transitive", Version: "v1.2.0"}
	operationSourcesTestOriginal   = module.Version{Path: "example.test/original", Version: "v1.0.0"}
	operationSourcesTestFork       = module.Version{Path: "example.test/fork", Version: "v1.4.0"}
)

type operationSourcesTestDep struct {
	declared          module.Version
	effective         module.Version
	requireVersion    string
	replaces          []string
	moduleDirective   string
	packageImportPath string
	packageName       string
	packageDir        string
	goFiles           []string
	imports           []string
	zipFiles          map[string]string

	// legacyGoMod, when non-nil, omits the ZIP root go.mod and supplies the
	// module-only download .mod bytes for the versioned legacy case.
	legacyGoMod []byte

	zip []byte
	h1  string
}

func operationSourcesTestDefaultDeps() []*operationSourcesTestDep {
	return []*operationSourcesTestDep{
		{
			declared:          operationSourcesTestDirect,
			effective:         operationSourcesTestDirect,
			requireVersion:    operationSourcesTestDirect.Version,
			packageImportPath: operationSourcesTestDirect.Path + "/pkg",
			packageName:       "pkg",
			packageDir:        "pkg",
			goFiles:           []string{"dep.go"},
			zipFiles: map[string]string{
				"pkg/dep.go": "package pkg\n\nfunc Direct() {}\n",
				"README.md":  "direct fixture\n",
			},
		},
		{
			declared:          operationSourcesTestTransitive,
			effective:         operationSourcesTestTransitive,
			packageImportPath: operationSourcesTestTransitive.Path + "/pkg",
			packageName:       "pkg",
			packageDir:        "pkg",
			goFiles:           []string{"dep.go"},
			zipFiles: map[string]string{
				"pkg/dep.go": "package pkg\n\nfunc Transitive() {}\n",
				"README.md":  "transitive fixture\n",
			},
		},
		{
			declared:        operationSourcesTestOriginal,
			effective:       operationSourcesTestFork,
			requireVersion:  operationSourcesTestOriginal.Version,
			moduleDirective: operationSourcesTestOriginal.Path,
			replaces: []string{
				"replace example.test/original => example.test/fork v1.3.0",
				"replace example.test/original v1.0.0 => example.test/fork v1.4.0",
			},
			packageImportPath: operationSourcesTestOriginal.Path + "/sub",
			packageName:       "sub",
			packageDir:        "sub",
			goFiles:           []string{"impl.go"},
			zipFiles: map[string]string{
				"sub/impl.go": "package sub\n\nfunc Replacement() {}\n",
				"README.md":   "replacement fixture\n",
			},
		},
	}
}

func (d *operationSourcesTestDep) files() map[string]string {
	out := make(map[string]string, len(d.zipFiles)+2)
	for name, content := range d.zipFiles {
		out[name] = content
	}
	if _, ok := out["go.mod"]; !ok && d.legacyGoMod == nil {
		directive := d.moduleDirective
		if directive == "" {
			directive = d.effective.Path
		}
		out["go.mod"] = fmt.Sprintf(operationSourcesTestReleaseGoModTpl, directive, "1.21")
	}
	if _, ok := out["README.md"]; !ok {
		out["README.md"] = "fixture\n"
	}
	return out
}

type operationSourcesTestConfig struct {
	deps       []*operationSourcesTestDep
	releaseSum func(defaultSum []byte) []byte
}

type operationSourcesTestFixture struct {
	t     *testing.T
	root  string
	scope affected.ReleasePackageScope

	snapshot domain.ProductSnapshot
	binding  affected.ReleasePackageScopeBinding

	deps         []*operationSourcesTestDep
	archives     map[module.Version][]byte
	h1           map[module.Version]string
	releaseGoSum []byte
	repoGoSum    []byte
	local        OperationSourceBundle

	packages      []affected.Package
	selectionRows []affected.Module
	selectionErr  error
	selectionDir  string
	inventoryErr  error
}

func newOperationSourcesTestFixture(t *testing.T, cfg *operationSourcesTestConfig) *operationSourcesTestFixture {
	t.Helper()
	if cfg == nil {
		cfg = &operationSourcesTestConfig{}
	}
	deps := cfg.deps
	if deps == nil {
		deps = operationSourcesTestDefaultDeps()
	}
	f := &operationSourcesTestFixture{
		t:        t,
		root:     t.TempDir(),
		deps:     deps,
		archives: map[module.Version][]byte{},
		h1:       map[module.Version]string{},
	}

	var defaultSum strings.Builder
	for _, dep := range deps {
		files := dep.files()
		raw := operationSourcesTestZip(t, dep.effective, files)
		dep.zip = raw
		dep.h1 = operationSourcesTestH1(t, raw)
		f.archives[dep.effective] = raw
		f.h1[dep.effective] = dep.h1
		defaultSum.WriteString(dep.effective.Path + " " + dep.effective.Version + " " + dep.h1 + "\n")
		goModBytes := []byte(files["go.mod"])
		if dep.legacyGoMod != nil {
			goModBytes = dep.legacyGoMod
		}
		defaultSum.WriteString(dep.effective.Path + " " + dep.effective.Version + "/go.mod " +
			operationSourcesTestGoModH1(t, goModBytes) + "\n")
	}
	releaseSum := []byte(defaultSum.String())
	if cfg.releaseSum != nil {
		releaseSum = cfg.releaseSum(releaseSum)
	}
	f.releaseGoSum = append([]byte(nil), releaseSum...)

	var repoSum strings.Builder
	for _, dep := range deps {
		repoSum.WriteString(dep.effective.Path + " " + dep.effective.Version + " " + operationSourcesTestZeroH1 + "\n")
		repoSum.WriteString(dep.effective.Path + " " + dep.effective.Version + "/go.mod " + operationSourcesTestZeroH1 + "\n")
	}
	f.repoGoSum = []byte(repoSum.String())

	operationSourcesTestWrite(t, f.root, "go.mod", []byte(fmt.Sprintf(operationSourcesTestReleaseGoModTpl, operationSourcesTestRepoModule, operationSourcesTestGoDirective)))
	operationSourcesTestWrite(t, f.root, "go.sum", f.repoGoSum)
	operationSourcesTestWrite(t, f.root, "release/release.yaml", []byte(operationSourcesTestRecipe))
	operationSourcesTestWrite(t, f.root, "release/cmd/app/main.go", []byte("package main\n\nfunc main() {}\n"))

	var releaseMod strings.Builder
	fmt.Fprintf(&releaseMod, "module %s\n\ngo %s\n", operationSourcesTestReleaseModule, operationSourcesTestGoDirective)
	var requires []string
	for _, dep := range deps {
		if dep.requireVersion != "" {
			requires = append(requires, fmt.Sprintf("\t%s %s", dep.declared.Path, dep.requireVersion))
		}
	}
	if len(requires) > 0 {
		releaseMod.WriteString("\nrequire (\n")
		for _, require := range requires {
			releaseMod.WriteString(require + "\n")
		}
		releaseMod.WriteString(")\n")
	}
	for _, dep := range deps {
		for _, replace := range dep.replaces {
			releaseMod.WriteString("\n" + replace + "\n")
		}
	}
	releaseModBytes := []byte(releaseMod.String())
	operationSourcesTestWrite(t, f.root, "release/go.mod", releaseModBytes)
	operationSourcesTestWrite(t, f.root, "release/go.sum", releaseSum)

	manifest, err := repository.CaptureContentManifest(f.root)
	if err != nil {
		t.Fatalf("capture synthetic snapshot manifest: %v", err)
	}
	sum := sha256.Sum256(manifest)
	contentHash := hex.EncodeToString(sum[:])
	recipeDigest := sha256.Sum256([]byte(operationSourcesTestRecipe))
	target := domain.ProductTarget{
		GOOS:       operationSourcesTestGoOS,
		GOARCH:     operationSourcesTestGoArch,
		Source:     domain.ProductTargetSourceReleaseMetadata,
		Scope:      domain.ProductTargetScopeRelease,
		CGOEnabled: false,
	}
	f.snapshot = domain.ProductSnapshot{
		Repository:     f.root,
		ContentHash:    contentHash,
		GoVersion:      operationSourcesTestGoVersion,
		GoModDirective: operationSourcesTestGoDirective,
		GOOS:           operationSourcesTestGoOS,
		GOARCH:         operationSourcesTestGoArch,
		CGOEnabled:     false,
		VendorMode:     false,
		GoWorkFile:     domain.GoWorkOff,
		Target:         &target,
	}
	f.scope = affected.ReleasePackageScope{
		Target:        target,
		RecipeRef:     "release/release.yaml",
		RecipeSHA256:  hex.EncodeToString(recipeDigest[:]),
		RecipeBuildID: "app",
		ModuleRoot:    operationSourcesTestModuleRoot,
		Entrypoint:    operationSourcesTestEntrypoint,
	}
	binding, err := affected.BindReleasePackageScope(f.root, f.snapshot, f.scope)
	if err != nil {
		t.Fatalf("bind synthetic release scope: %v", err)
	}
	f.binding = binding
	f.local = OperationSourceBundle{
		Schema:       OperationSourceBundleSchema,
		SnapshotRoot: f.root,
		ContentHash:  contentHash,
		Manifest:     manifest,
		Packages: []OperationSourcePackage{{
			ImportPath: binding.RootImportPath,
			Directory:  binding.PackageDir,
			Files: []OperationSourceFile{
				{Path: "release/go.mod", Bytes: releaseModBytes},
				{Path: "release/go.sum", Bytes: releaseSum},
			},
		}},
	}
	f.packages = f.defaultPackages()
	f.selectionRows = f.defaultSelectionRows()
	f.selectionDir = filepath.Join(f.root, filepath.FromSlash(operationSourcesTestModuleRoot))
	return f
}

func operationSourcesTestWrite(t *testing.T, root, rel string, content []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("create fixture directory for %q: %v", rel, err)
	}
	if err := os.WriteFile(full, content, 0o644); err != nil {
		t.Fatalf("write fixture file %q: %v", rel, err)
	}
}

func operationSourcesTestZip(t *testing.T, coord module.Version, files map[string]string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := coord.Path + "@" + coord.Version + "/"
	for _, name := range names {
		header := &zip.FileHeader{Name: prefix + name, Method: zip.Deflate}
		writer, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatalf("create module zip member %q: %v", name, err)
		}
		if _, err := io.WriteString(writer, files[name]); err != nil {
			t.Fatalf("write module zip member %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close module zip: %v", err)
	}
	return buf.Bytes()
}

func operationSourcesTestH1(t *testing.T, raw []byte) string {
	t.Helper()
	zipPath := filepath.Join(t.TempDir(), "module.zip")
	if err := os.WriteFile(zipPath, raw, 0o600); err != nil {
		t.Fatalf("write module zip for independent hashing: %v", err)
	}
	h1, err := dirhash.HashZip(zipPath, dirhash.Hash1)
	if err != nil {
		t.Fatalf("hash module zip independently: %v", err)
	}
	return h1
}

func operationSourcesTestGoModH1(t *testing.T, raw []byte) string {
	t.Helper()
	// The Go command records a /go.mod checksum as a single-file directory
	// hash over the literal name "go.mod"; the coordinate is not part of it.
	h1, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	})
	if err != nil {
		t.Fatalf("hash module go.mod independently: %v", err)
	}
	return h1
}

func (f *operationSourcesTestFixture) defaultPackages() []affected.Package {
	var imports []string
	rows := make([]affected.Package, 0, len(f.deps)+1)
	for _, dep := range f.deps {
		imports = append(imports, dep.packageImportPath)
	}
	rows = append(rows, affected.Package{
		ImportPath: f.binding.RootImportPath,
		Name:       "main",
		Dir:        filepath.Join(f.root, filepath.FromSlash(f.binding.PackageDir)),
		GoFiles:    []string{"main.go"},
		Module:     &affected.Module{Path: operationSourcesTestReleaseModule, Main: true},
		Imports:    append([]string(nil), imports...),
		Deps:       append([]string(nil), imports...),
	})
	for _, dep := range f.deps {
		mod := &affected.Module{Path: dep.declared.Path, Version: dep.declared.Version}
		if dep.declared != dep.effective {
			mod.Replace = &affected.Module{Path: dep.effective.Path, Version: dep.effective.Version}
		}
		depImports := append([]string(nil), dep.imports...)
		rows = append(rows, affected.Package{
			ImportPath: dep.packageImportPath,
			Name:       dep.packageName,
			DepOnly:    true,
			Dir:        filepath.Join(f.root, "absent-module-cache", filepath.FromSlash(dep.effective.Path)),
			GoFiles:    append([]string(nil), dep.goFiles...),
			Module:     mod,
			Imports:    depImports,
			Deps:       append([]string{}, depImports...),
		})
	}
	return rows
}

func (f *operationSourcesTestFixture) defaultSelectionRows() []affected.Module {
	rows := []affected.Module{{Path: operationSourcesTestReleaseModule, Main: true}}
	for _, dep := range f.deps {
		row := affected.Module{Path: dep.declared.Path, Version: dep.declared.Version}
		if dep.declared != dep.effective {
			row.Replace = &affected.Module{Path: dep.effective.Path, Version: dep.effective.Version}
		}
		rows = append(rows, row)
	}
	rows = append(rows, affected.Module{Path: "example.test/unused", Version: "v0.9.0"})
	return rows
}

func (f *operationSourcesTestFixture) measurements() (affected.PackageInventoryMeasurement, *affected.ModuleSelectionMeasurement) {
	f.t.Helper()
	raw, err := json.Marshal(f.packages)
	if err != nil {
		f.t.Fatalf("marshal synthetic package inventory: %v", err)
	}
	inventory := affected.RecordEntrypointPackageInventory(raw, f.inventoryErr, f.snapshot, f.binding)
	var stream strings.Builder
	for _, row := range f.selectionRows {
		encoded, err := json.Marshal(row)
		if err != nil {
			f.t.Fatalf("marshal synthetic selected module: %v", err)
		}
		stream.Write(encoded)
		stream.WriteByte('\n')
	}
	selection := affected.RecordReleaseModuleSelection([]byte(stream.String()), f.selectionErr, f.selectionDir, f.snapshot, f.binding)
	return inventory, &selection
}

func (f *operationSourcesTestFixture) plan(selection *affected.ModuleSelectionMeasurement) (OperationModuleArchivePlan, error) {
	f.t.Helper()
	inventory, derived := f.measurements()
	if selection == nil {
		selection = derived
	}
	return PlanOperationModuleArchives(context.Background(), f.binding, inventory, selection, f.local)
}

func (f *operationSourcesTestFixture) mustPlan() OperationModuleArchivePlan {
	f.t.Helper()
	plan, err := f.plan(nil)
	if err != nil {
		f.t.Fatalf("PlanOperationModuleArchives: %v", err)
	}
	return plan
}

func (f *operationSourcesTestFixture) selectionReference() string {
	f.t.Helper()
	_, selection := f.measurements()
	return "sha256:" + selection.RawSHA256
}

func (f *operationSourcesTestFixture) defaultCapture() OperationModuleArchiveCapture {
	f.t.Helper()
	capture := OperationModuleArchiveCapture{
		SelectionReference: f.selectionReference(),
		GoSum:              append([]byte(nil), f.releaseGoSum...),
	}
	for _, dep := range f.deps {
		if dep.effective.Version == "" {
			continue
		}
		archive := OperationModuleArchive{
			Path:    dep.effective.Path,
			Version: dep.effective.Version,
			ZIP:     append([]byte(nil), f.archives[dep.effective]...),
		}
		if dep.legacyGoMod != nil {
			archive.Legacy = &OperationModuleArchiveLegacy{
				Case:  OperationModuleArchiveLegacyCaseV1,
				GoMod: append([]byte(nil), dep.legacyGoMod...),
			}
		}
		capture.Modules = append(capture.Modules, archive)
	}
	sort.Slice(capture.Modules, func(i, j int) bool {
		if capture.Modules[i].Path != capture.Modules[j].Path {
			return capture.Modules[i].Path < capture.Modules[j].Path
		}
		return capture.Modules[i].Version < capture.Modules[j].Version
	})
	return capture
}

func operationSourcesTestSumWithout(t *testing.T, sum []byte, coord module.Version, versionField string) []byte {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(strings.TrimSuffix(string(sum), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == coord.Path && fields[1] == versionField {
			continue
		}
		lines = append(lines, line)
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func operationSourcesTestSumWithLine(t *testing.T, sum []byte, line string) []byte {
	t.Helper()
	return []byte(strings.TrimSuffix(string(sum), "\n") + "\n" + line + "\n")
}

func operationSourcesTestSumReplace(t *testing.T, sum []byte, coord module.Version, versionField, value string) []byte {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(strings.TrimSuffix(string(sum), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == coord.Path && fields[1] == versionField {
			line = fields[0] + " " + fields[1] + " " + value
		}
		lines = append(lines, line)
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func operationSourcesTestVerifyError(t *testing.T, plan OperationModuleArchivePlan, capture OperationModuleArchiveCapture) error {
	t.Helper()
	verified, err := plan.Verify(context.Background(), capture)
	if err == nil {
		t.Fatalf("Verify succeeded with %d trees and %d packages; want error", len(verified.Trees), len(verified.Packages))
	}
	return err
}

func operationSourcesTestFindTree(t *testing.T, verified VerifiedOperationModuleSources, coord module.Version) VerifiedOperationModuleTree {
	t.Helper()
	for _, tree := range verified.Trees {
		if tree.Module == coord {
			return tree
		}
	}
	t.Fatalf("verified sources have no tree for %s@%s", coord.Path, coord.Version)
	return VerifiedOperationModuleTree{}
}

func operationSourcesTestFindPackage(t *testing.T, verified VerifiedOperationModuleSources, importPath string) VerifiedOperationModulePackage {
	t.Helper()
	for _, pkg := range verified.Packages {
		if pkg.ImportPath == importPath {
			return pkg
		}
	}
	t.Fatalf("verified sources have no package %q", importPath)
	return VerifiedOperationModulePackage{}
}

func TestOperationModuleSources(t *testing.T) {
	t.Run("plans and verifies the exact measured sources", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		plan := f.mustPlan()
		wantCoords := []module.Version{operationSourcesTestDirect, operationSourcesTestFork, operationSourcesTestTransitive}
		if got := plan.Coordinates(); !slices.Equal(got, wantCoords) {
			t.Fatalf("plan coordinates = %v, want %v", got, wantCoords)
		}
		if !bytes.Equal(f.releaseGoSum, f.local.Packages[0].Files[1].Bytes) {
			t.Fatal("fixture release go.sum is not the anchored bundle copy")
		}
		if bytes.Equal(f.repoGoSum, f.releaseGoSum) {
			t.Fatal("fixture repository-root go.sum must differ from the nested release go.sum")
		}
		if _, err := os.Stat(f.packages[1].Dir); !os.IsNotExist(err) {
			t.Fatalf("fixture remote package directory unexpectedly exists: %v", err)
		}

		verified, err := plan.Verify(context.Background(), f.defaultCapture())
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if len(verified.Trees) != len(wantCoords) {
			t.Fatalf("verified %d trees, want %d", len(verified.Trees), len(wantCoords))
		}
		for _, coord := range wantCoords {
			tree := operationSourcesTestFindTree(t, verified, coord)
			if tree.H1 != f.h1[coord] {
				t.Errorf("tree %s@%s h1 = %q, want %q", coord.Path, coord.Version, tree.H1, f.h1[coord])
			}
			for i, file := range tree.Files {
				if i > 0 && tree.Files[i-1].Path >= file.Path {
					t.Errorf("tree %s@%s files are not path-sorted", coord.Path, coord.Version)
				}
				sum := sha256.Sum256(file.Bytes)
				if file.Digest != "sha256:"+hex.EncodeToString(sum[:]) {
					t.Errorf("tree %s@%s file %q digest mismatch", coord.Path, coord.Version, file.Path)
				}
			}
		}

		directPkg := operationSourcesTestFindPackage(t, verified, operationSourcesTestDirect.Path+"/pkg")
		if directPkg.Declared != operationSourcesTestDirect || directPkg.Effective != operationSourcesTestDirect ||
			directPkg.Directory != "pkg" || !slices.Equal(directPkg.Files, []string{"pkg/dep.go"}) {
			t.Errorf("direct package row = %+v", directPkg)
		}
		transitivePkg := operationSourcesTestFindPackage(t, verified, operationSourcesTestTransitive.Path+"/pkg")
		if transitivePkg.Declared != operationSourcesTestTransitive || transitivePkg.Effective != operationSourcesTestTransitive {
			t.Errorf("transitive package row = %+v", transitivePkg)
		}
		replacementPkg := operationSourcesTestFindPackage(t, verified, operationSourcesTestOriginal.Path+"/sub")
		if replacementPkg.Declared != operationSourcesTestOriginal || replacementPkg.Effective != operationSourcesTestFork ||
			replacementPkg.Directory != "sub" || !slices.Equal(replacementPkg.Files, []string{"sub/impl.go"}) {
			t.Errorf("replacement package row = %+v", replacementPkg)
		}
	})

	t.Run("go.mod checksum uses Go's literal single-file vector", func(t *testing.T) {
		const goMod = "module example.test/direct\n\ngo 1.21\n"
		// Generated by the Go command's goModSum rule: dirhash.Hash1 over the
		// literal name "go.mod".
		const want = "h1:EMZaKLTJjQsRc/sgnSV9cX3x2JxADPg9IqCJOZ3IHBE="
		if got := operationModuleGoModH1([]byte(goMod)); got != want {
			t.Fatalf("operationModuleGoModH1 = %q, want known Go vector %q", got, want)
		}
		if got := operationSourcesTestGoModH1(t, []byte(goMod)); got != want {
			t.Fatalf("fixture helper = %q, want known Go vector %q", got, want)
		}
	})

	t.Run("cached package rows are not used", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		inventory, selection := f.measurements()
		inventory.Packages = nil
		plan, err := PlanOperationModuleArchives(context.Background(), f.binding, inventory, selection, f.local)
		if err != nil {
			t.Fatalf("Plan with cleared cached package rows: %v", err)
		}
		if _, err := plan.Verify(context.Background(), f.defaultCapture()); err != nil {
			t.Fatalf("Verify after cached-row clear: %v", err)
		}
	})

	t.Run("effective module directive is also accepted for a replacement", func(t *testing.T) {
		deps := operationSourcesTestDefaultDeps()
		deps[2].moduleDirective = operationSourcesTestFork.Path
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{deps: deps})
		plan := f.mustPlan()
		if _, err := plan.Verify(context.Background(), f.defaultCapture()); err != nil {
			t.Fatalf("Verify with effective module directive: %v", err)
		}
	})

	t.Run("per-file imports are checked as a package union", func(t *testing.T) {
		deps := operationSourcesTestDefaultDeps()
		deps[0].goFiles = []string{"dep.go", "extra.go"}
		deps[0].imports = []string{"fmt"}
		deps[0].zipFiles["pkg/dep.go"] = "package pkg\n\nimport \"fmt\"\n\nvar _ = fmt.Sprint\n"
		deps[0].zipFiles["pkg/extra.go"] = "package pkg\n\nfunc Extra() {}\n"
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{deps: deps})
		// Keep the synthetic entrypoint inventory edge-closed.
		f.packages = append(f.packages, affected.Package{ImportPath: "fmt", Name: "fmt", DepOnly: true, Standard: true})
		plan := f.mustPlan()
		verified, err := plan.Verify(context.Background(), f.defaultCapture())
		if err != nil {
			t.Fatalf("Verify with per-file import union: %v", err)
		}
		pkg := operationSourcesTestFindPackage(t, verified, operationSourcesTestDirect.Path+"/pkg")
		if !slices.Equal(pkg.Files, []string{"pkg/dep.go", "pkg/extra.go"}) {
			t.Fatalf("verified files = %v", pkg.Files)
		}
	})

	t.Run("cancellation is honored", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		plan := f.mustPlan()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := plan.Verify(ctx, f.defaultCapture()); !errors.Is(err, context.Canceled) {
			t.Fatalf("Verify error = %v, want context.Canceled", err)
		}
	})

	t.Run("verifies after the snapshot is removed", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		plan := f.mustPlan()
		capture := f.defaultCapture()
		if err := os.RemoveAll(f.root); err != nil {
			t.Fatalf("remove synthetic snapshot: %v", err)
		}
		if _, err := plan.Verify(context.Background(), capture); err != nil {
			t.Fatalf("offline Verify: %v", err)
		}
	})

	t.Run("plans offline after the snapshot is removed", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		inventory, selection := f.measurements()
		capture := f.defaultCapture()
		if err := os.RemoveAll(f.root); err != nil {
			t.Fatalf("remove synthetic snapshot: %v", err)
		}
		plan, err := PlanOperationModuleArchives(context.Background(), f.binding, inventory, selection, f.local)
		if err != nil {
			t.Fatalf("offline Plan: %v", err)
		}
		if _, err := plan.Verify(context.Background(), capture); err != nil {
			t.Fatalf("offline Verify: %v", err)
		}
	})

	t.Run("empty plan needs no attachment", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		rootPkg := f.packages[0]
		rootPkg.Imports = nil
		rootPkg.Deps = nil
		f.packages = []affected.Package{rootPkg}
		plan, err := f.plan(nil)
		if err == nil {
			// f.plan substitutes the derived selection, which is fine for an
			// empty plan, but exercise the nil-selection contract too.
			plan, err = func() (OperationModuleArchivePlan, error) {
				inventory, _ := f.measurements()
				return PlanOperationModuleArchives(context.Background(), f.binding, inventory, nil, f.local)
			}()
		}
		if err != nil {
			t.Fatalf("empty Plan: %v", err)
		}
		if got := plan.Coordinates(); len(got) != 0 {
			t.Fatalf("empty plan coordinates = %v", got)
		}
		verified, err := plan.Verify(context.Background(), OperationModuleArchiveCapture{})
		if err != nil {
			t.Fatalf("empty Verify: %v", err)
		}
		if len(verified.Trees) != 0 || len(verified.Packages) != 0 {
			t.Fatalf("empty Verify returned trees=%d packages=%d", len(verified.Trees), len(verified.Packages))
		}
	})

	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, f *operationSourcesTestFixture)
		want   string
	}{
		{
			name: "mismatched owner",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.packages[1].Module.Path = "example.test/not-selected"
			},
			want: "not selected",
		},
		{
			name: "duplicate selected module path",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				row := affected.Module{Path: operationSourcesTestDirect.Path, Version: operationSourcesTestDirect.Version}
				f.selectionRows = append(f.selectionRows, row)
			},
			want: "duplicate selected module path",
		},
		{
			name: "two selected versions of one module path",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				row := affected.Module{Path: operationSourcesTestDirect.Path, Version: "v1.9.0"}
				f.selectionRows = append(f.selectionRows, row)
			},
			want: "duplicate selected module path",
		},
		{
			name: "declared version is not the selected version",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.selectionRows[1].Version = "v1.9.0"
			},
			want: "not the selected version",
		},
		{
			name: "failed selected-module stream",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.selectionErr = errors.New("go list -m failed")
			},
			want: "selected-module",
		},
		{
			name: "foreign selected-module stream",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.selectionDir = t.TempDir()
			},
			want: "directory",
		},
		{
			name: "failed package inventory",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.inventoryErr = errors.New("go list failed")
			},
			want: "inventory",
		},
		{
			name: "missing selected-module stream",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.selectionRows = nil
			},
			want: "selected-module",
		},
		{
			name: "tampered anchored go.mod",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.local.Packages[0].Files[0].Bytes = []byte("module example.test/other\n\ngo 1.23\n")
			},
			want: "manifest",
		},
		{
			name: "tampered anchored go.sum",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.local.Packages[0].Files[1].Bytes = []byte("example.test/direct v1.1.0 h1:wrong\n")
			},
			want: "manifest",
		},
		{
			name: "repository root go.sum is not the release checksum",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.local.Packages[0].Files[1].Path = "go.sum"
				f.local.Packages[0].Files[1].Bytes = append([]byte(nil), f.repoGoSum...)
			},
			want: "release module go.sum",
		},
		{
			name: "source bundle hash mismatch",
			mutate: func(t *testing.T, f *operationSourcesTestFixture) {
				f.local.ContentHash = strings.Repeat("0", 64)
			},
			want: "snapshot hash",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			f := newOperationSourcesTestFixture(t, nil)
			tc.mutate(t, f)
			selection := (*affected.ModuleSelectionMeasurement)(nil)
			if len(f.selectionRows) == 0 {
				// Exercise the explicit nil-selection plan path.
			} else {
				_, selection = f.measurements()
			}
			inventory, _ := f.measurements()
			_, err := PlanOperationModuleArchives(context.Background(), f.binding, inventory, selection, f.local)
			if err == nil {
				t.Fatal("Plan succeeded; want error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Plan error = %v, want substring %q", err, tc.want)
			}
		})
	}

	t.Run("paired ZIP and checksum tamper fails the anchored go.sum", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		plan := f.mustPlan()
		files := f.deps[2].files()
		files["sub/impl.go"] = "package sub\n\nfunc Tampered() {}\n"
		tamperedZip := operationSourcesTestZip(t, operationSourcesTestFork, files)
		tamperedSum := operationSourcesTestSumReplace(t, f.releaseGoSum, operationSourcesTestFork, operationSourcesTestFork.Version,
			operationSourcesTestH1(t, tamperedZip))
		tamperedSum = operationSourcesTestSumReplace(t, tamperedSum, operationSourcesTestFork, operationSourcesTestFork.Version+"/go.mod",
			operationSourcesTestGoModH1(t, []byte(files["go.mod"])))
		capture := f.defaultCapture()
		capture.GoSum = tamperedSum
		for i := range capture.Modules {
			if capture.Modules[i].Path == operationSourcesTestFork.Path {
				capture.Modules[i].ZIP = tamperedZip
			}
		}
		err := operationSourcesTestVerifyError(t, plan, capture)
		if !strings.Contains(err.Error(), "anchored") {
			t.Fatalf("Verify error = %v, want anchored go.sum refusal", err)
		}
	})

	t.Run("original-module fallback is refused", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		plan := f.mustPlan()
		originalZip := operationSourcesTestZip(t, operationSourcesTestOriginal, map[string]string{
			"go.mod":      "module example.test/original\n\ngo 1.21\n",
			"sub/impl.go": "package sub\n\nfunc Original() {}\n",
		})
		capture := f.defaultCapture()
		for i := range capture.Modules {
			if capture.Modules[i].Path == operationSourcesTestFork.Path {
				capture.Modules[i] = OperationModuleArchive{
					Path:    operationSourcesTestOriginal.Path,
					Version: operationSourcesTestOriginal.Version,
					ZIP:     originalZip,
				}
			}
		}
		err := operationSourcesTestVerifyError(t, plan, capture)
		if !strings.Contains(err.Error(), "outside the plan") {
			t.Fatalf("Verify error = %v, want original-module fallback refusal", err)
		}
	})

	t.Run("extra and duplicate archives are refused", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		plan := f.mustPlan()
		extra := f.defaultCapture()
		extra.Modules = append(extra.Modules, OperationModuleArchive{
			Path: "example.test/unused", Version: "v0.9.0",
			ZIP: operationSourcesTestZip(t, module.Version{Path: "example.test/unused", Version: "v0.9.0"}, map[string]string{
				"go.mod": "module example.test/unused\n\ngo 1.21\n",
			}),
		})
		if err := operationSourcesTestVerifyError(t, plan, extra); !strings.Contains(err.Error(), "outside the plan") {
			t.Fatalf("extra archive error = %v", err)
		}
		duplicate := f.defaultCapture()
		duplicate.Modules = append(duplicate.Modules, duplicate.Modules[0])
		if err := operationSourcesTestVerifyError(t, plan, duplicate); !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("duplicate archive error = %v", err)
		}
	})

	t.Run("selection reference mismatch is refused", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		plan := f.mustPlan()
		capture := f.defaultCapture()
		capture.SelectionReference = "sha256:" + strings.Repeat("0", 64)
		if err := operationSourcesTestVerifyError(t, plan, capture); !strings.Contains(err.Error(), "selection reference") {
			t.Fatalf("selection reference error = %v", err)
		}
	})

	t.Run("go.mod-only checksum does not authenticate the archive", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{
			releaseSum: func(sum []byte) []byte {
				return operationSourcesTestSumWithout(t, sum, operationSourcesTestFork, operationSourcesTestFork.Version)
			},
		})
		plan := f.mustPlan()
		err := operationSourcesTestVerifyError(t, plan, f.defaultCapture())
		if !strings.Contains(err.Error(), "no full-version archive checksum") {
			t.Fatalf("Verify error = %v, want full-version refusal", err)
		}
	})

	t.Run("conflicting full-version checksums are refused", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{
			releaseSum: func(sum []byte) []byte {
				line := operationSourcesTestFork.Path + " " + operationSourcesTestFork.Version + " " + operationSourcesTestZeroH1
				return operationSourcesTestSumWithLine(t, sum, line)
			},
		})
		plan := f.mustPlan()
		err := operationSourcesTestVerifyError(t, plan, f.defaultCapture())
		if !strings.Contains(err.Error(), "conflicting") {
			t.Fatalf("Verify error = %v, want conflict refusal", err)
		}
	})

	t.Run("archive go.mod checksum is separate from the archive checksum", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{
			releaseSum: func(sum []byte) []byte {
				return operationSourcesTestSumReplace(t, sum, operationSourcesTestFork,
					operationSourcesTestFork.Version+"/go.mod", operationSourcesTestZeroH1)
			},
		})
		plan := f.mustPlan()
		err := operationSourcesTestVerifyError(t, plan, f.defaultCapture())
		if !strings.Contains(err.Error(), "go.mod checksum") {
			t.Fatalf("Verify error = %v, want go.mod checksum refusal", err)
		}
	})

	for _, tc := range []struct {
		name   string
		mutate func(deps []*operationSourcesTestDep)
		want   string
	}{
		{
			name: "omitted eligible Go file",
			mutate: func(deps []*operationSourcesTestDep) {
				deps[0].zipFiles["pkg/extra.go"] = "package pkg\n\nfunc Extra() {}\n"
			},
			want: "outside the measured selection",
		},
		{
			name: "missing selected Go file",
			mutate: func(deps []*operationSourcesTestDep) {
				delete(deps[0].zipFiles, "pkg/dep.go")
			},
			want: "missing from the authenticated module tree",
		},
		{
			name: "wrong platform filename",
			mutate: func(deps []*operationSourcesTestDep) {
				delete(deps[0].zipFiles, "pkg/dep.go")
				deps[0].zipFiles["pkg/dep_windows.go"] = "package pkg\n\nfunc Windows() {}\n"
				deps[0].goFiles = []string{"dep_windows.go"}
			},
			want: "not selected by the pinned build",
		},
		{
			name: "native source input",
			mutate: func(deps []*operationSourcesTestDep) {
				deps[0].zipFiles["pkg/native.c"] = "int native(void) { return 0; }\n"
			},
			want: "native or compiled input",
		},
		{
			name: "mismatching imports",
			mutate: func(deps []*operationSourcesTestDep) {
				deps[0].zipFiles["pkg/dep.go"] = "package pkg\n\nimport \"example.test/other\"\n"
			},
			want: "import set",
		},
		{
			name: "build directive in selected source",
			mutate: func(deps []*operationSourcesTestDep) {
				deps[0].zipFiles["pkg/dep.go"] = "//go:build linux\n\npackage pkg\n\nfunc Direct() {}\n"
			},
			want: "directive",
		},
		{
			name: "legacy build constraint without space",
			mutate: func(deps []*operationSourcesTestDep) {
				deps[0].zipFiles["pkg/dep.go"] = "//+build linux\n\npackage pkg\n\nfunc Direct() {}\n"
			},
			want: "directive",
		},
		{
			name: "indented legacy build constraint",
			mutate: func(deps []*operationSourcesTestDep) {
				deps[0].zipFiles["pkg/dep.go"] = " // +build linux\n\npackage pkg\n\nfunc Direct() {}\n"
			},
			want: "directive",
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			deps := operationSourcesTestDefaultDeps()
			tc.mutate(deps)
			f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{deps: deps})
			plan := f.mustPlan()
			err := operationSourcesTestVerifyError(t, plan, f.defaultCapture())
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify error = %v, want substring %q", err, tc.want)
			}
		})
	}

	for _, ext := range []string{".hh", ".hpp", ".hxx", ".sx"} {
		ext := ext
		t.Run("Go-native input "+ext, func(t *testing.T) {
			deps := operationSourcesTestDefaultDeps()
			deps[0].zipFiles["pkg/native"+ext] = "native input\n"
			f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{deps: deps})
			plan := f.mustPlan()
			err := operationSourcesTestVerifyError(t, plan, f.defaultCapture())
			if !strings.Contains(err.Error(), "native or compiled input") {
				t.Fatalf("Verify error = %v, want native input refusal", err)
			}
		})
	}
}

func TestOperationModuleLegacyArchive(t *testing.T) {
	legacyDeps := func(moduleFile []byte) []*operationSourcesTestDep {
		deps := operationSourcesTestDefaultDeps()
		deps[0].legacyGoMod = append([]byte(nil), moduleFile...)
		return deps
	}

	t.Run("authenticates the versioned module-only go.mod case", func(t *testing.T) {
		moduleFile := []byte("module example.test/direct\n")
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{deps: legacyDeps(moduleFile)})
		plan := f.mustPlan()
		verified, err := plan.Verify(context.Background(), f.defaultCapture())
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		tree := operationSourcesTestFindTree(t, verified, operationSourcesTestDirect)
		if !bytes.Equal(tree.ModuleFile, moduleFile) {
			t.Fatalf("tree module file = %q, want %q", tree.ModuleFile, moduleFile)
		}
		if tree.ArchiveCase != OperationModuleArchiveLegacyCaseV1 {
			t.Fatalf("tree archive case = %q, want %q", tree.ArchiveCase, OperationModuleArchiveLegacyCaseV1)
		}
		if OperationModuleDefaultGoLanguage != "go1.16" {
			t.Fatalf("documented default language = %q, want go1.16", OperationModuleDefaultGoLanguage)
		}
		if tree.GoLanguage != OperationModuleDefaultGoLanguage {
			t.Fatalf("tree language = %q, want the explicit go1.16 default", tree.GoLanguage)
		}
		for _, file := range tree.Files {
			if file.Path == "go.mod" {
				t.Fatal("legacy ZIP tree unexpectedly authenticates a root go.mod")
			}
		}
		ordinary := operationSourcesTestFindTree(t, verified, operationSourcesTestTransitive)
		if ordinary.ModuleFile != nil || ordinary.ArchiveCase != "" || ordinary.GoLanguage != "" {
			t.Fatalf("ordinary tree gained legacy metadata: %+v", ordinary)
		}
	})

	t.Run("authenticates an explicit language directive", func(t *testing.T) {
		moduleFile := []byte("module example.test/direct\n\ngo 1.21\n")
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{deps: legacyDeps(moduleFile)})
		plan := f.mustPlan()
		verified, err := plan.Verify(context.Background(), f.defaultCapture())
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		tree := operationSourcesTestFindTree(t, verified, operationSourcesTestDirect)
		if tree.GoLanguage != "go1.21" {
			t.Fatalf("tree language = %q, want go1.21", tree.GoLanguage)
		}
	})

	t.Run("authenticates a +incompatible legacy coordinate", func(t *testing.T) {
		coord := module.Version{Path: "example.test/legacy", Version: "v3.2.0+incompatible"}
		deps := operationSourcesTestDefaultDeps()
		deps[0].declared = coord
		deps[0].effective = coord
		deps[0].requireVersion = coord.Version
		deps[0].packageImportPath = coord.Path + "/pkg"
		deps[0].legacyGoMod = []byte("module " + coord.Path + "\n")
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{deps: deps})
		plan := f.mustPlan()
		verified, err := plan.Verify(context.Background(), f.defaultCapture())
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		tree := operationSourcesTestFindTree(t, verified, coord)
		if tree.ArchiveCase != OperationModuleArchiveLegacyCaseV1 || tree.GoLanguage != OperationModuleDefaultGoLanguage {
			t.Fatalf("+incompatible legacy tree = %+v", tree)
		}
	})

	t.Run("tampered module-only go.mod is refused", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{
			deps: legacyDeps([]byte("module example.test/direct\n")),
		})
		plan := f.mustPlan()
		capture := f.defaultCapture()
		for i := range capture.Modules {
			if capture.Modules[i].Path == operationSourcesTestDirect.Path {
				if capture.Modules[i].Legacy == nil {
					t.Fatal("fixture capture has no legacy module file")
				}
				capture.Modules[i].Legacy.GoMod = []byte("module example.test/direct\n\n// tampered\n")
			}
		}
		err := operationSourcesTestVerifyError(t, plan, capture)
		if !strings.Contains(err.Error(), "module-only go.mod checksum mismatch") {
			t.Fatalf("Verify error = %v, want module-only checksum refusal", err)
		}
	})

	t.Run("module-only go.mod identity must match the coordinate", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{
			deps: legacyDeps([]byte("module example.test/other\n")),
		})
		plan := f.mustPlan()
		err := operationSourcesTestVerifyError(t, plan, f.defaultCapture())
		if !strings.Contains(err.Error(), "does not match the declared or effective owner") {
			t.Fatalf("Verify error = %v, want identity refusal", err)
		}
	})

	t.Run("missing module-only go.mod is refused", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{
			deps: legacyDeps([]byte("module example.test/direct\n")),
		})
		plan := f.mustPlan()
		capture := f.defaultCapture()
		for i := range capture.Modules {
			if capture.Modules[i].Path == operationSourcesTestDirect.Path {
				capture.Modules[i].Legacy = nil
			}
		}
		err := operationSourcesTestVerifyError(t, plan, capture)
		if !strings.Contains(err.Error(), "has no root go.mod") {
			t.Fatalf("Verify error = %v, want ordinary root go.mod refusal", err)
		}
	})

	t.Run("empty module-only go.mod bytes are refused", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{
			deps: legacyDeps([]byte("module example.test/direct\n")),
		})
		plan := f.mustPlan()
		capture := f.defaultCapture()
		for i := range capture.Modules {
			if capture.Modules[i].Path == operationSourcesTestDirect.Path {
				capture.Modules[i].Legacy = &OperationModuleArchiveLegacy{Case: OperationModuleArchiveLegacyCaseV1}
			}
		}
		err := operationSourcesTestVerifyError(t, plan, capture)
		if !strings.Contains(err.Error(), "no module-only go.mod bytes") {
			t.Fatalf("Verify error = %v, want missing module-only bytes refusal", err)
		}
	})

	t.Run("unknown legacy archive case version is refused", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{
			deps: legacyDeps([]byte("module example.test/direct\n")),
		})
		plan := f.mustPlan()
		capture := f.defaultCapture()
		for i := range capture.Modules {
			if capture.Modules[i].Path == operationSourcesTestDirect.Path {
				capture.Modules[i].Legacy.Case = "module-only-go-mod.v2"
			}
		}
		err := operationSourcesTestVerifyError(t, plan, capture)
		if !strings.Contains(err.Error(), "legacy archive case") {
			t.Fatalf("Verify error = %v, want legacy case version refusal", err)
		}
	})

	t.Run("ordinary module keeps its in-ZIP root go.mod unchanged", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, nil)
		plan := f.mustPlan()
		capture := f.defaultCapture()
		encoded, err := json.Marshal(capture.Modules)
		if err != nil {
			t.Fatalf("marshal ordinary capture modules: %v", err)
		}
		if bytes.Contains(encoded, []byte(`"legacy"`)) {
			t.Fatalf("ordinary module JSON gained a legacy field: %s", encoded)
		}
		verified, err := plan.Verify(context.Background(), capture)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		for _, tree := range verified.Trees {
			if tree.ModuleFile != nil || tree.ArchiveCase != "" || tree.GoLanguage != "" {
				t.Fatalf("ordinary tree gained legacy metadata: %+v", tree)
			}
		}
		capture.Modules[0].Legacy = &OperationModuleArchiveLegacy{
			Case:  OperationModuleArchiveLegacyCaseV1,
			GoMod: []byte("module example.test/direct\n"),
		}
		err = operationSourcesTestVerifyError(t, plan, capture)
		if !strings.Contains(err.Error(), "also carries a root go.mod") {
			t.Fatalf("Verify error = %v, want dual-authority refusal", err)
		}
	})

	t.Run("module-only go.mod shares the source budget", func(t *testing.T) {
		f := newOperationSourcesTestFixture(t, &operationSourcesTestConfig{
			deps: legacyDeps(bytes.Repeat([]byte("x"), 300<<10)),
		})
		plan := f.mustPlan()
		err := operationSourcesTestVerifyError(t, plan, f.defaultCapture())
		if !strings.Contains(err.Error(), "expansion budget") {
			t.Fatalf("Verify error = %v, want expansion budget refusal", err)
		}
	})
}
