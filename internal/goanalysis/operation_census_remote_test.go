package goanalysis

// These tests exercise the module-source derivation path with synthetic
// modules only. Every remote byte is carried by a ZIP attachment and verified
// through OperationModuleArchivePlan.Verify; no network, model or live module
// cache participates.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"golang.org/x/mod/module"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/repository"
)

const remoteCensusModule = "example.test/app"

type remoteCensusFixture struct {
	root      string
	cacheRoot string
	snapshot  domain.ProductSnapshot
	binding   affected.ReleasePackageScopeBinding
	inventory affected.PackageInventoryMeasurement
	bundle    OperationSourceBundle
	plan      OperationModuleArchivePlan
	capture   OperationModuleArchiveCapture
	verified  VerifiedOperationModuleSources
	dep       module.Version
	zipFiles  map[string]string
}

type remoteCensusOptions struct {
	replacement string // optional "path@version" versioned replacement target
	mainBody    string
	files       map[string]string
	legacy      bool
}

func remoteCensusDefaultFiles() map[string]string {
	return map[string]string{
		"go.mod": "module example.test/remote\n\ngo 1.21\n",
		"pkg/dep.go": `package pkg

type Thing struct{}

func (Thing) Do() {}
func (Thing) Never() {}

func Remote() {}
`,
	}
}

func newRemoteCensusFixture(t *testing.T, opts remoteCensusOptions) *remoteCensusFixture {
	t.Helper()
	if opts.files == nil {
		opts.files = remoteCensusDefaultFiles()
	}
	if opts.mainBody == "" {
		opts.mainBody = "\t_ = pkg.Thing{}\n"
	}
	root := t.TempDir()
	cacheRoot := t.TempDir()
	dep := module.Version{Path: "example.test/remote", Version: "v1.2.3"}
	zipCoord := dep
	if opts.replacement != "" {
		parts := strings.SplitN(opts.replacement, "@", 2)
		if len(parts) != 2 {
			t.Fatalf("replacement %q is not path@version", opts.replacement)
		}
		zipCoord = module.Version{Path: parts[0], Version: parts[1]}
	}
	moduleFiles := make(map[string]string, len(opts.files))
	for name, content := range opts.files {
		moduleFiles[name] = content
	}
	var legacyModuleFile []byte
	if opts.legacy {
		delete(moduleFiles, "go.mod")
		legacyModuleFile = []byte("module example.test/remote\n")
	}
	zipRaw := operationSourcesTestZip(t, zipCoord, moduleFiles)
	zipH1 := operationSourcesTestH1(t, zipRaw)
	goModBytes := []byte(moduleFiles["go.mod"])
	if opts.legacy {
		goModBytes = legacyModuleFile
	}
	goModH1 := operationSourcesTestGoModH1(t, goModBytes)
	goSum := []byte(zipCoord.Path + " " + zipCoord.Version + " " + zipH1 + "\n" +
		zipCoord.Path + " " + zipCoord.Version + "/go.mod " + goModH1 + "\n")

	releaseGoMod := "module " + remoteCensusModule + "\n\ngo 1.23\n\nrequire " + dep.Path + " " + dep.Version + "\n"
	if opts.replacement != "" {
		releaseGoMod += "\nreplace " + dep.Path + " => " + strings.Replace(opts.replacement, "@", " ", 1) + "\n"
	}
	writeCensusFile(t, root, "go.mod", releaseGoMod)
	writeCensusFile(t, root, "go.sum", string(goSum))
	writeCensusFile(t, root, "cmd/app/main.go", `package main

import "example.test/remote/pkg"

func main() {
`+opts.mainBody+`}
`)
	recipe := []byte("version: 2\nbuilds:\n  - id: app\n    main: ./cmd/app\n")
	writeCensusFile(t, root, ".goreleaser.yml", string(recipe))
	recipeSum := sha256.Sum256(recipe)
	hash, err := repository.ContentHash(root)
	if err != nil {
		t.Fatalf("content hash: %v", err)
	}
	target := domain.ProductTarget{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "remote-census", ContentHash: hash,
		GoVersion:      "go version go1.25.0 " + runtime.GOOS + "/" + runtime.GOARCH,
		GoModDirective: "1.23",
		GOOS:           target.GOOS, GOARCH: target.GOARCH, CGOEnabled: target.CGOEnabled,
		Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "app",
		ModuleRoot: ".", Entrypoint: "./cmd/app",
	}
	binding, err := affected.BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind scope: %v", err)
	}
	remoteModule := &affected.Module{Path: dep.Path, Version: dep.Version}
	if opts.replacement != "" {
		parts := strings.SplitN(opts.replacement, "@", 2)
		if len(parts) != 2 {
			t.Fatalf("replacement %q is not path@version", opts.replacement)
		}
		remoteModule.Replace = &affected.Module{Path: parts[0], Version: parts[1]}
	}
	packages := []affected.Package{
		{
			ImportPath: binding.RootImportPath, Name: "main",
			Dir:     filepath.Join(root, filepath.FromSlash(binding.PackageDir)),
			GoFiles: []string{"main.go"},
			Module:  &affected.Module{Path: remoteCensusModule, Main: true},
			Imports: []string{"example.test/remote/pkg"},
			Deps:    []string{"example.test/remote/pkg"},
		},
		{
			ImportPath: "example.test/remote/pkg", Name: "pkg", DepOnly: true,
			Dir:     filepath.Join(cacheRoot, filepath.FromSlash(dep.Path+"@"+dep.Version), "pkg"),
			GoFiles: []string{"dep.go"},
			Module:  remoteModule,
		},
	}
	var raw []byte
	for i := range packages {
		encoded, err := json.Marshal(packages[i])
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, encoded...)
		raw = append(raw, '\n')
	}
	inventory := affected.RecordEntrypointPackageInventory(raw, nil, snapshot, binding)
	if _, err := inventory.AdmitEntrypoint(binding); err != nil {
		t.Fatalf("fixture inventory does not admit: %v", err)
	}
	selectionRows := []affected.Module{
		{Path: remoteCensusModule, Main: true},
		{Path: dep.Path, Version: dep.Version, Replace: remoteModule.Replace},
	}
	var stream strings.Builder
	for _, row := range selectionRows {
		encoded, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		stream.Write(encoded)
		stream.WriteByte('\n')
	}
	selection := affected.RecordReleaseModuleSelection([]byte(stream.String()), nil, root, snapshot, binding)
	if _, err := selection.AdmitRelease(binding); err != nil {
		t.Fatalf("fixture selection does not admit: %v", err)
	}
	bundle := captureLocalCensusBundle(t, root, hash, binding, inventory)
	plan, err := PlanOperationModuleArchives(context.Background(), binding, inventory, &selection, localCensusBundleWithGoSum(binding, bundle, goSum))
	if err != nil {
		t.Fatalf("plan module archives: %v", err)
	}
	capture := OperationModuleArchiveCapture{
		SelectionReference: "sha256:" + selection.RawSHA256,
		GoSum:              goSum,
		Modules: []OperationModuleArchive{{
			Path: zipCoord.Path, Version: zipCoord.Version, ZIP: zipRaw,
		}},
	}
	if opts.legacy {
		capture.Modules[0].Legacy = &OperationModuleArchiveLegacy{
			Case:  OperationModuleArchiveLegacyCaseV1,
			GoMod: append([]byte(nil), legacyModuleFile...),
		}
	}
	verified, err := plan.Verify(context.Background(), capture)
	if err != nil {
		t.Fatalf("verify module archives: %v", err)
	}
	return &remoteCensusFixture{
		root: root, cacheRoot: cacheRoot, snapshot: snapshot, binding: binding,
		inventory: inventory, bundle: bundle, plan: plan, capture: capture,
		verified: verified, dep: dep, zipFiles: opts.files,
	}
}

// captureLocalCensusBundle captures only packages whose source lives inside
// the snapshot. Remote-owned packages have no anchored local bytes and are
// intentionally absent from the local bundle.
func captureLocalCensusBundle(t *testing.T, root, contentHash string,
	binding affected.ReleasePackageScopeBinding, measurement affected.PackageInventoryMeasurement) OperationSourceBundle {
	t.Helper()
	manifest, err := repository.CaptureContentManifest(root)
	if err != nil {
		t.Fatalf("capture manifest: %v", err)
	}
	entries, err := repository.ValidateContentManifest(manifest, contentHash)
	if err != nil {
		t.Fatalf("validate manifest: %v", err)
	}
	index := map[string]repository.ContentManifestEntry{}
	for _, entry := range entries {
		index[entry.Path] = entry
	}
	inventory, err := measurement.AdmitEntrypoint(binding)
	if err != nil {
		t.Fatalf("admit inventory: %v", err)
	}
	bundle := OperationSourceBundle{
		Schema: OperationSourceBundleSchema, SnapshotRoot: root,
		ContentHash: contentHash, Manifest: manifest,
	}
	for _, pkg := range inventory.Packages {
		if pkg.Standard {
			continue
		}
		rel, err := filepath.Rel(root, pkg.Dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			continue
		}
		dir := filepath.ToSlash(rel)
		captured := OperationSourcePackage{ImportPath: pkg.ImportPath, Directory: dir}
		names := append([]string(nil), pkg.GoFiles...)
		sort.Strings(names)
		for _, name := range names {
			rel := path.Join(dir, name)
			captured.Files = append(captured.Files, OperationSourceFile{Path: rel, Bytes: readCensusFile(t, root, rel)})
		}
		moduleFile := operationModuleFile(index, dir)
		if moduleFile == "" {
			t.Fatalf("package %s has no controlling module file", pkg.ImportPath)
		}
		captured.Files = append(captured.Files, OperationSourceFile{Path: moduleFile, Bytes: readCensusFile(t, root, moduleFile)})
		bundle.Packages = append(bundle.Packages, captured)
	}
	sort.Slice(bundle.Packages, func(i, j int) bool { return bundle.Packages[i].ImportPath < bundle.Packages[j].ImportPath })
	return bundle
}

func localCensusBundleWithGoSum(binding affected.ReleasePackageScopeBinding,
	source OperationSourceBundle, goSum []byte) OperationSourceBundle {
	local := source
	local.Packages = make([]OperationSourcePackage, len(source.Packages))
	for i := range source.Packages {
		local.Packages[i] = source.Packages[i]
		local.Packages[i].Files = append([]OperationSourceFile(nil), source.Packages[i].Files...)
	}
	moduleRoot := path.Clean(binding.Scope.ModuleRoot)
	sumFile := "go.sum"
	if moduleRoot != "." && moduleRoot != "" {
		sumFile = path.Join(moduleRoot, "go.sum")
	}
	for i := range local.Packages {
		for _, file := range local.Packages[i].Files {
			if file.Path == sumFile {
				return local
			}
		}
	}
	local.Packages[0].Files = append(local.Packages[0].Files,
		OperationSourceFile{Path: sumFile, Bytes: append([]byte(nil), goSum...)})
	return local
}

func (f *remoteCensusFixture) derive(t *testing.T, subjects ...OperationSymbol) RootedOperationCensus {
	t.Helper()
	census, err := DeriveRootedOperationCensusWithModuleSources(context.Background(), f.binding,
		f.inventory, f.bundle, f.verified, subjects)
	if err != nil {
		t.Fatalf("derive with module sources: %v", err)
	}
	return census
}

func (f *remoteCensusFixture) deriveUnresolved(t *testing.T, want string, subjects ...OperationSymbol) RootedOperationCensus {
	t.Helper()
	census := f.derive(t, subjects...)
	if census.Status != OperationCensusUnresolved || census.Complete {
		t.Fatalf("census = %s complete=%t (%s), want UNRESOLVED", census.Status, census.Complete, census.Reason)
	}
	if !strings.Contains(census.Reason, want) {
		t.Fatalf("reason %q does not contain %q", census.Reason, want)
	}
	return census
}

func remoteCensusTreeH1(t *testing.T, tree VerifiedOperationModuleTree) string {
	t.Helper()
	files := append([]OperationModuleSourceFile(nil), tree.Files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	h := sha256.New()
	prefix := tree.Module.Path + "@" + tree.Module.Version + "/"
	for _, file := range files {
		raw, err := hex.DecodeString(strings.TrimPrefix(file.Digest, "sha256:"))
		if err != nil {
			t.Fatalf("tree file digest: %v", err)
		}
		fmt.Fprintf(h, "%x  %s\n", raw, prefix+file.Path)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func (f *remoteCensusFixture) withRemoteDirectory(t *testing.T, dir string) affected.PackageInventoryMeasurement {
	t.Helper()
	var packages []affected.Package
	for _, line := range strings.Split(strings.TrimSpace(f.inventory.RawStream), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var pkg affected.Package
		if err := json.Unmarshal([]byte(line), &pkg); err != nil {
			t.Fatalf("decode inventory package: %v", err)
		}
		if pkg.ImportPath == "example.test/remote/pkg" {
			pkg.Dir = dir
		}
		packages = append(packages, pkg)
	}
	var raw strings.Builder
	for i := range packages {
		encoded, err := json.Marshal(packages[i])
		if err != nil {
			t.Fatal(err)
		}
		raw.Write(encoded)
		raw.WriteByte('\n')
	}
	inventory := affected.RecordEntrypointPackageInventory([]byte(raw.String()), nil, f.snapshot, f.binding)
	if _, err := inventory.AdmitScope(f.binding); err != nil {
		t.Fatalf("mutated fixture inventory does not admit: %v", err)
	}
	return inventory
}

func remoteThing(member string) OperationSymbol {
	return OperationSymbol{Package: "example.test/remote/pkg", Receiver: "Thing", Member: member}
}

func TestRootedOperationCensusVerifiedModuleSources(t *testing.T) {
	t.Run("complete no-invocation with one remote package", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		census := f.derive(t, remoteThing("Never"))
		if census.Status != OperationCensusNoInvocationRoute || !census.Complete {
			t.Fatalf("census = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		subject := findSubject(t, census, remoteThing("Never"))
		if !subject.Resolved || subject.Status != OperationCensusNoInvocationRoute {
			t.Fatalf("subject = %+v", subject)
		}
		if subject.Owner.DeclaredPath != f.dep.Path || subject.Owner.DeclaredVersion != f.dep.Version ||
			subject.Owner.EffectivePath != f.dep.Path || subject.Owner.EffectiveVersion != f.dep.Version ||
			subject.Owner.LocalReplacement {
			t.Fatalf("remote owner = %+v", subject.Owner)
		}
		if !strings.HasPrefix(subject.Declaration.File, "module/"+f.dep.Path+"@"+f.dep.Version+"/") ||
			subject.Declaration.Digest == "" || subject.Declaration.ByteEnd <= subject.Declaration.ByteStart {
			t.Fatalf("remote declaration = %+v", subject.Declaration)
		}
		if hasCall(census, "Thing", "Never") {
			t.Fatalf("no-invocation control reports a call: %+v", census.Calls)
		}
	})

	t.Run("legacy module-only go.mod supplies language", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{legacy: true})
		census := f.derive(t, remoteThing("Never"))
		if census.Status != OperationCensusNoInvocationRoute || !census.Complete {
			t.Fatalf("legacy census = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		subject := findSubject(t, census, remoteThing("Never"))
		if !subject.Resolved || subject.Owner.EffectiveVersion != f.dep.Version {
			t.Fatalf("legacy remote subject = %+v", subject)
		}
	})

	t.Run("positive invocation", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{mainBody: "\tpkg.Thing{}.Do()\n"})
		census := f.derive(t, remoteThing("Do"))
		if census.Status != OperationCensusMayInvoke {
			t.Fatalf("census = %s (%s), want MAY_INVOKE", census.Status, census.Reason)
		}
		subject := findSubject(t, census, remoteThing("Do"))
		if subject.Site == nil || subject.Site.File != "cmd/app/main.go" {
			t.Fatalf("remote hit site = %+v", subject.Site)
		}
		if !hasCall(census, "Thing", "Do") {
			t.Fatalf("resolved remote call missing: %+v", census.Calls)
		}
	})

	t.Run("missing selected file", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		for i := range f.verified.Trees {
			kept := f.verified.Trees[i].Files[:0]
			for _, file := range f.verified.Trees[i].Files {
				if file.Path == "pkg/dep.go" {
					continue
				}
				kept = append(kept, file)
			}
			f.verified.Trees[i].Files = kept
			f.verified.Trees[i].H1 = remoteCensusTreeH1(t, f.verified.Trees[i])
		}
		f.deriveUnresolved(t, "missing from the authenticated tree", remoteThing("Never"))
	})

	t.Run("wrong effective coordinate", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{replacement: "example.test/fork@v1.4.0"})
		for i := range f.verified.Packages {
			f.verified.Packages[i].Effective = f.dep
		}
		f.deriveUnresolved(t, "effective coordinate", remoteThing("Never"))
	})

	t.Run("wrong declared coordinate", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		for i := range f.verified.Packages {
			f.verified.Packages[i].Declared.Version = "v9.9.9"
		}
		f.deriveUnresolved(t, "declared coordinate", remoteThing("Never"))
	})

	t.Run("wrong import set", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		for i := range f.verified.Packages {
			if f.verified.Packages[i].ImportPath == "example.test/remote/pkg" {
				f.verified.Packages[i].Imports = []string{"example.test/other"}
			}
		}
		f.deriveUnresolved(t, "import set", remoteThing("Never"))
	})

	t.Run("tampered bytes", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		for i := range f.verified.Trees {
			for j := range f.verified.Trees[i].Files {
				if f.verified.Trees[i].Files[j].Path == "pkg/dep.go" {
					f.verified.Trees[i].Files[j].Bytes = append(
						append([]byte(nil), f.verified.Trees[i].Files[j].Bytes...), []byte("\n// tampered\n")...)
				}
			}
		}
		f.deriveUnresolved(t, "bytes disagree with their digest", remoteThing("Never"))
	})

	t.Run("extra eligible source", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		for i := range f.verified.Trees {
			raw := []byte("package pkg\n\nfunc Extra() {}\n")
			sum := sha256.Sum256(raw)
			f.verified.Trees[i].Files = append(f.verified.Trees[i].Files, OperationModuleSourceFile{
				Path: "pkg/extra.go", Digest: "sha256:" + hex.EncodeToString(sum[:]), Bytes: raw,
			})
			sort.Slice(f.verified.Trees[i].Files, func(a, b int) bool {
				return f.verified.Trees[i].Files[a].Path < f.verified.Trees[i].Files[b].Path
			})
			f.verified.Trees[i].H1 = remoteCensusTreeH1(t, f.verified.Trees[i])
		}
		f.deriveUnresolved(t, "outside the measured selection", remoteThing("Never"))
	})

	t.Run("measured remote directory must match the effective cache coordinate", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		wrongDir := filepath.Join(t.TempDir(), filepath.FromSlash("example.test/wrong@v9.9.9/pkg"))
		inventory := f.withRemoteDirectory(t, wrongDir)
		census, err := DeriveRootedOperationCensusWithModuleSources(context.Background(), f.binding,
			inventory, f.bundle, f.verified, []OperationSymbol{remoteThing("Never")})
		if err != nil {
			t.Fatalf("derive: %v", err)
		}
		if census.Status != OperationCensusUnresolved ||
			!strings.Contains(census.Reason, "does not match the verified effective module coordinate") {
			t.Fatalf("directory mismatch census = %s (%s)", census.Status, census.Reason)
		}
	})

	t.Run("missing verified package", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		f.verified.Packages = nil
		f.deriveUnresolved(t, "has no verified module source", remoteThing("Never"))
	})

	t.Run("extra verified tree", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		extraGoMod := []byte("module example.test/extra\n\ngo 1.21\n")
		extraRaw := []byte("package extra\n")
		goModSum := sha256.Sum256(extraGoMod)
		extraSum := sha256.Sum256(extraRaw)
		extraCoord := module.Version{Path: "example.test/extra", Version: "v1.0.0"}
		f.verified.Trees = append(f.verified.Trees, VerifiedOperationModuleTree{
			Module: extraCoord,
			H1: operationSourcesTestH1(t, operationSourcesTestZip(t, extraCoord, map[string]string{
				"go.mod": string(extraGoMod), "extra.go": string(extraRaw),
			})),
			Files: []OperationModuleSourceFile{{
				Path: "extra.go", Digest: "sha256:" + hex.EncodeToString(extraSum[:]), Bytes: extraRaw,
			}, {
				Path: "go.mod", Digest: "sha256:" + hex.EncodeToString(goModSum[:]), Bytes: extraGoMod,
			}},
		})
		f.deriveUnresolved(t, "covers no admitted remote-owned package", remoteThing("Never"))
	})

	t.Run("source budget refusal", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		raw := make([]byte, operationCensusMaxSourceBytes)
		sum := sha256.Sum256(raw)
		for i := range f.verified.Trees {
			f.verified.Trees[i].Files = append(f.verified.Trees[i].Files, OperationModuleSourceFile{
				Path: "pkg/large.bin", Digest: "sha256:" + hex.EncodeToString(sum[:]), Bytes: raw,
			})
			sort.Slice(f.verified.Trees[i].Files, func(a, b int) bool {
				return f.verified.Trees[i].Files[a].Path < f.verified.Trees[i].Files[b].Path
			})
			f.verified.Trees[i].H1 = remoteCensusTreeH1(t, f.verified.Trees[i])
		}
		f.deriveUnresolved(t, "budget", remoteThing("Never"))
	})

	t.Run("local-only derivation stays historical", func(t *testing.T) {
		f := newRemoteCensusFixture(t, remoteCensusOptions{})
		historical, err := DeriveRootedOperationCensus(context.Background(), f.binding,
			f.inventory, f.bundle, []OperationSymbol{remoteThing("Never")})
		if err != nil {
			t.Fatalf("historical derivation: %v", err)
		}
		if historical.Status != OperationCensusUnresolved || historical.Complete {
			t.Fatalf("local-only derivation changed: %+v", historical)
		}
	})

	t.Run("local source keeps the manifest path", func(t *testing.T) {
		local := newCensusFixture(t, censusGoMod, baseCensusFiles())
		census := local.derive(t, steadyCalibrate())
		subject := findSubject(t, census, steadyCalibrate())
		if subject.Declaration.File != "shapes.go" {
			t.Fatalf("local declaration file = %q, want the snapshot path", subject.Declaration.File)
		}
	})
}

func TestPlanOperationModuleArchivesAdmitsLibraryRoot(t *testing.T) {
	fixture := newLibraryCensusFixture(t, libraryCensusGoMod, baseLibraryCensusFiles())
	if _, err := fixture.inventory.AdmitEntrypoint(fixture.binding); err == nil {
		t.Fatal("executable-only admission accepted a library-root inventory")
	}
	plan, err := PlanOperationModuleArchives(context.Background(), fixture.binding, fixture.inventory, nil, fixture.bundle)
	if err != nil {
		t.Fatalf("library-root module plan: %v", err)
	}
	if got := plan.Coordinates(); len(got) != 0 {
		t.Fatalf("local-only library plan coordinates = %v", got)
	}
}
