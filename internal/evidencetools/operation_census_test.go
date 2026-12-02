package evidencetools

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/repository"
	"github.com/davniy/izyan/internal/vulnerability"
)

func operationCensusFixture(t *testing.T) (*Session, affected.ReleasePackageScope, string) {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/shapes\n\ngo 1.23\n")
	write("shapes.go", `package shapes

type Steady struct{}

func (Steady) Score() {}
func (Steady) Calibrate() bool { return true }
`)
	write("cmd/selected/main.go", `package main

import "example.test/shapes"

func main() { shapes.Steady{}.Score() }
`)
	recipe := []byte("version: 2\nbuilds:\n  - id: shapes\n    main: ./cmd/selected\n")
	write(".goreleaser.yml", string(recipe))
	recipeSum := sha256.Sum256(recipe)
	hash, err := repository.ContentHash(root)
	if err != nil {
		t.Fatal(err)
	}
	target := domain.ProductTarget{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "shapes",
		ModuleRoot: ".", Entrypoint: "./cmd/selected",
	}
	vuln := &domain.Vulnerability{
		ID: "GO-TEST-CENSUS",
		AffectedPackages: []domain.AffectedPackage{
			{Path: "example.test/shapes"},
		},
	}
	session, err := NewSession(SessionConfig{
		CVEID:                  "GO-TEST-CENSUS",
		SnapshotRoot:           root,
		ExternalSHA:            "census-fixture",
		GOOS:                   target.GOOS,
		GOARCH:                 target.GOARCH,
		CGOEnabled:             target.CGOEnabled,
		Target:                 &target,
		ReleaseScope:           &scope,
		AllowAcquisitionCensus: true,
		Strict:                 true,
		AllowToolchain:         true,
		VulnSource: vulnerability.StaticSource{Vulns: map[string]*domain.Vulnerability{
			"GO-TEST-CENSUS": vuln,
		}},
		GoTool: affected.ExecGoTool{Env: []string{"GOFLAGS=", "GOTOOLCHAIN=local"}},
		Audit:  NopAudit{},
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return session, scope, hash
}

func TestRootedOperationCensusLibraryRootProducer(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test\n\ngo 1.23\n")
	write("lib/lib.go", "package lib\n\ntype Thing struct{}\n\nfunc (Thing) Do() {}\n")
	hash, err := repository.ContentHash(root)
	if err != nil {
		t.Fatal(err)
	}
	target := domain.ProductTarget{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	scope := affected.ReleasePackageScope{
		Kind: affected.ReleaseScopeKindLibraryRoot, Target: target,
		ModuleRoot: ".", Entrypoint: "./lib",
	}
	session, err := NewSession(SessionConfig{
		CVEID: "GO-TEST-LIBRARY-PRODUCER", SnapshotRoot: root, ExternalSHA: hash,
		GOOS: target.GOOS, GOARCH: target.GOARCH, CGOEnabled: target.CGOEnabled,
		Target: &target, ReleaseScope: &scope,
		AllowAcquisitionCensus: true, Strict: true, AllowToolchain: true,
		VulnSource: vulnerability.StaticSource{Vulns: map[string]*domain.Vulnerability{
			"GO-TEST-LIBRARY-PRODUCER": {ID: "GO-TEST-LIBRARY-PRODUCER"},
		}},
		GoTool: affected.ExecGoTool{Env: []string{"GOFLAGS=", "GOTOOLCHAIN=local"}},
		Audit:  NopAudit{},
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	inventoryObs, err := session.releasePackageInventory(context.Background(),
		ReleasePackageInventoryArgs{Scope: PackageInventoryScopeReleaseEntrypoint})
	if err != nil {
		t.Fatalf("library package-inventory: %v", err)
	}
	if inventoryObs.ToolStatus != StatusOK {
		t.Fatalf("library inventory = %+v", inventoryObs)
	}
	inventoryData, ok := inventoryObs.Data.(releaseEntrypointInventoryData)
	if !ok {
		t.Fatalf("library inventory data type = %T", inventoryObs.Data)
	}
	selector := goanalysis.OperationSymbol{Package: "example.test/lib", Receiver: "Thing", Member: "Do"}
	obs, err := session.rootedOperationCensus(context.Background(), RootedOperationCensusArgs{
		InventoryReference: inventoryData.InventoryRef,
		Requirements: []RootedOperationCensusRequirement{{
			Hash: strings.Repeat("a", 64), Selector: selector,
		}},
	})
	if err != nil {
		t.Fatalf("library rootedOperationCensus: %v", err)
	}
	if obs.ToolStatus != StatusOK {
		t.Fatalf("library census observation = %+v", obs)
	}
	data := obs.Data.(RootedOperationCensusData)
	if data.Schema != goanalysis.OperationSourceBundleSchema {
		t.Fatalf("library census schema = %q", data.Schema)
	}
	var subject *goanalysis.OperationSubjectCensus
	for i := range data.Census.Subjects {
		if data.Census.Subjects[i].Subject == selector {
			subject = &data.Census.Subjects[i]
		}
	}
	if subject == nil || !subject.Resolved || subject.Status != goanalysis.OperationCensusMayInvoke {
		t.Fatalf("library-root subject = %+v", subject)
	}
}

func TestRootedOperationCensusSession(t *testing.T) {
	session, _, _ := operationCensusFixture(t)
	inventoryObs, err := session.releasePackageInventory(context.Background(), ReleasePackageInventoryArgs{Scope: PackageInventoryScopeReleaseEntrypoint})
	if err != nil {
		t.Fatalf("release package-inventory: %v", err)
	}
	if inventoryObs.ToolStatus != StatusOK || inventoryObs.Completeness != CompletenessComplete {
		t.Fatalf("inventory observation = %+v", inventoryObs)
	}
	inventoryData, ok := inventoryObs.Data.(releaseEntrypointInventoryData)
	if !ok {
		t.Fatalf("inventory data type = %T", inventoryObs.Data)
	}
	selector := goanalysis.OperationSymbol{
		Package: "example.test/shapes", Receiver: "Steady", Member: "Calibrate",
	}
	args := RootedOperationCensusArgs{
		InventoryReference: inventoryData.InventoryRef,
		Requirements: []RootedOperationCensusRequirement{{
			Hash: strings.Repeat("a", 64), Selector: selector,
		}},
	}
	obs, err := session.rootedOperationCensus(context.Background(), args)
	if err != nil {
		t.Fatalf("rootedOperationCensus: %v", err)
	}
	if obs.ToolStatus != StatusOK || obs.Completeness != CompletenessComplete {
		t.Fatalf("census observation = %+v", obs)
	}
	data := obs.Data.(RootedOperationCensusData)
	if data.Census.Status != goanalysis.OperationCensusNoInvocationRoute || !data.Census.Complete {
		t.Fatalf("census = %+v", data.Census)
	}
	if len(data.Source.Packages) == 0 || len(data.Source.Manifest) == 0 || data.CensusSHA256 == "" {
		t.Fatalf("census payload is not replayable: %+v", data)
	}
	capture, ok := session.releaseInventoryCapture(args.InventoryReference)
	if !ok {
		t.Fatal("session did not retain the actual inventory measurement")
	}
	recomputed, err := goanalysis.DeriveRootedOperationCensus(context.Background(), capture.binding,
		capture.measurement, data.Source, data.Selectors)
	if err != nil {
		t.Fatalf("offline recomputation: %v", err)
	}
	if recomputed.Status != data.Census.Status || !recomputed.Complete {
		t.Fatalf("offline recomputation drifted: %+v vs %+v", recomputed, data.Census)
	}

	// A caller-supplied inventory reference that this session did not
	// measure is refused; a digest-only or foreign summary is never a
	// substitute for the actual pass-1 measurement.
	foreign, err := session.rootedOperationCensus(context.Background(), RootedOperationCensusArgs{
		InventoryReference: "sha256:" + strings.Repeat("0", 64),
		Requirements:       args.Requirements,
	})
	if err != nil {
		t.Fatal(err)
	}
	if foreign.ToolStatus == StatusOK {
		t.Fatal("census accepted an inventory it did not measure")
	}

	// The capability is acquisition-only.
	session.AllowAcquisitionCensus = false
	unsupported, err := session.rootedOperationCensus(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	if unsupported.ToolStatus != StatusUnsupported {
		t.Fatalf("non-acquisition session = %+v", unsupported)
	}
}

func TestRootedOperationCensusSourceTamperStaysOpen(t *testing.T) {
	session, _, _ := operationCensusFixture(t)
	inventoryObs, err := session.releasePackageInventory(context.Background(), ReleasePackageInventoryArgs{Scope: PackageInventoryScopeReleaseEntrypoint})
	if err != nil {
		t.Fatal(err)
	}
	inventoryData := inventoryObs.Data.(releaseEntrypointInventoryData)
	args := RootedOperationCensusArgs{
		InventoryReference: inventoryData.InventoryRef,
		Requirements: []RootedOperationCensusRequirement{{
			Hash:     strings.Repeat("b", 64),
			Selector: goanalysis.OperationSymbol{Package: "example.test/shapes", Receiver: "Steady", Member: "Calibrate"},
		}},
	}
	obs, err := session.rootedOperationCensus(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	data := obs.Data.(RootedOperationCensusData)
	// Repin one captured source file to altered bytes without changing the
	// manifest: the producer must not accept the altered bundle.
	for i := range data.Source.Packages {
		for j := range data.Source.Packages[i].Files {
			if strings.HasSuffix(data.Source.Packages[i].Files[j].Path, "shapes.go") {
				data.Source.Packages[i].Files[j].Bytes = append([]byte(nil), data.Source.Packages[i].Files[j].Bytes...)
				data.Source.Packages[i].Files[j].Bytes = append(data.Source.Packages[i].Files[j].Bytes, []byte("\n// altered\n")...)
			}
		}
	}
	capture, _ := session.releaseInventoryCapture(args.InventoryReference)
	census, err := goanalysis.DeriveRootedOperationCensus(context.Background(), capture.binding,
		capture.measurement, data.Source, data.Selectors)
	if err != nil {
		t.Fatalf("Derive returned an error for an unresolved capture: %v", err)
	}
	if census.Complete || census.Status == goanalysis.OperationCensusNoInvocationRoute {
		t.Fatalf("tampered source produced a decisive census: %+v", census)
	}
}

func operationCensusWriteFile(t *testing.T, root, rel string, content []byte) {
	t.Helper()
	name := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func operationCensusArchiveZip(t *testing.T, coord module.Version, files map[string][]byte) []byte {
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
		header := &zip.FileHeader{Name: prefix + name, Method: zip.Store}
		writer, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatalf("create archive member %q: %v", name, err)
		}
		if _, err := writer.Write(files[name]); err != nil {
			t.Fatalf("write archive member %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close module archive: %v", err)
	}
	return buf.Bytes()
}

func operationCensusArchiveH1(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "module.zip")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	h1, err := dirhash.HashZip(path, dirhash.Hash1)
	if err != nil {
		t.Fatalf("hash module archive independently: %v", err)
	}
	return h1
}

func operationCensusArchiveSingleH1(t *testing.T, _ module.Version, rel string, raw []byte) string {
	t.Helper()
	// Go's version/go.mod checksum is a single-file h1 over the literal
	// module-relative name, without the module@version prefix.
	h1, err := dirhash.Hash1([]string{rel}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	})
	if err != nil {
		t.Fatalf("hash single module file independently: %v", err)
	}
	return h1
}

type operationCensusArchiveFixture struct {
	session   *Session
	args      RootedOperationCensusArgs
	root      string
	cacheRoot string
	zipPath   string
	zipRaw    []byte
	modPath   string
	modRaw    []byte
	goSum     []byte
}

type operationCensusArchiveOptions struct {
	localPadding      int
	archivePadding    int
	localReplacement  bool
	legacy            bool
	moduleFile        []byte
	moduleFilePadding int
	remoteSource      []byte
	requirement       *goanalysis.OperationSymbol
}

func newOperationCensusArchiveFixture(t *testing.T, localPadding, archivePadding int) *operationCensusArchiveFixture {
	return newOperationCensusArchiveOptions(t, operationCensusArchiveOptions{
		localPadding: localPadding, archivePadding: archivePadding,
	})
}

func newOperationCensusArchiveOptions(t *testing.T, opts operationCensusArchiveOptions) *operationCensusArchiveFixture {
	t.Helper()
	root := t.TempDir()
	cacheRoot := t.TempDir()
	const releaseModule = "example.test/archive"
	dep := module.Version{Path: "example.test/dep", Version: "v1.0.0"}

	depGoMod := []byte("module example.test/dep\n\ngo 1.21\n")
	depMod := depGoMod
	if opts.legacy {
		depMod = []byte("module example.test/dep\n")
		if opts.moduleFile != nil {
			depMod = append([]byte(nil), opts.moduleFile...)
		}
		if opts.moduleFilePadding > 0 {
			depMod = append(depMod, []byte("\n/*")...)
			depMod = append(depMod, bytes.Repeat([]byte("m"), opts.moduleFilePadding)...)
			depMod = append(depMod, []byte("*/\n")...)
		}
	}
	depSource := []byte("package pkg\n\nfunc Remote() {}\n")
	if opts.remoteSource != nil {
		depSource = append([]byte(nil), opts.remoteSource...)
	}
	readme := make([]byte, opts.archivePadding)
	for i := range readme {
		readme[i] = byte(i*37 + 11)
	}
	zipFiles := map[string][]byte{
		"pkg/dep.go": depSource,
	}
	if !opts.legacy {
		zipFiles["go.mod"] = depGoMod
	}
	if opts.archivePadding > 0 {
		zipFiles["README.bin"] = readme
	}
	zipRaw := operationCensusArchiveZip(t, dep, zipFiles)
	zipH1 := operationCensusArchiveH1(t, zipRaw)
	goModH1 := operationCensusArchiveSingleH1(t, dep, "go.mod", depMod)
	goSum := []byte(dep.Path + " " + dep.Version + " " + zipH1 + "\n" +
		dep.Path + " " + dep.Version + "/go.mod " + goModH1 + "\n")

	releaseGoMod := "module " + releaseModule + "\n\ngo 1.23\n\nrequire " + dep.Path + " " + dep.Version + "\n"
	if opts.localReplacement {
		releaseGoMod += "\nreplace " + dep.Path + " => ./dep-local\n"
	}
	operationCensusWriteFile(t, root, "go.mod", []byte(releaseGoMod))
	if !opts.localReplacement {
		operationCensusWriteFile(t, root, "go.sum", goSum)
	}
	localMain := []byte("package main\n\nimport \"example.test/dep/pkg\"\n\nfunc main() { pkg.Remote() }\n")
	if opts.localPadding > 0 {
		localMain = append(localMain, []byte("\n/*")...)
		localMain = append(localMain, bytes.Repeat([]byte("p"), opts.localPadding)...)
		localMain = append(localMain, []byte("*/\n")...)
	}
	operationCensusWriteFile(t, root, "cmd/app/main.go", localMain)
	recipe := []byte("version: 2\nbuilds:\n  - id: app\n    main: ./cmd/app\n")
	operationCensusWriteFile(t, root, ".goreleaser.yml", recipe)
	if opts.localReplacement {
		operationCensusWriteFile(t, root, "dep-local/go.mod", depGoMod)
		operationCensusWriteFile(t, root, "dep-local/pkg/dep.go", depSource)
	}
	recipeSum := sha256.Sum256(recipe)

	hash, err := repository.ContentHash(root)
	if err != nil {
		t.Fatal(err)
	}
	target := domain.ProductTarget{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "app",
		ModuleRoot: ".", Entrypoint: "./cmd/app",
	}
	vuln := &domain.Vulnerability{ID: "GO-TEST-ARCHIVE"}
	session, err := NewSession(SessionConfig{
		CVEID:                  "GO-TEST-ARCHIVE",
		SnapshotRoot:           root,
		ExternalSHA:            "archive-fixture",
		GOOS:                   target.GOOS,
		GOARCH:                 target.GOARCH,
		CGOEnabled:             target.CGOEnabled,
		Target:                 &target,
		ReleaseScope:           &scope,
		ModCacheRoot:           cacheRoot,
		AllowAcquisitionCensus: true,
		Strict:                 true,
		AllowToolchain:         true,
		VulnSource: vulnerability.StaticSource{Vulns: map[string]*domain.Vulnerability{
			"GO-TEST-ARCHIVE": vuln,
		}},
		GoTool: affected.ExecGoTool{Env: []string{"GOFLAGS=", "GOTOOLCHAIN=local"}},
		Audit:  NopAudit{},
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	binding, err := affected.BindReleasePackageScope(root, session.Build, scope)
	if err != nil {
		t.Fatalf("bind release scope: %v", err)
	}
	if binding.Build.ContentHash != hash {
		t.Fatalf("fixture content hash drifted")
	}
	snapshotRoot := binding.Build.Repository

	escapedPath, err := module.EscapePath(dep.Path)
	if err != nil {
		t.Fatal(err)
	}
	escapedVersion, err := module.EscapeVersion(dep.Version)
	if err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(cacheRoot, "cache", "download", filepath.FromSlash(escapedPath), "@v", escapedVersion+".zip")
	modPath := filepath.Join(cacheRoot, "cache", "download", filepath.FromSlash(escapedPath), "@v", escapedVersion+".mod")
	remoteDir := filepath.Join(cacheRoot, filepath.FromSlash(escapedPath+"@"+escapedVersion), "pkg")
	if opts.localReplacement {
		remoteDir = filepath.Join(root, "dep-local", "pkg")
	} else {
		operationCensusWriteFile(t, cacheRoot, filepath.ToSlash(filepath.Join("cache", "download", filepath.FromSlash(escapedPath), "@v", escapedVersion+".zip")), zipRaw)
		if opts.legacy {
			operationCensusWriteFile(t, cacheRoot, filepath.ToSlash(filepath.Join("cache", "download", filepath.FromSlash(escapedPath), "@v", escapedVersion+".mod")), depMod)
		}
		// A conflicting extracted tree must never contribute bytes.
		operationCensusWriteFile(t, cacheRoot, filepath.ToSlash(filepath.Join(escapedPath+"@"+escapedVersion, "pkg", "dep.go")),
			[]byte("package pkg\n\nfunc Extracted() {}\n"))
	}
	remoteModule := &affected.Module{Path: dep.Path, Version: dep.Version}
	if opts.localReplacement {
		remoteModule.Replace = &affected.Module{Path: "./dep-local"}
	}
	packages := []affected.Package{
		{
			ImportPath: binding.RootImportPath, Name: "main",
			Dir:     filepath.Join(snapshotRoot, filepath.FromSlash(binding.PackageDir)),
			GoFiles: []string{"main.go"},
			Module:  &affected.Module{Path: releaseModule, Main: true},
			Imports: []string{"example.test/dep/pkg"},
			Deps:    []string{"example.test/dep/pkg"},
		},
		{
			ImportPath: "example.test/dep/pkg", Name: "pkg", DepOnly: true,
			Dir:     remoteDir,
			GoFiles: []string{"dep.go"},
			Module:  remoteModule,
		},
	}
	packageRaw, err := json.Marshal(packages)
	if err != nil {
		t.Fatal(err)
	}
	inventory := affected.RecordEntrypointPackageInventory(packageRaw, nil, session.Build, binding)
	if _, err := inventory.AdmitEntrypoint(binding); err != nil {
		t.Fatalf("fixture inventory does not admit: %v", err)
	}
	selectedDep := affected.Module{Path: dep.Path, Version: dep.Version}
	if opts.localReplacement {
		selectedDep.Replace = &affected.Module{Path: "./dep-local"}
	}
	selectionRows := []affected.Module{
		{Path: releaseModule, Main: true},
		selectedDep,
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
	moduleDir := filepath.Join(snapshotRoot, ".")
	selection := affected.RecordReleaseModuleSelection([]byte(stream.String()), nil, moduleDir, session.Build, binding)
	if _, err := selection.AdmitRelease(binding); err != nil {
		t.Fatalf("fixture selection does not admit: %v", err)
	}
	session.rememberReleaseInventory(inventory, binding, &selection)
	var modRaw []byte
	if opts.legacy {
		modRaw = append([]byte(nil), depMod...)
	}
	return &operationCensusArchiveFixture{
		session: session,
		args: RootedOperationCensusArgs{
			InventoryReference: inventory.RawReference,
			Requirements: []RootedOperationCensusRequirement{{
				Hash: strings.Repeat("c", 64),
				Selector: func() goanalysis.OperationSymbol {
					if opts.requirement != nil {
						return *opts.requirement
					}
					return goanalysis.OperationSymbol{
						Package: "example.test/dep/pkg", Receiver: "Thing", Member: "Do",
					}
				}(),
			}},
		},
		zipPath: zipPath, zipRaw: zipRaw, modPath: modPath, modRaw: modRaw, goSum: goSum,
		root: snapshotRoot, cacheRoot: cacheRoot,
	}
}

func TestRootedOperationCensusArchiveCapture(t *testing.T) {
	t.Run("verified attachment", func(t *testing.T) {
		fixture := newOperationCensusArchiveFixture(t, 0, 0)
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatalf("rootedOperationCensus: %v", err)
		}
		if obs.ToolStatus != StatusOK {
			t.Fatalf("census observation = %+v", obs)
		}
		data := obs.Data.(RootedOperationCensusData)
		if data.Schema != RootedOperationCensusReceiptSchemaV2 {
			t.Fatalf("receipt schema = %q, want %q", data.Schema, RootedOperationCensusReceiptSchemaV2)
		}
		if data.ArchivedModules == nil || len(data.ArchivedModules.Modules) != 1 {
			t.Fatalf("module source attachment = %+v", data.ArchivedModules)
		}
		if !bytes.Equal(data.ArchivedModules.Modules[0].ZIP, fixture.zipRaw) {
			t.Fatal("captured module archive is not the download ZIP")
		}
		if !bytes.Equal(data.ArchivedModules.GoSum, fixture.goSum) {
			t.Fatal("captured go.sum is not the anchored release go.sum")
		}
		if data.ArchivedModules.Modules[0].Legacy != nil {
			t.Fatalf("ordinary module archive carries legacy metadata: %+v", data.ArchivedModules.Modules[0].Legacy)
		}
		encoded, err := json.Marshal(data.ArchivedModules.Modules[0])
		if err != nil {
			t.Fatalf("marshal ordinary module archive: %v", err)
		}
		if bytes.Contains(encoded, []byte(`"legacy"`)) {
			t.Fatalf("ordinary module archive JSON gained a legacy field: %s", encoded)
		}
		if data.Census.Complete || data.Census.Status != goanalysis.OperationCensusUnresolved {
			t.Fatalf("remote source census should stay unresolved: %+v", data.Census)
		}
		if obs.Completeness == CompletenessComplete {
			t.Fatal("a v2 receipt reported a complete census")
		}
	})

	t.Run("fully admitted sources may support a complete negative", func(t *testing.T) {
		selector := goanalysis.OperationSymbol{
			Package: "example.test/dep/pkg", Receiver: "Thing", Member: "Never",
		}
		fixture := newOperationCensusArchiveOptions(t, operationCensusArchiveOptions{
			remoteSource: []byte(`package pkg

type Thing struct{}

func (Thing) Never() {}

func Remote() {}
`),
			requirement: &selector,
		})
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatalf("rootedOperationCensus: %v", err)
		}
		if obs.ToolStatus != StatusOK {
			t.Fatalf("complete remote census = %+v", obs)
		}
		data := obs.Data.(RootedOperationCensusData)
		if data.Schema != RootedOperationCensusReceiptSchemaV2 || data.ArchivedModules == nil {
			t.Fatalf("complete remote receipt is not v2: schema=%q attachment=%+v", data.Schema, data.ArchivedModules)
		}
		if data.Census.Status != goanalysis.OperationCensusNoInvocationRoute || !data.Census.Complete {
			t.Fatalf("remote census did not close: %+v", data.Census)
		}
		if obs.Completeness != CompletenessComplete {
			t.Fatalf("complete remote census completeness = %q", obs.Completeness)
		}
	})

	t.Run("legacy module-only go.mod attachment", func(t *testing.T) {
		fixture := newOperationCensusArchiveOptions(t, operationCensusArchiveOptions{legacy: true})
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatalf("rootedOperationCensus: %v", err)
		}
		if obs.ToolStatus != StatusOK {
			t.Fatalf("legacy census observation = %+v", obs)
		}
		data := obs.Data.(RootedOperationCensusData)
		if data.Schema != RootedOperationCensusReceiptSchemaV2 {
			t.Fatalf("legacy receipt schema = %q, want %q", data.Schema, RootedOperationCensusReceiptSchemaV2)
		}
		if data.ArchivedModules == nil || len(data.ArchivedModules.Modules) != 1 {
			t.Fatalf("legacy module source attachment = %+v", data.ArchivedModules)
		}
		module := data.ArchivedModules.Modules[0]
		if !bytes.Equal(module.ZIP, fixture.zipRaw) {
			t.Fatal("captured legacy archive is not the download ZIP")
		}
		if module.Legacy == nil {
			t.Fatal("legacy archive attachment has no module-only go.mod case")
		}
		if module.Legacy.Case != goanalysis.OperationModuleArchiveLegacyCaseV1 {
			t.Fatalf("legacy case = %q, want %q", module.Legacy.Case, goanalysis.OperationModuleArchiveLegacyCaseV1)
		}
		if !bytes.Equal(module.Legacy.GoMod, fixture.modRaw) {
			t.Fatal("captured module-only go.mod is not the download .mod file")
		}
		if data.Census.Complete || data.Census.Status != goanalysis.OperationCensusUnresolved {
			t.Fatalf("legacy remote source census should stay unresolved: %+v", data.Census)
		}
		if obs.Completeness == CompletenessComplete {
			t.Fatal("a legacy v2 receipt reported a complete census")
		}
	})

	t.Run("missing legacy module-only go.mod stays open", func(t *testing.T) {
		fixture := newOperationCensusArchiveOptions(t, operationCensusArchiveOptions{legacy: true})
		if err := os.Remove(fixture.modPath); err != nil {
			t.Fatal(err)
		}
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
		if !strings.Contains(obs.Error, "module-only go.mod") {
			t.Fatalf("missing module-only go.mod failed for the wrong reason: %+v", obs)
		}
	})

	t.Run("legacy module-only go.mod symlink escape stays open", func(t *testing.T) {
		fixture := newOperationCensusArchiveOptions(t, operationCensusArchiveOptions{legacy: true})
		outside := filepath.Join(t.TempDir(), "outside.mod")
		if err := os.WriteFile(outside, fixture.modRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(fixture.modPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, fixture.modPath); err != nil {
			t.Fatal(err)
		}
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
		if !strings.Contains(obs.Error, "module-only go.mod") {
			t.Fatalf("module-only go.mod symlink failed for the wrong reason: %+v", obs)
		}
	})

	t.Run("tampered legacy module-only go.mod stays open", func(t *testing.T) {
		fixture := newOperationCensusArchiveOptions(t, operationCensusArchiveOptions{legacy: true})
		if err := os.WriteFile(fixture.modPath, []byte("module example.test/dep\n\n// tampered\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
		if !strings.Contains(obs.Error, "checksum mismatch") {
			t.Fatalf("tampered module-only go.mod failed for the wrong reason: %+v", obs)
		}
	})

	t.Run("wrong legacy module-only go.mod identity stays open", func(t *testing.T) {
		fixture := newOperationCensusArchiveOptions(t, operationCensusArchiveOptions{
			legacy:     true,
			moduleFile: []byte("module example.test/other\n"),
		})
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
		if !strings.Contains(obs.Error, "does not match the declared or effective owner") {
			t.Fatalf("wrong module-only identity failed for the wrong reason: %+v", obs)
		}
	})

	t.Run("legacy module-only go.mod capture budget", func(t *testing.T) {
		fixture := newOperationCensusArchiveOptions(t, operationCensusArchiveOptions{
			legacy:            true,
			moduleFilePadding: operationModuleArchiveMaxRawBytes,
		})
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
		if !strings.Contains(obs.Error, "bound") {
			t.Fatalf("oversized module-only go.mod failed for the wrong reason: %+v", obs)
		}
	})

	t.Run("local replacement stays v1", func(t *testing.T) {
		fixture := newOperationCensusArchiveOptions(t, operationCensusArchiveOptions{localReplacement: true})
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatalf("rootedOperationCensus: %v", err)
		}
		if obs.ToolStatus != StatusOK {
			t.Fatalf("local replacement census = %+v", obs)
		}
		data := obs.Data.(RootedOperationCensusData)
		if data.Schema != goanalysis.OperationSourceBundleSchema || data.ArchivedModules != nil {
			t.Fatalf("local replacement receipt is not historical v1: schema=%q attachment=%+v",
				data.Schema, data.ArchivedModules)
		}
	})

	t.Run("missing cache", func(t *testing.T) {
		fixture := newOperationCensusArchiveFixture(t, 0, 0)
		if err := os.Remove(fixture.zipPath); err != nil {
			t.Fatal(err)
		}
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
	})

	t.Run("symlink escape", func(t *testing.T) {
		fixture := newOperationCensusArchiveFixture(t, 0, 0)
		outside := filepath.Join(t.TempDir(), "outside.zip")
		if err := os.WriteFile(outside, fixture.zipRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(fixture.zipPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, fixture.zipPath); err != nil {
			t.Fatal(err)
		}
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
	})

	t.Run("nonregular input", func(t *testing.T) {
		fixture := newOperationCensusArchiveFixture(t, 0, 0)
		if err := os.Remove(fixture.zipPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(fixture.zipPath, 0o755); err != nil {
			t.Fatal(err)
		}
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
	})

	t.Run("directory symlink escape", func(t *testing.T) {
		fixture := newOperationCensusArchiveFixture(t, 0, 0)
		moduleDir := filepath.Dir(filepath.Dir(fixture.zipPath))
		realDir := moduleDir + "-real"
		realVersionDir := filepath.Join(realDir, "@v")
		if err := os.MkdirAll(realVersionDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realVersionDir, filepath.Base(fixture.zipPath)), fixture.zipRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(moduleDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Base(realDir), moduleDir); err != nil {
			t.Fatal(err)
		}
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
	})

	t.Run("go.sum symlink", func(t *testing.T) {
		fixture := newOperationCensusArchiveFixture(t, 0, 0)
		sumPath := filepath.Join(fixture.root, "go.sum")
		realPath := filepath.Join(fixture.root, "go.sum.real")
		if err := os.WriteFile(realPath, fixture.goSum, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(sumPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Base(realPath), sumPath); err != nil {
			t.Fatal(err)
		}
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
	})

	t.Run("cancellation", func(t *testing.T) {
		fixture := newOperationCensusArchiveFixture(t, 0, 0)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		obs, err := fixture.session.rootedOperationCensus(ctx, fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
	})

	t.Run("serialized receipt bound", func(t *testing.T) {
		fixture := newOperationCensusArchiveFixture(t, 50<<10, 40<<10)
		obs, err := fixture.session.rootedOperationCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		operationCensusAssertNoAttachment(t, obs)
		if !strings.Contains(obs.Error, "bound") {
			t.Fatalf("oversized receipt failed for the wrong reason: %+v", obs)
		}
	})
}

func operationCensusAssertNoAttachment(t *testing.T, obs *Observation) {
	t.Helper()
	if obs.ToolStatus == StatusOK {
		t.Fatalf("unavailable module source evidence produced a successful receipt: %+v", obs)
	}
	if obs.Data != nil {
		t.Fatalf("failed capture retained a partial attachment: %+v", obs.Data)
	}
}
