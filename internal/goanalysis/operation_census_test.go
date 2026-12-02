package goanalysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/repository"
)

const (
	censusModule = "example.test/shapes"
	censusEntry  = "./cmd/selected"
	censusGoMod  = "module example.test/shapes\n\ngo 1.23\n"

	libraryCensusModule = "example.test/library"
	libraryCensusEntry  = "./middleware"
	libraryCensusGoMod  = "module example.test/library\n\ngo 1.23\n"
)

func baseLibraryCensusFiles() map[string]string {
	return map[string]string{
		"middleware/middleware.go": `package middleware

type Sink struct{}
type Config struct{}
type hiddenType struct{}

func (Sink) Hit() {}
func (Sink) Miss() {}
func (Sink) Rare() {}
func (Sink) Init() {}
func (Sink) Seed() {}

func Guard() { Sink{}.Hit() }
func (Config) Check() { Sink{}.Hit() }
func helper() { Sink{}.Miss() }
func (hiddenType) Exposed() { Sink{}.Rare() }

var seeded = build()
func build() int { Sink{}.Seed(); return 0 }
func init() { Sink{}.Init() }
`,
	}
}

type operationCensusFixture struct {
	root      string
	snapshot  domain.ProductSnapshot
	binding   affected.ReleasePackageScopeBinding
	inventory affected.PackageInventoryMeasurement
	bundle    OperationSourceBundle
}

func baseCensusFiles() map[string]string {
	return map[string]string{
		"shapes.go": `package shapes

type Steady struct{}
type Alternate struct{}
type Other struct{}

type Scorer interface{ Score() }

func Process(s Scorer) { drive(s) }
func drive(s Scorer) { s.Score() }

func (Steady) Score() {}
func (Alternate) Score() { _ = Steady{}.Calibrate() }
func (Other) Calibrate() bool { return true }
func (Steady) Calibrate() bool { return true }
`,
		"cmd/selected/main.go": `package main

import "example.test/shapes"

func main() { shapes.Process(shapes.Steady{}) }
`,
		"cmd/other/main.go": `package main

import "example.test/shapes"

func main() { _ = shapes.Steady{}.Calibrate() }
`,
	}
}

func newCensusFixture(t *testing.T, goMod string, files map[string]string) *operationCensusFixture {
	t.Helper()
	return newCensusFixtureWithScope(t, goMod, files, nil)
}

// newLibraryCensusFixture selects one non-main API root through the library
// scope kind. The synthetic snapshot still carries a recipe file, but a
// library scope neither pins nor verifies recipe identity.
func newLibraryCensusFixture(t *testing.T, goMod string, files map[string]string) *operationCensusFixture {
	t.Helper()
	return newCensusFixtureWithScope(t, goMod, files, func(scope *affected.ReleasePackageScope) {
		scope.Kind = affected.ReleaseScopeKindLibraryRoot
		scope.RecipeRef = ""
		scope.RecipeSHA256 = ""
		scope.RecipeBuildID = ""
		scope.Entrypoint = libraryCensusEntry
	})
}

func newCensusFixtureWithScope(t *testing.T, goMod string, files map[string]string, mutate func(*affected.ReleasePackageScope)) *operationCensusFixture {
	t.Helper()
	root := t.TempDir()
	writeCensusFile(t, root, "go.mod", goMod)
	for name, content := range files {
		writeCensusFile(t, root, name, content)
	}
	recipe := []byte("version: 2\nbuilds:\n  - id: shapes\n    main: ./cmd/selected\n")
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
		Repository: root, Commit: "census", ContentHash: hash,
		GoVersion:      "go version go1.25.0 " + runtime.GOOS + "/" + runtime.GOARCH,
		GoModDirective: "1.23",
		GOOS:           target.GOOS, GOARCH: target.GOARCH, CGOEnabled: target.CGOEnabled,
		Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "shapes",
		ModuleRoot: ".", Entrypoint: censusEntry,
	}
	if mutate != nil {
		mutate(&scope)
	}
	binding, err := affected.BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind scope: %v", err)
	}
	measurement := affected.MeasureEntrypointPackageInventory(context.Background(),
		affected.ExecGoTool{Env: []string{"GOFLAGS=", "GOTOOLCHAIN=local"}}, root, snapshot, binding)
	if _, err := measurement.AdmitScope(binding); err != nil {
		t.Fatalf("measure root inventory: %v (%s)", err, measurement.Run.Error)
	}
	fixture := &operationCensusFixture{
		root: root, snapshot: snapshot, binding: binding, inventory: measurement,
	}
	fixture.bundle = captureCensusBundle(t, fixture)
	return fixture
}

func writeCensusFile(t *testing.T, root, rel, content string) {
	t.Helper()
	name := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// captureCensusBundle is test-only fixture reading: it trusts the synthetic
// temp tree and reads it directly. The bounded live capture belongs to the
// acquisition session, not this derivation slice.
func captureCensusBundle(t *testing.T, fixture *operationCensusFixture) OperationSourceBundle {
	t.Helper()
	return captureCensusBundleFor(t, fixture.root, fixture.snapshot.ContentHash, fixture.binding, fixture.inventory)
}

func captureCensusBundleFor(t *testing.T, root, contentHash string, binding affected.ReleasePackageScopeBinding, measurement affected.PackageInventoryMeasurement) OperationSourceBundle {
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
	inventory, err := measurement.AdmitScope(binding)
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
		if err != nil {
			t.Fatal(err)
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

func readCensusFile(t *testing.T, root, rel string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *operationCensusFixture) derive(t *testing.T, subjects ...OperationSymbol) RootedOperationCensus {
	t.Helper()
	census, err := DeriveRootedOperationCensus(context.Background(), f.binding, f.inventory, f.bundle, subjects)
	if err != nil {
		t.Fatalf("derive census: %v", err)
	}
	return census
}

func steadyCalibrate() OperationSymbol {
	return OperationSymbol{Package: censusModule, Receiver: "Steady", Pointer: false, Member: "Calibrate"}
}

func findSubject(t *testing.T, census RootedOperationCensus, symbol OperationSymbol) OperationSubjectCensus {
	t.Helper()
	for _, subject := range census.Subjects {
		if subject.Subject == symbol {
			return subject
		}
	}
	t.Fatalf("subject %+v not reported in %+v", symbol, census.Subjects)
	return OperationSubjectCensus{}
}

func hasCall(census RootedOperationCensus, receiver, member string) bool {
	for _, row := range census.Calls {
		if row.Callee.Receiver == receiver && row.Callee.Member == member {
			return true
		}
	}
	return false
}

func hasVisited(census RootedOperationCensus, name string) bool {
	for _, row := range census.Visited {
		if row.Name == name {
			return true
		}
	}
	return false
}

func TestRootedOperationCensusAdoptsReceiver(t *testing.T) {
	fixture := newCensusFixture(t, censusGoMod, baseCensusFiles())
	census := fixture.derive(t, steadyCalibrate())
	if census.Status != OperationCensusNoInvocationRoute {
		t.Fatalf("status = %s (%s), want NO_INVOCATION_ROUTE", census.Status, census.Reason)
	}
	if !census.Complete {
		t.Fatal("closed control is not marked complete")
	}
	subject := findSubject(t, census, steadyCalibrate())
	if !subject.Resolved || subject.Status != OperationCensusNoInvocationRoute {
		t.Fatalf("subject = %+v, want resolved closed control", subject)
	}
	if subject.Declaration.Receiver != "Steady" || subject.Declaration.Member != "Calibrate" || subject.Declaration.Pointer {
		t.Fatalf("declaration = %+v", subject.Declaration)
	}
	if subject.Declaration.File != "shapes.go" || subject.Declaration.Digest == "" || subject.Declaration.ByteEnd <= subject.Declaration.ByteStart {
		t.Fatalf("declaration span = %+v", subject.Declaration)
	}
	if subject.Owner.DeclaredPath != censusModule || subject.Owner.LocalReplacement {
		t.Fatalf("owner = %+v", subject.Owner)
	}

	var scoreAdoptions int
	for _, adoption := range census.Adoptions {
		if adoption.Selected.Receiver != "Steady" || adoption.Selected.Member != "Score" {
			continue
		}
		scoreAdoptions++
		if adoption.Formal != "s" {
			t.Fatalf("adoption formal = %+v", adoption)
		}
		if !strings.Contains(adoption.Concrete, "Steady") {
			t.Fatalf("adoption concrete = %+v", adoption)
		}
		if adoption.Dispatch.File != "shapes.go" || adoption.Incoming.File != "shapes.go" {
			t.Fatalf("adoption sites = %+v", adoption)
		}
		if adoption.Dispatch.ByteStart == adoption.Incoming.ByteStart {
			t.Fatalf("adoption must distinguish incoming and dispatch sites: %+v", adoption)
		}
	}
	if scoreAdoptions == 0 {
		t.Fatalf("no Steady.Score adoption recorded; calls=%+v", census.Calls)
	}
	if !hasVisited(census, "Steady.Score") {
		t.Fatalf("Steady.Score body was not visited; visited=%+v", census.Visited)
	}
	if hasCall(census, "Steady", "Calibrate") {
		t.Fatalf("closed control reports a Calibrate call: %+v", census.Calls)
	}
	if len(census.Opaque) != 0 {
		t.Fatalf("closed control has opaque edges: %+v", census.Opaque)
	}

	score := OperationSymbol{Package: censusModule, Receiver: "Steady", Pointer: false, Member: "Score"}
	scoreCensus := fixture.derive(t, score)
	if scoreCensus.Status != OperationCensusMayInvoke {
		t.Fatalf("adopted Steady.Score subject status = %s (%s), want MAY_INVOKE", scoreCensus.Status, scoreCensus.Reason)
	}
	scoreSubject := findSubject(t, scoreCensus, score)
	if scoreSubject.Site == nil || scoreSubject.Site.File != "shapes.go" {
		t.Fatalf("adopted Steady.Score hit site = %+v", scoreSubject.Site)
	}
}

func TestRootedOperationCensusLibraryRoots(t *testing.T) {
	fixture := newLibraryCensusFixture(t, libraryCensusGoMod, baseLibraryCensusFiles())
	if !fixture.binding.Scope.IsLibraryRoot() {
		t.Fatalf("fixture binding is not a library root: %+v", fixture.binding.Scope)
	}
	symbol := func(member string) OperationSymbol {
		return OperationSymbol{Package: libraryCensusModule + "/middleware", Receiver: "Sink", Member: member}
	}
	hit, miss, rare := symbol("Hit"), symbol("Miss"), symbol("Rare")
	initialized, seeded := symbol("Init"), symbol("Seed")
	census := fixture.derive(t, hit, miss, rare, initialized, seeded)
	if census.Status != OperationCensusMayInvoke {
		t.Fatalf("library census status = %s (%s), want MAY_INVOKE", census.Status, census.Reason)
	}
	if !census.Complete {
		t.Fatalf("library census is not complete: %+v", census.Opaque)
	}
	for _, check := range []struct {
		symbol OperationSymbol
		want   OperationCensusStatus
	}{
		{symbol: hit, want: OperationCensusMayInvoke},
		{symbol: miss, want: OperationCensusMayInvoke},
		{symbol: rare, want: OperationCensusMayInvoke},
		{symbol: initialized, want: OperationCensusMayInvoke},
		{symbol: seeded, want: OperationCensusMayInvoke},
	} {
		subject := findSubject(t, census, check.symbol)
		if subject.Status != check.want {
			t.Fatalf("%s status = %s (%s), want %s", check.symbol.Member, subject.Status, subject.Reason, check.want)
		}
	}
	missSubject := findSubject(t, census, miss)
	if missSubject.Site == nil || !strings.Contains(missSubject.Reason, "library/API root") {
		t.Fatalf("library-root subject is not a possible invocation: %+v", missSubject)
	}

	roots := map[string]string{}
	for _, root := range census.Roots {
		if root.Package == libraryCensusModule+"/middleware" {
			roots[root.Name] = root.Kind
		}
	}
	for name, kind := range map[string]string{
		"Guard": "func", "Config.Check": "method", "hiddenType.Exposed": "method",
		"var:seeded": "initializer", "init": "init",
	} {
		if got, ok := roots[name]; !ok || got != kind {
			t.Fatalf("library root %q = %q (present %t), want kind %q; roots=%+v", name, got, ok, kind, census.Roots)
		}
	}
	for _, notRoot := range []string{"helper", "build", "main"} {
		if _, ok := roots[notRoot]; ok {
			t.Fatalf("unexported or main unit %q became a library root: %+v", notRoot, census.Roots)
		}
	}

	releaseCensus := newCensusFixture(t, censusGoMod, baseCensusFiles()).derive(t, steadyCalibrate())
	mainRoots := 0
	for _, root := range releaseCensus.Roots {
		switch root.Kind {
		case "main":
			mainRoots++
		case "init", "initializer":
		default:
			t.Fatalf("release census gained a non-release root: %+v", root)
		}
	}
	if mainRoots != 1 {
		t.Fatalf("release census main roots = %d, want exactly 1: %+v", mainRoots, releaseCensus.Roots)
	}
}

func TestRootedOperationCensusRepoRootEntrypoint(t *testing.T) {
	fixture := newCensusFixtureWithScope(t, "module example.test/root\n\ngo 1.23\n", map[string]string{
		"main.go": `package main

type Thing struct{}

func (Thing) Do() {}

func main() { Thing{}.Do() }
`,
	}, func(scope *affected.ReleasePackageScope) { scope.Entrypoint = "." })
	if fixture.binding.Scope.Entrypoint != "." || fixture.binding.PackageDir != "." ||
		fixture.binding.RootImportPath != "example.test/root" {
		t.Fatalf("repo-root binding = entrypoint %q, package dir %q, root import %q",
			fixture.binding.Scope.Entrypoint, fixture.binding.PackageDir, fixture.binding.RootImportPath)
	}
	do := OperationSymbol{Package: "example.test/root", Receiver: "Thing", Member: "Do"}
	census := fixture.derive(t, do)
	if census.Status != OperationCensusMayInvoke {
		t.Fatalf("repo-root census status = %s (%s), want MAY_INVOKE", census.Status, census.Reason)
	}
	subject := findSubject(t, census, do)
	if subject.Status != OperationCensusMayInvoke {
		t.Fatalf("repo-root subject = %+v", subject)
	}
	mainRoots := 0
	for _, root := range census.Roots {
		if root.Kind == "main" && root.Name == "main" && root.Package == "example.test/root" {
			mainRoots++
		}
	}
	if mainRoots != 1 {
		t.Fatalf("repo-root main roots = %d, want exactly 1: %+v", mainRoots, census.Roots)
	}
}

func TestRootedOperationCensusAlternateRoutes(t *testing.T) {
	run := func(t *testing.T, files map[string]string, subject OperationSymbol, want OperationCensusStatus) RootedOperationCensus {
		t.Helper()
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, subject)
		if census.Status != want {
			t.Fatalf("status = %s (%s), want %s; subjects=%+v opaque=%+v", census.Status, census.Reason, want, census.Subjects, census.Opaque)
		}
		return census
	}

	t.Run("alternate receiver defeats absence", func(t *testing.T) {
		files := baseCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() { shapes.Process(shapes.Alternate{}) }
`
		census := run(t, files, steadyCalibrate(), OperationCensusMayInvoke)
		subject := findSubject(t, census, steadyCalibrate())
		if subject.Site == nil || subject.Site.File != "shapes.go" {
			t.Fatalf("hit site = %+v", subject.Site)
		}
		found := false
		for _, adoption := range census.Adoptions {
			if adoption.Selected.Receiver == "Alternate" && adoption.Selected.Member == "Score" {
				found = true
			}
		}
		if !found {
			t.Fatalf("alternate receiver adoption missing: %+v", census.Adoptions)
		}
	})

	t.Run("ignored result direct call defeats absence", func(t *testing.T) {
		files := baseCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() { _ = shapes.Steady{}.Calibrate() }
`
		census := run(t, files, steadyCalibrate(), OperationCensusMayInvoke)
		if !hasCall(census, "Steady", "Calibrate") {
			t.Fatalf("direct call row missing: %+v", census.Calls)
		}
	})

	t.Run("imported initializer defeats absence", func(t *testing.T) {
		files := baseCensusFiles()
		files["trap/trap.go"] = `package trap

import "example.test/shapes"

func init() { _ = shapes.Steady{}.Calibrate() }
`
		files["cmd/selected/main.go"] = `package main

import (
	"example.test/shapes"
	_ "example.test/shapes/trap"
)

func main() { shapes.Process(shapes.Steady{}) }
`
		census := run(t, files, steadyCalibrate(), OperationCensusMayInvoke)
		subject := findSubject(t, census, steadyCalibrate())
		if subject.Site == nil || subject.Site.Package != "example.test/shapes/trap" {
			t.Fatalf("initializer hit site = %+v", subject.Site)
		}
		rootFound := false
		for _, root := range census.Roots {
			if root.Package == "example.test/shapes/trap" && root.Kind == "init" {
				rootFound = true
			}
		}
		if !rootFound {
			t.Fatalf("trap init root missing: %+v", census.Roots)
		}
	})

	t.Run("interface conversion boxes concrete receiver", func(t *testing.T) {
		files := baseCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() { shapes.Process(shapes.Scorer(shapes.Steady{})) }
`
		census := run(t, files, steadyCalibrate(), OperationCensusNoInvocationRoute)
		found := false
		for _, adoption := range census.Adoptions {
			if adoption.Selected.Receiver == "Steady" && adoption.Selected.Member == "Score" {
				found = true
			}
		}
		if !found {
			t.Fatalf("conversion did not forward Steady adoption: %+v", census.Adoptions)
		}
	})

	t.Run("nested argument call defeats absence", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
func Consume(bool) {}
`
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() { shapes.Consume(shapes.Steady{}.Calibrate()) }
`
		run(t, files, steadyCalibrate(), OperationCensusMayInvoke)
	})

	t.Run("go and defer calls defeat absence", func(t *testing.T) {
		files := baseCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() {
	defer shapes.Steady{}.Calibrate()
	go shapes.Steady{}.Calibrate()
}
`
		run(t, files, steadyCalibrate(), OperationCensusMayInvoke)
	})

	t.Run("package variable initializer defeats absence", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
var trigger = Steady{}.Calibrate()
`
		census := run(t, files, steadyCalibrate(), OperationCensusMayInvoke)
		if !hasVisited(census, "var:trigger") {
			t.Fatalf("initializer root was not visited: %+v", census.Visited)
		}
	})

	t.Run("same-line init declarations stay distinct", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
func init() {}; func init() {}
`
		census := run(t, files, steadyCalibrate(), OperationCensusNoInvocationRoute)
		units := map[string]bool{}
		starts := map[int]bool{}
		for _, root := range census.Roots {
			if root.Package != censusModule || root.Kind != "init" {
				continue
			}
			units[root.Unit] = true
			starts[root.ByteStart] = true
		}
		if len(units) != 2 || len(starts) != 2 {
			t.Fatalf("init roots collapsed: %+v", census.Roots)
		}
	})

	t.Run("direct method expression is not opaque", func(t *testing.T) {
		files := baseCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() { _ = shapes.Steady.Calibrate(shapes.Steady{}) }
`
		census := run(t, files, steadyCalibrate(), OperationCensusMayInvoke)
		if len(census.Opaque) != 0 {
			t.Fatalf("direct method expression produced opaque edges: %+v", census.Opaque)
		}
	})

	t.Run("alternate incoming contexts retain adoption rows", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] = strings.Replace(files["shapes.go"], "func Process(s Scorer) { drive(s) }", `func Process(s Scorer) {
	drive(s)
	drive(s)
}`, 1)
		census := run(t, files, steadyCalibrate(), OperationCensusNoInvocationRoute)
		incoming := map[int]bool{}
		for _, adoption := range census.Adoptions {
			if adoption.Selected.Receiver == "Steady" && adoption.Selected.Member == "Score" {
				incoming[adoption.Incoming.ByteStart] = true
			}
		}
		if len(incoming) != 2 {
			t.Fatalf("alternate incoming adoption contexts = %d, want 2: %+v", len(incoming), census.Adoptions)
		}
	})

	t.Run("same named method on another receiver is not a route", func(t *testing.T) {
		files := baseCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() { _ = shapes.Other{}.Calibrate() }
`
		census := run(t, files, steadyCalibrate(), OperationCensusNoInvocationRoute)
		if !hasCall(census, "Other", "Calibrate") {
			t.Fatalf("same-named call row missing: %+v", census.Calls)
		}
		if hasCall(census, "Steady", "Calibrate") {
			t.Fatalf("same-named call was attributed to Steady: %+v", census.Calls)
		}
	})

	t.Run("pointer receiver call is an exact route", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
func (s *Steady) Audit() {}
`
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() {
	var s shapes.Steady
	s.Audit()
}
`
		subject := OperationSymbol{Package: censusModule, Receiver: "Steady", Pointer: true, Member: "Audit"}
		census := run(t, files, subject, OperationCensusMayInvoke)
		row := findSubject(t, census, subject)
		if row.Declaration.Pointer != true || row.Declaration.Member != "Audit" {
			t.Fatalf("pointer receiver declaration = %+v", row.Declaration)
		}
	})

	t.Run("pointer value mismatch stays unresolved", func(t *testing.T) {
		subject := steadyCalibrate()
		subject.Pointer = true
		census := run(t, baseCensusFiles(), subject, OperationCensusUnresolved)
		row := findSubject(t, census, subject)
		if row.Resolved || !strings.Contains(row.Reason, "receiver kind") {
			t.Fatalf("pointer mismatch subject = %+v", row)
		}
	})

	t.Run("unreachable helper does not defeat closure", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
func helper() {
	_ = Steady{}.Calibrate()
	var cb func()
	cb()
}
`
		census := run(t, files, steadyCalibrate(), OperationCensusNoInvocationRoute)
		if hasVisited(census, "helper") {
			t.Fatalf("unreachable helper was visited: %+v", census.Visited)
		}
		if len(census.Opaque) != 0 {
			t.Fatalf("unreachable opaque edge was retained: %+v", census.Opaque)
		}
	})
}

func TestRootedOperationCensusOpaqueRelevance(t *testing.T) {
	t.Run("indirect callback stays open", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
func Register(cb func() bool) { _ = cb() }
`
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() { shapes.Register(shapes.Steady{}.Calibrate) }
`
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusUnresolved {
			t.Fatalf("status = %s (%s), want UNRESOLVED", census.Status, census.Reason)
		}
		if census.Complete {
			t.Fatal("census with a reachable opaque edge was labeled complete")
		}
		opaque := false
		for _, edge := range census.Opaque {
			if strings.Contains(edge.Reason, "function value") {
				opaque = true
			}
		}
		if !opaque {
			t.Fatalf("no function-value opaque edge: %+v", census.Opaque)
		}
	})

	t.Run("callback signature does not narrow relevance", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
func UseInt(cb func(int)) { cb(0) }
`
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() {
	shapes.UseInt(func(int) { _ = shapes.Steady{}.Calibrate() })
}
`
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusUnresolved {
			t.Fatalf("status = %s (%s), want UNRESOLVED", census.Status, census.Reason)
		}
	})

	t.Run("range over iterator function defeats absence", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
func Iterate(yield func(Steady) bool) { _ = Steady{}.Calibrate() }
`
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() {
	for range shapes.Iterate {
	}
}
`
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusMayInvoke {
			t.Fatalf("status = %s (%s), want MAY_INVOKE", census.Status, census.Reason)
		}
	})

	t.Run("range over function value stays open", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
func Iterate(yield func(Steady) bool) {}
`
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

var iterator = shapes.Iterate

func main() {
	for range iterator {
	}
}
`
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusUnresolved {
			t.Fatalf("status = %s (%s), want UNRESOLVED", census.Status, census.Reason)
		}
		if len(census.Opaque) == 0 {
			t.Fatalf("range function value left no opaque edge: %+v", census)
		}
	})

	t.Run("reused short declaration is a write", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
type Quiet struct{}

func (Quiet) Score() {}

func driveWithReuse(s Scorer) {
	s.Score()
	s, x := Quiet{}, 0
	_ = x
}

func DriveWithReuse(s Scorer) { driveWithReuse(s) }
`
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

var selected shapes.Scorer

func init() { selected = shapes.Steady{} }

func main() { shapes.DriveWithReuse(selected) }
`
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusUnresolved {
			t.Fatalf("status = %s (%s), want UNRESOLVED", census.Status, census.Reason)
		}
		if len(census.Opaque) == 0 {
			t.Fatalf("reused declaration left no opaque edge: %+v", census)
		}
	})

	t.Run("generic dispatch stays unresolved", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
type Base struct{}

func (Base) Score() { _ = Steady{}.Calibrate() }

type Override struct{ Base }

func (Override) Score() {}

func Dispatch[T interface{ Score() }](v T) { v.Score() }
`
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() {
	shapes.Dispatch[shapes.Override](struct{ shapes.Base }{})
}
`
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusUnresolved {
			t.Fatalf("status = %s (%s), want UNRESOLVED", census.Status, census.Reason)
		}
		if len(census.Opaque) == 0 {
			t.Fatalf("generic dispatch left no opaque edge: %+v", census)
		}
	})

	t.Run("mutated interface formal stays open", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] = strings.Replace(files["shapes.go"], "func drive(s Scorer) { s.Score() }", `func drive(s Scorer) {
	s = Alternate{}
	s.Score()
}`, 1)
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusUnresolved {
			t.Fatalf("status = %s (%s), want UNRESOLVED for a mutated receiver", census.Status, census.Reason)
		}
		for _, adoption := range census.Adoptions {
			if adoption.Concrete == "example.test/shapes.Steady" {
				t.Fatalf("mutated formal was still adopted as Steady: %+v", adoption)
			}
		}
	})

	t.Run("immutable local copy forwards adoption", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] = strings.Replace(files["shapes.go"], "func drive(s Scorer) { s.Score() }", `func drive(s Scorer) {
	u := s
	u.Score()
}`, 1)
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusNoInvocationRoute {
			t.Fatalf("status = %s (%s), want NO_INVOCATION_ROUTE; opaque=%+v", census.Status, census.Reason, census.Opaque)
		}
		found := false
		for _, adoption := range census.Adoptions {
			if adoption.Selected.Receiver == "Steady" && adoption.Selected.Member == "Score" {
				found = true
			}
		}
		if !found {
			t.Fatalf("local copy did not forward Steady adoption: %+v", census.Adoptions)
		}
	})

	t.Run("directly invoked closure is analysed", func(t *testing.T) {
		files := baseCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() {
	func() { _ = shapes.Steady{}.Calibrate() }()
}
`
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusMayInvoke {
			t.Fatalf("status = %s (%s), want MAY_INVOKE", census.Status, census.Reason)
		}
	})

	t.Run("escaped closure stays open", func(t *testing.T) {
		files := baseCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

var callback = func() { _ = shapes.Steady{}.Calibrate() }

func main() {}
`
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusUnresolved {
			t.Fatalf("status = %s (%s), want UNRESOLVED", census.Status, census.Reason)
		}
	})

	t.Run("callback confined to unreachable helper stays closed", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] += `
func unusedCallback(cb func() bool) { _ = cb() }
func helper() { unusedCallback(Steady{}.Calibrate) }
`
		fixture := newCensusFixture(t, censusGoMod, files)
		census := fixture.derive(t, steadyCalibrate())
		if census.Status != OperationCensusNoInvocationRoute {
			t.Fatalf("status = %s (%s), want NO_INVOCATION_ROUTE; opaque=%+v", census.Status, census.Reason, census.Opaque)
		}
		if hasVisited(census, "helper") || hasVisited(census, "unusedCallback") {
			t.Fatalf("unreachable closure was visited: %+v", census.Visited)
		}
	})
}

func cloneCensusBundle(t *testing.T, bundle OperationSourceBundle) OperationSourceBundle {
	t.Helper()
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	var cloned OperationSourceBundle
	if err := json.Unmarshal(raw, &cloned); err != nil {
		t.Fatal(err)
	}
	return cloned
}

func TestRootedOperationCensusSourceBinding(t *testing.T) {
	fixture := newCensusFixture(t, censusGoMod, baseCensusFiles())
	deriveWith := func(t *testing.T, inventory affected.PackageInventoryMeasurement, bundle OperationSourceBundle) RootedOperationCensus {
		t.Helper()
		census, err := DeriveRootedOperationCensus(context.Background(), fixture.binding, inventory, bundle, []OperationSymbol{steadyCalibrate()})
		if err != nil {
			t.Fatalf("derive: %v", err)
		}
		return census
	}
	requireUnresolved := func(t *testing.T, census RootedOperationCensus, contains string) {
		t.Helper()
		if census.Status != OperationCensusUnresolved {
			t.Fatalf("status = %s (%s), want UNRESOLVED", census.Status, census.Reason)
		}
		if !strings.Contains(census.Reason, contains) {
			t.Fatalf("reason %q does not contain %q", census.Reason, contains)
		}
	}

	t.Run("independent binding supplies coordinates", func(t *testing.T) {
		bundle := cloneCensusBundle(t, fixture.bundle)
		bundle.ContentHash = ""
		bundle.SnapshotRoot = ""
		census := deriveWith(t, fixture.inventory, bundle)
		if census.Status != OperationCensusNoInvocationRoute {
			t.Fatalf("status = %s (%s), want NO_INVOCATION_ROUTE", census.Status, census.Reason)
		}
		if census.ContentHash != fixture.snapshot.ContentHash || census.SnapshotRoot != fixture.root {
			t.Fatalf("census coordinates = %q/%q", census.ContentHash, census.SnapshotRoot)
		}
	})

	t.Run("wrong independent content hash", func(t *testing.T) {
		bundle := cloneCensusBundle(t, fixture.bundle)
		bundle.ContentHash = strings.Repeat("0", 64)
		requireUnresolved(t, deriveWith(t, fixture.inventory, bundle), "snapshot hash")
	})

	t.Run("wrong snapshot root coordinate", func(t *testing.T) {
		bundle := cloneCensusBundle(t, fixture.bundle)
		bundle.SnapshotRoot = filepath.Join(t.TempDir(), "elsewhere")
		requireUnresolved(t, deriveWith(t, fixture.inventory, bundle), "snapshot root")
	})

	t.Run("tampered manifest", func(t *testing.T) {
		bundle := cloneCensusBundle(t, fixture.bundle)
		bundle.Manifest[0] ^= 0xff
		requireUnresolved(t, deriveWith(t, fixture.inventory, bundle), "manifest")
	})

	t.Run("modified captured bytes", func(t *testing.T) {
		bundle := cloneCensusBundle(t, fixture.bundle)
		for i := range bundle.Packages {
			for j := range bundle.Packages[i].Files {
				if strings.HasSuffix(bundle.Packages[i].Files[j].Path, ".go") {
					bundle.Packages[i].Files[j].Bytes = append(bundle.Packages[i].Files[j].Bytes, '\n')
					requireUnresolved(t, deriveWith(t, fixture.inventory, bundle), "manifest")
					return
				}
			}
		}
		t.Fatal("no captured Go file")
	})

	t.Run("omitted source bytes", func(t *testing.T) {
		bundle := cloneCensusBundle(t, fixture.bundle)
		for i := range bundle.Packages {
			for j := range bundle.Packages[i].Files {
				if strings.HasSuffix(bundle.Packages[i].Files[j].Path, ".go") {
					bundle.Packages[i].Files = append(bundle.Packages[i].Files[:j], bundle.Packages[i].Files[j+1:]...)
					requireUnresolved(t, deriveWith(t, fixture.inventory, bundle), "omits source")
					return
				}
			}
		}
		t.Fatal("no captured Go file")
	})

	t.Run("omitted controlling module", func(t *testing.T) {
		bundle := cloneCensusBundle(t, fixture.bundle)
		removed := false
		for i := range bundle.Packages {
			kept := bundle.Packages[i].Files[:0]
			for _, file := range bundle.Packages[i].Files {
				if file.Path == "go.mod" {
					removed = true
					continue
				}
				kept = append(kept, file)
			}
			bundle.Packages[i].Files = kept
		}
		if !removed {
			t.Fatal("no captured module file")
		}
		requireUnresolved(t, deriveWith(t, fixture.inventory, bundle), "module")
	})

	t.Run("tagged out alternative", func(t *testing.T) {
		files := baseCensusFiles()
		files["cmd/selected/alt_special.go"] = `//go:build special

package main

func special() {}
`
		alt := newCensusFixture(t, censusGoMod, files)
		census := alt.derive(t, steadyCalibrate())
		requireUnresolved(t, census, "build-sensitive alternative")
	})

	t.Run("anchored local replacement and ownership drift", func(t *testing.T) {
		goMod := `module example.test/shapes

go 1.23

require example.test/shapesdep v0.0.0

replace example.test/shapesdep => ./local/dep
`
		files := baseCensusFiles()
		files["local/dep/go.mod"] = "module example.test/shapesdep\n\ngo 1.23\n"
		files["local/dep/dep.go"] = `package shapesdep

type Calibrator struct{}

func (Calibrator) Calibrate() bool { return true }
`
		files["cmd/selected/main.go"] = `package main

import (
	"example.test/shapes"
	"example.test/shapesdep"
)

func main() {
	shapes.Process(shapes.Steady{})
	_ = shapesdep.Calibrator{}.Calibrate()
}
`
		local := newCensusFixture(t, goMod, files)
		subject := OperationSymbol{Package: "example.test/shapesdep", Receiver: "Calibrator", Pointer: false, Member: "Calibrate"}
		census := local.derive(t, subject)
		if census.Status != OperationCensusMayInvoke {
			t.Fatalf("local replacement status = %s (%s)", census.Status, census.Reason)
		}
		row := findSubject(t, census, subject)
		if !row.Owner.LocalReplacement || row.Owner.DeclaredPath != "example.test/shapesdep" {
			t.Fatalf("replacement owner = %+v", row.Owner)
		}
		if row.Owner.EffectivePath != "./local/dep" || row.Owner.ReplacementDir != "local/dep" {
			t.Fatalf("replacement effective tree = %+v", row.Owner)
		}

		drifted := driftCensusInventory(t, local)
		census, err := DeriveRootedOperationCensus(context.Background(), local.binding, drifted, local.bundle, []OperationSymbol{subject})
		if err != nil {
			t.Fatalf("derive drifted census: %v", err)
		}
		requireUnresolved(t, census, "disagrees")
	})

	t.Run("root package cannot drift to another anchored tree", func(t *testing.T) {
		goMod := censusGoMod + "\nrequire example.test/shapes v0.0.0\n\nreplace example.test/shapes => ./forged\n"
		files := baseCensusFiles()
		files["forged/go.mod"] = "module example.test/shapes\n\ngo 1.23\n"
		files["forged/cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() { shapes.Process(shapes.Steady{}) }
`
		local := newCensusFixture(t, goMod, files)
		forged := forgeCensusRoot(t, local, "forged/cmd/selected", local.binding.ModulePath, "./forged")
		bundle := captureCensusBundleFor(t, local.root, local.snapshot.ContentHash, local.binding, forged)
		census, err := DeriveRootedOperationCensus(context.Background(), local.binding, forged, bundle, []OperationSymbol{steadyCalibrate()})
		if err != nil {
			t.Fatalf("derive forged census: %v", err)
		}
		requireUnresolved(t, census, "entrypoint package directory")
	})
}

func decodeCensusInventory(t *testing.T, fixture *operationCensusFixture) []affected.Package {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(fixture.inventory.RawStream))
	var packages []affected.Package
	for {
		var pkg affected.Package
		if err := decoder.Decode(&pkg); err != nil {
			if err == io.EOF {
				break
			}
			t.Fatal(err)
		}
		packages = append(packages, pkg)
	}
	return packages
}

func encodeCensusInventory(t *testing.T, packages []affected.Package) []byte {
	t.Helper()
	var raw bytes.Buffer
	for i := range packages {
		encoded, err := json.Marshal(packages[i])
		if err != nil {
			t.Fatal(err)
		}
		raw.Write(encoded)
		raw.WriteByte('\n')
	}
	return raw.Bytes()
}

func driftCensusInventory(t *testing.T, fixture *operationCensusFixture) affected.PackageInventoryMeasurement {
	t.Helper()
	packages := decodeCensusInventory(t, fixture)
	for i := range packages {
		if packages[i].ImportPath == "example.test/shapesdep" {
			packages[i].Module.Path = "example.test/otherdep"
		}
	}
	measurement := affected.RecordEntrypointPackageInventory(encodeCensusInventory(t, packages), nil, fixture.snapshot, fixture.binding)
	if _, err := measurement.AdmitEntrypoint(fixture.binding); err != nil {
		t.Fatalf("drifted inventory not admitted: %v", err)
	}
	return measurement
}

func forgeCensusRoot(t *testing.T, fixture *operationCensusFixture, forgedDir, modulePath, replacement string) affected.PackageInventoryMeasurement {
	t.Helper()
	packages := decodeCensusInventory(t, fixture)
	for i := range packages {
		if packages[i].ImportPath != fixture.binding.RootImportPath {
			continue
		}
		packages[i].Dir = filepath.Join(fixture.root, filepath.FromSlash(forgedDir))
		packages[i].Module = &affected.Module{
			Path: modulePath, Version: "v0.0.0",
			Replace: &affected.Module{Path: replacement},
		}
	}
	measurement := affected.RecordEntrypointPackageInventory(encodeCensusInventory(t, packages), nil, fixture.snapshot, fixture.binding)
	if _, err := measurement.AdmitEntrypoint(fixture.binding); err != nil {
		t.Fatalf("forged inventory not admitted: %v", err)
	}
	return measurement
}

func TestRootedOperationCensusReplayOffline(t *testing.T) {
	fixture := newCensusFixture(t, censusGoMod, baseCensusFiles())
	first := fixture.derive(t, steadyCalibrate())
	if first.Status != OperationCensusNoInvocationRoute {
		t.Fatalf("first status = %s (%s)", first.Status, first.Reason)
	}

	bundleRaw, err := json.Marshal(fixture.bundle)
	if err != nil {
		t.Fatal(err)
	}
	var bundle OperationSourceBundle
	if err := json.Unmarshal(bundleRaw, &bundle); err != nil {
		t.Fatal(err)
	}
	inventoryRaw, err := json.Marshal(fixture.inventory)
	if err != nil {
		t.Fatal(err)
	}
	var inventory affected.PackageInventoryMeasurement
	if err := json.Unmarshal(inventoryRaw, &inventory); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(fixture.root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fixture.root); !os.IsNotExist(err) {
		t.Fatalf("source tree still exists: %v", err)
	}
	second, err := DeriveRootedOperationCensus(context.Background(), fixture.binding, inventory, bundle, []OperationSymbol{steadyCalibrate()})
	if err != nil {
		t.Fatalf("offline derive: %v", err)
	}
	if second.Status != OperationCensusNoInvocationRoute {
		t.Fatalf("offline status = %s (%s)", second.Status, second.Reason)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("offline derivation differs from live derivation:\nfirst=%+v\nsecond=%+v", first, second)
	}
}

func TestRootedOperationCensusBudget(t *testing.T) {
	requireBudget := func(t *testing.T, census RootedOperationCensus) {
		t.Helper()
		if census.Status != OperationCensusUnresolved {
			t.Fatalf("status = %s (%s), want UNRESOLVED", census.Status, census.Reason)
		}
		if !strings.Contains(census.Reason, "budget") {
			t.Fatalf("reason %q does not name the budget", census.Reason)
		}
		if census.Complete || len(census.Calls) != 0 || len(census.Visited) != 0 {
			t.Fatalf("budget refusal retained partial rows: %+v", census)
		}
	}

	t.Run("captured source bytes", func(t *testing.T) {
		files := baseCensusFiles()
		files["shapes.go"] = "package shapes\n\n// " + strings.Repeat("x", operationCensusMaxSourceBytes) + "\n"
		fixture := newCensusFixture(t, censusGoMod, files)
		requireBudget(t, fixture.derive(t, steadyCalibrate()))
	})

	t.Run("serialized output rows", func(t *testing.T) {
		files := baseCensusFiles()
		var calls strings.Builder
		calls.WriteString("package main\n\nimport \"example.test/shapes\"\n\nfunc main() {\n")
		for range 800 {
			calls.WriteString("\t_ = shapes.Other{}.Calibrate()\n")
		}
		calls.WriteString("}\n")
		files["cmd/selected/main.go"] = calls.String()
		fixture := newCensusFixture(t, censusGoMod, files)
		requireBudget(t, fixture.derive(t, steadyCalibrate()))
	})

	t.Run("canceled context is not decisive", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, baseCensusFiles())
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		census, _ := DeriveRootedOperationCensus(ctx, fixture.binding, fixture.inventory, fixture.bundle, []OperationSymbol{steadyCalibrate()})
		if census.Status != OperationCensusUnresolved || census.Complete {
			t.Fatalf("canceled census = status %s complete %t (%s)", census.Status, census.Complete, census.Reason)
		}
		if len(census.Roots) != 0 || len(census.Visited) != 0 || len(census.Calls) != 0 {
			t.Fatalf("canceled census retained rows: %+v", census)
		}
	})
}
