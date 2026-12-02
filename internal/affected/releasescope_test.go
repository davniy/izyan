package affected

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
)

const (
	releaseFixtureModule = "example.com/release"
	releaseFixtureEntry  = "./cmd/app"
	releaseFixtureRoot   = "example.com/release/cmd/app"
)

func releaseFixture(t *testing.T) (string, domain.ProductSnapshot, ReleasePackageScope, ReleasePackageScopeBinding) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module "+releaseFixtureModule+"\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "cmd", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cmd", "app", "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipe := []byte("version: 2\nbuilds:\n  - id: headscale\n    main: ./cmd/app\n")
	if err := os.WriteFile(filepath.Join(root, ".goreleaser.yml"), recipe, 0o644); err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256(recipe)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"},
		CGOEnabled: false, Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "abc123", ContentHash: "content-hash",
		GoVersion: "go version go1.26.1 linux/amd64", GoModDirective: "1.23.1",
		GOOS: target.GOOS, GOARCH: target.GOARCH, BuildTags: target.BuildTags,
		CGOEnabled: target.CGOEnabled, Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "headscale",
		ModuleRoot: ".", Entrypoint: releaseFixtureEntry,
	}
	binding, err := BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind fixture: %v", err)
	}
	return root, snapshot, scope, binding
}

func TestReleasePackageScopeValidation(t *testing.T) {
	_, _, scope, _ := releaseFixture(t)
	if err := scope.Validate(); err != nil {
		t.Fatalf("fixture scope invalid: %v", err)
	}
	bad := func(name string, mutate func(*ReleasePackageScope)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			next := scope
			mutate(&next)
			if err := next.Validate(); err == nil {
				t.Fatalf("scope accepted %+v", next)
			}
		})
	}
	for _, entry := range []string{"./cmd/...", "./cmd/*", "cmd/app", "./cmd/app/main.go", "./cmd/app,./cmd/other", "../app", "/abs/app", "-tags=x", "./cmd/../app", "./cmd/app/", "./.", "./", ".//", "././", "../.", "./.."} {
		entry := entry
		bad("entrypoint:"+entry, func(s *ReleasePackageScope) { s.Entrypoint = entry })
	}
	bad("wildcard module root", func(s *ReleasePackageScope) { s.ModuleRoot = "mod/*" })
	bad("escaping module root", func(s *ReleasePackageScope) { s.ModuleRoot = "../mod" })
	bad("empty recipe ref", func(s *ReleasePackageScope) { s.RecipeRef = "" })
	bad("short recipe digest", func(s *ReleasePackageScope) { s.RecipeSHA256 = "abc" })
	bad("invalid build id", func(s *ReleasePackageScope) { s.RecipeBuildID = "head scale" })
	bad("host target", func(s *ReleasePackageScope) {
		s.Target.Source = domain.ProductTargetSourceHostDefault
		s.Target.Scope = ""
	})
	bad("missing target", func(s *ReleasePackageScope) { s.Target = domain.ProductTarget{} })
}

func TestBindReleasePackageScope(t *testing.T) {
	root, snapshot, scope, binding := releaseFixture(t)
	if binding.RootImportPath != releaseFixtureRoot || binding.ModulePath != releaseFixtureModule {
		t.Fatalf("binding identity = %+v", binding)
	}
	wantArgv := []string{"list", "-deps", "-json", "-mod=readonly", "-tags", "ts2019", releaseFixtureEntry}
	if !sameArgv(binding.Argv, wantArgv) {
		t.Fatalf("argv = %v, want %v", binding.Argv, wantArgv)
	}
	if binding.ModuleMode != "-mod=readonly" || binding.WorkspaceMode != domain.GoWorkOff {
		t.Fatalf("module/workspace mode = %+v", binding)
	}
	if binding.Compiler != snapshot.GoVersion {
		t.Fatalf("compiler = %q, want %q", binding.Compiler, snapshot.GoVersion)
	}
	if binding.PlatformFeatures != "GOEXPERIMENT= GOAMD64=v1" {
		t.Fatalf("platform features = %q", binding.PlatformFeatures)
	}
	if err := binding.Validate(); err != nil {
		t.Fatalf("binding invalid: %v", err)
	}

	otherBuild := snapshot
	otherBuild.BuildTags = []string{"other"}
	otherTarget := scope.Target
	otherTarget.BuildTags = []string{"other"}
	otherBuild.Target = &otherTarget
	otherScope := scope
	otherScope.Target = otherTarget
	otherBinding, err := BindReleasePackageScope(root, otherBuild, otherScope)
	if err != nil {
		t.Fatal(err)
	}
	if otherBinding.ScopeHash == binding.ScopeHash {
		t.Fatal("build tags did not change the scope hash")
	}
	if err := otherBinding.Validate(); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(root, "cmd", "other"), 0o755); err != nil {
		t.Fatal(err)
	}
	otherEntryScope := scope
	otherEntryScope.Entrypoint = "./cmd/other"
	otherEntry, err := BindReleasePackageScope(root, snapshot, otherEntryScope)
	if err != nil {
		t.Fatal(err)
	}
	if otherEntry.ScopeHash == binding.ScopeHash {
		t.Fatal("entrypoint did not change the scope hash")
	}

	recipeChanged := scope
	recipeChanged.RecipeRef = ".goreleaser-alt.yml#builds/0"
	altRecipe := []byte("version: 2\nbuilds:\n  - id: headscale\n    main: ./cmd/app\n    flags: [other]\n")
	if err := os.WriteFile(filepath.Join(root, ".goreleaser-alt.yml"), altRecipe, 0o644); err != nil {
		t.Fatal(err)
	}
	altSum := sha256.Sum256(altRecipe)
	recipeChanged.RecipeSHA256 = hex.EncodeToString(altSum[:])
	recipeBinding, err := BindReleasePackageScope(root, snapshot, recipeChanged)
	if err != nil {
		t.Fatal(err)
	}
	if recipeBinding.ScopeHash == binding.ScopeHash {
		t.Fatal("recipe digest did not change the scope hash")
	}
	compilerChanged := snapshot
	compilerChanged.GoVersion = "go version go1.25.0 linux/amd64"
	compilerBinding, err := BindReleasePackageScope(root, compilerChanged, scope)
	if err != nil {
		t.Fatal(err)
	}
	if compilerBinding.ScopeHash == binding.ScopeHash {
		t.Fatal("compiler identity did not change the scope hash")
	}

	vendored := snapshot
	vendored.VendorMode = true
	if _, err := BindReleasePackageScope(root, vendored, scope); err == nil {
		t.Fatal("vendor-mode snapshot admitted a -mod=readonly recipe")
	}
	workspace := snapshot
	workspace.GoWorkFile = "go.work"
	if _, err := BindReleasePackageScope(root, workspace, scope); err == nil {
		t.Fatal("workspace mode admitted")
	}
	noCompiler := snapshot
	noCompiler.GoVersion = ""
	if _, err := BindReleasePackageScope(root, noCompiler, scope); err == nil {
		t.Fatal("missing compiler identity admitted")
	}
	foreign := snapshot
	foreign.GOOS = "darwin"
	if _, err := BindReleasePackageScope(root, foreign, scope); err == nil {
		t.Fatal("foreign platform admitted")
	}
	if _, err := BindReleasePackageScope(root, snapshot, ReleasePackageScope{}); err == nil {
		t.Fatal("empty scope admitted")
	}
}

func TestEntrypointListArgsAndCaching(t *testing.T) {
	_, snapshot, _, _ := releaseFixture(t)
	args, err := EntrypointListArgs(snapshot, releaseFixtureEntry)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"list", "-deps", "-json", "-mod=readonly", "-tags", "ts2019", "./cmd/app"}
	if !sameArgv(args, want) {
		t.Fatalf("args = %v, want %v", args, want)
	}
	if _, err := EntrypointListArgs(snapshot, "./..."); err == nil {
		t.Fatal("wildcard argv accepted")
	}
	env := strings.Join(append(buildToolEnv(snapshot, []string{"PATH=/toolchain/bin"}), releasePlatformEnv(snapshot)...), "\n")
	for _, want := range []string{"PATH=/toolchain/bin", "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off", "GOAMD64=v1"} {
		if !strings.Contains(env, want) {
			t.Fatalf("entrypoint environment lacks %q:\n%s", want, env)
		}
	}

	tool := &entrypointFake{raw: []byte(`{"ImportPath":"example.com/release/cmd/app","Name":"main"}`)}
	cached := CachingTool(tool)
	et, ok := cached.(EntrypointGoTool)
	if !ok {
		t.Fatal("caching tool does not expose entrypoint listings")
	}
	ctx := context.Background()
	for range 2 {
		if _, err := et.ListEntrypointPackages(ctx, "/repo", snapshot, releaseFixtureEntry); err != nil {
			t.Fatal(err)
		}
	}
	if len(tool.entryCalls) != 1 {
		t.Fatalf("same context+entrypoint ran %d times, want 1", len(tool.entryCalls))
	}
	if _, err := et.ListEntrypointPackages(ctx, "/repo", snapshot, "./cmd/other"); err != nil {
		t.Fatal(err)
	}
	if len(tool.entryCalls) != 2 {
		t.Fatalf("different entrypoint was not a distinct cache key: %v", tool.entryCalls)
	}
	other := snapshot
	other.GOARCH = "arm64"
	if _, err := et.ListEntrypointPackages(ctx, "/repo", other, releaseFixtureEntry); err == nil {
		t.Fatal("cached entrypoint crossed a build context")
	}
}

type entrypointFake struct {
	raw        []byte
	err        error
	entryCalls []string
}

func (f *entrypointFake) ListModules(context.Context, string, domain.ProductSnapshot) ([]byte, string, error) {
	return nil, "", nil
}
func (f *entrypointFake) ListPackages(ctx context.Context, dir string, b domain.ProductSnapshot) ([]byte, error) {
	return f.ListPackagesScope(ctx, dir, b, true)
}
func (f *entrypointFake) ListPackagesScope(context.Context, string, domain.ProductSnapshot, bool) ([]byte, error) {
	return f.raw, f.err
}
func (f *entrypointFake) ListEntrypointPackages(_ context.Context, _ string, _ domain.ProductSnapshot, entrypoint string) ([]byte, error) {
	f.entryCalls = append(f.entryCalls, entrypoint)
	return f.raw, f.err
}

func TestEntrypointInventoryAdmission(t *testing.T) {
	_, snapshot, _, binding := releaseFixture(t)
	root := `{"ImportPath":"` + releaseFixtureRoot + `","Name":"main","Imports":["golang.org/x/net/html"],"Deps":["golang.org/x/net/html"]}`
	html := `{"ImportPath":"golang.org/x/net/html","Name":"html","DepOnly":true,"Module":{"Path":"golang.org/x/net"}}`
	complete := []byte(root + "\n" + html + "\n")
	d := RecordEntrypointPackageInventory(complete, nil, snapshot, binding)
	inv, err := d.AdmitEntrypoint(binding)
	if err != nil {
		t.Fatalf("complete closure rejected: %v", err)
	}
	if !inv.Paths["golang.org/x/net/html"] {
		t.Fatal("transitive import missing from admitted closure")
	}
	if d.Entrypoint != releaseFixtureEntry || d.RootImportPath != releaseFixtureRoot ||
		d.ReleaseScopeHash != binding.ScopeHash || !sameArgv(d.Argv, binding.Argv) {
		t.Fatalf("measurement binding lost: %+v", d)
	}

	rootOnly := `{"ImportPath":"` + releaseFixtureRoot + `","Name":"main"}`
	absent := RecordEntrypointPackageInventory([]byte(rootOnly+"\n"), nil, snapshot, binding)
	absentInv, err := absent.AdmitEntrypoint(binding)
	if err != nil {
		t.Fatalf("valid root-only closure rejected: %v", err)
	}
	if absentInv.Paths["golang.org/x/net/html"] {
		t.Fatal("absent package reported present")
	}

	indirectRoot := `{"ImportPath":"` + releaseFixtureRoot + `","Name":"main","Imports":["example.com/lib"],"Deps":["example.com/lib","golang.org/x/net/html"]}`
	indirect := []byte(indirectRoot + "\n" + `{"ImportPath":"example.com/lib","Name":"lib","DepOnly":true,"Imports":["golang.org/x/net/html"],"Deps":["golang.org/x/net/html"]}` + "\n" + html + "\n")
	indirectInv, err := RecordEntrypointPackageInventory(indirect, nil, snapshot, binding).AdmitEntrypoint(binding)
	if err != nil {
		t.Fatalf("indirect closure rejected: %v", err)
	}
	if !indirectInv.Paths["golang.org/x/net/html"] {
		t.Fatal("indirect import missing from admitted closure")
	}

	failedPrefix := RecordEntrypointPackageInventory([]byte(root+"\n"+html+"\n"), errors.New("exit status 1"), snapshot, binding)
	if _, err := failedPrefix.AdmitEntrypoint(binding); err == nil {
		t.Fatal("failed command admitted a closed negative")
	}
	witness, err := failedPrefix.AdmitEntrypointWitness(binding)
	if err != nil || !witness.Paths["golang.org/x/net/html"] {
		t.Fatalf("failed command lost its witnessed import: %v %v", err, witness.Paths)
	}

	malformed := RecordEntrypointPackageInventory([]byte(root+"\n"+`{"ImportPath":`), nil, snapshot, binding)
	if _, err := malformed.AdmitEntrypoint(binding); err == nil {
		t.Fatal("malformed suffix admitted")
	}
	missingEdge := RecordEntrypointPackageInventory([]byte(`{"ImportPath":"`+releaseFixtureRoot+`","Name":"main","Imports":["missing/pkg"],"Deps":["missing/pkg"]}`), nil, snapshot, binding)
	if _, err := missingEdge.AdmitEntrypoint(binding); err == nil {
		t.Fatal("dangling edge admitted")
	}
	otherRoot := RecordEntrypointPackageInventory([]byte(`{"ImportPath":"example.com/release/cmd/other","Name":"main"}`), nil, snapshot, binding)
	if _, err := otherRoot.AdmitEntrypoint(binding); err == nil {
		t.Fatal("wrong root admitted")
	}
	testVariant := RecordEntrypointPackageInventory([]byte(root+"\n"+`{"ImportPath":"golang.org/x/net/html","Name":"html","ForTest":"golang.org/x/net/html"}`), nil, snapshot, binding)
	if _, err := testVariant.AdmitEntrypoint(binding); err == nil {
		t.Fatal("test variant admitted")
	}
	twoRoots := RecordEntrypointPackageInventory([]byte(root+"\n"+`{"ImportPath":"example.com/release/cmd/other","Name":"main"}`), nil, snapshot, binding)
	if _, err := twoRoots.AdmitEntrypoint(binding); err == nil {
		t.Fatal("multiple main roots admitted")
	}

	mutated := d
	mutated.RawSHA256 = strings.Repeat("0", 64)
	mutated.RawReference = "sha256:" + mutated.RawSHA256
	mutated.Run.RawSHA256 = mutated.RawSHA256
	if _, err := mutated.AdmitEntrypoint(binding); err == nil {
		t.Fatal("mutated digest admitted")
	}
	wrongArgv := d
	wrongArgv.Argv = []string{"list", "-deps", "-test", "-json", releaseFixtureEntry}
	if _, err := wrongArgv.AdmitEntrypoint(binding); err == nil {
		t.Fatal("wrong argv admitted")
	}
	wrongEntry := d
	wrongEntry.Entrypoint = "./cmd/other"
	if _, err := wrongEntry.AdmitEntrypoint(binding); err == nil {
		t.Fatal("wrong entrypoint admitted")
	}
	otherBuild := snapshot
	otherBuild.GoVersion = "go version go1.25.0 linux/amd64"
	otherBinding, err := BindReleasePackageScope(otherBuild.Repository, otherBuild, binding.Scope)
	if err == nil {
		if _, err := d.AdmitEntrypoint(otherBinding); err == nil {
			t.Fatal("foreign compiler admitted")
		}
	}
}

func TestBindReleasePackageScopeRejectsRecipeDrift(t *testing.T) {
	root, snapshot, scope, _ := releaseFixture(t)
	if err := os.WriteFile(filepath.Join(root, ".goreleaser.yml"), []byte("version: 2\nbuilds: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := BindReleasePackageScope(root, snapshot, scope); err == nil {
		t.Fatal("drifted recipe bytes were admitted under the frozen digest")
	}
	missing := scope
	missing.RecipeRef = ".goreleaser-missing.yml#builds[0]"
	if _, err := BindReleasePackageScope(root, snapshot, missing); err == nil {
		t.Fatal("missing recipe file was admitted")
	}
}

func TestBindReleasePackageScopeNestedModule(t *testing.T) {
	root, snapshot, scope, _ := releaseFixture(t)
	scope.ModuleRoot = "services/app"
	moduleDir := filepath.Join(root, filepath.FromSlash(scope.ModuleRoot))
	if err := os.MkdirAll(filepath.Join(moduleDir, "cmd", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "go.mod"), []byte("module example.test/app\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	binding, err := BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatal(err)
	}
	if binding.PackageDir != "services/app/cmd/app" || binding.RootImportPath != "example.test/app/cmd/app" {
		t.Fatalf("wrong nested scope: package dir=%q, import path=%q", binding.PackageDir, binding.RootImportPath)
	}
	measurement := RecordEntrypointPackageInventory([]byte(`{"ImportPath":"example.test/app/cmd/app","Name":"main"}`), nil, snapshot, binding)
	if _, err := measurement.AdmitEntrypoint(binding); err != nil {
		t.Fatalf("complete inventory for the nested module: %v", err)
	}
}

func TestLiteralDotReleaseEntrypoint(t *testing.T) {
	if err := ValidateReleaseEntrypoint("."); err != nil {
		t.Fatalf("literal dot entrypoint refused: %v", err)
	}
	for _, bad := range []string{"./.", "./", ".//", "././", "../.", "./..", "..", "./cmd/."} {
		if err := ValidateReleaseEntrypoint(bad); err == nil {
			t.Fatalf("noncanonical entrypoint %q admitted", bad)
		}
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/root\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipe := []byte("version: 2\nbuilds:\n  - id: root\n    main: .\n")
	if err := os.WriteFile(filepath.Join(root, ".goreleaser.yml"), recipe, 0o644); err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256(recipe)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"},
		CGOEnabled: false, Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "abc123", ContentHash: "content-hash",
		GoVersion: "go version go1.26.1 linux/amd64", GoModDirective: "1.23.1",
		GOOS: target.GOOS, GOARCH: target.GOARCH, BuildTags: target.BuildTags,
		CGOEnabled: target.CGOEnabled, Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "root",
		ModuleRoot: ".", Entrypoint: ".",
	}
	binding, err := BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind repo-root scope: %v", err)
	}
	if binding.Scope.Entrypoint != "." || binding.PackageDir != "." || binding.RootImportPath != "example.com/root" {
		t.Fatalf("repo-root binding identity = scope %+v, package dir %q, root import %q", binding.Scope, binding.PackageDir, binding.RootImportPath)
	}
	if got := binding.Argv[len(binding.Argv)-1]; got != "." {
		t.Fatalf("binding argv entrypoint = %q, want .: %v", got, binding.Argv)
	}
	if err := binding.Validate(); err != nil {
		t.Fatalf("repo-root binding invalid: %v", err)
	}
	args, err := EntrypointListArgs(snapshot, ".")
	if err != nil {
		t.Fatal(err)
	}
	wantArgs := []string{"list", "-deps", "-json", "-mod=readonly", "-tags", "ts2019", "."}
	if !sameArgv(args, wantArgs) {
		t.Fatalf("literal dot argv = %v, want %v", args, wantArgs)
	}

	measurement := RecordEntrypointPackageInventory([]byte(`{"ImportPath":"example.com/root","Name":"main"}`), nil, snapshot, binding)
	if _, err := measurement.AdmitEntrypoint(binding); err != nil {
		t.Fatalf("repo-root main admission: %v", err)
	}

	noncanonical := scope
	noncanonical.Entrypoint = "./."
	if _, err := BindReleasePackageScope(root, snapshot, noncanonical); err == nil {
		t.Fatal("./. binding admitted")
	}

	// A literal dot names the module root of the selected module, so the same
	// rule keeps a nested module's exact package dir and import path.
	nested := scope
	nested.ModuleRoot = "sub"
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "go.mod"), []byte("module example.com/sub\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "lib.go"), []byte("package sub\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nestedBinding, err := BindReleasePackageScope(root, snapshot, nested)
	if err != nil {
		t.Fatalf("bind nested module root scope: %v", err)
	}
	if nestedBinding.PackageDir != "sub" || nestedBinding.RootImportPath != "example.com/sub" {
		t.Fatalf("nested literal dot scope = package dir %q, root import %q", nestedBinding.PackageDir, nestedBinding.RootImportPath)
	}
}

func TestReleaseScopeHashStableForEmptyKind(t *testing.T) {
	const want = "16916b215f230315a3c22bef9088c077fef0cd2d1214b486489bb785db3df8ea"
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"},
		CGOEnabled: false, Source: domain.ProductTargetSourceOperatorDeclared,
		Scope: domain.ProductTargetScopeOperator,
	}
	binding := ReleasePackageScopeBinding{
		Scope: ReleasePackageScope{
			Target: target, RecipeRef: ".goreleaser.yml#builds[id=headscale]",
			RecipeSHA256:  "9c252b5e2eb0d84feaf00d0912c207c2a0c8b0a8613210389b575d2d92612249",
			RecipeBuildID: "headscale", ModuleRoot: ".", Entrypoint: "./cmd/headscale",
		},
		ModulePath:     "github.com/juanfont/headscale",
		RootImportPath: "github.com/juanfont/headscale/cmd/headscale",
		PackageDir:     "cmd/headscale", ModuleMode: "-mod=readonly",
		WorkspaceMode: domain.GoWorkOff, Compiler: "go version go1.23.4 linux/amd64",
		PlatformFeatures: "GOEXPERIMENT= GOAMD64=v1", Overlays: "none-admitted",
		Argv: []string{"list", "-deps", "-json", "-mod=readonly", "./cmd/headscale"},
		Build: domain.BuildContext{
			Repository: "/snapshot/headscale", Commit: "abc123",
			ContentHash: "content-hash", GOOS: "linux", GOARCH: "amd64",
			BuildTags: []string{"ts2019"}, CGOEnabled: false,
			GoVersion: "go version go1.23.4 linux/amd64", GoModDirective: "1.23.1",
			GoWorkFile: domain.GoWorkOff,
		},
	}
	if got := releaseScopeBindingHash(binding); got != want {
		t.Fatalf("release binding hash changed for the empty kind: got %s, want %s", got, want)
	}
	if err := binding.Scope.Validate(); err != nil {
		t.Fatalf("release scope with the empty kind no longer validates: %v", err)
	}
	raw, err := json.Marshal(binding.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"kind"`) {
		t.Fatalf("empty-kind scope serializes a kind field: %s", raw)
	}
	var historical ReleasePackageScope
	if err := json.Unmarshal(raw, &historical); err != nil {
		t.Fatal(err)
	}
	if historical.Kind != ReleaseScopeKindReleasePackage {
		t.Fatalf("historical scope decoded to kind %q, want release", historical.Kind)
	}
}

const (
	libraryFixtureModule = "example.com/library"
	libraryFixtureEntry  = "./middleware"
	libraryFixtureRoot   = "example.com/library/middleware"
)

func libraryFixture(t *testing.T) (string, domain.ProductSnapshot, ReleasePackageScope, ReleasePackageScopeBinding) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module "+libraryFixtureModule+"\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "middleware"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "middleware", "middleware.go"), []byte("package middleware\n\nfunc Guard() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".goreleaser.yml"), []byte("version: 2\nbuilds:\n  - id: library\n    main: ./middleware\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "abc123", ContentHash: "content-hash",
		GoVersion: "go version go1.26.1 linux/amd64", GoModDirective: "1.23.1",
		GOOS: target.GOOS, GOARCH: target.GOARCH, CGOEnabled: target.CGOEnabled,
		Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := ReleasePackageScope{
		Target: target, Kind: ReleaseScopeKindLibraryRoot,
		ModuleRoot: ".", Entrypoint: libraryFixtureEntry,
	}
	binding, err := BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind library scope: %v", err)
	}
	return root, snapshot, scope, binding
}

func TestLibraryRootScopeAdmission(t *testing.T) {
	root, snapshot, scope, binding := libraryFixture(t)
	if binding.Scope.Kind != ReleaseScopeKindLibraryRoot || !binding.Scope.IsLibraryRoot() {
		t.Fatalf("binding lost the library kind: %+v", binding.Scope)
	}
	if binding.RootImportPath != libraryFixtureRoot || binding.PackageDir != "middleware" {
		t.Fatalf("library binding identity = package dir %q, root import %q", binding.PackageDir, binding.RootImportPath)
	}
	if err := binding.Validate(); err != nil {
		t.Fatalf("library binding invalid: %v", err)
	}

	unknown := scope
	unknown.Kind = ReleaseScopeKind("api-root")
	if err := unknown.Validate(); err == nil {
		t.Fatal("unknown scope kind admitted")
	}
	for name, mutate := range map[string]func(*ReleasePackageScope){
		"recipe ref":   func(s *ReleasePackageScope) { s.RecipeRef = ".goreleaser.yml#builds/0" },
		"recipe sha":   func(s *ReleasePackageScope) { s.RecipeSHA256 = strings.Repeat("a", 64) },
		"recipe build": func(s *ReleasePackageScope) { s.RecipeBuildID = "library" },
		"recipe all": func(s *ReleasePackageScope) {
			s.RecipeRef, s.RecipeSHA256, s.RecipeBuildID = ".goreleaser.yml", strings.Repeat("a", 64), "library"
		},
	} {
		next := scope
		mutate(&next)
		if err := next.Validate(); err == nil {
			t.Fatalf("library scope with %s admitted release recipe identity", name)
		}
	}

	recipe, err := os.ReadFile(filepath.Join(root, ".goreleaser.yml"))
	if err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256(recipe)
	releaseScope := scope
	releaseScope.Kind = ReleaseScopeKindReleasePackage
	releaseScope.RecipeRef = ".goreleaser.yml#builds/0"
	releaseScope.RecipeSHA256 = hex.EncodeToString(recipeSum[:])
	releaseScope.RecipeBuildID = "library"
	releaseBinding, err := BindReleasePackageScope(root, snapshot, releaseScope)
	if err != nil {
		t.Fatalf("bind release control: %v", err)
	}

	stream := []byte(`{"ImportPath":"` + libraryFixtureRoot + `","Name":"middleware"}` + "\n")
	libraryMeasurement := RecordEntrypointPackageInventory(stream, nil, snapshot, binding)
	if _, err := libraryMeasurement.AdmitLibraryRoot(binding); err != nil {
		t.Fatalf("non-main library root refused: %v", err)
	}
	if _, err := libraryMeasurement.AdmitScope(binding); err != nil {
		t.Fatalf("library scope dispatch refused: %v", err)
	}
	if _, err := libraryMeasurement.AdmitEntrypoint(binding); err == nil {
		t.Fatal("release admission accepted a library-kind binding")
	}

	releaseMeasurement := RecordEntrypointPackageInventory(stream, nil, snapshot, releaseBinding)
	if _, err := releaseMeasurement.AdmitEntrypoint(releaseBinding); err == nil || !strings.Contains(err.Error(), "not a main package") {
		t.Fatalf("release main gate did not refuse the library package: %v", err)
	}
	if _, err := releaseMeasurement.AdmitLibraryRoot(releaseBinding); err == nil {
		t.Fatal("library admission accepted a release-kind binding")
	}

	twoRootStream := string(stream) + `{"ImportPath":"example.com/library/other","Name":"other"}` + "\n"
	twoRoots := RecordEntrypointPackageInventory([]byte(twoRootStream), nil, snapshot, binding)
	if _, err := twoRoots.AdmitLibraryRoot(binding); err == nil {
		t.Fatal("library admission accepted two product roots")
	}
	testVariant := RecordEntrypointPackageInventory([]byte(`{"ImportPath":"`+libraryFixtureRoot+`","Name":"middleware","ForTest":"`+libraryFixtureRoot+`"}`), nil, snapshot, binding)
	if _, err := testVariant.AdmitLibraryRoot(binding); err == nil {
		t.Fatal("library admission accepted a test variant")
	}
	failed := RecordEntrypointPackageInventory(stream, errors.New("exit status 1"), snapshot, binding)
	if _, err := failed.AdmitLibraryRoot(binding); err == nil {
		t.Fatal("failed listing grounded a library root")
	}
}
