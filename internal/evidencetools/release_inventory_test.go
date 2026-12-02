package evidencetools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/productb/vulnerability"
)

func releaseInventorySession(t *testing.T, raw []byte, runErr error, withScope bool) (*Session, *releaseInventoryFake) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/release\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "cmd", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cmd", "app", "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipe := []byte("version: 2\nbuilds:\n  - id: release\n    main: ./cmd/app\n")
	if err := os.WriteFile(filepath.Join(root, ".goreleaser.yml"), recipe, 0o644); err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256(recipe)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"}, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	vuln := &domain.Vulnerability{
		ID: "GHSA-test",
		AffectedPackages: []domain.AffectedPackage{
			{Path: "golang.org/x/net/html"},
		},
	}
	fake := &releaseInventoryFake{raw: raw, err: runErr}
	cfg := SessionConfig{
		CVEID:        "GHSA-test",
		SnapshotRoot: root,
		ExternalSHA:  "release-fixture",
		GOOS:         target.GOOS,
		GOARCH:       target.GOARCH,
		BuildTags:    target.BuildTags,
		CGOEnabled:   target.CGOEnabled,
		Target:       &target,
		VulnSource:   vulnerability.StaticSource{Vulns: map[string]*domain.Vulnerability{"GHSA-test": vuln}},
		Audit:        NopAudit{},
		GoTool:       fake,
	}
	if withScope {
		cfg.ReleaseScope = &affected.ReleasePackageScope{
			Target: target, RecipeRef: ".goreleaser.yml#builds/0",
			RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "release",
			ModuleRoot: ".", Entrypoint: "./cmd/app",
		}
	}
	s, err := NewSession(cfg)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return s, fake
}

type releaseInventoryFake struct {
	raw []byte
	err error
}

func (f *releaseInventoryFake) ListModules(context.Context, string, domain.ProductSnapshot) ([]byte, string, error) {
	return nil, "", nil
}
func (f *releaseInventoryFake) ListPackages(ctx context.Context, dir string, b domain.ProductSnapshot) ([]byte, error) {
	return f.ListPackagesScope(ctx, dir, b, true)
}
func (f *releaseInventoryFake) ListPackagesScope(context.Context, string, domain.ProductSnapshot, bool) ([]byte, error) {
	return f.raw, f.err
}
func (f *releaseInventoryFake) ListEntrypointPackages(context.Context, string, domain.ProductSnapshot, string) ([]byte, error) {
	return f.raw, f.err
}

const releaseInventoryRoot = `{"ImportPath":"example.com/release/cmd/app","Name":"main","Imports":["golang.org/x/net/html"],"Deps":["golang.org/x/net/html"]}`
const releaseInventoryHTML = `{"ImportPath":"golang.org/x/net/html","Name":"html","DepOnly":true,"Module":{"Path":"golang.org/x/net"}}`

func TestReleaseEntrypointInventoryPresent(t *testing.T) {
	s, _ := releaseInventorySession(t, []byte(releaseInventoryRoot+"\n"+releaseInventoryHTML+"\n"), nil, true)
	o, err := s.releasePackageInventory(context.Background(), ReleasePackageInventoryArgs{Scope: PackageInventoryScopeReleaseEntrypoint})
	if err != nil {
		t.Fatal(err)
	}
	if o.ToolStatus != StatusOK || o.Completeness != CompletenessComplete {
		t.Fatalf("observation = %+v", o)
	}
	data := o.Data.(releaseEntrypointInventoryData)
	if data.Scope != PackageInventoryScopeReleaseEntrypoint || data.ScopeHash == "" ||
		data.RootImportPath != "example.com/release/cmd/app" {
		t.Fatalf("scope summary = %+v", data)
	}
	if !data.ClosureComplete || data.InventoryRef != "sha256:"+data.Inventory.RawSHA256 {
		t.Fatalf("closure binding = %+v", data)
	}
	if len(data.AffectedPackages) != 1 || data.AffectedPackages[0].ImportPath != "golang.org/x/net/html" ||
		data.AffectedPackages[0].Status != "present" {
		t.Fatalf("affected statuses = %+v", data.AffectedPackages)
	}
	if _, err := data.Inventory.AdmitEntrypoint(data.Binding); err != nil {
		t.Fatalf("payload does not replay: %v", err)
	}
	if o.ScopeDetails == nil || o.ScopeDetails.InventoryRef == "" || o.ScopeDetails.BuildContext == nil ||
		o.ScopeDetails.BuildContext.EffectiveBuild == nil {
		t.Fatalf("scope details = %+v", o.ScopeDetails)
	}
	if !containsLimited(o.Limitations, "recipe-based analysis") || !containsLimited(o.Limitations, "static Go import closure only") {
		t.Fatalf("limitations = %v", o.Limitations)
	}
}

func TestReleaseEntrypointInventoryAbsentAndIncomplete(t *testing.T) {
	completeAbsent := `{"ImportPath":"example.com/release/cmd/app","Name":"main"}`
	s, _ := releaseInventorySession(t, []byte(completeAbsent+"\n"), nil, true)
	o, err := s.releasePackageInventory(context.Background(), ReleasePackageInventoryArgs{Scope: PackageInventoryScopeReleaseEntrypoint})
	if err != nil {
		t.Fatal(err)
	}
	data := o.Data.(releaseEntrypointInventoryData)
	if o.Completeness != CompletenessComplete || data.AffectedPackages[0].Status != "absent" {
		t.Fatalf("complete absence = %+v status=%+v", o, data.AffectedPackages)
	}

	s, _ = releaseInventorySession(t, []byte(releaseInventoryRoot+"\n"+`{"ImportPath":`), nil, true)
	o, err = s.releasePackageInventory(context.Background(), ReleasePackageInventoryArgs{Scope: PackageInventoryScopeReleaseEntrypoint})
	if err != nil {
		t.Fatal(err)
	}
	data = o.Data.(releaseEntrypointInventoryData)
	if data.ClosureComplete || data.AffectedPackages[0].Status != "unknown" || o.Completeness == CompletenessComplete {
		t.Fatalf("malformed closure read as absence: %+v %+v", o, data.AffectedPackages)
	}

	s, _ = releaseInventorySession(t, []byte(releaseInventoryRoot+"\n"), os.ErrDeadlineExceeded, true)
	o, err = s.releasePackageInventory(context.Background(), ReleasePackageInventoryArgs{Scope: PackageInventoryScopeReleaseEntrypoint})
	if err != nil {
		t.Fatal(err)
	}
	data = o.Data.(releaseEntrypointInventoryData)
	if data.ClosureComplete || data.AffectedPackages[0].Status != "unknown" {
		t.Fatalf("failed command read as absence: %+v", data.AffectedPackages)
	}
}

func TestReleaseEntrypointInventoryRequiresPreparedScope(t *testing.T) {
	s, _ := releaseInventorySession(t, []byte(releaseInventoryRoot+"\n"), nil, false)
	o, err := s.releasePackageInventory(context.Background(), ReleasePackageInventoryArgs{Scope: PackageInventoryScopeReleaseEntrypoint})
	if err != nil {
		t.Fatal(err)
	}
	if o.ToolStatus != StatusUnsupported {
		t.Fatalf("missing scope = %+v", o)
	}
	s, _ = releaseInventorySession(t, []byte(releaseInventoryRoot+"\n"), nil, true)
	o, err = s.releasePackageInventory(context.Background(), ReleasePackageInventoryArgs{Scope: "caller_supplied_pattern"})
	if err != nil {
		t.Fatal(err)
	}
	if o.ToolStatus != StatusError || o.Completeness == CompletenessComplete {
		t.Fatalf("unknown scope = %+v", o)
	}
}

func containsLimited(values []string, want string) bool {
	for _, value := range values {
		if strings.Contains(value, want) {
			return true
		}
	}
	return false
}

func TestLibraryRootInventoryAdmitsAPIRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/release\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lib", "lib.go"), []byte("package lib\n\nfunc Read() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	raw := []byte(`{"ImportPath":"example.com/release/lib","Name":"lib","Imports":["golang.org/x/net/html"],"Deps":["golang.org/x/net/html"]}` + "\n" +
		`{"ImportPath":"golang.org/x/net/html","Name":"html","DepOnly":true,"Module":{"Path":"golang.org/x/net"}}` + "\n")
	vuln := &domain.Vulnerability{ID: "GHSA-library", AffectedPackages: []domain.AffectedPackage{{Path: "example.com/release/lib"}}}
	fake := &releaseInventoryFake{raw: raw}
	s, err := NewSession(SessionConfig{
		CVEID: "GHSA-library", SnapshotRoot: root, ExternalSHA: "library-fixture",
		GOOS: target.GOOS, GOARCH: target.GOARCH, CGOEnabled: target.CGOEnabled, Target: &target,
		VulnSource: vulnerability.StaticSource{Vulns: map[string]*domain.Vulnerability{"GHSA-library": vuln}},
		Audit:      NopAudit{}, GoTool: fake,
		ReleaseScope: &affected.ReleasePackageScope{
			Kind: affected.ReleaseScopeKindLibraryRoot, Target: target,
			ModuleRoot: ".", Entrypoint: "./lib",
		},
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	o, err := s.releasePackageInventory(context.Background(), ReleasePackageInventoryArgs{Scope: PackageInventoryScopeReleaseEntrypoint})
	if err != nil {
		t.Fatal(err)
	}
	if o.ToolStatus != StatusOK || o.Completeness != CompletenessComplete {
		t.Fatalf("library observation = %+v", o)
	}
	data := o.Data.(releaseEntrypointInventoryData)
	if !data.ClosureComplete || data.RootImportPath != "example.com/release/lib" {
		t.Fatalf("library closure = %+v", data)
	}
	if _, err := data.Inventory.AdmitScope(data.Binding); err != nil {
		t.Fatalf("library payload does not replay: %v", err)
	}
	if _, err := data.Inventory.AdmitEntrypoint(data.Binding); err == nil {
		t.Fatal("release admission accepted a library-root payload")
	}
}

func TestPackageInventoryContractScopedByReleaseBinding(t *testing.T) {
	scoped, _ := releaseInventorySession(t, nil, nil, true)
	spec, ok := scoped.CheckCatalog().Lookup("package-inventory")
	if !ok {
		t.Fatal("scoped catalog has no package-inventory")
	}
	if !strings.Contains(spec.Description, "release_entrypoint") || strings.Contains(string(spec.ArgumentSchema), "with_tests") {
		t.Fatalf("scoped contract = %s", spec.Description)
	}

	unscoped, _ := releaseInventorySession(t, nil, nil, false)
	spec, ok = unscoped.CheckCatalog().Lookup("package-inventory")
	if !ok {
		t.Fatal("unscoped catalog has no package-inventory")
	}
	if strings.Contains(spec.Description, "release_entrypoint") || !strings.Contains(string(spec.ArgumentSchema), "with_tests") {
		t.Fatalf("legacy contract leaked release scope: %s", spec.Description)
	}
}
