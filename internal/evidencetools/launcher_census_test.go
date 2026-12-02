package evidencetools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/vulnerability"
)

const (
	launcherTestPackage = "example.test/launcher/service"
	launcherTestEntry   = "./cmd/selected"
	launcherTestGoMod   = "module example.test/launcher\n\ngo 1.23\n"
	launcherTestVulnID  = "GO-TEST-LAUNCHER"
)

// launcherCensusCountingGoTool counts the actual release-entrypoint go list
// invocations. NewSession wraps this tool in the attempt cache, so a second
// producer pass that reused the cache would still hide the subprocess; the
// receipt also reuses the identical cached measurement directly, which this
// counter makes observable for the one admitted call.
type launcherCensusCountingGoTool struct {
	inner affected.GoTool

	mu                 sync.Mutex
	entrypointListings int
}

func (t *launcherCensusCountingGoTool) ListModules(ctx context.Context, dir string, build domain.ProductSnapshot) ([]byte, string, error) {
	return t.inner.ListModules(ctx, dir, build)
}

func (t *launcherCensusCountingGoTool) ListPackages(ctx context.Context, dir string, build domain.ProductSnapshot) ([]byte, error) {
	return t.inner.ListPackages(ctx, dir, build)
}

func (t *launcherCensusCountingGoTool) ListPackagesScope(ctx context.Context, dir string, build domain.ProductSnapshot, withTests bool) ([]byte, error) {
	return t.inner.ListPackagesScope(ctx, dir, build, withTests)
}

func (t *launcherCensusCountingGoTool) ListEntrypointPackages(ctx context.Context, dir string, build domain.ProductSnapshot, entrypoint string) ([]byte, error) {
	t.mu.Lock()
	t.entrypointListings++
	t.mu.Unlock()
	return t.inner.(affected.EntrypointGoTool).ListEntrypointPackages(ctx, dir, build, entrypoint)
}

func (t *launcherCensusCountingGoTool) ListEntrypointModules(ctx context.Context, dir string, build domain.ProductSnapshot, binding affected.ReleasePackageScopeBinding) ([]byte, error) {
	return t.inner.(affected.EntrypointModuleTool).ListEntrypointModules(ctx, dir, build, binding)
}

func (t *launcherCensusCountingGoTool) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.entrypointListings
}

type launcherCensusTestFixture struct {
	session   *Session
	root      string
	scope     affected.ReleasePackageScope
	binding   affected.ReleasePackageScopeBinding
	catalogue []goanalysis.LauncherSymbol
	pin       *PreparedLauncherCensus
	args      RootedLauncherCensusArgs
	goTool    *launcherCensusCountingGoTool
}

func launcherCensusFiles(mainBody string) map[string]string {
	return map[string]string{
		"service/service.go": `package service

func Serve() {}
func ServeOn(mode string) { _ = mode }
func Ping() {}
func Unknown() bool { return true }
`,
		"cmd/selected/main.go": "package main\n\nimport \"example.test/launcher/service\"\n\n" + mainBody,
		"cmd/other/main.go":    "package main\n\nfunc main() {}\n",
	}
}

func launcherCensusServeCatalogue() []goanalysis.LauncherSymbol {
	return []goanalysis.LauncherSymbol{
		{Package: launcherTestPackage, Member: "Serve"},
		{Package: launcherTestPackage, Member: "ServeOn"},
	}
}

func launcherCensusWriteFile(t *testing.T, root, rel, content string) {
	t.Helper()
	name := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newLauncherCensusTestFixture(t *testing.T, files map[string]string, catalogue []goanalysis.LauncherSymbol) *launcherCensusTestFixture {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		launcherCensusWriteFile(t, root, rel, content)
	}
	launcherCensusWriteFile(t, root, "go.mod", launcherTestGoMod)
	recipe := []byte("version: 2\nbuilds:\n  - id: launcher\n    main: ./cmd/selected\n")
	launcherCensusWriteFile(t, root, ".goreleaser.yml", string(recipe))
	recipeSum := sha256.Sum256(recipe)
	target := domain.ProductTarget{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "launcher",
		ModuleRoot: ".", Entrypoint: launcherTestEntry,
	}
	vuln := &domain.Vulnerability{
		ID: launcherTestVulnID,
		AffectedPackages: []domain.AffectedPackage{
			{Path: launcherTestPackage},
		},
	}
	goTool := &launcherCensusCountingGoTool{
		inner: affected.ExecGoTool{Env: []string{"GOFLAGS=", "GOTOOLCHAIN=local"}},
	}
	cfg := SessionConfig{
		CVEID:                  launcherTestVulnID,
		SnapshotRoot:           root,
		ExternalSHA:            "launcher-census-fixture",
		GOOS:                   target.GOOS,
		GOARCH:                 target.GOARCH,
		CGOEnabled:             target.CGOEnabled,
		Target:                 &target,
		ReleaseScope:           &scope,
		AllowAcquisitionCensus: true,
		Strict:                 true,
		AllowToolchain:         true,
		VulnSource: vulnerability.StaticSource{Vulns: map[string]*domain.Vulnerability{
			launcherTestVulnID: vuln,
		}},
		GoTool: goTool,
		Audit:  NopAudit{},
	}
	probe, err := NewSession(cfg)
	if err != nil {
		t.Fatalf("probe session: %v", err)
	}
	binding, err := affected.BindReleasePackageScope(root, probe.Build, scope)
	if err != nil {
		t.Fatalf("bind prepared release scope: %v", err)
	}
	authoritySHA := strings.Repeat("c", 64)
	hashes := []string{strings.Repeat("1", 64), strings.Repeat("2", 64)}
	pin := &PreparedLauncherCensus{
		Binding:           binding,
		AuthoritySHA256:   authoritySHA,
		Catalogue:         append([]goanalysis.LauncherSymbol(nil), catalogue...),
		RequirementHashes: append([]string(nil), hashes...),
	}
	cfg.LauncherCensus = pin
	session, err := NewSession(cfg)
	if err != nil {
		t.Fatalf("prepared session: %v", err)
	}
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
	if got := goTool.count(); got != 1 {
		t.Fatalf("pass-one entrypoint listings = %d, want 1", got)
	}
	return &launcherCensusTestFixture{
		session:   session,
		root:      root,
		scope:     scope,
		binding:   binding,
		catalogue: append([]goanalysis.LauncherSymbol(nil), catalogue...),
		pin:       pin,
		args: RootedLauncherCensusArgs{
			InventoryReference: inventoryData.InventoryRef,
			AuthoritySHA256:    authoritySHA,
			RequirementHashes:  append([]string(nil), hashes...),
		},
		goTool: goTool,
	}
}

func launcherCensusReceipt(t *testing.T, fixture *launcherCensusTestFixture) (*Observation, RootedLauncherCensusData) {
	t.Helper()
	obs, err := fixture.session.rootedLauncherCensus(context.Background(), fixture.args)
	if err != nil {
		t.Fatalf("rootedLauncherCensus: %v", err)
	}
	if obs.ToolStatus != StatusOK {
		t.Fatalf("launcher census observation = %+v", obs)
	}
	data, ok := obs.Data.(RootedLauncherCensusData)
	if !ok {
		t.Fatalf("launcher census data type = %T", obs.Data)
	}
	return obs, data
}

func assertLauncherCensusReplay(t *testing.T, fixture *launcherCensusTestFixture, data RootedLauncherCensusData) {
	t.Helper()
	if data.Schema != RootedLauncherCensusObservationSchema {
		t.Fatalf("receipt schema = %q", data.Schema)
	}
	if data.Census.Schema != goanalysis.LauncherCensusSchema {
		t.Fatalf("certificate schema = %q", data.Census.Schema)
	}
	if data.Binding.ScopeHash != fixture.binding.ScopeHash {
		t.Fatalf("receipt binding %s != prepared %s", data.Binding.ScopeHash, fixture.binding.ScopeHash)
	}
	if data.Request.InventoryReference != fixture.args.InventoryReference ||
		data.Request.AuthoritySHA256 != fixture.args.AuthoritySHA256 ||
		strings.Join(data.Request.RequirementHashes, ",") != strings.Join(fixture.args.RequirementHashes, ",") {
		t.Fatalf("producing request = %+v, want %+v", data.Request, fixture.args)
	}
	if len(data.Source.Packages) == 0 || len(data.Source.Manifest) == 0 {
		t.Fatalf("receipt source bundle is not replayable: %+v", data.Source)
	}
	capture, ok := fixture.session.releaseInventoryCapture(fixture.args.InventoryReference)
	if !ok {
		t.Fatal("session did not retain the actual inventory measurement")
	}
	pins := goanalysis.LauncherCensusPins{
		Binding:              fixture.binding,
		ExpectedInventoryRef: fixture.args.InventoryReference,
		Catalogue:            fixture.catalogue,
	}
	recomputed, err := goanalysis.DeriveRootedLauncherCensus(context.Background(), pins, capture.measurement, data.Source)
	if err != nil {
		t.Fatalf("offline launcher recomputation: %v", err)
	}
	canonical, err := json.Marshal(recomputed)
	if err != nil {
		t.Fatalf("canonical recomputation: %v", err)
	}
	if got := hashHex(canonical); got != data.CensusSHA256 {
		t.Fatalf("offline recomputation digest %s != receipt %s", got, data.CensusSHA256)
	}
	if recomputed.Status != data.Census.Status || recomputed.Complete != data.Census.Complete {
		t.Fatalf("offline recomputation drifted: %+v vs %+v", recomputed, data.Census)
	}
}

func TestRootedLauncherCensusSession(t *testing.T) {
	catalogue := launcherCensusServeCatalogue()
	cases := []struct {
		name         string
		body         string
		status       goanalysis.LauncherCensusStatus
		complete     bool
		completeness Completeness
	}{
		{
			name:         "complete empty",
			body:         "func main() { service.Ping() }",
			status:       goanalysis.LauncherCensusCompleteEmpty,
			complete:     true,
			completeness: CompletenessComplete,
		},
		{
			name: "all disabled",
			body: `func main() {
	enabled := false
	if enabled {
		service.Serve()
	}
}`,
			status:       goanalysis.LauncherCensusAllDisabled,
			complete:     true,
			completeness: CompletenessComplete,
		},
		{
			name:         "enabled route",
			body:         "func main() { service.Serve() }",
			status:       goanalysis.LauncherCensusEnabledRoute,
			complete:     true,
			completeness: CompletenessComplete,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newLauncherCensusTestFixture(t, launcherCensusFiles(tc.body), catalogue)
			obs, data := launcherCensusReceipt(t, fixture)
			if data.Census.Status != tc.status || data.Census.Complete != tc.complete {
				t.Fatalf("certificate = %s complete=%t (%s), want %s",
					data.Census.Status, data.Census.Complete, data.Census.Reason, tc.status)
			}
			if obs.Completeness != tc.completeness {
				t.Fatalf("observation completeness = %s, want %s", obs.Completeness, tc.completeness)
			}
			assertLauncherCensusReplay(t, fixture, data)

			spec, ok := fixture.session.CheckCatalog().Lookup(RootedLauncherCensusTool)
			if !ok || !spec.Available {
				t.Fatalf("prepared launcher check is unavailable: %+v", spec)
			}
			if spec.Permission != PermissionAcquisitionCensus {
				t.Fatalf("launcher permission = %q", spec.Permission)
			}
			if spec.Evidence != EvidenceNone {
				t.Fatalf("launcher observation class = %q, want none", spec.Evidence)
			}
			if spec.MaxCalls != 1 || spec.MaxRunCalls != 1 {
				t.Fatalf("launcher cost bound = %d/%d, want single call", spec.MaxCalls, spec.MaxRunCalls)
			}
			if PositiveEvidence(spec.Evidence, obs) {
				t.Fatal("launcher receipt was classified as positive evidence")
			}

			// The producer consumes the cached pass-one measurement; it never
			// runs a second entrypoint inventory, even across repeated calls.
			againObs, _ := launcherCensusReceipt(t, fixture)
			if PositiveEvidence(spec.Evidence, againObs) {
				t.Fatal("repeated launcher receipt was classified as positive evidence")
			}
			if got := fixture.goTool.count(); got != 1 {
				t.Fatalf("entrypoint inventory listings after census = %d, want 1", got)
			}
		})
	}

	t.Run("absent capability", func(t *testing.T) {
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles("func main() { service.Ping() }"), catalogue)
		fixture.session.AllowAcquisitionCensus = false
		if spec, _ := fixture.session.CheckCatalog().Lookup(RootedLauncherCensusTool); spec.Available {
			t.Fatalf("launcher check advertised without the acquisition capability: %+v", spec)
		}
		obs, err := fixture.session.rootedLauncherCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		if obs.ToolStatus != StatusUnsupported {
			t.Fatalf("non-acquisition session = %+v", obs)
		}
	})

	t.Run("absent prepared pin", func(t *testing.T) {
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles("func main() { service.Ping() }"), catalogue)
		fixture.session.launcherCensus = nil
		if spec, _ := fixture.session.CheckCatalog().Lookup(RootedLauncherCensusTool); spec.Available {
			t.Fatalf("launcher check advertised without a pin: %+v", spec)
		}
		obs, err := fixture.session.rootedLauncherCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		if obs.ToolStatus != StatusUnsupported {
			t.Fatalf("unprepared session = %+v", obs)
		}
	})

	t.Run("defensive pin copy", func(t *testing.T) {
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles("func main() { service.Ping() }"), catalogue)
		fixture.pin.Catalogue[0].Member = "Hijacked"
		fixture.pin.RequirementHashes[0] = strings.Repeat("9", 64)
		fixture.pin.AuthoritySHA256 = strings.Repeat("9", 64)
		obs, data := launcherCensusReceipt(t, fixture)
		if data.Census.CatalogueDigest == "" || len(data.Census.Sites) != 0 {
			t.Fatalf("mutated pin changed the receipt: status=%s sites=%+v", data.Census.Status, data.Census.Sites)
		}
		if data.Request.AuthoritySHA256 != fixture.args.AuthoritySHA256 {
			t.Fatalf("request authority changed with the caller pin: %+v", data.Request)
		}
		if obs.ToolStatus != StatusOK {
			t.Fatalf("defensive copy receipt = %+v", obs)
		}
	})

	t.Run("foreign inventory", func(t *testing.T) {
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles("func main() { service.Ping() }"), catalogue)
		args := fixture.args
		args.InventoryReference = "sha256:" + strings.Repeat("0", 64)
		obs, err := fixture.session.rootedLauncherCensus(context.Background(), args)
		if err != nil {
			t.Fatal(err)
		}
		if obs.ToolStatus != StatusError {
			t.Fatalf("foreign inventory accepted: %+v", obs)
		}
		if fixture.goTool.count() != 1 {
			t.Fatalf("foreign inventory call reran inventory: %d", fixture.goTool.count())
		}
	})

	t.Run("argument drift", func(t *testing.T) {
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles("func main() { service.Ping() }"), catalogue)
		cases := []struct {
			name string
			args RootedLauncherCensusArgs
		}{
			{
				name: "wrong authority",
				args: RootedLauncherCensusArgs{
					InventoryReference: fixture.args.InventoryReference,
					AuthoritySHA256:    strings.Repeat("d", 64),
					RequirementHashes:  append([]string(nil), fixture.args.RequirementHashes...),
				},
			},
			{
				name: "missing requirement",
				args: RootedLauncherCensusArgs{
					InventoryReference: fixture.args.InventoryReference,
					AuthoritySHA256:    fixture.args.AuthoritySHA256,
					RequirementHashes:  append([]string(nil), fixture.args.RequirementHashes[:1]...),
				},
			},
			{
				name: "extra requirement",
				args: RootedLauncherCensusArgs{
					InventoryReference: fixture.args.InventoryReference,
					AuthoritySHA256:    fixture.args.AuthoritySHA256,
					RequirementHashes:  append(append([]string(nil), fixture.args.RequirementHashes...), strings.Repeat("3", 64)),
				},
			},
			{
				name: "unsorted requirement",
				args: RootedLauncherCensusArgs{
					InventoryReference: fixture.args.InventoryReference,
					AuthoritySHA256:    fixture.args.AuthoritySHA256,
					RequirementHashes: []string{
						fixture.args.RequirementHashes[1],
						fixture.args.RequirementHashes[0],
					},
				},
			},
			{
				name: "duplicate requirement",
				args: RootedLauncherCensusArgs{
					InventoryReference: fixture.args.InventoryReference,
					AuthoritySHA256:    fixture.args.AuthoritySHA256,
					RequirementHashes: []string{
						fixture.args.RequirementHashes[0],
						fixture.args.RequirementHashes[0],
					},
				},
			},
			{
				name: "noncanonical inventory",
				args: RootedLauncherCensusArgs{
					InventoryReference: fixture.args.InventoryReference + " ",
					AuthoritySHA256:    fixture.args.AuthoritySHA256,
					RequirementHashes:  append([]string(nil), fixture.args.RequirementHashes...),
				},
			},
		}
		for _, tc := range cases {
			obs, err := fixture.session.rootedLauncherCensus(context.Background(), tc.args)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if obs.ToolStatus != StatusError || obs.Data != nil {
				t.Fatalf("%s accepted: %+v", tc.name, obs)
			}
		}
	})

	t.Run("binding drift", func(t *testing.T) {
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles("func main() { service.Ping() }"), catalogue)
		otherScope := fixture.scope
		otherScope.Entrypoint = "./cmd/other"
		otherBinding, err := affected.BindReleasePackageScope(fixture.root, fixture.session.Build, otherScope)
		if err != nil {
			t.Fatalf("bind alternate entrypoint: %v", err)
		}
		fixture.session.launcherCensus.Binding = otherBinding
		obs, err := fixture.session.rootedLauncherCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		if obs.ToolStatus == StatusOK {
			t.Fatalf("launcher census accepted a foreign release binding: %+v", obs)
		}
	})
}

func TestRootedLauncherCensusReceiptBounds(t *testing.T) {
	catalogue := launcherCensusServeCatalogue()

	t.Run("deterministic open is archived", func(t *testing.T) {
		var body strings.Builder
		body.WriteString("func main() {\n")
		for range 14 {
			body.WriteString("\tif service.Unknown() {\n\t\tservice.Ping()\n\t}\n")
		}
		body.WriteString("\tservice.Serve()\n}\n")
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles(body.String()), catalogue)
		obs, data := launcherCensusReceipt(t, fixture)
		if data.Census.Status != goanalysis.LauncherCensusOpen || data.Census.Complete {
			t.Fatalf("bounded open certificate = %s complete=%t", data.Census.Status, data.Census.Complete)
		}
		if data.Census.Coverage.Closed {
			t.Fatalf("bounded open certificate claims closed coverage: %+v", data.Census.Coverage)
		}
		if obs.Completeness != CompletenessPartial {
			t.Fatalf("bounded open completeness = %s, want PARTIAL", obs.Completeness)
		}
		assertLauncherCensusReplay(t, fixture, data)
	})

	t.Run("oversized proof is a failed measurement", func(t *testing.T) {
		files := launcherCensusFiles("func main() { service.Ping() }")
		files["service/service.go"] = "package service\n\n// " + strings.Repeat("x", 130<<10) + "\n\n" +
			"func Serve() {}\nfunc ServeOn(mode string) { _ = mode }\nfunc Ping() {}\nfunc Unknown() bool { return true }\n"
		fixture := newLauncherCensusTestFixture(t, files, catalogue)
		obs, err := fixture.session.rootedLauncherCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		if obs.ToolStatus == StatusOK {
			encoded, _ := json.Marshal(obs)
			t.Fatalf("oversized proof was archived as OK (%d bytes)", len(encoded))
		}
		if obs.Data != nil {
			t.Fatalf("failed oversized proof retained a payload: %T", obs.Data)
		}
		if !strings.Contains(obs.Error, "bound") && !strings.Contains(obs.Error, "exceed") {
			t.Fatalf("oversized proof error does not name the bound: %q", obs.Error)
		}
		if _, err := RootedLauncherCensusDataFromObservation(obs); err == nil {
			t.Fatal("failed oversized proof decoded as a receipt")
		}
	})

	t.Run("expired context is a failed measurement", func(t *testing.T) {
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles("func main() { service.Serve() }"), catalogue)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		obs, err := fixture.session.rootedLauncherCensus(ctx, fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		if obs.ToolStatus == StatusOK || obs.Data != nil {
			t.Fatalf("canceled launcher census produced a receipt: %+v", obs)
		}
	})

	t.Run("source mutation is a failed measurement", func(t *testing.T) {
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles("func main() { service.Serve() }"), catalogue)
		launcherCensusWriteFile(t, fixture.root, "service/service.go", `package service

func Serve() {}
func ServeOn(mode string) { _ = mode }
func Ping() {}
func Unknown() bool { return true }
// mutated after the inventory was measured
`)
		obs, err := fixture.session.rootedLauncherCensus(context.Background(), fixture.args)
		if err != nil {
			t.Fatal(err)
		}
		if obs.ToolStatus == StatusOK || obs.Data != nil {
			t.Fatalf("mutated source produced a receipt: %+v", obs)
		}
		if fixture.goTool.count() != 1 {
			t.Fatalf("mutated source reran inventory: %d", fixture.goTool.count())
		}
	})

	t.Run("edited certificate fails self-hash", func(t *testing.T) {
		fixture := newLauncherCensusTestFixture(t, launcherCensusFiles("func main() { service.Ping() }"), catalogue)
		obs, data := launcherCensusReceipt(t, fixture)
		edited := data
		edited.Census.Status = goanalysis.LauncherCensusAllDisabled
		forged := *obs
		forged.Data = edited
		if _, err := RootedLauncherCensusDataFromObservation(&forged); err == nil {
			t.Fatal("edited certificate passed the receipt self-hash")
		}
		edited = data
		edited.Source.ContentHash = strings.Repeat("0", 64)
		forged = *obs
		forged.Data = edited
		if _, err := RootedLauncherCensusDataFromObservation(&forged); err == nil {
			t.Fatal("edited source coordinate passed receipt decoding")
		}
	})
}
