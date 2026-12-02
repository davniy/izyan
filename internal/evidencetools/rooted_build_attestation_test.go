package evidencetools

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/repository"
	"github.com/davniy/izyan/internal/rootedproof"
)

const rootedFixtureModule = "example.com/rootedfixture"

type rootedTestEnv struct {
	checkout     string
	moduleStore  string
	toolchain    string
	toolchainVer string
	limit        RootedWorkerLimits
}

var (
	rootedToolchainOnce sync.Once
	rootedToolchainRoot string
	rootedToolchainVer  string
	rootedToolchainSum  string
	rootedToolchainErr  error
)

func rootedTestToolchain(t *testing.T) (string, string, string) {
	t.Helper()
	rootedToolchainOnce.Do(func() {
		rootedToolchainRoot = runtime.GOROOT()
		if rootedToolchainRoot == "" {
			rootedToolchainErr = errors.New("runtime.GOROOT is empty")
			return
		}
		raw, err := os.ReadFile(filepath.Join(rootedToolchainRoot, "VERSION"))
		if err != nil {
			rootedToolchainErr = err
			return
		}
		line, _, _ := strings.Cut(string(raw), "\n")
		rootedToolchainVer = strings.TrimSpace(line)
		rootedToolchainSum, rootedToolchainErr = repository.ContentHash(rootedToolchainRoot)
	})
	if rootedToolchainErr != nil {
		t.Fatalf("toolchain pin: %v", rootedToolchainErr)
	}
	return rootedToolchainRoot, rootedToolchainVer, rootedToolchainSum
}

func rootedTestTreeDigest(t *testing.T, root string) string {
	t.Helper()
	sum, err := repository.ContentHash(root)
	if err != nil {
		t.Fatalf("tree digest %s: %v", root, err)
	}
	return sum
}

func rootedTestDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func rootedTestWriteFile(t *testing.T, root, rel, body string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("fixture dir %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("fixture file %s: %v", rel, err)
	}
}

func rootedTestFixture(t *testing.T) rootedTestEnv {
	t.Helper()
	checkout := t.TempDir()
	rootedTestWriteFile(t, checkout, "go.mod", "module "+rootedFixtureModule+"\n\ngo 1.25.0\n")
	rootedTestWriteFile(t, checkout, "main.go", `package main

import (
	"fmt"

	"`+rootedFixtureModule+`/middleware"
)

func main() {
	fmt.Println(middleware.Message(), middleware.Note)
}
`)
	rootedTestWriteFile(t, checkout, "middleware/middleware.go", `package middleware

import "fmt"

// Message returns the pinned rooted fixture message.
func Message() string { return fmt.Sprint("rooted") }
`)
	rootedTestWriteFile(t, checkout, "middleware/embed.go", `package middleware

import _ "embed"

//go:embed assets/note.txt
var Note string
`)
	rootedTestWriteFile(t, checkout, "middleware/tagged.go", `//go:build rootedtag

package middleware

// Tagged is present only under the pinned rootedtag build tag.
func Tagged() bool { return true }
`)
	rootedTestWriteFile(t, checkout, "middleware/assets/note.txt", "rooted-fixture-canary-6f1d0c\n")
	rootedTestWriteFile(t, checkout, "Dockerfile", "FROM scratch\nCOPY rooted /rooted\n")
	toolchainRoot, toolchainVer, _ := rootedTestToolchain(t)
	env := rootedTestEnv{
		checkout:     checkout,
		moduleStore:  t.TempDir(),
		toolchain:    toolchainRoot,
		toolchainVer: toolchainVer,
		limit:        DefaultRootedWorkerLimits(),
	}
	return env
}

func rootedTestTree(t *testing.T, pin RootedInputPin, limits RootedWorkerLimits) rootedPinnedTree {
	t.Helper()
	tree, err := verifyRootedTree(context.Background(), pin, limits)
	if err != nil {
		t.Fatalf("verify tree %s: %v", pin.Root, err)
	}
	return tree
}

func rootedTestPins(t *testing.T, env rootedTestEnv) (RootedInputPin, RootedInputPin, RootedToolchainPin) {
	t.Helper()
	_, version, toolchainSum := rootedTestToolchain(t)
	return RootedInputPin{Root: env.checkout, TreeDigest: rootedTestTreeDigest(t, env.checkout)},
		RootedInputPin{Root: env.moduleStore, TreeDigest: rootedTestTreeDigest(t, env.moduleStore)},
		RootedToolchainPin{Root: env.toolchain, TreeDigest: toolchainSum, Version: version}
}

type rootedTestGraphModule struct {
	coord     module.Version
	modBytes  []byte
	modDigest string
}

// rootedTestAddGraphOnlyModule adds a direct requirement that no selected
// package imports. Only its go.mod is provisioned: the release go.sum has a
// go.mod checksum but no ZIP checksum, exactly like a graph-only module in a
// pruned build list.
func rootedTestAddGraphOnlyModule(t *testing.T, env rootedTestEnv) rootedTestGraphModule {
	t.Helper()
	coord := module.Version{Path: "example.com/rootedgraph", Version: "v1.0.0"}
	modBytes := []byte("module " + coord.Path + "\n\ngo 1.25.0\n")
	modH1, err := rootedGoModH1(modBytes)
	if err != nil {
		t.Fatal(err)
	}
	escapedPath, err := module.EscapePath(coord.Path)
	if err != nil {
		t.Fatal(err)
	}
	escapedVersion, err := module.EscapeVersion(coord.Version)
	if err != nil {
		t.Fatal(err)
	}
	download := filepath.Join(env.moduleStore, "cache", "download", filepath.FromSlash(escapedPath), "@v")
	if err := os.MkdirAll(download, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(download, escapedVersion+".mod"), modBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(download, escapedVersion+".info"), []byte(`{"Version":"v1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	goModPath := filepath.Join(env.checkout, "go.mod")
	goMod, err := os.ReadFile(goModPath)
	if err != nil {
		t.Fatal(err)
	}
	goMod = append(goMod, []byte("\nrequire "+coord.Path+" "+coord.Version+"\n")...)
	if err := os.WriteFile(goModPath, goMod, 0o644); err != nil {
		t.Fatal(err)
	}
	goSum := coord.Path + " " + coord.Version + "/go.mod " + modH1 + "\n"
	if err := os.WriteFile(filepath.Join(env.checkout, "go.sum"), []byte(goSum), 0o644); err != nil {
		t.Fatal(err)
	}
	return rootedTestGraphModule{coord: coord, modBytes: modBytes, modDigest: rootedTestDigestBytes(modBytes)}
}

type rootedTestRequestOptions struct {
	rootKind     rootedproof.BuildRootKind
	entrypoint   string
	recipe       *rootedproof.RecipeIdentity
	replacements []rootedproof.Replacement
	extraLookups []rootedproof.LookupKey
	tags         []string
	cgo          string
}

func rootedTestRequest(t *testing.T, env rootedTestEnv, opts rootedTestRequestOptions) (rootedproof.BuildRequest, []byte) {
	t.Helper()
	if opts.rootKind == "" {
		opts.rootKind = rootedproof.BuildRootLibraryAPI
	}
	if opts.entrypoint == "" {
		opts.entrypoint = "."
	}
	if opts.tags == nil {
		opts.tags = []string{"rootedtag"}
	}
	if opts.cgo == "" {
		opts.cgo = "0"
	}
	checkoutPin, storePin, toolchainPin := rootedTestPins(t, env)
	lookupKeys := []rootedproof.LookupKey{
		{Kind: rootedproof.LookupPackage, Key: rootedFixtureModule},
		{Kind: rootedproof.LookupPackage, Key: rootedFixtureModule + "/middleware"},
		{Kind: rootedproof.LookupRootedOwnerDeclared, Key: rootedFixtureModule},
		{Kind: rootedproof.LookupRootedOwnerEffective, Key: rootedFixtureModule},
		{Kind: rootedproof.LookupSelectedFile, Package: rootedFixtureModule + "/middleware", Key: "middleware/middleware.go"},
		{Kind: rootedproof.LookupSelectedFile, Package: rootedFixtureModule + "/middleware", Key: "middleware/assets/note.txt"},
		{Kind: rootedproof.LookupSelectedModule, Key: rootedFixtureModule},
		{Kind: rootedproof.LookupSelectedModulePath, Key: rootedFixtureModule},
	}
	lookupKeys = append(lookupKeys, opts.extraLookups...)
	sort.Slice(lookupKeys, func(i, j int) bool {
		return rootedTestLookupSortKey(lookupKeys[i]) < rootedTestLookupSortKey(lookupKeys[j])
	})
	build := rootedproof.ExpectedBuild{
		MeasuredIdentity:  strings.Repeat("0", 64),
		EffectiveIdentity: strings.Repeat("0", 64),
		Toolchain: rootedproof.ToolchainPin{
			Version: toolchainPin.Version,
			Digest:  toolchainPin.TreeDigest,
		},
		GOOS:             runtime.GOOS,
		GOARCH:           runtime.GOARCH,
		Tags:             append([]string{}, opts.tags...),
		PlatformFeatures: RootedPlatformFeatures(runtime.GOARCH),
		CGO:              opts.cgo,
		ModuleMode:       "readonly",
		WorkspaceMode:    "off",
		VendorMode:       "off",
		OverlayPolicy:    "none",
		Replacements:     append([]rootedproof.Replacement{}, opts.replacements...),
		Language: rootedproof.LanguagePolicy{
			GoVersion:       "1.25.0",
			Experiments:     []string{},
			SourceSelection: "go_directive",
		},
		PackageArgv: rootedTestPackageArgv(opts.entrypoint, opts.tags),
		ModuleArgv:  rootedTestModuleArgv(opts.tags),
	}
	measured, effective, err := RootedBuildIdentities(RootedBuildIdentityInputs{
		Toolchain:      toolchainPin,
		Checkout:       checkoutPin,
		ModuleStore:    storePin,
		Build:          build,
		MainModulePath: rootedFixtureModule,
	})
	if err != nil {
		t.Fatalf("build identities: %v", err)
	}
	build.MeasuredIdentity = measured
	build.EffectiveIdentity = effective
	request := rootedproof.BuildRequest{
		Schema:  rootedproof.SchemaBuildRequest,
		Variant: rootedproof.VariantOperation,
		Observation: rootedproof.ObservationIdentity{
			RunID:         "run-rooted",
			Attempt:       1,
			SessionID:     "session-rooted",
			Role:          "triage",
			Phase:         "pass-one",
			Tool:          "rooted-build-attestation",
			ObservationID: "observation-rooted-1",
		},
		PolicyEpoch: "epoch-rooted-1",
		Case: rootedproof.BuildCaseScope{
			FindingID:           "fixture-finding",
			InputDigest:         rootedTestDigest("case input"),
			ContentDigest:       checkoutPin.TreeDigest,
			Revision:            "revision-fixture-1",
			PreparedScopeDigest: rootedTestDigest("prepared scope"),
			TargetIdentity:      runtime.GOOS + "/" + runtime.GOARCH,
			ProfileDigest:       rootedTestDigest("profile"),
		},
		Configuration: rootedproof.ConfigurationPolicy{
			Digest: rootedTestDigest("configuration"),
			Mode:   rootedproof.ConfigurationSourceDefaultsOnly,
		},
		Root: rootedproof.BuildRoot{
			Kind:       opts.rootKind,
			ModuleRoot: ".",
			Entrypoint: opts.entrypoint,
			ImportPath: rootedTestRootImportPath(opts.entrypoint),
			Recipe:     opts.recipe,
		},
		Build: build,
		Inputs: rootedproof.BuildInputs{
			AdvisoryDigest:          rootedTestDigest("advisory"),
			ReviewedMaterialDigests: []string{},
			AffectedIndices:         []int{0},
			BranchUniverse:          []rootedproof.BranchKey{},
			ServicedKeys:            []rootedproof.BranchKey{},
			LookupKeys:              lookupKeys,
		},
		Operation: &rootedproof.OperationBuildPins{RequirementHashes: []string{}},
	}
	raw, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	decoded, err := rootedproof.DecodeBuildRequest(raw)
	if err != nil {
		t.Fatalf("request is not valid: %v", err)
	}
	return decoded, raw
}

func rootedTestLookupSortKey(key rootedproof.LookupKey) string {
	if key.Kind == rootedproof.LookupSelectedFile {
		return string(key.Kind) + "\x00" + key.Package + "\x00" + key.Key
	}
	return string(key.Kind) + "\x00" + key.Key
}

func rootedTestRootImportPath(entrypoint string) string {
	if entrypoint == "." {
		return rootedFixtureModule
	}
	return rootedFixtureModule + strings.TrimPrefix(entrypoint, ".")
}

func rootedTestPackageArgv(entrypoint string, tags []string) []string {
	args := []string{"list", "-deps", "-json", "-mod=readonly"}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	return append(args, entrypoint)
}

func rootedTestModuleArgv(tags []string) []string {
	args := []string{"list", "-m", "-json", "-mod=readonly"}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	return append(args, "all")
}

func rootedTestWorker(t *testing.T, env rootedTestEnv, requestRaw []byte) (*RootedBuildWorker, rootedproof.TrustPolicy) {
	return rootedTestWorkerWith(t, env, requestRaw, nil)
}

func rootedTestWorkerConfig(t *testing.T, env rootedTestEnv, requestRaw []byte) RootedBuildWorkerConfig {
	t.Helper()
	checkoutPin, storePin, toolchainPin := rootedTestPins(t, env)
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("test key: %v", err)
	}
	return RootedBuildWorkerConfig{
		Attempt:         1,
		ExpectedRequest: requestRaw,
		Checkout:        checkoutPin,
		ModuleStore:     storePin,
		Toolchain:       toolchainPin,
		ScratchRoot:     t.TempDir(),
		TrustEpoch:      "epoch-rooted-1",
		KeyID:           "rooted-test-key",
		PrivateKey:      privateKey,
		Limits:          env.limit,
	}
}

func rootedTestWorkerWith(
	t *testing.T,
	env rootedTestEnv,
	requestRaw []byte,
	mutate func(*RootedBuildWorkerConfig),
) (*RootedBuildWorker, rootedproof.TrustPolicy) {
	t.Helper()
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	if mutate != nil {
		mutate(&cfg)
	}
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatalf("worker: %v", err)
	}
	policy := rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{{
			Epoch:         "epoch-rooted-1",
			KeyID:         "rooted-test-key",
			PublicKey:     hex.EncodeToString(cfg.PrivateKey.Public().(ed25519.PublicKey)),
			StatementKind: rootedproof.StatementKindBuild,
			Normalization: rootedproof.SelectionSemantics,
		}},
		ProofRules: []string{rootedproof.CensusRules},
	}
	return worker, policy
}

func rootedTestGap(t *testing.T, envelope []byte) rootedproof.BuildStatement {
	t.Helper()
	attestation, err := rootedproof.DecodeBuildAttestation(envelope)
	if err != nil {
		t.Fatalf("decode gap envelope: %v", err)
	}
	if attestation.Statement.Outcome != rootedproof.BuildGap || attestation.Statement.Gap == nil {
		t.Fatalf("envelope outcome = %s, want a signed gap", attestation.Statement.Outcome)
	}
	if len(attestation.Openings) != 0 {
		t.Fatalf("gap envelope carries %d openings", len(attestation.Openings))
	}
	return attestation.Statement
}

func rootedTestRecipe(t *testing.T, env rootedTestEnv) *rootedproof.RecipeIdentity {
	t.Helper()
	body := "FROM scratch\nCOPY rooted /rooted\n"
	return &rootedproof.RecipeIdentity{Path: "Dockerfile", Digest: rootedTestDigest(body)}
}

// rootedTestRunner injects an exact command-boundary failure or truncation.
// It never replaces the worker, admissions, commitments or signer.
type rootedTestRunner struct {
	inner      RootedCommandRunner
	calls      int
	failOn     int
	failWith   error
	truncateOn int
	keep       int
}

func (r *rootedTestRunner) Run(ctx context.Context, spec RootedCommandSpec) error {
	r.calls++
	if r.calls == r.failOn {
		if r.failWith != nil {
			return r.failWith
		}
		return errors.New("injected command failure")
	}
	if r.calls == r.truncateOn {
		spec.Stdout = &rootedTestPrefixWriter{dst: spec.Stdout, keep: r.keep}
	}
	inner := r.inner
	if inner == nil {
		inner = rootedExecRunner{}
	}
	return inner.Run(ctx, spec)
}

type rootedTestPrefixWriter struct {
	dst     io.Writer
	keep    int
	written int
}

func (w *rootedTestPrefixWriter) Write(p []byte) (int, error) {
	if w.written < w.keep {
		n := min(w.keep-w.written, len(p))
		if _, err := w.dst.Write(p[:n]); err != nil {
			return 0, err
		}
		w.written += n
	}
	return len(p), nil
}

func TestRootedBuildWorker(t *testing.T) {
	cases := []struct {
		name string
		opts rootedTestRequestOptions
	}{
		{name: "library root", opts: rootedTestRequestOptions{}},
		{name: "release main root", opts: rootedTestRequestOptions{rootKind: rootedproof.BuildRootReleaseMain}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := rootedTestFixture(t)
			opts := tc.opts
			if opts.rootKind == rootedproof.BuildRootReleaseMain {
				opts.recipe = rootedTestRecipe(t, env)
			}
			request, requestRaw := rootedTestRequest(t, env, opts)
			worker, policy := rootedTestWorker(t, env, requestRaw)
			envelope, err := NewRootedInProcessClient(worker).MeasureRootedBuild(
				context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
			if err != nil {
				t.Fatalf("measure: %v", err)
			}
			verified, err := rootedproof.VerifyBuildAttestation(request, policy, envelope)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if verified.Outcome() != rootedproof.BuildComplete {
				t.Fatalf("outcome = %s, residuals = %+v", verified.Outcome(), verified.Residuals())
			}
			for _, key := range request.Inputs.LookupKeys {
				result, err := verified.Lookup(key)
				if err != nil {
					t.Fatalf("lookup %v: %v", key, err)
				}
				if result.Membership == nil {
					t.Fatalf("lookup %v is not a membership proof", key)
				}
			}
			if strings.Contains(string(envelope), "rooted-fixture-canary-6f1d0c") {
				t.Fatal("envelope leaks fixture content")
			}
			if strings.Contains(string(envelope), env.checkout) {
				t.Fatal("envelope leaks an absolute worker path")
			}
			if !strings.Contains(string(envelope), "middleware/assets/note.txt") {
				t.Fatal("envelope is missing the embedded-file identity")
			}
		})
	}
}

func TestRootedBuildWorkerModOnlyModule(t *testing.T) {
	env := rootedTestFixture(t)
	graph := rootedTestAddGraphOnlyModule(t, env)
	moduleKey := rootedproof.LookupKey{Kind: rootedproof.LookupSelectedModule, Key: graph.coord.Path}
	pathKey := rootedproof.LookupKey{Kind: rootedproof.LookupSelectedModulePath, Key: graph.coord.Path}
	request, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{
		extraLookups: []rootedproof.LookupKey{moduleKey, pathKey},
	})
	worker, policy := rootedTestWorker(t, env, requestRaw)
	envelope, err := NewRootedInProcessClient(worker).MeasureRootedBuild(
		context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}
	verified, err := rootedproof.VerifyBuildAttestation(request, policy, envelope)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verified.Outcome() != rootedproof.BuildComplete {
		t.Fatalf("outcome = %s, residuals = %+v", verified.Outcome(), verified.Residuals())
	}
	result, err := verified.Lookup(moduleKey)
	if err != nil {
		t.Fatalf("module lookup: %v", err)
	}
	if result.Membership == nil || result.Membership.Row.Module == nil {
		t.Fatalf("module lookup is not a membership proof: %+v", result)
	}
	row := *result.Membership.Row.Module
	if !row.ModOnly {
		t.Fatalf("graph-only selected module is not marked mod-only: %+v", row)
	}
	if row.ZipDigest != "" || row.DirDigest != "" {
		t.Fatalf("mod-only row carries ZIP or directory identity: %+v", row)
	}
	if row.GoModDigest != graph.modDigest {
		t.Fatalf("mod-only go.mod digest = %s, want %s", row.GoModDigest, graph.modDigest)
	}
	if _, err := verified.Lookup(pathKey); err != nil {
		t.Fatalf("module path lookup: %v", err)
	}
	if strings.Contains(string(envelope), "rooted-fixture-canary-6f1d0c") {
		t.Fatal("mod-only envelope leaks fixture content")
	}
}

func TestRootedBuildWorkerModOnlyMaterial(t *testing.T) {
	remote := rootedTestRemoteStore(t)
	worker, sums, storeTree := rootedTestWorkerForRemote(t, remote, remote.goSum)
	ctx := context.Background()
	material, err := worker.measureRemoteModOnly(ctx, remote.coord, sums, storeTree)
	if err != nil {
		t.Fatalf("measure mod-only remote module: %v", err)
	}
	if material.goModDigest != rootedTestDigestBytes(remote.modBytes) {
		t.Fatalf("mod-only go.mod digest = %s", material.goModDigest)
	}
	if material.zipDigest != "" || material.dir != "" || material.members != nil {
		t.Fatalf("mod-only material carries ZIP evidence: %+v", material)
	}

	t.Run("no ZIP in the module store", func(t *testing.T) {
		noZip := remote
		download := filepath.Join(noZip.store, "cache", "download", "example.com", "rooteddep", "@v")
		if err := os.Remove(filepath.Join(download, "v1.0.0.zip")); err != nil {
			t.Fatal(err)
		}
		noZipWorker, noZipSums, noZipStore := rootedTestWorkerForRemote(t, noZip, remote.goSum)
		if _, err := noZipWorker.measureRemoteModOnly(ctx, remote.coord, noZipSums, noZipStore); err != nil {
			t.Fatalf("mod-only measurement required a ZIP: %v", err)
		}
	})

	t.Run("missing go.sum go.mod checksum uses the pinned store", func(t *testing.T) {
		withoutMod := rootedGoSum{zip: sums.zip, mod: map[string]string{}}
		material, err := worker.measureRemoteModOnly(ctx, remote.coord, withoutMod, storeTree)
		if err != nil {
			t.Fatalf("mod-only measurement with a pinned store go.mod: %v", err)
		}
		if material.goModDigest != rootedTestDigestBytes(remote.modBytes) {
			t.Fatalf("pinned store go.mod digest = %s", material.goModDigest)
		}
	})

	t.Run("mismatched go.sum go.mod checksum is rejected", func(t *testing.T) {
		otherH1, err := rootedGoModH1([]byte("module example.com/rooteddep\n\ngo 1.25.0\n// other\n"))
		if err != nil {
			t.Fatal(err)
		}
		mismatched := rootedGoSum{zip: sums.zip, mod: map[string]string{
			remote.coord.Path + "\x00" + remote.coord.Version: otherH1,
		}}
		if _, err := worker.measureRemoteModOnly(ctx, remote.coord, mismatched, storeTree); !errors.Is(err, errRootedUnavailableInput) {
			t.Fatalf("mismatched go.sum go.mod checksum error = %v, want unavailable input", err)
		}
	})

	t.Run("missing store go.mod is rejected", func(t *testing.T) {
		missing := rootedTestRemoteStore(t)
		download := filepath.Join(missing.store, "cache", "download", "example.com", "rooteddep", "@v")
		if err := os.Remove(filepath.Join(download, "v1.0.0.mod")); err != nil {
			t.Fatal(err)
		}
		missingWorker, missingSums, missingStore := rootedTestWorkerForRemote(t, missing, missing.goSum)
		withoutMod := rootedGoSum{zip: missingSums.zip, mod: map[string]string{}}
		if _, err := missingWorker.measureRemoteModOnly(ctx, missing.coord, withoutMod, missingStore); !errors.Is(err, errRootedUnavailableInput) {
			t.Fatalf("missing store go.mod error = %v, want unavailable input", err)
		}
	})

	t.Run("tampered store go.mod is rejected", func(t *testing.T) {
		tampered := rootedTestRemoteStore(t)
		tamperedWorker, tamperedSums, tamperedStore := rootedTestWorkerForRemote(t, tampered, tampered.goSum)
		download := filepath.Join(tampered.store, "cache", "download", "example.com", "rooteddep", "@v")
		modPath := filepath.Join(download, "v1.0.0.mod")
		original, err := os.ReadFile(modPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.WriteFile(modPath, original, 0o644) })
		if err := os.WriteFile(modPath, append(original, []byte("// tampered\n")...), 0o644); err != nil {
			t.Fatal(err)
		}
		withoutMod := rootedGoSum{zip: tamperedSums.zip, mod: map[string]string{}}
		if _, err := tamperedWorker.measureRemoteModOnly(ctx, tampered.coord, withoutMod, tamperedStore); !errors.Is(err, errRootedUnavailableInput) {
			t.Fatalf("tampered store go.mod error = %v, want unavailable input", err)
		}
	})

	t.Run("changed go.mod", func(t *testing.T) {
		changed := remote
		changed.modBytes = []byte("module example.com/rooteddep\n\ngo 1.25.0\n// altered\n")
		download := filepath.Join(changed.store, "cache", "download", "example.com", "rooteddep", "@v")
		if err := os.WriteFile(filepath.Join(download, "v1.0.0.mod"), changed.modBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		changedWorker, changedSums, changedStore := rootedTestWorkerForRemote(t, changed, remote.goSum)
		if _, err := changedWorker.measureRemoteModOnly(ctx, remote.coord, changedSums, changedStore); !errors.Is(err, errRootedUnavailableInput) {
			t.Fatalf("changed go.mod error = %v, want unavailable input", err)
		}
	})
}

func TestRootedBuildWorkerPackageOwnerRequiresGoSum(t *testing.T) {
	run := func(t *testing.T, checksumLine int, want string) {
		t.Helper()
		env := rootedTestFixture(t)
		remote := rootedTestRemoteStore(t)
		lines := strings.Split(strings.TrimSpace(remote.goSum), "\n")
		if len(lines) != 2 {
			t.Fatalf("remote fixture go.sum carries %d lines", len(lines))
		}
		env.moduleStore = remote.store
		rootedTestWriteFile(t, env.checkout, "go.sum", lines[checksumLine]+"\n")
		checkoutPin, storePin, _ := rootedTestPins(t, env)
		worker := &RootedBuildWorker{cfg: RootedBuildWorkerConfig{Limits: env.limit}}
		inputs := rootedVerifiedInputs{
			checkout:    rootedTestTree(t, checkoutPin, env.limit),
			moduleStore: rootedTestTree(t, storePin, env.limit),
		}
		records := []rootedPackageRecord{{
			ImportPath: "example.com/rooteddep", Name: "rooteddep",
			Module: &rootedModuleRecord{Path: "example.com/rooteddep", Version: "v1.0.0"},
		}}
		modules := []affected.Module{{Path: "example.com/rooteddep", Version: "v1.0.0"}}
		_, err := worker.measureModules(context.Background(), rootedproof.BuildRequest{},
			rootedPreparedBuild{moduleDir: env.checkout}, modules, records, inputs)
		if !errors.Is(err, errRootedUnavailableInput) {
			t.Fatalf("package-owning module error = %v, want unavailable input", err)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("package-owning module error = %v, want %q", err, want)
		}
	}

	t.Run("requires go.sum go.mod checksum", func(t *testing.T) {
		run(t, 0, "go.sum has no go.mod checksum")
	})
	t.Run("requires go.sum ZIP checksum", func(t *testing.T) {
		run(t, 1, "go.sum has no ZIP checksum")
	})
}

func TestRootedSelectedPackageOwners(t *testing.T) {
	records := []rootedPackageRecord{
		{ImportPath: "example.com/linked", Module: &rootedModuleRecord{Path: "example.com/linked", Version: "v1.0.0"}},
		{ImportPath: "example.com/replaced", Module: &rootedModuleRecord{
			Path: "example.com/declared", Version: "v1.0.0",
			Replace: &rootedModuleRecord{Path: "example.com/effective", Version: "v2.0.0"},
		}},
		{ImportPath: "fmt", Standard: true},
	}
	owners := rootedSelectedPackageOwners(records)
	for _, coord := range []module.Version{
		{Path: "example.com/linked", Version: "v1.0.0"},
		{Path: "example.com/declared", Version: "v1.0.0"},
		{Path: "example.com/effective", Version: "v2.0.0"},
	} {
		if !rootedModuleOwnsSelectedPackage(owners, coord, coord) {
			t.Fatalf("%s@%s is not an owner", coord.Path, coord.Version)
		}
	}
	graphOnly := module.Version{Path: "example.com/graph-only", Version: "v1.0.0"}
	if rootedModuleOwnsSelectedPackage(owners, graphOnly, graphOnly) {
		t.Fatal("graph-only module was classified as a package owner")
	}
	if !rootedModuleModOnly(affected.Module{Path: graphOnly.Path, Version: graphOnly.Version}, owners) {
		t.Fatal("unreplaced graph-only module did not qualify for a mod-only row")
	}
	linked := affected.Module{Path: "example.com/linked", Version: "v1.0.0"}
	if rootedModuleModOnly(linked, owners) {
		t.Fatal("package-owning module qualified for a mod-only row")
	}
	replaced := affected.Module{
		Path: "example.com/graph-only", Version: "v1.0.0",
		Replace: &affected.Module{Path: "example.com/graph-remote", Version: "v1.1.0"},
	}
	if rootedModuleModOnly(replaced, owners) {
		t.Fatal("remote-replaced module qualified for a mod-only row")
	}
	if rootedModuleModOnly(affected.Module{Path: "example.com/main", Main: true}, owners) {
		t.Fatal("main module qualified for a mod-only row")
	}
}

func TestRootedBuildWorkerRejectsModOnlyPackage(t *testing.T) {
	worker := &RootedBuildWorker{cfg: RootedBuildWorkerConfig{Limits: DefaultRootedWorkerLimits()}}
	const modulePath = "example.com/mod-only"
	measured := rootedModuleMeasurement{
		declaredPath: modulePath, declaredVersion: "v1.0.0",
		effectivePath: modulePath, effectiveVersion: "v1.0.0",
		row: rootedproof.SelectedModuleRow{
			PathIndex: 0, Path: modulePath, Version: "v1.0.0", ModOnly: true,
			EffectivePath: modulePath, EffectiveVersion: "v1.0.0",
			GoModDigest: strings.Repeat("ab", 32),
		},
	}
	records := []rootedPackageRecord{{
		ImportPath: modulePath + "/pkg", Name: "pkg",
		Module: &rootedModuleRecord{Path: modulePath, Version: "v1.0.0"},
	}}
	if _, err := worker.measureSelectedRows(context.Background(), records,
		[]rootedModuleMeasurement{measured}, rootedVerifiedInputs{}); !errors.Is(err, errRootedUnknownOwner) {
		t.Fatalf("package owned by a mod-only module error = %v, want unknown owner", err)
	}
}

func TestRootedBuildWorkerTamper(t *testing.T) {
	env := rootedTestFixture(t)
	_, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{})
	worker, _ := rootedTestWorker(t, env, requestRaw)
	client := NewRootedInProcessClient(worker)

	measureDrift := func(t *testing.T) {
		t.Helper()
		if _, err := client.MeasureRootedBuild(context.Background(), requestRaw, RootedInstalledMaxReturnedBytes); !errors.Is(err, ErrRootedInputDrift) {
			t.Fatalf("tampered input error = %v, want input drift", err)
		}
	}
	t.Run("checkout file", func(t *testing.T) {
		path := filepath.Join(env.checkout, "middleware", "middleware.go")
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.WriteFile(path, original, 0o644) }()
		rootedTestWriteFile(t, env.checkout, "middleware/middleware.go", "package middleware\n\nfunc Message() string { return \"tampered\" }\n")
		measureDrift(t)
	})
	t.Run("embed data", func(t *testing.T) {
		path := filepath.Join(env.checkout, "middleware", "assets", "note.txt")
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.WriteFile(path, original, 0o644) }()
		rootedTestWriteFile(t, env.checkout, "middleware/assets/note.txt", "tampered embed data\n")
		measureDrift(t)
	})
	t.Run("go.mod", func(t *testing.T) {
		path := filepath.Join(env.checkout, "go.mod")
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.WriteFile(path, original, 0o644) }()
		rootedTestWriteFile(t, env.checkout, "go.mod", "module "+rootedFixtureModule+"\n\ngo 1.24.0\n")
		measureDrift(t)
	})
	t.Run("module store", func(t *testing.T) {
		path := filepath.Join(env.moduleStore, "cache", "download", "extra.info")
		rootedTestWriteFile(t, env.moduleStore, "cache/download/extra.info", "unexpected\n")
		defer os.Remove(path)
		measureDrift(t)
	})
	t.Run("altered tags", func(t *testing.T) {
		mutated := append([]byte(nil), requestRaw...)
		index := bytes.Index(mutated, []byte("rootedtag"))
		if index < 0 {
			t.Fatal("fixture request has no tag to mutate")
		}
		copy(mutated[index:], "rootedtaX")
		if _, err := client.MeasureRootedBuild(context.Background(), mutated, RootedInstalledMaxReturnedBytes); !errors.Is(err, ErrRootedRequestRefused) {
			t.Fatalf("mutated tag request error = %v, want request refusal", err)
		}
	})
	t.Run("untrusted toolchain", func(t *testing.T) {
		_, other := rootedTestRequest(t, env, rootedTestRequestOptions{})
		cfg := rootedTestWorkerConfig(t, env, other)
		cfg.Toolchain.TreeDigest = strings.Repeat("cd", 32)
		if _, err := NewRootedBuildWorker(cfg); !errors.Is(err, ErrRootedToolchainUntrusted) {
			t.Fatalf("untrusted toolchain error = %v", err)
		}
	})
	t.Run("unknown owner", func(t *testing.T) {
		worker := &RootedBuildWorker{cfg: RootedBuildWorkerConfig{Limits: env.limit}}
		raw := []byte(`{"ImportPath":"example.com/orphan","Name":"orphan","Standard":false,"Dir":"/nonexistent"}`)
		records, err := decodeRootedPackages(raw, env.limit.MaxDecodedPackages)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := worker.measureSelectedRows(context.Background(), records, nil, rootedVerifiedInputs{}); !errors.Is(err, errRootedUnknownOwner) {
			t.Fatalf("unknown owner error = %v", err)
		}
	})
}

func TestRootedBuildWorkerLimits(t *testing.T) {
	t.Run("limit validation", func(t *testing.T) {
		bad := DefaultRootedWorkerLimits()
		bad.MaxSelectedFiles = 0
		if err := bad.validate(); err == nil {
			t.Fatal("zero limit was accepted")
		}
		bad = DefaultRootedWorkerLimits()
		bad.MaxReturnedBytes = RootedInstalledMaxReturnedBytes + 1
		if err := bad.validate(); err == nil {
			t.Fatal("limit above the installed ceiling was accepted")
		}
		bad = DefaultRootedWorkerLimits()
		bad.Deadline = rootedInstalledMaxDeadline + time.Second
		if err := bad.validate(); err == nil {
			t.Fatal("deadline above the installed ceiling was accepted")
		}
	})

	env := rootedTestFixture(t)
	_, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{})
	worker, _ := rootedTestWorker(t, env, requestRaw)
	client := NewRootedInProcessClient(worker)
	if _, err := client.MeasureRootedBuild(context.Background(), requestRaw, RootedInstalledMaxReturnedBytes+1); !errors.Is(err, ErrRootedEnvelopeTooLarge) {
		t.Fatalf("oversized allowance error = %v", err)
	}
	if _, err := client.MeasureRootedBuild(context.Background(), requestRaw[:len(requestRaw)-1], RootedInstalledMaxReturnedBytes); !errors.Is(err, ErrRootedRequestRefused) {
		t.Fatalf("short request error = %v", err)
	}

	t.Run("stream limit", func(t *testing.T) {
		limited, _ := rootedTestWorkerWith(t, env, requestRaw, func(cfg *RootedBuildWorkerConfig) {
			cfg.Limits.MaxPackageStreamBytes = 64
		})
		envelope, err := NewRootedInProcessClient(limited).MeasureRootedBuild(context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
		if err != nil {
			t.Fatalf("measure: %v", err)
		}
		statement := rootedTestGap(t, envelope)
		if statement.Gap.Residuals[0].Reason != rootedproof.ResidualLiveLimit {
			t.Fatalf("residual = %+v, want live_limit", statement.Gap.Residuals[0])
		}
	})
	t.Run("truncated package stream", func(t *testing.T) {
		runner := &rootedTestRunner{truncateOn: 1, keep: 64}
		truncated, _ := rootedTestWorkerWith(t, env, requestRaw, func(cfg *RootedBuildWorkerConfig) {
			cfg.Runner = runner
		})
		envelope, err := NewRootedInProcessClient(truncated).MeasureRootedBuild(context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
		if err != nil {
			t.Fatalf("measure: %v", err)
		}
		statement := rootedTestGap(t, envelope)
		if statement.Gap.Residuals[0].Reason != rootedproof.ResidualIncompletePackageStream {
			t.Fatalf("residual = %+v, want incomplete_package_stream", statement.Gap.Residuals[0])
		}
	})
	t.Run("process memory limit", func(t *testing.T) {
		limited, _ := rootedTestWorkerWith(t, env, requestRaw, func(cfg *RootedBuildWorkerConfig) {
			cfg.Runner = &rootedTestRunner{failOn: 1, failWith: errRootedMemoryLimit}
		})
		envelope, err := NewRootedInProcessClient(limited).MeasureRootedBuild(context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
		if err != nil {
			t.Fatalf("measure: %v", err)
		}
		statement := rootedTestGap(t, envelope)
		if statement.Gap.Residuals[0].Reason != rootedproof.ResidualLiveLimit {
			t.Fatalf("residual = %+v, want live_limit", statement.Gap.Residuals[0])
		}
	})
	t.Run("scratch limit", func(t *testing.T) {
		limited, _ := rootedTestWorkerWith(t, env, requestRaw, func(cfg *RootedBuildWorkerConfig) {
			cfg.Limits.MaxScratchBytes = 1
		})
		envelope, err := NewRootedInProcessClient(limited).MeasureRootedBuild(context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
		if err != nil {
			t.Fatalf("measure: %v", err)
		}
		statement := rootedTestGap(t, envelope)
		if statement.Gap.Residuals[0].Reason != rootedproof.ResidualLiveLimit {
			t.Fatalf("residual = %+v, want live_limit", statement.Gap.Residuals[0])
		}
	})
	t.Run("module command failure", func(t *testing.T) {
		runner := &rootedTestRunner{failOn: 2}
		failed, _ := rootedTestWorkerWith(t, env, requestRaw, func(cfg *RootedBuildWorkerConfig) {
			cfg.Runner = runner
		})
		envelope, err := NewRootedInProcessClient(failed).MeasureRootedBuild(context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
		if err != nil {
			t.Fatalf("measure: %v", err)
		}
		statement := rootedTestGap(t, envelope)
		if statement.Gap.Residuals[0].Reason != rootedproof.ResidualIncompleteModuleStream {
			t.Fatalf("residual = %+v, want incomplete_module_stream", statement.Gap.Residuals[0])
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		// The pinned toolchain verification is the first long cancellable
		// step; the worker must sign an interrupted gap, not claim success.
		worker, _ := rootedTestWorkerWith(t, env, requestRaw, func(cfg *RootedBuildWorkerConfig) {
			cfg.Runner = &rootedTestRunner{}
		})
		envelope, err := NewRootedInProcessClient(worker).MeasureRootedBuild(ctx, requestRaw, RootedInstalledMaxReturnedBytes)
		if err != nil {
			t.Fatalf("measure: %v", err)
		}
		statement := rootedTestGap(t, envelope)
		if statement.Gap.Residuals[0].Reason != rootedproof.ResidualInterrupted {
			t.Fatalf("residual = %+v, want interrupted", statement.Gap.Residuals[0])
		}
	})
	t.Run("envelope refusal", func(t *testing.T) {
		refused, _ := rootedTestWorkerWith(t, env, requestRaw, func(cfg *RootedBuildWorkerConfig) {
			cfg.Runner = &rootedTestRunner{}
		})
		if _, err := NewRootedInProcessClient(refused).MeasureRootedBuild(context.Background(), requestRaw, 64); !errors.Is(err, ErrRootedEnvelopeTooLarge) {
			t.Fatalf("small allowance error = %v, want envelope refusal", err)
		}
	})
}

func TestRootedBuildWorkerLocalReplacement(t *testing.T) {
	env := rootedTestFixture(t)
	rootedTestWriteFile(t, env.checkout, "local/go.mod", "module example.com/rootedlocal\n\ngo 1.25.0\n")
	rootedTestWriteFile(t, env.checkout, "local/local.go", `package local

// Name returns the pinned local replacement identity.
func Name() string { return "local" }
`)
	rootedTestWriteFile(t, env.checkout, "go.mod", `module `+rootedFixtureModule+`

go 1.25.0

require example.com/rootedlocal v0.0.0

replace example.com/rootedlocal => ./local
`)
	rootedTestWriteFile(t, env.checkout, "main.go", `package main

import (
	"fmt"

	"example.com/rootedlocal"
	"`+rootedFixtureModule+`/middleware"
)

func main() {
	fmt.Println(local.Name(), middleware.Message(), middleware.Note)
}
`)
	localDigest := rootedTestTreeDigest(t, filepath.Join(env.checkout, "local"))
	replacement := rootedproof.Replacement{
		DeclaredPath:    "example.com/rootedlocal",
		DeclaredVersion: "v0.0.0",
		EffectivePath:   "example.com/rootedlocal",
		LocalDirectory:  "local",
		LocalTreeDigest: localDigest,
	}
	extra := []rootedproof.LookupKey{
		{Kind: rootedproof.LookupPackage, Key: "example.com/rootedlocal"},
		{Kind: rootedproof.LookupRootedOwnerDeclared, Key: "example.com/rootedlocal"},
		{Kind: rootedproof.LookupRootedOwnerEffective, Key: "example.com/rootedlocal"},
		{Kind: rootedproof.LookupSelectedFile, Package: "example.com/rootedlocal", Key: "local.go"},
		{Kind: rootedproof.LookupSelectedModule, Key: "example.com/rootedlocal"},
		{Kind: rootedproof.LookupSelectedModulePath, Key: "example.com/rootedlocal"},
	}
	request, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{
		replacements: []rootedproof.Replacement{replacement},
		extraLookups: extra,
	})
	worker, policy := rootedTestWorker(t, env, requestRaw)
	envelope, err := NewRootedInProcessClient(worker).MeasureRootedBuild(context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}
	verified, err := rootedproof.VerifyBuildAttestation(request, policy, envelope)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verified.Outcome() != rootedproof.BuildComplete {
		t.Fatalf("outcome = %s, residuals = %+v", verified.Outcome(), verified.Residuals())
	}
	for _, key := range extra {
		result, err := verified.Lookup(key)
		if err != nil || result.Membership == nil {
			t.Fatalf("replacement lookup %v: %v", key, err)
		}
	}

	t.Run("altered replacement mapping", func(t *testing.T) {
		bad := replacement
		bad.LocalTreeDigest = strings.Repeat("ef", 32)
		_, badRaw := rootedTestRequest(t, env, rootedTestRequestOptions{
			replacements: []rootedproof.Replacement{bad},
			extraLookups: extra,
		})
		badWorker, _ := rootedTestWorker(t, env, badRaw)
		if _, err := NewRootedInProcessClient(badWorker).MeasureRootedBuild(
			context.Background(), badRaw, RootedInstalledMaxReturnedBytes); !errors.Is(err, ErrRootedInputDrift) {
			t.Fatalf("altered replacement error = %v, want input drift", err)
		}
	})
}

// rootTestRemoteStore provisions one tiny authenticated module store entry.
type rootedTestRemote struct {
	coord    module.Version
	zipBytes []byte
	modBytes []byte
	store    string
	goSum    string
}

func rootedTestRemoteStore(t *testing.T) rootedTestRemote {
	t.Helper()
	coord := module.Version{Path: "example.com/rooteddep", Version: "v1.0.0"}
	modBytes := []byte("module " + coord.Path + "\n\ngo 1.25.0\n")
	files := map[string]string{
		"go.mod": string(modBytes),
		"dep.go": "package rooteddep\n\n// Name returns the pinned dependency identity.\nfunc Name() string { return \"dep\" }\n",
	}
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		writer, err := zw.Create(coord.Path + "@" + coord.Version + "/" + name)
		if err != nil {
			t.Fatalf("zip member: %v", err)
		}
		if _, err := writer.Write([]byte(files[name])); err != nil {
			t.Fatalf("zip write: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	zipPath := filepath.Join(t.TempDir(), "dep.zip")
	if err := os.WriteFile(zipPath, zipBuf.Bytes(), 0o644); err != nil {
		t.Fatalf("zip file: %v", err)
	}
	zipH1, err := dirhash.HashZip(zipPath, dirhash.Hash1)
	if err != nil {
		t.Fatalf("zip hash: %v", err)
	}
	modH1, err := rootedGoModH1(modBytes)
	if err != nil {
		t.Fatalf("go.mod hash: %v", err)
	}
	store := t.TempDir()
	escapedPath, err := module.EscapePath(coord.Path)
	if err != nil {
		t.Fatal(err)
	}
	escapedVersion, err := module.EscapeVersion(coord.Version)
	if err != nil {
		t.Fatal(err)
	}
	download := filepath.Join(store, "cache", "download", filepath.FromSlash(escapedPath), "@v")
	if err := os.MkdirAll(download, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(download, escapedVersion+".zip"), zipBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(download, escapedVersion+".mod"), modBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(download, escapedVersion+".info"), []byte(`{"Version":"v1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(download, escapedVersion+".ziphash"), []byte(zipH1+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	extracted := filepath.Join(store, filepath.FromSlash(escapedPath+"@"+escapedVersion))
	if err := os.MkdirAll(extracted, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(extracted, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	goSum := coord.Path + " " + coord.Version + " " + zipH1 + "\n" +
		coord.Path + " " + coord.Version + "/go.mod " + modH1 + "\n"
	return rootedTestRemote{coord: coord, zipBytes: zipBuf.Bytes(), modBytes: modBytes, store: store, goSum: goSum}
}

func rootedTestWorkerForRemote(t *testing.T, remote rootedTestRemote, goSum string) (*RootedBuildWorker, rootedGoSum, rootedPinnedTree) {
	t.Helper()
	toolchainRoot, toolchainVer, _ := rootedTestToolchain(t)
	env := rootedTestEnv{
		checkout:     t.TempDir(),
		moduleStore:  remote.store,
		toolchain:    toolchainRoot,
		toolchainVer: toolchainVer,
		limit:        DefaultRootedWorkerLimits(),
	}
	rootedTestWriteFile(t, env.checkout, "go.mod", "module "+rootedFixtureModule+"\n\ngo 1.25.0\n")
	rootedTestWriteFile(t, env.checkout, "go.sum", goSum)
	checkoutPin, storePin, toolchainPin := rootedTestPins(t, env)
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewRootedBuildWorker(RootedBuildWorkerConfig{
		Attempt:         1,
		Checkout:        checkoutPin,
		ModuleStore:     storePin,
		Toolchain:       toolchainPin,
		ScratchRoot:     t.TempDir(),
		TrustEpoch:      "epoch-rooted-1",
		KeyID:           "rooted-test-key",
		PrivateKey:      privateKey,
		Limits:          env.limit,
		ExpectedRequest: rootedTestRemoteRequest(t, env, remote, storePin, checkoutPin, toolchainPin),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkoutTree := rootedTestTree(t, checkoutPin, env.limit)
	storeTree := rootedTestTree(t, storePin, env.limit)
	sums, err := rootedReadGoSum(checkoutTree, rootedPreparedBuild{moduleDir: env.checkout})
	if err != nil {
		t.Fatal(err)
	}
	return worker, sums, storeTree
}

func rootedTestRemoteRequest(t *testing.T, env rootedTestEnv, remote rootedTestRemote, storePin, checkoutPin RootedInputPin, toolchainPin RootedToolchainPin) []byte {
	request, raw := rootedTestRequest(t, env, rootedTestRequestOptions{})
	_ = request
	return raw
}

func TestRootedBuildWorkerRemoteMaterial(t *testing.T) {
	remote := rootedTestRemoteStore(t)
	worker, sums, storeTree := rootedTestWorkerForRemote(t, remote, remote.goSum)
	inflated := int64(1 << 20)
	material, err := worker.measureRemoteModule(context.Background(), remote.coord, sums, &inflated, storeTree)
	if err != nil {
		t.Fatalf("measure remote module: %v", err)
	}
	if material.zipDigest != rootedTestDigestBytes(remote.zipBytes) {
		t.Fatalf("zip digest = %s", material.zipDigest)
	}
	if material.goModDigest != rootedTestDigestBytes(remote.modBytes) {
		t.Fatalf("go.mod digest = %s", material.goModDigest)
	}
	member, ok := material.members["dep.go"]
	if !ok || member.Size == 0 {
		t.Fatalf("authenticated member identity is missing: %+v", material.members)
	}

	t.Run("changed zip", func(t *testing.T) {
		changed := remote
		changed.zipBytes = append([]byte(nil), remote.zipBytes...)
		changed.zipBytes[len(changed.zipBytes)/2] ^= 0xff
		download := filepath.Join(changed.store, "cache", "download", "example.com", "rooteddep", "@v")
		if err := os.WriteFile(filepath.Join(download, "v1.0.0.zip"), changed.zipBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		changedWorker, changedSums, changedStore := rootedTestWorkerForRemote(t, changed, remote.goSum)
		if _, err := changedWorker.measureRemoteModule(context.Background(), remote.coord, changedSums, &inflated, changedStore); !errors.Is(err, errRootedUnavailableInput) {
			t.Fatalf("changed ZIP error = %v, want unavailable input", err)
		}
	})
	t.Run("changed go.mod", func(t *testing.T) {
		changed := remote
		changed.modBytes = []byte("module example.com/rooteddep\n\ngo 1.25.0\n// altered\n")
		download := filepath.Join(changed.store, "cache", "download", "example.com", "rooteddep", "@v")
		if err := os.WriteFile(filepath.Join(download, "v1.0.0.mod"), changed.modBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		changedWorker, changedSums, changedStore := rootedTestWorkerForRemote(t, changed, remote.goSum)
		if _, err := changedWorker.measureRemoteModule(context.Background(), remote.coord, changedSums, &inflated, changedStore); !errors.Is(err, errRootedUnavailableInput) {
			t.Fatalf("changed go.mod error = %v, want unavailable input", err)
		}
	})
	t.Run("missing zip", func(t *testing.T) {
		missing := remote
		download := filepath.Join(missing.store, "cache", "download", "example.com", "rooteddep", "@v")
		if err := os.Remove(filepath.Join(download, "v1.0.0.zip")); err != nil {
			t.Fatal(err)
		}
		missingWorker, missingSums, missingStore := rootedTestWorkerForRemote(t, missing, remote.goSum)
		if _, err := missingWorker.measureRemoteModule(context.Background(), remote.coord, missingSums, &inflated, missingStore); !errors.Is(err, errRootedUnavailableInput) {
			t.Fatalf("missing ZIP error = %v, want unavailable input", err)
		}
	})
}

func rootedTestDigestBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestRootedBuildWorkerSymlinkInputs(t *testing.T) {
	t.Run("go.mod symlink escape", func(t *testing.T) {
		env := rootedTestFixture(t)
		original, err := os.ReadFile(filepath.Join(env.checkout, "go.mod"))
		if err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "go.mod")
		if err := os.WriteFile(outside, original, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(env.checkout, "go.mod")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(env.checkout, "go.mod")); err != nil {
			t.Fatal(err)
		}
		_, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{})
		worker, _ := rootedTestWorker(t, env, requestRaw)
		if _, err := NewRootedInProcessClient(worker).MeasureRootedBuild(
			context.Background(), requestRaw, RootedInstalledMaxReturnedBytes); !errors.Is(err, ErrRootedInputDrift) {
			t.Fatalf("symlinked go.mod error = %v, want input drift", err)
		}
	})
	t.Run("go.sum symlink escape", func(t *testing.T) {
		env := rootedTestFixture(t)
		outside := filepath.Join(t.TempDir(), "go.sum")
		if err := os.WriteFile(outside, []byte(""), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(env.checkout, "go.sum")); err != nil {
			t.Fatal(err)
		}
		_, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{})
		worker, _ := rootedTestWorker(t, env, requestRaw)
		if _, err := NewRootedInProcessClient(worker).MeasureRootedBuild(
			context.Background(), requestRaw, RootedInstalledMaxReturnedBytes); !errors.Is(err, ErrRootedInputDrift) {
			t.Fatalf("symlinked go.sum error = %v, want input drift", err)
		}
	})
	t.Run("pinned file helper", func(t *testing.T) {
		root := t.TempDir()
		inside := filepath.Join(root, "inside.txt")
		outside := filepath.Join(t.TempDir(), "outside.txt")
		if err := os.WriteFile(inside, []byte("inside"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outside, []byte("outside"), 0o644); err != nil {
			t.Fatal(err)
		}
		escape := filepath.Join(root, "escape.txt")
		if err := os.Symlink(outside, escape); err != nil {
			t.Fatal(err)
		}
		alias := filepath.Join(root, "alias.txt")
		if err := os.Symlink(inside, alias); err != nil {
			t.Fatal(err)
		}
		pin := RootedInputPin{Root: root, TreeDigest: rootedTestTreeDigest(t, root)}
		tree := rootedTestTree(t, pin, DefaultRootedWorkerLimits())
		if _, err := rootedResolvePinnedFile(tree, escape, 1<<20); err == nil {
			t.Fatal("symlink escape resolved as a pinned file")
		}
		if raw, err := rootedReadPinnedFile(tree, alias, 1<<20); err != nil || string(raw) != "inside" {
			t.Fatalf("inside alias: %q, %v", raw, err)
		}
		if _, err := rootedResolvePinnedFile(tree, filepath.Join(root, "..", "outside.txt"), 1<<20); err == nil {
			t.Fatal("parent escape resolved as a pinned file")
		}
		if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		gitFile := filepath.Join(root, ".git", "secret.txt")
		if err := os.WriteFile(gitFile, []byte("unhashed"), 0o644); err != nil {
			t.Fatal(err)
		}
		// .git metadata is excluded from the t1 manifest, so its contents are
		// not authenticated and must never be accepted as a build input.
		if _, err := rootedReadPinnedFile(tree, gitFile, 1<<20); err == nil {
			t.Fatal(".git content was accepted as a pinned input")
		}
		gitAlias := filepath.Join(root, "git-alias.txt")
		if err := os.Symlink(gitFile, gitAlias); err != nil {
			t.Fatal(err)
		}
		if _, err := rootedReadPinnedFile(tree, gitAlias, 1<<20); err == nil {
			t.Fatal("symlink to .git content was accepted as a pinned input")
		}
	})
}

func TestRootedBuildWorkerCGOGap(t *testing.T) {
	env := rootedTestFixture(t)
	_, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{cgo: "1"})
	worker, _ := rootedTestWorker(t, env, requestRaw)
	envelope, err := NewRootedInProcessClient(worker).MeasureRootedBuild(
		context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}
	statement := rootedTestGap(t, envelope)
	if statement.Gap.Residuals[0].Reason != rootedproof.ResidualUnsupportedSelection {
		t.Fatalf("residual = %+v, want unsupported_selection", statement.Gap.Residuals[0])
	}

	worker = &RootedBuildWorker{cfg: RootedBuildWorkerConfig{Limits: env.limit}}
	raw := []byte(`{"ImportPath":"example.com/native","Name":"native","Standard":false,"Dir":"/nonexistent","CFiles":["native.c"]}`)
	records, err := decodeRootedPackages(raw, env.limit.MaxDecodedPackages)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worker.measureSelectedRows(context.Background(), records, nil, rootedVerifiedInputs{}); !errors.Is(err, errRootedUnsupportedSelection) {
		t.Fatalf("native-input selection error = %v, want unsupported selection", err)
	}
}

func TestRootedBuildWorkerStdlibDigest(t *testing.T) {
	rows := make([]rootedproof.SelectedFileRow, 0, 5000)
	for i := range 5000 {
		rows = append(rows, rootedproof.SelectedFileRow{
			Package: "std",
			Origin:  rootedproof.FileOriginStdlib,
			Path:    fmt.Sprintf("pkg%05d/file%05d.go", i, i),
			Digest:  strings.Repeat("ab", 32),
			Size:    1,
		})
	}
	selection, err := rootedStdlibSelection(strings.Repeat("cd", 32), rows)
	if err != nil {
		t.Fatalf("stdlib selection: %v", err)
	}
	domainOnly := rootedDomainDigest(rootedStdlibSelectionDomain, nil)
	if selection.Stream.Digest == domainOnly {
		t.Fatal("large stdlib selection collapsed to the domain-only digest")
	}
	changed := append([]rootedproof.SelectedFileRow(nil), rows...)
	changed[0].Size = 2
	other, err := rootedStdlibSelection(strings.Repeat("cd", 32), changed)
	if err != nil {
		t.Fatalf("changed stdlib selection: %v", err)
	}
	if other.Stream.Digest == selection.Stream.Digest {
		t.Fatal("distinct large stdlib selections share one digest")
	}
}

// TestRootedMemoryHelper is the child process used by the live process-memory
// regression. It is inert unless the parent sets the helper environment.
func TestRootedMemoryHelper(t *testing.T) {
	if os.Getenv("IZYAN_ROOTED_FSIZE_HELPER") == "1" {
		path := os.Getenv("IZYAN_ROOTED_FSIZE_PATH")
		if err := os.WriteFile(path, make([]byte, 4096), 0o644); err != nil {
			os.Exit(7)
		}
		os.Exit(0)
	}
	if os.Getenv("IZYAN_ROOTED_MEMORY_HELPER") != "1" {
		return
	}
	buf := make([]byte, 64<<20)
	for i := range buf {
		buf[i] = byte(i)
	}
	rootedMemoryHelperSink = buf
	time.Sleep(5 * time.Second)
}

var rootedMemoryHelperSink []byte

func TestRootedBuildWorkerLiveLimits(t *testing.T) {
	t.Run("scratch monitor cancels during execution", func(t *testing.T) {
		root := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		monitor := startRootedScratchMonitor(root, 128, cancel)
		defer monitor.stop()
		if err := os.WriteFile(filepath.Join(root, "payload.bin"), make([]byte, 4096), 0o644); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for !monitor.exceededLimit() {
			if time.Now().After(deadline) {
				t.Fatal("scratch monitor did not enforce the live ceiling")
			}
			time.Sleep(5 * time.Millisecond)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("scratch monitor did not cancel the work context")
		}
	})

	t.Run("process memory monitor kills the child", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		runner := rootedExecRunner{maxMemory: 8 << 20}
		err = runner.Run(ctx, RootedCommandSpec{
			Path:   exe,
			Args:   []string{"-test.run=^TestRootedMemoryHelper$"},
			Env:    append(os.Environ(), "IZYAN_ROOTED_MEMORY_HELPER=1"),
			Stdout: io.Discard,
			Stderr: io.Discard,
		})
		if !errors.Is(err, errRootedMemoryLimit) {
			t.Fatalf("memory-limited child error = %v, want live memory limit", err)
		}
	})

	t.Run("rss probe", func(t *testing.T) {
		rss, err := rootedProcessRSS(os.Getpid())
		if err != nil || rss <= 0 {
			t.Fatalf("rss probe = %d, %v", rss, err)
		}
	})
}

// rootedBlockingRunner waits for the request context to end. It is used only
// to prove the server ties measurement work to the connection lifetime.
type rootedBlockingRunner struct {
	started     chan struct{}
	canceled    chan struct{}
	once        sync.Once
	deadlineMu  sync.Mutex
	deadline    time.Time
	hasDeadline bool
}

func newRootedBlockingRunner() *rootedBlockingRunner {
	return &rootedBlockingRunner{started: make(chan struct{}), canceled: make(chan struct{})}
}

func (r *rootedBlockingRunner) Run(ctx context.Context, _ RootedCommandSpec) error {
	r.once.Do(func() { close(r.started) })
	r.deadlineMu.Lock()
	r.deadline, r.hasDeadline = ctx.Deadline()
	r.deadlineMu.Unlock()
	<-ctx.Done()
	close(r.canceled)
	return ctx.Err()
}

func rootedTestBlockingSocketWorker(t *testing.T) (*RootedBuildWorker, []byte, *rootedBlockingRunner) {
	t.Helper()
	_, toolchainVer, _ := rootedTestToolchain(t)
	base := t.TempDir()
	checkout := filepath.Join(base, "checkout")
	store := filepath.Join(base, "store")
	toolchain := filepath.Join(base, "toolchain")
	for _, dir := range []string{checkout, store, filepath.Join(toolchain, "bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rootedTestWriteFile(t, checkout, "go.mod", "module example.com/deadlinefixture\n\ngo 1.25.0\n")
	rootedTestWriteFile(t, checkout, "fixture.go", "package deadlinefixture\n")
	if err := os.WriteFile(filepath.Join(toolchain, "bin", "go"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolchain, "VERSION"), []byte(toolchainVer+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	checkoutPin := RootedInputPin{Root: checkout, TreeDigest: rootedTestTreeDigest(t, checkout)}
	storePin := RootedInputPin{Root: store, TreeDigest: rootedTestTreeDigest(t, store)}
	fakeToolchain := RootedToolchainPin{Root: toolchain, TreeDigest: rootedTestTreeDigest(t, toolchain), Version: toolchainVer}
	limits := DefaultRootedWorkerLimits()
	build := rootedproof.ExpectedBuild{
		MeasuredIdentity:  strings.Repeat("0", 64),
		EffectiveIdentity: strings.Repeat("0", 64),
		Toolchain:         rootedproof.ToolchainPin{Version: fakeToolchain.Version, Digest: fakeToolchain.TreeDigest},
		GOOS:              runtime.GOOS,
		GOARCH:            runtime.GOARCH,
		Tags:              []string{},
		PlatformFeatures:  RootedPlatformFeatures(runtime.GOARCH),
		CGO:               "0",
		ModuleMode:        "readonly",
		WorkspaceMode:     "off",
		VendorMode:        "off",
		OverlayPolicy:     "none",
		Replacements:      []rootedproof.Replacement{},
		Language:          rootedproof.LanguagePolicy{GoVersion: "1.25.0", Experiments: []string{}, SourceSelection: "go_directive"},
		PackageArgv:       []string{"list", "-deps", "-json", "-mod=readonly", "."},
		ModuleArgv:        []string{"list", "-m", "-json", "-mod=readonly", "all"},
	}
	measured, effective, err := RootedBuildIdentities(RootedBuildIdentityInputs{
		Toolchain: fakeToolchain, Checkout: checkoutPin, ModuleStore: storePin,
		Build: build, MainModulePath: "example.com/deadlinefixture",
	})
	if err != nil {
		t.Fatal(err)
	}
	build.MeasuredIdentity, build.EffectiveIdentity = measured, effective
	request := rootedproof.BuildRequest{
		Schema:      rootedproof.SchemaBuildRequest,
		Variant:     rootedproof.VariantOperation,
		Observation: rootedproof.ObservationIdentity{RunID: "run", Attempt: 1, SessionID: "session", Role: "triage", Phase: "pass-one", Tool: "rooted-build-attestation", ObservationID: "obs"},
		PolicyEpoch: "epoch-rooted-1",
		Case: rootedproof.BuildCaseScope{
			FindingID: "finding", InputDigest: rootedTestDigest("input"), ContentDigest: checkoutPin.TreeDigest,
			Revision: "rev", PreparedScopeDigest: rootedTestDigest("scope"),
			TargetIdentity: runtime.GOOS + "/" + runtime.GOARCH, ProfileDigest: rootedTestDigest("profile"),
		},
		Configuration: rootedproof.ConfigurationPolicy{Digest: rootedTestDigest("config"), Mode: rootedproof.ConfigurationSourceDefaultsOnly},
		Root:          rootedproof.BuildRoot{Kind: rootedproof.BuildRootLibraryAPI, ModuleRoot: ".", Entrypoint: ".", ImportPath: "example.com/deadlinefixture"},
		Build:         build,
		Inputs: rootedproof.BuildInputs{
			AdvisoryDigest: rootedTestDigest("advisory"), ReviewedMaterialDigests: []string{}, AffectedIndices: []int{0},
			BranchUniverse: []rootedproof.BranchKey{}, ServicedKeys: []rootedproof.BranchKey{},
			LookupKeys: []rootedproof.LookupKey{{Kind: rootedproof.LookupPackage, Key: "example.com/deadlinefixture"}},
		},
		Operation: &rootedproof.OperationBuildPins{RequirementHashes: []string{}},
	}
	requestRaw, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootedproof.DecodeBuildRequest(requestRaw); err != nil {
		t.Fatalf("deadline request is not valid: %v", err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runner := newRootedBlockingRunner()
	worker, err := NewRootedBuildWorker(RootedBuildWorkerConfig{
		Attempt: 1, ExpectedRequest: requestRaw, Checkout: checkoutPin, ModuleStore: storePin,
		Toolchain: fakeToolchain, ScratchRoot: t.TempDir(), TrustEpoch: "epoch-rooted-1",
		KeyID: "deadline-key", PrivateKey: privateKey, Limits: limits, Runner: runner,
	})
	if err != nil {
		t.Fatal(err)
	}
	return worker, requestRaw, runner
}

func rootedTestBlockingServer(t *testing.T, worker *RootedBuildWorker) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "izrm-sock")
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, stopServe := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- ServeRootedMeasurement(serveCtx, listener, worker) }()
	t.Cleanup(func() {
		stopServe()
		_ = listener.Close()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
		_ = os.RemoveAll(dir)
	})
	return socket
}

func TestRootedBuildWorkerSocketDeadline(t *testing.T) {
	worker, requestRaw, runner := rootedTestBlockingSocketWorker(t)
	socket := rootedTestBlockingServer(t, worker)
	client := RootedSocketClient{SocketPath: socket, Timeout: time.Second}
	requestCtx, cancelRequest := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancelRequest()
	if _, err := client.MeasureRootedBuild(requestCtx, requestRaw, RootedInstalledMaxReturnedBytes); err == nil {
		t.Fatal("deadline-bound measurement unexpectedly succeeded")
	}
	select {
	case <-runner.started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never started the blocked command")
	}
	select {
	case <-runner.canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("worker kept running after the caller disconnected")
	}
	runner.deadlineMu.Lock()
	hasDeadline := runner.hasDeadline
	runner.deadlineMu.Unlock()
	if !hasDeadline {
		t.Fatal("blocked command received no request-scoped deadline")
	}
}

func TestRootedBuildWorkerClientCancellation(t *testing.T) {
	worker, requestRaw, runner := rootedTestBlockingSocketWorker(t)
	socket := rootedTestBlockingServer(t, worker)
	client := RootedSocketClient{SocketPath: socket, Timeout: 30 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.MeasureRootedBuild(ctx, requestRaw, RootedInstalledMaxReturnedBytes)
		done <- err
	}()
	select {
	case <-runner.started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never started the blocked command")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled client error = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client did not close the connection on cancellation")
	}
	select {
	case <-runner.canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("worker kept running after cancellation")
	}
}

// rootedTestRealRemoteFixture provisions a small file-based module proxy and
// lets the Go command itself write go.sum. The measurement therefore proves
// compatibility with Go's real /go.mod checksum rule, not with a test helper.
func rootedTestRealRemoteFixture(t *testing.T) (rootedTestEnv, []rootedproof.LookupKey) {
	t.Helper()
	env := rootedTestFixture(t)
	env.moduleStore = t.TempDir()
	coord := module.Version{Path: "example.com/rooteddep", Version: "v1.0.0"}
	depGoMod := []byte("module " + coord.Path + "\n\ngo 1.25.0\n")
	depFiles := map[string]string{
		"go.mod": string(depGoMod),
		"dep.go": "package rooteddep\n\n// Name returns the pinned dependency identity.\nfunc Name() string { return \"dep\" }\n",
	}
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	names := make([]string, 0, len(depFiles))
	for name := range depFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		writer, err := zw.Create(coord.Path + "@" + coord.Version + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(depFiles[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	proxy := t.TempDir()
	versionDir := filepath.Join(proxy, filepath.FromSlash(coord.Path), "@v")
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, body []byte) {
		if err := os.WriteFile(filepath.Join(versionDir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("list", []byte(coord.Version+"\n"))
	write(coord.Version+".info", []byte(`{"Version":"v1.0.0","Time":"2025-01-01T00:00:00Z"}`))
	write(coord.Version+".mod", depGoMod)
	write(coord.Version+".zip", zipBuf.Bytes())

	rootedTestWriteFile(t, env.checkout, "go.mod", `module `+rootedFixtureModule+`

go 1.25.0

require `+coord.Path+` `+coord.Version+`
`)
	rootedTestWriteFile(t, env.checkout, "main.go", `package main

import (
	"fmt"

	"`+coord.Path+`"
	"`+rootedFixtureModule+`/middleware"
)

func main() {
	fmt.Println(rooteddep.Name(), middleware.Message(), middleware.Note)
}
`)
	scratch := t.TempDir()
	for _, dir := range []string{"home", "tmp", "gocache", "gopath"} {
		if err := os.Mkdir(filepath.Join(scratch, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, _, toolchainPin := rootedTestPins(t, env)
	cmd := exec.Command(filepath.Join(toolchainPin.Root, "bin", "go"), "mod", "tidy")
	cmd.Dir = env.checkout
	cmd.Env = []string{
		"PATH=" + filepath.Join(toolchainPin.Root, "bin"),
		"HOME=" + filepath.Join(scratch, "home"),
		"TMPDIR=" + filepath.Join(scratch, "tmp"),
		"GOROOT=" + toolchainPin.Root,
		"GOTOOLCHAIN=local",
		"GOENV=off",
		"GOFLAGS=",
		"GOPROXY=file://" + filepath.ToSlash(proxy),
		"GOSUMDB=off",
		"GO111MODULE=on",
		"GOMODCACHE=" + env.moduleStore,
		"GOPATH=" + filepath.Join(scratch, "gopath"),
		"GOCACHE=" + filepath.Join(scratch, "gocache"),
		"GOWORK=off",
		"GOOS=" + runtime.GOOS,
		"GOARCH=" + runtime.GOARCH,
		"CGO_ENABLED=0",
		"GOEXPERIMENT=",
		"GOTELEMETRY=off",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, out)
	}
	// A file proxy download does not always persist the .info cache entry,
	// and an offline `go list -m all` requires it. Provision it before the
	// store pin is captured.
	infoSrc := filepath.Join(proxy, filepath.FromSlash(coord.Path), "@v", coord.Version+".info")
	infoDst := filepath.Join(env.moduleStore, "cache", "download", filepath.FromSlash(coord.Path), "@v", coord.Version+".info")
	if err := os.MkdirAll(filepath.Dir(infoDst), 0o755); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(infoSrc); err == nil {
		if err := os.WriteFile(infoDst, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Go makes module-cache files and directories read-only; make the test
	// tree removable before t.TempDir's cleanup runs.
	t.Cleanup(func() {
		_ = filepath.WalkDir(env.moduleStore, func(path string, _ os.DirEntry, walkErr error) error {
			if walkErr == nil {
				_ = os.Chmod(path, 0o755)
			}
			return nil
		})
	})
	goSum, err := os.ReadFile(filepath.Join(env.checkout, "go.sum"))
	if err != nil {
		t.Fatalf("go.sum: %v", err)
	}
	modH1, err := rootedGoModH1(depGoMod)
	if err != nil {
		t.Fatal(err)
	}
	want := coord.Path + " " + coord.Version + "/go.mod " + modH1
	if !strings.Contains(string(goSum), want) {
		t.Fatalf("go.sum does not carry the literal go.mod checksum %q", want)
	}
	extra := []rootedproof.LookupKey{
		{Kind: rootedproof.LookupPackage, Key: coord.Path},
		{Kind: rootedproof.LookupRootedOwnerDeclared, Key: coord.Path},
		{Kind: rootedproof.LookupRootedOwnerEffective, Key: coord.Path},
		{Kind: rootedproof.LookupSelectedFile, Package: coord.Path, Key: "dep.go"},
		{Kind: rootedproof.LookupSelectedModule, Key: coord.Path},
		{Kind: rootedproof.LookupSelectedModulePath, Key: coord.Path},
	}
	return env, extra
}

func TestRootedBuildWorkerRealRemoteModule(t *testing.T) {
	env, extra := rootedTestRealRemoteFixture(t)
	request, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{extraLookups: extra})
	worker, policy := rootedTestWorker(t, env, requestRaw)
	envelope, err := NewRootedInProcessClient(worker).MeasureRootedBuild(
		context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}
	verified, err := rootedproof.VerifyBuildAttestation(request, policy, envelope)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verified.Outcome() != rootedproof.BuildComplete {
		t.Fatalf("outcome = %s, residuals = %+v", verified.Outcome(), verified.Residuals())
	}
	for _, key := range extra {
		result, err := verified.Lookup(key)
		if err != nil || result.Membership == nil {
			t.Fatalf("remote lookup %v: %v", key, err)
		}
	}
	if strings.Contains(string(envelope), "example.com/rooteddep@v1.0.0") {
		t.Fatal("envelope leaks a module-cache path form")
	}
}

func TestRootedBuildWorkerHardLimits(t *testing.T) {
	t.Run("probe applies defaults", func(t *testing.T) {
		limits := DefaultRootedWorkerLimits()
		if err := rootedProbeHardLimits(limits.MaxProcessMemoryBytes, limits.MaxScratchBytes); err != nil {
			t.Fatalf("default hard-limit probe: %v", err)
		}
	})
	t.Run("probe failure is typed", func(t *testing.T) {
		limits := DefaultRootedWorkerLimits()
		if err := rootedProbeHardLimitsWith("/nonexistent/rooted/sh", limits.MaxProcessMemoryBytes, limits.MaxScratchBytes); err == nil {
			t.Fatal("missing limiter shell was accepted")
		}
	})
	t.Run("worker refuses when hard limits are unavailable", func(t *testing.T) {
		env := rootedTestFixture(t)
		_, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{})
		cfg := rootedTestWorkerConfig(t, env, requestRaw)
		worker, err := NewRootedBuildWorker(cfg)
		if err != nil {
			t.Fatal(err)
		}
		worker.hardLimitsErr = errors.New("injected hard-limit probe failure")
		envelope, err := NewRootedInProcessClient(worker).MeasureRootedBuild(
			context.Background(), requestRaw, RootedInstalledMaxReturnedBytes)
		if err != nil {
			t.Fatalf("measure: %v", err)
		}
		statement := rootedTestGap(t, envelope)
		if statement.Gap.Residuals[0].Reason != rootedproof.ResidualLiveLimit {
			t.Fatalf("residual = %+v, want live_limit", statement.Gap.Residuals[0])
		}
	})
	t.Run("hard file-size ceiling stops an oversized write", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "oversized.bin")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		runner := rootedExecRunner{maxMemory: DefaultRootedWorkerLimits().MaxProcessMemoryBytes, maxScratch: 1024}
		err = runner.Run(ctx, RootedCommandSpec{
			Path: exe,
			Args: []string{"-test.run=^TestRootedMemoryHelper$"},
			Env: append(os.Environ(),
				"IZYAN_ROOTED_FSIZE_HELPER=1",
				"IZYAN_ROOTED_FSIZE_PATH="+path,
			),
			Stdout: io.Discard,
			Stderr: io.Discard,
		})
		if err == nil {
			t.Fatal("oversized write under the hard file-size ceiling succeeded")
		}
		if info, statErr := os.Stat(path); statErr == nil && info.Size() > 1024 {
			t.Fatalf("hard file-size ceiling allowed %d bytes", info.Size())
		}
	})
}

func TestRootedBuildWorkerToolchainVersionAuth(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "go"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	versionPath := filepath.Join(root, "VERSION")
	if err := os.WriteFile(versionPath, []byte("go1.0\ntime 2025-01-01\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pin := func() (RootedInputPin, rootedPinnedTree) {
		p := RootedInputPin{Root: root, TreeDigest: rootedTestTreeDigest(t, root)}
		return p, rootedTestTree(t, p, DefaultRootedWorkerLimits())
	}
	_, tree := pin()
	worker := &RootedBuildWorker{cfg: RootedBuildWorkerConfig{
		Toolchain: RootedToolchainPin{Root: root, TreeDigest: rootedTestTreeDigest(t, root), Version: "go1.0"},
	}}
	// The worker's pin digest and the tree pin must agree; rebuild the tree
	// from the worker's exact pin.
	tree = rootedTestTree(t, RootedInputPin{Root: root, TreeDigest: worker.cfg.Toolchain.TreeDigest}, DefaultRootedWorkerLimits())
	if err := worker.verifyToolchainLabel(tree); err != nil {
		t.Fatalf("regular VERSION: %v", err)
	}

	inside := filepath.Join(root, "version-real.txt")
	if err := os.WriteFile(inside, []byte("go1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(versionPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inside, versionPath); err != nil {
		t.Fatal(err)
	}
	tree = rootedTestTree(t, RootedInputPin{Root: root, TreeDigest: rootedTestTreeDigest(t, root)}, DefaultRootedWorkerLimits())
	if err := worker.verifyToolchainLabel(tree); err != nil {
		t.Fatalf("inside symlink VERSION should be authenticated: %v", err)
	}

	outside := filepath.Join(t.TempDir(), "VERSION")
	if err := os.WriteFile(outside, []byte("go1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(versionPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, versionPath); err != nil {
		t.Fatal(err)
	}
	tree = rootedTestTree(t, RootedInputPin{Root: root, TreeDigest: rootedTestTreeDigest(t, root)}, DefaultRootedWorkerLimits())
	if err := worker.verifyToolchainLabel(tree); !errors.Is(err, ErrRootedToolchainUntrusted) {
		t.Fatalf("outside VERSION symlink error = %v, want toolchain refusal", err)
	}

	gitVersion := filepath.Join(root, ".git", "VERSION")
	if err := os.MkdirAll(filepath.Dir(gitVersion), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gitVersion, []byte("go1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(versionPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(gitVersion, versionPath); err != nil {
		t.Fatal(err)
	}
	tree = rootedTestTree(t, RootedInputPin{Root: root, TreeDigest: rootedTestTreeDigest(t, root)}, DefaultRootedWorkerLimits())
	if err := worker.verifyToolchainLabel(tree); !errors.Is(err, ErrRootedToolchainUntrusted) {
		t.Fatalf(".git VERSION error = %v, want toolchain refusal", err)
	}
}

func TestRootedBuildWorkerEncoderEnvelopeTooLarge(t *testing.T) {
	env := rootedTestFixture(t)
	request, requestRaw := rootedTestRequest(t, env, rootedTestRequestOptions{})
	cfg := rootedTestWorkerConfig(t, env, requestRaw)
	worker, err := NewRootedBuildWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gap, err := rootedGapSelection(request, rootedproof.ResidualLiveLimit, rootedproof.MissingCompletion)
	if err != nil {
		t.Fatal(err)
	}
	statement := rootedproof.BuildStatement{
		Variant:             request.Variant,
		Observation:         request.Observation,
		TrustEpoch:          worker.cfg.TrustEpoch,
		KeyID:               worker.cfg.KeyID,
		Semantics:           rootedproof.SelectionSemantics,
		MeasuredBuildDigest: request.Build.MeasuredIdentity,
		InputDigest:         request.Case.InputDigest,
		Outcome:             rootedproof.BuildGap,
		Gap:                 &gap,
	}
	openings := make([]rootedproof.TableOpening, 0, 600)
	for range 600 {
		openings = append(openings, rootedproof.TableOpening{
			Table:  rootedproof.TablePackages,
			Key:    strings.Repeat("a", 400),
			Kind:   rootedproof.OpeningNonmembership,
			Leaves: []rootedproof.OpeningLeaf{},
			Paths:  [][]string{},
		})
	}
	if _, err := worker.signRootedEnvelope(request, statement, openings, RootedInstalledMaxReturnedBytes); !errors.Is(err, ErrRootedEnvelopeTooLarge) {
		t.Fatalf("oversized canonical envelope error = %v, want ErrRootedEnvelopeTooLarge", err)
	}
}

func TestRootedBuildWorkerSocketEnvelopeTooLarge(t *testing.T) {
	worker, requestRaw, _ := rootedTestBlockingSocketWorker(t)
	worker.runner = &rootedTestRunner{failOn: 1}
	socket := rootedTestBlockingServer(t, worker)
	client := RootedSocketClient{SocketPath: socket, Timeout: 10 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := client.MeasureRootedBuild(ctx, requestRaw, 64); !errors.Is(err, ErrRootedEnvelopeTooLarge) {
		t.Fatalf("socket envelope refusal error = %v, want ErrRootedEnvelopeTooLarge", err)
	}
}
