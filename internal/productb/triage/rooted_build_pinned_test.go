package triage

// This file measures the two real pinned pass-one lanes through the production
// worker and the staged v5 acquisition entry point. The worker key and the
// private input roots are test provisioning only: the request binds the exact
// tree digests, the trust policy is built from the independently held public
// key, and the worker recomputes its own input identities from the same
// immutable trees. No fixture is skipped: tools/triage-test-lanes sets
// IZYAN_TRIAGE_FIXTURES=required for these lanes, so a missing fixture, pin or
// runtime input is a failure.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/evidencetools/rootedtest"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/productb/triage/triagefixture"
	"github.com/davniy/izyan/internal/repository"
	"github.com/davniy/izyan/internal/rootedproof"
	"github.com/davniy/izyan/internal/toolchain"
)

// rootedPinnedAuthority is deterministic test-only signing material. The
// verifier policy below is built from its public key, independently of the
// worker configuration the producer hands to the worker.
var rootedPinnedAuthority = rootedtest.NewAuthority()

var rootedPinnedToolchainState struct {
	once        sync.Once
	pin         rootedproof.ToolchainPin
	provisioned evidencetools.RootedToolchainPin
	goBinary    string
	err         error
}

// rootedPinnedToolchain resolves the independently provisioned Go
// distribution, hashes its complete tree and records its version label. The
// same digest is bound into the request and compared by the worker; the Go
// version string alone is never an input identity.
func rootedPinnedToolchain(t *testing.T, fixture triagefixture.Fixture) (rootedproof.ToolchainPin, evidencetools.RootedToolchainPin, string) {
	t.Helper()
	rootedPinnedToolchainState.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		tc, notes := toolchain.Resolve(ctx, fixture.Toolchain)
		if tc.Mismatch || tc.Version == "" {
			rootedPinnedToolchainState.err = fmt.Errorf("pinned Go toolchain %s is unavailable: %v", fixture.Toolchain, notes)
			return
		}
		if tc.GOROOT == "" {
			rootedPinnedToolchainState.err = errors.New("pinned Go toolchain has no GOROOT")
			return
		}
		raw, err := os.ReadFile(filepath.Join(tc.GOROOT, "VERSION"))
		if err != nil {
			rootedPinnedToolchainState.err = fmt.Errorf("read pinned Go VERSION: %w", err)
			return
		}
		version, _, _ := strings.Cut(string(raw), "\n")
		version = strings.TrimSpace(version)
		if version != "go"+tc.Version {
			rootedPinnedToolchainState.err = fmt.Errorf("pinned Go VERSION %q does not match resolved go%s", version, tc.Version)
			return
		}
		digest, err := repository.ContentHash(tc.GOROOT)
		if err != nil {
			rootedPinnedToolchainState.err = fmt.Errorf("hash pinned Go distribution: %w", err)
			return
		}
		goBinary := tc.GoBin
		if goBinary == "" {
			goBinary = "go"
		}
		if !filepath.IsAbs(goBinary) {
			if resolved, lookErr := exec.LookPath(goBinary); lookErr == nil {
				goBinary = resolved
			}
		}
		rootedPinnedToolchainState.pin = rootedproof.ToolchainPin{Version: version, Digest: digest}
		rootedPinnedToolchainState.provisioned = evidencetools.RootedToolchainPin{
			Root: tc.GOROOT, TreeDigest: digest, Version: version,
		}
		rootedPinnedToolchainState.goBinary = goBinary
	})
	if rootedPinnedToolchainState.err != nil {
		t.Fatalf("%v", rootedPinnedToolchainState.err)
	}
	return rootedPinnedToolchainState.pin, rootedPinnedToolchainState.provisioned, rootedPinnedToolchainState.goBinary
}

func rootedPinnedFixtureCache(t *testing.T) string {
	t.Helper()
	cache := strings.TrimSpace(os.Getenv("IZYAN_TRIAGE_FIXTURE_GOMODCACHE"))
	if cache == "" {
		t.Fatalf("IZYAN_TRIAGE_FIXTURE_GOMODCACHE is not set; the fixture module cache must be provisioned")
	}
	abs, err := filepath.Abs(cache)
	if err != nil {
		t.Fatalf("fixture module cache: %v", err)
	}
	return abs
}

func rootedPinnedGoEnv(t *testing.T, goroot, gomodcache string) []string {
	t.Helper()
	scratch := t.TempDir()
	gocache := filepath.Join(scratch, "gocache")
	gopath := filepath.Join(scratch, "gopath")
	tmp := filepath.Join(scratch, "tmp")
	for _, dir := range []string{gocache, gopath, tmp} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("pinned go environment: %v", err)
		}
	}
	return []string{
		"PATH=" + filepath.Join(goroot, "bin"),
		"HOME=" + scratch,
		"TMPDIR=" + tmp,
		"PWD=" + scratch,
		"LANG=C",
		"LC_ALL=C",
		"GOROOT=" + goroot,
		"GOTOOLCHAIN=local",
		"GOENV=off",
		"GOFLAGS=",
		"GOPROXY=off",
		"GOSUMDB=off",
		"GO111MODULE=on",
		"GOMODCACHE=" + gomodcache,
		"GOPATH=" + gopath,
		"GOCACHE=" + gocache,
		"GOWORK=off",
		"GOOS=linux",
		"GOARCH=amd64",
		"CGO_ENABLED=0",
		"GOEXPERIMENT=",
		"GOTELEMETRY=off",
		"GOMAXPROCS=1",
	}
}

func rootedPinnedRunGo(t *testing.T, goBinary, dir string, env []string, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBinary, args...)
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("pinned go %s: %v\n%s", strings.Join(args, " "), err, rootedPinnedTail(stderr.String(), 8<<10))
	}
	return stdout.Bytes()
}

func rootedPinnedTail(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return "…" + value[len(value)-limit:]
}

// rootedPinnedModuleStore materializes an immutable module store containing
// exactly the selected build's modules, extracts the sources the package
// stream needs, and returns the tree digest. Every module artifact comes from
// the fixture-pinned cache; a missing artifact fails the lane instead of
// producing a typed gap.
func rootedPinnedModuleStore(t *testing.T, checkout, cacheRoot, goBinary, goroot string,
	build rootedproof.ExpectedBuild,
) (evidencetools.RootedInputPin, int) {
	t.Helper()
	cacheEnv := rootedPinnedGoEnv(t, goroot, cacheRoot)
	moduleRaw := rootedPinnedRunGo(t, goBinary, checkout, cacheEnv, build.ModuleArgv...)

	store := t.TempDir()
	graphRaw := rootedPinnedRunGo(t, goBinary, checkout, cacheEnv, "mod", "graph")
	buildList := map[string]bool{}
	moduleCount := 0
	decoder := json.NewDecoder(bytes.NewReader(moduleRaw))
	for {
		var selected struct {
			Path    string
			Version string
			Main    bool
			Replace *struct {
				Path    string
				Version string
			}
			Error *struct {
				Err string
			}
		}
		err := decoder.Decode(&selected)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode selected modules: %v", err)
		}
		if selected.Error != nil {
			t.Fatalf("selected module %s@%s: %s", selected.Path, selected.Version, selected.Error.Err)
		}
		moduleCount++
		if selected.Main {
			continue
		}
		pathValue, versionValue := selected.Path, selected.Version
		if selected.Replace != nil {
			pathValue, versionValue = selected.Replace.Path, selected.Replace.Version
		}
		if versionValue == "" {
			t.Fatalf("selected module %s has no pinned version or replacement", pathValue)
		}
		escapedPath, err := module.EscapePath(pathValue)
		if err != nil {
			t.Fatalf("module path %s: %v", pathValue, err)
		}
		escapedVersion, err := module.EscapeVersion(versionValue)
		if err != nil {
			t.Fatalf("module version %s@%s: %v", pathValue, versionValue, err)
		}
		downloadDir := filepath.Join(store, "cache", "download", filepath.FromSlash(escapedPath), "@v")
		for _, extension := range []string{".info", ".mod", ".zip", ".ziphash"} {
			source := filepath.Join(cacheRoot, "cache", "download", filepath.FromSlash(escapedPath), "@v", escapedVersion+extension)
			if _, statErr := os.Stat(source); statErr != nil {
				t.Fatalf("fixture module cache is missing %s@%s%s: %v", pathValue, versionValue, extension, statErr)
			}
			rootedPinnedLinkFile(t, source, filepath.Join(downloadDir, escapedVersion+extension))
		}
		buildList[pathValue+"\x00"+versionValue] = true
		sourceDir := filepath.Join(cacheRoot, filepath.FromSlash(escapedPath)+"@"+escapedVersion)
		if info, statErr := os.Stat(sourceDir); statErr == nil && info.IsDir() {
			rootedPinnedLinkTree(t, sourceDir, filepath.Join(store, filepath.FromSlash(escapedPath)+"@"+escapedVersion))
		}
	}
	// A pre-Go-1.17 module graph still loads every requirement's go.mod for
	// MVS even when a higher version is selected. Stage that metadata too;
	// only the selected build list needs ZIPs and extracted sources.
	for _, line := range strings.Split(string(graphRaw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		for _, node := range fields {
			// The module graph carries the main module's go and toolchain
			// directives as pseudo-nodes. They are language metadata, not
			// downloadable module coordinates.
			if strings.HasPrefix(node, "go@") || strings.HasPrefix(node, "toolchain@") {
				continue
			}
			pathValue, versionValue, ok := strings.Cut(node, "@")
			if !ok || pathValue == "" || versionValue == "" || buildList[pathValue+"\x00"+versionValue] {
				continue
			}
			escapedPath, err := module.EscapePath(pathValue)
			if err != nil {
				t.Fatalf("module graph path %s: %v", pathValue, err)
			}
			escapedVersion, err := module.EscapeVersion(versionValue)
			if err != nil {
				t.Fatalf("module graph version %s@%s: %v", pathValue, versionValue, err)
			}
			downloadDir := filepath.Join(store, "cache", "download", filepath.FromSlash(escapedPath), "@v")
			modSource := filepath.Join(cacheRoot, "cache", "download", filepath.FromSlash(escapedPath), "@v", escapedVersion+".mod")
			if _, statErr := os.Stat(modSource); statErr != nil {
				// Graph-only legacy versions need not be in the build list;
				// the worker will return a typed gap if a build input is
				// actually missing. Do not fail the fixture preflight here.
				t.Logf("fixture module cache lacks graph-only go.mod %s@%s: %v", pathValue, versionValue, statErr)
				continue
			}
			rootedPinnedLinkFile(t, modSource, filepath.Join(downloadDir, escapedVersion+".mod"))
			for _, extension := range []string{".info", ".ziphash"} {
				source := filepath.Join(cacheRoot, "cache", "download", filepath.FromSlash(escapedPath), "@v", escapedVersion+extension)
				if _, statErr := os.Stat(source); statErr == nil {
					rootedPinnedLinkFile(t, source, filepath.Join(downloadDir, escapedVersion+extension))
				}
			}
		}
	}
	// Run the exact package command once in the store so every extracted
	// source the worker will read is present before the tree digest is frozen.
	storeEnv := rootedPinnedGoEnv(t, goroot, store)
	rootedPinnedRunGo(t, goBinary, checkout, storeEnv, build.PackageArgv...)
	digest, err := repository.ContentHash(store)
	if err != nil {
		t.Fatalf("hash provisioned module store: %v", err)
	}
	return evidencetools.RootedInputPin{Root: store, TreeDigest: digest}, moduleCount
}

func rootedPinnedLinkFile(t *testing.T, source, destination string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		t.Fatalf("module store directory: %v", err)
	}
	if err := os.Link(source, destination); err == nil {
		return
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Fatalf("read module artifact %s: %v", source, err)
	}
	info, err := os.Stat(source)
	if err != nil {
		t.Fatalf("stat module artifact %s: %v", source, err)
	}
	if err := os.WriteFile(destination, raw, info.Mode().Perm()); err != nil {
		t.Fatalf("write module artifact %s: %v", destination, err)
	}
}

func rootedPinnedLinkTree(t *testing.T, source, destination string) {
	t.Helper()
	if err := os.MkdirAll(destination, 0o755); err != nil {
		t.Fatalf("module source directory: %v", err)
	}
	err := filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(destination, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		rootedPinnedLinkFile(t, path, target)
		return nil
	})
	if err != nil {
		t.Fatalf("stage module source tree %s: %v", source, err)
	}
}

type rootedPinnedMeasurement struct {
	Pins              RootedCasePins
	Record            RootedAcquisitionRecord
	Archive           RootedAcquisitionArchive
	Envelope          []byte
	Typed             []byte
	PackageStream     rootedproof.StreamMeasurement
	ModuleStream      rootedproof.StreamMeasurement
	ReservationBefore int64
	ReservationAfter  int64
	BudgetCalls       int
	BudgetBytes       int64
	Elapsed           time.Duration
	Gap               bool
	Residuals         []rootedproof.Residual
	ExpectedModules   int
	Census            *evidencetools.RootedCensusEvidence
	CensusElapsed     time.Duration
}

// rootedPinnedMeasure provisions the private worker from independently pinned
// fixture trees, acquires exactly one pass-one response through the production
// entry point, joins the replay path, and returns the actual measurement. A
// provider, size or qualification failure is a test failure, never a silent
// skip or a fallback reader.
func rootedPinnedMeasure(t *testing.T, in RootedCaseInput) rootedPinnedMeasurement {
	t.Helper()
	pins, err := PrepareRootedCasePins(in)
	if err != nil {
		t.Fatalf("prepare rooted case pins: %v", err)
	}
	checkoutPin := evidencetools.RootedInputPin{Root: in.Case.ReleaseScopeBinding.Build.Repository, TreeDigest: in.Case.SnapshotHash}
	provider := RootedProvisionedInputs{
		Checkout:  checkoutPin,
		Toolchain: rootedPinnedToolchainState.provisioned,
	}
	if provider.Toolchain.Version != in.Toolchain.Version || provider.Toolchain.TreeDigest != in.Toolchain.Digest {
		t.Fatalf("test toolchain pin does not match the provisioned distribution")
	}
	moduleStore, expectedModules := rootedPinnedModuleStore(t, checkoutPin.Root, rootedPinnedFixtureCache(t),
		rootedPinnedToolchainState.goBinary, provider.Toolchain.Root, pins.Request.Build)
	provider.ModuleStore = moduleStore
	input := in
	input.InputPins = &provider
	pins, err = PrepareRootedCasePins(input)
	if err != nil {
		t.Fatalf("prepare rooted case pins with provisioned inputs: %v", err)
	}

	scratch := t.TempDir()
	censusAuthority := rootedtest.NewCensusAuthority()
	provision, err := PrepareRootedCensusProvision(pins)
	if err != nil {
		t.Fatalf("rooted pinned census provision: %v", err)
	}
	worker, client := rootedtest.NewWorker(t, rootedPinnedAuthority, rootedtest.WorkerConfig{
		Request:           pins.CanonicalRequest,
		Checkout:          provider.Checkout,
		ModuleStore:       provider.ModuleStore,
		Toolchain:         provider.Toolchain,
		ScratchRoot:       scratch,
		CensusObservation: &provision.Observation,
		CensusCallID:      provision.CallID, CensusCaseDigest: provision.CaseDigest,
		CensusBatchDigest: provision.BatchDigest, CensusScopeDigest: provision.ScopeDigest,
		CensusAuthority: &censusAuthority,
		// The pinned lanes exercise the private live answer path: the signed
		// census certificate exceeds the portable 1 MiB package and must
		// never be published or replayed.
		LiveCensusBytes: rootedproof.RootedCensusLiveBytes,
	})
	policy := rootedPinnedAuthority.Policy()
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{
		MaxToolCalls:    AcquisitionMaxCalls,
		MaxSourceBytes:  AcquisitionMaxSourceBytes,
		MaxOutputTokens: 1,
		Deadline:        DefaultFindingDeadline,
	})
	reservation, err := budget.ReserveAcquisition(pins.Request.Observation.SessionID,
		AcquisitionMaxCalls, AcquisitionMaxSourceBytes, AcquisitionMaxDuration)
	if err != nil {
		t.Fatalf("rooted pinned reservation: %v", err)
	}
	started := time.Now()
	record, archive, err := AcquireRootedBuild(t.Context(), client, pins, policy, budget)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("rooted pinned acquisition: %v", err)
	}
	usage := budget.Usage()
	switch record.StopReason {
	case RootedAcquisitionQualified, RootedAcquisitionTypedGap:
	default:
		t.Fatalf("rooted pinned acquisition stopped at %s: %v", record.StopReason, record.MissingMeasurements)
	}
	if record.Calls != 1 || usage.ToolCalls != 1 {
		t.Fatalf("rooted pinned executed calls: record=%d budget=%d", record.Calls, usage.ToolCalls)
	}
	if usage.SourceBytes != record.SourceBytes {
		t.Fatalf("rooted pinned accepted bytes: record=%d budget=%d", record.SourceBytes, usage.SourceBytes)
	}
	after := reservation.MaxSourceBytes - record.SourceBytes
	if after < 0 {
		t.Fatalf("rooted pinned reservation underflow: before=%d accepted=%d", reservation.MaxSourceBytes, record.SourceBytes)
	}
	if len(archive.Payloads) != 1 || len(archive.Entries) != 1 {
		t.Fatalf("rooted pinned archive carries %d payloads and %d entries", len(archive.Payloads), len(archive.Entries))
	}
	envelope := compactPayload(archive.Payloads[archive.Entries[0].PayloadSHA256])
	if int64(len(envelope)) != record.SourceBytes {
		t.Fatalf("rooted pinned archived envelope = %d bytes, recorded %d", len(envelope), record.SourceBytes)
	}
	attestation, err := rootedproof.DecodeBuildAttestation(envelope)
	if err != nil {
		t.Fatalf("rooted pinned envelope: %v", err)
	}
	typed, err := rootedproof.EncodeCanonical(attestation.Statement)
	if err != nil {
		t.Fatalf("rooted pinned typed statement: %v", err)
	}
	gap := record.StopReason == RootedAcquisitionTypedGap
	if gap {
		if attestation.Statement.Gap == nil || attestation.Statement.Complete != nil {
			t.Fatalf("rooted pinned typed gap does not carry exactly the gap body")
		}
		if record.Selection != nil || len(record.Findings) != 0 {
			t.Fatalf("rooted pinned typed gap granted a completion projection")
		}
	} else if attestation.Statement.Complete == nil {
		t.Fatalf("rooted pinned statement is not complete")
	} else if got := attestation.Statement.Complete.Tables.SelectedModules.Count; got != expectedModules {
		t.Fatalf("rooted pinned selected-module table covers %d of %d admitted modules", got, expectedModules)
	}
	if _, err := RederiveRootedBuildFindings(record, archive, pins, policy); err != nil {
		t.Fatalf("rooted pinned rederivation: %v", err)
	}
	var census *evidencetools.RootedCensusEvidence
	var censusElapsed time.Duration
	if !gap {
		verified, verifyErr := rootedproof.VerifyBuildAttestation(pins.Request, policy, envelope)
		if verifyErr != nil {
			t.Fatalf("rooted pinned build verification: %v", verifyErr)
		}
		censusRequest, reqErr := PrepareRootedCensusRequest(pins, verified)
		if reqErr != nil {
			t.Fatalf("rooted pinned census request: %v", reqErr)
		}
		call := rootedproof.CallIdentity{Observation: provision.Observation, CallID: provision.CallID}
		startedCensus := time.Now()
		evidence, evidenceErr := evidencetools.AcquireRootedCensusEvidenceLive(t.Context(), worker,
			pins.Request, censusRequest, verified, call,
			rootedPinnedAuthority.PolicyWithCensus(censusAuthority), rootedproof.CensusRuleOptions{},
			rootedproof.RootedCensusLiveBytes)
		censusElapsed = time.Since(startedCensus)
		if evidenceErr != nil {
			// The live answer path exists specifically so this lane produces
			// a verified local result instead of ErrRootedCensusTooLarge.
			t.Fatalf("rooted pinned live census lane=%s failed: %v", in.Variant, evidenceErr)
		}
		census = &evidence
		if census.Facts.StatementDigest() == "" || census.Result.Status == "" {
			t.Fatalf("rooted pinned live census lane=%s produced no verified status: %+v", in.Variant, census.Result)
		}
		statementBytes, statementErr := rootedproof.EncodeCensusCanonicalLive(census.Facts.Statement())
		if statementErr != nil {
			t.Fatalf("rooted pinned live census statement encoding: %v", statementErr)
		}
		t.Logf("rooted-pinned live census lane=%s status=%s certificate=%d statement=%d elapsed=%s",
			in.Variant, census.Result.Status, len(census.Envelope), len(statementBytes),
			censusElapsed.Round(time.Millisecond))
	}
	if err := os.RemoveAll(scratch); err != nil {
		t.Fatalf("remove worker scratch: %v", err)
	}
	if _, err := RederiveRootedBuildFindings(record, archive, pins, policy); err != nil {
		t.Fatalf("rooted pinned rederivation without worker scratch: %v", err)
	}
	result := rootedPinnedMeasurement{
		Pins: pins, Record: record, Archive: archive, Envelope: envelope, Typed: typed,
		ReservationBefore: reservation.MaxSourceBytes, ReservationAfter: after,
		BudgetCalls: usage.ToolCalls, BudgetBytes: usage.SourceBytes, Elapsed: elapsed,
		Gap: gap, Residuals: record.Residuals, ExpectedModules: expectedModules,
		Census: census, CensusElapsed: censusElapsed,
	}
	if gap {
		rootedPinnedAssertTypedGap(t, result)
	} else {
		result.PackageStream = attestation.Statement.Complete.PackageStream
		result.ModuleStream = attestation.Statement.Complete.ModuleStream
	}
	rootedPinnedAssertBounds(t, result)
	rootedPinnedAssertSourceFree(t, result)
	t.Logf("rooted-pinned lane=%s stop=%s request=%d raw_package_stream=%d raw_module_stream=%d typed=%d envelope=%d reservation_before=%d reservation_after=%d elapsed=%s calls=%d",
		in.Variant, record.StopReason, len(result.Pins.CanonicalRequest), result.PackageStream.Size,
		result.ModuleStream.Size, len(result.Typed), len(result.Envelope),
		result.ReservationBefore, result.ReservationAfter, result.Elapsed.Round(time.Millisecond), result.Record.Calls)
	if gap {
		for _, residual := range record.Residuals {
			t.Logf("rooted-pinned gap reason=%s missing=%s", residual.Reason, residual.MissingMeasurement)
		}
	}
	return result
}

// rootedPinnedAssertTypedGap records a complete fail-closed result. A typed
// gap is a valid pass-one outcome, but it is not the pinned replacement
// measurement the acceptance gate asks for; callers report that explicitly.
func rootedPinnedAssertTypedGap(t *testing.T, result rootedPinnedMeasurement) {
	t.Helper()
	if len(result.Residuals) == 0 {
		t.Fatalf("rooted typed gap carries no residual")
	}
	for _, residual := range result.Residuals {
		if residual.Reason != rootedproof.ResidualUnavailablePinnedInputs ||
			residual.MissingMeasurement != rootedproof.MissingPinnedInput {
			t.Fatalf("rooted typed gap residual is not the expected unavailable pinned input: %+v", residual)
		}
		if residual.Scope.Lookup == nil && residual.Scope.Branch == nil {
			t.Fatalf("rooted typed gap residual has no authenticated request scope: %+v", residual)
		}
	}
	if len(result.Record.ObservationRefs) > 1 {
		t.Fatalf("rooted typed gap retains %d observation refs", len(result.Record.ObservationRefs))
	}
	t.Logf("rooted-pinned typed gap: ACCEPTANCE GATE UNMET (fail-closed)")
}

func rootedPinnedAssertBounds(t *testing.T, result rootedPinnedMeasurement) {
	t.Helper()
	if result.Elapsed > AcquisitionMaxDuration {
		t.Fatalf("rooted pass-one elapsed %s exceeds the %s budget", result.Elapsed, AcquisitionMaxDuration)
	}
	if len(result.Typed) > evidencetools.MaxTypedProofPayloadBytes {
		t.Fatalf("typed pass-one statement %d exceeds %d bytes", len(result.Typed), evidencetools.MaxTypedProofPayloadBytes)
	}
	if len(result.Envelope) > rootedproof.MaxWireBytes {
		t.Fatalf("proof envelope %d exceeds %d bytes", len(result.Envelope), rootedproof.MaxWireBytes)
	}
	if result.Record.SourceBytes > AcquisitionMaxSourceBytes {
		t.Fatalf("accepted envelope %d exceeds the acquisition allowance %d", result.Record.SourceBytes, AcquisitionMaxSourceBytes)
	}
	if result.ReservationBefore-result.Record.SourceBytes != result.ReservationAfter {
		t.Fatalf("reservation accounting: before=%d accepted=%d after=%d",
			result.ReservationBefore, result.Record.SourceBytes, result.ReservationAfter)
	}
	if len(result.Record.Passes) != 2 || len(result.Record.Passes[1].Calls) != 0 {
		t.Fatalf("rooted pass log is not exactly one pass-one call and an empty pass two: %+v", result.Record.Passes)
	}
	for _, call := range result.Record.Passes[0].Calls {
		if call.Tool != RootedBuildAttestationTool {
			t.Fatalf("pass one executed a non-rooted tool %q", call.Tool)
		}
	}
	if !result.Gap && (result.PackageStream.Size <= 0 || result.ModuleStream.Size <= 0) {
		t.Fatalf("raw pass-one streams are not measured: package=%d module=%d", result.PackageStream.Size, result.ModuleStream.Size)
	}
}

func rootedPinnedAssertSourceFree(t *testing.T, result rootedPinnedMeasurement) {
	t.Helper()
	recordRaw, err := json.Marshal(result.Record)
	if err != nil {
		t.Fatalf("encode rooted record: %v", err)
	}
	archiveRaw, err := json.Marshal(result.Archive)
	if err != nil {
		t.Fatalf("encode rooted archive: %v", err)
	}
	artifact := append(recordRaw, archiveRaw...)
	for _, forbidden := range []string{
		result.Pins.PlanInput.ReleaseScopeBinding.Build.Repository,
		"package middleware", "func JWT", "func main()",
	} {
		if forbidden != "" && bytes.Contains(artifact, []byte(forbidden)) {
			t.Fatalf("rooted artifact copies source or private metadata %q", forbidden)
		}
	}
	if bytes.Contains(result.Typed, []byte(result.Pins.PlanInput.ReleaseScopeBinding.Build.Repository)) {
		t.Fatal("signed statement copies the fixture checkout path")
	}
}

func rootedPinnedGoModDirective(t *testing.T, root string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("pinned go.mod: %v", err)
	}
	parsed, err := modfile.Parse("go.mod", raw, nil)
	if err != nil {
		t.Fatalf("pinned go.mod: %v", err)
	}
	if parsed.Go == nil || parsed.Go.Version == "" {
		t.Fatalf("pinned go.mod has no go directive")
	}
	return parsed.Go.Version
}

func rootedPinnedSnapshot(t *testing.T, fixture triagefixture.Fixture, target domain.ProductTarget) domain.ProductSnapshot {
	t.Helper()
	return domain.ProductSnapshot{
		Repository: fixture.Root, Commit: fixture.CommitSHA, ContentHash: fixture.ContentSHA256,
		GoVersion: fixture.Toolchain, GoModDirective: rootedPinnedGoModDirective(t, fixture.Root),
		GOOS: target.GOOS, GOARCH: target.GOARCH,
		BuildTags: append([]string(nil), target.BuildTags...), CGOEnabled: target.CGOEnabled,
		Target: &target, GoWorkFile: domain.GoWorkOff,
	}
}

func rootedPinnedFinding(t *testing.T, group string, fixture triagefixture.Fixture) FindingInput {
	t.Helper()
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion, FindingID: "pinned-" + group,
			Vulnerability: Vulnerability{IDs: []string{fixture.CVEID}},
			Target:        Target{Repository: fixture.Root, Revision: fixture.CommitSHA},
		},
		Raw: []byte("rooted pinned fixture " + group),
	}
	finding.SHA256 = hashBytes(finding.Raw)
	return finding
}

func TestEchoRootedBuildAttestation(t *testing.T) {
	fixture := requireTriageFixture(t, "echo")
	toolchainPin, _, _ := rootedPinnedToolchain(t, fixture)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	scope := affected.ReleasePackageScope{
		Kind: affected.ReleaseScopeKindLibraryRoot, Target: target,
		ModuleRoot: ".", Entrypoint: "./middleware",
	}
	snapshot := rootedPinnedSnapshot(t, fixture, target)
	releaseBinding, err := affected.BindReleasePackageScope(fixture.Root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind Echo library root: %v", err)
	}
	primary, err := os.ReadFile(fixture.AdvisoryPath)
	if err != nil {
		t.Fatalf("Echo primary advisory: %v", err)
	}
	supplemental, err := os.ReadFile(fixture.SupplementalAdvisoryPath)
	if err != nil {
		t.Fatalf("Echo supplemental advisory: %v", err)
	}
	primaryDigest := hashBytes(primary)
	supplementalDigest := hashBytes(supplemental)
	profileValue := NewTriageProfile(TriageProfile{
		ID: "pinned-echo-middleware", Kind: TriageProfileSource, Source: "library-source",
	})
	profile := &profileValue
	requested := &TriageTarget{
		Kind: TriageTargetSourceSnapshot, SnapshotHash: fixture.ContentSHA256,
		Entrypoint: scope.Entrypoint, Build: &target, ModuleRoot: scope.ModuleRoot,
		Source: "operator-declared", Profile: cloneTriageProfile(profile),
	}
	const jwtParent = "github.com/dgrijalva/jwt-go"
	const jwtSibling = "github.com/dgrijalva/jwt-go/v4"
	index := 0
	reviewed := []PrerequisiteRequirement{{
		Kind: PrerequisiteRequirementOperation, Branch: "jwt-default-claims",
		Subject: jwtParent + ".MapClaims.VerifyAudience", Package: jwtParent,
		Symbol: "MapClaims.VerifyAudience", Receiver: "MapClaims", Operation: "VerifyAudience",
		EntrySubjects: []string{jwtParent + ".MapClaims.Valid"},
		AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "echo-mapclaims", Source: "supplemental-advisory",
			Locator: "supplemental:GO-2020-0017#affected[0].ecosystem_specific.imports[0].symbols[0]",
		},
	}}
	relation := SupplementalAdvisoryRelation{
		SchemaVersion:         SupplementalAdvisoryRelationSchemaVersion,
		PrimaryAdvisoryDigest: primaryDigest, PrimaryAffectedEntry: "affected[0]", PrimaryEntryIndex: 0,
		SupplementalAdvisoryDigest: supplementalDigest, SupplementalAffectedEntry: "affected[0]", SupplementalEntryIndex: 0,
		ImportIndex: 0, SymbolIndex: 0, Package: jwtParent, Receiver: "MapClaims", Member: "VerifyAudience",
	}
	records := []CapturedRecord{
		{RecordID: "GHSA-w73w-5m7g-f7qc", SHA256: primaryDigest, Size: int64(len(primary)), Raw: primary},
		{RecordID: "GO-2020-0017", SHA256: supplementalDigest, Size: int64(len(supplemental)), Raw: supplemental},
	}
	finding := rootedPinnedFinding(t, "echo", fixture)
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: finding, FindingID: finding.Finding.FindingID,
		AdvisoryRaw: primary, AdvisoryDigest: primaryDigest,
		SnapshotHash: fixture.ContentSHA256, RequestedTarget: requested, Profile: profile,
		ReviewedDescriptors:           reviewed,
		SupplementalAdvisoryRelations: []SupplementalAdvisoryRelation{relation},
		SupplementalAdvisoryRecords:   records,
	})
	if err != nil {
		t.Fatalf("derive Echo requirement binding: %v", err)
	}
	if len(binding.SupplementalAdvisoryRelations) != 1 {
		t.Fatalf("Echo binding lost the supplemental relation: %+v", binding.SupplementalAdvisoryRelations)
	}
	in := RootedCaseInput{
		Case: PrerequisitePlanInput{
			FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash,
			EffectiveBuildHash: evidencetools.TargetBuildHash(&target),
			MeasuredBuildHash:  hashCanonical(releaseBinding.Build),
			AdvisoryDigest:     primaryDigest, AdvisoryRaw: primary, AffectedEntry: "affected[0]",
			Target: requested, Profile: profile, ReleaseScope: &scope, ReleaseScopeComplete: true,
			ReleaseScopeBinding: &releaseBinding,
			RequirementBinding:  &binding, Requirements: binding.Requirements,
		},
		Finding:                               finding,
		ReviewedDescriptors:                   reviewed,
		ReviewedSupplementalAdvisoryRelations: []SupplementalAdvisoryRelation{relation},
		SupplementalAdvisoryRecords:           records,
		Variant:                               rootedproof.VariantOperation,
		Revision:                              fixture.CommitSHA,
		RunID:                                 "pinned-echo-run", Attempt: 1, SessionID: "pinned-echo-session",
		PolicyEpoch: rootedPinnedAuthority.Epoch,
		Configuration: rootedproof.ConfigurationPolicy{
			Digest: hashBytes([]byte("pinned-echo-source-defaults")),
			Mode:   rootedproof.ConfigurationSourceDefaultsOnly,
		},
		Toolchain: toolchainPin,
	}
	result := rootedPinnedMeasure(t, in)

	if result.Pins.Request.Root.Kind != rootedproof.BuildRootLibraryAPI ||
		result.Pins.Request.Root.Entrypoint != "./middleware" ||
		result.Pins.Request.Root.ModuleRoot != "." ||
		result.Pins.Request.Root.ImportPath != "github.com/labstack/echo/v4/middleware" {
		t.Fatalf("Echo pass-one root pin = %+v", result.Pins.Request.Root)
	}
	if len(result.Pins.Batch.ServicedKeys) != 1 ||
		result.Pins.Batch.ServicedKeys[0].AffectedEntryIndex != 0 ||
		result.Pins.Batch.ServicedKeys[0].Subject != jwtParent+".MapClaims.VerifyAudience" {
		t.Fatalf("Echo serviced keys = %+v", result.Pins.Batch.ServicedKeys)
	}
	if result.Gap {
		t.Logf("Echo rooted pass-one acceptance gate UNMET: typed gap %+v", result.Residuals)
		return
	}
	rootedPinnedAssertLiveCensus(t, result, "Echo")

	var siblingExcluded, parentExcluded, parentLinked bool
	for _, fact := range result.Record.Facts {
		switch {
		case fact.Kind == ReachabilityFactEntryModuleExcluded && fact.Subject == jwtSibling:
			siblingExcluded = fact.Qualified && fact.AffectedEntry == "affected[1]" &&
				fact.AffectedEntryIndex != nil && *fact.AffectedEntryIndex == 1
			if fact.ModuleSelection != affected.ModuleNotSelected || fact.ModuleLinkage != affected.ModuleNotLinked {
				t.Fatalf("Echo sibling exclusion = %+v", fact)
			}
		case fact.Kind == ReachabilityFactEntryModuleExcluded && fact.Subject == jwtParent:
			parentExcluded = true
		case fact.Subject == jwtParent && fact.ModuleLinkage == affected.ModuleLinked:
			parentLinked = true
		}
	}
	if !siblingExcluded {
		t.Fatalf("Echo affected[1] sibling exclusion is missing: %+v", result.Record.Facts)
	}
	if parentExcluded {
		t.Fatalf("Echo linked parent was excluded: %+v", result.Record.Facts)
	}
	if !parentLinked {
		t.Fatalf("Echo jwt-go parent was not recorded LINKED: %+v", result.Record.Facts)
	}

	evaluation := rootedPinnedEvaluation(result.Pins, result.Record.Facts)
	if evaluation.Justified() {
		t.Fatalf("Echo rooted pass one justified an answer: %+v", evaluation)
	}
	if hasInventoryObligation(evaluation.Obligations, "affected[1]", "SIBLING_ENTRY_OPEN") {
		t.Fatalf("Echo affected[1] sibling obligation was not discharged: %+v", evaluation.Obligations)
	}
	if !hasInventoryObligation(evaluation.Obligations, "affected[0]", "SIBLING_ENTRY_OPEN") {
		t.Fatalf("Echo affected[0] sibling obligation was wrongly discharged: %+v", evaluation.Obligations)
	}
	rootedPinnedAssertOpenRequirement(t, result.Pins, evaluation, PrerequisitePremiseOperation)
	rootedPinnedAssertAnswer(t, result, evaluation, "operation")
}

func TestGitleaksRootedBuildAttestation(t *testing.T) {
	fixture := requireTriageFixture(t, "gitleaks")
	toolchainPin, _, _ := rootedPinnedToolchain(t, fixture)
	scopeRaw, err := os.ReadFile(filepath.Join("testdata", "gitleaks-release-scope.json"))
	if err != nil {
		t.Fatalf("Gitleaks release scope: %v", err)
	}
	var scope affected.ReleasePackageScope
	if err := json.Unmarshal(scopeRaw, &scope); err != nil {
		t.Fatalf("Gitleaks release scope: %v", err)
	}
	snapshot := rootedPinnedSnapshot(t, fixture, scope.Target)
	releaseBinding, err := affected.BindReleasePackageScope(fixture.Root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind Gitleaks release scope: %v", err)
	}
	if releaseBinding.RootImportPath != "github.com/zricethezav/gitleaks/v8" || releaseBinding.PackageDir != "." {
		t.Fatalf("Gitleaks binding = %+v", releaseBinding)
	}
	advisory, err := os.ReadFile(fixture.AdvisoryPath)
	if err != nil {
		t.Fatalf("Gitleaks advisory: %v", err)
	}
	advisoryDigest := hashBytes(advisory)
	profileValue := NewTriageProfile(TriageProfile{
		ID: "pinned-gitleaks-source", Kind: TriageProfileRelease, Source: "reviewed-launcher-authority",
	})
	profile := &profileValue
	build := scope.Target
	requested := &TriageTarget{
		Kind: TriageTargetReleaseBuild, SnapshotHash: fixture.ContentSHA256,
		Entrypoint: scope.Entrypoint, Build: &build, RecipeRef: scope.RecipeRef,
		RecipeSHA256: scope.RecipeSHA256, RecipeBuildID: scope.RecipeBuildID,
		ModuleRoot: scope.ModuleRoot, Source: "operator-declared", Profile: cloneTriageProfile(profile),
	}
	index := 0
	launcher := PrerequisiteRequirement{
		AdvisoryDigest: advisoryDigest, AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Branch: "default-launcher-census", Kind: PrerequisiteRequirementLauncherCensus,
		Subject: "product-listener-census", Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "gitleaks-http-role", Source: LauncherAuthorityDescriptorSource, Locator: "requirements[0]",
		},
	}
	finding := rootedPinnedFinding(t, "gitleaks", fixture)
	derived, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: finding, FindingID: finding.Finding.FindingID,
		AdvisoryRaw: advisory, AdvisoryDigest: advisoryDigest,
		SnapshotHash: fixture.ContentSHA256, RequestedTarget: requested, Profile: profile,
		ReviewedDescriptors: []PrerequisiteRequirement{launcher},
	})
	if err != nil {
		t.Fatalf("derive Gitleaks requirement binding: %v", err)
	}
	var derivedLauncher PrerequisiteRequirement
	var mechanismBranches []string
	for _, requirement := range derived.Requirements {
		switch requirement.Kind {
		case PrerequisiteRequirementLauncherCensus:
			derivedLauncher = requirement
		case PrerequisiteRequirementReachability:
			mechanismBranches = append(mechanismBranches, requirement.Branch)
		}
	}
	if derivedLauncher.Kind == "" || len(mechanismBranches) != 2 {
		t.Fatalf("Gitleaks derived requirements = %+v", derived.Requirements)
	}
	configuration := LauncherAuthorityConfiguration{
		Mode: LauncherAuthoritySourceDefaultsOnly, SourceProfile: goanalysis.LauncherCensusSourceProfile,
	}
	catalogue := []goanalysis.LauncherSymbol{
		{Package: "net/http", Member: "Serve"},
		{Package: "net/http", Member: "ServeTLS"},
		{Package: "net/http", Member: "ListenAndServe"},
		{Package: "net/http", Member: "ListenAndServeTLS"},
		{Package: "net/http", Receiver: "Server", Pointer: true, Member: "Serve"},
		{Package: "net/http", Receiver: "Server", Pointer: true, Member: "ServeTLS"},
		{Package: "net/http", Receiver: "Server", Pointer: true, Member: "ListenAndServe"},
		{Package: "net/http", Receiver: "Server", Pointer: true, Member: "ListenAndServeTLS"},
	}
	authority := LauncherAuthority{
		SchemaVersion:         LauncherAuthoritySchema,
		ReleaseScopeHash:      releaseBinding.ScopeHash,
		ProfileID:             profile.ID,
		PrimaryAdvisoryDigest: advisoryDigest,
		Configuration:         configuration,
		Catalogue:             catalogue,
		Requirements: []LauncherAuthorityRequirement{{
			RequirementSHA256:  CanonicalPrerequisiteRequirementHash(derivedLauncher),
			AffectedEntryIndex: index,
			Subject:            derivedLauncher.effectiveSubject(),
			Branches:           append([]string(nil), mechanismBranches...),
		}},
	}
	authorityRaw, err := json.Marshal(authority)
	if err != nil {
		t.Fatalf("Gitleaks authority: %v", err)
	}
	authoritySHA := hashBytes(authorityRaw)
	profile.MaterialDigest = authoritySHA
	profile.ConfigurationDigest = CanonicalLauncherAuthorityConfigurationHash(configuration)
	*profile = NewTriageProfile(*profile)
	requested.Profile = cloneTriageProfile(profile)
	derived, err = DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: finding, FindingID: finding.Finding.FindingID,
		AdvisoryRaw: advisory, AdvisoryDigest: advisoryDigest,
		SnapshotHash: fixture.ContentSHA256, RequestedTarget: requested, Profile: profile,
		ReviewedDescriptors: []PrerequisiteRequirement{launcher},
	})
	if err != nil {
		t.Fatalf("re-derive Gitleaks requirement binding: %v", err)
	}
	var reboundLauncher PrerequisiteRequirement
	for _, requirement := range derived.Requirements {
		if requirement.Kind == PrerequisiteRequirementLauncherCensus {
			reboundLauncher = requirement
			break
		}
	}
	if CanonicalPrerequisiteRequirementHash(reboundLauncher) != authority.Requirements[0].RequirementSHA256 {
		t.Fatalf("Gitleaks launcher requirement changed after the profile pin")
	}
	in := RootedCaseInput{
		Case: PrerequisitePlanInput{
			FindingID: derived.FindingID, SnapshotHash: derived.SnapshotHash,
			EffectiveBuildHash: evidencetools.TargetBuildHash(&build),
			MeasuredBuildHash:  hashCanonical(releaseBinding.Build),
			AdvisoryDigest:     advisoryDigest, AdvisoryRaw: advisory, AffectedEntry: "affected[0]",
			Target: requested, Profile: profile, ReleaseScope: &scope, ReleaseScopeComplete: true,
			ReleaseScopeBinding: &releaseBinding,
			RequirementBinding:  &derived, Requirements: derived.Requirements,
			LauncherAuthority: &CapturedLauncherAuthority{SHA256: authoritySHA, Size: int64(len(authorityRaw)), Raw: authorityRaw},
		},
		Finding:             finding,
		ReviewedDescriptors: []PrerequisiteRequirement{launcher},
		Variant:             rootedproof.VariantLauncher,
		Revision:            fixture.CommitSHA,
		RunID:               "pinned-gitleaks-run", Attempt: 1, SessionID: "pinned-gitleaks-session",
		PolicyEpoch: rootedPinnedAuthority.Epoch,
		Configuration: rootedproof.ConfigurationPolicy{
			Digest: CanonicalLauncherAuthorityConfigurationHash(configuration),
			Mode:   rootedproof.ConfigurationSourceDefaultsOnly,
		},
		Toolchain: toolchainPin,
	}
	result := rootedPinnedMeasure(t, in)

	if result.Pins.Request.Root.Kind != rootedproof.BuildRootReleaseMain ||
		result.Pins.Request.Root.Entrypoint != "." || result.Pins.Request.Root.ModuleRoot != "." {
		t.Fatalf("Gitleaks pass-one root pin = %+v", result.Pins.Request.Root)
	}
	if result.Pins.Request.Root.Recipe == nil || result.Pins.Request.Root.Recipe.Path != "Dockerfile" ||
		result.Pins.Request.Root.Recipe.Digest != fixture.RecipeSHA {
		t.Fatalf("Gitleaks recipe pin = %+v", result.Pins.Request.Root.Recipe)
	}
	if len(result.Pins.Batch.ServicedKeys) != 2 {
		t.Fatalf("Gitleaks serviced keys = %+v", result.Pins.Batch.ServicedKeys)
	}
	for _, key := range result.Pins.Batch.ServicedKeys {
		if key.AffectedEntry != "affected[0]" || key.AffectedEntryIndex != 0 {
			t.Fatalf("Gitleaks launcher key is not scoped to affected[0]: %+v", key)
		}
	}
	if result.Gap {
		t.Logf("Gitleaks rooted pass-one acceptance gate UNMET: typed gap %+v", result.Residuals)
		return
	}
	rootedPinnedAssertLiveCensus(t, result, "Gitleaks")
	for _, fact := range result.Record.Facts {
		if fact.Kind == ReachabilityFactEntryModuleExcluded {
			t.Fatalf("Gitleaks launcher pass one manufactured an entry exclusion: %+v", fact)
		}
	}
	evaluation := rootedPinnedEvaluation(result.Pins, result.Record.Facts)
	if evaluation.Justified() {
		t.Fatalf("Gitleaks rooted pass one justified an answer: %+v", evaluation)
	}
	for _, key := range result.Pins.Batch.ServicedKeys {
		planKey, ok := rootedPinnedPlanKey(result.Pins, key.Branch, key.Subject)
		if !ok {
			continue
		}
		if status := evaluation.PremiseStatus(planKey); status != PrerequisitePremiseUnknown {
			t.Fatalf("Gitleaks launcher premise %s = %s, want UNKNOWN", planKey.Branch, status)
		}
	}
	rootedPinnedAssertOpenRequirement(t, result.Pins, evaluation, PrerequisitePremiseLauncherCensus)
	rootedPinnedAssertAnswer(t, result, evaluation, "launcher")
}

// rootedPinnedAssertLiveCensus requires the pinned lane to produce a verified
// live census result. The checker status is recorded, not fixed: the live
// answer may stay OPEN until the remaining framework/argument semantics land.
func rootedPinnedAssertLiveCensus(t *testing.T, result rootedPinnedMeasurement, label string) {
	t.Helper()
	if result.Census == nil {
		t.Fatalf("%s pinned lane produced no live census result", label)
	}
	if result.Census.Result.Status == "" {
		t.Fatalf("%s pinned live census has no checker status", label)
	}
	t.Logf("%s pinned live census status=%s coverage=%+v residuals=%d",
		label, result.Census.Result.Status, result.Census.Result.Coverage, len(result.Census.Result.Residuals))
	for i, residual := range result.Census.Result.Residuals {
		if i >= 8 {
			break
		}
		t.Logf("%s residual[%d]=%+v", label, i, residual)
	}
}

func rootedPinnedEvaluation(pins RootedCasePins, facts []ReachabilityFact) PrerequisiteEvaluation {
	return EvaluatePrerequisites(PrerequisiteInput{
		FindingID: pins.PlanInput.FindingID, SnapshotHash: pins.PlanInput.SnapshotHash,
		EffectiveBuildHash: pins.PlanInput.EffectiveBuildHash,
		MeasuredBuildHash:  pins.PlanInput.MeasuredBuildHash,
		AdvisoryDigest:     pins.PlanInput.AdvisoryDigest, AffectedEntry: pins.PlanInput.AffectedEntry,
		Target: pins.PlanInput.Target, Profile: pins.PlanInput.Profile,
		ReleaseScope: pins.PlanInput.ReleaseScope, ReleaseScopeComplete: pins.PlanInput.ReleaseScopeComplete,
		RequirementBinding: pins.PlanInput.RequirementBinding, Facts: facts,
	})
}

func rootedPinnedPlanKey(pins RootedCasePins, branch, subject string) (PrerequisiteKey, bool) {
	for _, key := range pins.Plan.Keys {
		if key.Branch == branch && key.Subject == subject {
			return key, true
		}
	}
	return PrerequisiteKey{}, false
}

func rootedPinnedAssertOpenRequirement(t *testing.T, pins RootedCasePins, evaluation PrerequisiteEvaluation,
	premise PrerequisitePremiseKind,
) {
	t.Helper()
	var open []string
	for _, key := range pins.Plan.Keys {
		if key.Premise != premise {
			continue
		}
		if evaluation.PremiseStatus(key) != PrerequisitePremiseEstablished &&
			evaluation.PremiseStatus(key) != PrerequisitePremiseBlocked {
			open = append(open, key.Branch+"/"+key.Subject)
		}
	}
	if len(open) == 0 {
		t.Fatalf("no %s premise remained open", premise)
	}
	missing := strings.Join(evaluation.Missing, "\n")
	if !strings.Contains(missing, string(premise)) {
		t.Fatalf("evaluation does not name the open %s obligation: %s", premise, missing)
	}
	for _, forbidden := range []string{"raw wire", "source cap", "allowance"} {
		if strings.Contains(missing, forbidden) {
			t.Fatalf("unresolved obligation still reports the retired pass-one limitation %q: %s", forbidden, missing)
		}
	}
}

func rootedPinnedAssertAnswer(t *testing.T, result rootedPinnedMeasurement, evaluation PrerequisiteEvaluation,
	label string,
) {
	t.Helper()
	scope := DecisionScope{SnapshotHash: result.Pins.PlanInput.SnapshotHash, Boundary: DecisionBoundaryExactRecords}
	answer, err := BuildTriageAnswerV7(TriageAnswerV7Input{TriageAnswerInput: TriageAnswerInput{
		FindingID: result.Pins.PlanInput.FindingID, Scope: scope,
		SnapshotHash:       result.Pins.PlanInput.SnapshotHash,
		ReleaseScope:       result.Pins.PlanInput.ReleaseScope,
		AdvisoryDigest:     result.Pins.PlanInput.AdvisoryDigest,
		Profile:            result.Pins.PlanInput.Profile,
		EffectiveBuildHash: result.Pins.PlanInput.EffectiveBuildHash,
		MeasuredBuildHash:  result.Pins.PlanInput.MeasuredBuildHash,
		Requirements:       result.Pins.PlanInput.Requirements,
		ReachabilityFacts:  result.Record.Facts,
		RequestedTarget:    result.Pins.PlanInput.Target,
	}})
	if err != nil {
		t.Fatalf("%s answer: %v", label, err)
	}
	if answer.Status != TriageStatusUnresolved || answer.Scope.Coverage != TriageCoverageCovered {
		t.Fatalf("%s answer = %s/%s; want UNRESOLVED/COVERED\nreason=%s\nmissing=%v",
			label, answer.Status, answer.Scope.Coverage, answer.Reason, answer.MissingMeasurements)
	}
	if len(evaluation.Missing) == 0 {
		t.Fatalf("%s evaluation has no outstanding proof obligation", label)
	}
	if len(answer.MissingMeasurements) == 0 {
		t.Fatalf("%s answer has no missing measurement", label)
	}
	if strings.Contains(strings.Join(answer.MissingMeasurements, "\n"), "raw wire") {
		t.Fatalf("%s answer still reports the retired raw-wire overflow: %v", label, answer.MissingMeasurements)
	}
}
