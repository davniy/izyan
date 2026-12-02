package evidencetools

// This file owns the private rooted pass-one measurement: exactly two pinned
// `go list` commands in one literal module root, under one explicit offline
// environment, admitted through the existing release-scope and
// selected-module admissions. Commitments are built from every admitted row;
// openings exist only for the exact request keys. The response is a canonical
// signed proof envelope and carries no source bytes, host paths or streams.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/repository"
	"github.com/davniy/izyan/internal/rootedproof"
)

var (
	errRootedUnsupportedSelection = errors.New("rooted measurement selection is not supported")
	errRootedModuleStream         = errors.New("rooted module stream failed")
)

// MeasureRootedBuild measures the one configured attempt and returns its
// canonical signed proof envelope. A request that is not byte-equal to the
// prepared request, a drifted input pin or an untrusted toolchain is refused
// with no envelope. An incomplete or interrupted measurement is a signed gap.
func (w *RootedBuildWorker) MeasureRootedBuild(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	w.markAttemptStarted()
	if maxReturnedBytes <= 0 {
		return nil, fmt.Errorf("%w: a positive returned-byte allowance is required", ErrRootedRequestRefused)
	}
	if maxReturnedBytes > w.cfg.Limits.MaxReturnedBytes {
		return nil, fmt.Errorf("%w: allowance %d exceeds the configured ceiling %d",
			ErrRootedEnvelopeTooLarge, maxReturnedBytes, w.cfg.Limits.MaxReturnedBytes)
	}
	if int64(len(canonicalRequest)) == 0 || int64(len(canonicalRequest)) > w.cfg.Limits.MaxRequestBytes {
		return nil, fmt.Errorf("%w: request size is outside the configured allowance", ErrRootedRequestRefused)
	}
	if !bytes.Equal(canonicalRequest, w.cfg.ExpectedRequest) {
		return nil, fmt.Errorf("%w: request bytes are not the prepared attempt", ErrRootedRequestRefused)
	}
	request, err := rootedproof.DecodeBuildRequest(canonicalRequest)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootedRequestRefused, err)
	}
	if request.Observation.Attempt != w.cfg.Attempt {
		return nil, fmt.Errorf("%w: request attempt %d is not the configured attempt %d",
			ErrRootedRequestRefused, request.Observation.Attempt, w.cfg.Attempt)
	}
	if request.PolicyEpoch != w.cfg.TrustEpoch {
		return nil, fmt.Errorf("%w: request policy epoch is not the configured authority epoch", ErrRootedRequestRefused)
	}
	if request.Build.Toolchain.Version != w.cfg.Toolchain.Version || request.Build.Toolchain.Digest != w.cfg.Toolchain.TreeDigest {
		return nil, fmt.Errorf("%w: request does not bind the configured toolchain", ErrRootedToolchainUntrusted)
	}

	if err := w.preflightSelection(request); err != nil {
		return w.sealGap(request, rootedproof.ResidualUnsupportedSelection, rootedproof.MissingSelection, maxReturnedBytes)
	}
	if w.hardLimitsErr != nil {
		// A worker that cannot apply its hard resource ceilings must not run
		// an unbounded command and claim a complete result.
		return w.sealGap(request, rootedproof.ResidualLiveLimit, rootedproof.MissingCompletion, maxReturnedBytes)
	}

	ctx, cancel := context.WithTimeout(ctx, w.cfg.Limits.Deadline)
	defer cancel()

	if err := ctx.Err(); err != nil {
		return w.sealGap(request, rootedproof.ResidualInterrupted, rootedproof.MissingCompletion, maxReturnedBytes)
	}
	inputs, err := w.verifyPins(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return w.sealGap(request, rootedproof.ResidualInterrupted, rootedproof.MissingCompletion, maxReturnedBytes)
		}
		return nil, err
	}
	if err := w.verifyToolchainLabel(inputs.toolchain); err != nil {
		return nil, err
	}
	if err := w.verifyToolchainBinary(inputs.toolchain); err != nil {
		return nil, err
	}

	prepared, err := w.prepareBuild(ctx, request, inputs)
	if err != nil {
		if errors.Is(err, errRootedUnsupportedSelection) {
			return w.sealGap(request, rootedproof.ResidualUnsupportedSelection, rootedproof.MissingSelection, maxReturnedBytes)
		}
		return nil, fmt.Errorf("%w: %v", ErrRootedInputDrift, err)
	}
	if !rootedSameStrings(prepared.binding.Argv, request.Build.PackageArgv) {
		return w.sealGap(request, rootedproof.ResidualUnsupportedSelection, rootedproof.MissingSelection, maxReturnedBytes)
	}
	if !rootedSameStrings(affected.ReleaseModuleSelectionArgs(prepared.binding.Build), request.Build.ModuleArgv) {
		return w.sealGap(request, rootedproof.ResidualUnsupportedSelection, rootedproof.MissingSelection, maxReturnedBytes)
	}

	pkgRaw, modRaw, pkgStream, modStream, err := w.runLists(ctx, request, prepared)
	if err != nil {
		if errors.Is(err, errRootedStreamLimit) || errors.Is(err, errRootedMemoryLimit) {
			missing := rootedproof.MissingPackageStream
			if errors.Is(err, errRootedModuleStream) {
				missing = rootedproof.MissingModuleStream
			}
			return w.sealGap(request, rootedproof.ResidualLiveLimit, missing, maxReturnedBytes)
		}
		if ctx.Err() != nil {
			return w.sealGap(request, rootedproof.ResidualInterrupted, rootedproof.MissingCompletion, maxReturnedBytes)
		}
		if errors.Is(err, errRootedModuleStream) {
			return w.sealGap(request, rootedproof.ResidualIncompleteModuleStream, rootedproof.MissingModuleStream, maxReturnedBytes)
		}
		return w.sealGap(request, rootedproof.ResidualIncompletePackageStream, rootedproof.MissingPackageStream, maxReturnedBytes)
	}
	if err := ctx.Err(); err != nil {
		return w.sealGap(request, rootedproof.ResidualInterrupted, rootedproof.MissingCompletion, maxReturnedBytes)
	}

	inventory := affected.RecordEntrypointPackageInventory(pkgRaw, nil, prepared.snapshot, prepared.binding)
	if _, err := inventory.AdmitScope(prepared.binding); err != nil {
		return w.sealGap(request, rootedproof.ResidualIncompletePackageStream, rootedproof.MissingCompletion, maxReturnedBytes)
	}
	selection := affected.RecordReleaseModuleSelection(modRaw, nil, prepared.moduleDir, prepared.snapshot, prepared.binding)
	modules, err := selection.AdmitRelease(prepared.binding)
	if err != nil {
		return w.sealGap(request, rootedproof.ResidualIncompleteModuleStream, rootedproof.MissingModuleStream, maxReturnedBytes)
	}
	records, err := decodeRootedPackages(pkgRaw, w.cfg.Limits.MaxDecodedPackages)
	if err != nil {
		if ctx.Err() != nil {
			return w.sealGap(request, rootedproof.ResidualInterrupted, rootedproof.MissingCompletion, maxReturnedBytes)
		}
		return w.gapOrRefusal(request, err, maxReturnedBytes)
	}

	measuredModules, err := w.measureModules(ctx, request, prepared, modules, records, inputs)
	if err != nil {
		if ctx.Err() != nil {
			return w.sealGap(request, rootedproof.ResidualInterrupted, rootedproof.MissingCompletion, maxReturnedBytes)
		}
		return w.gapOrRefusal(request, err, maxReturnedBytes)
	}
	measured, effective, err := RootedBuildIdentities(RootedBuildIdentityInputs{
		Toolchain:      w.cfg.Toolchain,
		Checkout:       w.cfg.Checkout,
		ModuleStore:    w.cfg.ModuleStore,
		Build:          request.Build,
		MainModulePath: prepared.binding.ModulePath,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: build identity: %v", ErrRootedRequestRefused, err)
	}
	if measured != request.Build.MeasuredIdentity {
		return nil, fmt.Errorf("%w: measured build identity does not match the expected identity", ErrRootedInputDrift)
	}
	if effective != request.Build.EffectiveIdentity {
		return nil, fmt.Errorf("%w: effective build identity does not match the expected identity", ErrRootedInputDrift)
	}

	rows, err := w.measureSelectedRows(ctx, records, measuredModules, inputs)
	if err != nil {
		if ctx.Err() != nil {
			return w.sealGap(request, rootedproof.ResidualInterrupted, rootedproof.MissingCompletion, maxReturnedBytes)
		}
		return w.gapOrRefusal(request, err, maxReturnedBytes)
	}
	if err := ctx.Err(); err != nil {
		return w.sealGap(request, rootedproof.ResidualInterrupted, rootedproof.MissingCompletion, maxReturnedBytes)
	}

	set := rootedproof.BuildTableSet{
		SelectedModules:       rows.modules,
		SelectedModulePaths:   rows.modulePaths,
		Packages:              rows.packages,
		SelectedFiles:         rows.files,
		RootedOwnersDeclared:  rows.ownersDeclared,
		RootedOwnersEffective: rows.ownersEffective,
	}
	tables, err := rootedproof.CommitBuildTables(set)
	if err != nil {
		return nil, fmt.Errorf("%w: table commitment: %v", ErrRootedInputDrift, err)
	}
	openings := make([]rootedproof.TableOpening, 0, len(request.Inputs.LookupKeys))
	for _, key := range request.Inputs.LookupKeys {
		if err := ctx.Err(); err != nil {
			return w.sealGap(request, rootedproof.ResidualInterrupted, rootedproof.MissingCompletion, maxReturnedBytes)
		}
		opening, err := rootedproof.OpenLookup(set, key)
		if err != nil {
			return nil, fmt.Errorf("%w: lookup opening: %v", ErrRootedInputDrift, err)
		}
		openings = append(openings, opening)
	}
	sort.Slice(openings, func(i, j int) bool {
		if openings[i].Table != openings[j].Table {
			return openings[i].Table < openings[j].Table
		}
		return rootedOpeningRowKey(openings[i]) < rootedOpeningRowKey(openings[j])
	})

	stdlib, err := rootedStdlibSelection(w.cfg.Toolchain.TreeDigest, rows.stdlibFiles)
	if err != nil {
		return nil, err
	}
	complete := &rootedproof.CompleteSelection{
		Tables:        tables,
		Stdlib:        stdlib,
		PackageStream: pkgStream,
		ModuleStream:  modStream,
	}
	envelope, err := w.sealComplete(request, complete, openings, maxReturnedBytes)
	if err != nil {
		return nil, err
	}
	// Retain the private selection only after the complete pass-one envelope
	// exists. A gap or refusal never installs a pass-two input.
	w.retainCensusSelection(request, envelope, inputs, prepared, records, measuredModules, rows)
	return envelope, nil
}

// gapOrRefusal distinguishes a typed measurement gap from a deterministic
// input identity failure. A gap is signed and carries no complete rows; a
// drifted input is refused without any envelope.
func (w *RootedBuildWorker) gapOrRefusal(request rootedproof.BuildRequest, err error, maxReturnedBytes int64) ([]byte, error) {
	fmt.Fprintf(os.Stderr, "ROOTED-DEBUG gapOrRefusal: %v\n", err)
	switch {
	case errors.Is(err, errRootedLiveLimit):
		return w.sealGap(request, rootedproof.ResidualLiveLimit, rootedproof.MissingPinnedInput, maxReturnedBytes)
	case errors.Is(err, errRootedUnavailableInput):
		return w.sealGap(request, rootedproof.ResidualUnavailablePinnedInputs, rootedproof.MissingPinnedInput, maxReturnedBytes)
	case errors.Is(err, errRootedUnknownOwner):
		return w.sealGap(request, rootedproof.ResidualUnavailablePinnedInputs, rootedproof.MissingSelection, maxReturnedBytes)
	case errors.Is(err, errRootedUnsupportedSelection):
		return w.sealGap(request, rootedproof.ResidualUnsupportedSelection, rootedproof.MissingSelection, maxReturnedBytes)
	default:
		return nil, fmt.Errorf("%w: %v", ErrRootedInputDrift, err)
	}
}

type rootedVerifiedInputs struct {
	checkout    rootedPinnedTree
	moduleStore rootedPinnedTree
	toolchain   rootedPinnedTree
}

func (w *RootedBuildWorker) verifyPins(ctx context.Context) (rootedVerifiedInputs, error) {
	var out rootedVerifiedInputs
	checkout, err := verifyRootedTree(ctx, w.cfg.Checkout, w.cfg.Limits)
	if err != nil {
		return out, fmt.Errorf("%w: checkout tree: %v", ErrRootedInputDrift, err)
	}
	moduleStore, err := verifyRootedTree(ctx, w.cfg.ModuleStore, w.cfg.Limits)
	if err != nil {
		return out, fmt.Errorf("%w: module store tree: %v", ErrRootedInputDrift, err)
	}
	toolchain, err := verifyRootedTree(ctx, w.cfg.Toolchain.pin(), w.cfg.Limits)
	if err != nil {
		return out, fmt.Errorf("%w: toolchain tree: %v", ErrRootedToolchainUntrusted, err)
	}
	out = rootedVerifiedInputs{checkout: checkout, moduleStore: moduleStore, toolchain: toolchain}
	return out, nil
}

// verifyToolchainBinary requires the configured executable to be a regular
// file entry in the verified toolchain manifest and to still match its
// authenticated content.
func (w *RootedBuildWorker) verifyToolchainBinary(tree rootedPinnedTree) error {
	if _, err := rootedReadPinnedFile(tree, w.cfg.GoBinary, rootedInstalledMaxGoBinaryBytes); err != nil {
		return fmt.Errorf("%w: go binary: %v", ErrRootedToolchainUntrusted, err)
	}
	return nil
}

// verifyToolchainLabel reads the distribution VERSION label through the
// verified toolchain manifest. A symlink escape, `.git` target or other
// unhashed file has no regular-file manifest entry and is refused.
func (w *RootedBuildWorker) verifyToolchainLabel(tree rootedPinnedTree) error {
	raw, err := rootedReadPinnedFile(tree, filepath.Join(tree.pin.Root, "VERSION"), rootedInstalledMaxVersionBytes)
	if err != nil {
		return fmt.Errorf("%w: toolchain VERSION file: %v", ErrRootedToolchainUntrusted, err)
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	version := strings.TrimSpace(line)
	if version != w.cfg.Toolchain.Version {
		return fmt.Errorf("%w: toolchain VERSION file reports %q, want %q",
			ErrRootedToolchainUntrusted, version, w.cfg.Toolchain.Version)
	}
	return nil
}

type rootedPreparedBuild struct {
	snapshot  domain.ProductSnapshot
	binding   affected.ReleasePackageScopeBinding
	moduleDir string
	goMod     []byte
}

// prepareBuild binds the frozen request to the pinned checkout through the
// existing release-scope admission. Unsupported modes are typed gaps; a
// module/recipe/language mismatch is input drift.
func (w *RootedBuildWorker) prepareBuild(ctx context.Context, request rootedproof.BuildRequest, inputs rootedVerifiedInputs) (rootedPreparedBuild, error) {
	var out rootedPreparedBuild
	if err := w.preflightSelection(request); err != nil {
		return out, err
	}
	if request.Case.ContentDigest != w.cfg.Checkout.TreeDigest {
		return out, fmt.Errorf("case content digest does not bind the pinned checkout tree")
	}
	checkoutRoot := inputs.checkout.resolvedRoot
	if request.Root.Recipe != nil {
		recipePath := filepath.Join(checkoutRoot, filepath.FromSlash(request.Root.Recipe.Path))
		recipe, err := rootedReadPinnedFile(inputs.checkout, recipePath, rootedInstalledMaxRecipeBytes)
		if err != nil {
			return out, fmt.Errorf("pinned release recipe: %w", err)
		}
		if rootedContentDigest(recipe) != request.Root.Recipe.Digest {
			return out, fmt.Errorf("pinned release recipe no longer matches the request digest")
		}
	}
	target := domain.ProductTarget{
		GOOS:       request.Build.GOOS,
		GOARCH:     request.Build.GOARCH,
		BuildTags:  append([]string{}, request.Build.Tags...),
		CGOEnabled: false,
		Source:     domain.ProductTargetSourceOperatorDeclared,
		Scope:      domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository:     checkoutRoot,
		Commit:         request.Case.Revision,
		GoVersion:      request.Build.Toolchain.Version,
		GOOS:           request.Build.GOOS,
		GOARCH:         request.Build.GOARCH,
		BuildTags:      append([]string{}, request.Build.Tags...),
		CGOEnabled:     false,
		Target:         &target,
		GoWorkFile:     domain.GoWorkOff,
		ContentHash:    w.cfg.Checkout.TreeDigest,
		GoModDirective: request.Build.Language.GoVersion,
	}
	scope := affected.ReleasePackageScope{
		Target:     target,
		ModuleRoot: request.Root.ModuleRoot,
		Entrypoint: request.Root.Entrypoint,
	}
	switch request.Root.Kind {
	case rootedproof.BuildRootReleaseMain:
		scope.RecipeRef = request.Root.Recipe.Path
		scope.RecipeSHA256 = request.Root.Recipe.Digest
		scope.RecipeBuildID = rootedRecipeBuildID(request.Root.Recipe.Digest)
	case rootedproof.BuildRootLibraryAPI:
		scope.Kind = affected.ReleaseScopeKindLibraryRoot
	default:
		return out, fmt.Errorf("%w: unknown root kind", errRootedUnsupportedSelection)
	}
	binding, err := affected.BindReleasePackageScope(checkoutRoot, snapshot, scope)
	if err != nil {
		return out, err
	}
	if binding.RootImportPath != request.Root.ImportPath {
		return out, fmt.Errorf("root import path %q does not match the pinned %q", request.Root.ImportPath, binding.RootImportPath)
	}
	entryDir := filepath.Join(checkoutRoot, filepath.FromSlash(binding.PackageDir))
	resolvedEntry, err := filepath.EvalSymlinks(entryDir)
	if err != nil {
		return out, fmt.Errorf("pinned entrypoint directory: %w", err)
	}
	if !rootedPathWithin(checkoutRoot, resolvedEntry) {
		return out, fmt.Errorf("pinned entrypoint directory escapes the checkout")
	}
	if info, err := os.Stat(resolvedEntry); err != nil || !info.IsDir() {
		return out, fmt.Errorf("pinned entrypoint is not a directory in the checkout")
	}
	entryRel, err := filepath.Rel(checkoutRoot, resolvedEntry)
	if err != nil {
		return out, fmt.Errorf("pinned entrypoint relative path: %w", err)
	}
	entryRel = filepath.ToSlash(entryRel)
	if entryRel != "." {
		entry, ok := inputs.checkout.entries[entryRel]
		if !ok || entry.Kind != "dir" {
			return out, fmt.Errorf("pinned entrypoint is not a directory entry in the verified checkout")
		}
	}
	if err := w.preflightLocalReplacements(ctx, request, inputs.checkout); err != nil {
		return out, err
	}
	moduleDir := filepath.Join(checkoutRoot, filepath.FromSlash(binding.Scope.ModuleRoot))
	goMod, err := rootedReadPinnedFile(inputs.checkout, filepath.Join(moduleDir, "go.mod"), rootedInstalledMaxGOModBytes)
	if err != nil {
		return out, fmt.Errorf("read pinned go.mod: %w", err)
	}
	if _, err := rootedResolvePinnedFile(inputs.checkout, filepath.Join(moduleDir, "go.sum"), rootedInstalledMaxGOSumBytes); err != nil && !errors.Is(err, os.ErrNotExist) {
		return out, fmt.Errorf("pinned go.sum: %w", err)
	}
	parsed, err := modfile.Parse("go.mod", goMod, nil)
	if err != nil {
		return out, fmt.Errorf("parse pinned go.mod: %w", err)
	}
	if parsed.Module == nil || parsed.Module.Mod.Path != binding.ModulePath {
		return out, fmt.Errorf("pinned go.mod module path does not match the admitted binding")
	}
	if request.Build.Language.SourceSelection == "go_directive" {
		if parsed.Go == nil || parsed.Go.Version != request.Build.Language.GoVersion {
			return out, fmt.Errorf("go.mod language directive does not match the reviewed language policy")
		}
	}
	out = rootedPreparedBuild{
		snapshot:  snapshot,
		binding:   binding,
		moduleDir: moduleDir,
		goMod:     goMod,
	}
	return out, nil
}

// preflightLocalReplacements verifies every request-pinned local
// replacement before a Go command runs: the directory must resolve inside the
// checkout, its go.mod must be a pinned regular file with the expected module
// identity, and its complete tree must match the request's tree digest.
func (w *RootedBuildWorker) preflightLocalReplacements(ctx context.Context, request rootedproof.BuildRequest, checkoutTree rootedPinnedTree) error {
	checkoutRoot := checkoutTree.resolvedRoot
	for _, replacement := range request.Build.Replacements {
		if replacement.LocalDirectory == "" {
			continue
		}
		dir := filepath.Join(checkoutRoot, filepath.FromSlash(replacement.LocalDirectory))
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return fmt.Errorf("local replacement %q: %w", replacement.DeclaredPath, err)
		}
		if !rootedPathWithin(checkoutRoot, resolved) {
			return fmt.Errorf("local replacement %q resolves outside the pinned checkout", replacement.DeclaredPath)
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("local replacement %q is not a directory in the checkout", replacement.DeclaredPath)
		}
		goMod, err := rootedReadPinnedFile(checkoutTree, filepath.Join(resolved, "go.mod"), rootedInstalledMaxGOModBytes)
		if err != nil {
			return fmt.Errorf("local replacement %q go.mod: %w", replacement.DeclaredPath, err)
		}
		parsed, err := modfile.Parse("go.mod", goMod, nil)
		if err != nil || parsed.Module == nil || parsed.Module.Mod.Path != replacement.EffectivePath {
			return fmt.Errorf("local replacement %q module identity does not match the request", replacement.DeclaredPath)
		}
		manifest, err := rootedCaptureTree(ctx, resolved, w.cfg.Limits)
		if err != nil {
			return fmt.Errorf("local replacement %q tree: %w", replacement.DeclaredPath, err)
		}
		manifest, err = canonicalRootedManifest(manifest)
		if err != nil {
			return fmt.Errorf("local replacement %q tree: %w", replacement.DeclaredPath, err)
		}
		if rootedContentDigest(manifest) != replacement.LocalTreeDigest {
			return fmt.Errorf("local replacement %q tree digest does not match the request", replacement.DeclaredPath)
		}
	}
	return nil
}

// preflightSelection rejects selections the worker cannot completely measure
// before any Go command runs. CGO selects external native inputs (compiler,
// headers, libraries) that this slice does not pin, so it is a typed gap
// instead of an incomplete selected-file table.
func (w *RootedBuildWorker) preflightSelection(request rootedproof.BuildRequest) error {
	if request.Build.ModuleMode != "readonly" || request.Build.WorkspaceMode != "off" ||
		request.Build.VendorMode != "off" || request.Build.OverlayPolicy != "none" {
		return fmt.Errorf("%w: only readonly/off/off/none is measured", errRootedUnsupportedSelection)
	}
	if len(request.Build.Language.Experiments) != 0 {
		return fmt.Errorf("%w: Go experiments are not measured", errRootedUnsupportedSelection)
	}
	if !rootedSameStrings(request.Build.PlatformFeatures, RootedPlatformFeatures(request.Build.GOARCH)) {
		return fmt.Errorf("%w: platform features do not match the pinned architecture", errRootedUnsupportedSelection)
	}
	if request.Build.CGO != "0" {
		return fmt.Errorf("%w: cgo builds require pinned external native inputs", errRootedUnsupportedSelection)
	}
	switch request.Root.Kind {
	case rootedproof.BuildRootReleaseMain, rootedproof.BuildRootLibraryAPI:
	default:
		return fmt.Errorf("%w: unknown root kind", errRootedUnsupportedSelection)
	}
	return nil
}

func rootedRecipeBuildID(digest string) string {
	return "rooted-" + digest[:16]
}

func (w *RootedBuildWorker) runLists(ctx context.Context, request rootedproof.BuildRequest, prepared rootedPreparedBuild) (
	pkgRaw, modRaw []byte,
	pkgStream, modStream rootedproof.StreamMeasurement,
	err error,
) {
	scratch, err := os.MkdirTemp(w.cfg.ScratchRoot, "rooted-measure-")
	if err != nil {
		return nil, nil, pkgStream, modStream, err
	}
	defer os.RemoveAll(scratch)
	env, err := rootedGoEnv(w.cfg, request.Build, scratch, prepared.moduleDir)
	if err != nil {
		return nil, nil, pkgStream, modStream, err
	}
	workCtx, cancelWork := context.WithCancel(ctx)
	defer cancelWork()
	monitor := startRootedScratchMonitor(scratch, w.cfg.Limits.MaxScratchBytes, cancelWork)
	defer monitor.stop()

	run := func(args []string, limit int64) ([]byte, rootedproof.StreamMeasurement, error) {
		recorder := newRootedStreamRecorder(limit)
		stderr := &rootedLimitWriter{limit: w.cfg.Limits.MaxStderrBytes}
		runErr := w.runner.Run(workCtx, RootedCommandSpec{
			Path:   w.cfg.GoBinary,
			Dir:    prepared.moduleDir,
			Env:    env,
			Args:   append([]string{}, args...),
			Stdout: recorder,
			Stderr: stderr,
		})
		if stderr.overflow || recorder.overflow {
			return nil, rootedproof.StreamMeasurement{}, errRootedStreamLimit
		}
		if runErr != nil {
			return nil, rootedproof.StreamMeasurement{}, runErr
		}
		if workCtx.Err() != nil {
			return nil, rootedproof.StreamMeasurement{}, workCtx.Err()
		}
		measurement := recorder.Measurement()
		if measurement.Digest == "" || measurement.Size == 0 {
			return nil, rootedproof.StreamMeasurement{}, fmt.Errorf("empty measured stream")
		}
		return recorder.Bytes(), measurement, nil
	}
	if pkgRaw, pkgStream, err = run(prepared.binding.Argv, w.cfg.Limits.MaxPackageStreamBytes); err != nil {
		if monitor.exceededLimit() {
			return nil, nil, pkgStream, modStream, errRootedStreamLimit
		}
		return nil, nil, pkgStream, modStream, err
	}
	if modRaw, modStream, err = run(affected.ReleaseModuleSelectionArgs(prepared.binding.Build), w.cfg.Limits.MaxModuleStreamBytes); err != nil {
		if monitor.exceededLimit() {
			return nil, nil, pkgStream, modStream, fmt.Errorf("%w: %w", errRootedModuleStream, errRootedStreamLimit)
		}
		return nil, nil, pkgStream, modStream, fmt.Errorf("%w: %w", errRootedModuleStream, err)
	}
	if monitor.exceededLimit() {
		return nil, nil, pkgStream, modStream, errRootedStreamLimit
	}
	if size, err := rootedDirectorySize(scratch, w.cfg.Limits.MaxScratchBytes); err != nil {
		if errors.Is(err, errRootedStreamLimit) {
			return nil, nil, pkgStream, modStream, errRootedStreamLimit
		}
		return nil, nil, pkgStream, modStream, err
	} else if size > w.cfg.Limits.MaxScratchBytes {
		return nil, nil, pkgStream, modStream, errRootedStreamLimit
	}
	return pkgRaw, modRaw, pkgStream, modStream, nil
}

func rootedDirectorySize(root string, limit int64) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(_ string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		if total > limit {
			return errRootedStreamLimit
		}
		return nil
	})
	if err != nil {
		return total, err
	}
	return total, nil
}

// rootedPackageRecord is the private, worker-only package projection. The
// legacy affected.Package wire type is not extended; selected-file and
// embedding fields stay in this private decoder.
type rootedPackageRecord struct {
	ImportPath      string
	Name            string
	Standard        bool
	Dir             string
	ForTest         string
	Incomplete      bool
	GoFiles         []string
	CgoFiles        []string
	CFiles          []string
	CXXFiles        []string
	MFiles          []string
	HFiles          []string
	FFiles          []string
	SwigFiles       []string
	SwigCXXFiles    []string
	CompiledGoFiles []string
	SFiles          []string
	SysoFiles       []string
	EmbedFiles      []string
	Imports         []string
	Deps            []string
	Module          *rootedModuleRecord
}

type rootedModuleRecord struct {
	Path    string
	Version string
	GoMod   string
	Dir     string
	Main    bool
	Replace *rootedModuleRecord
}

func decodeRootedPackages(raw []byte, limit int) ([]rootedPackageRecord, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("private package stream is empty")
	}
	appendOne := func(out []rootedPackageRecord, rec rootedPackageRecord) ([]rootedPackageRecord, error) {
		if len(out) >= limit {
			return nil, fmt.Errorf("%w: decoded package rows exceed the live limit", errRootedLiveLimit)
		}
		return append(out, rec), nil
	}
	if trimmed[0] == '[' {
		var rows []rootedPackageRecord
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, err
		}
		if len(rows) > limit {
			return nil, fmt.Errorf("%w: decoded package rows exceed the live limit", errRootedLiveLimit)
		}
		return rows, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var out []rootedPackageRecord
	for {
		var rec rootedPackageRecord
		if err := dec.Decode(&rec); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, err
		}
		var appendErr error
		out, appendErr = appendOne(out, rec)
		if appendErr != nil {
			return nil, appendErr
		}
	}
}

var (
	errRootedLiveLimit        = errors.New("rooted measurement live limit")
	errRootedUnavailableInput = errors.New("rooted measurement pinned input unavailable")
	errRootedUnknownOwner     = errors.New("rooted measurement owner is unknown")
)

// rootedModuleMeasurement is one admitted selected module and the private
// material identities used to authenticate its selected files.
type rootedModuleMeasurement struct {
	row              rootedproof.SelectedModuleRow
	declaredPath     string
	declaredVersion  string
	effectivePath    string
	effectiveVersion string
	main             bool
	local            bool
	sourceRoot       string
	pinnedTree       rootedPinnedTree
	origin           rootedproof.FileOrigin
	zipMembers       map[string]goanalysis.OperationModuleArchiveFile
}

func (m rootedModuleMeasurement) key() string {
	return m.declaredPath + "\x00" + m.declaredVersion
}

// rootedSelectedPackageOwners is the set of selected module coordinates that
// own at least one non-standard package in the admitted package stream. Both
// declared and effective coordinates are recorded so a replacement cannot
// hide a linked owner.
func rootedSelectedPackageOwners(records []rootedPackageRecord) map[string]bool {
	out := make(map[string]bool)
	for _, record := range records {
		if record.Standard || record.Module == nil {
			continue
		}
		out[rootedModuleCoordinateKey(record.Module.Path, record.Module.Version)] = true
		if record.Module.Replace != nil {
			out[rootedModuleCoordinateKey(record.Module.Replace.Path, record.Module.Replace.Version)] = true
		}
	}
	return out
}

func rootedModuleCoordinateKey(path, version string) string { return path + "\x00" + version }

func rootedModuleOwnsSelectedPackage(owners map[string]bool, declared, effective module.Version) bool {
	return owners[rootedModuleCoordinateKey(declared.Path, declared.Version)] ||
		owners[rootedModuleCoordinateKey(effective.Path, effective.Version)]
}

// rootedModuleModOnly reports whether a selected dependency may use the
// narrower .mod-only row. Only an unreplaced graph-only dependency qualifies;
// package-owning modules and replaced rows keep their authenticated ZIP or
// directory material, which the existing triage projection expects.
func rootedModuleModOnly(mod affected.Module, owners map[string]bool) bool {
	if mod.Main || mod.Replace != nil {
		return false
	}
	return !rootedModuleOwnsSelectedPackage(owners,
		module.Version{Path: mod.Path, Version: mod.Version},
		module.Version{Path: mod.EffectivePath(), Version: mod.EffectiveVersion()})
}

func (w *RootedBuildWorker) measureModules(
	ctx context.Context,
	request rootedproof.BuildRequest,
	prepared rootedPreparedBuild,
	modules []affected.Module,
	records []rootedPackageRecord,
	inputs rootedVerifiedInputs,
) ([]rootedModuleMeasurement, error) {
	if len(modules) > w.cfg.Limits.MaxDecodedModules {
		return nil, fmt.Errorf("%w: selected modules exceed the live limit", errRootedLiveLimit)
	}
	goSum, err := rootedReadGoSum(inputs.checkout, prepared)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errRootedUnavailableInput, err)
	}
	packageOwners := rootedSelectedPackageOwners(records)
	var out []rootedModuleMeasurement
	var actualReplacements []rootedproof.Replacement
	inflatedRemaining := w.cfg.Limits.MaxInflatedModuleBytes
	for index := range modules {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		mod := modules[index]
		measurement := rootedModuleMeasurement{
			main:             mod.Main,
			declaredPath:     mod.Path,
			declaredVersion:  mod.Version,
			effectivePath:    mod.EffectivePath(),
			effectiveVersion: mod.EffectiveVersion(),
		}
		row := rootedproof.SelectedModuleRow{
			PathIndex:        index,
			Path:             mod.Path,
			Version:          mod.Version,
			Main:             mod.Main,
			EffectivePath:    measurement.effectivePath,
			EffectiveVersion: measurement.effectiveVersion,
		}
		switch {
		case mod.Main:
			if measurement.declaredPath != prepared.binding.ModulePath {
				return nil, fmt.Errorf("selected main module %q does not match the admitted module %q",
					measurement.declaredPath, prepared.binding.ModulePath)
			}
			row.GoModDigest = rootedContentDigest(prepared.goMod)
			measurement.sourceRoot = prepared.moduleDir
			measurement.pinnedTree = inputs.checkout
			measurement.origin = rootedproof.FileOriginWorkspace
		case mod.Replace != nil && mod.Replace.Version == "":
			local, err := w.measureLocalReplacement(ctx, prepared, mod, inputs.checkout)
			if err != nil {
				return nil, err
			}
			measurement.local = true
			measurement.effectivePath = local.effectivePath
			measurement.effectiveVersion = ""
			measurement.sourceRoot = local.dir
			measurement.pinnedTree = inputs.checkout
			measurement.origin = rootedproof.FileOriginLocalReplace
			row.DeclaredPath = mod.Path
			row.DeclaredVersion = mod.Version
			row.EffectivePath = local.effectivePath
			row.EffectiveVersion = ""
			row.GoModDigest = local.goModDigest
			row.DirDigest = local.treeDigest
			actualReplacements = append(actualReplacements, rootedproof.Replacement{
				DeclaredPath:     mod.Path,
				DeclaredVersion:  mod.Version,
				EffectivePath:    local.effectivePath,
				EffectiveVersion: "",
				LocalDirectory:   local.directory,
				LocalTreeDigest:  local.treeDigest,
			})
		default:
			if mod.Version == "" {
				return nil, fmt.Errorf("%w: dependency %q has no version", errRootedUnavailableInput, mod.Path)
			}
			effective := module.Version{Path: measurement.effectivePath, Version: measurement.effectiveVersion}
			modOnly := rootedModuleModOnly(mod, packageOwners)
			var material rootedRemoteMaterial
			if modOnly {
				material, err = w.measureRemoteModOnly(ctx, effective, goSum, inputs.moduleStore)
			} else {
				material, err = w.measureRemoteModule(ctx, effective, goSum, &inflatedRemaining, inputs.moduleStore)
			}
			if err != nil {
				return nil, err
			}
			if mod.Replace != nil {
				row.DeclaredPath = mod.Path
				row.DeclaredVersion = mod.Version
				actualReplacements = append(actualReplacements, rootedproof.Replacement{
					DeclaredPath:     mod.Path,
					DeclaredVersion:  mod.Version,
					EffectivePath:    measurement.effectivePath,
					EffectiveVersion: measurement.effectiveVersion,
				})
			}
			row.GoModDigest = material.goModDigest
			if modOnly {
				// A graph-only module owns no selected package, so there is
				// no selected file to authenticate against a ZIP. Its .mod
				// identity is the complete measured evidence.
				row.ModOnly = true
				measurement.origin = rootedproof.FileOriginModule
			} else {
				measurement.sourceRoot = material.dir
				measurement.pinnedTree = inputs.moduleStore
				measurement.origin = rootedproof.FileOriginModule
				measurement.zipMembers = material.members
				row.ZipDigest = material.zipDigest
			}
		}
		measurement.row = row
		out = append(out, measurement)
	}
	sort.Slice(actualReplacements, func(i, j int) bool {
		return rootedReplacementKey(actualReplacements[i]) < rootedReplacementKey(actualReplacements[j])
	})
	if !rootedSameReplacements(actualReplacements, request.Build.Replacements) {
		return nil, fmt.Errorf("selected replacement mapping does not match the expected build pins")
	}
	return out, nil
}

func rootedReplacementKey(r rootedproof.Replacement) string {
	return strings.Join([]string{
		r.DeclaredPath, r.DeclaredVersion, r.EffectivePath, r.EffectiveVersion,
		r.LocalDirectory, r.LocalTreeDigest,
	}, "\x00")
}

func rootedSameReplacements(a, b []rootedproof.Replacement) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type rootedLocalReplacement struct {
	dir           string
	directory     string
	effectivePath string
	goModDigest   string
	treeDigest    string
}

func (w *RootedBuildWorker) measureLocalReplacement(
	ctx context.Context,
	prepared rootedPreparedBuild,
	mod affected.Module,
	checkoutTree rootedPinnedTree,
) (rootedLocalReplacement, error) {
	var out rootedLocalReplacement
	declared := filepath.Clean(mod.Replace.Path)
	var dir string
	if filepath.IsAbs(declared) {
		dir = declared
	} else {
		dir = filepath.Join(prepared.moduleDir, declared)
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return out, fmt.Errorf("%w: local replacement path: %v", errRootedUnavailableInput, err)
	}
	resolvedCheckout := checkoutTree.resolvedRoot
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return out, fmt.Errorf("%w: local replacement directory: %v", errRootedUnavailableInput, err)
	}
	if !rootedPathWithin(resolvedCheckout, resolved) {
		return out, fmt.Errorf("%w: local replacement resolves outside the pinned checkout", errRootedUnavailableInput)
	}
	goMod, err := rootedReadPinnedFile(checkoutTree, filepath.Join(resolved, "go.mod"), rootedInstalledMaxGOModBytes)
	if err != nil {
		return out, fmt.Errorf("%w: local replacement go.mod: %v", errRootedUnavailableInput, err)
	}
	parsed, err := modfile.Parse("go.mod", goMod, nil)
	if err != nil || parsed.Module == nil {
		return out, fmt.Errorf("%w: local replacement go.mod has no module directive", errRootedUnavailableInput)
	}
	manifest, err := rootedCaptureTree(ctx, resolved, w.cfg.Limits)
	if err != nil {
		return out, fmt.Errorf("%w: local replacement tree: %v", errRootedUnavailableInput, err)
	}
	manifest, err = canonicalRootedManifest(manifest)
	if err != nil {
		return out, fmt.Errorf("%w: local replacement tree: %v", errRootedUnavailableInput, err)
	}
	rel, err := filepath.Rel(resolvedCheckout, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return out, fmt.Errorf("%w: local replacement path is not confined", errRootedUnavailableInput)
	}
	out = rootedLocalReplacement{
		dir:           resolved,
		directory:     filepath.ToSlash(rel),
		effectivePath: parsed.Module.Mod.Path,
		goModDigest:   rootedContentDigest(goMod),
		treeDigest:    rootedContentDigest(manifest),
	}
	return out, nil
}

func rootedCaptureTree(ctx context.Context, root string, limits RootedWorkerLimits) ([]byte, error) {
	return repository.CaptureContentManifestBounded(ctx, root, repository.ContentManifestLimits{
		MaxEntries:     limits.MaxInputManifestEntries,
		MaxFileBytes:   limits.MaxInputManifestFileBytes,
		MaxTotalBytes:  limits.MaxInputManifestTotalBytes,
		MaxOutputBytes: limits.MaxInputManifestOutputBytes,
	})
}

type rootedRemoteMaterial struct {
	dir         string
	goModDigest string
	zipDigest   string
	members     map[string]goanalysis.OperationModuleArchiveFile
}

// readRemoteGoMod reads one exact `.mod` file from the independently pinned
// module store and returns its bytes and SHA-256 digest. The read is confined
// to the verified tree manifest and re-checks the manifest entry, so the
// module-store tree digest is the authentication anchor.
func (w *RootedBuildWorker) readRemoteGoMod(
	ctx context.Context,
	coord module.Version,
	store rootedPinnedTree,
) ([]byte, string, error) {
	if err := module.Check(coord.Path, coord.Version); err != nil {
		return nil, "", fmt.Errorf("%w: module coordinate %s@%s: %v", errRootedUnavailableInput, coord.Path, coord.Version, err)
	}
	modRel, err := rootedModuleCacheRel(coord, ".mod")
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", errRootedUnavailableInput, err)
	}
	modRaw, err := readRootedConfinedModuleFile(ctx, store, modRel, w.cfg.Limits.MaxModuleArchiveBytes)
	if err != nil {
		return nil, "", fmt.Errorf("%w: module go.mod %s@%s: %v", errRootedUnavailableInput, coord.Path, coord.Version, err)
	}
	return modRaw, rootedContentDigest(modRaw), nil
}

// verifyRemoteGoMod authenticates one package-owning remote module's exact
// go.mod bytes against the release go.sum. Package-owning modules never use
// the module-store fallback: their source material is downloaded by the
// release build, so the release go.sum must contain the go.mod checksum.
func (w *RootedBuildWorker) verifyRemoteGoMod(
	ctx context.Context,
	coord module.Version,
	goSum rootedGoSum,
	store rootedPinnedTree,
) (string, error) {
	modH1, ok := goSum.mod[coord.Path+"\x00"+coord.Version]
	if !ok {
		return "", fmt.Errorf("%w: go.sum has no go.mod checksum for %s@%s", errRootedUnavailableInput, coord.Path, coord.Version)
	}
	modRaw, digest, err := w.readRemoteGoMod(ctx, coord, store)
	if err != nil {
		return "", err
	}
	gotModH1, err := rootedGoModH1(modRaw)
	if err != nil {
		return "", fmt.Errorf("%w: module go.mod checksum for %s@%s: %v", errRootedUnavailableInput, coord.Path, coord.Version, err)
	}
	if gotModH1 != modH1 {
		return "", fmt.Errorf("%w: module go.mod checksum for %s@%s does not match go.sum", errRootedUnavailableInput, coord.Path, coord.Version)
	}
	return digest, nil
}

// verifyRemoteModOnlyGoMod authenticates a graph-only module's exact go.mod.
// When the release go.sum carries a go.mod checksum it remains authoritative.
// When it has none, the already verified module-store tree manifest is the
// anchor: the file came from the independently pinned store and was re-checked
// against its authenticated manifest entry. A present but mismatched checksum
// is never ignored.
func (w *RootedBuildWorker) verifyRemoteModOnlyGoMod(
	ctx context.Context,
	coord module.Version,
	goSum rootedGoSum,
	store rootedPinnedTree,
) (string, error) {
	modRaw, digest, err := w.readRemoteGoMod(ctx, coord, store)
	if err != nil {
		return "", err
	}
	modH1, ok := goSum.mod[coord.Path+"\x00"+coord.Version]
	if !ok {
		return digest, nil
	}
	gotModH1, err := rootedGoModH1(modRaw)
	if err != nil {
		return "", fmt.Errorf("%w: module go.mod checksum for %s@%s: %v", errRootedUnavailableInput, coord.Path, coord.Version, err)
	}
	if gotModH1 != modH1 {
		return "", fmt.Errorf("%w: module go.mod checksum for %s@%s does not match go.sum", errRootedUnavailableInput, coord.Path, coord.Version)
	}
	return digest, nil
}

// measureRemoteModOnly authenticates a selected module that owns no selected
// package. It must not require or read a ZIP: graph-only modules often have no
// ZIP checksum because the release build never downloads their source. Its
// go.mod is anchored by release go.sum when present, otherwise by the verified
// module-store manifest.
func (w *RootedBuildWorker) measureRemoteModOnly(
	ctx context.Context,
	coord module.Version,
	goSum rootedGoSum,
	store rootedPinnedTree,
) (rootedRemoteMaterial, error) {
	var out rootedRemoteMaterial
	goModDigest, err := w.verifyRemoteModOnlyGoMod(ctx, coord, goSum, store)
	if err != nil {
		return out, err
	}
	out.goModDigest = goModDigest
	return out, nil
}

func (w *RootedBuildWorker) measureRemoteModule(
	ctx context.Context,
	coord module.Version,
	goSum rootedGoSum,
	inflatedRemaining *int64,
	store rootedPinnedTree,
) (rootedRemoteMaterial, error) {
	var out rootedRemoteMaterial
	if err := module.Check(coord.Path, coord.Version); err != nil {
		return out, fmt.Errorf("%w: module coordinate %s@%s: %v", errRootedUnavailableInput, coord.Path, coord.Version, err)
	}
	zipRel, err := rootedModuleCacheRel(coord, ".zip")
	if err != nil {
		return out, fmt.Errorf("%w: %v", errRootedUnavailableInput, err)
	}
	zipH1, ok := goSum.zip[coord.Path+"\x00"+coord.Version]
	if !ok {
		return out, fmt.Errorf("%w: go.sum has no ZIP checksum for %s@%s", errRootedUnavailableInput, coord.Path, coord.Version)
	}
	goModDigest, err := w.verifyRemoteGoMod(ctx, coord, goSum, store)
	if err != nil {
		return out, err
	}
	zipRaw, err := readRootedConfinedModuleFile(ctx, store, zipRel, w.cfg.Limits.MaxModuleArchiveBytes)
	if err != nil {
		return out, fmt.Errorf("%w: module ZIP %s@%s: %v", errRootedUnavailableInput, coord.Path, coord.Version, err)
	}
	inflation := *inflatedRemaining
	if inflation <= 0 {
		return out, fmt.Errorf("%w: module inflation allowance exhausted", errRootedLiveLimit)
	}
	verified, err := goanalysis.VerifyOperationModuleArchive(ctx, coord, zipRaw, zipH1, goanalysis.OperationModuleArchiveLimits{
		MaxRawBytes:      w.cfg.Limits.MaxModuleArchiveBytes,
		MaxInflatedBytes: inflation,
		MaxFiles:         w.cfg.Limits.MaxModuleArchiveFiles,
	})
	if err != nil {
		return out, fmt.Errorf("%w: %v", errRootedUnavailableInput, err)
	}
	*inflatedRemaining -= verified.InflatedBytes
	members := make(map[string]goanalysis.OperationModuleArchiveFile, len(verified.Files))
	for _, file := range verified.Files {
		members[file.Path] = file
	}
	escapedPath, err := module.EscapePath(coord.Path)
	if err != nil {
		return out, fmt.Errorf("%w: %v", errRootedUnavailableInput, err)
	}
	escapedVersion, err := module.EscapeVersion(coord.Version)
	if err != nil {
		return out, fmt.Errorf("%w: %v", errRootedUnavailableInput, err)
	}
	out = rootedRemoteMaterial{
		dir:         filepath.Join(w.cfg.ModuleStore.Root, filepath.FromSlash(escapedPath+"@"+escapedVersion)),
		goModDigest: goModDigest,
		zipDigest:   rootedContentDigest(zipRaw),
		members:     members,
	}
	return out, nil
}

func rootedModuleCacheRel(coord module.Version, extension string) (string, error) {
	escapedPath, err := module.EscapePath(coord.Path)
	if err != nil {
		return "", fmt.Errorf("module path %q: %w", coord.Path, err)
	}
	escapedVersion, err := module.EscapeVersion(coord.Version)
	if err != nil {
		return "", fmt.Errorf("module version %q: %w", coord.Version, err)
	}
	return path.Join("cache", "download", escapedPath, "@v", escapedVersion+extension), nil
}

func readRootedConfinedModuleFile(ctx context.Context, tree rootedPinnedTree, rel string, limit int64) ([]byte, error) {
	entry, ok := tree.entries[rel]
	if !ok || entry.Kind != "file" {
		return nil, fmt.Errorf("module input %q is not a regular-file manifest entry", rel)
	}
	if entry.Size < 0 || entry.Size > limit {
		return nil, fmt.Errorf("module input %q exceeds the %d-byte live limit", rel, limit)
	}
	file, size, err := openConfinedRegular(tree.pin.Root, rel, limit)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := readOperationModuleArchive(ctx, file, size, limit)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != entry.Size || rootedContentDigest(raw) != strings.ToLower(entry.Payload) {
		return nil, fmt.Errorf("module input %q no longer matches its authenticated manifest entry", rel)
	}
	return raw, nil
}

type rootedGoSum struct {
	zip map[string]string
	mod map[string]string
}

func rootedReadGoSum(checkoutTree rootedPinnedTree, prepared rootedPreparedBuild) (rootedGoSum, error) {
	out := rootedGoSum{zip: map[string]string{}, mod: map[string]string{}}
	raw, err := rootedReadPinnedFile(checkoutTree, filepath.Join(prepared.moduleDir, "go.sum"), rootedInstalledMaxGOSumBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return out, err
	}
	for lineNo, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 || !strings.HasPrefix(fields[2], "h1:") {
			return out, fmt.Errorf("go.sum line %d is malformed", lineNo+1)
		}
		path, version := fields[0], fields[1]
		key := path + "\x00" + version
		if strings.HasSuffix(version, "/go.mod") {
			out.mod[path+"\x00"+strings.TrimSuffix(version, "/go.mod")] = fields[2]
			continue
		}
		out.zip[key] = fields[2]
	}
	return out, nil
}

// rootedGoModH1 derives a version/go.mod checksum exactly as the Go command
// does: a single-file directory hash over the literal name "go.mod". The
// module coordinate is not part of the hash name.
func rootedGoModH1(raw []byte) (string, error) {
	return dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	})
}

// rootedMeasuredRows is the complete private row set for one measurement.
type rootedMeasuredRows struct {
	modules         []rootedproof.SelectedModuleRow
	modulePaths     []rootedproof.SelectedModulePathRow
	packages        []rootedproof.PackageRow
	files           []rootedproof.SelectedFileRow
	ownersDeclared  []rootedproof.OwnerIndexRow
	ownersEffective []rootedproof.OwnerIndexRow
	stdlibFiles     []rootedproof.SelectedFileRow
}

func (w *RootedBuildWorker) measureSelectedRows(
	ctx context.Context,
	records []rootedPackageRecord,
	modules []rootedModuleMeasurement,
	inputs rootedVerifiedInputs,
) (rootedMeasuredRows, error) {
	var out rootedMeasuredRows
	byKey := make(map[string]rootedModuleMeasurement, len(modules))
	byEffective := make(map[string]rootedModuleMeasurement, len(modules))
	for _, measured := range modules {
		out.modules = append(out.modules, measured.row)
		out.modulePaths = append(out.modulePaths, rootedproof.SelectedModulePathRow{
			PathIndex: measured.row.PathIndex,
			Path:      measured.row.Path,
		})
		byKey[measured.key()] = measured
		byEffective[measured.effectivePath+"\x00"+measured.effectiveVersion] = measured
	}
	var selectedTotal int64
	fileKeys := make(map[string]rootedproof.SelectedFileRow, len(records)*2)
	declared := make(map[string]*rootedproof.OwnerIndexRow)
	effective := make(map[string]*rootedproof.OwnerIndexRow)
	for _, record := range records {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if record.ForTest != "" || record.Incomplete {
			return out, fmt.Errorf("%w: package stream carries a test or incomplete node", errRootedUnavailableInput)
		}
		if len(record.CgoFiles)+len(record.CFiles)+len(record.CXXFiles)+len(record.MFiles)+
			len(record.FFiles)+len(record.SwigFiles)+len(record.SwigCXXFiles) > 0 {
			return out, fmt.Errorf("%w: package %q selects native C/C++/Fortran inputs",
				errRootedUnsupportedSelection, record.ImportPath)
		}
		var measured rootedModuleMeasurement
		if record.Standard {
			measured = rootedModuleMeasurement{
				effectivePath: "std",
				sourceRoot:    filepath.Join(w.cfg.Toolchain.Root, "src"),
				pinnedTree:    inputs.toolchain,
				origin:        rootedproof.FileOriginStdlib,
			}
		} else {
			if record.Module == nil {
				return out, fmt.Errorf("%w: package %q has no module owner", errRootedUnknownOwner, record.ImportPath)
			}
			key := record.Module.Path + "\x00" + record.Module.Version
			found, ok := byKey[key]
			if !ok {
				found, ok = byEffective[key]
			}
			if !ok {
				return out, fmt.Errorf("%w: package %q owner %q is not an admitted selected module", errRootedUnknownOwner, record.ImportPath, record.Module.Path)
			}
			if found.row.ModOnly {
				return out, fmt.Errorf("%w: package %q owner %q is marked mod-only", errRootedUnknownOwner, record.ImportPath, record.Module.Path)
			}
			measured = found
		}
		packageRow := rootedproof.PackageRow{
			ImportPath: record.ImportPath,
			Owner:      measured.effectivePath,
			Name:       record.Name,
			Standard:   record.Standard,
		}
		out.packages = append(out.packages, packageRow)
		if !record.Standard {
			addRootedOwner(declared, measured, true, record.ImportPath, record.Name)
			addRootedOwner(effective, measured, false, record.ImportPath, record.Name)
		}
		if err := w.collectRootedFiles(ctx, record, measured, fileKeys, &out, &selectedTotal); err != nil {
			return out, err
		}
	}
	for _, row := range declared {
		rootedSortOwnerRow(row)
		out.ownersDeclared = append(out.ownersDeclared, *row)
	}
	for _, row := range effective {
		rootedSortOwnerRow(row)
		out.ownersEffective = append(out.ownersEffective, *row)
	}
	return out, nil
}

func addRootedOwner(index map[string]*rootedproof.OwnerIndexRow, measured rootedModuleMeasurement, declared bool, importPath, name string) {
	key := measured.effectivePath
	coordinate := rootedproof.OwnerCoordinate{Declared: declared, Path: measured.effectivePath}
	if declared {
		key = measured.declaredPath
		coordinate = rootedproof.OwnerCoordinate{Declared: true, Path: measured.declaredPath, Version: measured.declaredVersion}
	} else {
		coordinate = rootedproof.OwnerCoordinate{Declared: false, Path: measured.effectivePath, Version: measured.effectiveVersion}
	}
	row, ok := index[key]
	if !ok {
		row = &rootedproof.OwnerIndexRow{ModulePath: key}
		index[key] = row
	}
	for _, existing := range row.Packages {
		if existing.ImportPath == importPath {
			return
		}
	}
	row.Packages = append(row.Packages, rootedproof.OwnerPackageRef{ImportPath: importPath, Name: name})
	for _, existing := range row.Coordinates {
		if existing.Declared == coordinate.Declared && existing.Path == coordinate.Path && existing.Version == coordinate.Version {
			return
		}
	}
	row.Coordinates = append(row.Coordinates, coordinate)
}

func (w *RootedBuildWorker) collectRootedFiles(
	ctx context.Context,
	record rootedPackageRecord,
	measured rootedModuleMeasurement,
	fileKeys map[string]rootedproof.SelectedFileRow,
	out *rootedMeasuredRows,
	selectedTotal *int64,
) error {
	type candidate struct {
		name  string
		embed bool
	}
	var candidates []candidate
	for _, name := range record.GoFiles {
		candidates = append(candidates, candidate{name: name})
	}
	for _, name := range record.CgoFiles {
		candidates = append(candidates, candidate{name: name})
	}
	for _, name := range record.CompiledGoFiles {
		candidates = append(candidates, candidate{name: name})
	}
	for _, name := range record.SFiles {
		candidates = append(candidates, candidate{name: name})
	}
	for _, name := range record.HFiles {
		candidates = append(candidates, candidate{name: name})
	}
	for _, name := range record.SysoFiles {
		candidates = append(candidates, candidate{name: name})
	}
	for _, name := range record.EmbedFiles {
		candidates = append(candidates, candidate{name: name, embed: true})
	}
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		origin := measured.origin
		if candidate.embed {
			origin = rootedproof.FileOriginEmbed
		}
		abs := candidate.name
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(record.Dir, candidate.name)
		}
		resolvedRoot, err := filepath.EvalSymlinks(measured.sourceRoot)
		if err != nil {
			return fmt.Errorf("%w: selected source root: %v", errRootedUnavailableInput, err)
		}
		if !rootedPathWithin(measured.pinnedTree.resolvedRoot, resolvedRoot) {
			return fmt.Errorf("%w: selected source root escapes its verified tree", errRootedUnavailableInput)
		}
		resolvedAbs, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return fmt.Errorf("%w: selected file %q: %v", errRootedUnavailableInput, candidate.name, err)
		}
		rel, err := filepath.Rel(resolvedRoot, resolvedAbs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%w: selected file %q escapes its authenticated source root", errRootedUnavailableInput, candidate.name)
		}
		rel = filepath.ToSlash(rel)
		if err := validRootedRelativePath(rel); err != nil {
			return fmt.Errorf("%w: selected file path: %v", errRootedUnavailableInput, err)
		}
		raw, err := rootedReadPinnedFile(measured.pinnedTree, resolvedAbs, w.cfg.Limits.MaxSelectedFileBytes)
		if err != nil {
			return fmt.Errorf("%w: selected file %q: %v", errRootedUnavailableInput, rel, err)
		}
		*selectedTotal += int64(len(raw))
		if *selectedTotal > w.cfg.Limits.MaxSelectedTotalBytes {
			return fmt.Errorf("%w: selected file bytes exceed the live limit", errRootedLiveLimit)
		}
		digest := rootedContentDigest(raw)
		if measured.zipMembers != nil {
			member, ok := measured.zipMembers[rel]
			if !ok || member.Digest != digest || member.Size != int64(len(raw)) {
				return fmt.Errorf("%w: selected module file %q does not match the authenticated archive", errRootedUnavailableInput, rel)
			}
		}
		key := record.ImportPath + "\x00" + rel
		row := rootedproof.SelectedFileRow{
			Package: record.ImportPath,
			Origin:  origin,
			Path:    rel,
			Digest:  digest,
			Size:    int64(len(raw)),
		}
		if existing, ok := fileKeys[key]; ok {
			if existing.Digest != row.Digest || existing.Size != row.Size {
				return fmt.Errorf("%w: conflicting selected-file identities for %q", errRootedUnavailableInput, key)
			}
			if origin == rootedproof.FileOriginEmbed {
				existing.Origin = origin
				fileKeys[key] = existing
			}
			continue
		}
		if len(fileKeys) >= w.cfg.Limits.MaxSelectedFiles {
			return fmt.Errorf("%w: selected files exceed the live limit", errRootedLiveLimit)
		}
		fileKeys[key] = row
		out.files = append(out.files, row)
		if record.Standard {
			out.stdlibFiles = append(out.stdlibFiles, row)
		}
	}
	return nil
}

func validRootedRelativePath(value string) error {
	if value == "" || value == "." {
		return fmt.Errorf("path is required")
	}
	if strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") ||
		strings.Contains(value, "\\") || strings.Contains(value, "//") ||
		strings.ContainsRune(value, 0) || strings.Contains(value, ":") {
		return fmt.Errorf("path %q is not a portable relative path", value)
	}
	if strings.HasPrefix(value, "./") {
		return fmt.Errorf("path %q must not carry a leading ./", value)
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("path %q is not a portable relative path", value)
		}
	}
	return nil
}

// rootedStdlibSelection hashes the complete private selected-stdlib file set.
// It deliberately does not use the wire canonical encoder: that encoder
// enforces the 128 KiB envelope cap and would silently turn a large but
// genuine selection into a domain-only digest.
func rootedStdlibSelection(toolchainDigest string, files []rootedproof.SelectedFileRow) (rootedproof.StdlibSelection, error) {
	sorted := append([]rootedproof.SelectedFileRow{}, files...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Package != sorted[j].Package {
			return sorted[i].Package < sorted[j].Package
		}
		return sorted[i].Path < sorted[j].Path
	})
	var total int64
	for _, file := range sorted {
		total += file.Size
	}
	raw, err := json.Marshal(struct {
		Schema string                        `json:"schema"`
		Files  []rootedproof.SelectedFileRow `json:"files"`
	}{Schema: rootedStdlibSelectionDomain, Files: sorted})
	if err != nil {
		return rootedproof.StdlibSelection{}, fmt.Errorf("selected stdlib digest: %w", err)
	}
	return rootedproof.StdlibSelection{
		BuildIdentity: toolchainDigest,
		Stream: rootedproof.StreamMeasurement{
			Digest: rootedDomainDigest(rootedStdlibSelectionDomain, raw),
			Size:   total,
		},
	}, nil
}

func (w *RootedBuildWorker) sealComplete(
	request rootedproof.BuildRequest,
	complete *rootedproof.CompleteSelection,
	openings []rootedproof.TableOpening,
	maxReturnedBytes int64,
) ([]byte, error) {
	statement := rootedproof.BuildStatement{
		Variant:             request.Variant,
		RequestDigest:       "",
		Observation:         request.Observation,
		TrustEpoch:          w.cfg.TrustEpoch,
		KeyID:               w.cfg.KeyID,
		Semantics:           rootedproof.SelectionSemantics,
		MeasuredBuildDigest: request.Build.MeasuredIdentity,
		InputDigest:         request.Case.InputDigest,
		Outcome:             rootedproof.BuildComplete,
		Complete:            complete,
	}
	return w.signRootedEnvelope(request, statement, openings, maxReturnedBytes)
}

func (w *RootedBuildWorker) sealGap(
	request rootedproof.BuildRequest,
	reason rootedproof.ResidualReason,
	missing rootedproof.MissingMeasurement,
	maxReturnedBytes int64,
) ([]byte, error) {
	gap, err := rootedGapSelection(request, reason, missing)
	if err != nil {
		return nil, err
	}
	statement := rootedproof.BuildStatement{
		Variant:             request.Variant,
		Observation:         request.Observation,
		TrustEpoch:          w.cfg.TrustEpoch,
		KeyID:               w.cfg.KeyID,
		Semantics:           rootedproof.SelectionSemantics,
		MeasuredBuildDigest: request.Build.MeasuredIdentity,
		InputDigest:         request.Case.InputDigest,
		Outcome:             rootedproof.BuildGap,
		Gap:                 &gap,
	}
	return w.signRootedEnvelope(request, statement, []rootedproof.TableOpening{}, maxReturnedBytes)
}

func rootedGapSelection(
	request rootedproof.BuildRequest,
	reason rootedproof.ResidualReason,
	missing rootedproof.MissingMeasurement,
) (rootedproof.GapSelection, error) {
	scope := rootedproof.ResidualScope{}
	switch {
	case len(request.Inputs.LookupKeys) > 0:
		key := request.Inputs.LookupKeys[0]
		scope.Lookup = &key
	case len(request.Inputs.ServicedKeys) > 0:
		branch := request.Inputs.ServicedKeys[0]
		scope.Branch = &branch
	case len(request.Inputs.BranchUniverse) > 0:
		branch := request.Inputs.BranchUniverse[0]
		scope.Branch = &branch
	default:
		return rootedproof.GapSelection{}, fmt.Errorf("rooted gap cannot be scoped to an authenticated request key")
	}
	return rootedproof.GapSelection{Residuals: []rootedproof.Residual{{
		Reason:             reason,
		Scope:              scope,
		MissingMeasurement: missing,
	}}}, nil
}

func (w *RootedBuildWorker) signRootedEnvelope(
	request rootedproof.BuildRequest,
	statement rootedproof.BuildStatement,
	openings []rootedproof.TableOpening,
	maxReturnedBytes int64,
) ([]byte, error) {
	digest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		return nil, fmt.Errorf("%w: request digest: %v", ErrRootedRequestRefused, err)
	}
	statement.RequestDigest = digest
	signingInput, err := rootedproof.BuildStatementSigningInput(statement)
	if err != nil {
		return nil, fmt.Errorf("%w: statement: %v", ErrRootedRequestRefused, err)
	}
	signature := ed25519.Sign(w.cfg.PrivateKey, signingInput)
	envelope := rootedproof.BuildAttestation{
		Schema:    rootedproof.SchemaBuildAttestation,
		Variant:   statement.Variant,
		Statement: statement,
		Signature: hex.EncodeToString(signature),
		Openings:  openings,
	}
	raw, err := rootedproof.EncodeCanonical(envelope)
	if err != nil {
		if errors.Is(err, rootedproof.ErrCanonicalTooLarge) {
			return nil, fmt.Errorf("%w: canonical envelope exceeds the wire limit", ErrRootedEnvelopeTooLarge)
		}
		return nil, fmt.Errorf("%w: envelope: %v", ErrRootedRequestRefused, err)
	}
	if int64(len(raw)) > maxReturnedBytes || int64(len(raw)) > w.cfg.Limits.MaxReturnedBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrRootedEnvelopeTooLarge, len(raw))
	}
	if _, err := rootedproof.DecodeBuildAttestation(raw); err != nil {
		return nil, fmt.Errorf("%w: sealed envelope does not decode: %v", ErrRootedRequestRefused, err)
	}
	return raw, nil
}

func rootedOpeningRowKey(opening rootedproof.TableOpening) string {
	if opening.Table == rootedproof.TableSelectedFiles {
		return opening.Package + "\x00" + opening.Key
	}
	return opening.Key
}

// rootedInProcessClient adapts a worker to the private measurement boundary
// without a socket. The socket server in cmd/izyan-rooted-measure serves the
// same worker; tests use this adapter to exercise the full measurement path.
type rootedInProcessClient struct {
	worker *RootedBuildWorker
}

// NewRootedInProcessClient exposes one worker through the measurement
// interface for a caller that owns the worker process. It does not weaken the
// request/allowance checks.
func NewRootedInProcessClient(worker *RootedBuildWorker) RootedMeasurementClient {
	return rootedInProcessClient{worker: worker}
}

func (c rootedInProcessClient) MeasureRootedBuild(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error) {
	return c.worker.MeasureRootedBuild(ctx, canonicalRequest, maxReturnedBytes)
}

// MeasureRootedCensus consumes the worker's retained pass-one selection once.
func (c rootedInProcessClient) MeasureRootedCensus(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error) {
	return c.worker.MeasureRootedCensus(ctx, canonicalRequest, maxReturnedBytes)
}

// NewRootedInProcessCensusClient exposes the pass-two capability without
// widening the build-only client interface.
func NewRootedInProcessCensusClient(worker *RootedBuildWorker) RootedCensusMeasurementClient {
	return rootedInProcessClient{worker}
}

var (
	_ RootedMeasurementClient       = rootedInProcessClient{}
	_ RootedCensusMeasurementClient = rootedInProcessClient{}
)

// rootedSortOwnerRow orders one owner index row by the exact tuple orders the
// wire schema requires: packages by import path, coordinates by
// (declared, path, version).
func rootedSortOwnerRow(row *rootedproof.OwnerIndexRow) {
	sort.Slice(row.Packages, func(i, j int) bool { return row.Packages[i].ImportPath < row.Packages[j].ImportPath })
	sort.Slice(row.Coordinates, func(i, j int) bool {
		a, b := row.Coordinates[i], row.Coordinates[j]
		if a.Declared != b.Declared {
			return !a.Declared
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Version < b.Version
	})
}
