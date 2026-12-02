package evidencetools

// This file owns the private pass-two census call. The worker retains an
// immutable, single-use selection only after a complete pass-one envelope was
// built; it re-reads the selected pinned files, normalizes the signed fact
// inventory, signs that statement under the separate census authority, and
// only then chooses complete openings and untrusted proof steps. No source
// bytes, host paths, streams or producer-supplied facts cross the boundary.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/rootedproof"
)

var (
	// ErrRootedCensusUnavailable reports a worker that is build-only, a
	// consumed/expired selection, or no retained pass-one result.
	ErrRootedCensusUnavailable = errors.New("rooted census measurement is unavailable")
	// ErrRootedCensusRefused reports a census request that does not bind the
	// worker's provisioned attempt or retained pass-one selection.
	ErrRootedCensusRefused = errors.New("rooted census request refused")
	// ErrRootedCensusUnsupportedClosure reports a closure the current
	// normalizer cannot represent. It is a fixed typed refusal, never a
	// signed empty inventory.
	ErrRootedCensusUnsupportedClosure = errors.New("rooted census closure is not supported")
	// ErrRootedCensusTooLarge reports a statement or certificate that exceeds
	// the two-pass policy or the caller's remaining allowance.
	ErrRootedCensusTooLarge = errors.New("rooted census certificate exceeds its allowance")
)

type rootedCensusSelection struct {
	requestDigest   string
	envelopeDigest  string
	statementDigest string
	observation     rootedproof.ObservationIdentity
	variant         rootedproof.Variant
	attempt         int
	expires         time.Time
	consumed        bool

	checkout         rootedPinnedTree
	toolchain        rootedPinnedTree
	records          []rootedPackageRecord
	modules          []rootedModuleMeasurement
	rows             rootedMeasuredRows
	maxFileBytes     int64
	buildRequest     rootedproof.BuildRequest
	rootKind         rootedproof.BuildRootKind
	rootImportPath   string
	entrypoint       string
	goarch           string
	goVersion        string
	toolchainVersion string
}

func rootedCensusStatementDigest(statement rootedproof.BuildStatement) (string, error) {
	input, err := rootedproof.BuildStatementSigningInput(statement)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(input)
	return hex.EncodeToString(sum[:]), nil
}

func (w *RootedBuildWorker) retainCensusSelection(
	request rootedproof.BuildRequest,
	envelope []byte,
	inputs rootedVerifiedInputs,
	prepared rootedPreparedBuild,
	records []rootedPackageRecord,
	modules []rootedModuleMeasurement,
	rows rootedMeasuredRows,
) {
	if w.cfg.CensusObservation == nil {
		return
	}
	attestation, err := rootedproof.DecodeBuildAttestation(envelope)
	if err != nil || attestation.Statement.Outcome != rootedproof.BuildComplete {
		return
	}
	statementDigest, err := rootedCensusStatementDigest(attestation.Statement)
	if err != nil {
		return
	}
	requestDigest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		return
	}
	goVersion := request.Build.Language.GoVersion
	if goVersion == "" {
		goVersion = request.Build.Toolchain.Version
	}
	selection := &rootedCensusSelection{
		requestDigest: requestDigest, envelopeDigest: rootedproof.BuildEnvelopeDigest(envelope),
		statementDigest: statementDigest, observation: request.Observation,
		buildRequest: request, variant: request.Variant, attempt: request.Observation.Attempt,
		expires:  time.Now().Add(w.cfg.Limits.Deadline),
		checkout: inputs.checkout, toolchain: inputs.toolchain,
		records: append([]rootedPackageRecord(nil), records...),
		modules: append([]rootedModuleMeasurement(nil), modules...),
		rows:    rows, maxFileBytes: w.cfg.Limits.MaxSelectedFileBytes,
		rootKind: request.Root.Kind, rootImportPath: request.Root.ImportPath, entrypoint: request.Root.Entrypoint,
		goarch: request.Build.GOARCH, goVersion: goVersion,
		toolchainVersion: w.cfg.Toolchain.Version,
	}
	w.censusMu.Lock()
	defer w.censusMu.Unlock()
	if w.censusClosed {
		return
	}
	if !w.attemptStarted.IsZero() {
		deadline := w.attemptStarted.Add(w.cfg.Limits.Deadline)
		if deadline.Before(selection.expires) {
			selection.expires = deadline
		}
	}
	w.census = selection
}

// MeasureRootedCensus consumes the retained pass-one selection once and
// returns one canonical signed census certificate. It never reruns selection
// or `go list`; it re-reads only pinned selected files and rechecks them
// against the retained rows.
func (w *RootedBuildWorker) MeasureRootedCensus(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if w.cfg.CensusObservation == nil || w.cfg.CensusCallID == "" || w.cfg.CensusCaseDigest == "" || w.cfg.CensusBatchDigest == "" || w.cfg.CensusScopeDigest == "" {
		return nil, fmt.Errorf("%w: worker has no census provisioning", ErrRootedCensusUnavailable)
	}
	if deadline, ok := w.attemptDeadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	// Consume the snapshot before any request-shape or allowance refusal.
	selection := w.takeCensusSelection()
	if selection == nil {
		return nil, fmt.Errorf("%w: no retained complete pass-one selection", ErrRootedCensusUnavailable)
	}
	live, err := rootedCensusLiveAllowance(w.cfg, maxReturnedBytes)
	if err != nil {
		return nil, err
	}
	// The request remains a portable artifact even when the signed response
	// uses the private live ceiling.
	if len(canonicalRequest) == 0 || int64(len(canonicalRequest)) > rootedproof.MaxCensusWireBytes {
		return nil, fmt.Errorf("%w: request size is outside the census ceiling", ErrRootedCensusRefused)
	}
	request, err := rootedproof.DecodeCensusRequest(canonicalRequest)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootedCensusRefused, err)
	}
	canonical, err := rootedproof.EncodeCensusCanonical(request)
	if err != nil || !bytes.Equal(canonical, canonicalRequest) {
		return nil, fmt.Errorf("%w: request bytes are not canonical", ErrRootedCensusRefused)
	}
	if err := w.validateCensusFrame(request, selection); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	source, err := rootedCensusSourceFromSelection(ctx, request, selection)
	if err != nil {
		return nil, err
	}
	source.Summaries = append([]rootedproof.CensusSummaryDescriptor{}, w.cfg.CensusSummaries...)
	inventory, err := goanalysis.DeriveRootedCensusInventory(ctx, source)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootedCensusUnsupportedClosure, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	certificate, err := w.sealCensusCertificate(request, inventory, selection, live)
	if err != nil {
		return nil, err
	}
	encode := rootedproof.EncodeCensusCanonical
	decode := rootedproof.DecodeCensusCertificate
	if live {
		// The live path keeps every signed fact and policy check but is not
		// required to fit the portable statement/certificate package.
		encode = rootedproof.EncodeCensusCanonicalLive
		decode = rootedproof.DecodeCensusCertificateLive
	}
	var statementBytes []byte
	if !live {
		// The portable path keeps its exact order and limits. The live path
		// already bounded/signed the statement under the live ceiling in
		// sealCensusCertificate, so it does not re-encode it here.
		statementBytes, err = rootedproof.EncodeCensusCanonical(certificate.FactStatement.Statement)
		if err != nil {
			return nil, fmt.Errorf("%w: statement encoding: %v", ErrRootedCensusTooLarge, err)
		}
	}
	raw, err := encode(certificate)
	if err != nil {
		if errors.Is(err, rootedproof.ErrCanonicalTooLarge) {
			return nil, fmt.Errorf("%w: %v", ErrRootedCensusTooLarge, err)
		}
		return nil, fmt.Errorf("%w: certificate encoding: %v", ErrRootedCensusRefused, err)
	}
	if int64(len(raw)) > maxReturnedBytes {
		return nil, fmt.Errorf("%w: certificate is %d bytes, exceeding the %d-byte allowance", ErrRootedCensusTooLarge, len(raw), maxReturnedBytes)
	}
	if _, err := decode(raw); err != nil {
		return nil, fmt.Errorf("%w: sealed certificate does not decode: %v", ErrRootedCensusRefused, err)
	}
	if !live {
		if _, err := rootedproof.CheckCensusLimits(int64(len(statementBytes)), int64(len(raw)), maxReturnedBytes); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRootedCensusTooLarge, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return raw, nil
}

// rootedCensusLiveAllowance classifies one returned-byte allowance. A
// portable allowance (up to the portable census ceiling) is never treated as
// live merely because the worker could enable it. A larger allowance requires
// an explicitly provisioned live ceiling and must fit it.
func rootedCensusLiveAllowance(cfg RootedBuildWorkerConfig, maxReturnedBytes int64) (bool, error) {
	if maxReturnedBytes <= 0 || maxReturnedBytes > rootedproof.RootedCensusLiveBytes {
		return false, fmt.Errorf("%w: returned-byte allowance is outside the census ceiling", ErrRootedCensusTooLarge)
	}
	if maxReturnedBytes <= rootedproof.MaxCensusWireBytes {
		return false, nil
	}
	if cfg.LiveCensusBytes <= rootedproof.MaxCensusWireBytes {
		return false, fmt.Errorf("%w: live census allowance %d requires a provisioned live ceiling",
			ErrRootedCensusTooLarge, maxReturnedBytes)
	}
	if maxReturnedBytes > cfg.LiveCensusBytes {
		return false, fmt.Errorf("%w: live census allowance %d exceeds the provisioned %d-byte live ceiling",
			ErrRootedCensusTooLarge, maxReturnedBytes, cfg.LiveCensusBytes)
	}
	return true, nil
}

// censusByteCeiling is the largest census response the worker will produce.
// It stays at the portable ceiling unless the private live path is enabled.
func (w *RootedBuildWorker) censusByteCeiling() int64 {
	if w.cfg.LiveCensusBytes > rootedproof.MaxCensusWireBytes {
		return w.cfg.LiveCensusBytes
	}
	return rootedproof.MaxCensusWireBytes
}

func (w *RootedBuildWorker) takeCensusSelection() *rootedCensusSelection {
	w.censusMu.Lock()
	defer w.censusMu.Unlock()
	// A pass-two attempt consumes the snapshot even if it is refused later,
	// and no later pass-one measurement may rearm it.
	w.censusClosed = true
	selection := w.census
	w.census = nil
	if selection == nil || selection.consumed || time.Now().After(selection.expires) {
		return nil
	}
	selection.consumed = true
	return selection
}

func (w *RootedBuildWorker) markAttemptStarted() {
	w.censusMu.Lock()
	defer w.censusMu.Unlock()
	if w.attemptStarted.IsZero() {
		w.attemptStarted = time.Now()
	}
}

func (w *RootedBuildWorker) closeCensusSelection() {
	w.censusMu.Lock()
	defer w.censusMu.Unlock()
	w.census = nil
	w.censusClosed = true
}

func (w *RootedBuildWorker) attemptDeadline() (time.Time, bool) {
	w.censusMu.Lock()
	defer w.censusMu.Unlock()
	if w.attemptStarted.IsZero() {
		return time.Time{}, false
	}
	return w.attemptStarted.Add(w.cfg.Limits.Deadline), true
}

func (w *RootedBuildWorker) validateCensusFrame(request rootedproof.CensusRequest, selection *rootedCensusSelection) error {
	if w.cfg.CensusObservation == nil || request.Observation != *w.cfg.CensusObservation {
		return fmt.Errorf("%w: observation is not the provisioned pass-two identity", ErrRootedCensusRefused)
	}
	if request.Variant != selection.variant {
		return fmt.Errorf("%w: variant does not match the retained pass-one build", ErrRootedCensusRefused)
	}
	if request.CaseDigest != w.cfg.CensusCaseDigest {
		return fmt.Errorf("%w: case digest is not the provisioned case", ErrRootedCensusRefused)
	}
	if request.BuildRequestDigest != selection.requestDigest ||
		request.PassOneObservation != selection.observation ||
		request.PassOneEnvelopeDigest != selection.envelopeDigest ||
		request.PassOneStatementDigest != selection.statementDigest {
		return fmt.Errorf("%w: request does not bind the retained pass-one selection", ErrRootedCensusRefused)
	}
	if request.Observation.RunID != selection.observation.RunID ||
		request.Observation.SessionID != selection.observation.SessionID ||
		request.Observation.Attempt != selection.attempt {
		return fmt.Errorf("%w: request run/session/attempt is not the retained attempt", ErrRootedCensusRefused)
	}
	digest, err := rootedproof.CensusBatchDigest(request.Batch)
	if err != nil {
		return fmt.Errorf("%w: census batch: %v", ErrRootedCensusRefused, err)
	}
	if request.Batch.Digest != digest || digest != w.cfg.CensusBatchDigest {
		return fmt.Errorf("%w: census batch digest is not the provisioned frozen batch", ErrRootedCensusRefused)
	}
	switch request.Variant {
	case rootedproof.VariantOperation:
		if selection.buildRequest.Operation == nil || request.Operation == nil ||
			!slices.Equal(request.Operation.RequirementHashes, selection.buildRequest.Operation.RequirementHashes) {
			return fmt.Errorf("%w: census operation requirements do not match the retained pass-one build", ErrRootedCensusRefused)
		}
	case rootedproof.VariantLauncher:
		if selection.buildRequest.Launcher == nil || request.Launcher == nil ||
			request.Launcher.AuthorityDigest != selection.buildRequest.Launcher.AuthorityDigest ||
			request.Launcher.CatalogueDigest != selection.buildRequest.Launcher.CatalogueDigest ||
			request.Launcher.Configuration.Mode != selection.buildRequest.Configuration.Mode ||
			request.Launcher.Configuration.Digest != selection.buildRequest.Configuration.Digest {
			return fmt.Errorf("%w: census launcher body does not match the retained pass-one build", ErrRootedCensusRefused)
		}
		symbols := make([]goanalysis.LauncherSymbol, len(request.Launcher.Catalogue))
		for i, row := range request.Launcher.Catalogue {
			symbols[i] = goanalysis.LauncherSymbol{
				Package: row.Package, Receiver: row.Receiver, Pointer: row.Pointer, Member: row.Member,
			}
		}
		rows := make([]rootedproof.LauncherCatalogueRow, len(symbols))
		for i, symbol := range symbols {
			rows[i] = rootedproof.LauncherCatalogueRow{
				Package: symbol.Package, Receiver: symbol.Receiver,
				Pointer: symbol.Pointer, Member: symbol.Member,
			}
		}
		digest, err := rootedproof.LauncherCatalogueDigest(rows)
		if err != nil || digest != request.Launcher.CatalogueDigest {
			return fmt.Errorf("%w: census launcher catalogue does not match the reviewed digest", ErrRootedCensusRefused)
		}
	}
	scope, err := rootedproof.CensusScopeDigest(request)
	if err != nil || scope != w.cfg.CensusScopeDigest {
		return fmt.Errorf("%w: census scope does not match the provisioned variant body", ErrRootedCensusRefused)
	}
	return nil
}

func rootedCensusSourceFromSelection(ctx context.Context, request rootedproof.CensusRequest, selection *rootedCensusSelection) (goanalysis.RootedCensusSource, error) {
	source := goanalysis.RootedCensusSource{
		Variant: request.Variant, RootKind: selection.rootKind,
		RootImportPath: selection.rootImportPath, Entrypoint: selection.entrypoint,
		GOARCH: selection.goarch, GoVersion: selection.goVersion,
		ToolchainVersion: selection.toolchainVersion,
	}
	if request.Operation != nil {
		source.OperationSelectors = append([]rootedproof.OperationSelector(nil), request.Operation.Selectors...)
	}
	if request.Launcher != nil {
		source.LauncherCatalogue = append([]rootedproof.LauncherCatalogueRow(nil), request.Launcher.Catalogue...)
	}
	fileRows := map[string]rootedproof.SelectedFileRow{}
	for _, row := range selection.rows.files {
		fileRows[row.Package+"\x00"+row.Path] = row
	}
	byDeclared := map[string]rootedModuleMeasurement{}
	byEffective := map[string]rootedModuleMeasurement{}
	for _, measured := range selection.modules {
		byDeclared[measured.key()] = measured
		byEffective[measured.effectivePath+"\x00"+measured.effectiveVersion] = measured
	}
	type seenRecord struct {
		dir      string
		name     string
		files    string
		typeOnly bool
	}
	seen := map[string]seenRecord{}
	candidates := map[string]goanalysis.RootedCensusPackage{}
	remaining := rootedCensusMaxTypeOnlyBytes
	for _, record := range selection.records {
		if err := ctx.Err(); err != nil {
			return source, err
		}
		importPath := record.ImportPath
		if record.Standard {
			// Standard-library vendored packages are listed under their
			// vendor/ prefix but imported by their canonical path.
			importPath = strings.TrimPrefix(importPath, "vendor/")
		}
		current := seenRecord{dir: record.Dir, name: record.Name, files: strings.Join(record.GoFiles, "\x00"), typeOnly: record.Standard}
		if previous, exists := seen[importPath]; exists {
			if previous == current {
				continue
			}
			if previous.typeOnly != current.typeOnly {
				// A stdlib vendored copy and an application module can expose
				// the same canonical import path. Prefer the signed module
				// package for type information; the vendored stdlib copy is
				// type-only and never contributes signed facts.
				if current.typeOnly {
					continue
				}
			} else {
				return source, fmt.Errorf("%w: package %q resolves to both %q and %q", ErrRootedCensusUnsupportedClosure, importPath, previous.dir, record.Dir)
			}
		}
		seen[importPath] = current
		if record.Standard {
			// Linked stdlib bodies are installed through reviewed exact-code
			// summaries, so their functions are never signed. They must still
			// participate in type-checking: a selected module package that
			// imports bytes or strings cannot be checked against a closure
			// that omits it.
			pkg, stdErr := rootedCensusStandardPackage(record, selection.toolchain, fileRows, &remaining, selection.maxFileBytes)
			if stdErr != nil {
				return source, stdErr
			}
			pkg.ImportPath = importPath
			if len(pkg.Files) > 0 {
				rootedCensusMergePackage(candidates, pkg)
			}
			continue
		}
		if record.Module == nil {
			return source, fmt.Errorf("%w: package %q has no admitted module owner", ErrRootedCensusUnsupportedClosure, record.ImportPath)
		}
		measured, ok := byDeclared[record.Module.Path+"\x00"+record.Module.Version]
		if !ok {
			measured, ok = byEffective[record.Module.Path+"\x00"+record.Module.Version]
		}
		if !ok {
			return source, fmt.Errorf("%w: package %q has no retained module measurement", ErrRootedCensusUnsupportedClosure, record.ImportPath)
		}
		if measured.sourceRoot == "" || measured.pinnedTree.resolvedRoot == "" {
			return source, fmt.Errorf("%w: package %q module material is unavailable", ErrRootedCensusUnsupportedClosure, record.ImportPath)
		}
		pkg := goanalysis.RootedCensusPackage{
			ImportPath: record.ImportPath, Owner: measured.effectivePath, Name: record.Name,
		}
		for _, name := range record.GoFiles {
			absolute := filepath.Join(record.Dir, name)
			relative, err := filepath.Rel(measured.sourceRoot, absolute)
			if err != nil || strings.HasPrefix(relative, "..") {
				return source, fmt.Errorf("%w: package %q file is outside its pinned module root", ErrRootedCensusRefused, record.ImportPath)
			}
			relative = filepath.ToSlash(relative)
			row, ok := fileRows[record.ImportPath+"\x00"+relative]
			if !ok {
				return source, fmt.Errorf("%w: package %q file %q has no retained selected row", ErrRootedCensusRefused, record.ImportPath, relative)
			}
			if measured.zipMembers != nil {
				member, ok := measured.zipMembers[relative]
				if !ok || member.Digest != row.Digest || member.Size != row.Size {
					return source, fmt.Errorf("%w: package %q file %q is not authenticated by the module archive", ErrRootedCensusRefused, record.ImportPath, relative)
				}
			}
			raw, err := rootedReadPinnedFile(measured.pinnedTree, absolute, selection.maxFileBytes)
			if err != nil {
				return source, fmt.Errorf("%w: %v", ErrRootedCensusRefused, err)
			}
			if rootedContentDigest(raw) != row.Digest || int64(len(raw)) != row.Size {
				return source, fmt.Errorf("%w: package %q file %q drifted from its retained row", ErrRootedCensusRefused, record.ImportPath, relative)
			}
			pkg.Files = append(pkg.Files, goanalysis.RootedCensusFile{Path: relative, Digest: row.Digest, Bytes: raw})
		}
		if len(pkg.Files) > 0 {
			rootedCensusMergePackage(candidates, pkg)
		}
	}
	for _, pkg := range candidates {
		source.Packages = append(source.Packages, pkg)
	}
	sort.Slice(source.Packages, func(i, j int) bool { return source.Packages[i].ImportPath < source.Packages[j].ImportPath })
	return source, nil
}

func rootedCensusMergePackage(candidates map[string]goanalysis.RootedCensusPackage, pkg goanalysis.RootedCensusPackage) {
	existing, ok := candidates[pkg.ImportPath]
	if !ok {
		candidates[pkg.ImportPath] = pkg
		return
	}
	if existing.TypeOnly && !pkg.TypeOnly {
		candidates[pkg.ImportPath] = pkg
	}
}

const rootedCensusMaxTypeOnlyBytes int64 = 512 << 20

// rootedCensusStandardPackage loads one standard-library package as private
// type-only input. The files are bounded and hashed for determinism but are
// never signed into the certificate or emitted as selected-file facts.
func rootedCensusStandardPackage(record rootedPackageRecord, tree rootedPinnedTree, fileRows map[string]rootedproof.SelectedFileRow, remaining *int64, maxFileBytes int64) (goanalysis.RootedCensusPackage, error) {
	pkg := goanalysis.RootedCensusPackage{
		ImportPath: record.ImportPath, Owner: "std", Name: record.Name, TypeOnly: true,
	}
	if record.ForTest != "" || record.Dir == "" || record.ImportPath == "unsafe" {
		return pkg, nil
	}
	var total int64
	for _, name := range record.GoFiles {
		if name == "" || filepath.Base(name) != name || strings.Contains(name, "..") {
			return pkg, fmt.Errorf("%w: stdlib package %q has an unsafe file name %q", ErrRootedCensusRefused, record.ImportPath, name)
		}
		absolute := filepath.Join(record.Dir, name)
		srcRoot := filepath.Join(tree.resolvedRoot, "src")
		relativeDir, relErr := filepath.Rel(srcRoot, record.Dir)
		if relErr != nil || strings.HasPrefix(relativeDir, "..") {
			return pkg, fmt.Errorf("%w: stdlib package %q is outside the pinned source root", ErrRootedCensusRefused, record.ImportPath)
		}
		rowPath := filepath.ToSlash(filepath.Join(relativeDir, name))
		row, ok := fileRows[record.ImportPath+"\x00"+rowPath]
		if !ok {
			return pkg, fmt.Errorf("%w: stdlib package %q file %q has no retained pass-one row", ErrRootedCensusRefused, record.ImportPath, rowPath)
		}
		limit := maxFileBytes
		if *remaining < limit {
			limit = *remaining
		}
		_, _, entry, resolveErr := rootedResolveInTree(tree, absolute, limit)
		if resolveErr != nil {
			return pkg, fmt.Errorf("%w: stdlib package %q file %q: %v", ErrRootedCensusRefused, record.ImportPath, name, resolveErr)
		}
		if entry.Size < 0 || entry.Size > *remaining || entry.Size != row.Size ||
			strings.ToLower(entry.Payload) != row.Digest {
			return pkg, fmt.Errorf("%w: stdlib package %q file %q drifted from its pass-one row", ErrRootedCensusRefused, record.ImportPath, name)
		}
		raw, err := rootedReadPinnedFile(tree, absolute, limit)
		if err != nil {
			return pkg, fmt.Errorf("%w: stdlib package %q file %q: %v", ErrRootedCensusRefused, record.ImportPath, name, err)
		}
		if rootedContentDigest(raw) != row.Digest || int64(len(raw)) != row.Size {
			return pkg, fmt.Errorf("%w: stdlib package %q file %q drifted from its pass-one row", ErrRootedCensusRefused, record.ImportPath, name)
		}
		total += int64(len(raw))
		*remaining -= int64(len(raw))
		if *remaining < 0 || total > rootedCensusMaxTypeOnlyBytes {
			return pkg, fmt.Errorf("%w: stdlib type-check closure exceeds the retained bound", ErrRootedCensusTooLarge)
		}
		pkg.Files = append(pkg.Files, goanalysis.RootedCensusFile{
			Path: name, Digest: rootedContentDigest(raw), Bytes: raw,
		})
	}
	return pkg, nil
}

func (w *RootedBuildWorker) sealCensusCertificate(request rootedproof.CensusRequest, inventory goanalysis.RootedCensusInventory,
	selection *rootedCensusSelection, live bool,
) (rootedproof.CensusCertificate, error) {
	censusRequestDigest, err := rootedproof.CensusRequestDigest(request)
	if err != nil {
		return rootedproof.CensusCertificate{}, fmt.Errorf("%w: census request digest: %v", ErrRootedCensusRefused, err)
	}
	selectedFiles := rootedCensusSelectedFiles(inventory.SelectedFiles, selection.rows.files)
	statement := rootedproof.CensusFactStatement{
		Variant: request.Variant, RequestDigest: censusRequestDigest,
		PassOneStatementDigest: selection.statementDigest, PassOneEnvelopeDigest: selection.envelopeDigest,
		ProducingCall: rootedproof.CallIdentity{Observation: request.Observation, CallID: w.cfg.CensusCallID},
		TrustEpoch:    w.cfg.TrustEpoch, KeyID: w.censusKeyID(),
		Normalization: rootedproof.FactsNormalization,
		Roots:         []rootedproof.RootCommitment{},
		Units:         []rootedproof.UnitCommitment{},
		SelectedFiles: selectedFiles,
	}
	for _, root := range inventory.Roots {
		commitment, err := rootedproof.CommitEventBucket(rootedproof.TableRootEvents, root.Events)
		if err != nil {
			return rootedproof.CensusCertificate{}, fmt.Errorf("%w: root bucket: %v", ErrRootedCensusRefused, err)
		}
		statement.Roots = append(statement.Roots, rootedproof.RootCommitment{Root: root.Root, Events: commitment})
	}
	for _, unit := range inventory.Units {
		commitment, err := rootedproof.CommitEventBucket(rootedproof.TableUnitEvents, unit.Events)
		if err != nil {
			return rootedproof.CensusCertificate{}, fmt.Errorf("%w: unit bucket: %v", ErrRootedCensusRefused, err)
		}
		statement.Units = append(statement.Units, rootedproof.UnitCommitment{Unit: unit.Unit, Events: commitment})
	}
	sort.Slice(statement.Roots, func(i, j int) bool {
		return rootedproof.RootIdentityLess(statement.Roots[i].Root, statement.Roots[j].Root)
	})
	sort.Slice(statement.Units, func(i, j int) bool { return rootedproof.UnitIDLess(statement.Units[i].Unit, statement.Units[j].Unit) })

	// Bound the unsigned statement before the signer sees it. A statement
	// that cannot fit its ceiling is a fixed refusal, never a truncated
	// signed inventory. The live path replaces only these portable package
	// limits; every fact and policy check above is unchanged.
	signStatement := rootedproof.CensusFactSigningInput
	if live {
		signStatement = rootedproof.CensusFactSigningInputLive
	} else {
		statementBytes, err := rootedproof.EncodeCensusCanonical(statement)
		if err != nil {
			if errors.Is(err, rootedproof.ErrCanonicalTooLarge) {
				return rootedproof.CensusCertificate{}, fmt.Errorf("%w: statement encoding: %v", ErrRootedCensusTooLarge, err)
			}
			return rootedproof.CensusCertificate{}, fmt.Errorf("%w: statement encoding: %v", ErrRootedCensusRefused, err)
		}
		if _, err := rootedproof.CheckCensusLimits(int64(len(statementBytes)), 0, -1); err != nil {
			return rootedproof.CensusCertificate{}, fmt.Errorf("%w: %v", ErrRootedCensusTooLarge, err)
		}
	}
	signingInput, err := signStatement(statement)
	if err != nil {
		if errors.Is(err, rootedproof.ErrCanonicalTooLarge) {
			return rootedproof.CensusCertificate{}, fmt.Errorf("%w: signing input: %v", ErrRootedCensusTooLarge, err)
		}
		return rootedproof.CensusCertificate{}, fmt.Errorf("%w: statement: %v", ErrRootedCensusRefused, err)
	}
	signature := ed25519.Sign(w.censusPrivateKey(), signingInput)

	// Openings and proof are selected only after the facts are signed. A
	// producer cannot change the signed inventory through them.
	openings := make([]rootedproof.TableOpening, 0, len(inventory.Roots)+len(inventory.Units))
	for _, root := range inventory.Roots {
		openings = append(openings, censusRootOpening(root.Root, root.Events))
	}
	for _, unit := range inventory.Units {
		if unit.Summarized {
			continue
		}
		openings = append(openings, censusUnitOpening(unit.Unit, unit.Events))
	}
	sort.Slice(openings, func(i, j int) bool {
		if openings[i].Table != openings[j].Table {
			return openings[i].Table < openings[j].Table
		}
		if openings[i].Root != nil && openings[j].Root != nil {
			return rootedproof.RootIdentityLess(*openings[i].Root, *openings[j].Root)
		}
		return rootedproof.UnitIDLess(*openings[i].Unit, *openings[j].Unit)
	})
	return rootedproof.CensusCertificate{
		Schema:        rootedproof.SchemaCensusCertificate,
		Variant:       request.Variant,
		FactStatement: rootedproof.SignedFactStatement{Statement: statement, Signature: hex.EncodeToString(signature)},
		Openings:      openings,
		Proof:         rootedproof.CensusProof{Rules: rootedproof.CensusRules, Steps: append([]rootedproof.ProofStep{}, inventory.Proof...)},
		Residuals:     []rootedproof.Residual{},
	}, nil
}

func rootedCensusSelectedFiles(goFiles []rootedproof.SelectedFileBinding, rows []rootedproof.SelectedFileRow) []rootedproof.SelectedFileBinding {
	seen := map[string]bool{}
	out := make([]rootedproof.SelectedFileBinding, 0, len(goFiles)+len(rows))
	add := func(path, digest string) {
		key := path + "\x00" + digest
		if path == "" || digest == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, rootedproof.SelectedFileBinding{Path: path, Digest: digest})
	}
	for _, file := range goFiles {
		add(file.Path, file.Digest)
	}
	for _, row := range rows {
		add(row.Path, row.Digest)
	}
	sort.Slice(out, func(i, j int) bool { return rootedproof.SelectedFileBindingLess(out[i], out[j]) })
	return out
}

func censusRootOpening(root rootedproof.RootIdentity, events []rootedproof.EventRow) rootedproof.TableOpening {
	leaves := make([]rootedproof.OpeningLeaf, len(events))
	for i := range events {
		leaves[i] = rootedproof.OpeningLeaf{Position: i, Event: &events[i]}
	}
	return rootedproof.TableOpening{
		Table: rootedproof.TableRootEvents, Root: &root,
		Kind: rootedproof.OpeningComplete, Leaves: leaves,
	}
}

func censusUnitOpening(unit rootedproof.UnitID, events []rootedproof.EventRow) rootedproof.TableOpening {
	leaves := make([]rootedproof.OpeningLeaf, len(events))
	for i := range events {
		leaves[i] = rootedproof.OpeningLeaf{Position: i, Event: &events[i]}
	}
	return rootedproof.TableOpening{
		Table: rootedproof.TableUnitEvents, Unit: &unit,
		Kind: rootedproof.OpeningComplete, Leaves: leaves,
	}
}

func (w *RootedBuildWorker) censusKeyID() string {
	return w.cfg.CensusKeyID
}

func (w *RootedBuildWorker) censusPrivateKey() ed25519.PrivateKey {
	return w.cfg.CensusPrivateKey
}

func validateRootedCensusConfig(cfg RootedBuildWorkerConfig, request rootedproof.BuildRequest) error {
	identitySet := cfg.CensusObservation != nil || cfg.CensusCallID != "" ||
		cfg.CensusCaseDigest != "" || cfg.CensusBatchDigest != "" || cfg.CensusScopeDigest != ""
	if cfg.LiveCensusBytes != 0 {
		if cfg.LiveCensusBytes <= rootedproof.MaxCensusWireBytes ||
			cfg.LiveCensusBytes > rootedproof.RootedCensusLiveBytes {
			return fmt.Errorf("rooted worker live census ceiling %d is outside the private live range (%d, %d]",
				cfg.LiveCensusBytes, rootedproof.MaxCensusWireBytes, rootedproof.RootedCensusLiveBytes)
		}
		if !identitySet {
			return fmt.Errorf("rooted worker live census ceiling requires a census identity")
		}
	}
	if !identitySet {
		if cfg.CensusKeyID != "" || len(cfg.CensusPrivateKey) != 0 {
			return fmt.Errorf("rooted worker census key requires a census identity")
		}
		return nil
	}
	if cfg.CensusObservation == nil || cfg.CensusCallID == "" ||
		cfg.CensusCaseDigest == "" || cfg.CensusBatchDigest == "" || cfg.CensusScopeDigest == "" {
		return fmt.Errorf("rooted worker census identity requires observation, call id, case digest, batch digest and scope digest")
	}
	observation := *cfg.CensusObservation
	if observation.Attempt != cfg.Attempt || observation.RunID != request.Observation.RunID ||
		observation.SessionID != request.Observation.SessionID {
		return fmt.Errorf("rooted worker census observation is not the configured attempt/run/session")
	}
	if observation.Role == "" || observation.Phase == "" || observation.Tool == "" || observation.ObservationID == "" {
		return fmt.Errorf("rooted worker census observation is incomplete")
	}
	if observation.Tool != "rooted-census-certificate" {
		return fmt.Errorf("rooted worker census tool is not rooted-census-certificate")
	}
	if observation.Role != request.Observation.Role || observation.Phase != request.Observation.Phase {
		return fmt.Errorf("rooted worker census role/phase is not the pass-one acquisition identity")
	}
	if cfg.CensusCallID != observation.ObservationID {
		return fmt.Errorf("rooted worker census call id is not the deterministic observation id")
	}
	for name, digest := range map[string]string{
		"census case digest": cfg.CensusCaseDigest, "census batch digest": cfg.CensusBatchDigest,
		"census scope digest": cfg.CensusScopeDigest,
	} {
		if !rootedCensusDigest(digest) {
			return fmt.Errorf("rooted worker %s is invalid", name)
		}
	}
	if cfg.CensusKeyID == "" || len(cfg.CensusPrivateKey) == 0 {
		return fmt.Errorf("rooted worker census identity requires a distinct census signing key")
	}
	if len(cfg.CensusPrivateKey) != 0 && len(cfg.CensusPrivateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("rooted worker census private key is not Ed25519")
	}
	if len(cfg.PrivateKey) == ed25519.PrivateKeySize && len(cfg.CensusPrivateKey) == ed25519.PrivateKeySize {
		buildPublic := cfg.PrivateKey.Public().(ed25519.PublicKey)
		censusPublic := cfg.CensusPrivateKey.Public().(ed25519.PublicKey)
		if bytes.Equal(buildPublic, censusPublic) {
			return fmt.Errorf("rooted worker census key must be distinct from the build key")
		}
	}
	for _, summary := range cfg.CensusSummaries {
		if !rootedCensusDigest(summary.Digest) || !rootedCensusDigest(summary.BuildRequestDigest) ||
			!rootedCensusDigest(summary.Code.File.Digest) ||
			summary.Code.File.Path == "" || summary.Code.Symbol == "" ||
			summary.Code.Span.Start >= summary.Code.Span.End {
			return fmt.Errorf("rooted worker census summary descriptor is incomplete")
		}
		if summary.Effects.Callbacks == nil || summary.Effects.Returns == nil ||
			summary.Effects.Writes == nil || summary.Effects.Escapes == nil ||
			summary.Effects.SubjectEntries == nil {
			return fmt.Errorf("rooted worker census summary effects must carry every array")
		}
		if summary.Events != (rootedproof.TableCommitment{}) {
			if err := summary.Events.ValidateUnitEvents(); err != nil {
				return fmt.Errorf("rooted worker census summary events: %w", err)
			}
		}
	}
	return nil
}

func rootedCensusDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
