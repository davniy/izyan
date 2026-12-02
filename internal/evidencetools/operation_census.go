package evidencetools

// This file owns the defensive rooted operation-census probe. It is the only
// production producer of goanalysis.DeriveRootedOperationCensus input: it
// captures the exact selected source bytes of one prepared local release
// entrypoint, binds them to a package inventory that was already measured in
// the same acquisition session, captures and verifies the effective module
// archives that cover remote-owned packages, and returns an Observation whose
// payload is the byte-identical source bundle plus the derived census.
// Offline replay reruns the same derivation from those bytes; the probe itself
// never emits a verdict or a finding.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/repository"
)

const (
	// RootedOperationCensusTool is the closed acquisition-only capability.
	RootedOperationCensusTool = "rooted_operation_census"

	// The producer's own bounds are repeated here because capture happens
	// before derivation: an oversized capture must fail as a bounded failed
	// measurement, never as a partial certificate.
	operationCensusCaptureMaxManifestBytes = 1 << 20
	operationCensusCaptureMaxSourceBytes   = 256 << 10
	operationCensusCaptureMaxFiles         = 4096
	operationCensusCaptureMaxRequirements  = 256
	// MaxTypedProofPayloadBytes is the producer's typed-data bound. The
	// complete proof observation has a separate 128 KiB cap; replay applies
	// both instead of treating the larger envelope as their union.
	MaxTypedProofPayloadBytes             = 120 << 10
	operationCensusCaptureMaxPayloadBytes = MaxTypedProofPayloadBytes
	// RootedOperationCensusReceiptSchemaV2 is the receipt schema used only
	// when a verified module source attachment is present. The nested source
	// and census schemas keep their existing versions.
	RootedOperationCensusReceiptSchemaV2 = "rooted-operation-census-receipt.v2"

	// MaxSerializedProofObservationBytes is the hard cap on the complete
	// serialized proof-bearing observation, not merely its display preview.
	MaxSerializedProofObservationBytes = 128 << 10
)

// RootedOperationCensusRequirement binds one exact canonical planner
// requirement hash to the exact declared operation it names. The hash is the
// identity the prerequisite evaluator uses; the selector is never a wildcard.
type RootedOperationCensusRequirement struct {
	Hash     string                     `json:"hash"`
	Selector goanalysis.OperationSymbol `json:"selector"`
}

// RootedOperationCensusArgs is the complete caller-supplied surface. It
// carries no path, pattern, build flag or package coordinate: the release
// scope and build are session inputs, and the inventory reference must name
// a measurement this session already took.
type RootedOperationCensusArgs struct {
	InventoryReference string                             `json:"inventory_reference"`
	Requirements       []RootedOperationCensusRequirement `json:"requirements"`
}

// RootedOperationCensusData is the archived, replayable proof object. Source
// is the exact snapshot-anchored byte bundle the census was derived from;
// Census is the derivation result; CensusSHA256 pins the canonical derivation
// output so replay can reject a payload whose recorded result does not
// reproduce from the same bytes. The optional ArchivedModules attachment in a
// v2 receipt is source-only evidence: replay re-verifies the archive bytes and
// feeds the verified remote sources into the same derivation. Serialized
// package rows are never trusted in place of the archive.
type RootedOperationCensusData struct {
	Schema             string                              `json:"schema"`
	Binding            affected.ReleasePackageScopeBinding `json:"binding"`
	InventoryReference string                              `json:"inventory_reference"`
	Requirements       []RootedOperationCensusRequirement  `json:"requirements"`
	Selectors          []goanalysis.OperationSymbol        `json:"selectors"`
	Source             goanalysis.OperationSourceBundle    `json:"source"`
	Census             goanalysis.RootedOperationCensus    `json:"census"`
	CensusSHA256       string                              `json:"census_sha256"`
	// ArchivedModules is the optional, source-only attachment: the anchored
	// go.sum, the exact selection reference and the complete effective
	// module ZIPs. It is present only in a v2 receipt whose attachment was
	// verified before emission. Replay re-verifies it and consumes the
	// verified trees/packages; the serialized census rows never stand in for
	// the authenticated bytes.
	ArchivedModules *goanalysis.OperationModuleArchiveCapture `json:"archived_modules,omitempty"`
}

// rootedOperationCensus returns the bounded source-anchored census for the
// prepared release scope. It never reruns package-inventory: the pass-1
// measurement recorded in this session is the only accepted inventory, so
// the producer and the archived inventory observation are the same actual
// measurement.
func (s *Session) rootedOperationCensus(ctx context.Context, a RootedOperationCensusArgs) (*Observation, error) {
	if !s.AllowAcquisitionCensus || !s.Strict || !s.AllowToolchain || strings.TrimSpace(s.ToolVer) == "" {
		return s.unsupported(RootedOperationCensusTool,
			"rooted operation census requires a prepared acquisition session with a verified local hardened toolchain"), nil
	}
	if s.toolchainDenied() || s.GoTool == nil {
		return s.unsupported(RootedOperationCensusTool,
			"rooted operation census requires the hardened local toolchain capability"), nil
	}
	if s.ReleaseScope == nil {
		return s.unsupported(RootedOperationCensusTool,
			"no prepared release scope is bound to this session"), nil
	}
	if err := validateRootedOperationCensusArgs(a); err != nil {
		return s.errorObs(RootedOperationCensusTool, err), nil
	}
	capture, ok := s.releaseInventoryCapture(a.InventoryReference)
	if !ok {
		return s.errorObs(RootedOperationCensusTool,
			fmt.Errorf("inventory %q was not measured in this acquisition session; the census never reruns inventory", a.InventoryReference)), nil
	}
	if err := capture.binding.Validate(); err != nil {
		return s.errorObs(RootedOperationCensusTool, fmt.Errorf("release scope binding: %w", err)), nil
	}
	if capture.binding.Build.ContentHash != s.SnapshotHash {
		return s.errorObs(RootedOperationCensusTool,
			fmt.Errorf("inventory binding snapshot does not match this session")), nil
	}
	inventory, err := capture.measurement.AdmitScope(capture.binding)
	if err != nil {
		return s.errorObs(RootedOperationCensusTool,
			fmt.Errorf("package scope inventory is not replay-admissible: %w", err)), nil
	}
	source, err := s.captureOperationCensusSource(ctx, inventory)
	if err != nil {
		return s.errorObs(RootedOperationCensusTool, err), nil
	}
	// The attachment is planned and verified before it is retained. A
	// required archive that cannot be read, or an attachment that disagrees
	// with the measured package file sets, leaves the operation open: no
	// partial v2 receipt is ever emitted.
	archivedModules, verifiedSources, archivePlanned, err := s.captureOperationModuleArchives(ctx, capture.binding,
		capture.measurement, capture.selection, source)
	if err != nil {
		return s.errorObs(RootedOperationCensusTool, err), nil
	}
	if archivePlanned && archivedModules == nil {
		return s.errorObs(RootedOperationCensusTool,
			fmt.Errorf("module source attachment was required but no verified capture was produced")), nil
	}
	selectors := make([]goanalysis.OperationSymbol, 0, len(a.Requirements))
	for _, requirement := range a.Requirements {
		selectors = append(selectors, requirement.Selector)
	}
	var census goanalysis.RootedOperationCensus
	if verifiedSources != nil {
		census, err = goanalysis.DeriveRootedOperationCensusWithModuleSources(ctx, capture.binding,
			capture.measurement, source, *verifiedSources, selectors)
	} else {
		census, err = goanalysis.DeriveRootedOperationCensus(ctx, capture.binding, capture.measurement, source, selectors)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return s.errorObs(RootedOperationCensusTool, fmt.Errorf("operation census canceled: %w", ctxErr)), nil
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return s.errorObs(RootedOperationCensusTool, fmt.Errorf("operation census canceled: %w", ctxErr)), nil
		}
		return s.errorObs(RootedOperationCensusTool, fmt.Errorf("operation census: %w", err)), nil
	}
	canonical, err := json.Marshal(census)
	if err != nil {
		return s.errorObs(RootedOperationCensusTool, fmt.Errorf("operation census canonical encoding: %w", err)), nil
	}
	receiptSchema := goanalysis.OperationSourceBundleSchema
	if archivedModules != nil {
		receiptSchema = RootedOperationCensusReceiptSchemaV2
	}
	data := RootedOperationCensusData{
		Schema:             receiptSchema,
		Binding:            capture.binding,
		InventoryReference: a.InventoryReference,
		Requirements:       append([]RootedOperationCensusRequirement(nil), a.Requirements...),
		Selectors:          selectors,
		Source:             source,
		Census:             census,
		CensusSHA256:       hashHex(canonical),
		ArchivedModules:    archivedModules,
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return s.errorObs(RootedOperationCensusTool, fmt.Errorf("operation census payload: %w", err)), nil
	}
	if err := ValidateRootedOperationCensusPayload(raw); err != nil {
		return s.errorObs(RootedOperationCensusTool,
			fmt.Errorf("%w; no partial negative is emitted", err)), nil
	}
	completeness := CompletenessUnknown
	if census.Complete {
		completeness = CompletenessComplete
	}
	fact := "rooted operation census is unresolved: " + census.Reason
	switch census.Status {
	case goanalysis.OperationCensusNoInvocationRoute:
		fact = "no invocation route was found for the exact operation(s) from the pinned release roots"
	case goanalysis.OperationCensusMayInvoke:
		fact = "a possible invocation route exists; absence is not established"
	}
	packages := make([]string, 0, len(source.Packages))
	for _, pkg := range source.Packages {
		packages = append(packages, pkg.ImportPath)
	}
	sd := &ScopeDetails{
		SnapshotHash: s.SnapshotHash,
		SnapshotRoot: s.SnapshotRoot,
		BuildContext: s.buildContext(),
		Packages:     packages,
		CoverageRule: "byte-anchored source capture of the prepared release entrypoint closure under one effective build",
	}
	lims := []string{
		"the census covers static Go source reachable from the selected release roots; plugins, reflection, runtime-loaded code and code generation are outside this closure",
		"only a COMPLETE NO_INVOCATION_ROUTE census can support an absence projection; MAY_INVOKE and UNRESOLVED stay open",
		"source capture and analysis are bounded; an omitted file, unsupported package or exhausted bound makes the census unresolved rather than negative",
	}
	if archivedModules != nil {
		lims = append(lims,
			"the archived module source attachment authenticates complete effective module ZIP trees and the measured remote package file/import sets; it does not establish a cache-independent module graph or a shipped artifact")
	}
	obs := s.ok(RootedOperationCensusTool, fact,
		"pinned release source closure of "+capture.binding.RootImportPath,
		completeness, data, sd, lims)
	envelope, err := json.Marshal(obs)
	if err != nil {
		return s.errorObs(RootedOperationCensusTool,
			fmt.Errorf("operation census envelope encoding: %w", err)), nil
	}
	if err := ValidateRootedOperationCensusObservation(envelope); err != nil {
		return s.errorObs(RootedOperationCensusTool,
			fmt.Errorf("%w; no partial attachment is emitted", err)), nil
	}
	return obs, nil
}

// ValidateRootedOperationCensusPayload applies the exact typed-data cap both
// the producer and replay enforce on the census payload.
func ValidateRootedOperationCensusPayload(raw []byte) error {
	if len(raw) > operationCensusCaptureMaxPayloadBytes {
		return fmt.Errorf("operation census payload requires %d bytes, exceeding the %d-byte bound",
			len(raw), operationCensusCaptureMaxPayloadBytes)
	}
	return nil
}

// ValidateRootedOperationCensusObservation applies the exact serialized
// proof-observation cap both the producer and replay enforce. It must run
// before decoding archived bytes.
func ValidateRootedOperationCensusObservation(raw []byte) error {
	if len(raw) > MaxSerializedProofObservationBytes {
		return fmt.Errorf("operation census receipt requires %d bytes, exceeding the %d-byte proof-observation bound",
			len(raw), MaxSerializedProofObservationBytes)
	}
	return nil
}

func validateRootedOperationCensusArgs(a RootedOperationCensusArgs) error {
	ref := strings.TrimSpace(a.InventoryReference)
	if ref == "" || ref != a.InventoryReference {
		return fmt.Errorf("inventory_reference is required and must be canonical")
	}
	if !strings.HasPrefix(ref, "sha256:") {
		return fmt.Errorf("inventory_reference must be a sha256 reference")
	}
	if len(a.Requirements) == 0 {
		return fmt.Errorf("at least one exact requirement is required")
	}
	if len(a.Requirements) > operationCensusCaptureMaxRequirements {
		return fmt.Errorf("at most %d requirements are accepted", operationCensusCaptureMaxRequirements)
	}
	previous := ""
	for i, requirement := range a.Requirements {
		hash := strings.TrimSpace(requirement.Hash)
		if hash != requirement.Hash || !isLowerHex64(hash) {
			return fmt.Errorf("requirement %d hash is not canonical sha256 hex", i)
		}
		if i > 0 && hash <= previous {
			return fmt.Errorf("requirements are not sorted by unique canonical hash")
		}
		previous = hash
		if err := validateOperationSelector(requirement.Selector); err != nil {
			return fmt.Errorf("requirement %d selector: %w", i, err)
		}
	}
	return nil
}

func validateOperationSelector(selector goanalysis.OperationSymbol) error {
	if selector.Package == "" || len(selector.Package) > 512 ||
		selector.Package != strings.TrimSpace(selector.Package) || strings.ContainsAny(selector.Package, " \t\r\n\x00") {
		return fmt.Errorf("package is not a canonical import path")
	}
	if selector.Receiver == "" || len(selector.Receiver) > 256 || strings.ContainsAny(selector.Receiver, ".* \t\r\n\x00") {
		return fmt.Errorf("receiver is not a named receiver type")
	}
	if selector.Member == "" || len(selector.Member) > 256 || strings.ContainsAny(selector.Member, ".* \t\r\n\x00") {
		return fmt.Errorf("member is not a declared member name")
	}
	return nil
}

func isLowerHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func hashHex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// captureOperationCensusSource reads only snapshot-anchored regular files
// named by the admitted inventory. A package whose directory lies outside the
// pinned snapshot is omitted; the producer then returns UNRESOLVED instead of
// pretending the package has no code. Every captured byte is checked against
// the canonical tree manifest before it enters the bundle.
func (s *Session) captureOperationCensusSource(ctx context.Context, inventory affected.PackageInventory) (goanalysis.OperationSourceBundle, error) {
	bundle := goanalysis.OperationSourceBundle{
		Schema:       goanalysis.OperationSourceBundleSchema,
		SnapshotRoot: s.SnapshotRoot,
		ContentHash:  s.SnapshotHash,
	}
	rawManifest, err := repository.CaptureContentManifestBounded(ctx, s.SnapshotRoot, repository.ContentManifestLimits{
		MaxEntries:     operationCensusCaptureMaxFiles * 4,
		MaxFileBytes:   16 << 20,
		MaxTotalBytes:  64 << 20,
		MaxOutputBytes: operationCensusCaptureMaxManifestBytes,
	})
	if err != nil {
		return bundle, fmt.Errorf("capture snapshot manifest: %w", err)
	}
	if len(rawManifest) > operationCensusCaptureMaxManifestBytes {
		return bundle, fmt.Errorf("snapshot manifest requires %d bytes, exceeding the %d-byte bound",
			len(rawManifest), operationCensusCaptureMaxManifestBytes)
	}
	entries, err := repository.ValidateContentManifest(rawManifest, s.SnapshotHash)
	if err != nil {
		return bundle, fmt.Errorf("snapshot manifest: %w", err)
	}
	manifest := make(map[string]repository.ContentManifestEntry, len(entries))
	for _, entry := range entries {
		manifest[entry.Path] = entry
	}
	bundle.Manifest = rawManifest

	capturedFiles := map[string]bool{}
	capturedBytes := 0
	packages := append([]affected.Package(nil), inventory.Packages...)
	sort.Slice(packages, func(i, j int) bool { return packages[i].ImportPath < packages[j].ImportPath })
	for _, pkg := range packages {
		if err := ctx.Err(); err != nil {
			return bundle, fmt.Errorf("operation census canceled during capture: %w", err)
		}
		if pkg.Standard {
			continue
		}
		dir, err := filepath.Rel(s.SnapshotRoot, pkg.Dir)
		if err != nil || dir == ".." || strings.HasPrefix(dir, ".."+string(filepath.Separator)) || filepath.IsAbs(dir) {
			// The package is owned outside the pinned local tree (for
			// example a module-cache dependency). It is deliberately not
			// captured; the same inventory and bundle rederive UNRESOLVED.
			continue
		}
		dir = filepath.ToSlash(dir)
		captured := goanalysis.OperationSourcePackage{ImportPath: pkg.ImportPath, Directory: dir}
		names := append([]string(nil), pkg.GoFiles...)
		sort.Strings(names)
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return bundle, fmt.Errorf("operation census canceled during capture: %w", err)
			}
			rel := path.Join(dir, name)
			raw, ok, err := s.captureAnchoredFile(rel, manifest, capturedFiles, &capturedBytes)
			if err != nil {
				return bundle, err
			}
			if ok {
				captured.Files = append(captured.Files, goanalysis.OperationSourceFile{Path: rel, Bytes: raw})
			}
		}
		moduleFile := operationCaptureModuleFile(manifest, dir)
		if moduleFile != "" && !capturedFiles[moduleFile] {
			raw, ok, err := s.captureAnchoredFile(moduleFile, manifest, capturedFiles, &capturedBytes)
			if err != nil {
				return bundle, err
			}
			if ok {
				captured.Files = append(captured.Files, goanalysis.OperationSourceFile{Path: moduleFile, Bytes: raw})
			}
		}
		sort.Slice(captured.Files, func(i, j int) bool { return captured.Files[i].Path < captured.Files[j].Path })
		bundle.Packages = append(bundle.Packages, captured)
	}
	return bundle, nil
}

// captureAnchoredFile reads one manifest-anchored regular file under the
// remaining capture budget and verifies its digest. A missing or changed file
// fails capture: the producer must never receive a partial positive-looking
// bundle.
func (s *Session) captureAnchoredFile(rel string, manifest map[string]repository.ContentManifestEntry,
	captured map[string]bool, capturedBytes *int) ([]byte, bool, error) {
	if captured[rel] {
		return nil, false, nil
	}
	entry, ok := manifest[rel]
	if !ok || entry.Kind != "file" {
		return nil, false, fmt.Errorf("captured source %q is not an anchored regular file", rel)
	}
	if *capturedBytes+int(entry.Size) > operationCensusCaptureMaxSourceBytes {
		return nil, false, fmt.Errorf("captured source requires more than the %d-byte bound; no partial negative is emitted",
			operationCensusCaptureMaxSourceBytes)
	}
	if len(captured) >= operationCensusCaptureMaxFiles {
		return nil, false, fmt.Errorf("captured source exceeds the %d-file bound", operationCensusCaptureMaxFiles)
	}
	name := filepath.Join(s.SnapshotRoot, filepath.FromSlash(rel))
	f, err := os.Open(name)
	if err != nil {
		return nil, false, fmt.Errorf("captured source %q cannot be read: %w", rel, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, entry.Size+1))
	if err != nil {
		return nil, false, fmt.Errorf("captured source %q cannot be read: %w", rel, err)
	}
	if int64(len(raw)) != entry.Size {
		return nil, false, fmt.Errorf("captured source %q length disagrees with the snapshot manifest", rel)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != entry.Payload {
		return nil, false, fmt.Errorf("captured source %q bytes disagree with the snapshot manifest", rel)
	}
	captured[rel] = true
	*capturedBytes += len(raw)
	return raw, true, nil
}

func operationCaptureModuleFile(manifest map[string]repository.ContentManifestEntry, dir string) string {
	for {
		name := path.Join(dir, "go.mod")
		if dir == "." {
			name = "go.mod"
		}
		if entry, ok := manifest[name]; ok && entry.Kind == "file" {
			return name
		}
		if dir == "." || dir == "" {
			return ""
		}
		dir = path.Dir(dir)
	}
}

// RootedOperationCensusDataFromObservation decodes the typed payload of one
// rooted_operation_census Observation, rejecting a payload that does not
// decode or whose canonical census digest does not match CensusSHA256.
func RootedOperationCensusDataFromObservation(obs *Observation) (RootedOperationCensusData, error) {
	var out RootedOperationCensusData
	if obs == nil || obs.ToolStatus != StatusOK || obs.Data == nil {
		return out, fmt.Errorf("rooted operation census observation is not a completed measurement")
	}
	raw, err := json.Marshal(obs.Data)
	if err != nil {
		return out, fmt.Errorf("operation census payload: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, fmt.Errorf("operation census payload does not decode: %w", err)
	}
	canonical, err := json.Marshal(out.Census)
	if err != nil {
		return out, fmt.Errorf("operation census canonical encoding: %w", err)
	}
	if got := hashHex(canonical); got != out.CensusSHA256 {
		return out, fmt.Errorf("operation census digest does not match its recorded result")
	}
	if out.Schema != goanalysis.OperationSourceBundleSchema && out.Schema != RootedOperationCensusReceiptSchemaV2 {
		return out, fmt.Errorf("operation census receipt schema %q is neither %s nor %s",
			out.Schema, goanalysis.OperationSourceBundleSchema, RootedOperationCensusReceiptSchemaV2)
	}
	if out.Schema == RootedOperationCensusReceiptSchemaV2 {
		if out.ArchivedModules == nil {
			return out, fmt.Errorf("v2 operation census receipt has no archived module attachment")
		}
		if len(out.ArchivedModules.Modules) == 0 || len(out.ArchivedModules.GoSum) == 0 {
			return out, fmt.Errorf("v2 operation census receipt has an empty module source attachment")
		}
	} else if out.ArchivedModules != nil {
		return out, fmt.Errorf("v1 operation census receipt carries a module source attachment")
	}
	return out, nil
}
