package evidencetools

// This file owns the bounded acquisition-only rooted launcher census probe.
// It is the only production producer of goanalysis.DeriveRootedLauncherCensus
// input: the prepared session owns one independently bound release scope and
// one exact reviewed catalogue, while the caller may only name the inventory
// measurement already taken in this session and the authority hashes it
// expects. The probe captures the snapshot-anchored source bytes, replays the
// derivation, and returns an Observation whose payload is the byte-identical
// source bundle plus the derived certificate. It never emits a verdict, a
// finding or a positive evidence class.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
)

const (
	// RootedLauncherCensusTool is the closed acquisition-only capability.
	RootedLauncherCensusTool = "rooted_launcher_census"

	// RootedLauncherCensusObservationSchema versions the archived receipt
	// payload. The certificate keeps its own schema inside it.
	RootedLauncherCensusObservationSchema = "rooted-launcher-census-observation.v1"
)

// PreparedLauncherCensus is the code-owned admission tuple for one rooted
// launcher census. Every field is fixed before the tool request exists: the
// caller cannot choose a catalogue, release path, entrypoint, build or
// configuration, and the request may only restate these pins for comparison.
// The binding is the independent release-scope identity, AuthoritySHA256 is
// the reviewed launcher-authority.v1 blob digest, Catalogue is the canonical
// reviewed universe, and RequirementHashes are the exact authorized planner
// requirement identities in canonical sorted order.
type PreparedLauncherCensus struct {
	Binding           affected.ReleasePackageScopeBinding `json:"binding"`
	AuthoritySHA256   string                              `json:"authority_sha256"`
	Catalogue         []goanalysis.LauncherSymbol         `json:"catalogue"`
	RequirementHashes []string                            `json:"requirement_hashes"`
}

// RootedLauncherCensusArgs is the complete caller-supplied surface. It names
// only the inventory measurement this session already took and restates the
// prepared authority pins; it carries no catalogue, path, entrypoint, build
// or configuration value.
type RootedLauncherCensusArgs struct {
	InventoryReference string   `json:"inventory_reference"`
	AuthoritySHA256    string   `json:"authority_sha256"`
	RequirementHashes  []string `json:"requirement_hashes"`
}

// RootedLauncherCensusData is the archived, replayable receipt. Request is
// the typed producing request, Binding is the exact prepared release identity,
// Source is the snapshot-anchored byte bundle the certificate was derived
// from, and CensusSHA256 pins the canonical certificate so replay can reject
// a payload whose recorded result does not reproduce from the same bytes.
type RootedLauncherCensusData struct {
	Schema       string                              `json:"schema"`
	Request      RootedLauncherCensusArgs            `json:"request"`
	Binding      affected.ReleasePackageScopeBinding `json:"binding"`
	Source       goanalysis.OperationSourceBundle    `json:"source"`
	Census       goanalysis.RootedLauncherCensus     `json:"census"`
	CensusSHA256 string                              `json:"census_sha256"`
}

// normalizePreparedLauncherCensus validates one configured pin and returns a
// defensive copy: the canonical catalogue and exact requirement hashes are
// copied, and every mutable release-binding slice is cloned. nil pins stay
// nil so the launcher capability remains absent.
func normalizePreparedLauncherCensus(pin *PreparedLauncherCensus) (*PreparedLauncherCensus, error) {
	if pin == nil {
		return nil, nil
	}
	if err := pin.Binding.Validate(); err != nil {
		return nil, fmt.Errorf("prepared launcher census binding: %w", err)
	}
	if !isLowerHex64(pin.AuthoritySHA256) {
		return nil, fmt.Errorf("prepared launcher census authority digest is not canonical sha256 hex")
	}
	canonical, _, err := goanalysis.CanonicalLauncherCatalogue(pin.Catalogue)
	if err != nil {
		return nil, fmt.Errorf("prepared launcher census catalogue: %w", err)
	}
	if len(canonical) != len(pin.Catalogue) {
		return nil, fmt.Errorf("prepared launcher census catalogue repeats an entry")
	}
	if len(pin.RequirementHashes) == 0 {
		return nil, fmt.Errorf("prepared launcher census needs at least one authorized requirement hash")
	}
	if len(pin.RequirementHashes) > operationCensusCaptureMaxRequirements {
		return nil, fmt.Errorf("prepared launcher census authorizes more than %d requirements", operationCensusCaptureMaxRequirements)
	}
	hashes := append([]string(nil), pin.RequirementHashes...)
	for i, hash := range hashes {
		if !isLowerHex64(hash) {
			return nil, fmt.Errorf("prepared launcher census requirement %d is not canonical sha256 hex", i)
		}
		if i > 0 && hash <= hashes[i-1] {
			return nil, fmt.Errorf("prepared launcher census requirement hashes are not sorted by unique canonical hash")
		}
	}
	return &PreparedLauncherCensus{
		Binding:           cloneLauncherReleaseBinding(pin.Binding),
		AuthoritySHA256:   pin.AuthoritySHA256,
		Catalogue:         canonical,
		RequirementHashes: hashes,
	}, nil
}

// cloneLauncherReleaseBinding copies the mutable slices of one binding so a
// session pin can never be rewritten through the caller's original value.
func cloneLauncherReleaseBinding(binding affected.ReleasePackageScopeBinding) affected.ReleasePackageScopeBinding {
	out := binding
	out.Scope.Target.BuildTags = append([]string(nil), binding.Scope.Target.BuildTags...)
	out.Argv = append([]string(nil), binding.Argv...)
	out.Build.BuildTags = append([]string(nil), binding.Build.BuildTags...)
	out.Build.ReplaceDirectives = append([]domain.ReplaceDirective(nil), binding.Build.ReplaceDirectives...)
	return out
}

// rootedLauncherCensus returns the bounded source-anchored launcher census
// for the prepared release scope and catalogue. It never reruns
// package-inventory: the pass-1 measurement recorded in this session is the
// only accepted inventory, so the producer and the archived inventory
// observation name the same actual measurement.
func (s *Session) rootedLauncherCensus(ctx context.Context, a RootedLauncherCensusArgs) (*Observation, error) {
	if !s.AllowAcquisitionCensus || !s.Strict || !s.AllowToolchain || strings.TrimSpace(s.ToolVer) == "" {
		return s.unsupported(RootedLauncherCensusTool,
			"rooted launcher census requires a prepared acquisition session with a verified local hardened toolchain"), nil
	}
	if s.toolchainDenied() || s.GoTool == nil {
		return s.unsupported(RootedLauncherCensusTool,
			"rooted launcher census requires the hardened local toolchain capability"), nil
	}
	if s.ReleaseScope == nil {
		return s.unsupported(RootedLauncherCensusTool,
			"no prepared release scope is bound to this session"), nil
	}
	pin := s.launcherCensus
	if pin == nil {
		return s.unsupported(RootedLauncherCensusTool,
			"no prepared launcher authority is installed in this session"), nil
	}
	if err := pin.Binding.Validate(); err != nil {
		return s.errorObs(RootedLauncherCensusTool, fmt.Errorf("prepared launcher census binding: %w", err)), nil
	}
	canonical, _, err := goanalysis.CanonicalLauncherCatalogue(pin.Catalogue)
	if err != nil || len(canonical) != len(pin.Catalogue) {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("prepared launcher census catalogue is not canonical")), nil
	}
	if err := validateRootedLauncherCensusArgs(a, pin); err != nil {
		return s.errorObs(RootedLauncherCensusTool, err), nil
	}
	if err := ctx.Err(); err != nil {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("launcher census canceled: %w", err)), nil
	}
	capture, ok := s.releaseInventoryCapture(a.InventoryReference)
	if !ok {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("inventory %q was not measured in this acquisition session; the launcher census never reruns inventory", a.InventoryReference)), nil
	}
	if err := capture.binding.Validate(); err != nil {
		return s.errorObs(RootedLauncherCensusTool, fmt.Errorf("release scope binding: %w", err)), nil
	}
	if capture.binding.ScopeHash != pin.Binding.ScopeHash {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("inventory binding %s does not match the prepared launcher release binding %s",
				capture.binding.ScopeHash, pin.Binding.ScopeHash)), nil
	}
	if capture.binding.Build.ContentHash != s.SnapshotHash {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("inventory binding snapshot does not match this session")), nil
	}
	inventory, err := capture.measurement.AdmitEntrypoint(capture.binding)
	if err != nil {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("release entrypoint inventory is not replay-admissible: %w", err)), nil
	}
	source, err := s.captureOperationCensusSource(ctx, inventory)
	if err != nil {
		return s.errorObs(RootedLauncherCensusTool, err), nil
	}
	pins := goanalysis.LauncherCensusPins{
		Binding:              pin.Binding,
		ExpectedInventoryRef: a.InventoryReference,
		Catalogue:            pin.Catalogue,
	}
	census, err := goanalysis.DeriveRootedLauncherCensus(ctx, pins, capture.measurement, source)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("launcher census canceled: %w", ctxErr)), nil
	}
	if err != nil {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("launcher census: %w", err)), nil
	}
	canonicalCensus, err := json.Marshal(census)
	if err != nil {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("launcher census canonical encoding: %w", err)), nil
	}
	data := RootedLauncherCensusData{
		Schema:       RootedLauncherCensusObservationSchema,
		Request:      cloneRootedLauncherCensusArgs(a),
		Binding:      pin.Binding,
		Source:       source,
		Census:       census,
		CensusSHA256: hashHex(canonicalCensus),
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("launcher census payload: %w", err)), nil
	}
	if len(raw) > operationCensusCaptureMaxPayloadBytes {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("launcher census payload requires %d bytes, exceeding the %d-byte bound; no partial proof is emitted",
				len(raw), operationCensusCaptureMaxPayloadBytes)), nil
	}
	completeness := CompletenessPartial
	if census.Complete {
		completeness = CompletenessComplete
	}
	fact := "rooted launcher census is " + string(census.Status) + ": " + census.Reason
	switch census.Status {
	case goanalysis.LauncherCensusCompleteEmpty:
		fact = "the reviewed launcher catalogue has no reaching launch site in the closed rooted source coverage"
	case goanalysis.LauncherCensusAllDisabled:
		fact = "every retained launcher route has a measured false cut under the pinned source profile"
	case goanalysis.LauncherCensusEnabledRoute:
		fact = "a retained launcher route is measured enabled; an enabled route is not a finding or a positive evidence class"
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
		CoverageRule: "byte-anchored source capture of the prepared release entrypoint closure plus the exact reviewed launcher catalogue; a decisive certificate requires closed coverage and measured route polarity",
	}
	lims := []string{
		"the census covers only the prepared release entrypoint closure and the exact reviewed launcher catalogue captured in the pinned source bundle",
		"source-only configuration defaults are modeled; runtime overrides, indirect callbacks, reflection, plugins and code generation remain outside this closure",
		"COMPLETE_EMPTY and ALL_DISABLED are bounded measurement certificates, not verdicts; ENABLED_ROUTE and OPEN are non-negative outcomes",
	}
	obs := s.ok(RootedLauncherCensusTool, fact,
		"pinned release source closure of "+pin.Binding.RootImportPath+" against the reviewed launcher catalogue",
		completeness, data, sd, lims)
	if obs.ToolStatus != StatusOK {
		return obs, nil
	}
	envelope, err := json.Marshal(obs)
	if err != nil {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("launcher census envelope encoding: %w", err)), nil
	}
	if len(envelope) > MaxSerializedProofObservationBytes {
		return s.errorObs(RootedLauncherCensusTool,
			fmt.Errorf("launcher census receipt requires %d bytes, exceeding the %d-byte proof-observation bound; no partial proof is emitted",
				len(envelope), MaxSerializedProofObservationBytes)), nil
	}
	return obs, nil
}

func cloneRootedLauncherCensusArgs(a RootedLauncherCensusArgs) RootedLauncherCensusArgs {
	out := a
	out.RequirementHashes = append([]string(nil), a.RequirementHashes...)
	return out
}

// validateRootedLauncherCensusArgs checks the request's own canonical shape
// and then exact equality with the prepared pin: the request cannot add,
// drop, reorder or substitute an authorized requirement, authority digest or
// inventory measurement.
func validateRootedLauncherCensusArgs(a RootedLauncherCensusArgs, pin *PreparedLauncherCensus) error {
	if err := validateRootedLauncherCensusRequest(a); err != nil {
		return err
	}
	if a.AuthoritySHA256 != pin.AuthoritySHA256 {
		return fmt.Errorf("authority_sha256 does not match the prepared launcher authority")
	}
	if len(a.RequirementHashes) != len(pin.RequirementHashes) {
		return fmt.Errorf("requirement_hashes do not match the prepared authorized requirement set")
	}
	for i, hash := range a.RequirementHashes {
		if hash != pin.RequirementHashes[i] {
			return fmt.Errorf("requirement_hashes do not match the prepared authorized requirement set")
		}
	}
	return nil
}

// validateRootedLauncherCensusRequest enforces the request's canonical shape
// without a prepared pin, so a decoded receipt can be rejected on the same
// terms as a live call.
func validateRootedLauncherCensusRequest(a RootedLauncherCensusArgs) error {
	ref := strings.TrimSpace(a.InventoryReference)
	if ref == "" || ref != a.InventoryReference {
		return fmt.Errorf("inventory_reference is required and must be canonical")
	}
	if !strings.HasPrefix(ref, "sha256:") {
		return fmt.Errorf("inventory_reference must be a sha256 reference")
	}
	if !isLowerHex64(a.AuthoritySHA256) {
		return fmt.Errorf("authority_sha256 is not canonical sha256 hex")
	}
	if len(a.RequirementHashes) == 0 {
		return fmt.Errorf("at least one exact requirement hash is required")
	}
	if len(a.RequirementHashes) > operationCensusCaptureMaxRequirements {
		return fmt.Errorf("at most %d requirement hashes are accepted", operationCensusCaptureMaxRequirements)
	}
	for i, hash := range a.RequirementHashes {
		if !isLowerHex64(hash) {
			return fmt.Errorf("requirement %d hash is not canonical sha256 hex", i)
		}
		if i > 0 && hash <= a.RequirementHashes[i-1] {
			return fmt.Errorf("requirement hashes are not sorted by unique canonical hash")
		}
	}
	return nil
}

// RootedLauncherCensusDataFromObservation decodes the typed payload of one
// rooted_launcher_census Observation, rejecting a payload that does not
// decode strictly, whose schema or pins disagree, or whose canonical
// certificate digest does not match CensusSHA256.
func RootedLauncherCensusDataFromObservation(obs *Observation) (RootedLauncherCensusData, error) {
	var out RootedLauncherCensusData
	if obs == nil || obs.ToolStatus != StatusOK || obs.Data == nil {
		return out, fmt.Errorf("rooted launcher census observation is not a completed measurement")
	}
	raw, err := json.Marshal(obs.Data)
	if err != nil {
		return out, fmt.Errorf("launcher census payload: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, fmt.Errorf("launcher census payload does not decode: %w", err)
	}
	if out.Schema != RootedLauncherCensusObservationSchema {
		return out, fmt.Errorf("launcher census receipt schema %q is not %s", out.Schema, RootedLauncherCensusObservationSchema)
	}
	if err := out.Binding.Validate(); err != nil {
		return out, fmt.Errorf("launcher census release binding: %w", err)
	}
	if err := validateRootedLauncherCensusRequest(out.Request); err != nil {
		return out, fmt.Errorf("launcher census producing request: %w", err)
	}
	if out.Census.Schema != goanalysis.LauncherCensusSchema {
		return out, fmt.Errorf("launcher census certificate schema %q is not %s", out.Census.Schema, goanalysis.LauncherCensusSchema)
	}
	if out.Census.ScopeHash != out.Binding.ScopeHash {
		return out, fmt.Errorf("launcher census certificate scope does not match the receipt binding")
	}
	if out.Census.InventoryReference != out.Request.InventoryReference {
		return out, fmt.Errorf("launcher census certificate inventory does not match the producing request")
	}
	if out.Census.ContentHash != out.Binding.Build.ContentHash {
		return out, fmt.Errorf("launcher census certificate content hash does not match the receipt binding")
	}
	if out.Source.Schema != goanalysis.OperationSourceBundleSchema {
		return out, fmt.Errorf("launcher census source schema %q is not %s", out.Source.Schema, goanalysis.OperationSourceBundleSchema)
	}
	if out.Source.ContentHash != out.Binding.Build.ContentHash {
		return out, fmt.Errorf("launcher census source content hash does not match the receipt binding")
	}
	canonical, err := json.Marshal(out.Census)
	if err != nil {
		return out, fmt.Errorf("launcher census canonical encoding: %w", err)
	}
	if got := hashHex(canonical); got != out.CensusSHA256 {
		return out, fmt.Errorf("launcher census digest does not match its recorded result")
	}
	return out, nil
}
