package triage

// This file owns the one strict reducer for the v4 rooted launcher-census
// witness. Live acquisition and offline replay both call it with the archived
// inventory and census receipts. It never trusts a claimed certificate,
// completeness flag or finding: it joins the exact pass-1 inventory and
// pass-2 census calls, recomputes the census from the archived source bytes
// against the independently pinned release scope, profile, advisory and
// reviewed launcher catalogue, and only then projects COMMON_BLOCKER findings
// for exact LAUNCHER_CENSUS premises. ENABLED_ROUTE and OPEN remain exact
// unresolved premises, never evidence.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	productbaffected "github.com/davniy/izyan/internal/productb/affected"
)

const (
	// launcherCensusReplayTimeout bounds an offline attachment replay. A
	// live acquisition keeps its remaining acquisition deadline instead.
	launcherCensusReplayTimeout = 30 * time.Second

	launcherCensusReleaseInventoryTool = "package-inventory"
)

// launcherCensusWitnessInput is the independent, non-live surface the
// reducer may read. It carries the pinned binding, selected profile, exact
// advisory bytes, reviewed authority and raw recorded observations only; no
// expected verdict, serialized completeness or stored finding is accepted.
type launcherCensusWitnessInput struct {
	FindingID           string
	SnapshotHash        string
	EffectiveBuildHash  string
	MeasuredBuildHash   string
	AdvisoryDigest      string
	AdvisoryEntry       string
	AdvisoryRaw         []byte
	Target              *TriageTarget
	Profile             *TriageProfile
	ReleaseScope        *ReleasePackageScope
	ReleaseScopeBinding *productbaffected.ReleasePackageScopeBinding
	Requirements        []PrerequisiteRequirement
	RequirementBinding  *PrerequisiteRequirementBinding
	LauncherAuthority   *CapturedLauncherAuthority
	// RunID and AcquisitionSessionID are the exact code-owned acquisition
	// identity every joined observation and call must carry.
	RunID                string
	AcquisitionSessionID string
	Observations         []RecordedObservation
	Calls                []AcquisitionCall
	// Context bounds live recomputation. A live acquisition instead
	// supplies its remaining Deadline, which the reducer converts into a
	// bounded derived context.
	Context  context.Context
	Deadline time.Time
}

type launcherCensusInventory struct {
	observation RecordedObservation
	measurement productbaffected.PackageInventoryMeasurement
}

type launcherCensusInventoryEnvelope struct {
	Tool         string `json:"tool"`
	ToolStatus   string `json:"tool_status"`
	Completeness string `json:"completeness"`
	Data         struct {
		Scope           string                                       `json:"scope"`
		ClosureComplete bool                                         `json:"closure_complete"`
		Binding         productbaffected.ReleasePackageScopeBinding  `json:"binding"`
		InventoryRef    string                                       `json:"inventory_ref"`
		Inventory       productbaffected.PackageInventoryMeasurement `json:"inventory"`
	} `json:"data"`
}

// reduceLauncherCensusWitness recomputes every admissible launcher census
// and returns the exact findings it supports plus the qualifier-owned
// admission map. An absent or non-polar measurement is an ordinary open
// premise; a claimed successful receipt that does not reproduce from the
// archived bytes is tampering and is rejected with an error.
func reduceLauncherCensusWitness(in launcherCensusWitnessInput) ([]AcquisitionFinding, map[string]string, []ReachabilityObservationRef, error) {
	censusObs, err := launcherCensusWitnessObservation(in)
	if err != nil {
		return nil, nil, nil, err
	}
	if censusObs == nil {
		return nil, nil, nil, nil
	}
	if in.ReleaseScopeBinding == nil || in.ReleaseScope == nil || in.RequirementBinding == nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: a prepared release binding, scope and requirement binding are required")
	}
	binding := *in.ReleaseScopeBinding
	if err := binding.Validate(); err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: release scope binding: %w", err)
	}
	if in.SnapshotHash != "" && binding.Build.ContentHash != in.SnapshotHash {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: release binding belongs to a different snapshot")
	}
	if hashCanonical(binding.Scope) != hashCanonical(*in.ReleaseScope) {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: release scope does not match the independently bound release selection")
	}
	if in.Target != nil && in.RequirementBinding.RequestedTarget != nil &&
		hashCanonical(*in.Target) != hashCanonical(*in.RequirementBinding.RequestedTarget) {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: requested target does not match the independently bound release target")
	}
	if err := ValidatePrerequisiteRequirementBinding(*in.RequirementBinding); err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: requirement binding: %w", err)
	}

	planInput := launcherCensusPlanInput(in)
	if err := operationCensusReleaseGate(planInput, &binding); err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: %w", err)
	}
	cohort, err := deriveLauncherCensusCohort(planInput)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: %w", err)
	}
	if len(cohort.Keys) == 0 || len(cohort.RequirementHashes) == 0 {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: the independent authority authorizes no exact launcher premise")
	}

	data, completeness, err := decodeLauncherCensusWitness(*censusObs)
	if err != nil {
		return nil, nil, nil, err
	}
	if hashCanonical(data.Binding) != hashCanonical(binding) {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: receipt binding does not match the independent release binding")
	}
	call, err := launcherCensusRecordedCall(in.Calls, *censusObs)
	if err != nil {
		return nil, nil, nil, err
	}
	payload := compactPayload(censusObs.Payload)
	if len(payload) > evidencetools.MaxSerializedProofObservationBytes {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: receipt requires %d bytes, exceeding the %d-byte proof-observation bound",
			len(payload), evidencetools.MaxSerializedProofObservationBytes)
	}
	if hashBytes(payload) != censusObs.DataSHA256 || censusObs.DataSHA256 != call.DataSHA256 {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: archived payload digest does not match its executed call")
	}
	if call.Bytes != int64(len(payload)) {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: recorded byte count %d does not match the canonical resolved payload %d", call.Bytes, len(payload))
	}
	// Production records the argument hash over canonical JSON and writes the
	// record through an indenting encoder. Replay must canonicalize the
	// decoded RawMessage before checking it; whitespace is not identity.
	canonicalArguments, err := canonicalObservationArguments(call.Arguments)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: producing arguments do not decode: %w", err)
	}
	if call.ArgumentsSHA256 != hashBytes(canonicalArguments) || !canonicalArgumentsEqual(call.Arguments, censusObs.Arguments) {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: observation arguments do not match its executed call")
	}
	var args evidencetools.RootedLauncherCensusArgs
	if err := json.Unmarshal(canonicalArguments, &args); err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: producing arguments do not decode: %w", err)
	}
	if data.Request.InventoryReference != args.InventoryReference ||
		data.Request.AuthoritySHA256 != args.AuthoritySHA256 ||
		!equalStringSlices(data.Request.RequirementHashes, args.RequirementHashes) {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: payload request does not match its producing arguments")
	}
	expected, ok := cohort.requestArguments(args.InventoryReference)
	if !ok || !canonicalArgumentsEqual(call.Arguments, mustJSON(expected)) {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: producing arguments are not the exact independently derived launcher request")
	}
	if data.Request.AuthoritySHA256 != cohort.AuthoritySHA256 ||
		!equalStringSlices(data.Request.RequirementHashes, cohort.RequirementHashes) {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: receipt pins do not match the independent launcher authority")
	}
	if !equalPrerequisiteKeySets(call.Keys, cohort.Keys) {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: recorded serviced keys do not match the independent plan")
	}
	if completeness != evidencetools.CompletenessComplete && data.Census.Complete {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: outer completeness contradicts the recorded certificate")
	}

	inventory, err := launcherCensusInventoryFor(in, binding, args.InventoryReference)
	if err != nil {
		return nil, nil, nil, err
	}

	deriveCtx := in.Context
	if deriveCtx == nil {
		deriveCtx = context.Background()
	}
	if !in.Deadline.IsZero() {
		var cancel context.CancelFunc
		deriveCtx, cancel = context.WithDeadline(deriveCtx, in.Deadline)
		defer cancel()
	}
	if _, bounded := deriveCtx.Deadline(); !bounded {
		var cancel context.CancelFunc
		deriveCtx, cancel = context.WithTimeout(deriveCtx, launcherCensusReplayTimeout)
		defer cancel()
	}
	if err := deriveCtx.Err(); err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: recomputation canceled: %w", err)
	}
	pins := goanalysis.LauncherCensusPins{
		Binding:              binding,
		ExpectedInventoryRef: args.InventoryReference,
		Catalogue:            append([]goanalysis.LauncherSymbol(nil), cohort.Catalogue...),
	}
	recomputed, err := goanalysis.DeriveRootedLauncherCensus(deriveCtx, pins, inventory.measurement, data.Source)
	if ctxErr := deriveCtx.Err(); ctxErr != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: recomputation canceled: %w", ctxErr)
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: recomputation failed: %w", err)
	}
	recomputedCanonical, err := json.Marshal(recomputed)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: canonical recomputation: %w", err)
	}
	recordedCanonical, err := json.Marshal(data.Census)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: canonical recorded result: %w", err)
	}
	if !bytes.Equal(recomputedCanonical, recordedCanonical) || hashBytes(recomputedCanonical) != data.CensusSHA256 {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: recorded result does not reproduce from the archived source bytes")
	}
	if recomputed.Complete {
		if completeness != evidencetools.CompletenessComplete {
			return nil, nil, nil, fmt.Errorf("rooted launcher census: complete recomputation is not a complete measurement envelope")
		}
	} else if completeness == evidencetools.CompletenessComplete {
		return nil, nil, nil, fmt.Errorf("rooted launcher census: a complete envelope cannot carry an incomplete recomputation")
	}

	inventoryRef := acquisitionObservationRef(inventory.observation)
	censusRef := acquisitionObservationRef(*censusObs)
	refs := []ReachabilityObservationRef{inventoryRef, censusRef}
	negative := recomputed.Complete && recomputed.Coverage.Closed && len(recomputed.Residuals) == 0 &&
		(recomputed.Status == goanalysis.LauncherCensusCompleteEmpty || recomputed.Status == goanalysis.LauncherCensusAllDisabled)
	var findings []AcquisitionFinding
	var admitted map[string]string
	for _, key := range cohort.Keys {
		if negative {
			finding := AcquisitionFinding{
				Kind: AcquisitionFindingCommonBlocker, Basis: AcquisitionBasisRootedLauncherCensus,
				Subject: key.Subject, AffectedEntry: key.AffectedEntry, AffectedEntryIndex: cloneIntPointer(key.AffectedEntryIndex),
				Branch: key.Branch, Qualified: true, ReleaseBound: true,
				Coverage:        evidencetools.CompletenessComplete,
				Detail:          launcherCensusBlockerDetail(recomputed),
				ObservationRefs: []ReachabilityObservationRef{inventoryRef, censusRef},
			}
			if admitted == nil {
				admitted = map[string]string{}
			}
			admitted[key.String()] = launcherBlockerFingerprint(finding)
			findings = append(findings, finding)
			continue
		}
		findings = append(findings, AcquisitionFinding{
			Kind:    AcquisitionFindingLauncherCensusUnresolved,
			Subject: key.Subject, AffectedEntry: key.AffectedEntry,
			AffectedEntryIndex: cloneIntPointer(key.AffectedEntryIndex), Branch: key.Branch,
			Detail:             launcherCensusUnresolvedDetail(recomputed),
			MissingMeasurement: launcherCensusMissingMeasurement(recomputed, key.Subject),
			ObservationRefs:    []ReachabilityObservationRef{inventoryRef, censusRef},
		})
	}
	return findings, admitted, refs, nil
}

func launcherCensusPlanInput(in launcherCensusWitnessInput) PrerequisitePlanInput {
	return PrerequisitePlanInput{
		FindingID:           in.FindingID,
		SnapshotHash:        in.SnapshotHash,
		EffectiveBuildHash:  in.EffectiveBuildHash,
		MeasuredBuildHash:   in.MeasuredBuildHash,
		AdvisoryDigest:      in.AdvisoryDigest,
		AffectedEntry:       in.AdvisoryEntry,
		AdvisoryRaw:         append([]byte(nil), in.AdvisoryRaw...),
		Target:              in.Target,
		Profile:             in.Profile,
		ReleaseScope:        in.ReleaseScope,
		ReleaseScopeBinding: in.ReleaseScopeBinding,
		Requirements:        in.Requirements,
		RequirementBinding:  in.RequirementBinding,
		LauncherAuthority:   cloneCapturedLauncherAuthority(in.LauncherAuthority),
	}
}

// launcherCensusWitnessObservation joins exactly one successful pass-2
// launcher call to its full acquisition-owned observation key. An orphan
// receipt, an unselected successful call or a second batch is an integrity
// error, never an open measurement.
func launcherCensusWitnessObservation(in launcherCensusWitnessInput) (*RecordedObservation, error) {
	var successfulCalls []AcquisitionCall
	for _, call := range in.Calls {
		if call.Tool != evidencetools.RootedLauncherCensusTool || !call.Executed || call.Status != string(ToolStatusOK) {
			continue
		}
		successfulCalls = append(successfulCalls, call)
	}
	var successfulObservations []RecordedObservation
	for i := range in.Observations {
		obs := in.Observations[i]
		if obs.Tool != evidencetools.RootedLauncherCensusTool || obs.Status != string(ToolStatusOK) {
			continue
		}
		successfulObservations = append(successfulObservations, obs)
	}
	if len(successfulCalls) == 0 && len(successfulObservations) == 0 {
		return nil, nil
	}
	if strings.TrimSpace(in.RunID) == "" || strings.TrimSpace(in.AcquisitionSessionID) == "" {
		return nil, fmt.Errorf("rooted launcher census: the acquisition run and session identity are required")
	}
	if len(successfulCalls) > 1 {
		return nil, fmt.Errorf("rooted launcher census: more than one successful launcher batch was executed")
	}
	if len(successfulObservations) > 1 {
		return nil, fmt.Errorf("rooted launcher census: more than one successful launcher receipt is archived")
	}
	if len(successfulCalls) == 0 {
		return nil, fmt.Errorf("rooted launcher census: a successful receipt is not matched by any executed producing call")
	}
	call := successfulCalls[0]
	if call.Pass != 2 {
		return nil, fmt.Errorf("rooted launcher census: the producing call is not in pass 2")
	}
	if call.ObservationKey == nil || !call.ObservationKey.Complete() {
		return nil, fmt.Errorf("rooted launcher census: the producing call has no complete observation identity")
	}
	if len(successfulObservations) == 0 {
		return nil, fmt.Errorf("rooted launcher census: a successful launcher call has no selected acquisition receipt")
	}
	obs := successfulObservations[0]
	if obs.Key == nil || !obs.Key.Complete() || obs.Key.String() != call.ObservationKey.String() {
		return nil, fmt.Errorf("rooted launcher census: the receipt does not carry the executed call identity")
	}
	if err := validateLauncherAcquisitionIdentity(in, obs, evidencetools.RootedLauncherCensusTool); err != nil {
		return nil, err
	}
	return &obs, nil
}

func validateLauncherAcquisitionIdentity(in launcherCensusWitnessInput, obs RecordedObservation, tool string) error {
	if obs.Key == nil || !obs.Key.Complete() {
		return fmt.Errorf("rooted launcher census: %s observation %q has no complete acquisition identity", tool, obs.ID)
	}
	if obs.Role != VerificationRoleAcquisition || obs.RunID != in.RunID || obs.SessionID != in.AcquisitionSessionID {
		return fmt.Errorf("rooted launcher census: %s observation %q is not owned by the acquisition run/session", tool, obs.ID)
	}
	key := *obs.Key
	if key.RunID != in.RunID || key.SessionID != in.AcquisitionSessionID ||
		key.Role != SessionRoleAcquisition || key.Phase != SessionPhaseAcquisition ||
		key.Tool != tool || key.ObservationID != obs.ID {
		return fmt.Errorf("rooted launcher census: %s observation %q has a foreign acquisition identity", tool, obs.ID)
	}
	return nil
}

// launcherCensusRecordedCall returns the unique executed successful call that
// produced the archived receipt.
func launcherCensusRecordedCall(calls []AcquisitionCall, obs RecordedObservation) (AcquisitionCall, error) {
	var found []AcquisitionCall
	for _, call := range calls {
		if !call.Executed || call.Tool != evidencetools.RootedLauncherCensusTool ||
			call.Status != string(ToolStatusOK) || call.ObservationKey == nil {
			continue
		}
		if obs.Key != nil && call.ObservationKey.String() == obs.Key.String() {
			found = append(found, call)
		}
	}
	if len(found) == 0 {
		return AcquisitionCall{}, fmt.Errorf("rooted launcher census: no successful executed call matches the archived receipt")
	}
	if len(found) > 1 {
		return AcquisitionCall{}, fmt.Errorf("rooted launcher census: more than one successful executed call matches the archived receipt")
	}
	return found[0], nil
}

// decodeLauncherCensusWitness strictly decodes the archived receipt and
// enforces the outer/envelope completeness consistency. The certificate
// self-hash is checked, but no stored row is trusted as proof.
func decodeLauncherCensusWitness(obs RecordedObservation) (evidencetools.RootedLauncherCensusData, evidencetools.Completeness, error) {
	var out evidencetools.RootedLauncherCensusData
	payload := compactPayload(obs.Payload)
	if len(payload) == 0 {
		return out, "", fmt.Errorf("rooted launcher census: receipt payload is empty")
	}
	if hashBytes(payload) != obs.DataSHA256 {
		return out, "", fmt.Errorf("rooted launcher census: receipt payload does not match its recorded digest")
	}
	var envelope struct {
		Tool         string          `json:"tool"`
		ToolStatus   string          `json:"tool_status"`
		Completeness string          `json:"completeness"`
		Data         json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return out, "", fmt.Errorf("rooted launcher census: receipt envelope does not decode: %w", err)
	}
	if envelope.Tool != evidencetools.RootedLauncherCensusTool || envelope.ToolStatus != string(evidencetools.StatusOK) {
		return out, "", fmt.Errorf("rooted launcher census: receipt is not the expected completed tool observation")
	}
	if len(bytes.TrimSpace(envelope.Data)) == 0 {
		return out, "", fmt.Errorf("rooted launcher census: receipt carries no typed payload")
	}
	// The producer refuses a typed payload above 120 KiB before emitting an
	// OK receipt. Replay applies the same independent bound; the 128 KiB
	// full-envelope cap does not subsume it.
	typedPayload := compactPayload(envelope.Data)
	if len(typedPayload) > evidencetools.MaxTypedProofPayloadBytes {
		return out, "", fmt.Errorf("rooted launcher census: typed payload requires %d bytes, exceeding the %d-byte proof-payload bound",
			len(typedPayload), evidencetools.MaxTypedProofPayloadBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(typedPayload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		return out, "", fmt.Errorf("rooted launcher census: payload does not decode strictly: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return out, "", fmt.Errorf("rooted launcher census: payload carries trailing content")
	}
	value := evidencetools.Observation{ToolStatus: evidencetools.StatusOK, Data: out}
	if _, err := evidencetools.RootedLauncherCensusDataFromObservation(&value); err != nil {
		return out, "", fmt.Errorf("rooted launcher census: %w", err)
	}
	completeness := evidencetools.Completeness(envelope.Completeness)
	if evidencetools.Completeness(obs.Completeness) != completeness {
		return out, "", fmt.Errorf("rooted launcher census: archived completeness does not match the observation envelope")
	}
	if out.Census.Complete {
		if completeness != evidencetools.CompletenessComplete {
			return out, "", fmt.Errorf("rooted launcher census: a complete certificate requires a complete measurement envelope")
		}
	} else if completeness == evidencetools.CompletenessComplete {
		return out, "", fmt.Errorf("rooted launcher census: a complete measurement envelope contradicts the recorded certificate")
	}
	return out, completeness, nil
}

// launcherCensusInventoryFor resolves the one acquisition-owned pass-1
// release inventory the census names. It requires the exact canonical
// release-inventory request, the full acquisition identity, the recorded
// payload digest and the canonical payload byte count.
func launcherCensusInventoryFor(in launcherCensusWitnessInput, binding productbaffected.ReleasePackageScopeBinding,
	ref string) (launcherCensusInventory, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the receipt names no package inventory")
	}
	var records []launcherCensusInventory
	seen := map[string]bool{}
	for _, obs := range in.Observations {
		if obs.Tool != launcherCensusReleaseInventoryTool || obs.Status != string(ToolStatusOK) {
			continue
		}
		payload := compactPayload(obs.Payload)
		var envelope launcherCensusInventoryEnvelope
		if err := json.Unmarshal(payload, &envelope); err != nil {
			continue
		}
		if envelope.Tool != launcherCensusReleaseInventoryTool || envelope.ToolStatus != string(evidencetools.StatusOK) ||
			strings.TrimSpace(envelope.Data.Inventory.RawReference) == "" {
			continue
		}
		// Only acquisition-owned measurements compete for this history. A
		// role session's inventory is not an acquisition witness and never
		// participates in the launcher join.
		if obs.Role != VerificationRoleAcquisition || obs.RunID != in.RunID ||
			obs.SessionID != in.AcquisitionSessionID || obs.Key == nil ||
			obs.Key.Role != SessionRoleAcquisition || obs.Key.Phase != SessionPhaseAcquisition {
			continue
		}
		if envelope.Completeness != string(evidencetools.CompletenessComplete) ||
			obs.Completeness != evidencetools.CompletenessComplete {
			return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the named package inventory is not a complete measurement")
		}
		if !envelope.Data.ClosureComplete || envelope.Data.Scope != evidencetools.PackageInventoryScopeReleaseEntrypoint {
			return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the named package inventory is not an admitted release entrypoint closure")
		}
		if strings.TrimSpace(envelope.Data.InventoryRef) != envelope.Data.Inventory.RawReference {
			return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the package inventory reference does not match its measured raw reference")
		}
		if err := envelope.Data.Binding.Validate(); err != nil {
			return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: inventory binding: %w", err)
		}
		if hashCanonical(envelope.Data.Binding) != hashCanonical(binding) {
			return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the named package inventory does not belong to the independent release binding")
		}
		if hashBytes(payload) != obs.DataSHA256 {
			return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: inventory payload does not match its recorded digest")
		}
		if err := validateLauncherAcquisitionIdentity(in, obs, launcherCensusReleaseInventoryTool); err != nil {
			return launcherCensusInventory{}, err
		}
		if _, err := envelope.Data.Inventory.AdmitEntrypoint(binding); err != nil {
			return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: inventory is not replay-admissible: %w", err)
		}
		key := observationIdentityKey(obs)
		if seen[key] {
			continue
		}
		seen[key] = true
		records = append(records, launcherCensusInventory{observation: obs, measurement: envelope.Data.Inventory})
	}
	if len(records) == 0 {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the referenced package inventory is missing from the acquisition archive")
	}
	// The live planner refuses competing complete measurements for one
	// release binding even when each names a different raw reference. Replay
	// resolves the same history before selecting the receipt's reference.
	inventoryRefs := map[string]bool{}
	for _, record := range records {
		inventoryRefs[record.measurement.RawReference] = true
	}
	if len(inventoryRefs) > 1 {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: more than one complete release inventory measurement exists for the same binding")
	}
	if !inventoryRefs[ref] {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the receipt names inventory %q, but the acquisition archive measured %q", ref, records[0].measurement.RawReference)
	}
	if len(records) > 1 {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the referenced inventory digest resolves to more than one observation")
	}
	record := records[0]
	call, err := launcherCensusInventoryCall(in.Calls, record.observation)
	if err != nil {
		return launcherCensusInventory{}, err
	}
	if call.Pass != 1 {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the producing inventory call is not in pass 1")
	}
	canonicalInventoryArguments, err := canonicalObservationArguments(call.Arguments)
	if err != nil {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: inventory arguments do not decode: %w", err)
	}
	if call.DataSHA256 != record.observation.DataSHA256 ||
		call.ArgumentsSHA256 != hashBytes(canonicalInventoryArguments) ||
		!canonicalArgumentsEqual(call.Arguments, record.observation.Arguments) {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the inventory observation does not match its executed call")
	}
	if !canonicalArgumentsEqual(call.Arguments, mustJSON(map[string]any{})) {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the inventory call is not the canonical release-inventory request")
	}
	canonicalPayload := compactPayload(record.observation.Payload)
	if call.Bytes != int64(len(canonicalPayload)) {
		return launcherCensusInventory{}, fmt.Errorf("rooted launcher census: the inventory byte count does not match its canonical resolved payload")
	}
	return record, nil
}

func launcherCensusInventoryCall(calls []AcquisitionCall, obs RecordedObservation) (AcquisitionCall, error) {
	var found []AcquisitionCall
	for _, call := range calls {
		if !call.Executed || call.Tool != launcherCensusReleaseInventoryTool ||
			call.Status != string(ToolStatusOK) || call.ObservationKey == nil {
			continue
		}
		if obs.Key != nil && call.ObservationKey.String() == obs.Key.String() {
			found = append(found, call)
		}
	}
	if len(found) == 0 {
		return AcquisitionCall{}, fmt.Errorf("rooted launcher census: no successful executed package-inventory call matches the named inventory")
	}
	if len(found) > 1 {
		return AcquisitionCall{}, fmt.Errorf("rooted launcher census: more than one successful executed package-inventory call matches the named inventory")
	}
	return found[0], nil
}

func launcherCensusBlockerDetail(census goanalysis.RootedLauncherCensus) string {
	switch census.Status {
	case goanalysis.LauncherCensusCompleteEmpty:
		return "the complete rooted launcher census found no reaching launch site in the exact reviewed catalogue"
	case goanalysis.LauncherCensusAllDisabled:
		return "every retained launcher route has a measured false cut under the pinned source profile"
	default:
		return "the complete rooted launcher census is " + string(census.Status)
	}
}

func launcherCensusUnresolvedDetail(census goanalysis.RootedLauncherCensus) string {
	switch census.Status {
	case goanalysis.LauncherCensusEnabledRoute:
		return "a retained launcher route is measured enabled; an enabled route is not a finding or a common blocker"
	case goanalysis.LauncherCensusOpen:
		return "the rooted launcher census is open: " + firstNonEmpty(census.Reason, "coverage or polarity is incomplete")
	default:
		return "the rooted launcher census did not establish a decisive exact result: " + string(census.Status)
	}
}

func launcherCensusMissingMeasurement(census goanalysis.RootedLauncherCensus, subject string) string {
	if census.Status == goanalysis.LauncherCensusEnabledRoute {
		return "a complete rooted launcher census with no enabled route for " + subject
	}
	return "a closed rooted launcher census for " + subject
}

// launcherBlockerFingerprint is the canonical identity of one projected
// blocker. The evaluator recomputes it from the serialized finding and
// requires exact equality with the reducer-owned admission map.
func launcherBlockerFingerprint(finding AcquisitionFinding) string {
	return CanonicalAcquisitionFindingsHash([]AcquisitionFinding{finding})
}

// launcherBlockerSupportRefs requires the two exact acquisition-owned
// witnesses the reducer projected: the admitted release inventory and the
// rooted launcher census observation.
func launcherBlockerSupportRefs(refs []ReachabilityObservationRef) bool {
	if len(refs) != 2 {
		return false
	}
	valid := func(ref ReachabilityObservationRef, tool string) bool {
		return ref.FullKey() && ref.Owner == VerificationRoleAcquisition &&
			ref.SessionRole == SessionRoleAcquisition && ref.Phase == SessionPhaseAcquisition &&
			ref.Status == string(ToolStatusOK) && ref.Tool == tool &&
			strings.TrimSpace(ref.PayloadHash) != ""
	}
	return (valid(refs[0], launcherCensusReleaseInventoryTool) && valid(refs[1], evidencetools.RootedLauncherCensusTool)) ||
		(valid(refs[1], launcherCensusReleaseInventoryTool) && valid(refs[0], evidencetools.RootedLauncherCensusTool))
}

func cloneIntPointer(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// launcherCensusQualification is the one live qualification result. It is
// committed together with its call, receipt, accepted bytes, findings and
// private admission map; later analysis reuses it instead of re-running the
// reducer under a possibly expired deadline.
type launcherCensusQualification struct {
	findings []AcquisitionFinding
	admitted map[string]string
}

// launcherCensusWitnessInputWith builds the reducer surface from one
// acquisition state. An optional candidate observation and its not-yet-
// committed call are staged for the one live qualification; replay passes
// neither and rederives from the recorded history instead.
func (s *acquisitionState) launcherCensusWitnessInputWith(candidate *RecordedObservation,
	candidateCall *AcquisitionCall) launcherCensusWitnessInput {
	observations := append([]RecordedObservation(nil), s.probeObservations...)
	if candidate != nil {
		observations = append(observations, *candidate)
	}
	calls := s.executedCalls()
	if candidateCall != nil {
		calls = append(calls, *candidateCall)
	}
	return launcherCensusWitnessInput{
		FindingID: s.in.FindingID, SnapshotHash: s.in.SnapshotHash,
		EffectiveBuildHash: s.in.EffectiveBuildHash, MeasuredBuildHash: s.in.MeasuredBuildHash,
		AdvisoryDigest: s.acq.AdvisoryDigest, AdvisoryEntry: s.acq.AdvisoryEntry,
		AdvisoryRaw: append([]byte(nil), s.in.AdvisoryRaw...),
		Target:      s.in.RequestedTarget, Profile: s.in.Profile,
		ReleaseScope: s.in.ReleaseScope, ReleaseScopeBinding: s.in.ReleaseScopeBinding,
		Requirements: s.in.Requirements, RequirementBinding: s.in.RequirementBinding,
		LauncherAuthority:    cloneCapturedLauncherAuthority(s.in.LauncherAuthority),
		RunID:                s.acq.RunID,
		AcquisitionSessionID: s.acq.AcquisitionSessionID,
		Observations:         observations,
		Calls:                calls,
		Context:              s.liveContext,
		Deadline:             s.deadline,
	}
}

func (s *acquisitionState) launcherCensusWitnessInput() launcherCensusWitnessInput {
	return s.launcherCensusWitnessInputWith(nil, nil)
}

// qualifyLauncherCensusReceipt stages one successful-looking receipt and
// call on the caller's live context. Nothing is retained unless the exact
// qualifier reproduces the receipt from the archived bytes.
func (s *acquisitionState) qualifyLauncherCensusReceipt(candidate RecordedObservation,
	call AcquisitionCall) (*launcherCensusQualification, error) {
	findings, admitted, _, err := reduceLauncherCensusWitness(
		s.launcherCensusWitnessInputWith(&candidate, &call))
	if err != nil {
		return nil, err
	}
	return &launcherCensusQualification{
		findings: append([]AcquisitionFinding(nil), findings...),
		admitted: admitted,
	}, nil
}

// applyLauncherQualification commits the already-qualified live finding and
// admission set. It is idempotent: analyze may run more than once.
func (s *acquisitionState) applyLauncherQualification() {
	qualification := s.launcherQualification
	if qualification == nil {
		return
	}
	s.acq.admittedLauncherKeys = qualification.admitted
	for _, finding := range qualification.findings {
		s.addFinding(finding)
	}
}

// ingestLauncherCensusFindings applies the one committed live qualification.
// Offline replay leaves the cache nil and runs the reducer again from the
// recorded history, where an expired live deadline is not relevant.
func (s *acquisitionState) ingestLauncherCensusFindings() {
	if !acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		return
	}
	if s.launcherQualification != nil {
		s.applyLauncherQualification()
		return
	}
	findings, admitted, _, err := reduceLauncherCensusWitness(s.launcherCensusWitnessInput())
	s.acq.admittedLauncherKeys = admitted
	if err != nil {
		s.missing = append(s.missing, "rooted launcher census: "+err.Error())
		return
	}
	for _, finding := range findings {
		s.addFinding(finding)
	}
}

// rederiveLauncherCensusFindings clears and rebuilds the qualifier-owned
// admission map during offline replay. A recorded blocker can never survive
// without an exact reproduced certificate.
func (s *acquisitionState) rederiveLauncherCensusFindings() error {
	if !acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		return nil
	}
	findings, admitted, _, err := reduceLauncherCensusWitness(s.launcherCensusWitnessInput())
	if err != nil {
		return err
	}
	s.acq.admittedLauncherKeys = admitted
	for _, finding := range findings {
		s.addFinding(finding)
	}
	return nil
}
