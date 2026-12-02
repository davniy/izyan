package triage

// This file owns the one strict reducer for the v4 rooted operation-census
// witness. Live acquisition and offline replay both call it after collecting
// the inventory observation and the census observation. It never trusts a
// recorded census, completeness flag or finding: it re-derives the census
// from the archived source bytes against the independently bound release
// scope, inventory and requirement binding, and only then projects an exact
// OPERATION blocker.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/productb/affected"
)

const (
	// operationCensusReplayTimeout bounds an offline attachment replay. A
	// live acquisition keeps its remaining deadline instead.
	operationCensusReplayTimeout = 30 * time.Second
)

// operationCensusWitnessInput is the independent, non-live surface the
// reducer may read. It carries the pinned binding and the raw recorded
// observations only; no expected verdict or stored finding is accepted.
type operationCensusWitnessInput struct {
	FindingID           string
	SnapshotHash        string
	EffectiveBuildHash  string
	MeasuredBuildHash   string
	AdvisoryDigest      string
	AdvisoryEntry       string
	AdvisoryRaw         []byte
	ProfileDigest       string
	Target              *TriageTarget
	ReleaseScope        *ReleasePackageScope
	ReleaseScopeBinding *affected.ReleasePackageScopeBinding
	Requirements        []PrerequisiteRequirement
	RequirementBinding  *PrerequisiteRequirementBinding
	Observations        []RecordedObservation
	// Calls are the recorded producer calls. The reducer rebuilds the exact
	// serviced key set from the independent plan and requires the recorded
	// call to name the same keys.
	Calls []AcquisitionCall
	// Context bounds live recomputation by the remaining acquisition
	// deadline. Replay supplies its own non-live context.
	Context context.Context
}

// operationCensusInventory is one archived package-inventory receipt: the
// observation, the replayable measurement, and the selection measurement
// carried by the same envelope. The selection is never resolved from another
// observation or re-measured during replay.
type operationCensusInventory struct {
	observation RecordedObservation
	measurement affected.PackageInventoryMeasurement
	selection   *affected.ModuleSelectionMeasurement
}

// reduceOperationCensusWitnesses recomputes every admissible census and
// returns the exact findings it supports. A missing inventory observation is
// an ordinary open measurement; a payload that does not reproduce from the
// archived bytes is tampering and is rejected with an error.
func reduceOperationCensusWitnesses(in operationCensusWitnessInput) ([]AcquisitionFinding, []PrerequisiteKey, []ReachabilityObservationRef, error) {
	if in.ReleaseScopeBinding == nil || in.ReleaseScope == nil || in.RequirementBinding == nil {
		return nil, nil, nil, nil
	}
	hasCensus := false
	for _, obs := range in.Observations {
		if obs.Tool == evidencetools.RootedOperationCensusTool {
			hasCensus = true
			break
		}
	}
	if !hasCensus {
		return nil, nil, nil, nil
	}
	binding := *in.ReleaseScopeBinding
	if err := binding.Validate(); err != nil {
		return nil, nil, nil, fmt.Errorf("rooted operation census: release scope binding: %w", err)
	}
	if in.SnapshotHash != "" && binding.Build.ContentHash != in.SnapshotHash {
		return nil, nil, nil, fmt.Errorf("rooted operation census: release binding belongs to a different snapshot")
	}
	if hashCanonical(binding.Scope) != hashCanonical(*in.ReleaseScope) {
		return nil, nil, nil, fmt.Errorf("rooted operation census: release scope does not match the independently bound release selection")
	}
	if in.Target != nil && in.RequirementBinding != nil {
		if in.RequirementBinding.RequestedTarget == nil ||
			hashCanonical(*in.Target) != hashCanonical(*in.RequirementBinding.RequestedTarget) {
			return nil, nil, nil, fmt.Errorf("rooted operation census: requested target does not match the independently bound release target")
		}
	}
	planInput := operationCensusPlanInput(in)
	if err := operationCensusReleaseGate(planInput, &binding); err != nil {
		return nil, nil, nil, fmt.Errorf("rooted operation census: %w", err)
	}
	if in.RequirementBinding != nil {
		if err := ValidatePrerequisiteRequirementBinding(*in.RequirementBinding); err != nil {
			return nil, nil, nil, fmt.Errorf("rooted operation census: requirement binding: %w", err)
		}
		if in.AdvisoryDigest != "" && in.RequirementBinding.PrimaryAdvisoryDigest != "" &&
			in.RequirementBinding.PrimaryAdvisoryDigest != in.AdvisoryDigest {
			return nil, nil, nil, fmt.Errorf("rooted operation census: requirement binding belongs to a different advisory")
		}
	}

	requirements := in.Requirements
	if in.RequirementBinding != nil {
		requirements = in.RequirementBinding.Requirements
	}
	requirements = CanonicalPrerequisiteRequirements(requirements)
	requirementByHash := make(map[string]PrerequisiteRequirement, len(requirements))
	for _, requirement := range requirements {
		requirementByHash[CanonicalPrerequisiteRequirementHash(requirement)] = requirement
	}

	inventoryRecords, err := operationCensusInventories(binding, in.Observations)
	if err != nil {
		return nil, nil, nil, err
	}
	plan := BuildPrerequisitePlan(planInput)

	var findings []AcquisitionFinding
	var admitted []PrerequisiteKey
	var refs []ReachabilityObservationRef
	for _, obs := range in.Observations {
		if obs.Tool != evidencetools.RootedOperationCensusTool {
			continue
		}
		if obs.Status != string(ToolStatusOK) {
			// A failed census is a failed measurement, not a negative.
			continue
		}
		witness, witnessCompleteness, observedRefs, err := decodeOperationCensusWitness(obs)
		if err != nil {
			return nil, nil, nil, err
		}
		if hashCanonical(witness.Binding) != hashCanonical(binding) {
			return nil, nil, nil, fmt.Errorf("rooted operation census: payload binding does not match the independent release binding")
		}
		var args evidencetools.RootedOperationCensusArgs
		if err := json.Unmarshal(obs.Arguments, &args); err != nil {
			return nil, nil, nil, fmt.Errorf("rooted operation census: producing arguments do not decode: %w", err)
		}
		if args.InventoryReference != witness.InventoryReference {
			return nil, nil, nil, fmt.Errorf("rooted operation census: producing arguments and payload name different inventories")
		}
		if !equalRootedOperationCensusRequirements(args.Requirements, witness.Requirements) ||
			!equalOperationSelectors(witness.Selectors, operationSelectors(witness.Requirements)) {
			return nil, nil, nil, fmt.Errorf("rooted operation census: payload does not match its producing arguments")
		}
		serviced, err := operationCensusServicedKeys(planInput, plan, requirements, witness.Requirements)
		if err != nil {
			return nil, nil, nil, err
		}
		call, ok := operationCensusRecordedCall(in.Calls, obs)
		if !ok || !canonicalArgumentsEqual(call.Arguments, obs.Arguments) {
			return nil, nil, nil, fmt.Errorf("rooted operation census: no exact executed call matches the census observation")
		}
		if !equalPrerequisiteKeySets(call.Keys, serviced) {
			return nil, nil, nil, fmt.Errorf("rooted operation census: recorded serviced keys do not match the independent plan")
		}
		inventoryRecord, inventoryOK := inventoryRecords[args.InventoryReference]
		if !inventoryOK {
			if witness.ArchivedModules != nil {
				return nil, nil, nil, fmt.Errorf("rooted operation census: v2 receipt references a package inventory observation that is not archived")
			}
			// The census names an inventory the acquisition record did not
			// archive. Keep the premise open; no negative is inferred.
			findings = append(findings, unresolvedOperationCensusFindings(in, plan, witness, requirements, observedRefs,
				"the referenced package inventory observation is missing")...)
			refs = append(refs, observedRefs...)
			continue
		}
		measurement := inventoryRecord.measurement
		inventoryObs := inventoryRecord.observation
		if _, err := measurement.AdmitScope(binding); err != nil {
			return nil, nil, nil, fmt.Errorf("rooted operation census: archived inventory does not admit the independent scope binding: %w", err)
		}
		deriveCtx := in.Context
		if deriveCtx == nil {
			deriveCtx = context.Background()
		}
		if _, bounded := deriveCtx.Deadline(); !bounded {
			var cancel context.CancelFunc
			deriveCtx, cancel = context.WithTimeout(deriveCtx, operationCensusReplayTimeout)
			defer cancel()
		}
		moduleSources, err := verifyOperationCensusModuleArchives(deriveCtx, binding, inventoryRecord, witness)
		if err != nil {
			return nil, nil, nil, err
		}
		var recomputed goanalysis.RootedOperationCensus
		if moduleSources != nil {
			recomputed, err = goanalysis.DeriveRootedOperationCensusWithModuleSources(deriveCtx, binding,
				measurement, witness.Source, *moduleSources, witness.Selectors)
		} else {
			recomputed, err = goanalysis.DeriveRootedOperationCensus(deriveCtx, binding, measurement, witness.Source, witness.Selectors)
		}
		if ctxErr := deriveCtx.Err(); ctxErr != nil {
			return nil, nil, nil, fmt.Errorf("rooted operation census: recomputation canceled: %w", ctxErr)
		}
		if err != nil {
			return nil, nil, nil, fmt.Errorf("rooted operation census: recomputation failed: %w", err)
		}
		canonical, err := json.Marshal(recomputed)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("rooted operation census: canonical recomputation: %w", err)
		}
		matches := func(census goanalysis.RootedOperationCensus, encoded []byte) bool {
			return hashBytes(encoded) == witness.CensusSHA256 &&
				hashCanonical(census) == hashCanonical(witness.Census)
		}
		if !matches(recomputed, canonical) && moduleSources != nil {
			// Historical v2 receipts were produced before the verified
			// sources entered the derivation. The attachment is still
			// authenticated above; replay the historical local-only path so
			// those receipts stay readable. That path cannot produce a
			// decisive negative for a remote-owned package, so this fallback
			// adds no negative authority.
			legacy, legacyErr := goanalysis.DeriveRootedOperationCensus(deriveCtx, binding,
				measurement, witness.Source, witness.Selectors)
			if legacyErr == nil {
				if legacyCanonical, marshalErr := json.Marshal(legacy); marshalErr == nil {
					if matches(legacy, legacyCanonical) {
						recomputed = legacy
						canonical = legacyCanonical
					}
				}
			}
		}
		if !matches(recomputed, canonical) {
			return nil, nil, nil, fmt.Errorf("rooted operation census: recorded result does not reproduce from the archived source bytes")
		}
		for _, entry := range witness.Requirements {
			requirement, ok := requirementByHash[entry.Hash]
			if !ok {
				return nil, nil, nil, fmt.Errorf("rooted operation census: requirement %s is not in the independent requirement binding", entry.Hash)
			}
			selector, ok := operationSelectorFromRequirement(requirement)
			if !ok || selectorIdentity(selector) != selectorIdentity(entry.Selector) {
				return nil, nil, nil, fmt.Errorf("rooted operation census: requirement %s does not name its exact operation", entry.Hash)
			}
			keys := operationRequirementKeys(planInput, plan, requirement, selector)
			if len(keys) == 0 {
				return nil, nil, nil, fmt.Errorf("rooted operation census: requirement %s services no independent operation key", entry.Hash)
			}
			refsForFinding := []ReachabilityObservationRef{acquisitionObservationRef(inventoryObs), observedRefs[0]}
			for _, key := range keys {
				finding, admittedKey, ok := projectOperationCensusFinding(in, binding, key, selector, recomputed, witnessCompleteness, refsForFinding)
				if !ok {
					continue
				}
				findings = append(findings, finding)
				if admittedKey != nil {
					admitted = append(admitted, *admittedKey)
				}
			}
			refs = append(refs, refsForFinding...)
		}
	}
	return findings, canonicalPrerequisiteKeys(admitted), canonicalOperationObservationRefs(refs), nil
}

func operationCensusPlanInput(in operationCensusWitnessInput) PrerequisitePlanInput {
	var requested *TriageTarget
	var profile *TriageProfile
	if in.RequirementBinding != nil {
		requested = in.RequirementBinding.RequestedTarget
		profile = in.RequirementBinding.Profile
	}
	return PrerequisitePlanInput{
		FindingID:           in.FindingID,
		SnapshotHash:        in.SnapshotHash,
		EffectiveBuildHash:  in.EffectiveBuildHash,
		MeasuredBuildHash:   in.MeasuredBuildHash,
		AdvisoryDigest:      in.AdvisoryDigest,
		AffectedEntry:       in.AdvisoryEntry,
		Target:              requested,
		Profile:             profile,
		ReleaseScope:        in.ReleaseScope,
		ReleaseScopeBinding: in.ReleaseScopeBinding,
		Requirements:        in.Requirements,
		RequirementBinding:  in.RequirementBinding,
	}
}

// decodeOperationCensusWitness decodes the whole recorded observation, then
// the typed census payload. It returns the observation references the finding
// must carry.
func decodeOperationCensusWitness(obs RecordedObservation) (evidencetools.RootedOperationCensusData, evidencetools.Completeness, []ReachabilityObservationRef, error) {
	if err := evidencetools.ValidateRootedOperationCensusObservation(obs.Payload); err != nil {
		return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: %w", err)
	}
	var envelope struct {
		Tool         string          `json:"tool"`
		ToolStatus   string          `json:"tool_status"`
		Completeness string          `json:"completeness"`
		Data         json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(obs.Payload, &envelope); err != nil {
		return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: observation payload does not decode: %w", err)
	}
	if envelope.Tool != evidencetools.RootedOperationCensusTool || envelope.ToolStatus != string(ToolStatusOK) {
		return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: observation is not the expected completed tool receipt")
	}
	if err := evidencetools.ValidateRootedOperationCensusPayload(envelope.Data); err != nil {
		return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: %w", err)
	}
	var data evidencetools.RootedOperationCensusData
	if err := json.Unmarshal(envelope.Data, &data); err != nil {
		return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: payload does not decode: %w", err)
	}
	switch data.Schema {
	case goanalysis.OperationSourceBundleSchema:
		if data.ArchivedModules != nil {
			return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: v1 receipt carries a module source attachment")
		}
	case evidencetools.RootedOperationCensusReceiptSchemaV2:
		if data.ArchivedModules == nil {
			return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: v2 receipt has no module source attachment")
		}
	default:
		return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: unsupported receipt schema %q", data.Schema)
	}
	canonical, err := json.Marshal(data.Census)
	if err != nil {
		return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: canonical payload: %w", err)
	}
	if got := hashBytes(canonical); got != data.CensusSHA256 {
		return evidencetools.RootedOperationCensusData{}, "", nil, fmt.Errorf("rooted operation census: payload digest does not match its recorded result")
	}
	return data, evidencetools.Completeness(envelope.Completeness), []ReachabilityObservationRef{acquisitionObservationRef(obs)}, nil
}

func operationCensusInventories(binding affected.ReleasePackageScopeBinding,
	observations []RecordedObservation) (map[string]operationCensusInventory, error) {
	records := map[string]operationCensusInventory{}
	for _, obs := range observations {
		if obs.Tool != "package-inventory" || obs.Status != string(ToolStatusOK) {
			continue
		}
		if obs.Key != nil && (obs.Key.Tool != "package-inventory" || obs.Key.Role != SessionRoleAcquisition ||
			obs.Key.Phase != SessionPhaseAcquisition) {
			continue
		}
		var envelope struct {
			Tool         string `json:"tool"`
			ToolStatus   string `json:"tool_status"`
			Completeness string `json:"completeness"`
			Data         struct {
				Inventory affected.PackageInventoryMeasurement `json:"inventory"`
				Binding   affected.ReleasePackageScopeBinding  `json:"binding"`
				Selection *affected.ModuleSelectionMeasurement `json:"selection"`
			} `json:"data"`
		}
		if err := json.Unmarshal(obs.Payload, &envelope); err != nil {
			continue
		}
		if envelope.Tool != "package-inventory" || envelope.ToolStatus != string(ToolStatusOK) ||
			envelope.Completeness != string(evidencetools.CompletenessComplete) {
			continue
		}
		measurement := envelope.Data.Inventory
		if measurement.RawReference == "" || hashCanonical(envelope.Data.Binding) != hashCanonical(binding) {
			continue
		}
		if _, err := measurement.AdmitScope(binding); err != nil {
			return nil, fmt.Errorf("rooted operation census: archived inventory does not admit the independent scope binding: %w", err)
		}
		record := operationCensusInventory{
			observation: obs,
			measurement: measurement,
			selection:   envelope.Data.Selection,
		}
		if previous, ok := records[measurement.RawReference]; ok {
			if previous.observation.Key != nil && obs.Key != nil &&
				previous.observation.Key.String() != obs.Key.String() {
				return nil, fmt.Errorf("rooted operation census: inventory digest resolves to more than one observation")
			}
			continue
		}
		records[measurement.RawReference] = record
	}
	return records, nil
}

// verifyOperationCensusModuleArchives enforces v1/v2 receipt pairing and
// replays the optional source attachment from the archived bytes. A verified
// result is returned only from the archive attachment itself; no serialized
// package row in the census is consulted for authority.
func verifyOperationCensusModuleArchives(ctx context.Context, binding affected.ReleasePackageScopeBinding,
	inventory operationCensusInventory, witness evidencetools.RootedOperationCensusData) (*goanalysis.VerifiedOperationModuleSources, error) {
	if witness.ArchivedModules == nil {
		if witness.Schema != goanalysis.OperationSourceBundleSchema {
			return nil, fmt.Errorf("rooted operation census: receipt schema %q carries no module source attachment", witness.Schema)
		}
		return nil, nil
	}
	if witness.Schema != evidencetools.RootedOperationCensusReceiptSchemaV2 {
		return nil, fmt.Errorf("rooted operation census: receipt schema %q is not %s with a module source attachment",
			witness.Schema, evidencetools.RootedOperationCensusReceiptSchemaV2)
	}
	if len(witness.ArchivedModules.Modules) == 0 || len(witness.ArchivedModules.GoSum) == 0 {
		return nil, fmt.Errorf("rooted operation census: v2 receipt has an empty module source attachment")
	}
	if inventory.selection == nil {
		return nil, fmt.Errorf("rooted operation census: owning inventory receipt holds no selected-module measurement")
	}
	local, err := evidencetools.OperationModuleArchiveLocalWithGoSum(binding, witness.Source, witness.ArchivedModules.GoSum)
	if err != nil {
		return nil, fmt.Errorf("rooted operation census: module source local bundle: %w", err)
	}
	plan, err := goanalysis.PlanOperationModuleArchives(ctx, binding, inventory.measurement, inventory.selection, local)
	if err != nil {
		return nil, fmt.Errorf("rooted operation census: module source attachment plan: %w", err)
	}
	if len(plan.Coordinates()) == 0 {
		return nil, fmt.Errorf("rooted operation census: v2 receipt carries no planned module coordinate")
	}
	verified, err := plan.Verify(ctx, *witness.ArchivedModules)
	if err != nil {
		return nil, fmt.Errorf("rooted operation census: module source attachment does not verify: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("rooted operation census: module source attachment canceled: %w", err)
	}
	return &verified, nil
}

func operationCensusServicedKeys(planInput PrerequisitePlanInput, plan PrerequisitePlan, requirements []PrerequisiteRequirement,
	witness []evidencetools.RootedOperationCensusRequirement) ([]PrerequisiteKey, error) {
	var keys []PrerequisiteKey
	for _, entry := range witness {
		var matched bool
		for _, requirement := range requirements {
			if CanonicalPrerequisiteRequirementHash(requirement) != entry.Hash {
				continue
			}
			selector, ok := operationSelectorFromRequirement(requirement)
			if !ok || selectorIdentity(selector) != selectorIdentity(entry.Selector) {
				return nil, fmt.Errorf("rooted operation census: requirement %s does not name its exact operation", entry.Hash)
			}
			keys = append(keys, operationRequirementKeys(planInput, plan, requirement, selector)...)
			matched = true
			break
		}
		if !matched {
			return nil, fmt.Errorf("rooted operation census: requirement %s is not in the independent requirement binding", entry.Hash)
		}
	}
	return canonicalPrerequisiteKeys(keys), nil
}

func operationCensusRecordedCall(calls []AcquisitionCall, obs RecordedObservation) (AcquisitionCall, bool) {
	for _, call := range calls {
		if !call.Executed || call.Tool != evidencetools.RootedOperationCensusTool || call.ObservationKey == nil {
			continue
		}
		if obs.Key != nil && call.ObservationKey.String() == obs.Key.String() {
			return call, true
		}
	}
	return AcquisitionCall{}, false
}

func equalPrerequisiteKeySets(a, b []PrerequisiteKey) bool {
	canonicalA := canonicalPrerequisiteKeys(a)
	canonicalB := canonicalPrerequisiteKeys(b)
	if len(canonicalA) != len(canonicalB) {
		return false
	}
	for i := range canonicalA {
		if canonicalA[i].String() != canonicalB[i].String() {
			return false
		}
	}
	return true
}

func operationRequirementKeys(planInput PrerequisitePlanInput, plan PrerequisitePlan, requirement PrerequisiteRequirement,
	selector goanalysis.OperationSymbol) []PrerequisiteKey {
	subject := selector.Package + "." + selector.Receiver + "." + selector.Member
	var out []PrerequisiteKey
	for _, key := range plan.Keys {
		if key.Premise != PrerequisitePremiseOperation || key.Subject != subject {
			continue
		}
		if key.AffectedEntryIndex == nil || requirement.AffectedEntryIndex == nil ||
			*key.AffectedEntryIndex != *requirement.AffectedEntryIndex {
			continue
		}
		if affectedSelector(key.AffectedEntry) != affectedSelector(requirement.AffectedEntry) {
			continue
		}
		matchedRequirement, ok := requirementForPremise(planInput, key)
		if !ok || CanonicalPrerequisiteRequirementHash(matchedRequirement) != CanonicalPrerequisiteRequirementHash(requirement) {
			continue
		}
		out = append(out, key)
	}
	return out
}

// projectOperationCensusFinding projects one exact operation key. Only a
// complete overall NO_INVOCATION_ROUTE census, a resolved exact subject, and
// an authority-grounded reviewed requirement may block. Everything else is an
// exact unresolved residual.
func projectOperationCensusFinding(in operationCensusWitnessInput, binding affected.ReleasePackageScopeBinding,
	key PrerequisiteKey, selector goanalysis.OperationSymbol, census goanalysis.RootedOperationCensus,
	receiptCompleteness evidencetools.Completeness, refs []ReachabilityObservationRef) (AcquisitionFinding, *PrerequisiteKey, bool) {
	subject := operationSubjectCensus(census, selector)
	detail := "the rooted operation census did not provide a complete exact result for " + key.Subject
	switch {
	case subject == nil:
		return operationCensusResidual(key, detail, "a resolved declaration and rooted invocation census for "+key.Subject, refs), nil, true
	case !subject.Resolved:
		detail = firstNonEmpty(subject.Reason, "the exact operation declaration did not resolve")
	case subject.Status == goanalysis.OperationCensusMayInvoke:
		detail = "a possible invocation route exists; this defeats an operation-absence projection"
	case subject.Status == goanalysis.OperationCensusUnresolved:
		detail = firstNonEmpty(subject.Reason, "the rooted operation census is unresolved")
	}
	if receiptCompleteness != evidencetools.CompletenessComplete ||
		!census.Complete || census.Status != goanalysis.OperationCensusNoInvocationRoute ||
		subject == nil || !subject.Resolved || subject.Status != goanalysis.OperationCensusNoInvocationRoute {
		return operationCensusResidual(key, detail,
			"a complete rooted NO_INVOCATION_ROUTE census for "+key.Subject+" under the pinned release build", refs), nil, true
	}
	if err := operationAuthorityGrounded(in, binding, key); err != nil {
		return operationCensusResidual(key, "the reviewed operation necessity is not corroborated: "+err.Error(),
			"archived primary advisory material and an exact reviewed symbol locator for "+key.Subject, refs), nil, true
	}
	detail = "the complete rooted operation census found no invocation route to " + key.Subject +
		" from the selected release roots; declaration " + subject.Declaration.File +
		" (" + subject.Declaration.Digest + ")"
	if subject.Site != nil && subject.Site.Line > 0 {
		detail += fmt.Sprintf(" at line %d", subject.Site.Line)
	}
	admitted := key
	return AcquisitionFinding{
		Kind: AcquisitionFindingDefectOperationAbsent, Basis: AcquisitionBasisRootedNoInvocation,
		Subject: key.Subject, AffectedEntry: key.AffectedEntry, AffectedEntryIndex: key.AffectedEntryIndex,
		Branch: key.Branch, Qualified: true, ReleaseBound: true,
		Coverage: evidencetools.CompletenessComplete, Detail: detail,
		ObservationRefs: append([]ReachabilityObservationRef(nil), refs...),
	}, &admitted, true
}

func operationCensusResidual(key PrerequisiteKey, detail, missing string, refs []ReachabilityObservationRef) AcquisitionFinding {
	return AcquisitionFinding{
		Kind: AcquisitionFindingUnresolved, Subject: key.Subject,
		AffectedEntry: key.AffectedEntry, AffectedEntryIndex: key.AffectedEntryIndex,
		Branch: key.Branch, Detail: detail, MissingMeasurement: missing,
		ObservationRefs: append([]ReachabilityObservationRef(nil), refs...),
	}
}

func unresolvedOperationCensusFindings(in operationCensusWitnessInput, plan PrerequisitePlan,
	witness evidencetools.RootedOperationCensusData, requirements []PrerequisiteRequirement,
	refs []ReachabilityObservationRef, detail string) []AcquisitionFinding {
	var out []AcquisitionFinding
	for _, entry := range witness.Requirements {
		for _, requirement := range requirements {
			if CanonicalPrerequisiteRequirementHash(requirement) != entry.Hash {
				continue
			}
			selector, ok := operationSelectorFromRequirement(requirement)
			if !ok {
				continue
			}
			for _, key := range operationRequirementKeys(operationCensusPlanInput(in), plan, requirement, selector) {
				out = append(out, operationCensusResidual(key, detail,
					"a replay-admissible package-inventory observation for "+key.Subject, refs))
			}
		}
	}
	return out
}

func operationSubjectCensus(census goanalysis.RootedOperationCensus, selector goanalysis.OperationSymbol) *goanalysis.OperationSubjectCensus {
	for i := range census.Subjects {
		subject := &census.Subjects[i]
		if subject.Subject.Package == selector.Package && subject.Subject.Receiver == selector.Receiver &&
			subject.Subject.Pointer == selector.Pointer && subject.Subject.Member == selector.Member {
			return subject
		}
	}
	return nil
}

func operationSelectors(requirements []evidencetools.RootedOperationCensusRequirement) []goanalysis.OperationSymbol {
	out := make([]goanalysis.OperationSymbol, 0, len(requirements))
	for _, requirement := range requirements {
		out = append(out, requirement.Selector)
	}
	return out
}

func equalRootedOperationCensusRequirements(a, b []evidencetools.RootedOperationCensusRequirement) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Hash != b[i].Hash || selectorIdentity(a[i].Selector) != selectorIdentity(b[i].Selector) {
			return false
		}
	}
	return true
}

func equalOperationSelectors(a, b []goanalysis.OperationSymbol) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if selectorIdentity(a[i]) != selectorIdentity(b[i]) {
			return false
		}
	}
	return true
}

// operationAuthorityGrounded corroborates the reviewed necessity against the
// archived primary advisory bytes, the original affected index and the exact
// symbol locator. A prose source label or an unverifiable locator is open.
func operationAuthorityGrounded(in operationCensusWitnessInput, binding affected.ReleasePackageScopeBinding, key PrerequisiteKey) error {
	if in.RequirementBinding == nil {
		return fmt.Errorf("no independent requirement binding")
	}
	requirement, ok := requirementForOperationKey(in, key)
	if !ok {
		return fmt.Errorf("no exact reviewed operation requirement")
	}
	if requirement.Provenance != PrerequisiteRequirementReviewed || requirement.Descriptor == nil {
		return fmt.Errorf("the operation requirement is not a reviewed descriptor")
	}
	if requirement.AffectedEntryIndex == nil {
		return fmt.Errorf("the reviewed operation has no original affected index")
	}
	advisoryDigest := firstNonEmpty(in.AdvisoryDigest, in.RequirementBinding.PrimaryAdvisoryDigest)
	if len(in.AdvisoryRaw) == 0 {
		return fmt.Errorf("the primary advisory bytes are not available")
	}
	if got := hashBytes(in.AdvisoryRaw); got != advisoryDigest {
		return fmt.Errorf("the primary advisory bytes do not match the pinned digest")
	}
	entries, err := parseAdvisoryAffectedEntries(in.AdvisoryRaw)
	if err != nil {
		return fmt.Errorf("the primary advisory does not parse: %w", err)
	}
	var entry *rawAdvisoryEntry
	for i := range entries {
		if entries[i].Index == *requirement.AffectedEntryIndex {
			entry = &entries[i]
			break
		}
	}
	if entry == nil {
		return fmt.Errorf("the original affected index is absent from the primary advisory")
	}
	selector, ok := operationSelectorFromRequirement(requirement)
	if !ok {
		return fmt.Errorf("the requirement does not name one exact declared operation")
	}
	symbol := selector.Receiver + "." + selector.Member
	structured := rawAdvisoryEntryHasStructuredSymbolPath(*entry)
	if structured {
		// A supplemental relation never overrides a primary structured
		// symbol path, even when both locators happen to name the same
		// operation.
		if matches := matchingSupplementalAdvisoryRelations(in.RequirementBinding, advisoryDigest,
			*requirement.AffectedEntryIndex, selector); len(matches) > 0 {
			return fmt.Errorf("a supplemental advisory relation cannot ground a requirement whose primary entry carries a structured symbol path")
		}
		return resolveReviewedOperationLocator(requirement.Descriptor.Locator, *entry, selector.Package, symbol)
	}
	relation, err := selectSupplementalAdvisoryRelation(in.RequirementBinding, advisoryDigest,
		*requirement.AffectedEntryIndex, selector)
	if err != nil {
		// With no structured primary path there is no primary locator that
		// could grant this operation. Keep the residual exact.
		return err
	}
	if selector.Pointer {
		return fmt.Errorf("supplemental advisory relation %s requires a value receiver", relation.SupplementalAffectedEntry)
	}
	return verifySupplementalAdvisoryRelationBytes(relation, *entry)
}

func matchingSupplementalAdvisoryRelations(binding *PrerequisiteRequirementBinding, advisoryDigest string,
	entryIndex int, selector goanalysis.OperationSymbol) []SupplementalAdvisoryRelation {
	if binding == nil {
		return nil
	}
	var matches []SupplementalAdvisoryRelation
	for _, relation := range binding.SupplementalAdvisoryRelations {
		if !strings.EqualFold(strings.TrimSpace(relation.PrimaryAdvisoryDigest), strings.TrimSpace(advisoryDigest)) ||
			relation.PrimaryEntryIndex != entryIndex ||
			relation.PrimaryAffectedEntry != fmt.Sprintf("affected[%d]", entryIndex) {
			continue
		}
		if relation.Package != selector.Package || relation.Receiver != selector.Receiver || relation.Member != selector.Member {
			continue
		}
		matches = append(matches, relation)
	}
	return matches
}

func selectSupplementalAdvisoryRelation(binding *PrerequisiteRequirementBinding, advisoryDigest string,
	entryIndex int, selector goanalysis.OperationSymbol) (SupplementalAdvisoryRelation, error) {
	matches := matchingSupplementalAdvisoryRelations(binding, advisoryDigest, entryIndex, selector)
	switch len(matches) {
	case 0:
		return SupplementalAdvisoryRelation{}, fmt.Errorf(
			"no supplemental advisory relation binds %s.%s.%s on affected[%d]",
			selector.Package, selector.Receiver, selector.Member, entryIndex)
	case 1:
		return matches[0], nil
	default:
		return SupplementalAdvisoryRelation{}, fmt.Errorf(
			"supplemental advisory relation is ambiguous: %d relations bind %s.%s.%s on affected[%d]",
			len(matches), selector.Package, selector.Receiver, selector.Member, entryIndex)
	}
}

func requirementForOperationKey(in operationCensusWitnessInput, key PrerequisiteKey) (PrerequisiteRequirement, bool) {
	requirements := in.Requirements
	if in.RequirementBinding != nil {
		requirements = in.RequirementBinding.Requirements
	}
	planInput := PrerequisitePlanInput{
		FindingID: in.FindingID, SnapshotHash: in.SnapshotHash,
		AdvisoryDigest: in.AdvisoryDigest, AffectedEntry: key.AffectedEntry,
		Requirements: requirements, RequirementBinding: in.RequirementBinding,
	}
	return requirementForPremise(planInput, key)
}

// resolveReviewedOperationLocator resolves the one supported exact locator
// shape: affected[N].ecosystem_specific.imports[I].symbols[J]. It must name
// the same original index, the same affected package/module, and the exact
// declared receiver.member symbol in the archived advisory bytes.
func resolveReviewedOperationLocator(locator string, entry rawAdvisoryEntry, pkg, symbol string) error {
	locator = strings.TrimSpace(locator)
	prefix := fmt.Sprintf("affected[%d]", entry.Index)
	if !strings.HasPrefix(locator, prefix+".ecosystem_specific.imports[") {
		return fmt.Errorf("locator %q is not an exact advisory symbol path", locator)
	}
	rest := strings.TrimPrefix(locator, prefix+".ecosystem_specific.imports[")
	closeImport := strings.IndexByte(rest, ']')
	if closeImport <= 0 {
		return fmt.Errorf("locator %q has no exact import index", locator)
	}
	importIndex, err := strconv.Atoi(rest[:closeImport])
	if err != nil || importIndex < 0 || importIndex >= len(entry.Imports) {
		return fmt.Errorf("locator %q names no archived import", locator)
	}
	rest = rest[closeImport+1:]
	if !strings.HasPrefix(rest, ".symbols[") {
		return fmt.Errorf("locator %q does not name an exact symbol", locator)
	}
	rest = strings.TrimPrefix(rest, ".symbols[")
	closeSymbol := strings.IndexByte(rest, ']')
	if closeSymbol <= 0 || closeSymbol != len(rest)-1 {
		return fmt.Errorf("locator %q does not terminate at one symbol", locator)
	}
	symbolIndex, err := strconv.Atoi(rest[:closeSymbol])
	if err != nil || symbolIndex < 0 {
		return fmt.Errorf("locator %q names no archived symbol", locator)
	}
	imported := entry.Imports[importIndex]
	if imported.Path != pkg {
		return fmt.Errorf("locator import %q does not match the operation package %q", imported.Path, pkg)
	}
	if symbolIndex >= len(imported.Symbols) {
		return fmt.Errorf("locator %q names no archived symbol", locator)
	}
	declared := imported.Symbols[symbolIndex]
	if declared != symbol {
		return fmt.Errorf("locator symbol %q does not match the reviewed operation %q", declared, symbol)
	}
	return nil
}

func canonicalOperationObservationRefs(refs []ReachabilityObservationRef) []ReachabilityObservationRef {
	if len(refs) == 0 {
		return nil
	}
	canonical, err := canonicalAcquisitionRefs(refs)
	if err != nil {
		return refs
	}
	return canonical
}

// ingestOperationCensusFindings is the live-acquisition entry point. A
// decoding/recomputation failure is a missing measurement, never a partial
// blocker; replay treats the same failure as tamper.
func (s *acquisitionState) ingestOperationCensusFindings() {
	if !acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		return
	}
	if s.operationQualification != nil {
		s.applyOperationQualification()
		return
	}
	findings, admitted, err := s.reduceOperationCensusFindings()
	if err != nil {
		s.missing = append(s.missing, "rooted operation census: "+err.Error())
		return
	}
	s.rememberOperationAdmissions(admitted)
	for _, finding := range findings {
		s.addFinding(finding)
	}
}

func (s *acquisitionState) rememberOperationAdmissions(admitted []PrerequisiteKey) {
	if len(admitted) == 0 {
		return
	}
	if s.acq.admittedOperationKeys == nil {
		s.acq.admittedOperationKeys = map[string]bool{}
	}
	for _, key := range admitted {
		s.acq.admittedOperationKeys[key.String()] = true
	}
}

// operationCensusQualification is the one live operation result. It is
// produced before the receipt is retained, so replay cannot derive a stronger
// blocker than the live deadline admitted.
type operationCensusQualification struct {
	findings []AcquisitionFinding
	admitted []PrerequisiteKey
}

func (s *acquisitionState) operationCensusWitnessInputWith(candidate *RecordedObservation,
	candidateCall *AcquisitionCall) operationCensusWitnessInput {
	observations := append([]RecordedObservation(nil), s.probeObservations...)
	if candidate != nil {
		observations = append(observations, *candidate)
	}
	calls := s.executedCalls()
	if candidateCall != nil {
		calls = append(calls, *candidateCall)
	}
	return operationCensusWitnessInput{
		FindingID: s.in.FindingID, SnapshotHash: s.in.SnapshotHash,
		EffectiveBuildHash: s.in.EffectiveBuildHash, MeasuredBuildHash: s.in.MeasuredBuildHash,
		AdvisoryDigest: s.acq.AdvisoryDigest, AdvisoryEntry: s.acq.AdvisoryEntry,
		AdvisoryRaw:   append([]byte(nil), s.in.AdvisoryRaw...),
		ProfileDigest: profileDigestOf(s.in.Profile),
		Target:        s.in.RequestedTarget,
		ReleaseScope:  s.in.ReleaseScope, ReleaseScopeBinding: s.in.ReleaseScopeBinding,
		Requirements: s.in.Requirements, RequirementBinding: s.in.RequirementBinding,
		Observations: observations,
		Calls:        calls,
		Context:      s.liveContext,
	}
}

func (s *acquisitionState) operationCensusWitnessInput() operationCensusWitnessInput {
	return s.operationCensusWitnessInputWith(nil, nil)
}

// operationCensusContext is the live verification context: the caller context
// capped by the acquisition budget deadline. An expired deadline yields a
// canceled context so a receipt that cannot be qualified is downgraded rather
// than retained as an OK observation.
func (s *acquisitionState) operationCensusContext() (context.Context, context.CancelFunc) {
	ctx := s.liveContext
	if ctx == nil {
		ctx = context.Background()
	}
	if !s.deadline.IsZero() {
		return context.WithDeadline(ctx, s.deadline)
	}
	return ctx, func() {}
}

// qualifyOperationCensusReceipt stages one successful-looking receipt and call
// on the caller's live context. Nothing is retained unless the exact reducer
// reproduces the receipt from the archived bytes.
func (s *acquisitionState) qualifyOperationCensusReceipt(candidate RecordedObservation,
	call AcquisitionCall) (*operationCensusQualification, error) {
	ctx, cancel := s.operationCensusContext()
	defer cancel()
	input := s.operationCensusWitnessInputWith(&candidate, &call)
	input.Context = ctx
	findings, admitted, _, err := reduceOperationCensusWitnesses(input)
	if err != nil {
		return nil, err
	}
	return &operationCensusQualification{
		findings: append([]AcquisitionFinding(nil), findings...),
		admitted: admitted,
	}, nil
}

// applyOperationQualification commits the already-qualified live result. It is
// idempotent: analyze may run more than once.
func (s *acquisitionState) applyOperationQualification() {
	qualification := s.operationQualification
	if qualification == nil {
		return
	}
	s.rememberOperationAdmissions(qualification.admitted)
	for _, finding := range qualification.findings {
		s.addFinding(finding)
	}
}

func (s *acquisitionState) reduceOperationCensusFindings() ([]AcquisitionFinding, []PrerequisiteKey, error) {
	ctx, cancel := s.operationCensusContext()
	defer cancel()
	input := s.operationCensusWitnessInput()
	input.Context = ctx
	findings, admitted, _, err := reduceOperationCensusWitnesses(input)
	return findings, admitted, err
}

func (s *acquisitionState) rederiveOperationCensusFindings() error {
	if !acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		return nil
	}
	findings, admitted, err := s.reduceOperationCensusFindings()
	if err != nil {
		return err
	}
	s.rememberOperationAdmissions(admitted)
	for _, finding := range findings {
		s.addFinding(finding)
	}
	return nil
}

// sortedOperationRequirementHashes is a deterministic display helper used by
// tests and diagnostics; it is not evidence.
func sortedOperationRequirementHashes(requirements []PrerequisiteRequirement) []string {
	var out []string
	for _, requirement := range requirements {
		if requirement.Kind == PrerequisiteRequirementOperation {
			out = append(out, CanonicalPrerequisiteRequirementHash(requirement))
		}
	}
	sort.Strings(out)
	return out
}
