package triage

// This file owns the pure projection of a verified pass-two census result onto
// the existing acquisition finding vocabulary. It never reads a stored
// verdict, a serialized admission or a tool status: only the independently
// rederived result and the exact pinned case can mint a blocker.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/rootedproof"
)

// RootedCensusProjection is the pure reducer output. Admissions exist only
// for an exact negative finding and are rederived on every replay.
type RootedCensusProjection struct {
	Findings   []AcquisitionFinding
	Admissions map[string]string
	// Typed private admissions consumed by EvaluatePrerequisites. They are
	// never serialized.
	AdmittedOperationKeys map[string]bool
	AdmittedLauncherKeys  map[string]string
	Refs                  []ReachabilityObservationRef
}

// AsAdmission returns the qualifier-owned in-memory admission consumed by the
// prerequisite evaluator. A nil projection yields nil.
func (p RootedCensusProjection) AsAdmission() *RootedCensusAdmission {
	if len(p.Findings) == 0 {
		return nil
	}
	return &RootedCensusAdmission{
		Findings:              append([]AcquisitionFinding(nil), p.Findings...),
		AdmittedOperationKeys: cloneBoolMap(p.AdmittedOperationKeys),
		AdmittedLauncherKeys:  cloneStringMap(p.AdmittedLauncherKeys),
	}
}

// RootedCensusAdmission is the non-serialized qualifier-owned result of the
// two-pass rooted census. It never comes from a saved finding or record.
type RootedCensusAdmission struct {
	Findings              []AcquisitionFinding
	AdmittedOperationKeys map[string]bool
	AdmittedLauncherKeys  map[string]string
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	if in == nil {
		return nil
	}
	out := make(map[string]bool, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

// ProjectRootedCensusFindings projects one verified census result. Both the
// pass-one build reference and the pass-two census reference must be full
// acquisition observations; a blocker without them is refused.
func ProjectRootedCensusFindings(pins RootedCasePins, request rootedproof.CensusRequest,
	result rootedproof.CensusResult, buildRef, censusRef ReachabilityObservationRef,
) (RootedCensusProjection, error) {
	var out RootedCensusProjection
	if result.Variant != pins.Variant || request.Variant != pins.Variant ||
		request.BuildRequestDigest != pins.RequestDigest ||
		request.PassOneObservation != pins.Request.Observation {
		return out, errors.New("rooted census projection: request/result variant or pass-one join does not match the pinned case")
	}
	if !buildRef.FullKey() || buildRef.Tool != RootedBuildAttestationTool ||
		buildRef.Owner != VerificationRoleAcquisition || buildRef.Status != string(ToolStatusOK) ||
		!isLowerHexDigest(buildRef.PayloadHash) || buildRef.PayloadHash != request.PassOneEnvelopeDigest ||
		buildRef.ObservationKey() != observationKeyFromRooted(pins.Request.Observation) {
		return out, errors.New("rooted census projection: pass-one reference is not the pinned successful build observation")
	}
	if !censusRef.FullKey() || censusRef.Tool != RootedCensusCertificateTool ||
		censusRef.Owner != VerificationRoleAcquisition || censusRef.Status != string(ToolStatusOK) ||
		!isLowerHexDigest(censusRef.PayloadHash) ||
		censusRef.ObservationKey() != observationKeyFromRooted(request.Observation) {
		return out, errors.New("rooted census projection: pass-two reference is not the exact successful census observation")
	}
	if result.Status == rootedproof.CensusAllDisabled && len(result.Sites) == 0 {
		return out, errors.New("rooted census projection: ALL_DISABLED requires inventoried launcher sites")
	}
	if result.Status == rootedproof.CensusCompleteEmpty && len(result.Sites) != 0 {
		return out, errors.New("rooted census projection: COMPLETE_EMPTY must not carry inventoried sites")
	}
	refs := []ReachabilityObservationRef{buildRef, censusRef}
	out.Refs = refs
	negative := result.Coverage.Closed && len(result.Residuals) == 0

	switch pins.Variant {
	case rootedproof.VariantLauncher:
		for _, key := range pins.Batch.ServicedKeys {
			prerequisiteKey, admittedKey := rootedCensusPrerequisiteKey(pins, key)
			if !admittedKey {
				return out, fmt.Errorf("rooted census projection: serviced launcher key has no exact prerequisite key")
			}
			if negative && (result.Status == rootedproof.CensusCompleteEmpty || result.Status == rootedproof.CensusAllDisabled) {
				finding := AcquisitionFinding{
					Kind: AcquisitionFindingCommonBlocker, Basis: AcquisitionBasisRootedLauncherCensus,
					Subject: prerequisiteKey.Subject, AffectedEntry: prerequisiteKey.AffectedEntry,
					AffectedEntryIndex: cloneIntPointer(prerequisiteKey.AffectedEntryIndex), Branch: prerequisiteKey.Branch,
					Qualified: true, ReleaseBound: true, Coverage: evidencetools.CompletenessComplete,
					Detail:          string(result.Status),
					ObservationRefs: append([]ReachabilityObservationRef(nil), refs...),
				}
				if out.Admissions == nil {
					out.Admissions = map[string]string{}
				}
				out.Admissions[hashCanonical(key)] = hashCanonical(finding)
				if out.AdmittedLauncherKeys == nil {
					out.AdmittedLauncherKeys = map[string]string{}
				}
				out.AdmittedLauncherKeys[prerequisiteKey.String()] = launcherBlockerFingerprint(finding)
				out.Findings = append(out.Findings, finding)
				continue
			}
			out.Findings = append(out.Findings, AcquisitionFinding{
				Kind:    AcquisitionFindingLauncherCensusUnresolved,
				Subject: prerequisiteKey.Subject, AffectedEntry: prerequisiteKey.AffectedEntry,
				AffectedEntryIndex: cloneIntPointer(prerequisiteKey.AffectedEntryIndex), Branch: prerequisiteKey.Branch,
				Detail:             string(result.Status),
				MissingMeasurement: rootedCensusMissingMeasurement(result),
				ObservationRefs:    append([]ReachabilityObservationRef(nil), refs...),
			})
		}
	case rootedproof.VariantOperation:
		requirements := make(map[string]PrerequisiteRequirement, len(pins.PlanInput.Requirements))
		for _, requirement := range pins.PlanInput.Requirements {
			requirements[CanonicalPrerequisiteRequirementHash(requirement)] = requirement
		}
		for _, operation := range pins.Batch.OperationRequirements {
			requirement, ok := requirements[operation.Hash]
			if !ok {
				return out, fmt.Errorf("rooted census projection: operation requirement %s is not in the pinned plan", operation.Hash)
			}
			subject := rootedCensusOperationSubject(result, operation.Selector)
			blocked := negative && result.Status == rootedproof.CensusNoInvocationRoute &&
				subject != nil && !subject.Invoked
			keys := operationRequirementKeys(pins.PlanInput, pins.Plan, requirement, operation.Selector)
			for _, key := range keys {
				if blocked {
					finding := AcquisitionFinding{
						Kind: AcquisitionFindingDefectOperationAbsent, Basis: AcquisitionBasisRootedNoInvocation,
						Subject: key.Subject, AffectedEntry: key.AffectedEntry,
						AffectedEntryIndex: key.AffectedEntryIndex, Branch: key.Branch,
						Qualified: true, ReleaseBound: true, Coverage: evidencetools.CompletenessComplete,
						Detail:          string(result.Status),
						ObservationRefs: append([]ReachabilityObservationRef(nil), refs...),
					}
					if out.Admissions == nil {
						out.Admissions = map[string]string{}
					}
					out.Admissions[key.String()] = hashCanonical(finding)
					if out.AdmittedOperationKeys == nil {
						out.AdmittedOperationKeys = map[string]bool{}
					}
					out.AdmittedOperationKeys[key.String()] = true
					out.Findings = append(out.Findings, finding)
					continue
				}
				out.Findings = append(out.Findings, AcquisitionFinding{
					Kind: AcquisitionFindingUnresolved, Subject: key.Subject,
					AffectedEntry: key.AffectedEntry, AffectedEntryIndex: key.AffectedEntryIndex,
					Branch: key.Branch, Detail: string(result.Status),
					MissingMeasurement: rootedCensusMissingMeasurement(result),
					ObservationRefs:    append([]ReachabilityObservationRef(nil), refs...),
				})
			}
		}
	default:
		return out, fmt.Errorf("rooted census projection: unsupported variant %q", pins.Variant)
	}
	return out, nil
}

func rootedCensusSupportRefs(refs []ReachabilityObservationRef) bool {
	if len(refs) != 2 {
		return false
	}
	valid := func(ref ReachabilityObservationRef, tool string) bool {
		return ref.FullKey() && ref.Owner == VerificationRoleAcquisition &&
			ref.Status == string(ToolStatusOK) && ref.Tool == tool &&
			strings.TrimSpace(ref.PayloadHash) != "" &&
			ref.SessionRole != "" && ref.Phase != ""
	}
	return (valid(refs[0], RootedBuildAttestationTool) && valid(refs[1], RootedCensusCertificateTool)) ||
		(valid(refs[1], RootedBuildAttestationTool) && valid(refs[0], RootedCensusCertificateTool))
}

func rootedCensusPrerequisiteKey(pins RootedCasePins, branch rootedproof.BranchKey) (PrerequisiteKey, bool) {
	for _, key := range pins.Plan.Keys {
		converted, err := rootedBranchKeys([]PrerequisiteKey{key})
		if err != nil || len(converted) != 1 || converted[0] != branch {
			continue
		}
		return key, true
	}
	return PrerequisiteKey{}, false
}

func rootedCensusOperationSubject(result rootedproof.CensusResult, selector goanalysis.OperationSymbol) *rootedproof.CensusSubjectResult {
	for i := range result.Subjects {
		subject := &result.Subjects[i]
		if subject.Operation == nil {
			continue
		}
		operation := subject.Operation
		if operation.Package == selector.Package && operation.Receiver == selector.Receiver &&
			operation.Pointer == selector.Pointer && operation.Member == selector.Member {
			return subject
		}
	}
	return nil
}

func rootedCensusMissingMeasurement(result rootedproof.CensusResult) string {
	if len(result.Residuals) > 0 {
		return string(result.Residuals[0].MissingMeasurement)
	}
	return "census"
}
