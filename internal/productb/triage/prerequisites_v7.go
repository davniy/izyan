package triage

// This file owns the one pure prerequisite evaluation shared by the bounded
// acquisition phase and the v7 answer builder. It consumes pinned record
// bindings and typed, admitted witnesses (reachability facts plus recorded
// acquisition findings) and returns ESTABLISHED, BLOCKED, UNKNOWN or
// CONFLICT for every exact proposition and scope. It never dispatches a
// probe, reads a file, calls a model or creates authority.

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
)

// PrerequisiteEvaluationStatus is the closed overall evaluation outcome.
type PrerequisiteEvaluationStatus string

const (
	// PrerequisiteEstablished means at least one complete eligible branch
	// establishes the positive proposition.
	PrerequisiteEstablished PrerequisiteEvaluationStatus = "ESTABLISHED"
	// PrerequisiteBlocked means every relevant branch is blocked and no
	// unknown relevant branch remains.
	PrerequisiteBlocked PrerequisiteEvaluationStatus = "BLOCKED"
	// PrerequisiteUnknown means at least one decisive obligation remains.
	PrerequisiteUnknown PrerequisiteEvaluationStatus = "UNKNOWN"
	// PrerequisiteConflict means admitted same-scope witnesses contradict
	// each other and no independent branch decides the question.
	PrerequisiteConflict PrerequisiteEvaluationStatus = "CONFLICT"
)

// PrerequisitePremiseStatus is the status of one exact premise key.
type PrerequisitePremiseStatus string

const (
	PrerequisitePremiseEstablished PrerequisitePremiseStatus = "ESTABLISHED"
	PrerequisitePremiseBlocked     PrerequisitePremiseStatus = "BLOCKED"
	PrerequisitePremiseUnknown     PrerequisitePremiseStatus = "UNKNOWN"
	PrerequisitePremiseConflict    PrerequisitePremiseStatus = "CONFLICT"
)

// PrerequisiteBranchStatus is the conjunction of a branch's premises.
type PrerequisiteBranchStatus string

const (
	PrerequisiteBranchEstablished PrerequisiteBranchStatus = "ESTABLISHED"
	PrerequisiteBranchBlocked     PrerequisiteBranchStatus = "BLOCKED"
	PrerequisiteBranchUnknown     PrerequisiteBranchStatus = "UNKNOWN"
	PrerequisiteBranchConflict    PrerequisiteBranchStatus = "CONFLICT"
)

// PrerequisiteObligation names one open measurement and why it matters.
type PrerequisiteObligation struct {
	Subject            string `json:"subject,omitempty"`
	AffectedEntry      string `json:"affected_entry,omitempty"`
	Kind               string `json:"kind,omitempty"`
	Premise            string `json:"premise,omitempty"`
	Branch             string `json:"branch,omitempty"`
	MissingMeasurement string `json:"missing_measurement"`
}

// PrerequisitePremiseEvaluation is one key's evaluated state and support.
type PrerequisitePremiseEvaluation struct {
	Key          PrerequisiteKey           `json:"key"`
	Status       PrerequisitePremiseStatus `json:"status"`
	Reason       string                    `json:"reason,omitempty"`
	Detail       string                    `json:"detail,omitempty"`
	EvidenceRefs []string                  `json:"evidence_refs,omitempty"`
	// LocatorOnly marks evidence that can locate an obligation but cannot
	// close a path or negative.
	LocatorOnly bool `json:"locator_only,omitempty"`
}

// PrerequisiteBranchEvaluation is one branch's conjunction state.
type PrerequisiteBranchEvaluation struct {
	ID       string                          `json:"id"`
	Status   PrerequisiteBranchStatus        `json:"status"`
	Premises []PrerequisitePremiseEvaluation `json:"premises,omitempty"`
	Reason   string                          `json:"reason,omitempty"`
}

// PrerequisiteEvaluation is the one code-owned derivation of the v7 answer.
// Scope and deployment coverage are applied by the caller; this value carries
// only the evidence-derived verdict and its support.
type PrerequisiteEvaluation struct {
	Status           PrerequisiteEvaluationStatus
	Exploitability   ExploitabilityVerdict
	EvidenceClass    TriageEvidenceClass
	Basis            TriageDecisionBasis
	Confidence       DecisionConfidenceLevel
	Reason           string
	ConfidenceReason string
	Limitations      []string
	EvidenceRefs     []string
	Assumptions      []TriageAssumption
	Obligations      []PrerequisiteObligation
	Missing          []string
	StopReason       string
	Premises         []PrerequisitePremiseEvaluation
	Branches         []PrerequisiteBranchEvaluation
	// UnknownRelevantBranches records branches the input could not
	// enumerate. While it is non-empty, a negative is never admitted.
	UnknownRelevantBranches []string
	InvalidBinding          string
}

// Justified reports whether the evaluation carries a binary answer.
func (e PrerequisiteEvaluation) Justified() bool {
	return e.Status == PrerequisiteEstablished || e.Status == PrerequisiteBlocked
}

// PremiseStatus returns one key's state (UNKNOWN when absent).
func (e PrerequisiteEvaluation) PremiseStatus(key PrerequisiteKey) PrerequisitePremiseStatus {
	for _, premise := range e.Premises {
		if premise.Key.String() == key.String() {
			return premise.Status
		}
	}
	return PrerequisitePremiseUnknown
}

// PrerequisiteInput is the complete evaluation surface. Facts and acquisition
// findings are already bound to the finding and snapshot by their producers;
// the evaluator rechecks the binding and refuses to pool evidence across
// subjects, records, targets, profiles or builds.
type PrerequisiteInput struct {
	FindingID          string
	SnapshotHash       string
	EffectiveBuildHash string
	MeasuredBuildHash  string
	AdvisoryDigest     string
	AffectedEntry      string
	Target             *TriageTarget
	Profile            *TriageProfile
	ReleaseScope       *ReleasePackageScope
	// ReleaseScopeComplete records an admitted complete release inventory.
	ReleaseScopeComplete bool
	Dependency           *DependencyApplicability
	AdvisorySymbols      []string
	AffectedSymbols      []AffectedSymbol
	Requirements         []PrerequisiteRequirement
	RequirementBinding   *PrerequisiteRequirementBinding
	// AdvisoryExtentIncomplete explicitly represents advisory/target extent
	// that structured input could not enumerate.
	AdvisoryExtentIncomplete bool
	Facts                    []ReachabilityFact
	Acquisition              *EvidenceAcquisition
	AdmittedOperationKeys    map[string]bool
	// RootedCensus is the qualifier-owned in-memory two-pass admission. It is
	// never serialized and never reconstructed from saved findings.
	RootedCensus *RootedCensusAdmission
	// ProofOverride is the admitted mandatory falsifier and its Task 1
	// binding. After scope checks it blocks exactly binding.Key with the
	// proof's evidence refs; it never blocks a sibling branch or contributes
	// a verdict directly.
	ProofOverride *ProofOverrideInput
	// LauncherSites is the historical in-memory launcher path. V4 launcher
	// admission is private to Acquisition: it is rebuilt by the qualifier
	// reducer and can never be supplied by an evaluator caller, a serialized
	// finding or a decision package.
	LauncherSites []PrerequisiteLauncherSite
}

func (in PrerequisiteInput) planInput() PrerequisitePlanInput {
	admitted := in.AdmittedOperationKeys
	if admitted == nil && in.Acquisition != nil {
		admitted = in.Acquisition.admittedOperationKeys
	}
	return PrerequisitePlanInput{
		FindingID: in.FindingID, SnapshotHash: in.SnapshotHash, EffectiveBuildHash: in.EffectiveBuildHash,
		MeasuredBuildHash: in.MeasuredBuildHash,
		AdvisoryDigest:    in.AdvisoryDigest, AffectedEntry: in.AffectedEntry,
		Target: in.Target, Profile: in.Profile, ReleaseScope: in.ReleaseScope,
		ReleaseScopeComplete: in.ReleaseScopeComplete, Dependency: in.Dependency,
		AdvisorySymbols: in.AdvisorySymbols, AffectedSymbols: in.AffectedSymbols,
		Requirements: in.Requirements, AdvisoryExtentIncomplete: in.AdvisoryExtentIncomplete,
		RequirementBinding:    in.RequirementBinding,
		Facts:                 in.Facts,
		Acquisition:           in.Acquisition,
		LauncherSites:         in.LauncherSites,
		AdmittedOperationKeys: admitted,
		RootedCensus:          in.RootedCensus,
		ProofOverride:         in.ProofOverride,
	}
}

// EvaluatePrerequisites derives the justified answer or the open obligations
// from typed, admitted witnesses. One independent established branch decides
// the positive even when another branch is unknown; a negative requires every
// relevant branch blocked and no unknown relevant branch.
func EvaluatePrerequisites(in PrerequisiteInput) PrerequisiteEvaluation {
	return evaluatePrerequisitesPlan(in.planInput())
}

type prerequisiteKeyState struct {
	key         PrerequisiteKey
	established bool
	blocked     bool
	conflict    bool
	unknown     bool
	locatorOnly bool
	refs        []string
	details     []string
	missing     []string
	reasons     []string
}

func (s *prerequisiteKeyState) addEstablished(refs []string, detail, reason string, locator bool) {
	s.established = true
	s.refs = append(s.refs, refs...)
	s.details = append(s.details, detail)
	s.reasons = append(s.reasons, reason)
	s.locatorOnly = s.locatorOnly || locator
}

func (s *prerequisiteKeyState) addBlocked(refs []string, detail, reason string) {
	s.blocked = true
	s.refs = append(s.refs, refs...)
	s.details = append(s.details, detail)
	s.reasons = append(s.reasons, reason)
}

func (s *prerequisiteKeyState) addUnknown(detail, missing string) {
	s.unknown = true
	if detail != "" {
		s.details = append(s.details, detail)
	}
	if missing != "" {
		s.missing = append(s.missing, missing)
	}
}

func (s *prerequisiteKeyState) status() PrerequisitePremiseStatus {
	if s.established && s.blocked {
		return PrerequisitePremiseConflict
	}
	if s.conflict {
		return PrerequisitePremiseConflict
	}
	if s.established {
		return PrerequisitePremiseEstablished
	}
	if s.blocked {
		return PrerequisitePremiseBlocked
	}
	return PrerequisitePremiseUnknown
}

func evaluatePrerequisitesPlan(in PrerequisitePlanInput) PrerequisiteEvaluation {
	scope := prerequisiteScopeFor(in)
	plan := BuildPrerequisitePlan(in)
	eval := PrerequisiteEvaluation{
		Status:                  PrerequisiteUnknown,
		UnknownRelevantBranches: append([]string(nil), plan.UnknownRelevant...),
	}
	states := map[string]*prerequisiteKeyState{}
	for _, key := range plan.Keys {
		states[key.String()] = &prerequisiteKeyState{key: key}
	}

	if reason := invalidPrerequisiteBinding(in, scope); reason != "" {
		eval.InvalidBinding = reason
		eval.Missing = []string{reason}
		eval.Obligations = []PrerequisiteObligation{{Kind: "INVALID_PROVENANCE", MissingMeasurement: reason}}
		eval.StopReason = "invalid evidence provenance"
		eval.Premises = premiseEvaluations(plan, states)
		eval.Branches = branchEvaluations(plan, states)
		return eval
	}

	for _, fact := range in.Facts {
		applyReachabilityFact(states, in, fact)
	}
	if in.Acquisition != nil {
		for _, finding := range in.Acquisition.Findings {
			if acquisitionSchemaIsV4(in.Acquisition.SchemaVersion) &&
				(finding.Kind == AcquisitionFindingClosedAbsence || finding.Kind == AcquisitionFindingPackageImportAbsent) {
				if !finding.Qualified || finding.Coverage != evidencetools.CompletenessComplete || finding.ClosedAbsenceScope == nil ||
					(finding.Kind == AcquisitionFindingPackageImportAbsent && (in.ReleaseScope == nil || finding.Branch == "")) ||
					!closedAbsenceMatchesScope(scope, *finding.ClosedAbsenceScope, finding.ReleaseBound, in.ReleaseScope) {
					continue
				}
			}
			applyAcquisitionFinding(states, *in.Acquisition, finding, in.AdmittedOperationKeys, in.Acquisition.admittedLauncherKeys)
		}
		if in.historicalPrerequisitePolicy() {
			for _, site := range in.LauncherSites {
				applyLauncherSite(states, site)
			}
		}
	}
	if in.RootedCensus != nil {
		for _, finding := range in.RootedCensus.Findings {
			applyRootedCensusFinding(states, finding, in.RootedCensus.AdmittedOperationKeys, in.RootedCensus.AdmittedLauncherKeys)
		}
	}
	// The admitted mandatory falsifier is a scope-checked reduction, not a
	// verdict: it blocks exactly the Task 1 binding key with its own
	// evidence refs. Sibling branches keep their independent state, and a
	// key that is not in this plan is never synthesized.
	applyMandatoryProofBlockedState(states, in, scope)

	eval.Premises = premiseEvaluations(plan, states)
	eval.Branches = branchEvaluations(plan, states)
	applyEntryRangeBlocker(&eval, in, scope)
	eval.EvidenceRefs = nil
	for _, premise := range eval.Premises {
		eval.EvidenceRefs = append(eval.EvidenceRefs, premise.EvidenceRefs...)
	}
	eval.EvidenceRefs = dedupeSortedStrings(eval.EvidenceRefs)
	for _, residual := range plan.Residual {
		if residual.Kind == "PACKAGE_IMPORT_OPEN" {
			if packageResidualBlocked(eval.Branches, residual) {
				continue
			}
		} else if residual.AffectedEntry != "" && entryBranchesMeasured(eval.Branches, residual.AffectedEntry) {
			continue
		}
		eval.Obligations = append(eval.Obligations, residual)
		eval.Missing = append(eval.Missing, residual.MissingMeasurement)
		eval.UnknownRelevantBranches = append(eval.UnknownRelevantBranches, firstNonEmpty(residual.AffectedEntry, residual.Kind))
	}
	eval.UnknownRelevantBranches = dedupeStrings(eval.UnknownRelevantBranches)

	if len(plan.Branches) == 0 {
		if len(eval.Obligations) != 0 {
			eval.StopReason = "no typed relevant branch is enumerated"
			return eval
		}
		eval.Missing = append(eval.Missing, "no exact relevant branch was enumerated; an empty set is not proof")
		eval.Obligations = append(eval.Obligations, PrerequisiteObligation{
			Kind: "NO_ENUMERATED_BRANCH", MissingMeasurement: "enumerate every relevant advisory/target branch before a negative",
		})
		eval.StopReason = "no typed relevant branch is enumerated"
		return eval
	}

	var established, blocked, unknown, conflicted []PrerequisiteBranchEvaluation
	for _, branch := range eval.Branches {
		switch branch.Status {
		case PrerequisiteBranchEstablished:
			established = append(established, branch)
		case PrerequisiteBranchBlocked:
			blocked = append(blocked, branch)
		case PrerequisiteBranchConflict:
			conflicted = append(conflicted, branch)
		default:
			unknown = append(unknown, branch)
		}
	}

	if len(established) > 0 {
		return establishedEvaluation(eval, in, established, blocked, unknown, conflicted)
	}
	if len(conflicted) > 0 {
		eval.Status = PrerequisiteConflict
		eval.Basis = TriageBasisContradictoryEvidence
		eval.Reason = "Recorded same-scope witnesses contain a concrete conflict and no independent branch decides the answer."
		eval.ConfidenceReason = "A credible positive and a blocked/negative witness disagree on the same exact proposition and scope."
		eval.Confidence = DecisionConfidenceLow
		eval.StopReason = "conflicting witnesses remain unresolved"
		for _, branch := range conflicted {
			eval.Missing = append(eval.Missing, "resolve the contradictory witnesses for "+branch.ID)
			eval.Obligations = append(eval.Obligations, PrerequisiteObligation{
				Subject: branch.ID, Kind: "CONFLICT", Branch: branch.ID,
				MissingMeasurement: "resolve the contradictory witnesses for " + branch.ID,
			})
		}
		eval.Missing = dedupeStrings(eval.Missing)
		return eval
	}
	if len(blocked) == len(plan.Branches) && len(eval.UnknownRelevantBranches) == 0 && len(unknown) == 0 {
		return blockedEvaluation(eval, in, blocked)
	}

	eval.Status = PrerequisiteUnknown
	eval.Basis = TriageBasisInsufficientEvidence
	eval.Reason = "The typed evidence does not establish either answer for the requested target."
	eval.Confidence = DecisionConfidenceLow
	eval.ConfidenceReason = "At least one exact prerequisite remains unmeasured or inconclusive."
	for _, branch := range unknown {
		if !in.historicalPrerequisitePolicy() {
			for _, premise := range branch.Premises {
				if premise.Status != PrerequisitePremiseUnknown {
					continue
				}
				key := premise.Key
				missing := firstNonEmpty(premise.Detail, "measure "+string(key.Premise)+" for "+key.Subject+" under the pinned scope")
				eval.Missing = append(eval.Missing, missing)
				eval.Obligations = append(eval.Obligations, PrerequisiteObligation{
					Subject: key.Subject, AffectedEntry: key.AffectedEntry, Kind: "OPEN_PREMISE",
					Premise: string(key.Premise), Branch: key.Branch, MissingMeasurement: missing,
				})
			}
			continue
		}
		missing := "a same-scope measurement for " + branch.ID
		for _, premise := range branch.Premises {
			if premise.Status == PrerequisitePremiseUnknown && len(premise.Detail) > 0 {
				missing = premise.Detail
				break
			}
		}
		eval.Missing = append(eval.Missing, missing)
		eval.Obligations = append(eval.Obligations, PrerequisiteObligation{
			Subject: branch.ID, Kind: "OPEN_PREMISE", Branch: branch.ID, MissingMeasurement: missing,
		})
	}
	if len(eval.Missing) == 0 {
		missing := "a read-only probe that can distinguish the two answers for this target"
		eval.Missing = []string{missing}
		eval.Obligations = append(eval.Obligations, PrerequisiteObligation{Kind: "NO_DISCRIMINATOR", MissingMeasurement: missing})
	}
	eval.Missing = dedupeStrings(eval.Missing)
	eval.StopReason = "no admitted branch justifies an answer"
	return eval
}

// applyMandatoryProofBlockedState is the one reduction an admitted mandatory
// falsifier performs in the V7 prerequisite evaluation. It runs after the
// normal scope checks, blocks exactly the Task 1 binding key with the proof's
// evidence refs, and refuses every partial or foreign combination: a missing
// key, a different condition, snapshot, build, target, profile or affected
// entry never reduces anything. Every other premise and sibling branch keeps
// its independently measured state.
func applyMandatoryProofBlockedState(states map[string]*prerequisiteKeyState, in PrerequisitePlanInput, scope PrerequisiteScope) bool {
	override := in.ProofOverride
	if override == nil || override.Binding == nil {
		return false
	}
	proof := override.Proof
	binding := *override.Binding
	if proof.Status != FalsifierVerified ||
		proof.Basis != BasisCheckerVerified ||
		!proof.Mandatory ||
		proof.Kind != FalsifierLocusFunctionAbsent ||
		strings.TrimSpace(proof.ID) == "" ||
		(proof.ProposalID != "" && proof.ProposalID != proof.ID) ||
		strings.TrimSpace(proof.ConditionID) == "" ||
		proof.ConditionID != binding.ConditionID {
		return false
	}
	if !binding.Key.Valid() {
		return false
	}
	// Historical acquisition policy omits the measured build from the
	// plan scope. The Task 1 binding still names it, so compare against the
	// input's pinned measured identity in that case rather than relaxing the
	// check.
	measuredBuild := scope.MeasuredBuildHash
	if strings.TrimSpace(measuredBuild) == "" {
		measuredBuild = in.MeasuredBuildHash
	}
	if binding.Scope.FindingID != scope.FindingID ||
		binding.Scope.SnapshotHash != scope.SnapshotHash ||
		binding.Scope.AdvisoryDigest != scope.AdvisoryDigest ||
		// The binding names the original affected[] selector; the plan
		// scope may carry the dependency-binder's range locator for the
		// same selector. The exact key equality below still pins the index,
		// branch and subject.
		affectedSelector(binding.Scope.AffectedEntry) != affectedSelector(scope.AffectedEntry) ||
		binding.Scope.TargetIdentity != scope.TargetIdentity ||
		binding.Scope.ProfileDigest != scope.ProfileDigest ||
		binding.Scope.MeasuredBuildHash != measuredBuild ||
		binding.Scope.EffectiveBuildHash != scope.EffectiveBuildHash ||
		binding.Scope.RequirementBindingHash != scope.RequirementBindingHash {
		return false
	}
	if proof.Coverage.SnapshotHash != scope.SnapshotHash ||
		proof.Coverage.BuildContextHash != binding.Scope.MeasuredBuildHash {
		return false
	}
	if strings.TrimSpace(binding.Locus.Package) == "" || strings.TrimSpace(binding.Locus.Symbol) == "" ||
		binding.Locus.Package+"."+binding.Locus.Symbol != binding.Key.Subject {
		return false
	}
	coversLocus := false
	for _, subject := range proof.Coverage.ExpectedSubjects {
		if subject.Package == binding.Locus.Package && subject.Symbol == binding.Locus.Symbol {
			coversLocus = true
			break
		}
	}
	if !coversLocus {
		return false
	}
	state, ok := states[binding.Key.String()]
	if !ok {
		return false
	}
	state.addBlocked(append([]string(nil), proof.EvidenceRefs...),
		firstNonEmpty(proof.Reason, "the deterministic checker established the mandatory locus is unreachable"),
		"the admitted mandatory falsifier blocks the exact bound premise")
	return true
}

func packageResidualBlocked(branches []PrerequisiteBranchEvaluation, residual PrerequisiteObligation) bool {
	for _, branch := range branches {
		if branch.ID == residual.Branch && len(branch.Premises) != 0 &&
			branch.Premises[0].Key.AffectedEntry == residual.AffectedEntry && branch.Status == PrerequisiteBranchBlocked {
			return true
		}
	}
	return false
}

func entryBranchesMeasured(branches []PrerequisiteBranchEvaluation, entry string) bool {
	found, allBlocked := false, true
	for _, branch := range branches {
		if len(branch.Premises) == 0 || branch.Premises[0].Key.AffectedEntry != entry {
			continue
		}
		found = true
		if branch.Status == PrerequisiteBranchEstablished {
			return true
		}
		allBlocked = allBlocked && branch.Status == PrerequisiteBranchBlocked
	}
	return found && allBlocked
}

func applyEntryRangeBlocker(eval *PrerequisiteEvaluation, in PrerequisitePlanInput, scope PrerequisiteScope) {
	binding, dep := in.RequirementBinding, in.Dependency
	if binding == nil || in.historicalPrerequisitePolicy() || dep == nil ||
		dep.AdvisoryDigest != scope.AdvisoryDigest || scope.AdvisoryDigest == "" ||
		dep.SnapshotHash != scope.SnapshotHash || scope.SnapshotHash == "" ||
		dep.VersionBasis != DependencyBasisResolvedBuild || dep.BuildHash == "" || dep.BuildHash != scope.MeasuredBuildHash {
		return
	}
	for _, entry := range binding.Entries {
		if !dependencyDischargesEntry(dep, entry.AffectedEntry, entry.Module) {
			continue
		}
		for i := range eval.Branches {
			branch := &eval.Branches[i]
			key := branch.Premises[0].Key
			if key.AffectedEntry != entry.AffectedEntry || key.AffectedEntryIndex == nil || *key.AffectedEntryIndex != entry.EntryIndex {
				continue
			}
			key.Premise, key.Subject = PrerequisitePremiseEntryApplicability, entry.Module
			blocker := PrerequisitePremiseEvaluation{Key: key, Status: PrerequisitePremiseBlocked,
				Reason: "the exact affected module coordinate is out of range", Detail: dep.Reason, EvidenceRefs: dep.EvidenceRefs}
			if branch.Premises[0].Key.String() == key.String() {
				branch.Premises[0] = blocker
				for j := range eval.Premises {
					if eval.Premises[j].Key.String() == key.String() {
						eval.Premises[j] = blocker
						break
					}
				}
			} else {
				branch.Premises = append(branch.Premises, blocker)
				eval.Premises = append(eval.Premises, blocker)
			}
			branch.Status, branch.Reason = PrerequisiteBranchBlocked, blocker.Reason
		}
	}
}

func invalidPrerequisiteBinding(in PrerequisitePlanInput, scope PrerequisiteScope) string {
	if binding := in.RequirementBinding; binding != nil && !in.historicalPrerequisitePolicy() {
		if binding.FindingID != scope.FindingID || binding.SnapshotHash != scope.SnapshotHash ||
			binding.PrimaryAdvisoryDigest != scope.AdvisoryDigest || binding.RequestedTargetHash != scope.TargetIdentity ||
			binding.ProfileDigest != scope.ProfileDigest {
			return "the requirement inventory is not bound to the pinned prerequisite scope"
		}
		if in.AdvisoryDigest != "" && !binding.PrimaryAdvisoryAbsent && in.AdvisoryDigest != binding.PrimaryAdvisoryDigest {
			return "the requirement inventory is not bound to the pinned prerequisite scope"
		}
	}
	if in.Acquisition != nil {
		acq := *in.Acquisition
		if strings.TrimSpace(acq.FindingID) != "" && strings.TrimSpace(scope.FindingID) != "" && acq.FindingID != scope.FindingID {
			return "the acquisition record is bound to a different finding"
		}
		if strings.TrimSpace(acq.SnapshotHash) != "" && strings.TrimSpace(scope.SnapshotHash) != "" && acq.SnapshotHash != scope.SnapshotHash {
			return "the acquisition record is bound to a different snapshot"
		}
		if acquisitionSchemaUsesPrerequisiteWriter(acq.SchemaVersion) {
			if acq.AcquisitionOwner != VerificationRoleAcquisition {
				return "the acquisition record does not carry the acquisition owner"
			}
			if strings.TrimSpace(acq.AcquisitionSessionID) == "" {
				return "the acquisition record does not carry its session"
			}
		}
		if acquisitionSchemaIsV4(acq.SchemaVersion) {
			// A missing binding is not a wildcard. v4 requires the exact
			// scope and requirement set the planner is evaluating.
			if strings.TrimSpace(acq.RunID) == "" {
				return "the v4 acquisition record does not carry its run"
			}
			if acq.Scope == nil || hashCanonical(*acq.Scope) != hashCanonical(scope) {
				return "the v4 acquisition record is bound to a different scope"
			}
			if acq.AdvisoryDigest != scope.AdvisoryDigest {
				return "the v4 acquisition record does not carry the pinned advisory digest"
			}
			if acq.AdvisoryEntry != scope.AffectedEntry {
				return "the v4 acquisition record does not carry the pinned affected entry"
			}
			if acq.RequirementSetHash != CanonicalPrerequisiteRequirementsHash(in.boundRequirements()) {
				return "the v4 acquisition record is bound to a different requirement set"
			}
			profileDigest := ""
			if acq.RequestedProfileIdentity != nil {
				profileDigest = profileDigestOf(acq.RequestedProfileIdentity)
			}
			if profileDigest != scope.ProfileDigest {
				return "the v4 acquisition record does not carry the pinned profile"
			}
			targetIdentity := ""
			if acq.RequestedTarget != nil {
				targetIdentity = hashCanonical(*acq.RequestedTarget)
			}
			if targetIdentity != scope.TargetIdentity {
				return "the v4 acquisition record does not carry the pinned target"
			}
			if acq.EffectiveBuildHash != scope.EffectiveBuildHash {
				return "the v4 acquisition record does not carry the pinned effective build"
			}
		}
		if acq.AdvisoryDigest != "" && scope.AdvisoryDigest != "" && acq.AdvisoryDigest != scope.AdvisoryDigest {
			return "the acquisition record is bound to a different advisory digest"
		}
		if acq.AdvisoryEntry != "" && scope.AffectedEntry != "" && acq.AdvisoryEntry != scope.AffectedEntry {
			return "the acquisition record is bound to a different affected entry"
		}
		if acq.RequestedProfileIdentity != nil && scope.ProfileDigest != "" &&
			profileDigestOf(acq.RequestedProfileIdentity) != scope.ProfileDigest {
			return "the acquisition record is bound to a different profile"
		}
		if acq.RequestedTarget != nil && scope.TargetIdentity != "" && hashCanonical(*acq.RequestedTarget) != scope.TargetIdentity {
			return "the acquisition record is bound to a different target"
		}
		if acq.EffectiveBuildHash != "" && scope.EffectiveBuildHash != "" && acq.EffectiveBuildHash != scope.EffectiveBuildHash {
			return "the acquisition record is bound to a different effective build"
		}
	}
	// Facts from another finding/snapshot/record/profile are ignored by
	// applyReachabilityFact. They must not defeat same-scope evidence that
	// legitimately decides the question.
	return ""
}

func applyReachabilityFact(states map[string]*prerequisiteKeyState, in PrerequisitePlanInput, fact ReachabilityFact) {
	scope := prerequisiteScopeFor(in)
	observedScope := reachabilityFactScope(fact)
	if !reachabilityScopeCompatible(scope, observedScope) {
		return
	}
	if !in.historicalPrerequisitePolicy() && fact.Kind != ReachabilityFactEntryModuleExcluded {
		var owner string
		for _, state := range states {
			if (state.key.Premise != PrerequisitePremiseReachability && state.key.Premise != PrerequisitePremiseReleaseClosure) ||
				!subjectMatchesFact(state.key, fact) || state.key.AffectedEntry == "" {
				continue
			}
			if owner != "" && owner != state.key.AffectedEntry {
				return // This subject-only fact does not distinguish original entries.
			}
			owner = state.key.AffectedEntry
		}
	}
	for _, state := range states {
		if fact.Kind != ReachabilityFactEntryModuleExcluded && !subjectMatchesFact(state.key, fact) {
			continue
		}
		switch fact.Kind {
		case ReachabilityFactStaticPathObserved:
			if state.key.Premise != PrerequisitePremiseReachability || !fact.Qualified {
				continue
			}
			switch fact.PathKind {
			case ReachabilityPathResolvedEntrypoint, ReachabilityPathProductStaticSite:
				state.addEstablished(reachabilityFactEvidenceRefs(fact), fact.Reason, "an admitted static source path reaches the exact subject", fact.PathKind == ReachabilityPathProductStaticSite)
			}
		case ReachabilityFactStaticPathAbsent:
			if state.key.Premise != PrerequisitePremiseReachability || !fact.Qualified || fact.Coverage != evidencetools.CompletenessComplete {
				continue
			}
			if !in.historicalPrerequisitePolicy() && !closedAbsenceMatchesScope(scope, observedScope, fact.ReleaseBound, in.ReleaseScope) {
				continue
			}
			if in.historicalPrerequisitePolicy() && in.ReleaseScope != nil {
				if !fact.ReleaseBound || fact.ReleaseScopeHash != hashCanonical(*in.ReleaseScope) || fact.EffectiveBuildHash == "" {
					continue
				}
			}
			state.addBlocked(reachabilityFactEvidenceRefs(fact), fact.Reason, "a complete closed static caller graph covers the exact subject")
		case ReachabilityFactPrerequisiteAbsent:
			if state.key.Premise != PrerequisitePremiseReleaseClosure || !fact.Qualified {
				continue
			}
			if !in.historicalPrerequisitePolicy() && (in.ReleaseScope == nil || !closedAbsenceMatchesScope(scope, observedScope, fact.ReleaseBound, in.ReleaseScope)) {
				continue
			}
			state.addBlocked(reachabilityFactEvidenceRefs(fact), fact.Reason, "the exact package is absent from the replay-admitted release closure")
		case ReachabilityFactEntryModuleExcluded:
			if !fact.Qualified || fact.AffectedEntry == "" || fact.AffectedEntryIndex == nil {
				continue
			}
			if state.key.AffectedEntry != fact.AffectedEntry || !sameAffectedIndex(state.key.AffectedEntryIndex, fact.AffectedEntryIndex) {
				continue
			}
			if !slices.Contains(fact.CoveredBranches, state.key.Branch) {
				continue
			}
			state.addBlocked(reachabilityFactEvidenceRefs(fact), fact.Reason, "the exact affected module is absent from the selected release closure and owns no package in it")
		case ReachabilityFactUnresolved:
			state.addUnknown(fact.Reason, firstNonEmpty(fact.NextMeasurement, fact.Reason))
			if fact.Conflict {
				state.conflict = true
			}
		}
	}
}

func reachabilityFactScope(fact ReachabilityFact) PrerequisiteScope {
	return PrerequisiteScope{FindingID: fact.FindingID, SnapshotHash: fact.SnapshotHash,
		AdvisoryDigest: fact.AdvisoryDigest, ProfileDigest: fact.ProfileDigest,
		EffectiveBuildHash: fact.BuildContextHash, MeasuredBuildHash: fact.EffectiveBuildHash, ReleaseScopeHash: fact.ReleaseScopeHash}
}

func reachabilityScopeCompatible(want, measured PrerequisiteScope) bool {
	compatible := func(a, b string) bool { return a == "" || b == "" || a == b }
	return compatible(want.FindingID, measured.FindingID) && compatible(want.SnapshotHash, measured.SnapshotHash) &&
		compatible(want.EffectiveBuildHash, measured.EffectiveBuildHash) && compatible(want.AdvisoryDigest, measured.AdvisoryDigest) &&
		compatible(want.ProfileDigest, measured.ProfileDigest) && compatible(want.MeasuredBuildHash, measured.MeasuredBuildHash)
}

func closedAbsenceMatchesScope(want, measured PrerequisiteScope, releaseBound bool, release *ReleasePackageScope) bool {
	return reachabilityScopeCompatible(want, measured) &&
		(want.EffectiveBuildHash == "" || measured.EffectiveBuildHash == want.EffectiveBuildHash) &&
		(want.SnapshotHash == "" || measured.SnapshotHash == want.SnapshotHash) &&
		(want.ProfileDigest == "" || measured.ProfileDigest == want.ProfileDigest) &&
		(want.MeasuredBuildHash == "" || measured.MeasuredBuildHash == want.MeasuredBuildHash) &&
		(release == nil || releaseBound && measured.ReleaseScopeHash == hashCanonical(*release) && measured.MeasuredBuildHash != "")
}

func subjectMatchesFact(key PrerequisiteKey, fact ReachabilityFact) bool {
	if key.Subject == fact.Subject {
		return true
	}
	if key.Premise == PrerequisitePremiseReleaseClosure {
		subject := strings.TrimSpace(fact.Subject)
		if subject == "" {
			subject = strings.TrimSpace(fact.Package)
		}
		return subject != "" && subject == strings.TrimSpace(key.Subject)
	}
	if key.Premise == PrerequisitePremiseReachability && fact.Package != "" && fact.Symbol != "" {
		return key.Subject == fact.Package+"."+fact.Symbol
	}
	return false
}

func applyRootedCensusFinding(states map[string]*prerequisiteKeyState, finding AcquisitionFinding,
	admittedOperationKeys map[string]bool, admittedLauncherKeys map[string]string) {
	refs := prerequisiteFindingRefs(finding)
	for _, state := range states {
		if !subjectMatchesFinding(state.key, finding) {
			continue
		}
		switch finding.Kind {
		case AcquisitionFindingDefectOperationAbsent:
			if state.key.Premise != PrerequisitePremiseOperation || !finding.Qualified ||
				finding.Coverage != evidencetools.CompletenessComplete ||
				finding.AffectedEntryIndex == nil || len(finding.ObservationRefs) != 2 ||
				!admittedOperationKeys[state.key.String()] {
				continue
			}
			state.addBlocked(refs, finding.Detail,
				"the exact rooted operation census found no invocation of this key")
		case AcquisitionFindingCommonBlocker:
			if state.key.Premise != PrerequisitePremiseLauncherCensus || !finding.Qualified ||
				finding.Coverage != evidencetools.CompletenessComplete ||
				finding.AffectedEntryIndex == nil || finding.Branch == "" ||
				len(finding.ObservationRefs) != 2 || !rootedCensusSupportRefs(finding.ObservationRefs) {
				continue
			}
			fingerprint, admitted := admittedLauncherKeys[state.key.String()]
			if !admitted || fingerprint == "" || launcherBlockerFingerprint(finding) != fingerprint {
				continue
			}
			state.addBlocked(refs, finding.Detail,
				"the exact rooted launcher census found no enabled launcher route")
		case AcquisitionFindingLauncherCensusUnresolved:
			if state.key.Premise == PrerequisitePremiseLauncherCensus && !finding.Qualified && finding.Basis == "" {
				state.addUnknown(finding.Detail, firstNonEmpty(finding.MissingMeasurement, finding.Detail))
			}
		case AcquisitionFindingUnresolved:
			state.addUnknown(finding.Detail, firstNonEmpty(finding.MissingMeasurement, finding.Detail))
		}
	}
}

func applyAcquisitionFinding(states map[string]*prerequisiteKeyState, acq EvidenceAcquisition, finding AcquisitionFinding,
	admittedOperationKeys map[string]bool, admittedLauncherKeys map[string]string) {
	if finding.Kind == AcquisitionFindingEntryModuleExcluded {
		if acq.EntryModulePolicy != EntryModuleExclusionPolicyVersion || !finding.Qualified ||
			finding.AffectedEntry == "" || finding.AffectedEntryIndex == nil || len(finding.CoveredBranches) == 0 {
			return
		}
		refs := prerequisiteFindingRefs(finding)
		for _, state := range states {
			if state.key.AffectedEntry != finding.AffectedEntry ||
				!sameAffectedIndex(state.key.AffectedEntryIndex, finding.AffectedEntryIndex) ||
				!slices.Contains(finding.CoveredBranches, state.key.Branch) {
				continue
			}
			state.addBlocked(refs, finding.Detail, "the exact affected module is absent from the selected release closure and owns no package in it")
		}
		return
	}
	if acquisitionSchemaIsV4(acq.SchemaVersion) {
		// The legacy finding kinds cannot carry a qualified transition or
		// exhaustive census certificate. They remain replayable in v1–v3.
		switch finding.Kind {
		case AcquisitionFindingExactOperationPresent,
			AcquisitionFindingHTTPEntrypointExposed, AcquisitionFindingHTTPEntrypointGated:
			return
		case AcquisitionFindingDefectOperationAbsent:
			if finding.Basis != AcquisitionBasisRootedNoInvocation {
				return
			}
		case AcquisitionFindingProductServerRole:
			if finding.Branch == "" {
				return
			}
		case AcquisitionFindingCommonBlocker:
			if finding.Basis != AcquisitionBasisRootedLauncherCensus {
				return
			}
		case AcquisitionFindingLauncherCensusUnresolved:
			if finding.Basis != "" {
				return
			}
		}
	}
	refs := prerequisiteFindingRefs(finding)
	for _, state := range states {
		key := state.key
		if !acquisitionSchemaIsV4(acq.SchemaVersion) && finding.AffectedEntry == "" && finding.AffectedEntryIndex == nil {
			key.AffectedEntry, key.AffectedEntryIndex = "", nil
		}
		if !subjectMatchesFinding(key, finding) {
			continue
		}
		switch finding.Kind {
		case AcquisitionFindingExactPath:
			if state.key.Premise == PrerequisitePremiseReachability && finding.Qualified {
				state.addEstablished(refs, finding.Detail, "an admitted exact product path reaches the subject", false)
			}
		case AcquisitionFindingClosedAbsence:
			if state.key.Premise == PrerequisitePremiseReachability && finding.Qualified {
				state.addBlocked(refs, finding.Detail, "a complete closed static caller graph covers the subject")
			}
		case AcquisitionFindingPackageImportAbsent:
			if acquisitionSchemaIsV4(acq.SchemaVersion) && state.key.Premise == PrerequisitePremiseReleaseClosure {
				state.addBlocked(refs, finding.Detail, "the exact package is absent from the replay-admitted release closure")
			}
		case AcquisitionFindingProductModuleUse:
			if state.key.Premise == PrerequisitePremiseProductUse && finding.Qualified {
				state.addEstablished(refs, finding.Detail, "product source uses the affected module", true)
			}
		case AcquisitionFindingProductServerRole:
			if state.key.Premise == PrerequisitePremiseServerRole && finding.Qualified {
				state.addEstablished(refs, finding.Detail, "product source calls the affected server entrypoint", true)
			}
		case AcquisitionFindingExactOperationPresent:
			if state.key.Premise == PrerequisitePremiseOperation && finding.Qualified {
				state.addEstablished(refs, finding.Detail, "the pinned dependency executes the advisory operation", false)
			}
		case AcquisitionFindingDefectOperationAbsent:
			if acquisitionSchemaIsV4(acq.SchemaVersion) {
				// v4 operation absence requires the qualifier-owned exact-key
				// admission and a complete rooted census. A serialized basis
				// or matching record fields are never sufficient.
				if !admittedOperationKeys[state.key.String()] || state.key.Branch == "" {
					continue
				}
				if !finding.Qualified || finding.Coverage != evidencetools.CompletenessComplete ||
					finding.AffectedEntryIndex == nil || len(finding.ObservationRefs) < 2 {
					continue
				}
			}
			if state.key.Premise == PrerequisitePremiseOperation && finding.Qualified {
				state.addBlocked(refs, finding.Detail, "the pinned dependency does not execute the advisory operation in this profile")
			}
		case AcquisitionFindingHTTPEntrypointExposed:
			if state.key.Premise == PrerequisitePremiseLauncherCensus && finding.Qualified {
				state.addEstablished(refs, finding.Detail, "a complete launcher census contains an exposed server launch", false)
			}
		case AcquisitionFindingHTTPEntrypointGated:
			if state.key.Premise == PrerequisitePremiseLauncherCensus && finding.Qualified &&
				finding.Coverage == evidencetools.CompletenessComplete {
				state.addBlocked(refs, finding.Detail, "a complete launcher census found every relevant launch behind a disabling default guard")
			}
		case AcquisitionFindingConfigurationGuard:
			if state.key.Premise == PrerequisitePremiseConfiguration && finding.Qualified {
				state.addEstablished(refs, finding.Detail, "guard/default/override evidence covers the configuration path", false)
			}
		case AcquisitionFindingCommonBlocker:
			if !acquisitionSchemaIsV4(acq.SchemaVersion) || state.key.Premise != PrerequisitePremiseLauncherCensus {
				continue
			}
			fingerprint, admitted := admittedLauncherKeys[state.key.String()]
			if !admitted || fingerprint == "" ||
				finding.Basis != AcquisitionBasisRootedLauncherCensus || !finding.Qualified ||
				finding.Coverage != evidencetools.CompletenessComplete || finding.AffectedEntryIndex == nil ||
				strings.TrimSpace(finding.Branch) == "" || len(finding.ObservationRefs) != 2 ||
				!launcherBlockerSupportRefs(finding.ObservationRefs) ||
				launcherBlockerFingerprint(finding) != fingerprint {
				// A serialized basis, matching subject or repeated shape is
				// never admission. Only the reducer-minted exact-key
				// fingerprint and its paired acquisition witnesses qualify.
				continue
			}
			state.addBlocked(refs, finding.Detail,
				"the independently rederived launcher census is complete and closed with no enabled route")
		case AcquisitionFindingLauncherCensusUnresolved:
			if state.key.Premise != PrerequisitePremiseLauncherCensus || finding.Qualified || finding.Basis != "" {
				continue
			}
			state.addUnknown(finding.Detail, firstNonEmpty(finding.MissingMeasurement, finding.Detail))
		case AcquisitionFindingUnresolved:
			state.addUnknown(finding.Detail, firstNonEmpty(finding.MissingMeasurement, finding.Detail))
		}
	}
}

func subjectMatchesFinding(key PrerequisiteKey, finding AcquisitionFinding) bool {
	return key.Subject != "" && key.Subject == finding.Subject &&
		(finding.Branch == "" || key.Branch == finding.Branch) &&
		affectedSelector(key.AffectedEntry) == affectedSelector(finding.AffectedEntry) &&
		sameAffectedIndex(key.AffectedEntryIndex, finding.AffectedEntryIndex)
}

func applyLauncherSite(states map[string]*prerequisiteKeyState, site PrerequisiteLauncherSite) {
	for _, state := range states {
		if state.key.Premise != PrerequisitePremiseLauncherCensus {
			continue
		}
		if state.key.Subject != site.Subject && site.Subject != "" && !strings.HasSuffix(state.key.Subject, site.Subject) {
			continue
		}
		status := launcherPathStatus(site.Node(), 0)
		switch status {
		case PrerequisitePremiseEstablished:
			state.addEstablished(nil, "a launcher path reaches an unguarded product entrypoint", "the launcher census contains an exposed path", false)
		case PrerequisitePremiseBlocked:
			state.addBlocked(nil, "every launcher path is blocked by a disabling default guard", "the complete launcher census is gated")
		}
	}
}

func launcherPathStatus(node PrerequisiteCallerSite, depth int) PrerequisitePremiseStatus {
	if depth > 4 {
		return PrerequisitePremiseUnknown
	}
	switch node.Guard {
	case "GATED", "DEAD":
		return PrerequisitePremiseBlocked
	}
	if !node.CallersKnown {
		return PrerequisitePremiseUnknown
	}
	if len(node.Callers) == 0 {
		if node.Guard == "UNGATED" {
			return PrerequisitePremiseEstablished
		}
		return PrerequisitePremiseUnknown
	}
	seenBlocked := false
	for _, caller := range node.Callers {
		switch launcherPathStatus(caller, depth+1) {
		case PrerequisitePremiseEstablished:
			return PrerequisitePremiseEstablished
		case PrerequisitePremiseUnknown, PrerequisitePremiseConflict:
			return PrerequisitePremiseUnknown
		case PrerequisitePremiseBlocked:
			seenBlocked = true
		}
	}
	if seenBlocked {
		return PrerequisitePremiseBlocked
	}
	return PrerequisitePremiseUnknown
}

func premiseEvaluations(plan PrerequisitePlan, states map[string]*prerequisiteKeyState) []PrerequisitePremiseEvaluation {
	out := make([]PrerequisitePremiseEvaluation, 0, len(plan.Keys))
	for _, key := range plan.Keys {
		state := states[key.String()]
		if state == nil {
			out = append(out, PrerequisitePremiseEvaluation{Key: key, Status: PrerequisitePremiseUnknown})
			continue
		}
		premise := PrerequisitePremiseEvaluation{
			Key: key, Status: state.status(), EvidenceRefs: dedupeSortedStrings(state.refs),
			Detail: firstNonEmpty(state.details...), LocatorOnly: state.locatorOnly,
		}
		premise.Reason = firstNonEmpty(state.reasons...)
		if premise.Status == PrerequisitePremiseUnknown {
			if missing := firstNonEmpty(state.missing...); missing != "" {
				premise.Detail = missing
			} else if premise.Detail == "" {
				premise.Detail = "no same-scope witness has been admitted for this premise"
			}
		}
		out = append(out, premise)
	}
	return out
}

func branchEvaluations(plan PrerequisitePlan, states map[string]*prerequisiteKeyState) []PrerequisiteBranchEvaluation {
	var out []PrerequisiteBranchEvaluation
	for _, branch := range plan.Branches {
		evaluated := PrerequisiteBranchEvaluation{ID: branch.ID}
		established, blocked, unknown, conflict := 0, 0, 0, 0
		for _, key := range branch.Keys {
			state := states[key.String()]
			status := PrerequisitePremiseUnknown
			if state != nil {
				status = state.status()
			}
			premise := PrerequisitePremiseEvaluation{
				Key: key, Status: status,
				Detail: firstNonEmpty(state.details...),
			}
			if state != nil {
				premise.EvidenceRefs = dedupeSortedStrings(state.refs)
				premise.Reason = firstNonEmpty(state.reasons...)
				premise.LocatorOnly = state.locatorOnly
			}
			evaluated.Premises = append(evaluated.Premises, premise)
			switch status {
			case PrerequisitePremiseEstablished:
				established++
			case PrerequisitePremiseBlocked:
				blocked++
			case PrerequisitePremiseConflict:
				conflict++
			default:
				unknown++
			}
		}
		switch {
		case conflict > 0:
			evaluated.Status = PrerequisiteBranchConflict
			evaluated.Reason = "at least one mandatory premise is contradicted at the same scope"
		case blocked > 0:
			evaluated.Status = PrerequisiteBranchBlocked
			evaluated.Reason = "a mandatory premise is blocked under the same scope"
		case established == len(branch.Keys) && len(branch.Keys) > 0:
			evaluated.Status = PrerequisiteBranchEstablished
			evaluated.Reason = "every mandatory premise is established"
		default:
			evaluated.Status = PrerequisiteBranchUnknown
			evaluated.Reason = "at least one mandatory premise is unknown"
		}
		out = append(out, evaluated)
	}
	return out
}

func establishedEvaluation(eval PrerequisiteEvaluation, in PrerequisitePlanInput, established, blocked, unknown, conflicted []PrerequisiteBranchEvaluation) PrerequisiteEvaluation {
	eval.Status = PrerequisiteEstablished
	eval.Exploitability = ExploitabilityExploitable
	eval.EvidenceClass = TriageEvidenceSupported
	eval.Basis = TriageBasisCallPath
	eval.Confidence = DecisionConfidenceHigh
	premises := establishedPremises(established)
	locatorOnly := true
	for _, premise := range premises {
		if !premise.LocatorOnly {
			locatorOnly = false
		}
	}
	if locatorOnly {
		eval.EvidenceClass = TriageEvidenceInferred
		eval.Basis = TriageBasisObservedCallSite
		eval.Confidence = DecisionConfidenceMedium
	}
	switch {
	case containsPremise(premises, PrerequisitePremiseOperation):
		eval.Reason = "The selected dependency implementation executes the advisory operation and the product uses its result on the decision path."
		eval.Basis = TriageBasisObservedCallSite
		eval.ConfidenceReason = "The pinned dependency source and the product call path establish the defective transition."
	case containsPremise(premises, PrerequisitePremiseServerRole):
		eval.Reason = "The product source uses the affected dependency's server-side entrypoint, and the fixed advisory describes the defect in that server role."
		eval.Basis = TriageBasisObservedCallSite
		eval.Confidence = DecisionConfidenceMedium
		eval.ConfidenceReason = "The product source calls the affected dependency's server/parser entrypoint."
	case containsPremise(premises, PrerequisitePremiseLauncherCensus):
		eval.Reason = "A complete launcher census contains a product server launch that is not disabled by a default guard."
		eval.Basis = TriageBasisObservedCallSite
		eval.Confidence = DecisionConfidenceMedium
		eval.ConfidenceReason = "The entrypoint census found a live server launch path under the selected profile."
	default:
		eval.Reason = "A complete static path from a product entrypoint reaches an advisory-defined subject."
		eval.ConfidenceReason = "The reverse call graph resolved every hop from a recognized product entrypoint."
	}
	eval.Limitations = append(eval.Limitations, "the resolved evidence is static source analysis; attacker control and runtime execution were not verified")
	if len(established) != len(eval.Branches) {
		eval.Confidence = DecisionConfidenceMedium
		eval.Limitations = append(eval.Limitations,
			"the answer is justified by one eligible branch; sibling branches were not required to answer YES")
	}
	for _, branch := range established {
		for _, premise := range branch.Premises {
			eval.EvidenceRefs = append(eval.EvidenceRefs, premise.EvidenceRefs...)
			if premise.Detail != "" {
				eval.Limitations = append(eval.Limitations, premise.Detail)
			}
		}
	}
	for _, branch := range unknown {
		eval.Limitations = append(eval.Limitations, "an unmeasured sibling branch remains open: "+branch.ID)
	}
	for _, branch := range conflicted {
		eval.Limitations = append(eval.Limitations, "a contradictory sibling branch remains unresolved: "+branch.ID)
	}
	eval.EvidenceRefs = dedupeSortedStrings(eval.EvidenceRefs)
	eval.Limitations = dedupeStrings(eval.Limitations)
	if eval.EvidenceRefs == nil {
		eval.EvidenceRefs = []string{}
	}
	if in.Dependency != nil && strings.TrimSpace(in.Dependency.ModulePath) != "" {
		eval.Assumptions = append(eval.Assumptions, TriageAssumption{
			Condition:    "The analyzed source uses " + in.Dependency.ModulePath + "@" + in.Dependency.ObservedVersion + ".",
			Status:       TriageAssumptionEstablished,
			EvidenceRefs: append([]string(nil), in.Dependency.EvidenceRefs...),
		})
	}
	return eval
}

func blockedEvaluation(eval PrerequisiteEvaluation, in PrerequisitePlanInput, blocked []PrerequisiteBranchEvaluation) PrerequisiteEvaluation {
	eval.Status = PrerequisiteBlocked
	eval.Exploitability = ExploitabilityNotExploitable
	eval.EvidenceClass = TriageEvidenceSupported
	eval.Basis = TriageBasisPrerequisiteAbsent
	eval.Confidence = DecisionConfidenceMedium
	premises := establishedPremises(blocked)
	switch {
	case containsPremise(premises, PrerequisitePremiseOperation):
		eval.Reason = "The selected dependency implementation does not execute the advisory operation on the product's decision path."
		eval.ConfidenceReason = "The pinned dependency source and the product call sites establish that the defective operation is absent in the analyzed profile."
	case containsPremise(premises, PrerequisitePremiseLauncherCensus) &&
		in.Acquisition != nil && acquisitionSchemaIsV4(in.Acquisition.SchemaVersion):
		eval.Reason = "The independently rederived rooted launcher census over the reviewed catalogue is complete and closed: no enabled launcher route remains under the pinned source profile."
		eval.ConfidenceReason = "The archived launcher receipt reproduces from the pinned source bytes; the reviewed catalogue and source-only configuration bound the measurement."
	case containsPremise(premises, PrerequisitePremiseLauncherCensus):
		eval.Reason = "Every observed product server launch in the complete launcher census is behind a configuration gate that is disabled in the selected profile."
		eval.ConfidenceReason = "A complete typed launcher census plus guard/default/override evidence found no exposed server entrypoint."
	case containsPremise(premises, PrerequisitePremiseReleaseClosure):
		eval.Reason = "Every relevant advisory subject is absent from the replay-admitted release import closure."
		eval.Basis = TriageBasisCallPathAbsent
		eval.ConfidenceReason = "A complete release import closure covers every advisory subject."
	case containsPremise(premises, PrerequisitePremiseEntryApplicability):
		eval.Reason = "Every relevant affected entry is inapplicable or has a measured prerequisite blocker."
		eval.ConfidenceReason = "The measurements are bound to the exact original affected entries."
	default:
		eval.Reason = "Every advisory-defined subject has a closed static caller graph with no resolved product-entrypoint path."
		eval.Basis = TriageBasisCallPathAbsent
		eval.ConfidenceReason = "A closed reverse call graph covers every advisory subject under the pinned target."
	}
	for _, branch := range blocked {
		for _, premise := range branch.Premises {
			eval.EvidenceRefs = append(eval.EvidenceRefs, premise.EvidenceRefs...)
			if premise.Detail != "" {
				eval.Limitations = append(eval.Limitations, premise.Detail)
			}
		}
	}
	eval.EvidenceRefs = dedupeSortedStrings(eval.EvidenceRefs)
	eval.Limitations = dedupeStrings(append(eval.Limitations,
		"static source analysis is not a claim that exploitation occurred",
		"plugins, dynamic dispatch, reflection and runtime-loaded code are outside the analyzed static graph",
	))
	eval.Assumptions = []TriageAssumption{{
		Condition:    "The closed census covers every relevant branch under the pinned target and selected profile.",
		Status:       TriageAssumptionEstablished,
		EvidenceRefs: append([]string(nil), eval.EvidenceRefs...),
	}}
	if in.Profile != nil && in.Profile.Kind == TriageProfileDeployment && !in.Profile.Verified {
		eval.Assumptions[0].Status = TriageAssumptionUnverified
	}
	return eval
}

func establishedPremises(branches []PrerequisiteBranchEvaluation) []PrerequisitePremiseEvaluation {
	var out []PrerequisitePremiseEvaluation
	for _, branch := range branches {
		for _, premise := range branch.Premises {
			if premise.Status == PrerequisitePremiseEstablished || premise.Status == PrerequisitePremiseBlocked {
				out = append(out, premise)
			}
		}
	}
	return out
}

func containsPremise(premises []PrerequisitePremiseEvaluation, kind PrerequisitePremiseKind) bool {
	for _, premise := range premises {
		if premise.Key.Premise == kind {
			return true
		}
	}
	return false
}

func gatedCensusComplete(acq EvidenceAcquisition) bool {
	gated := false
	for _, finding := range acq.Findings {
		switch finding.Kind {
		case AcquisitionFindingHTTPEntrypointExposed:
			return false
		case AcquisitionFindingHTTPEntrypointGated:
			if finding.Qualified && finding.Coverage == evidencetools.CompletenessComplete {
				gated = true
			}
		}
	}
	return gated
}

func prerequisitePositiveFromFinding(finding AcquisitionFinding, in PrerequisiteInput) PrerequisiteEvaluation {
	eval := PrerequisiteEvaluation{
		Status:         PrerequisiteEstablished,
		Exploitability: ExploitabilityExploitable,
		Reason:         positiveReason(finding),
		EvidenceRefs:   prerequisiteFindingRefs(finding),
		Limitations:    positiveLimitations(finding),
	}
	switch finding.Kind {
	case AcquisitionFindingExactPath:
		eval.EvidenceClass = TriageEvidenceSupported
		eval.Basis = TriageBasisCallPath
		eval.Confidence = DecisionConfidenceHigh
		eval.ConfidenceReason = "The reverse call graph resolved every hop from a recognized product entrypoint."
	case AcquisitionFindingProductServerRole:
		eval.EvidenceClass = TriageEvidenceInferred
		eval.Basis = TriageBasisObservedCallSite
		eval.Confidence = DecisionConfidenceMedium
		eval.ConfidenceReason = "The product source calls the affected dependency's server/parser entrypoint; the fixed advisory describes the mechanism there."
	case AcquisitionFindingExactOperationPresent:
		eval.EvidenceClass = TriageEvidenceSupported
		eval.Basis = TriageBasisObservedCallSite
		eval.Confidence = DecisionConfidenceMedium
		eval.ConfidenceReason = "The pinned dependency source and the product call path establish the defective transition."
	case AcquisitionFindingHTTPEntrypointExposed:
		eval.EvidenceClass = TriageEvidenceInferred
		eval.Basis = TriageBasisObservedCallSite
		eval.Confidence = DecisionConfidenceMedium
		eval.ConfidenceReason = "The entrypoint census found a live server launch path in the selected profile."
	}
	return eval
}

func prerequisiteNegativeFromDefect(finding AcquisitionFinding, in PrerequisiteInput) PrerequisiteEvaluation {
	return PrerequisiteEvaluation{
		Status:           PrerequisiteBlocked,
		Exploitability:   ExploitabilityNotExploitable,
		EvidenceClass:    TriageEvidenceSupported,
		Basis:            TriageBasisPrerequisiteAbsent,
		Confidence:       DecisionConfidenceMedium,
		Reason:           "The selected dependency implementation does not execute the advisory operation on the product's decision path.",
		ConfidenceReason: "The pinned dependency source and the product call sites establish that the defective operation is absent in the analyzed profile.",
		Limitations:      []string{finding.Detail},
		EvidenceRefs:     prerequisiteFindingRefs(finding),
	}
}

func prerequisiteNegativeFromCensus(finding AcquisitionFinding, in PrerequisiteInput) PrerequisiteEvaluation {
	eval := PrerequisiteEvaluation{
		Status:           PrerequisiteBlocked,
		Exploitability:   ExploitabilityNotExploitable,
		EvidenceClass:    TriageEvidenceSupported,
		Basis:            TriageBasisReviewedNegative,
		Confidence:       DecisionConfidenceMedium,
		Reason:           "Every observed product server launch in the complete launcher census is behind a configuration gate that is disabled in the selected profile.",
		ConfidenceReason: "A complete typed launcher census plus guard/default/override evidence found no exposed server entrypoint.",
		EvidenceRefs:     prerequisiteFindingRefs(finding),
	}
	return eval
}

func prerequisiteFindingRefs(finding AcquisitionFinding) []string {
	refs := append([]string(nil), finding.EvidenceRefs...)
	for _, ref := range finding.ObservationRefs {
		refs = append(refs, prerequisiteObservationRef(ref))
	}
	return dedupeSortedStrings(refs)
}

func prerequisiteObservationRef(ref ReachabilityObservationRef) string {
	return fmt.Sprintf("%s:%s:%s", ref.Owner, ref.SessionID, ref.ID)
}

func acquisitionEvidenceRefsV2(acq EvidenceAcquisition) []string {
	var refs []string
	for _, finding := range acq.Findings {
		refs = append(refs, prerequisiteFindingRefs(finding)...)
	}
	for _, ref := range acq.ObservationRefs {
		refs = append(refs, prerequisiteObservationRef(ref))
	}
	return dedupeSortedStrings(refs)
}

func dedupeSortedStrings(in []string) []string {
	out := dedupeStrings(nonEmptyStrings(in))
	sort.Strings(out)
	return out
}

func nonEmptyStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, item := range in {
		if strings.TrimSpace(item) != "" {
			out = append(out, item)
		}
	}
	return out
}
