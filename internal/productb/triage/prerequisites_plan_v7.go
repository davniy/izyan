package triage

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/productb/affected"
)

// PrerequisitePremiseKind is the closed premise vocabulary a typed
// prerequisite key can name. A premise is a proposition, not evidence.
type PrerequisitePremiseKind string

const (
	PrerequisitePremiseReachability       PrerequisitePremiseKind = "REACHABILITY"
	PrerequisitePremiseProductUse         PrerequisitePremiseKind = "PRODUCT_USE"
	PrerequisitePremiseServerRole         PrerequisitePremiseKind = "SERVER_ROLE"
	PrerequisitePremiseOperation          PrerequisitePremiseKind = "OPERATION"
	PrerequisitePremiseLauncherCensus     PrerequisitePremiseKind = "LAUNCHER_CENSUS"
	PrerequisitePremiseReleaseClosure     PrerequisitePremiseKind = "RELEASE_CLOSURE"
	PrerequisitePremiseConfiguration      PrerequisitePremiseKind = "CONFIGURATION"
	PrerequisitePremiseEntryApplicability PrerequisitePremiseKind = "ENTRY_APPLICABILITY"
)

func (k PrerequisitePremiseKind) Valid() bool {
	switch k {
	case PrerequisitePremiseReachability, PrerequisitePremiseProductUse, PrerequisitePremiseServerRole,
		PrerequisitePremiseOperation, PrerequisitePremiseLauncherCensus,
		PrerequisitePremiseReleaseClosure, PrerequisitePremiseConfiguration, PrerequisitePremiseEntryApplicability:
		return true
	}
	return false
}

// PrerequisiteKey identifies one proposition under one exact scope. A
// witness can establish or block this key only when every identity field
// matches; facts from a different record entry, target, profile, build or
// branch are never pooled.
type PrerequisiteKey struct {
	AdvisoryDigest string `json:"advisory_digest"`
	AffectedEntry  string `json:"affected_entry,omitempty"`
	// AffectedEntryIndex is the original advisory affected[] index. It is
	// part of the branch identity; nil is the historical key that predates
	// the index binding.
	AffectedEntryIndex *int                    `json:"affected_entry_index,omitempty"`
	TargetIdentity     string                  `json:"target_identity,omitempty"`
	ProfileDigest      string                  `json:"profile_digest,omitempty"`
	Branch             string                  `json:"branch"`
	Premise            PrerequisitePremiseKind `json:"premise"`
	Subject            string                  `json:"subject"`
}

// String is the stable, reviewable identity used for ordering and logs.
func (k PrerequisiteKey) String() string {
	return strings.Join([]string{
		k.AdvisoryDigest, affectedIndexKey(k.AffectedEntryIndex), k.AffectedEntry,
		k.TargetIdentity, k.ProfileDigest, k.Branch, string(k.Premise), k.Subject,
	}, "\x00")
}

// Valid reports whether the key names every mandatory identity component.
func (k PrerequisiteKey) Valid() bool {
	return strings.TrimSpace(k.AdvisoryDigest) != "" &&
		strings.TrimSpace(k.Branch) != "" &&
		k.Premise.Valid() &&
		strings.TrimSpace(k.Subject) != ""
}

// PrerequisiteRequirement is a digest-bound, reviewable description of an
// advisory operation, role or configuration obligation that structured data
// does not enumerate. It is planner input only: it never proves that the
// described condition holds.
type PrerequisiteRequirement struct {
	AdvisoryDigest string `json:"advisory_digest,omitempty"`
	AffectedEntry  string `json:"affected_entry,omitempty"`
	// AffectedEntryIndex is the original advisory affected[] index. It is
	// preserved even when normalization merges modules by path.
	AffectedEntryIndex *int `json:"affected_entry_index,omitempty"`
	// Branch groups requirements into one conjunction. Requirements with
	// distinct branch ids are alternatives. Empty derives a branch id from
	// the requirement subject/kind.
	Branch string                      `json:"branch,omitempty"`
	Kind   PrerequisiteRequirementKind `json:"kind"`
	// Subject is the exact package.symbol (or module path) the premise is
	// about. Package/Symbol are kept separate for exact tool arguments.
	Subject   string `json:"subject,omitempty"`
	Package   string `json:"package,omitempty"`
	Symbol    string `json:"symbol,omitempty"`
	Receiver  string `json:"receiver,omitempty"`
	Operation string `json:"operation,omitempty"`
	// EntrySubjects names the exact package.symbol entries from which an
	// operation transition is measured (for example the parser method).
	EntrySubjects []string `json:"entry_subjects,omitempty"`
	// ConfigurationSubjects names exact package.symbol configuration knobs
	// whose guard/default/override evidence is required.
	ConfigurationSubjects []string `json:"configuration_subjects,omitempty"`
	// Provenance says whether the requirement is a locator into structured
	// advisory bytes or a reviewed descriptor. Historical hand-supplied
	// requirements may leave it empty; derivation always completes it.
	Provenance PrerequisiteRequirementProvenance `json:"provenance,omitempty"`
	// Descriptor identifies reviewed material for a descriptor requirement.
	Descriptor *ReviewedRequirementDescriptor `json:"descriptor,omitempty"`
}

// PrerequisiteRequirementKind is the closed planner request vocabulary.
type PrerequisiteRequirementKind string

const (
	PrerequisiteRequirementReachability   PrerequisiteRequirementKind = "REACHABILITY"
	PrerequisiteRequirementProductUse     PrerequisiteRequirementKind = "PRODUCT_USE"
	PrerequisiteRequirementServerRole     PrerequisiteRequirementKind = "SERVER_ROLE"
	PrerequisiteRequirementOperation      PrerequisiteRequirementKind = "OPERATION"
	PrerequisiteRequirementLauncherCensus PrerequisiteRequirementKind = "LAUNCHER_CENSUS"
	PrerequisiteRequirementReleaseClosure PrerequisiteRequirementKind = "RELEASE_CLOSURE"
	PrerequisiteRequirementConfiguration  PrerequisiteRequirementKind = "CONFIGURATION"
)

func (k PrerequisiteRequirementKind) Valid() bool {
	switch k {
	case PrerequisiteRequirementReachability, PrerequisiteRequirementProductUse,
		PrerequisiteRequirementServerRole, PrerequisiteRequirementOperation,
		PrerequisiteRequirementLauncherCensus, PrerequisiteRequirementReleaseClosure,
		PrerequisiteRequirementConfiguration:
		return true
	}
	return false
}

func (r PrerequisiteRequirement) premise() PrerequisitePremiseKind {
	switch r.Kind {
	case PrerequisiteRequirementReachability:
		return PrerequisitePremiseReachability
	case PrerequisiteRequirementProductUse:
		return PrerequisitePremiseProductUse
	case PrerequisiteRequirementServerRole:
		return PrerequisitePremiseServerRole
	case PrerequisiteRequirementOperation:
		return PrerequisitePremiseOperation
	case PrerequisiteRequirementLauncherCensus:
		return PrerequisitePremiseLauncherCensus
	case PrerequisiteRequirementReleaseClosure:
		return PrerequisitePremiseReleaseClosure
	case PrerequisiteRequirementConfiguration:
		return PrerequisitePremiseConfiguration
	}
	return ""
}

func (r PrerequisiteRequirement) effectiveSubject() string {
	if subject := strings.TrimSpace(r.Subject); subject != "" {
		return subject
	}
	pkg := strings.TrimSpace(r.Package)
	symbol := strings.TrimSpace(r.Symbol)
	switch {
	case pkg != "" && symbol != "":
		return pkg + "." + symbol
	case pkg != "":
		return pkg
	}
	return strings.TrimSpace(r.Operation)
}

func (r PrerequisiteRequirement) effectiveBranch() string {
	if branch := strings.TrimSpace(r.Branch); branch != "" {
		return branch
	}
	subject := r.effectiveSubject()
	if subject == "" {
		subject = string(r.Kind)
	}
	return subject
}

// clonePrerequisiteRequirements copies every slice so later mutation cannot
// change an already-recorded acquisition plan.
func clonePrerequisiteRequirements(in []PrerequisiteRequirement) []PrerequisiteRequirement {
	out := make([]PrerequisiteRequirement, 0, len(in))
	for _, requirement := range in {
		requirement.EntrySubjects = append([]string(nil), requirement.EntrySubjects...)
		requirement.ConfigurationSubjects = append([]string(nil), requirement.ConfigurationSubjects...)
		if requirement.AffectedEntryIndex != nil {
			index := *requirement.AffectedEntryIndex
			requirement.AffectedEntryIndex = &index
		}
		requirement.Descriptor = cloneReviewedDescriptor(requirement.Descriptor)
		out = append(out, requirement)
	}
	return out
}

// PrerequisiteBranch is one conjunction of mandatory premises. Distinct
// branches are eligible alternatives; a branch is satisfied only when every
// key in it is ESTABLISHED.
type PrerequisiteBranch struct {
	ID    string            `json:"id"`
	Keys  []PrerequisiteKey `json:"keys"`
	Known bool              `json:"known"`
}

// PrerequisitePlan enumerates the typed branches and explicitly records
// unknown relevant branches. An empty branch list is never proof of a
// negative.
type PrerequisitePlan struct {
	Scope           PrerequisiteScope        `json:"scope"`
	Branches        []PrerequisiteBranch     `json:"branches,omitempty"`
	UnknownRelevant []string                 `json:"unknown_relevant_branches,omitempty"`
	Residual        []PrerequisiteObligation `json:"residual_obligations,omitempty"`
	Keys            []PrerequisiteKey        `json:"keys,omitempty"`
}

// PrerequisiteScope is the pinned identity every witness is matched against.
type PrerequisiteScope struct {
	FindingID          string `json:"finding_id,omitempty"`
	SnapshotHash       string `json:"snapshot_hash,omitempty"`
	EffectiveBuildHash string `json:"effective_build_hash,omitempty"`
	// MeasuredBuildHash identifies the compiler and effective build actually
	// measured by Stage 0, not the requested ProductTarget digest.
	MeasuredBuildHash      string `json:"measured_build_hash,omitempty"`
	AdvisoryDigest         string `json:"advisory_digest"`
	AffectedEntry          string `json:"affected_entry,omitempty"`
	TargetIdentity         string `json:"target_identity,omitempty"`
	ProfileDigest          string `json:"profile_digest,omitempty"`
	RequirementBindingHash string `json:"requirement_binding_hash,omitempty"`
	ReleaseScopeHash       string `json:"release_scope_hash,omitempty"`
}

// PrerequisiteLauncherSite is one typed listener launch and its already
// observed guard/caller evidence. Empty Guard means no guard observation is
// available yet; CallersKnown distinguishes "root with zero callers" from
// "callers were not probed", so an unprobed path never closes.
type PrerequisiteLauncherSite struct {
	Subject      string                   `json:"subject,omitempty"`
	Package      string                   `json:"package,omitempty"`
	Function     string                   `json:"function,omitempty"`
	File         string                   `json:"file,omitempty"`
	Line         int                      `json:"line,omitempty"`
	Column       int                      `json:"column,omitempty"`
	Guard        string                   `json:"guard,omitempty"`
	GuardDetail  string                   `json:"guard_detail,omitempty"`
	CallersKnown bool                     `json:"callers_known,omitempty"`
	Callers      []PrerequisiteCallerSite `json:"callers,omitempty"`
}

// PrerequisiteCallerSite is one caller hop above a launcher or caller.
type PrerequisiteCallerSite struct {
	Package      string                   `json:"package,omitempty"`
	Function     string                   `json:"function,omitempty"`
	File         string                   `json:"file,omitempty"`
	Line         int                      `json:"line,omitempty"`
	Column       int                      `json:"column,omitempty"`
	Guard        string                   `json:"guard,omitempty"`
	GuardDetail  string                   `json:"guard_detail,omitempty"`
	CallersKnown bool                     `json:"callers_known,omitempty"`
	Callers      []PrerequisiteCallerSite `json:"callers,omitempty"`
}

// PrerequisitePlanInput is the complete typed planner surface. It is pure:
// the same value and the same pass produce the same ordered requests.
type PrerequisitePlanInput struct {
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
	// ReleaseInventoryReference names a release entrypoint inventory this
	// acquisition session actually measured (and that was admitted with
	// AdmitEntrypoint). The rooted census consumes exactly that measurement;
	// an empty value means pass 1 must acquire it.
	ReleaseInventoryReference string
	// ReleaseScopeBinding is the independent prepared release identity. The
	// census qualifies only when this binding, the requested RELEASE_BUILD
	// target, the measured build and the named release profile agree.
	ReleaseScopeBinding *affected.ReleasePackageScopeBinding
	Dependency          *DependencyApplicability
	AdvisorySymbols     []string
	AffectedSymbols     []AffectedSymbol
	Requirements        []PrerequisiteRequirement
	RequirementBinding  *PrerequisiteRequirementBinding
	// AdvisoryRaw is the exact frozen primary advisory document. A launcher
	// cohort authorizes nothing unless these bytes hash to the independently
	// bound primary advisory digest.
	AdvisoryRaw []byte
	// LauncherAuthority is the optional exact reviewed launcher-authority
	// blob. It is planner input only: the cohort it yields names the exact
	// serviced keys, never a result, completeness flag or finding.
	LauncherAuthority *CapturedLauncherAuthority
	// AdvisoryExtentIncomplete explicitly represents an advisory/target
	// extent the structured input could not enumerate.
	AdvisoryExtentIncomplete bool
	Facts                    []ReachabilityFact
	Acquisition              *EvidenceAcquisition
	// AdmittedOperationKeys is the qualifier-owned exact-key admission set.
	// It is never read from a serialized finding field.
	AdmittedOperationKeys map[string]bool
	// RootedCensus is the qualifier-owned in-memory two-pass admission. It is
	// never serialized or reconstructed from a saved finding.
	RootedCensus *RootedCensusAdmission
	// ProofOverride is the admitted mandatory falsifier and its Task 1
	// binding. The evaluator reduces exactly binding.Key; the planner does
	// not treat it as a requested measurement.
	ProofOverride *ProofOverrideInput
	LauncherSites []PrerequisiteLauncherSite
}

// AcquisitionToolRequest is one stable, allowlisted read-only request. It is
// derived only from typed keys; no free-text argument crosses this boundary.
type AcquisitionToolRequest struct {
	Pass      int               `json:"pass"`
	Tool      string            `json:"tool"`
	Arguments json.RawMessage   `json:"arguments"`
	Keys      []PrerequisiteKey `json:"keys,omitempty"`
}

// AcquisitionPlan is the deterministic output of one planner pass.
type AcquisitionPlan struct {
	Pass            int                      `json:"pass"`
	Requests        []AcquisitionToolRequest `json:"requests,omitempty"`
	Sufficient      bool                     `json:"sufficient"`
	StopReason      string                   `json:"stop_reason,omitempty"`
	Open            []PrerequisiteObligation `json:"open,omitempty"`
	UnknownRelevant []string                 `json:"unknown_relevant_branches,omitempty"`
	InvalidBinding  string                   `json:"invalid_binding,omitempty"`
}

func prerequisiteScopeFor(in PrerequisitePlanInput) PrerequisiteScope {
	targetIdentity := ""
	if in.Target != nil {
		targetIdentity = hashCanonical(*in.Target)
	}
	scope := PrerequisiteScope{
		FindingID:          in.FindingID,
		SnapshotHash:       in.SnapshotHash,
		EffectiveBuildHash: in.EffectiveBuildHash,
		AdvisoryDigest:     firstNonEmpty(in.AdvisoryDigest, dependencyAdvisoryDigest(in.Dependency)),
		AffectedEntry:      firstNonEmpty(in.AffectedEntry, dependencyAffectedEntry(in.Dependency)),
		TargetIdentity:     targetIdentity,
		ProfileDigest:      profileDigestOf(in.Profile),
	}
	if in.RequirementBinding != nil && !in.historicalPrerequisitePolicy() {
		scope.RequirementBindingHash = in.RequirementBinding.Hash
		scope.AdvisoryDigest = in.RequirementBinding.PrimaryAdvisoryDigest
	}
	if !in.historicalPrerequisitePolicy() {
		scope.MeasuredBuildHash = in.MeasuredBuildHash
		if in.ReleaseScope != nil {
			scope.ReleaseScopeHash = hashCanonical(*in.ReleaseScope)
		}
	}
	return scope
}

func dependencyAdvisoryDigest(dependency *DependencyApplicability) string {
	if dependency == nil {
		return ""
	}
	return strings.TrimSpace(dependency.AdvisoryDigest)
}

func dependencyAffectedEntry(dependency *DependencyApplicability) string {
	if dependency == nil {
		return ""
	}
	return strings.TrimSpace(dependency.AffectedEntry)
}

// BuildPrerequisitePlan enumerates typed branches from exact affected
// subjects and reviewable requirements. Unknown extent is represented
// explicitly; an empty plan is not a negative proof.
func BuildPrerequisitePlan(in PrerequisitePlanInput) PrerequisitePlan {
	scope := prerequisiteScopeFor(in)
	plan := PrerequisitePlan{Scope: scope}
	legacy := in.historicalPrerequisitePolicy()
	byBranch := map[string]*PrerequisiteBranch{}
	seenKeys := map[string]bool{}
	addKey := func(branch string, key PrerequisiteKey) {
		if !key.Valid() || seenKeys[key.String()] {
			return
		}
		seenKeys[key.String()] = true
		id := branch
		if !legacy {
			id = strings.Join([]string{key.AdvisoryDigest, affectedIndexKey(key.AffectedEntryIndex), key.AffectedEntry, branch}, "\x00")
		}
		if byBranch[id] == nil {
			byBranch[id] = &PrerequisiteBranch{ID: branch, Known: true}
		}
		byBranch[id].Keys = append(byBranch[id].Keys, key)
	}

	requirements := in.boundRequirements()
	if legacy || in.RequirementBinding == nil && len(requirements) == 0 {
		subjects := append([]string(nil), in.AdvisorySymbols...)
		for _, symbol := range in.AffectedSymbols {
			if symbol.Package == "" || symbol.Symbol == "" {
				continue
			}
			subjects = append(subjects, symbol.Package+"."+symbol.Symbol)
		}
		for _, subject := range dedupeSortedStrings(subjects) {
			addKey(subject, PrerequisiteKey{
				AdvisoryDigest: scope.AdvisoryDigest, AffectedEntry: scope.AffectedEntry,
				TargetIdentity: scope.TargetIdentity, ProfileDigest: scope.ProfileDigest,
				Branch: subject, Premise: PrerequisitePremiseReachability, Subject: subject,
			})
		}
	}

	for _, requirement := range requirements {
		if requirement.AdvisoryDigest != "" && scope.AdvisoryDigest != "" && requirement.AdvisoryDigest != scope.AdvisoryDigest {
			plan.UnknownRelevant = append(plan.UnknownRelevant,
				"a planner requirement is bound to a different advisory digest and cannot be used")
			continue
		}
		if legacy && requirement.AffectedEntry != "" && scope.AffectedEntry != "" && requirement.AffectedEntry != scope.AffectedEntry {
			plan.UnknownRelevant = append(plan.UnknownRelevant,
				"a planner requirement is bound to a different affected entry and cannot be used")
			continue
		}
		premise := requirement.premise()
		subject := requirement.effectiveSubject()
		if premise == "" || subject == "" {
			plan.UnknownRelevant = append(plan.UnknownRelevant,
				"a planner requirement has no exact premise subject")
			continue
		}
		affectedEntry := scope.AffectedEntry
		if strings.TrimSpace(requirement.AffectedEntry) != "" {
			affectedEntry = strings.TrimSpace(requirement.AffectedEntry)
		}
		index := requirement.AffectedEntryIndex
		if !legacy {
			affectedEntry = affectedSelector(affectedEntry)
			if index != nil {
				selector := fmt.Sprintf("affected[%d]", *index)
				if *index < 0 || requirement.AffectedEntry != "" && affectedEntry != selector {
					plan.UnknownRelevant = append(plan.UnknownRelevant, "a planner requirement's original index disagrees with its affected entry")
					continue
				}
				affectedEntry = selector
			}
		} else {
			index = nil
		}
		for _, branch := range in.requirementBranchIDs(requirement) {
			addKey(branch, PrerequisiteKey{
				AdvisoryDigest: firstNonEmpty(requirement.AdvisoryDigest, scope.AdvisoryDigest),
				AffectedEntry:  affectedEntry, AffectedEntryIndex: index,
				TargetIdentity: scope.TargetIdentity, ProfileDigest: scope.ProfileDigest,
				Branch: branch, Premise: premise, Subject: subject,
			})
		}
	}

	// A pinned dependency with no structured affected subject still yields
	// one typed locator branch: product use plus the server role actually
	// observed in the module. Both premises are measured from module_usage;
	// neither alone closes a product path.
	if legacy && len(byBranch) == 0 {
		if module := dependencyModule(in.Dependency); module != "" && module != "stdlib" {
			branch := "module:" + module
			addKey(branch, PrerequisiteKey{
				AdvisoryDigest: scope.AdvisoryDigest, AffectedEntry: scope.AffectedEntry,
				TargetIdentity: scope.TargetIdentity, ProfileDigest: scope.ProfileDigest,
				Branch: branch, Premise: PrerequisitePremiseProductUse, Subject: module,
			})
			addKey(branch, PrerequisiteKey{
				AdvisoryDigest: scope.AdvisoryDigest, AffectedEntry: scope.AffectedEntry,
				TargetIdentity: scope.TargetIdentity, ProfileDigest: scope.ProfileDigest,
				Branch: branch, Premise: PrerequisitePremiseServerRole, Subject: module,
			})
		}
	}

	if binding := in.RequirementBinding; binding != nil && !legacy {
		plan.Residual = append(plan.Residual, binding.ResidualObligations...)
		for _, entry := range binding.Entries {
			hasPackagePremise := false
			for _, residual := range entry.Residual {
				if !slices.Contains(plan.Residual, residual) {
					plan.Residual = append(plan.Residual, residual)
				}
				if residual.Kind == "PACKAGE_IMPORT_OPEN" && residual.Subject != "" {
					hasPackagePremise = true
					index := entry.EntryIndex
					addKey(residual.Branch, PrerequisiteKey{
						AdvisoryDigest: scope.AdvisoryDigest, AffectedEntry: entry.AffectedEntry, AffectedEntryIndex: &index,
						TargetIdentity: scope.TargetIdentity, ProfileDigest: scope.ProfileDigest,
						Branch: residual.Branch, Premise: PrerequisitePremiseReleaseClosure, Subject: residual.Subject,
					})
				}
			}
			if (len(entry.RequirementIndexes) > 0 || hasPackagePremise) && entry.Disposition != "DISCHARGED" {
				continue
			}
			index := entry.EntryIndex
			addKey("entry:"+entry.AffectedEntry, PrerequisiteKey{
				AdvisoryDigest: scope.AdvisoryDigest, AffectedEntry: entry.AffectedEntry, AffectedEntryIndex: &index,
				TargetIdentity: scope.TargetIdentity, ProfileDigest: scope.ProfileDigest,
				Branch: "entry:" + entry.AffectedEntry, Premise: PrerequisitePremiseEntryApplicability,
				Subject: firstNonEmpty(entry.Module, entry.AffectedEntry),
			})
		}
	}
	if in.AdvisoryExtentIncomplete {
		plan.UnknownRelevant = append(plan.UnknownRelevant,
			"advisory extent is incomplete; unenumerated relevant branches remain open")
	}
	if len(byBranch) == 0 {
		plan.UnknownRelevant = append(plan.UnknownRelevant,
			"no exact relevant branch was enumerated; an empty set is not proof of absence")
	}
	for _, branch := range byBranch {
		sort.Slice(branch.Keys, func(i, j int) bool { return branch.Keys[i].String() < branch.Keys[j].String() })
		plan.Branches = append(plan.Branches, *branch)
	}
	sort.Slice(plan.Branches, func(i, j int) bool {
		a, b := plan.Branches[i], plan.Branches[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Keys[0].String() < b.Keys[0].String()
	})
	for _, branch := range plan.Branches {
		plan.Keys = append(plan.Keys, branch.Keys...)
	}
	sort.Slice(plan.Keys, func(i, j int) bool { return plan.Keys[i].String() < plan.Keys[j].String() })
	plan.UnknownRelevant = dedupeStrings(plan.UnknownRelevant)
	return plan
}

func requirementForPremise(in PrerequisitePlanInput, key PrerequisiteKey) (PrerequisiteRequirement, bool) {
	for _, requirement := range in.boundRequirements() {
		if requirement.premise() == key.Premise &&
			(in.historicalPrerequisitePolicy() || sameAffectedIndex(requirement.AffectedEntryIndex, key.AffectedEntryIndex)) &&
			(requirement.AffectedEntry == "" || affectedSelector(requirement.AffectedEntry) == affectedSelector(key.AffectedEntry)) &&
			slices.Contains(in.requirementBranchIDs(requirement), key.Branch) &&
			requirement.effectiveSubject() == key.Subject {
			return requirement, true
		}
	}
	return PrerequisiteRequirement{}, false
}

func affectedSelector(entry string) string {
	entry = strings.TrimSpace(entry)
	if end := strings.Index(entry, "]."); strings.HasPrefix(entry, "affected[") && end >= 0 {
		return entry[:end+1]
	}
	return entry
}

func (in PrerequisitePlanInput) historicalPrerequisitePolicy() bool {
	return in.Acquisition != nil && in.Acquisition.SchemaValid() && !acquisitionSchemaIsV4(in.Acquisition.SchemaVersion)
}

func (in PrerequisitePlanInput) boundRequirements() []PrerequisiteRequirement {
	if in.RequirementBinding != nil && !in.historicalPrerequisitePolicy() {
		return in.RequirementBinding.Requirements
	}
	return in.Requirements
}

func (in PrerequisitePlanInput) requirementBranchIDs(requirement PrerequisiteRequirement) []string {
	if !in.historicalPrerequisitePolicy() && requirement.Provenance == PrerequisiteRequirementReviewed {
		var branches []string
		for _, member := range in.boundRequirements() {
			if member.Provenance != PrerequisiteRequirementReviewed || member.effectiveBranch() != requirement.effectiveBranch() ||
				member.AffectedEntry != requirement.AffectedEntry || !sameAffectedIndex(member.AffectedEntryIndex, requirement.AffectedEntryIndex) {
				continue
			}
			for _, mechanism := range in.boundRequirements() {
				if mechanism.Provenance != PrerequisiteRequirementStructured || mechanism.Kind != PrerequisiteRequirementReachability ||
					mechanism.AffectedEntry != member.AffectedEntry || !sameAffectedIndex(mechanism.AffectedEntryIndex, member.AffectedEntryIndex) {
					continue
				}
				entryWideRole := member.Kind == PrerequisiteRequirementServerRole && member.Symbol == "" &&
					member.Package != "" && member.effectiveSubject() == member.Package
				if member.Kind == PrerequisiteRequirementLauncherCensus || entryWideRole ||
					member.effectiveBranch() == mechanism.effectiveBranch() ||
					member.effectiveSubject() == mechanism.effectiveSubject() ||
					slices.Contains(member.EntrySubjects, mechanism.effectiveSubject()) {
					branches = append(branches, mechanism.effectiveBranch())
				}
			}
		}
		if len(branches) != 0 {
			return dedupeSortedStrings(branches)
		}
	}
	return []string{requirement.effectiveBranch()}
}

func (in PrerequisitePlanInput) moduleForPremise(key PrerequisiteKey, requirement PrerequisiteRequirement) string {
	if binding := in.RequirementBinding; binding != nil && !in.historicalPrerequisitePolicy() {
		for _, entry := range binding.Entries {
			if entry.AffectedEntry == key.AffectedEntry && key.AffectedEntryIndex != nil && entry.EntryIndex == *key.AffectedEntryIndex {
				return firstNonEmpty(entry.Module, requirement.Package)
			}
		}
	}
	return firstNonEmpty(dependencyModule(in.Dependency), requirement.Package)
}

func reachabilityToolSubject(in PrerequisitePlanInput, key PrerequisiteKey) (string, string) {
	if requirement, ok := requirementForPremise(in, key); ok && requirement.Package != "" && requirement.Symbol != "" {
		return requirement.Package, requirement.Symbol
	}
	return splitExactSubject(key.Subject)
}

// operationCensusCandidate is one exact operation premise that the v4 lane
// may measure with the rooted census. The selector is derived from the
// canonical requirement fields, never by splitting a qualified subject.
type operationCensusCandidate struct {
	Key         PrerequisiteKey
	Requirement PrerequisiteRequirement
	Selector    goanalysis.OperationSymbol
	Hash        string
}

// operationCensusReleaseGate is the independent release-profile admission
// shared by scheduling and qualification. A census is eligible only for one
// prepared RELEASE_BUILD whose measured build hash, recipe coordinates,
// module root, entrypoint, snapshot and named release profile all agree with
// the independent release binding.
func operationCensusReleaseGate(in PrerequisitePlanInput, binding *affected.ReleasePackageScopeBinding) error {
	if binding == nil || in.ReleaseScope == nil || in.RequirementBinding == nil {
		return fmt.Errorf("no independent release binding, scope and requirement binding")
	}
	if err := binding.Validate(); err != nil {
		return fmt.Errorf("release binding: %w", err)
	}
	if hashCanonical(binding.Scope) != hashCanonical(*in.ReleaseScope) {
		return fmt.Errorf("release scope does not match the independent binding")
	}
	if in.SnapshotHash == "" || binding.Build.ContentHash != in.SnapshotHash {
		return fmt.Errorf("release binding snapshot does not match the pinned snapshot")
	}
	if in.MeasuredBuildHash == "" || hashCanonical(binding.Build) != in.MeasuredBuildHash {
		return fmt.Errorf("release binding build does not match the independently measured build")
	}
	profileKind := TriageProfileRelease
	if binding.Scope.IsLibraryRoot() {
		profileKind = TriageProfileSource
	}
	if in.Profile == nil || in.Profile.Kind != profileKind || strings.TrimSpace(in.Profile.ID) == "" {
		return fmt.Errorf("a named %s profile is required", strings.ToLower(string(profileKind)))
	}
	if digest := profileDigestOf(in.Profile); digest == "" || digest != in.RequirementBinding.ProfileDigest {
		return fmt.Errorf("release profile does not match the requirement binding")
	}
	target := in.Target
	if target == nil || target.Build == nil {
		return fmt.Errorf("a pinned target with build provenance is required")
	}
	if target.SnapshotHash != binding.Build.ContentHash {
		return fmt.Errorf("requested snapshot does not match the independent release binding")
	}
	if hashCanonical(*target.Build) != hashCanonical(binding.Scope.Target) {
		return fmt.Errorf("requested build selection does not match the independent release binding")
	}
	switch target.Kind {
	case TriageTargetReleaseBuild:
		if target.Entrypoint != binding.Scope.Entrypoint ||
			target.RecipeRef != binding.Scope.RecipeRef || target.RecipeSHA256 != binding.Scope.RecipeSHA256 ||
			target.RecipeBuildID != binding.Scope.RecipeBuildID || target.ModuleRoot != binding.Scope.ModuleRoot {
			return fmt.Errorf("requested release coordinates do not match the independent release binding")
		}
	case TriageTargetSourceSnapshot:
		// A library/API root is a source question, not a shipped executable.
		// It still has to join the exact admitted package-root binding.
		if !binding.Scope.IsLibraryRoot() {
			return fmt.Errorf("a source target is not admissible for a release-package binding")
		}
		if target.Entrypoint != binding.Scope.Entrypoint || target.ModuleRoot != binding.Scope.ModuleRoot {
			return fmt.Errorf("requested source root does not match the independent library binding")
		}
	default:
		return fmt.Errorf("target kind %s is not admissible for a package-root proof", target.Kind)
	}
	return nil
}

// operationCensusSelectors returns the eligible open operation premises for
// one v4 acquisition plan. Eligibility is conservative: a reviewed
// descriptor, an exact original affected index, an exact advisory digest and
// a parseable declared receiver/member are all mandatory. Anything else stays
// open rather than becoming a wildcard request.
func operationCensusSelectors(in PrerequisitePlanInput, plan PrerequisitePlan, evaluation PrerequisiteEvaluation) []operationCensusCandidate {
	if in.ReleaseScope == nil || in.RequirementBinding == nil || in.historicalPrerequisitePolicy() {
		return nil
	}
	if err := operationCensusReleaseGate(in, in.ReleaseScopeBinding); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []operationCensusCandidate
	for _, branch := range plan.Branches {
		for _, key := range branch.Keys {
			if key.Premise != PrerequisitePremiseOperation {
				continue
			}
			status := evaluation.PremiseStatus(key)
			if status != PrerequisitePremiseUnknown && status != PrerequisitePremiseConflict {
				continue
			}
			requirement, ok := requirementForPremise(in, key)
			if !ok || !eligibleOperationCensusRequirement(in, requirement, key) {
				continue
			}
			selector, ok := operationSelectorFromRequirement(requirement)
			if !ok {
				continue
			}
			hash := CanonicalPrerequisiteRequirementHash(requirement)
			identity := key.String()
			if seen[identity] {
				continue
			}
			seen[identity] = true
			out = append(out, operationCensusCandidate{Key: key, Requirement: requirement, Selector: selector, Hash: hash})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hash != out[j].Hash {
			return out[i].Hash < out[j].Hash
		}
		if selectorIdentity(out[i].Selector) != selectorIdentity(out[j].Selector) {
			return selectorIdentity(out[i].Selector) < selectorIdentity(out[j].Selector)
		}
		return out[i].Key.String() < out[j].Key.String()
	})
	return out
}

func eligibleOperationCensusRequirement(in PrerequisitePlanInput, requirement PrerequisiteRequirement, key PrerequisiteKey) bool {
	if requirement.Kind != PrerequisiteRequirementOperation || requirement.Provenance != PrerequisiteRequirementReviewed ||
		requirement.Descriptor == nil || requirement.AffectedEntryIndex == nil {
		return false
	}
	if err := requirement.Descriptor.Validate(); err != nil || strings.TrimSpace(requirement.Descriptor.Locator) == "" {
		return false
	}
	digest := strings.TrimSpace(requirement.AdvisoryDigest)
	if digest == "" {
		digest = strings.TrimSpace(in.AdvisoryDigest)
	}
	if digest == "" || key.AffectedEntryIndex == nil || *requirement.AffectedEntryIndex != *key.AffectedEntryIndex {
		return false
	}
	if strings.TrimSpace(requirement.AffectedEntry) != "" &&
		affectedSelector(requirement.AffectedEntry) != affectedSelector(key.AffectedEntry) {
		return false
	}
	if strings.TrimSpace(requirement.Package) == "" {
		return false
	}
	return true
}

// operationSelectorFromRequirement derives the exact declared receiver and
// member from the canonical requirement fields. It never guesses from a
// package-pattern or a suffix match. A leading '*' marks a pointer receiver;
// an unmarked receiver is the value method set.
func operationSelectorFromRequirement(requirement PrerequisiteRequirement) (goanalysis.OperationSymbol, bool) {
	pkg := strings.TrimSpace(requirement.Package)
	if pkg == "" {
		return goanalysis.OperationSymbol{}, false
	}
	receiver, receiverPointer, receiverOK := trimPointerField(requirement.Receiver)
	member, memberPointer, memberOK := trimPointerField(requirement.Operation)
	symbol, symbolPointer, symbolOK := trimPointerField(requirement.Symbol)
	if !receiverOK || !memberOK || !symbolOK {
		return goanalysis.OperationSymbol{}, false
	}
	if strings.HasPrefix(symbol, pkg+".") && symbol != pkg {
		symbol = strings.TrimPrefix(symbol, pkg+".")
	}
	switch {
	case receiver != "" && member != "":
		if symbol != "" && symbol != receiver+"."+member {
			return goanalysis.OperationSymbol{}, false
		}
	case receiver != "" && member == "" && symbol != "":
		if strings.HasPrefix(symbol, receiver+".") {
			member = strings.TrimPrefix(symbol, receiver+".")
		} else if !strings.Contains(symbol, ".") {
			member = symbol
		} else {
			return goanalysis.OperationSymbol{}, false
		}
	case receiver == "" && member != "" && symbol != "":
		if strings.ContainsAny(symbol, ".* \t\r\n\x00") {
			return goanalysis.OperationSymbol{}, false
		}
		receiver = symbol
	case receiver == "" && member == "" && symbol != "":
		if strings.Count(symbol, ".") != 1 {
			return goanalysis.OperationSymbol{}, false
		}
		dot := strings.Index(symbol, ".")
		receiver, member = symbol[:dot], symbol[dot+1:]
	default:
		return goanalysis.OperationSymbol{}, false
	}
	if receiver == "" || member == "" || strings.ContainsAny(receiver, ".* \t\r\n\x00") ||
		strings.ContainsAny(member, ".* \t\r\n\x00") {
		return goanalysis.OperationSymbol{}, false
	}
	return goanalysis.OperationSymbol{
		Package: pkg, Receiver: receiver, Member: member,
		Pointer: receiverPointer || memberPointer || symbolPointer,
	}, true
}

// trimPointerField strips exactly one leading '*' and rejects any other '*'.
func trimPointerField(raw string) (string, bool, bool) {
	value := strings.TrimSpace(raw)
	pointer := false
	if strings.HasPrefix(value, "*") {
		pointer = true
		value = strings.TrimPrefix(value, "*")
	}
	if strings.Contains(value, "*") {
		return "", false, false
	}
	return value, pointer, true
}

func selectorIdentity(selector goanalysis.OperationSymbol) string {
	pointer := "0"
	if selector.Pointer {
		pointer = "1"
	}
	return selector.Package + "\x00" + selector.Receiver + "\x00" + pointer + "\x00" + selector.Member
}

func operationCensusArguments(in PrerequisitePlanInput, candidates []operationCensusCandidate) (json.RawMessage, bool) {
	if in.ReleaseInventoryReference == "" || len(candidates) == 0 {
		return nil, false
	}
	requirements := make([]evidencetools.RootedOperationCensusRequirement, 0, len(candidates))
	seen := map[string]bool{}
	for _, candidate := range candidates {
		if seen[candidate.Hash] {
			continue
		}
		seen[candidate.Hash] = true
		requirements = append(requirements, evidencetools.RootedOperationCensusRequirement{
			Hash: candidate.Hash, Selector: candidate.Selector,
		})
	}
	if len(requirements) == 0 {
		return nil, false
	}
	sort.Slice(requirements, func(i, j int) bool { return requirements[i].Hash < requirements[j].Hash })
	return mustJSON(map[string]any{
		"inventory_reference": in.ReleaseInventoryReference,
		"requirements":        requirements,
	}), true
}

// PlanAcquisitionPass returns only requests that can change an open
// proposition's evaluation. Pass 1 batches immediate discriminators; pass 2
// follows evidence revealed by pass 1. Requests are ordered stably and
// deduplicated within the plan; execution deduplication and budget ownership
// stay with the Task 2 executor.
func PlanAcquisitionPass(in PrerequisitePlanInput, pass int, executed []AcquisitionCall) AcquisitionPlan {
	plan := AcquisitionPlan{Pass: pass}
	if pass < 1 || pass > AcquisitionMaxPasses {
		plan.StopReason = "the bounded acquisition pass cap is exhausted"
		plan.Sufficient = true
		return plan
	}
	evaluation := evaluatePrerequisitesPlan(in)
	plan.Open = append([]PrerequisiteObligation(nil), evaluation.Obligations...)
	plan.UnknownRelevant = append([]string(nil), evaluation.UnknownRelevantBranches...)
	plan.InvalidBinding = evaluation.InvalidBinding
	if evaluation.Justified() || evaluation.InvalidBinding != "" {
		plan.Sufficient = true
		plan.StopReason = evaluation.StopReason
		return plan
	}
	prereqPlan := BuildPrerequisitePlan(in)
	v4 := in.Acquisition != nil && acquisitionSchemaIsV4(in.Acquisition.SchemaVersion)
	censusCandidates := operationCensusSelectors(in, prereqPlan, evaluation)
	// The launcher cohort is derived from independently pinned inputs only.
	// Its key set never depends on the evaluation, so a later replay can
	// rebuild exactly the keys a recorded batch serviced even when live
	// transient statuses differed. A malformed cohort authorizes nothing.
	launcherCohort, _ := deriveLauncherCensusCohort(in)
	launcherOpen := v4 && launcherCohort.hasOpenPremise(evaluation)
	if len(prereqPlan.Branches) == 0 {
		// Unknown relevant branches still have one generic discriminator:
		// enumerate the product entrypoints. This is not a closure and never
		// closes the negative.
		if pass == 1 && !requestAlreadyExecuted(executed, "find_entrypoints", mustJSON(map[string]any{})) {
			plan.Requests = append(plan.Requests, AcquisitionToolRequest{
				Pass: pass, Tool: "find_entrypoints", Arguments: mustJSON(map[string]any{}),
			})
		}
		if len(plan.Requests) == 0 {
			plan.Sufficient = true
			plan.StopReason = "no typed branch can be discriminated"
		}
		return stablePlan(plan)
	}

	seen := map[string]int{}
	appendRequest := func(key PrerequisiteKey, tool string, args map[string]any) {
		raw := mustJSON(args)
		requestKey := tool + "\x00" + string(raw)
		if i, ok := seen[requestKey]; ok {
			keys := &plan.Requests[i].Keys
			if !slices.ContainsFunc(*keys, func(existing PrerequisiteKey) bool { return existing.String() == key.String() }) {
				*keys = append(*keys, key)
			}
			return
		}
		if requestAlreadyExecuted(executed, tool, raw) {
			return
		}
		seen[requestKey] = len(plan.Requests)
		plan.Requests = append(plan.Requests, AcquisitionToolRequest{
			Pass: pass, Tool: tool, Arguments: raw, Keys: []PrerequisiteKey{key},
		})
	}

	// A release question starts from the admitted complete inventory. A
	// trace alone is never a release-bound closure. The v4 census consumes
	// exactly the inventory this acquisition session measured, so pass 1
	// also acquires one when only a role-owned summary exists. Every census
	// consumer shares this one deduplicated request; a role-owned or
	// digest-only inventory never satisfies the prerequisite.
	needLauncherInventory := v4 && launcherOpen && in.ReleaseInventoryReference == ""
	needCensusInventory := v4 && in.ReleaseInventoryReference == "" &&
		(len(censusCandidates) > 0 || needLauncherInventory)
	if in.ReleaseScope != nil && !in.ReleaseScopeComplete && pass == 1 {
		appendRequest(releaseClosureKey(in), "package-inventory", map[string]any{})
		if needCensusInventory {
			for _, candidate := range censusCandidates {
				appendRequest(candidate.Key, "package-inventory", map[string]any{})
			}
			if needLauncherInventory {
				for _, key := range launcherCohort.Keys {
					appendRequest(key, "package-inventory", map[string]any{})
				}
			}
		} else {
			return stablePlan(plan)
		}
	} else if needCensusInventory && pass == 1 {
		for _, candidate := range censusCandidates {
			appendRequest(candidate.Key, "package-inventory", map[string]any{})
		}
		if needLauncherInventory {
			for _, key := range launcherCohort.Keys {
				appendRequest(key, "package-inventory", map[string]any{})
			}
		}
	}

	if pass == 1 {
		// Batch exact-subject reachability by package. At most two packages
		// per pass keeps the batch bounded and deterministic.
		groups := prerequisiteReachabilityGroups(in, prereqPlan, evaluation)
		for i, group := range groups {
			if i >= 2 {
				break
			}
			args := map[string]any{
				"package": group.pkg, "symbols": group.symbols,
				"max_depth": 16, "max_nodes": 128,
			}
			for _, key := range group.keys {
				appendRequest(key, "trace_call_path", args)
			}
		}
		// Locator probes for operation/role branches.
		for _, branch := range prereqPlan.Branches {
			for _, key := range branch.Keys {
				status := evaluation.PremiseStatus(key)
				if status == PrerequisitePremiseEstablished || status == PrerequisitePremiseBlocked || status == PrerequisitePremiseConflict {
					continue
				}
				requirement, _ := requirementForPremise(in, key)
				switch key.Premise {
				case PrerequisitePremiseProductUse, PrerequisitePremiseServerRole:
					module := in.moduleForPremise(key, requirement)
					if module != "" {
						appendRequest(key, "module_usage", map[string]any{"module": module})
					}
				case PrerequisitePremiseOperation:
					if v4 {
						// v4 measures operation premises only through the
						// rooted census in pass 2. Legacy reverse locators
						// never schedule here and can never issue a blocker.
						continue
					}
					if requirement.Package != "" && requirement.Symbol != "" && len(requirement.EntrySubjects) > 0 {
						module := in.moduleForPremise(key, requirement)
						if module != "" {
							appendRequest(key, "module_internal_reach", map[string]any{
								"module": module, "entries": requirement.EntrySubjects,
								"subjects": []map[string]string{{"package": requirement.Package, "symbol": requirement.Symbol}},
							})
						}
					} else if requirement.Package != "" && requirement.Symbol != "" {
						appendRequest(key, "find_symbol", map[string]any{"package": requirement.Package, "symbol": requirement.Symbol})
					}
					if module := in.moduleForPremise(key, requirement); module != "" {
						appendRequest(key, "module_usage", map[string]any{"module": module})
					}
				case PrerequisitePremiseLauncherCensus:
					if v4 {
						// v4 launcher evidence comes only from the exact
						// reviewed cohort batch in pass 2. A listener or
						// guard locator is never a fallback proof.
						continue
					}
					appendRequest(key, "find_listeners", map[string]any{})
					for _, configSubject := range requirement.ConfigurationSubjects {
						pkg, symbol := splitExactSubject(configSubject)
						if pkg != "" && symbol != "" {
							appendRequest(key, "field_assignments", map[string]any{"package": pkg, "symbol": symbol})
						}
					}
				case PrerequisitePremiseReleaseClosure, PrerequisitePremiseEntryApplicability:
					appendRequest(key, "package-inventory", map[string]any{})
				case PrerequisitePremiseConfiguration:
					for _, configSubject := range requirement.ConfigurationSubjects {
						pkg, symbol := splitExactSubject(configSubject)
						if pkg != "" && symbol != "" {
							appendRequest(key, "field_assignments", map[string]any{"package": pkg, "symbol": symbol})
						}
					}
				}
			}
		}
		return stablePlan(plan)
	}

	// Pass 2 follows newly revealed obligations or checks an exact conflict
	// with a different measurement. The v4 launcher lane schedules exactly
	// one bounded batch against the admitted pass-1 inventory. The batch is
	// the immutable cohort's exact key list, not the set that happens to be
	// open now: a key established, blocked or absent from the transient
	// evaluation still travels with the producing request.
	if v4 && launcherOpen && in.ReleaseInventoryReference != "" {
		if args, ok := launcherCohort.requestArguments(in.ReleaseInventoryReference); ok {
			var mapped map[string]any
			if json.Unmarshal(mustJSON(args), &mapped) == nil {
				for _, key := range launcherCohort.Keys {
					appendRequest(key, evidencetools.RootedLauncherCensusTool, mapped)
				}
			}
		}
	}
	// The v4 operation lane schedules exactly one bounded rooted census
	// batch against the same inventory.
	if v4 && len(censusCandidates) > 0 && in.ReleaseInventoryReference != "" {
		raw, ok := operationCensusArguments(in, censusCandidates)
		if ok {
			var args map[string]any
			if json.Unmarshal(raw, &args) == nil {
				for _, candidate := range censusCandidates {
					appendRequest(candidate.Key, evidencetools.RootedOperationCensusTool, args)
				}
			}
		}
	}
	for _, branch := range prereqPlan.Branches {
		for _, key := range branch.Keys {
			status := evaluation.PremiseStatus(key)
			if status == PrerequisitePremiseEstablished || status == PrerequisitePremiseBlocked {
				continue
			}
			switch key.Premise {
			case PrerequisitePremiseReachability:
				pkg, symbol := reachabilityToolSubject(in, key)
				if pkg != "" && symbol != "" {
					appendRequest(key, "find_may_callers", map[string]any{"package": pkg, "symbol": symbol})
				}
			case PrerequisitePremiseOperation:
				if v4 {
					continue
				}
				requirement, hasRequirement := requirementForPremise(in, key)
				if hasRequirement && requirement.Package != "" && requirement.Symbol != "" {
					appendRequest(key, "find_dep_callers", map[string]any{"package": requirement.Package, "symbol": requirement.Symbol})
					if module := in.moduleForPremise(key, requirement); module != "" {
						appendRequest(key, "module_internal_reach", map[string]any{
							"module": module, "entries": requirement.EntrySubjects,
							"subjects": []map[string]string{{"package": requirement.Package, "symbol": requirement.Symbol}},
						})
					}
				}
			case PrerequisitePremiseLauncherCensus:
				if v4 {
					// No v4 locator follow-up may stand in for the exact
					// reviewed cohort batch.
					continue
				}
				for i := range in.LauncherSites {
					node := in.LauncherSites[i].Node()
					appendLauncherNodeFollowups(&node, func(tool string, args map[string]any) {
						appendRequest(key, tool, args)
					})
				}
			case PrerequisitePremiseConfiguration:
				requirement, _ := requirementForPremise(in, key)
				for _, configSubject := range requirement.ConfigurationSubjects {
					pkg, symbol := splitExactSubject(configSubject)
					if pkg != "" && symbol != "" {
						appendRequest(key, "field_assignments", map[string]any{"package": pkg, "symbol": symbol})
					}
				}
			}
		}
	}
	return stablePlan(plan)
}

func (s *PrerequisiteLauncherSite) Node() PrerequisiteCallerSite {
	return PrerequisiteCallerSite{
		Package: s.Package, Function: s.Function, File: s.File, Line: s.Line, Column: s.Column,
		Guard: s.Guard, GuardDetail: s.GuardDetail, CallersKnown: s.CallersKnown, Callers: s.Callers,
	}
}

func appendLauncherNodeFollowups(node *PrerequisiteCallerSite, appendRequest func(string, map[string]any)) {
	if node == nil || node.File == "" || node.Line <= 0 {
		return
	}
	if strings.TrimSpace(node.Guard) == "" {
		appendRequest("check_call_site_guard", map[string]any{"file": node.File, "line": node.Line, "column": node.Column})
		return
	}
	if node.Guard == "GATED" || node.Guard == "DEAD" {
		return
	}
	if !node.CallersKnown {
		if node.Package != "" && node.Function != "" {
			appendRequest("find_callers", map[string]any{"package": node.Package, "symbol": node.Function})
		}
		return
	}
	for i := range node.Callers {
		appendLauncherNodeFollowups(&node.Callers[i], appendRequest)
	}
}

func releaseClosureKey(in PrerequisitePlanInput) PrerequisiteKey {
	scope := prerequisiteScopeFor(in)
	subject := firstNonEmpty(scope.AffectedEntry, dependencyModule(in.Dependency), "release")
	return PrerequisiteKey{
		AdvisoryDigest: scope.AdvisoryDigest, AffectedEntry: scope.AffectedEntry,
		TargetIdentity: scope.TargetIdentity, ProfileDigest: scope.ProfileDigest,
		Branch: subject, Premise: PrerequisitePremiseReleaseClosure, Subject: subject,
	}
}

func dependencyModule(dependency *DependencyApplicability) string {
	if dependency == nil {
		return ""
	}
	return strings.TrimSpace(dependency.ModulePath)
}

type prerequisiteReachabilityGroup struct {
	pkg     string
	symbols []string
	keys    []PrerequisiteKey
}

func prerequisiteReachabilityGroups(in PrerequisitePlanInput, plan PrerequisitePlan, evaluation PrerequisiteEvaluation) []prerequisiteReachabilityGroup {
	byPkg := map[string]*prerequisiteReachabilityGroup{}
	for _, branch := range plan.Branches {
		for _, key := range branch.Keys {
			if key.Premise != PrerequisitePremiseReachability {
				continue
			}
			status := evaluation.PremiseStatus(key)
			if status == PrerequisitePremiseEstablished || status == PrerequisitePremiseBlocked {
				continue
			}
			pkg, symbol := reachabilityToolSubject(in, key)
			if pkg == "" || symbol == "" {
				continue
			}
			group := byPkg[pkg]
			if group == nil {
				group = &prerequisiteReachabilityGroup{pkg: pkg}
				byPkg[pkg] = group
			}
			group.symbols = append(group.symbols, symbol)
			group.keys = append(group.keys, key)
		}
	}
	var out []prerequisiteReachabilityGroup
	for _, group := range byPkg {
		group.symbols = dedupeSortedStrings(group.symbols)
		sort.Slice(group.keys, func(i, j int) bool { return group.keys[i].String() < group.keys[j].String() })
		out = append(out, *group)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].pkg < out[j].pkg })
	return out
}

func requestAlreadyExecuted(executed []AcquisitionCall, tool string, args json.RawMessage) bool {
	for _, call := range executed {
		if call.Tool != tool || len(call.Arguments) == 0 {
			continue
		}
		var a, b any
		if json.Unmarshal(call.Arguments, &a) != nil || json.Unmarshal(args, &b) != nil {
			continue
		}
		if hashCanonical(a) == hashCanonical(b) {
			return true
		}
	}
	return false
}

func stablePlan(plan AcquisitionPlan) AcquisitionPlan {
	sort.Slice(plan.Requests, func(i, j int) bool {
		ri, rj := acquisitionRequestPriority(plan.Requests[i].Tool), acquisitionRequestPriority(plan.Requests[j].Tool)
		if ri != rj {
			return ri < rj
		}
		if plan.Requests[i].Tool != plan.Requests[j].Tool {
			return plan.Requests[i].Tool < plan.Requests[j].Tool
		}
		return string(plan.Requests[i].Arguments) < string(plan.Requests[j].Arguments)
	})
	return plan
}

// acquisitionRequestPriority keeps the decisive bounded census batches ahead
// of locator follow-ups in the same pass, so a locator can never consume the
// budget reserved for the batch that can actually decide the premise.
func acquisitionRequestPriority(tool string) int {
	switch tool {
	case evidencetools.RootedLauncherCensusTool:
		return 0
	case evidencetools.RootedOperationCensusTool:
		return 1
	}
	return 2
}

func mustJSON(value any) json.RawMessage {
	raw, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage(fmt.Sprintf(`{"error":%q}`, err.Error()))
	}
	return raw
}
