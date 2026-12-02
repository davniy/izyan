package triage

// This file owns the one pure launcher-census cohort derivation. A cohort is
// fixed by independently pinned inputs only: the prepared release binding and
// measured build, the named release profile, the exact primary advisory bytes,
// the reviewed launcher-authority blob and the canonical requirement list.
// It never reads an evaluation, interim finding, tool response or receipt, so
// planning and an offline qualification rebuild the same exact serviced key
// set from the same inputs.

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/productb/affected"
)

// launcherCensusCohort is the immutable producing surface of one rooted
// launcher census: the prepared release binding, the reviewed authority and
// catalogue, the exact authorized requirement hashes in transport order and
// every exact planner key the batch services. Keys retain all named mechanism
// branches; a hash that covers several branches appears once in
// RequirementHashes but once per branch in Keys.
type launcherCensusCohort struct {
	Binding           affected.ReleasePackageScopeBinding
	AuthoritySHA256   string
	Catalogue         []goanalysis.LauncherSymbol
	RequirementHashes []string
	Keys              []PrerequisiteKey
}

// hasOpenPremise reports whether any exact serviced key can still change the
// answer. Reading a transient evaluation here only decides whether a batch is
// needed; it never changes which keys the batch carries.
func (c launcherCensusCohort) hasOpenPremise(evaluation PrerequisiteEvaluation) bool {
	for _, key := range c.Keys {
		switch evaluation.PremiseStatus(key) {
		case PrerequisitePremiseEstablished, PrerequisitePremiseBlocked:
			continue
		default:
			return true
		}
	}
	return false
}

// preparedPin returns the code-owned admission tuple for the local tool
// factory. A cohort without an authorized key or requirement hash has no pin:
// the launcher capability stays absent rather than becoming a wildcard.
func (c launcherCensusCohort) preparedPin() *evidencetools.PreparedLauncherCensus {
	if len(c.Keys) == 0 || len(c.RequirementHashes) == 0 {
		return nil
	}
	return &evidencetools.PreparedLauncherCensus{
		Binding:           *cloneReleasePackageScopeBinding(&c.Binding),
		AuthoritySHA256:   c.AuthoritySHA256,
		Catalogue:         append([]goanalysis.LauncherSymbol(nil), c.Catalogue...),
		RequirementHashes: append([]string(nil), c.RequirementHashes...),
	}
}

// requestArguments is the complete caller surface of the batch: one already
// measured inventory reference plus the prepared authority pins. The
// catalogue, release path, entrypoint, build and configuration are session
// inputs and can never be chosen by this request.
func (c launcherCensusCohort) requestArguments(inventoryReference string) (evidencetools.RootedLauncherCensusArgs, bool) {
	if strings.TrimSpace(inventoryReference) == "" || len(c.RequirementHashes) == 0 {
		return evidencetools.RootedLauncherCensusArgs{}, false
	}
	return evidencetools.RootedLauncherCensusArgs{
		InventoryReference: inventoryReference,
		AuthoritySHA256:    c.AuthoritySHA256,
		RequirementHashes:  append([]string(nil), c.RequirementHashes...),
	}, true
}

// deriveLauncherCensusCohort joins the reviewed authority rows to the exact
// canonical planner requirements and to the mechanism branches those
// requirements actually name. Absence of an authority is not an error: it
// leaves the launcher capability absent for historical inputs. A present but
// drifted authority is an error; a row or branch that is not independently
// grounded stays open and authorizes no key.
func deriveLauncherCensusCohort(in PrerequisitePlanInput) (launcherCensusCohort, error) {
	var out launcherCensusCohort
	captured := in.LauncherAuthority
	if captured == nil {
		return out, nil
	}
	if len(captured.Raw) == 0 || captured.Size <= 0 || int64(len(captured.Raw)) != captured.Size {
		return out, errors.New("launcher cohort: captured authority bytes and size do not match")
	}
	sha, err := normalizedDigest(captured.SHA256)
	if err != nil {
		return out, fmt.Errorf("launcher cohort: authority digest: %w", err)
	}
	if got := hashBytes(captured.Raw); got != sha {
		return out, fmt.Errorf("launcher cohort: authority bytes hash to %s, not %s", got, sha)
	}
	doc, err := ParseLauncherAuthority(captured.Raw)
	if err != nil {
		return out, fmt.Errorf("launcher cohort: %w", err)
	}
	if doc.Configuration.Mode != LauncherAuthoritySourceDefaultsOnly {
		// A reviewed argument selection is a separate policy, not a source
		// default. Until the versioned argument-flow checker exists, it must
		// not inherit the default-style blocker or produce a launcher pin.
		return out, fmt.Errorf("launcher cohort: configuration mode %q is not measurable by the source-only launcher census", doc.Configuration.Mode)
	}
	if in.ReleaseScopeBinding == nil || in.ReleaseScope == nil || in.RequirementBinding == nil {
		return out, errors.New("launcher cohort: a prepared release binding, scope and requirement binding are required")
	}
	binding := *in.ReleaseScopeBinding
	if err := operationCensusReleaseGate(in, &binding); err != nil {
		return out, fmt.Errorf("launcher cohort: %w", err)
	}
	if err := ValidatePrerequisiteRequirementBinding(*in.RequirementBinding); err != nil {
		return out, fmt.Errorf("launcher cohort: requirement binding: %w", err)
	}
	// The prepared target and profile are part of the independent identity,
	// not merely a digest that another input could restate inconsistently.
	if in.Target == nil || in.RequirementBinding.RequestedTarget == nil ||
		hashCanonical(*in.Target) != hashCanonical(*in.RequirementBinding.RequestedTarget) {
		return out, errors.New("launcher cohort: the requested target does not match the prepared requirement target")
	}
	if in.Profile == nil || in.RequirementBinding.Profile == nil ||
		hashCanonical(*in.Profile) != hashCanonical(*in.RequirementBinding.Profile) {
		return out, errors.New("launcher cohort: the selected profile does not match the prepared requirement profile")
	}
	// The authority must name the same independently prepared release scope,
	// profile, configuration and advisory bytes. Neither Profile.Verified nor
	// a stored digest is consulted.
	if doc.ReleaseScopeHash != binding.ScopeHash {
		return out, fmt.Errorf("launcher cohort: authority release scope %s does not match the prepared binding %s", doc.ReleaseScopeHash, binding.ScopeHash)
	}
	if doc.ProfileID != in.Profile.ID {
		return out, fmt.Errorf("launcher cohort: authority profile %q does not match the selected profile %q", doc.ProfileID, in.Profile.ID)
	}
	if in.Profile.MaterialDigest != sha {
		return out, fmt.Errorf("launcher cohort: authority bytes %s do not match the profile material digest %s", sha, in.Profile.MaterialDigest)
	}
	if want := CanonicalLauncherAuthorityConfigurationHash(doc.Configuration); in.Profile.ConfigurationDigest != want {
		return out, fmt.Errorf("launcher cohort: authority configuration %s does not match the profile configuration digest %s", want, in.Profile.ConfigurationDigest)
	}
	if in.RequirementBinding.PrimaryAdvisoryAbsent || in.RequirementBinding.PrimaryAdvisoryDigest != doc.PrimaryAdvisoryDigest {
		return out, errors.New("launcher cohort: authority primary advisory digest does not match the requirement binding")
	}
	if len(in.AdvisoryRaw) == 0 || hashBytes(in.AdvisoryRaw) != doc.PrimaryAdvisoryDigest {
		return out, errors.New("launcher cohort: the exact primary advisory bytes do not match the authority digest")
	}
	if strings.TrimSpace(in.AdvisoryDigest) != "" {
		digest, derr := normalizedDigest(in.AdvisoryDigest)
		if derr != nil || digest != doc.PrimaryAdvisoryDigest {
			return out, errors.New("launcher cohort: the planned advisory digest does not match the authority digest")
		}
	}

	requirements := in.boundRequirements()
	byHash := make(map[string]PrerequisiteRequirement, len(requirements))
	for _, requirement := range requirements {
		byHash[CanonicalPrerequisiteRequirementHash(requirement)] = requirement
	}
	entries := make(map[int]PrerequisiteEntryBinding, len(in.RequirementBinding.Entries))
	for _, entry := range in.RequirementBinding.Entries {
		entries[entry.EntryIndex] = entry
	}
	prereqPlan := BuildPrerequisitePlan(in)
	// The binding is a planner record, not authority by itself. Re-parse the
	// archived advisory bytes so every serviced entry index, module and
	// structured mechanism is grounded in the exact document the authority
	// digest names.
	advisoryEntries, err := parseAdvisoryAffectedEntries(in.AdvisoryRaw)
	if err != nil {
		return out, fmt.Errorf("launcher cohort: parse archived advisory entries: %w", err)
	}
	advisoryByIndex := make(map[int]rawAdvisoryEntry, len(advisoryEntries))
	for _, entry := range advisoryEntries {
		advisoryByIndex[entry.Index] = entry
	}

	keysByString := make(map[string]bool)
	branchOwners := make(map[string]string)
	hashSet := make(map[string]bool)
	var keys []PrerequisiteKey
	for rowIndex, row := range doc.Requirements {
		requirement, ok := byHash[row.RequirementSHA256]
		if !ok {
			return out, fmt.Errorf("launcher cohort: requirements[%d] does not name a canonical requirement", rowIndex)
		}
		if requirement.Kind != PrerequisiteRequirementLauncherCensus ||
			requirement.Provenance != PrerequisiteRequirementReviewed || requirement.Descriptor == nil {
			return out, fmt.Errorf("launcher cohort: requirements[%d] is not a reviewed %s requirement", rowIndex, PrerequisiteRequirementLauncherCensus)
		}
		if err := requirement.Descriptor.Validate(); err != nil {
			return out, fmt.Errorf("launcher cohort: requirements[%d] descriptor: %w", rowIndex, err)
		}
		wantDescriptor := LauncherAuthorityRequirementDescriptor(rowIndex)
		if requirement.Descriptor.Source != wantDescriptor.Source || requirement.Descriptor.Locator != wantDescriptor.Locator {
			return out, fmt.Errorf("launcher cohort: requirements[%d] descriptor %s/%s is not %s/%s", rowIndex,
				requirement.Descriptor.Source, requirement.Descriptor.Locator, wantDescriptor.Source, wantDescriptor.Locator)
		}
		if requirement.AffectedEntryIndex == nil || *requirement.AffectedEntryIndex != row.AffectedEntryIndex {
			return out, fmt.Errorf("launcher cohort: requirements[%d] affected entry index does not match the authority row", rowIndex)
		}
		affectedEntry := fmt.Sprintf("affected[%d]", row.AffectedEntryIndex)
		if requirement.AffectedEntry != affectedEntry {
			return out, fmt.Errorf("launcher cohort: requirements[%d] affected entry %q is not %q", rowIndex, requirement.AffectedEntry, affectedEntry)
		}
		if requirement.effectiveSubject() != row.Subject {
			return out, fmt.Errorf("launcher cohort: requirements[%d] subject %q does not match the authority row %q", rowIndex, requirement.effectiveSubject(), row.Subject)
		}
		entry, ok := entries[row.AffectedEntryIndex]
		if !ok || entry.AffectedEntry != affectedEntry || strings.TrimSpace(entry.Module) == "" {
			return out, fmt.Errorf("launcher cohort: requirements[%d] has no exact affected entry module", rowIndex)
		}
		advisoryEntry, ok := advisoryByIndex[row.AffectedEntryIndex]
		if !ok || strings.TrimSpace(advisoryEntry.Module) == "" || advisoryEntry.Module != entry.Module {
			return out, fmt.Errorf("launcher cohort: requirements[%d] affected entry %s module %q is not grounded in the archived advisory", rowIndex, affectedEntry, entry.Module)
		}
		// A requirement that demands separately modeled configuration
		// subjects cannot be closed by the source-only launcher census.
		if len(requirement.ConfigurationSubjects) > 0 {
			continue
		}
		namedBranches := in.requirementBranchIDs(requirement)
		rowHash := row.RequirementSHA256
		for _, branch := range row.Branches {
			if !slices.Contains(namedBranches, branch) {
				// A standalone launcher-only branch is not a mechanism
				// branch and stays open.
				continue
			}
			if err := launcherCohortCheckKeyOwnership(in, requirements, row.AffectedEntryIndex, affectedEntry,
				branch, requirement.effectiveSubject(), rowHash); err != nil {
				return out, err
			}
			launcherKey, ok := launcherCohortPlanKey(prereqPlan, in, rowHash, requirement, branch, row.AffectedEntryIndex, affectedEntry)
			if !ok {
				continue
			}
			mechanismKey, ok := launcherCohortMechanismKey(prereqPlan, in, branch, row.AffectedEntryIndex, affectedEntry)
			if !ok {
				// The row must name a structured mechanism key in the same
				// branch; the reviewed launcher premise alone is not enough.
				continue
			}
			mechanism, ok := requirementForPremise(in, mechanismKey)
			if !ok || !launcherAdvisoryGroundsMechanism(advisoryEntry, mechanism, doc.PrimaryAdvisoryDigest) {
				return out, fmt.Errorf("launcher cohort: requirements[%d] branch %q is not grounded in the archived advisory", rowIndex, branch)
			}
			if owner, claimed := branchOwners[branch]; claimed && owner != rowHash {
				return out, fmt.Errorf("launcher cohort: mechanism branch %q is claimed by more than one requirement", branch)
			}
			branchOwners[branch] = rowHash
			identity := launcherKey.String()
			if !keysByString[identity] {
				keysByString[identity] = true
				keys = append(keys, launcherKey)
			}
			hashSet[rowHash] = true
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	hashes := make([]string, 0, len(hashSet))
	for hash := range hashSet {
		hashes = append(hashes, hash)
	}
	sort.Strings(hashes)
	if len(keys) == 0 {
		return launcherCensusCohort{}, nil
	}
	return launcherCensusCohort{
		Binding:           *cloneReleasePackageScopeBinding(&binding),
		AuthoritySHA256:   sha,
		Catalogue:         append([]goanalysis.LauncherSymbol(nil), doc.Catalogue...),
		RequirementHashes: hashes,
		Keys:              keys,
	}, nil
}

// launcherCohortPlanKey returns the exact plan key the reviewed requirement
// contributes on one named branch. The key keeps the plan's advisory, entry,
// target, profile, branch and subject identity; no field is synthesized here.
func launcherCohortPlanKey(plan PrerequisitePlan, in PrerequisitePlanInput, requirementHash string,
	requirement PrerequisiteRequirement, branch string, entryIndex int, affectedEntry string) (PrerequisiteKey, bool) {
	for _, key := range plan.Keys {
		if key.Premise != PrerequisitePremiseLauncherCensus || key.Branch != branch ||
			key.AffectedEntry != affectedEntry || key.AffectedEntryIndex == nil || *key.AffectedEntryIndex != entryIndex ||
			key.Subject != requirement.effectiveSubject() {
			continue
		}
		matched, ok := requirementForPremise(in, key)
		if !ok || CanonicalPrerequisiteRequirementHash(matched) != requirementHash {
			continue
		}
		return key, true
	}
	return PrerequisiteKey{}, false
}

// launcherCohortCheckKeyOwnership rejects a plan key identity that two
// reviewed launcher requirements would own. Deduplicating such a collision
// would silently let one reviewed row stand in for another.
func launcherCohortCheckKeyOwnership(in PrerequisitePlanInput, requirements []PrerequisiteRequirement,
	entryIndex int, affectedEntry, branch, subject, ownerHash string) error {
	for _, candidate := range requirements {
		if candidate.Kind != PrerequisiteRequirementLauncherCensus ||
			candidate.Provenance != PrerequisiteRequirementReviewed ||
			candidate.effectiveSubject() != subject || candidate.AffectedEntry != affectedEntry ||
			candidate.AffectedEntryIndex == nil || *candidate.AffectedEntryIndex != entryIndex {
			continue
		}
		if !slices.Contains(in.requirementBranchIDs(candidate), branch) {
			continue
		}
		if hash := CanonicalPrerequisiteRequirementHash(candidate); hash != ownerHash {
			return fmt.Errorf("launcher cohort: premise key on branch %q is owned by more than one reviewed requirement", branch)
		}
	}
	return nil
}

// launcherCohortMechanismKey requires a structured mechanism premise in the
// very same branch. The authority's entry-wide expansion is never authority to
// cover every branch, and an unlisted branch is never serviced.
func launcherCohortMechanismKey(plan PrerequisitePlan, in PrerequisitePlanInput, branch string,
	entryIndex int, affectedEntry string) (PrerequisiteKey, bool) {
	for _, key := range plan.Keys {
		if key.Premise != PrerequisitePremiseReachability || key.Branch != branch ||
			key.AffectedEntry != affectedEntry || key.AffectedEntryIndex == nil || *key.AffectedEntryIndex != entryIndex {
			continue
		}
		requirement, ok := requirementForPremise(in, key)
		if !ok || requirement.Provenance != PrerequisiteRequirementStructured {
			continue
		}
		return key, true
	}
	return PrerequisiteKey{}, false
}

// launcherAdvisoryGroundsMechanism proves that one structured reachability
// requirement is actually enumerated by the exact archived advisory entry: the
// same digest, the same import/symbol pair, and the same original entry. An
// internally consistent but self-authored binding cannot name its own
// affected-entry authority.
func launcherAdvisoryGroundsMechanism(entry rawAdvisoryEntry, requirement PrerequisiteRequirement,
	advisoryDigest string) bool {
	if requirement.Provenance != PrerequisiteRequirementStructured ||
		requirement.Kind != PrerequisiteRequirementReachability ||
		requirement.AdvisoryDigest != advisoryDigest ||
		requirement.AffectedEntryIndex == nil ||
		requirement.Package == "" || requirement.Symbol == "" {
		return false
	}
	return entryOwnsSymbol(entry, requirement.Package, requirement.Symbol)
}

// PrepareLauncherCensusForStage0 derives the one prepared launcher-census pin
// from a pinned Stage 0 result. It consumes the same independently bound
// inputs as planning and qualification; a missing authority or a cohort with
// no authorized mechanism branch yields no pin, and a drifted authority is an
// error. Factory wiring is deliberately outside this function.
func PrepareLauncherCensusForStage0(s0 Stage0Result) (*evidencetools.PreparedLauncherCensus, error) {
	if s0.Investigation.LauncherAuthority == nil {
		return nil, nil
	}
	in := PrerequisitePlanInput{
		FindingID:           strings.TrimSpace(s0.Input.Finding.FindingID),
		SnapshotHash:        s0.Snapshot.ContentHash,
		MeasuredBuildHash:   s0.Materials.PrerequisiteBuildHash(s0.Snapshot.ContentHash),
		AdvisoryDigest:      s0.Advisory.SHA256,
		AdvisoryRaw:         primaryAdvisoryRaw(s0),
		AffectedEntry:       dependencyAffectedEntry(s0.Dependency),
		Target:              RequestedRequirementTarget(s0),
		Profile:             s0.Investigation.Profile,
		ReleaseScope:        s0.Investigation.ReleaseScope,
		ReleaseScopeBinding: s0.Investigation.ReleaseScopeBinding,
		RequirementBinding:  s0.Investigation.RequirementBinding,
		Requirements:        s0.Investigation.Requirements,
		LauncherAuthority:   s0.Investigation.LauncherAuthority,
	}
	cohort, err := deriveLauncherCensusCohort(in)
	if err != nil {
		return nil, err
	}
	return cohort.preparedPin(), nil
}
