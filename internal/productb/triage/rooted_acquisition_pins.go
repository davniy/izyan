package triage

// This file owns the one pure derivation of the exact rooted build-case pins.
// A pin is built only from independently prepared case material: the verified
// Stage 0 projection (target, profile, release scope/binding and requirement
// binding), the exact primary advisory bytes and the reviewed supplemental
// material. It never reads a probe response, an interim finding, a tool
// status, an evaluation or an admission set, so changing a transient premise
// status cannot change the authorized key set or the request digest.
//
// The pin freezes the canonical rooted-build-request.v1 bytes, the exact
// pass-one observation identity and the exact pass-two census batch inputs.
// It issues no pass-two call, runs no census and admits no fact.

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"golang.org/x/mod/module"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/productb/affected"
	domain "github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/rootedproof"
)

// RootedBuildAttestationTool is the canonical pass-one tool id.
const RootedBuildAttestationTool = "rooted-build-attestation"

const rootedPassOneObservationPrefix = "rooted-pass-one-"

// RootedCaseInput is the independently supplied material for one authorized
// rooted build attempt. Case is the prepared planner surface Stage 0
// persists; variant, attempt identity, policy and configuration pins are
// supplied outside it. Every transient field of Case is ignored.
type RootedCaseInput struct {
	Case PrerequisitePlanInput

	// Finding is the verified Stage 0 finding input. It supplies the
	// independent finding identity used to re-derive the requirement binding.
	Finding FindingInput
	// ReviewedDescriptors are the independent reviewed requirement rows. They
	// are re-bound to the advisory inventory during pin preparation; a stored
	// binding cannot hide or add a reviewed branch.
	ReviewedDescriptors []PrerequisiteRequirement
	// ReviewedSupplementalAdvisoryRelations are the independent reviewed
	// cross-document locators. They are joined to
	// SupplementalAdvisoryRecords during re-derivation, never copied from the
	// binding being checked.
	ReviewedSupplementalAdvisoryRelations []SupplementalAdvisoryRelation
	// SupplementalAdvisoryRecords are the exact captured supplemental
	// records addressed by reviewed relations. They are rehashed during
	// requirement re-derivation.
	SupplementalAdvisoryRecords []CapturedRecord

	// Variant selects the one pass-two census variant this attempt
	// authorizes. Other open obligations stay open.
	Variant rootedproof.Variant

	Revision             string
	RunID                string
	Attempt              int
	SessionID            string
	PassOneObservationID string

	// PolicyEpoch is the independently configured measurement policy epoch.
	PolicyEpoch string

	// Configuration is the exact configuration policy digest and mode. When
	// the selected profile carries a configuration digest it must agree.
	Configuration rootedproof.ConfigurationPolicy

	// Toolchain is the independently provisioned Go distribution pin.
	Toolchain rootedproof.ToolchainPin

	// InputPins are the independently provisioned checkout, module-store and
	// toolchain distribution roots the production worker verifies. When set,
	// the request binds the measured/effective identities derived from these
	// exact trees; a producer never lets the worker calculate them from its
	// own copy. Synthetic pin tests may leave this nil and keep the
	// target/binding digests.
	InputPins *RootedProvisionedInputs

	// Language optionally pins language/source-selection semantics. When nil
	// they derive from the binding's go.mod directive and go_directive policy.
	Language *rootedproof.LanguagePolicy

	// Replacements supplies the pinned replacement rows when the release
	// binding's build carries replace directives. Every directive must have
	// exactly one matching row.
	Replacements []rootedproof.Replacement
}

// RootedProvisionedInputs are the exact private trees from which the expected
// build identities are derived. The checkout digest must equal the pinned
// snapshot content digest; the worker independently verifies all three pins.
type RootedProvisionedInputs struct {
	Checkout    evidencetools.RootedInputPin
	ModuleStore evidencetools.RootedInputPin
	Toolchain   evidencetools.RootedToolchainPin
}

// RootedCensusBatch is the exact pass-two batch a pin freezes. It is data,
// not a request: no producing observation, envelope digest or tool call is
// allocated here.
type RootedCensusBatch struct {
	Variant           rootedproof.Variant
	AffectedIndices   []int
	ServicedKeys      []rootedproof.BranchKey
	LookupKeys        []rootedproof.LookupKey
	RequirementHashes []string
	// OperationRequirements are the exact reviewed requirement hash and
	// declared receiver/member selector rows for the operation variant.
	OperationRequirements []evidencetools.RootedOperationCensusRequirement
	// OperationSelectors are the same exact declared selectors in the census
	// wire order (package, receiver, pointer, member).
	OperationSelectors []goanalysis.OperationSymbol
	AuthorityDigest    string
	CatalogueDigest    string
	// Catalogue is the exact reviewed launcher catalogue in wire order. It
	// is frozen here so pass two and replay do not re-read the authority blob.
	Catalogue     []rootedproof.LauncherCatalogueRow
	Configuration rootedproof.ConfigurationPolicy
	// CommandDigest is set only for a separately provisioned
	// SOURCE_ARGUMENT_SELECTION profile. The complete private argv never
	// enters the batch or the build request.
	CommandDigest string
}

// RootedCasePins is the deterministic case identity. It carries no live tool
// handle and no worker response.
type RootedCasePins struct {
	Variant          rootedproof.Variant
	CaseDigest       string
	Observation      rootedproof.ObservationIdentity
	Request          rootedproof.BuildRequest
	CanonicalRequest []byte
	RequestDigest    string
	Batch            RootedCensusBatch

	// PlanInput is the sanitized independent case surface the plan was built
	// from. Plan is the frozen prerequisite plan whose keys form the request's
	// branch universe.
	PlanInput PrerequisitePlanInput
	Plan      PrerequisitePlan
}

// PrepareRootedCasePins derives the exact build request and census batch from
// independently supplied case material. The same input always produces the
// same bytes; any absent pin, foreign join, drifted authority or unsupported
// variant authority is an error.
func PrepareRootedCasePins(in RootedCaseInput) (RootedCasePins, error) {
	var out RootedCasePins
	if err := validateRootedVariant(in.Variant); err != nil {
		return out, err
	}
	if strings.TrimSpace(in.Revision) == "" {
		return out, errors.New("rooted case pins: revision is required")
	}
	if strings.TrimSpace(in.RunID) == "" || strings.TrimSpace(in.SessionID) == "" {
		return out, errors.New("rooted case pins: run_id and session_id are required")
	}
	if in.Attempt <= 0 {
		return out, errors.New("rooted case pins: attempt must be positive")
	}
	if strings.TrimSpace(in.PolicyEpoch) == "" {
		return out, errors.New("rooted case pins: policy_epoch is required")
	}
	if strings.TrimSpace(in.Toolchain.Version) == "" || strings.TrimSpace(in.Toolchain.Digest) == "" {
		return out, errors.New("rooted case pins: an independently provisioned toolchain pin is required")
	}

	caseIn, requirementBinding, err := prepareRootedCaseSurface(in.Case)
	if err != nil {
		return out, err
	}
	derivedBinding, err := deriveRootedRequirementBinding(in, caseIn)
	if err != nil {
		return out, err
	}
	if derivedBinding.Hash != requirementBinding.Hash {
		return out, errors.New("rooted case pins: requirement binding does not reproduce from the independent Stage 0/advisory inputs")
	}
	caseIn.RequirementBinding = derivedBinding
	caseIn.Requirements = clonePrerequisiteRequirements(derivedBinding.Requirements)
	requirementBinding = derivedBinding
	if err := validateRootedCaseJoins(caseIn, requirementBinding); err != nil {
		return out, err
	}
	if err := operationCensusReleaseGate(caseIn, caseIn.ReleaseScopeBinding); err != nil {
		return out, fmt.Errorf("rooted case pins: %w", err)
	}
	effectiveIdentity := rootedEffectiveBuildIdentity(caseIn.ReleaseScopeBinding)
	if planned := strings.TrimSpace(caseIn.EffectiveBuildHash); planned != "" && planned != effectiveIdentity {
		return out, fmt.Errorf("rooted case pins: planned effective build identity %s does not match the release target identity %s", planned, effectiveIdentity)
	}
	caseIn.EffectiveBuildHash = effectiveIdentity
	replacements, err := rootedReplacements(caseIn.ReleaseScopeBinding.Build.ReplaceDirectives, in.Replacements)
	if err != nil {
		return out, err
	}
	if digest := strings.TrimSpace(in.Configuration.Digest); digest != "" && in.Case.Profile != nil {
		if profileConfig := strings.TrimSpace(in.Case.Profile.ConfigurationDigest); profileConfig != "" && profileConfig != digest {
			return out, fmt.Errorf("rooted case pins: configuration digest %s does not match the selected profile %s", digest, profileConfig)
		}
	}

	plan := BuildPrerequisitePlan(caseIn)
	universe, err := rootedBranchKeys(plan.Keys)
	if err != nil {
		return out, err
	}

	batch := RootedCensusBatch{Variant: in.Variant, Configuration: in.Configuration}
	var serviced []rootedproof.BranchKey
	switch in.Variant {
	case rootedproof.VariantOperation:
		requirements, keys, err := rootedOperationCohort(caseIn, plan)
		if err != nil {
			return out, err
		}
		if len(keys) == 0 || len(requirements) == 0 {
			return out, errors.New("rooted case pins: operation variant has no independently grounded eligible operation key")
		}
		serviced, err = rootedBranchKeys(keys)
		if err != nil {
			return out, err
		}
		batch.OperationRequirements = requirements
		seenSelectors := map[string]bool{}
		for _, requirement := range requirements {
			batch.RequirementHashes = append(batch.RequirementHashes, requirement.Hash)
			identity := selectorIdentity(requirement.Selector)
			if seenSelectors[identity] {
				// Two reviewed requirements may name the same declared
				// operation tuple on different original entries. Both hashes
				// and serviced keys remain; the census wire selector set is
				// unique by tuple.
				continue
			}
			seenSelectors[identity] = true
			batch.OperationSelectors = append(batch.OperationSelectors, requirement.Selector)
		}
		sort.Slice(batch.OperationSelectors, func(i, j int) bool {
			return selectorIdentity(batch.OperationSelectors[i]) < selectorIdentity(batch.OperationSelectors[j])
		})
	case rootedproof.VariantLauncher:
		cohort, err := deriveLauncherCensusCohort(caseIn)
		if err != nil {
			return out, fmt.Errorf("rooted case pins: %w", err)
		}
		if len(cohort.Keys) == 0 || len(cohort.RequirementHashes) == 0 {
			return out, errors.New("rooted case pins: launcher variant has no authorized reviewed cohort")
		}
		if caseIn.LauncherAuthority == nil || cohort.AuthoritySHA256 != caseIn.LauncherAuthority.SHA256 {
			return out, errors.New("rooted case pins: launcher authority digest drifted from the pinned bytes")
		}
		if in.Configuration.Mode != rootedproof.ConfigurationSourceDefaultsOnly {
			return out, errors.New("rooted case pins: the source-only launcher cohort requires SOURCE_DEFAULTS_ONLY")
		}
		doc, derr := ParseLauncherAuthority(caseIn.LauncherAuthority.Raw)
		if derr != nil {
			return out, fmt.Errorf("rooted case pins: %w", derr)
		}
		want := CanonicalLauncherAuthorityConfigurationHash(doc.Configuration)
		if in.Configuration.Digest != want {
			return out, fmt.Errorf("rooted case pins: configuration digest %s does not match the reviewed launcher authority %s", in.Configuration.Digest, want)
		}
		serviced, err = rootedBranchKeys(cohort.Keys)
		if err != nil {
			return out, err
		}
		batch.RequirementHashes = append([]string(nil), cohort.RequirementHashes...)
		batch.AuthorityDigest = cohort.AuthoritySHA256
		batch.CatalogueDigest, err = rootedCatalogueDigest(cohort.Catalogue)
		if err != nil {
			return out, err
		}
		batch.Catalogue = rootedCensusCatalogue(cohort.Catalogue)
	}

	lookups, err := rootedLookupKeys(caseIn, plan, replacements)
	if err != nil {
		return out, err
	}
	batch.ServicedKeys = serviced
	batch.LookupKeys = lookups
	batch.AffectedIndices = rootedAffectedIndices(serviced)
	batch.RequirementHashes = sortedUniqueStrings(batch.RequirementHashes)

	materialDigests, err := rootedReviewedMaterialDigests(requirementBinding)
	if err != nil {
		return out, err
	}
	caseScope := rootedCaseScope(in, caseIn)
	inputs := rootedBuildInputs(requirementBinding, materialDigests, batch.AffectedIndices, universe, serviced, lookups)
	caseDigest := rootedCaseDigest(caseScope, inputs)
	observation, err := rootedPassOneObservation(in, caseDigest)
	if err != nil {
		return out, err
	}
	root, err := rootedBuildRoot(caseIn.ReleaseScopeBinding)
	if err != nil {
		return out, err
	}
	build, err := rootedExpectedBuild(in, caseIn, replacements)
	if err != nil {
		return out, err
	}
	request := rootedproof.BuildRequest{
		Schema: rootedproof.SchemaBuildRequest, Variant: in.Variant,
		Observation: observation, PolicyEpoch: in.PolicyEpoch,
		Case: caseScope, Configuration: in.Configuration,
		Root: root, Build: build, Inputs: inputs,
	}
	switch in.Variant {
	case rootedproof.VariantOperation:
		request.Operation = &rootedproof.OperationBuildPins{
			RequirementHashes: slices.Clone(batch.RequirementHashes),
		}
	case rootedproof.VariantLauncher:
		request.Launcher = &rootedproof.LauncherBuildPins{
			AuthorityDigest: batch.AuthorityDigest, CatalogueDigest: batch.CatalogueDigest,
		}
	}
	canonical, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		return out, fmt.Errorf("rooted case pins: encode build request: %w", err)
	}
	if _, err := rootedproof.DecodeBuildRequest(canonical); err != nil {
		return out, fmt.Errorf("rooted case pins: build request does not validate: %w", err)
	}
	requestDigest, err := rootedproof.BuildRequestDigest(request)
	if err != nil {
		return out, fmt.Errorf("rooted case pins: build request digest: %w", err)
	}
	return RootedCasePins{
		Variant: in.Variant, CaseDigest: caseDigest, Observation: observation,
		Request: request, CanonicalRequest: canonical, RequestDigest: requestDigest,
		Batch: batch, PlanInput: caseIn, Plan: plan,
	}, nil
}

func validateRootedVariant(v rootedproof.Variant) error {
	switch v {
	case rootedproof.VariantOperation, rootedproof.VariantLauncher:
		return nil
	default:
		return fmt.Errorf("rooted case pins: unknown variant %q", v)
	}
}

// deriveRootedRequirementBinding rebuilds the requirement binding from the
// independent finding identity, the archived advisory bytes, the reviewed
// descriptors and the exact supplemental records. The stored binding is a
// claim to be checked, never an input to its own derivation.
func deriveRootedRequirementBinding(in RootedCaseInput, caseIn PrerequisitePlanInput) (*PrerequisiteRequirementBinding, error) {
	binding := caseIn.RequirementBinding
	if binding == nil {
		return nil, errors.New("rooted case pins: a requirement binding is required")
	}
	if digest := strings.TrimSpace(in.Finding.SHA256); digest == "" {
		return nil, errors.New("rooted case pins: the independent finding input digest is required")
	} else if digest != binding.FindingInputHash {
		return nil, errors.New("rooted case pins: the independent finding input does not match the bound finding digest")
	}
	derived, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding:                       in.Finding,
		FindingID:                     caseIn.FindingID,
		AdvisoryRaw:                   caseIn.AdvisoryRaw,
		AdvisoryDigest:                caseIn.AdvisoryDigest,
		SnapshotHash:                  caseIn.SnapshotHash,
		RequestedTarget:               caseIn.Target,
		Profile:                       caseIn.Profile,
		AffectedSymbols:               append([]AffectedSymbol(nil), caseIn.AffectedSymbols...),
		ReviewedDescriptors:           clonePrerequisiteRequirements(in.ReviewedDescriptors),
		SupplementalAdvisoryRelations: cloneSupplementalAdvisoryRelations(in.ReviewedSupplementalAdvisoryRelations),
		SupplementalAdvisoryRecords:   append([]CapturedRecord(nil), in.SupplementalAdvisoryRecords...),
		Dependency:                    caseIn.Dependency,
	})
	if err != nil {
		return nil, fmt.Errorf("rooted case pins: re-derive requirement binding: %w", err)
	}
	return &derived, nil
}

// rootedEffectiveBuildIdentity derives the one effective build identity from
// the prepared release target. The same value feeds the prepared scope digest
// and the request; a caller-supplied alternative is foreign.
func rootedEffectiveBuildIdentity(binding *affected.ReleasePackageScopeBinding) string {
	if binding == nil {
		return ""
	}
	target := binding.Scope.Target
	if hash := evidencetools.TargetBuildHash(&target); hash != "" {
		return hash
	}
	return hashCanonical(binding.Build)
}

// prepareRootedCaseSurface removes every transient field before any plan is
// derived and validates the independent case material.
func prepareRootedCaseSurface(in PrerequisitePlanInput) (PrerequisitePlanInput, *PrerequisiteRequirementBinding, error) {
	caseIn := in
	caseIn.Acquisition = nil
	caseIn.Facts = nil
	caseIn.AdmittedOperationKeys = nil
	caseIn.LauncherSites = nil
	caseIn.ReleaseInventoryReference = ""
	// Detach every slice and prepared object this pin keeps so a caller
	// cannot mutate the case after the authorized key set is frozen.
	caseIn.AdvisoryRaw = append([]byte(nil), in.AdvisoryRaw...)
	caseIn.AdvisorySymbols = append([]string(nil), in.AdvisorySymbols...)
	caseIn.AffectedSymbols = append([]AffectedSymbol(nil), in.AffectedSymbols...)
	caseIn.Target = cloneTriageTarget(in.Target)
	caseIn.Profile = cloneTriageProfile(in.Profile)
	caseIn.ReleaseScope = cloneReleasePackageScope(in.ReleaseScope)
	caseIn.ReleaseScopeBinding = cloneReleasePackageScopeBinding(in.ReleaseScopeBinding)
	caseIn.RequirementBinding = cloneRequirementBinding(in.RequirementBinding)
	caseIn.LauncherAuthority = cloneCapturedLauncherAuthority(in.LauncherAuthority)

	if strings.TrimSpace(caseIn.FindingID) == "" {
		return caseIn, nil, errors.New("rooted case pins: finding_id is required")
	}
	if strings.TrimSpace(caseIn.SnapshotHash) == "" {
		return caseIn, nil, errors.New("rooted case pins: snapshot_hash is required")
	}
	if caseIn.Target == nil || caseIn.Profile == nil {
		return caseIn, nil, errors.New("rooted case pins: a pinned target and profile are required")
	}
	if caseIn.ReleaseScope == nil || caseIn.ReleaseScopeBinding == nil {
		return caseIn, nil, errors.New("rooted case pins: a pinned release scope and binding are required")
	}
	if caseIn.RequirementBinding == nil {
		return caseIn, nil, errors.New("rooted case pins: a requirement binding is required")
	}
	if len(caseIn.AdvisoryRaw) == 0 {
		return caseIn, nil, errors.New("rooted case pins: the exact primary advisory bytes are required")
	}
	if err := caseIn.Profile.Validate(); err != nil {
		return caseIn, nil, fmt.Errorf("rooted case pins: profile: %w", err)
	}
	if err := caseIn.Target.Validate(); err != nil {
		return caseIn, nil, fmt.Errorf("rooted case pins: target: %w", err)
	}
	binding := caseIn.RequirementBinding
	if err := ValidatePrerequisiteRequirementBinding(*binding); err != nil {
		return caseIn, nil, fmt.Errorf("rooted case pins: requirement binding: %w", err)
	}
	advisoryDigest := hashBytes(caseIn.AdvisoryRaw)
	if advisoryDigest != binding.PrimaryAdvisoryDigest {
		return caseIn, nil, fmt.Errorf("rooted case pins: advisory bytes hash to %s, not the bound %s", advisoryDigest, binding.PrimaryAdvisoryDigest)
	}
	if planned := strings.TrimSpace(caseIn.AdvisoryDigest); planned != "" && planned != advisoryDigest {
		return caseIn, nil, errors.New("rooted case pins: planned advisory digest does not match the pinned advisory bytes")
	}
	caseIn.AdvisoryDigest = advisoryDigest
	caseIn.Requirements = clonePrerequisiteRequirements(binding.Requirements)
	return caseIn, caseIn.RequirementBinding, nil
}

// validateRootedCaseJoins proves the case identities were supplied
// independently and agree. A self-consistent binding cannot restate a foreign
// target, profile, root or build.
func validateRootedCaseJoins(in PrerequisitePlanInput, binding *PrerequisiteRequirementBinding) error {
	if binding.FindingID != in.FindingID {
		return errors.New("rooted case pins: requirement binding finding_id does not match the case")
	}
	if strings.TrimSpace(binding.SnapshotHash) != "" && binding.SnapshotHash != in.SnapshotHash {
		return errors.New("rooted case pins: requirement binding snapshot does not match the case")
	}
	if binding.RequestedTarget == nil || hashCanonical(*binding.RequestedTarget) != hashCanonical(*in.Target) {
		return errors.New("rooted case pins: requirement binding target does not match the case target")
	}
	if binding.Profile == nil || hashCanonical(*binding.Profile) != hashCanonical(*in.Profile) || binding.ProfileDigest != profileDigestOf(in.Profile) {
		return errors.New("rooted case pins: requirement binding profile does not match the case profile")
	}
	if hashCanonical(*in.ReleaseScope) != hashCanonical(in.ReleaseScopeBinding.Scope) {
		return errors.New("rooted case pins: release scope does not match the prepared release binding")
	}
	return nil
}

// rootedOperationCohort derives every eligible, independently grounded
// operation key from the frozen plan. It never consults an evaluation, an
// admission set or a producer payload.
func rootedOperationCohort(in PrerequisitePlanInput, plan PrerequisitePlan) ([]evidencetools.RootedOperationCensusRequirement, []PrerequisiteKey, error) {
	binding := in.RequirementBinding
	witness := operationCensusWitnessInput{
		FindingID: in.FindingID, SnapshotHash: in.SnapshotHash,
		EffectiveBuildHash: in.EffectiveBuildHash, MeasuredBuildHash: in.MeasuredBuildHash,
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, AdvisoryEntry: in.AffectedEntry,
		AdvisoryRaw: in.AdvisoryRaw, ProfileDigest: profileDigestOf(in.Profile),
		Target: in.Target, ReleaseScope: in.ReleaseScope, ReleaseScopeBinding: in.ReleaseScopeBinding,
		Requirements: in.Requirements, RequirementBinding: binding,
	}
	seenKeys := map[string]bool{}
	seenHashes := map[string]bool{}
	var keys []PrerequisiteKey
	var requirements []evidencetools.RootedOperationCensusRequirement
	for _, key := range plan.Keys {
		if key.Premise != PrerequisitePremiseOperation {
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
		if err := operationAuthorityGrounded(witness, *in.ReleaseScopeBinding, key); err != nil {
			// An ungrounded reviewed claim stays open and authorizes nothing.
			continue
		}
		hash := CanonicalPrerequisiteRequirementHash(requirement)
		if identity := key.String(); !seenKeys[identity] {
			seenKeys[identity] = true
			keys = append(keys, key)
		}
		if !seenHashes[hash] {
			seenHashes[hash] = true
			requirements = append(requirements, evidencetools.RootedOperationCensusRequirement{Hash: hash, Selector: selector})
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	sort.Slice(requirements, func(i, j int) bool {
		if requirements[i].Hash != requirements[j].Hash {
			return requirements[i].Hash < requirements[j].Hash
		}
		return selectorIdentity(requirements[i].Selector) < selectorIdentity(requirements[j].Selector)
	})
	return requirements, keys, nil
}

func rootedBranchKeys(keys []PrerequisiteKey) ([]rootedproof.BranchKey, error) {
	out := make([]rootedproof.BranchKey, 0, len(keys))
	for _, key := range keys {
		if key.AffectedEntryIndex == nil {
			return nil, fmt.Errorf("rooted case pins: branch %q has no exact original affected index", key.Branch)
		}
		if err := rootedPortableBranch(key.Branch); err != nil {
			return nil, err
		}
		if err := rootedPortableSubject(key.Subject); err != nil {
			return nil, err
		}
		if err := rootedAffectedEntryIdentity(key.AffectedEntry); err != nil {
			return nil, err
		}
		premise, err := rootedPremiseKind(key.Premise)
		if err != nil {
			return nil, err
		}
		out = append(out, rootedproof.BranchKey{
			AdvisoryDigest: key.AdvisoryDigest, AffectedEntry: key.AffectedEntry,
			AffectedEntryIndex: *key.AffectedEntryIndex,
			TargetIdentity:     key.TargetIdentity, ProfileDigest: key.ProfileDigest,
			Branch: key.Branch, Premise: premise, Subject: key.Subject,
		})
	}
	sort.Slice(out, func(i, j int) bool { return rootedBranchKeyLess(out[i], out[j]) })
	return out, nil
}

// rootedPortableBranch accepts only the closed structural branch forms used
// by the prerequisite plan: an original affected selector, entry:selector,
// selector:import[N], selector:<subject>, or a plain branch id. Any other
// shape — in particular a host path introduced after any separator — is
// refused. Arbitrary reviewed branch text that is not a portable identity is
// a typed gap, never serialized.
func rootedPortableBranch(value string) error {
	if value == "" || len(value) > 512 {
		return fmt.Errorf("rooted case pins: branch %q is not a bounded identity", value)
	}
	if strings.ContainsAny(value, "\\ \t\r\n@") {
		return fmt.Errorf("rooted case pins: branch %q contains a path separator or private text", value)
	}
	if strings.HasSuffix(value, ":") || strings.HasSuffix(value, "/") {
		return fmt.Errorf("rooted case pins: branch %q has a trailing separator", value)
	}
	if err := rootedAffectedEntryIdentity(value); err == nil && strings.HasPrefix(value, "affected[") {
		return nil
	}
	if rest, ok := strings.CutPrefix(value, "entry:"); ok {
		if err := rootedAffectedEntryIdentity(rest); err != nil {
			return fmt.Errorf("rooted case pins: branch %q is not entry:affected[N]", value)
		}
		return nil
	}
	if strings.HasPrefix(value, "affected[") {
		close := strings.IndexByte(value, ']')
		if close < 0 {
			return fmt.Errorf("rooted case pins: branch %q has no affected selector", value)
		}
		selector := value[:close+1]
		if err := rootedAffectedEntryIdentity(selector); err != nil {
			return err
		}
		rest := value[close+1:]
		if !strings.HasPrefix(rest, ":") {
			return fmt.Errorf("rooted case pins: branch %q has an unknown affected suffix", value)
		}
		tail := strings.TrimPrefix(rest, ":")
		if strings.HasPrefix(tail, "import[") {
			if strings.HasSuffix(tail, "]") && rootedImportIndexIdentity(tail) {
				return nil
			}
			return fmt.Errorf("rooted case pins: branch %q has an invalid import index", value)
		}
		return rootedPortableSubject(tail)
	}
	return rootedPlainBranchID(value)
}

// rootedPlainBranchID accepts a reviewed branch that names a package/module
// identity directly (the form a requirement with an empty Branch produces).
// It reuses the closed subject grammar, so a bare relative path, a host path
// or arbitrary prose is refused.
func rootedPlainBranchID(value string) error {
	if err := rootedPortableSubject(value); err != nil {
		return fmt.Errorf("rooted case pins: branch %q is not a portable branch id", value)
	}
	return nil
}

// rootedPortableSubject accepts a canonical package/module identity with an
// optional symbol suffix. Multi-component identities must begin with a domain
// component, so bare relative paths (for example "home/user") never pass as a
// package identity.
func rootedPortableSubject(value string) error {
	if value == "" || len(value) > 512 {
		return fmt.Errorf("rooted case pins: subject %q is not a bounded identity", value)
	}
	if strings.ContainsAny(value, "\\ \t\r\n@:") {
		return fmt.Errorf("rooted case pins: subject %q contains a path separator or private text", value)
	}
	if strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") || strings.Contains(value, "//") {
		return fmt.Errorf("rooted case pins: subject %q is not a portable identity", value)
	}
	parts := strings.Split(value, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("rooted case pins: subject %q has an empty or escaping path component", value)
		}
		if !rootedIdentityAtom(part) {
			return fmt.Errorf("rooted case pins: subject %q contains private or non-identity text", value)
		}
	}
	if len(parts) > 1 && !strings.Contains(parts[0], ".") && !rootedStdlibRoots[parts[0]] {
		return fmt.Errorf("rooted case pins: subject %q is a relative path, not a package identity", value)
	}
	return nil
}

// rootedStdlibRoots lists the first path elements of the Go standard library.
// Standard-library package identities have no domain component, so they are
// kept in a closed set rather than inferred as a relative path. The set is a
// grammar allowlist, not a claim that every such package exists.
var rootedStdlibRoots = map[string]bool{
	"archive": true, "bufio": true, "bytes": true, "cmp": true,
	"compress": true, "container": true, "context": true, "crypto": true,
	"database": true, "debug": true, "embed": true, "encoding": true,
	"errors": true, "expvar": true, "flag": true, "fmt": true,
	"go": true, "hash": true, "html": true, "image": true,
	"index": true, "internal": true, "io": true, "iter": true,
	"log": true, "maps": true, "math": true, "mime": true,
	"net": true, "os": true, "path": true, "plugin": true,
	"reflect": true, "regexp": true, "runtime": true, "slices": true,
	"sort": true, "strconv": true, "strings": true, "structs": true,
	"sync": true, "syscall": true, "testing": true, "text": true,
	"time": true, "unicode": true, "unique": true, "unsafe": true,
	"vendor": true, "weak": true,
}

func rootedIdentityAtom(value string) bool {
	if value == "" {
		return false
	}
	for i, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-':
		default:
			return false
		}
		if i == 0 && (r == '.' || r == '-') {
			return false
		}
	}
	return true
}

func rootedImportIndexIdentity(value string) bool {
	inner := strings.TrimSuffix(strings.TrimPrefix(value, "import["), "]")
	if inner == "" || (len(inner) > 1 && inner[0] == '0') {
		return false
	}
	for _, r := range inner {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// rootedAffectedEntryIdentity requires the original affected selector shape.
func rootedAffectedEntryIdentity(value string) error {
	if value == "" {
		return nil
	}
	if !strings.HasPrefix(value, "affected[") || !strings.HasSuffix(value, "]") {
		return fmt.Errorf("rooted case pins: affected entry %q is not an original affected selector", value)
	}
	digits := strings.TrimSuffix(strings.TrimPrefix(value, "affected["), "]")
	if digits == "" || (len(digits) > 1 && digits[0] == '0') {
		return fmt.Errorf("rooted case pins: affected entry %q is not an original affected selector", value)
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return fmt.Errorf("rooted case pins: affected entry %q is not an original affected selector", value)
		}
	}
	return nil
}

// rootedBranchKeyLess mirrors the documented wire order.
func rootedBranchKeyLess(a, b rootedproof.BranchKey) bool {
	if a.AdvisoryDigest != b.AdvisoryDigest {
		return a.AdvisoryDigest < b.AdvisoryDigest
	}
	if a.AffectedEntryIndex != b.AffectedEntryIndex {
		return a.AffectedEntryIndex < b.AffectedEntryIndex
	}
	if a.AffectedEntry != b.AffectedEntry {
		return a.AffectedEntry < b.AffectedEntry
	}
	if a.TargetIdentity != b.TargetIdentity {
		return a.TargetIdentity < b.TargetIdentity
	}
	if a.ProfileDigest != b.ProfileDigest {
		return a.ProfileDigest < b.ProfileDigest
	}
	if a.Branch != b.Branch {
		return a.Branch < b.Branch
	}
	if a.Premise != b.Premise {
		return a.Premise < b.Premise
	}
	return a.Subject < b.Subject
}

func rootedPremiseKind(premise PrerequisitePremiseKind) (rootedproof.PremiseKind, error) {
	switch premise {
	case PrerequisitePremiseReachability:
		return rootedproof.PremiseReachability, nil
	case PrerequisitePremiseProductUse:
		return rootedproof.PremiseProductUse, nil
	case PrerequisitePremiseServerRole:
		return rootedproof.PremiseServerRole, nil
	case PrerequisitePremiseOperation:
		return rootedproof.PremiseOperation, nil
	case PrerequisitePremiseLauncherCensus:
		return rootedproof.PremiseLauncherCensus, nil
	case PrerequisitePremiseReleaseClosure:
		return rootedproof.PremiseReleaseClosure, nil
	case PrerequisitePremiseConfiguration:
		return rootedproof.PremiseConfiguration, nil
	case PrerequisitePremiseEntryApplicability:
		return rootedproof.PremiseEntryApplicability, nil
	default:
		return "", fmt.Errorf("rooted case pins: unknown premise %q", premise)
	}
}

// rootedLookupKeys derives selected-module and both rooted-owner queries from
// every exact module-bearing original entry, every independently pinned
// replacement alias (declared and effective, transitively) and the exact
// release-closure package premises. Sibling entries stay relevant even when
// this variant does not service them.
func rootedLookupKeys(in PrerequisitePlanInput, plan PrerequisitePlan,
	replacements []rootedproof.Replacement) ([]rootedproof.LookupKey, error) {
	byIdentity := map[string]rootedproof.LookupKey{}
	add := func(key rootedproof.LookupKey) {
		identity := string(key.Kind) + "\x00" + key.Key + "\x00" + key.Package
		if _, ok := byIdentity[identity]; !ok {
			byIdentity[identity] = key
		}
	}
	for _, entry := range moduleBearingEntryBindings(in.RequirementBinding) {
		modulePath := strings.TrimSpace(entry.Module)
		if modulePath == "" {
			continue
		}
		add(rootedproof.LookupKey{Kind: rootedproof.LookupSelectedModule, Key: modulePath})
		add(rootedproof.LookupKey{Kind: rootedproof.LookupSelectedModulePath, Key: modulePath})
		add(rootedproof.LookupKey{Kind: rootedproof.LookupRootedOwnerDeclared, Key: modulePath})
		add(rootedproof.LookupKey{Kind: rootedproof.LookupRootedOwnerEffective, Key: modulePath})
	}
	for _, replacement := range replacements {
		for _, modulePath := range []string{replacement.DeclaredPath, replacement.EffectivePath} {
			modulePath = strings.TrimSpace(modulePath)
			if modulePath == "" {
				continue
			}
			add(rootedproof.LookupKey{Kind: rootedproof.LookupSelectedModule, Key: modulePath})
			add(rootedproof.LookupKey{Kind: rootedproof.LookupSelectedModulePath, Key: modulePath})
			add(rootedproof.LookupKey{Kind: rootedproof.LookupRootedOwnerDeclared, Key: modulePath})
			add(rootedproof.LookupKey{Kind: rootedproof.LookupRootedOwnerEffective, Key: modulePath})
		}
	}
	for _, key := range plan.Keys {
		if key.Premise != PrerequisitePremiseReleaseClosure {
			continue
		}
		if subject := strings.TrimSpace(key.Subject); subject != "" {
			add(rootedproof.LookupKey{Kind: rootedproof.LookupPackage, Key: subject})
		}
	}
	out := make([]rootedproof.LookupKey, 0, len(byIdentity))
	for _, key := range byIdentity {
		out = append(out, key)
	}
	sort.Slice(out, func(i, j int) bool { return rootedLookupKeyLess(out[i], out[j]) })
	return out, nil
}

func rootedLookupKeyLess(a, b rootedproof.LookupKey) bool {
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Key != b.Key {
		return a.Key < b.Key
	}
	return a.Package < b.Package
}

func rootedAffectedIndices(keys []rootedproof.BranchKey) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, key := range keys {
		if !seen[key.AffectedEntryIndex] {
			seen[key.AffectedEntryIndex] = true
			out = append(out, key.AffectedEntryIndex)
		}
	}
	sort.Ints(out)
	return out
}

// rootedReviewedMaterialDigests binds the exact reviewed supplemental
// material. A relation without its archived bytes authorizes nothing.
func rootedReviewedMaterialDigests(binding *PrerequisiteRequirementBinding) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for i, relation := range binding.SupplementalAdvisoryRelations {
		if len(relation.Raw) == 0 {
			return nil, fmt.Errorf("rooted case pins: supplemental relation %d has no archived bytes", i)
		}
		got := hashBytes(relation.Raw)
		if got != relation.SupplementalAdvisoryDigest {
			return nil, fmt.Errorf("rooted case pins: supplemental relation %d bytes hash to %s, not %s", i, got, relation.SupplementalAdvisoryDigest)
		}
		if !seen[got] {
			seen[got] = true
			out = append(out, got)
		}
	}
	sort.Strings(out)
	return out, nil
}

func rootedCaseScope(in RootedCaseInput, caseIn PrerequisitePlanInput) rootedproof.BuildCaseScope {
	scope := prerequisiteScopeFor(caseIn)
	return rootedproof.BuildCaseScope{
		FindingID:           caseIn.FindingID,
		InputDigest:         caseIn.RequirementBinding.FindingInputHash,
		ContentDigest:       caseIn.SnapshotHash,
		Revision:            in.Revision,
		PreparedScopeDigest: hashCanonical(scope),
		TargetIdentity:      scope.TargetIdentity,
		ProfileDigest:       profileDigestOf(caseIn.Profile),
	}
}

func rootedBuildInputs(binding *PrerequisiteRequirementBinding, materialDigests []string,
	indices []int, universe, serviced []rootedproof.BranchKey, lookups []rootedproof.LookupKey) rootedproof.BuildInputs {
	if indices == nil {
		indices = []int{}
	}
	if materialDigests == nil {
		materialDigests = []string{}
	}
	if universe == nil {
		universe = []rootedproof.BranchKey{}
	}
	if serviced == nil {
		serviced = []rootedproof.BranchKey{}
	}
	if lookups == nil {
		lookups = []rootedproof.LookupKey{}
	}
	return rootedproof.BuildInputs{
		AdvisoryDigest:          binding.PrimaryAdvisoryDigest,
		ReviewedMaterialDigests: slices.Clone(materialDigests),
		AffectedIndices:         slices.Clone(indices),
		BranchUniverse:          slices.Clone(universe),
		ServicedKeys:            slices.Clone(serviced),
		LookupKeys:              slices.Clone(lookups),
	}
}

// rootedCaseDigest freezes the case identity independent of the selected
// variant, the pass-one observation and the attempt namespace. Attempts of the
// same case therefore share a case digest while their request digests differ.
func rootedCaseDigest(caseScope rootedproof.BuildCaseScope, inputs rootedproof.BuildInputs) string {
	return hashCanonical(struct {
		Schema            string                     `json:"schema"`
		Case              rootedproof.BuildCaseScope `json:"case"`
		AdvisoryDigest    string                     `json:"advisory_digest"`
		ReviewedMaterials []string                   `json:"reviewed_material_digests"`
		BranchUniverse    []rootedproof.BranchKey    `json:"branch_universe"`
		LookupKeys        []rootedproof.LookupKey    `json:"lookup_keys"`
	}{
		Schema: "rooted-case-pins.v1", Case: caseScope,
		AdvisoryDigest:    inputs.AdvisoryDigest,
		ReviewedMaterials: inputs.ReviewedMaterialDigests,
		BranchUniverse:    inputs.BranchUniverse, LookupKeys: inputs.LookupKeys,
	})
}

func rootedPassOneObservation(in RootedCaseInput, caseDigest string) (rootedproof.ObservationIdentity, error) {
	observationID := strings.TrimSpace(in.PassOneObservationID)
	if observationID == "" {
		digest := hashCanonical(struct {
			Schema     string              `json:"schema"`
			CaseDigest string              `json:"case_digest"`
			Variant    rootedproof.Variant `json:"variant"`
		}{
			Schema: "rooted-pass-one-observation.v1", CaseDigest: caseDigest, Variant: in.Variant,
		})
		observationID = rootedPassOneObservationPrefix + digest[:24]
	}
	return rootedproof.ObservationIdentity{
		RunID: in.RunID, Attempt: in.Attempt, SessionID: in.SessionID,
		Role: string(SessionRoleAcquisition), Phase: string(SessionPhaseAcquisition),
		Tool: RootedBuildAttestationTool, ObservationID: observationID,
	}, nil
}

func rootedBuildRoot(binding *affected.ReleasePackageScopeBinding) (rootedproof.BuildRoot, error) {
	scope := binding.Scope
	kind := rootedproof.BuildRootReleaseMain
	if scope.IsLibraryRoot() {
		kind = rootedproof.BuildRootLibraryAPI
	}
	root := rootedproof.BuildRoot{
		Kind: kind, ModuleRoot: scope.ModuleRoot,
		Entrypoint: scope.Entrypoint, ImportPath: binding.RootImportPath,
	}
	if kind == rootedproof.BuildRootReleaseMain {
		recipePath := scope.RecipeRef
		if i := strings.IndexByte(recipePath, '#'); i >= 0 {
			recipePath = recipePath[:i]
		}
		recipePath = strings.TrimPrefix(strings.TrimSpace(recipePath), "./")
		if recipePath == "" {
			return root, errors.New("rooted case pins: release recipe identity is required")
		}
		root.Recipe = &rootedproof.RecipeIdentity{Path: recipePath, Digest: scope.RecipeSHA256}
	}
	return root, nil
}

func rootedExpectedBuild(in RootedCaseInput, caseIn PrerequisitePlanInput,
	replacements []rootedproof.Replacement) (rootedproof.ExpectedBuild, error) {
	binding := caseIn.ReleaseScopeBinding
	build := binding.Build
	effective := caseIn.EffectiveBuildHash
	if effective == "" {
		return rootedproof.ExpectedBuild{}, errors.New("rooted case pins: effective build identity is not pinned")
	}
	tags := sortedUniqueStrings(build.BuildTags)
	for _, tag := range tags {
		if strings.TrimSpace(tag) == "" {
			return rootedproof.ExpectedBuild{}, errors.New("rooted case pins: an empty build tag is not a pin")
		}
	}
	language := rootedproof.LanguagePolicy{
		GoVersion:       firstNonEmpty(strings.TrimSpace(build.GoModDirective), strings.TrimPrefix(strings.TrimSpace(binding.Compiler), "go")),
		Experiments:     []string{},
		SourceSelection: "go_directive",
	}
	if in.Language != nil {
		language = *in.Language
		if language.Experiments == nil {
			language.Experiments = []string{}
		}
	}
	cgo := "0"
	if build.CGOEnabled {
		cgo = "1"
	}
	vendor := "off"
	if build.VendorMode {
		vendor = "vendor"
	}
	if binding.Overlays != "" && binding.Overlays != "none-admitted" {
		return rootedproof.ExpectedBuild{}, fmt.Errorf("rooted case pins: overlay policy %q is not admitted", binding.Overlays)
	}
	expected := rootedproof.ExpectedBuild{
		MeasuredIdentity: hashCanonical(build), EffectiveIdentity: effective,
		Toolchain: in.Toolchain,
		GOOS:      build.GOOS, GOARCH: build.GOARCH,
		Tags: tags, PlatformFeatures: splitRootedFeatures(binding.PlatformFeatures),
		CGO: cgo, ModuleMode: strings.TrimPrefix(binding.ModuleMode, "-mod="),
		WorkspaceMode: binding.WorkspaceMode, VendorMode: vendor, OverlayPolicy: "none",
		Replacements: replacements, Language: language,
		PackageArgv: append([]string(nil), binding.Argv...),
		ModuleArgv:  affected.ReleaseModuleSelectionArgs(build),
	}
	if in.InputPins == nil {
		return expected, nil
	}
	pins := *in.InputPins
	if pins.Toolchain.Version != in.Toolchain.Version || pins.Toolchain.TreeDigest != in.Toolchain.Digest {
		return rootedproof.ExpectedBuild{}, errors.New("rooted case pins: provisioned toolchain does not match the pinned distribution")
	}
	if pins.Checkout.TreeDigest != caseIn.SnapshotHash {
		return rootedproof.ExpectedBuild{}, errors.New("rooted case pins: provisioned checkout does not match the pinned snapshot content")
	}
	measured, effectiveIdentity, err := evidencetools.RootedBuildIdentities(evidencetools.RootedBuildIdentityInputs{
		Toolchain:      pins.Toolchain,
		Checkout:       pins.Checkout,
		ModuleStore:    pins.ModuleStore,
		Build:          expected,
		MainModulePath: binding.ModulePath,
	})
	if err != nil {
		return rootedproof.ExpectedBuild{}, fmt.Errorf("rooted case pins: provisioned build identities: %w", err)
	}
	expected.MeasuredIdentity = measured
	expected.EffectiveIdentity = effectiveIdentity
	return expected, nil
}

func splitRootedFeatures(raw string) []string {
	return sortedUniqueStrings(strings.Fields(raw))
}

func sortedUniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, value := range in {
		if seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// rootedReplacements joins the binding's replace directives to independently
// supplied pinned rows. A directive without exactly one row is an error.
func rootedReplacements(directives []domain.ReplaceDirective, supplied []rootedproof.Replacement) ([]rootedproof.Replacement, error) {
	if len(directives) == 0 {
		if len(supplied) != 0 {
			return nil, errors.New("rooted case pins: replacement pins supplied without a build replacement directive")
		}
		return []rootedproof.Replacement{}, nil
	}
	byDeclared := map[string][]rootedproof.Replacement{}
	for _, row := range supplied {
		identity := row.DeclaredPath + "\x00" + row.DeclaredVersion
		byDeclared[identity] = append(byDeclared[identity], row)
	}
	out := make([]rootedproof.Replacement, 0, len(directives))
	for _, directive := range directives {
		declaredPath, declaredVersion, ok := splitRootedCoordinate(directive.Old)
		if !ok {
			return nil, fmt.Errorf("rooted case pins: replacement directive %q has no canonical declared module", directive.Old)
		}
		identity := declaredPath + "\x00" + declaredVersion
		rows := byDeclared[identity]
		if len(rows) != 1 {
			return nil, fmt.Errorf("rooted case pins: replacement directive %q needs exactly one independent pin, got %d", directive.Old, len(rows))
		}
		delete(byDeclared, identity)
		if err := rootedReplacementMatches(rows[0], directive.New); err != nil {
			return nil, err
		}
		out = append(out, rows[0])
	}
	if len(byDeclared) != 0 {
		return nil, errors.New("rooted case pins: replacement pins do not match the build replacement directives")
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.DeclaredPath != b.DeclaredPath {
			return a.DeclaredPath < b.DeclaredPath
		}
		if a.DeclaredVersion != b.DeclaredVersion {
			return a.DeclaredVersion < b.DeclaredVersion
		}
		if a.EffectivePath != b.EffectivePath {
			return a.EffectivePath < b.EffectivePath
		}
		if a.EffectiveVersion != b.EffectiveVersion {
			return a.EffectiveVersion < b.EffectiveVersion
		}
		if a.LocalDirectory != b.LocalDirectory {
			return a.LocalDirectory < b.LocalDirectory
		}
		return a.LocalTreeDigest < b.LocalTreeDigest
	})
	return out, nil
}

func rootedReplacementMatches(row rootedproof.Replacement, directiveNew string) error {
	target := strings.TrimSpace(directiveNew)
	if target == "" {
		return errors.New("rooted case pins: replacement directive has no target")
	}
	local := strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") ||
		strings.HasPrefix(target, "/") || path.IsAbs(target)
	if local {
		directory := strings.TrimPrefix(target, "./")
		if directory != row.LocalDirectory || row.LocalTreeDigest == "" {
			return fmt.Errorf("rooted case pins: local replacement %q does not match its pinned directory/tree", target)
		}
		if row.EffectivePath == "" {
			return fmt.Errorf("rooted case pins: local replacement %q needs an effective module identity", target)
		}
		return nil
	}
	effectivePath, effectiveVersion, ok := splitRootedCoordinate(target)
	if !ok {
		return fmt.Errorf("rooted case pins: replacement target %q has no canonical module identity", target)
	}
	if row.LocalDirectory != "" || row.LocalTreeDigest != "" {
		return fmt.Errorf("rooted case pins: replacement %q carries a local directory pin for a module target", target)
	}
	if row.EffectivePath != effectivePath || row.EffectiveVersion != effectiveVersion {
		return fmt.Errorf("rooted case pins: replacement %q does not match its pinned effective identity %s@%s",
			target, row.EffectivePath, row.EffectiveVersion)
	}
	return nil
}

func splitRootedCoordinate(raw string) (string, string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	at := strings.LastIndexByte(raw, '@')
	if at < 0 {
		if module.CheckPath(raw) != nil {
			return "", "", false
		}
		return raw, "", true
	}
	pathValue, version := raw[:at], raw[at+1:]
	if module.CheckPath(pathValue) != nil || module.CanonicalVersion(version) != version {
		return "", "", false
	}
	return pathValue, version, true
}

// rootedCatalogueDigest is the canonical digest of the exact reviewed
// launcher catalogue. It is independent of any producer response.
func rootedCatalogueDigest(catalogue []goanalysis.LauncherSymbol) (string, error) {
	rows := rootedCensusCatalogue(catalogue)
	digest, err := rootedproof.LauncherCatalogueDigest(rows)
	if err != nil {
		return "", fmt.Errorf("rooted case pins: launcher catalogue: %w", err)
	}
	return digest, nil
}

func rootedCensusCatalogue(catalogue []goanalysis.LauncherSymbol) []rootedproof.LauncherCatalogueRow {
	out := make([]rootedproof.LauncherCatalogueRow, len(catalogue))
	for i, row := range catalogue {
		out[i] = rootedproof.LauncherCatalogueRow{
			Package: row.Package, Receiver: row.Receiver, Pointer: row.Pointer, Member: row.Member,
		}
	}
	return out
}
