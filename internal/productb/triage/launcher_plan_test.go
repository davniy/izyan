package triage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/productb/vulnerability"
)

const launcherPlanModule = "example.test/lib"

type launcherPlanFixture struct {
	in PrerequisitePlanInput

	launcher PrerequisiteRequirement
	read     PrerequisiteRequirement
	write    PrerequisiteRequirement
	unlisted PrerequisiteRequirement
	sibling  PrerequisiteRequirement
}

// newLauncherPlanFixture builds one unrelated synthetic release and two
// reviewed mechanism branches plus an unlisted branch and a sibling entry.
// It never consults a product tree, advisory corpus or benchmark fixture.
func newLauncherPlanFixture(t *testing.T) *launcherPlanFixture {
	t.Helper()
	base := newLauncherAuthorityFixture(t)
	scope := cloneReleasePackageScope(&base.scope)
	releaseBinding := cloneReleasePackageScopeBinding(&base.binding)
	advisoryRaw := append([]byte(nil), base.recordRaw...)
	advisoryHash := hashBytes(advisoryRaw)
	index := 0
	siblingIndex := 1

	structured := func(entry string, entryIndex *int, symbol, branch string) PrerequisiteRequirement {
		return PrerequisiteRequirement{
			AdvisoryDigest: advisoryHash, AffectedEntry: entry, AffectedEntryIndex: entryIndex,
			Branch: branch, Kind: PrerequisiteRequirementReachability,
			Subject: launcherPlanModule + "." + symbol, Package: launcherPlanModule, Symbol: symbol,
			Provenance: PrerequisiteRequirementStructured,
			Descriptor: &ReviewedRequirementDescriptor{Locator: entry + ".imports." + symbol},
		}
	}
	read := structured("affected[0]", &index, "Read", "affected[0]:"+launcherPlanModule+".Read")
	write := structured("affected[0]", &index, "Write", "affected[0]:"+launcherPlanModule+".Write")
	unlisted := structured("affected[0]", &index, "Delete", "affected[0]:"+launcherPlanModule+".Delete")
	sibling := structured("affected[1]", &siblingIndex, "Read", "affected[1]:"+launcherPlanModule+".Read")
	launcher := PrerequisiteRequirement{
		AdvisoryDigest: advisoryHash, AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Branch: "launcher-role", Kind: PrerequisiteRequirementLauncherCensus,
		Subject:    "product-listener-census",
		Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "reviewed-launcher", Source: LauncherAuthorityDescriptorSource, Locator: "requirements[0]",
		},
	}
	requirements := CanonicalPrerequisiteRequirements([]PrerequisiteRequirement{read, write, unlisted, sibling, launcher})
	config := LauncherAuthorityConfiguration{
		Mode: LauncherAuthoritySourceDefaultsOnly, SourceProfile: goanalysis.LauncherCensusSourceProfile,
	}
	authority := LauncherAuthority{
		SchemaVersion:         LauncherAuthoritySchema,
		ReleaseScopeHash:      releaseBinding.ScopeHash,
		ProfileID:             "launcher-plan-profile",
		PrimaryAdvisoryDigest: advisoryHash,
		Configuration:         config,
		Catalogue: []goanalysis.LauncherSymbol{{
			Package: "example.test/shapes", Receiver: "Server", Pointer: true, Member: "Serve",
		}},
		Requirements: []LauncherAuthorityRequirement{{
			RequirementSHA256:  CanonicalPrerequisiteRequirementHash(launcher),
			AffectedEntryIndex: index,
			Subject:            launcher.effectiveSubject(),
			Branches:           []string{read.Branch, write.Branch},
		}},
	}
	raw, err := json.Marshal(authority)
	if err != nil {
		t.Fatal(err)
	}
	sha := hashBytes(raw)
	profileValue := NewTriageProfile(TriageProfile{
		ID: authority.ProfileID, Kind: TriageProfileRelease, Source: "reviewed-launcher-authority",
		ConfigurationDigest: CanonicalLauncherAuthorityConfigurationHash(config),
		MaterialDigest:      sha,
	})
	profile := &profileValue
	build := scope.Target
	target := &TriageTarget{
		Kind: TriageTargetReleaseBuild, SnapshotHash: releaseBinding.Build.ContentHash,
		Entrypoint: scope.Entrypoint, Build: &build, RecipeRef: scope.RecipeRef,
		RecipeSHA256: scope.RecipeSHA256, RecipeBuildID: scope.RecipeBuildID,
		ModuleRoot: scope.ModuleRoot, Source: "operator-declared",
		Profile: cloneTriageProfile(profile),
	}
	binding := &PrerequisiteRequirementBinding{
		SchemaVersion:               PrerequisiteRequirementsSchemaVersion,
		DerivationPolicy:            PrerequisiteRequirementDerivationPolicy,
		FindingID:                   "vex-launcher-plan",
		FindingInputHash:            "launcher-plan-finding",
		SnapshotHash:                releaseBinding.Build.ContentHash,
		RequestedTarget:             cloneTriageTarget(target),
		RequestedTargetHash:         hashCanonical(*target),
		Profile:                     cloneTriageProfile(profile),
		ProfileDigest:               profileDigestOf(profile),
		PrimaryAdvisoryDigest:       advisoryHash,
		AffectedEntryInventoryCount: 2,
		Requirements:                requirements,
		RequirementsHash:            CanonicalPrerequisiteRequirementsHash(requirements),
		Entries: []PrerequisiteEntryBinding{
			{
				AffectedEntry: "affected[0]", EntryIndex: 0, Module: launcherPlanModule, Ecosystem: "Go",
				Disposition: "STRUCTURED", RequirementIndexes: requirementIndexesFor(requirements, "affected[0]"),
			},
			{
				AffectedEntry: "affected[1]", EntryIndex: 1, Module: launcherPlanModule, Ecosystem: "Go",
				Disposition: "STRUCTURED", RequirementIndexes: requirementIndexesFor(requirements, "affected[1]"),
			},
		},
	}
	binding.Hash = CanonicalPrerequisiteRequirementBindingHash(*binding)
	if err := ValidatePrerequisiteRequirementBinding(*binding); err != nil {
		t.Fatalf("launcher plan requirement binding: %v", err)
	}
	in := PrerequisitePlanInput{
		FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash,
		EffectiveBuildHash: "analysis-build",
		MeasuredBuildHash:  hashCanonical(releaseBinding.Build),
		AdvisoryDigest:     advisoryHash, AdvisoryRaw: advisoryRaw, AffectedEntry: "affected[0]",
		Target: target, Profile: profile, ReleaseScope: scope, ReleaseScopeComplete: true,
		ReleaseScopeBinding: releaseBinding,
		RequirementBinding:  binding, Requirements: requirements,
		LauncherAuthority: &CapturedLauncherAuthority{SHA256: sha, Size: int64(len(raw)), Raw: raw},
	}
	return &launcherPlanFixture{
		in:       in,
		launcher: launcher, read: read, write: write, unlisted: unlisted, sibling: sibling,
	}
}

func requirementIndexesFor(requirements []PrerequisiteRequirement, entry string) []int {
	var out []int
	for i, requirement := range requirements {
		if requirement.AffectedEntry == entry {
			out = append(out, i)
		}
	}
	return out
}

// launcherPlanWithAcquisition attaches the exact v4 scope record the
// evaluator requires. It is derived from the plan input, never from a probe.
func launcherPlanWithAcquisition(in PrerequisitePlanInput) PrerequisitePlanInput {
	scope := prerequisiteScopeFor(in)
	in.Acquisition = &EvidenceAcquisition{
		SchemaVersion: EvidenceAcquisitionSchemaVersionV4,
		FindingID:     in.FindingID, SnapshotHash: in.SnapshotHash,
		RunID: "run-launcher-plan", AcquisitionOwner: VerificationRoleAcquisition,
		AcquisitionSessionID: "session-launcher-plan", Scope: &scope,
		AdvisoryDigest: scope.AdvisoryDigest, AdvisoryEntry: scope.AffectedEntry,
		RequestedTarget: cloneTriageTarget(in.Target), RequestedProfileIdentity: cloneTriageProfile(in.Profile),
		EffectiveBuildHash: in.EffectiveBuildHash,
		RequirementSetHash: CanonicalPrerequisiteRequirementsHash(in.boundRequirements()),
	}
	return in
}

func launcherPlanWithRequirements(t *testing.T, in PrerequisitePlanInput, requirements []PrerequisiteRequirement) PrerequisitePlanInput {
	t.Helper()
	requirements = CanonicalPrerequisiteRequirements(requirements)
	binding := cloneRequirementBinding(in.RequirementBinding)
	binding.Requirements = clonePrerequisiteRequirements(requirements)
	binding.RequirementsHash = CanonicalPrerequisiteRequirementsHash(requirements)
	for i := range binding.Entries {
		binding.Entries[i].RequirementIndexes = requirementIndexesFor(requirements, binding.Entries[i].AffectedEntry)
	}
	binding.Hash = CanonicalPrerequisiteRequirementBindingHash(*binding)
	if err := ValidatePrerequisiteRequirementBinding(*binding); err != nil {
		t.Fatalf("mutated launcher requirement binding: %v", err)
	}
	in.RequirementBinding = binding
	in.Requirements = clonePrerequisiteRequirements(requirements)
	return in
}

func launcherPlanWithProfile(t *testing.T, in PrerequisitePlanInput, mutate func(*TriageProfile)) PrerequisitePlanInput {
	t.Helper()
	profile := *in.Profile
	mutate(&profile)
	profile = NewTriageProfile(profile)
	in.Profile = &profile
	binding := cloneRequirementBinding(in.RequirementBinding)
	binding.Profile = cloneTriageProfile(&profile)
	binding.ProfileDigest = profileDigestOf(&profile)
	binding.Hash = CanonicalPrerequisiteRequirementBindingHash(*binding)
	if err := ValidatePrerequisiteRequirementBinding(*binding); err != nil {
		t.Fatalf("mutated launcher profile binding: %v", err)
	}
	in.RequirementBinding = binding
	return in
}

func launcherPlanRepinAuthority(t *testing.T, in PrerequisitePlanInput, mutate func(*LauncherAuthority)) PrerequisitePlanInput {
	t.Helper()
	doc, err := in.LauncherAuthority.Document()
	if err != nil {
		t.Fatalf("decode launcher authority: %v", err)
	}
	mutate(&doc)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sha := hashBytes(raw)
	in.LauncherAuthority = &CapturedLauncherAuthority{SHA256: sha, Size: int64(len(raw)), Raw: raw}
	return launcherPlanWithProfile(t, in, func(profile *TriageProfile) { profile.MaterialDigest = sha })
}

func launcherPlanCohort(t *testing.T, in PrerequisitePlanInput) launcherCensusCohort {
	t.Helper()
	cohort, err := deriveLauncherCensusCohort(in)
	if err != nil {
		t.Fatalf("derive launcher cohort: %v", err)
	}
	return cohort
}

func launcherPlanRequests(plan AcquisitionPlan, tool string) []AcquisitionToolRequest {
	var out []AcquisitionToolRequest
	for _, request := range plan.Requests {
		if request.Tool == tool {
			out = append(out, request)
		}
	}
	return out
}

func launcherPlanKeyBranches(keys []PrerequisiteKey) []string {
	var out []string
	for _, key := range keys {
		out = append(out, key.Branch)
	}
	return out
}

func TestV4LauncherCensusPlan(t *testing.T) {
	t.Run("one hash two named branches", func(t *testing.T) {
		fixture := newLauncherPlanFixture(t)
		in := launcherPlanWithAcquisition(fixture.in)
		cohort := launcherPlanCohort(t, in)
		if len(cohort.Keys) != 2 || len(cohort.RequirementHashes) != 1 ||
			cohort.RequirementHashes[0] != CanonicalPrerequisiteRequirementHash(fixture.launcher) {
			t.Fatalf("cohort = %+v", cohort)
		}
		branches := launcherPlanKeyBranches(cohort.Keys)
		if !strings.Contains(strings.Join(branches, ","), fixture.read.Branch) ||
			!strings.Contains(strings.Join(branches, ","), fixture.write.Branch) {
			t.Fatalf("cohort lost a named branch: %v", branches)
		}
		for _, key := range cohort.Keys {
			if key.Branch == fixture.unlisted.Branch || key.Branch == fixture.sibling.Branch {
				t.Fatalf("unlisted or sibling branch was serviced: %+v", key)
			}
			if key.Subject != fixture.launcher.effectiveSubject() || key.Premise != PrerequisitePremiseLauncherCensus {
				t.Fatalf("cohort key is not the reviewed launcher premise: %+v", key)
			}
		}

		// The admitted complete inventory is a role-owned summary; it never
		// satisfies the acquisition prerequisite. Pass 1 must acquire one
		// acquisition-owned inventory and deduplicate every consumer onto it.
		pass1 := PlanAcquisitionPass(in, 1, nil)
		inventories := launcherPlanRequests(pass1, "package-inventory")
		if len(inventories) != 1 {
			t.Fatalf("pass 1 inventory requests = %+v", pass1.Requests)
		}
		if !equalPrerequisiteKeySets(inventories[0].Keys, cohort.Keys) {
			t.Fatalf("inventory keys = %+v, want %+v", inventories[0].Keys, cohort.Keys)
		}
		for _, request := range pass1.Requests {
			switch request.Tool {
			case "find_listeners", "check_call_site_guard", "field_assignments":
				t.Fatalf("v4 launcher locator was planned in pass 1: %+v", request)
			}
		}

		// A role-owned or digest-only inventory is not an admitted
		// acquisition measurement, so pass 2 cannot run the census without
		// the exact pass-1 inventory reference.
		if censuses := launcherPlanRequests(PlanAcquisitionPass(in, 2, nil), evidencetools.RootedLauncherCensusTool); len(censuses) != 0 {
			t.Fatalf("census ran without an admitted inventory: %+v", censuses)
		}

		pass2Input := in
		pass2Input.ReleaseInventoryReference = "sha256:" + strings.Repeat("a", 64)
		pass2 := PlanAcquisitionPass(pass2Input, 2, nil)
		censuses := launcherPlanRequests(pass2, evidencetools.RootedLauncherCensusTool)
		if len(censuses) != 1 || len(pass2.Requests) == 0 || pass2.Requests[0].Tool != evidencetools.RootedLauncherCensusTool {
			t.Fatalf("pass 2 launcher requests = %+v", pass2.Requests)
		}
		if !equalPrerequisiteKeySets(censuses[0].Keys, cohort.Keys) {
			t.Fatalf("census keys = %+v, want %+v", censuses[0].Keys, cohort.Keys)
		}
		var args evidencetools.RootedLauncherCensusArgs
		if err := json.Unmarshal(censuses[0].Arguments, &args); err != nil {
			t.Fatal(err)
		}
		if args.InventoryReference != pass2Input.ReleaseInventoryReference ||
			args.AuthoritySHA256 != in.LauncherAuthority.SHA256 ||
			len(args.RequirementHashes) != 1 || args.RequirementHashes[0] != cohort.RequirementHashes[0] {
			t.Fatalf("census arguments = %+v", args)
		}
		for _, request := range pass2.Requests {
			switch request.Tool {
			case "find_listeners", "check_call_site_guard", "field_assignments":
				t.Fatalf("v4 launcher locator was planned in pass 2: %+v", request)
			}
		}
	})

	t.Run("all exact keys survive a transient status", func(t *testing.T) {
		fixture := newLauncherPlanFixture(t)
		in := launcherPlanWithAcquisition(fixture.in)
		cohort := launcherPlanCohort(t, in)
		index := 0
		withLegacyFinding := in
		acq := *in.Acquisition
		acq.Findings = []AcquisitionFinding{{
			Kind:    AcquisitionFindingHTTPEntrypointGated,
			Subject: fixture.launcher.effectiveSubject(), Branch: fixture.read.Branch,
			AffectedEntry: "affected[0]", AffectedEntryIndex: &index, Qualified: true,
			Coverage: evidencetools.CompletenessComplete, Detail: "synthetic transient premise status",
		}}
		withLegacyFinding.Acquisition = &acq
		cohortWithFinding := launcherPlanCohort(t, withLegacyFinding)
		if !equalPrerequisiteKeySets(cohort.Keys, cohortWithFinding.Keys) {
			t.Fatalf("cohort keys changed with transient evidence: %+v vs %+v", cohort.Keys, cohortWithFinding.Keys)
		}
		// One key may be decided and another still open; the producing batch
		// must still carry every authorized key.
		evaluation := PrerequisiteEvaluation{Premises: []PrerequisitePremiseEvaluation{
			{Key: cohort.Keys[0], Status: PrerequisitePremiseBlocked},
			{Key: cohort.Keys[1], Status: PrerequisitePremiseUnknown},
		}}
		if !cohort.hasOpenPremise(evaluation) {
			t.Fatal("cohort lost its open premise")
		}
		pass2Input := withLegacyFinding
		pass2Input.ReleaseInventoryReference = "sha256:" + strings.Repeat("b", 64)
		censuses := launcherPlanRequests(PlanAcquisitionPass(pass2Input, 2, nil), evidencetools.RootedLauncherCensusTool)
		if len(censuses) != 1 || !equalPrerequisiteKeySets(censuses[0].Keys, cohort.Keys) {
			t.Fatalf("producing keys = %+v, want the full cohort %+v", censuses, cohort.Keys)
		}
	})

	t.Run("coexists with the operation planner", func(t *testing.T) {
		fixture := newLauncherPlanFixture(t)
		index := 0
		operation := PrerequisiteRequirement{
			AdvisoryDigest: hashBytes(fixture.in.AdvisoryRaw), AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
			Branch: "affected[0]:" + launcherPlanModule + ".Server.Serve", Kind: PrerequisiteRequirementOperation,
			Subject: launcherPlanModule + ".Server.Serve", Package: launcherPlanModule,
			Receiver: "Server", Operation: "Serve",
			Provenance: PrerequisiteRequirementReviewed,
			Descriptor: &ReviewedRequirementDescriptor{ID: "reviewed-operation", Source: "reviewed-operation", Locator: "affected[0].operation"},
		}
		in := launcherPlanWithRequirements(t, fixture.in, append(append([]PrerequisiteRequirement(nil), fixture.in.Requirements...), operation))
		in = launcherPlanWithAcquisition(in)
		pass1 := PlanAcquisitionPass(in, 1, nil)
		inventories := launcherPlanRequests(pass1, "package-inventory")
		if len(inventories) != 1 {
			t.Fatalf("pass 1 inventory requests = %+v", pass1.Requests)
		}
		if len(inventories[0].Keys) != 3 {
			t.Fatalf("inventory did not union both census consumers: %+v", inventories[0].Keys)
		}
		pass2Input := in
		pass2Input.ReleaseInventoryReference = "sha256:" + strings.Repeat("c", 64)
		pass2 := PlanAcquisitionPass(pass2Input, 2, nil)
		if len(pass2.Requests) < 2 ||
			pass2.Requests[0].Tool != evidencetools.RootedLauncherCensusTool ||
			pass2.Requests[1].Tool != evidencetools.RootedOperationCensusTool {
			t.Fatalf("census batches did not coexist: %+v", pass2.Requests)
		}
	})

	t.Run("rejects independent input drift", func(t *testing.T) {
		fixture := newLauncherPlanFixture(t)
		index := 0
		for name, test := range map[string]struct {
			mutate func(*testing.T, PrerequisitePlanInput) PrerequisitePlanInput
			open   bool
		}{
			"wrong measured build": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					in.MeasuredBuildHash = strings.Repeat("0", 64)
					return in
				},
			},
			"wrong target": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					target := *in.Target
					target.Entrypoint = "./cmd/other"
					in.Target = &target
					return in
				},
			},
			"wrong module root": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					target := *in.Target
					target.ModuleRoot = "cmd"
					in.Target = &target
					return in
				},
			},
			"wrong profile id": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					return launcherPlanRepinAuthority(t, in, func(doc *LauncherAuthority) { doc.ProfileID = "foreign-profile" })
				},
			},
			"wrong profile configuration": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					return launcherPlanWithProfile(t, in, func(profile *TriageProfile) {
						profile.ConfigurationDigest = strings.Repeat("0", 64)
					})
				},
			},
			"wrong profile material": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					return launcherPlanWithProfile(t, in, func(profile *TriageProfile) {
						profile.MaterialDigest = strings.Repeat("0", 64)
					})
				},
			},
			"wrong release scope": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					return launcherPlanRepinAuthority(t, in, func(doc *LauncherAuthority) {
						doc.ReleaseScopeHash = strings.Repeat("a", 64)
					})
				},
			},
			"wrong advisory digest": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					return launcherPlanRepinAuthority(t, in, func(doc *LauncherAuthority) {
						doc.PrimaryAdvisoryDigest = strings.Repeat("b", 64)
					})
				},
			},
			"wrong advisory bytes": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					raw := append([]byte(nil), in.AdvisoryRaw...)
					raw[len(raw)-1] ^= 0xff
					in.AdvisoryRaw = raw
					return in
				},
			},
			"wrong authority digest": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					raw := append([]byte(nil), in.LauncherAuthority.Raw...)
					raw[len(raw)-1] ^= 0xff
					in.LauncherAuthority = &CapturedLauncherAuthority{SHA256: in.LauncherAuthority.SHA256, Size: int64(len(raw)), Raw: raw}
					return in
				},
			},
			"wrong authority row index": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					return launcherPlanRepinAuthority(t, in, func(doc *LauncherAuthority) {
						doc.Requirements[0].AffectedEntryIndex = 1
					})
				},
			},
			"ungrounded descriptor": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					requirements := append([]PrerequisiteRequirement(nil), in.Requirements...)
					for i := range requirements {
						if CanonicalPrerequisiteRequirementHash(requirements[i]) == CanonicalPrerequisiteRequirementHash(fixture.launcher) {
							requirements[i].Descriptor = &ReviewedRequirementDescriptor{
								ID: "reviewed-launcher", Source: LauncherAuthorityDescriptorSource, Locator: "requirements[1]",
							}
						}
					}
					in = launcherPlanWithRequirements(t, in, requirements)
					return launcherPlanRepinAuthority(t, in, func(doc *LauncherAuthority) {
						doc.Requirements[0].RequirementSHA256 = CanonicalPrerequisiteRequirementHash(requirementsForHash(t, in, fixture.launcher))
					})
				},
			},
			"standalone launcher branch": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					return launcherPlanRepinAuthority(t, in, func(doc *LauncherAuthority) {
						doc.Requirements[0].Branches = []string{fixture.launcher.effectiveBranch()}
					})
				},
				open: true,
			},
			"separately modeled configuration subjects": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					requirements := append([]PrerequisiteRequirement(nil), in.Requirements...)
					for i := range requirements {
						if CanonicalPrerequisiteRequirementHash(requirements[i]) == CanonicalPrerequisiteRequirementHash(fixture.launcher) {
							requirements[i].ConfigurationSubjects = []string{launcherPlanModule + ".Config.Enabled"}
						}
					}
					in = launcherPlanWithRequirements(t, in, requirements)
					return launcherPlanRepinAuthority(t, in, func(doc *LauncherAuthority) {
						doc.Requirements[0].RequirementSHA256 = CanonicalPrerequisiteRequirementHash(requirementsForHash(t, in, fixture.launcher))
					})
				},
				open: true,
			},
			"ambiguous premise key ownership": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					second := fixture.launcher
					second.Descriptor = &ReviewedRequirementDescriptor{
						ID: "reviewed-launcher-duplicate", Source: LauncherAuthorityDescriptorSource, Locator: "requirements[1]",
					}
					return launcherPlanWithRequirements(t, in, append(append([]PrerequisiteRequirement(nil), in.Requirements...), second))
				},
			},
			"ambiguous branch ownership": {
				mutate: func(t *testing.T, in PrerequisitePlanInput) PrerequisitePlanInput {
					second := fixture.launcher
					second.Subject = "second-listener-census"
					second.Branch = "second-launcher-role"
					second.Descriptor = &ReviewedRequirementDescriptor{
						ID: "reviewed-launcher-two", Source: LauncherAuthorityDescriptorSource, Locator: "requirements[1]",
					}
					requirements := append(append([]PrerequisiteRequirement(nil), in.Requirements...), second)
					in = launcherPlanWithRequirements(t, in, requirements)
					return launcherPlanRepinAuthority(t, in, func(doc *LauncherAuthority) {
						doc.Requirements = append(doc.Requirements, LauncherAuthorityRequirement{
							RequirementSHA256:  CanonicalPrerequisiteRequirementHash(second),
							AffectedEntryIndex: index,
							Subject:            second.effectiveSubject(),
							Branches:           []string{fixture.read.Branch, fixture.write.Branch},
						})
					})
				},
			},
		} {
			t.Run(name, func(t *testing.T) {
				in := test.mutate(t, fixture.in)
				cohort, err := deriveLauncherCensusCohort(in)
				if test.open {
					if err != nil || len(cohort.Keys) != 0 {
						t.Fatalf("ungrounded authority closed a key: %+v (%v)", cohort, err)
					}
					return
				}
				if err == nil {
					t.Fatalf("drifted authority produced a cohort: %+v", cohort)
				}
				if len(cohort.Keys) != 0 {
					t.Fatalf("drifted authority retained keys: %+v", cohort.Keys)
				}
			})
		}
	})
}

// requirementsForHash locates the canonical requirement that replaced the
// fixture launcher after a mutation (its descriptor or configuration fields
// changed its canonical hash).
func requirementsForHash(t *testing.T, in PrerequisitePlanInput, original PrerequisiteRequirement) PrerequisiteRequirement {
	t.Helper()
	for _, requirement := range in.boundRequirements() {
		if requirement.Kind == original.Kind && requirement.AffectedEntry == original.AffectedEntry &&
			requirement.effectiveSubject() == original.effectiveSubject() &&
			requirement.Provenance == original.Provenance {
			return requirement
		}
	}
	t.Fatal("mutated launcher requirement is missing")
	return PrerequisiteRequirement{}
}

func TestPrepareLauncherCensusForStage0(t *testing.T) {
	fixture := newLauncherPlanFixture(t)
	in := fixture.in
	build := in.ReleaseScopeBinding.Build
	materials := MaterialSet{PackageBuild: &build}
	s0 := Stage0Result{
		Input: FindingInput{Finding: Finding{FindingID: "vex-launcher-plan"}},
		Snapshot: SnapshotManifest{
			ContentHash: in.SnapshotHash,
		},
		Materials: materials,
		Advisory:  vulnerability.FrozenAdvisory{SHA256: in.AdvisoryDigest},
		Investigation: InvestigationInputs{
			Records: []CapturedRecord{{
				RecordID: "CVE-launcher-plan", SHA256: in.AdvisoryDigest, Size: int64(len(in.AdvisoryRaw)),
				Raw: append([]byte(nil), in.AdvisoryRaw...),
			}},
			Profile:             cloneTriageProfile(in.Profile),
			ReleaseScope:        cloneReleasePackageScope(in.ReleaseScope),
			ReleaseScopeBinding: cloneReleasePackageScopeBinding(in.ReleaseScopeBinding),
			Requirements:        clonePrerequisiteRequirements(in.Requirements),
			RequirementBinding:  cloneRequirementBinding(in.RequirementBinding),
			LauncherAuthority:   cloneCapturedLauncherAuthority(in.LauncherAuthority),
		},
	}
	pin, err := PrepareLauncherCensusForStage0(s0)
	if err != nil {
		t.Fatalf("prepare launcher census: %v", err)
	}
	if pin == nil || len(pin.RequirementHashes) != 1 || len(pin.Catalogue) != 1 ||
		pin.AuthoritySHA256 != in.LauncherAuthority.SHA256 {
		t.Fatalf("prepared pin = %+v", pin)
	}
	if pin.Binding.ScopeHash != in.ReleaseScopeBinding.ScopeHash {
		t.Fatalf("prepared binding = %+v", pin.Binding)
	}
	s0.Investigation.LauncherAuthority = nil
	pin, err = PrepareLauncherCensusForStage0(s0)
	if err != nil || pin != nil {
		t.Fatalf("absent authority returned a pin: %+v (%v)", pin, err)
	}
}
