package triage

import (
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/rootedproof"
)

func rootedV5Evaluate(pins RootedCasePins, facts []ReachabilityFact) PrerequisiteEvaluation {
	return EvaluatePrerequisites(PrerequisiteInput{
		FindingID: pins.PlanInput.FindingID, SnapshotHash: pins.PlanInput.SnapshotHash,
		EffectiveBuildHash: pins.PlanInput.EffectiveBuildHash,
		MeasuredBuildHash:  pins.PlanInput.MeasuredBuildHash,
		AdvisoryDigest:     pins.PlanInput.AdvisoryDigest, AffectedEntry: pins.PlanInput.AffectedEntry,
		Target: pins.PlanInput.Target, Profile: pins.PlanInput.Profile,
		ReleaseScope: pins.PlanInput.ReleaseScope, ReleaseScopeComplete: pins.PlanInput.ReleaseScopeComplete,
		RequirementBinding: pins.PlanInput.RequirementBinding, Facts: facts,
	})
}

func rootedV5EntryCoveredBranches(pins RootedCasePins, index int) []string {
	for _, entry := range moduleBearingEntryBindings(pins.PlanInput.RequirementBinding) {
		if entry.EntryIndex == index {
			return entryCoveredBranches(pins.PlanInput.RequirementBinding, entry)
		}
	}
	return nil
}

func TestRootedBuildMembershipReducer(t *testing.T) {
	pins := rootedV5Pins(t)
	signer := newRootedV5Signer(t, pins.Request.PolicyEpoch)
	module0 := rootedV5ModuleForEntry(t, pins, 0)
	module1 := rootedV5ModuleForEntry(t, pins, 1)
	entry0Branches := rootedV5EntryCoveredBranches(pins, 0)
	if len(entry0Branches) == 0 {
		t.Fatal("fixture entry 0 covers no planner branch")
	}

	witnessFor := func(t *testing.T, pins RootedCasePins, set rootedproof.BuildTableSet) RootedBuildWitness {
		t.Helper()
		envelope := signer.completeEnvelope(t, pins.Request, set)
		verified, err := rootedproof.VerifyBuildAttestation(pins.Request, signer.policy, envelope)
		if err != nil {
			t.Fatalf("verify build: %v", err)
		}
		ref := rootedBuildObservationRef(pins.Request.Observation, verified.EnvelopeDigest(), rootedBuildRefCompleteness(verified))
		witness, err := BuildRootedBuildWitness(pins, verified, ref)
		if err != nil {
			t.Fatalf("build witness: %v", err)
		}
		return witness
	}

	t.Run("not-selected and not-linked excludes only the original entry", func(t *testing.T) {
		row1, path1 := rootedV5SelectedModule(t, pins, 1, module1)
		set := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row1},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path1},
			RootedOwnersDeclared: []rootedproof.OwnerIndexRow{
				rootedV5OwnerRow(module1, true, module1+"/pkg"),
			},
		}
		witness := witnessFor(t, pins, set)
		assertRootedV5Exclusion(t, witness, module0, true)
		assertRootedV5Exclusion(t, witness, module1, false)
		eval := rootedV5Evaluate(pins, witness.Facts)
		assertRootedV5BranchBlocked(t, pins, eval, 0, entry0Branches, true)
		assertRootedV5BranchBlocked(t, pins, eval, 1, rootedV5EntryCoveredBranches(pins, 1), false)
	})

	t.Run("selected but not linked qualifies", func(t *testing.T) {
		row0, path0 := rootedV5SelectedModule(t, pins, 0, module0)
		set := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
		}
		witness := witnessFor(t, pins, set)
		assertRootedV5Exclusion(t, witness, module0, true)
	})

	t.Run("declared owner linkage defeats exclusion", func(t *testing.T) {
		row0, path0 := rootedV5SelectedModule(t, pins, 0, module0)
		set := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
			RootedOwnersDeclared: []rootedproof.OwnerIndexRow{
				rootedV5OwnerRow(module0, true, module0+"/linked"),
			},
		}
		witness := witnessFor(t, pins, set)
		assertRootedV5Exclusion(t, witness, module0, false)
		assertRootedV5Membership(t, witness, module0, affected.ModuleLinked)
	})

	t.Run("effective owner linkage defeats exclusion", func(t *testing.T) {
		row0, path0 := rootedV5SelectedModule(t, pins, 0, module0)
		set := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
			RootedOwnersEffective: []rootedproof.OwnerIndexRow{
				rootedV5OwnerRow(module0, false, module0+"/effective"),
			},
		}
		witness := witnessFor(t, pins, set)
		assertRootedV5Exclusion(t, witness, module0, false)
		assertRootedV5Membership(t, witness, module0, affected.ModuleLinked)
	})

	t.Run("same-prefix sibling owner does not defeat the exact module", func(t *testing.T) {
		set := rootedproof.BuildTableSet{
			RootedOwnersDeclared: []rootedproof.OwnerIndexRow{
				rootedV5OwnerRow(module1, true, module1+"/sibling"),
			},
		}
		witness := witnessFor(t, pins, set)
		assertRootedV5Exclusion(t, witness, module0, true)
	})

	t.Run("undetermined local replacement stays unknown", func(t *testing.T) {
		localDigest := hashBytes([]byte("local-replacement-tree"))
		localPins := rootedV5PinsWithRequest(t, pins, func(request *rootedproof.BuildRequest) {
			request.Build.Replacements = []rootedproof.Replacement{{
				DeclaredPath: module0, DeclaredVersion: "v1.0.0",
				EffectivePath:  "example.test/local",
				LocalDirectory: "local", LocalTreeDigest: localDigest,
			}}
		})
		row0, path0 := rootedV5SelectedModule(t, localPins, 0, module0)
		row0.EffectivePath = "example.test/local"
		row0.EffectiveVersion = ""
		row0.ZipDigest = ""
		row0.DirDigest = localDigest
		set := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
		}
		witness := witnessFor(t, localPins, set)
		assertRootedV5Exclusion(t, witness, module0, false)
		assertRootedV5Membership(t, witness, module0, affected.ModuleLinkageUnknown)
	})

	t.Run("remote replacement alias without authenticated owner lookup stays unknown", func(t *testing.T) {
		effective := "example.test/effective"
		remotePins := rootedV5PinsWithRequest(t, pins, func(request *rootedproof.BuildRequest) {
			request.Build.Replacements = []rootedproof.Replacement{{
				DeclaredPath: module0, DeclaredVersion: "v1.0.0",
				EffectivePath: effective, EffectiveVersion: "v2.0.0",
			}}
		})
		row0, path0 := rootedV5SelectedModule(t, remotePins, 0, module0)
		row0.EffectivePath = effective
		row0.EffectiveVersion = "v2.0.0"
		set := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
		}
		witness := witnessFor(t, remotePins, set)
		assertRootedV5Exclusion(t, witness, module0, false)
		assertRootedV5Membership(t, witness, module0, affected.ModuleLinkageUnknown)
	})

	t.Run("remote replacement aliases are checked in both owner indexes", func(t *testing.T) {
		effective := "example.test/effective"
		remotePins := rootedV5PinsWithRequest(t, pins, func(request *rootedproof.BuildRequest) {
			request.Build.Replacements = []rootedproof.Replacement{{
				DeclaredPath: module0, DeclaredVersion: "v1.0.0",
				EffectivePath: effective, EffectiveVersion: "v2.0.0",
			}}
			request.Inputs.LookupKeys = append(request.Inputs.LookupKeys,
				rootedproof.LookupKey{Kind: rootedproof.LookupRootedOwnerDeclared, Key: effective},
				rootedproof.LookupKey{Kind: rootedproof.LookupRootedOwnerEffective, Key: effective},
			)
			rootedV5SortLookupKeys(request.Inputs.LookupKeys)
		})
		row0, path0 := rootedV5SelectedModule(t, remotePins, 0, module0)
		row0.EffectivePath = effective
		row0.EffectiveVersion = "v2.0.0"
		clean := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
		}
		witness := witnessFor(t, remotePins, clean)
		assertRootedV5Exclusion(t, witness, module0, true)

		linked := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
			RootedOwnersEffective: []rootedproof.OwnerIndexRow{
				rootedV5OwnerRow(effective, false, effective+"/linked"),
			},
		}
		witness = witnessFor(t, remotePins, linked)
		assertRootedV5Exclusion(t, witness, module0, false)
		assertRootedV5Membership(t, witness, module0, affected.ModuleLinked)
	})

	t.Run("selected replacement mapping drifted from its pin is rejected", func(t *testing.T) {
		remotePins := rootedV5PinsWithRequest(t, pins, func(request *rootedproof.BuildRequest) {
			request.Build.Replacements = []rootedproof.Replacement{{
				DeclaredPath: module0, DeclaredVersion: "v1.0.0",
				EffectivePath: "example.test/effective", EffectiveVersion: "v2.0.0",
			}}
		})
		row0, path0 := rootedV5SelectedModule(t, remotePins, 0, module0)
		row0.EffectivePath = "example.test/another"
		row0.EffectiveVersion = "v3.0.0"
		set := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
		}
		envelope := signer.completeEnvelope(t, remotePins.Request, set)
		verified, err := rootedproof.VerifyBuildAttestation(remotePins.Request, signer.policy, envelope)
		if err != nil {
			t.Fatalf("verify build: %v", err)
		}
		ref := rootedBuildObservationRef(remotePins.Request.Observation, verified.EnvelopeDigest(), rootedBuildRefCompleteness(verified))
		if _, err := BuildRootedBuildWitness(remotePins, verified, ref); err == nil {
			t.Fatal("selected replacement drift from its pinned mapping was accepted")
		}
	})

	t.Run("inconsistent selected mapping is rejected", func(t *testing.T) {
		row0, _ := rootedV5SelectedModule(t, pins, 0, module0)
		set := rootedproof.BuildTableSet{SelectedModules: []rootedproof.SelectedModuleRow{row0}}
		envelope := signer.completeEnvelope(t, pins.Request, set)
		verified, err := rootedproof.VerifyBuildAttestation(pins.Request, signer.policy, envelope)
		if err != nil {
			t.Fatalf("verify build: %v", err)
		}
		ref := rootedBuildObservationRef(pins.Request.Observation, verified.EnvelopeDigest(), rootedBuildRefCompleteness(verified))
		if _, err := BuildRootedBuildWitness(pins, verified, ref); err == nil {
			t.Fatal("selected mapping without its path row was accepted")
		}
	})

	t.Run("present package does not manufacture an absence fact", func(t *testing.T) {
		row0, path0 := rootedV5SelectedModule(t, pins, 0, module0)
		set := rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
			RootedOwnersDeclared: []rootedproof.OwnerIndexRow{
				rootedV5OwnerRow(module0, true, module0+"/linked"),
			},
			Packages: []rootedproof.PackageRow{{
				ImportPath: module0 + "/extra", Owner: module0, Name: "extra",
			}},
		}
		witness := witnessFor(t, pins, set)
		for _, fact := range witness.Facts {
			if fact.Kind == ReachabilityFactPrerequisiteAbsent && fact.Package == module0+"/extra" {
				t.Fatal("present package produced a prerequisite-absence fact")
			}
		}
		eval := rootedV5Evaluate(pins, witness.Facts)
		key, ok := rootedV5ReleaseClosureKey(pins, module0+"/extra")
		if !ok {
			t.Fatalf("no release-closure key for %s", module0+"/extra")
		}
		if status := eval.PremiseStatus(key); status == PrerequisitePremiseBlocked {
			t.Fatal("present package blocked its release-closure premise")
		}
	})

	t.Run("authenticated package miss blocks its exact release-closure premise", func(t *testing.T) {
		row0, path0 := rootedV5SelectedModule(t, pins, 0, module0)
		witness := witnessFor(t, pins, rootedproof.BuildTableSet{
			SelectedModules:     []rootedproof.SelectedModuleRow{row0},
			SelectedModulePaths: []rootedproof.SelectedModulePathRow{path0},
			RootedOwnersDeclared: []rootedproof.OwnerIndexRow{
				rootedV5OwnerRow(module0, true, module0+"/linked"),
			},
		})
		eval := rootedV5Evaluate(pins, witness.Facts)
		key, ok := rootedV5ReleaseClosureKey(pins, module0+"/extra")
		if !ok {
			t.Fatalf("no release-closure key for %s", module0+"/extra")
		}
		if status := eval.PremiseStatus(key); status != PrerequisitePremiseBlocked {
			t.Fatalf("package-miss premise status = %s, want BLOCKED", status)
		}
	})

	t.Run("foreign build scope facts do not block", func(t *testing.T) {
		witness := witnessFor(t, pins, rootedproof.BuildTableSet{})
		facts := append([]ReachabilityFact(nil), witness.Facts...)
		for i := range facts {
			facts[i].BuildContextHash = hashBytes([]byte("foreign-effective-build"))
		}
		eval := rootedV5Evaluate(pins, facts)
		assertRootedV5BranchBlocked(t, pins, eval, 0, entry0Branches, false)
	})
}

func rootedV5ReleaseClosureKey(pins RootedCasePins, subject string) (PrerequisiteKey, bool) {
	for _, key := range pins.Plan.Keys {
		if key.Premise == PrerequisitePremiseReleaseClosure && key.Subject == subject {
			return key, true
		}
	}
	return PrerequisiteKey{}, false
}

func assertRootedV5Exclusion(t *testing.T, witness RootedBuildWitness, module string, want bool) {
	t.Helper()
	foundFact := false
	for _, fact := range witness.Facts {
		if fact.Kind != ReachabilityFactEntryModuleExcluded || fact.Subject != module {
			continue
		}
		foundFact = true
	}
	foundFinding := false
	for _, finding := range witness.Findings {
		if finding.Kind == AcquisitionFindingEntryModuleExcluded && finding.Subject == module {
			foundFinding = true
		}
	}
	if foundFact != want || foundFinding != want {
		t.Fatalf("exclusion for %s: fact=%v finding=%v, want %v", module, foundFact, foundFinding, want)
	}
}

func assertRootedV5Membership(t *testing.T, witness RootedBuildWitness, module string,
	want affected.ModuleLinkageStatus,
) {
	t.Helper()
	for _, fact := range witness.Facts {
		if fact.Subject == module && fact.AffectedEntryIndex != nil {
			if fact.ModuleLinkage != want {
				t.Fatalf("membership linkage for %s = %s, want %s", module, fact.ModuleLinkage, want)
			}
			return
		}
	}
	t.Fatalf("no membership fact for %s", module)
}

func assertRootedV5BranchBlocked(t *testing.T, pins RootedCasePins, eval PrerequisiteEvaluation,
	index int, branches []string, wantBlocked bool,
) {
	t.Helper()
	checked := 0
	for _, key := range pins.Plan.Keys {
		if key.AffectedEntryIndex == nil || *key.AffectedEntryIndex != index ||
			!rootedV5Contains(branches, key.Branch) {
			continue
		}
		checked++
		status := eval.PremiseStatus(key)
		if wantBlocked && status != PrerequisitePremiseBlocked {
			t.Fatalf("entry %d branch %s premise %s status = %s, want BLOCKED",
				index, key.Branch, key.Premise, status)
		}
		if !wantBlocked && status == PrerequisitePremiseBlocked {
			t.Fatalf("entry %d branch %s premise %s was blocked by a sibling exclusion",
				index, key.Branch, key.Premise)
		}
	}
	if checked == 0 {
		t.Fatalf("no planner key matched entry %d and its branches", index)
	}
}

func rootedV5Contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
