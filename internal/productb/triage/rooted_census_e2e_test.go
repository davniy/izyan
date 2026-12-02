package triage

import (
	"testing"

	"github.com/davniy/izyan/internal/rootedproof"
)

func rootedCensusE2EInput(pins RootedCasePins, projection RootedCensusProjection) PrerequisiteInput {
	in := pins.PlanInput
	return PrerequisiteInput{
		FindingID: in.FindingID, SnapshotHash: in.SnapshotHash,
		EffectiveBuildHash: in.EffectiveBuildHash, MeasuredBuildHash: in.MeasuredBuildHash,
		AdvisoryDigest: in.AdvisoryDigest, AffectedEntry: in.AffectedEntry,
		Target: in.Target, Profile: in.Profile, ReleaseScope: in.ReleaseScope,
		ReleaseScopeComplete: in.ReleaseScopeComplete,
		Dependency:           in.Dependency, AdvisorySymbols: in.AdvisorySymbols,
		AffectedSymbols: in.AffectedSymbols, Requirements: in.Requirements,
		RequirementBinding: in.RequirementBinding, Facts: in.Facts,
		RootedCensus: projection.AsAdmission(),
	}
}

func TestRootedCensusE2ELauncherTriage(t *testing.T) {
	pins, err := PrepareRootedCasePins(rootedLauncherCase(t))
	if err != nil {
		t.Fatal(err)
	}
	request, buildRef, censusRef := rootedCensusProjectionFixture(t, pins)
	blocked := rootedproof.CensusResult{
		Variant: rootedproof.VariantLauncher, Status: rootedproof.CensusAllDisabled,
		Coverage: rootedproof.CensusCoverage{Closed: true, Roots: 1, Units: 2},
		Sites:    []rootedproof.SymbolRef{{Package: "net/http", Member: "ListenAndServe"}},
	}
	projection, err := ProjectRootedCensusFindings(pins, request, blocked, buildRef, censusRef)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.AdmittedLauncherKeys) == 0 {
		t.Fatalf("projection minted no launcher admissions: findings=%+v", projection.Findings)
	}
	in := rootedCensusE2EInput(pins, projection)
	evaluation := EvaluatePrerequisites(in)
	for _, branch := range pins.Batch.ServicedKeys {
		key, ok := rootedCensusPrerequisiteKey(pins, branch)
		if !ok {
			t.Fatalf("serviced branch %+v has no prerequisite key", branch)
		}
		if status := evaluation.PremiseStatus(key); status != PrerequisitePremiseBlocked {
			t.Fatalf("launcher premise %+v = %s, want BLOCKED; eval=%+v", key, status, evaluation)
		}
	}

	enabled := blocked
	enabled.Status = rootedproof.CensusEnabledRoute
	projection, err = ProjectRootedCensusFindings(pins, request, enabled, buildRef, censusRef)
	if err != nil {
		t.Fatal(err)
	}
	evaluation = EvaluatePrerequisites(rootedCensusE2EInput(pins, projection))
	for _, branch := range pins.Batch.ServicedKeys {
		key, _ := rootedCensusPrerequisiteKey(pins, branch)
		if status := evaluation.PremiseStatus(key); status == PrerequisitePremiseBlocked {
			t.Fatalf("enabled launcher premise %+v was blocked: %+v", key, evaluation)
		}
	}
}

func TestRootedCensusE2EOperationTriage(t *testing.T) {
	pins, err := PrepareRootedCasePins(rootedOperationCase(t, 0))
	if err != nil {
		t.Fatal(err)
	}
	request, buildRef, censusRef := rootedCensusProjectionFixture(t, pins)
	selector := pins.Batch.OperationRequirements[0].Selector
	result := rootedproof.CensusResult{
		Variant: rootedproof.VariantOperation, Status: rootedproof.CensusNoInvocationRoute,
		Coverage: rootedproof.CensusCoverage{Closed: true, Roots: 1, Units: 2},
		Subjects: []rootedproof.CensusSubjectResult{{
			Operation: &rootedproof.OperationSelector{
				Package: selector.Package, Receiver: selector.Receiver,
				Pointer: selector.Pointer, Member: selector.Member,
			},
		}},
	}
	projection, err := ProjectRootedCensusFindings(pins, request, result, buildRef, censusRef)
	if err != nil {
		t.Fatal(err)
	}
	evaluation := EvaluatePrerequisites(rootedCensusE2EInput(pins, projection))
	blocked := 0
	for _, premise := range evaluation.Premises {
		if premise.Key.Premise == PrerequisitePremiseOperation && premise.Status == PrerequisitePremiseBlocked {
			blocked++
		}
	}
	if blocked == 0 {
		t.Fatalf("operation census did not block any exact premise: %+v", evaluation.Premises)
	}
}
