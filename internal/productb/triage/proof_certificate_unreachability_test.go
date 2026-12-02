package triage

import "testing"

func TestValidateProofCertificateRequiresUnreachabilityCoverage(t *testing.T) {
	subject := FalsifierSubject{Package: "example.test/app", Symbol: "Run"}
	proof := FalsifierProof{
		ID: "proof-1", ConditionID: "condition-1",
		Kind: FalsifierLocusFunctionAbsent, Status: FalsifierVerified,
		Basis: BasisCheckerVerified, Mandatory: true,
		RuleID:       "symbol-unreachability.v1",
		EvidenceRefs: []string{"det:1"},
		Coverage: FalsifierCoverage{
			Scope: "symbol-unreachability", Completeness: "COMPLETE",
			SnapshotHash: "snapshot-1", BuildContextHash: "build-1",
			ExpectedSubjects: []FalsifierSubject{subject},
			CheckedSubjects:  []FalsifierSubject{subject},
		},
	}
	// The unreachability capability is build-bound: its strict contract is
	// enforced on the Stage-0-backed certificate path. The generic wrapper
	// (historical verify/replay callers without an independent build) keeps
	// the pre-existing generic contract.
	violations := ValidateProofCertificateWithStage0(proof, nil, Stage0Result{})
	for _, violation := range violations {
		if violation.Class == ViolationCapability {
			return
		}
	}
	t.Fatalf("unreachability proof without payload was not rejected by its capability validator: %+v", violations)
}
