package triage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormalNegativePortableProof(t *testing.T) {
	binding, s0, obs := checkerProofArtifacts(t)
	in, err := BuildFormalNegativeInput(s0, binding, obs)
	if err != nil {
		t.Fatalf("BuildFormalNegativeInput: %v", err)
	}
	if err := in.Stage0.Validate(); err != nil {
		t.Fatalf("portable stage0: %v", err)
	}
	if err := in.Observation.Validate(); err != nil {
		t.Fatalf("portable observation: %v", err)
	}
	result, err := VerifyFormalNegative(in)
	if err != nil {
		t.Fatalf("VerifyFormalNegative: %v", err)
	}
	if !result.Verified || result.Verification.Status != FormalNegativeVerified {
		t.Fatalf("exact scope did not verify: reason=%s missing=%v", result.Reason, result.Missing)
	}
	if result.Proof.Status != FalsifierVerified || result.Proof.Basis != BasisCheckerVerified {
		t.Fatalf("checker proof = %+v", result.Proof)
	}
	if result.Triage.Status != TriageStatusAnswered || result.Triage.Exploitability != ExploitabilityNotExploitable {
		t.Fatalf("formal triage answer = %+v", result.Triage)
	}
}

func TestFormalNegativeRejectsPrivatePaths(t *testing.T) {
	if err := rejectPrivateProjectionPaths(struct {
		Path string `json:"path"`
	}{Path: "/Users/private/repo"}); err == nil {
		t.Fatal("private path was accepted by portable formal projection")
	}
}

func TestAgentReplayFormal(t *testing.T) {
	binding, s0, obs := checkerProofArtifacts(t)
	in, err := BuildFormalNegativeInput(s0, binding, obs)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pkg, art, err := (ArtifactWriter{}).WriteFormalRun(ctx, t.TempDir(), FormalRun{
		RunID: obs.RunID, FindingID: in.Stage0.FindingID, SnapshotHash: in.Stage0.SnapshotHash,
		RequestedIDs: in.Stage0.RequestedIDs, Mode: DecisionModeAgentAuto, Evidence: &in,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !pkg.Resolution.Authorized || pkg.Resolution.Basis != ResolutionBasisFormal || pkg.Resolution.Action != ResolutionActionClose {
		t.Fatalf("formal resolution: %+v", pkg.Resolution)
	}
	for _, name := range []string{AgentInvestigatorFileName, AgentBlindAssessmentFileName, AgentReviewFileName, AgentTranscriptsFileName, "input.json", "snapshot.json"} {
		if _, err := os.Stat(filepath.Join(art.RootDir, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected model or private artifact %s: %v", name, err)
		}
	}
	for _, name := range []string{formalRunFile, formalProofFile, formalVerificationFile, "decision.json"} {
		raw, err := os.ReadFile(filepath.Join(art.RootDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), s0.Materials.PackageBuild.Repository) {
			t.Fatalf("%s leaked the repository path", name)
		}
	}
	// The replay receives neither a verifier client nor a source root.
	rep, err := PrepareAgentReplay(ctx, art.RootDir, AgentReplayOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DecisionHash != CanonicalAgentDecisionPackageHash(pkg) || len(rep.Sessions) != 0 || rep.ModelCalls != 0 || rep.LiveSourceCalls != 0 {
		t.Fatalf("formal replay drift or live work: %+v", rep.Checks)
	}
	path := filepath.Join(art.RootDir, formalVerificationFile)
	if err := os.WriteFile(path, []byte(`{"status":"VERIFIED"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareAgentReplay(ctx, art.RootDir, AgentReplayOptions{}); err == nil {
		t.Fatal("tampered verification replayed")
	}
}
