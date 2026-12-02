package triage_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/verify"
)

func TestRecommendationArtifactPublication(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	dep := &triage.DependencyApplicability{
		SchemaVersion:   triage.DependencyApplicabilitySchemaVersion,
		ModulePath:      "example.com/dep",
		ObservedVersion: "v1.0.0",
		VersionBasis:    triage.DependencyBasisDeclaredRequirement,
		Result:          triage.DependencyRangeUnknown,
		SnapshotHash:    f.pkg.Scope.SnapshotHash,
	}
	rec, err := triage.BuildRecommendationArtifact(triage.RecommendationBuildInput{
		FindingID:                  f.pkg.FindingID,
		RunID:                      f.pkg.RunID,
		SnapshotHash:               f.pkg.Scope.SnapshotHash,
		Scope:                      f.pkg.Scope,
		InvestigatorAssessment:     f.investigator,
		InvestigatorAssessmentHash: f.pkg.Resolution.InvestigatorAssessmentHash,
		VerificationReportHash:     f.pkg.Resolution.VerificationReportHash,
		Dependency:                 dep,
		Verification:               f.record.Verification,
		BlindAssessment:            &f.blind,
		Review:                     &f.review,
		Observations:               append([]triage.RecordedObservation(nil), f.record.Investigator.Observations...),
		BlindObservations:          append([]triage.RecordedObservation(nil), f.record.BlindObservations...),
		ChallengeObservations:      append([]triage.RecordedObservation(nil), f.record.ChallengeObservations...),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.pkg.Recommendation = &rec
	f.record.Decision = f.pkg
	writeAgentFixture(t, f)
	if _, err := os.Stat(filepath.Join(f.dir, triage.AgentRecommendationFileName)); err != nil {
		t.Fatalf("recommendation artifact missing: %v", err)
	}
	manifest, err := triage.ReadAgentManifest(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Recommendation == nil || manifest.RecommendationHash != triage.CanonicalRecommendationHash(rec) {
		t.Fatalf("manifest recommendation binding = %+v / %q", manifest.Recommendation, manifest.RecommendationHash)
	}
	if _, err := triage.PrepareAgentReplay(t.Context(), f.dir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true},
	}); err != nil {
		t.Fatalf("recommendation replay: %v", err)
	}

	tampered := *dep
	tampered.ObservedVersion = "v9.9.9"
	stage0, _ := json.Marshal(map[string]any{"dependency_applicability": tampered})
	if err := os.WriteFile(filepath.Join(f.dir, "stage0.json"), stage0, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := triage.PrepareAgentReplay(t.Context(), f.dir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true},
	}); err == nil || !strings.Contains(err.Error(), "does not match the manifest-bound recommendation fact") {
		t.Fatalf("unbound stage0 dependency survived replay: %v", err)
	}
}
