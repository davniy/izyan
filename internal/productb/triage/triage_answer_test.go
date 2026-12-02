package triage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBinaryTriageCapturedAnswers(t *testing.T) {
	for _, tc := range []struct {
		capture string
		verdict ExploitabilityVerdict
		advice  HumanActionKind
	}{
		{"caddy-aihub-decision-2", ExploitabilityExploitable, HumanActionRemediate},
		{"headscale-live-final4", ExploitabilityNotExploitable, ""},
	} {
		t.Run(tc.capture, func(t *testing.T) {
			dir, obsDir := findSavedRun(t, tc.capture)
			captured := loadSavedRecommendationInputs(t, dir, obsDir)
			raw, err := os.ReadFile(filepath.Join(dir, "decision.json"))
			if err != nil {
				t.Fatal(err)
			}
			pkg, err := DecodeAgentDecisionPackageJSON(raw)
			if err != nil {
				t.Fatal(err)
			}
			projection, err := ReadInvestigationProjection(dir)
			if err != nil || projection == nil {
				t.Fatalf("investigation projection: %v", err)
			}
			symbols, err := readStage0AdvisorySymbols(dir)
			if err != nil {
				t.Fatal(err)
			}
			in := TriageAnswerInput{
				FindingID: pkg.FindingID, Scope: pkg.Scope, ReleaseScope: pkg.ReleaseScope,
				Dependency: captured.Dependency, AdvisorySymbols: symbols, AffectedSymbols: projection.AffectedSymbols,
				InvestigatorAssessment: captured.Investigator.Assessment, BlindAssessment: &captured.Blind.Assessment, Review: &captured.Review,
				Verification: captured.Verification, Observations: captured.Observations, BlindObservations: captured.BlindObservations, ChallengeObservations: captured.ChallengeObservations,
			}
			check := func(want ExploitabilityVerdict, coverage TriageCoverage, advice HumanActionKind) TriageAnswer {
				t.Helper()
				answer, err := BuildTriageAnswer(in)
				if err != nil {
					t.Fatal(err)
				}
				if answer.Exploitability != want || answer.Scope.Coverage != coverage {
					t.Fatalf("answer: %+v", answer)
				}
				recommendation, err := BuildTriageRecommendation(RecommendationBuildInput{
					FindingID: pkg.FindingID, RunID: pkg.RunID, Scope: pkg.Scope, Triage: &answer,
					ReleaseScope: in.ReleaseScope, Dependency: in.Dependency, AdvisorySymbols: in.AdvisorySymbols, AffectedSymbols: in.AffectedSymbols,
					InvestigatorAssessment: in.InvestigatorAssessment, Verification: in.Verification,
					Observations: in.Observations, BlindObservations: in.BlindObservations, ChallengeObservations: in.ChallengeObservations,
				})
				if err != nil {
					t.Fatal(err)
				}
				if recommendation.RecommendationKind != advice {
					t.Fatalf("advice = %q, want %q", recommendation.RecommendationKind, advice)
				}
				projection := pkg
				projection.SchemaVersion = DecisionPackageV6SchemaVersion
				projection.Triage = &answer
				projection.Recommendation = &recommendation
				card := string(RenderAgentDecisionMarkdown(projection))
				first, _, _ := strings.Cut(card, "## Audit detail")
				if !strings.Contains(first, "Exploitability: **"+ExploitabilityLabel(want)+"**") || strings.Contains(strings.ToLower(first), "scoped") || strings.Contains(first, "LOWER_PRIORITY") || strings.Contains(first, "Reason codes") || !strings.Contains(first, "Authority: No automated action authorized.") {
					t.Fatalf("public card:\n%s", first)
				}
				t.Logf("%s", first)
				if _, _, err := AppendClosureAction(context.Background(), t.TempDir(), projection); err == nil {
					t.Fatal("answer unexpectedly supplied dispatch authority")
				}
				return answer
			}
			answer := check(tc.verdict, TriageCoverageCovered, tc.advice)
			if tc.verdict != ExploitabilityNotExploitable {
				return
			}
			requested := answer.Scope.Requested
			requested.Kind = TriageTargetDeployment
			in.RequestedTarget = &requested
			check(ExploitabilityInconclusive, TriageCoverageUnverified, HumanActionObtainEvidence)
			mismatched := requested
			mismatched.Entrypoint = "./cmd/other"
			in.Deployment = &TriageDeployment{Target: mismatched, BuildVerified: true, RuntimeVerified: true, EvidenceRefs: []string{"deploy:mismatch"}}
			mismatchedAnswer, err := BuildTriageAnswer(in)
			if err != nil {
				t.Fatal(err)
			}
			if mismatchedAnswer.Exploitability != ExploitabilityInconclusive ||
				mismatchedAnswer.Scope.Coverage == TriageCoverageCovered {
				t.Fatalf("mismatched deployment inherited a release answer: %+v", mismatchedAnswer)
			}
			in.RequestedTarget, in.Deployment = nil, nil
			facts := BuildReachabilityFacts(ReachabilityFactInput{
				FindingID: in.FindingID, Scope: in.Scope, SnapshotHash: in.Scope.SnapshotHash, ReleaseScope: in.ReleaseScope,
				Dependency: in.Dependency, AdvisorySymbols: in.AdvisorySymbols, AffectedSymbols: in.AffectedSymbols,
				Observations: in.Observations, BlindObservations: in.BlindObservations, ChallengeObservations: in.ChallengeObservations,
			})
			for i := range facts {
				if facts[i].Kind == ReachabilityFactStaticPathAbsent {
					facts[i].EffectiveBuildHash = "different-effective-build"
					break
				}
			}
			in.ReachabilityFacts = facts
			check(ExploitabilityInconclusive, TriageCoverageCovered, HumanActionObtainEvidence)
		})
	}
}
