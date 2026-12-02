package triage_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/verify"
)

func TestRenderAgentReplayAnswerFirst(t *testing.T) {
	answer := triage.TriageAnswer{
		Exploitability: triage.ExploitabilityExploitable,
		Scope: triage.TriageScope{
			Requested: triage.TriageTarget{Kind: triage.TriageTargetSourceSnapshot, SnapshotHash: "snap"},
			Analyzed:  triage.TriageTarget{Kind: triage.TriageTargetSourceSnapshot, SnapshotHash: "snap"},
			Coverage:  triage.TriageCoverageCovered,
		},
		Limitations: []string{"source only"}, Confidence: triage.DecisionConfidenceMedium,
		ConfidenceReason: "reviewed source evidence", Reason: "reachable source path",
		EvidenceRefs: []string{"investigator:ev-1"}, Basis: triage.TriageBasisAgentConsensus,
	}
	card := string(triage.RenderAgentReplayMarkdown(triage.AgentReplayReport{
		FindingID: "vex-replay", SourceRunID: "run", DecisionMode: string(triage.DecisionModeAgentAuto),
		Triage: &answer,
		Resolution: triage.FinalResolution{
			SchemaVersion: triage.FinalResolutionSchemaVersion, DecisionMode: triage.DecisionModeAgentAuto,
			Outcome: triage.ResolutionOutcomeHumanRequired, Action: triage.ResolutionActionObtainEvidence,
			Authority: triage.ResolutionAuthorityNone,
		},
	}))
	if !strings.HasPrefix(strings.TrimSpace(card), "# Agent replay: vex-replay\n\nExploitability: **EXPLOITABLE (YES)**") {
		t.Fatalf("replay card does not open with the answer:\n%s", card)
	}
	if strings.Index(card, "Exploitability:") > strings.Index(card, "## Operational resolution") {
		t.Fatalf("operational resolution appears before the answer:\n%s", card)
	}
}

func TestHistoricalReplaySurfacesRecordedAnswer(t *testing.T) {
	attempts, err := filepath.Glob(filepath.Join("..", "..", "..", "eval", "agent_auto", "runs", "headscale-live-final4", "attempts", "*", "run"))
	if err != nil || len(attempts) == 0 {
		t.Skipf("optional saved historical capture not present: %v", err)
	}
	rep, err := triage.PrepareAgentReplay(context.Background(), attempts[0], triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.RecordedRecommendation == nil || rep.RecordedRecommendation.Exploitability != triage.ExploitabilityNotExploitable {
		t.Fatalf("historical recommendation = %+v", rep.RecordedRecommendation)
	}
	answer, coverage := triage.ReplayAnswerLabels(rep)
	if answer != triage.ExploitabilityLabel(triage.ExploitabilityNotExploitable) || coverage != "HISTORICAL_RECORDED" {
		t.Fatalf("historical labels = %s/%s", answer, coverage)
	}
	card := string(triage.RenderAgentReplayMarkdown(rep))
	if !strings.Contains(card, "Exploitability (historical recommendation.v2): **NOT_EXPLOITABLE (NO)**") {
		t.Fatalf("historical answer missing from replay card:\n%s", card)
	}
}
