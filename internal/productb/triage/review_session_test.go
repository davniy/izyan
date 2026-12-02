package triage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// agentHumanReviewPackage builds one valid decision-package.v5 that requires a
// human handoff. With environment=true it carries the prepared one-question
// deployment-perimeter plan; otherwise it carries the unconditional prepared
// branch. It is deliberately a human-required package: no resolution verdict,
// authority or authorization is present.
func agentHumanReviewPackage(t *testing.T, environment bool) AgentDecisionPackage {
	t.Helper()
	legacy := validDecisionPackage()
	pkg := AgentDecisionPackage{
		SchemaVersion:       DecisionPackageV5SchemaVersion,
		RunID:               legacy.RunID,
		FindingID:           legacy.FindingID,
		ExecutionMode:       legacy.ExecutionMode,
		DecisionMode:        DecisionModeAgentAuto,
		Scope:               legacy.Scope,
		Judgment:            &legacy.Judgment,
		ProposedAction:      &legacy.ProposedAction,
		Premises:            legacy.Premises,
		Support:             &legacy.Support,
		HumanReviewPlan:     legacy.HumanReviewPlan,
		TechnicalAssessment: legacy.TechnicalAssessment,
		Resolution: FinalResolution{
			SchemaVersion:              FinalResolutionSchemaVersion,
			DecisionMode:               DecisionModeAgentAuto,
			Outcome:                    ResolutionOutcomeHumanRequired,
			Action:                     ResolutionActionKeepOpen,
			Authority:                  ResolutionAuthorityNone,
			Authorized:                 false,
			Scope:                      legacy.Scope,
			DecisiveClaimIDs:           []string{"c1"},
			InvestigatorAssessmentHash: strings.Repeat("a", 64),
			BlindAssessmentHash:        strings.Repeat("b", 64),
			AdversarialReviewHash:      strings.Repeat("c", 64),
			VerificationReportHash:     strings.Repeat("d", 64),
			ReasonCodes:                []string{ReasonInvestigatorConfidence, ReasonHumanReviewRequired},
		},
	}
	if environment {
		plan, err := BuildHumanReviewPlan(humanBranchFixture())
		if err != nil {
			t.Fatalf("build prepared environment plan: %v", err)
		}
		base := plan.Branches[0]
		pkg.HumanReviewPlan = &plan
		pkg.Judgment = &base.Judgment
		pkg.ProposedAction = &base.Action
		pkg.Premises = base.Premises
		pkg.Support = &base.Support
		pkg.Resolution.DecisiveClaimIDs = nil
	}
	if err := pkg.Validate(); err != nil {
		t.Fatalf("human-review fixture invalid: %v", err)
	}
	return pkg
}

func writeAgentDecisionJSON(t *testing.T, dir string, pkg AgentDecisionPackage) {
	t.Helper()
	for _, sub := range []string{"", "audit"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	data, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(dir, "decision.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeReviewEventFile(t *testing.T, dir string, event ReviewSessionEvent) {
	t.Helper()
	data, err := json.MarshalIndent(event, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	eventsDir := filepath.Join(dir, reviewSessionsDirName)
	if err := os.MkdirAll(eventsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(eventsDir, event.ID+".json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReviewSession(t *testing.T) {
	ctx := context.Background()
	pkg := agentHumanReviewPackage(t, false)

	t.Run("start without finish is unmeasured", func(t *testing.T) {
		dir := t.TempDir()
		writeAgentDecisionJSON(t, dir, pkg)
		start, path, err := (ArtifactWriter{Clock: replayClockA}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventStart, Actor: "alice",
		})
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		if start.SessionID == "" || start.ProjectionHash == "" || path == "" {
			t.Fatalf("start event = %+v path=%q", start, path)
		}
		work, err := ReadAgentReviewWorkload(dir, pkg)
		if err != nil {
			t.Fatalf("workload: %v", err)
		}
		if work.Measured || work.Sessions != 1 || work.Open != 1 || work.ActiveReview != 0 {
			t.Fatalf("open session reported as measured: %+v", work)
		}
	})

	t.Run("complete session records actual duration and counts", func(t *testing.T) {
		dir := t.TempDir()
		writeAgentDecisionJSON(t, dir, pkg)
		start, _, err := (ArtifactWriter{Clock: replayClockA}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventStart, Actor: "alice",
		})
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		if _, _, err := (ArtifactWriter{Clock: replayClockB}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventFinish, Actor: "bob", SessionID: start.SessionID,
		}); err == nil || !strings.Contains(err.Error(), "does not own") {
			t.Fatalf("a foreign actor finished another session: %v", err)
		}
		if _, _, err := (ArtifactWriter{Clock: replayClockB}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventTouch, Actor: "bob", SessionID: start.SessionID,
		}); err == nil || !strings.Contains(err.Error(), "does not own") {
			t.Fatalf("a foreign actor touched another session: %v", err)
		}
		for _, kind := range []ReviewSessionEventKind{
			ReviewEventTouch, ReviewEventToolRerun, ReviewEventReopen, ReviewEventFollowUp,
		} {
			event, _, err := (ArtifactWriter{Clock: replayClockB}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
				Kind: kind, Actor: "alice", SessionID: start.SessionID,
			})
			if err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			if event.SessionID != start.SessionID || event.PackageHash != CanonicalAgentDecisionPackageHash(pkg) {
				t.Fatalf("%s event is not bound to the session/package: %+v", kind, event)
			}
		}
		finish, _, err := (ArtifactWriter{Clock: replayClockB}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventFinish, Actor: "alice", SessionID: start.SessionID,
		})
		if err != nil {
			t.Fatalf("finish: %v", err)
		}
		wantDuration := replayClockB().Sub(replayClockA())
		if finish.DurationMS != wantDuration.Milliseconds() {
			t.Fatalf("duration = %d ms, want %d", finish.DurationMS, wantDuration.Milliseconds())
		}
		work, err := ReadAgentReviewWorkload(dir, pkg)
		if err != nil {
			t.Fatalf("workload: %v", err)
		}
		if !work.Measured || work.Sessions != 1 || work.Completed != 1 || work.Open != 0 ||
			work.ActiveReview != wantDuration || work.Touches != 1 || work.ToolReruns != 1 ||
			work.Reopens != 1 || work.FollowUps != 1 {
			t.Fatalf("measured workload = %+v", work)
		}
		sessions, err := ReadAgentReviewSessions(dir, pkg)
		if err != nil {
			t.Fatalf("sessions: %v", err)
		}
		if len(sessions) != 1 || sessions[0].Open || sessions[0].Duration != wantDuration ||
			sessions[0].StartProjection == "" || sessions[0].FinishProjection == "" {
			t.Fatalf("sessions = %+v", sessions)
		}
	})

	t.Run("foreign actor event is rejected on read", func(t *testing.T) {
		dir := t.TempDir()
		writeAgentDecisionJSON(t, dir, pkg)
		start, _, err := (ArtifactWriter{Clock: replayClockA}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventStart, Actor: "alice",
		})
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		forged := ReviewSessionEvent{
			SchemaVersion:  ReviewSessionSchemaVersion,
			SessionID:      start.SessionID,
			Kind:           ReviewEventTouch,
			RunID:          start.RunID,
			FindingID:      start.FindingID,
			PackageHash:    start.PackageHash,
			ProjectionHash: start.ProjectionHash,
			AssertionIDs:   append([]string(nil), start.AssertionIDs...),
			Actor:          "bob",
			RecordedAt:     replayClockB(),
		}
		forged.ID = reviewSessionEventID(forged)
		writeReviewEventFile(t, dir, forged)
		if _, err := ReadAgentReviewSessions(dir, pkg); err == nil || !strings.Contains(err.Error(), "does not own") {
			t.Fatalf("a forged foreign-actor event was admitted: %v", err)
		}
	})

	t.Run("concurrent answer updates stay consistent", func(t *testing.T) {
		dir := t.TempDir()
		envPkg := agentHumanReviewPackage(t, true)
		writeAgentDecisionJSON(t, dir, envPkg)
		base := replayClockA()
		clockAt := func(offset int) func() time.Time {
			return func() time.Time { return base.Add(time.Duration(offset) * time.Second) }
		}
		start, _, err := (ArtifactWriter{Clock: clockAt(0)}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventStart, Actor: "alice",
		})
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		answerErr := make(chan error, 1)
		go func() {
			values := []string{"public", "cluster-internal"}
			for i := range 12 {
				if _, err := (ArtifactWriter{Clock: clockAt(i + 1)}).WriteEnvironmentAnswers(ctx, dir, "alice", []string{
					"deployment_perimeter=" + values[i%len(values)],
				}); err != nil {
					answerErr <- err
					return
				}
			}
			answerErr <- nil
		}()
		for i := range 12 {
			if _, _, err := (ArtifactWriter{Clock: clockAt(100 + i)}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
				Kind: ReviewEventTouch, Actor: "alice", SessionID: start.SessionID,
			}); err != nil {
				t.Fatalf("concurrent touch %d: %v", i, err)
			}
		}
		if err := <-answerErr; err != nil {
			t.Fatalf("concurrent answer update: %v", err)
		}
		if _, _, err := (ArtifactWriter{Clock: clockAt(1000)}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventFinish, Actor: "alice", SessionID: start.SessionID,
		}); err != nil {
			t.Fatalf("finish after concurrent updates: %v", err)
		}
		work, err := ReadAgentReviewWorkload(dir, envPkg)
		if err != nil {
			t.Fatalf("workload after concurrent updates: %v", err)
		}
		if !work.Measured || work.Touches != 12 || work.Completed != 1 {
			t.Fatalf("workload after concurrent updates = %+v", work)
		}
		sessions, err := ReadAgentReviewSessions(dir, envPkg)
		if err != nil || len(sessions) != 1 || sessions[0].Open {
			t.Fatalf("sessions after concurrent updates = %+v %v", sessions, err)
		}
	})

	t.Run("negative duration is rejected", func(t *testing.T) {
		dir := t.TempDir()
		writeAgentDecisionJSON(t, dir, pkg)
		start, _, err := (ArtifactWriter{Clock: replayClockB}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventStart, Actor: "alice",
		})
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		if _, _, err := (ArtifactWriter{Clock: replayClockA}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventFinish, Actor: "alice", SessionID: start.SessionID,
		}); err == nil || !strings.Contains(err.Error(), "negative") {
			t.Fatalf("negative duration not rejected: %v", err)
		}

		// A forged event with a negative interval is rejected on read too.
		forgedDir := t.TempDir()
		writeAgentDecisionJSON(t, forgedDir, pkg)
		forgedStart, _, err := (ArtifactWriter{Clock: replayClockA}).WriteReviewSessionEvent(ctx, forgedDir, ReviewSessionInput{
			Kind: ReviewEventStart, Actor: "alice",
		})
		if err != nil {
			t.Fatalf("forged start: %v", err)
		}
		forgedFinish := ReviewSessionEvent{
			SchemaVersion:  ReviewSessionSchemaVersion,
			SessionID:      forgedStart.SessionID,
			Kind:           ReviewEventFinish,
			RunID:          forgedStart.RunID,
			FindingID:      forgedStart.FindingID,
			PackageHash:    forgedStart.PackageHash,
			ProjectionHash: forgedStart.ProjectionHash,
			Actor:          "alice",
			RecordedAt:     replayClockA().Add(-time.Hour),
			StartedAt:      replayClockA(),
			FinishedAt:     replayClockA().Add(-time.Hour),
			DurationMS:     -int64(time.Hour / time.Millisecond),
		}
		forgedFinish.ID = reviewSessionEventID(forgedFinish)
		writeReviewEventFile(t, forgedDir, forgedFinish)
		if _, err := ReadAgentReviewSessions(forgedDir, pkg); err == nil || !strings.Contains(err.Error(), "negative") {
			t.Fatalf("negative forged event admitted: %v", err)
		}
	})

	t.Run("foreign package hash is rejected", func(t *testing.T) {
		dir := t.TempDir()
		writeAgentDecisionJSON(t, dir, pkg)
		if _, _, err := (ArtifactWriter{Clock: replayClockA}).WriteReviewSessionEvent(ctx, dir, ReviewSessionInput{
			Kind: ReviewEventStart, Actor: "alice",
		}); err != nil {
			t.Fatalf("start: %v", err)
		}
		other := pkg
		judgment := *pkg.Judgment
		judgment.Summary = "a different package after the review"
		other.Judgment = &judgment
		if _, err := ReadAgentReviewSessions(dir, other); err == nil || !strings.Contains(err.Error(), "package_hash") {
			t.Fatalf("foreign package matched review events: %v", err)
		}

		foreignDir := t.TempDir()
		writeAgentDecisionJSON(t, foreignDir, pkg)
		if _, _, err := (ArtifactWriter{Clock: replayClockA}).WriteReviewSessionEvent(ctx, foreignDir, ReviewSessionInput{
			Kind: ReviewEventStart, Actor: "alice",
		}); err != nil {
			t.Fatalf("foreign-dir start: %v", err)
		}
		writeAgentDecisionJSON(t, foreignDir, other)
		if _, _, err := (ArtifactWriter{Clock: replayClockB}).WriteReviewSessionEvent(ctx, foreignDir, ReviewSessionInput{
			Kind: ReviewEventTouch, Actor: "alice",
		}); err == nil || !strings.Contains(err.Error(), "package_hash") {
			t.Fatalf("write admitted a foreign package event history: %v", err)
		}
	})

	t.Run("missing events mean unmeasured", func(t *testing.T) {
		dir := t.TempDir()
		writeAgentDecisionJSON(t, dir, pkg)
		work, err := ReadAgentReviewWorkload(dir, pkg)
		if err != nil {
			t.Fatalf("workload: %v", err)
		}
		if work.Measured || work.Sessions != 0 || work.ActiveReview != 0 {
			t.Fatalf("missing events became measured zero: %+v", work)
		}
	})
}
