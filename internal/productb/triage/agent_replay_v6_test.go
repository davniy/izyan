package triage_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/verify"
)

// newV6ObservationReplayFixture builds a minimized decision-package.v6 run
// with the two properties that broke the v6 Headscale replay:
//
//   - the blind assertion cites a compact observation payload quote that the
//     live verifier admitted, while the archive document stores that payload
//     re-indented; and
//   - the recommendation.v3 artifact was built from the unstamped in-memory
//     session observations, while the archive stamps role/session ownership.
//
// The fixture is derived from the live writer order, not from a desired hash:
// verification, resolution, answer and recommendation are all built from the
// exact inputs the runner passes before archive preparation mutates its copy.
func newV6ObservationReplayFixture(t *testing.T) *agentFixture {
	t.Helper()
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	const (
		quote   = `{"import_path":"example.org/lib","status":"present"}`
		payload = `{"tool":"package-inventory","tool_status":"OK","completeness":"COMPLETE","data":{"closure_complete":true,"affected_packages":[{"import_path":"example.org/lib","status":"present"}]}}`
	)
	blindObs := triage.RecordedObservation{
		ID: "det-0001", Tool: "package-inventory", Status: string(triage.ToolStatusOK),
		Completeness: "COMPLETE", Payload: json.RawMessage(payload),
	}
	f.blind.Evidence = []triage.EvidenceRef{{
		ID: "e3", Kind: "observation", Locator: "det:det-0001", Quote: quote,
	}}
	f.blind.Claims[0].DecisionRelevant = true
	f.blind.Claims[0].EvidenceRefs = []string{"e3"}
	f.blind.ClaimCheckAssertions = []triage.ClaimCheckAssertion{{
		ID: "cc1", ClaimID: "c1", Predicate: "build.package_in_import_closure",
		Subject:  triage.ClaimCheckSubject{Kind: "package", Name: "example.org/lib", Package: "example.org/lib"},
		Expected: triage.ClaimCheckHolds, Scope: "captured build",
		Parameters: map[string]string{
			"entrypoint": "./cmd/app", "module_root": ".", "recipe_build_id": "release",
			"recipe_ref":    ".goreleaser.yml#builds/0",
			"recipe_sha256": strings.Repeat("a", 64), "scope_hash": strings.Repeat("b", 64),
		},
		EvidenceRefs: []string{"e3"},
	}}
	if err := triage.ValidateAgentAssessment(f.blind); err != nil {
		t.Fatalf("blind assessment: %v", err)
	}
	sealedBlind := triage.CanonicalAgentAssessmentHash(f.blind)
	f.review.BlindAssessmentHash = sealedBlind
	if err := f.review.Validate(); err != nil {
		t.Fatalf("review: %v", err)
	}
	blindFinal := string(agentTestJSON(t, f.blind))
	f.record.Blind.Assessment = f.blind
	f.record.Blind.SealedHash = sealedBlind
	f.record.Blind.RawFinalHash = agentTestSHA(blindFinal)
	f.record.Blind.Session.Final = f.blind
	f.record.Blind.Session.FinalContent = blindFinal
	f.record.Blind.Session.FinalHash = agentTestSHA(blindFinal)
	for i := range f.record.Blind.Session.Messages {
		if f.record.Blind.Session.Messages[i].Role == "assistant" {
			f.record.Blind.Session.Messages[i].Content = blindFinal
		}
	}
	f.record.BlindObservations = []triage.RecordedObservation{blindObs}
	f.record.Challenge.Review = f.review
	f.record.Challenge.ReviewHash = triage.CanonicalAdversarialReviewHash(f.review)
	f.record.Challenge.RawReview = f.review
	f.record.Challenge.RawReviewHash = triage.CanonicalAdversarialReviewHash(f.review)

	// Live verification receives the compact in-memory observation.
	verification, err := (verify.AssessmentVerifier{Offline: true}).VerifyClaims(context.Background(), triage.ClaimVerificationRequest{
		FindingID: agentTestFindingID, SnapshotHash: f.snapshot.ContentHash,
		BuildContext: agentTestBuildCtx, BuildContextHash: agentTestBuildHash, Snapshot: f.snapshot,
		Investigator: triage.ClaimVerificationRole{
			Role: triage.VerificationRoleInvestigator, SessionID: agentTestInvestID,
			Assessment: f.investigator, CapturedSpans: []triage.CapturedSourceSpan{f.span},
		},
		BlindReviewer: &triage.ClaimVerificationRole{
			Role: triage.VerificationRoleBlindReviewer, SessionID: agentTestBlindID,
			Assessment: f.blind, Observations: []triage.RecordedObservation{blindObs},
		},
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	for _, check := range verification.Checks {
		if check.Assertion.ID == "cc1" && check.Status == triage.ClaimCheckInvalid {
			t.Fatalf("live verification rejected the compact quote as INVALID: %+v", check)
		}
	}
	f.verification = verification
	f.record.Verification = &verification
	f.record.PreliminaryVerification = &verification

	resolution, err := triage.ResolveAgentDecision(triage.ResolutionInput{
		Mode: triage.DecisionModeAgentAuto, FindingID: agentTestFindingID, Scope: f.pkg.Scope,
		BuildContext:          agentTestBuildCtx,
		InvestigatorSessionID: agentTestInvestID, BlindReviewerSessionID: agentTestBlindID,
		Investigator: f.investigator, BlindAssessment: &f.blind,
		Review: &f.review, Verification: verification,
		EvidenceIntegrityValid: true, ArtifactsPersisted: true, ReviewerConfigured: true,
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	f.resolution = resolution
	f.pkg.Resolution = resolution
	answer, err := triage.BuildTriageAnswer(triage.TriageAnswerInput{
		FindingID: agentTestFindingID, Scope: f.pkg.Scope, SnapshotHash: f.snapshot.ContentHash,
		Observations: f.record.Investigator.Observations, BlindObservations: f.record.BlindObservations,
		ChallengeObservations: f.record.ChallengeObservations, Verification: &verification,
		InvestigatorAssessment: f.investigator, BlindAssessment: &f.blind, Review: &f.review,
	})
	if err != nil {
		t.Fatalf("triage answer: %v", err)
	}
	// The live runner builds recommendation.v3 from the session stores before
	// archive preparation stamps role/session ownership.
	recommendation, err := triage.BuildTriageRecommendation(triage.RecommendationBuildInput{
		FindingID: agentTestFindingID, RunID: agentTestRunID, Scope: f.pkg.Scope,
		InvestigatorAssessment: f.investigator, Verification: &verification,
		BlindAssessment: &f.blind, Review: &f.review,
		Observations: f.record.Investigator.Observations, BlindObservations: f.record.BlindObservations,
		ChallengeObservations: f.record.ChallengeObservations, Triage: &answer,
	})
	if err != nil {
		t.Fatalf("recommendation: %v", err)
	}
	f.pkg.SchemaVersion = triage.DecisionPackageV6SchemaVersion
	f.pkg.Triage = &answer
	f.pkg.Recommendation = &recommendation
	if err := f.pkg.Validate(); err != nil {
		t.Fatalf("v6 package: %v", err)
	}
	f.record.Decision = f.pkg
	writeAgentFixture(t, f)
	return f
}

func findReplayCheck(t *testing.T, report triage.AgentReplayReport, name string) triage.AgentReplayCheck {
	t.Helper()
	for _, check := range report.Checks {
		if check.Name == name {
			if check.Status != "PASS" {
				t.Fatalf("replay check %s = %s: %s", name, check.Status, check.Detail)
			}
			return check
		}
	}
	t.Fatalf("replay report has no %s check: %+v", name, report.Checks)
	return triage.AgentReplayCheck{}
}

// TestAgentReplayV6ArchivedObservationQuote reproduces the recorded v6
// Headscale shape at minimum: the archived blind payload must resolve to the
// same compact bytes the live verifier saw, and the recommendation rebuild
// must use the pre-archive ownership shape.
func TestAgentReplayV6ArchivedObservationQuote(t *testing.T) {
	f := newV6ObservationReplayFixture(t)

	// The on-disk archive really is indented (the drift's precondition).
	raw, err := os.ReadFile(filepath.Join(f.dir, triage.AgentBlindReviewerObsFileName))
	if err != nil {
		t.Fatal(err)
	}
	const quote = `{"import_path":"example.org/lib","status":"present"}`
	if strings.Contains(string(raw), quote) {
		t.Fatal("fixture archive is not indented; it does not reproduce the replay payload decoding divergence")
	}

	report, err := agentTestReplay(t, f)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	findReplayCheck(t, report, "verification_report")
	findReplayCheck(t, report, "recommendation")
	if got, want := report.VerificationReportHash, triage.CanonicalVerificationReportHash(f.verification); got != want {
		t.Fatalf("replay verification report hash = %s, recorded = %s", got, want)
	}
	if got, want := report.ResolutionHash, triage.CanonicalAgentFinalResolutionHash(f.pkg.Resolution); got != want {
		t.Fatalf("replay resolution hash = %s, recorded = %s", got, want)
	}
	if report.AuthorizationCreated || report.ExecutableActionCreated || report.HumanDecisionCreated {
		t.Fatalf("replay created authority, an executable action or a human decision: %+v", report)
	}
}

// TestAgentReplayV6RejectsForeignWitness pins that the replay-side archive
// admission still rejects a witness from another build or role. The compact
// payload restoration must not relax ownership.
func TestAgentReplayV6RejectsForeignWitness(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*triage.ObservationArchive)
		want   string
	}{
		{
			name: "foreign build",
			mutate: func(a *triage.ObservationArchive) {
				mutateBlindObservation(a, func(o *triage.RecordedObservation) { o.BuildContextHash = "foreign-build" })
			},
			want: "preliminary verification drift",
		},
		{
			name: "foreign role",
			mutate: func(a *triage.ObservationArchive) {
				mutateBlindObservation(a, func(o *triage.RecordedObservation) { o.Role = triage.VerificationRoleInvestigator })
			},
			want: "belongs to role",
		},
		{
			name: "foreign session",
			mutate: func(a *triage.ObservationArchive) {
				mutateBlindObservation(a, func(o *triage.RecordedObservation) { o.SessionID = "foreign-session" })
			},
			want: "belongs to session",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newV6ObservationReplayFixture(t)
			agentTestMutateObservationArchive(t, f.dir, triage.AgentBlindReviewerObsFileName, tc.mutate)
			_, err := agentTestReplay(t, f)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("replay error = %v, want rejection containing %q", err, tc.want)
			}
		})
	}
}

// TestAgentReplayV6RejectsTamperedPayload pins that a payload table edit that
// no longer hashes to data_sha256 is a replay read error, not a silently
// truncated witness.
func TestAgentReplayV6RejectsTamperedPayload(t *testing.T) {
	f := newV6ObservationReplayFixture(t)
	agentTestMutateObservationArchive(t, f.dir, triage.AgentBlindReviewerObsFileName, func(a *triage.ObservationArchive) {
		for digest := range a.Payloads {
			a.Payloads[digest] = json.RawMessage(`{"truncated":true,"bytes":1,"head":"{"}`)
			break
		}
	})
	_, err := agentTestReplay(t, f)
	if err == nil || !strings.Contains(err.Error(), "data hash mismatch") {
		t.Fatalf("replay error = %v, want data hash mismatch", err)
	}
}

func mutateBlindObservation(a *triage.ObservationArchive, mutate func(*triage.RecordedObservation)) {
	for i := range a.Observations {
		if a.Observations[i].ID == "det-0001" {
			mutate(&a.Observations[i])
			return
		}
	}
	panic("fixture blind observation det-0001 is missing")
}
