package triage_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/claimshape"
	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/verify"
)

const (
	agentTestFindingID  = "finding-agent-fixture"
	agentTestRunID      = "run-agent-fixture"
	agentTestInvestID   = "session-investigator-fixture"
	agentTestBlindID    = "session-blind-fixture"
	agentTestChallenge  = "session-challenge-fixture"
	agentTestBuildCtx   = "build-context-fixture"
	agentTestBuildHash  = "build-context-hash-fixture"
	agentTestSnapshotID = "snapshot-fixture"
)

type agentFixture struct {
	t            *testing.T
	dir          string
	mode         triage.DecisionMode
	input        triage.FindingInput
	snapshot     triage.SnapshotManifest
	inputJSON    []byte
	snapshotJSON []byte
	span         triage.CapturedSourceSpan
	investigator triage.AgentAssessment
	blind        triage.AgentAssessment
	review       triage.AdversarialReview
	verification triage.VerificationReport
	resolution   triage.FinalResolution
	record       triage.AgentRunRecord
	pkg          triage.AgentDecisionPackage
	artifacts    triage.RunArtifacts
}

// TestValidateRoleEvidenceMatchesPublication locks the single evidence rule
// used by live acceptance, blind sealing and publication: a source_span
// requires a verbatim quote, a whole-file identity may omit it, and a foreign
// or missing observation is never accepted.
func TestValidateRoleEvidenceMatchesPublication(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	ctx := context.Background()
	clone := func(a triage.AgentAssessment) triage.AgentAssessment {
		var out triage.AgentAssessment
		if err := json.Unmarshal(agentTestJSON(t, a), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	observations := []triage.RecordedObservation{{
		ID: "obs-1", SessionID: agentTestInvestID, Status: string(triage.ToolStatusOK),
		Payload: json.RawMessage(`{"content":"package main\nfunc main() {}\n"}`),
	}}
	spans := []triage.CapturedSourceSpan{f.span}
	if err := triage.ValidateRoleEvidence(ctx, "investigator", f.investigator, f.snapshot, observations, spans, agentTestInvestID, "", true); err != nil {
		t.Fatalf("valid source evidence rejected: %v", err)
	}

	missingQuote := clone(f.investigator)
	missingQuote.Evidence[0].Quote = ""
	if err := triage.ValidateRoleEvidence(ctx, "investigator", missingQuote, f.snapshot, observations, spans, agentTestInvestID, "", true); err == nil || !strings.Contains(err.Error(), "requires a verbatim quote") {
		t.Fatalf("source evidence without quote = %v, want the publication quote rule", err)
	}

	wrongLine := clone(f.investigator)
	wrongLine.Evidence[0].Locator = "cmd/app/main.go:2-2"
	if err := triage.ValidateRoleEvidence(ctx, "investigator", wrongLine, f.snapshot, observations, spans, agentTestInvestID, "", true); err == nil {
		t.Fatal("wrong-line source evidence was accepted")
	}

	wrongQuote := clone(f.investigator)
	wrongQuote.Evidence[0].Quote = "package example"
	if err := triage.ValidateRoleEvidence(ctx, "investigator", wrongQuote, f.snapshot, observations, spans, agentTestInvestID, "", true); err == nil || !strings.Contains(err.Error(), "quoted text does not occur") {
		t.Fatalf("wrong quote = %v, want a verbatim failure", err)
	}

	fileIdentity := clone(f.investigator)
	fileIdentity.Evidence = []triage.EvidenceRef{{
		ID: "ev-file", Kind: "file", Locator: "cmd/app/main.go", SHA256: f.snapshot.Files[0].SHA256,
	}}
	fileIdentity.Claims[0].EvidenceRefs = []string{"ev-file"}
	fileIdentity.NegativeArgument = nil
	fileIdentity.ClaimCheckAssertions = nil
	if err := triage.ValidateRoleEvidence(ctx, "investigator", fileIdentity, f.snapshot, observations, nil, agentTestInvestID, "", true); err != nil {
		t.Fatalf("quote-free whole-file identity rejected: %v", err)
	}

	badFileHash := clone(fileIdentity)
	badFileHash.Evidence[0].SHA256 = strings.Repeat("0", 64)
	if err := triage.ValidateRoleEvidence(ctx, "investigator", badFileHash, f.snapshot, observations, nil, agentTestInvestID, "", true); err == nil {
		t.Fatal("whole-file identity with a wrong hash was accepted")
	}

	foreign := clone(f.investigator)
	foreign.Evidence = []triage.EvidenceRef{{ID: "ev-obs", Kind: "observation", Locator: "obs:obs-foreign"}}
	foreign.Claims[0].EvidenceRefs = []string{"ev-obs"}
	foreign.NegativeArgument = nil
	foreign.ClaimCheckAssertions = nil
	if err := triage.ValidateRoleEvidence(ctx, "investigator", foreign, f.snapshot, observations, nil, agentTestInvestID, "", true); err == nil || !strings.Contains(err.Error(), "did not record") {
		t.Fatalf("foreign observation = %v, want rejection", err)
	}

	foreignSession := clone(foreign)
	foreignSession.Evidence[0].Locator = "obs:obs-1"
	if err := triage.ValidateRoleEvidence(ctx, "investigator", foreignSession, f.snapshot,
		[]triage.RecordedObservation{{ID: "obs-1", SessionID: "another-session", Payload: json.RawMessage(`{}`)}},
		nil, agentTestInvestID, "", true); err == nil || !strings.Contains(err.Error(), "belongs to session") {
		t.Fatalf("foreign session observation = %v, want rejection", err)
	}
}

// TestNormalizeObservationQuoteRepairDropsOnlyOptionalObservationQuote pins
// the code-owned repair for the failed blind run: an invalid optional
// observation quote is dropped with a diagnostic and the locator/hash
// evidence remains valid, while a source_span mismatch is never normalized.
func TestNormalizeObservationQuoteRepairDropsOnlyOptionalObservationQuote(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	ctx := context.Background()
	clone := func(a triage.AgentAssessment) triage.AgentAssessment {
		var out triage.AgentAssessment
		if err := json.Unmarshal(agentTestJSON(t, a), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	observations := []triage.RecordedObservation{{
		ID: "obs-1", SessionID: agentTestInvestID, Status: string(triage.ToolStatusOK),
		Payload: json.RawMessage(`{"content":"package main\nfunc main() {}\n"}`),
	}}
	assessment := clone(f.investigator)
	assessment.Evidence = append(assessment.Evidence, triage.EvidenceRef{
		ID: "ev-obs", Kind: "observation", Locator: "obs:obs-1",
		Quote: "0 matches in 240 files", SHA256: strings.Repeat("b", 64),
	})
	assessment.Claims[0].EvidenceRefs = append(assessment.Claims[0].EvidenceRefs, "ev-obs")

	normalized, diagnostics := triage.NormalizeObservationEvidenceQuotes(assessment, observations)
	if len(diagnostics) != 1 || !strings.Contains(diagnostics[0], `evidence "ev-obs"`) ||
		!strings.Contains(diagnostics[0], "dropped optional observation quote") {
		t.Fatalf("diagnostics = %v, want one explicit observation-quote repair", diagnostics)
	}
	if normalized.Evidence[1].Quote != "" {
		t.Fatalf("invalid observation quote survived normalization: %q", normalized.Evidence[1].Quote)
	}
	if normalized.Evidence[1].Locator != "obs:obs-1" ||
		normalized.Evidence[1].SHA256 != strings.Repeat("b", 64) {
		t.Fatalf("normalization changed locator/hash evidence: %+v", normalized.Evidence[1])
	}
	if normalized.Evidence[0] != f.investigator.Evidence[0] {
		t.Fatalf("normalization changed source evidence: %+v", normalized.Evidence[0])
	}
	if err := triage.ValidateRoleEvidence(ctx, "investigator", normalized, f.snapshot, observations, []triage.CapturedSourceSpan{f.span}, agentTestInvestID, "", true); err != nil {
		t.Fatalf("normalized observation evidence rejected: %v", err)
	}

	badSource := clone(f.investigator)
	badSource.Evidence[0].Quote = "package example"
	unnormalized, sourceDiagnostics := triage.NormalizeObservationEvidenceQuotes(badSource, observations)
	if len(sourceDiagnostics) != 0 || unnormalized.Evidence[0].Quote != "package example" {
		t.Fatalf("source quote was normalized: diagnostics=%v evidence=%+v", sourceDiagnostics, unnormalized.Evidence)
	}
	if err := triage.ValidateRoleEvidence(ctx, "investigator", unnormalized, f.snapshot, observations, []triage.CapturedSourceSpan{f.span}, agentTestInvestID, "", true); err == nil ||
		!strings.Contains(err.Error(), "quoted text does not occur") {
		t.Fatalf("source_span mismatch = %v, want rejection", err)
	}

	foreign := clone(assessment)
	foreign.Evidence[1].Locator = "obs:missing"
	_, foreignDiagnostics := triage.NormalizeObservationEvidenceQuotes(foreign, observations)
	if len(foreignDiagnostics) != 0 {
		t.Fatalf("unresolved observation was silently repaired: %v", foreignDiagnostics)
	}
	if err := triage.ValidateRoleEvidence(ctx, "investigator", foreign, f.snapshot, observations,
		[]triage.CapturedSourceSpan{f.span}, agentTestInvestID, "", true); err == nil ||
		!strings.Contains(err.Error(), "did not record") {
		t.Fatalf("missing observation = %v, want rejection", err)
	}
}

// TestWriteFailedChallengeTranscriptPreservesModelMismatch proves the
// diagnostic path retains the exact exchange that the accepted-review
// transcript validator correctly rejects.
func TestWriteFailedChallengeTranscriptPreservesModelMismatch(t *testing.T) {
	dir := t.TempDir()
	prompt := triage.NewPromptInput("system instruction", []llm.ChatMessage{{Role: "user", Content: "case"}}, nil)
	sessionID := "session-failed-challenge"
	run := triage.SessionRun{
		SessionID:    sessionID,
		Role:         triage.SessionRoleReviewer,
		Phase:        triage.SessionPhaseChallengeReview,
		FinalContent: "review",
		FinalHash:    triage.ContentHash("review"),
		Messages: []llm.ChatMessage{
			{Role: "user", Content: "case"},
			{Role: "assistant", Content: "review"},
		},
		PromptInput:  prompt,
		SystemPrompt: prompt.System,
		PromptHash:   prompt.PromptHash,
		Provenance: triage.SessionProvenance{
			SessionID: sessionID, Role: triage.SessionRoleReviewer, Phase: triage.SessionPhaseChallengeReview,
			RequestedModel: "reviewer-model", ReturnedModel: "investigator-model", DeclaredFamily: "qwen",
			Attempts: 1,
			Exchanges: []llm.ChatExchange{{
				RequestedModel: "reviewer-model", ReturnedModel: "investigator-model",
			}},
		},
	}
	writer := triage.ArtifactWriter{RunDir: dir}
	if err := writer.WriteFailedChallengeTranscript(context.Background(), dir, agentTestFindingID, run); err != nil {
		t.Fatalf("failed challenge diagnostic: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, triage.AgentChallengeFailedFileName))
	if err != nil {
		t.Fatalf("failed challenge transcript missing: %v", err)
	}
	var doc struct {
		SchemaVersion string                  `json:"schema_version"`
		Session       triage.AgentTranscript  `json:"session"`
		Observations  triage.AgentArtifactRef `json:"observations"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("failed challenge transcript: %v", err)
	}
	if doc.SchemaVersion != "agent-challenge-failure.v1" {
		t.Fatalf("failed challenge schema = %q", doc.SchemaVersion)
	}
	if len(doc.Session.Provenance.Exchanges) != 1 ||
		doc.Session.Provenance.Exchanges[0].ReturnedModel != "investigator-model" {
		t.Fatalf("failed challenge lost the mismatched exchange: %+v", doc.Session.Provenance.Exchanges)
	}
	if doc.Session.SessionID != sessionID || len(doc.Session.Messages) != 2 {
		t.Fatalf("failed challenge transcript = %+v", doc.Session)
	}
	if _, err := os.Stat(filepath.Join(dir, doc.Observations.Path)); err != nil {
		t.Fatalf("failed challenge observation archive missing: %v", err)
	}
	accepted := triage.AgentTranscriptsDocument{
		SchemaVersion: triage.AgentTranscriptsSchemaVersion,
		Sessions:      []triage.AgentTranscript{doc.Session},
	}
	accepted.Hash = triage.CanonicalAgentTranscriptsHash(accepted)
	if err := accepted.Validate(); err == nil {
		t.Fatal("accepted-review transcript validator accepted the returned-model mismatch")
	}
}

// TestWriteFailedBlindTranscriptRetainsFinalContentAndError proves a blind
// review that never sealed is persisted as a non-authoritative diagnostic with
// the exact final content, transcript, model provenance, observations and
// validation error. It never writes a sealed blind artifact or accepted review.
func TestWriteFailedBlindTranscriptRetainsFinalContentAndError(t *testing.T) {
	dir := t.TempDir()
	prompt := triage.NewPromptInput("system instruction", []llm.ChatMessage{{Role: "user", Content: "case"}}, nil)
	sessionID := "session-failed-blind"
	final := `{"schema_version":"assessment.v4","finding_id":"` + agentTestFindingID + `","verdict":"INCONCLUSIVE"}`
	run := triage.SessionRun{
		SessionID:    sessionID,
		Role:         triage.SessionRoleReviewer,
		Phase:        triage.SessionPhaseBlindReview,
		FinalContent: final,
		FinalHash:    triage.ContentHash(final),
		Messages: []llm.ChatMessage{
			{Role: "user", Content: "case"},
			{Role: "assistant", Content: final},
		},
		PromptInput:  prompt,
		SystemPrompt: prompt.System,
		PromptHash:   prompt.PromptHash,
		ErrorClass:   triage.ErrClassStepBudget,
		Observations: func() triage.SessionObservationView {
			namespace := triage.NewObservationNamespace()
			namespace.Record(sessionID, triage.ToolObservation{
				ID: "obs-1", Tool: "read_file", Status: triage.ToolStatusOK,
				Data: json.RawMessage(`{"content":"package main\n"}`),
			})
			return namespace.SessionView(sessionID)
		}(),
		Provenance: triage.SessionProvenance{
			SessionID: sessionID, Role: triage.SessionRoleReviewer, Phase: triage.SessionPhaseBlindReview,
			RequestedModel: "reviewer-model", ReturnedModel: "reviewer-model", DeclaredFamily: "qwen",
			Attempts: 1,
			Exchanges: []llm.ChatExchange{{
				RequestedModel: "reviewer-model", ReturnedModel: "reviewer-model",
			}},
		},
	}
	validationErr := errors.New(`blind reviewer evidence "e2": quoted text does not occur in the cited span of "go.mod"`)
	writer := triage.ArtifactWriter{RunDir: dir}
	if err := writer.WriteFailedBlindTranscript(context.Background(), dir, agentTestFindingID, run, validationErr); err != nil {
		t.Fatalf("failed blind diagnostic: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, triage.AgentBlindFailedFileName))
	if err != nil {
		t.Fatalf("failed blind diagnostic missing: %v", err)
	}
	var doc struct {
		SchemaVersion string                  `json:"schema_version"`
		Diagnostic    bool                    `json:"diagnostic"`
		Authority     string                  `json:"authority"`
		ErrorClass    string                  `json:"error_class"`
		Error         string                  `json:"error"`
		Session       triage.AgentTranscript  `json:"session"`
		Observations  triage.AgentArtifactRef `json:"observations"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("failed blind diagnostic: %v", err)
	}
	if doc.SchemaVersion != "agent-blind-failure.v1" || !doc.Diagnostic || doc.Authority != "NONE" {
		t.Fatalf("failed blind diagnostic is not non-authoritative: %+v", doc)
	}
	if doc.Session.SessionID != sessionID || doc.Session.FinalContent != final || len(doc.Session.Messages) != 2 {
		t.Fatalf("failed blind transcript = %+v", doc.Session)
	}
	if doc.Session.Provenance.RequestedModel != "reviewer-model" || len(doc.Session.Provenance.Exchanges) != 1 {
		t.Fatalf("failed blind provenance = %+v", doc.Session.Provenance)
	}
	if !strings.Contains(doc.Error, "quoted text does not occur") || doc.ErrorClass == "" {
		t.Fatalf("failed blind error = %q / class %q", doc.Error, doc.ErrorClass)
	}
	if _, err := os.Stat(filepath.Join(dir, doc.Observations.Path)); err != nil {
		t.Fatalf("failed blind observation archive missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, triage.AgentBlindAssessmentFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed blind diagnostic wrote a sealed blind assessment: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, triage.AgentReviewFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed blind diagnostic wrote an effective review: %v", err)
	}
}

func agentTestSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func agentTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func agentTestProvenance(sessionID string, role triage.SessionRole, phase triage.SessionPhase, model, family string) triage.SessionProvenance {
	return triage.SessionProvenance{
		SessionID: sessionID, Role: role, Phase: phase,
		RequestedModel: model, ReturnedModel: model, DeclaredFamily: family,
		Attempts: 1,
	}
}

func newAgentFixture(t *testing.T, mode triage.DecisionMode) *agentFixture {
	t.Helper()
	f := &agentFixture{t: t, mode: mode}
	f.dir = t.TempDir()

	rawInput := agentTestJSON(t, triage.Finding{
		SchemaVersion: triage.FindingSchemaVersion,
		FindingID:     agentTestFindingID,
		Vulnerability: triage.Vulnerability{IDs: []string{"CVE-2026-0001"}},
	})
	inputs, err := triage.ParseFindings(bytes.NewReader(rawInput))
	if err != nil {
		t.Fatalf("parse fixture input: %v", err)
	}
	f.input = inputs[0]
	f.inputJSON = rawInput
	if err := os.WriteFile(filepath.Join(f.dir, "input.json"), rawInput, 0o644); err != nil {
		t.Fatal(err)
	}

	fileText := "package main\nfunc main() {}\n"
	spanText := "package main\n"
	fileHash := agentTestSHA(fileText)
	f.span = triage.CapturedSourceSpan{
		Path: "cmd/app/main.go", StartLine: 1, EndLine: 1,
		Text: spanText, SHA256: agentTestSHA(spanText),
		FileText: fileText, FileSHA256: fileHash,
	}
	f.snapshot = triage.SnapshotManifest{
		SchemaVersion:  triage.SnapshotSchemaVersion,
		FindingID:      agentTestFindingID,
		Repository:     "/recorded/repository",
		Revision:       "rev-fixture",
		RevisionStatus: triage.FactValid,
		ContentHash:    agentTestSnapshotID,
		InputHash:      f.input.SHA256,
		Files: []triage.SnapshotFile{{
			Path: "cmd/app/main.go", SHA256: fileHash, Size: int64(len(fileText)),
		}},
		CreatedAt: "2026-11-17T00:00:00Z",
	}
	f.snapshotJSON = agentTestJSON(t, f.snapshot)
	if err := os.WriteFile(filepath.Join(f.dir, "snapshot.json"), f.snapshotJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	action := triage.HumanAction{
		Kind:             triage.HumanActionRemediate,
		Instruction:      "remediate the reachable vulnerable path",
		Rationale:        "the captured source shows the vulnerable function is reachable",
		Scope:            "captured build",
		DecisiveClaimIDs: []string{"c1"},
		ReconsiderWhen:   []string{"the vulnerable function becomes unreachable"},
	}
	claim := triage.Claim{
		ID:               "c1",
		Statement:        "the vulnerable function is reachable from the entrypoint",
		Basis:            triage.PremiseMeasured,
		Subject:          "example.org/lib vulnerable function reachability",
		Scope:            "captured build",
		DecisionRelevant: true,
		EvidenceRefs:     []string{"ev-1"},
	}
	f.investigator = triage.AgentAssessment{
		SchemaVersion: triage.AssessmentV4SchemaVersion,
		FindingID:     agentTestFindingID,
		Verdict:       triage.VerdictExploitable,
		Summary:       "the vulnerable function is reachable",
		Mechanism:     "the captured call path reaches the vulnerable function",
		Confidence: triage.DecisionConfidence{
			Level:  triage.DecisionConfidenceHigh,
			Reason: "the call path is present in the captured source",
		},
		Claims: []triage.Claim{claim},
		Evidence: []triage.EvidenceRef{{
			ID: "ev-1", Kind: "source_span", Locator: "cmd/app/main.go:1-1", Quote: "package main",
		}},
		ClaimCheckAssertions: []triage.ClaimCheckAssertion{{
			ID: "cc-1", ClaimID: "c1", Predicate: string(claimshape.ShapeSubjectAbsent),
			Subject:    triage.ClaimCheckSubject{Kind: "package", Name: "example.org/lib"},
			Parameters: map[string]string{"scope": "captured build"},
			Expected:   triage.ClaimCheckHolds, Scope: "captured build",
			EvidenceRefs: []string{"ev-1"},
		}},
		ProposedAction: action,
	}
	f.blind = f.investigator
	f.blind.Summary = "independent inspection also found the vulnerable function reachable"
	f.blind.Confidence.Reason = "the blind source inspection found the same call path"
	f.blind.Claims = []triage.Claim{{
		ID: "c1", Statement: claim.Statement, Basis: triage.PremiseMeasured,
		Subject: claim.Subject, Scope: claim.Scope, DecisionRelevant: true,
	}}
	f.blind.Evidence = nil
	f.blind.ClaimCheckAssertions = nil
	if err := triage.ValidateAgentAssessment(f.investigator); err != nil {
		t.Fatalf("investigator assessment: %v", err)
	}
	if err := triage.ValidateAgentAssessment(f.blind); err != nil {
		t.Fatalf("blind assessment: %v", err)
	}

	f.review = triage.AdversarialReview{
		SchemaVersion:           triage.AdversarialReviewSchemaVersion,
		CandidateAssessmentHash: triage.CanonicalAgentAssessmentHash(f.investigator),
		BlindAssessmentHash:     triage.CanonicalAgentAssessmentHash(f.blind),
		ReviewedClaimIDs:        []string{"c1"},
		Decision:                triage.AdversarialReviewAccept,
		Verdict:                 triage.VerdictExploitable,
		Confidence: triage.DecisionConfidence{
			Level:  triage.DecisionConfidenceHigh,
			Reason: "independent inspection confirmed the call path",
		},
		DisconfirmationAttempts: []triage.DisconfirmationAttempt{{
			ClaimID:      "c1",
			Method:       triage.DisconfirmationSourceInspection,
			Description:  "inspected the captured call path for an unreachable branch",
			EvidenceRefs: []string{"obs:review-obs-1"},
			Outcome:      triage.DisconfirmationNoCounterexample,
		}},
	}
	if err := f.review.Validate(); err != nil {
		t.Fatalf("review: %v", err)
	}

	pinned := triage.NewPinnedCase(f.input, f.snapshot, triage.AgentMaterials{})
	invPrompt := triage.NewPromptInput("You are the investigator fixture.",
		[]llm.ChatMessage{{Role: "user", Content: "investigate the fixture"}}, nil)
	invFinal := string(agentTestJSON(t, f.investigator))
	invRun := triage.SessionRun{
		SessionID: agentTestInvestID, Role: triage.SessionRoleInvestigator, Phase: triage.SessionPhaseInvestigation,
		Final: f.investigator, FinalContent: invFinal, SystemPrompt: invPrompt.System,
		Messages:    append(invPrompt.Messages, llm.ChatMessage{Role: "assistant", Content: invFinal}),
		PromptInput: invPrompt,
		Provenance:  agentTestProvenance(agentTestInvestID, triage.SessionRoleInvestigator, triage.SessionPhaseInvestigation, "investigator-model", "investigator-family"),
	}
	blindPrompt := triage.NewPromptInput(triage.BlindReviewerSystemPrompt, pinned.Messages(), nil)
	blindFinal := string(agentTestJSON(t, f.blind))
	blindRun := triage.SessionRun{
		SessionID: agentTestBlindID, Role: triage.SessionRoleReviewer, Phase: triage.SessionPhaseBlindReview,
		Final: f.blind, FinalContent: blindFinal, SystemPrompt: blindPrompt.System,
		Messages:    append(pinned.Messages(), llm.ChatMessage{Role: "assistant", Content: blindFinal}),
		PromptInput: blindPrompt, PinnedCaseHash: pinned.Hash(),
		Provenance: agentTestProvenance(agentTestBlindID, triage.SessionRoleReviewer, triage.SessionPhaseBlindReview, "reviewer-model", "reviewer-family"),
	}
	challengePrompt := triage.NewPromptInput("You are the challenge reviewer fixture.",
		[]llm.ChatMessage{{Role: "user", Content: "challenge the fixture"}}, nil)
	draft := map[string]any{
		"schema_version":           triage.AdversarialReviewSchemaVersion,
		"reviewed_claim_ids":       f.review.ReviewedClaimIDs,
		"decision":                 f.review.Decision,
		"verdict":                  f.review.Verdict,
		"confidence":               f.review.Confidence,
		"disconfirmation_attempts": f.review.DisconfirmationAttempts,
	}
	challengeFinal := string(agentTestJSON(t, draft))
	challengeRun := triage.SessionRun{
		SessionID: agentTestChallenge, Role: triage.SessionRoleReviewer, Phase: triage.SessionPhaseChallengeReview,
		FinalContent: challengeFinal, SystemPrompt: challengePrompt.System,
		Messages:    append(challengePrompt.Messages, llm.ChatMessage{Role: "assistant", Content: challengeFinal}),
		PromptInput: challengePrompt,
		Provenance:  agentTestProvenance(agentTestChallenge, triage.SessionRoleReviewer, triage.SessionPhaseChallengeReview, "reviewer-model", "reviewer-family"),
	}
	challengeObs := []triage.RecordedObservation{{
		ID: "review-obs-1", Tool: "read_file", Status: string(triage.ToolStatusOK),
		Payload: json.RawMessage(`{"content":"package main"}`),
	}}
	reviewer := triage.ReviewerConfig{
		InvestigatorModel: "investigator-model", InvestigatorFamily: "investigator-family",
		ReviewerModel: "reviewer-model", ReviewerFamily: "reviewer-family",
	}
	blind := &triage.BlindResult{
		Assessment: f.blind, SealedHash: triage.CanonicalAgentAssessmentHash(f.blind),
		SessionID: agentTestBlindID, PinnedCaseHash: pinned.Hash(), Session: blindRun,
	}
	challenge := &triage.ChallengeResult{
		Review: f.review, ReviewHash: triage.CanonicalAdversarialReviewHash(f.review),
		RawReview: f.review, RawReviewHash: triage.CanonicalAdversarialReviewHash(f.review),
		SessionID: agentTestChallenge, Session: challengeRun,
	}
	f.record = triage.AgentRunRecord{
		BuildContext: agentTestBuildCtx, BuildContextHash: agentTestBuildHash,
		Reviewer: reviewer,
		State: triage.AgentResolutionState{
			ArtifactsPersisted: true, EvidenceIntegrityValid: true, ReviewerConfigured: true,
		},
		Investigator: &triage.AgentSessionArtifact{
			Run: invRun, Assessment: f.investigator,
			Observations: []triage.RecordedObservation{{
				ID: "inv-obs-1", Tool: "read_file", Status: string(triage.ToolStatusOK),
				Payload: json.RawMessage(`{"content":"package main"}`),
			}},
			CapturedSpans: []triage.CapturedSourceSpan{f.span},
		},
		Blind: blind, BlindObservations: []triage.RecordedObservation{{
			// Equal-looking ids in two role namespaces are legal: each
			// archive is session-owned and must never be merged.
			ID: "inv-obs-1", Tool: "read_file", Status: string(triage.ToolStatusOK),
			Payload: json.RawMessage(`{"content":"package main"}`),
		}}, BlindCapturedSpans: nil,
		Challenge: challenge, ChallengeObservations: challengeObs, ChallengeCapturedSpans: nil,
	}

	req := triage.ClaimVerificationRequest{
		FindingID: agentTestFindingID, SnapshotHash: f.snapshot.ContentHash,
		BuildContext: agentTestBuildCtx, BuildContextHash: agentTestBuildHash,
		Snapshot: f.snapshot,
		Investigator: triage.ClaimVerificationRole{
			Role: triage.VerificationRoleInvestigator, SessionID: agentTestInvestID,
			Assessment: f.investigator, Observations: []triage.RecordedObservation{},
			CapturedSpans: []triage.CapturedSourceSpan{f.span},
		},
		BlindReviewer: &triage.ClaimVerificationRole{
			Role: triage.VerificationRoleBlindReviewer, SessionID: agentTestBlindID,
			Assessment: f.blind, Observations: []triage.RecordedObservation{},
		},
	}
	verification, err := (verify.AssessmentVerifier{Offline: true}).VerifyClaims(context.Background(), req)
	if err != nil {
		t.Fatalf("verify fixture claims: %v", err)
	}
	f.verification = verification
	if len(f.verification.Checks) == 0 {
		t.Fatal("fixture verification carries no source-backed claim check")
	}
	for _, check := range f.verification.Checks {
		if check.Assertion.ID == "cc-1" && check.Status == triage.ClaimCheckInvalid {
			t.Fatalf("source-backed claim check is INVALID with the decoded snapshot: %+v", check)
		}
	}
	f.record.Verification = &f.verification

	scope := triage.DecisionScope{
		SnapshotHash: agentTestSnapshotID,
		RequestedIDs: []string{"CVE-2026-0001"},
		Boundary:     triage.DecisionBoundaryExactRecords,
	}
	resolution, err := triage.ResolveAgentDecision(triage.ResolutionInput{
		Mode: mode, FindingID: agentTestFindingID, Scope: scope,
		BuildContext:          agentTestBuildCtx,
		InvestigatorSessionID: agentTestInvestID, BlindReviewerSessionID: agentTestBlindID,
		Investigator: f.investigator, BlindAssessment: &f.blind,
		Review: &f.review, Verification: f.verification,
		EvidenceIntegrityValid: true, ArtifactsPersisted: true, ReviewerConfigured: true,
	})
	if err != nil {
		t.Fatalf("resolve fixture: %v", err)
	}
	f.resolution = resolution
	f.pkg = triage.AgentDecisionPackage{
		SchemaVersion:  triage.DecisionPackageV5SchemaVersion,
		RunID:          agentTestRunID,
		FindingID:      agentTestFindingID,
		ExecutionMode:  "single",
		DecisionMode:   mode,
		Scope:          scope,
		Judgment:       &triage.LLMJudgment{Verdict: triage.VerdictExploitable, Summary: "fixture judgment"},
		ProposedAction: &action,
		Premises: []triage.DecisionPremise{{
			ClaimID: "c1", Statement: claim.Statement, Basis: triage.PremiseMeasured,
			Subject: claim.Subject, Scope: claim.Scope,
		}},
		Support: &triage.DecisionSupport{
			Level: triage.SupportLevelSubstantiated, DecisiveClaimIDs: []string{"c1"},
		},
		TechnicalAssessment: triage.TechnicalAssessment{FactValidation: string(triage.ValidationComplete)},
		Resolution:          resolution,
	}
	if err := f.pkg.Validate(); err != nil {
		t.Fatalf("fixture decision package: %v", err)
	}
	f.record.Decision = f.pkg
	return f
}

func writeAgentFixture(t *testing.T, f *agentFixture) {
	t.Helper()
	writer := triage.ArtifactWriter{
		RunDir: f.dir,
		Clock:  func() time.Time { return time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC) },
	}
	if f.record.Blind != nil {
		archive, err := writer.ArchiveBlind(context.Background(), t.TempDir(), f.pkg.RunID,
			*f.record.Blind, f.record.BlindObservations, f.record.BlindCapturedSpans, f.record.BlindObservationRunID)
		if err != nil {
			t.Fatalf("archive blind: %v", err)
		}
		f.record.BlindArchive = &archive
	}
	art, err := writer.WriteAgentArtifacts(context.Background(), t.TempDir(), f.record)
	if err != nil {
		t.Fatalf("write agent artifacts: %v", err)
	}
	f.artifacts = art
}

func TestAgentArtifactsWriteAndReplaySuccess(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)

	for _, name := range []string{
		triage.AgentManifestFileName,
		triage.AgentTranscriptsFileName,
		triage.AgentInvestigatorFileName,
		triage.AgentBlindAssessmentFileName,
		triage.AgentRevealFileName,
		triage.AgentReviewFileName,
		triage.AgentReviewRawFileName,
		triage.AgentVerificationFileName,
		triage.AgentResolutionFileName,
		triage.AgentInvestigatorObsFileName,
		triage.AgentBlindReviewerObsFileName,
		triage.AgentChallengeRevObsFileName,
		"decision.json", "decision.md",
	} {
		if _, err := os.Stat(filepath.Join(f.dir, name)); err != nil {
			t.Fatalf("%s missing: %v", name, err)
		}
	}
	manifest, err := triage.ReadAgentManifest(f.dir)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	decisionBytes, err := os.ReadFile(filepath.Join(f.dir, "decision.json"))
	if err != nil {
		t.Fatal(err)
	}
	published, err := triage.DecodeAgentDecisionPackageJSON(decisionBytes)
	if err != nil {
		t.Fatalf("decode published decision: %v", err)
	}
	if triage.CanonicalAgentDecisionPackageHash(published) != triage.CanonicalAgentDecisionPackageHash(f.pkg) {
		t.Fatal("published decision differs from fixture")
	}

	rep, err := triage.PrepareAgentReplay(context.Background(), f.dir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true},
	})
	if err != nil {
		t.Fatalf("prepare agent replay: %v", err)
	}
	if rep.ManifestHash != manifest.Hash {
		t.Fatalf("replay manifest hash = %s, want %s", rep.ManifestHash, manifest.Hash)
	}
	if rep.ResolutionHash != triage.CanonicalAgentFinalResolutionHash(f.resolution) {
		t.Fatalf("replay resolution hash = %s, want %s", rep.ResolutionHash, triage.CanonicalAgentFinalResolutionHash(f.resolution))
	}
	if rep.AuthorizationCreated || rep.ExecutableActionCreated || rep.HumanDecisionCreated {
		t.Fatal("replay created authority, an action or a human decision")
	}
	if rep.ModelCalls != 0 || rep.NetworkCalls != 0 || rep.LiveSourceCalls != 0 {
		t.Fatalf("replay made live calls: %+v", rep)
	}
	if rep.RecordedAuthorized != f.resolution.Authorized {
		t.Fatalf("recorded authorized = %v, want %v", rep.RecordedAuthorized, f.resolution.Authorized)
	}

	out := t.TempDir()
	replayArt, err := triage.WriteAgentReplay(context.Background(), out, rep)
	if err != nil {
		t.Fatalf("write agent replay: %v", err)
	}
	entries, err := os.ReadDir(replayArt.RootDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		switch entry.Name() {
		case triage.AgentReplayFileName, triage.AgentReplayMarkdownFileName, "audit":
		default:
			t.Fatalf("replay output contains disallowed entry %q", entry.Name())
		}
	}
	for _, forbidden := range []string{"decision.json", "decision.md", "human-decisions", "environment-assertions"} {
		if _, err := os.Stat(filepath.Join(replayArt.RootDir, forbidden)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("replay wrote %s", forbidden)
		}
	}
	auditBytes, err := os.ReadFile(filepath.Join(replayArt.RootDir, "audit", "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(auditBytes)), "\n")
	if len(lines) != 1 {
		t.Fatalf("replay audit has %d events, want exactly one", len(lines))
	}
	var event triage.AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &event); err != nil {
		t.Fatal(err)
	}
	if event.Type != triage.AuditEventAgentReplay || event.AgentReplay == nil {
		t.Fatalf("replay audit event = %+v, want %s", event, triage.AuditEventAgentReplay)
	}
	if event.AgentReplay.AuthorizationCreated || event.AgentReplay.ExecutableActionCreated || event.AgentReplay.HumanDecisionCreated {
		t.Fatal("replay audit claims created authority")
	}
}

func TestAgentArtifactsTerminalFailurePersistsAndReplays(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	resolution, err := triage.ResolveAgentDecision(triage.ResolutionInput{
		Mode: triage.DecisionModeAgentAuto, FindingID: agentTestFindingID,
		TechnicalFailureReason: "provider refused the request",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolution.Outcome != triage.ResolutionOutcomeFailed || resolution.Authorized {
		t.Fatalf("terminal resolution = %+v", resolution)
	}
	pkg := triage.AgentDecisionPackage{
		SchemaVersion: triage.DecisionPackageV5SchemaVersion,
		RunID:         agentTestRunID,
		FindingID:     agentTestFindingID,
		ExecutionMode: "agent_auto",
		DecisionMode:  triage.DecisionModeAgentAuto,
		Resolution:    resolution,
	}
	if err := pkg.Validate(); err != nil {
		t.Fatalf("terminal package: %v", err)
	}
	record := triage.AgentRunRecord{
		Decision: pkg,
		State: triage.AgentResolutionState{
			TechnicalFailureReason: "provider refused the request",
		},
	}
	writer := triage.ArtifactWriter{RunDir: f.dir}
	if _, err := writer.WriteAgentArtifacts(context.Background(), "", record); err != nil {
		t.Fatalf("terminal writer: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "decision.json")); err != nil {
		t.Fatalf("terminal decision was not published: %v", err)
	}
	rep, err := triage.PrepareAgentReplay(context.Background(), f.dir, triage.AgentReplayOptions{})
	if err != nil {
		t.Fatalf("terminal replay: %v", err)
	}
	if rep.RecordedAuthorized || rep.AuthorizationCreated || rep.ExecutableActionCreated || rep.HumanDecisionCreated {
		t.Fatal("terminal replay created authority or an action")
	}
	if rep.Resolution.Outcome != triage.ResolutionOutcomeFailed {
		t.Fatalf("terminal replay outcome = %s", rep.Resolution.Outcome)
	}
}

func TestAgentArtifactsRefusesDifferentPublishedDecision(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	decisionBefore, err := os.ReadFile(filepath.Join(f.dir, "decision.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifestBefore, err := os.ReadFile(filepath.Join(f.dir, triage.AgentManifestFileName))
	if err != nil {
		t.Fatal(err)
	}
	blindBefore, err := os.ReadFile(filepath.Join(f.dir, triage.AgentBlindAssessmentFileName))
	if err != nil {
		t.Fatal(err)
	}
	other := f.record
	other.Decision.RunID = "run-agent-other"
	writer := triage.ArtifactWriter{RunDir: f.dir}
	if _, err := writer.WriteAgentArtifacts(context.Background(), t.TempDir(), other); err == nil {
		t.Fatal("a different published decision was silently replaced")
	}
	for name, before := range map[string][]byte{
		"decision.json":                     decisionBefore,
		triage.AgentManifestFileName:        manifestBefore,
		triage.AgentBlindAssessmentFileName: blindBefore,
	} {
		after, err := os.ReadFile(filepath.Join(f.dir, name))
		if err != nil {
			t.Fatalf("read %s after refused publication: %v", name, err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("%s changed despite refused publication", name)
		}
	}
}

func TestAgentArtifactsDefaultRunDir(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	out := t.TempDir()
	name, err := triage.RunDirName(agentTestFindingID)
	if err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(out, name)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"input.json", "snapshot.json"} {
		data, err := os.ReadFile(filepath.Join(f.dir, file))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(runDir, file), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writer := triage.ArtifactWriter{}
	archive, err := writer.ArchiveBlind(context.Background(), out, f.pkg.RunID,
		*f.record.Blind, f.record.BlindObservations, f.record.BlindCapturedSpans, f.record.BlindObservationRunID)
	if err != nil {
		t.Fatalf("archive blind with default writer: %v", err)
	}
	f.record.BlindArchive = &archive
	if _, err := writer.WriteAgentArtifacts(context.Background(), out, f.record); err != nil {
		t.Fatalf("default writer: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runDir, "decision.json")); err != nil {
		t.Fatalf("default writer did not publish in %s: %v", runDir, err)
	}
	if _, err := os.Stat(filepath.Join(runDir, name, "decision.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("default writer appended the finding directory twice: %v", err)
	}
	if _, err := triage.PrepareAgentReplay(context.Background(), runDir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true},
	}); err != nil {
		t.Fatalf("replay of default writer output: %v", err)
	}
}

func TestAgentDecisionGateRejectsMissingTranscript(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	manifest, pkg := agentTestLoad(t, f.dir)
	var refs []triage.AgentArtifactRef
	for _, ref := range manifest.Artifacts {
		if ref.Path != triage.AgentTranscriptsFileName {
			refs = append(refs, ref)
		}
	}
	manifest.Artifacts = refs
	agentTestPersist(t, f.dir, manifest, pkg)
	writer := triage.ArtifactWriter{RunDir: f.dir}
	if err := writer.WriteAgentDecision(context.Background(), "", f.pkg); err == nil ||
		!strings.Contains(err.Error(), "transcripts") {
		t.Fatalf("missing transcript publication error = %v", err)
	}
}

func TestAgentDecisionGateRejectsFinalResolutionMismatch(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	manifest, pkg := agentTestLoad(t, f.dir)
	resolution := pkg.Resolution
	resolution.ReasonCodes = append(resolution.ReasonCodes, "post_publication_tamper")
	data, err := json.MarshalIndent(resolution, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	agentTestWriteArtifact(t, f.dir, &manifest, triage.AgentResolutionFileName, data)
	agentTestPersist(t, f.dir, manifest, pkg)
	writer := triage.ArtifactWriter{RunDir: f.dir}
	if err := writer.WriteAgentDecision(context.Background(), "", f.pkg); err == nil ||
		!strings.Contains(err.Error(), "final_resolution_hash") {
		t.Fatalf("final-resolution artifact mismatch error = %v", err)
	}
}

func TestAgentArtifactsBlindWrittenBeforeReveal(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writer := triage.ArtifactWriter{RunDir: f.dir, Clock: func() time.Time { return time.Unix(0, 0).UTC() }}
	archive, err := writer.ArchiveBlind(context.Background(), t.TempDir(), f.pkg.RunID,
		*f.record.Blind, f.record.BlindObservations, f.record.BlindCapturedSpans, f.record.BlindObservationRunID)
	if err != nil {
		t.Fatalf("archive blind: %v", err)
	}
	f.record.BlindArchive = &archive
	// A directory where the reveal packet file must go makes that write fail
	// after the sealed blind archive already exists.
	if err := os.MkdirAll(filepath.Join(f.dir, triage.AgentRevealFileName), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteAgentArtifacts(context.Background(), t.TempDir(), f.record); err == nil {
		t.Fatal("write succeeded despite an unwritable reveal path")
	}
	if _, err := os.Stat(filepath.Join(f.dir, triage.AgentBlindAssessmentFileName)); err != nil {
		t.Fatalf("blind archive was not present before the reveal failure: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, triage.AgentReviewFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("adversarial review was written before the reveal packet: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "decision.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("decision.json was published after a failed reveal write: %v", err)
	}
}

func TestAgentArtifactsRequiresArchivedBlind(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writer := triage.ArtifactWriter{RunDir: f.dir}
	if _, err := writer.WriteAgentArtifacts(context.Background(), t.TempDir(), f.record); err == nil {
		t.Fatal("final publication succeeded without a phase-level blind archive")
	}
	for _, name := range []string{triage.AgentBlindAssessmentFileName, triage.AgentRevealFileName, triage.AgentReviewFileName, "decision.json"} {
		if _, err := os.Stat(filepath.Join(f.dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was written without an archived blind assessment: %v", name, err)
		}
	}
}

func TestAgentReplayRejectsHistoricalAndUnsupportedSchemas(t *testing.T) {
	for _, version := range []string{"decision-package.v3", "decision-package.v4"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "decision.json"), []byte(`{"schema_version":"`+version+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := triage.PrepareAgentReplay(context.Background(), dir, triage.AgentReplayOptions{})
		if !errors.Is(err, triage.ErrHistoricalAgentSchema) {
			t.Fatalf("%s replay error = %v, want ErrHistoricalAgentSchema", version, err)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "decision.json"), []byte(`{"schema_version":"decision-package.v9"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := triage.PrepareAgentReplay(context.Background(), dir, triage.AgentReplayOptions{})
	if !errors.Is(err, triage.ErrUnsupportedLiveSchema) {
		t.Fatalf("unsupported schema error = %v, want ErrUnsupportedLiveSchema", err)
	}
}
