package agentauto_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/productb/agentauto"
	"github.com/davniy/izyan/internal/productb/claimshape"
	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/verify"
	pbvuln "github.com/davniy/izyan/internal/productb/vulnerability"
)

const (
	autoFindingID  = "auto-fixture"
	autoSnapshotID = "auto-snapshot"
	autoBuild      = "auto-build"
)

// scriptClient is a deterministic ChatClient whose replies are fixed. It
// implements ChatModelSelector so the session runner's declared/effective
// model binding is exercised, not bypassed.
type scriptClient struct {
	model    string
	reps     []llm.ChatMessage
	calls    int
	requests [][]llm.ChatMessage
}

func (c *scriptClient) Chat(_ context.Context, _ llm.ModelRole, _ string, messages []llm.ChatMessage, _ []llm.ToolDefinition) (llm.ChatMessage, string, error) {
	c.requests = append(c.requests, append([]llm.ChatMessage(nil), messages...))
	if c.calls >= len(c.reps) {
		return llm.ChatMessage{}, "", errors.New("llm refusal: script exhausted")
	}
	msg := c.reps[c.calls]
	c.calls++
	return msg, "stop", nil
}

func (c *scriptClient) EffectiveModel(llm.ModelRole) string { return c.model }

type fakeTool struct {
	id      string
	tool    string
	payload string
}

func (f fakeTool) Definitions() []llm.ToolDefinition {
	return []llm.ToolDefinition{{Type: "function", Function: llm.FunctionSpec{Name: "read_file"}}}
}

func (f fakeTool) Call(context.Context, string, json.RawMessage) triage.ToolObservation {
	payload := f.payload
	if payload == "" {
		payload = `{"content":"package main\nfunc main() {}\n"}`
	}
	tool := f.tool
	if tool == "" {
		tool = "read_file"
	}
	// Archives bind the canonical compact payload bytes. A test payload may
	// carry pretty formatting to model a live det: response, so hash the
	// compact form exactly as the production archive does.
	compact := bytes.Buffer{}
	if err := json.Compact(&compact, []byte(payload)); err != nil {
		compact.WriteString(payload)
	}
	sum := sha256.Sum256(compact.Bytes())
	return triage.ToolObservation{
		ID: f.id, Tool: tool, Status: triage.ToolStatusOK,
		Coverage:   "COMPLETE",
		Data:       json.RawMessage(payload),
		DataSHA256: hex.EncodeToString(sum[:]),
	}
}

func toolCall(id, name string) llm.ChatMessage {
	return llm.ChatMessage{
		Role: "assistant",
		ToolCalls: []llm.ToolCall{{
			ID: id, Type: "function", Function: llm.FunctionCall{Name: name, Arguments: "{}"},
		}},
	}
}

func contentMessage(content string) llm.ChatMessage {
	return llm.ChatMessage{Role: "assistant", Content: content}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func autoCase(t *testing.T) agentauto.PinnedCase {
	t.Helper()
	raw := []byte(`{"schema_version":"finding.v1","finding_id":"auto-fixture","vulnerability":{"ids":["CVE-2026-0401"],"summary":"fixture advisory"},"component":{"name":"ghost","package":"example.org/ghostpkg","version":"v0.5.0","ecosystem":"go"},"target":{"repository":"/tmp/auto-fixture"},"scanner":{"severity":"high"}}`)
	findings, err := triage.ParseFindings(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse finding: %v", err)
	}
	in := findings[0]
	snapshot := triage.SnapshotManifest{
		SchemaVersion:  triage.SnapshotSchemaVersion,
		FindingID:      autoFindingID,
		Repository:     "/tmp/auto-fixture",
		Revision:       "rev-fixture",
		RevisionStatus: triage.FactValid,
		ContentHash:    autoSnapshotID,
		CreatedAt:      "2026-11-17T00:00:00Z",
	}
	s0 := triage.Stage0Result{
		Raw:      triage.RawIntake{Raw: raw, TicketHash: triage.ContentHash(string(raw)), Format: triage.IntakeJSON},
		Input:    in,
		Snapshot: snapshot,
		Advisory: pbvuln.FrozenAdvisory{
			SchemaVersion: pbvuln.FrozenAdvisorySchemaVersion,
			ID:            "CVE-2026-0401", ResolvedID: "CVE-2026-0401",
			Source: pbvuln.AdvisoryTicket, SHA256: triage.ContentHash(string(raw)), Size: int64(len(raw)),
		},
	}
	return agentauto.PinnedCase{Stage0: s0, Finding: in, Snapshot: snapshot}
}

// autoCaseWithExactRangeBlocker gives the authority tests a real Stage 0
// applicability comparison. The role tool still serves read_file so the
// quote, seal, transcript and verifier checks exercise their original paths.
func autoCaseWithExactRangeBlocker(t *testing.T) agentauto.PinnedCase {
	t.Helper()
	c := autoCase(t)
	const module = "example.org/ghostpkg"
	const advisory = `{"id":"CVE-2026-0401","affected":[{"package":{"name":"` + module + `","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.5.0"}]}]}]}`
	digest := triage.ContentHash(advisory)
	c.Stage0.Advisory.SHA256, c.Stage0.Advisory.Size = digest, int64(len(advisory))
	c.Stage0.Investigation.Records = []triage.CapturedRecord{{
		RecordID: c.Stage0.Advisory.ID, SHA256: digest, Size: int64(len(advisory)), Raw: []byte(advisory),
	}}
	c.BuildTarget = &domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	c.Stage0.BuildTarget = c.BuildTarget
	c.Stage0.Materials.ModuleGraph = &triage.ModuleGraph{
		Source: "go list -m -json all", Complete: true,
		Modules: []triage.ModuleVersion{{Path: module, Version: "v0.5.0"}},
	}
	c.Stage0.Materials.PackageBuild = &domain.BuildContext{
		ContentHash: c.Snapshot.ContentHash, GOOS: c.BuildTarget.GOOS, GOARCH: c.BuildTarget.GOARCH,
		GoVersion: "go1.26.0",
	}
	fact, err := triage.BindDependencyApplicability(triage.DependencyApplicabilityInput{
		Snapshot: c.Snapshot, Materials: c.Stage0.Materials, Advisory: c.Stage0.Advisory,
		AdvisoryRaw: []byte(advisory), RequestedIDs: c.Finding.Finding.Vulnerability.IDs,
		BuildContext: c.Stage0.Materials.PackageBuild,
	})
	if err != nil || fact.Result != triage.DependencyRangeOutOfRange || fact.VersionBasis != triage.DependencyBasisResolvedBuild {
		t.Fatalf("expected measured exact range blocker, got %+v (%v)", fact, err)
	}
	if fact.BuildHash == "" || fact.BuildHash == evidencetools.TargetBuildHash(c.BuildTarget) {
		t.Fatalf("range witness must carry a distinct measured build hash: %+v", fact)
	}
	c.Stage0.Dependency = &fact
	return c
}

func assessment(verdict triage.Verdict, action triage.HumanActionKind, withEvidence bool) triage.AgentAssessment {
	claim := triage.Claim{
		ID: "c1", Statement: "the captured source decides the conclusion",
		Basis: triage.PremiseInterpreted, Subject: "example.org/ghostpkg", Scope: "captured build",
		DecisionRelevant: true,
	}
	if withEvidence {
		claim.Basis = triage.PremiseMeasured
		claim.EvidenceRefs = []string{"ev-1"}
	}
	a := triage.AgentAssessment{
		SchemaVersion: triage.AssessmentV4SchemaVersion,
		FindingID:     autoFindingID,
		Verdict:       verdict,
		Summary:       "fixture conclusion",
		Mechanism:     "fixture mechanism",
		Confidence:    triage.DecisionConfidence{Level: triage.DecisionConfidenceHigh, Reason: "direct inspection"},
		Claims:        []triage.Claim{claim},
		ProposedAction: triage.HumanAction{
			Kind: action, Instruction: "act on the fixture", Rationale: "fixture rationale",
			Scope: "captured build", DecisiveClaimIDs: []string{"c1"},
			ReconsiderWhen: []string{"the captured source changes"},
		},
	}
	if withEvidence {
		a.Evidence = []triage.EvidenceRef{{
			ID: "ev-1", Kind: "observation", Locator: "obs:obs-0001", Quote: "package main",
		}}
	}
	if verdict == triage.VerdictNotExploitable {
		neg := triage.NegativeArgument{
			Prerequisite:            "the vulnerable function is reachable",
			Necessity:               "reachability is required for exploitation",
			SupportingClaimIDs:      []string{"c1"},
			AlternativeEntrypoints:  []string{"none beyond the inspected entrypoint"},
			StrongestCounterexample: "a generated dispatch path could reach the function",
		}
		attempt := triage.DisconfirmationAttempt{
			ClaimID: "c1", Method: triage.DisconfirmationSourceInspection,
			Description: "inspected the captured call graph for a dispatch path",
			EvidenceRefs: func() []string {
				if withEvidence {
					return []string{"ev-1"}
				}
				return nil
			}(),
			ToolCallID: func() string {
				if withEvidence {
					return ""
				}
				return "blind-inspection"
			}(),
			Outcome: triage.DisconfirmationNoCounterexample,
		}
		neg.DisconfirmationAttempts = []triage.DisconfirmationAttempt{attempt}
		if withEvidence {
			neg.SupportingEvidenceRefs = []string{"ev-1"}
		}
		a.NegativeArgument = &neg
	}
	return a
}

func reviewDraft(verdict triage.Verdict, decision triage.AdversarialReviewDecision, uncertainty bool) map[string]any {
	draft := map[string]any{
		"schema_version":     triage.AdversarialReviewSchemaVersion,
		"reviewed_claim_ids": []string{"c1"},
		"decision":           decision,
		"verdict":            verdict,
		"confidence": map[string]any{
			"level": "HIGH", "reason": "independent inspection",
		},
		"disconfirmation_attempts": []map[string]any{{
			"claim_id": "c1", "method": "SOURCE_INSPECTION",
			"description":   "inspected the challenge-visible source",
			"evidence_refs": []string{"obs:obs-0001"},
			"outcome":       string(triage.DisconfirmationNoCounterexample),
		}},
	}
	if uncertainty {
		draft["remaining_uncertainties"] = []string{"the independent inspection remained inconclusive"}
	}
	return draft
}

func newRunner(t *testing.T, mode triage.DecisionMode, investigator, reviewer triage.ChatClient, verifier triage.ClaimVerifier) (agentauto.Runner, string) {
	t.Helper()
	out := t.TempDir()
	reviewerCfg := triage.ReviewerConfig{
		InvestigatorModel: "investigator-model", InvestigatorFamily: "family-a",
		ReviewerModel: "reviewer-model", ReviewerFamily: "family-b",
	}
	return agentauto.Runner{
		Mode:               mode,
		Reviewer:           reviewerCfg,
		Budget:             triage.NewFindingBudget(),
		InvestigatorClient: investigator,
		ReviewerClient:     reviewer,
		Tools: func(context.Context, agentauto.ToolRequest) (triage.ToolExecutor, func(), error) {
			return fakeTool{id: "obs-0001"}, func() {}, nil
		},
		Verifier: verifier,
		Writer:   triage.ArtifactWriter{},
		OutDir:   out,
		Limits:   triage.AgentLimits{MaxSteps: 4, MaxToolCalls: 8, MaxSourceBytes: 1 << 20, Timeout: 0},
	}, out
}

// TestAgentAutoRunner exercises the complete fixed sequence on a grounded
// negative: investigator → sealed blind → challenge → verification →
// decision-package.v7 → actions.jsonl.
func TestAgentAutoRunner(t *testing.T) {
	assertAgentAutoRunner(t, autoCaseWithExactRangeBlocker(t), true)
}

func TestAgentAutoAgreementWithoutTypedBlockerCannotDispatch(t *testing.T) {
	assertAgentAutoRunner(t, autoCase(t), false)
}

func assertAgentAutoRunner(t *testing.T, c agentauto.PinnedCase, grounded bool) {
	t.Helper()
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	if err := triage.ValidateAgentAssessment(inv); err != nil {
		t.Fatalf("investigator fixture invalid: %v", err)
	}
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)

	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"),
		contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	runner, out := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient, verify.AssessmentVerifier{Advisory: advisoryFor(c)})

	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Decision.SchemaVersion != triage.DecisionPackageV7SchemaVersion {
		t.Fatalf("decision schema = %q", res.Decision.SchemaVersion)
	}
	if !grounded {
		if res.Decision.Triage == nil || res.Decision.Triage.Status != triage.TriageStatusUnresolved ||
			res.Decision.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired ||
			res.Decision.Resolution.Authorized || res.Action != nil ||
			!slices.Contains(res.Decision.Resolution.ReasonCodes, triage.ReasonTriageAnswerUnresolved) {
			t.Fatalf("unproven agreement reached the dispatch gate: triage=%+v resolution=%+v action=%+v", res.Decision.Triage, res.Decision.Resolution, res.Action)
		}
		if _, err := os.Stat(filepath.Join(out, triage.ActionsOutboxFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unproven agreement created an action outbox: %v", err)
		}
		return
	}
	if res.Decision.Triage == nil || res.Decision.Triage.Exploitability != triage.ExploitabilityNotExploitable ||
		res.Decision.Recommendation == nil || res.Decision.Recommendation.RecommendationKind != "" {
		t.Fatalf("measured negative must not imply advice: %+v", res.Decision.Triage)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeDecided ||
		!res.Decision.Resolution.Authorized ||
		res.Decision.Resolution.Authority != triage.ResolutionAuthorityAgentAuto {
		t.Fatalf("resolution = %+v", res.Decision.Resolution)
	}
	if res.Decision.Resolution.Action != triage.ResolutionActionClose {
		t.Fatalf("action = %s", res.Decision.Resolution.Action)
	}
	if res.Action == nil || res.Action.FindingID != autoFindingID {
		t.Fatalf("authorized action = %+v", res.Action)
	}
	for _, name := range []string{
		"decision.json", "agent-manifest.json", "agent-blind-reviewer.json",
		"agent-verification.json", "agent-review.json", "final-resolution.json",
	} {
		if _, err := filepath.Glob(filepath.Join(res.RunDir, name)); err != nil {
			t.Fatalf("artifact %s: %v", name, err)
		}
	}
	actions := filepath.Join(out, triage.ActionsOutboxFileName)
	data, err := osReadFile(actions)
	if err != nil {
		t.Fatalf("actions.jsonl: %v", err)
	}
	if !strings.Contains(string(data), res.Action.IdempotencyKey) {
		t.Fatalf("actions.jsonl missing idempotency key: %s", data)
	}
	replay, err := triage.PrepareAgentReplay(context.Background(), res.RunDir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true, Advisory: advisoryFor(c)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if replay.Triage == nil || triage.CanonicalTriageAnswerHash(*replay.Triage) != triage.CanonicalTriageAnswerHash(*res.Decision.Triage) ||
		!replay.RecordedAuthorized || replay.AuthorizationCreated || replay.ExecutableActionCreated {
		t.Fatalf("replayed answer or authority changed: %+v", replay)
	}
}

// TestAgentAutoNormalizesInvalidObservationQuote reproduces the failed
// Headscale blind observation: a supplied optional quote that is not in the
// observation payload is dropped by code, not repaired with another model
// turn, and the sealed blind artifact records the exact derivation while the
// transcript keeps the raw model content.
func TestAgentAutoNormalizesInvalidObservationQuote(t *testing.T) {
	c := autoCaseWithExactRangeBlocker(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	const poisonedQuote = "0 matches in 240 files"
	blind.Evidence[0].Quote = poisonedQuote
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)

	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})

	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if reviewerClient.calls != 4 {
		t.Fatalf("blind quote mismatch spent a repair turn: reviewer calls = %d, want 4", reviewerClient.calls)
	}
	if res.Blind == nil || len(res.Blind.AssessmentDerivation) != 1 ||
		!strings.Contains(res.Blind.AssessmentDerivation[0], "dropped optional observation quote") {
		t.Fatalf("blind derivation = %+v, want one explicit diagnostic", res.Blind)
	}
	if len(res.Blind.Assessment.Evidence) != 1 || res.Blind.Assessment.Evidence[0].Quote != "" ||
		res.Blind.Assessment.Evidence[0].Locator != "obs:obs-0001" {
		t.Fatalf("sealed blind evidence = %+v, want quote dropped and locator retained", res.Blind.Assessment.Evidence)
	}
	rawBlind, derr := triage.DecodeAgentAssessmentJSON([]byte(res.Blind.Session.FinalContent), autoFindingID)
	if derr != nil || len(rawBlind.Evidence) != 1 || rawBlind.Evidence[0].Quote != poisonedQuote {
		t.Fatalf("blind raw final content lost the model quote: %+v (%v)", rawBlind.Evidence, derr)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeDecided || !res.Decision.Resolution.Authorized {
		t.Fatalf("normalization changed the code-owned resolution: %+v", res.Decision.Resolution)
	}

	transcriptData, terr := os.ReadFile(filepath.Join(res.RunDir, triage.AgentTranscriptsFileName))
	if terr != nil {
		t.Fatalf("transcripts: %v", terr)
	}
	var transcripts triage.AgentTranscriptsDocument
	if jerr := json.Unmarshal(transcriptData, &transcripts); jerr != nil {
		t.Fatalf("transcripts: %v", jerr)
	}
	foundRaw := false
	for _, session := range transcripts.Sessions {
		if session.SessionID != res.Blind.SessionID {
			continue
		}
		var raw triage.AgentAssessment
		if err := json.Unmarshal([]byte(session.FinalContent), &raw); err == nil &&
			len(raw.Evidence) == 1 && raw.Evidence[0].Quote == poisonedQuote {
			foundRaw = true
		}
	}
	if !foundRaw {
		t.Fatal("sealed blind transcript did not preserve the raw model final content")
	}

	sealedData, serr := os.ReadFile(filepath.Join(res.RunDir, triage.AgentBlindAssessmentFileName))
	if serr != nil {
		t.Fatalf("sealed blind artifact: %v", serr)
	}
	var sealed triage.AgentSealedBlindDocument
	if jerr := json.Unmarshal(sealedData, &sealed); jerr != nil {
		t.Fatalf("sealed blind artifact: %v", jerr)
	}
	if len(sealed.AssessmentDerivation) != 1 ||
		!strings.Contains(sealed.AssessmentDerivation[0], "dropped optional observation quote") ||
		len(sealed.Assessment.Evidence) != 1 || sealed.Assessment.Evidence[0].Quote != "" {
		t.Fatalf("sealed blind artifact did not record the code-owned repair: %+v", sealed)
	}
	rawFinalHash := triage.ContentHash(res.Blind.Session.FinalContent)
	if sealed.AssessmentHash != triage.CanonicalAgentAssessmentHash(sealed.Assessment) ||
		sealed.AssessmentHash != res.Blind.SealedHash {
		t.Fatalf("sealed hash does not bind the effective assessment: doc=%s result=%s", sealed.AssessmentHash, res.Blind.SealedHash)
	}
	if sealed.RawFinalHash != rawFinalHash || sealed.RawFinalHash != res.Blind.RawFinalHash {
		t.Fatalf("raw final hash does not bind the raw content: doc=%q result=%q content=%q",
			sealed.RawFinalHash, res.Blind.RawFinalHash, rawFinalHash)
	}
	for _, forbidden := range []string{`"authority"`, `"authorized"`, `"authorization"`} {
		if strings.Contains(string(sealedData), forbidden) {
			t.Fatalf("sealed blind artifact leaked authority field %s: %s", forbidden, sealedData)
		}
	}

	rep, rerr := triage.PrepareAgentReplay(context.Background(), res.RunDir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true, Advisory: advisoryFor(c)},
	})
	if rerr != nil {
		t.Fatalf("replay of normalized blind observation: %v", rerr)
	}
	if rep.ResolutionHash != triage.CanonicalAgentFinalResolutionHash(res.Decision.Resolution) {
		t.Fatal("replay did not reproduce the resolution after observation-quote normalization")
	}
	if rep.AuthorizationCreated || rep.ExecutableActionCreated || rep.HumanDecisionCreated ||
		rep.ModelCalls != 0 || rep.NetworkCalls != 0 || rep.LiveSourceCalls != 0 {
		t.Fatalf("replay of normalized blind observation created authority: %+v", rep)
	}
}

// TestAgentAutoNormalizesInvalidInvestigatorObservationQuote applies the same
// optional observation-quote repair to the investigator role. The raw model
// content and its hash stay independent of the effective assessment, the
// artifact/replay bind both, and no repair model turn or authority is created.
func TestAgentAutoNormalizesInvalidInvestigatorObservationQuote(t *testing.T) {
	c := autoCaseWithExactRangeBlocker(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	const poisonedQuote = "0 matches in 240 files"
	inv.Evidence[0].Quote = poisonedQuote
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)

	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})

	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if investigatorClient.calls != 2 {
		t.Fatalf("investigator quote mismatch spent a repair turn: calls = %d, want 2", investigatorClient.calls)
	}
	if res.Investigator == nil || len(res.Investigator.AssessmentDerivation) != 1 ||
		!strings.Contains(res.Investigator.AssessmentDerivation[0], "dropped optional observation quote") {
		t.Fatalf("investigator derivation = %+v, want one explicit diagnostic", res.Investigator)
	}
	if len(res.Investigator.Assessment.Evidence) != 1 || res.Investigator.Assessment.Evidence[0].Quote != "" ||
		res.Investigator.Assessment.Evidence[0].Locator != "obs:obs-0001" {
		t.Fatalf("effective investigator evidence = %+v, want quote dropped and locator retained", res.Investigator.Assessment.Evidence)
	}
	raw, derr := triage.DecodeAgentAssessmentJSON([]byte(res.Investigator.Run.FinalContent), autoFindingID)
	if derr != nil || len(raw.Evidence) != 1 || raw.Evidence[0].Quote != poisonedQuote {
		t.Fatalf("investigator raw final content lost the model quote: %+v (%v)", raw.Evidence, derr)
	}
	rawFinalHash := triage.ContentHash(res.Investigator.Run.FinalContent)
	if res.Investigator.RawFinalHash != rawFinalHash {
		t.Fatalf("investigator raw final hash = %q, want %q", res.Investigator.RawFinalHash, rawFinalHash)
	}
	if res.Investigator.AssessmentDerivation[0] == "" ||
		triage.CanonicalAgentAssessmentHash(res.Investigator.Assessment) == triage.CanonicalAgentAssessmentHash(raw) {
		t.Fatal("investigator effective assessment did not differ from its raw content")
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeDecided || !res.Decision.Resolution.Authorized {
		t.Fatalf("normalization changed the code-owned resolution: %+v", res.Decision.Resolution)
	}

	docData, rerr := os.ReadFile(filepath.Join(res.RunDir, triage.AgentInvestigatorFileName))
	if rerr != nil {
		t.Fatalf("investigator artifact: %v", rerr)
	}
	var doc triage.AgentRoleAssessmentDocument
	if jerr := json.Unmarshal(docData, &doc); jerr != nil {
		t.Fatalf("investigator artifact: %v", jerr)
	}
	if doc.AssessmentHash != triage.CanonicalAgentAssessmentHash(doc.Assessment) ||
		doc.AssessmentHash != triage.CanonicalAgentAssessmentHash(res.Investigator.Assessment) {
		t.Fatal("investigator artifact assessment_hash does not bind the effective assessment")
	}
	if doc.RawFinalHash != rawFinalHash || len(doc.AssessmentDerivation) != 1 {
		t.Fatalf("investigator artifact did not bind raw/effective provenance: %+v", doc)
	}
	for _, forbidden := range []string{`"authority"`, `"authorized"`, `"authorization"`} {
		if strings.Contains(string(docData), forbidden) {
			t.Fatalf("investigator artifact leaked authority field %s: %s", forbidden, docData)
		}
	}

	rep, rerr := triage.PrepareAgentReplay(context.Background(), res.RunDir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true, Advisory: advisoryFor(c)},
	})
	if rerr != nil {
		t.Fatalf("replay of normalized investigator observation: %v", rerr)
	}
	if rep.ResolutionHash != triage.CanonicalAgentFinalResolutionHash(res.Decision.Resolution) {
		t.Fatal("replay did not reproduce the resolution after investigator quote normalization")
	}
	if rep.AuthorizationCreated || rep.ExecutableActionCreated || rep.HumanDecisionCreated ||
		rep.ModelCalls != 0 || rep.NetworkCalls != 0 || rep.LiveSourceCalls != 0 {
		t.Fatalf("replay of normalized investigator observation created authority: %+v", rep)
	}
}

func TestAgentAutoShadowWithholdsAction(t *testing.T) {
	c := autoCaseWithExactRangeBlocker(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := inv
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	runner, out := newRunner(t, triage.DecisionModeShadow, investigatorClient, reviewerClient, verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeDecided {
		t.Fatalf("shadow outcome = %s", res.Decision.Resolution.Outcome)
	}
	if res.Decision.Resolution.Authorized || res.Decision.Resolution.Authority != triage.ResolutionAuthorityShadow {
		t.Fatalf("shadow resolution = %+v", res.Decision.Resolution)
	}
	if res.Action != nil {
		t.Fatalf("shadow emitted action %+v", res.Action)
	}
	if _, err := osReadFile(filepath.Join(out, triage.ActionsOutboxFileName)); err == nil {
		t.Fatal("shadow wrote actions.jsonl")
	}
}

func TestAgentAutoHumanUncertainty(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := assessment(triage.VerdictInconclusive, triage.HumanActionKeepOpen, false)
	blind.Confidence.MaterialUncertainties = []string{"independent inspection could not exclude a generated path"}
	review := reviewDraft(triage.VerdictInconclusive, triage.AdversarialReviewUncertain, true)
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient, verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired || res.Decision.Resolution.Authorized {
		t.Fatalf("resolution = %+v", res.Decision.Resolution)
	}
	if res.Action != nil {
		t.Fatalf("human-required emitted action %+v", res.Action)
	}
}

func TestAgentAutoContradiction(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	verifier := contradictionVerifier{findingID: autoFindingID, snapshotHash: autoSnapshotID, buildContext: buildContext(c)}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient, verifier)
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired ||
		res.Decision.Resolution.Authorized {
		t.Fatalf("contradiction resolution = %+v", res.Decision.Resolution)
	}
	for _, code := range res.Decision.Resolution.ReasonCodes {
		if code == triage.ReasonConcreteContradiction {
			return
		}
	}
	t.Fatalf("contradiction reason missing: %+v", res.Decision.Resolution.ReasonCodes)
}

func TestAgentAutoInputUnavailable(t *testing.T) {
	c := autoCase(t)
	c.InputUnavailableReason = "the captured advisory record is absent"
	runner, out := newRunner(t, triage.DecisionModeAgentAuto,
		&scriptClient{model: "investigator-model"},
		&scriptClient{model: "reviewer-model"},
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeInputUnavailable ||
		res.Decision.Resolution.Authorized {
		t.Fatalf("resolution = %+v", res.Decision.Resolution)
	}
	if _, err := osReadFile(filepath.Join(out, triage.ActionsOutboxFileName)); err == nil {
		t.Fatal("input-unavailable wrote actions.jsonl")
	}
}

func TestAgentAutoProviderFailure(t *testing.T) {
	c := autoCase(t)
	failing := &scriptClient{model: "investigator-model"}
	runner, out := newRunner(t, triage.DecisionModeAgentAuto, failing,
		&scriptClient{model: "reviewer-model"},
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err == nil {
		t.Fatal("provider failure returned nil error")
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeFailed ||
		res.Decision.Resolution.Authorized {
		t.Fatalf("resolution = %+v", res.Decision.Resolution)
	}
	if matches, _ := filepath.Glob(filepath.Join(res.RunDir, "error-rerun-*.json")); len(matches) == 0 {
		t.Fatalf("partial failure artifact missing in %s", res.RunDir)
	}
	if _, rerr := osReadFile(filepath.Join(out, triage.ActionsOutboxFileName)); rerr == nil {
		t.Fatal("provider failure wrote actions.jsonl")
	}
}

// TestAgentAutoRejectsMissingQuoteBeforeBlind proves the publication evidence
// rule runs at investigator acceptance and consumes the bounded repair turns;
// the blind reviewer is never started for a candidate that cannot publish.
func TestAgentAutoRejectsMissingQuoteBeforeBlind(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	inv.Evidence = []triage.EvidenceRef{{
		ID: "ev-1", Kind: "source_span", Locator: "cmd/app/main.go:1-1",
	}}
	inv.Claims[0].EvidenceRefs = []string{"ev-1"}
	invalid := mustJSON(t, inv)
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		contentMessage(invalid), contentMessage(invalid), contentMessage(invalid), contentMessage(invalid),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model"}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "requires a verbatim quote") {
		t.Fatalf("missing quote error = %v, want the shared evidence rule", err)
	}
	if reviewerClient.calls != 0 {
		t.Fatalf("blind reviewer was started for an unpublishable candidate: %d calls", reviewerClient.calls)
	}
	if res.Investigator == nil || res.Investigator.Run.SessionID == "" {
		t.Fatal("investigator transcript was discarded on evidence rejection")
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeFailed || res.Decision.Resolution.Authorized {
		t.Fatalf("missing quote resolution = %+v", res.Decision.Resolution)
	}
}

// admissionAliasAssessment is the sanitized deepseek3 shape: a structurally
// valid assessment whose advisory citation uses an undeclared alias. The
// role quote/locator rule accepts it; only the finding fact gate rejects it.
func admissionAliasAssessment(alias string) triage.AgentAssessment {
	a := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	a.Evidence = []triage.EvidenceRef{{ID: "ev-1", Kind: "advisory", Locator: alias}}
	return a
}

// singletonAssessmentJSON renders the sanitized Headscale wire shape: one
// allowlisted prose field is a single string instead of a one-item array.
func singletonAssessmentJSON(t *testing.T, a triage.AgentAssessment, parent, field, text string) string {
	t.Helper()
	data := mustJSON(t, a)
	var root map[string]any
	if err := json.Unmarshal([]byte(data), &root); err != nil {
		t.Fatal(err)
	}
	object, _ := root[parent].(map[string]any)
	if object == nil {
		object = map[string]any{}
		root[parent] = object
	}
	object[field] = text
	raw, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestAgentAutoSingletonProseUsesZeroRepairExchanges proves the versioned
// representation policy accepts the observed Headscale wire shape in both
// roles without an extra model turn, records the accepted conversion, and
// replays the effective assessment and seal.
func TestAgentAutoSingletonProseUsesZeroRepairExchanges(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	invRaw := singletonAssessmentJSON(t, inv, "negative_argument", "alternative_configuration_paths",
		"one configuration switch, with a comma\nand a second line")
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blindRaw := singletonAssessmentJSON(t, blind, "confidence", "material_uncertainties",
		"one unresolved uncertainty, not split")
	invRaw = "```json\n" + invRaw + "\n```"
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)

	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(invRaw),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(blindRaw),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if investigatorClient.calls != 2 || reviewerClient.calls != 4 {
		t.Fatalf("calls = investigator %d reviewer %d, want zero extra exchanges", investigatorClient.calls, reviewerClient.calls)
	}
	if res.Investigator.AssessmentIngressPolicy != triage.AssessmentIngressPolicyVersion ||
		res.Blind.AssessmentIngressPolicy != triage.AssessmentIngressPolicyVersion {
		t.Fatalf("policy pins = %q / %q", res.Investigator.AssessmentIngressPolicy, res.Blind.AssessmentIngressPolicy)
	}
	wantInv := "WRAP_SINGLETON_STRING /negative_argument/alternative_configuration_paths"
	wantBlind := "WRAP_SINGLETON_STRING /confidence/material_uncertainties"
	if !slices.Equal(res.Investigator.AssessmentDerivation, []string{"UNWRAP_MARKDOWN_FENCE", wantInv}) {
		t.Fatalf("investigator derivation = %v", res.Investigator.AssessmentDerivation)
	}
	if !slices.Contains(res.Blind.AssessmentDerivation, wantBlind) {
		t.Fatalf("blind derivation = %v", res.Blind.AssessmentDerivation)
	}
	if got := res.Investigator.Assessment.NegativeArgument.AlternativeConfigurationPaths; len(got) != 1 ||
		got[0] != "one configuration switch, with a comma\nand a second line" {
		t.Fatalf("investigator wrapped value = %#v", got)
	}
	if got := res.Blind.Assessment.Confidence.MaterialUncertainties; len(got) != 1 ||
		got[0] != "one unresolved uncertainty, not split" {
		t.Fatalf("blind wrapped value = %#v", got)
	}
	if res.Investigator.Run.FinalContent != invRaw ||
		!strings.Contains(res.Blind.Session.FinalContent, `"material_uncertainties":"one unresolved uncertainty`) {
		t.Fatal("raw model bytes were not retained byte-for-byte")
	}
	sealedData, err := osReadFile(filepath.Join(res.RunDir, triage.AgentBlindAssessmentFileName))
	if err != nil {
		t.Fatal(err)
	}
	var sealed triage.AgentSealedBlindDocument
	if err := json.Unmarshal(sealedData, &sealed); err != nil {
		t.Fatal(err)
	}
	if sealed.AssessmentIngressPolicy != triage.AssessmentIngressPolicyVersion ||
		!slices.Contains(sealed.AssessmentDerivation, wantBlind) {
		t.Fatalf("sealed policy/derivation = %q / %v", sealed.AssessmentIngressPolicy, sealed.AssessmentDerivation)
	}
	rep, err := triage.PrepareAgentReplay(context.Background(), res.RunDir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true, Advisory: advisoryFor(c)},
	})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if rep.ResolutionHash != triage.CanonicalAgentFinalResolutionHash(res.Decision.Resolution) ||
		rep.AuthorizationCreated || rep.ExecutableActionCreated {
		t.Fatalf("replay did not reproduce the policy-derived decision: %+v", rep)
	}
	for _, name := range []string{
		triage.AgentInvestigatorFileName,
	} {
		data, err := osReadFile(filepath.Join(res.RunDir, name))
		if err != nil {
			t.Fatal(err)
		}
		var doc triage.AgentRoleAssessmentDocument
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.AssessmentIngressPolicy != triage.AssessmentIngressPolicyVersion ||
			!slices.Contains(doc.AssessmentDerivation, wantInv) {
			t.Fatalf("%s policy/derivation = %q / %v", name, doc.AssessmentIngressPolicy, doc.AssessmentDerivation)
		}
	}
}

// TestAgentAutoInvestigatorAdmissionRepairsFactGateBeforeBlind: the
// investigator's undeclared advisory citation is rejected inside the bounded
// repair phase, the repair report names the declared advisory ids and no
// extra tool or reviewer exchange is spent before a valid answer arrives.
func TestAgentAutoInvestigatorAdmissionRepairsFactGateBeforeBlind(t *testing.T) {
	c := autoCase(t)
	invalid := admissionAliasAssessment("GHSA-alias-not-declared")
	valid := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)

	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"),
		contentMessage(mustJSON(t, invalid)),
		contentMessage(mustJSON(t, valid)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run after in-session admission repair: %v", err)
	}
	if investigatorClient.calls != 3 {
		t.Fatalf("investigator calls = %d, want tool + invalid + one repair", investigatorClient.calls)
	}
	if reviewerClient.calls != 4 {
		t.Fatalf("reviewer calls = %d, want the fixed four calls", reviewerClient.calls)
	}
	if res.Investigator == nil || res.Investigator.Run.ToolCalls != 1 {
		t.Fatalf("investigator tool calls = %+v, want exactly one exploration call", res.Investigator)
	}
	if res.InvestigatorFact == nil || res.InvestigatorFact.Status == triage.ValidationFailed {
		t.Fatalf("investigator fact validation was not handed off: %+v", res.InvestigatorFact)
	}
	repair := investigatorClient.requests[2][len(investigatorClient.requests[2])-1].Content
	for _, want := range []string{
		"[ADMISSION DIAGNOSTICS]",
		`"issue_code":"advisory.citation"`,
		`"declared_advisory_ids":["CVE-2026-0401"]`,
		`"citation_ids":["ev-1"]`,
		"declared by the finding",
	} {
		if !strings.Contains(repair, want) {
			t.Fatalf("investigator repair missing %q:\n%s", want, repair)
		}
	}
	if strings.Contains(repair, "GHSA-alias-not-declared") {
		t.Fatalf("repair echoed the rejected advisory alias:\n%s", repair)
	}
	rawRetained := false
	for _, msg := range res.Investigator.Run.Messages {
		if strings.Contains(msg.Content, "GHSA-alias-not-declared") {
			rawRetained = true
		}
	}
	if !rawRetained {
		t.Fatal("raw rejected investigator response was not retained in the transcript")
	}
}

// TestAgentAutoBlindAdmissionRepairsFactGateBeforeSeal: the same fact-gate
// rejection is consumed by the blind role's bounded repair phase, and the
// sealed assessment is the corrected one; nothing is archived from the
// rejected response.
func TestAgentAutoBlindAdmissionRepairsFactGateBeforeSeal(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	invalid := admissionAliasAssessment("GHSA-alias-not-declared")
	valid := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)

	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"),
		contentMessage(mustJSON(t, invalid)),
		contentMessage(mustJSON(t, valid)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run after blind admission repair: %v", err)
	}
	if reviewerClient.calls != 5 {
		t.Fatalf("reviewer calls = %d, want blind tool + invalid + repair + challenge tool + review", reviewerClient.calls)
	}
	if res.Blind == nil || res.Blind.Session.ToolCalls != 1 {
		t.Fatalf("blind result = %+v, want one blind exploration call", res.Blind)
	}
	if res.BlindFact == nil || res.BlindFact.Status == triage.ValidationFailed {
		t.Fatalf("sealed blind fact validation was not handed off: %+v", res.BlindFact)
	}
	if len(res.Blind.Assessment.Evidence) != 1 || res.Blind.Assessment.Evidence[0].Kind != "observation" ||
		res.Blind.Assessment.Evidence[0].Locator != "obs:obs-0001" {
		t.Fatalf("sealed blind assessment = %+v, want the corrected observation citation", res.Blind.Assessment.Evidence)
	}
	repair := reviewerClient.requests[2][len(reviewerClient.requests[2])-1].Content
	for _, want := range []string{
		"[ADMISSION DIAGNOSTICS]",
		`"role":"blind reviewer"`,
		`"issue_code":"advisory.citation"`,
		`"declared_advisory_ids":["CVE-2026-0401"]`,
	} {
		if !strings.Contains(repair, want) {
			t.Fatalf("blind repair missing %q:\n%s", want, repair)
		}
	}
	if strings.Contains(repair, "GHSA-alias-not-declared") {
		t.Fatalf("blind repair echoed the rejected advisory alias:\n%s", repair)
	}
	if !strings.Contains(res.Blind.Session.FinalContent, `"kind":"observation"`) {
		t.Fatalf("sealed final content is not the corrected assessment: %s", res.Blind.Session.FinalContent)
	}
	sealedData, err := osReadFile(filepath.Join(res.RunDir, triage.AgentBlindAssessmentFileName))
	if err != nil {
		t.Fatalf("sealed blind artifact: %v", err)
	}
	if strings.Contains(string(sealedData), "GHSA-alias-not-declared") {
		t.Fatalf("sealed blind artifact contains the rejected alias: %s", sealedData)
	}
}

// TestAgentAutoInvestigatorAdmissionFailureSpendsNoReviewerBudget: a model
// that never repairs its decision-relevant factual citation exhausts the
// bounded repair and finalization turns; the run fails before the blind
// reviewer starts and no seal, review or outbox entry is created.
func TestAgentAutoInvestigatorAdmissionFailureSpendsNoReviewerBudget(t *testing.T) {
	c := autoCase(t)
	responses := []llm.ChatMessage{toolCall("i-1", "read_file")}
	for _, alias := range []string{"GHSA-bad-1", "GHSA-bad-2", "GHSA-bad-3", "GHSA-bad-4"} {
		responses = append(responses, contentMessage(mustJSON(t, admissionAliasAssessment(alias))))
	}
	investigatorClient := &scriptClient{model: "investigator-model", reps: responses}
	reviewerClient := &scriptClient{model: "reviewer-model"}
	runner, out := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err == nil {
		t.Fatal("non-converging investigator admission was accepted")
	}
	if investigatorClient.calls != 5 {
		t.Fatalf("investigator calls = %d, want tool + initial + two repairs + finalization", investigatorClient.calls)
	}
	if reviewerClient.calls != 0 {
		t.Fatalf("reviewer calls = %d, want 0 before investigator admission", reviewerClient.calls)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeFailed || res.Decision.Resolution.Authorized {
		t.Fatalf("terminal resolution = %+v", res.Decision.Resolution)
	}
	if res.Investigator == nil || res.Investigator.Run.ToolCalls != 1 {
		t.Fatalf("terminal investigator run = %+v, want one exploration tool call", res.Investigator)
	}
	if res.Blind != nil || res.BlindArchive != nil {
		t.Fatal("terminal investigator failure retained a blind seal")
	}
	rawRetained := false
	for _, msg := range res.Investigator.Run.Messages {
		if strings.Contains(msg.Content, "GHSA-bad-1") {
			rawRetained = true
		}
	}
	if !rawRetained {
		t.Fatal("terminal investigator failure lost the raw rejected bytes")
	}
	for _, name := range []string{triage.AgentBlindAssessmentFileName, triage.AgentReviewFileName, triage.AgentRevealFileName} {
		if _, statErr := os.Stat(filepath.Join(res.RunDir, name)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("terminal investigator failure wrote %s", name)
		}
	}
	if _, statErr := osReadFile(filepath.Join(out, triage.ActionsOutboxFileName)); statErr == nil {
		t.Fatal("terminal investigator failure wrote actions.jsonl")
	}
}

// TestAgentAutoBlindAdmissionFailureFailsClosedBeforeSeal: repeated invalid
// blind citations consume exactly the bounded repair/finalization turns; the
// raw rejects stay in the diagnostic transcript and no seal, reveal or outbox
// entry appears.
func TestAgentAutoBlindAdmissionFailureFailsClosedBeforeSeal(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	responses := []llm.ChatMessage{toolCall("b-1", "read_file")}
	for _, alias := range []string{"GHSA-bad-1", "GHSA-bad-2", "GHSA-bad-3", "GHSA-bad-4"} {
		responses = append(responses, contentMessage(mustJSON(t, admissionAliasAssessment(alias))))
	}
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: responses}
	runner, out := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err == nil {
		t.Fatal("non-converging blind admission was sealed")
	}
	if reviewerClient.calls != 5 {
		t.Fatalf("reviewer calls = %d, want blind tool + initial + two repairs + finalization", reviewerClient.calls)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeFailed || res.Decision.Resolution.Authorized {
		t.Fatalf("terminal resolution = %+v", res.Decision.Resolution)
	}
	if res.BlindArchive != nil {
		t.Fatal("failed blind admission produced a sealed archive")
	}
	if res.Blind == nil || res.Blind.Session.ToolCalls != 1 {
		t.Fatalf("terminal blind run = %+v, want one exploration tool call", res.Blind)
	}
	for _, name := range []string{triage.AgentBlindAssessmentFileName, triage.AgentReviewFileName, triage.AgentRevealFileName} {
		if _, statErr := os.Stat(filepath.Join(res.RunDir, name)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("terminal blind failure wrote %s", name)
		}
	}
	if _, statErr := osReadFile(filepath.Join(out, triage.ActionsOutboxFileName)); statErr == nil {
		t.Fatal("terminal blind failure wrote actions.jsonl")
	}
	failureData, ferr := osReadFile(filepath.Join(res.RunDir, triage.AgentBlindFailedFileName))
	if ferr != nil {
		t.Fatalf("blind failure diagnostic: %v", ferr)
	}
	for _, alias := range []string{"GHSA-bad-1", "GHSA-bad-4"} {
		if !strings.Contains(string(failureData), alias) {
			t.Fatalf("blind failure diagnostic lost raw rejected bytes %q", alias)
		}
	}
	if _, ok := os.Stat(filepath.Join(res.RunDir, triage.AgentBlindReviewerObsFileName)); ok != nil {
		t.Fatalf("failed blind observation archive: %v", ok)
	}
}

// TestAgentAutoBlindAuthorityInjectionFailsClosed: a blind response that
// declares a code-owned authority field is a terminal protocol failure before
// sealing, even when a later scripted response is valid.
func TestAgentAutoBlindAuthorityInjectionFailsClosed(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	injected := `{"authority":"GRANTED",` + mustJSON(t, blind)[1:]
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		contentMessage(injected),
		contentMessage(mustJSON(t, blind)),
	}}
	runner, out := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err == nil {
		t.Fatal("blind authority injection was sealed")
	}
	if reviewerClient.calls != 1 {
		t.Fatalf("reviewer calls = %d, want exactly one terminal attempt", reviewerClient.calls)
	}
	if res.ErrorClass != triage.ErrClassProtocol {
		t.Fatalf("error class = %q, want protocol", res.ErrorClass)
	}
	if res.BlindArchive != nil {
		t.Fatal("authority injection produced a sealed archive")
	}
	for _, name := range []string{triage.AgentBlindAssessmentFileName, triage.AgentReviewFileName, triage.AgentRevealFileName} {
		if _, statErr := os.Stat(filepath.Join(res.RunDir, name)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("terminal authority injection wrote %s", name)
		}
	}
	if _, statErr := osReadFile(filepath.Join(out, triage.ActionsOutboxFileName)); statErr == nil {
		t.Fatal("terminal authority injection wrote actions.jsonl")
	}
}

// TestAgentAutoChallengeContradiction proves challenge evidence is verified
// after the challenge without reusing investigator citations: the frozen
// proposition is evaluated against independently owned challenge witnesses.
// A concrete opposite fact blocks CLOSE even though the review prose says
// ACCEPT.
func TestAgentAutoChallengeContradiction(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	inv.Evidence[0].Locator = "obs:inv-obs-1"
	inv.ClaimCheckAssertions = []triage.ClaimCheckAssertion{{
		ID: "cc-1", ClaimID: "c1", Predicate: string(claimshape.ShapeSubjectAbsent),
		Subject:  triage.ClaimCheckSubject{Kind: "symbol", Name: "dep/pkg.Victim", Package: "dep/pkg", Symbol: "Victim"},
		Expected: triage.ClaimCheckHolds, Scope: "captured build", EvidenceRefs: []string{"ev-1"},
	}}
	if err := triage.ValidateAgentAssessment(inv); err != nil {
		t.Fatalf("investigator fixture invalid: %v", err)
	}
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, false)
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)
	attempts := review["disconfirmation_attempts"].([]map[string]any)
	attempts[0]["evidence_refs"] = []string{"obs:challenge-obs-1"}
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	presence := `{"tool":"verify_code_absence","fact":"subject present","scope":"closure","completeness":"COMPLETE","tool_status":"OK","data":{"expected_subjects":[{"package":"dep/pkg","symbol":"Victim"}],"checked_subjects":[{"package":"dep/pkg","symbol":"Victim"}],"present_subjects":[{"package":"dep/pkg","symbol":"Victim"}],"coverage_rule":"closed","coverage_rule_version":"4","snapshot_hash":"auto-snapshot","build_context_hash":"bc-1","import_closure":{"complete":true,"hash":"closure-2","scope_hash":"scope-2"}},"scope_details":{"snapshot_hash":"auto-snapshot","build_context":{"goos":"linux"}}}`
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient, verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	runner.Tools = func(_ context.Context, req agentauto.ToolRequest) (triage.ToolExecutor, func(), error) {
		switch req.Phase {
		case triage.SessionPhaseInvestigation:
			return fakeTool{id: "inv-obs-1"}, func() {}, nil
		case triage.SessionPhaseBlindReview:
			return fakeTool{id: "blind-obs-1"}, func() {}, nil
		default:
			return fakeTool{id: "challenge-obs-1", tool: "verify_code_absence", payload: presence}, func() {}, nil
		}
	}
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired || res.Decision.Resolution.Authorized {
		t.Fatalf("challenge contradiction resolution = %+v", res.Decision.Resolution)
	}
	found := false
	for _, code := range res.Decision.Resolution.ReasonCodes {
		if code == triage.ReasonConcreteContradiction {
			found = true
		}
	}
	if !found {
		t.Fatalf("challenge contradiction reason missing: %+v", res.Decision.Resolution.ReasonCodes)
	}
	if len(res.Verification.Contradictions) == 0 {
		t.Fatalf("challenge contradiction was not preserved in the final verification report: %+v", res.Verification)
	}
	rep, rerr := triage.PrepareAgentReplay(context.Background(), res.RunDir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true, Advisory: advisoryFor(c)},
	})
	if rerr != nil {
		t.Fatalf("replay of challenge aggregation: %v", rerr)
	}
	if rep.ResolutionHash != triage.CanonicalAgentFinalResolutionHash(res.Decision.Resolution) {
		t.Fatal("replay did not reproduce the challenge-aggregated resolution")
	}
	manifest, merr := triage.ReadAgentManifest(res.RunDir)
	if merr != nil {
		t.Fatalf("manifest: %v", merr)
	}
	if manifest.PreliminaryVerification == nil || manifest.PreliminaryVerificationReportHash == "" {
		t.Fatal("preliminary verification artifact was not preserved")
	}
	if manifest.PreliminaryVerificationReportHash == manifest.VerificationReportHash {
		t.Fatal("challenge aggregation did not produce a distinct final verification identity")
	}
	revealData, rerr2 := os.ReadFile(filepath.Join(res.RunDir, triage.AgentRevealFileName))
	if rerr2 != nil {
		t.Fatalf("reveal packet: %v", rerr2)
	}
	var reveal triage.AgentRevealPacket
	if err := json.Unmarshal(revealData, &reveal); err != nil {
		t.Fatalf("reveal packet: %v", err)
	}
	if reveal.VerificationReportHash != manifest.PreliminaryVerificationReportHash {
		t.Fatal("reveal packet is not bound to the preliminary verification report")
	}
}

// TestAgentAutoBlindToolFactoryFailure covers the nil BlindResult path: a
// blind tool-factory error must fail closed without panicking while
// dereferencing a missing sealed result.
func TestAgentAutoBlindToolFactoryFailure(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, false)
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		contentMessage(mustJSON(t, inv)),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, &scriptClient{model: "reviewer-model"}, verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	runner.Tools = func(_ context.Context, req agentauto.ToolRequest) (triage.ToolExecutor, func(), error) {
		if req.Phase == triage.SessionPhaseBlindReview {
			return nil, nil, errors.New("blind evidence session unavailable")
		}
		return fakeTool{id: "obs-0001"}, func() {}, nil
	}
	res, err := runner.Run(context.Background(), c)
	if err == nil {
		t.Fatal("blind tool-factory failure returned nil error")
	}
	if res.Blind != nil {
		t.Fatalf("failed blind phase retained a BlindResult: %+v", res.Blind)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeFailed || res.Decision.Resolution.Authorized {
		t.Fatalf("resolution = %+v", res.Decision.Resolution)
	}
}

// TestAgentAutoBlindFailureWritesDiagnostic proves a blind review that never
// seals leaves a non-authoritative diagnostic with the exact final content,
// transcript, observations and error, while no sealed blind assessment or
// accepted review is published.
func TestAgentAutoBlindFailureWritesDiagnostic(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	const badFinal = "not an assessment"
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"),
		contentMessage(badFinal),
		contentMessage(badFinal),
		contentMessage(badFinal),
		contentMessage(badFinal),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient, verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err == nil {
		t.Fatal("blind failure returned nil error")
	}
	if !strings.Contains(err.Error(), "blind review") {
		t.Fatalf("blind failure error = %v", err)
	}
	data, rerr := os.ReadFile(filepath.Join(res.RunDir, triage.AgentBlindFailedFileName))
	if rerr != nil {
		t.Fatalf("failed blind diagnostic missing: %v", rerr)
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
	if jerr := json.Unmarshal(data, &doc); jerr != nil {
		t.Fatalf("failed blind diagnostic: %v", jerr)
	}
	if doc.SchemaVersion != "agent-blind-failure.v1" || !doc.Diagnostic || doc.Authority != "NONE" {
		t.Fatalf("diagnostic is not non-authoritative: %+v", doc)
	}
	if doc.Session.FinalContent != badFinal || len(doc.Session.Messages) == 0 {
		t.Fatalf("diagnostic lost the exact final content/transcript: %+v", doc.Session)
	}
	if doc.Session.Provenance.RequestedModel != "reviewer-model" || doc.Error == "" || doc.ErrorClass == "" {
		t.Fatalf("diagnostic lost model provenance or error: provenance=%+v error=%q class=%q",
			doc.Session.Provenance, doc.Error, doc.ErrorClass)
	}
	if _, serr := os.Stat(filepath.Join(res.RunDir, doc.Observations.Path)); serr != nil {
		t.Fatalf("diagnostic observation archive missing: %v", serr)
	}
	for _, name := range []string{triage.AgentBlindAssessmentFileName, triage.AgentReviewFileName} {
		if _, serr := os.Stat(filepath.Join(res.RunDir, name)); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("failed blind phase published %s: %v", name, serr)
		}
	}
	manifest, merr := triage.ReadAgentManifest(res.RunDir)
	if merr != nil {
		t.Fatalf("terminal manifest: %v", merr)
	}
	if manifest.Blind != nil || manifest.Review != nil {
		t.Fatalf("failed blind result entered the manifest as authority: blind=%v review=%v", manifest.Blind, manifest.Review)
	}
	for _, ref := range manifest.Artifacts {
		if ref.Path == triage.AgentBlindFailedFileName {
			t.Fatal("diagnostic artifact was published as a manifest artifact")
		}
	}
}

// TestAgentAutoChallengeFailureRetainsCompletedEvidence proves a later
// challenge failure still leaves the completed investigator, blind and
// verification material inspectable while the package remains terminal.
func TestAgentAutoChallengeFailureRetainsCompletedEvidence(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := inv
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage("not a JSON review"),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient, verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err == nil {
		t.Fatal("challenge failure returned nil error")
	}
	if res.Investigator == nil || res.Blind == nil || res.BlindArchive == nil || res.Verification == nil {
		t.Fatalf("completed evidence lost: investigator=%v blind=%v archive=%v verification=%v",
			res.Investigator != nil, res.Blind != nil, res.BlindArchive != nil, res.Verification != nil)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeFailed {
		t.Fatalf("resolution = %+v", res.Decision.Resolution)
	}
	for _, name := range []string{
		triage.AgentInvestigatorFileName,
		triage.AgentBlindAssessmentFileName,
		triage.AgentVerificationFileName,
		triage.AgentPreliminaryVerificationFileName,
		triage.AgentTranscriptsFileName,
		triage.AgentInvestigatorObsFileName,
		triage.AgentBlindReviewerObsFileName,
	} {
		if _, serr := os.Stat(filepath.Join(res.RunDir, name)); serr != nil {
			t.Fatalf("completed artifact %s missing: %v", name, serr)
		}
	}
	var transcripts triage.AgentTranscriptsDocument
	transcriptData, terr := os.ReadFile(filepath.Join(res.RunDir, triage.AgentTranscriptsFileName))
	if terr != nil {
		t.Fatalf("agent transcripts: %v", terr)
	}
	if err := json.Unmarshal(transcriptData, &transcripts); err != nil {
		t.Fatalf("agent transcripts: %v", err)
	}
	if len(transcripts.Sessions) < 2 {
		t.Fatalf("completed investigator/blind transcripts missing: %+v", transcripts.Sessions)
	}
	var archive triage.ObservationArchive
	archiveData, aerr := os.ReadFile(filepath.Join(res.RunDir, triage.AgentInvestigatorObsFileName))
	if aerr != nil {
		t.Fatalf("investigator observation archive: %v", aerr)
	}
	if err := json.Unmarshal(archiveData, &archive); err != nil {
		t.Fatalf("investigator observation archive: %v", err)
	}
	if len(archive.Observations) == 0 {
		t.Fatal("investigator observation archive lost its recorded evidence")
	}
}

func TestAgentAutoClosureCap(t *testing.T) {
	c := autoCaseWithExactRangeBlocker(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := inv
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)
	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient, verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	runner.ClosureCap = triage.NewClosureCap(0)
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeDecided {
		t.Fatalf("cap relabelled outcome = %s", res.Decision.Resolution.Outcome)
	}
	if res.Decision.Resolution.Authorized || res.Action != nil {
		t.Fatalf("cap did not withhold: resolution=%+v action=%+v", res.Decision.Resolution, res.Action)
	}
	found := false
	for _, code := range res.Decision.Resolution.ReasonCodes {
		if code == triage.ReasonClosureCapReached {
			found = true
		}
	}
	if !found {
		t.Fatalf("closure cap reason missing: %+v", res.Decision.Resolution.ReasonCodes)
	}
}

// TestAgentAutoFailedChallengeRetainsCorrection proves a semantic challenge
// rejection is retained as a diagnostic transcript (including the bounded
// correction turn) and never published as an accepted review.
func TestAgentAutoFailedChallengeRetainsCorrection(t *testing.T) {
	c := autoCase(t)
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	rejected := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)

	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"),
		contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		contentMessage(mustJSON(t, rejected)),
		contentMessage(mustJSON(t, rejected)),
	}}
	runner, _ := newRunner(t, triage.DecisionModeAgentAuto, investigatorClient, reviewerClient,
		verify.AssessmentVerifier{Advisory: advisoryFor(c)})
	res, err := runner.Run(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "witness repair") {
		t.Fatalf("failed challenge error = %v, want the retained repair rejection", err)
	}
	if res.Challenge == nil || res.Challenge.Session.SessionID == "" {
		t.Fatalf("failed challenge evidence was discarded: %+v", res.Challenge)
	}
	if res.Challenge.Validate() == nil {
		t.Fatal("failed challenge validates as accepted")
	}
	if _, serr := os.Stat(filepath.Join(res.RunDir, triage.AgentReviewFileName)); !os.IsNotExist(serr) {
		t.Fatalf("failed challenge wrote an accepted review artifact: %v", serr)
	}
	data, rerr := osReadFile(filepath.Join(res.RunDir, triage.AgentChallengeFailedFileName))
	if rerr != nil {
		t.Fatalf("failed challenge transcript missing: %v", rerr)
	}
	var doc struct {
		SchemaVersion string                  `json:"schema_version"`
		Session       triage.AgentTranscript  `json:"session"`
		Observations  triage.AgentArtifactRef `json:"observations"`
	}
	if uerr := json.Unmarshal(data, &doc); uerr != nil {
		t.Fatalf("failed challenge transcript: %v", uerr)
	}
	if doc.SchemaVersion != "agent-challenge-failure.v1" {
		t.Fatalf("failed challenge schema = %q", doc.SchemaVersion)
	}
	if doc.Session.SessionID != res.Challenge.SessionID {
		t.Fatalf("failed challenge transcript session = %q, want %q", doc.Session.SessionID, res.Challenge.SessionID)
	}
	session := doc.Session
	foundCorrection := false
	for _, msg := range session.Messages {
		if msg.Role == "user" && strings.Contains(msg.Content, "Repair exactly once: the previous adversarial-review.v1 was rejected") {
			foundCorrection = true
			break
		}
	}
	if !foundCorrection {
		t.Fatal("failed challenge transcript lost the bounded correction message")
	}
	if session.Provenance.Attempts != 2 || len(session.Provenance.Exchanges) != 2 {
		t.Fatalf("failed challenge provenance lost an attempt: %+v", session.Provenance)
	}
	if _, serr := os.Stat(filepath.Join(res.RunDir, triage.AgentChallengeRevObsFileName)); serr != nil {
		t.Fatalf("failed challenge observation archive missing: %v", serr)
	}
}

func osReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func advisoryFor(c agentauto.PinnedCase) claimshape.AdvisoryFacts {
	return claimshape.AdvisoryFacts{}
}

func buildContext(c agentauto.PinnedCase) string {
	data, _ := json.Marshal(c.BuildTarget)
	return string(data)
}

// contradictionVerifier returns a valid report with an ownerless concrete
// contradiction, the runtime shape the resolution gate must treat as human
// review rather than a safe answer.
type contradictionVerifier struct {
	findingID, snapshotHash, buildContext string
}

func (v contradictionVerifier) VerifyClaims(_ context.Context, req triage.ClaimVerificationRequest) (triage.VerificationReport, error) {
	return triage.NewVerificationReport(req.FindingID, req.SnapshotHash, req.BuildContext, nil,
		[]triage.VerificationContradiction{{
			ID: "contradiction-1", Summary: "a captured observation contradicts the negative",
			EvidenceRefs: []string{"obs:challenge-1"},
		}}), nil
}

// acquisitionFakeTool advertises the bounded acquisition surface used by the
// v7 regression. Only module_usage needs a real payload; agent sessions keep
// using read_file.
type acquisitionFakeTool struct {
	id string
}

func (f acquisitionFakeTool) Definitions() []llm.ToolDefinition {
	return []llm.ToolDefinition{
		{Type: "function", Function: llm.FunctionSpec{Name: "read_file"}},
		{Type: "function", Function: llm.FunctionSpec{Name: "module_usage"}},
	}
}

func (f acquisitionFakeTool) Call(_ context.Context, name string, _ json.RawMessage) triage.ToolObservation {
	if name == "module_usage" {
		payload := `{"tool":"module_usage","tool_status":"OK","completeness":"PARTIAL","data":{"call_sites":[{"package":"example.org/product","function":"serve","file":"/tmp/product.go","line":10,"callee":"github.com/quic-go/quic-go/http3.Server.ServeListener","module_owner":"github.com/quic-go/quic-go"}],"count":1},"evidence_refs":["sha256:acquisition-module-use"]}`
		sum := sha256.Sum256([]byte(payload))
		return triage.ToolObservation{
			ID: f.id, Tool: "module_usage", Status: triage.ToolStatusOK,
			Coverage: "PARTIAL", Data: json.RawMessage(payload), DataSHA256: hex.EncodeToString(sum[:]),
		}
	}
	payload := `{"content":"package main\nfunc main() {}\n"}`
	sum := sha256.Sum256([]byte(payload))
	return triage.ToolObservation{
		ID: f.id, Tool: "read_file", Status: triage.ToolStatusOK,
		Coverage: "COMPLETE", Data: json.RawMessage(payload), DataSHA256: hex.EncodeToString(sum[:]),
	}
}

type invalidDecisiveVerifier struct{}

func (invalidDecisiveVerifier) VerifyClaims(_ context.Context, req triage.ClaimVerificationRequest) (triage.VerificationReport, error) {
	var checks []triage.ClaimCheckResult
	for _, assertion := range req.Investigator.Assessment.ClaimCheckAssertions {
		checks = append(checks, triage.ClaimCheckResult{
			Owner: triage.VerificationOwner{
				Role:           triage.VerificationRoleInvestigator,
				AssessmentHash: triage.CanonicalAgentAssessmentHash(req.Investigator.Assessment),
				SessionID:      req.Investigator.SessionID,
			},
			Assertion: assertion,
			Status:    triage.ClaimCheckInvalid,
			Reason:    "the decisive assertion could not be evaluated",
		})
	}
	return triage.NewVerificationReport(req.FindingID, req.SnapshotHash, req.BuildContext, checks, nil), nil
}

// TestAgentAutoAnsweredHeadlineSurvivesInputUnavailable reproduces the live
// v7 Caddy composition bug: acquisition establishes ANSWERED/EXPLOITABLE/
// INFERRED, while the deterministic qualification returns INPUT_UNAVAILABLE
// on a decisive INVALID check. The answered headline must publish through the
// normal writer without dispatch authority.
func TestAgentAutoAnsweredHeadlineSurvivesInputUnavailable(t *testing.T) {
	c := autoCase(t)
	advisory := `{"id":"CVE-2026-0401","affected":[{"package":{"name":"github.com/quic-go/quic-go","ecosystem":"Go"}}]}`
	digest := triage.ContentHash(advisory)
	c.Stage0.Advisory.SHA256, c.Stage0.Advisory.Size = digest, int64(len(advisory))
	c.Stage0.Investigation.Records = []triage.CapturedRecord{{RecordID: "CVE-2026-0401", SHA256: digest, Size: int64(len(advisory)), Raw: []byte(advisory)}}
	c.Stage0.Investigation.Requirements = []triage.PrerequisiteRequirement{{
		Kind: triage.PrerequisiteRequirementServerRole, Package: "github.com/quic-go/quic-go", AffectedEntry: "affected[0]",
		EntrySubjects: []string{"github.com/quic-go/quic-go/http3.Server.ServeListener"},
		Descriptor:    &triage.ReviewedRequirementDescriptor{Source: "fixture", Locator: "server entrypoint grounding"},
	}}
	c.Stage0.Dependency = &triage.DependencyApplicability{
		SchemaVersion: triage.DependencyApplicabilitySchemaVersion,
		ModulePath:    "github.com/quic-go/quic-go", ObservedVersion: "v0.50.0",
		VersionBasis: triage.DependencyBasisDeclaredRequirement,
		Result:       triage.DependencyRangeInRange,
	}
	inv := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	inv.ClaimCheckAssertions = []triage.ClaimCheckAssertion{{
		ID: "a1", ClaimID: "c1", Predicate: "source.symbol_present",
		Subject:  triage.ClaimCheckSubject{Kind: "symbol", Name: "example.org/ghostpkg.Parse"},
		Expected: triage.ClaimCheckHolds, Scope: "product", EvidenceRefs: []string{"ev-1"},
	}}
	blind := assessment(triage.VerdictNotExploitable, triage.HumanActionClose, true)
	review := reviewDraft(triage.VerdictNotExploitable, triage.AdversarialReviewAccept, false)

	investigatorClient := &scriptClient{model: "investigator-model", reps: []llm.ChatMessage{
		toolCall("i-1", "read_file"), contentMessage(mustJSON(t, inv)),
	}}
	reviewerClient := &scriptClient{model: "reviewer-model", reps: []llm.ChatMessage{
		toolCall("b-1", "read_file"), contentMessage(mustJSON(t, blind)),
		toolCall("c-1", "read_file"), contentMessage(mustJSON(t, review)),
	}}
	out := t.TempDir()
	runner := agentauto.Runner{
		Mode: triage.DecisionModeAgentAuto,
		Reviewer: triage.ReviewerConfig{
			InvestigatorModel: "investigator-model", InvestigatorFamily: "family-a",
			ReviewerModel: "reviewer-model", ReviewerFamily: "family-b",
		},
		Budget:             triage.NewFindingBudget(),
		InvestigatorClient: investigatorClient,
		ReviewerClient:     reviewerClient,
		Tools: func(context.Context, agentauto.ToolRequest) (triage.ToolExecutor, func(), error) {
			return acquisitionFakeTool{id: "obs-0001"}, func() {}, nil
		},
		Verifier: invalidDecisiveVerifier{},
		Writer:   triage.ArtifactWriter{},
		OutDir:   out,
		Limits:   triage.AgentLimits{MaxSteps: 4, MaxToolCalls: 8, MaxSourceBytes: 1 << 20},
	}
	res, err := runner.Run(context.Background(), c)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Decision.Triage == nil || res.Decision.Triage.Status != triage.TriageStatusAnswered ||
		res.Decision.Triage.Exploitability != triage.ExploitabilityExploitable ||
		res.Decision.Triage.EvidenceClass != triage.TriageEvidenceInferred {
		t.Fatalf("answered headline was lost: %+v", res.Decision.Triage)
	}
	if res.Decision.Resolution.Outcome != triage.ResolutionOutcomeInputUnavailable ||
		res.Decision.Resolution.Authority != triage.ResolutionAuthorityNone ||
		res.Decision.Resolution.Authorized {
		t.Fatalf("resolution = %+v", res.Decision.Resolution)
	}
	if res.Decision.Recommendation == nil {
		t.Fatal("answered headline lost its recommendation artifact")
	}
	if res.Action != nil {
		t.Fatalf("input-unavailable answered package emitted an action: %+v", res.Action)
	}
	if _, err := os.Stat(filepath.Join(res.RunDir, "decision.json")); err != nil {
		t.Fatalf("decision.json: %v", err)
	}
	card, err := os.ReadFile(filepath.Join(res.RunDir, "decision.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(card), "Exploitability: **EXPLOITABLE (YES)**") ||
		!strings.Contains(string(card), "Authority: No automated action authorized.") {
		t.Fatalf("card does not present the answered headline:\n%s", card)
	}
}
