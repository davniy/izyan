package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/davniy/izyan/internal/llm"
)

const (
	adversaryFindingID       = "finding-example"
	adversarySnapshotHash    = "snapshot-example"
	adversaryBuildContext    = "build-example"
	adversaryBlindSession    = "session-adversary-blind"
	adversaryChallengePhase  = "session-adversary-challenge"
	adversaryCandidateMarker = "candidate-conclusion-marker"
)

// adversaryChat is an in-memory provider double that records the exact system
// text and messages each session sent.
type adversaryChat struct {
	mu        sync.Mutex
	responses []llm.ChatMessage
	calls     int
	systems   []string
	requests  [][]llm.ChatMessage
}

func (c *adversaryChat) Chat(_ context.Context, _ llm.ModelRole, system string, messages []llm.ChatMessage, _ []llm.ToolDefinition) (llm.ChatMessage, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.systems = append(c.systems, system)
	c.requests = append(c.requests, append([]llm.ChatMessage(nil), messages...))
	if len(c.responses) == 0 {
		return llm.ChatMessage{}, "", errors.New("llm test: no scripted response")
	}
	msg := c.responses[0]
	c.responses = c.responses[1:]
	return msg, "stop", nil
}

func (c *adversaryChat) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// adversaryTools is a fresh read-only executor. Every call records a local
// observation id the challenge session can resolve.
type adversaryTools struct {
	mu    sync.Mutex
	calls int
}

func (t *adversaryTools) Definitions() []llm.ToolDefinition {
	return []llm.ToolDefinition{{
		Type: "function",
		Function: llm.FunctionSpec{
			Name:        "read_file",
			Description: "read one snapshot file",
			Parameters:  json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
		},
	}}
}

func (t *adversaryTools) Call(_ context.Context, tool string, _ json.RawMessage) ToolObservation {
	t.mu.Lock()
	t.calls++
	id := fmt.Sprintf("review-obs-%d", t.calls)
	t.mu.Unlock()
	return ToolObservation{
		ID:     id,
		Tool:   tool,
		Status: ToolStatusOK,
		Scope:  "snapshot",
		Data:   json.RawMessage(`{"path":"config/app.yaml","text":"guarded implementation selected"}`),
	}
}

func (t *adversaryTools) Calls() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls
}

// detQuoteTool returns one deterministic observation with the compact live
// payload. A compact object-fragment quote is valid in the live bytes but the
// archive persists the payload indented; reload validation must compact it
// before deciding the quote is absent.
type detQuoteTool struct{ adversaryTools }

func (*detQuoteTool) Call(context.Context, string, json.RawMessage) ToolObservation {
	return ToolObservation{
		ID: "det-0001", Tool: "package-inventory", Status: ToolStatusOK,
		Scope: "release_entrypoint", Coverage: "COMPLETE",
		Data: json.RawMessage(`{"id":"OBS-0001","tool":"package-inventory","fact":"release entrypoint closure_complete=true","scope":"release_entrypoint","completeness":"COMPLETE","tool_status":"OK","affected_packages":[{"import_path":"golang.org/x/net/html","status":"present"}]}`),
	}
}

func adversaryPinnedCase() *PinnedCase {
	return NewPinnedCase(
		FindingInput{Finding: Finding{FindingID: adversaryFindingID}},
		SnapshotManifest{FindingID: adversaryFindingID, ContentHash: adversarySnapshotHash},
		AgentMaterials{},
	)
}

func adversaryReport(candidate AgentAssessment) VerificationReport {
	return NewVerificationReport(candidate.FindingID, adversarySnapshotHash, adversaryBuildContext, nil, nil)
}

func adversaryAssessmentJSON(t *testing.T, assessment AgentAssessment) string {
	t.Helper()
	raw, err := json.Marshal(assessment)
	if err != nil {
		t.Fatalf("marshal assessment: %v", err)
	}
	return string(raw)
}

func adversaryReviewJSON(t *testing.T, draft adversarialReviewDraft) string {
	t.Helper()
	raw, err := json.Marshal(draft)
	if err != nil {
		t.Fatalf("marshal review: %v", err)
	}
	return string(raw)
}

func adversaryCloneAssessment(t *testing.T, assessment AgentAssessment) AgentAssessment {
	t.Helper()
	raw, err := json.Marshal(assessment)
	if err != nil {
		t.Fatalf("marshal assessment clone: %v", err)
	}
	var out AgentAssessment
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal assessment clone: %v", err)
	}
	return out
}

func adversaryDecisiveIDs(candidate AgentAssessment) []string {
	claims := claimIndex(candidate.Claims)
	closure, err := decisiveClaimSet(candidate.ProposedAction, claims)
	if err != nil {
		return nil
	}
	return sortedIDs(closure)
}

func adversarySealBlind(t *testing.T, runner AdversaryRunner, pinned *PinnedCase, assessment AgentAssessment, sessionID string) BlindResult {
	t.Helper()
	chat := &adversaryChat{responses: []llm.ChatMessage{{Role: "assistant", Content: adversaryAssessmentJSON(t, assessment)}}}
	sealed, err := runner.RunBlind(context.Background(), pinned, SessionInput{
		SessionID: sessionID,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err != nil {
		t.Fatalf("blind review: %v", err)
	}
	if err := sealed.ValidateSealed(); err != nil {
		t.Fatalf("blind review is not sealed: %v", err)
	}
	if chat.Calls() != 1 {
		t.Fatalf("blind review calls = %d, want one fixed phase", chat.Calls())
	}
	return sealed
}

func adversaryToolCallMsg(id string) llm.ChatMessage {
	return llm.ChatMessage{
		Role: "assistant",
		ToolCalls: []llm.ToolCall{{
			ID:       id,
			Type:     "function",
			Function: llm.FunctionCall{Name: "read_file", Arguments: `{"path":"config/app.yaml"}`},
		}},
	}
}

func adversaryAcceptDraft(candidate AgentAssessment, toolCallID string, evidenceRefs []string) adversarialReviewDraft {
	ids := adversaryDecisiveIDs(candidate)
	draft := adversarialReviewDraft{
		SchemaVersion:    AdversarialReviewSchemaVersion,
		ReviewedClaimIDs: ids,
		Decision:         AdversarialReviewAccept,
		Verdict:          candidate.Verdict,
		Confidence: DecisionConfidence{
			Level:  DecisionConfidenceHigh,
			Reason: "the decisive exclusion survived independent source inspection",
		},
		DisconfirmationAttempts: []DisconfirmationAttempt{{
			ClaimID:      ids[0],
			Method:       DisconfirmationTargetedToolCall,
			Description:  "read the selected configuration and the guarded implementation",
			ToolCallID:   toolCallID,
			EvidenceRefs: append([]string(nil), evidenceRefs...),
			Outcome:      DisconfirmationNoCounterexample,
		}},
	}
	if len(evidenceRefs) > 0 {
		draft.Findings = []ReviewFinding{{
			ID:           "review-finding-1",
			ClaimID:      ids[0],
			Statement:    "what would change this verdict: a captured configuration or build path that selects the vulnerable implementation",
			EvidenceRefs: append([]string(nil), evidenceRefs...),
		}}
		draft.EvidenceRefs = append([]string(nil), evidenceRefs...)
	}
	return draft
}

// TestBlindReviewIsSealedBeforeCandidateReveal proves the blind result is
// content-bound before any candidate is shown, and that tampering cannot be
// carried into the challenge phase.
func TestBlindReviewIsSealedBeforeCandidateReveal(t *testing.T) {
	pinned := adversaryPinnedCase()
	blindAssessment := agentContractValidBlindAssessment()
	blindChat := &adversaryChat{responses: []llm.ChatMessage{{Role: "assistant", Content: adversaryAssessmentJSON(t, blindAssessment)}}}
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed, err := runner.RunBlind(context.Background(), pinned, SessionInput{
		SessionID: adversaryBlindSession,
		Client:    blindChat,
		Tools:     &adversaryTools{},
	})
	if err != nil {
		t.Fatalf("blind review: %v", err)
	}
	if sealed.SealedHash != CanonicalAgentAssessmentHash(blindAssessment) {
		t.Fatalf("sealed hash = %s, want canonical assessment hash", sealed.SealedHash)
	}
	if err := sealed.ValidateSealed(); err != nil {
		t.Fatalf("blind result not sealed: %v", err)
	}
	wantPrompt := BuildBlindAdversarySystemPrompt(sealed.Session.PromptInput.Tools)
	if sealed.Session.SystemPrompt != wantPrompt || sealed.Session.PromptInput.System != wantPrompt {
		t.Fatal("blind session did not use the code-owned blind instruction with advertised tools")
	}
	if len(sealed.Session.PromptInput.Messages) != 1 || sealed.Session.PromptInput.Messages[0].Content != pinned.DataMessage() {
		t.Fatalf("blind initial surface is not exactly the pinned case: %+v", sealed.Session.PromptInput.Messages)
	}
	for _, request := range blindChat.requests {
		for _, msg := range request {
			if strings.Contains(msg.Content, adversaryCandidateMarker) {
				t.Fatal("blind phase received candidate material")
			}
		}
	}

	tampered := sealed
	tampered.Assessment.Summary = adversaryCandidateMarker
	if err := tampered.ValidateSealed(); err == nil {
		t.Fatal("tampered blind assessment still validated as sealed")
	}
	challengeChat := &adversaryChat{}
	_, err = runner.Challenge(context.Background(), pinned, agentContractValidAssessment(), tampered, adversaryReport(agentContractValidAssessment()), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    challengeChat,
		Tools:     &adversaryTools{},
	})
	if err == nil || !strings.Contains(err.Error(), "sealed") {
		t.Fatalf("challenge accepted an unsealed blind result: %v", err)
	}
	if challengeChat.Calls() != 0 {
		t.Fatalf("unsealed blind result reached the challenge provider: %d calls", challengeChat.Calls())
	}
}

// TestBlindObservationQuoteMismatchIsNormalizedWithoutRepairTurn reproduces
// the failed run's blind evidence class: an optional observation quote that
// does not occur in the recorded payload is dropped by code with a sealed
// derivation. It costs no extra model turn, keeps the locator/hash evidence,
// and never turns the quote into a verified fact.
func TestBlindObservationQuoteMismatchIsNormalizedWithoutRepairTurn(t *testing.T) {
	poisoned := "0 matches in 240 files"
	a := agentContractValidBlindAssessment()
	a.Evidence = []EvidenceRef{{
		ID: "ev-1", Kind: "observation", Locator: "det:det-0001",
		Quote: poisoned, SHA256: strings.Repeat("c", 64),
	}}
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("blind observation-quote fixture is invalid: %v", err)
	}
	observations := NewObservationNamespace()
	pinned := pinnedForBlind(t, a)
	sessionID := "session-blind-quote-repair"
	chat := &adversaryChat{responses: []llm.ChatMessage{
		adversaryToolCallMsg("blind-call-1"),
		{Role: "assistant", Content: adversaryAssessmentJSON(t, a)},
	}}
	runner := AdversaryRunner{
		Reviewer: sessionReviewerConfig(),
		Sessions: SessionRunner{Observations: observations},
	}
	sealed, err := runner.RunBlind(context.Background(), pinned, SessionInput{
		SessionID: sessionID,
		Client:    chat,
		Tools:     &detQuoteTool{},
		ValidateFinal: func(value any) error {
			assessment, ok := value.(AgentAssessment)
			if !ok {
				return errors.New("blind final value is not an assessment.v4 object")
			}
			return ValidateRoleEvidence(context.Background(), "blind reviewer", assessment,
				SnapshotManifest{}, observations.SessionObservations(sessionID), nil, sessionID, "", false)
		},
	})
	if err != nil {
		t.Fatalf("blind review rejected an optional observation quote: %v", err)
	}
	if chat.Calls() != 2 {
		t.Fatalf("blind quote mismatch spent a repair model turn: calls = %d, want 2", chat.Calls())
	}
	if len(sealed.AssessmentDerivation) != 1 ||
		!strings.Contains(sealed.AssessmentDerivation[0], `evidence "ev-1"`) ||
		!strings.Contains(sealed.AssessmentDerivation[0], "dropped optional observation quote") {
		t.Fatalf("sealed derivation = %v, want one explicit diagnostic", sealed.AssessmentDerivation)
	}
	if len(sealed.Assessment.Evidence) != 1 ||
		sealed.Assessment.Evidence[0].Quote != "" ||
		sealed.Assessment.Evidence[0].Locator != "det:det-0001" ||
		sealed.Assessment.Evidence[0].SHA256 != strings.Repeat("c", 64) {
		t.Fatalf("normalized blind evidence = %+v, want quote dropped and locator/hash retained", sealed.Assessment.Evidence)
	}
	raw, err := DecodeAgentAssessmentJSON([]byte(sealed.Session.FinalContent), sealed.Assessment.FindingID)
	if err != nil {
		t.Fatalf("sealed blind raw final content does not decode: %v", err)
	}
	if len(raw.Evidence) != 1 || raw.Evidence[0].Quote != poisoned {
		t.Fatalf("sealed blind raw final content lost the model quote: %+v", raw.Evidence)
	}
	if sealed.SealedHash != CanonicalAgentAssessmentHash(sealed.Assessment) {
		t.Fatalf("sealed hash does not bind the effective assessment: %s != %s",
			sealed.SealedHash, CanonicalAgentAssessmentHash(sealed.Assessment))
	}
	if sealed.RawFinalHash != ContentHash(sealed.Session.FinalContent) {
		t.Fatalf("raw final hash does not bind the raw final content: %s", sealed.RawFinalHash)
	}
	if CanonicalAgentAssessmentHash(raw) == sealed.SealedHash {
		t.Fatal("effective and raw assessment hashes are identical despite normalization")
	}
	if err := sealed.ValidateSealed(); err != nil {
		t.Fatalf("normalized blind assessment is not sealed: %v", err)
	}
	// A legacy/raw sealed artifact must not be normalized into validity after
	// the fact: its sealed hash binds the raw object, so the effective hash
	// cannot reproduce and the artifact is rejected rather than re-signed.
	rawSealed := sealed
	rawSealed.Assessment = raw
	rawSealed.SealedHash = CanonicalAgentAssessmentHash(raw)
	rawSealed.RawFinalHash = ContentHash(rawSealed.Session.FinalContent)
	rawSealed.AssessmentDerivation = nil
	rawSealed.Session.Final = raw
	if err := rawSealed.ValidateSealed(); err == nil ||
		!strings.Contains(err.Error(), "does not match its sealed hash") {
		t.Fatalf("raw-sealed blind artifact = %v, want rejection of the unnormalized seal", err)
	}
	encoded, err := json.Marshal(sealed.Assessment)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{`"authority"`, `"authorized"`, `"authorization"`, `"resolution"`} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("normalization leaked authority field %s: %s", forbidden, encoded)
		}
	}
}

// TestBlindSealedArchiveReloadBindsRawAndEffective is the live-style
// round-trip: the live payload is compact, the archive reload is indented, and
// a compact object-fragment quote must still match after compaction. Only the
// genuinely absent summary quote is dropped. Raw content, effective content
// and derivation must each reproduce their own binding after reload.
func TestBlindSealedArchiveReloadBindsRawAndEffective(t *testing.T) {
	poisoned := "0 matches in 240 files"
	validQuote := `{"import_path":"golang.org/x/net/html","status":"present"}`
	a := agentContractValidBlindAssessment()
	a.Evidence = []EvidenceRef{
		{ID: "ev-1", Kind: "observation", Locator: "det:det-0001", Quote: poisoned},
		{ID: "ev-2", Kind: "observation", Locator: "det:det-0001", Quote: validQuote},
	}
	a.Claims[0].EvidenceRefs = []string{"ev-1", "ev-2"}
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("blind fixture is invalid: %v", err)
	}
	observations := NewObservationNamespace()
	pinned := pinnedForBlind(t, a)
	sessionID := "session-blind-archive-reload"
	chat := &adversaryChat{responses: []llm.ChatMessage{
		adversaryToolCallMsg("blind-call-1"),
		{Role: "assistant", Content: adversaryAssessmentJSON(t, a)},
	}}
	runner := AdversaryRunner{
		Reviewer: sessionReviewerConfig(),
		Sessions: SessionRunner{Observations: observations},
	}
	sealed, err := runner.RunBlind(context.Background(), pinned, SessionInput{
		SessionID: sessionID,
		Client:    chat,
		Tools:     &detQuoteTool{},
		ValidateFinal: func(value any) error {
			assessment, ok := value.(AgentAssessment)
			if !ok {
				return errors.New("blind final value is not an assessment.v4 object")
			}
			return ValidateRoleEvidence(context.Background(), "blind reviewer", assessment,
				SnapshotManifest{}, observations.SessionObservations(sessionID), nil, sessionID, "", false)
		},
	})
	if err != nil {
		t.Fatalf("blind review: %v", err)
	}
	if len(sealed.AssessmentDerivation) != 1 ||
		!strings.Contains(sealed.AssessmentDerivation[0], `evidence "ev-1"`) {
		t.Fatalf("live derivation = %v, want only the absent summary quote dropped", sealed.AssessmentDerivation)
	}
	if len(sealed.Assessment.Evidence) != 2 || sealed.Assessment.Evidence[0].Quote != "" ||
		sealed.Assessment.Evidence[1].Quote != validQuote {
		t.Fatalf("live effective evidence = %+v", sealed.Assessment.Evidence)
	}

	dir := t.TempDir()
	writer := ArtifactWriter{RunDir: dir}
	if _, err := writer.ArchiveBlind(context.Background(), dir, "run-blind-reload", sealed,
		sealed.Session.Observations.Observations(), nil, sessionID); err != nil {
		t.Fatalf("archive blind: %v", err)
	}
	docData, err := os.ReadFile(filepath.Join(dir, AgentBlindAssessmentFileName))
	if err != nil {
		t.Fatalf("sealed artifact: %v", err)
	}
	var doc AgentSealedBlindDocument
	if err := json.Unmarshal(docData, &doc); err != nil {
		t.Fatalf("sealed artifact: %v", err)
	}
	reloaded, err := ReadObservationArchive(filepath.Join(dir, AgentBlindReviewerObsFileName))
	if err != nil {
		t.Fatalf("reload blind observations: %v", err)
	}
	store := &observationStore{observations: append([]RecordedObservation(nil), reloaded.Observations...)}
	namespace := &ObservationNamespace{stores: map[string]*observationStore{sessionID: store}}
	loadedSession := sealed.Session
	loadedSession.Observations = namespace.SessionView(sessionID)
	loaded := BlindResult{
		Assessment:           doc.Assessment,
		SealedHash:           doc.AssessmentHash,
		RawFinalHash:         doc.RawFinalHash,
		AssessmentDerivation: append([]string(nil), doc.AssessmentDerivation...),
		SessionID:            doc.SessionID,
		PinnedCaseHash:       doc.PinnedCaseHash,
		Session:              loadedSession,
	}
	if got := len(loaded.Session.Observations.Observations()); got != len(reloaded.Observations) || got == 0 {
		t.Fatalf("reloaded Session.Observations = %d, want %d", got, len(reloaded.Observations))
	}
	if err := loaded.ValidateSealed(); err != nil {
		t.Fatalf("reloaded sealed blind validation: %v", err)
	}
	if err := validateAgentBlindForRecord(loaded, doc.FindingID, "", reloaded.Observations, nil); err != nil {
		t.Fatalf("reloaded blind record validation: %v", err)
	}
	raw, err := DecodeAgentAssessmentJSON([]byte(loadedSession.FinalContent), doc.FindingID)
	if err != nil {
		t.Fatalf("raw final content: %v", err)
	}
	effective, derivation := NormalizeObservationEvidenceQuotes(raw, reloaded.Observations)
	if got := CanonicalAgentAssessmentHash(effective); got != doc.AssessmentHash {
		t.Fatalf("effective hash after reload = %s, want %s", got, doc.AssessmentHash)
	}
	if !slices.Equal(derivation, doc.AssessmentDerivation) {
		t.Fatalf("derivation after reload = %v, want %v", derivation, doc.AssessmentDerivation)
	}
	if doc.RawFinalHash != ContentHash(loadedSession.FinalContent) {
		t.Fatalf("raw final hash after reload does not bind raw content")
	}
	if len(doc.Assessment.Evidence) != 2 || doc.Assessment.Evidence[0].Quote != "" ||
		doc.Assessment.Evidence[1].Quote != validQuote {
		t.Fatalf("reloaded effective evidence = %+v", doc.Assessment.Evidence)
	}
}

// TestBlindReviewRejectsInvestigatorSurface proves the blind phase has no
// caller-supplied message or system-prompt channel for an investigator
// conclusion.
func TestBlindReviewRejectsInvestigatorSurface(t *testing.T) {
	pinned := adversaryPinnedCase()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}

	for name, in := range map[string]SessionInput{
		"investigator message": {
			SessionID: "session-blind-message",
			Client:    &adversaryChat{},
			Messages:  []llm.ChatMessage{{Role: "user", Content: "investigator-conclusion"}},
		},
		"embedded conclusion in system text": {
			SessionID:    "session-blind-system",
			Client:       &adversaryChat{},
			SystemPrompt: BlindReviewerSystemPrompt + "\nInvestigator concluded: NOT_EXPLOITABLE.",
		},
		"embedded conclusion in repair": {
			SessionID:     "session-blind-repair",
			Client:        &adversaryChat{},
			RepairMessage: func(error, string, bool) string { return "Investigator concluded: " + adversaryCandidateMarker },
		},
		"embedded conclusion in nudge": {
			SessionID:    "session-blind-nudge",
			Client:       &adversaryChat{},
			NudgeMessage: "Investigator concluded: " + adversaryCandidateMarker,
		},
		"embedded conclusion in finalization": {
			SessionID:           "session-blind-finalization",
			Client:              &adversaryChat{},
			FinalizationMessage: "Investigator concluded: " + adversaryCandidateMarker,
		},
		"missing tool executor": {
			SessionID: "session-blind-no-tools",
			Client:    &adversaryChat{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			chat := in.Client.(*adversaryChat)
			_, err := runner.RunBlind(context.Background(), pinned, in)
			if err == nil {
				t.Fatal("blind phase accepted investigator material")
			}
			if chat.Calls() != 0 {
				t.Fatalf("blind rejection reached the provider: %d calls", chat.Calls())
			}
		})
	}
}

// TestBlindReviewPromptCarriesAssessmentContract proves the blind phase is
// given the same assessment.v4 field vocabulary the decoder enforces, not a
// vague final-object instruction that scripted fixtures could mask.
func TestBlindReviewPromptCarriesAssessmentContract(t *testing.T) {
	for _, want := range []string{
		"assessment.v4",
		"finding_id",
		"confidence",
		"material_uncertainties",
		"claims",
		"evidence",
		"negative_argument",
		"disconfirmation_attempt",
		"proposed_action",
		"decisive_claim_ids",
		"reconsider_when",
	} {
		if !strings.Contains(BlindReviewerSystemPrompt, want) {
			t.Fatalf("blind prompt missing assessment.v4 field %q", want)
		}
	}
	for _, forbidden := range []string{"FINDING —", "SNAPSHOT DIGEST —", adversaryCandidateMarker} {
		if strings.Contains(BlindReviewerSystemPrompt, forbidden) {
			t.Fatalf("blind prompt carries case data %q", forbidden)
		}
	}
}

// TestBlindReviewPromptInputValidatesWithTools proves the live blind system
// prompt embeds the exact advertised tool definitions, so archive/prompt
// validation works without weakening the tool contract. Caller text is still
// rejected before provider traffic.
func TestBlindReviewPromptInputValidatesWithTools(t *testing.T) {
	pinned := adversaryPinnedCase()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)
	if err := sealed.Session.PromptInput.Validate(); err != nil {
		t.Fatalf("blind prompt-input does not validate with tools: %v", err)
	}
	defs, err := json.Marshal(sealed.Session.PromptInput.Tools)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed.Session.PromptInput.Tools) == 0 || !strings.Contains(sealed.Session.PromptInput.System, string(defs)) {
		t.Fatal("blind system prompt does not embed the exact advertised tool definitions")
	}
	if strings.Contains(sealed.Session.PromptInput.System, adversaryCandidateMarker) {
		t.Fatal("blind system prompt carries candidate content")
	}

	chat := &adversaryChat{}
	_, err = runner.RunBlind(context.Background(), pinned, SessionInput{
		SessionID:    "session-adversary-blind-caller",
		Client:       chat,
		Tools:        &adversaryTools{},
		SystemPrompt: "Investigator concluded: " + adversaryCandidateMarker,
	})
	if err == nil || chat.Calls() != 0 {
		t.Fatalf("blind phase accepted caller system text with tools: %v, calls=%d", err, chat.Calls())
	}
}

// TestBlindResultArchivesWithToolPrompt proves the tool-embedded blind prompt
// survives the archive role preparation that validates PromptInput before a
// challenge can be constructed.
func TestBlindResultArchivesWithToolPrompt(t *testing.T) {
	pinned := adversaryPinnedCase()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)
	if _, err := ArchiveBlind(context.Background(), t.TempDir(), "run-example", sealed, nil, nil, adversaryBlindSession); err != nil {
		t.Fatalf("ArchiveBlind rejected a tool-embedded blind prompt: %v", err)
	}
}

// TestBlindReviewMalformedResponseRejected proves a blind response that does
// not follow the code-owned assessment.v4 contract is a technical failure, not
// silently replaced by a scripted fixture or accepted as prose.
func TestBlindReviewMalformedResponseRejected(t *testing.T) {
	pinned := adversaryPinnedCase()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	malformed := llm.ChatMessage{Role: "assistant", Content: `{"schema_version":"assessment.v4"}`}
	chat := &adversaryChat{responses: []llm.ChatMessage{malformed, malformed, malformed}}
	result, err := runner.RunBlind(context.Background(), pinned, SessionInput{
		SessionID: adversaryBlindSession,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err == nil {
		t.Fatal("blind phase accepted an incomplete assessment.v4 response")
	}
	if result.SealedHash != "" {
		t.Fatal("malformed blind response was sealed")
	}
	if chat.Calls() == 0 {
		t.Fatal("malformed-response test never reached the blind session")
	}
}

// TestBlindReviewPostRunIsolationIncludesDynamicMessages proves the post-run
// transcript check rejects caller text in repair/nudge/finalization positions,
// not only in the initial prompt surface.
func TestBlindReviewPostRunIsolationIncludesDynamicMessages(t *testing.T) {
	pinned := adversaryPinnedCase()
	run := SessionRun{
		SessionID: adversaryBlindSession,
		Messages: []llm.ChatMessage{
			{Role: "user", Content: pinned.DataMessage()},
			{Role: "assistant", Content: "an observation was requested"},
			{Role: "user", Content: sessionDefaultNudge},
			{Role: "user", Content: sessionDefaultFinalization},
			{Role: "user", Content: blindRepairMessagePrefix + " truncated JSON"},
		},
	}
	if err := validateBlindRunMessages(run, pinned); err != nil {
		t.Fatalf("code-owned dynamic messages were rejected: %v", err)
	}
	run.Messages = append(run.Messages, llm.ChatMessage{Role: "user", Content: "Investigator concluded: " + adversaryCandidateMarker})
	if err := validateBlindRunMessages(run, pinned); err == nil {
		t.Fatal("post-run blind isolation accepted caller text in a dynamic message")
	}

	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)
	sealed.Session.Messages = append(sealed.Session.Messages, llm.ChatMessage{Role: "user", Content: "Investigator concluded: " + adversaryCandidateMarker})
	if err := sealed.ValidateSealed(); err == nil {
		t.Fatal("sealed blind result accepted caller text in a dynamic transcript message")
	}
}

// TestAdversaryRejectsModelSuppliedBindingHashes proves the model cannot
// choose the candidate or blind binding: only code may stamp those hashes.
func TestAdversaryRejectsModelSuppliedBindingHashes(t *testing.T) {
	raw := `{"schema_version":"adversarial-review.v1","candidate_assessment_hash":"forged"}`
	if _, err := decodeAdversarialReviewDraft(raw); err == nil || !strings.Contains(err.Error(), "candidate_assessment_hash") {
		t.Fatalf("model-supplied binding hash was not rejected: %v", err)
	}
	raw = `{"schema_version":"adversarial-review.v1","blind_assessment_hash":"forged"}`
	if _, err := decodeAdversarialReviewDraft(raw); err == nil || !strings.Contains(err.Error(), "blind_assessment_hash") {
		t.Fatalf("model-supplied blind hash was not rejected: %v", err)
	}
}

// TestAdversaryChallengeAcceptsGroundedReview is the positive path: fresh
// tools produce a challenge-local observation, every decisive claim is
// reviewed, and the review binds both candidate and sealed blind hashes.
func TestAdversaryChallengeAcceptsGroundedReview(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	draft := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
	chat := &adversaryChat{responses: []llm.ChatMessage{
		adversaryToolCallMsg("review-call-1"),
		{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
	}}
	tools := &adversaryTools{}
	result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     tools,
	})
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("challenge result invalid: %v", err)
	}
	if result.Review.Decision != AdversarialReviewAccept {
		t.Fatalf("decision = %s, want ACCEPT", result.Review.Decision)
	}
	if result.Review.CandidateAssessmentHash != CanonicalAgentAssessmentHash(candidate) {
		t.Fatal("review did not bind the frozen candidate hash")
	}
	if result.Review.BlindAssessmentHash != sealed.SealedHash {
		t.Fatal("review did not bind the sealed blind hash")
	}
	if !sameStringSetList(result.Review.ReviewedClaimIDs, adversaryDecisiveIDs(candidate)) {
		t.Fatalf("reviewed claims = %v, want complete decisive closure", result.Review.ReviewedClaimIDs)
	}
	if result.ReviewHash != CanonicalAdversarialReviewHash(result.Review) {
		t.Fatal("result review hash is not canonical")
	}
	if result.BlindDissented {
		t.Fatal("agreeing blind assessment was recorded as dissent")
	}
	if tools.Calls() != 1 {
		t.Fatalf("challenge tool calls = %d, want 1", tools.Calls())
	}
	if chat.Calls() != 2 {
		t.Fatalf("challenge chats = %d, want tool round plus final answer", chat.Calls())
	}
	for _, request := range chat.requests {
		for _, msg := range request {
			if strings.Contains(msg.Content, "SYSTEM INSTRUCTIONS") {
				t.Fatal("challenge user messages contain system instructions")
			}
		}
	}
}

// TestAdversaryChallengeRejectsForeignVerification proves a deterministic
// report about another snapshot is rejected before the reviewer sees it.
func TestAdversaryChallengeRejectsForeignVerification(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	foreign := NewVerificationReport(candidate.FindingID, "snapshot-other-context", adversaryBuildContext, nil, nil)
	chat := &adversaryChat{}
	_, err := runner.Challenge(context.Background(), pinned, candidate, sealed, foreign, SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err == nil || !strings.Contains(err.Error(), "pinned snapshot") {
		t.Fatalf("challenge accepted a foreign verification report: %v", err)
	}
	if chat.Calls() != 0 {
		t.Fatalf("foreign verification reached the provider: %d calls", chat.Calls())
	}
}

// TestAdversaryChallengeRejectsMissingDecisiveCoverage rejects an ACCEPT that
// still reviews only part of the decisive premise closure after the one
// bounded coverage correction. The correction is a single no-tool turn; a
// second incomplete response is terminal.
func TestAdversaryChallengeRejectsMissingDecisiveCoverage(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := adversaryTwoClaimCandidate()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	blind := adversaryCloneAssessment(t, candidate)
	blind.Summary = "the blind inspection reviewed the same two decisive premises"
	sealed := adversarySealBlind(t, runner, pinned, blind, adversaryBlindSession)

	draft := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
	draft.ReviewedClaimIDs = []string{"c1"}
	draft.DisconfirmationAttempts[0].ClaimID = "c1"
	draft.Findings = nil
	draft.EvidenceRefs = nil
	chat := &adversaryChat{responses: []llm.ChatMessage{
		{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
		// The bounded correction repeats the same incomplete coverage; it
		// must stay terminal rather than being accepted or looped again.
		{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
	}}
	result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err == nil || !strings.Contains(err.Error(), "after coverage correction") {
		t.Fatalf("challenge accepted incomplete decisive coverage: %v", err)
	}
	if result.Review.Decision != "" {
		t.Fatalf("rejected review was still returned: %+v", result.Review)
	}
	if chat.Calls() != 2 {
		t.Fatalf("missing coverage triggered %d review exchanges, want the initial review plus one correction", chat.Calls())
	}
}

// TestDisconfirmationRejectsUnbackedAccept rejects ACCEPT reports whose
// disconfirmation is prose or a fabricated reference rather than independent
// source/tool inspection.
func TestDisconfirmationRejectsUnbackedAccept(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	cases := map[string]struct {
		tools     *adversaryTools
		draft     adversarialReviewDraft
		wantErr   string
		wantCalls int
	}{
		"invented tool call": {
			tools: &adversaryTools{},
			draft: adversarialReviewDraft{
				SchemaVersion:    AdversarialReviewSchemaVersion,
				ReviewedClaimIDs: []string{"c1"},
				Decision:         AdversarialReviewAccept,
				Verdict:          candidate.Verdict,
				Confidence:       DecisionConfidence{Level: DecisionConfidenceHigh, Reason: "sounds convincing"},
				DisconfirmationAttempts: []DisconfirmationAttempt{{
					ClaimID: "c1", Method: DisconfirmationSourceInspection,
					Description: "the investigator sounds convincing", ToolCallID: "never-executed",
					Outcome: DisconfirmationNoCounterexample,
				}},
			},
			wantErr:   "independent",
			wantCalls: 2,
		},
		"candidate evidence is not independent": {
			tools: &adversaryTools{},
			draft: adversarialReviewDraft{
				SchemaVersion:    AdversarialReviewSchemaVersion,
				ReviewedClaimIDs: []string{"c1"},
				Decision:         AdversarialReviewAccept,
				Verdict:          candidate.Verdict,
				Confidence:       DecisionConfidence{Level: DecisionConfidenceHigh, Reason: "cites the candidate evidence"},
				DisconfirmationAttempts: []DisconfirmationAttempt{{
					ClaimID: "c1", Method: DisconfirmationCounterexampleSearch,
					Description: "searched the cited evidence", EvidenceRefs: []string{"ev-1"},
					Outcome: DisconfirmationNoCounterexample,
				}},
			},
			wantErr:   "independent",
			wantCalls: 2,
		},
		"no attempt": {
			tools: &adversaryTools{},
			draft: adversarialReviewDraft{
				SchemaVersion:    AdversarialReviewSchemaVersion,
				ReviewedClaimIDs: []string{"c1"},
				Decision:         AdversarialReviewAccept,
				Verdict:          candidate.Verdict,
				Confidence:       DecisionConfidence{Level: DecisionConfidenceHigh, Reason: "no attempt"},
			},
			wantErr:   "at least one disconfirmation attempt",
			wantCalls: 1,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			chat := &adversaryChat{responses: []llm.ChatMessage{{Role: "assistant", Content: adversaryReviewJSON(t, tc.draft)}}}
			_, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
				SessionID: adversaryChallengePhase,
				Client:    chat,
				Tools:     tc.tools,
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("challenge accepted unbacked ACCEPT: %v", err)
			}
			if tc.wantCalls == 1 {
				if chat.Calls() != 1 {
					t.Fatalf("unbacked ACCEPT triggered %d review exchanges, want 1", chat.Calls())
				}
			} else if chat.Calls() < 2 || chat.Calls() > 8 {
				t.Fatalf("unbacked ACCEPT triggered %d review exchanges, want one review plus one bounded repair", chat.Calls())
			}
		})
	}
}

// TestChallengeWitnessRepairReservesPhaseExchange proves the one bounded
// witness-correction turn is part of the challenge phase allocation. The
// initial challenge must leave one exchange for the correction instead of
// consuming 8/8 and failing the promised turn with a budget error.
func TestChallengeWitnessRepairReservesPhaseExchange(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxExchanges: 64})
	runner := AdversaryRunner{
		Sessions: SessionRunner{Budget: budget, Observations: NewObservationNamespace()},
		Reviewer: sessionReviewerConfig(),
	}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	invalid := adversaryAcceptDraft(candidate, "never-executed", nil)
	corrected := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
	chat := &adversaryChat{responses: []llm.ChatMessage{
		adversaryToolCallMsg("review-call-1"),
		{Role: "assistant", Content: adversaryReviewJSON(t, invalid)},
		{Role: "assistant", Content: adversaryReviewJSON(t, corrected)},
	}}
	result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err != nil {
		t.Fatalf("challenge with bounded witness repair: %v", err)
	}
	if chat.Calls() != 3 {
		t.Fatalf("challenge calls = %d, want tool round + rejected review + one correction", chat.Calls())
	}
	if result.Session.Steps != 3 || result.Session.ProviderAttempts != 3 {
		t.Fatalf("challenge accounting = steps %d attempts %d, want both to include the correction",
			result.Session.Steps, result.Session.ProviderAttempts)
	}
	if len(result.Session.Provenance.Exchanges) != 3 || result.Session.Provenance.Attempts != 3 {
		t.Fatalf("challenge provenance lost an attempt: %+v", result.Session.Provenance)
	}
	if len(result.Session.PromptInput.Messages) != 2 {
		t.Fatalf("challenge prompt surface = %d messages, want the initial reveal (2)", len(result.Session.PromptInput.Messages))
	}
	wantPrompt := PromptHash(result.Session.PromptInput.System, result.Session.PromptInput.Messages)
	if result.Session.PromptHash != wantPrompt || result.Session.PromptInput.PromptHash != wantPrompt {
		t.Fatalf("challenge prompt hash drifted after correction: %q/%q", result.Session.PromptHash, result.Session.PromptInput.PromptHash)
	}
	foundCorrection := false
	for _, msg := range result.Session.Messages {
		if msg.Role == "user" && strings.Contains(msg.Content, "Repair exactly once: the previous adversarial-review.v1 was rejected") {
			foundCorrection = true
			break
		}
	}
	if !foundCorrection {
		t.Fatal("challenge transcript lost the bounded correction instruction")
	}
	exchanges, attempts, _, _, ok := budget.PhaseUsage(SessionRoleReviewer, SessionPhaseChallengeReview)
	if !ok || exchanges != 3 || attempts != 3 {
		t.Fatalf("challenge budget usage = %d exchanges/%d attempts, want 3/3", exchanges, attempts)
	}
}

// TestChallengeBudgetReservesFinalNoToolReview proves the protected challenge
// share can never be spent entirely on tool-using exploration. The scripted
// reviewer spends every open exploration exchange on a tool call; the engine
// must stop one exchange short, force the no-tools finalization response, and
// return a valid review instead of a budget failure.
func TestChallengeBudgetReservesFinalNoToolReview(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	// Echo configuration: a 96-tool-call finding budget with the default
	// 64-exchange budget. The challenge share must stay 8 exchanges and the
	// 96-call tool partition must remain unchanged.
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxExchanges: 64, MaxToolCalls: 96})
	limits := budget.Limits()
	if limits.MaxToolCalls != 96 {
		t.Fatalf("configured Echo tool budget = %d, want the unchanged 96", limits.MaxToolCalls)
	}
	phase := sessionPhaseCap(limits, SessionRoleReviewer, SessionPhaseChallengeReview)
	if phase.exchanges != 8 || phase.tools != 12 {
		t.Fatalf("challenge protected share = %d exchanges/%d tool calls, want the unchanged 8/12", phase.exchanges, phase.tools)
	}
	runner := AdversaryRunner{
		Sessions: SessionRunner{Budget: budget, Observations: NewObservationNamespace()},
		Reviewer: sessionReviewerConfig(),
	}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	responses := make([]llm.ChatMessage, 0, 7)
	for i := 1; i <= 6; i++ {
		responses = append(responses, adversaryToolCallMsg(fmt.Sprintf("review-call-%d", i)))
	}
	draft := adversaryAcceptDraft(candidate, "review-call-6", []string{"obs:review-obs-6"})
	responses = append(responses, llm.ChatMessage{Role: "assistant", Content: adversaryReviewJSON(t, draft)})
	chat := &adversaryChat{responses: responses}
	result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err != nil {
		t.Fatalf("challenge with exhausted exploration: %v", err)
	}
	if !result.Session.Finalized {
		t.Fatal("challenge did not use the reserved no-tools final review response")
	}
	if chat.Calls() != 7 || result.Session.Steps != 7 {
		t.Fatalf("challenge used %d provider calls/%d exchanges, want 7/7 (six tool rounds plus the reserved final review)",
			chat.Calls(), result.Session.Steps)
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("challenge result is not valid: %v", err)
	}
	exchanges, attempts, tools, _, ok := budget.PhaseUsage(SessionRoleReviewer, SessionPhaseChallengeReview)
	if !ok || exchanges != 7 || attempts != 7 || tools != 6 {
		t.Fatalf("challenge usage = %d exchanges/%d attempts/%d tools, want 7/7/6", exchanges, attempts, tools)
	}
}

// TestChallengeBudgetNeverSpendsReservedFinalReview proves the reserved
// final-response exchange is not available to tool calls. A reviewer that
// keeps requesting tools through exploration and the finalization turn gets a
// bounded, diagnosable step-budget failure with no composable review, never a
// result composed around a missing challenge outcome.
func TestChallengeBudgetNeverSpendsReservedFinalReview(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxExchanges: 64, MaxToolCalls: 96})
	runner := AdversaryRunner{
		Sessions: SessionRunner{Budget: budget, Observations: NewObservationNamespace()},
		Reviewer: sessionReviewerConfig(),
	}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	responses := make([]llm.ChatMessage, 0, 7)
	for i := 1; i <= 7; i++ {
		responses = append(responses, adversaryToolCallMsg(fmt.Sprintf("review-call-%d", i)))
	}
	chat := &adversaryChat{responses: responses}
	result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err == nil {
		t.Fatal("challenge without a review response succeeded")
	}
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("challenge failure is not a budget denial: %v", err)
	}
	if !strings.Contains(err.Error(), "finalization response requested tool calls") {
		t.Fatalf("challenge failure is not the diagnosable finalization rejection: %v", err)
	}
	if chat.Calls() != 7 {
		t.Fatalf("challenge provider calls = %d, want 7 (six exploration rounds plus the forced no-tools finalization)", chat.Calls())
	}
	if result.SessionID != adversaryChallengePhase || result.Session.ErrorClass != ErrClassStepBudget {
		t.Fatalf("failed challenge identity/class = %q/%q, want %q/%q",
			result.SessionID, result.Session.ErrorClass, adversaryChallengePhase, ErrClassStepBudget)
	}
	// Partial state is diagnostic only: it cannot validate as a challenge
	// result and therefore cannot reach composition.
	if err := result.Validate(); err == nil {
		t.Fatal("failed challenge result validates as a completed review")
	}
	exchanges, _, tools, _, ok := budget.PhaseUsage(SessionRoleReviewer, SessionPhaseChallengeReview)
	if !ok || exchanges != 7 || tools != 6 {
		t.Fatalf("failed challenge usage = %d exchanges/%d tools, want 7/6 with the correction exchange unspent", exchanges, tools)
	}
}

// TestChallengeBudgetFailsClosedWhenShareTooSmall proves a protected share
// that cannot hold one exploration exchange, the forced final review and the
// bounded correction fails before provider traffic with a clear budget result.
func TestChallengeBudgetFailsClosedWhenShareTooSmall(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	// 16 finding exchanges partition to a 2-exchange challenge share, one
	// short of the minimum review allocation.
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxExchanges: 16, MaxToolCalls: 96})
	if got := sessionPhaseCap(budget.Limits(), SessionRoleReviewer, SessionPhaseChallengeReview).exchanges; got != 2 {
		t.Fatalf("challenge share = %d exchanges, want 2 for this fixture", got)
	}
	runner := AdversaryRunner{
		Sessions: SessionRunner{Budget: budget, Observations: NewObservationNamespace()},
		Reviewer: sessionReviewerConfig(),
	}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	chat := &adversaryChat{responses: []llm.ChatMessage{{
		Role:    "assistant",
		Content: adversaryReviewJSON(t, adversaryAcceptDraft(candidate, "review-call-1", nil)),
	}}}
	result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err == nil {
		t.Fatal("challenge ran with a share too small for a reserved final review")
	}
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("too-small share is not reported as a budget result: %v", err)
	}
	if !strings.Contains(err.Error(), "protected share is 2") {
		t.Fatalf("too-small share failure is not diagnosable: %v", err)
	}
	var be *BudgetExhaustedError
	if !errors.As(err, &be) || be.Kind != BudgetExchange || be.Role != SessionRoleReviewer ||
		be.Phase != SessionPhaseChallengeReview || be.Limit != 2 {
		t.Fatalf("budget denial = %+v, want a 2-exchange reviewer/challenge denial", be)
	}
	if chat.Calls() != 0 {
		t.Fatalf("too-small share reached provider traffic: %d calls", chat.Calls())
	}
	if result.SessionID != adversaryChallengePhase || result.Session.ErrorClass != ErrClassStepBudget {
		t.Fatalf("failed challenge identity/class = %q/%q, want %q/%q",
			result.SessionID, result.Session.ErrorClass, adversaryChallengePhase, ErrClassStepBudget)
	}
	if result.Validate() == nil {
		t.Fatal("failed challenge carries an accepted review")
	}
}

// TestDisconfirmationRejectsForeignObservation proves a tool call executed in
// one challenge session cannot be replaced by another session's observation.
func TestDisconfirmationRejectsForeignObservation(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	draft := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:blind-observation"})
	draft.Findings = nil
	draft.EvidenceRefs = nil
	chat := &adversaryChat{responses: []llm.ChatMessage{{Role: "assistant", Content: adversaryReviewJSON(t, draft)}}}
	_, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err == nil || !strings.Contains(err.Error(), "independent") {
		t.Fatalf("challenge accepted a foreign observation as disconfirmation: %v", err)
	}
	if chat.Calls() < 2 || chat.Calls() > 8 {
		t.Fatalf("challenge chats = %d, want one review plus one bounded witness repair", chat.Calls())
	}
}

// TestDisconfirmationRejectsUnresolvedAttemptOutcome proves an ACCEPT cannot
// silently discard a decisive attempt that found a counterexample or remained
// inconclusive. The review contract has no unresolved remainder for this
// field, so the challenge must reject the ACCEPT itself.
func TestDisconfirmationRejectsUnresolvedAttemptOutcome(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	for _, outcome := range []DisconfirmationOutcome{DisconfirmationCounterexampleFound, DisconfirmationInconclusive} {
		t.Run(string(outcome), func(t *testing.T) {
			draft := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
			draft.DisconfirmationAttempts[0].Outcome = outcome
			chat := &adversaryChat{responses: []llm.ChatMessage{
				adversaryToolCallMsg("review-call-1"),
				{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
			}}
			result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
				SessionID: adversaryChallengePhase,
				Client:    chat,
				Tools:     &adversaryTools{},
			})
			if err == nil || !strings.Contains(err.Error(), "unresolved disconfirmation outcome") {
				t.Fatalf("challenge accepted ACCEPT with %s outcome: %v", outcome, err)
			}
			if result.Review.Decision != "" {
				t.Fatalf("rejected ACCEPT was still returned: %+v", result.Review)
			}
			if chat.Calls() != 2 {
				t.Fatalf("challenge chats = %d, want one fixed sequence", chat.Calls())
			}
		})
	}
}

// TestAdversaryPreservesBlindMaterialUncertainty proves material uncertainty
// in the sealed blind assessment is preserved as dissent and blocks ACCEPT,
// even when the blind verdict happens to match the candidate.
func TestAdversaryPreservesBlindMaterialUncertainty(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	blindAssessment := agentContractValidBlindAssessment()
	blindAssessment.Confidence.MaterialUncertainties = []string{"a build-selected alternative implementation remains unchecked"}
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, blindAssessment, adversaryBlindSession)

	draft := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
	chat := &adversaryChat{responses: []llm.ChatMessage{
		adversaryToolCallMsg("review-call-1"),
		{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
	}}
	result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err != nil {
		t.Fatalf("blind material uncertainty should downgrade ACCEPT to UNCERTAIN, not fail: %v", err)
	}
	if result.Review.Decision != AdversarialReviewUncertain {
		t.Fatalf("decision = %s, want UNCERTAIN over blind material uncertainty", result.Review.Decision)
	}
	if !result.BlindDissented || len(result.BlindDissentReasons) == 0 {
		t.Fatal("blind material uncertainty was not preserved")
	}
}

// TestAdversaryBlindDissentPrecedesWitnessChecks: a sealed dissent must be
// applied before the ACCEPT-only independent-witness gate. Otherwise an
// ACCEPT with no witness burns the correction turn and can publish FAILED
// instead of the promised human-review outcome.
func TestAdversaryBlindDissentPrecedesWitnessChecks(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	blindAssessment := adversaryCloneAssessment(t, candidate)
	blindAssessment.Verdict = VerdictExploitable
	blindAssessment.Summary = "the blind inspection found a reachable vulnerable path"
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, blindAssessment, adversaryBlindSession)
	draft := adversaryAcceptDraft(candidate, "foreign-call", []string{"obs:foreign"})
	chat := &adversaryChat{responses: []llm.ChatMessage{
		{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
	}}
	result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
		SessionID: adversaryChallengePhase,
		Client:    chat,
		Tools:     &adversaryTools{},
	})
	if err != nil {
		t.Fatalf("blind dissent was normalized after witness checks: %v", err)
	}
	if result.Review.Decision != AdversarialReviewUncertain {
		t.Fatalf("decision = %s, want UNCERTAIN", result.Review.Decision)
	}
	if chat.Calls() != 1 {
		t.Fatalf("challenge spent a witness-repair turn after blind dissent: calls=%d", chat.Calls())
	}
}

// TestAdversaryPreservesBlindDissent proves a prose-ACCEPT cannot erase a
// different sealed blind verdict, and a DISAGREE retains the blind dissent.
func TestAdversaryPreservesBlindDissent(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	blindAssessment := adversaryCloneAssessment(t, candidate)
	blindAssessment.Verdict = VerdictExploitable
	blindAssessment.Summary = "the blind inspection found a reachable vulnerable path"
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, blindAssessment, adversaryBlindSession)

	t.Run("ACCEPT becomes UNCERTAIN", func(t *testing.T) {
		draft := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
		chat := &adversaryChat{responses: []llm.ChatMessage{
			adversaryToolCallMsg("review-call-1"),
			{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
		}}
		result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
			SessionID: adversaryChallengePhase,
			Client:    chat,
			Tools:     &adversaryTools{},
		})
		if err != nil {
			t.Fatalf("blind dissent was not preserved as a conservative result: %v", err)
		}
		if result.Review.Decision != AdversarialReviewUncertain {
			t.Fatalf("decision = %s, want UNCERTAIN over blind dissent", result.Review.Decision)
		}
		if !result.BlindDissented || len(result.BlindDissentReasons) == 0 {
			t.Fatal("blind dissent was not preserved")
		}
	})

	t.Run("DISAGREE is preserved", func(t *testing.T) {
		draft := adversarialReviewDraft{
			SchemaVersion:    AdversarialReviewSchemaVersion,
			ReviewedClaimIDs: adversaryDecisiveIDs(candidate),
			Decision:         AdversarialReviewDisagree,
			Verdict:          VerdictExploitable,
			Confidence: DecisionConfidence{
				Level:  DecisionConfidenceMedium,
				Reason: "the blind inspection and an independent source review found a reachable path",
			},
			DisconfirmationAttempts: []DisconfirmationAttempt{{
				ClaimID: "c1", Method: DisconfirmationTargetedToolCall,
				Description: "traced the alternative implementation path", ToolCallID: "review-call-2",
				Outcome: DisconfirmationCounterexampleFound,
			}},
			Findings: []ReviewFinding{{
				ID: "review-finding-1", ClaimID: "c1",
				Statement:          "an alternative implementation reaches the affected behavior",
				MaterialUnresolved: true,
				EvidenceRefs:       []string{"obs:review-obs-1"},
			}},
			RemainingUncertainties: []string{"which build selects the alternative implementation"},
		}
		chat := &adversaryChat{responses: []llm.ChatMessage{{Role: "assistant", Content: adversaryReviewJSON(t, draft)}}}
		result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
			SessionID: adversaryChallengePhase,
			Client:    chat,
			Tools:     &adversaryTools{},
		})
		if err != nil {
			t.Fatalf("disagreeing review: %v", err)
		}
		if result.Review.Decision != AdversarialReviewDisagree {
			t.Fatalf("decision = %s, want DISAGREE", result.Review.Decision)
		}
		if !result.BlindDissented || len(result.BlindDissentReasons) == 0 {
			t.Fatal("blind dissent was discarded from the preserved result")
		}
		if len(result.Review.Findings) != 1 || !result.Review.Findings[0].MaterialUnresolved || len(result.Review.RemainingUncertainties) == 0 {
			t.Fatal("unresolved challenge was not preserved")
		}
		if err := result.Validate(); err != nil {
			t.Fatalf("preserved dissent result invalid: %v", err)
		}
	})
}

// TestAdversaryRejectsUnresolvedAccept proves an ACCEPT cannot carry a
// material unresolved finding or remaining uncertainty even when its prose
// verdict matches the candidate.
func TestAdversaryRejectsUnresolvedAccept(t *testing.T) {
	pinned := adversaryPinnedCase()
	candidate := agentContractValidAssessment()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	sealed := adversarySealBlind(t, runner, pinned, agentContractValidBlindAssessment(), adversaryBlindSession)

	base := func() adversarialReviewDraft {
		return adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
	}
	cases := map[string]struct {
		mutate  func(*adversarialReviewDraft)
		wantErr string
	}{
		"medium confidence accept": {
			mutate: func(d *adversarialReviewDraft) {
				d.Confidence.Level = DecisionConfidenceMedium
			},
			wantErr: "HIGH",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			draft := base()
			tc.mutate(&draft)
			chat := &adversaryChat{responses: []llm.ChatMessage{
				adversaryToolCallMsg("review-call-1"),
				{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
			}}
			_, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
				SessionID: adversaryChallengePhase,
				Client:    chat,
				Tools:     &adversaryTools{},
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("challenge accepted unresolved ACCEPT: %v", err)
			}
			if chat.Calls() != 2 {
				t.Fatalf("review chats = %d, want one fixed sequence", chat.Calls())
			}
		})
	}

	// An ACCEPT that itself declares a material unresolved finding is
	// contradictory; code records UNCERTAIN and preserves the finding.
	t.Run("material unresolved finding degrades to uncertain", func(t *testing.T) {
		draft := base()
		draft.Findings[0].MaterialUnresolved = true
		chat := &adversaryChat{responses: []llm.ChatMessage{
			adversaryToolCallMsg("review-call-1"),
			{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
		}}
		result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
			SessionID: adversaryChallengePhase,
			Client:    chat,
			Tools:     &adversaryTools{},
		})
		if err != nil {
			t.Fatalf("material unresolved ACCEPT was not conservatively classified: %v", err)
		}
		if result.Review.Decision != AdversarialReviewUncertain {
			t.Fatalf("decision = %s, want UNCERTAIN", result.Review.Decision)
		}
		if len(result.Review.RemainingUncertainties) == 0 {
			t.Fatal("material unresolved finding was discarded")
		}
	})

	// An ACCEPT that itself declares a remaining uncertainty is contradictory;
	// code records the conservative UNCERTAIN decision instead of accepting it.
	t.Run("remaining uncertainty degrades to uncertain", func(t *testing.T) {
		draft := base()
		draft.RemainingUncertainties = []string{"a generated artifact might compile the vulnerable implementation"}
		chat := &adversaryChat{responses: []llm.ChatMessage{
			adversaryToolCallMsg("review-call-1"),
			{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
		}}
		result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
			SessionID: adversaryChallengePhase,
			Client:    chat,
			Tools:     &adversaryTools{},
		})
		if err != nil {
			t.Fatalf("contradictory ACCEPT was not conservatively classified: %v", err)
		}
		if result.Review.Decision != AdversarialReviewUncertain {
			t.Fatalf("decision = %s, want UNCERTAIN", result.Review.Decision)
		}
		if len(result.Review.RemainingUncertainties) == 0 {
			t.Fatal("remaining uncertainty was discarded")
		}
	})
}

type adversaryMechanismFixture struct {
	name            string
	summary         string
	claim           string
	prerequisite    string
	necessity       string
	strongest       string
	alternative     string
	setAlternatives func(*NegativeArgument, string)
}

// TestAdversaryGenericMechanisms exercises configuration override, indirect
// dependency path, alternative implementation and generated-artifact reasoning
// with generic fixtures only. No product, CVE or runtime case label selects
// behavior.
func TestAdversaryGenericMechanisms(t *testing.T) {
	fixtures := []adversaryMechanismFixture{
		{
			name:         "configuration override",
			summary:      "the effective configuration selects the guarded implementation",
			claim:        "the recorded deployment configuration overrides the vulnerable default",
			prerequisite: "the vulnerable default remains effective at runtime",
			necessity:    "the affected behavior is compiled only under the vulnerable default path",
			strongest:    "an effective configuration value outside the captured set still selects the vulnerable default",
			alternative:  "an operator configuration override selects the guarded implementation",
			setAlternatives: func(n *NegativeArgument, v string) {
				n.AlternativeConfigurationPaths = []string{v}
			},
		},
		{
			name:         "indirect dependency path",
			summary:      "the indirect dependency path is absent from the selected build",
			claim:        "no indirect dependency path reaches the affected function in the selected build",
			prerequisite: "an indirect dependency edge links the product to the affected function",
			necessity:    "the advisory requires invocation through any linked dependency edge",
			strongest:    "a transitive module edge outside the captured graph reaches the affected function",
			alternative:  "an indirect dependency edge through a generated client reaches the affected function",
			setAlternatives: func(n *NegativeArgument, v string) {
				n.AlternativeDispatchPaths = []string{v}
			},
		},
		{
			name:         "alternative implementation",
			summary:      "the build selects an alternative implementation of the affected interface",
			claim:        "the affected interface is implemented by the guarded alternative in the selected build",
			prerequisite: "the vulnerable implementation is selected at build time",
			necessity:    "the affected behavior exists only when the vulnerable implementation is linked",
			strongest:    "a build tag outside the captured set selects the vulnerable implementation",
			alternative:  "an alternative implementation chosen by a build constraint replaces the vulnerable type",
			setAlternatives: func(n *NegativeArgument, v string) {
				n.AlternativeImplementations = []string{v}
			},
		},
		{
			name:         "generated artifact",
			summary:      "the affected code exists only in a generated artifact that is not shipped",
			claim:        "the generated artifact is not part of the shipped binary or runtime image",
			prerequisite: "the generated artifact is compiled or shipped with the product",
			necessity:    "the affected behavior is emitted only into that generated artifact",
			strongest:    "a generated source file outside the captured set is compiled into the shipped binary",
			alternative:  "a generator template emits the affected implementation into a shipped artifact",
			setAlternatives: func(n *NegativeArgument, v string) {
				n.GeneratedArtifactsConsidered = []string{v}
			},
		},
	}
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			candidate := agentContractValidAssessment()
			candidate.Summary = fixture.summary
			candidate.Claims[0].Statement = fixture.claim
			candidate.NegativeArgument.Prerequisite = fixture.prerequisite
			candidate.NegativeArgument.Necessity = fixture.necessity
			candidate.NegativeArgument.StrongestCounterexample = fixture.strongest
			fixture.setAlternatives(candidate.NegativeArgument, fixture.alternative)
			blind := adversaryCloneAssessment(t, candidate)
			blind.Summary = "the blind inspection independently checked: " + fixture.summary

			pinned := adversaryPinnedCase()
			sealed := adversarySealBlind(t, runner, pinned, blind, adversaryBlindSession)
			draft := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
			chat := &adversaryChat{responses: []llm.ChatMessage{
				adversaryToolCallMsg("review-call-1"),
				{Role: "assistant", Content: adversaryReviewJSON(t, draft)},
			}}
			result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
				SessionID: adversaryChallengePhase,
				Client:    chat,
				Tools:     &adversaryTools{},
			})
			if err != nil {
				t.Fatalf("challenge: %v", err)
			}
			if result.Review.Decision != AdversarialReviewAccept {
				t.Fatalf("decision = %s, want ACCEPT", result.Review.Decision)
			}
			if !strings.Contains(chat.requests[len(chat.requests)-1][1].Content, fixture.claim) {
				t.Fatal("challenge packet does not carry the decisive claim")
			}
			if !strings.Contains(chat.requests[len(chat.requests)-1][1].Content, fixture.alternative) {
				t.Fatal("challenge packet does not carry the considered alternative")
			}
			if !strings.Contains(chat.systems[0], "alternative configuration overrides, indirect dependency paths, alternative implementations") {
				t.Fatal("challenge prompt does not force alternative enumeration")
			}
		})
	}
}

// adversaryTwoClaimCandidate builds a generic candidate whose decisive
// closure has two claims: c1 and c2 depending on c1.
func adversaryTwoClaimCandidate() AgentAssessment {
	candidate := agentContractValidAssessment()
	second := candidate.Claims[0]
	second.ID = "c2"
	second.Statement = "the guarded implementation is the one selected by the captured configuration"
	second.DependsOn = []string{"c1"}
	candidate.Claims = append(candidate.Claims, second)
	candidate.NegativeArgument.SupportingClaimIDs = []string{"c1", "c2"}
	candidate.ProposedAction.DecisiveClaimIDs = []string{"c1", "c2"}
	return candidate
}

// TestChallengeDerivationArtifactReproducible locks the provenance contract
// for code-owned review changes: raw reviewer output is preserved, the
// effective review is derived deterministically, and the challenge artifact
// reconstruction/replay gate agrees with the live result. The final
// resolution stays conservative in every downgraded case.
func TestChallengeDerivationArtifactReproducible(t *testing.T) {
	baseCandidate := agentContractValidAssessment()
	plainBlind := agentContractValidBlindAssessment()
	cases := []struct {
		name      string
		blind     func() AgentAssessment
		raw       func(AgentAssessment, AgentAssessment) AdversarialReview
		wantHuman bool
	}{
		{
			name: "ACCEPT plus sealed blind dissent",
			blind: func() AgentAssessment {
				a := plainBlind
				a.Verdict = VerdictExploitable
				a.Summary = "blind found a reachable path"
				return a
			},
			raw: func(candidate, blind AgentAssessment) AdversarialReview {
				return adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"}).review(
					CanonicalAgentAssessmentHash(candidate), CanonicalAgentAssessmentHash(blind))
			},
			wantHuman: true,
		},
		{
			name:  "ACCEPT plus remaining uncertainty",
			blind: func() AgentAssessment { return plainBlind },
			raw: func(candidate, blind AgentAssessment) AdversarialReview {
				draft := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
				draft.RemainingUncertainties = []string{"a build-selected alternative remains unmeasured"}
				return draft.review(CanonicalAgentAssessmentHash(candidate), CanonicalAgentAssessmentHash(blind))
			},
			wantHuman: true,
		},
		{
			name:  "ACCEPT plus material unresolved finding",
			blind: func() AgentAssessment { return plainBlind },
			raw: func(candidate, blind AgentAssessment) AdversarialReview {
				draft := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
				draft.Findings = []ReviewFinding{{ID: "unresolved", ClaimID: draft.ReviewedClaimIDs[0], Statement: "a build-selected alternative remains unresolved", MaterialUnresolved: true, EvidenceRefs: []string{"obs:review-obs-1"}}}
				return draft.review(CanonicalAgentAssessmentHash(candidate), CanonicalAgentAssessmentHash(blind))
			},
			wantHuman: true,
		},
		{
			name:  "plain valid ACCEPT",
			blind: func() AgentAssessment { return plainBlind },
			raw: func(candidate, blind AgentAssessment) AdversarialReview {
				return adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"}).review(
					CanonicalAgentAssessmentHash(candidate), CanonicalAgentAssessmentHash(blind))
			},
			wantHuman: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidate := baseCandidate
			blind := tc.blind()
			runner := AdversaryRunner{Reviewer: sessionReviewerConfig()}
			sealed := adversarySealBlind(t, runner, pinnedForBlind(t, candidate), blind, adversaryBlindSession)
			raw := tc.raw(candidate, blind)
			chat := &adversaryChat{responses: []llm.ChatMessage{
				adversaryToolCallMsg("review-call-1"),
				{Role: "assistant", Content: adversaryReviewJSON(t, adversarialReviewDraft{
					SchemaVersion: raw.SchemaVersion, ReviewedClaimIDs: raw.ReviewedClaimIDs,
					Decision: raw.Decision, Verdict: raw.Verdict, Confidence: raw.Confidence,
					DisconfirmationAttempts: raw.DisconfirmationAttempts, Findings: raw.Findings,
					RemainingUncertainties: raw.RemainingUncertainties,
				})},
			}}
			result, err := runner.Challenge(context.Background(), pinnedForBlind(t, candidate), candidate, sealed, adversaryReport(candidate), SessionInput{
				SessionID: adversaryChallengePhase, Client: chat, Tools: &adversaryTools{},
			})
			if err != nil {
				t.Fatalf("challenge: %v", err)
			}
			if result.RawReview.Decision != AdversarialReviewAccept {
				t.Fatalf("raw review decision = %s, want ACCEPT", result.RawReview.Decision)
			}
			if err := result.Validate(); err != nil {
				t.Fatalf("challenge result invalid: %v", err)
			}
			if err := validateChallengeFinalContent(result, candidate, blind); err != nil {
				t.Fatalf("artifact reconstruction: %v", err)
			}
			// Exercise the exact serialized raw/effective review forms the
			// artifact writer persists, then replay the reconstruction gate.
			rawData, rawRef, err := agentFileFor(result.RawReview, AgentReviewRawFileName, AdversarialReviewSchemaVersion)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyAgentArtifactContent(rawRef, rawData); err != nil {
				t.Fatalf("raw artifact verifier rejected model output: %v", err)
			}
			effectiveData, _, err := agentFileFor(result.Review, AgentReviewFileName, AdversarialReviewSchemaVersion)
			if err != nil {
				t.Fatal(err)
			}
			rawDecoded, err := decodeRawAdversarialReview(rawData)
			if err != nil {
				t.Fatal(err)
			}
			var effectiveDecoded AdversarialReview
			if err := strictAgentJSON(effectiveData, &effectiveDecoded); err != nil {
				t.Fatal(err)
			}
			reconstructed := result
			reconstructed.RawReview = rawDecoded
			reconstructed.RawReviewHash = CanonicalAdversarialReviewHash(rawDecoded)
			reconstructed.Review = effectiveDecoded
			reconstructed.ReviewHash = CanonicalAdversarialReviewHash(effectiveDecoded)
			if err := reconstructed.Validate(); err != nil {
				t.Fatalf("serialized artifact challenge result: %v", err)
			}
			if err := validateChallengeFinalContent(reconstructed, candidate, blind); err != nil {
				t.Fatalf("serialized artifact reconstruction: %v", err)
			}
			if !tc.wantHuman {
				if result.Review.Decision != AdversarialReviewAccept || result.RawReviewHash != result.ReviewHash || len(result.ReviewDerivation) != 0 {
					t.Fatalf("plain ACCEPT derivation = %+v", result)
				}
				in := agentContractValidInput()
				in.Investigator = candidate
				in.BlindAssessment = &blind
				in.Review = &result.Review
				in.Verification = resolutionTestVerificationReport(candidate, blind, in.FindingID, in.Scope.SnapshotHash, in.BuildContext, ClaimCheckUnverified)
				got, err := ResolveAgentDecision(in)
				if err != nil {
					t.Fatalf("resolve: %v", err)
				}
				if got.Outcome != ResolutionOutcomeDecided || !got.Authorized {
					t.Fatalf("plain ACCEPT did not authorize: %+v", got)
				}
				return
			}
			if result.Review.Decision != AdversarialReviewUncertain || result.RawReviewHash == result.ReviewHash || len(result.ReviewDerivation) == 0 {
				t.Fatalf("downgraded review = %+v", result)
			}
			in := agentContractValidInput()
			in.Investigator = candidate
			in.BlindAssessment = &blind
			in.Review = &result.Review
			in.Verification = resolutionTestVerificationReport(candidate, blind, in.FindingID, in.Scope.SnapshotHash, in.BuildContext, ClaimCheckUnverified)
			got, err := ResolveAgentDecision(in)
			if err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if got.Outcome != ResolutionOutcomeHumanRequired || got.Authorized {
				t.Fatalf("conservative resolution = %+v", got)
			}
		})
	}
}

// pinnedForBlind builds the fixture case used by blind sealing.
func pinnedForBlind(t *testing.T, candidate AgentAssessment) *PinnedCase {
	t.Helper()
	return adversaryPinnedCase()
}

// coverageCandidate extends the valid negative fixture with two additional
// decisive claims so a review can omit ids without being structurally
// invalid.
func coverageCandidate() AgentAssessment {
	a := agentContractValidAssessment()
	a.Claims = append(a.Claims,
		Claim{ID: "c5", Statement: "decisive premise five", Basis: PremiseMeasured, Subject: "subject five", Scope: "captured build", DecisionRelevant: true, EvidenceRefs: []string{"ev-1"}},
		Claim{ID: "c6", Statement: "decisive premise six", Basis: PremiseMeasured, Subject: "subject six", Scope: "captured build", DecisionRelevant: true, EvidenceRefs: []string{"ev-1"}},
		Claim{ID: "c7", Statement: "decisive premise seven", Basis: PremiseMeasured, Subject: "subject seven", Scope: "captured build", DecisionRelevant: true, EvidenceRefs: []string{"ev-1"}},
	)
	a.NegativeArgument.SupportingClaimIDs = []string{"c1", "c5", "c6", "c7"}
	a.ProposedAction.DecisiveClaimIDs = []string{"c1", "c5", "c6", "c7"}
	return a
}

func TestChallengeCoverageCorrection(t *testing.T) {
	candidate := coverageCandidate()
	if err := ValidateAgentAssessment(candidate); err != nil {
		t.Fatalf("coverage candidate invalid: %v", err)
	}
	blind := agentContractValidBlindAssessment()
	runner := AdversaryRunner{Reviewer: sessionReviewerConfig(), Sessions: SessionRunner{Observations: NewObservationNamespace()}}
	pinned := adversaryPinnedCase()
	sealed := adversarySealBlind(t, runner, pinned, blind, adversaryBlindSession)
	full := adversaryAcceptDraft(candidate, "review-call-1", []string{"obs:review-obs-1"})
	missing := full
	missing.ReviewedClaimIDs = []string{"c1"}
	corrected := full
	corrected.ReviewedClaimIDs = adversaryDecisiveIDs(candidate)
	runFixture := func(responses ...llm.ChatMessage) (*adversaryChat, ChallengeResult, error) {
		chat := &adversaryChat{responses: responses}
		result, err := runner.Challenge(context.Background(), pinned, candidate, sealed, adversaryReport(candidate), SessionInput{
			SessionID: adversaryChallengePhase, Client: chat, Tools: &adversaryTools{},
		})
		return chat, result, err
	}
	t.Run("missing ids corrected once", func(t *testing.T) {
		chat, result, err := runFixture(
			adversaryToolCallMsg("review-call-1"),
			llm.ChatMessage{Role: "assistant", Content: adversaryReviewJSON(t, missing)},
			llm.ChatMessage{Role: "assistant", Content: adversaryReviewJSON(t, corrected)},
		)
		if err != nil {
			t.Fatalf("coverage correction failed: %v", err)
		}
		if !sameStringSetList(result.Review.ReviewedClaimIDs, adversaryDecisiveIDs(candidate)) {
			t.Fatalf("corrected ids = %v", result.Review.ReviewedClaimIDs)
		}
		if result.RawReviewHash != result.ReviewHash {
			t.Fatal("coverage correction should not derive a different effective review")
		}
		if err := validateChallengeFinalContent(result, candidate, blind); err != nil {
			t.Fatalf("artifact reconstruction: %v", err)
		}
		if chat.Calls() != 3 {
			t.Fatalf("challenge calls = %d, want initial tool+review plus one correction", chat.Calls())
		}
		last := chat.requests[len(chat.requests)-1][len(chat.requests[len(chat.requests)-1])-1].Content
		for _, id := range []string{"c5", "c6", "c7"} {
			if !strings.Contains(last, id) {
				t.Fatalf("coverage correction message lacks %s: %s", id, last)
			}
		}
	})
	t.Run("correction still missing is terminal", func(t *testing.T) {
		_, result, err := runFixture(
			adversaryToolCallMsg("review-call-1"),
			llm.ChatMessage{Role: "assistant", Content: adversaryReviewJSON(t, missing)},
			llm.ChatMessage{Role: "assistant", Content: adversaryReviewJSON(t, missing)},
		)
		if err == nil || !strings.Contains(err.Error(), "after coverage correction") {
			t.Fatalf("partial coverage was accepted: %v", err)
		}
		if result.Review.SchemaVersion != "" || result.Review.Decision != "" {
			t.Fatalf("terminal correction leaked an accepted review: %+v", result.Review)
		}
	})
	t.Run("correction changing content is terminal", func(t *testing.T) {
		changed := corrected
		changed.Confidence.Reason = "a different review rationale"
		changed.Findings = nil
		_, result, err := runFixture(
			adversaryToolCallMsg("review-call-1"),
			llm.ChatMessage{Role: "assistant", Content: adversaryReviewJSON(t, missing)},
			llm.ChatMessage{Role: "assistant", Content: adversaryReviewJSON(t, changed)},
		)
		if err == nil || !strings.Contains(err.Error(), "changed the review content") {
			t.Fatalf("coverage correction changed review content: %v", err)
		}
		if result.Review.SchemaVersion != "" {
			t.Fatalf("terminal correction leaked a review: %+v", result.Review)
		}
	})
}

func TestValidateBlindUserMessagesAllowsCompactFinalization(t *testing.T) {
	initial := "pinned case"
	messages := []llm.ChatMessage{
		{Role: "user", Content: initial},
		{Role: "user", Content: "Finalization: return one complete JSON object for this session as message content only — compact fields."},
	}
	if err := validateBlindUserMessages(messages, initial); err != nil {
		t.Fatalf("code-owned compact finalization rejected: %v", err)
	}
	messages = append(messages, llm.ChatMessage{Role: "user", Content: "caller-controlled text"})
	if err := validateBlindUserMessages(messages, initial); err == nil {
		t.Fatal("caller-controlled blind message was accepted")
	}
}
