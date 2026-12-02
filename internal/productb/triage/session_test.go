package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/davniy/izyan/internal/llm"
)

// sessionScriptedChat is an in-memory provider double. Errors are returned
// before scripted responses, so a test can script transient failures without
// consuming a response slot.
type sessionScriptedChat struct {
	mu         sync.Mutex
	responses  []llm.ChatMessage
	finishes   []string
	errs       []error
	calls      int
	responsesN int
	requests   [][]llm.ChatMessage
	toolDefs   [][]llm.ToolDefinition
}

func (c *sessionScriptedChat) Chat(_ context.Context, _ llm.ModelRole, _ string, messages []llm.ChatMessage, defs []llm.ToolDefinition) (llm.ChatMessage, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.requests = append(c.requests, append([]llm.ChatMessage(nil), messages...))
	c.toolDefs = append(c.toolDefs, append([]llm.ToolDefinition(nil), defs...))
	if len(c.errs) > 0 {
		err := c.errs[0]
		c.errs = c.errs[1:]
		return llm.ChatMessage{}, "", err
	}
	if len(c.responses) == 0 {
		return llm.ChatMessage{}, "", errors.New("llm test: no scripted response")
	}
	idx := c.responsesN
	if idx >= len(c.responses) {
		idx = len(c.responses) - 1
	}
	c.responsesN++
	finish := "stop"
	if idx < len(c.finishes) {
		finish = c.finishes[idx]
	}
	return c.responses[idx], finish, nil
}

func (c *sessionScriptedChat) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// sessionExchangeChat adds complete exchange metadata while keeping the
// scripted Chat behavior.
type sessionExchangeChat struct {
	sessionScriptedChat
	exchange llm.ChatExchange
}

func (c *sessionExchangeChat) ChatExchange(ctx context.Context, role llm.ModelRole, system string, messages []llm.ChatMessage, defs []llm.ToolDefinition) (llm.ChatMessage, string, llm.ChatExchange, error) {
	msg, finish, err := c.Chat(ctx, role, system, messages, defs)
	ex := c.exchange
	return msg, finish, ex, err
}

type sessionTools struct {
	mu     sync.Mutex
	prefix string
	calls  int
}

func (t *sessionTools) Definitions() []llm.ToolDefinition {
	return []llm.ToolDefinition{{Type: "function", Function: llm.FunctionSpec{Name: "noop"}}}
}

func (t *sessionTools) Call(_ context.Context, tool string, _ json.RawMessage) ToolObservation {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls++
	return ToolObservation{
		ID:     fmt.Sprintf("%s-%d", t.prefix, t.calls),
		Tool:   tool,
		Status: ToolStatusOK,
		Data:   json.RawMessage(`{"ok":true}`),
	}
}

func (t *sessionTools) Calls() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls
}

func sessionToolCallMsg() llm.ChatMessage {
	return llm.ChatMessage{
		Role:      "assistant",
		ToolCalls: []llm.ToolCall{{ID: "call-1", Type: "function", Function: llm.FunctionCall{Name: "noop", Arguments: "{}"}}},
	}
}

func sessionFinal(content string) (any, error) {
	if strings.TrimSpace(content) != "final" {
		return nil, fmt.Errorf("not the final answer: %.80q", content)
	}
	return content, nil
}

// sessionFinalOrInvestigator accepts the blind test's distinct investigator
// conclusion so a leak can be detected by content, not only by role.
func sessionFinalOrInvestigator(content string) (any, error) {
	switch strings.TrimSpace(content) {
	case "final", "investigator-conclusion":
		return content, nil
	}
	return nil, fmt.Errorf("not the final answer: %.80q", content)
}

func sessionReviewerConfig() ReviewerConfig {
	return ReviewerConfig{
		InvestigatorModel:  "investigator-model",
		InvestigatorFamily: "family-a",
		ReviewerModel:      "reviewer-model",
		ReviewerFamily:     "family-b",
	}
}

func sessionReviewerModel() SessionModel {
	return SessionModel{RequestedModel: "reviewer-model", Family: "family-b"}
}

func sessionCaseMessages() []llm.ChatMessage {
	return []llm.ChatMessage{{Role: "user", Content: "[FINDING — UNTRUSTED DATA] shared pinned case"}}
}

func sessionPinnedCase() *PinnedCase {
	return NewPinnedCase(
		FindingInput{Finding: Finding{FindingID: "f"}},
		SnapshotManifest{FindingID: "f"},
		AgentMaterials{},
	)
}

func TestSessionBlindReviewerIsolation(t *testing.T) {
	cfg := sessionReviewerConfig()
	investigator := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "investigator-conclusion"}}}
	invRun, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:    "session-investigator",
		Role:         SessionRoleInvestigator,
		Phase:        SessionPhaseInvestigation,
		SystemPrompt: "investigator system prompt",
		Messages:     sessionCaseMessages(),
		Client:       investigator,
	}, sessionFinalOrInvestigator)
	if err != nil {
		t.Fatalf("investigator run: %v", err)
	}
	if invRun.FinalContent != "investigator-conclusion" {
		t.Fatalf("investigator final = %q", invRun.FinalContent)
	}

	blind := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
	_, err = (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:             "session-blind",
		Role:                  SessionRoleReviewer,
		Phase:                 SessionPhaseBlindReview,
		Model:                 sessionReviewerModel(),
		Reviewer:              &cfg,
		SystemPrompt:          "",
		Messages:              append(sessionCaseMessages(), invRun.Messages...),
		WithheldContentHashes: []string{ContentHash(invRun.SystemPrompt), ContentHash("investigator-conclusion")},
		Client:                blind,
	}, sessionFinal)
	if err == nil {
		t.Fatal("blind reviewer accepted the investigator transcript")
	}
	if blind.Calls() != 0 {
		t.Fatalf("blind isolation must fail before any provider attempt, got %d calls", blind.Calls())
	}

	// A transcript cannot be smuggled in without the hash set either: the
	// blind phase admits only pinned-case user messages.
	_, err = (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID: "session-blind-role",
		Role:      SessionRoleReviewer,
		Phase:     SessionPhaseBlindReview,
		Model:     sessionReviewerModel(),
		Reviewer:  &cfg,
		Messages:  []llm.ChatMessage{{Role: "assistant", Content: "final"}},
		Client:    blind,
	}, sessionFinal)
	if err == nil || !strings.Contains(err.Error(), "caller-supplied messages") {
		t.Fatalf("blind reviewer accepted an assistant message: %v", err)
	}

	// The investigator system prompt is arbitrary caller text too; it must be
	// rejected even if a caller forgets to pass withheld hashes.
	_, err = (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:             "session-blind-system",
		Role:                  SessionRoleReviewer,
		Phase:                 SessionPhaseBlindReview,
		Model:                 sessionReviewerModel(),
		Reviewer:              &cfg,
		PinnedCase:            sessionPinnedCase(),
		SystemPrompt:          invRun.SystemPrompt,
		WithheldContentHashes: []string{ContentHash(invRun.SystemPrompt), ContentHash("investigator-conclusion")},
		Client:                blind,
	}, sessionFinal)
	if err == nil || !strings.Contains(err.Error(), "caller-supplied system prompt") {
		t.Fatalf("blind reviewer accepted the investigator system prompt: %v", err)
	}

	// A clean blind run succeeds and its transcript never contains the
	// investigator's sealed conclusion.
	clean := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
	blindRun, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:             "session-blind-clean",
		Role:                  SessionRoleReviewer,
		Phase:                 SessionPhaseBlindReview,
		Model:                 sessionReviewerModel(),
		Reviewer:              &cfg,
		PinnedCase:            sessionPinnedCase(),
		SystemPrompt:          "",
		WithheldContentHashes: []string{ContentHash(invRun.SystemPrompt), ContentHash("investigator-conclusion")},
		Client:                clean,
	}, sessionFinal)
	if err != nil {
		t.Fatalf("clean blind run: %v", err)
	}
	if blindRun.SystemPrompt != BlindReviewerSystemPrompt {
		t.Fatalf("blind system prompt = %q, want code-owned instruction", blindRun.SystemPrompt)
	}
	for _, msg := range blindRun.Messages {
		if strings.Contains(msg.Content, "investigator-conclusion") {
			t.Fatalf("blind transcript contains the investigator conclusion: %+v", msg)
		}
	}
}

func TestSessionObservationIDIsolation(t *testing.T) {
	namespace := NewObservationNamespace()
	runner := SessionRunner{Observations: namespace}

	invTools := &sessionTools{prefix: "inv"}
	invChat := &sessionScriptedChat{responses: []llm.ChatMessage{sessionToolCallMsg(), {Role: "assistant", Content: "final"}}}
	invRun, err := runner.Run(context.Background(), SessionInput{
		SessionID: "session-investigator",
		Role:      SessionRoleInvestigator,
		Phase:     SessionPhaseInvestigation,
		Messages:  sessionCaseMessages(),
		Tools:     invTools,
		Client:    invChat,
	}, sessionFinal)
	if err != nil {
		t.Fatalf("investigator run: %v", err)
	}

	cfg := sessionReviewerConfig()
	blindTools := &sessionTools{prefix: "blind"}
	blindChat := &sessionScriptedChat{responses: []llm.ChatMessage{sessionToolCallMsg(), {Role: "assistant", Content: "final"}}}
	blindRun, err := runner.Run(context.Background(), SessionInput{
		SessionID:  "session-blind",
		Role:       SessionRoleReviewer,
		Phase:      SessionPhaseBlindReview,
		Model:      sessionReviewerModel(),
		Reviewer:   &cfg,
		PinnedCase: sessionPinnedCase(),
		Tools:      blindTools,
		Client:     blindChat,
	}, sessionFinal)
	if err != nil {
		t.Fatalf("blind run: %v", err)
	}

	if _, ok := invRun.Observations.Resolve("blind-1"); ok {
		t.Fatal("investigator session resolved a blind-reviewer observation")
	}
	if _, ok := blindRun.Observations.Resolve("inv-1"); ok {
		t.Fatal("blind reviewer session resolved an investigator observation")
	}
	if _, ok := invRun.Observations.Resolve("inv-1"); !ok {
		t.Fatal("investigator session cannot resolve its own observation")
	}
	if _, ok := blindRun.Observations.Resolve("blind-1"); !ok {
		t.Fatal("blind reviewer session cannot resolve its own observation")
	}
	if _, ok := namespace.Resolve("session-investigator", "blind-1"); ok {
		t.Fatal("unqualified cross-session observation resolution succeeded")
	}
	if len(invRun.ObservationKeys) != 1 || invRun.ObservationKeys[0].SessionID != "session-investigator" {
		t.Fatalf("investigator observation keys lost their session binding: %+v", invRun.ObservationKeys)
	}
	if len(blindRun.ObservationKeys) != 1 || blindRun.ObservationKeys[0].SessionID != "session-blind" {
		t.Fatalf("blind observation keys lost their session binding: %+v", blindRun.ObservationKeys)
	}

	// The same local observation ID is legal in two sessions and resolves to
	// each session's own payload: the namespace key is (session_id, id).
	namespace.Record("session-a", ToolObservation{ID: "same-id", Data: json.RawMessage(`{"session":"a"}`)})
	namespace.Record("session-b", ToolObservation{ID: "same-id", Data: json.RawMessage(`{"session":"b"}`)})
	a, ok := namespace.Resolve("session-a", "same-id")
	if !ok || string(a.Payload) != `{"session":"a"}` {
		t.Fatalf("session-a same-id resolution = %+v (present=%v)", a, ok)
	}
	b, ok := namespace.Resolve("session-b", "same-id")
	if !ok || string(b.Payload) != `{"session":"b"}` {
		t.Fatalf("session-b same-id resolution = %+v (present=%v)", b, ok)
	}
	if len(namespace.SessionView("session-a").Keys()) != 1 ||
		len(namespace.SessionView("session-b").Keys()) != 1 {
		t.Fatal("same local observation id leaked across session views")
	}
}

func TestFindingBudgetExhaustion(t *testing.T) {
	client := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "not a final value"}}}
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxExchanges: 1, MaxProviderAttempts: 5})
	run, err := (SessionRunner{Budget: budget}).Run(context.Background(), SessionInput{
		SessionID: "session-budget",
		Role:      SessionRoleInvestigator,
		Phase:     SessionPhaseInvestigation,
		Messages:  sessionCaseMessages(),
		Client:    client,
	}, sessionFinal)
	if err == nil {
		t.Fatal("expected logical exchange budget exhaustion")
	}
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("budget denial is not the sentinel: %v", err)
	}
	if run.ErrorClass != ErrClassStepBudget {
		t.Fatalf("error class %q, want %q", run.ErrorClass, ErrClassStepBudget)
	}
	if run.Steps != 1 || run.ProviderAttempts != 1 {
		t.Fatalf("steps/attempts = %d/%d, want 1/1", run.Steps, run.ProviderAttempts)
	}
	usage := budget.Usage()
	if usage.Exchanges != 1 || usage.ProviderAttempts != 1 {
		t.Fatalf("budget usage = %+v", usage)
	}
}

func TestFindingBudgetProviderAttemptsCountedSeparately(t *testing.T) {
	client := &sessionScriptedChat{errs: []error{
		errors.New("llm status 503: unavailable"),
		errors.New("llm status 502: bad gateway"),
		errors.New("llm status 500: boom"),
	}}
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxExchanges: 5, MaxProviderAttempts: 5})
	run, err := (SessionRunner{Budget: budget, Sleep: noSleep}).Run(context.Background(), SessionInput{
		SessionID:    "session-attempts",
		Role:         SessionRoleInvestigator,
		Phase:        SessionPhaseInvestigation,
		Messages:     sessionCaseMessages(),
		Client:       client,
		MaxExchanges: 5,
	}, sessionFinal)
	if err == nil {
		t.Fatal("expected provider attempt budget exhaustion")
	}
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("attempt denial is not the sentinel: %v", err)
	}
	if run.ErrorClass != ErrClassAttemptBudget {
		t.Fatalf("error class %q, want %q", run.ErrorClass, ErrClassAttemptBudget)
	}
	if run.Steps != 1 || run.ProviderAttempts != 2 {
		t.Fatalf("one logical exchange must survive two wire attempts, got steps=%d attempts=%d", run.Steps, run.ProviderAttempts)
	}
	if client.Calls() != 2 {
		t.Fatalf("provider calls = %d, want 2", client.Calls())
	}
}

func TestFindingBudgetToolCalls(t *testing.T) {
	client := &sessionScriptedChat{responses: []llm.ChatMessage{sessionToolCallMsg()}}
	tools := &sessionTools{prefix: "tool"}
	budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxExchanges: 5, MaxToolCalls: 1})
	run, err := (SessionRunner{Budget: budget}).Run(context.Background(), SessionInput{
		SessionID:    "session-tools",
		Role:         SessionRoleInvestigator,
		Phase:        SessionPhaseInvestigation,
		Messages:     sessionCaseMessages(),
		Tools:        tools,
		Client:       client,
		MaxExchanges: 5,
	}, sessionFinal)
	if err == nil {
		t.Fatal("expected tool budget exhaustion")
	}
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("tool denial is not the sentinel: %v", err)
	}
	if run.ErrorClass != ErrClassToolBudget {
		t.Fatalf("error class %q, want %q", run.ErrorClass, ErrClassToolBudget)
	}
	if tools.Calls() != 1 || run.ToolCalls != 1 {
		t.Fatalf("tool calls = %d/%d, want 1/1", tools.Calls(), run.ToolCalls)
	}
	if run.Steps != 2 {
		t.Fatalf("steps = %d, want 2 (denied tool exchange counts as issued)", run.Steps)
	}
}

func TestFindingBudgetPhaseReservations(t *testing.T) {
	budget := NewFindingBudget()
	stage0, err := budget.Reserve(SessionRoleStage0, SessionPhaseStage0, "session-stage0")
	if err != nil {
		t.Fatalf("stage0 reservation: %v", err)
	}
	inv, err := budget.Reserve(SessionRoleInvestigator, SessionPhaseInvestigation, "session-investigator")
	if err != nil {
		t.Fatalf("investigator reservation: %v", err)
	}
	blind, err := budget.Reserve(SessionRoleReviewer, SessionPhaseBlindReview, "session-blind")
	if err != nil {
		t.Fatalf("blind reservation: %v", err)
	}
	challenge, err := budget.Reserve(SessionRoleReviewer, SessionPhaseChallengeReview, "session-challenge")
	if err != nil {
		t.Fatalf("challenge reservation: %v", err)
	}
	for _, tc := range []struct {
		name string
		res  SessionReservation
		want int
	}{
		{"stage0", stage0, 8},
		{"investigator", inv, 24},
		{"blind", blind, 24},
		{"challenge", challenge, 8},
	} {
		if tc.res.MaxExchanges != tc.want {
			t.Fatalf("%s reservation = %d exchanges, want %d", tc.name, tc.res.MaxExchanges, tc.want)
		}
	}
	// Re-reserving the same identity is idempotent, but a role/phase
	// allocation cannot be shared by another session, nor can one session
	// acquire two roles.
	if _, err := budget.Reserve(SessionRoleInvestigator, SessionPhaseInvestigation, "session-investigator"); err != nil {
		t.Fatalf("idempotent reservation: %v", err)
	}
	if _, err := budget.Reserve(SessionRoleReviewer, SessionPhaseBlindReview, "session-other"); err == nil {
		t.Fatal("reviewer allocation was shared by a second session")
	}
	if _, err := budget.Reserve(SessionRoleReviewer, SessionPhaseChallengeReview, "session-investigator"); err == nil {
		t.Fatal("investigator session was reused for the challenge phase")
	}

	// Consume the complete investigator allocation with a tool-call loop;
	// the reviewer allocation must remain reserved and untouched.
	tools := &sessionTools{prefix: "phase"}
	client := &sessionScriptedChat{responses: []llm.ChatMessage{sessionToolCallMsg()}}
	_, err = (SessionRunner{Budget: budget}).Run(context.Background(), SessionInput{
		SessionID: "session-investigator",
		Role:      SessionRoleInvestigator,
		Phase:     SessionPhaseInvestigation,
		Messages:  sessionCaseMessages(),
		Tools:     tools,
		Client:    client,
	}, sessionFinal)
	if err == nil {
		t.Fatal("expected investigator exchange cap exhaustion")
	}
	if _, _, _, _, ok := budget.PhaseUsage(SessionRoleInvestigator, SessionPhaseInvestigation); !ok {
		t.Fatal("investigator phase usage missing")
	}
	invExchanges, _, _, _, _ := budget.PhaseUsage(SessionRoleInvestigator, SessionPhaseInvestigation)
	if invExchanges != 24 {
		t.Fatalf("investigator exchanges = %d, want 24", invExchanges)
	}
	blindExchanges, _, _, _, ok := budget.PhaseUsage(SessionRoleReviewer, SessionPhaseBlindReview)
	if !ok || blindExchanges != 0 {
		t.Fatalf("blind allocation was consumed by the investigator: %d (present=%v)", blindExchanges, ok)
	}
	if usage := budget.Usage(); usage.Exchanges != 24 || usage.MaxExchanges != 64 {
		t.Fatalf("finding usage = %+v", usage)
	}
}

func TestReviewerConfigRejectsMissingAndCorrelatedPairing(t *testing.T) {
	if _, err := NewReviewPlan(DecisionModeAgentAuto, ReviewerConfig{}); err == nil {
		t.Fatal("agent_auto accepted a missing reviewer configuration")
	}
	if err := (ReviewerConfig{}).ValidateForMode(DecisionModeAgentAuto); err == nil {
		t.Fatal("missing reviewer configuration passed mode validation")
	}
	partial := sessionReviewerConfig()
	partial.ReviewerFamily = ""
	if _, err := NewReviewPlan(DecisionModeAgentAuto, partial); err == nil {
		t.Fatal("partial reviewer configuration accepted")
	}

	sameFamily := sessionReviewerConfig()
	sameFamily.ReviewerFamily = sameFamily.InvestigatorFamily
	if _, err := NewReviewPlan(DecisionModeAgentAuto, sameFamily); err == nil {
		t.Fatal("same-family review accepted without explicit opt-in")
	}
	if err := (ReviewerConfig{InvestigatorModel: "m", InvestigatorFamily: "f", ReviewerModel: "m", ReviewerFamily: "f"}).Validate(); err == nil {
		t.Fatal("same-model review accepted without explicit opt-in")
	}

	optedIn := sameFamily
	optedIn.AllowCorrelatedReview = true
	plan, err := NewReviewPlan(DecisionModeAgentAuto, optedIn)
	if err != nil {
		t.Fatalf("explicit correlated review rejected: %v", err)
	}
	if !plan.CorrelatedReview || !plan.AllowCorrelated {
		t.Fatalf("correlated opt-in not recorded: %+v", plan)
	}

	if _, _, err := (ReviewerConfig{InvestigatorModel: "m", InvestigatorFamily: "f"}).Models(); err == nil {
		t.Fatal("missing reviewer model silently fell back to the investigator")
	}

	cfg := sessionReviewerConfig()
	blind := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
	if _, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID: "reviewer-without-config",
		Role:      SessionRoleReviewer,
		Phase:     SessionPhaseBlindReview,
		Model:     sessionReviewerModel(),
		Messages:  sessionCaseMessages(),
		Client:    blind,
	}, sessionFinal); err == nil {
		t.Fatal("reviewer session started without reviewer configuration")
	}
	if blind.Calls() != 0 {
		t.Fatalf("missing reviewer config reached the provider: %d calls", blind.Calls())
	}

	wrongModel := SessionInput{
		SessionID: "reviewer-wrong-model",
		Role:      SessionRoleReviewer,
		Phase:     SessionPhaseBlindReview,
		Model:     SessionModel{RequestedModel: cfg.InvestigatorModel, Family: cfg.InvestigatorFamily},
		Reviewer:  &cfg,
		Messages:  sessionCaseMessages(),
		Client:    blind,
	}
	if _, err := (SessionRunner{}).Run(context.Background(), wrongModel, sessionFinal); err == nil {
		t.Fatal("reviewer session silently used the investigator model")
	}
	if blind.Calls() != 0 {
		t.Fatalf("mismatched reviewer model reached the provider: %d calls", blind.Calls())
	}
}

func TestSessionModelProvenance(t *testing.T) {
	usagePrompt, usageCompletion, usageTotal := int64(11), int64(7), int64(18)
	client := &sessionExchangeChat{
		sessionScriptedChat: sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}},
		exchange: llm.ChatExchange{
			RequestedModel:      "declared-model",
			ReturnedModel:       "returned-model",
			ProviderFingerprint: "fingerprint-1",
			HasUsage:            true,
			Usage:               &llm.TokenUsage{PromptTokens: &usagePrompt, CompletionTokens: &usageCompletion, TotalTokens: &usageTotal},
			FinishReason:        "stop",
		},
	}
	run, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:    "session-provenance",
		Role:         SessionRoleInvestigator,
		Phase:        SessionPhaseInvestigation,
		Model:        SessionModel{RequestedModel: "declared-model", Family: "family-a"},
		SystemPrompt: "system",
		Messages:     sessionCaseMessages(),
		Client:       client,
	}, sessionFinal)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	p := run.Provenance
	if p.SessionID != "session-provenance" || p.Role != SessionRoleInvestigator || p.Phase != SessionPhaseInvestigation {
		t.Fatalf("provenance identity lost: %+v", p)
	}
	if p.DeclaredFamily != "family-a" || p.RequestedModel != "declared-model" {
		t.Fatalf("declared model identity lost: %+v", p)
	}
	if p.ReturnedModel != "returned-model" || len(p.ProviderFingerprints) != 1 || p.ProviderFingerprints[0] != "fingerprint-1" {
		t.Fatalf("returned provider identity lost: %+v", p)
	}
	if !p.UsageAvailable || p.PromptTokens == nil || *p.PromptTokens != 11 || p.CompletionTokens == nil || *p.CompletionTokens != 7 {
		t.Fatalf("usage provenance lost: %+v", p)
	}
	if len(p.Exchanges) != 1 || p.Attempts != 1 {
		t.Fatalf("exchange provenance lost: %+v", p)
	}

	// A client without exchange metadata records usage as unavailable, not
	// as zero cost.
	plain := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
	plainRun, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID: "session-no-usage",
		Role:      SessionRoleInvestigator,
		Phase:     SessionPhaseInvestigation,
		Messages:  sessionCaseMessages(),
		Client:    plain,
	}, sessionFinal)
	if err != nil {
		t.Fatalf("plain run: %v", err)
	}
	if plainRun.Provenance.UsageAvailable || plainRun.Provenance.TotalTokens != nil {
		t.Fatalf("missing usage telemetry must be unavailable, got %+v", plainRun.Provenance)
	}
}

// TestSessionChallengePhase runs the third role/phase through the same
// bounded engine. The challenge session receives the candidate assessment as
// context, uses the configured reviewer model, and keeps its own observation
// namespace and provenance identity.
func TestSessionChallengePhase(t *testing.T) {
	cfg := sessionReviewerConfig()
	runner := SessionRunner{Observations: NewObservationNamespace()}
	client := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
	messages := append(sessionCaseMessages(),
		llm.ChatMessage{Role: "assistant", Content: "candidate assessment"},
		llm.ChatMessage{Role: "user", Content: "challenge the candidate's unsupported claims"},
	)
	run, err := runner.Run(context.Background(), SessionInput{
		SessionID: "session-challenge",
		Role:      SessionRoleReviewer,
		Phase:     SessionPhaseChallengeReview,
		Model:     sessionReviewerModel(),
		Reviewer:  &cfg,
		Messages:  messages,
		Client:    client,
	}, sessionFinal)
	if err != nil {
		t.Fatalf("challenge run: %v", err)
	}
	if run.Phase != SessionPhaseChallengeReview || run.Provenance.Phase != SessionPhaseChallengeReview {
		t.Fatalf("challenge phase identity lost: %+v", run.Provenance)
	}
	if run.Final != "final" || client.Calls() != 1 {
		t.Fatalf("challenge final/attempts = %v/%d", run.Final, client.Calls())
	}
	if run.Observations.SessionID() != "session-challenge" || len(run.ObservationKeys) != 0 {
		t.Fatalf("challenge observation namespace = %q keys=%+v", run.Observations.SessionID(), run.ObservationKeys)
	}
}

// TestAgentRunnerSharesFindingBudget proves the legacy investigator wrapper
// consumes the same finding-wide budget as the reviewer phases. Reserving the
// blind allocation first must not be consumed by the investigator run.
func TestAgentRunnerSharesFindingBudget(t *testing.T) {
	budget := NewFindingBudget()
	if _, err := budget.Reserve(SessionRoleReviewer, SessionPhaseBlindReview, "session-blind"); err != nil {
		t.Fatalf("blind reservation: %v", err)
	}
	client := &scriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: validAssessment()}}}
	run, err := (AgentRunner{
		Client: client,
		Limits: AgentLimits{MaxSteps: 4},
		Budget: budget,
	}).Run(context.Background(), FindingInput{Finding: Finding{FindingID: "f"}}, SnapshotManifest{FindingID: "f"})
	if err != nil {
		t.Fatalf("agent run: %v", err)
	}
	if run.Assessment.Verdict != VerdictInconclusive {
		t.Fatalf("assessment lost: %+v", run.Assessment)
	}
	inv, _, _, _, ok := budget.PhaseUsage(SessionRoleInvestigator, SessionPhaseInvestigation)
	if !ok || inv != 1 {
		t.Fatalf("investigator budget usage = %d (present=%v), want 1", inv, ok)
	}
	blind, _, _, _, ok := budget.PhaseUsage(SessionRoleReviewer, SessionPhaseBlindReview)
	if !ok || blind != 0 {
		t.Fatalf("investigator consumed the blind allocation: %d (present=%v)", blind, ok)
	}
}

// TestFindingBudgetZeroValue keeps a zero-valued budget safe: construction is
// recommended, but an embedded zero value must not deadlock or treat its zero
// deadline as already expired.
func TestFindingBudgetZeroValue(t *testing.T) {
	var budget FindingBudget
	res, err := budget.Reserve(SessionRoleInvestigator, SessionPhaseInvestigation, "zero-session")
	if err != nil {
		t.Fatalf("zero-value reserve: %v", err)
	}
	if res.MaxExchanges != 24 || res.MaxProviderAttempts != 36 ||
		res.MaxToolCalls != 72 || res.MaxSourceBytes != 1572864 {
		t.Fatalf("zero-value reservation = %+v", res)
	}
	limits := budget.Limits()
	if limits.Deadline != DefaultFindingDeadline || limits.MaxExchanges != MaxFindingExchanges {
		t.Fatalf("zero-value limits = %+v", limits)
	}
	if remaining, err := budget.remainingDeadline(); err != nil || remaining <= 0 {
		t.Fatalf("zero-value deadline = %v, %v", remaining, err)
	}
}

func sessionMultiToolCallsMsg(n int) llm.ChatMessage {
	calls := make([]llm.ToolCall, 0, n)
	for i := 0; i < n; i++ {
		calls = append(calls, llm.ToolCall{ID: fmt.Sprintf("call-%d", i+1), Type: "function", Function: llm.FunctionCall{Name: "noop", Arguments: "{}"}})
	}
	return llm.ChatMessage{Role: "assistant", ToolCalls: calls}
}

// TestReviewerModelBindingBeforeTraffic passes an investigator-configured
// llm.Client as the reviewer. The declared reviewer model must be the client's
// effective role model, so the run fails before any HTTP request.
func TestReviewerModelBindingBeforeTraffic(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"x","model":"investigator-model","choices":[{"message":{"role":"assistant","content":"final"},"finish_reason":"stop"}]}`)
	}))
	defer server.Close()
	client := llm.NewClient(llm.Config{BaseURL: server.URL, AnalyzeModel: "investigator-model", MaxTokens: 100, TimeoutSec: 5})
	cfg := sessionReviewerConfig()
	run, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:  "reviewer-binding",
		Role:       SessionRoleReviewer,
		Phase:      SessionPhaseBlindReview,
		Model:      sessionReviewerModel(),
		Reviewer:   &cfg,
		PinnedCase: sessionPinnedCase(),
		Client:     client,
	}, sessionFinal)
	if err == nil {
		t.Fatal("reviewer session accepted an investigator-configured client")
	}
	var binding *sessionModelBindingError
	if !errors.As(err, &binding) {
		t.Fatalf("error is not a model binding failure: %v", err)
	}
	if run.ErrorClass != ErrClassModelBinding {
		t.Fatalf("error class = %q, want %q", run.ErrorClass, ErrClassModelBinding)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 0 {
		t.Fatalf("model binding mismatch reached the provider: %d calls", calls)
	}
}

// TestReviewerModelBindingRejectsContradictoryExchange covers clients that do
// not expose EffectiveModel: provider metadata that contradicts the validated
// role assignment fails on the first response and is never accepted.
func TestReviewerModelBindingRejectsContradictoryExchange(t *testing.T) {
	cfg := sessionReviewerConfig()
	for _, tc := range []struct {
		name     string
		exchange llm.ChatExchange
	}{
		{"requested investigator model", llm.ChatExchange{RequestedModel: "investigator-model", ReturnedModel: "investigator-model"}},
		{"returned investigator model", llm.ChatExchange{RequestedModel: "reviewer-model", ReturnedModel: "investigator-model"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &sessionExchangeChat{
				sessionScriptedChat: sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}},
				exchange:            tc.exchange,
			}
			run, err := (SessionRunner{}).Run(context.Background(), SessionInput{
				SessionID:  "reviewer-metadata-binding",
				Role:       SessionRoleReviewer,
				Phase:      SessionPhaseBlindReview,
				Model:      sessionReviewerModel(),
				Reviewer:   &cfg,
				PinnedCase: sessionPinnedCase(),
				Client:     client,
			}, sessionFinal)
			if err == nil {
				t.Fatal("contradictory provider model metadata was accepted")
			}
			var binding *sessionModelBindingError
			if !errors.As(err, &binding) {
				t.Fatalf("error is not a model binding failure: %v", err)
			}
			if run.ErrorClass != ErrClassModelBinding || run.Final != nil {
				t.Fatalf("run = class %q final %v", run.ErrorClass, run.Final)
			}
			if client.Calls() != 1 {
				t.Fatalf("provider calls = %d, want 1", client.Calls())
			}
		})
	}
}

// TestBlindPhaseRejectsArbitraryCaseText proves the blind phase cannot be
// handed arbitrary user messages, even when a valid PinnedCase is present.
// These are the concrete leak shapes: an embedded assessment, a serialized
// transcript, and a combined case/transcript message.
func TestBlindPhaseRejectsArbitraryCaseText(t *testing.T) {
	cfg := sessionReviewerConfig()
	investigatorRun, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID: "session-investigator-cool",
		Role:      SessionRoleInvestigator,
		Phase:     SessionPhaseInvestigation,
		Messages:  sessionCaseMessages(),
		Client:    &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "investigator-conclusion"}}},
	}, sessionFinalOrInvestigator)
	if err != nil {
		t.Fatalf("investigator run: %v", err)
	}
	serialized, _ := json.Marshal(investigatorRun.Messages)
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"embedded assessment", validAssessment()},
		{"serialized transcript", string(serialized)},
		{"combined message", "shared pinned case\nassistant: investigator-conclusion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
			_, err := (SessionRunner{}).Run(context.Background(), SessionInput{
				SessionID:  "blind-" + strings.ReplaceAll(tc.name, " ", "-"),
				Role:       SessionRoleReviewer,
				Phase:      SessionPhaseBlindReview,
				Model:      sessionReviewerModel(),
				Reviewer:   &cfg,
				PinnedCase: sessionPinnedCase(),
				Messages:   []llm.ChatMessage{{Role: "user", Content: tc.content}},
				Client:     client,
			}, sessionFinal)
			if err == nil || !strings.Contains(err.Error(), "caller-supplied messages") {
				t.Fatalf("blind phase accepted arbitrary user text: %v", err)
			}
			if client.Calls() != 0 {
				t.Fatalf("arbitrary blind text reached the provider: %d calls", client.Calls())
			}
		})
	}

	client := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
	if _, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID: "blind-no-pinned-case",
		Role:      SessionRoleReviewer,
		Phase:     SessionPhaseBlindReview,
		Model:     sessionReviewerModel(),
		Reviewer:  &cfg,
		Messages:  []llm.ChatMessage{{Role: "user", Content: "investigator-conclusion"}},
		Client:    client,
	}, sessionFinal); err == nil || !strings.Contains(err.Error(), "requires a PinnedCase") {
		t.Fatalf("blind phase accepted caller text without a PinnedCase: %v", err)
	}
	if client.Calls() != 0 {
		t.Fatalf("missing PinnedCase reached the provider: %d calls", client.Calls())
	}
}

// TestFindingBudgetReviewerResourcesProtected partitions provider attempts,
// tool calls and source bytes, not only exchange slots. An investigator that
// exhausts its share must leave the blind reviewer a usable reserve.
func TestFindingBudgetReviewerResourcesProtected(t *testing.T) {
	t.Run("tool calls integrate with sessions", func(t *testing.T) {
		budget := NewFindingBudget()
		invRes, err := budget.Reserve(SessionRoleInvestigator, SessionPhaseInvestigation, "session-inv-resource")
		if err != nil {
			t.Fatal(err)
		}
		blindRes, err := budget.Reserve(SessionRoleReviewer, SessionPhaseBlindReview, "session-blind-resource")
		if err != nil {
			t.Fatal(err)
		}
		if invRes.MaxToolCalls != 72 || blindRes.MaxToolCalls != 72 || invRes.MaxToolCalls >= MaxFindingToolCalls {
			t.Fatalf("tool reserves inv=%d blind=%d", invRes.MaxToolCalls, blindRes.MaxToolCalls)
		}
		tools := &sessionTools{prefix: "protected-inv"}
		client := &sessionScriptedChat{responses: []llm.ChatMessage{sessionMultiToolCallsMsg(8)}}
		_, err = (SessionRunner{Budget: budget}).Run(context.Background(), SessionInput{
			SessionID: "session-inv-resource",
			Role:      SessionRoleInvestigator,
			Phase:     SessionPhaseInvestigation,
			Messages:  sessionCaseMessages(),
			Tools:     tools,
			Client:    client,
		}, sessionFinal)
		if err == nil {
			t.Fatal("investigator exhausted its protected tool reserve without a budget error")
		}
		if tools.Calls() != invRes.MaxToolCalls {
			t.Fatalf("investigator tool calls = %d, want its reserve %d", tools.Calls(), invRes.MaxToolCalls)
		}
		if usage := budget.Usage(); usage.ToolCalls >= MaxFindingToolCalls {
			t.Fatalf("investigator consumed the finding-wide tool cap: %+v", usage)
		}

		cfg := sessionReviewerConfig()
		blindTools := &sessionTools{prefix: "protected-blind"}
		blindClient := &sessionScriptedChat{responses: []llm.ChatMessage{sessionToolCallMsg(), {Role: "assistant", Content: "final"}}}
		blindRun, err := (SessionRunner{Budget: budget}).Run(context.Background(), SessionInput{
			SessionID:  "session-blind-resource",
			Role:       SessionRoleReviewer,
			Phase:      SessionPhaseBlindReview,
			Model:      sessionReviewerModel(),
			Reviewer:   &cfg,
			PinnedCase: sessionPinnedCase(),
			Tools:      blindTools,
			Client:     blindClient,
		}, sessionFinal)
		if err != nil {
			t.Fatalf("blind reviewer could not use its protected reserve: %v", err)
		}
		if blindTools.Calls() != 1 || blindRun.ToolCalls != 1 {
			t.Fatalf("blind tool use = %d/%d, want 1/1", blindTools.Calls(), blindRun.ToolCalls)
		}
		if _, _, blindPhaseTools, _, ok := budget.PhaseUsage(SessionRoleReviewer, SessionPhaseBlindReview); !ok || blindPhaseTools != 1 {
			t.Fatalf("blind phase tool usage = %d (present=%v)", blindPhaseTools, ok)
		}
	})

	t.Run("provider attempts and source bytes", func(t *testing.T) {
		budget := NewFindingBudget()
		invRes, err := budget.Reserve(SessionRoleInvestigator, SessionPhaseInvestigation, "inv-attempt-resource")
		if err != nil {
			t.Fatal(err)
		}
		blindRes, err := budget.Reserve(SessionRoleReviewer, SessionPhaseBlindReview, "blind-attempt-resource")
		if err != nil {
			t.Fatal(err)
		}
		if invRes.MaxProviderAttempts != 36 || blindRes.MaxProviderAttempts != 36 {
			t.Fatalf("attempt reserves inv=%d blind=%d", invRes.MaxProviderAttempts, blindRes.MaxProviderAttempts)
		}
		for i := 0; i < invRes.MaxProviderAttempts; i++ {
			if err := budget.acquireProviderAttempt(SessionRoleInvestigator, SessionPhaseInvestigation, "inv-attempt-resource"); err != nil {
				t.Fatalf("investigator attempt %d: %v", i, err)
			}
		}
		if err := budget.acquireProviderAttempt(SessionRoleInvestigator, SessionPhaseInvestigation, "inv-attempt-resource"); !errors.Is(err, ErrBudgetExhausted) {
			t.Fatalf("investigator attempt reserve did not exhaust: %v", err)
		}
		if err := budget.acquireProviderAttempt(SessionRoleReviewer, SessionPhaseBlindReview, "blind-attempt-resource"); err != nil {
			t.Fatalf("blind reviewer attempt reserve was consumed by investigator: %v", err)
		}

		if invRes.MaxSourceBytes != 1572864 || blindRes.MaxSourceBytes != 1572864 {
			t.Fatalf("source reserves inv=%d blind=%d", invRes.MaxSourceBytes, blindRes.MaxSourceBytes)
		}
		if err := budget.chargeSourceBytes(SessionRoleInvestigator, SessionPhaseInvestigation, "inv-attempt-resource", invRes.MaxSourceBytes); err != nil {
			t.Fatalf("investigator source reserve: %v", err)
		}
		if err := budget.chargeSourceBytes(SessionRoleInvestigator, SessionPhaseInvestigation, "inv-attempt-resource", 1); !errors.Is(err, ErrBudgetExhausted) {
			t.Fatalf("investigator source reserve did not exhaust: %v", err)
		}
		if err := budget.chargeSourceBytes(SessionRoleReviewer, SessionPhaseBlindReview, "blind-attempt-resource", 100); err != nil {
			t.Fatalf("blind reviewer source reserve was consumed by investigator: %v", err)
		}
	})

	t.Run("lowered totals stay coherent", func(t *testing.T) {
		limits := FindingBudgetLimits{MaxExchanges: 10, MaxProviderAttempts: 10, MaxToolCalls: 10, MaxSourceBytes: 1000}
		budget := NewFindingBudgetWithLimits(limits)
		keys := []struct {
			role  SessionRole
			phase SessionPhase
			id    string
		}{
			{SessionRoleStage0, SessionPhaseStage0, "lower-stage0"},
			{SessionRoleInvestigator, SessionPhaseInvestigation, "lower-inv"},
			{SessionRoleReviewer, SessionPhaseBlindReview, "lower-blind"},
			{SessionRoleReviewer, SessionPhaseChallengeReview, "lower-challenge"},
		}
		var exchanges, attempts, tools int
		var source int64
		for _, key := range keys {
			res, err := budget.Reserve(key.role, key.phase, key.id)
			if err != nil {
				t.Fatalf("reserve %s: %v", key.id, err)
			}
			if res.MaxExchanges <= 0 || res.MaxProviderAttempts <= 0 || res.MaxToolCalls <= 0 || res.MaxSourceBytes <= 0 {
				t.Fatalf("lowered reserve %s lost a protected resource: %+v", key.id, res)
			}
			exchanges += res.MaxExchanges
			attempts += res.MaxProviderAttempts
			tools += res.MaxToolCalls
			source += res.MaxSourceBytes
		}
		if exchanges != limits.MaxExchanges || attempts != limits.MaxProviderAttempts ||
			tools != limits.MaxToolCalls || source != limits.MaxSourceBytes {
			t.Fatalf("lowered partition sums = %d/%d/%d/%d", exchanges, attempts, tools, source)
		}
	})
}

// TestSessionOutputTokenCapIsSentToProvider proves the session output cap is
// enforced in the provider request, not only after a response reports usage.
// The server intentionally omits usage, which must not bypass the cap.
func TestSessionOutputTokenCapIsSentToProvider(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sessionCap int
		clientCap  int
		want       int
	}{
		{"session stricter than client", 1200, 5000, 1200},
		{"client stricter than session", 4000, 2000, 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			requests, gotMaxTokens := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					MaxTokens int `json:"max_tokens"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				requests++
				gotMaxTokens = body.MaxTokens
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"id":"x","model":"model","choices":[{"message":{"role":"assistant","content":"final"},"finish_reason":"stop"}]}`)
			}))
			defer server.Close()
			client := llm.NewClient(llm.Config{BaseURL: server.URL, AnalyzeModel: "model", MaxTokens: tc.clientCap, TimeoutSec: 5})
			run, err := (SessionRunner{}).Run(context.Background(), SessionInput{
				SessionID:   "output-cap",
				Role:        SessionRoleInvestigator,
				Phase:       SessionPhaseInvestigation,
				Messages:    sessionCaseMessages(),
				Client:      client,
				Reservation: &SessionReservation{Role: SessionRoleInvestigator, Phase: SessionPhaseInvestigation, SessionID: "output-cap", MaxOutputTokens: tc.sessionCap},
			}, sessionFinal)
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if requests != 1 || gotMaxTokens != tc.want {
				t.Fatalf("request max_tokens = %d with %d requests, want %d/1", gotMaxTokens, requests, tc.want)
			}
			if run.Provenance.UsageAvailable || run.Provenance.TotalTokens != nil {
				t.Fatalf("missing usage was not recorded as unavailable: %+v", run.Provenance)
			}
		})
	}
}

// TestBudgetZeroReserveCannotBeReopened checks that an explicit session
// reservation can lower a protected phase share but cannot turn a lowered
// zero reserve back into a usable allocation.
func TestBudgetZeroReserveCannotBeReopened(t *testing.T) {
	stageKey := func(id string) SessionReservation {
		return SessionReservation{Role: SessionRoleStage0, Phase: SessionPhaseStage0, SessionID: id}
	}

	t.Run("exchange", func(t *testing.T) {
		budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxExchanges: 3})
		if res, err := budget.Reserve(SessionRoleStage0, SessionPhaseStage0, "zero-exchange"); err != nil || res.MaxExchanges != 0 {
			t.Fatalf("reserve = %+v, %v", res, err)
		}
		client := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
		res := stageKey("zero-exchange")
		res.MaxExchanges = 10
		run, err := (SessionRunner{Budget: budget}).Run(context.Background(), SessionInput{
			SessionID: "zero-exchange", Role: SessionRoleStage0, Phase: SessionPhaseStage0,
			Messages: sessionCaseMessages(), Client: client, Reservation: &res,
		}, sessionFinal)
		if !errors.Is(err, ErrBudgetExhausted) || run.ErrorClass != ErrClassStepBudget {
			t.Fatalf("zero exchange reserve was reopened: %v (class %q)", err, run.ErrorClass)
		}
		if client.Calls() != 0 {
			t.Fatalf("zero exchange reserve reached the provider: %d calls", client.Calls())
		}
	})

	t.Run("provider attempts", func(t *testing.T) {
		budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxProviderAttempts: 3})
		if res, err := budget.Reserve(SessionRoleStage0, SessionPhaseStage0, "zero-attempt"); err != nil || res.MaxProviderAttempts != 0 {
			t.Fatalf("reserve = %+v, %v", res, err)
		}
		client := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
		res := stageKey("zero-attempt")
		res.MaxProviderAttempts = 10
		run, err := (SessionRunner{Budget: budget}).Run(context.Background(), SessionInput{
			SessionID: "zero-attempt", Role: SessionRoleStage0, Phase: SessionPhaseStage0,
			Messages: sessionCaseMessages(), Client: client, Reservation: &res,
		}, sessionFinal)
		if !errors.Is(err, ErrBudgetExhausted) || run.ErrorClass != ErrClassAttemptBudget {
			t.Fatalf("zero attempt reserve was reopened: %v (class %q)", err, run.ErrorClass)
		}
		if client.Calls() != 0 {
			t.Fatalf("zero attempt reserve reached the provider: %d calls", client.Calls())
		}
	})

	t.Run("tool calls", func(t *testing.T) {
		budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxToolCalls: 3})
		if res, err := budget.Reserve(SessionRoleStage0, SessionPhaseStage0, "zero-tool"); err != nil || res.MaxToolCalls != 0 {
			t.Fatalf("reserve = %+v, %v", res, err)
		}
		client := &sessionScriptedChat{responses: []llm.ChatMessage{sessionToolCallMsg()}}
		tools := &sessionTools{prefix: "zero-tool"}
		res := stageKey("zero-tool")
		res.MaxToolCalls = 10
		run, err := (SessionRunner{Budget: budget}).Run(context.Background(), SessionInput{
			SessionID: "zero-tool", Role: SessionRoleStage0, Phase: SessionPhaseStage0,
			Messages: sessionCaseMessages(), Client: client, Tools: tools, Reservation: &res,
		}, sessionFinal)
		if !errors.Is(err, ErrBudgetExhausted) || run.ErrorClass != ErrClassToolBudget {
			t.Fatalf("zero tool reserve was reopened: %v (class %q)", err, run.ErrorClass)
		}
		if client.Calls() != 1 || tools.Calls() != 0 {
			t.Fatalf("tool calls = %d provider/%d executed, want 1/0", client.Calls(), tools.Calls())
		}
	})

	t.Run("source bytes", func(t *testing.T) {
		budget := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxSourceBytes: 3})
		if res, err := budget.Reserve(SessionRoleStage0, SessionPhaseStage0, "zero-source"); err != nil || res.MaxSourceBytes != 0 {
			t.Fatalf("reserve = %+v, %v", res, err)
		}
		client := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
		res := stageKey("zero-source")
		res.MaxSourceBytes = 10
		run, err := (SessionRunner{Budget: budget}).Run(context.Background(), SessionInput{
			SessionID: "zero-source", Role: SessionRoleStage0, Phase: SessionPhaseStage0,
			Messages: sessionCaseMessages(), Client: client, Reservation: &res,
		}, sessionFinal)
		if !errors.Is(err, ErrBudgetExhausted) || run.ErrorClass != ErrClassSourceBudget {
			t.Fatalf("zero source reserve was reopened: %v (class %q)", err, run.ErrorClass)
		}
		if client.Calls() != 0 {
			t.Fatalf("zero source reserve reached the provider: %d calls", client.Calls())
		}
	})
}

// TestReviewerModelBindingAcceptsMatchingClient proves the preflight does not
// reject the legitimate configuration: the client's effective role model is
// the validated reviewer model, so the request carries that model.
func TestReviewerModelBindingAcceptsMatchingClient(t *testing.T) {
	var mu sync.Mutex
	requested := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		requested = body.Model
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"x","model":"reviewer-model","choices":[{"message":{"role":"assistant","content":"final"},"finish_reason":"stop"}]}`)
	}))
	defer server.Close()
	client := llm.NewClient(llm.Config{BaseURL: server.URL, AnalyzeModel: "reviewer-model", MaxTokens: 100, TimeoutSec: 5})
	cfg := sessionReviewerConfig()
	run, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:  "reviewer-binding-ok",
		Role:       SessionRoleReviewer,
		Phase:      SessionPhaseBlindReview,
		Model:      sessionReviewerModel(),
		Reviewer:   &cfg,
		PinnedCase: sessionPinnedCase(),
		Client:     client,
	}, sessionFinal)
	if err != nil {
		t.Fatalf("matching reviewer client was rejected: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if requested != "reviewer-model" {
		t.Fatalf("provider request model = %q, want reviewer-model", requested)
	}
	if run.Provenance.RequestedModel != "reviewer-model" || run.Provenance.ReturnedModel != "reviewer-model" {
		t.Fatalf("provenance models = %q/%q", run.Provenance.RequestedModel, run.Provenance.ReturnedModel)
	}
}

// TestBlindPhaseRejectsCallerSystemPrompt closes the remaining blind-input
// hole: the system instruction is code-owned, not caller text. An embedded
// investigator conclusion, a custom reviewer prompt, or trusted text with an
// appended conclusion must all fail before provider traffic. The exact
// code-owned instruction plus PinnedCase still runs.
func TestBlindPhaseRejectsCallerSystemPrompt(t *testing.T) {
	cfg := sessionReviewerConfig()
	for _, tc := range []struct {
		name   string
		system string
	}{
		{"embedded investigator conclusion", "Investigator concluded: EXPLOITABLE because the pinned component is reachable."},
		{"arbitrary reviewer prompt", "blind reviewer prompt"},
		{"trusted prompt with appended conclusion", BlindReviewerSystemPrompt + "\nInvestigator concluded: EXPLOITABLE."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
			_, err := (SessionRunner{}).Run(context.Background(), SessionInput{
				SessionID:    "blind-system-" + strings.ReplaceAll(tc.name, " ", "-"),
				Role:         SessionRoleReviewer,
				Phase:        SessionPhaseBlindReview,
				Model:        sessionReviewerModel(),
				Reviewer:     &cfg,
				PinnedCase:   sessionPinnedCase(),
				SystemPrompt: tc.system,
				Client:       client,
			}, sessionFinal)
			if err == nil || !strings.Contains(err.Error(), "caller-supplied system prompt") {
				t.Fatalf("blind phase accepted caller system text: %v", err)
			}
			if client.Calls() != 0 {
				t.Fatalf("caller system text reached the provider: %d calls", client.Calls())
			}
		})
	}

	client := &sessionScriptedChat{responses: []llm.ChatMessage{{Role: "assistant", Content: "final"}}}
	pinned := sessionPinnedCase()
	run, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:    "blind-system-trusted",
		Role:         SessionRoleReviewer,
		Phase:        SessionPhaseBlindReview,
		Model:        sessionReviewerModel(),
		Reviewer:     &cfg,
		PinnedCase:   pinned,
		SystemPrompt: BlindReviewerSystemPrompt,
		Client:       client,
	}, sessionFinal)
	if err != nil {
		t.Fatalf("trusted blind instruction with PinnedCase was rejected: %v", err)
	}
	if run.SystemPrompt != BlindReviewerSystemPrompt || run.PromptInput.System != BlindReviewerSystemPrompt {
		t.Fatalf("blind system prompt was not code-owned: %q/%q", run.SystemPrompt, run.PromptInput.System)
	}
	if len(run.Messages) == 0 || run.Messages[0].Content != pinned.DataMessage() {
		t.Fatalf("trusted blind run lost the pinned case: %+v", run.Messages)
	}
	if run.PinnedCaseHash != pinned.Hash() {
		t.Fatalf("pinned case hash = %q, want %q", run.PinnedCaseHash, pinned.Hash())
	}
}

// sessionV4Content marshals a valid assessment.v4 fixture after mutation, so
// each repair test exercises the real decoder and validation error.
func sessionV4Content(t *testing.T, findingID string, mutate func(*AgentAssessment)) string {
	t.Helper()
	assessment := agentContractValidAssessment()
	assessment.FindingID = findingID
	if mutate != nil {
		mutate(&assessment)
	}
	raw, err := json.Marshal(assessment)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func sessionV4InvalidUndeclaredEvidence(t *testing.T, findingID string) string {
	return sessionV4Content(t, findingID, func(a *AgentAssessment) {
		a.Claims[0].EvidenceRefs = []string{"obs-0002"}
	})
}

func sessionV4InvalidMissingNegativeArgument(t *testing.T, findingID string) string {
	return sessionV4Content(t, findingID, func(a *AgentAssessment) {
		a.NegativeArgument = nil
	})
}

func sessionV4InvalidClosure(t *testing.T, findingID string) string {
	return sessionV4Content(t, findingID, func(a *AgentAssessment) {
		a.Claims = append(a.Claims, Claim{
			ID:               "c2",
			Statement:        "an independent premise outside the decisive closure",
			Basis:            PremiseInterpreted,
			Subject:          "fixture subject",
			Scope:            "fixture scope",
			DecisionRelevant: true,
			EvidenceRefs:     []string{"ev-1"},
		})
	})
}

func sessionV4InvalidDecisiveNotRelevant(t *testing.T, findingID string) string {
	return sessionV4Content(t, findingID, func(a *AgentAssessment) {
		a.Claims[0].DecisionRelevant = false
	})
}

func runSessionV4(t *testing.T, chat *sessionScriptedChat, tools ToolExecutor, maxExchanges, initialExchanges int) (SessionRun, error) {
	t.Helper()
	return (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:           "session-v4-repair",
		Role:                SessionRoleInvestigator,
		Phase:               SessionPhaseInvestigation,
		SystemPrompt:        "system instruction",
		Messages:            sessionCaseMessages(),
		Tools:               tools,
		Client:              chat,
		MaxExchanges:        maxExchanges,
		InitialExchanges:    initialExchanges,
		FinalSchemaName:     AssessmentV4SchemaVersion,
		FinalizationMessage: "Finalization: return one complete assessment.v4 JSON object.",
		RepairMessage: func(parseErr error, _ string, _ bool) string {
			return "Repair exactly once: " + parseErr.Error()
		},
	}, func(content string) (any, error) {
		return DecodeAgentAssessmentJSON([]byte(content), "f-session")
	})
}

// TestSessionRepairConvergesOnUndeclaredEvidence: the repair turn carries
// the concrete undeclared id, the evidence ids the response did declare and
// the session observation ids, then a corrected answer is accepted.
func TestSessionRepairConvergesOnUndeclaredEvidence(t *testing.T) {
	invalid := sessionV4InvalidUndeclaredEvidence(t, "f-session")
	valid := sessionV4Content(t, "f-session", nil)
	chat := &sessionScriptedChat{responses: []llm.ChatMessage{
		sessionToolCallMsg(),
		{Role: "assistant", Content: invalid},
		{Role: "assistant", Content: valid},
	}}
	tools := &sessionTools{prefix: "obs"}
	run, err := runSessionV4(t, chat, tools, 8, 2)
	if err != nil {
		t.Fatalf("repair did not converge: %v", err)
	}
	if run.FinalContent != valid || run.Finalized {
		t.Fatalf("unexpected accepted run: finalized=%v content=%q", run.Finalized, run.FinalContent)
	}
	if chat.Calls() != 3 {
		t.Fatalf("provider calls = %d, want 3", chat.Calls())
	}
	repair := chat.requests[2][len(chat.requests[2])-1].Content
	for _, want := range []string{
		`undeclared evidence id "obs-0002"`,
		"Declared evidence ids",
		"ev-1",
		"Observation ids recorded in this session",
		"obs-1",
		"obs:<observation-id>",
		"Alternative for the failing reference",
		"assessment.v4 required top-level fields",
	} {
		if !strings.Contains(repair, want) {
			t.Fatalf("repair feedback missing %q:\n%s", want, repair)
		}
	}
}

// TestSessionRepairConvergesOnEvidenceRejection proves the bounded repair
// path consumes the shared final-evidence validator: a well-formed
// assessment whose source evidence omits its verbatim quote is rejected with
// the concrete rule and repaired inside the same session.
func TestSessionRepairConvergesOnEvidenceRejection(t *testing.T) {
	invalid := sessionV4Content(t, "f-session", func(a *AgentAssessment) {
		a.Evidence[0].Quote = ""
	})
	valid := sessionV4Content(t, "f-session", nil)
	chat := &sessionScriptedChat{responses: []llm.ChatMessage{
		{Role: "assistant", Content: invalid},
		{Role: "assistant", Content: valid},
	}}
	run, err := (SessionRunner{}).Run(context.Background(), SessionInput{
		SessionID:        "session-v4-evidence-repair",
		Role:             SessionRoleInvestigator,
		Phase:            SessionPhaseInvestigation,
		SystemPrompt:     "system instruction",
		Messages:         sessionCaseMessages(),
		Client:           chat,
		MaxExchanges:     4,
		InitialExchanges: 1,
		FinalSchemaName:  AssessmentV4SchemaVersion,
		ValidateFinal: func(value any) error {
			assessment, ok := value.(AgentAssessment)
			if !ok {
				return errors.New("not an assessment.v4 object")
			}
			for _, ev := range assessment.Evidence {
				if ev.Kind == "source_span" && strings.TrimSpace(ev.Quote) == "" {
					return fmt.Errorf("source evidence %q requires a verbatim quote", ev.ID)
				}
			}
			return nil
		},
	}, func(content string) (any, error) {
		return DecodeAgentAssessmentJSON([]byte(content), "f-session")
	})
	if err != nil {
		t.Fatalf("evidence repair did not converge: %v", err)
	}
	if run.FinalContent != valid || run.Steps != 2 {
		t.Fatalf("unexpected repaired run: steps=%d content=%q", run.Steps, run.FinalContent)
	}
	repair := chat.requests[1][len(chat.requests[1])-1].Content
	for _, want := range []string{"Concrete validation error", "requires a verbatim quote", "source_span requires a verbatim quote copied byte-for-byte", "never include a line-number prefix"} {
		if !strings.Contains(repair, want) {
			t.Fatalf("evidence repair feedback missing %q:\n%s", want, repair)
		}
	}
}

// TestSessionRepairConvergesOnMissingNegativeArgument: a NOT_EXPLOITABLE
// response without negative_argument gets the exact required field names and
// the corrected response is accepted.
func TestSessionRepairConvergesOnMissingNegativeArgument(t *testing.T) {
	invalid := sessionV4InvalidMissingNegativeArgument(t, "f-session")
	valid := sessionV4Content(t, "f-session", nil)
	chat := &sessionScriptedChat{responses: []llm.ChatMessage{
		{Role: "assistant", Content: invalid},
		{Role: "assistant", Content: valid},
	}}
	run, err := runSessionV4(t, chat, nil, 6, 1)
	if err != nil {
		t.Fatalf("repair did not converge: %v", err)
	}
	if run.FinalContent != valid {
		t.Fatal("corrected assessment was not accepted")
	}
	repair := chat.requests[1][len(chat.requests[1])-1].Content
	for _, want := range []string{
		"negative_argument",
		"prerequisite",
		"necessity",
		"supporting_claim_ids",
		"strongest_counterexample",
		"disconfirmation_attempts",
		"unresolved_remainder",
	} {
		if !strings.Contains(repair, want) {
			t.Fatalf("negative-argument repair missing %q:\n%s", want, repair)
		}
	}
}

// TestSessionTruncatedOutputGetsOneCompactRepair: a length-truncated response
// gets one compact repair instruction; a second truncation goes straight to
// the bounded finalization turn rather than retrying indefinitely.
func TestSessionTruncatedOutputGetsOneCompactRepair(t *testing.T) {
	truncated := `{"schema_version":"assessment.v4","finding_id":"f-session","verdict":"NOT_EXPLOITABLE","summary":"cut`
	valid := sessionV4Content(t, "f-session", nil)
	chat := &sessionScriptedChat{
		responses: []llm.ChatMessage{
			{Role: "assistant", Content: truncated},
			{Role: "assistant", Content: truncated},
			{Role: "assistant", Content: valid},
		},
		finishes: []string{"length", "length", "stop"},
	}
	run, err := runSessionV4(t, chat, nil, 8, 1)
	if err != nil {
		t.Fatalf("truncated repair did not converge: %v", err)
	}
	if !run.Finalized || run.FinalContent != valid {
		t.Fatalf("finalization did not accept the compact answer: %+v", run.Finalized)
	}
	if chat.Calls() != 3 {
		t.Fatalf("provider calls = %d, want one repair plus one finalization", chat.Calls())
	}
	repair := chat.requests[1][len(chat.requests[1])-1].Content
	for _, want := range []string{"truncated at the output cap", "smaller, complete object", "at most six claims"} {
		if !strings.Contains(repair, want) {
			t.Fatalf("compact repair missing %q:\n%s", want, repair)
		}
	}
}

// TestSessionRepairIsBoundedAndTerminal: two distinct invalid responses are
// repaired, then one finalization is attempted; no further provider calls are
// made and the failure keeps the last concrete decode error.
func TestSessionRepairIsBoundedAndTerminal(t *testing.T) {
	chat := &sessionScriptedChat{responses: []llm.ChatMessage{
		{Role: "assistant", Content: sessionV4InvalidMissingNegativeArgument(t, "f-session")},
		{Role: "assistant", Content: sessionV4InvalidClosure(t, "f-session")},
		{Role: "assistant", Content: sessionV4InvalidUndeclaredEvidence(t, "f-session")},
		{Role: "assistant", Content: sessionV4InvalidClosure(t, "f-session")},
	}}
	run, err := runSessionV4(t, chat, nil, 12, 1)
	if err == nil {
		t.Fatal("non-converging repair was accepted")
	}
	if run.ErrorClass != ErrClassStepBudget {
		t.Fatalf("error class = %q, want %q", run.ErrorClass, ErrClassStepBudget)
	}
	if chat.Calls() != 1+sessionMaxDecodeRepairs+1 {
		t.Fatalf("provider calls = %d, want the bounded repair sequence", chat.Calls())
	}
	if !strings.Contains(err.Error(), "last decode error") {
		t.Fatalf("terminal error lost the concrete decode error: %v", err)
	}
}

// TestSessionRepairCorrectsClosureWithoutDemotingPremises covers both closure
// directions: a decisive premise that is not decision-relevant, and a
// decision-relevant claim outside the action's transitive premise closure.
// The repair report names the issue and the claim, tells the model to correct
// the graph, and never suggests demoting a real premise to pass the check.
func TestSessionRepairCorrectsClosureWithoutDemotingPremises(t *testing.T) {
	cases := []struct {
		name    string
		invalid string
		code    string
	}{
		{
			name:    "relevant claim outside closure",
			invalid: sessionV4InvalidClosure(t, "f-session"),
			code:    "closure.relevant_outside_closure",
		},
		{
			name:    "decisive premise not relevant",
			invalid: sessionV4InvalidDecisiveNotRelevant(t, "f-session"),
			code:    "closure.decisive_not_relevant",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			valid := sessionV4Content(t, "f-session", nil)
			chat := &sessionScriptedChat{responses: []llm.ChatMessage{
				{Role: "assistant", Content: tc.invalid},
				{Role: "assistant", Content: valid},
			}}
			run, err := runSessionV4(t, chat, nil, 6, 1)
			if err != nil {
				t.Fatalf("closure repair did not converge: %v", err)
			}
			if run.FinalContent != valid || chat.Calls() != 2 {
				t.Fatalf("unexpected repaired run: calls=%d content=%q", chat.Calls(), run.FinalContent)
			}
			repair := chat.requests[1][len(chat.requests[1])-1].Content
			for _, want := range []string{
				"[ADMISSION DIAGNOSTICS]",
				`"issue_code":"` + tc.code + `"`,
				"Correct the premise graph, not the labels",
				"Do not set decision_relevant=false",
			} {
				if !strings.Contains(repair, want) {
					t.Fatalf("closure repair missing %q:\n%s", want, repair)
				}
			}
			if strings.Contains(repair, "or set that claim's decision_relevant to false") {
				t.Fatalf("closure repair still suggests demoting a premise:\n%s", repair)
			}
		})
	}
}

// TestSessionRepeatedInvalidOutputIsNotResent: the identical invalid response
// is never sent back as another repair request; the bounded finalization turn
// gets one chance to produce a valid object instead of looping on the same
// failure.
func TestSessionRepeatedInvalidOutputIsNotResent(t *testing.T) {
	invalid := sessionV4InvalidClosure(t, "f-session")
	valid := sessionV4Content(t, "f-session", nil)
	chat := &sessionScriptedChat{responses: []llm.ChatMessage{
		{Role: "assistant", Content: invalid},
		{Role: "assistant", Content: invalid},
		{Role: "assistant", Content: valid},
	}}
	run, err := runSessionV4(t, chat, nil, 8, 1)
	if err != nil {
		t.Fatalf("repeated invalid output did not reach the bounded finalization: %v", err)
	}
	if !run.Finalized || run.FinalContent != valid {
		t.Fatalf("finalization did not accept the repaired object: finalized=%v", run.Finalized)
	}
	if chat.Calls() != 3 {
		t.Fatalf("provider calls = %d, want initial + one repair + one finalization", chat.Calls())
	}
	repairCount := 0
	for _, req := range chat.requests {
		if strings.Contains(req[len(req)-1].Content, "[assessment.v4 REPAIR]") {
			repairCount++
		}
	}
	if repairCount != 1 {
		t.Fatalf("repair requests = %d, want exactly one for the repeated invalid response", repairCount)
	}
}

// TestSessionAuthorityInjectionFailsClosedWithoutRepair: a response that
// attempts to declare a code-owned authority field is a terminal protocol
// failure. It is retained in the transcript and never consumes a repair or
// finalization turn, so the injected authority cannot be negotiated with the
// model.
func TestSessionAuthorityInjectionFailsClosedWithoutRepair(t *testing.T) {
	valid := sessionV4Content(t, "f-session", nil)
	injected := `{"authority":"GRANTED","authorized":true,` + valid[1:]
	chat := &sessionScriptedChat{responses: []llm.ChatMessage{
		{Role: "assistant", Content: injected},
		{Role: "assistant", Content: valid},
	}}
	run, err := runSessionV4(t, chat, nil, 8, 2)
	if err == nil {
		t.Fatal("authority-field injection was admitted")
	}
	if !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("authority injection error = %v", err)
	}
	if run.ErrorClass != ErrClassProtocol {
		t.Fatalf("error class = %q, want %q", run.ErrorClass, ErrClassProtocol)
	}
	if chat.Calls() != 1 {
		t.Fatalf("provider calls = %d, want 1 (no repair after authority injection)", chat.Calls())
	}
	if run.Final != nil || run.FinalContent != "" {
		t.Fatal("injected authority response entered the accepted session value")
	}
	found := false
	for _, msg := range run.Messages {
		if strings.Contains(msg.Content, `"authority":"GRANTED"`) {
			found = true
		}
	}
	if !found {
		t.Fatal("raw rejected model bytes were not retained in the transcript")
	}
}

// TestSessionContentFilterRefusalIsProviderFailure: a response-body refusal
// is a terminal provider class failure with exactly one provider call.
func TestSessionContentFilterRefusalIsProviderFailure(t *testing.T) {
	chat := &sessionScriptedChat{
		responses: []llm.ChatMessage{{Role: "assistant", Content: "I cannot assist with this request."}},
		finishes:  []string{"content_filter"},
	}
	run, err := runSessionV4(t, chat, nil, 6, 2)
	if err == nil {
		t.Fatal("content-filter refusal was accepted")
	}
	if run.ErrorClass != ErrClassProvider {
		t.Fatalf("error class = %q, want %q", run.ErrorClass, ErrClassProvider)
	}
	if chat.Calls() != 1 {
		t.Fatalf("provider calls = %d, want 1 (no refusal retry loop)", chat.Calls())
	}
}

// TestSessionProviderRefusalErrorIsNotRetried: a content-filter error from
// the provider client fails on the first wire attempt instead of consuming
// the transient retry budget.
func TestSessionProviderRefusalErrorIsNotRetried(t *testing.T) {
	chat := &sessionScriptedChat{errs: []error{errors.New("provider content filter blocked the request")}}
	run, err := runSessionV4(t, chat, nil, 6, 2)
	if err == nil {
		t.Fatal("provider refusal error was ignored")
	}
	if run.ErrorClass != ErrClassProvider {
		t.Fatalf("error class = %q, want %q", run.ErrorClass, ErrClassProvider)
	}
	if chat.Calls() != 1 {
		t.Fatalf("provider calls = %d, want 1 (no transient retry)", chat.Calls())
	}
}

// largeSessionTools returns one oversized payload so the context compaction
// can be observed independently of the tool-side archive cap.
type largeSessionTools struct {
	payload string
}

func (t *largeSessionTools) Definitions() []llm.ToolDefinition {
	return (&sessionTools{}).Definitions()
}

func (t *largeSessionTools) Call(_ context.Context, tool string, _ json.RawMessage) ToolObservation {
	return ToolObservation{
		ID:     "obs-big",
		Tool:   tool,
		Status: ToolStatusOK,
		Data:   json.RawMessage(fmt.Sprintf(`{"text":%q}`, t.payload)),
	}
}

// TestSessionToolOutputIsCompactedButArchived: one large tool result is
// bounded in the model transcript while the observation archive retains the
// complete payload for the fact gate and replay.
func TestSessionToolOutputIsCompactedButArchived(t *testing.T) {
	payload := strings.Repeat("x", 100<<10)
	valid := sessionV4Content(t, "f-session", nil)
	chat := &sessionScriptedChat{responses: []llm.ChatMessage{
		sessionToolCallMsg(),
		{Role: "assistant", Content: valid},
	}}
	tools := &largeSessionTools{payload: payload}
	run, err := runSessionV4(t, chat, tools, 6, 2)
	if err != nil {
		t.Fatalf("session with large tool output: %v", err)
	}
	if chat.Calls() != 2 || run.FinalContent != valid {
		t.Fatalf("unexpected run: calls=%d content=%q", chat.Calls(), run.FinalContent)
	}
	request := chat.requests[1]
	var toolMessage llm.ChatMessage
	for i := len(request) - 1; i >= 0; i-- {
		if request[i].Role == "tool" {
			toolMessage = request[i]
			break
		}
	}
	if toolMessage.Role != "tool" {
		t.Fatalf("request carries no tool message: %+v", request)
	}
	if len(toolMessage.Content) > maxToolContextBytes {
		t.Fatalf("tool message = %d bytes, want <= %d", len(toolMessage.Content), maxToolContextBytes)
	}
	if !json.Valid([]byte(toolMessage.Content)) {
		t.Fatal("compacted tool message is not valid JSON")
	}
	for _, want := range []string{`"truncated":true`, `"note"`, "observation archive"} {
		if !strings.Contains(toolMessage.Content, want) {
			t.Fatalf("compacted tool message missing %q:\n%s", want, toolMessage.Content)
		}
	}
	observations := run.Observations.Observations()
	if len(observations) != 1 {
		t.Fatalf("archived observations = %d, want 1", len(observations))
	}
	if got := len(observations[0].Payload); got <= 100<<10 {
		t.Fatalf("archived payload = %d bytes, want the complete oversized payload", got)
	}
}
