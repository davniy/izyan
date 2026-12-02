package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/llm"
	triage "github.com/davniy/izyan/internal/productb/triage"
)

// tripwireTransport fails every request and counts it. Installing it as
// http.DefaultTransport proves that a captured research call issued no
// network request: the captured providers and the evidence session construct
// no transport of their own, so any fallback would surface here instead of
// silently reaching an upstream endpoint.
type tripwireTransport struct {
	hits atomic.Int64
}

func (t *tripwireTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.hits.Add(1)
	return nil, errors.New("network access attempted by a captured-only test: " + r.URL.String())
}

// triageEnv pins the LLM_* variables consumed by llm.ConfigFromEnv so the
// ambient developer/CI environment can never leak into triage tests.
// LLM_ENABLED is truthy and BaseURL points at the fake endpoint.
func triageEnv(t *testing.T, baseURL string) {
	t.Helper()
	for _, k := range []string{
		"LLM_ENABLED", "LLM_BASE_URL", "LLM_API_KEY",
		"LLM_ANALYZE_MODEL", "LLM_BUILD_MODEL",
		"LLM_TIMEOUT_SEC", "LLM_MAX_TOKENS", "LLM_INSECURE_TLS",
		"LLM_BUILD_MAX_RETRIES",
		"LLM_REVIEWER_MODEL", "LLM_REVIEWER_FAMILY", "LLM_INVESTIGATOR_FAMILY",
	} {
		t.Setenv(k, "")
	}
	t.Setenv("LLM_ENABLED", "1")
	t.Setenv("LLM_BASE_URL", baseURL)
	t.Setenv("LLM_API_KEY", "test-key")
	t.Setenv("LLM_ANALYZE_MODEL", "triage-model")
	t.Setenv("LLM_REVIEWER_MODEL", "review-model")
	t.Setenv("LLM_REVIEWER_FAMILY", "review-family")
	t.Setenv("LLM_INVESTIGATOR_FAMILY", "triage-family")
}

// triageReply is one scripted assistant message for the fake endpoint.
type triageReply struct {
	content   string
	toolCalls []map[string]any
}

type triageReqMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// requestFindingID extracts the finding_id the runner sent in the
// untrusted data message, so the fake can bind its assessment to it —
// decodeAssessment rejects a missing or mismatched finding_id.
func requestFindingID(msgs []triageReqMsg) string {
	const marker = `"finding_id"`
	for _, m := range msgs {
		if m.Role != "user" || !strings.Contains(m.Content, "[FINDING — UNTRUSTED DATA]") {
			continue
		}
		i := strings.Index(m.Content, marker)
		if i < 0 {
			return ""
		}
		rest := m.Content[i+len(marker):]
		j := strings.Index(rest, `"`)
		if j < 0 {
			return ""
		}
		rest = rest[j+1:]
		k := strings.Index(rest, `"`)
		if k < 0 {
			return ""
		}
		return rest[:k]
	}
	return ""
}

// injectFindingID sets finding_id on a scripted assessment reply, the way
// a real agent copies it from the input finding verbatim.
func injectFindingID(content, id string) string {
	var m map[string]any
	if id == "" || json.Unmarshal([]byte(content), &m) != nil {
		return content
	}
	if _, ok := m["verdict"]; !ok {
		return content
	}
	if sv, _ := m["schema_version"].(string); sv != "" && !strings.HasPrefix(sv, "assessment") {
		return content
	}
	m["finding_id"] = id
	b, err := json.Marshal(m)
	if err != nil {
		return content
	}
	return string(b)
}

// fakeTriageLLM is a deterministic OpenAI-compatible endpoint: it answers
// each /chat/completions request with replies(callIndex) and records the
// requested model of every call. No real LLM is ever contacted.
func fakeTriageLLM(t *testing.T, replies func(call int) triageReply) (*httptest.Server, *[]string) {
	t.Helper()
	models := new([]string)
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model    string         `json:"model"`
			Messages []triageReqMsg `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		*models = append(*models, req.Model)
		rep := replies(calls)
		calls++
		var msg map[string]any
		if len(rep.toolCalls) > 0 {
			msg = map[string]any{"role": "assistant", "tool_calls": rep.toolCalls}
		} else {
			msg = map[string]any{"role": "assistant", "content": injectFindingID(rep.content, requestFindingID(req.Messages))}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message":       msg,
				"finish_reason": "stop",
			}},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, models
}

// cliFixtureRepo returns the minimal e2e product: one module, one package
// main, so every evidencetools session over it stays small enough for the
// observation size cap.
// autoReply is one scripted agent-auto provider reply. A non-zero status
// makes the fake endpoint answer with that HTTP status instead of a message.
type autoReply struct {
	content   string
	toolCalls []map[string]any
	status    int
}

// fakeAgentAutoLLM routes replies by finding id and requested model, so one
// batch can mix a successful reviewer pipeline with a provider failure on a
// different finding.
func fakeAgentAutoLLM(t *testing.T, respond func(findingID, model string, call int) autoReply) *httptest.Server {
	t.Helper()
	counts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model    string         `json:"model"`
			Messages []triageReqMsg `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		findingID := requestFindingID(req.Messages)
		key := findingID + "\x00" + req.Model
		reply := respond(findingID, req.Model, counts[key])
		counts[key]++
		if reply.status != 0 {
			w.WriteHeader(reply.status)
			_, _ = w.Write([]byte(`{"error":{"message":"scripted provider-failure"}}`))
			return
		}
		var msg map[string]any
		if len(reply.toolCalls) > 0 {
			msg = map[string]any{"role": "assistant", "tool_calls": reply.toolCalls}
		} else {
			msg = map[string]any{"role": "assistant", "content": injectFindingID(reply.content, requestFindingID(req.Messages))}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": msg, "finish_reason": "stop"}},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// cliAgentAutoNegative is a grounded negative assessment.v4. withoutEvidence
// keeps the claim context-only; withEvidence binds it to the first challenge
// observation through the caller's replacement.
func cliAgentAutoNegative(evidenceRefs []string) map[string]any {
	claim := map[string]any{
		"id": "c1", "statement": "the vulnerable function is absent from the captured product",
		"basis": "INTERPRETED", "subject": "vulnerable function presence",
		"scope": "captured product snapshot", "decision_relevant": true,
	}
	if len(evidenceRefs) > 0 {
		claim["basis"] = "MEASURED"
		claim["evidence_refs"] = evidenceRefs
	}
	attempt := map[string]any{
		"claim_id": "c1", "method": "SOURCE_INSPECTION",
		"description": "inspected the captured product for a call path",
		"outcome":     "NO_COUNTEREXAMPLE_FOUND",
	}
	if len(evidenceRefs) > 0 {
		attempt["evidence_refs"] = evidenceRefs
	} else {
		attempt["tool_call_id"] = "blind-inspection"
	}
	assessment := map[string]any{
		"schema_version": "assessment.v4",
		"verdict":        "NOT_EXPLOITABLE",
		"summary":        "the vulnerable function is absent from the captured product",
		"mechanism":      "the captured product carries no vulnerable implementation",
		"confidence":     map[string]any{"level": "HIGH", "reason": "direct source inspection"},
		"claims":         []any{claim},
		"negative_argument": map[string]any{
			"prerequisite":                "the vulnerable function is present in the product build",
			"necessity":                   "exploitation requires the vulnerable function",
			"supporting_claim_ids":        []string{"c1"},
			"alternative_implementations": []string{"none beyond the inspected entrypoint"},
			"strongest_counterexample":    "a generated dispatch path could reach the function",
			"disconfirmation_attempts":    []any{attempt},
		},
		"proposed_action": map[string]any{
			"kind": "CLOSE", "instruction": "close the ticket as not exploitable",
			"rationale":          "the captured product carries no vulnerable implementation",
			"scope":              "captured product snapshot",
			"decisive_claim_ids": []string{"c1"},
			"reconsider_when":    []string{"a captured snapshot adds the vulnerable implementation"},
		},
	}
	if len(evidenceRefs) > 0 {
		assessment["evidence"] = []any{map[string]any{
			"id": "ev-1", "kind": "observation", "locator": evidenceRefs[0],
		}}
		assessment["negative_argument"].(map[string]any)["supporting_evidence_refs"] = evidenceRefs
	}
	return assessment
}

func cliAgentAutoReview() map[string]any {
	return map[string]any{
		"schema_version":     "adversarial-review.v1",
		"reviewed_claim_ids": []string{"c1"},
		"decision":           "ACCEPT",
		"verdict":            "NOT_EXPLOITABLE",
		"confidence":         map[string]any{"level": "HIGH", "reason": "independent inspection confirmed absence"},
		"disconfirmation_attempts": []any{map[string]any{
			"claim_id": "c1", "method": "TARGETED_TOOL_CALL",
			"description":   "queried the captured product snapshot",
			"evidence_refs": []string{"det:det-0001"},
			"outcome":       "NO_COUNTEREXAMPLE_FOUND",
		}},
	}
}

func cliAgentAutoPositive() map[string]any {
	return map[string]any{
		"schema_version": "assessment.v4",
		"verdict":        "EXPLOITABLE",
		"summary":        "the captured product reaches the vulnerable function",
		"mechanism":      "the captured call path reaches the vulnerable function",
		"confidence":     map[string]any{"level": "HIGH", "reason": "direct source inspection"},
		"claims": []any{map[string]any{
			"id": "c1", "statement": "the vulnerable function is reachable",
			"basis": "INTERPRETED", "subject": "vulnerable function reachability",
			"scope": "captured product snapshot", "decision_relevant": true,
		}},
		"proposed_action": map[string]any{
			"kind": "REMEDIATE", "instruction": "remediate the reachable vulnerable path",
			"rationale":          "the captured call path reaches the vulnerable function",
			"scope":              "captured product snapshot",
			"decisive_claim_ids": []string{"c1"},
			"reconsider_when":    []string{"the call path becomes unreachable"},
		},
	}
}

func cliAgentAutoPositiveReview() map[string]any {
	return map[string]any{
		"schema_version":     "adversarial-review.v1",
		"reviewed_claim_ids": []string{"c1"},
		"decision":           "ACCEPT",
		"verdict":            "EXPLOITABLE",
		"confidence":         map[string]any{"level": "HIGH", "reason": "independent inspection confirmed the call path"},
		"disconfirmation_attempts": []any{map[string]any{
			"claim_id": "c1", "method": "TARGETED_TOOL_CALL",
			"description":   "queried the captured product snapshot",
			"evidence_refs": []string{"det:det-0001"},
			"outcome":       "NO_COUNTEREXAMPLE_FOUND",
		}},
	}
}

func cliAgentAutoJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func cliAgentAutoToolCall(id, name string) []map[string]any {
	return []map[string]any{{
		"id": id, "type": "function",
		"function": map[string]any{"name": name, "arguments": "{}"},
	}}
}

func cliFixtureRepo(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "internal", "testdata", "e2e-product"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p, "go.mod")); err != nil {
		t.Fatalf("e2e fixture missing: %v", err)
	}
	return p
}

func triageFinding(id, repo string) map[string]any {
	return map[string]any{
		"schema_version": "finding.v1",
		"finding_id":     id,
		"vulnerability":  map[string]any{"ids": []string{"CVE-2099-0001"}, "summary": "fixture advisory"},
		"component":      map[string]any{"name": "ghost", "package": "example.org/ghostpkg", "version": "v0.5.0", "ecosystem": "go"},
		"target":         map[string]any{"repository": repo},
		// scanner.severity is the compatibility transport's baseline source:
		// without it a decision package has no authoritative severity.
		"scanner": map[string]any{"severity": "high"},
	}
}

func writeFindings(t *testing.T, findings ...map[string]any) string {
	t.Helper()
	var b strings.Builder
	for _, f := range findings {
		data, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// cliAssessmentDet cites the recorded deterministic-tool observation the
// agent is scripted to call: evidence kind det with the canonical
// det:<id> locator — a reproducible reference, never proof.
const cliAssessmentDet = `{
  "schema_version": "assessment.v4",
  "verdict": "NOT_EXPLOITABLE",
  "summary": "the declared vulnerable module is absent from the product snapshot",
  "mechanism": "the captured product snapshot carries no vulnerable component",
  "confidence": {"level": "HIGH", "reason": "direct inspection of the captured deterministic observation"},
  "claims": [
    {"id": "c1", "statement": "the product snapshot carries no vulnerable component", "basis": "MEASURED", "subject": "vulnerable component presence", "scope": "captured product snapshot", "decision_relevant": true, "evidence_refs": ["ev-1"]}
  ],
  "evidence": [
    {"id": "ev-1", "kind": "observation", "locator": "det:det-0001"}
  ],
  "negative_argument": {
    "prerequisite": "the vulnerable component is present in the product snapshot",
    "necessity": "the advisory requires the affected component to be present",
    "supporting_claim_ids": ["c1"],
    "supporting_evidence_refs": ["ev-1"],
    "alternative_implementations": ["none identified in the captured snapshot"],
    "strongest_counterexample": "a different snapshot could carry the component",
    "disconfirmation_attempts": [
      {"claim_id": "c1", "method": "TARGETED_TOOL_CALL", "description": "read the captured product snapshot", "evidence_refs": ["ev-1"], "outcome": "NO_COUNTEREXAMPLE_FOUND"}
    ]
  },
  "proposed_action": {"kind": "CLOSE", "instruction": "close the ticket as not exploitable", "rationale": "the recorded snapshot carries no vulnerable component", "scope": "captured product snapshot", "decisive_claim_ids": ["c1"], "reconsider_when": ["the vulnerable component appears in a captured snapshot"]}
}`

// cliAssessmentForeignAuthority returns a Product A verdict spelling —
// decodeAssessment rejects it, so the finding lands on the technical-error
// channel instead of producing a safe-looking package.
const cliAssessmentForeignAuthority = `{
  "schema_version": "assessment.v4",
  "verdict": "NOT_AFFECTED",
  "summary": "authoritative verdict spelled in Product A terms",
  "confidence": {"level": "HIGH", "reason": "foreign authority spelling"},
  "claims": []
}`

func staticReply(body string) func(int) triageReply {
	return func(int) triageReply { return triageReply{content: body} }
}

// detThenAssessment scripts turn 1: one allowlisted det call
// (get_product_snapshot), turn 2: the assessment JSON.
// detThenContextOnly is the v4 fixture for both investigator and blind
// roles when the scripted product has no role-local evidence to cite. It is
// a context-only negative, so the primary answer is UNRESOLVED and no
// dispatch authority follows.
func detThenContextOnly(t *testing.T) func(int) triageReply {
	t.Helper()
	return detThenAssessment(cliAgentAutoJSON(t, cliAgentAutoNegative(nil)))
}

// contextOnlyAgentReplies scripts the full multi-role exchange for a
// context-only negative: investigator assessment, blind assessment, one
// challenge tool call, then the adversarial review. When intake is true the
// first call is a Stage 0 intake proposal.
func contextOnlyAgentReplies(t *testing.T, intake bool) func(int) triageReply {
	t.Helper()
	assessment := cliAgentAutoJSON(t, cliAgentAutoNegative(nil))
	review := cliAgentAutoJSON(t, cliAgentAutoReview())
	return func(call int) triageReply {
		if intake {
			if call == 0 {
				return triageReply{content: `{"schema_version":"intake-proposal.v1","vulnerability_ids":["CVE-2099-0001"],"component":"ticketprod","package":"example.com/ticketprod","severity":"high","summary":"fixture intake"}`}
			}
			call--
		}
		switch call {
		case 0, 1:
			return triageReply{content: assessment}
		case 2:
			return triageReply{toolCalls: []map[string]any{{
				"id": "challenge-1", "type": "function",
				"function": map[string]any{"name": "get_product_snapshot", "arguments": "{}"},
			}}}
		default:
			return triageReply{content: review}
		}
	}
}

// contextOnlyAgentScript is the same context-only exchange for the
// finding/model-routed fake server, so several runs against one server each
// start their role sequence from zero.
func contextOnlyAgentScript(t *testing.T) func(_, model string, call int) autoReply {
	t.Helper()
	assessment := cliAgentAutoJSON(t, cliAgentAutoNegative(nil))
	review := cliAgentAutoJSON(t, cliAgentAutoReview())
	return func(_, model string, call int) autoReply {
		if model == "triage-model" {
			return autoReply{content: assessment}
		}
		switch call {
		case 0:
			return autoReply{content: assessment}
		case 1:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: review}
		}
	}
}

// agentAutoBudgetScript scripts the three v7 role sessions from one
// role-routed fake endpoint. Each role starts with the same typed snapshot
// tool call and then returns its final artifact on the bounded finalization
// turn, which is exactly what --max-steps 1 exercises.
func agentAutoBudgetScript(t *testing.T) func(_, model string, call int) autoReply {
	t.Helper()
	assessment := cliAgentAutoJSON(t, cliAgentAutoNegative(nil))
	review := cliAgentAutoReview()
	attempt := review["disconfirmation_attempts"].([]any)[0].(map[string]any)
	delete(attempt, "evidence_refs")
	attempt["tool_call_id"] = "challenge-1"
	reviewJSON := cliAgentAutoJSON(t, review)
	return func(_, model string, call int) autoReply {
		if model == "triage-model" {
			if call == 0 {
				return autoReply{toolCalls: cliAgentAutoToolCall("investigator-1", "get_product_snapshot")}
			}
			return autoReply{content: assessment}
		}
		switch call {
		case 0:
			return autoReply{toolCalls: cliAgentAutoToolCall("blind-1", "get_product_snapshot")}
		case 1:
			return autoReply{content: assessment}
		case 2:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: reviewJSON}
		}
	}
}

func detThenAssessment(assessment string) func(int) triageReply {
	return func(call int) triageReply {
		if call == 0 {
			return triageReply{toolCalls: []map[string]any{{
				"id": "call-1", "type": "function",
				"function": map[string]any{"name": "get_product_snapshot", "arguments": "{}"},
			}}}
		}
		return triageReply{content: assessment}
	}
}

func wantExit(t *testing.T, err error, code int) {
	t.Helper()
	var ee *cliExitError
	if !errors.As(err, &ee) || ee.code != code {
		t.Fatalf("runTriage error = %v, want exit code %d", err, code)
	}
}

func runDir(t *testing.T, out, findingID string) string {
	t.Helper()
	dir, err := triage.RunDirName(findingID)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(out, dir)
}

func assertFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("expected artifact %s: %v", path, err)
	}
	return data
}

func assertNoFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("unexpected artifact %s exists", path)
	}
}

func readAgentDecision(t *testing.T, dir string) triage.AgentDecisionPackage {
	t.Helper()
	pkg, err := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(dir, "decision.json")))
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

// slowSnapshotBuilder consumes the finding deadline before the first model
// session. The record must fail closed without reaching the provider.
type slowSnapshotBuilder struct {
	delay    time.Duration
	manifest triage.SnapshotManifest
}

func (b slowSnapshotBuilder) Build(context.Context, triage.FindingInput) (triage.SnapshotManifest, error) {
	time.Sleep(b.delay)
	return b.manifest, nil
}

type countingChatClient struct{ calls int }

func (c *countingChatClient) Chat(context.Context, llm.ModelRole, string, []llm.ChatMessage, []llm.ToolDefinition) (llm.ChatMessage, string, error) {
	c.calls++
	return llm.ChatMessage{}, "", errors.New("llm refusal: model must not be reached")
}
func (c *countingChatClient) EffectiveModel(llm.ModelRole) string { return "triage-model" }

func TestTriageAgentAutoDeadlineIncludesStage0(t *testing.T) {
	repo := cliFixtureRepo(t)
	raw := []byte(`{"schema_version":"finding.v1","finding_id":"deadline-1","vulnerability":{"ids":["CVE-2099-0001"]},"component":{"name":"ghost","package":"example.org/ghostpkg","version":"v0.5.0","ecosystem":"go"},"target":{"repository":"` + repo + `"},"scanner":{"severity":"high"}}`)
	findings, err := triage.ParseFindings(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	in := findings[0]
	client := &countingChatClient{}
	writer := triage.ArtifactWriter{}
	out := t.TempDir()
	_, _, _, _, runErr := runAgentAutoFinding(
		context.Background(), in,
		slowSnapshotBuilder{delay: 80 * time.Millisecond, manifest: triage.SnapshotManifest{SchemaVersion: triage.SnapshotSchemaVersion, FindingID: "deadline-1", ContentHash: "deadline-snapshot"}},
		client, client,
		triage.DecisionModeAgentAuto,
		triage.ReviewerConfig{InvestigatorModel: "triage-model", InvestigatorFamily: "a", ReviewerModel: "review-model", ReviewerFamily: "b"},
		triage.AgentLimits{Timeout: 20 * time.Millisecond},
		triage.FindingBudgetLimits{Deadline: 20 * time.Millisecond},
		writer, out, false, false, "", triage.Stage0Result{}, nil, "", true, triage.InvestigationInputs{}, nil, false,
	)
	if runErr == nil {
		t.Fatal("deadline-consuming Stage0 returned nil error")
	}
	if client.calls != 0 {
		t.Fatalf("deadline-consuming Stage0 reached the model %d time(s)", client.calls)
	}
}

// TestTriageAgentAuto checks the CLI mode switch on a context-only
// negative: the primary answer is UNRESOLVED, so both agent_auto and
// shadow publish a HUMAN_REQUIRED resolution with no authority and no
// outbox action. The scripted negative's missing evidence is never upgraded
// into a false NO merely because the agent asserted one.
func TestTriageAgentAuto(t *testing.T) {
	srv := fakeAgentAutoLLM(t, func(_, model string, call int) autoReply {
		if model == "triage-model" {
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		}
		switch call {
		case 0:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		case 1:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoReview())}
		}
	})
	repo := cliFixtureRepo(t)
	triageEnv(t, srv.URL)

	autoOut := filepath.Join(t.TempDir(), "auto")
	if err := runTriage([]string{"--input", writeFindings(t, triageFinding("auto-mode-1", repo)), "--out", autoOut, "--decision-mode", "agent_auto"}); err != nil {
		t.Fatalf("agent_auto: %v", err)
	}
	autoPkg, err := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(runDir(t, autoOut, "auto-mode-1"), "decision.json")))
	if err != nil {
		t.Fatal(err)
	}
	if autoPkg.Triage == nil || autoPkg.Triage.Status != triage.TriageStatusUnresolved ||
		autoPkg.Triage.Exploitability != "" {
		t.Fatalf("agent_auto primary answer = %+v", autoPkg.Triage)
	}
	if autoPkg.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired ||
		autoPkg.Resolution.Authorized || autoPkg.Resolution.Authority != triage.ResolutionAuthorityNone {
		t.Fatalf("agent_auto resolution = %+v", autoPkg.Resolution)
	}
	assertNoFile(t, filepath.Join(autoOut, triage.ActionsOutboxFileName))

	shadowOut := filepath.Join(t.TempDir(), "shadow")
	if err := runTriage([]string{"--input", writeFindings(t, triageFinding("auto-mode-2", repo)), "--out", shadowOut, "--decision-mode", "shadow"}); err != nil {
		t.Fatalf("shadow: %v", err)
	}
	shadowPkg, err := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(runDir(t, shadowOut, "auto-mode-2"), "decision.json")))
	if err != nil {
		t.Fatal(err)
	}
	if shadowPkg.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired ||
		shadowPkg.Resolution.Authorized || shadowPkg.Resolution.Authority != triage.ResolutionAuthorityNone {
		t.Fatalf("shadow resolution = %+v", shadowPkg.Resolution)
	}
	assertNoFile(t, filepath.Join(shadowOut, triage.ActionsOutboxFileName))
}

// TestTriageMixedBatch proves one finding's provider failure does not stop
// the batch: the healthy finding publishes an authorized decision and one
// outbox action, the failing finding publishes a terminal FAILED package, and
// no output claims a remote tracker transition.
func TestTriageMixedBatch(t *testing.T) {
	srv := fakeAgentAutoLLM(t, func(findingID, model string, call int) autoReply {
		if findingID == "mixed-fail" && model == "triage-model" {
			return autoReply{status: http.StatusBadRequest}
		}
		if model == "triage-model" {
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		}
		switch call {
		case 0:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		case 1:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoReview())}
		}
	})
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("mixed-ok", repo), triageFinding("mixed-fail", repo))
	out := filepath.Join(t.TempDir(), "out")
	triageEnv(t, srv.URL)
	err := runTriage([]string{"--input", input, "--out", out, "--decision-mode", "agent_auto"})
	wantExit(t, err, triage.ExitCodeError)

	okDir := runDir(t, out, "mixed-ok")
	pkg, derr := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(okDir, "decision.json")))
	if derr != nil {
		t.Fatalf("healthy decision: %v", derr)
	}
	if pkg.Triage == nil || pkg.Triage.Status != triage.TriageStatusUnresolved ||
		pkg.Triage.Exploitability != "" {
		t.Fatalf("healthy primary answer = %+v", pkg.Triage)
	}
	if pkg.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired || pkg.Resolution.Authorized {
		t.Fatalf("healthy resolution = %+v", pkg.Resolution)
	}
	assertNoFile(t, filepath.Join(out, triage.ActionsOutboxFileName))
	failPkg, ferr := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(runDir(t, out, "mixed-fail"), "decision.json")))
	if ferr != nil {
		t.Fatalf("failed decision: %v", ferr)
	}
	if failPkg.Resolution.Outcome != triage.ResolutionOutcomeFailed || failPkg.Resolution.Authorized {
		t.Fatalf("failed resolution = %+v", failPkg.Resolution)
	}
	if lines := countFileLines(t, filepath.Join(out, triage.ResultsJSONLFileName)); lines != 2 {
		t.Fatalf("results.jsonl lines = %d, want 2", lines)
	}
}

func countFileLines(t *testing.T, path string) int {
	t.Helper()
	data := assertFile(t, path)
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// TestTriageCLIFlags covers the strict argument contract: every shape of
// malformed invocation exits 2 before any LLM traffic.
func TestTriageCLIFlags(t *testing.T) {
	srv, _ := fakeTriageLLM(t, staticReply(cliAssessmentDet))
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("f-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "missing input", args: []string{"--out", out}},
		{name: "missing --out", args: []string{"--input", input}},
		{name: "unknown --fail-on", args: []string{"--input", input, "--out", out, "--fail-on", "block-everything"}},
		{name: "bad --det-tools", args: []string{"--input", input, "--out", out, "--det-tools", "sometimes"}},
		{name: "input and ticket", args: []string{"--input", input, "--ticket", input, "--out", out}},
		{name: "input and replay", args: []string{"--input", input, "--replay-run", out, "--out", out}},
		{name: "missing --llm-env file", args: []string{"--input", input, "--out", out, "--llm-env", filepath.Join(t.TempDir(), "no-such.env")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			triageEnv(t, srv.URL)
			wantExit(t, runTriage(tc.args), triage.ExitCodeError)
		})
	}
}

// TestTriageCLIE2EChain runs the full pipeline on the real fixture:
// --input finding.v1 → snapshot → scripted agent (one det call) →
// FactGate VALID det: reference → decision package → artifacts →
// offline --replay-run byte-identical decision.json.
func TestTriageCLIE2EChain(t *testing.T) {
	srv := fakeAgentAutoLLM(t, func(_, model string, call int) autoReply {
		if model == "triage-model" {
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		}
		switch call {
		case 0:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		case 1:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoReview())}
		}
	})
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("e2e-cli-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	if err := runTriage([]string{"--input", input, "--out", out, "--decision-mode", "agent_auto"}); err != nil {
		t.Fatalf("runTriage: %v", err)
	}

	dir := runDir(t, out, "e2e-cli-1")
	for _, name := range []string{
		"input.json", "snapshot.json", "stage0.json", "intake.json",
		"prompt-input.json", "agent-manifest.json", "agent-investigator-assessment.json",
		"agent-blind-assessment.json", "agent-verification-report.json", "agent-adversarial-review.json",
		"agent-transcripts.json", "agent-final-resolution.json",
		"decision.json", "decision.md",
		"agent-observations-investigator.json", "agent-observations-blind-reviewer.json",
		"agent-observations-challenge-reviewer.json",
		filepath.Join("audit", "events.jsonl"),
	} {
		assertFile(t, filepath.Join(dir, name))
	}
	assertFile(t, filepath.Join(out, "metrics.json"))
	assertNoFile(t, filepath.Join(out, triage.ActionsOutboxFileName))
	assertFile(t, filepath.Join(out, triage.ResultsJSONLFileName))

	pkg, err := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(dir, "decision.json")))
	if err != nil {
		t.Fatalf("decision.json: %v", err)
	}
	if pkg.SchemaVersion != triage.DecisionPackageV7SchemaVersion {
		t.Fatalf("decision schema_version = %q", pkg.SchemaVersion)
	}
	if pkg.Triage == nil {
		t.Fatal("v7 package carries no primary triage answer")
	}
	// The scripted negative is context-only: it cites no role-local
	// evidence, so the primary answer stays INCONCLUSIVE and no action is
	// authorized. A missing-evidence fixture must never become a false NO
	// or a technical failure.
	if pkg.Triage.Status != triage.TriageStatusUnresolved || pkg.Triage.Exploitability != "" ||
		pkg.Triage.Scope.Coverage != triage.TriageCoverageCovered ||
		pkg.Triage.Scope.Requested.Kind != triage.TriageTargetSourceSnapshot {
		t.Fatalf("primary answer = %+v", pkg.Triage)
	}
	if pkg.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired ||
		pkg.Resolution.Authorized || pkg.Resolution.Authority != triage.ResolutionAuthorityNone {
		t.Fatalf("resolution = %+v", pkg.Resolution)
	}
	if pkg.Judgment == nil || pkg.ProposedAction == nil || pkg.ProposedAction.Instruction == "" {
		t.Fatalf("the preserved investigator axes are missing: %+v", pkg)
	}
	card := string(assertFile(t, filepath.Join(dir, "decision.md")))
	first, _, _ := strings.Cut(card, "## Audit detail")
	if !strings.Contains(first, "Assessment: **UNRESOLVED**") ||
		!strings.Contains(first, "coverage COVERED") ||
		strings.Contains(first, "LOWER_PRIORITY") || strings.Contains(first, "CLOSE") {
		t.Fatalf("public card is not the v6 answer-first card:\n%s", first)
	}

	// --- offline v6 replay: it re-derives the same answer and resolution
	// and emits no new authorization or action.
	outReplay := filepath.Join(t.TempDir(), "replay")
	if err := runTriage([]string{"--replay-run", dir, "--out", outReplay}); err != nil {
		t.Fatalf("--replay-run: %v", err)
	}
	entries, err := filepath.Glob(filepath.Join(outReplay, "*-replay-*"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("replay output dir = %v, err=%v", entries, err)
	}
	var rep triage.AgentReplayReport
	if err := json.Unmarshal(assertFile(t, filepath.Join(entries[0], "agent-replay.json")), &rep); err != nil {
		t.Fatalf("agent-replay.json: %v", err)
	}
	if rep.ResolutionHash != triage.CanonicalAgentFinalResolutionHash(pkg.Resolution) {
		t.Fatal("replay resolution differs from the published decision")
	}
	if rep.Triage == nil || triage.CanonicalTriageAnswerHash(*rep.Triage) != triage.CanonicalTriageAnswerHash(*pkg.Triage) {
		t.Fatal("replay answer differs from the published decision")
	}
	if rep.AuthorizationCreated || rep.ExecutableActionCreated || rep.HumanDecisionCreated {
		t.Fatal("replay created new authority or an action")
	}
	assertNoFile(t, filepath.Join(outReplay, triage.ActionsOutboxFileName))
}

// TestTriageCLIPrintsActionPackageSummary: a completed `triage` announces
// the human action package, not the investigation artifacts. The single
// stdout line names the finding, the proposed action, the derived support,
// the machine disposition and the decision.md path; assessment.json is
// never presented as the result.
func TestTriageCLIPrintsActionPackageSummary(t *testing.T) {
	srv := fakeAgentAutoLLM(t, func(_, model string, call int) autoReply {
		if model == "triage-model" {
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		}
		switch call {
		case 0:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		case 1:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoReview())}
		}
	})
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("summary-cli-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	var runErr error
	stdout := captureStdout(t, func() {
		runErr = runTriage([]string{"--input", input, "--out", out, "--decision-mode", "agent_auto"})
	})
	if runErr != nil {
		t.Fatalf("runTriage: %v", runErr)
	}
	dir := runDir(t, out, "summary-cli-1")
	decisionPath := filepath.Join(dir, "decision.md")
	assertFile(t, decisionPath)
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		if strings.Contains(line, "summary-cli-1") && (strings.Contains(line, "exploitability=") || strings.Contains(line, "assessment=")) {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("primary result lines = %v (stdout=%q)", lines, stdout)
	}
	for _, want := range []string{
		"summary-cli-1", "assessment=UNRESOLVED", "coverage=COVERED",
		"recommended_action=OBTAIN_EVIDENCE", "authority=NONE", "authorized=false",
		filepath.Join("summary-cli-1", "decision.md"),
	} {
		if !strings.Contains(lines[0], want) {
			t.Fatalf("primary result missing %q: %q", want, lines[0])
		}
	}
	for _, unwanted := range []string{"fact_validation=", "remote", "applied"} {
		if strings.Contains(lines[0], unwanted) {
			t.Fatalf("primary result claims or points at an unexpected artifact (%q): %q", unwanted, lines[0])
		}
	}
}

// TestTriageCLIRecordDecision: a person records Accept/Reject against the
// exact delivered decision-package.v5 HUMAN_REQUIRED handoff with no --out,
// model credentials or network call. The record binds the canonical v5
// package and selected projection; decision.json, decision.md and the agent
// artifacts stay byte-identical, and no output presents a machine result.
func TestTriageCLIRecordDecision(t *testing.T) {
	dir, pkg, out := runCLIHumanRequired(t, "record-cli-1")
	if pkg.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired ||
		pkg.Resolution.Authorized || pkg.Resolution.Authority != triage.ResolutionAuthorityNone ||
		pkg.HumanReviewPlan == nil || len(pkg.HumanReviewPlan.Variables) == 0 {
		t.Fatalf("record fixture is not a v5 human handoff: %+v", pkg.Resolution)
	}

	protected := map[string][]byte{}
	for _, path := range []string{
		filepath.Join(dir, "decision.json"),
		filepath.Join(dir, "decision.md"),
		filepath.Join(dir, "agent-manifest.json"),
		filepath.Join(dir, "agent-final-resolution.json"),
		filepath.Join(out, "metrics.json"),
	} {
		data, rerr := os.ReadFile(path)
		if rerr == nil {
			protected[path] = data
		} else if !os.IsNotExist(rerr) {
			t.Fatalf("read %s: %v", path, rerr)
		}
	}
	card := string(assertFile(t, filepath.Join(dir, "decision.md")))
	for _, want := range []string{
		"## Human review packet", "deployment_perimeter", "unknown",
		"ACCEPT_ENVIRONMENTAL_MITIGATION", "--review-start", "--review-finish",
		"--record-decision", "--decision accept", "--decision reject",
	} {
		if !strings.Contains(card, want) {
			t.Fatalf("decision.md lacks %q:\n%s", want, card)
		}
	}

	// Record mode needs no model at all: the live endpoint is already closed
	// and every LLM_* environment value was cleared by the fixture.
	for _, k := range []string{
		"LLM_ENABLED", "LLM_BASE_URL", "LLM_API_KEY",
		"LLM_ANALYZE_MODEL", "LLM_BUILD_MODEL", "LLM_MAX_TOKENS",
	} {
		t.Setenv(k, "")
	}
	record := func(args ...string) (string, error) {
		var runErr error
		stdout := captureStdout(t, func() { runErr = runTriage(args) })
		return stdout, runErr
	}

	// The prepared branch needs one environment answer before Accept/Reject.
	if _, err := record("--record-decision", dir, "--decision", "accept", "--actor", "alice"); err == nil ||
		!strings.Contains(err.Error(), "environment answers are required") && !strings.Contains(err.Error(), "projection") {
		t.Fatalf("decision before an environment answer was accepted: %v", err)
	}
	answerOut, err := record("--record-decision", dir, "--actor", "alice", "--answer", "deployment_perimeter=public")
	if err != nil {
		t.Fatalf("record answer: %v", err)
	}
	pin := presentedReviewProjection(t, answerOut)
	if !strings.Contains(answerOut, "status=COMPLETE") {
		t.Fatalf("answer did not select a complete prepared branch: %s", answerOut)
	}

	stdout, err := record("--record-decision", dir, "--decision", "accept", "--actor", "alice",
		"--projection-hash", pin, "--reason", "reviewed the prepared packet")
	if err != nil {
		t.Fatalf("record accept: %v", err)
	}
	line := strings.TrimSpace(stdout)
	if line == "" || strings.Contains(line, "\n") {
		t.Fatalf("record mode did not print one decision line: %q", stdout)
	}
	for _, want := range []string{"record-cli-1", "decision=ACCEPT", "record=", "human-decisions"} {
		if !strings.Contains(line, want) {
			t.Fatalf("record output lacks %q: %q", want, line)
		}
	}
	for _, unwanted := range []string{"machine=", "action=", "support=", "verdict="} {
		if strings.Contains(line, unwanted) {
			t.Fatalf("record output presents a machine result (%q): %q", unwanted, line)
		}
	}
	recordPath := strings.TrimSpace(line[strings.Index(line, "record=")+len("record="):])
	if _, serr := os.Stat(recordPath); serr != nil {
		t.Fatalf("printed record path does not exist: %v", serr)
	}
	history, err := triage.ReadAgentHumanDecisions(dir, pkg)
	if err != nil {
		t.Fatalf("ReadAgentHumanDecisions: %v", err)
	}
	if len(history) != 1 || history[0].Decision != triage.HumanDecisionAccept || history[0].Actor != "alice" ||
		history[0].DecisionPackageHash != triage.CanonicalAgentDecisionPackageHash(pkg) ||
		history[0].ProjectionHash != pin || history[0].BranchID == "" {
		t.Fatalf("accept history = %+v", history)
	}

	stdout, err = record("--record-decision", dir, "--decision", "reject", "--actor", "bob",
		"--projection-hash", pin, "--reason", "deployment evidence is still missing")
	if err != nil {
		t.Fatalf("record reject: %v", err)
	}
	if line := strings.TrimSpace(stdout); !strings.Contains(line, "decision=REJECT") {
		t.Fatalf("reject output = %q", line)
	}
	history, err = triage.ReadAgentHumanDecisions(dir, pkg)
	if err != nil {
		t.Fatalf("ReadAgentHumanDecisions after reject: %v", err)
	}
	if len(history) != 2 || history[1].Decision != triage.HumanDecisionReject || history[1].Actor != "bob" {
		t.Fatalf("accept+reject history = %+v", history)
	}

	for path, before := range protected {
		if after, rerr := os.ReadFile(path); rerr != nil || string(after) != string(before) {
			t.Fatalf("%s changed after recording human decisions: err=%v", path, rerr)
		}
	}

	missing := t.TempDir()
	invalidInput := writeFindings(t, triageFinding("record-cli-invalid", cliFixtureRepo(t)))
	for name, args := range map[string][]string{
		"unknown decision":        {"--record-decision", dir, "--decision", "maybe", "--actor", "alice", "--reason", "reviewed"},
		"blank actor":             {"--record-decision", dir, "--decision", "accept", "--actor", "   ", "--reason", "reviewed"},
		"input is exclusive":      {"--record-decision", dir, "--decision", "accept", "--actor", "alice", "--reason", "reviewed", "--input", invalidInput},
		"out is unrelated":        {"--record-decision", dir, "--decision", "accept", "--actor", "alice", "--reason", "reviewed", "--out", out},
		"decision needs record":   {"--input", invalidInput, "--out", out, "--decision", "accept", "--actor", "alice", "--reason", "reviewed"},
		"missing package":         {"--record-decision", missing, "--decision", "accept", "--actor", "alice", "--reason", "reviewed"},
		"review session orphaned": {"--record-decision", dir, "--actor", "alice", "--review-touch", "--review-session", "rs-missing"},
	} {
		t.Run(name, func(t *testing.T) {
			wantExit(t, runTriage(args), triage.ExitCodeError)
		})
	}
	history, err = triage.ReadAgentHumanDecisions(dir, pkg)
	if err != nil {
		t.Fatalf("ReadAgentHumanDecisions after rejected invocations: %v", err)
	}
	if len(history) != 2 {
		t.Fatalf("rejected invocations changed history: %+v", history)
	}
}

// TestTriageCLIPolicyFailOn: --fail-on human-required turns a
// HUMAN_REQUIRED answer into exit 1 while the package itself stays
// byte-identical. The operational threshold reads the resolution axis, not
// the primary exploitability answer.
func TestTriageCLIPolicyFailOn(t *testing.T) {
	srv := fakeAgentAutoLLM(t, func(_, model string, call int) autoReply {
		if model == "triage-model" {
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		}
		switch call {
		case 0:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoNegative(nil))}
		case 1:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: cliAgentAutoJSON(t, cliAgentAutoReview())}
		}
	})
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("policy-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	wantExit(t, runTriage([]string{
		"--input", input, "--out", out, "--decision-mode", "shadow", "--fail-on", "human-required",
	}), triage.ExitCodePolicy)

	pkg, err := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(runDir(t, out, "policy-1"), "decision.json")))
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Triage == nil || pkg.Triage.Status != triage.TriageStatusUnresolved ||
		pkg.Triage.Exploitability != "" {
		t.Fatalf("primary answer = %+v", pkg.Triage)
	}
	if pkg.Resolution.Outcome != triage.ResolutionOutcomeHumanRequired || pkg.Resolution.Authorized ||
		pkg.Resolution.Authority != triage.ResolutionAuthorityNone {
		t.Fatalf("resolution = %+v, want unauthorized human-required", pkg.Resolution)
	}
}

// TestTriageCLITechnicalInput: malformed input never reaches the agent —
// the parse failure is a technical error (exit 2), not an empty batch.
func TestTriageCLITechnicalInput(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "findings.json")
	if err := os.WriteFile(bad, []byte(`{"schema_version":"finding.v2","finding_id":1,`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	srv, _ := fakeTriageLLM(t, staticReply(cliAssessmentDet))
	triageEnv(t, srv.URL)
	wantExit(t, runTriage([]string{"--input", bad, "--out", out}), triage.ExitCodeError)
}

// TestTriageCLIForeignAuthority: a Product A verdict spelling in the agent
// reply is rejected at decode — the run lands on a terminal FAILED package,
// never a safe-looking decision.
func TestTriageCLIForeignAuthority(t *testing.T) {
	srv, _ := fakeTriageLLM(t, staticReply(cliAssessmentForeignAuthority))
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("foreign-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	wantExit(t, runTriage([]string{"--input", input, "--out", out}), triage.ExitCodeError)

	dir := runDir(t, out, "foreign-1")
	pkg, err := triage.DecodeAgentDecisionPackageJSON(assertFile(t, filepath.Join(dir, "decision.json")))
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Resolution.Outcome != triage.ResolutionOutcomeFailed || pkg.Resolution.Authorized {
		t.Fatalf("foreign authority resolution = %+v", pkg.Resolution)
	}
}

// TestTriageCLITamperedReplay: a report whose stored decision no longer
// matches the recomposed package is a provenance failure — replay fails
// closed (exit 2), never re-renders the tampered bytes. The tampered card
// is self-consistent, so the failure comes from the machine-admissibility
// comparison, not from Markdown byte drift.
func TestTriageCLITamperedReplay(t *testing.T) {
	srv, _ := fakeTriageLLM(t, contextOnlyAgentReplies(t, false))
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("tamper-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	if err := runTriage([]string{"--input", input, "--out", out}); err != nil {
		t.Fatalf("runTriage: %v", err)
	}
	dir := runDir(t, out, "tamper-1")

	decPath := filepath.Join(dir, "decision.json")
	pkg, err := triage.DecodeAgentDecisionPackageJSON(assertFile(t, decPath))
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Triage == nil {
		t.Fatal("v6 package carries no triage answer to tamper")
	}
	pkg.Triage.Reason = "rewritten after the run"
	tampered, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "decision.md"), triage.RenderAgentDecisionMarkdown(pkg), 0o644); err != nil {
		t.Fatal(err)
	}

	wantExit(t, runTriage([]string{
		"--replay-run", dir, "--out", filepath.Join(t.TempDir(), "replay"),
	}), triage.ExitCodeError)
}

// TestTriageCLIVexProjection: the projection stays default-off and
// non-authoritative — an UNCHANGED package can never yield a
// not_affected statement, so the boundary records a denial and writes no
// vex.json; with the flag off the audit stays silent.
func TestTriageCLIVexProjection(t *testing.T) {
	srv := fakeAgentAutoLLM(t, contextOnlyAgentScript(t))
	repo := cliFixtureRepo(t)

	// flag off: no vex.json, no audit event at all.
	input := writeFindings(t, triageFinding("vex-off", repo))
	out := filepath.Join(t.TempDir(), "out")
	triageEnv(t, srv.URL)
	if err := runTriage([]string{"--input", input, "--out", out}); err != nil {
		t.Fatalf("runTriage: %v", err)
	}
	dir := runDir(t, out, "vex-off")
	assertFile(t, filepath.Join(dir, "decision.json"))
	assertNoFile(t, filepath.Join(dir, "vex.json"))
	audit := string(assertFile(t, filepath.Join(dir, "audit", "events.jsonl")))
	if strings.Contains(audit, "vex_projection") {
		t.Fatalf("audit must stay silent on the projection when the flag is off: %s", audit)
	}

	// flag on: UNCHANGED is inadmissible for not_affected → denial audit,
	// no vex.json, exit code unchanged.
	input2 := writeFindings(t, triageFinding("vex-on", repo))
	out2 := filepath.Join(t.TempDir(), "out")
	if err := runTriage([]string{"--input", input2, "--out", out2, "--vex-projection"}); err != nil {
		t.Fatalf("runTriage --vex-projection: %v", err)
	}
	dir2 := runDir(t, out2, "vex-on")
	pkg := readAgentDecision(t, dir2)
	if pkg.DeterministicAssessment == nil || pkg.DeterministicAssessment.Recommendation != triage.RecommendationUnchanged {
		t.Fatalf("deterministic diagnostic missing or changed: %+v", pkg.DeterministicAssessment)
	}
	assertNoFile(t, filepath.Join(dir2, "vex.json"))
	audit2 := string(assertFile(t, filepath.Join(dir2, "audit", "events.jsonl")))
	if !strings.Contains(audit2, `"type":"vex_projection"`) || !strings.Contains(audit2, `"status":"denied"`) {
		t.Fatalf("audit must record the denied projection: %s", audit2)
	}
}

// TestAdmissionCheckGateSemantics pins the admission-check exit contract:
// the falsifier-proof final gate is the enforcement surface whose exit
// code fails a run when a cited mandatory condition lacks a VERIFIED
// proof. CheckPass is not fatal; a falsifier check whose status is merely
// UNVERIFIED (recorded limitation, not forged/malformed evidence) is not
// fatal either; every other non-PASS outcome — including UNVERIFIED on a
// different check and any falsifier check whose status is CheckFail — is
// fatal and must produce a non-zero run exit. This is distinct from the
// offline izyan-heldout-gate reporter's pass/fail summary, which never
// blocks case admission.
func TestAdmissionCheckGateSemantics(t *testing.T) {
	cases := []struct {
		name    string
		checkID string
		status  triage.CheckStatus
		fatal   bool
	}{
		{"pass is never fatal", triage.CheckIDFalsifierProof, triage.CheckPass, false},
		{"falsifier UNVERIFIED is a recorded limitation", triage.CheckIDFalsifierProof, triage.CheckUnverified, false},
		{"falsifier CONFLICTING is fatal (forged/malformed proof)", triage.CheckIDFalsifierProof, triage.CheckConflicting, true},
		{"falsifier ERROR is fatal", triage.CheckIDFalsifierProof, triage.CheckError, true},
		{"non-falsifier UNVERIFIED is fatal", triage.CheckIDRiskPolicy, triage.CheckUnverified, true},
		{"non-falsifier INVALID is fatal", triage.CheckIDPackageStability, triage.CheckInvalid, true},
	}
	for _, tc := range cases {
		if got := fatalFinalGateResult(tc.checkID, tc.status); got != tc.fatal {
			t.Fatalf("%s: fatalFinalGateResult(%q, %q) = %v, want %v", tc.name, tc.checkID, tc.status, got, tc.fatal)
		}
	}
}

// TestTriageCLIWithoutBaselineDeliversHumanPackage covers every live mode:
// finding input, generic ticket input and replay. None may require an
// external control result, and the batch metrics artifact is observational
// only (triage-metrics.v3, no false-safe claim). The obsolete live
// --baseline flag is refused with a pointer to offline evaluation.
func TestTriageCLIWithoutBaselineDeliversHumanPackage(t *testing.T) {
	srv, _ := fakeTriageLLM(t, contextOnlyAgentReplies(t, false))
	repo := cliFixtureRepo(t)
	input := writeFindings(t, triageFinding("no-baseline-live-1", repo))
	out := filepath.Join(t.TempDir(), "out")

	triageEnv(t, srv.URL)
	if err := runTriage([]string{"--input", input, "--out", out}); err != nil {
		t.Fatalf("live finding input without a baseline: %v", err)
	}
	dir := runDir(t, out, "no-baseline-live-1")
	pkg := readAgentDecision(t, dir)
	if pkg.ProposedAction.Kind == "" || pkg.ProposedAction.Instruction == "" {
		t.Fatalf("human action package missing: %+v", pkg.ProposedAction)
	}

	var metricsDoc struct {
		SchemaVersion string         `json:"schema_version"`
		Metrics       map[string]any `json:"metrics"`
	}
	if err := json.Unmarshal(assertFile(t, filepath.Join(out, "metrics.json")), &metricsDoc); err != nil {
		t.Fatalf("metrics.json: %v", err)
	}
	if metricsDoc.SchemaVersion != triage.MetricsSchemaVersion {
		t.Fatalf("metrics schema = %q, want %q", metricsDoc.SchemaVersion, triage.MetricsSchemaVersion)
	}
	for _, removed := range []string{"false_safe_count", "false_safe_verified", "false_safe_violation", "unverified_reduction_count"} {
		if _, ok := metricsDoc.Metrics[removed]; ok {
			t.Fatalf("production metrics still claim %q: %v", removed, metricsDoc.Metrics)
		}
	}
	for _, want := range []string{"findings_total", "successful_package_rate", "technical_error_rate", "wall_time_ms"} {
		if _, ok := metricsDoc.Metrics[want]; !ok {
			t.Fatalf("production metrics missing %q: %v", want, metricsDoc.Metrics)
		}
	}

	// The removed live flag cannot silently degrade into "flag not
	// defined": it names the offline evaluator.
	err := runTriage([]string{"--input", input, "--out", filepath.Join(t.TempDir(), "obsolete"), "--baseline", "baselines.json"})
	wantExit(t, err, triage.ExitCodeError)
	if !strings.Contains(err.Error(), "eval triage") {
		t.Fatalf("obsolete --baseline error does not point to offline evaluation: %v", err)
	}

	// --- generic ticket input: the same human package with no external
	// control anywhere in the run configuration. ---
	ticketRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(ticketRepo, "go.mod"), []byte("module example.com/ticketprod\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ticketRepo, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	siteConfig, err := json.Marshal(map[string]any{
		"schema_version": "triage-site.v1",
		"sources": map[string]any{
			"repositories": []map[string]any{{
				"id": "ticketprod", "kind": "local", "root": ticketRepo, "ecosystem": "go",
			}},
			"advisory": map[string]any{"priority": []string{"ticket"}, "freeze": true},
		},
		"resolution": map[string]any{"max_candidates": 16, "max_feedback_passes": 2},
		"policy":     map[string]any{"on_drift": "error"},
		"budgets":    map[string]any{"max_advisory_bytes": 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	sitePath := filepath.Join(t.TempDir(), "triage-site.json")
	if err := os.WriteFile(sitePath, siteConfig, 0o644); err != nil {
		t.Fatal(err)
	}
	ticketPath := filepath.Join(t.TempDir(), "ticket.txt")
	if err := os.WriteFile(ticketPath, []byte("Vulnerability: CVE-2099-0001\nComponent: ticketprod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ticketSrv, _ := fakeTriageLLM(t, contextOnlyAgentReplies(t, true))
	triageEnv(t, ticketSrv.URL)
	ticketOut := filepath.Join(t.TempDir(), "out")
	if err := runTriage([]string{"--ticket", ticketPath, "--config", sitePath, "--out", ticketOut}); err != nil {
		t.Fatalf("ticket input without a baseline: %v", err)
	}
	decisions, err := filepath.Glob(filepath.Join(ticketOut, "*", "decision.json"))
	if err != nil || len(decisions) != 1 {
		t.Fatalf("ticket decision packages = %v, err=%v", decisions, err)
	}
	ticketPkg := readAgentDecision(t, filepath.Dir(decisions[0]))
	if ticketPkg.ProposedAction.Instruction == "" {
		t.Fatalf("ticket human action package missing: %+v", ticketPkg.ProposedAction)
	}

	// --- replay: no model, no baseline, same recorded human package. ---
	replayEnv := filepath.Join(t.TempDir(), "replay")
	if err := runTriage([]string{"--replay-run", dir, "--out", replayEnv}); err != nil {
		t.Fatalf("replay without a baseline: %v", err)
	}
	replayed, err := filepath.Glob(filepath.Join(replayEnv, "*-replay-*"))
	if err != nil || len(replayed) != 1 {
		t.Fatalf("replay output = %v, err=%v", replayed, err)
	}
	if got := assertFile(t, filepath.Join(replayed[0], "agent-replay.json")); len(got) == 0 {
		t.Fatal("isolated replay wrote no replay report")
	}
	assertNoFile(t, filepath.Join(replayed[0], "decision.json"))
	assertNoFile(t, filepath.Join(replayEnv, triage.ActionsOutboxFileName))
}

// TestTriageCLIInvestigationInputs: --investigation-inputs captures a
// supplied advisory/fix set for both transports. The exact bytes are
// archived by digest, prompt-input.v1 is persisted before the agent loop,
// and the decision scope binds the records actually considered.
func TestTriageCLIInvestigationInputs(t *testing.T) {
	recordA := []byte(`{"id":"CVE-2099-0002","summary":"supplied captured advisory","aliases":["GHSA-cli-0002"]}`)
	fixA := []byte("--- a/probe.go\n+++ b/probe.go\n+supplied fix\n")
	manifestDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(manifestDir, "advisory.json"), recordA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(manifestDir, "fix.diff"), fixA, 0o644); err != nil {
		t.Fatal(err)
	}
	recordSHA, fixSHA := sha256TestHex(recordA), sha256TestHex(fixA)
	manifest := map[string]any{
		"schema_version": "investigation-inputs.v1",
		"records": []any{map[string]any{
			"record_id": "CVE-2099-0002", "aliases": []string{"GHSA-cli-0002"},
			"path": "advisory.json", "sha256": recordSHA, "source": "operator-freeze",
		}},
		"fixes": []any{map[string]any{
			"record_id": "CVE-2099-0002", "record_sha256": recordSHA,
			"locator": "https://example.test/fix/cli.diff", "outcome": "captured",
			"path": "fix.diff", "sha256": fixSHA,
		}},
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(manifestDir, "investigation-inputs.json")
	if err := os.WriteFile(manifestPath, manifestJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("finding transport", func(t *testing.T) {
		srv, _ := fakeTriageLLM(t, contextOnlyAgentReplies(t, false))
		repo := cliFixtureRepo(t)
		input := writeFindings(t, triageFinding("investigation-inputs-1", repo))
		out := filepath.Join(t.TempDir(), "out")
		triageEnv(t, srv.URL)
		if err := runTriage([]string{"--input", input, "--out", out, "--investigation-inputs", manifestPath}); err != nil {
			t.Fatalf("finding transport with captured inputs: %v", err)
		}
		dir := runDir(t, out, "investigation-inputs-1")
		assertFile(t, filepath.Join(dir, "prompt-input.json"))
		projection := assertFile(t, filepath.Join(dir, "investigation-inputs.json"))
		if !strings.Contains(string(projection), "CVE-2099-0002") || !strings.Contains(string(projection), "GHSA-cli-0002") {
			t.Fatalf("investigation projection does not carry the supplied identity: %s", projection)
		}
		if got := assertFile(t, filepath.Join(dir, "materials", recordSHA)); string(got) != string(recordA) {
			t.Fatalf("archived record bytes differ from the supplied bytes")
		}
		if got := assertFile(t, filepath.Join(dir, "materials", fixSHA)); string(got) != string(fixA) {
			t.Fatalf("archived fix bytes differ from the supplied bytes")
		}
		pkg := readAgentDecision(t, dir)
		found := false
		for _, rec := range pkg.Scope.Records {
			if rec.ID == "CVE-2099-0002" && rec.SHA256 == recordSHA {
				found = true
			}
		}
		if !found {
			t.Fatalf("decision scope does not bind the supplied record: %+v", pkg.Scope.Records)
		}
	})

	t.Run("ticket transport", func(t *testing.T) {
		ticketRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(ticketRepo, "go.mod"), []byte("module example.com/ticketprod\n\ngo 1.23\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ticketRepo, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		siteConfig, err := json.Marshal(map[string]any{
			"schema_version": "triage-site.v1",
			"sources": map[string]any{
				"repositories": []map[string]any{{"id": "ticketprod", "kind": "local", "root": ticketRepo, "ecosystem": "go"}},
				"advisory":     map[string]any{"priority": []string{"ticket"}, "freeze": true},
			},
			"resolution": map[string]any{"max_candidates": 16, "max_feedback_passes": 2},
			"policy":     map[string]any{"on_drift": "error"},
			"budgets":    map[string]any{"max_advisory_bytes": 1 << 20},
		})
		if err != nil {
			t.Fatal(err)
		}
		sitePath := filepath.Join(t.TempDir(), "triage-site.json")
		if err := os.WriteFile(sitePath, siteConfig, 0o644); err != nil {
			t.Fatal(err)
		}
		ticketPath := filepath.Join(t.TempDir(), "ticket.txt")
		if err := os.WriteFile(ticketPath, []byte("Vulnerability: CVE-2099-0001\nComponent: ticketprod\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		srv, _ := fakeTriageLLM(t, contextOnlyAgentReplies(t, true))
		triageEnv(t, srv.URL)
		out := filepath.Join(t.TempDir(), "out")
		if err := runTriage([]string{"--ticket", ticketPath, "--config", sitePath, "--out", out, "--investigation-inputs", manifestPath}); err != nil {
			t.Fatalf("ticket transport with captured inputs: %v", err)
		}
		matches, err := filepath.Glob(filepath.Join(out, "*", "investigation-inputs.json"))
		if err != nil || len(matches) != 1 {
			t.Fatalf("ticket investigation projection = %v, err=%v", matches, err)
		}
		runPath := filepath.Dir(matches[0])
		assertFile(t, filepath.Join(runPath, "prompt-input.json"))
		projection := assertFile(t, matches[0])
		for _, want := range []string{"CVE-2099-0001", "CVE-2099-0002"} {
			if !strings.Contains(string(projection), want) {
				t.Fatalf("Stage 0 captured set does not include %s: %s", want, projection)
			}
		}
		// The selected frozen document is archived by its own digest; the
		// complete bytes are readable without the freeze directory.
		var stageDoc struct {
			Advisory struct {
				Path   string `json:"path"`
				SHA256 string `json:"sha256"`
				Size   int64  `json:"size"`
			} `json:"advisory"`
		}
		if err := json.Unmarshal(assertFile(t, filepath.Join(runPath, "stage0.json")), &stageDoc); err != nil {
			t.Fatal(err)
		}
		frozen := assertFile(t, stageDoc.Advisory.Path)
		if got := sha256TestHex(frozen); got != stageDoc.Advisory.SHA256 {
			t.Fatalf("frozen advisory drifted: %s != %s", got, stageDoc.Advisory.SHA256)
		}
		if got := assertFile(t, filepath.Join(runPath, "materials", stageDoc.Advisory.SHA256)); string(got) != string(frozen) {
			t.Fatal("Stage 0 frozen document was not archived byte-identically")
		}
	})

	t.Run("invalid manifest", func(t *testing.T) {
		input := writeFindings(t, triageFinding("investigation-inputs-2", cliFixtureRepo(t)))
		out := filepath.Join(t.TempDir(), "out")
		err := runTriage([]string{"--input", input, "--out", out, "--investigation-inputs", filepath.Join(t.TempDir(), "missing.json")})
		wantExit(t, err, triage.ExitCodeError)
		if !strings.Contains(err.Error(), "--investigation-inputs") {
			t.Fatalf("invalid manifest error does not name the flag: %v", err)
		}
	})
}

// TestCapturedResearchToolsNeverFetch drives the real CLI session with a
// captured record/fix set: every verified captured record answers advisory
// research (not only the record the finding selected), an id or locator
// outside that set is UNSUPPORTED, and repository execution stays
// unavailable. A tripwire DefaultTransport proves no captured lookup fell
// back to the network — the run is offline by construction, not by luck.
func TestCapturedResearchToolsNeverFetch(t *testing.T) {
	recordA := []byte(`{"id":"CVE-2099-0002","summary":"captured advisory A","aliases":["GHSA-cap-0002"],"references":[{"type":"FIX","url":"https://example.test/fix/captured.diff"}]}`)
	recordB := []byte(`{"id":"CVE-2099-0003","summary":"captured advisory B"}`)
	fixA := []byte("--- a/probe.go\n+++ b/probe.go\n+supplied fix\n")
	manifestDir := t.TempDir()
	for name, data := range map[string][]byte{"a.json": recordA, "b.json": recordB, "a.diff": fixA} {
		if err := os.WriteFile(filepath.Join(manifestDir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	manifest := map[string]any{
		"schema_version": "investigation-inputs.v1",
		"records": []any{
			map[string]any{"record_id": "CVE-2099-0002", "aliases": []string{"GHSA-cap-0002"},
				"path": "a.json", "sha256": sha256TestHex(recordA), "source": "operator-freeze"},
			map[string]any{"record_id": "CVE-2099-0003",
				"path": "b.json", "sha256": sha256TestHex(recordB), "source": "api"},
		},
		"fixes": []any{
			map[string]any{"record_id": "CVE-2099-0002", "record_sha256": sha256TestHex(recordA),
				"locator": "https://example.test/fix/captured.diff", "outcome": "captured",
				"path": "a.diff", "sha256": sha256TestHex(fixA)},
			map[string]any{"record_id": "CVE-2099-0003", "record_sha256": sha256TestHex(recordB),
				"locator": "https://example.test/fix/declared-missing.diff", "outcome": "missing"},
		},
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(manifestDir, "investigation-inputs.json")
	if err := os.WriteFile(manifestPath, manifestJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	toolCall := func(id, name, args string) map[string]any {
		return map[string]any{"id": id, "type": "function",
			"function": map[string]any{"name": name, "arguments": args}}
	}
	researchCalls := []map[string]any{
		toolCall("call-1", "get_product_snapshot", `{}`),
		toolCall("call-2", "get_vulnerability", `{}`),
		toolCall("call-3", "get_advisory", `{"id":"CVE-2099-0002"}`),
		toolCall("call-4", "get_advisory", `{"id":"GHSA-absent-0001"}`),
		toolCall("call-5", "get_fix_diff", `{"url":"https://example.test/fix/captured.diff"}`),
		toolCall("call-6", "get_fix_diff", `{"url":"https://example.test/fix/declared-missing.diff"}`),
		toolCall("call-7", "get_fix_diff", `{"url":"https://example.test/fix/unknown.diff"}`),
	}
	review := cliAgentAutoJSON(t, cliAgentAutoReview())
	srv := fakeAgentAutoLLM(t, func(_, model string, call int) autoReply {
		if model == "triage-model" {
			if call == 0 {
				return autoReply{toolCalls: researchCalls}
			}
			return autoReply{content: cliAssessmentDet}
		}
		// Reviewer roles get their own snapshot observation so the captured
		// det:det-0001 citation is admissible in each role session.
		switch call {
		case 0:
			return autoReply{toolCalls: cliAgentAutoToolCall("blind-1", "get_product_snapshot")}
		case 1:
			return autoReply{content: cliAssessmentDet}
		case 2:
			return autoReply{toolCalls: cliAgentAutoToolCall("challenge-1", "get_product_snapshot")}
		default:
			return autoReply{content: review}
		}
	})
	triageEnv(t, srv.URL)
	input := writeFindings(t, triageFinding("captured-research-1", cliFixtureRepo(t)))
	out := filepath.Join(t.TempDir(), "out")

	prevTransport := http.DefaultTransport
	wire := &tripwireTransport{}
	http.DefaultTransport = wire
	t.Cleanup(func() { http.DefaultTransport = prevTransport })

	if err := runTriage([]string{"--input", input, "--out", out, "--investigation-inputs", manifestPath}); err != nil {
		if data, rerr := os.ReadFile(filepath.Join(runDir(t, out, "captured-research-1"), "error.json")); rerr == nil {
			t.Fatalf("runTriage: %v\nerror.json: %s", err, data)
		}
		t.Fatalf("runTriage: %v", err)
	}
	dir := runDir(t, out, "captured-research-1")

	var doc triage.AgentTranscriptsDocument
	if err := json.Unmarshal(assertFile(t, filepath.Join(dir, triage.AgentTranscriptsFileName)), &doc); err != nil {
		t.Fatal(err)
	}
	investigator := -1
	for i := range doc.Sessions {
		if doc.Sessions[i].Role == triage.SessionRoleInvestigator {
			investigator = i
			break
		}
	}
	if investigator < 0 {
		t.Fatal("agent transcripts carry no investigator session")
	}
	var statuses []string
	for _, m := range doc.Sessions[investigator].Messages {
		if m.Role != "tool" {
			continue
		}
		var obs triage.ToolObservation
		if err := json.Unmarshal([]byte(m.Content), &obs); err != nil {
			t.Fatalf("tool message %q: %v", m.ToolCallID, err)
		}
		statuses = append(statuses, obs.Tool+"="+obs.Status)
	}
	want := []string{
		"get_product_snapshot=OK",
		"get_vulnerability=UNSUPPORTED",
		"get_advisory=OK",
		"get_advisory=UNSUPPORTED",
		"get_fix_diff=OK",
		"get_fix_diff=UNSUPPORTED",
		"get_fix_diff=UNSUPPORTED",
	}
	if strings.Join(statuses, ",") != strings.Join(want, ",") {
		t.Fatalf("captured research statuses = %v, want %v", statuses, want)
	}
	if hits := wire.hits.Load(); hits != 0 {
		t.Fatalf("captured research issued %d network request(s); the configured set must be the only source", hits)
	}

	// The advertised surface is the session's, and it includes the research
	// tools the captured set opened.
	var prompt triage.PromptInput
	promptBytes := assertFile(t, filepath.Join(dir, triage.PromptInputArtifactName))
	if err := json.Unmarshal(promptBytes, &prompt); err != nil {
		t.Fatal(err)
	}
	advertised := map[string]bool{}
	for _, def := range prompt.Tools {
		advertised[def.Function.Name] = true
	}
	for _, name := range []string{"get_vulnerability", "get_advisory", "get_fix_references", "get_fix_diff"} {
		if !advertised[name] {
			t.Fatalf("captured research tool %q is not advertised: %v", name, advertised)
		}
	}
	for _, name := range []string{"run_build", "run_tests"} {
		if advertised[name] {
			t.Fatalf("repository execution %q is advertised without AllowExec", name)
		}
	}

	// Replay verifies the recorded surface, not today's permissions: the
	// saved run advertised the research tools its captured set opened, and
	// a replay session (which holds no captured source at all) must neither
	// re-admit nor remove one. The v7 agent replay report binds the saved
	// transcript and prompt hashes instead of copying prompt-input.json.
	replayOut := filepath.Join(t.TempDir(), "replay")
	if err := runTriage([]string{"--replay-run", dir, "--out", replayOut}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	replayed, err := filepath.Glob(filepath.Join(replayOut, "*-replay-*"))
	if err != nil || len(replayed) != 1 {
		t.Fatalf("replay output = %v, err=%v", replayed, err)
	}
	var report triage.AgentReplayReport
	if err := json.Unmarshal(assertFile(t, filepath.Join(replayed[0], triage.AgentReplayFileName)), &report); err != nil {
		t.Fatalf("agent replay: %v", err)
	}
	roleSessions := false
	for _, check := range report.Checks {
		if check.Name == "role_sessions" && check.Status == "PASS" {
			roleSessions = true
		}
	}
	if !roleSessions {
		t.Fatalf("replay did not verify the recorded role sessions: %+v", report.Checks)
	}
	source := doc.Sessions[investigator]
	found := false
	for _, session := range report.Sessions {
		if session.SessionID != source.SessionID {
			continue
		}
		found = true
		if session.PromptHash != source.PromptHash || session.TranscriptHash != source.TranscriptHash {
			t.Fatalf("replay changed the recorded prompt surface: %+v", session)
		}
	}
	if !found {
		t.Fatal("replay report omits the investigator session")
	}
	transcriptSHA := sha256TestHex(assertFile(t, filepath.Join(dir, triage.AgentTranscriptsFileName)))
	bound := false
	for _, artifact := range report.Artifacts {
		if artifact.Path == triage.AgentTranscriptsFileName {
			bound = true
			if artifact.SHA256 != transcriptSHA {
				t.Fatalf("replay bound transcript %s, want %s", artifact.SHA256, transcriptSHA)
			}
		}
	}
	if !bound {
		t.Fatal("replay report does not bind the recorded transcripts")
	}
}
