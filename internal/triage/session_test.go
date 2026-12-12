package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// leanTriageFixtureRepo writes a minimal Go product snapshot: a main module
// that requires example.com/vulnlib and a first-party function that calls it.
func leanTriageFixtureRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeLeanTriageFile(t, dir, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.0.0
`)
	writeLeanTriageFile(t, dir, "main.go", `package product

import "example.com/vulnlib"

func ServeAgent() {
	vulnlib.Run()
}
`)
	return dir
}

func writeLeanTriageFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

type triageScriptCall struct {
	System   string
	Messages []Message
}

// scriptedTriageCompleter returns pre-recorded replies and keeps the prompts
// it saw, so tests can assert the transcript the model receives.
type scriptedTriageCompleter struct {
	replies []Reply
	errs    []error
	calls   []triageScriptCall
}

func (s *scriptedTriageCompleter) Complete(ctx context.Context, system string, messages []Message) (Reply, error) {
	s.calls = append(s.calls, triageScriptCall{
		System:   system,
		Messages: append([]Message(nil), messages...),
	})
	i := len(s.calls) - 1
	if i < len(s.errs) && s.errs[i] != nil {
		return Reply{}, s.errs[i]
	}
	if i >= len(s.replies) {
		return Reply{}, fmt.Errorf("script exhausted after %d calls", len(s.replies))
	}
	return s.replies[i], nil
}

func lastUserMessage(t *testing.T, call triageScriptCall) string {
	t.Helper()
	for i := len(call.Messages) - 1; i >= 0; i-- {
		if call.Messages[i].Role == "user" {
			return call.Messages[i].Content
		}
	}
	t.Fatal("no user message in transcript")
	return ""
}

// sessionMinimalFinal is the smallest well-formed final turn: a valid category
// and one claim. The session only checks the envelope; the verifier judges the
// claim.
const sessionMinimalFinal = `{"final":{"category":"uncertain","confidence":"low","summary":"no measurement",` +
	`"claims":[{"id":"c1","statement":"nothing measured","role":"supporting","check":"other","subject":"none"}],` +
	`"open_questions":[]}}`

func TestSessionNormalizesNativeToolTurn(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "source.go", "package fixture\n\nfunc Measured() {}\n")
	fixture := `<｜DSML｜ calls>
<｜DSML｜ invoke name="read">
<｜DSML｜ parameter name="path" string="true">source.go</｜DSML｜ parameter>
<｜DSML｜ parameter name="start" string="false">1</｜DSML｜ parameter>
<｜DSML｜ parameter name="end" string="false">1</｜DSML｜ parameter>
</｜DSML｜ invoke>
<｜DSML｜ invoke name="read">
<｜DSML｜ parameter name="path" string="true">missing.go</｜DSML｜ parameter>
</｜DSML｜ invoke>
</｜DSML｜ calls>`
	stub := &scriptedTriageCompleter{replies: []Reply{{Content: fixture}, {Content: sessionMinimalFinal}}}
	res, err := runSession(context.Background(), Config{Completer: stub}, Env{Repo: repo}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	obs := res.Observations["obs-1"]
	if res.Repairs != 0 || res.Usage.ToolCalls != 1 || obs.Kind != KindRead || obs.Error != "" || !strings.Contains(obs.Result, "package fixture") || strings.Contains(obs.Result, "func Measured") {
		t.Fatalf("repair count = %d, tool calls = %d, observation = %+v", res.Repairs, res.Usage.ToolCalls, obs)
	}
}

func TestSessionScriptedToolThenFinal(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	adv := &Advisory{ID: "CVE-2024-0001", Summary: "vulnlib vulnerability"}
	stub := &scriptedTriageCompleter{replies: []Reply{
		{
			Content:          `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"},"why":"locate the symbol"}`,
			PromptTokens:     10,
			CompletionTokens: 5,
			TotalTokens:      15,
		},
		{
			Content: `{"final":{"category":"vulnerable","confidence":"high",` +
				`"summary":"ServeAgent calls the vulnerable library.",` +
				`"claims":[{"id":"c1","statement":"ServeAgent is declared in first-party code.",` +
				`"role":"decisive","check":"occurrence","subject":"ServeAgent",` +
				`"scope":"first_party","observations":["obs-1"]}],` +
				`"open_questions":["Is the call reachable in production?"]}}`,
			ReturnedModel:    "stub-model",
			PromptTokens:     20,
			CompletionTokens: 7,
			TotalTokens:      27,
		},
	}}
	cfg := Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, Commit: "cafebabe"},
		Completer: stub,
	}
	res, err := runSession(context.Background(), cfg, Env{Repo: repo, Advisory: adv}, g, nil)
	if err != nil {
		t.Fatalf("runSession: %v", err)
	}
	if res.Final == nil {
		t.Fatal("session returned no final answer")
	}
	if res.Final.Category != CategoryVulnerable || len(res.Final.Claims) != 1 {
		t.Fatalf("final = %+v", res.Final)
	}
	if len(res.Observations) != 1 {
		t.Fatalf("observations = %d, want 1", len(res.Observations))
	}
	obs, ok := res.Observations["obs-1"]
	if !ok {
		t.Fatalf("obs-1 missing from %v", res.Observations)
	}
	if obs.Kind != KindSearch || obs.Hash == "" || !strings.Contains(obs.Result, "ServeAgent") {
		t.Fatalf("observation not executed: %+v", obs)
	}
	if res.Usage.LLMCalls != 2 || res.Usage.ToolCalls != 1 {
		t.Fatalf("usage = %+v", res.Usage)
	}
	if res.Usage.PromptTokens != 30 || res.Usage.CompletionTokens != 12 || res.Usage.TotalTokens != 42 {
		t.Fatalf("token usage = %+v", res.Usage)
	}
	if res.Model.Returned != "stub-model" {
		t.Fatalf("model info = %+v", res.Model)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("model calls = %d", len(stub.calls))
	}
	if stub.calls[0].System != BuildSystemPrompt() {
		t.Fatal("session did not send BuildSystemPrompt")
	}
	firstUser := lastUserMessage(t, stub.calls[0])
	if !strings.Contains(firstUser, "CVE-2024-0001") || !strings.Contains(firstUser, repo) {
		t.Fatalf("first user prompt lacks case facts:\n%s", firstUser)
	}
	if len(stub.calls[1].Messages) != 3 {
		t.Fatalf("second call transcript has %d messages, want 3", len(stub.calls[1].Messages))
	}
	if got := lastUserMessage(t, stub.calls[1]); !strings.Contains(got, `"observation"`) ||
		!strings.Contains(got, `"id":"obs-1"`) || !strings.Contains(got, `"kind":"search"`) {
		t.Fatalf("observation turn malformed: %s", got)
	}
}

func TestSessionUncertainWithoutClaimsIsValid(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	reply := `{"final":{"category":"uncertain","confidence":"low","summary":"nothing measured",` +
		`"claims":[],"open_questions":["Ask the maintainer whether the path is reachable"]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{{Content: reply}}}
	res, err := runSession(context.Background(), Config{
		Case:      Case{RepoPath: repo},
		Completer: stub,
	}, Env{Repo: repo}, nil, nil)
	if err != nil {
		t.Fatalf("runSession: %v", err)
	}
	if res.Repairs != 0 {
		t.Fatalf("repairs = %d, want 0: an uncertain answer may carry no claims", res.Repairs)
	}
	if res.Final == nil || res.Final.Category != CategoryUncertain {
		t.Fatalf("final = %+v", res.Final)
	}
	if len(res.Final.Claims) != 0 {
		t.Fatalf("claims = %+v, want none", res.Final.Claims)
	}
	if len(res.Final.OpenQuestions) != 1 {
		t.Fatalf("open questions = %v", res.Final.OpenQuestions)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("model calls = %d, want 1", len(stub.calls))
	}
}

func TestSessionContinueToFinal(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	seed := []Observation{{
		ID:     "pre-1",
		Kind:   KindModules,
		Args:   map[string]any{"path": "example.com/vulnlib"},
		Result: "modules example.com/vulnlib\nexample.com/vulnlib v1.0.0 affected\n",
		Hash:   "seed-hash",
	}}
	firstAnswer := `{"final":{"category":"uncertain","confidence":"low","summary":"first pass",` +
		`"claims":[{"id":"c1","statement":"nothing measured","role":"supporting","check":"other","subject":"none"}],` +
		`"open_questions":[]}}`
	secondFinal := `{"final":{"category":"vulnerable","confidence":"high","summary":"second pass",` +
		`"claims":[{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
		`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-2"]}],` +
		`"open_questions":[]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"}}`},
		{Content: firstAnswer},
		{Content: `{"tool":"symbols","args":{"subject":"Run","scope":"first_party"}}`},
		{Content: secondFinal},
	}}
	res, err := runSession(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer: stub,
	}, Env{Repo: repo, Advisory: &Advisory{ID: "CVE-2024-0001"}}, g, seed)
	if err != nil {
		t.Fatalf("runSession: %v", err)
	}
	if res.Final == nil || res.Final.Category != CategoryUncertain {
		t.Fatalf("first final = %+v", res.Final)
	}
	firstFinalPtr := res.Final
	if got := stub.calls[0].Messages[0].Content; !strings.Contains(got, "pre-1") {
		t.Fatalf("seed observation missing from the first prompt:\n%s", got)
	}

	feedback := `{"evidence_feedback":[{"id":"c1","status":"UNVERIFIED","check":"occurrence",` +
		`"subject":"Run","scope":"first_party"}],"instruction":"re-measure or drop the claim"}`
	if err := res.Continue(context.Background(), feedback); err != nil {
		t.Fatalf("Continue: %v", err)
	}
	if res.Final == firstFinalPtr {
		t.Fatal("the continuation did not replace the final answer pointer")
	}
	if res.Final == nil || res.Final.Category != CategoryVulnerable || len(res.Final.Claims) != 1 {
		t.Fatalf("second final = %+v", res.Final)
	}
	if res.Final.Claims[0].Observations[0] != "obs-2" {
		t.Fatalf("second final cites %v, want obs-2", res.Final.Claims[0].Observations)
	}

	if len(stub.calls) != 4 {
		t.Fatalf("model calls = %d, want 4", len(stub.calls))
	}
	continued := stub.calls[2]
	if len(continued.Messages) != 5 {
		t.Fatalf("continuation transcript has %d messages, want 5 (prompt, tool, observation, final, feedback)",
			len(continued.Messages))
	}
	if got := lastUserMessage(t, continued); got != feedback {
		t.Fatalf("continuation user turn = %q, want the feedback verbatim", got)
	}
	if got := continued.Messages[0].Content; !strings.Contains(got, "CVE-2024-0001") ||
		!strings.Contains(got, "pre-1") {
		t.Fatalf("continuation lost the seeded case prompt:\n%s", got)
	}
	if got := continued.Messages[3]; got.Role != "assistant" || !strings.Contains(got.Content, "first pass") {
		t.Fatalf("continuation lost the first final answer: %+v", got)
	}

	// Tool ids continue counting from the first segment; the seed keeps its id.
	for _, id := range []string{"pre-1", "obs-1", "obs-2"} {
		if _, ok := res.Observations[id]; !ok {
			t.Fatalf("observation %s missing from %v", id, res.Observations)
		}
	}
	if obs := res.Observations["obs-2"]; obs.Kind != KindSymbols || obs.Hash == "" {
		t.Fatalf("obs-2 not executed by the continuation: %+v", obs)
	}
	if seedObs := res.Observations["pre-1"]; seedObs.Hash != "seed-hash" {
		t.Fatalf("seed observation changed: %+v", seedObs)
	}
	if res.Usage.LLMCalls != 4 || res.Usage.ToolCalls != 2 {
		t.Fatalf("usage = %+v, want 4 model calls and 2 tool calls", res.Usage)
	}
	if res.Repairs != 0 || res.ForcedFinal {
		t.Fatalf("repairs/forced = %d/%t, want 0/false", res.Repairs, res.ForcedFinal)
	}
}

func TestSessionRepairAndBudget(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	validFinal := sessionMinimalFinal

	t.Run("two repairs then final", func(t *testing.T) {
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: "Let me look at the code first."},
			{Content: `{"tool":"explode","args":{}}`},
			{Content: validFinal},
		}}
		res, err := runSession(context.Background(), Config{
			Case:      Case{RepoPath: repo},
			Completer: stub,
		}, Env{Repo: repo}, nil, nil)
		if err != nil {
			t.Fatalf("runSession: %v", err)
		}
		if res.Final == nil || res.Final.Category != CategoryUncertain {
			t.Fatalf("final = %+v", res.Final)
		}
		if res.Repairs != 2 {
			t.Fatalf("repairs = %d, want 2", res.Repairs)
		}
		if len(stub.calls) != 3 {
			t.Fatalf("model calls = %d, want 3", len(stub.calls))
		}
		if got := lastUserMessage(t, stub.calls[1]); !strings.Contains(got, `"repair"`) {
			t.Fatalf("first repair turn missing: %s", got)
		}
		if got := lastUserMessage(t, stub.calls[2]); !strings.Contains(got, "unknown tool") {
			t.Fatalf("second repair turn does not name the unknown tool: %s", got)
		}
	})

	t.Run("repairs exhausted", func(t *testing.T) {
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: "nope"}, {Content: "still nope"}, {Content: "nope again"}, {Content: "nope for the last time"},
		}}
		_, err := runSession(context.Background(), Config{
			Case:      Case{RepoPath: repo},
			Completer: stub,
		}, Env{Repo: repo}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "after 2 repairs") {
			t.Fatalf("error = %v, want repair exhaustion", err)
		}
		// Two repairs plus one last-resort turn for a category-only answer.
		if len(stub.calls) != 4 {
			t.Fatalf("model calls = %d, want 4", len(stub.calls))
		}
	})

	t.Run("last resort recovers a category-only answer", func(t *testing.T) {
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: "nope"}, {Content: "still nope"}, {Content: "nope again"},
			{Content: `{"final":{"category":"uncertain","confidence":"low","summary":"undecodable earlier","claims":[],"open_questions":[]}}`},
		}}
		res, err := runSession(context.Background(), Config{
			Case:      Case{RepoPath: repo},
			Completer: stub,
		}, Env{Repo: repo}, nil, nil)
		if err != nil {
			t.Fatalf("runSession: %v", err)
		}
		if res.Final == nil || res.Final.Category != CategoryUncertain || len(res.Final.Claims) != 0 {
			t.Fatalf("final = %+v", res.Final)
		}
		if got := lastUserMessage(t, stub.calls[3]); !strings.Contains(got, "could not be decoded") {
			t.Fatalf("last-resort turn missing: %s", got)
		}
	})

	t.Run("two objects in one reply", func(t *testing.T) {
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}} ` +
				`{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"}}`},
			{Content: sessionMinimalFinal},
		}}
		res, err := runSession(context.Background(), Config{
			Case:      Case{RepoPath: repo},
			Completer: stub,
		}, Env{Repo: repo}, nil, nil)
		if err != nil {
			t.Fatalf("runSession: %v", err)
		}
		// The first object is the action; the trailing draft is ignored, so no
		// repair turn is spent and the first tool call runs.
		if res.Repairs != 0 || res.Usage.ToolCalls != 1 {
			t.Fatalf("repairs/tool calls = %d/%d, want 0/1", res.Repairs, res.Usage.ToolCalls)
		}
		if got := lastUserMessage(t, stub.calls[1]); !strings.Contains(got, `"subject":"Run"`) {
			t.Fatalf("second model call did not receive the first action's observation: %s", got)
		}
	})

	t.Run("completion budget forces the last call", func(t *testing.T) {
		toolTurn := `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"}}`
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: toolTurn}, {Content: toolTurn}, {Content: toolTurn},
		}}
		res, err := runSession(context.Background(), Config{
			Case:        Case{RepoPath: repo},
			Completer:   stub,
			MaxLLMCalls: 2,
		}, Env{Repo: repo}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "finalization was forced") {
			t.Fatalf("error = %v, want forced-final protocol error", err)
		}
		if res == nil || res.Usage.LLMCalls != 2 || res.Usage.ToolCalls != 1 {
			t.Fatalf("usage = %+v, want 2 llm calls and 1 tool call", res)
		}
		if len(stub.calls) != 2 {
			t.Fatalf("completer invoked %d times, want 2", len(stub.calls))
		}
		if got := lastUserMessage(t, stub.calls[1]); !strings.Contains(got, `"budget":"model calls exhausted"`) {
			t.Fatalf("last call was not asked for the final answer: %s", got)
		}
	})
}

func TestSessionForcedFinalOnToolBudget(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	toolTurn := `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"}}`

	t.Run("budget asks for the final answer", func(t *testing.T) {
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: toolTurn},
			{Content: toolTurn},
			{Content: sessionMinimalFinal},
		}}
		res, err := runSession(context.Background(), Config{
			Case:         Case{RepoPath: repo},
			Completer:    stub,
			MaxToolCalls: 1,
		}, Env{Repo: repo}, nil, nil)
		if err != nil {
			t.Fatalf("runSession: %v", err)
		}
		if !res.ForcedFinal {
			t.Fatal("forced final flag was not set")
		}
		if res.Usage.ToolCalls != 1 || len(res.Observations) != 1 {
			t.Fatalf("usage/observations = %+v/%d, want one executed tool call", res.Usage, len(res.Observations))
		}
		if res.Final == nil || res.Final.Category != CategoryUncertain {
			t.Fatalf("final = %+v", res.Final)
		}
		if len(stub.calls) != 3 {
			t.Fatalf("model calls = %d, want 3", len(stub.calls))
		}
		got := lastUserMessage(t, stub.calls[2])
		if !strings.Contains(got, `"budget":"tool calls exhausted"`) ||
			!strings.Contains(got, "Reply now with the final answer only.") {
			t.Fatalf("forced-final turn malformed: %s", got)
		}
	})

	t.Run("tool after forcing is an error", func(t *testing.T) {
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: toolTurn},
			{Content: toolTurn},
			{Content: toolTurn},
		}}
		res, err := runSession(context.Background(), Config{
			Case:         Case{RepoPath: repo},
			Completer:    stub,
			MaxToolCalls: 1,
		}, Env{Repo: repo}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "finalization was forced") {
			t.Fatalf("error = %v, want a protocol error after forced final", err)
		}
		if res == nil || res.Usage.ToolCalls != 1 {
			t.Fatalf("second tool call was executed: %+v", res)
		}
	})
}

func TestSessionRejectsDoubleAction(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	double := `{"tool":"search","args":{"subject":"ServeAgent","scope":"first_party"},` +
		`"final":{"category":"uncertain","confidence":"low","summary":"both",` +
		`"claims":[{"id":"c1","statement":"x","role":"supporting","check":"other","subject":"none"}]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: double},
		{Content: sessionMinimalFinal},
	}}
	res, err := runSession(context.Background(), Config{
		Case:      Case{RepoPath: repo},
		Completer: stub,
	}, Env{Repo: repo}, nil, nil)
	if err != nil {
		t.Fatalf("runSession: %v", err)
	}
	if res.Repairs != 1 {
		t.Fatalf("repairs = %d, want 1", res.Repairs)
	}
	if res.Usage.ToolCalls != 0 || len(res.Observations) != 0 {
		t.Fatalf("double-action turn executed a tool: usage=%+v observations=%d", res.Usage, len(res.Observations))
	}
	if res.Final == nil || res.Final.Category != CategoryUncertain {
		t.Fatalf("final = %+v", res.Final)
	}
	got := lastUserMessage(t, stub.calls[1])
	if !strings.Contains(got, `"repair"`) || !strings.Contains(got, "both tool and final") {
		t.Fatalf("repair turn does not name the double action: %s", got)
	}
}

func TestSessionFinalNeedsCategoryAndClaim(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	cases := []struct {
		name       string
		reply      string
		wantReason string
	}{
		{
			name: "missing category",
			reply: `{"final":{"confidence":"low","summary":"x",` +
				`"claims":[{"id":"c1","statement":"x","role":"supporting","check":"other","subject":"none"}]}}`,
			wantReason: "needs a category",
		},
		{
			name: "invalid category",
			reply: `{"final":{"category":"bogus","confidence":"low","summary":"x",` +
				`"claims":[{"id":"c1","statement":"x","role":"supporting","check":"other","subject":"none"}]}}`,
			wantReason: "category",
		},
		{
			name: "no claims for a category that needs one",
			reply: `{"final":{"category":"vulnerable","confidence":"low","summary":"x",` +
				`"claims":[]}}`,
			wantReason: "at least one claim",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &scriptedTriageCompleter{replies: []Reply{
				{Content: tc.reply},
				{Content: sessionMinimalFinal},
			}}
			res, err := runSession(context.Background(), Config{
				Case:      Case{RepoPath: repo},
				Completer: stub,
			}, Env{Repo: repo}, nil, nil)
			if err != nil {
				t.Fatalf("runSession: %v", err)
			}
			if res.Repairs != 1 {
				t.Fatalf("repairs = %d, want 1", res.Repairs)
			}
			if res.Final == nil || res.Final.Category != CategoryUncertain {
				t.Fatalf("final = %+v", res.Final)
			}
			got := lastUserMessage(t, stub.calls[1])
			if !strings.Contains(got, `"repair"`) || !strings.Contains(got, tc.wantReason) {
				t.Fatalf("repair turn does not name %q: %s", tc.wantReason, got)
			}
		})
	}
}

func TestSessionStripsThinkBlocks(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	run := func(t *testing.T, reply string) *sessionResult {
		t.Helper()
		stub := &scriptedTriageCompleter{replies: []Reply{{Content: reply}}}
		res, err := runSession(context.Background(), Config{
			Case:      Case{RepoPath: repo},
			Completer: stub,
		}, Env{Repo: repo}, nil, nil)
		if err != nil {
			t.Fatalf("runSession: %v", err)
		}
		if res.Repairs != 0 {
			t.Fatalf("repairs = %d, want 0: reasoning blocks must not cost a repair", res.Repairs)
		}
		if len(stub.calls) != 1 {
			t.Fatalf("model calls = %d, want 1", len(stub.calls))
		}
		return res
	}

	t.Run("closed block is removed anywhere", func(t *testing.T) {
		res := run(t, "<THINK>weighing the evidence {not json}</THINK>\n"+sessionMinimalFinal)
		if res.Final == nil || res.Final.Category != CategoryUncertain {
			t.Fatalf("final = %+v", res.Final)
		}
	})

	t.Run("unclosed block ends at the paragraph", func(t *testing.T) {
		res := run(t, "<think>pondering\nsecond line\n\n"+sessionMinimalFinal)
		if res.Final == nil || res.Final.Category != CategoryUncertain {
			t.Fatalf("final = %+v", res.Final)
		}
	})

	t.Run("closed block between prose and answer", func(t *testing.T) {
		res := run(t, "Let me think.\n<Think type=\"reasoning\">\nthe answer is uncertain\n</Think>\n"+sessionMinimalFinal)
		if res.Final == nil || res.Final.Category != CategoryUncertain {
			t.Fatalf("final = %+v", res.Final)
		}
	})
}

func TestExtractJSONObject(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "prose and fences",
			in:   "Sure.\n```json\n{\"final\":{\"summary\":\"a } b\",\"nested\":{\"x\":1}}}\n```\ndone",
			want: `{"final":{"summary":"a } b","nested":{"x":1}}}`,
		},
		{
			name: "escaped quote",
			in:   `prefix {"x":"a\"}b"} suffix`,
			want: `{"x":"a\"}b"}`,
		},
		{name: "no object", in: "plain text"},
		{name: "unbalanced", in: `{"x":1`},
		{name: "two objects: the first is the action", in: `{"a":1}{"b":2}`, want: `{"a":1}`},
		{name: "object then pasted object: the first is the action", in: `answer: {"a":1} and also {"b":2}`, want: `{"a":1}`},
		{name: "object then prose", in: `{"a":1} that is all`, want: `{"a":1}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractJSONObject(tc.in); got != tc.want {
				t.Fatalf("extractJSONObject(%q) = %q want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestLenientJSON(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "raw newline and tab inside a string",
			in:   "{\"summary\":\"line one\nline two\",\"note\":\"col1\tcol2\"}",
			want: `{"summary":"line one\nline two","note":"col1\tcol2"}`,
		},
		{
			name: "trailing commas",
			in:   `{"claims":[{"id":"c1"},],"open_questions":["q",],}`,
			want: `{"claims":[{"id":"c1"}],"open_questions":["q"]}`,
		},
		{
			name: "escaped sequences and string punctuation untouched",
			in:   `{"summary":"already \n escaped, {not structure}"}`,
			want: `{"summary":"already \n escaped, {not structure}"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := lenientJSON(tc.in); got != tc.want {
				t.Fatalf("lenientJSON(%q) = %q, want %q", tc.in, got, tc.want)
			}
			var decoded map[string]any
			if err := unmarshalLenient(tc.in, &decoded); err != nil {
				t.Fatalf("unmarshalLenient: %v", err)
			}
		})
	}

	var summary struct {
		Summary string `json:"summary"`
	}
	if err := unmarshalLenient("{\"summary\":\"line one\nline two\"}", &summary); err != nil {
		t.Fatalf("unmarshalLenient repaired summary: %v", err)
	}
	if summary.Summary != "line one\nline two" {
		t.Fatalf("summary = %q, want the raw newline preserved", summary.Summary)
	}

	var invalid map[string]any
	if err := unmarshalLenient(`{"a":}`, &invalid); err == nil {
		t.Fatal("invalid JSON was accepted")
	}
}

// bracketSlip replaces the closing tail of a well-formed envelope with closers
// that do not match the open stack: ...[]}} becomes ...[]]}.
func bracketSlip(reply string) string {
	return strings.TrimSuffix(reply, "}}") + "]}"
}

func TestLenientJSONBracketTail(t *testing.T) {
	valid := sessionMinimalFinal
	slipped := bracketSlip(valid)
	if !strings.HasSuffix(slipped, `"open_questions":[]]}`) {
		t.Fatalf("fixture tail = %q", slipped[len(slipped)-24:])
	}

	var wantEnvelope, gotEnvelope turnEnvelope
	if err := json.Unmarshal([]byte(valid), &wantEnvelope); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if err := unmarshalLenient(slipped, &gotEnvelope); err != nil {
		t.Fatalf("unmarshalLenient(%q): %v", slipped, err)
	}
	if string(gotEnvelope.Final) != string(wantEnvelope.Final) {
		t.Fatalf("final = %s, want %s", gotEnvelope.Final, wantEnvelope.Final)
	}
	if got := lenientJSON(slipped); got != valid {
		t.Fatalf("lenientJSON(%q) = %q, want %q", slipped, got, valid)
	}

	cases := []struct {
		name    string
		in      string
		want    string // repaired object; empty means the reply is unchanged
		wantSum string
	}{
		{
			name:    "closers inside an escaped string",
			in:      `{"summary":"saw ] and } and \"quoted\"","open_questions":[]]}`,
			want:    `{"summary":"saw ] and } and \"quoted\"","open_questions":[]}`,
			wantSum: `saw ] and } and "quoted"`,
		},
		{
			name:    "escaped backslash before the closing quote",
			in:      `{"summary":"ends with \\","open_questions":[]]}`,
			want:    `{"summary":"ends with \\","open_questions":[]}`,
			wantSum: `ends with \`,
		},
		{name: "interior mismatch before payload", in: `{"a":[1}, "b":2}`},
		{name: "mismatched tail followed by a value", in: `{"a":1],"b":2}`},
		{name: "missing value", in: `{"a":]}`},
		{name: "truncated string", in: `{"summary":"unterminated]}`},
		{name: "no closing tail", in: `{"a":{"b":1`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == "" {
				want = tc.in
			}
			if got := lenientJSON(tc.in); got != want {
				t.Fatalf("lenientJSON(%q) = %q, want %q", tc.in, got, want)
			}
			var decoded struct {
				Summary string `json:"summary"`
			}
			err := unmarshalLenient(tc.in, &decoded)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("unmarshalLenient(%q) accepted a malformed reply", tc.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("unmarshalLenient(%q): %v", tc.in, err)
			}
			if decoded.Summary != tc.wantSum {
				t.Fatalf("summary = %q, want %q", decoded.Summary, tc.wantSum)
			}
		})
	}

	// Two objects in one reply stay two objects: the first is the action, and
	// the repair does not touch the second draft.
	pair := `{"tool":"search","why":"first"}` + "\n" + `{"tool":"read","why":"second"}`
	if got := lenientJSON(pair); got != pair {
		t.Fatalf("lenientJSON modified two objects: %q", got)
	}
	if got := extractJSONObject(pair); got != `{"tool":"search","why":"first"}` {
		t.Fatalf("extractJSONObject(%q) = %q, want the first action", pair, got)
	}
}

func TestSessionBracketTail(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	run := func(t *testing.T, replies ...string) (*sessionResult, *scriptedTriageCompleter) {
		t.Helper()
		scripted := make([]Reply, len(replies))
		for i, reply := range replies {
			scripted[i] = Reply{Content: reply}
		}
		stub := &scriptedTriageCompleter{replies: scripted}
		res, err := runSession(context.Background(), Config{
			Case:      Case{RepoPath: repo},
			Completer: stub,
		}, Env{Repo: repo}, nil, nil)
		if err != nil {
			t.Fatalf("runSession: %v", err)
		}
		return res, stub
	}

	t.Run("mismatched closing tail is transparent", func(t *testing.T) {
		res, stub := run(t, bracketSlip(sessionMinimalFinal))
		if res.Repairs != 0 {
			t.Fatalf("repairs = %d, want 0: the bracket slip is repaired without consuming a turn", res.Repairs)
		}
		if len(stub.calls) != 1 {
			t.Fatalf("model calls = %d, want 1", len(stub.calls))
		}
		var envelope turnEnvelope
		if err := json.Unmarshal([]byte(sessionMinimalFinal), &envelope); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		var want finalAnswer
		if err := json.Unmarshal(envelope.Final, &want); err != nil {
			t.Fatalf("fixture final: %v", err)
		}
		if res.Final == nil || !reflect.DeepEqual(*res.Final, want) {
			t.Fatalf("final = %+v, want %+v", res.Final, want)
		}
	})

	t.Run("non-tail mismatch still costs a repair", func(t *testing.T) {
		// The first mismatched closer is followed by a key, not just closers.
		bad := `{"final":{"category":"uncertain","confidence":"low","summary":"bad","claims":[}],"open_questions":[]}}`
		res, stub := run(t, bad, sessionMinimalFinal)
		if res.Repairs != 1 {
			t.Fatalf("repairs = %d, want 1", res.Repairs)
		}
		if len(stub.calls) != 2 {
			t.Fatalf("model calls = %d, want 2", len(stub.calls))
		}
		if res.Final == nil || res.Final.Summary != "no measurement" {
			t.Fatalf("final = %+v, want the recovered final answer", res.Final)
		}
	})
}

func TestSessionRecoversFromLenientJSON(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	reply := "{\"final\":{\"category\":\"uncertain\",\"confidence\":\"low\"," +
		"\"summary\":\"first line\nsecond line\"," +
		"\"claims\":[{\"id\":\"c1\",\"statement\":\"nothing measured\"," +
		"\"role\":\"supporting\",\"check\":\"other\",\"subject\":\"none\"}]," +
		"\"open_questions\":[]}}"
	stub := &scriptedTriageCompleter{replies: []Reply{{Content: reply}}}
	res, err := runSession(context.Background(), Config{
		Case:      Case{RepoPath: repo},
		Completer: stub,
	}, Env{Repo: repo}, nil, nil)
	if err != nil {
		t.Fatalf("runSession: %v", err)
	}
	if res.Repairs != 0 {
		t.Fatalf("repairs = %d, want 0: lenient JSON is repaired without consuming a turn", res.Repairs)
	}
	if res.Final == nil || res.Final.Category != CategoryUncertain {
		t.Fatalf("final = %+v", res.Final)
	}
	if res.Final.Summary != "first line\nsecond line" {
		t.Fatalf("summary = %q, want the raw newline preserved", res.Final.Summary)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("model calls = %d, want 1", len(stub.calls))
	}
}

func TestObservationPromptTruncation(t *testing.T) {
	big := strings.Repeat("x", 30<<10)
	o := Observation{ID: "obs-1", Kind: KindRead, Args: map[string]any{"path": "big.go"}, Result: big}
	msg := observationPrompt(o, 24<<10)
	if len(o.Result) != 30<<10 {
		t.Fatal("observation result was mutated")
	}
	if len(msg) >= len(big) {
		t.Fatalf("prompt observation not truncated: %d bytes", len(msg))
	}
	if !strings.Contains(msg, "... [truncated]") {
		t.Fatal("truncation marker missing")
	}
}

func TestElideObservationsKeepsRecentAndIDs(t *testing.T) {
	msgs := []Message{{Role: "user", Content: "first prompt"}}
	for i := 1; i <= 9; i++ {
		msgs = append(msgs,
			Message{Role: "assistant", Content: `{"tool":"search"}`},
			Message{Role: "user", Content: fmt.Sprintf(`{"observation":{"id":"obs-%d","result":"%s"}}`, i, strings.Repeat("x", 500))})
	}
	out := elideObservations(msgs, 6)
	if len(out) != len(msgs) {
		t.Fatalf("message count changed: %d", len(out))
	}
	if out[0].Content != "first prompt" {
		t.Fatal("first prompt was modified")
	}
	for i := 1; i <= 9; i++ {
		got := out[i*2].Content
		if i <= 3 {
			if !strings.Contains(got, `"elided":true`) || !strings.Contains(got, fmt.Sprintf(`"id":"obs-%d"`, i)) {
				t.Fatalf("observation %d not elided to a stub with its id: %s", i, got)
			}
		} else if !strings.Contains(got, strings.Repeat("x", 500)) {
			t.Fatalf("recent observation %d lost its result", i)
		}
	}
	if msgs[2].Content == out[2].Content {
		t.Fatal("the transcript itself was modified")
	}
}

func TestSessionGenerated(t *testing.T) {
	if !knownTool(KindGenerated) {
		t.Fatal("generated is not a known tool")
	}
	if instr := repairInstruction("bad turn"); !strings.Contains(instr, "generated") {
		t.Fatalf("repair instruction does not list generated: %s", instr)
	}
	f := newGeneratedFixture(t)
	g, err := LoadModuleGraph(f.repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"generated","args":{"dependency":"example.com/gen/wrapper/command"},"why":"measure the checked-in generator output"}`},
		{Content: `{"final":{"category":"vulnerable","confidence":"medium","summary":"the checked-in generated artifact carries the pre-fix emission",` +
			`"claims":[{"id":"c1","statement":"the generated artifact carries the installed generator emission","role":"decisive",` +
			`"check":"generated_code","subject":"example.com/gen/wrapper/command","observations":["obs-1"]}],` +
			`"open_questions":[]}}`},
	}}
	res, err := runSession(context.Background(), Config{Case: Case{CVE: "CVE-2024-0099", RepoPath: f.repo}, Completer: stub}, f.env, g, nil)
	if err != nil {
		t.Fatalf("runSession: %v", err)
	}
	if res.Final == nil || len(res.Final.Claims) != 1 {
		t.Fatalf("final = %+v", res.Final)
	}
	obs, ok := res.Observations["obs-1"]
	if !ok {
		t.Fatalf("obs-1 missing from %v", res.Observations)
	}
	if obs.Kind != KindGenerated || obs.Hash == "" {
		t.Fatalf("observation not measured: %+v", obs)
	}
	if !strings.Contains(obs.Result, "status=pre_fix") {
		t.Fatalf("result = %q, want pre_fix", obs.Result)
	}
	if got := lastUserMessage(t, stub.calls[1]); !strings.Contains(got, `"kind":"generated"`) || !strings.Contains(got, "status=pre_fix") {
		t.Fatalf("observation turn malformed: %s", got)
	}
	verified := VerifyClaims(context.Background(), f.env, res.Final.Claims, res.Observations)
	if len(verified) != 1 || verified[0].Status != StatusVerified {
		t.Fatalf("model-requested generated measurement did not verify: %+v", verified)
	}

	// The unknown-tool diagnostic names the new tool too.
	stub = &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"generated-code","args":{},"why":"wrong tool spelling"}`},
		{Content: sessionMinimalFinal},
	}}
	if _, err := runSession(context.Background(), Config{Case: Case{CVE: "CVE-2024-0099", RepoPath: f.repo}, Completer: stub}, f.env, g, nil); err != nil {
		t.Fatalf("runSession unknown tool: %v", err)
	}
	if got := lastUserMessage(t, stub.calls[1]); !strings.Contains(got, "unknown tool") || !strings.Contains(got, "generated") {
		t.Fatalf("unknown-tool diagnostic does not name generated: %s", got)
	}
}

func TestSessionReleaseCheckTool(t *testing.T) {
	if !knownTool(KindReleaseCheck) {
		t.Fatal("releasecheck is not a known tool")
	}
	if instr := repairInstruction("bad turn"); !strings.Contains(instr, "releasecheck") {
		t.Fatalf("repair instruction does not list releasecheck: %s", instr)
	}
	const modPath = "example.com/demo"
	repo, vendorDir := releaseCheckRepo(t, modPath, "v1.3.0")
	body := "package demo\n\nfunc Same() {}\n"
	writeLeanTriageFile(t, vendorDir, "lib.go", body)
	releaseDir := t.TempDir()
	writeLeanTriageFile(t, releaseDir, "lib.go", body)
	sources := &ModuleSources{ReleaseDirs: map[string]string{modPath + "@v1.3.0": releaseDir}}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     modPath,
		ImportPaths: []string{modPath},
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}},
	}}}
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	stub := &scriptedTriageCompleter{replies: []Reply{
		{Content: `{"tool":"releasecheck","args":{"module":"example.com/demo"},"why":"compare the vendor tree with the published release"}`},
		{Content: `{"final":{"category":"code_not_present","confidence":"high","summary":"the vendored code matches the published release",` +
			`"claims":[{"id":"c1","statement":"vendor code matches the published release","role":"decisive",` +
			`"check":"release_code_matches","subject":"example.com/demo","observations":["obs-1"]}],` +
			`"open_questions":[]}}`},
	}}
	env := Env{Repo: repo, Sources: sources, Advisory: adv}
	res, err := runSession(context.Background(), Config{Case: Case{CVE: "CVE-2024-0009", RepoPath: repo}, Completer: stub}, env, g, nil)
	if err != nil {
		t.Fatalf("runSession: %v", err)
	}
	if res.Final == nil || len(res.Final.Claims) != 1 {
		t.Fatalf("final = %+v", res.Final)
	}
	obs, ok := res.Observations["obs-1"]
	if !ok {
		t.Fatalf("obs-1 missing from %v", res.Observations)
	}
	if obs.Kind != KindReleaseCheck || obs.Hash == "" {
		t.Fatalf("observation not measured: %+v", obs)
	}
	want := "releasecheck example.com/demo installed=v1.3.0 status=identical\n" +
		"example.com/demo: identical (1 files)"
	if obs.Result != want {
		t.Fatalf("result = %q, want %q", obs.Result, want)
	}
	if got := lastUserMessage(t, stub.calls[1]); !strings.Contains(got, `"kind":"releasecheck"`) || !strings.Contains(got, "status=identical") {
		t.Fatalf("observation turn malformed: %s", got)
	}
	verified := VerifyClaims(context.Background(), env, res.Final.Claims, res.Observations)
	if len(verified) != 1 || verified[0].Status != StatusVerified {
		t.Fatalf("model-requested releasecheck did not verify: %+v", verified)
	}
}

// newContinueFinalSession finishes a one-call session with a valid final and
// returns the result, ready for a single-reply continuation.
func newContinueFinalSession(t *testing.T, replies []Reply, errs []error, maxCalls int) (*sessionResult, *scriptedTriageCompleter) {
	t.Helper()
	repo := leanTriageFixtureRepo(t)
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	stub := &scriptedTriageCompleter{replies: replies, errs: errs}
	res, err := runSession(context.Background(), Config{
		Case:        Case{CVE: "CVE-2024-0001", RepoPath: repo},
		Completer:   stub,
		MaxLLMCalls: maxCalls,
	}, Env{Repo: repo, Advisory: &Advisory{ID: "CVE-2024-0001"}}, g, nil)
	if err != nil {
		t.Fatalf("runSession: %v", err)
	}
	return res, stub
}

func TestSessionContinueFinalOnce(t *testing.T) {
	const feedback = `{"control_check":{"hits":["MinVersion at main.go:5"],"args":[],"instruction":"reply with the complete final answer"}}`
	validFinal := `{"final":{"category":"vulnerable","confidence":"high","summary":"second pass",` +
		`"claims":[{"id":"c1","statement":"explanation","role":"supporting","check":"other","subject":"none"}],` +
		`"open_questions":[]}}`

	t.Run("valid final replaces the answer after one call", func(t *testing.T) {
		res, stub := newContinueFinalSession(t, []Reply{{Content: sessionMinimalFinal}, {Content: validFinal}}, nil, 0)
		first := res.Final
		if err := res.ContinueFinalOnce(context.Background(), feedback); err != nil {
			t.Fatalf("ContinueFinalOnce: %v", err)
		}
		if len(stub.calls) != 2 {
			t.Fatalf("model calls = %d, want exactly one continuation", len(stub.calls))
		}
		if res.Final == first {
			t.Fatal("the continuation did not replace the final answer pointer")
		}
		if res.Final == nil || res.Final.Category != CategoryVulnerable ||
			res.Final.Claims[0].Statement != "explanation" {
			t.Fatalf("final = %+v", res.Final)
		}
		if got := lastUserMessage(t, stub.calls[1]); got != feedback {
			t.Fatalf("continuation user turn = %q, want the feedback verbatim", got)
		}
		if res.Usage.LLMCalls != 2 || res.Repairs != 0 || res.ForcedFinal {
			t.Fatalf("usage/repairs = %+v/%d, want 2 calls and no repair", res.Usage, res.Repairs)
		}
		if msgs := res.Transcript(); len(msgs) != 4 || msgs[2].Role != "user" || msgs[2].Content != feedback {
			t.Fatalf("transcript = %+v, want prompt, final, feedback, answer", msgs)
		}
	})

	t.Run("tool request is an error and executes nothing", func(t *testing.T) {
		res, _ := newContinueFinalSession(t, []Reply{
			{Content: sessionMinimalFinal},
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"}}`},
		}, nil, 0)
		first := res.Final
		err := res.ContinueFinalOnce(context.Background(), feedback)
		if err == nil || !strings.Contains(err.Error(), "requested tool") || !strings.Contains(err.Error(), "final answer is required") {
			t.Fatalf("error = %v, want the tool refusal", err)
		}
		if res.Final != first {
			t.Fatal("a refused tool turn replaced the final answer")
		}
		if res.Usage.LLMCalls != 2 || res.Usage.ToolCalls != 0 || res.Repairs != 0 {
			t.Fatalf("usage/repairs = %+v/%d, want the call spent and no tool or repair", res.Usage, res.Repairs)
		}
	})

	t.Run("malformed reply spends no repair", func(t *testing.T) {
		res, _ := newContinueFinalSession(t, []Reply{
			{Content: sessionMinimalFinal},
			{Content: "not a JSON object"},
		}, nil, 0)
		first := res.Final
		err := res.ContinueFinalOnce(context.Background(), feedback)
		if err == nil || !strings.Contains(err.Error(), "final reply") {
			t.Fatalf("error = %v, want the malformed-reply refusal", err)
		}
		if res.Final != first || res.Repairs != 0 {
			t.Fatalf("final/repairs = %+v/%d, want the previous answer and no repair", res.Final, res.Repairs)
		}
	})

	t.Run("invalid final is an error and spends no repair", func(t *testing.T) {
		res, _ := newContinueFinalSession(t, []Reply{
			{Content: sessionMinimalFinal},
			{Content: `{"final":{"category":"bogus","summary":"x"}}`},
		}, nil, 0)
		first := res.Final
		err := res.ContinueFinalOnce(context.Background(), feedback)
		if err == nil || !strings.Contains(err.Error(), "not valid") && !strings.Contains(err.Error(), "category") {
			t.Fatalf("error = %v, want the validation failure", err)
		}
		if res.Final != first || res.Repairs != 0 {
			t.Fatalf("final/repairs = %+v/%d", res.Final, res.Repairs)
		}
	})

	t.Run("provider failure keeps the previous answer", func(t *testing.T) {
		res, _ := newContinueFinalSession(t, []Reply{
			{Content: sessionMinimalFinal},
			{Content: ""},
		}, []error{nil, fmt.Errorf("gateway down")}, 0)
		first := res.Final
		err := res.ContinueFinalOnce(context.Background(), feedback)
		if err == nil || !strings.Contains(err.Error(), "gateway down") {
			t.Fatalf("error = %v", err)
		}
		if res.Final != first || res.Usage.LLMCalls != 1 {
			t.Fatalf("final/usage = %+v/%+v, want the previous answer and no counted call", res.Final, res.Usage)
		}
	})

	t.Run("exhausted budget appends no feedback", func(t *testing.T) {
		res, _ := newContinueFinalSession(t, []Reply{{Content: sessionMinimalFinal}}, nil, 1)
		first := res.Final
		err := res.ContinueFinalOnce(context.Background(), feedback)
		if err == nil || !strings.Contains(err.Error(), "completion budget exhausted") {
			t.Fatalf("error = %v", err)
		}
		if res.Final != first || res.Usage.LLMCalls != 1 {
			t.Fatalf("final/usage = %+v/%+v", res.Final, res.Usage)
		}
		for _, msg := range res.Transcript() {
			if strings.Contains(msg.Content, `"control_check"`) {
				t.Fatalf("an unspendable feedback turn entered the transcript: %+v", msg)
			}
		}
	})

	t.Run("deadline before the turn appends no feedback", func(t *testing.T) {
		res, _ := newContinueFinalSession(t, []Reply{{Content: sessionMinimalFinal}}, nil, 0)
		first := res.Final
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := res.ContinueFinalOnce(ctx, feedback)
		if err == nil || !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("error = %v", err)
		}
		if res.Final != first || res.Usage.LLMCalls != 1 {
			t.Fatalf("final/usage = %+v/%+v", res.Final, res.Usage)
		}
		for _, msg := range res.Transcript() {
			if strings.Contains(msg.Content, `"control_check"`) {
				t.Fatalf("a feedback turn entered the transcript past the deadline: %+v", msg)
			}
		}
	})
}
