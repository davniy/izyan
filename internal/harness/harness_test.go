package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":         "module example.com/demo\n\ngo 1.25.0\n",
		"main.go":        "package main\n\nimport \"fmt\"\n\nconst apiKey = \"sk-1234567890abcdefghijkl\"\n\nfunc main() {\n\tfmt.Println(\"hello\")\n}\n",
		"sub/handler.go": "package sub\n\nfunc Handle(in string) string {\n\treturn in\n}\n",
		"vendor/x/x.go":  "package x\n\nfunc Hidden() {}\n",
	}
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestToolBoxUniversalToolsAndRedaction(t *testing.T) {
	repo := setupTestRepo(t)
	tb, err := NewToolBox(repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// list_files skips vendor/
	obs := tb.Execute(ctx, "list_files", `{}`)
	if obs.Tainted {
		t.Fatalf("list_files tainted: %s", obs.Error)
	}
	if strings.Contains(obs.RawOutput, "vendor/") {
		t.Fatalf("list_files leaked vendor/: %s", obs.RawOutput)
	}
	if !strings.Contains(obs.RawOutput, "sub/handler.go") {
		t.Fatalf("list_files missed sub/handler.go: %s", obs.RawOutput)
	}

	// read_file redacts secrets and tracks read range
	readObs := tb.Execute(ctx, "read_file", `{"path":"main.go","start_line":1,"limit":20}`)
	if readObs.Tainted || readObs.ReadRange == nil {
		t.Fatalf("read_file failed: %+v", readObs)
	}
	if strings.Contains(readObs.RawOutput, "sk-1234567890") {
		t.Fatalf("secret was not redacted: %s", readObs.RawOutput)
	}
	if !strings.Contains(readObs.RawOutput, "[REDACTED") {
		t.Fatalf("expected redaction marker: %s", readObs.RawOutput)
	}

	// path traversal rejected as tainted
	badObs := tb.Execute(ctx, "read_file", `{"path":"../etc/passwd"}`)
	if !badObs.Tainted {
		t.Fatalf("expected path traversal to be tainted")
	}

	// grep finds matches with context and skips vendor/
	grepObs := tb.Execute(ctx, "grep", `{"pattern":"func Handle","context_lines":1}`)
	if grepObs.Tainted {
		t.Fatalf("grep tainted: %s", grepObs.Error)
	}
	if !strings.Contains(grepObs.RawOutput, "sub/handler.go:3: func Handle") {
		t.Fatalf("unexpected grep output: %s", grepObs.RawOutput)
	}
}

func TestLedgerProofGates(t *testing.T) {
	ledger := NewEvidenceLedger([]CallSite{{File: "main.go", Line: 7}})
	if got := ledger.UninspectedCallSites(); len(got) != 1 {
		t.Fatalf("want 1 uninspected site, got %d", len(got))
	}
	ev := ledger.Record(Observation{
		Tool:      "read_file",
		RawOutput: "read_file main.go:1-10\n7: fmt.Println(\"hello\")\n8: }",
		ReadRange: &ReadRange{File: "main.go", StartLine: 1, EndLine: 10},
	})
	if got := ledger.UninspectedCallSites(); len(got) != 0 {
		t.Fatalf("want 0 uninspected sites, got %d", len(got))
	}

	// Bad quote rejected
	errs := ledger.ValidateSubmission(Submission{
		Assessment:       "not_exploitable",
		Summary:          "constant print",
		Entrypoint:       "main",
		InputOrigin:      "constant",
		MitigationOrGate: "none",
		Citations:        []Citation{{EvID: ev.ID, Quote: "does not exist in output"}},
	})
	if len(errs) == 0 {
		t.Fatal("expected bad quote to fail validation")
	}

	// Valid multi-line quote (without line number prefixes) accepted
	errs = ledger.ValidateSubmission(Submission{
		Assessment:       "not_exploitable",
		Summary:          "constant print",
		Entrypoint:       "main",
		InputOrigin:      "constant",
		MitigationOrGate: "none",
		Citations:        []Citation{{EvID: ev.ID, Quote: "fmt.Println(\"hello\")\n}"}},
	})
	if len(errs) != 0 {
		t.Fatalf("unexpected validation errors for multi-line quote: %v", errs)
	}
}

type scriptedCompleter struct {
	replies []ChatResponse
	seen    [][]Message
}

func (s *scriptedCompleter) Chat(_ context.Context, req ChatRequest) (ChatResponse, error) {
	snap := make([]Message, len(req.Messages))
	copy(snap, req.Messages)
	s.seen = append(s.seen, snap)
	idx := len(s.seen) - 1
	return s.replies[idx], nil
}

func TestRunnerParallelToolsRepairAndAppendOnly(t *testing.T) {
	repo := setupTestRepo(t)
	outDir := t.TempDir()

	badSubmit, _ := json.Marshal(Submission{
		Assessment:       "exploitable",
		Summary:          "reaches main",
		Entrypoint:       "main",
		InputOrigin:      "untrusted_input",
		MitigationOrGate: "none",
		Citations:        []Citation{{EvID: "ev-1", Quote: "hallucinated code line"}},
	})
	goodSubmit, _ := json.Marshal(Submission{
		Assessment:       "not_exploitable",
		Summary:          "constant hello string only",
		Entrypoint:       "main",
		InputOrigin:      "constant",
		MitigationOrGate: "none",
		Citations:        []Citation{{EvID: "ev-1", Quote: `fmt.Println("hello")`}},
	})

	client := &scriptedCompleter{
		replies: []ChatResponse{
			{
				Model: "mock-flash",
				Usage: Usage{PromptTokens: 200, CompletionTokens: 30, TotalTokens: 230},
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-1", Type: "function", Function: ToolCallFunction{Name: "read_file", Arguments: `{"path":"main.go"}`}},
						{ID: "tc-2", Type: "function", Function: ToolCallFunction{Name: "list_files", Arguments: `{}`}},
					},
				},
			},
			{
				Model: "mock-flash",
				Usage: Usage{PromptTokens: 400, CachedTokens: 200, CompletionTokens: 40, TotalTokens: 440},
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-3", Type: "function", Function: ToolCallFunction{Name: "submit_analysis", Arguments: string(badSubmit)}},
					},
				},
			},
			{
				Model: "mock-flash",
				Usage: Usage{PromptTokens: 500, CachedTokens: 400, CompletionTokens: 40, TotalTokens: 540},
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-4", Type: "function", Function: ToolCallFunction{Name: "submit_analysis", Arguments: string(goodSubmit)}},
					},
				},
			},
		},
	}

	runner := &Runner{Client: client}
	res, err := runner.Run(context.Background(), Facts{
		CaseID:   "demo-case",
		RepoDir:  repo,
		Advisory: AdvisoryBrief{ID: "GO-TEST-0001", Summary: "test vuln"},
		CallSites: []CallSite{
			{File: "main.go", Line: 8, Function: "main"},
		},
	}, RunConfig{OutDir: outDir})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !res.Submitted || res.Submission == nil || res.Submission.Assessment != "not_exploitable" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Repairs != 1 || res.Steps != 3 || res.Usage.CachedTokens != 600 {
		t.Fatalf("unexpected telemetry: steps=%d repairs=%d cached=%d", res.Steps, res.Repairs, res.Usage.CachedTokens)
	}

	// Verify append-only invariant: prefix of turn 1 matches turn 2 and turn 3 verbatim.
	for i := range client.seen[0] {
		if client.seen[0][i].Content != client.seen[2][i].Content {
			t.Fatalf("prefix message %d mutated across turns (breaks KV-cache)", i)
		}
	}

	if _, err := os.Stat(filepath.Join(outDir, "analysis.json")); err != nil {
		t.Fatalf("analysis.json not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "transcript.jsonl")); err != nil {
		t.Fatalf("transcript.jsonl not written: %v", err)
	}
}

func TestTruncatedToolOutputNotTaintedAndDeadlineWrapUp(t *testing.T) {
	// 1. Truncated grep output must set Truncated=true but Tainted=false so valid
	// verbatim lines from grep still ground citations.
	dir := t.TempDir()
	var lines strings.Builder
	lines.WriteString("package demo\n")
	for i := 0; i < maxGrepMatches+15; i++ {
		fmt.Fprintf(&lines, "var item%d = \"match_token_%d\"\n", i, i)
	}
	if err := os.WriteFile(filepath.Join(dir, "many.go"), []byte(lines.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	tb, err := NewToolBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	obs := tb.Execute(context.Background(), "grep", `{"pattern":"match_token_"}`)
	if !obs.Truncated {
		t.Fatalf("expected grep with %d lines to be truncated", maxGrepMatches+15)
	}
	if obs.Tainted {
		t.Fatalf("truncated grep output must NOT be marked tainted: %+v", obs)
	}

	// 2. Approaching ctx deadline forces submit_analysis instead of timing out mid-search,
	//    and a validation error on the final step gets a repair grace turn.
	badSubmit, _ := json.Marshal(Submission{
		Assessment:       "needs_env_confirmation",
		Summary:          "depends on deployment",
		Entrypoint:       "demo",
		InputOrigin:      "unknown",
		MitigationOrGate: "unknown",
		// Missing ExternalQuestion triggers repair.
		Citations: []Citation{{EvID: "ev-1", Quote: "match_token_0"}},
	})
	goodSubmit, _ := json.Marshal(Submission{
		Assessment:       "needs_env_confirmation",
		Summary:          "depends on deployment",
		Entrypoint:       "demo",
		InputOrigin:      "unknown",
		MitigationOrGate: "unknown",
		ExternalQuestion: "Is this package exposed to untrusted input?",
		Citations:        []Citation{{EvID: "ev-1", Quote: "match_token_0"}},
	})
	var seenToolChoices []any
	client := &captureChoiceCompleter{
		replies: []ChatResponse{
			{
				Model: "mock",
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-1", Type: "function", Function: ToolCallFunction{Name: "grep", Arguments: `{"pattern":"match_token_"}`}},
					},
				},
			},
			{
				Model: "mock",
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-2", Type: "function", Function: ToolCallFunction{Name: "submit_analysis", Arguments: string(badSubmit)}},
					},
				},
			},
			{
				Model: "mock",
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-3", Type: "function", Function: ToolCallFunction{Name: "submit_analysis", Arguments: string(goodSubmit)}},
					},
				},
			},
		},
		onCall: func(req ChatRequest) {
			seenToolChoices = append(seenToolChoices, req.ToolChoice)
		},
	}

	// Deadline 500ms away with WrapUpReserve=10s -> capped to 125ms; wait on step 1
	// or set short deadline so step 2 sees remaining <= WrapUpReserve.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	runner := &Runner{Client: client}
	res, err := runner.Run(ctx, Facts{
		CaseID:   "wrapup-case",
		RepoDir:  dir,
		Advisory: AdvisoryBrief{ID: "GO-TEST-WRAP"},
	}, RunConfig{
		MaxSteps:      2,
		MaxRepairs:    2,
		WrapUpReserve: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !res.Submitted || res.Submission == nil || res.Submission.Assessment != "needs_env_confirmation" {
		t.Fatalf("expected repaired submission on grace turn, got %+v", res)
	}
	if res.Steps != 3 || res.Repairs != 1 {
		t.Fatalf("expected grace turn (steps=3, repairs=1), got steps=%d repairs=%d", res.Steps, res.Repairs)
	}
	// Turns 2 and 3 must have forced submit_analysis via ToolChoice.
	for _, idx := range []int{1, 2} {
		tcMap, ok := seenToolChoices[idx].(map[string]any)
		if !ok || tcMap["type"] != "function" {
			t.Fatalf("turn %d expected forced function ToolChoice, got %#v", idx+1, seenToolChoices[idx])
		}
	}
}

func TestRepairGraceTurnUnlocksReadFileForUninspectedCallSites(t *testing.T) {
	// Regression: when submit_analysis is rejected on the final step solely
	// because registered L1 call sites were not yet read via read_file, the
	// grace turn MUST unlock ToolChoice="required" so the model can read the
	// missing file instead of being forced to call submit_analysis in a deadlock.
	repo := setupTestRepo(t)
	badSubmit, _ := json.Marshal(Submission{
		Assessment:       "not_exploitable",
		Summary:          "handler only echoes input",
		Entrypoint:       "main",
		InputOrigin:      "constant",
		MitigationOrGate: "none",
		Citations:        []Citation{{EvID: "ev-1", Quote: `fmt.Println("hello")`}},
	})
	goodSubmit, _ := json.Marshal(Submission{
		Assessment:       "exploitable",
		Summary:          "sub/handler.go forwards untrusted input",
		Entrypoint:       "Handle",
		InputOrigin:      "untrusted_input",
		MitigationOrGate: "none",
		Citations:        []Citation{{EvID: "ev-2", Quote: "return in"}},
	})

	var seenChoices []any
	client := &captureChoiceCompleter{
		replies: []ChatResponse{
			{
				Model: "mock",
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-1", Type: "function", Function: ToolCallFunction{Name: "read_file", Arguments: `{"path":"main.go"}`}},
					},
				},
			},
			{
				Model: "mock",
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-2", Type: "function", Function: ToolCallFunction{Name: "submit_analysis", Arguments: string(badSubmit)}},
					},
				},
			},
			{
				Model: "mock",
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-3", Type: "function", Function: ToolCallFunction{Name: "read_file", Arguments: `{"path":"sub/handler.go"}`}},
					},
				},
			},
			{
				Model: "mock",
				Message: Message{
					Role: "assistant",
					ToolCalls: []ToolCall{
						{ID: "tc-4", Type: "function", Function: ToolCallFunction{Name: "submit_analysis", Arguments: string(goodSubmit)}},
					},
				},
			},
		},
		onCall: func(req ChatRequest) {
			seenChoices = append(seenChoices, req.ToolChoice)
		},
	}

	runner := &Runner{Client: client}
	res, err := runner.Run(context.Background(), Facts{
		CaseID:   "repair-uninspected-case",
		RepoDir:  repo,
		Advisory: AdvisoryBrief{ID: "GO-TEST-REPAIR"},
		CallSites: []CallSite{
			{File: "main.go", Line: 8, Function: "main"},
			{File: "sub/handler.go", Line: 4, Function: "Handle"},
		},
	}, RunConfig{
		MaxSteps:   2,
		MaxRepairs: 2,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !res.Submitted || res.Submission == nil || res.Submission.Assessment != "exploitable" {
		t.Fatalf("expected repaired submission after reading missing call site, got %+v", res)
	}
	if len(seenChoices) != 4 {
		t.Fatalf("expected 4 LLM turns, got %d", len(seenChoices))
	}
	// Turn 3 (grace turn after uninspected call sites rejection) must allow tool calls ("required").
	if seenChoices[2] != "required" {
		t.Fatalf("expected turn 3 to unlock ToolChoice=\"required\" for missing call sites, got %#v", seenChoices[2])
	}
	// Turn 4 (after reading missing call sites) forces submit_analysis.
	if tcMap, ok := seenChoices[3].(map[string]any); !ok || tcMap["type"] != "function" {
		t.Fatalf("expected turn 4 to force submit_analysis, got %#v", seenChoices[3])
	}
}

type captureChoiceCompleter struct {
	replies []ChatResponse
	onCall  func(ChatRequest)
	idx     int
}

func (c *captureChoiceCompleter) Chat(_ context.Context, req ChatRequest) (ChatResponse, error) {
	if c.onCall != nil {
		c.onCall(req)
	}
	r := c.replies[c.idx]
	c.idx++
	return r, nil
}
