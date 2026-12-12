package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewLLMCompleterOpenCodeGoSession(t *testing.T) {
	client := NewLLMCompleter(LLMConfig{
		BaseURL: "https://opencode.ai/inference/go/openai/v1",
		Model:   "test-model",
	}).(*llmCompleter)
	var sessionIDs []string
	client.http.Transport = coreFactsRoundTripper(func(req *http.Request) (*http.Response, error) {
		sessionIDs = append(sessionIDs, req.Header.Get("x-opencode-session"))
		w := httptest.NewRecorder()
		fmt.Fprint(w, `{"choices":[{"message":{"content":"OK"}}]}`)
		return w.Result(), nil
	})
	for _, id := range []string{"ses_first", "ses_first", "ses_review"} {
		ctx := context.WithValue(context.Background(), llmSessionIDKey{}, id)
		if _, err := client.Complete(ctx, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(sessionIDs, ","); got != "ses_first,ses_first,ses_review" {
		t.Fatalf("session headers = %q", got)
	}
}

func TestNewLLMCompleterUsageAndRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/chat/completions" {
			t.Errorf("request = %s %s, want POST /chat/completions", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("Authorization = %q, want %q", got, "Bearer test-key")
		}
		var req struct {
			Model       string    `json:"model"`
			Messages    []Message `json:"messages"`
			Temperature float64   `json:"temperature"`
			MaxTokens   int       `json:"max_tokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		} else {
			if req.Model != "request-model" {
				t.Errorf("model = %q, want request-model", req.Model)
			}
			if req.Temperature != 0 {
				t.Errorf("temperature = %v, want 0", req.Temperature)
			}
			if req.MaxTokens != 1234 {
				t.Errorf("max_tokens = %d, want 1234", req.MaxTokens)
			}
			if len(req.Messages) != 2 {
				t.Errorf("messages = %d, want 2", len(req.Messages))
			} else {
				if req.Messages[0].Role != "system" || req.Messages[0].Content != "be brief" {
					t.Errorf("system message = %+v", req.Messages[0])
				}
				if req.Messages[1].Role != "user" || req.Messages[1].Content != "hello" {
					t.Errorf("user message = %+v", req.Messages[1])
				}
			}
		}
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "upstream down", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"model":"served-model","choices":[{"message":{"content":"hello back"},"finish_reason":"stop"}],`+
			`"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}`)
	}))
	defer srv.Close()

	completer := NewLLMCompleter(LLMConfig{
		BaseURL:   srv.URL + "/",
		APIKey:    "test-key",
		Model:     "request-model",
		Timeout:   10 * time.Second,
		MaxTokens: 1234,
	})
	reply, err := completer.Complete(context.Background(), "be brief", []Message{{Role: "user", Content: "hello"}})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls = %d, want 2 (one retry)", got)
	}
	if reply.Content != "hello back" {
		t.Errorf("content = %q, want hello back", reply.Content)
	}
	if reply.RequestedModel != "request-model" || reply.ReturnedModel != "served-model" {
		t.Errorf("models = %q/%q", reply.RequestedModel, reply.ReturnedModel)
	}
	if reply.FinishReason != "stop" {
		t.Errorf("finish reason = %q, want stop", reply.FinishReason)
	}
	if reply.PromptTokens != 11 || reply.CompletionTokens != 7 || reply.TotalTokens != 18 {
		t.Errorf("usage = %d/%d/%d, want 11/7/18", reply.PromptTokens, reply.CompletionTokens, reply.TotalTokens)
	}
}

func TestNewLLMCompleterRetriesAttemptTimeout(t *testing.T) {
	client := NewLLMCompleter(LLMConfig{BaseURL: "https://llm.example/v1", Model: "test-model"}).(*llmCompleter)
	calls := 0
	client.http.Transport = coreFactsRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return nil, context.DeadlineExceeded
		}
		w := httptest.NewRecorder()
		fmt.Fprint(w, `{"choices":[{"message":{"content":"OK"}}]}`)
		return w.Result(), nil
	})
	reply, err := client.Complete(context.Background(), "", nil)
	if err != nil || reply.Content != "OK" || calls != 2 {
		t.Fatalf("reply = %q, err = %v, calls = %d", reply.Content, err, calls)
	}
}

func TestNewLLMCompleterNullContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"model":"served","choices":[{"message":{"content":null},"finish_reason":"length"}]}`)
	}))
	defer srv.Close()

	completer := NewLLMCompleter(LLMConfig{BaseURL: srv.URL, Model: "request-model", Timeout: 5 * time.Second})
	reply, err := completer.Complete(context.Background(), "", nil)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if reply.Content != "" {
		t.Errorf("content = %q, want empty", reply.Content)
	}
	if reply.FinishReason != "length" {
		t.Errorf("finish reason = %q, want length", reply.FinishReason)
	}
	if reply.ReturnedModel != "served" {
		t.Errorf("returned model = %q, want served", reply.ReturnedModel)
	}
}

func TestNewLLMCompleterRedactsAPIKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad key test-key rejected", http.StatusBadRequest)
	}))
	defer srv.Close()

	completer := NewLLMCompleter(LLMConfig{BaseURL: srv.URL, APIKey: "test-key", Model: "m", Timeout: 5 * time.Second})
	_, err := completer.Complete(context.Background(), "", nil)
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "test-key") {
		t.Fatalf("error leaks the API key: %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("error = %v, want redacted key", err)
	}
}

func TestNewLLMCompleterReasoningEffort(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
	}{
		{name: "configured", value: "low"},
		{name: "unset", value: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newLLMReplyServer(t, tc.value, "hello back")
			completer := NewLLMCompleter(LLMConfig{
				BaseURL:         srv.URL,
				Model:           "request-model",
				ReasoningEffort: tc.value,
				Timeout:         5 * time.Second,
			})
			reply, err := completer.Complete(context.Background(), "be brief", []Message{{Role: "user", Content: "hello"}})
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if reply.Content != "hello back" {
				t.Errorf("content = %q, want hello back", reply.Content)
			}
			if reply.ReasoningEffort != tc.value {
				t.Errorf("reply reasoning effort = %q, want %q", reply.ReasoningEffort, tc.value)
			}
		})
	}
}

func TestNewLLMCompleterUnsupportedReasoningEffortIsNotRetried(t *testing.T) {
	const gatewayMessage = `reasoning_effort must be one of xhigh, medium, low, none`
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, gatewayMessage, http.StatusBadRequest)
	}))
	defer srv.Close()

	completer := NewLLMCompleter(LLMConfig{
		BaseURL:         srv.URL,
		Model:           "request-model",
		ReasoningEffort: "ultra",
		Timeout:         5 * time.Second,
	})
	_, err := completer.Complete(context.Background(), "", nil)
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), gatewayMessage) {
		t.Fatalf("error = %v, want the gateway's message %q", err, gatewayMessage)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1 (a 400 is not retried)", got)
	}
}

func TestLLMConfigFromEnvReasoningEffort(t *testing.T) {
	t.Setenv("LLM_BASE_URL", "https://llm.example/v1")
	t.Setenv("LLM_BUILD_MODEL", "model")
	t.Setenv("LLM_REASONING_EFFORT", "  low  ")

	cfg, err := LLMConfigFromEnv("")
	if err != nil {
		t.Fatalf("LLMConfigFromEnv: %v", err)
	}
	if cfg.ReasoningEffort != "low" {
		t.Fatalf("reasoning effort = %q, want low", cfg.ReasoningEffort)
	}

	t.Setenv("LLM_REASONING_EFFORT", "  ")
	cfg, err = LLMConfigFromEnv("")
	if err != nil {
		t.Fatalf("LLMConfigFromEnv: %v", err)
	}
	if cfg.ReasoningEffort != "" {
		t.Fatalf("reasoning effort = %q, want empty", cfg.ReasoningEffort)
	}
}

func TestLoadDotEnvDoesNotOverride(t *testing.T) {
	const (
		setVar      = "IZYAN_TEST_DOTENV_SET"
		emptySetVar = "IZYAN_TEST_DOTENV_EMPTY_SET"
		newVar      = "IZYAN_TEST_DOTENV_NEW"
		singleVar   = "IZYAN_TEST_DOTENV_SINGLE"
		emptyVar    = "IZYAN_TEST_DOTENV_EMPTY"
	)
	t.Setenv(setVar, "already")
	t.Setenv(emptySetVar, "")
	t.Cleanup(func() {
		for _, key := range []string{setVar, emptySetVar, newVar, singleVar, emptyVar} {
			os.Unsetenv(key)
		}
	})

	path := filepath.Join(t.TempDir(), ".env")
	content := "# comment\n" +
		"\n" +
		setVar + "=from-file\n" +
		emptySetVar + "=from-file\n" +
		"  " + newVar + "  =  \"quoted value\"  \n" +
		singleVar + "='single value'\n" +
		emptyVar + "=\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write dotenv: %v", err)
	}
	if err := LoadDotEnv(path); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if got := os.Getenv(setVar); got != "already" {
		t.Errorf("%s = %q, want already", setVar, got)
	}
	if got, ok := os.LookupEnv(emptySetVar); !ok || got != "" {
		t.Errorf("%s = %q (set=%v), want untouched empty value", emptySetVar, got, ok)
	}
	if got := os.Getenv(newVar); got != "quoted value" {
		t.Errorf("%s = %q, want quoted value", newVar, got)
	}
	if got := os.Getenv(singleVar); got != "single value" {
		t.Errorf("%s = %q, want single value", singleVar, got)
	}
	if got, ok := os.LookupEnv(emptyVar); !ok || got != "" {
		t.Errorf("%s = %q (set=%v), want set and empty", emptyVar, got, ok)
	}
}

func TestLLMConfigFromEnvRequiresBaseURLAndModel(t *testing.T) {
	t.Setenv("LLM_BASE_URL", "")
	t.Setenv("LLM_API_KEY", "secret")
	t.Setenv("LLM_BUILD_MODEL", "")
	t.Setenv("LLM_ANALYZE_MODEL", "")
	t.Setenv("LLM_TIMEOUT_SEC", "")
	t.Setenv("LLM_MAX_TOKENS", "")
	t.Setenv("LLM_INSECURE_TLS", "")
	t.Setenv("LLM_REASONING_EFFORT", "")

	if _, err := LLMConfigFromEnv(""); err == nil {
		t.Fatal("want error with no base URL and no model")
	}
	t.Setenv("LLM_BASE_URL", "https://llm.example/v1")
	if _, err := LLMConfigFromEnv(""); err == nil {
		t.Fatal("want error with base URL but no model")
	}

	cfg, err := LLMConfigFromEnv("arg-model")
	if err != nil {
		t.Fatalf("LLMConfigFromEnv: %v", err)
	}
	if cfg.BaseURL != "https://llm.example/v1" || cfg.Model != "arg-model" || cfg.APIKey != "secret" {
		t.Errorf("cfg = %+v", cfg)
	}
	if cfg.Timeout != 300*time.Second {
		t.Errorf("timeout = %v, want 300s", cfg.Timeout)
	}
	if cfg.MaxTokens != 8000 {
		t.Errorf("max tokens = %d, want 8000", cfg.MaxTokens)
	}

	t.Setenv("LLM_ANALYZE_MODEL", "analyze-model")
	cfg, err = LLMConfigFromEnv("")
	if err != nil {
		t.Fatalf("LLMConfigFromEnv: %v", err)
	}
	if cfg.Model != "analyze-model" {
		t.Errorf("model = %q, want analyze-model", cfg.Model)
	}

	t.Setenv("LLM_BUILD_MODEL", "build-model")
	cfg, err = LLMConfigFromEnv("")
	if err != nil {
		t.Fatalf("LLMConfigFromEnv: %v", err)
	}
	if cfg.Model != "build-model" {
		t.Errorf("model = %q, want build-model", cfg.Model)
	}

	t.Setenv("LLM_TIMEOUT_SEC", "42")
	t.Setenv("LLM_MAX_TOKENS", "1234")
	t.Setenv("LLM_INSECURE_TLS", "true")
	cfg, err = LLMConfigFromEnv("arg-model")
	if err != nil {
		t.Fatalf("LLMConfigFromEnv: %v", err)
	}
	if cfg.Model != "arg-model" {
		t.Errorf("model = %q, want arg-model override", cfg.Model)
	}
	if cfg.Timeout != 42*time.Second {
		t.Errorf("timeout = %v, want 42s", cfg.Timeout)
	}
	if cfg.MaxTokens != 1234 {
		t.Errorf("max tokens = %d, want 1234", cfg.MaxTokens)
	}
	if !cfg.InsecureTLS {
		t.Error("insecure TLS = false, want true")
	}
}

// newLLMReplyServer answers each chat completion with the next scripted content
// (the last one repeats) and asserts the top-level reasoning_effort. An empty
// wantEffort means the field must be absent, not empty.
func newLLMReplyServer(t *testing.T, wantEffort string, contents ...string) *httptest.Server {
	t.Helper()
	if len(contents) == 0 {
		t.Fatal("newLLMReplyServer needs at least one reply")
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ReasoningEffort *string `json:"reasoning_effort"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		} else if wantEffort == "" {
			if body.ReasoningEffort != nil {
				t.Errorf("reasoning_effort = %q, want absent", *body.ReasoningEffort)
			}
		} else if body.ReasoningEffort == nil || *body.ReasoningEffort != wantEffort {
			t.Errorf("reasoning_effort = %v, want %q", body.ReasoningEffort, wantEffort)
		}
		n := int(calls.Add(1)) - 1
		if n >= len(contents) {
			n = len(contents) - 1
		}
		reply, err := json.Marshal(map[string]any{
			"model": "served-model",
			"choices": []any{map[string]any{
				"message":       map[string]string{"content": contents[n]},
				"finish_reason": "stop",
			}},
		})
		if err != nil {
			t.Errorf("encode reply: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestLLMCompleterReasoningEffortInDecisionJSON drives the deciding fallback
// through real HTTP completers so both the decision and its JSON artifact
// record the level that produced the answer.
func TestLLMCompleterReasoningEffortInDecisionJSON(t *testing.T) {
	uncertain := `{"final":{"category":"uncertain","confidence":"low",` +
		`"summary":"no decisive evidence","claims":[],"open_questions":[]}}`
	fallbackReplies := []string{
		`{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"locate the call site"}`,
		`{"tool":"modules","args":{"path":"example.com/vulnlib"},"why":"confirm the version"}`,
		`{"final":{"category":"vulnerable","confidence":"high",` +
			`"summary":"First-party code calls the affected vulnlib.Run.",` +
			`"claims":[` +
			`{"id":"c1","statement":"Run occurs in first-party code","role":"decisive",` +
			`"check":"occurrence","subject":"Run","scope":"first_party","observations":["obs-1"]},` +
			`{"id":"c2","statement":"vulnlib is pinned at an affected version","role":"decisive",` +
			`"check":"module_version","subject":"example.com/vulnlib","want":"v1.0.0","observations":["obs-2"]}` +
			`],"open_questions":[]}}`,
	}
	primary := newLLMReplyServer(t, "low", uncertain)
	fallback := newLLMReplyServer(t, "none", fallbackReplies...)
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	out := filepath.Join(t.TempDir(), "out")
	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, Commit: "cafebabe", OutDir: out},
		Completer: NewLLMCompleter(LLMConfig{BaseURL: primary.URL, Model: "primary-model", ReasoningEffort: "low", Timeout: 10 * time.Second}),
		HTTP:      client,
		Model:     "primary-model",
		CacheDir:  t.TempDir(),
		Fallbacks: []FallbackSpec{{
			Model: "fallback-model",
			Completer: NewLLMCompleter(LLMConfig{
				BaseURL:         fallback.URL,
				Model:           "fallback-model",
				ReasoningEffort: "none",
				Timeout:         10 * time.Second,
			}),
		}},
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	if d.Verdict != VerdictExploitable || !d.Policy.Accepted {
		t.Fatalf("verdict/policy = %s/%+v, want the fallback's EXPLOITABLE", d.Verdict, d.Policy)
	}
	if d.Model.Requested != "fallback-model" || d.Model.ReasoningEffort != "none" {
		t.Fatalf("decision model = %+v, want the fallback's reasoning effort", d.Model)
	}
	if len(d.Fallbacks) != 1 || !d.Fallbacks[0].Accepted ||
		d.Fallbacks[0].Model.Requested != "fallback-model" || d.Fallbacks[0].Model.ReasoningEffort != "none" {
		t.Fatalf("fallback results = %+v", d.Fallbacks)
	}
	raw, err := os.ReadFile(filepath.Join(out, "decision.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("decision.json: %v", err)
	}
	var model map[string]json.RawMessage
	if err := json.Unmarshal(stored["model"], &model); err != nil {
		t.Fatalf("decision.json model: %v", err)
	}
	var effort string
	if err := json.Unmarshal(model["reasoning_effort"], &effort); err != nil || effort != "none" {
		t.Fatalf("decision.json model.reasoning_effort = %q (%v), want none", effort, err)
	}
}
