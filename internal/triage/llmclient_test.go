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
