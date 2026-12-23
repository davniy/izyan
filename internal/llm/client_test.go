package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func clearDotEnvKey(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDotEnvWithoutProxySkipsProxyKeys(t *testing.T) {
	proxyKeys := []string{
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "no_proxy",
		"Https_Proxy", "no_Proxy",
	}
	for _, key := range append(proxyKeys, "LLM_BASE_URL") {
		clearDotEnvKey(t, key)
	}
	path := filepath.Join(t.TempDir(), ".env")
	lines := []string{"LLM_BASE_URL=https://llm.example/v1"}
	for _, key := range proxyKeys {
		lines = append(lines, key+"=http://proxy.example:8080")
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write dotenv: %v", err)
	}

	if err := LoadDotEnvWithoutProxy(path); err != nil {
		t.Fatalf("LoadDotEnvWithoutProxy: %v", err)
	}
	if got := os.Getenv("LLM_BASE_URL"); got != "https://llm.example/v1" {
		t.Errorf("LLM_BASE_URL = %q, want imported", got)
	}
	for _, key := range proxyKeys {
		if got := os.Getenv(key); got != "" {
			t.Errorf("%s = %q, want skipped by LoadDotEnvWithoutProxy", key, got)
		}
	}
}

func TestLoadDotEnvImportsProxyKeys(t *testing.T) {
	clearDotEnvKey(t, "HTTPS_PROXY")
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("HTTPS_PROXY=http://proxy.example:8080\n"), 0o600); err != nil {
		t.Fatalf("write dotenv: %v", err)
	}

	if err := LoadDotEnv(path); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if got := os.Getenv("HTTPS_PROXY"); got != "http://proxy.example:8080" {
		t.Errorf("HTTPS_PROXY = %q, want imported", got)
	}
}

func newLLMProxyTarget(t *testing.T, reply string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/chat/completions" {
			t.Errorf("target request = %s %s, want POST /chat/completions", r.Method, r.URL.Path)
		}
		var req chatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		resp := chatResponse{Choices: []struct {
			Message      chatMessage `json:"message"`
			FinishReason string      `json:"finish_reason"`
		}{{Message: chatMessage{Role: "assistant", Content: reply}, FinishReason: "stop"}}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// newLLMForwardProxy starts a plain HTTP proxy that forwards each absolute-URI
// request to its target directly and counts the requests it served.
func newLLMForwardProxy(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	direct := &http.Client{Transport: &http.Transport{}}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !r.URL.IsAbs() {
			http.Error(w, "proxy expected an absolute URI", http.StatusBadRequest)
			return
		}
		out, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out.Header = r.Header.Clone()
		out.ContentLength = r.ContentLength
		resp, err := direct.Do(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for name, values := range resp.Header {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(resp.StatusCode)
		buf := make([]byte, 32*1024)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}))
	t.Cleanup(proxy.Close)
	return proxy, &hits
}

func TestClientProxyUsed(t *testing.T) {
	target := newLLMProxyTarget(t, "hello back")
	proxy, hits := newLLMForwardProxy(t)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	old := llmProxyFromEnvironment
	llmProxyFromEnvironment = func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	t.Cleanup(func() { llmProxyFromEnvironment = old })

	client := NewClient(Config{BaseURL: target.URL, AnalyzeModel: "m", BuildModel: "m", TimeoutSec: 10, Enabled: true})
	content, finish, err := client.Complete(context.Background(), Analyze, "be brief", "hello")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if content != "hello back" {
		t.Errorf("content = %q, want hello back", content)
	}
	if finish != "stop" {
		t.Errorf("finish = %q, want stop", finish)
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("proxy hits = %d, want 1", got)
	}
}

func TestClientProxyBypassed(t *testing.T) {
	target := newLLMProxyTarget(t, "hello back")
	proxy, hits := newLLMForwardProxy(t)
	old := llmProxyFromEnvironment
	llmProxyFromEnvironment = func(*http.Request) (*url.URL, error) { return nil, nil }
	t.Cleanup(func() { llmProxyFromEnvironment = old })

	client := NewClient(Config{BaseURL: target.URL, AnalyzeModel: "m", BuildModel: "m", TimeoutSec: 10, Enabled: true})
	content, finish, err := client.Complete(context.Background(), Analyze, "be brief", "hello")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if content != "hello back" {
		t.Errorf("content = %q, want hello back", content)
	}
	if finish != "stop" {
		t.Errorf("finish = %q, want stop", finish)
	}
	if got := hits.Load(); got != 0 {
		t.Errorf("proxy hits = %d, want 0; proxy URL %s", got, proxy.URL)
	}
}
