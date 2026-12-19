package main

import (
	"os"
	"path/filepath"
	"testing"
)

func clearAutoDotEnvLLMKeys(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"LLM_ENABLED", "LLM_BASE_URL", "LLM_API_KEY",
		"LLM_ANALYZE_MODEL", "LLM_BUILD_MODEL", "LLM_REASONING_EFFORT",
	} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
}

func clearLLMProxyEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "no_proxy",
	} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
}

func resetLLMEnvLoaded(t *testing.T) {
	t.Helper()
	llmEnvMu.Lock()
	old := llmEnvLoaded
	llmEnvLoaded = make(map[string]bool)
	llmEnvMu.Unlock()
	t.Cleanup(func() {
		llmEnvMu.Lock()
		llmEnvLoaded = old
		llmEnvMu.Unlock()
	})
}

func TestLoadLLMEnvAutoDiscoveredRepoSkipsProxyKeys(t *testing.T) {
	clearAutoDotEnvLLMKeys(t)
	clearLLMProxyEnv(t)
	resetLLMEnvLoaded(t)
	t.Chdir(t.TempDir())

	repo := t.TempDir()
	path := filepath.Join(repo, ".env")
	content := "LLM_BASE_URL=https://llm.example/v1\n" +
		"HTTPS_PROXY=http://proxy.example:8080\n" +
		"https_proxy=http://proxy-lower.example:8080\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write repo .env: %v", err)
	}

	loadLLMEnv("", repo)

	if got := os.Getenv("LLM_BASE_URL"); got != "https://llm.example/v1" {
		t.Errorf("LLM_BASE_URL = %q, want auto-discovered value", got)
	}
	for _, key := range []string{"HTTPS_PROXY", "https_proxy"} {
		if got := os.Getenv(key); got != "" {
			t.Errorf("%s = %q, want auto-discovered .env to leave proxy variables unset", key, got)
		}
	}
}

func TestLoadLLMEnvExplicitImportsProxyKeys(t *testing.T) {
	clearAutoDotEnvLLMKeys(t)
	clearLLMProxyEnv(t)
	resetLLMEnvLoaded(t)

	path := filepath.Join(t.TempDir(), ".env")
	content := "LLM_BASE_URL=https://llm.example/v1\nHTTPS_PROXY=http://proxy.example:8080\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write explicit .env: %v", err)
	}

	loadLLMEnv(path, "")

	if got := os.Getenv("LLM_BASE_URL"); got != "https://llm.example/v1" {
		t.Errorf("LLM_BASE_URL = %q, want explicit value", got)
	}
	if got := os.Getenv("HTTPS_PROXY"); got != "http://proxy.example:8080" {
		t.Errorf("HTTPS_PROXY = %q, want explicit --llm-env value", got)
	}
}
