package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiagnosticLLMConfig(t *testing.T) {
	const endpoint = "https://approved.example/v1"
	t.Setenv("LLM_BASE_URL", endpoint+"/")
	t.Setenv("LLM_BUILD_MODEL", "generator")
	cfg, err := diagnosticLLMConfig("", "", endpoint)
	if err != nil || cfg.BaseURL != endpoint || !cfg.NoRedirects {
		t.Fatalf("approved endpoint rejected: %+v, %v", cfg.BaseURL, err)
	}
	for _, approved := range []string{"", "https://other.example/v1", "https://user:secret@approved.example/v1"} {
		if _, err := diagnosticLLMConfig("", "", approved); err == nil {
			t.Fatalf("accepted unapproved endpoint %q", approved)
		}
	}
	env := filepath.Join(t.TempDir(), "llm.env")
	if err := os.WriteFile(env, []byte("LLM_BASE_URL=https://other.example/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := diagnosticLLMConfig(env, "", endpoint); err == nil {
		t.Fatal("accepted conflicting dotenv endpoint")
	}
	if err := os.WriteFile(env, []byte("LLM_BASE_URL="+endpoint+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := diagnosticLLMConfig(env, "", endpoint); err != nil {
		t.Fatalf("matching dotenv endpoint rejected: %v", err)
	}
}
