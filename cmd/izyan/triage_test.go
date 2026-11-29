package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/triage"
)

func TestTriageGovulncheckModeFlag(t *testing.T) {
	t.Run("both entry points reject an unknown mode", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			run  func([]string) error
		}{
			{name: "triage", run: runTriage},
			{name: "bench", run: runTriageBench},
		} {
			for _, value := range []string{"sometimes", ""} {
				if err := tc.run([]string{"--govulncheck-mode=" + value}); err == nil ||
					!strings.Contains(err.Error(), "govulncheck-mode") {
					t.Fatalf("%s accepted %q: %v", tc.name, value, err)
				}
			}
		}
	})

	t.Run("default and valid values propagate", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
			want triage.GovulncheckMode
		}{
			{name: "default", want: triage.GovulncheckModeLazy},
			{name: "off", args: []string{"--govulncheck-mode", "off"}, want: triage.GovulncheckModeOff},
			{name: "lazy", args: []string{"--govulncheck-mode=lazy"}, want: triage.GovulncheckModeLazy},
			{name: "always", args: []string{"--govulncheck-mode=always"}, want: triage.GovulncheckModeAlways},
		} {
			fs := flag.NewFlagSet("triage test", flag.ContinueOnError)
			mode := triageGovulncheckModeFlag(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("%s: parse: %v", tc.name, err)
			}
			if *mode != tc.want {
				t.Fatalf("%s: mode = %q, want %q", tc.name, *mode, tc.want)
			}
			cfg, err := triageGovulncheckConfig(*mode, "", "", "", time.Minute, "4GiB", 0)
			if err != nil {
				t.Fatalf("%s: config: %v", tc.name, err)
			}
			if cfg.Mode != tc.want {
				t.Fatalf("%s: config mode = %q, want %q", tc.name, cfg.Mode, tc.want)
			}
		}
	})

	t.Run("both entry points parse a valid mode", func(t *testing.T) {
		if err := runTriage([]string{"--govulncheck-mode=off"}); err == nil ||
			!strings.Contains(err.Error(), "requires --cve") {
			t.Fatalf("triage did not parse a valid mode: %v", err)
		}
		if err := runTriageBench([]string{"--govulncheck-mode=always"}); err == nil ||
			!strings.Contains(err.Error(), "requires --tasks") {
			t.Fatalf("bench did not parse a valid mode: %v", err)
		}
	})
}

func TestTriageReasoningEffortFlagReachesBothCommands(t *testing.T) {
	t.Setenv("LLM_REASONING_EFFORT", "")
	if err := runTriage([]string{"--reasoning-effort= low "}); err == nil ||
		!strings.Contains(err.Error(), "requires --cve") {
		t.Fatalf("triage did not parse --reasoning-effort: %v", err)
	}
	if got := os.Getenv("LLM_REASONING_EFFORT"); got != "low" {
		t.Fatalf("LLM_REASONING_EFFORT = %q, want low", got)
	}
	if err := runTriageBench([]string{"--reasoning-effort", "none"}); err == nil ||
		!strings.Contains(err.Error(), "requires --tasks") {
		t.Fatalf("bench did not parse --reasoning-effort: %v", err)
	}
	if got := os.Getenv("LLM_REASONING_EFFORT"); got != "none" {
		t.Fatalf("LLM_REASONING_EFFORT = %q, want none", got)
	}
}

func TestTriageReasoningEffortPrecedenceInRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		flag   string
		dotenv string
		want   string
	}{
		{name: "flag wins over dotenv", flag: "xhigh", dotenv: "low", want: "xhigh"},
		{name: "dotenv wins over unset", dotenv: "low", want: "low"},
		{name: "unset sends nothing", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, key := range []string{"LLM_BASE_URL", "LLM_BUILD_MODEL", "LLM_REASONING_EFFORT"} {
				t.Setenv(key, "")
				if err := os.Unsetenv(key); err != nil {
					t.Fatal(err)
				}
			}
			effort := make(chan *string, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Model           string  `json:"model"`
					ReasoningEffort *string `json:"reasoning_effort"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode request: %v", err)
				}
				if body.Model != "request-model" {
					t.Errorf("model = %q, want request-model", body.Model)
				}
				effort <- body.ReasoningEffort
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"model":"served-model","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`)
			}))
			t.Cleanup(srv.Close)

			dotenv := filepath.Join(t.TempDir(), ".env")
			content := fmt.Sprintf("LLM_BASE_URL=%s\nLLM_BUILD_MODEL=request-model\n", srv.URL)
			if tc.dotenv != "" {
				content += "LLM_REASONING_EFFORT=" + tc.dotenv + "\n"
			}
			if err := os.WriteFile(dotenv, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := triageApplyReasoningEffort(tc.flag); err != nil {
				t.Fatalf("apply flag: %v", err)
			}
			completer, model, err := triageCompleter(dotenv, "")
			if err != nil {
				t.Fatalf("triageCompleter: %v", err)
			}
			if model != "request-model" {
				t.Fatalf("model = %q, want request-model", model)
			}
			if _, err := completer.Complete(context.Background(), "", nil); err != nil {
				t.Fatalf("Complete: %v", err)
			}
			got := <-effort
			if tc.want == "" {
				if got != nil {
					t.Fatalf("reasoning_effort = %q, want absent", *got)
				}
				return
			}
			if got == nil || *got != tc.want {
				t.Fatalf("reasoning_effort = %v, want %q", got, tc.want)
			}
		})
	}
}

// TestTriageAdvisoryIdentifiers pins the CLI boundary: separator-only input
// is rejected before model setup, and an ordered list reaches the loader and
// the decision. The cache holds both the per-candidate entry the loader uses
// and the concatenated key a single-id implementation would use, so this test
// never contacts the real OSV API while still failing if the list is not
// split.
func TestTriageAdvisoryIdentifiers(t *testing.T) {
	for _, raw := range []string{"", " ,\t "} {
		t.Run(fmt.Sprintf("rejects %q", raw), func(t *testing.T) {
			err := runTriage([]string{"--cve", raw, "--repo", t.TempDir(), "--out", t.TempDir()})
			if err == nil || !strings.Contains(err.Error(), "requires --cve") {
				t.Fatalf("runTriage(%q) = %v, want the required-argument error before model setup", raw, err)
			}
		})
	}

	t.Run("ordered list reaches the loader and the decision", func(t *testing.T) {
		for _, key := range []string{"LLM_BASE_URL", "LLM_BUILD_MODEL", "LLM_ANALYZE_MODEL"} {
			t.Setenv(key, "")
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
		final := `{"final":{"category":"uncertain","confidence":"low","summary":"No verified evidence.","claims":[],"open_questions":[]}}`
		reply, err := json.Marshal(map[string]any{
			"model": "served-model",
			"choices": []any{map[string]any{
				"message":       map[string]any{"content": final},
				"finish_reason": "stop",
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(reply)
		}))
		t.Cleanup(srv.Close)

		dotenv := filepath.Join(t.TempDir(), ".env")
		env := fmt.Sprintf("LLM_BASE_URL=%s\nLLM_BUILD_MODEL=request-model\n", srv.URL)
		if err := os.WriteFile(dotenv, []byte(env), 0o600); err != nil {
			t.Fatal(err)
		}

		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/product\n\ngo 1.22\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cache := t.TempDir()
		advisoryDir := filepath.Join(cache, "advisory")
		if err := os.MkdirAll(advisoryDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cached := []byte(`{"schema_version":"advisory.v1","id":"GO-known","summary":"cached"}`)
		for _, name := range []string{"GO-known.v3.json", "GO-known,CVE-unknown.v3.json"} {
			if err := os.WriteFile(filepath.Join(advisoryDir, name), cached, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		out := t.TempDir()
		if err := runTriage([]string{
			"--cve", "GO-known,CVE-unknown", "--repo", repo, "--out", out,
			"--cache-dir", cache, "--llm-env", dotenv, "--govulncheck-mode", "off",
		}); err != nil {
			t.Fatalf("runTriage: %v", err)
		}

		raw, err := os.ReadFile(filepath.Join(out, "decision.json"))
		if err != nil {
			t.Fatalf("decision.json: %v", err)
		}
		var d triage.Decision
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("decode decision.json: %v", err)
		}
		if got := strings.Join(d.Case.Identifiers, ","); got != "GO-known,CVE-unknown" {
			t.Fatalf("case identifiers = %v, want both requested ids in order", d.Case.Identifiers)
		}
		if d.Case.CVE != "GO-known" {
			t.Fatalf("case cve = %q, want the first requested id", d.Case.CVE)
		}
		if d.Advisory == nil || d.Advisory.ID != "GO-known" {
			t.Fatalf("advisory = %+v, want the resolved candidate", d.Advisory)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
	})
}
