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
