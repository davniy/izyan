package main

import (
	"flag"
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
