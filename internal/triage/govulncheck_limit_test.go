package triage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseByteSize(t *testing.T) {
	for in, want := range map[string]int64{
		"4GiB": 4 << 30, "6G": 6 << 30, "512MiB": 512 << 20, "1.5g": 0,
		"1024": 1024, "8k": 8 << 10, "2GB": 2 << 30, "3b": 3,
	} {
		got, err := ParseByteSize(in)
		if in == "1.5g" {
			// A fractional count is not an integer count of units.
			if err == nil {
				t.Fatalf("ParseByteSize(%q) = %d, want an error", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Fatalf("ParseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "-4G", "4X", "G"} {
		if _, err := ParseByteSize(bad); err == nil {
			t.Fatalf("ParseByteSize(%q) accepted", bad)
		}
	}
}

func TestGovulncheckConcurrencyFollowsMemoryBudget(t *testing.T) {
	cases := []struct {
		memLimit int64
		max      int
		want     int
	}{
		{0, 0, 4}, {4 << 30, 0, 4}, {6 << 30, 0, 2}, {8 << 30, 0, 2},
		{32 << 30, 0, 1}, {6 << 30, 3, 3}, {6 << 30, -1, 0},
	}
	for _, tc := range cases {
		cfg := GovulncheckConfig{MemLimit: tc.memLimit, MaxConcurrent: tc.max}
		if got := GovulncheckConcurrency(cfg); got != tc.want {
			t.Fatalf("concurrency(mem=%d, max=%d) = %d, want %d", tc.memLimit, tc.max, got, tc.want)
		}
	}
	if GovulncheckMemLimit(GovulncheckConfig{}) != 4<<30 || GovulncheckMemLimit(GovulncheckConfig{MemLimit: 6 << 30}) != 6<<30 {
		t.Fatal("mem limit defaults or overrides are wrong")
	}
	if got := FormatByteSize(6 << 30); got != "6GiB" {
		t.Fatalf("FormatByteSize = %q", got)
	}
}

func TestGovulncheckSlotBound(t *testing.T) {
	var running int32
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/slots\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "main.go", "package slots\n\nfunc main() {}\n")
	// A fake that holds the process for a moment so overlapping runs would
	// show in its own log of in/out pairs.
	slow := filepath.Join(t.TempDir(), "govulncheck")
	script := "#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then printf 'Go: go1.26.1\\nScanner: v1.9.0\\nDB: https://vuln.go.dev\\n'; exit 0; fi\n" +
		"echo in >> '" + filepath.Join(repo, "count.log") + "'\nsleep 0.4\necho out >> '" + filepath.Join(repo, "count.log") + "'\n" +
		"cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n"
	if err := os.WriteFile(slow, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := GovulncheckConfig{Bin: slow, MemLimit: 6 << 30, Timeout: time.Minute}
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			atomic.AddInt32(&running, 1)
			env := Env{Repo: repo, CacheDir: filepath.Join(t.TempDir(), "cache"), Advisory: &Advisory{ID: "CVE-2025-3735"}}
			scan := RunGovulncheck(context.Background(), env, cfg, nil)
			if scan.Status != govulncheckStatusOK {
				t.Errorf("scan %d status = %s (%s)", i, scan.Status, scan.Reason)
			}
			atomic.AddInt32(&running, -1)
		}(i)
	}
	wg.Wait()
	// The process bound is read from the fake's own log of in/out pairs.
	raw, err := os.ReadFile(filepath.Join(repo, "count.log"))
	if err != nil {
		t.Fatalf("fake log: %v", err)
	}
	cur, maxSeen := 0, 0
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "in" {
			cur++
		} else {
			cur--
		}
		if cur > maxSeen {
			maxSeen = cur
		}
	}
	if maxSeen > 2 {
		t.Fatalf("%d govulncheck processes overlapped; the 6GiB limit allows 2", maxSeen)
	}
}

func TestGovulncheckEnvSetsMemoryLimit(t *testing.T) {
	env := govulncheckEnv([]string{"PATH=/x"}, "/repo", "/cache", 6<<30)
	joined := strings.Join(env, "\n")
	for _, want := range []string{"GOMEMLIMIT=6442450944", "GOGC=50", "GOMAXPROCS=4", "GOOS=linux\n", "CGO_ENABLED=0"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("env lacks %q:\n%s", want, joined)
		}
	}
}

func TestGovulncheckMemoryWatchdogKillsOversizedScan(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/big\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "main.go", "package big\n\nfunc main() {}\n")
	// The fake sleeps long enough for the sampler to see it; a 1 MiB cap is
	// below any Go runtime, so the watchdog must kill it and the scan must
	// report the memory budget, never a silent hang.
	slow := filepath.Join(t.TempDir(), "govulncheck")
	script := "#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then printf 'Go: go1.26.1\\nScanner: v1.9.0\\nDB: https://vuln.go.dev\\n'; exit 0; fi\nsleep 30\n"
	if err := os.WriteFile(slow, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := GovulncheckConfig{Bin: slow, MemLimit: 4 << 30, RSSCap: 1 << 20, Timeout: time.Minute}
	env := Env{Repo: repo, CacheDir: t.TempDir(), Advisory: &Advisory{ID: "CVE-2025-3735"}}
	started := time.Now()
	scan := RunGovulncheck(context.Background(), env, cfg, nil)
	if scan.Status != govulncheckStatusFailed || !strings.Contains(scan.Reason, "memory budget") {
		t.Fatalf("scan = %s (%s), want failed with the memory budget reason", scan.Status, scan.Reason)
	}
	if time.Since(started) > 15*time.Second {
		t.Fatalf("watchdog took %s", time.Since(started))
	}
}
