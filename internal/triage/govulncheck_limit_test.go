package triage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	// Each caller has its own build tags, so the keys differ and the test
	// measures slot contention rather than single-flight deduplication.
	cfg := GovulncheckConfig{Bin: slow, MemLimit: 6 << 30, Timeout: time.Minute}
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			atomic.AddInt32(&running, 1)
			cfg := cfg
			cfg.Tags = fmt.Sprintf("slot-%d", i)
			env := Env{Repo: repo, CacheDir: filepath.Join(t.TempDir(), "cache"), Advisory: &Advisory{ID: "CVE-2025-3735"}}
			scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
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
	scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
	if scan.Status != govulncheckStatusFailed || !strings.Contains(scan.Reason, "memory budget") {
		t.Fatalf("scan = %s (%s), want failed with the memory budget reason", scan.Status, scan.Reason)
	}
	if time.Since(started) > 15*time.Second {
		t.Fatalf("watchdog took %s", time.Since(started))
	}
}

func TestGovulncheckWatchdogSampleCanceledWithScan(t *testing.T) {
	psDir := t.TempDir()
	sampleStarted := filepath.Join(psDir, "sample.started")
	psPath := filepath.Join(psDir, "ps")
	psScript := "#!/bin/sh\n" +
		"printf 'sample\\n' > '" + sampleStarted + "'\n" +
		"sleep 5 &\n" +
		"wait\n"
	if err := os.WriteFile(psPath, []byte(psScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", psDir+":"+os.Getenv("PATH"))

	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	scanStarted := filepath.Join(t.TempDir(), "scan.started")
	bin, _ := writeGovulncheckFake(t, t.TempDir(),
		"printf 'started\\n' > '"+scanStarted+"'\nwhile :; do :; done\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan *GovulncheckScan, 1)
	go func() {
		done <- RunGovulncheck(ctx, Env{Repo: repo, CacheDir: t.TempDir()},
			GovulncheckConfig{Bin: bin, Timeout: time.Minute}, GovulncheckDeciding, nil)
	}()
	waitForGovulncheckMarker(t, scanStarted)
	waitForGovulncheckMarker(t, sampleStarted)
	begin := time.Now()
	cancel()
	var scan *GovulncheckScan
	select {
	case scan = <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("a slow watchdog sample kept the cancelled scan alive")
	}
	if elapsed := time.Since(begin); elapsed > 3*time.Second {
		t.Fatalf("cancelled scan waited %s for the watchdog sample", elapsed)
	}
	if scan.Status != govulncheckStatusTimeout || scan.Reason != govulncheckCancelledReason {
		t.Fatalf("cancelled scan = %s (%s)", scan.Status, scan.Reason)
	}
}

func TestGovulncheckWatchdogDoesNotClassifyGoneProcess(t *testing.T) {
	original := govulncheckProcessGroupRSS
	defer func() { govulncheckProcessGroupRSS = original }()
	sampled := make(chan struct{}, 1)
	govulncheckProcessGroupRSS = func(context.Context, int) (int64, bool) {
		select {
		case sampled <- struct{}{}:
		default:
		}
		return 1 << 40, true
	}
	done := make(chan struct{})
	results := make(chan error, 1)
	// A pgid that cannot exist: the kill fails with ESRCH, so the watchdog
	// must leave the classification to Wait and the context.
	go func() {
		_, err := watchGovulncheckMemory(context.Background(), 1<<30, 1<<20, done)
		results <- err
	}()
	select {
	case <-sampled:
	case <-time.After(3 * time.Second):
		t.Fatal("watchdog did not sample")
	}
	time.Sleep(100 * time.Millisecond)
	close(done)
	select {
	case err := <-results:
		if err != nil {
			t.Fatalf("gone process classified as %v, want no memory error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watchdog did not return after done")
	}
}

func TestGovulncheckCancellationKillsProcessGroup(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	// The child holds the inherited stdout and stderr pipes. Killing only the
	// shell would leave Wait blocked on those pipes until the child exits.
	script := "sleep 30 &\necho $! > '" + pidFile + "'\nwait\n"
	bin, _ := writeGovulncheckFake(t, t.TempDir(), script)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan *GovulncheckScan, 1)
	go func() {
		done <- RunGovulncheck(ctx, Env{Repo: repo, CacheDir: t.TempDir()},
			GovulncheckConfig{Bin: bin, Timeout: time.Minute}, GovulncheckDeciding, nil)
	}()
	waitForGovulncheckMarker(t, pidFile)

	begin := time.Now()
	cancel()
	var scan *GovulncheckScan
	select {
	case scan = <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("cancelled scan never returned; the process group kept Wait open")
	}
	if elapsed := time.Since(begin); elapsed > 3*time.Second {
		t.Fatalf("cancelled scan returned after %s", elapsed)
	}
	if scan.Status != govulncheckStatusTimeout || scan.Reason != govulncheckCancelledReason {
		t.Fatalf("cancelled scan = %s (%s)", scan.Status, scan.Reason)
	}

	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("parse child pid %q: %v", raw, err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("scanner child %d survived the group cancellation (%v)", pid, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
