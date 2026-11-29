package triage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fakeGovulncheckVersionLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fake log: %v", err)
	}
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "ARGV: -version") {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestGovulncheckVersionProbeMemoized(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	cache := t.TempDir()
	db := "file://" + filepath.ToSlash(t.TempDir())
	bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
	cfg := GovulncheckConfig{Bin: bin, DB: db, Timeout: time.Minute}
	env := Env{Repo: repo, CacheDir: cache}

	first := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
	second := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
	if first.Status != govulncheckStatusOK || second.Status != govulncheckStatusOK {
		t.Fatalf("scans = %s / %s", first.Status, second.Status)
	}
	lines := fakeGovulncheckVersionLines(t, logPath)
	if len(lines) != 1 {
		t.Fatalf("two scans of one repository ran %d version probes: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "-db "+db) {
		t.Fatalf("version probe did not pass the configured database: %q", lines[0])
	}
}

func TestGovulncheckVersionProbeOutlivesCaller(t *testing.T) {
	repo := t.TempDir()
	bin := filepath.Join(t.TempDir(), "govulncheck")
	script := "#!/bin/sh\n" +
		"sleep 0.3\n" +
		"if [ \"$1\" = \"-version\" ]; then\n" +
		"  printf 'Go: go1.26.1\\nScanner: v1.9.0\\nDB: https://vuln.go.dev\\n'\n" +
		"  exit 0\n" +
		"fi\n" +
		"cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if tool, goVersion := readGovulncheckVersions(ctx, bin, repo, ""); tool != "" || goVersion != "" {
		t.Fatalf("cancelled first caller = %q / %q, want empty", tool, goVersion)
	}
	tool, goVersion := readGovulncheckVersions(context.Background(), bin, repo, "")
	if tool != "v1.9.0" || goVersion != "go1.26.1" {
		t.Fatalf("second caller versions = %q / %q, want the probe's real result", tool, goVersion)
	}
}

func TestGovulncheckVersionProbeTimeoutPublishesMiss(t *testing.T) {
	original := govulncheckVersionProbeTimeout
	govulncheckVersionProbeTimeout = 500 * time.Millisecond
	defer func() { govulncheckVersionProbeTimeout = original }()

	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	bin := filepath.Join(t.TempDir(), "govulncheck")
	logPath := filepath.Join(t.TempDir(), "fake.log")
	script := "#!/bin/sh\n" +
		"printf 'ARGV: %s\\n' \"$*\" >> '" + logPath + "'\n" +
		"case \"$*\" in\n" +
		"  *-version*) sleep 30 & wait ;;\n" +
		"esac\n" +
		"cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
	begin := time.Now()
	scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: t.TempDir()}, cfg, GovulncheckDeciding, nil)
	if elapsed := time.Since(begin); elapsed > 6*time.Second {
		t.Fatalf("a hung version probe blocked the scan for %s", elapsed)
	}
	if scan.Status != govulncheckStatusOK {
		t.Fatalf("scan after a hung version probe = %s (%s)", scan.Status, scan.Reason)
	}
	if got := fakeGovulncheckScanCount(t, logPath); got != 1 {
		t.Fatalf("scan after a hung version probe ran %d scans, want 1", got)
	}
}

func TestGovulncheckDBFreshnessSymlinkIndex(t *testing.T) {
	target := filepath.Join(t.TempDir(), "db.json")
	const modified = "2026-11-24T15:56:00Z"
	if err := os.WriteFile(target, []byte(`{"modified":"`+modified+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "index"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "index", "db.json")); err != nil {
		t.Fatal(err)
	}
	if got := govulncheckDBModified(context.Background(), "file://"+filepath.ToSlash(root)); got != modified {
		t.Fatalf("symlinked index modified = %q, want %q", got, modified)
	}
}

func TestGovulncheckDBFreshnessFIFOIndex(t *testing.T) {
	root := t.TempDir()
	indexDir := filepath.Join(root, "index")
	if err := os.MkdirAll(indexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(indexDir, "db.json"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	begin := time.Now()
	if got := govulncheckDBModified(context.Background(), "file://"+filepath.ToSlash(root)); got != "" {
		t.Fatalf("FIFO index modified = %q, want empty", got)
	}
	if elapsed := time.Since(begin); elapsed > 2*time.Second {
		t.Fatalf("FIFO index read blocked for %s", elapsed)
	}
}

func TestGovulncheckDBFreshnessUnreadableIndex(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "index", "db.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	db := "file://" + filepath.ToSlash(root)
	if got := govulncheckDBModified(context.Background(), db); got != "" {
		t.Fatalf("directory db.json modified = %q, want empty", got)
	}

	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	cache := t.TempDir()
	bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
	cfg := GovulncheckConfig{Bin: bin, DB: db, Timeout: time.Minute}
	scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
	if scan.Status != govulncheckStatusOK {
		t.Fatalf("scan with an unreadable index = %s (%s)", scan.Status, scan.Reason)
	}
	if got := fakeGovulncheckScanCount(t, logPath); got != 1 {
		t.Fatalf("unreadable index ran %d scans, want 1", got)
	}
	absRepo, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	if want := legacyGovulncheckCacheKey(absRepo, "", db, "go1.26.1", "v1.9.0"); scan.cacheKey != want {
		t.Fatalf("unreadable index key = %s, want legacy %s", scan.cacheKey, want)
	}
}

func TestGovulncheckDBFreshnessAcrossMemoLifetimes(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "index"), 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "index", "db.json")
	writeModified := func(modified string) {
		t.Helper()
		if err := os.WriteFile(dbPath, []byte(`{"modified":"`+modified+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const firstModified = "2026-11-20T01:02:03Z"
	const secondModified = "2026-11-25T04:05:06Z"
	writeModified(firstModified)
	db := "file://" + filepath.ToSlash(root)

	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	cache := t.TempDir()
	failBin, _ := writeGovulncheckFake(t, t.TempDir(),
		"printf 'govulncheck: loading packages: \\nload failed\\n' >&2\nexit 1\n")
	failCfg := GovulncheckConfig{Bin: failBin, DB: db, Timeout: time.Minute}
	first := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, failCfg, GovulncheckDeciding, nil)
	if first.Status != govulncheckStatusFailed {
		t.Fatalf("first lifetime scan = %s (%s)", first.Status, first.Reason)
	}
	firstKey := govulncheckTestKey(t, repo, failCfg, firstModified)
	_, firstFailedPath := govulncheckCachePaths(cache, firstKey)
	if _, err := os.Stat(firstFailedPath); err != nil {
		t.Fatalf("first lifetime did not cache the failure: %v", err)
	}

	// A new process has an empty memo and sees the changed database.
	govulncheckDBMemo.Lock()
	delete(govulncheckDBMemo.entries, govulncheckEffectiveDB(db))
	govulncheckDBMemo.Unlock()
	writeModified(secondModified)

	successBin, successLog := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
	successCfg := GovulncheckConfig{Bin: successBin, DB: db, Timeout: time.Minute}
	second := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, successCfg, GovulncheckDeciding, nil)
	if second.Status != govulncheckStatusOK {
		t.Fatalf("second lifetime scan = %s (%s)", second.Status, second.Reason)
	}
	secondKey := govulncheckTestKey(t, repo, successCfg, secondModified)
	if secondKey == firstKey {
		t.Fatal("a changed modified time did not change the key across memo lifetimes")
	}
	if got := fakeGovulncheckScanCount(t, successLog); got != 1 {
		t.Fatalf("changed modified time ran %d scans, want 1", got)
	}
	streamPath := govulncheckCachedStreamPath(t, cache, secondKey)
	if _, err := os.Stat(streamPath); err != nil {
		t.Fatalf("second lifetime stream missing: %v", err)
	}
	if _, err := os.Stat(firstFailedPath); err != nil {
		t.Fatalf("old failure sidecar disappeared: %v", err)
	}
}
