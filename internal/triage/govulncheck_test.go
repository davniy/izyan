package triage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestMain disables the ambient govulncheck binary: unit tests must never run
// the real tool or reach the vulnerability database. Tests that need a scan
// point GovulncheckConfig.Bin at a fake script.
func TestMain(m *testing.M) {
	govulncheckLookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	govulncheckHomeDir = func() (string, error) { return "", nil }
	// The default public database is never contacted by a fake scanner: its
	// freshness lookup is pre-seeded with a completed miss.
	entry := &govulncheckDBEntry{done: make(chan struct{})}
	close(entry.done)
	govulncheckDBMemo.Lock()
	govulncheckDBMemo.entries[govulncheckDefaultDB] = entry
	govulncheckDBMemo.Unlock()
	os.Exit(m.Run())
}

// govulncheckCanned is a small but complete stream: a package-level finding
// whose id is an alias of the advisory, a symbol-level finding with a
// first-party entry, and one unrelated finding.
const govulncheckCanned = `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","db":"https://vuln.go.dev","db_last_modified":"2026-11-24T15:56:00Z"}}
{"progress":{"message":"scanning ./..."}}
{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"github.com/acme/app","version":""},{"path":"github.com/quic-go/quic-go","version":"v0.48.0"},{"path":"google.golang.org/protobuf","version":"v1.30.0"}],"roots":["github.com/acme/app"]}}
{"osv":{"id":"GO-2024-2611","aliases":["CVE-2024-2611"]}}
{"finding":{"osv":"GO-2024-2611","fixed_version":"v1.33.0","trace":[{"module":"google.golang.org/protobuf","package":"google.golang.org/protobuf/encoding/protojson"}]}}
{"osv":{"id":"GO-2025-3735","aliases":["CVE-2025-3735"],"affected":[{"package":{"ecosystem":"Go","name":"github.com/quic-go/quic-go"},"ecosystem_specific":{"imports":[{"path":"github.com/quic-go/quic-go","symbols":["SetToken"]}]}}]}}
{"finding":{"osv":"GO-2025-3735","fixed_version":"v0.50.1","trace":[{"module":"github.com/quic-go/quic-go","package":"github.com/quic-go/quic-go/internal/ackhandler","function":"OnLossDetectionTimeout","receiver":"sentPacketHandler","position":{"filename":"internal/ackhandler/sent_packet_handler.go","offset":100,"line":412,"column":2}},{"module":"github.com/quic-go/quic-go","package":"github.com/quic-go/quic-go","function":"SetToken","position":{"filename":"internal/server/handler.go","offset":10,"line":56,"column":1}}]}}
{"osv":{"id":"GO-2025-9999","aliases":["CVE-2025-9999"]}}
{"finding":{"osv":"GO-2025-9999","trace":[{"module":"example.com/other"}]}}
`

// govulncheckPackageWideStream has an OSV record that names no symbols, so
// govulncheck counts every function of the module as vulnerable, yet the tool
// still reports a symbol-level call trace into the module.
const govulncheckPackageWideStream = `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","db":"https://vuln.go.dev","db_last_modified":"2026-11-24T15:56:00Z"}}
{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"example.com/vulnlib","version":"v1.0.0"}]}}
{"osv":{"id":"GO-2024-0001","aliases":["CVE-2024-0001"]}}
{"finding":{"osv":"GO-2024-0001","fixed_version":"v1.2.0","trace":[{"module":"example.com/vulnlib","package":"example.com/vulnlib","function":"Run","position":{"filename":"run.go","line":10}},{"module":"example.com/product","function":"ServeAgent","position":{"filename":"main.go","line":5}}]}}
`

// writeGovulncheckFake writes a script that records its argv and build
// environment, answers -version, and otherwise runs scanBody.
func writeGovulncheckFake(t *testing.T, dir, scanBody string) (bin, logPath string) {
	t.Helper()
	logPath = filepath.Join(dir, "govulncheck.log")
	bin = filepath.Join(dir, "govulncheck")
	script := "#!/bin/sh\n" +
		"LOG='" + logPath + "'\n" +
		"printf 'ARGV: %s\\nENV: GOOS=%s CGO_ENABLED=%s GOTOOLCHAIN=%s GOFLAGS=%s GOCACHE=%s\\n' \"$*\" \"$GOOS\" \"$CGO_ENABLED\" \"$GOTOOLCHAIN\" \"$GOFLAGS\" \"$GOCACHE\" >> \"$LOG\"\n" +
		"if [ \"$1\" = \"-version\" ]; then\n" +
		"  printf 'Go: go1.26.1\\nScanner: v1.9.0\\nDB: https://vuln.go.dev\\n'\n" +
		"  exit 0\n" +
		"fi\n" +
		scanBody
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, logPath
}

// writeFakeGovulncheck answers every scan with the same stream.
func writeFakeGovulncheck(t *testing.T, dir, stream string) (bin, logPath string) {
	t.Helper()
	return writeGovulncheckFake(t, dir, "cat <<'GOVULNCHECK_STREAM'\n"+stream+"GOVULNCHECK_STREAM\n")
}

func readFakeGovulncheckLog(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fake log: %v", err)
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

// fakeGovulncheckScanCount counts actual -json executions, not -version
// probes. A missing log means the binary was never invoked at all.
func fakeGovulncheckScanCount(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatalf("read fake log: %v", err)
	}
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "ARGV: -json") {
			count++
		}
	}
	return count
}

func TestParseGovulncheckStream(t *testing.T) {
	repo := t.TempDir()
	stream := govulncheckCanned + `{"finding":{"osv":"GO-2025-VENDOR","trace":[{"module":"example.com/dep","package":"example.com/dep","function":"Call","position":{"filename":"vendor/example.com/dep/dep.go","line":7}},{"module":"example.com/dep","package":"example.com/dep","function":"Main","position":{"filename":"vendor/example.com/dep/main.go","line":9}}]}}
{"finding":{"osv":"GO-2025-TEST","trace":[{"module":"example.com/dep","package":"example.com/dep","function":"Call","position":{"filename":"pkg/run.go","line":7}},{"module":"example.com/dep","package":"example.com/dep","function":"TestCall","position":{"filename":"pkg/run_test.go","line":9}}]}}
{"finding":{"osv":"GO-2025-ABS","trace":[{"module":"example.com/dep","function":"Call","position":{"filename":"/outside/snapshot/file.go","line":7}},{"module":"example.com/dep","function":"Main","position":{"filename":"/outside/snapshot/main.go","line":9}}]}}
`
	scan := parseGovulncheckStream([]byte(stream), repo)

	if scan.DB != "https://vuln.go.dev" || scan.DBModified != "2026-11-24T15:56:00Z" {
		t.Fatalf("database facts = %q %q", scan.DB, scan.DBModified)
	}
	if scan.ToolVersion != "v1.9.0" || scan.GoVersion != "go1.26.1" {
		t.Fatalf("tool versions = %q %q", scan.ToolVersion, scan.GoVersion)
	}
	if len(scan.Modules) != 3 || scan.Modules["github.com/quic-go/quic-go"] != "v0.48.0" {
		t.Fatalf("modules = %+v", scan.Modules)
	}
	if got := scan.OSV["GO-2024-2611"].Aliases; !reflect.DeepEqual(got, []string{"CVE-2024-2611"}) {
		t.Fatalf("aliases = %v", got)
	}
	if !govulncheckIDMatches(scan, "GO-2024-2611", "CVE-2024-2611") {
		t.Fatal("alias did not match the advisory id")
	}
	if !scan.OSV["GO-2024-2611"].PackageLevel || scan.OSV["GO-2025-3735"].PackageLevel {
		t.Fatalf("record scope = %+v / %+v", scan.OSV["GO-2024-2611"], scan.OSV["GO-2025-3735"])
	}
	if best, scanID := bestGovulncheckFinding(scan, "CVE-2024-2611"); best == nil || best.Level != govulncheckLevelPackage || scanID != "GO-2024-2611" {
		t.Fatalf("alias lookup = %+v from %q", best, scanID)
	}

	pkg := scan.Findings["GO-2024-2611"]
	if len(pkg) != 1 || pkg[0].Level != govulncheckLevelPackage || pkg[0].FixedVersion != "v1.33.0" {
		t.Fatalf("package finding = %+v", pkg)
	}
	if len(pkg[0].Trace) != 1 || pkg[0].Trace[0].Package != "google.golang.org/protobuf/encoding/protojson" {
		t.Fatalf("package finding did not stay a single frame: %+v", pkg[0].Trace)
	}
	if !reflect.DeepEqual(scan.Roots, []string{"github.com/acme/app"}) {
		t.Fatalf("roots = %v", scan.Roots)
	}
	if pkg[0].Entry != govulncheckEntryNone {
		t.Fatalf("package entry = %q, want none (no file)", pkg[0].Entry)
	}

	sym := scan.Findings["GO-2025-3735"]
	if len(sym) != 1 || sym[0].Level != govulncheckLevelSymbol {
		t.Fatalf("symbol finding = %+v", sym)
	}
	if sym[0].Entry != govulncheckEntryFirstParty {
		t.Fatalf("symbol entry = %q, want first_party", sym[0].Entry)
	}
	if len(sym[0].Trace) != 2 || sym[0].Trace[0].Function != "OnLossDetectionTimeout" ||
		sym[0].Trace[0].Receiver != "sentPacketHandler" || sym[0].Trace[0].Line != 412 {
		t.Fatalf("symbol trace = %+v", sym[0].Trace)
	}

	if got := scan.Findings["GO-2025-9999"]; len(got) != 1 || got[0].Level != govulncheckLevelModule {
		t.Fatalf("module finding = %+v", got)
	}
	if got := scan.Findings["GO-2025-VENDOR"]; len(got) != 1 || got[0].Entry != govulncheckEntryVendor {
		t.Fatalf("vendor entry = %+v", got)
	}
	if got := scan.Findings["GO-2025-TEST"]; len(got) != 1 || got[0].Entry != govulncheckEntryTest {
		t.Fatalf("test entry = %+v", got)
	}
	if got := scan.Findings["GO-2025-ABS"]; len(got) != 1 || got[0].Entry != govulncheckEntryNone {
		t.Fatalf("outside-snapshot entry = %+v", got)
	}
}

func TestParseGovulncheckStreamMalformed(t *testing.T) {
	stream := `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1"}}` + "\n" +
		`{"osv":{"id":"GO-2025-0001"},"finding":`
	scan := parseGovulncheckStream([]byte(stream), t.TempDir())
	if !scan.malformed || scan.Status != govulncheckStatusFailed || scan.Reason != "malformed govulncheck output" {
		t.Fatalf("truncated stream = malformed=%t status=%s reason=%q", scan.malformed, scan.Status, scan.Reason)
	}
}

func TestRunGovulncheckMalformedStream(t *testing.T) {
	const truncated = `{"finding":`
	newRepo := func(t *testing.T) string {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		return repo
	}

	t.Run("fresh scan", func(t *testing.T) {
		repo := newRepo(t)
		cache := t.TempDir()
		bin, _ := writeGovulncheckFake(t, t.TempDir(),
			"cat <<'GOVULNCHECK_STREAM'\n"+govulncheckCanned+truncated+"\nGOVULNCHECK_STREAM\n")
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusFailed || scan.Reason != "malformed govulncheck output" {
			t.Fatalf("truncated fresh scan = %s (%s)", scan.Status, scan.Reason)
		}
		key := govulncheckTestKey(t, repo, cfg, "")
		entryPath, failedPath := govulncheckCachePaths(cache, key)
		for _, path := range []string{entryPath, failedPath} {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("truncated stream was published at %s: %v", path, err)
			}
		}
		if files, err := filepath.Glob(filepath.Join(cache, "govulncheck", "*")); err != nil || len(files) != 0 {
			t.Fatalf("truncated fresh scan wrote cache files: %v %v", files, err)
		}
	})

	t.Run("cached stream", func(t *testing.T) {
		repo := newRepo(t)
		cache := t.TempDir()
		bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		key := govulncheckTestKey(t, repo, cfg, "")
		entryPath, _ := govulncheckCachePaths(cache, key)
		writeGovulncheckTestEntry(t, cache, key, []byte(govulncheckCanned+truncated), "./...", nil)
		scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusFailed || scan.Reason != "malformed govulncheck output" {
			t.Fatalf("truncated cached scan = %s (%s)", scan.Status, scan.Reason)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 0 {
			t.Fatalf("a truncated cached stream ran %d scans", got)
		}
		if _, err := os.Stat(entryPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a truncated cache entry survived: %v", err)
		}

		// The next scheduled call must not keep replaying the same bytes.
		goodBin, goodLog := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
		goodCfg := cfg
		goodCfg.Bin = goodBin
		again := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, goodCfg, GovulncheckDeciding, nil)
		if again.Status != govulncheckStatusOK {
			t.Fatalf("scan after a truncated entry = %s (%s)", again.Status, again.Reason)
		}
		if got := fakeGovulncheckScanCount(t, goodLog); got != 1 {
			t.Fatalf("scan after a truncated entry ran %d scans, want 1", got)
		}
	})
}

func TestGovulncheckCacheCoverageBinding(t *testing.T) {
	const partialScript = "case \" $* \" in\n" +
		"  *\" ./... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nThere are errors with the provided package patterns\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./build/... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nbuild tools do not compile\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *) cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n;;\n" +
		"esac\n" +
		"exit 0\n"
	seedPartial := func(t *testing.T) (string, string, *GovulncheckScan, GovulncheckConfig) {
		t.Helper()
		repo := govulncheckRootsRepo(t)
		cache := t.TempDir()
		bin, _ := writeGovulncheckFake(t, t.TempDir(), partialScript)
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		scan := RunGovulncheck(context.Background(),
			Env{Repo: repo, CacheDir: cache, Advisory: &Advisory{ID: "CVE-2024-2611"}}, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusOK || len(scan.FailedRoots) == 0 {
			t.Fatalf("partial seed = %s roots=%v (%s)", scan.Status, scan.FailedRoots, scan.Reason)
		}
		return repo, cache, scan, cfg
	}
	replayErr := func(t *testing.T, repo, cache string, scan *GovulncheckScan) error {
		t.Helper()
		text, err := executeGovulncheck(Env{
			Repo: repo, CacheDir: cache, Advisory: &Advisory{ID: "CVE-2024-2611"},
			GovulncheckScan: scan,
		})
		if err == nil {
			t.Fatalf("invalid measurement replayed as text: %q", text)
		}
		return err
	}

	t.Run("missing entry", func(t *testing.T) {
		repo, cache, scan, cfg := seedPartial(t)
		entryPath, _ := govulncheckCachePaths(cache, scan.cacheKey)
		if err := os.Remove(entryPath); err != nil {
			t.Fatal(err)
		}
		if err := replayErr(t, repo, cache, scan); !errors.Is(err, errGovulncheckCacheMiss) {
			t.Fatalf("replay of a missing entry error = %v", err)
		}
		adv := &Advisory{ID: "CVE-2024-2611"}
		result := RenderGovulncheck(adv, scan)
		obs := Observation{ID: "gov-1", Kind: KindGovulncheck, Result: result, Hash: obsHashText(result)}
		claims := VerifyClaims(context.Background(),
			Env{Repo: repo, CacheDir: cache, Advisory: adv, GovulncheckScan: scan},
			[]Claim{{ID: "c1", Role: RoleDecisive, Check: CheckGovulncheckUnreachable,
				Subject: adv.ID, Observations: []string{"gov-1"}}},
			map[string]Observation{"gov-1": obs})
		if len(claims) != 1 || claims[0].Status != StatusUnverified {
			t.Fatalf("unreachable with a missing cache entry = %+v", claims)
		}

		goodBin, goodLog := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
		cfg.Bin = goodBin
		again := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		if again.Status != govulncheckStatusOK {
			t.Fatalf("scheduled scan after a missing entry = %s (%s)", again.Status, again.Reason)
		}
		if got := fakeGovulncheckScanCount(t, goodLog); got != 1 {
			t.Fatalf("scheduled scan after a missing entry ran %d scans, want 1", got)
		}
	})

	t.Run("digest points at another stream", func(t *testing.T) {
		repo, cache, scan, cfg := seedPartial(t)
		streamPath := govulncheckCachedStreamPath(t, cache, scan.cacheKey)
		if err := os.WriteFile(streamPath, []byte(govulncheckPackageWideStream), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := replayErr(t, repo, cache, scan); !errors.Is(err, errGovulncheckCacheEntryInvalid) {
			t.Fatalf("replay with a mismatched stream error = %v", err)
		}
		goodBin, goodLog := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
		cfg.Bin = goodBin
		again := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		if again.Status != govulncheckStatusOK {
			t.Fatalf("scheduled scan after a mismatched stream = %s (%s)", again.Status, again.Reason)
		}
		if got := fakeGovulncheckScanCount(t, goodLog); got != 1 {
			t.Fatalf("scheduled scan after a mismatched stream ran %d scans, want 1", got)
		}
	})

	t.Run("old two-file layout", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		cache := t.TempDir()
		cfg := GovulncheckConfig{Bin: filepath.Join(t.TempDir(), "unused"), Timeout: time.Minute}
		key := govulncheckTestKey(t, repo, cfg, "")
		legacyStream, legacyMeta := govulncheckLegacyCachePaths(cache, key)
		if err := os.MkdirAll(filepath.Dir(legacyStream), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyStream, []byte(govulncheckCanned), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyMeta, []byte(`{"patterns":"./..."}`), 0o644); err != nil {
			t.Fatal(err)
		}
		goodBin, goodLog := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
		cfg.Bin = goodBin
		scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusOK {
			t.Fatalf("scan with a legacy cache = %s (%s)", scan.Status, scan.Reason)
		}
		if got := fakeGovulncheckScanCount(t, goodLog); got != 1 {
			t.Fatalf("legacy cache ran %d scans, want 1", got)
		}
		for _, path := range []string{legacyStream, legacyMeta} {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("legacy cache survived at %s: %v", path, err)
			}
		}
	})

	t.Run("invalid entry and failure record", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		cache := t.TempDir()
		goodBin, goodLog := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
		cfg := GovulncheckConfig{Bin: goodBin, Timeout: time.Minute}
		key := govulncheckTestKey(t, repo, cfg, "")
		entryPath, failedPath := govulncheckCachePaths(cache, key)
		plantInvalid := func() {
			t.Helper()
			if err := os.MkdirAll(filepath.Dir(entryPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(entryPath, []byte(`{"patterns":"./..."}`), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		plantInvalid()
		if err := writeGovulncheckFailure(failedPath, &GovulncheckScan{
			Status: govulncheckStatusFailed,
			Reason: "load failed",
		}, time.Now()); err != nil {
			t.Fatal(err)
		}
		var logs []string
		logf := func(format string, args ...any) {
			logs = append(logs, fmt.Sprintf(format, args...))
		}
		scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, logf)
		if scan.Status != govulncheckStatusFailed || scan.Reason != "cached: load failed" {
			t.Fatalf("invalid entry with a failure record = %s (%s)", scan.Status, scan.Reason)
		}
		if got := fakeGovulncheckScanCount(t, goodLog); got != 0 {
			t.Fatalf("a cached failure ran %d scans", got)
		}
		joined := strings.Join(logs, "\n")
		if !strings.Contains(joined, "a cached failure suppresses the scan") || !strings.Contains(joined, "cached: load failed") {
			t.Fatalf("suppression was not logged with its reason:\n%s", joined)
		}
		if strings.Contains(joined, "measuring again") {
			t.Fatalf("the scheduler logged a replacement before checking the failure record:\n%s", joined)
		}

		if err := os.Remove(failedPath); err != nil {
			t.Fatal(err)
		}
		plantInvalid()
		logs = nil
		scan = RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, logf)
		if scan.Status != govulncheckStatusOK {
			t.Fatalf("invalid entry without a failure record = %s (%s)", scan.Status, scan.Reason)
		}
		if got := fakeGovulncheckScanCount(t, goodLog); got != 1 {
			t.Fatalf("invalid entry without a failure record ran %d scans, want 1", got)
		}
		if joined := strings.Join(logs, "\n"); !strings.Contains(joined, "measuring again") {
			t.Fatalf("replacement scan was not logged:\n%s", joined)
		}
	})

	t.Run("old failure record", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		cache := t.TempDir()
		goodBin, goodLog := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
		cfg := GovulncheckConfig{Bin: goodBin, Timeout: time.Minute}
		key := govulncheckTestKey(t, repo, cfg, "")
		_, failedPath := govulncheckCachePaths(cache, key)
		if err := os.MkdirAll(filepath.Dir(failedPath), 0o755); err != nil {
			t.Fatal(err)
		}
		old := `{"status":"failed","reason":"old layout","written_at":"2026-11-29T12:00:00Z"}`
		if err := os.WriteFile(failedPath, []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
		scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusOK {
			t.Fatalf("scan with an old failure record = %s (%s)", scan.Status, scan.Reason)
		}
		if got := fakeGovulncheckScanCount(t, goodLog); got != 1 {
			t.Fatalf("old failure record ran %d scans, want 1", got)
		}
		if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("old failure record survived: %v", err)
		}
	})
}

func TestGovulncheckCacheIdenticalStreamsKeepOwnCoverage(t *testing.T) {
	repo := govulncheckRootsRepo(t)
	cache := t.TempDir()
	partial := "case \" $* \" in\n" +
		"  *\" ./... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nfull failed\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./build/... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nbuild tools do not compile\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *) cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n;;\n" +
		"esac\n" +
		"exit 0\n"
	matchedNothing := "case \" $* \" in\n" +
		"  *\" ./... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nfull failed\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./build/... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nno packages matched the provided patterns\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *) cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n;;\n" +
		"esac\n" +
		"exit 0\n"
	failBin, _ := writeGovulncheckFake(t, t.TempDir(), partial)
	noRootBin, _ := writeGovulncheckFake(t, t.TempDir(), matchedNothing)
	first := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache},
		GovulncheckConfig{Bin: failBin, Tags: "coverage-a", Timeout: time.Minute}, GovulncheckDeciding, nil)
	second := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache},
		GovulncheckConfig{Bin: noRootBin, Tags: "coverage-b", Timeout: time.Minute}, GovulncheckDeciding, nil)
	if first.Status != govulncheckStatusOK || second.Status != govulncheckStatusOK {
		t.Fatalf("coverage seeds = %s / %s", first.Status, second.Status)
	}
	if !reflect.DeepEqual(first.FailedRoots, []string{"./build/..."}) || len(second.FailedRoots) != 0 {
		t.Fatalf("coverage = %v / %v", first.FailedRoots, second.FailedRoots)
	}
	firstStream := govulncheckCachedStreamPath(t, cache, first.cacheKey)
	secondStream := govulncheckCachedStreamPath(t, cache, second.cacheKey)
	firstBytes, err := os.ReadFile(firstStream)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := os.ReadFile(secondStream)
	if err != nil {
		t.Fatal(err)
	}
	if firstStream != secondStream || string(firstBytes) != string(secondBytes) {
		t.Fatalf("identical raw streams were not shared: %s / %s", firstStream, secondStream)
	}
	firstEntry := readGovulncheckTestEntry(t, cache, first.cacheKey)
	secondEntry := readGovulncheckTestEntry(t, cache, second.cacheKey)
	if firstEntry.StreamSHA256 != secondEntry.StreamSHA256 ||
		!reflect.DeepEqual(firstEntry.FailedRoots, []string{"./build/..."}) ||
		len(secondEntry.FailedRoots) != 0 {
		t.Fatalf("entry coverage = %+v / %+v", firstEntry, secondEntry)
	}

	// A planted entry that names different stream bytes is invalid.
	var entry govulncheckCacheEntry
	entryPath, _ := govulncheckCachePaths(cache, second.cacheKey)
	raw, err := os.ReadFile(entryPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatal(err)
	}
	other := []byte("not the stream the digest names")
	sum := sha256.Sum256(other)
	entry.StreamSHA256 = hex.EncodeToString(sum[:])
	raw, err = json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entryPath, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(govulncheckStreamPath(cache, entry.StreamSHA256), []byte("different bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readGovulncheckStreamCache(cache, second.cacheKey, repo, "v1.9.0", "go1.26.1"); !errors.Is(err, errGovulncheckCacheEntryInvalid) {
		t.Fatalf("planted entry error = %v, want invalid", err)
	}
}

func TestParseGovulncheckPrettyStream(t *testing.T) {
	// govulncheck v1.9.0 pretty-prints each object; the decoder must consume
	// concatenated values, not only one object per line.
	var pretty strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(govulncheckCanned), "\n") {
		var value map[string]any
		if err := json.Unmarshal([]byte(line), &value); err != nil {
			t.Fatalf("canned line: %v", err)
		}
		block, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		pretty.Write(block)
		pretty.WriteByte('\n')
	}
	scan := parseGovulncheckStream([]byte(pretty.String()), t.TempDir())
	if len(scan.Modules) != 3 || scan.DB != "https://vuln.go.dev" || scan.ToolVersion != "v1.9.0" {
		t.Fatalf("pretty stream parsed as %+v", scan)
	}
	if len(scan.Findings["GO-2025-3735"]) != 1 || scan.Findings["GO-2025-3735"][0].Level != govulncheckLevelSymbol {
		t.Fatalf("pretty stream findings = %+v", scan.Findings)
	}
}

func TestParseGovulncheckStreamKeepsThreeTraces(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"osv":{"id":"GO-2025-0001"}}` + "\n")
	for i := range 5 {
		fmt.Fprintf(&b, `{"finding":{"osv":"GO-2025-0001","trace":[{"module":"example.com/dep","function":"F%d","position":{"filename":"pkg/f%d.go","line":%d}},{"module":"example.com/dep","function":"Main","position":{"filename":"cmd/main.go","line":3}}]}}`+"\n", i, i, i+1)
	}
	scan := parseGovulncheckStream([]byte(b.String()), t.TempDir())
	findings := scan.Findings["GO-2025-0001"]
	if len(findings) != govulncheckMaxTraces {
		t.Fatalf("findings = %d, want %d", len(findings), govulncheckMaxTraces)
	}
	for _, f := range findings {
		if f.Level != govulncheckLevelSymbol {
			t.Fatalf("finding lost its symbol level: %+v", f)
		}
	}
}

// The real wire format is a single frame for module- and package-level
// findings; the level comes from the frame fields, never from the frame count.
func TestGovulncheckFindingLevelSingleFrame(t *testing.T) {
	stream := `{"osv":{"id":"GO-2020-0017","aliases":["CVE-2020-0017"]}}
{"finding":{"osv":"GO-2020-0017","fixed_version":null,"trace":[{"module":"github.com/dgrijalva/jwt-go","package":null,"function":null,"receiver":null,"position":null}]}}
{"osv":{"id":"GO-2020-0018"}}
{"finding":{"osv":"GO-2020-0018","trace":[{"module":"github.com/dgrijalva/jwt-go","package":"github.com/dgrijalva/jwt-go","function":null}]}}
`
	scan := parseGovulncheckStream([]byte(stream), t.TempDir())
	module := scan.Findings["GO-2020-0017"]
	if len(module) != 1 || module[0].Level != govulncheckLevelModule {
		t.Fatalf("single-frame module finding = %+v", module)
	}
	if len(module[0].Trace) != 1 || module[0].Entry != govulncheckEntryNone {
		t.Fatalf("module trace = %+v entry=%q", module[0].Trace, module[0].Entry)
	}
	pkg := scan.Findings["GO-2020-0018"]
	if len(pkg) != 1 || pkg[0].Level != govulncheckLevelPackage {
		t.Fatalf("single-frame package finding = %+v", pkg)
	}
	if len(pkg[0].Trace) != 1 || pkg[0].Entry != govulncheckEntryNone {
		t.Fatalf("package trace = %+v entry=%q", pkg[0].Trace, pkg[0].Entry)
	}

	if got := govulncheckFindingLevel([]GovulncheckFrame{{Module: "example.com/dep"}}); got != govulncheckLevelModule {
		t.Fatalf("module frame level = %q", got)
	}
	if got := govulncheckFindingLevel([]GovulncheckFrame{{Module: "example.com/dep", Package: "example.com/dep/pkg"}}); got != govulncheckLevelPackage {
		t.Fatalf("package frame level = %q", got)
	}
	if got := govulncheckFindingLevel([]GovulncheckFrame{{Module: "example.com/dep", Package: "example.com/dep/pkg", Function: "Run"}}); got != govulncheckLevelSymbol {
		t.Fatalf("symbol frame level = %q", got)
	}
}

func TestAdvisoryOSVIDsFiltersMalformed(t *testing.T) {
	adv := &Advisory{
		ID: "CVE-2024-0001",
		Aliases: []string{
			"GO-2024-1234",
			"GO-596515",
			"GHSA-abcd-efgh-ijkl",
			"GHSA-1234-5678",
			"CVE-24-1",
			"not-an-id",
		},
		Related: []string{
			"GO-2025-99999",
			"GHSA-2345-6789-abcd",
			"GO-2024",
			"",
			" GO-2023-00001 ",
		},
	}
	want := []string{
		"CVE-2024-0001",
		"GHSA-2345-6789-abcd",
		"GHSA-abcd-efgh-ijkl",
		"GO-2023-00001",
		"GO-2024-1234",
		"GO-2025-99999",
	}
	if got := AdvisoryOSVIDs(adv); !reflect.DeepEqual(got, want) {
		t.Fatalf("advisory ids = %v, want %v", got, want)
	}
	if !wellFormedAdvisoryID("GHSA-ABCD-EFGH-IJKL") || wellFormedAdvisoryID("GO-596515") {
		t.Fatal("well-formed id filter is wrong")
	}

	garbage := &Advisory{ID: "CVE-2024-0001", Related: []string{"GO-596515"}}
	scan := &GovulncheckScan{
		Status:   govulncheckStatusOK,
		Modules:  map[string]string{},
		OSV:      map[string]GovulncheckOSV{},
		Findings: map[string][]GovulncheckFinding{},
	}
	text := RenderGovulncheck(garbage, scan)
	if !strings.Contains(text, "CVE-2024-0001: level=none\n") {
		t.Fatalf("valid id lost from the render:\n%s", text)
	}
	if strings.Contains(text, "GO-596515") {
		t.Fatalf("malformed related id was rendered:\n%s", text)
	}
}

func TestRenderGovulncheckCanonical(t *testing.T) {
	scan := parseGovulncheckStream([]byte(govulncheckCanned), t.TempDir())
	scan.Patterns = "./..."
	scan.Status = govulncheckStatusOK
	adv := &Advisory{
		ID:      "CVE-2024-2611",
		Related: []string{"GO-2025-3735"},
	}

	want := "govulncheck status=ok db=https://vuln.go.dev db_modified=2026-11-24T15:56:00Z tool=v1.9.0 go=go1.26.1 patterns=./... modules=3\n" +
		"CVE-2024-2611: level=package module=google.golang.org/protobuf fixed=v1.33.0 package=google.golang.org/protobuf/encoding/protojson\n" +
		"GO-2025-3735: level=symbol module=github.com/quic-go/quic-go fixed=v0.50.1\n" +
		"  trace: sentPacketHandler.OnLossDetectionTimeout@internal/ackhandler/sent_packet_handler.go:412 <- SetToken@internal/server/handler.go:56 entry=first_party\n" +
		"other findings: 1\n"
	if got := RenderGovulncheck(adv, scan); got != want {
		t.Fatalf("canonical text:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}

	ids := AdvisoryOSVIDs(&Advisory{ID: "CVE-2024-0001", Aliases: []string{"GHSA-abcd-efgh-ijkl", "CVE-2024-0001"}, Related: []string{"GO-2024-0002"}})
	if !reflect.DeepEqual(ids, []string{"CVE-2024-0001", "GHSA-abcd-efgh-ijkl", "GO-2024-0002"}) {
		t.Fatalf("advisory ids = %v", ids)
	}

	failed := RenderGovulncheck(adv, &GovulncheckScan{Status: govulncheckStatusUnavailable, Reason: "govulncheck binary not found"})
	if failed != "govulncheck status=unavailable reason=govulncheck binary not found" {
		t.Fatalf("failed render = %q", failed)
	}
	none := RenderGovulncheck(&Advisory{ID: "GO-2020-0017"}, &GovulncheckScan{
		Status:   govulncheckStatusOK,
		Modules:  map[string]string{"example.com/dep": "v1.0.0"},
		OSV:      map[string]GovulncheckOSV{},
		Findings: map[string][]GovulncheckFinding{},
	})
	if !strings.Contains(none, "GO-2020-0017: level=none\n") {
		t.Fatalf("missing level=none line: %s", none)
	}
}

func TestGovulncheckPackageLevelRecord(t *testing.T) {
	const reason = "package-level record: govulncheck counts every function of the module as vulnerable; the trace does not show that the vulnerable function is reached"
	const note = "  note: the record names no symbols; govulncheck counts every function of the module as vulnerable, so no trace can show that the vulnerable function is reached"

	t.Run("record scope", func(t *testing.T) {
		stream := `{"osv":{"id":"GO-2025-0001","aliases":["CVE-2025-0001"]}}
{"osv":{"id":"GO-2025-0002","affected":[{"ecosystem_specific":{}}]}}
{"osv":{"id":"GO-2025-0003","affected":[{"ecosystem_specific":{"imports":[{"path":"example.com/dep","symbols":[]}]}}]}}
{"osv":{"id":"GO-2025-0004","affected":[{"ecosystem_specific":{"imports":[{"path":"example.com/one","symbols":[]},{"path":"example.com/two","symbols":["Named"]}]}}]}}
{"osv":{"id":"GO-2025-0005","affected":[{"ecosystem_specific":{"imports":[{"path":"example.com/one","symbols":[]}]}},{"ecosystem_specific":{"imports":[{"path":"example.com/two","symbols":["Named"]}]}}]}}
{"osv":{"id":"GO-2025-0006","affected":[{"ecosystem_specific":{"imports":[{"path":"example.com/dep","symbols":["  "]}]}}]}}
`
		scan := parseGovulncheckStream([]byte(stream), t.TempDir())
		for _, id := range []string{"GO-2025-0001", "GO-2025-0002", "GO-2025-0003", "GO-2025-0006"} {
			if !scan.OSV[id].PackageLevel {
				t.Fatalf("%s is not package-wide: %+v", id, scan.OSV[id])
			}
		}
		for _, id := range []string{"GO-2025-0004", "GO-2025-0005"} {
			if scan.OSV[id].PackageLevel {
				t.Fatalf("%s lists a named symbol but is package-wide: %+v", id, scan.OSV[id])
			}
		}
		if !govulncheckPackageLevel(scan, "CVE-2025-0001") {
			t.Fatal("alias lookup lost the package-wide record")
		}
		if govulncheckPackageLevel(scan, "CVE-2025-0004") {
			t.Fatal("a named symbol in a later import was treated as package-wide")
		}
	})

	t.Run("package-wide symbol finding", func(t *testing.T) {
		scan := parseGovulncheckStream([]byte(govulncheckPackageWideStream), t.TempDir())
		scan.Status = govulncheckStatusOK
		adv := &Advisory{ID: "CVE-2024-0001"}
		want := "govulncheck status=ok db=https://vuln.go.dev db_modified=2026-11-24T15:56:00Z tool=v1.9.0 go=go1.26.1 patterns= modules=1\n" +
			"CVE-2024-0001: level=symbol module=example.com/vulnlib fixed=v1.2.0 record=package-level\n" +
			note + "\n" +
			"other findings: 0\n"
		if got := RenderGovulncheck(adv, scan); got != want {
			t.Fatalf("package-wide render:\n--- got ---\n%s\n--- want ---\n%s", got, want)
		}
		env := Env{Advisory: adv, GovulncheckScan: scan}
		if status, why := CheckClaim(context.Background(), env, &Claim{Check: CheckGovulncheckReachable, Subject: "CVE-2024-0001"}); status != StatusUnverified || why != reason {
			t.Fatalf("reachable on a package-wide record = %s (%s)", status, why)
		}
		if status, why := CheckClaim(context.Background(), env, &Claim{Check: CheckGovulncheckUnreachable, Subject: "CVE-2024-0001"}); status != StatusRefuted {
			t.Fatalf("unreachable on a package-wide symbol finding = %s (%s), want refuted: the call exists", status, why)
		}
	})

	t.Run("cached reparse", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		cache := t.TempDir()
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckPackageWideStream)
		env := Env{Repo: repo, CacheDir: cache, Advisory: &Advisory{ID: "CVE-2024-0001"}}
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		first := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		cached := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		if first.Status != govulncheckStatusOK || cached.Status != govulncheckStatusOK {
			t.Fatalf("scan statuses = %q / %q", first.Status, cached.Status)
		}
		if !first.OSV["GO-2024-0001"].PackageLevel || !cached.OSV["GO-2024-0001"].PackageLevel {
			t.Fatalf("cached reparse lost the record scope: %+v / %+v", first.OSV["GO-2024-0001"], cached.OSV["GO-2024-0001"])
		}
		firstText := RenderGovulncheck(env.Advisory, first)
		if got := RenderGovulncheck(env.Advisory, cached); got != firstText {
			t.Fatalf("cached render differs:\n--- first ---\n%s\n--- cached ---\n%s", firstText, got)
		}
		if !strings.Contains(firstText, "record=package-level") || strings.Contains(firstText, "trace:") {
			t.Fatalf("package-wide record rendered a trace:\n%s", firstText)
		}
	})

	t.Run("module and package levels still prove unreachable", func(t *testing.T) {
		stream := `{"osv":{"id":"GO-2025-0007"}}
{"finding":{"osv":"GO-2025-0007","trace":[{"module":"example.com/dep","package":"example.com/dep"}]}}
{"osv":{"id":"GO-2025-0008"}}
{"finding":{"osv":"GO-2025-0008","trace":[{"module":"example.com/dep"}]}}
`
		scan := parseGovulncheckStream([]byte(stream), t.TempDir())
		scan.Status = govulncheckStatusOK
		cases := []struct {
			id     string
			line   string
			reason string
		}{
			{"GO-2025-0007", "GO-2025-0007: level=package module=example.com/dep package=example.com/dep\n", "level=package"},
			{"GO-2025-0008", "GO-2025-0008: level=module module=example.com/dep\n", "level=module"},
		}
		for _, tc := range cases {
			if !scan.OSV[tc.id].PackageLevel {
				t.Fatalf("%s has no OSV symbols and must be package-wide", tc.id)
			}
			text := RenderGovulncheck(&Advisory{ID: tc.id}, scan)
			if !strings.Contains(text, tc.line) || strings.Contains(text, "record=package-level") || strings.Contains(text, note) {
				t.Fatalf("%s changed its render:\n%s", tc.id, text)
			}
			env := Env{Advisory: &Advisory{ID: tc.id}, GovulncheckScan: scan}
			if status, why := CheckClaim(context.Background(), env, &Claim{Check: CheckGovulncheckUnreachable, Subject: tc.id}); status != StatusVerified || !strings.Contains(why, tc.reason) {
				t.Fatalf("unreachable for %s = %s (%s)", tc.id, status, why)
			}
		}
	})

	t.Run("mixed alias", func(t *testing.T) {
		stream := `{"osv":{"id":"GO-2025-0100","aliases":["CVE-2025-0100"]}}
{"finding":{"osv":"GO-2025-0100","trace":[{"module":"example.com/dep","package":"example.com/dep","function":"WideCall","position":{"filename":"pkg/wide.go","line":4}},{"module":"example.com/app","function":"Main","position":{"filename":"main.go","line":3}}]}}
{"osv":{"id":"GO-2025-0101","aliases":["CVE-2025-0100"],"affected":[{"ecosystem_specific":{"imports":[{"path":"example.com/dep","symbols":["Named"]}]}}]}}
{"finding":{"osv":"GO-2025-0101","trace":[{"module":"example.com/dep","package":"example.com/dep","function":"NamedCall","position":{"filename":"pkg/named.go","line":4}},{"module":"example.com/app","function":"Main","position":{"filename":"main.go","line":3}}]}}
`
		scan := parseGovulncheckStream([]byte(stream), t.TempDir())
		scan.Status = govulncheckStatusOK
		if govulncheckPackageLevel(scan, "CVE-2025-0100") {
			t.Fatal("a mixed alias is not all package-wide")
		}
		if got := govulncheckAdvisoryFindings(scan, "CVE-2025-0100", false); len(got) != 1 || got[0].Trace[0].Function != "NamedCall" {
			t.Fatalf("informative findings = %+v", got)
		}
		if got := govulncheckAdvisoryFindings(scan, "CVE-2025-0100", true); len(got) != 2 {
			t.Fatalf("all findings = %+v", got)
		}
		adv := &Advisory{ID: "CVE-2025-0100"}
		text := RenderGovulncheck(adv, scan)
		if !strings.Contains(text, "CVE-2025-0100: level=symbol module=example.com/dep\n") ||
			!strings.Contains(text, "  trace: NamedCall@pkg/named.go:4 <- Main@main.go:3 entry=first_party\n") {
			t.Fatalf("informative record was not preferred:\n%s", text)
		}
		if strings.Contains(text, "WideCall") || strings.Contains(text, "record=package-level") || strings.Contains(text, note) {
			t.Fatalf("package-wide trace leaked into the informative render:\n%s", text)
		}
		env := Env{Advisory: adv, GovulncheckScan: scan}
		status, why := CheckClaim(context.Background(), env, &Claim{Check: CheckGovulncheckReachable, Subject: "CVE-2025-0100"})
		if status != StatusVerified || !strings.Contains(why, "NamedCall") || strings.Contains(why, "WideCall") {
			t.Fatalf("reachable on a mixed alias = %s (%s)", status, why)
		}
	})
}

func TestRunGovulncheckCacheHitNoSecondRun(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	cache := t.TempDir()
	bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
	env := Env{Repo: repo, CacheDir: cache, Advisory: &Advisory{ID: "CVE-2024-2611"}}
	cfg := GovulncheckConfig{Bin: bin, DB: "file:///tmp/vulndb", Tags: "containers_image_openpgp", Timeout: time.Minute}

	first := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
	second := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
	if first.Status != govulncheckStatusOK || second.Status != govulncheckStatusOK {
		t.Fatalf("status = %q / %q (%s / %s)", first.Status, second.Status, first.Reason, second.Reason)
	}
	if second.Patterns != "./..." {
		t.Fatalf("cached patterns = %q", second.Patterns)
	}
	if !reflect.DeepEqual(first.Findings, second.Findings) || !reflect.DeepEqual(first.Modules, second.Modules) {
		t.Fatalf("cache re-parse differs:\nfirst=%+v\nsecond=%+v", first, second)
	}
	runs := 0
	lines := readFakeGovulncheckLog(t, logPath)
	for i := range lines {
		if !strings.HasPrefix(lines[i], "ARGV:") || !strings.Contains(lines[i], "-json") {
			continue
		}
		runs++
		for _, want := range []string{"-db file:///tmp/vulndb", "-tags containers_image_openpgp", "./..."} {
			if !strings.Contains(lines[i], want) {
				t.Fatalf("scan argv missing %q: %q", want, lines[i])
			}
		}
		if i+1 >= len(lines) || !strings.Contains(lines[i+1], "GOFLAGS=-mod=mod") {
			t.Fatalf("non-vendored scan did not force -mod=mod: %v", lines[i:min(i+2, len(lines))])
		}
	}
	if runs != 1 {
		t.Fatalf("govulncheck executed %d times, want 1 (the cache must replay): %v", runs, lines)
	}
	entryPath, _ := govulncheckCachePaths(cache, first.cacheKey)
	if _, err := os.Stat(entryPath); err != nil {
		t.Fatalf("cache entry missing: %v", err)
	}
	streamPath := govulncheckCachedStreamPath(t, cache, first.cacheKey)
	if _, err := os.Stat(streamPath); err != nil {
		t.Fatalf("raw stream missing: %v", err)
	}
	if !strings.HasSuffix(streamPath, ".stream") {
		t.Fatalf("raw stream is not content-addressed: %s", streamPath)
	}
}

// govulncheckTestKey is the key a fake scanner (v1.9.0, go1.26.1) produces
// for one repository and configuration.
func govulncheckTestKey(t *testing.T, repo string, cfg GovulncheckConfig, dbModified string) string {
	t.Helper()
	abs, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	return govulncheckCacheKey(abs, cfg.Tags, cfg.DB, "go1.26.1", "v1.9.0", dbModified)
}

func readGovulncheckFailureFile(t *testing.T, path string) govulncheckFailureRecord {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read failure record: %v", err)
	}
	var rec govulncheckFailureRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("decode failure record: %v", err)
	}
	return rec
}

// writeGovulncheckTestEntry plants one new-layout measurement entry and its
// content-addressed stream.
func writeGovulncheckTestEntry(t *testing.T, cacheDir, key string, stream []byte, patterns string, failedRoots []string) {
	t.Helper()
	dir := filepath.Join(cacheDir, "govulncheck")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(stream)
	digest := hex.EncodeToString(sum[:])
	if err := os.WriteFile(govulncheckStreamPath(cacheDir, digest), stream, 0o644); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(govulncheckCacheEntry{
		Patterns:     patterns,
		FailedRoots:  failedRoots,
		StreamSHA256: digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	entryPath, _ := govulncheckCachePaths(cacheDir, key)
	if err := os.WriteFile(entryPath, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readGovulncheckTestEntry(t *testing.T, cacheDir, key string) govulncheckCacheEntry {
	t.Helper()
	entryPath, _ := govulncheckCachePaths(cacheDir, key)
	raw, err := os.ReadFile(entryPath)
	if err != nil {
		t.Fatalf("read cache entry: %v", err)
	}
	var entry govulncheckCacheEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatalf("decode cache entry: %v", err)
	}
	return entry
}

func govulncheckCachedStreamPath(t *testing.T, cacheDir, key string) string {
	t.Helper()
	return govulncheckStreamPath(cacheDir, readGovulncheckTestEntry(t, cacheDir, key).StreamSHA256)
}

func waitForFlightJoin(t *testing.T, joined <-chan struct{}) {
	t.Helper()
	select {
	case <-joined:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a caller to join the flight")
	}
}

func awaitGovulncheckScan(t *testing.T, ch <-chan *GovulncheckScan) *GovulncheckScan {
	t.Helper()
	select {
	case scan := <-ch:
		return scan
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for a govulncheck scan")
		return nil
	}
}

func waitForGovulncheckWaitGroup(t *testing.T, wg *sync.WaitGroup) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for govulncheck callers")
	}
}

func waitForGovulncheckMarker(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRunGovulncheckSingleFlight(t *testing.T) {
	t.Run("shares one execution and cache write", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		gateDir := t.TempDir()
		gate := filepath.Join(gateDir, "gate")
		started := filepath.Join(gateDir, "started")
		script := "printf 'started\\n' > '" + started + "'\n" +
			"while [ ! -f '" + gate + "' ]; do sleep 0.01; done\n" +
			"cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n"
		bin, logPath := writeGovulncheckFake(t, t.TempDir(), script)
		adv := &Advisory{ID: "CVE-2025-3735"}
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		const waiters = 3
		caches := make([]string, waiters+1)
		caches[0] = t.TempDir()
		for i := 1; i <= waiters; i++ {
			caches[i] = t.TempDir()
		}
		scans := make([]*GovulncheckScan, waiters+1)
		callCtx, cancelCalls := context.WithCancel(context.Background())
		var ownerWG sync.WaitGroup
		ownerWG.Add(1)
		t.Cleanup(func() {
			cancelCalls()
			os.WriteFile(gate, []byte("go\n"), 0o644)
			ownerWG.Wait()
		})
		go func() {
			defer ownerWG.Done()
			scans[0] = RunGovulncheck(callCtx, Env{Repo: repo, CacheDir: caches[0], Advisory: adv}, cfg, GovulncheckDeciding, nil)
		}()
		waitForGovulncheckMarker(t, started)
		joined := make(chan struct{}, waiters)
		govulncheckFlightJoined = func(string) { joined <- struct{}{} }
		var waitersWG sync.WaitGroup
		waitersWG.Add(waiters)
		t.Cleanup(func() {
			cancelCalls()
			os.WriteFile(gate, []byte("go\n"), 0o644)
			waitersWG.Wait()
			govulncheckFlightJoined = nil
		})
		for i := 1; i <= waiters; i++ {
			go func(i int) {
				defer waitersWG.Done()
				scans[i] = RunGovulncheck(callCtx, Env{Repo: repo, CacheDir: caches[i], Advisory: adv}, cfg, GovulncheckDeciding, nil)
			}(i)
		}
		// The owner stays behind the gate until every caller is registered.
		for range waiters {
			waitForFlightJoin(t, joined)
		}
		if err := os.WriteFile(gate, []byte("go\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForGovulncheckWaitGroup(t, &ownerWG)
		waitForGovulncheckWaitGroup(t, &waitersWG)

		if got := fakeGovulncheckScanCount(t, logPath); got != 1 {
			t.Fatalf("identical scans executed %d times, want one shared execution", got)
		}
		want := RenderGovulncheck(adv, scans[0])
		for i, scan := range scans {
			if scan == nil || scan.Status != govulncheckStatusOK {
				t.Fatalf("caller %d scan = %+v", i, scan)
			}
			if got := RenderGovulncheck(adv, scan); got != want {
				t.Fatalf("caller %d rendered a different result:\n%s\nwant:\n%s", i, got, want)
			}
			// A waiter's cache directory is empty; replay must follow the
			// owner's raw stream.
			env := Env{Repo: repo, CacheDir: caches[i], Advisory: adv, GovulncheckScan: scan}
			replayed, err := executeGovulncheck(env)
			if err != nil {
				t.Fatalf("caller %d replay: %v", i, err)
			}
			if replayed != want {
				t.Fatalf("caller %d replay is not byte-identical:\n%s", i, replayed)
			}
			failed, err := filepath.Glob(filepath.Join(caches[i], "govulncheck", "*.failed.json"))
			if err != nil || len(failed) != 0 {
				t.Fatalf("caller %d left a failure sidecar: %v %v", i, failed, err)
			}
		}
	})

	t.Run("cancelled waiter through Run leaves the owner running", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		gateDir := t.TempDir()
		gate := filepath.Join(gateDir, "gate")
		started := filepath.Join(gateDir, "started")
		script := "printf 'started\\n' > '" + started + "'\n" +
			"while [ ! -f '" + gate + "' ]; do sleep 0.01; done\n" +
			"cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n"
		bin, logPath := writeGovulncheckFake(t, t.TempDir(), script)
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		ownerCache, waiterCache := t.TempDir(), t.TempDir()
		ownerCtx, cancelOwner := context.WithCancel(context.Background())
		var ownerWG sync.WaitGroup
		ownerWG.Add(1)
		t.Cleanup(func() {
			cancelOwner()
			os.WriteFile(gate, []byte("go\n"), 0o644)
			ownerWG.Wait()
		})
		ownerDone := make(chan *GovulncheckScan, 1)
		go func() {
			defer ownerWG.Done()
			ownerDone <- RunGovulncheck(ownerCtx, Env{Repo: repo, CacheDir: ownerCache}, cfg, GovulncheckDeciding, nil)
		}()
		waitForGovulncheckMarker(t, started)

		waiterCtx, cancelWaiter := context.WithCancel(context.Background())
		joined := make(chan struct{}, 1)
		govulncheckFlightJoined = func(string) { joined <- struct{}{} }
		var waiterWG sync.WaitGroup
		waiterWG.Add(1)
		t.Cleanup(func() {
			cancelWaiter()
			cancelOwner()
			os.WriteFile(gate, []byte("go\n"), 0o644)
			waiterWG.Wait()
			govulncheckFlightJoined = nil
		})
		waiterDone := make(chan *GovulncheckScan, 1)
		go func() {
			defer waiterWG.Done()
			waiterDone <- RunGovulncheck(waiterCtx, Env{Repo: repo, CacheDir: waiterCache}, cfg, GovulncheckDeciding, nil)
		}()
		waitForFlightJoin(t, joined)
		cancelWaiter()
		waiter := awaitGovulncheckScan(t, waiterDone)
		if waiter.Status != govulncheckStatusTimeout || waiter.Reason != "govulncheck did not start: context canceled" {
			t.Fatalf("cancelled waiter = %s (%s)", waiter.Status, waiter.Reason)
		}
		if files, err := filepath.Glob(filepath.Join(waiterCache, "govulncheck", "*")); err != nil || len(files) != 0 {
			t.Fatalf("cancelled waiter wrote cache files: %v %v", files, err)
		}

		if err := os.WriteFile(gate, []byte("go\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		owner := awaitGovulncheckScan(t, ownerDone)
		if owner.Status != govulncheckStatusOK {
			t.Fatalf("owner after the waiter cancellation = %s (%s)", owner.Status, owner.Reason)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 1 {
			t.Fatalf("owner and cancelled waiter executed %d scans, want 1", got)
		}
		streamPath := govulncheckCachedStreamPath(t, ownerCache, owner.cacheKey)
		if _, err := os.Stat(streamPath); err != nil {
			t.Fatalf("owner stream was not written: %v", err)
		}
	})

	t.Run("owner cancellation reaches a joined waiter without a record", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		gateDir := t.TempDir()
		gate := filepath.Join(gateDir, "gate")
		started := filepath.Join(gateDir, "started")
		script := "printf 'started\\n' > '" + started + "'\n" +
			"while [ ! -f '" + gate + "' ]; do sleep 0.01; done\n" +
			"cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n"
		bin, logPath := writeGovulncheckFake(t, t.TempDir(), script)
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		ownerCache, waiterCache := t.TempDir(), t.TempDir()
		ownerCtx, cancelOwner := context.WithCancel(context.Background())
		var ownerWG sync.WaitGroup
		ownerWG.Add(1)
		t.Cleanup(func() {
			cancelOwner()
			os.WriteFile(gate, []byte("go\n"), 0o644)
			ownerWG.Wait()
		})
		ownerDone := make(chan *GovulncheckScan, 1)
		go func() {
			defer ownerWG.Done()
			ownerDone <- RunGovulncheck(ownerCtx, Env{Repo: repo, CacheDir: ownerCache}, cfg, GovulncheckDeciding, nil)
		}()
		waitForGovulncheckMarker(t, started)

		waiterCtx, cancelWaiter := context.WithCancel(context.Background())
		joined := make(chan struct{}, 1)
		govulncheckFlightJoined = func(string) { joined <- struct{}{} }
		var waiterWG sync.WaitGroup
		waiterWG.Add(1)
		t.Cleanup(func() {
			cancelWaiter()
			cancelOwner()
			os.WriteFile(gate, []byte("go\n"), 0o644)
			waiterWG.Wait()
			govulncheckFlightJoined = nil
		})
		waiterDone := make(chan *GovulncheckScan, 1)
		go func() {
			defer waiterWG.Done()
			waiterDone <- RunGovulncheck(waiterCtx, Env{Repo: repo, CacheDir: waiterCache}, cfg, GovulncheckDeciding, nil)
		}()
		waitForFlightJoin(t, joined)
		cancelOwner()
		owner := awaitGovulncheckScan(t, ownerDone)
		waiter := awaitGovulncheckScan(t, waiterDone)
		for name, scan := range map[string]*GovulncheckScan{"owner": owner, "waiter": waiter} {
			if scan.Status != govulncheckStatusTimeout || scan.Reason != govulncheckCancelledReason {
				t.Fatalf("%s after owner cancellation = %s (%s)", name, scan.Status, scan.Reason)
			}
		}
		for name, cache := range map[string]string{"owner": ownerCache, "waiter": waiterCache} {
			failed, err := filepath.Glob(filepath.Join(cache, "govulncheck", "*.failed.json"))
			if err != nil || len(failed) != 0 {
				t.Fatalf("%s wrote a failure record for a cancelled scan: %v %v", name, failed, err)
			}
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 1 {
			t.Fatalf("owner and waiter executed %d scans, want 1", got)
		}
	})

	t.Run("waiter cancellation leaves the owner alone", func(t *testing.T) {
		cache := t.TempDir()
		key := "single-flight-waiter-cancellation"
		started := make(chan struct{})
		release := make(chan struct{})
		ownerDone := make(chan *GovulncheckScan, 1)
		go func() {
			ownerDone <- withGovulncheckFlight(context.Background(), key, GovulncheckDeciding, 0, func() *GovulncheckScan {
				close(started)
				<-release
				return &GovulncheckScan{Status: govulncheckStatusOK}
			})
		}()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for the flight owner")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		begin := time.Now()
		waited := withGovulncheckFlight(ctx, key, GovulncheckDeciding, 0, func() *GovulncheckScan {
			t.Error("a waiter executed the cancelled flight")
			return nil
		})
		if waited == nil || waited.Status != govulncheckStatusTimeout {
			t.Fatalf("cancelled waiter = %+v, want timeout", waited)
		}
		if elapsed := time.Since(begin); elapsed > 2*time.Second {
			t.Fatalf("cancelled waiter blocked for %s", elapsed)
		}
		close(release)
		owner := awaitGovulncheckScan(t, ownerDone)
		if owner.Status != govulncheckStatusOK {
			t.Fatalf("owner scan = %+v", owner)
		}
		govulncheckFlights.Lock()
		_, joined := govulncheckFlights.calls[key]
		govulncheckFlights.Unlock()
		if joined {
			t.Fatal("flight entry survived the owner")
		}
		failed, err := filepath.Glob(filepath.Join(cache, "govulncheck", "*.failed.json"))
		if err != nil || len(failed) != 0 {
			t.Fatalf("cancelled waiter left a failure sidecar: %v %v", failed, err)
		}
	})

	t.Run("best-effort wait limit is caller-local", func(t *testing.T) {
		key := "single-flight-best-effort-wait"
		started := make(chan struct{})
		release := make(chan struct{})
		ownerDone := make(chan *GovulncheckScan, 1)
		go func() {
			ownerDone <- withGovulncheckFlight(context.Background(), key, GovulncheckDeciding, 0, func() *GovulncheckScan {
				close(started)
				<-release
				return &GovulncheckScan{Status: govulncheckStatusOK, Reason: "owner measurement"}
			})
		}()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for the flight owner")
		}
		begin := time.Now()
		waited := withGovulncheckFlight(context.Background(), key, GovulncheckBestEffort, 50*time.Millisecond, func() *GovulncheckScan {
			t.Error("the bounded waiter executed the flight")
			return nil
		})
		if waited == nil || waited.Status != govulncheckStatusTimeout ||
			waited.Reason != "govulncheck did not start: context deadline exceeded" {
			t.Fatalf("bounded waiter = %+v, want a local did-not-start timeout", waited)
		}
		if elapsed := time.Since(begin); elapsed > 2*time.Second {
			t.Fatalf("bounded waiter blocked for %s", elapsed)
		}
		close(release)
		owner := awaitGovulncheckScan(t, ownerDone)
		if owner.Status != govulncheckStatusOK || owner.Reason != "owner measurement" {
			t.Fatalf("the bounded waiter changed the owner's result: %+v", owner)
		}
	})
}

func TestGovulncheckFailureCache(t *testing.T) {
	const failScan = "printf 'govulncheck: loading packages: \\nload failed\\n' >&2\nexit 1\n"

	t.Run("failed", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		cache := t.TempDir()
		bin, logPath := writeGovulncheckFake(t, t.TempDir(), failScan)
		env := Env{Repo: repo, CacheDir: cache}
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}

		first := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		if first.Status != govulncheckStatusFailed || first.Reason != "load failed" {
			t.Fatalf("first scan = %s (%s)", first.Status, first.Reason)
		}
		// The full pattern fails first; the recorded failure is the root
		// fallback's final outcome, so both invocations must have run.
		if got := fakeGovulncheckScanCount(t, logPath); got != 2 {
			t.Fatalf("full/root sequence ran %d scans, want 2", got)
		}
		key := govulncheckTestKey(t, repo, cfg, "")
		_, failedPath := govulncheckCachePaths(cache, key)
		before, err := os.ReadFile(failedPath)
		if err != nil {
			t.Fatalf("failure sidecar: %v", err)
		}
		if rec := readGovulncheckFailureFile(t, failedPath); rec.Status != govulncheckStatusFailed || rec.Reason != "load failed" {
			t.Fatalf("failure record = %+v", rec)
		}

		second := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		if second.Status != govulncheckStatusFailed || second.Reason != "cached: load failed" {
			t.Fatalf("cached scan = %s (%s)", second.Status, second.Reason)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 2 {
			t.Fatalf("a cached failure executed %d extra scans", got-2)
		}
		after, err := os.ReadFile(failedPath)
		if err != nil {
			t.Fatalf("failure sidecar after the cached hit: %v", err)
		}
		if string(after) != string(before) {
			t.Fatalf("a cached failure rewrote the record:\n%s\n%s", before, after)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		cache := t.TempDir()
		bin, logPath := writeGovulncheckFake(t, t.TempDir(), "while :; do :; done\n")
		env := Env{Repo: repo, CacheDir: cache}
		cfg := GovulncheckConfig{Bin: bin, Timeout: 150 * time.Millisecond}

		first := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		if first.Status != govulncheckStatusTimeout {
			t.Fatalf("first scan = %s (%s)", first.Status, first.Reason)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 1 {
			t.Fatalf("timed-out scan executed %d times, want 1", got)
		}
		key := govulncheckTestKey(t, repo, cfg, "")
		_, failedPath := govulncheckCachePaths(cache, key)
		before, err := os.ReadFile(failedPath)
		if err != nil {
			t.Fatalf("timeout sidecar: %v", err)
		}
		if rec := readGovulncheckFailureFile(t, failedPath); rec.Status != govulncheckStatusTimeout {
			t.Fatalf("timeout record = %+v", rec)
		}

		begin := time.Now()
		second := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		if second.Status != govulncheckStatusTimeout || second.Reason != "cached: govulncheck timed out" {
			t.Fatalf("cached timeout = %s (%s)", second.Status, second.Reason)
		}
		if elapsed := time.Since(begin); elapsed > 2*time.Second {
			t.Fatalf("a cached timeout re-ran the scan (%s)", elapsed)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 1 {
			t.Fatalf("a cached timeout executed %d extra scans", got-1)
		}
		after, err := os.ReadFile(failedPath)
		if err != nil {
			t.Fatalf("timeout sidecar after the cached hit: %v", err)
		}
		if string(after) != string(before) {
			t.Fatalf("a cached timeout rewrote the record:\n%s\n%s", before, after)
		}
	})

	t.Run("slot wait timeout is not cached", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		gateDir := t.TempDir()
		gate := filepath.Join(gateDir, "gate")
		started := filepath.Join(gateDir, "started")
		script := "printf 'started\\n' > '" + started + "'\n" +
			"while [ ! -f '" + gate + "' ]; do sleep 0.01; done\n" +
			"cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n"
		bin, _ := writeGovulncheckFake(t, t.TempDir(), script)
		holderCfg := GovulncheckConfig{Bin: bin, MaxConcurrent: 1, Timeout: time.Minute}
		holderDone := make(chan *GovulncheckScan, 1)
		go func() {
			holderDone <- RunGovulncheck(context.Background(),
				Env{Repo: repo, CacheDir: t.TempDir()}, holderCfg, GovulncheckDeciding, nil)
		}()
		waitForGovulncheckMarker(t, started)
		t.Cleanup(func() { os.WriteFile(gate, []byte("go\n"), 0o644) })

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		waiterCache := t.TempDir()
		waiterCfg := holderCfg
		waiterCfg.Tags = "waiter"
		scan := RunGovulncheck(ctx, Env{Repo: repo, CacheDir: waiterCache}, waiterCfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusTimeout || scan.Reason != "govulncheck did not start: context deadline exceeded" {
			t.Fatalf("slot wait timeout = %s (%s)", scan.Status, scan.Reason)
		}
		failed, err := filepath.Glob(filepath.Join(waiterCache, "govulncheck", "*.failed.json"))
		if err != nil || len(failed) != 0 {
			t.Fatalf("a scan that never started was cached: %v %v", failed, err)
		}

		if err := os.WriteFile(gate, []byte("go\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		holder := awaitGovulncheckScan(t, holderDone)
		if holder.Status != govulncheckStatusOK {
			t.Fatalf("holder scan = %s (%s)", holder.Status, holder.Reason)
		}
	})

	t.Run("expired", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		cache := t.TempDir()
		gateDir := t.TempDir()
		gate := filepath.Join(gateDir, "gate")
		started := filepath.Join(gateDir, "started")
		bin, logPath := writeGovulncheckFake(t, t.TempDir(),
			"printf 'started\\n' > '"+started+"'\n"+
				"while [ ! -f '"+gate+"' ]; do sleep 0.01; done\n"+
				"cat <<'GOVULNCHECK_STREAM'\n"+govulncheckCanned+"GOVULNCHECK_STREAM\n")
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		key := govulncheckTestKey(t, repo, cfg, "")
		_, failedPath := govulncheckCachePaths(cache, key)
		if err := writeGovulncheckFailure(failedPath, &GovulncheckScan{
			Status: govulncheckStatusFailed,
			Reason: "stale failure",
		}, time.Now().Add(-govulncheckFailureTTL)); err != nil {
			t.Fatalf("write expired failure: %v", err)
		}
		t.Cleanup(func() { os.WriteFile(gate, []byte("go\n"), 0o644) })

		done := make(chan *GovulncheckScan, 1)
		go func() {
			done <- RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		}()
		waitForGovulncheckMarker(t, started)
		if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expired record still existed when the replacement scan started: %v", err)
		}
		if err := os.WriteFile(gate, []byte("go\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		scan := awaitGovulncheckScan(t, done)
		if scan.Status != govulncheckStatusOK {
			t.Fatalf("scan after expiry = %s (%s)", scan.Status, scan.Reason)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 1 {
			t.Fatalf("expired record did not allow a scan (%d executions)", got)
		}
		if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expired record survived the successful replacement: %v", err)
		}
	})

	t.Run("partial", func(t *testing.T) {
		repo := govulncheckRootsRepo(t)
		cache := t.TempDir()
		script := "case \" $* \" in\n" +
			"  *\" ./... \"*)\n" +
			"    printf 'govulncheck: loading packages: \\nThere are errors with the provided package patterns\\n' >&2\n" +
			"    exit 1;;\n" +
			"  *\" ./build/... \"*)\n" +
			"    printf 'govulncheck: loading packages: \\nbuild tools do not compile\\n' >&2\n" +
			"    exit 1;;\n" +
			"  *) cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n;;\n" +
			"esac\n" +
			"exit 0\n"
		bin, logPath := writeGovulncheckFake(t, t.TempDir(), script)
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusOK || scan.Patterns != "./cmd/... ./pkg/..." {
			t.Fatalf("partial scan = %s patterns=%q (%s)", scan.Status, scan.Patterns, scan.Reason)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 4 {
			t.Fatalf("partial scan ran %d executions, want 4", got)
		}
		_, failedPath := govulncheckCachePaths(cache, scan.cacheKey)
		if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a partial success recorded a failure: %v", err)
		}
		streamPath := govulncheckCachedStreamPath(t, cache, scan.cacheKey)
		if _, err := os.Stat(streamPath); err != nil {
			t.Fatalf("partial success is not replayable: %v", err)
		}
	})

	t.Run("unavailable", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		cache := t.TempDir()
		cfg := GovulncheckConfig{Bin: filepath.Join(t.TempDir(), "missing-govulncheck")}
		scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusUnavailable {
			t.Fatalf("scan = %s (%s)", scan.Status, scan.Reason)
		}
		failed, err := filepath.Glob(filepath.Join(cache, "govulncheck", "*.failed.json"))
		if err != nil || len(failed) != 0 {
			t.Fatalf("unavailable recorded a failure: %v %v", failed, err)
		}
	})

	t.Run("malformed does not suppress", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		cache := t.TempDir()
		bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		key := govulncheckTestKey(t, repo, cfg, "")
		_, failedPath := govulncheckCachePaths(cache, key)
		if err := os.MkdirAll(filepath.Dir(failedPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(failedPath, []byte(`{"status":`), 0o644); err != nil {
			t.Fatal(err)
		}
		scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusOK {
			t.Fatalf("malformed record suppressed the scan: %s (%s)", scan.Status, scan.Reason)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 1 {
			t.Fatalf("malformed record ran %d scans, want 1", got)
		}
		if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("successful replacement left the malformed record: %v", err)
		}
	})
}

func TestGovulncheckBestEffortBudget(t *testing.T) {
	t.Run("full pattern", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		dir := t.TempDir()
		started := filepath.Join(dir, "started")
		success := filepath.Join(dir, "success")
		// The timed-out attempt emits a complete-looking stream before it
		// blocks: parseable bytes must not be published once the cap expired.
		script := "if [ -f '" + success + "' ]; then\n" +
			"cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n" +
			"exit 0\n" +
			"fi\n" +
			"printf 'started\\n' > '" + started + "'\n" +
			"cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n" +
			"sleep 30\n"
		bin, logPath := writeGovulncheckFake(t, t.TempDir(), script)
		env := Env{Repo: repo, CacheDir: t.TempDir()}
		cfg := GovulncheckConfig{
			Bin:                   bin,
			Timeout:               time.Minute,
			bestEffortScanTimeout: 500 * time.Millisecond,
		}
		scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckBestEffort, nil)
		if scan.Status != govulncheckStatusTimeout || scan.Reason != "corroboration budget exhausted" {
			t.Fatalf("best-effort scan = %s (%s), want the corroboration timeout", scan.Status, scan.Reason)
		}
		waitForGovulncheckMarker(t, started)
		key := govulncheckTestKey(t, repo, cfg, "")
		entryPath, failedPath := govulncheckCachePaths(env.CacheDir, key)
		if _, err := os.Stat(entryPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("an exhausted best-effort scan published %s: %v", entryPath, err)
		}
		if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("an exhausted best-effort scan wrote a failure record: %v", err)
		}

		// The same key with a working scanner: a later deciding call must
		// measure, not replay the abandoned budget.
		if err := os.WriteFile(success, []byte("go\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		deciding := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		if deciding.Status != govulncheckStatusOK {
			t.Fatalf("deciding scan after a best-effort timeout = %s (%s)", deciding.Status, deciding.Reason)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 2 {
			t.Fatalf("executions = %d, want the abandoned best effort plus the deciding scan", got)
		}
	})

	t.Run("root fallback", func(t *testing.T) {
		repo := govulncheckRootsRepo(t)
		dir := t.TempDir()
		rootStarted := filepath.Join(dir, "root-started")
		// Every root starts and blocks: the parallel workers are all cut by
		// the cap, and nothing may be published or recorded from the prefix.
		blockRoot := "    printf 'started\\n' > '" + rootStarted + "'\n" +
			"    sleep 30;;\n"
		script := "case \" $* \" in\n" +
			"  *\" ./... \"*)\n" +
			"    printf 'govulncheck: loading packages: \\nfull pattern failed\\n' >&2\n" +
			"    exit 1;;\n" +
			"  *\" ./build/... \"*)\n" + blockRoot +
			"  *\" ./cmd/... \"*)\n" + blockRoot +
			"  *\" ./pkg/... \"*)\n" + blockRoot +
			"esac\n" +
			"exit 0\n"
		bin, logPath := writeGovulncheckFake(t, t.TempDir(), script)
		env := Env{Repo: repo, CacheDir: t.TempDir()}
		cfg := GovulncheckConfig{
			Bin:                   bin,
			Timeout:               time.Minute,
			bestEffortScanTimeout: time.Second,
		}
		scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckBestEffort, nil)
		if scan.Status != govulncheckStatusTimeout || scan.Reason != "corroboration budget exhausted" {
			t.Fatalf("root fallback = %s (%s), want the corroboration timeout", scan.Status, scan.Reason)
		}
		waitForGovulncheckMarker(t, rootStarted)
		if !reflect.DeepEqual(scan.FailedRoots, []string{"./build/...", "./cmd/...", "./pkg/..."}) {
			t.Fatalf("failed roots = %v, want every root cut by the shared budget", scan.FailedRoots)
		}
		key := govulncheckTestKey(t, repo, cfg, "")
		entryPath, failedPath := govulncheckCachePaths(env.CacheDir, key)
		if _, err := os.Stat(entryPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a finished root stream was published from an exhausted scan: %v", err)
		}
		if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("an exhausted root fallback wrote a failure record: %v", err)
		}
		// ./... plus all three roots started in parallel.
		if got := fakeGovulncheckScanCount(t, logPath); got != 4 {
			t.Fatalf("executions = %d, want the full pattern plus three parallel roots", got)
		}
	})

	t.Run("terminal failure is not recorded", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		bin, logPath := writeGovulncheckFake(t, t.TempDir(),
			"printf 'govulncheck: loading packages: \\nload failed\\n' >&2\nexit 1\n")
		env := Env{Repo: repo, CacheDir: t.TempDir()}
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute, bestEffortScanTimeout: time.Minute}
		scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckBestEffort, nil)
		if scan.Status != govulncheckStatusFailed || scan.Reason != "load failed" {
			t.Fatalf("best-effort failure = %s (%s)", scan.Status, scan.Reason)
		}
		key := govulncheckTestKey(t, repo, cfg, "")
		_, failedPath := govulncheckCachePaths(env.CacheDir, key)
		if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a best-effort execution failure wrote a record: %v", err)
		}
		// The same key's deciding scan is not suppressed and does record its
		// terminal failure.
		deciding := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		if deciding.Status != govulncheckStatusFailed || deciding.Reason != "load failed" {
			t.Fatalf("deciding failure = %s (%s)", deciding.Status, deciding.Reason)
		}
		if _, err := os.Stat(failedPath); err != nil {
			t.Fatalf("deciding failure did not write its record: %v", err)
		}
		if got := fakeGovulncheckScanCount(t, logPath); got != 4 {
			t.Fatalf("executions = %d, want two full/root sequences", got)
		}
	})
}

func TestGovulncheckBestEffortParallelRoots(t *testing.T) {
	repo := govulncheckRootsRepo(t)
	// Each root takes 0.4 s. Three parallel roots fit in the one-second cap;
	// the old serial fallback (~1.2 s) did not.
	rootBody := "    sleep 0.4\n" +
		"    cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n;;\n"
	script := "case \" $* \" in\n" +
		"  *\" ./... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nfull pattern failed\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./build/... \"*)\n" + rootBody +
		"  *\" ./cmd/... \"*)\n" + rootBody +
		"  *\" ./pkg/... \"*)\n" + rootBody +
		"esac\n" +
		"exit 0\n"
	bin, logPath := writeGovulncheckFake(t, t.TempDir(), script)
	env := Env{Repo: repo, CacheDir: t.TempDir()}
	cfg := GovulncheckConfig{
		Bin:                   bin,
		Timeout:               time.Minute,
		bestEffortScanTimeout: time.Second,
	}
	scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckBestEffort, nil)
	if scan.Status != govulncheckStatusOK || len(scan.FailedRoots) != 0 {
		t.Fatalf("parallel roots = %s roots=%v (%s), want a finished measurement", scan.Status, scan.FailedRoots, scan.Reason)
	}
	if scan.Patterns != "./build/... ./cmd/... ./pkg/..." {
		t.Fatalf("patterns = %q, want every root", scan.Patterns)
	}
	if got := fakeGovulncheckScanCount(t, logPath); got != 4 {
		t.Fatalf("executions = %d, want the full pattern plus three parallel roots", got)
	}
	key := govulncheckTestKey(t, repo, cfg, "")
	entryPath, failedPath := govulncheckCachePaths(env.CacheDir, key)
	if _, err := os.Stat(entryPath); err != nil {
		t.Fatalf("a parallel root phase published no measurement: %v", err)
	}
	if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a finished best-effort root phase wrote a failure record: %v", err)
	}
}

const govulncheckFirstPartySymbolStream = `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","db":"https://vuln.go.dev","db_last_modified":"2026-11-24T15:56:00Z"}}
{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"example.com/vulnlib","version":"v1.0.0"}],"roots":["example.com/app/cmd/app"]}}
{"osv":{"id":"GO-2024-0001","aliases":["CVE-2024-0001"],"affected":[{"package":{"ecosystem":"Go","name":"example.com/vulnlib"},"ecosystem_specific":{"imports":[{"path":"example.com/vulnlib","symbols":["Run"]}]}}]}}
{"finding":{"osv":"GO-2024-0001","fixed_version":"v1.2.0","trace":[{"module":"example.com/vulnlib","package":"example.com/vulnlib","function":"Run","position":{"filename":"run.go","line":10}},{"module":"example.com/app","function":"main","position":{"filename":"cmd/app/main.go","line":5}}]}}
`

func TestGovulncheckBestEffortIncompleteCoverage(t *testing.T) {
	repo := govulncheckRootsRepo(t)
	adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
		Symbols:   []string{"Run"},
	}}}
	// One root carries a first-party reachable trace; another fails without a
	// timeout. The successful prefix must not become a finished measurement.
	script := "case \" $* \" in\n" +
		"  *\" ./... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nfull pattern failed\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./build/... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nbuild tools do not compile\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./cmd/... \"*)\n" +
		"    cat <<'GOVULNCHECK_STREAM'\n" + govulncheckFirstPartySymbolStream + "GOVULNCHECK_STREAM\n;;\n" +
		"  *\" ./pkg/... \"*)\n" +
		"    cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n;;\n" +
		"esac\n" +
		"exit 0\n"
	bin, _ := writeGovulncheckFake(t, t.TempDir(), script)
	cache := t.TempDir()
	env := Env{Repo: repo, CacheDir: cache, Advisory: adv}
	cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute, bestEffortScanTimeout: time.Minute}

	scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckBestEffort, nil)
	if scan.Status != govulncheckStatusFailed || scan.Reason != "govulncheck did not scan: ./build/..." {
		t.Fatalf("incomplete best-effort scan = %s (%s)", scan.Status, scan.Reason)
	}
	if !reflect.DeepEqual(scan.FailedRoots, []string{"./build/..."}) {
		t.Fatalf("failed roots = %v", scan.FailedRoots)
	}
	key := govulncheckTestKey(t, repo, cfg, "")
	entryPath, failedPath := govulncheckCachePaths(cache, key)
	if _, err := os.Stat(entryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an incomplete best-effort scan published %s: %v", entryPath, err)
	}
	if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an incomplete best-effort scan wrote a failure record: %v", err)
	}

	// The later deciding call of the same key measures again (nothing was
	// cached) and may finish with a partial scan; its reachable trace still
	// proves nothing about the unscanned root.
	deciding := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
	if deciding.Status != govulncheckStatusOK || !reflect.DeepEqual(deciding.FailedRoots, []string{"./build/..."}) {
		t.Fatalf("deciding partial scan = %s roots=%v (%s)", deciding.Status, deciding.FailedRoots, deciding.Reason)
	}
	env.GovulncheckScan = deciding
	status, reason := CheckClaim(context.Background(), env, &Claim{
		Check: CheckGovulncheckReachable, Subject: "CVE-2024-0001",
	})
	if status != StatusUnverified || reason != "govulncheck did not scan: ./build/..." {
		t.Fatalf("reachable claim on a partial scan = %s (%s)", status, reason)
	}
}

func TestGovulncheckBestEffortTerminationCause(t *testing.T) {
	t.Run("cap expires before the case deadline", func(t *testing.T) {
		parent, cancelParent := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancelParent()
		runCtx, cancelRun := context.WithTimeoutCause(parent, 20*time.Millisecond, errGovulncheckCorroborationBudget)
		defer cancelRun()
		<-runCtx.Done()
		// The case deadline ends during cleanup; the cap was first.
		<-parent.Done()
		status, reason, done := govulncheckBestEffortTermination(parent, runCtx)
		if !done || status != govulncheckStatusTimeout || reason != "corroboration budget exhausted" {
			t.Fatalf("termination = %s (%s) done=%t, want the corroboration cap", status, reason, done)
		}
	})

	t.Run("case deadline expires before the cap", func(t *testing.T) {
		parent, cancelParent := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancelParent()
		runCtx, cancelRun := context.WithTimeoutCause(parent, 300*time.Millisecond, errGovulncheckCorroborationBudget)
		defer cancelRun()
		<-runCtx.Done()
		status, reason, done := govulncheckBestEffortTermination(parent, runCtx)
		if !done || status != govulncheckStatusTimeout || reason != govulncheckCancelledReason {
			t.Fatalf("termination = %s (%s) done=%t, want the cancelled diagnostic", status, reason, done)
		}
	})
}

func TestGovulncheckEnumeratedRootsStopsOnContext(t *testing.T) {
	repo := govulncheckRootsRepo(t)
	want := []string{"./build/...", "./cmd/...", "./pkg/..."}
	if got := govulncheckEnumeratedRoots(context.Background(), repo); !reflect.DeepEqual(got, want) {
		t.Fatalf("roots = %v, want %v", got, want)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := govulncheckEnumeratedRoots(ctx, repo); got != nil {
		t.Fatalf("cancelled enumeration = %v, want nil", got)
	}
}

func TestGovulncheckFlightDecidingSuccessor(t *testing.T) {
	key := "successor-deciding-flight"
	ownerStarted := make(chan struct{})
	releaseOwner := make(chan struct{})
	ownerDone := make(chan *GovulncheckScan, 1)
	go func() {
		ownerDone <- withGovulncheckFlight(context.Background(), key, GovulncheckBestEffort, 0, func() *GovulncheckScan {
			close(ownerStarted)
			<-releaseOwner
			return &GovulncheckScan{Status: govulncheckStatusTimeout, Reason: "corroboration budget exhausted"}
		})
	}()
	select {
	case <-ownerStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the best-effort flight owner")
	}

	joined := make(chan struct{}, 8)
	govulncheckFlightJoined = func(string) { joined <- struct{}{} }
	t.Cleanup(func() { govulncheckFlightJoined = nil })

	var runs int32
	successorStarted := make(chan struct{})
	var successorOnce sync.Once
	releaseSuccessor := make(chan struct{})
	runSuccessor := func() *GovulncheckScan {
		atomic.AddInt32(&runs, 1)
		successorOnce.Do(func() { close(successorStarted) })
		<-releaseSuccessor
		return &GovulncheckScan{Status: govulncheckStatusOK, Reason: "deciding measurement"}
	}
	firstDone := make(chan *GovulncheckScan, 1)
	go func() {
		firstDone <- withGovulncheckFlight(context.Background(), key, GovulncheckDeciding, 0, runSuccessor)
	}()
	waitForFlightJoin(t, joined)
	secondDone := make(chan *GovulncheckScan, 1)
	go func() {
		secondDone <- withGovulncheckFlight(context.Background(), key, GovulncheckDeciding, 0, runSuccessor)
	}()
	waitForFlightJoin(t, joined)

	// A best-effort waiter never starts a successor; it accepts the owner's
	// non-ok result.
	bestEffortDone := make(chan *GovulncheckScan, 1)
	go func() {
		bestEffortDone <- withGovulncheckFlight(context.Background(), key, GovulncheckBestEffort, 0, func() *GovulncheckScan {
			t.Error("a best-effort waiter ran a successor flight")
			return nil
		})
	}()
	waitForFlightJoin(t, joined)

	close(releaseOwner)
	owner := awaitGovulncheckScan(t, ownerDone)
	if owner.Status != govulncheckStatusTimeout || owner.Reason != "corroboration budget exhausted" {
		t.Fatalf("owner = %s (%s)", owner.Status, owner.Reason)
	}
	bestEffort := awaitGovulncheckScan(t, bestEffortDone)
	if bestEffort.Status != govulncheckStatusTimeout || bestEffort.Reason != "corroboration budget exhausted" {
		t.Fatalf("best-effort waiter = %s (%s), want the owner's result", bestEffort.Status, bestEffort.Reason)
	}
	select {
	case <-successorStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("no deciding waiter started a successor flight")
	}
	// The other deciding waiter joins the successor instead of running a
	// second scan.
	waitForFlightJoin(t, joined)
	close(releaseSuccessor)
	for name, done := range map[string]chan *GovulncheckScan{"first": firstDone, "second": secondDone} {
		scan := awaitGovulncheckScan(t, done)
		if scan.Status != govulncheckStatusOK || scan.Reason != "deciding measurement" {
			t.Fatalf("%s deciding waiter = %s (%s)", name, scan.Status, scan.Reason)
		}
	}
	if got := atomic.LoadInt32(&runs); got != 1 {
		t.Fatalf("successor executions = %d, want one shared deciding flight", got)
	}
}

// legacyGovulncheckCacheKey independently computes the five-part digest the
// cache used before database freshness joined the key.
func legacyGovulncheckCacheKey(repo, tags, db, goVersion, toolVersion string) string {
	h := sha256.New()
	for _, part := range []string{repo, tags, db, goVersion, toolVersion} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestGovulncheckDBFreshness(t *testing.T) {
	t.Run("http one lookup per URL", func(t *testing.T) {
		const modified = "2026-11-24T15:56:00Z"
		var hits int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/index/db.json" {
				t.Errorf("database freshness request path = %q", r.URL.Path)
				http.NotFound(w, r)
				return
			}
			atomic.AddInt32(&hits, 1)
			io.WriteString(w, `{"modified":"`+modified+`"}`)
		}))
		defer server.Close()

		const callers = 8
		results := make([]string, callers)
		var wg sync.WaitGroup
		wg.Add(callers)
		for i := range callers {
			go func(i int) {
				defer wg.Done()
				results[i] = govulncheckDBModified(context.Background(), server.URL)
			}(i)
		}
		wg.Wait()
		for i, got := range results {
			if got != modified {
				t.Fatalf("caller %d modified = %q, want %q", i, got, modified)
			}
		}
		if got := atomic.LoadInt32(&hits); got != 1 {
			t.Fatalf("%d freshness requests for one URL, want 1", got)
		}
		if got := govulncheckDBModified(context.Background(), server.URL+"/"); got != modified {
			t.Fatalf("trailing-slash URL did not reuse the memo: %q", got)
		}
		if got := atomic.LoadInt32(&hits); got != 1 {
			t.Fatalf("trailing-slash URL made %d requests, want 1", got)
		}
	})

	t.Run("file mirror and legacy fallback", func(t *testing.T) {
		repo := t.TempDir()
		tags, goVersion, toolVersion := "tags", "go1.26.1", "v1.9.0"
		withModified := func(name, modified string) (string, string) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "index"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "index", "db.json"), []byte(`{"modified":"`+modified+`"}`), 0o644); err != nil {
				t.Fatal(err)
			}
			return "file://" + filepath.ToSlash(root), modified
		}

		firstDB, firstModified := withModified("first", "2026-11-20T01:02:03Z")
		if got := govulncheckDBModified(context.Background(), firstDB); got != firstModified {
			t.Fatalf("file mirror modified = %q, want %q", got, firstModified)
		}
		// The same URL stays memoized even when the mirror changes underneath.
		if err := os.WriteFile(filepath.Join(strings.TrimPrefix(firstDB, "file://"), "index", "db.json"),
			[]byte(`{"modified":"2026-12-01T00:00:00Z"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := govulncheckDBModified(context.Background(), firstDB); got != firstModified {
			t.Fatalf("changed file mirror was re-read: %q, want %q", got, firstModified)
		}
		_, secondModified := withModified("second", "2026-11-21T04:05:06Z")

		freshKey := govulncheckCacheKey(repo, tags, firstDB, goVersion, toolVersion, firstModified)
		otherKey := govulncheckCacheKey(repo, tags, firstDB, goVersion, toolVersion, secondModified)
		if freshKey == otherKey {
			t.Fatal("a different database modified time produced the same cache key")
		}

		emptyDB := "file://" + filepath.ToSlash(t.TempDir())
		if got := govulncheckDBModified(context.Background(), emptyDB); got != "" {
			t.Fatalf("missing db.json modified = %q, want empty", got)
		}
		legacy := govulncheckCacheKey(repo, tags, emptyDB, goVersion, toolVersion, "")
		if want := legacyGovulncheckCacheKey(repo, tags, emptyDB, goVersion, toolVersion); legacy != want {
			t.Fatalf("unreadable database key = %s, want the legacy five-part digest %s", legacy, want)
		}
		// A second miss stays memoized: still the legacy key, not a sixth
		// empty component.
		if again := govulncheckCacheKey(repo, tags, emptyDB, goVersion, toolVersion, govulncheckDBModified(context.Background(), emptyDB)); again != legacy {
			t.Fatalf("repeated miss key = %s, want %s", again, legacy)
		}
	})

	t.Run("failed lookup is memoized", func(t *testing.T) {
		var hits int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/index/db.json" {
				t.Errorf("database freshness request path = %q", r.URL.Path)
			}
			atomic.AddInt32(&hits, 1)
			http.NotFound(w, r)
		}))
		defer server.Close()

		const callers = 5
		var wg sync.WaitGroup
		wg.Add(callers)
		for range callers {
			go func() {
				defer wg.Done()
				if got := govulncheckDBModified(context.Background(), server.URL); got != "" {
					t.Errorf("failed lookup modified = %q, want empty", got)
				}
			}()
		}
		wg.Wait()
		if got := atomic.LoadInt32(&hits); got != 1 {
			t.Fatalf("%d requests for one failing URL, want 1", got)
		}
		if got := govulncheckDBModified(context.Background(), server.URL); got != "" {
			t.Fatalf("memoized failure = %q", got)
		}
		if got := atomic.LoadInt32(&hits); got != 1 {
			t.Fatalf("a memoized failure made %d requests, want 1", got)
		}
	})

	t.Run("run uses the freshness key", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
		newMirror := func(modified string) string {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "index"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "index", "db.json"), []byte(`{"modified":"`+modified+`"}`), 0o644); err != nil {
				t.Fatal(err)
			}
			return "file://" + filepath.ToSlash(root)
		}
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
		run := func(db string) *GovulncheckScan {
			return RunGovulncheck(context.Background(),
				Env{Repo: repo, CacheDir: t.TempDir()},
				GovulncheckConfig{Bin: bin, DB: db, Timeout: time.Minute}, GovulncheckDeciding, nil)
		}
		db1 := newMirror("2026-11-20T01:02:03Z")
		db2 := newMirror("2026-11-22T01:02:03Z")
		first := run(db1)
		second := run(db2)
		if first.Status != govulncheckStatusOK || second.Status != govulncheckStatusOK {
			t.Fatalf("scans = %s / %s", first.Status, second.Status)
		}
		if first.cacheKey == second.cacheKey {
			t.Fatal("a changed database modified time did not change the cache key")
		}
	})
}

// govulncheckRootsRepo writes a vendored snapshot with three build roots:
// build fails to compile, cmd and pkg are scannable.
func govulncheckRootsRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/app\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "build/tool/main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "cmd/app/main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "pkg/lib/lib.go", "package lib\n\nfunc F() {}\n")
	writeLeanTriageFile(t, repo, "vendor/modules.txt", "# example.com/dep v1.0.0\n## explicit; go 1.22\nexample.com/dep\n")
	writeLeanTriageFile(t, repo, "vendor/example.com/dep/dep.go", "package dep\n\nfunc F() {}\n")
	return repo
}

func TestRunGovulncheckPerRootMerge(t *testing.T) {
	const streamCmd = `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","db":"https://first.example","db_last_modified":"2026-11-24T15:56:00Z"}}
{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"example.com/app","version":""}],"roots":["example.com/app/cmd/app"]}}
{"osv":{"id":"GO-2025-0001","aliases":["CVE-2025-0001"]}}
{"finding":{"osv":"GO-2025-0001","fixed_version":"v1.2.0","trace":[{"module":"example.com/dep","package":"example.com/dep/pkg"}]}}
`
	const streamPkg = `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","db":"https://second.example","db_last_modified":"2026-11-24T15:56:00Z"}}
{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"example.com/other","version":"v2.0.0"}],"roots":["example.com/app/pkg/lib"]}}
{"osv":{"id":"GO-2025-0002","aliases":["CVE-2025-0002"]}}
{"finding":{"osv":"GO-2025-0002","fixed_version":"v3.0.0","trace":[{"module":"example.com/other","package":"example.com/other/pkg"}]}}
`
	repo := govulncheckRootsRepo(t)
	cache := t.TempDir()
	script := "case \" $* \" in\n" +
		"  *\" ./... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nThere are errors with the provided package patterns\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./build/... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nbuild tools do not compile\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./cmd/... \"*)\n" +
		"    printf '%s\\n' '" + streamCmd + "';;\n" +
		"  *\" ./pkg/... \"*)\n" +
		"    printf '%s\\n' '" + streamPkg + "';;\n" +
		"esac\n" +
		"exit 0\n"
	bin, logPath := writeGovulncheckFake(t, t.TempDir(), script)
	env := Env{Repo: repo, CacheDir: cache, Advisory: &Advisory{ID: "CVE-2025-0001"}}
	cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}

	scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
	if scan.Status != govulncheckStatusOK || scan.Reason != "" {
		t.Fatalf("status = %q (%s)", scan.Status, scan.Reason)
	}
	if scan.Patterns != "./cmd/... ./pkg/..." {
		t.Fatalf("patterns = %q", scan.Patterns)
	}
	if !reflect.DeepEqual(scan.FailedRoots, []string{"./build/..."}) {
		t.Fatalf("failed roots = %v", scan.FailedRoots)
	}
	if scan.DB != "https://first.example" {
		t.Fatalf("config did not come from the first successful run: db=%q", scan.DB)
	}
	if len(scan.Modules) != 2 || scan.Modules["example.com/other"] != "v2.0.0" || scan.Modules["example.com/app"] != "" {
		t.Fatalf("modules were not unioned: %+v", scan.Modules)
	}
	if !reflect.DeepEqual(scan.Roots, []string{"example.com/app/cmd/app", "example.com/app/pkg/lib"}) {
		t.Fatalf("roots were not unioned: %v", scan.Roots)
	}
	for _, id := range []string{"GO-2025-0001", "GO-2025-0002"} {
		if len(scan.Findings[id]) != 1 || scan.Findings[id][0].Level != govulncheckLevelPackage {
			t.Fatalf("finding %s not merged: %+v", id, scan.Findings[id])
		}
	}
	text := RenderGovulncheck(env.Advisory, scan)
	for _, want := range []string{
		"patterns=./cmd/... ./pkg/... roots_failed=./build/... modules=2",
		"CVE-2025-0001: level=package",
		"other findings: 1",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("canonical text missing %q:\n%s", want, text)
		}
	}

	lines := readFakeGovulncheckLog(t, logPath)
	rootPatterns := []string{"./...", "./build/...", "./cmd/...", "./pkg/..."}
	seen := map[string]int{}
	scans := 0
	for i := range lines {
		if !strings.HasPrefix(lines[i], "ARGV:") || !strings.Contains(lines[i], "-json") {
			continue
		}
		scans++
		matched := 0
		for _, want := range rootPatterns {
			if strings.Contains(lines[i], want) {
				seen[want]++
				matched++
			}
		}
		if matched != 1 {
			t.Fatalf("scan invoked more than one root at once: %q", lines[i])
		}
		if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "ENV:") {
			t.Fatalf("scan invocation did not log its environment: %v", lines[i:min(i+2, len(lines))])
		}
		for _, want := range []string{"GOOS=linux", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOFLAGS=-mod=vendor", "GOCACHE=" + filepath.Join(cache, "govulncheck-gocache")} {
			if !strings.Contains(lines[i+1], want) {
				t.Fatalf("scan environment missing %q: %q", want, lines[i+1])
			}
		}
	}
	if scans != 4 {
		t.Fatalf("scan invocations = %d, want ./... plus three roots: %v", scans, lines)
	}
	for _, want := range rootPatterns {
		if seen[want] != 1 {
			t.Fatalf("root %s invoked %d times, want once: %v", want, seen[want], lines)
		}
	}
	if _, err := os.Stat(filepath.Join(cache, "govulncheck-gocache")); !os.IsNotExist(err) {
		t.Fatalf("GOCACHE was not removed: %v", err)
	}

	// The sidecar must replay the partial scan exactly.
	cached := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
	if cached.Status != govulncheckStatusOK || cached.Patterns != scan.Patterns ||
		!reflect.DeepEqual(cached.FailedRoots, scan.FailedRoots) || !reflect.DeepEqual(cached.Roots, scan.Roots) ||
		!reflect.DeepEqual(cached.Findings, scan.Findings) || !reflect.DeepEqual(cached.Modules, scan.Modules) {
		t.Fatalf("cache replay differs:\nfirst=%+v\ncached=%+v", scan, cached)
	}
	if got := RenderGovulncheck(env.Advisory, cached); got != text {
		t.Fatalf("cached render differs:\n--- first ---\n%s\n--- cached ---\n%s", text, got)
	}
	after := 0
	for _, line := range readFakeGovulncheckLog(t, logPath) {
		if strings.HasPrefix(line, "ARGV:") && strings.Contains(line, "-json") {
			after++
		}
	}
	if after != scans {
		t.Fatalf("cache replay ran govulncheck again: %d scans, want %d", after, scans)
	}
}

func TestRunGovulncheckRootTimeoutIsNotSuccess(t *testing.T) {
	repo := govulncheckRootsRepo(t)
	cache := t.TempDir()
	script := "case \" $* \" in\n" +
		"  *\" ./... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nThere are errors with the provided package patterns\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./build/... \"*)\n" +
		"    printf 'govulncheck: loading packages: \\nbuild tools do not compile\\n' >&2\n" +
		"    exit 1;;\n" +
		"  *\" ./cmd/... \"*)\n" +
		"    cat <<'GOVULNCHECK_STREAM'\n" + govulncheckCanned + "GOVULNCHECK_STREAM\n;;\n" +
		"  *\" ./pkg/... \"*)\n" +
		"    sleep 5;;\n" +
		"esac\n" +
		"exit 0\n"
	bin, _ := writeGovulncheckFake(t, t.TempDir(), script)
	cfg := GovulncheckConfig{Bin: bin, Timeout: 500 * time.Millisecond}
	scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache, Advisory: &Advisory{ID: "CVE-2025-0001"}}, cfg, GovulncheckDeciding, nil)
	if scan.Status != govulncheckStatusTimeout {
		t.Fatalf("root phase cut by its budget = %s (%s), want timeout", scan.Status, scan.Reason)
	}
	key := govulncheckTestKey(t, repo, cfg, "")
	entryPath, _ := govulncheckCachePaths(cache, key)
	if _, err := os.Stat(entryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a timed-out root phase published a measurement at %s", entryPath)
	}
}

func TestRunGovulncheckRootPhaseWithoutStartIsNotCached(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	cache := t.TempDir()
	script := "case \" $* \" in\n" +
		"  *\" ./... \"*)\n" +
		"    rm -f \"$0\"\n" +
		"    printf 'govulncheck: loading packages: \\nfull pattern failed\\n' >&2\n" +
		"    exit 1;;\n" +
		"esac\n" +
		"exit 1\n"
	bin, _ := writeGovulncheckFake(t, t.TempDir(), script)
	cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
	scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache}, cfg, GovulncheckDeciding, nil)
	if scan.Status != govulncheckStatusFailed {
		t.Fatalf("root phase without a started attempt = %s (%s)", scan.Status, scan.Reason)
	}
	key := govulncheckTestKey(t, repo, cfg, "")
	_, failedPath := govulncheckCachePaths(cache, key)
	if _, err := os.Stat(failedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a root phase that never started was cached: %v", err)
	}
}

func TestRunGovulncheckAllRootsFail(t *testing.T) {
	repo := govulncheckRootsRepo(t)
	cache := t.TempDir()
	script := "printf 'govulncheck: loading packages: \\n' >&2\n" +
		"case \" $* \" in\n" +
		"  *\" ./... \"*) echo 'full pattern failed' >&2;;\n" +
		"  *\" ./build/... \"*) echo 'build tools do not compile' >&2;;\n" +
		"  *\" ./cmd/... \"*) echo 'cmd tools do not compile' >&2;;\n" +
		"  *\" ./pkg/... \"*) echo 'pkg tools do not compile' >&2;;\n" +
		"esac\n" +
		"exit 1\n"
	bin, _ := writeGovulncheckFake(t, t.TempDir(), script)
	env := Env{Repo: repo, CacheDir: cache, Advisory: &Advisory{ID: "CVE-2025-0001"}}

	scan := RunGovulncheck(context.Background(), env, GovulncheckConfig{Bin: bin, Timeout: time.Minute}, GovulncheckDeciding, nil)
	if scan.Status != govulncheckStatusFailed {
		t.Fatalf("status = %q, want failed", scan.Status)
	}
	if !reflect.DeepEqual(scan.FailedRoots, []string{"./build/...", "./cmd/...", "./pkg/..."}) {
		t.Fatalf("failed roots = %v", scan.FailedRoots)
	}
	if scan.Reason != "build tools do not compile" {
		t.Fatalf("reason = %q, want the first informative root error", scan.Reason)
	}
	if strings.Contains(scan.Reason, "loading packages:") {
		t.Fatalf("reason kept the packaging marker: %q", scan.Reason)
	}
	if len(scan.Reason) > govulncheckReasonLimit {
		t.Fatalf("reason is %d bytes, want <= %d", len(scan.Reason), govulncheckReasonLimit)
	}
}

func TestRunGovulncheckUnavailable(t *testing.T) {
	env := Env{Repo: t.TempDir(), CacheDir: t.TempDir()}
	scan := RunGovulncheck(context.Background(), env, GovulncheckConfig{Bin: filepath.Join(t.TempDir(), "missing-govulncheck")}, GovulncheckDeciding, nil)
	if scan.Status != govulncheckStatusUnavailable || scan.Reason != "govulncheck binary not found" {
		t.Fatalf("unavailable scan = %+v", scan)
	}

	noCache := RunGovulncheck(context.Background(), Env{Repo: t.TempDir()}, GovulncheckConfig{Bin: "/bin/true"}, GovulncheckDeciding, nil)
	if noCache.Status != govulncheckStatusFailed || noCache.Reason != "govulncheck needs a cache directory" {
		t.Fatalf("no-cache scan = %+v", noCache)
	}
}

func govulncheckSymbolScan(id, entryFile string) *GovulncheckScan {
	trace := []GovulncheckFrame{
		{Module: "example.com/dep", Package: "example.com/dep/pkg", Function: "Run", File: "pkg/run.go", Line: 10},
		{Module: "example.com/dep", Package: "example.com/dep/pkg", Function: "Serve", File: entryFile, Line: 3},
	}
	return &GovulncheckScan{
		Status:   govulncheckStatusOK,
		Modules:  map[string]string{"example.com/dep": "v1.0.0"},
		OSV:      map[string]GovulncheckOSV{id: {}},
		Findings: map[string][]GovulncheckFinding{id: {{Level: govulncheckLevelSymbol, Trace: trace, Entry: govulncheckFrameEntry(trace[1], "/snapshot")}}},
	}
}

func TestCheckGovulncheckReachableAndUnreachable(t *testing.T) {
	const id = "GO-2025-0001"
	adv := &Advisory{ID: id}
	check := func(env Env, kind CheckKind) (VerifyStatus, string) {
		return CheckClaim(context.Background(), env, &Claim{Check: kind, Subject: id})
	}

	firstParty := Env{Advisory: adv, GovulncheckScan: govulncheckSymbolScan(id, "cmd/server.go")}
	if status, reason := check(firstParty, CheckGovulncheckReachable); status != StatusVerified {
		t.Fatalf("reachable = %s (%s)", status, reason)
	} else if !strings.Contains(reason, id) || !strings.Contains(reason, "cmd/server.go:3") {
		t.Fatalf("reachable reason lacks the id or entry: %s", reason)
	}
	if status, reason := check(firstParty, CheckGovulncheckUnreachable); status != StatusRefuted {
		t.Fatalf("unreachable on a first-party symbol = %s (%s)", status, reason)
	}

	for _, entry := range []string{"vendor/example.com/dep/x.go", "pkg/run_test.go"} {
		env := Env{Advisory: adv, GovulncheckScan: govulncheckSymbolScan(id, entry)}
		if status, reason := check(env, CheckGovulncheckReachable); status != StatusRefuted {
			t.Fatalf("reachable with entry %q = %s (%s)", entry, status, reason)
		}
		if status, reason := check(env, CheckGovulncheckUnreachable); status != StatusUnverified {
			t.Fatalf("unreachable with entry %q = %s (%s), want ambiguous", entry, status, reason)
		}
	}

	packageLevel := &GovulncheckScan{
		Status: govulncheckStatusOK,
		OSV:    map[string]GovulncheckOSV{id: {}},
		Findings: map[string][]GovulncheckFinding{id: {{
			Level: govulncheckLevelPackage,
			Trace: []GovulncheckFrame{{Module: "example.com/dep", Package: "example.com/dep/pkg"}},
			Entry: govulncheckEntryNone,
		}}},
	}
	env := Env{Advisory: adv, GovulncheckScan: packageLevel}
	if status, reason := check(env, CheckGovulncheckReachable); status != StatusRefuted {
		t.Fatalf("reachable on package level = %s (%s)", status, reason)
	}
	if status, reason := check(env, CheckGovulncheckUnreachable); status != StatusVerified {
		t.Fatalf("unreachable on package level = %s (%s)", status, reason)
	}

	partial := *packageLevel
	partial.FailedRoots = []string{"./build/...", "./cluster/..."}
	partialEnv := Env{Advisory: adv, GovulncheckScan: &partial}
	for _, kind := range []CheckKind{CheckGovulncheckReachable, CheckGovulncheckUnreachable} {
		status, reason := check(partialEnv, kind)
		if status != StatusUnverified {
			t.Fatalf("%s on a partial scan = %s (%s), want unverified", kind, status, reason)
		}
		if reason != "govulncheck did not scan: ./build/..., ./cluster/..." {
			t.Fatalf("%s partial scan reason = %q", kind, reason)
		}
	}

	none := Env{Advisory: adv, GovulncheckScan: &GovulncheckScan{Status: govulncheckStatusOK, OSV: map[string]GovulncheckOSV{}, Findings: map[string][]GovulncheckFinding{}}}
	if status, reason := check(none, CheckGovulncheckUnreachable); status != StatusUnverified ||
		!strings.Contains(reason, "not loaded or not affected") {
		t.Fatalf("unreachable level=none = %s (%s)", status, reason)
	}

	pluginAdv := &Advisory{ID: id, Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/gen",
		ImportPaths: []string{"example.com/gen/plugin/unmarshal"},
	}}}
	pluginEnv := Env{Advisory: pluginAdv, GovulncheckScan: packageLevel}
	if status, reason := check(pluginEnv, CheckGovulncheckUnreachable); status != StatusUnverified ||
		reason != govulncheckGeneratorReason {
		t.Fatalf("plugin guard without source = %s (%s)", status, reason)
	}
	// The same plugin path with readable ordinary source is not a generator:
	// the module- or package-level finding proves unreachable as usual.
	ordinaryDir := t.TempDir()
	writeLeanTriageFile(t, ordinaryDir, "plugin/unmarshal/unmarshal.go", "package unmarshal\n\nfunc Emit() {}\n")
	ordinaryEnv := Env{
		Advisory:        pluginAdv,
		GovulncheckScan: packageLevel,
		Sources:         &ModuleSources{Dirs: map[string]string{"example.com/gen": ordinaryDir}},
	}
	if status, reason := check(ordinaryEnv, CheckGovulncheckUnreachable); status != StatusVerified {
		t.Fatalf("ordinary plugin source = %s (%s), want the graph fact", status, reason)
	}

	unavailable := Env{Advisory: adv, GovulncheckScan: &GovulncheckScan{Status: govulncheckStatusUnavailable, Reason: "govulncheck binary not found"}}
	if status, reason := check(unavailable, CheckGovulncheckUnreachable); status != StatusUnverified ||
		!strings.Contains(reason, "status=unavailable") {
		t.Fatalf("unavailable scan check = %s (%s)", status, reason)
	}

	if status, reason := CheckClaim(context.Background(), firstParty, &Claim{Check: CheckGovulncheckReachable, Subject: "CVE-2025-0001"}); status != StatusUnverified ||
		reason != "subject is not an id of this advisory" {
		t.Fatalf("foreign subject = %s (%s)", status, reason)
	}
}

// TestGovulncheckGeneratorOnly distinguishes a real source generator from an
// ordinary plugin package whose call-graph silence is evidence. The same
// plugin path keeps, loses and keeps the exclusion with generator source,
// readable ordinary source and unavailable source respectively.
func TestGovulncheckGeneratorOnly(t *testing.T) {
	const (
		id      = "GO-2025-0002"
		module  = "example.com/gen"
		pkgPath = "example.com/gen/plugin/unmarshal"
	)
	adv := &Advisory{ID: id, Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     module,
		ImportPaths: []string{pkgPath},
	}}}
	graph := &ModuleGraph{Modules: []Module{{Path: module, Version: "v1.0.0"}}}
	packageLevel := &GovulncheckScan{
		Status: govulncheckStatusOK,
		OSV:    map[string]GovulncheckOSV{id: {}},
		Findings: map[string][]GovulncheckFinding{id: {{
			Level: govulncheckLevelPackage,
			Trace: []GovulncheckFrame{{Module: module, Package: pkgPath}},
			Entry: govulncheckEntryNone,
		}}},
	}
	none := &GovulncheckScan{
		Status:   govulncheckStatusOK,
		Modules:  map[string]string{"example.com/app": ""},
		OSV:      map[string]GovulncheckOSV{},
		Findings: map[string][]GovulncheckFinding{},
	}
	source := func(files map[string]string) *ModuleSources {
		t.Helper()
		dir := t.TempDir()
		for name, body := range files {
			writeLeanTriageFile(t, dir, filepath.Join("plugin", "unmarshal", name), body)
		}
		return &ModuleSources{
			Dirs:     map[string]string{module: dir},
			Versions: map[string]string{module: "v1.0.0"},
		}
	}
	envFor := func(a *Advisory, sources *ModuleSources) Env {
		return Env{Advisory: a, Sources: sources, Graph: graph, GovulncheckScan: packageLevel}
	}
	check := func(env Env) (VerifyStatus, string) {
		t.Helper()
		return CheckClaim(context.Background(), env, &Claim{Check: CheckGovulncheckUnreachable, Subject: id})
	}

	t.Run("generator source forms keep the exclusion", func(t *testing.T) {
		files := map[string]string{
			"format.go":    "package unmarshal\n\nimport \"go/format\"\n\nvar _ = format.Source\n",
			"printer.go":   "package unmarshal\n\nimport \"go/printer\"\n\nvar _ = printer.Fprint\n",
			"template.go":  "package unmarshal\n\nimport \"text/template\"\n\nvar _ = template.New\n",
			"asttoken.go":  "package unmarshal\n\nimport (\n\t\"go/ast\"\n\t\"go/token\"\n)\n\nvar _ = ast.NewIdent\nvar _ token.Pos\n",
			"generated.go": "// Code generated by protoc-gen-go. DO NOT EDIT.\n\npackage unmarshal\n",
		}
		for name, body := range files {
			t.Run(name, func(t *testing.T) {
				env := envFor(adv, source(map[string]string{name: body}))
				if !govulncheckGeneratorOnly(context.Background(), env, adv) {
					t.Fatalf("%s did not keep the generator exclusion", name)
				}
				if status, reason := check(env); status != StatusUnverified || reason != govulncheckGeneratorReason {
					t.Fatalf("%s graph claim = %s (%s), want the generator reason", name, status, reason)
				}
				env.GovulncheckScan = none
				if status, reason := check(env); status != StatusUnverified || reason != govulncheckGeneratorReason {
					t.Fatalf("%s level=none claim = %s (%s), want the generator reason", name, status, reason)
				}
			})
		}
	})

	t.Run("ordinary source releases the exclusion on both negative paths", func(t *testing.T) {
		env := envFor(adv, source(map[string]string{"emit.go": "package unmarshal\n\nfunc Emit() {}\n"}))
		if govulncheckGeneratorOnly(context.Background(), env, adv) {
			t.Fatal("readable ordinary plugin source kept the generator exclusion")
		}
		if status, reason := check(env); status != StatusVerified {
			t.Fatalf("module-level finding = %s (%s), want the graph fact", status, reason)
		}
		env.GovulncheckScan = none
		status, reason := check(env)
		if status != StatusVerified || reason != "govulncheck's build graph does not contain module "+module {
			t.Fatalf("level=none = %s (%s), want the absent-module fact", status, reason)
		}
	})

	t.Run("unavailable source keeps the exclusion", func(t *testing.T) {
		env := envFor(adv, &ModuleSources{})
		if !govulncheckGeneratorOnly(context.Background(), env, adv) {
			t.Fatal("unavailable plugin source released the generator exclusion")
		}
		if status, reason := check(env); status != StatusUnverified || reason != govulncheckGeneratorReason {
			t.Fatalf("module-level finding with unavailable source = %s (%s), want the generator reason", status, reason)
		}
		env.GovulncheckScan = none
		if status, reason := check(env); status != StatusUnverified || reason != govulncheckGeneratorReason {
			t.Fatalf("level=none with unavailable source = %s (%s), want the generator reason", status, reason)
		}
	})

	t.Run("test-only generator import beside ordinary source releases it", func(t *testing.T) {
		env := envFor(adv, source(map[string]string{
			"emit.go":      "package unmarshal\n\nfunc Emit() {}\n",
			"emit_test.go": "package unmarshal\n\nimport \"go/format\"\n\nvar _ = format.Source\n",
		}))
		if govulncheckGeneratorOnly(context.Background(), env, adv) {
			t.Fatal("a test-only generator import kept the exclusion")
		}
		if status, reason := check(env); status != StatusVerified {
			t.Fatalf("module-level finding = %s (%s), want the graph fact", status, reason)
		}
	})

	t.Run("mixed plugin and non-plugin paths release it", func(t *testing.T) {
		mixed := &Advisory{ID: id, Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     module,
			ImportPaths: []string{pkgPath, module + "/pkg"},
		}}}
		env := envFor(mixed, source(map[string]string{
			"format.go": "package unmarshal\n\nimport \"go/format\"\n\nvar _ = format.Source\n",
		}))
		if govulncheckGeneratorOnly(context.Background(), env, mixed) {
			t.Fatal("a mixed plugin/non-plugin advisory kept the exclusion")
		}
		if status, reason := check(env); status != StatusVerified {
			t.Fatalf("module-level finding = %s (%s), want the graph fact", status, reason)
		}
	})

	t.Run("half the ast/token pair in separate files does not qualify", func(t *testing.T) {
		env := envFor(adv, source(map[string]string{
			"ast.go":   "package unmarshal\n\nimport \"go/ast\"\n\nvar _ = ast.NewIdent\n",
			"token.go": "package unmarshal\n\nimport \"go/token\"\n\nvar _ token.Pos\n",
		}))
		if govulncheckGeneratorOnly(context.Background(), env, adv) {
			t.Fatal("split go/ast and go/token imports kept the exclusion")
		}
	})

	t.Run("the first plugin package decides", func(t *testing.T) {
		two := &Advisory{ID: id, Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     module,
			ImportPaths: []string{pkgPath, module + "/plugin/other"},
		}}}
		dir := t.TempDir()
		writeLeanTriageFile(t, dir, "plugin/unmarshal/emit.go", "package unmarshal\n\nfunc Emit() {}\n")
		writeLeanTriageFile(t, dir, "plugin/other/gen.go", "package other\n\nimport \"go/format\"\n\nvar _ = format.Source\n")
		env := envFor(two, &ModuleSources{
			Dirs:     map[string]string{module: dir},
			Versions: map[string]string{module: "v1.0.0"},
		})
		if govulncheckGeneratorOnly(context.Background(), env, two) {
			t.Fatal("a later generator package overrode the first ordinary package")
		}
	})

	t.Run("cancellation is not proof of ordinary source", func(t *testing.T) {
		env := envFor(adv, source(map[string]string{"emit.go": "package unmarshal\n\nfunc Emit() {}\n"}))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if !govulncheckGeneratorOnly(ctx, env, adv) {
			t.Fatal("cancellation released the generator exclusion")
		}
	})
}

func TestGovulncheckFailedTextIsNotEvidence(t *testing.T) {
	const id = "GO-2025-0001"
	claim := Claim{Check: CheckGovulncheckUnreachable, Subject: id, Role: RoleDecisive}
	failed := Observation{
		ID:   "gov-1",
		Kind: KindGovulncheck,
		Result: "govulncheck status=failed reason=/cache/govulncheck/" + id + ": level=package\n" +
			id + ": level=package",
	}
	if observationSupports(claim, failed) {
		t.Fatal("a failed diagnostic with an advisory-level line supported a graph claim")
	}
	ok := Observation{
		ID:     "gov-1",
		Kind:   KindGovulncheck,
		Result: "govulncheck status=ok db=file:///db tool=v1.9.0 go=go1.26.1 patterns=./... modules=1\n" + id + ": level=package",
	}
	if !observationSupports(claim, ok) {
		t.Fatal("a finished scan with the advisory line did not support the claim")
	}
}

func TestCheckGovulncheckUnreachablePartialScan(t *testing.T) {
	const id = "GO-2025-0001"
	scan := &GovulncheckScan{
		Status:      govulncheckStatusOK,
		FailedRoots: []string{"./cmd/...", "./pkg/..."},
		OSV:         map[string]GovulncheckOSV{id: {}},
		Findings: map[string][]GovulncheckFinding{id: {{
			Level: govulncheckLevelModule,
			Trace: []GovulncheckFrame{{Module: "example.com/dep"}},
			Entry: govulncheckEntryNone,
		}}},
	}
	status, reason := CheckClaim(context.Background(),
		Env{Advisory: &Advisory{ID: id}, GovulncheckScan: scan},
		&Claim{Check: CheckGovulncheckUnreachable, Subject: id})
	if status != StatusUnverified {
		t.Fatalf("unreachable on a partial scan = %s (%s), want unverified", status, reason)
	}
	if reason != "govulncheck did not scan: ./cmd/..., ./pkg/..." {
		t.Fatalf("partial scan reason = %q", reason)
	}
}

// TestGovulncheckOutsideBuildGraph covers the one negative a finished scan can
// establish when the advisory package's module is not built at all: the module
// inventory excludes every affected package and no covered id has any finding.
// The reason names the providing module when the product graph or the scanned
// inventory resolves the package, and otherwise names the unresolved package.
// A module that is loaded, a finding under any alias or related id, a missing
// advisory module, a failed root and a reachable claim all keep the weaker
// outcome.
func TestGovulncheckOutsideBuildGraph(t *testing.T) {
	const (
		id     = "CVE-2024-0001"
		module = "golang.org/x/text"
		absent = "govulncheck's build graph does not contain module " + module
		weaker = "module not loaded or not affected per govulncheck"
	)
	advisory := func(packagePath string) *Advisory {
		return &Advisory{
			ID:      id,
			Aliases: []string{"GO-2024-0001"},
			Related: []string{"GO-2024-0002"},
			Affected: []AffectedPackage{{
				Ecosystem:   "Go",
				Package:     packagePath,
				ImportPaths: []string{module + "/language"},
			}},
		}
	}
	complete := func(modules map[string]string) *GovulncheckScan {
		return &GovulncheckScan{
			Status:   govulncheckStatusOK,
			Patterns: "./...",
			Modules:  modules,
			OSV:      map[string]GovulncheckOSV{},
			Findings: map[string][]GovulncheckFinding{},
		}
	}
	unrelated := map[string]string{"example.com/app": "", "example.com/unrelated": "v1.0.0"}
	productGraph := func(modules ...string) *ModuleGraph {
		g := &ModuleGraph{}
		for _, path := range modules {
			g.Modules = append(g.Modules, Module{Path: path, Version: "v1.0.0"})
		}
		return g
	}
	checkWith := func(adv *Advisory, graph *ModuleGraph, scan *GovulncheckScan, kind CheckKind) (VerifyStatus, string) {
		t.Helper()
		return CheckClaim(context.Background(), Env{Advisory: adv, Graph: graph, GovulncheckScan: scan},
			&Claim{Check: kind, Subject: id})
	}
	check := func(adv *Advisory, scan *GovulncheckScan, kind CheckKind) (VerifyStatus, string) {
		t.Helper()
		return checkWith(adv, nil, scan, kind)
	}

	t.Run("absent module with every covered id at level none", func(t *testing.T) {
		status, reason := checkWith(advisory(module), productGraph(module), complete(unrelated), CheckGovulncheckUnreachable)
		if status != StatusVerified || reason != absent {
			t.Fatalf("unreachable = %s (%s), want verified with %q", status, reason, absent)
		}
	})

	t.Run("sub-package of a graph module names the module", func(t *testing.T) {
		status, reason := checkWith(advisory(module+"/language"), productGraph(module), complete(unrelated), CheckGovulncheckUnreachable)
		if status != StatusVerified || reason != absent {
			t.Fatalf("unreachable = %s (%s), want verified with %q", status, reason, absent)
		}
	})

	t.Run("longest graph prefix names the closest module", func(t *testing.T) {
		status, reason := checkWith(advisory("example.com/m/sub/pkg"),
			productGraph("example.com/m", "example.com/m/sub"), complete(unrelated), CheckGovulncheckUnreachable)
		want := "govulncheck's build graph does not contain module example.com/m/sub"
		if status != StatusVerified || reason != want {
			t.Fatalf("unreachable = %s (%s), want verified with %q", status, reason, want)
		}
	})

	t.Run("unresolved advisory package names the package", func(t *testing.T) {
		want := "govulncheck's build graph does not contain a module providing example.com/unknown/pkg"
		for _, graph := range []*ModuleGraph{nil, productGraph(module)} {
			status, reason := checkWith(advisory("example.com/unknown/pkg"), graph, complete(unrelated), CheckGovulncheckUnreachable)
			if status != StatusVerified || reason != want {
				t.Fatalf("unreachable with graph %+v = %s (%s), want verified with %q", graph, status, reason, want)
			}
		}
	})

	t.Run("graph module present in the scan keeps the weaker reason", func(t *testing.T) {
		modules := map[string]string{"example.com/app": "", module: "v0.3.7"}
		status, reason := checkWith(advisory(module+"/language"), productGraph(module), complete(modules), CheckGovulncheckUnreachable)
		if status != StatusUnverified || reason != weaker {
			t.Fatalf("unreachable = %s (%s), want the established reason", status, reason)
		}
	})

	t.Run("multiple absent modules name the sorted first", func(t *testing.T) {
		multi := advisory("example.org/zeta")
		multi.Affected = append(multi.Affected,
			AffectedPackage{Ecosystem: "Go", Package: "example.org/alpha"})
		status, reason := checkWith(multi, productGraph("example.org/zeta", "example.org/alpha"),
			complete(unrelated), CheckGovulncheckUnreachable)
		want := "govulncheck's build graph does not contain module example.org/alpha"
		if status != StatusVerified || reason != want {
			t.Fatalf("unreachable = %s (%s), want verified with %q", status, reason, want)
		}
	})

	t.Run("one loaded entry leaves the other entry covered", func(t *testing.T) {
		multi := advisory(module)
		multi.Affected = append(multi.Affected,
			AffectedPackage{Ecosystem: "Go", Package: "example.com/also-absent"})
		modules := map[string]string{"example.com/app": "", module: "v0.3.7"}
		status, reason := check(multi, complete(modules), CheckGovulncheckUnreachable)
		want := "govulncheck's build graph does not contain a module providing example.com/also-absent"
		if status != StatusVerified || reason != want {
			t.Fatalf("unreachable = %s (%s), want the absent sibling entry with %q", status, reason, want)
		}
	})

	t.Run("module in the graph without a finding", func(t *testing.T) {
		modules := map[string]string{"example.com/app": "", module: "v0.3.7"}
		status, reason := check(advisory(module), complete(modules), CheckGovulncheckUnreachable)
		if status != StatusUnverified || reason != weaker {
			t.Fatalf("unreachable = %s (%s), want the established reason", status, reason)
		}
	})

	t.Run("advisory sub-package provided by a loaded module", func(t *testing.T) {
		modules := map[string]string{"example.com/app": "", "example.com/dep": "v1.0.0"}
		status, reason := check(advisory("example.com/dep/content"), complete(modules), CheckGovulncheckUnreachable)
		if status != StatusUnverified || reason != weaker {
			t.Fatalf("unreachable = %s (%s), want the established reason", status, reason)
		}
	})

	t.Run("sibling module sharing a prefix does not provide the package", func(t *testing.T) {
		modules := map[string]string{"example.com/app": "", "example.com/depot": "v1.0.0"}
		status, reason := checkWith(advisory("example.com/dep"), productGraph("example.com/dep"),
			complete(modules), CheckGovulncheckUnreachable)
		if status != StatusVerified || reason != "govulncheck's build graph does not contain module example.com/dep" {
			t.Fatalf("unreachable = %s (%s), want the absent-module fact", status, reason)
		}
	})

	t.Run("another covered id has a finding", func(t *testing.T) {
		scan := complete(unrelated)
		scan.OSV["GO-2024-0002"] = GovulncheckOSV{PackageLevel: true}
		scan.Findings["GO-2024-0002"] = []GovulncheckFinding{{
			Level: govulncheckLevelModule,
			Trace: []GovulncheckFrame{{Module: "example.com/unrelated"}},
			Entry: govulncheckEntryNone,
		}}
		status, reason := check(advisory(module), scan, CheckGovulncheckUnreachable)
		if status != StatusUnverified || reason != weaker {
			t.Fatalf("unreachable with a related finding = %s (%s), want the established reason", status, reason)
		}
	})

	t.Run("package-wide record for another covered id", func(t *testing.T) {
		scan := complete(unrelated)
		scan.OSV["GO-2024-0001"] = GovulncheckOSV{PackageLevel: true}
		scan.Findings["GO-2024-0001"] = []GovulncheckFinding{{
			Level: govulncheckLevelPackage,
			Trace: []GovulncheckFrame{{Module: module, Package: module + "/language"}},
			Entry: govulncheckEntryNone,
		}}
		status, reason := check(advisory(module), scan, CheckGovulncheckUnreachable)
		if status != StatusUnverified || reason != weaker {
			t.Fatalf("unreachable with the alias finding = %s (%s), want the established reason", status, reason)
		}
	})

	t.Run("no affected Go package", func(t *testing.T) {
		advisories := []*Advisory{
			{ID: id},
			{ID: id, Affected: []AffectedPackage{{Ecosystem: "npm", Package: module}}},
			{ID: id, Affected: []AffectedPackage{{Ecosystem: "Go", Package: "  "}}},
		}
		for _, adv := range advisories {
			status, reason := check(adv, complete(unrelated), CheckGovulncheckUnreachable)
			if status != StatusUnverified || reason != weaker {
				t.Fatalf("advisory %+v = %s (%s), want the established reason", adv, status, reason)
			}
		}
	})

	t.Run("failed root", func(t *testing.T) {
		scan := complete(unrelated)
		scan.FailedRoots = []string{"./cmd/...", "./pkg/..."}
		status, reason := check(advisory(module), scan, CheckGovulncheckUnreachable)
		if status != StatusUnverified || reason != "govulncheck did not scan: ./cmd/..., ./pkg/..." {
			t.Fatalf("unreachable on a partial scan = %s (%s)", status, reason)
		}
	})

	t.Run("generator advisory is not proven absent", func(t *testing.T) {
		plugin := advisory(module)
		plugin.Affected[0].ImportPaths = []string{module + "/plugin"}
		status, reason := check(plugin, complete(unrelated), CheckGovulncheckUnreachable)
		if status != StatusUnverified || reason != govulncheckGeneratorReason {
			t.Fatalf("unreachable for a generator = %s (%s), want the generator reason", status, reason)
		}
	})

	t.Run("reachable on the same evidence stays refuted", func(t *testing.T) {
		status, reason := check(advisory(module), complete(unrelated), CheckGovulncheckReachable)
		if status != StatusRefuted || !strings.Contains(reason, "level=none") {
			t.Fatalf("reachable = %s (%s), want the established refutation", status, reason)
		}
	})
}

// TestSynthesizedGovulncheckOutsideBuildGraph runs the verifier-driven
// synthesis on a replayable fake stream: the negative cites the measured scan,
// and no claim is synthesized when the module is loaded, when the scan is
// partial, or when the cited observation no longer replays.
func TestSynthesizedGovulncheckOutsideBuildGraph(t *testing.T) {
	const module = "golang.org/x/text"
	adv := &Advisory{
		ID:      "CVE-2024-0001",
		Aliases: []string{"GO-2024-0001"},
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     module,
			ImportPaths: []string{module + "/language"},
		}},
	}
	const header = `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","db":"https://vuln.go.dev","db_last_modified":"2026-11-24T15:56:00Z"}}
`
	const absentStream = header + `{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"example.com/app","version":""},{"path":"example.com/unrelated","version":"v1.0.0"}],"roots":["example.com/app"]}}
`
	const presentStream = header + `{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"example.com/app","version":""},{"path":"` + module + `","version":"v0.3.7"}],"roots":["example.com/app"]}}
`
	const reason = "govulncheck's build graph does not contain module " + module

	// synthesize measures the stream and runs the same verifier the answer
	// path uses.
	synthesize := func(t *testing.T, repo string, bin string) []Claim {
		t.Helper()
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		env := Env{
			Repo:        repo,
			CacheDir:    t.TempDir(),
			Advisory:    adv,
			Graph:       &ModuleGraph{Modules: []Module{{Path: module, Version: "v0.3.7"}}},
			Govulncheck: cfg,
		}
		scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusOK {
			t.Fatalf("scan = %s (%s)", scan.Status, scan.Reason)
		}
		env.GovulncheckScan = scan
		o := govulncheckObservation("gov-1", adv, scan)
		return appendSynthesizedGovulncheckClaims(context.Background(), env, adv, nil,
			map[string]Observation{o.ID: o})
	}

	t.Run("absent module", func(t *testing.T) {
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), absentStream)
		claims := synthesize(t, t.TempDir(), bin)
		if len(claims) != 2 {
			t.Fatalf("claims = %+v, want one per covered id", claims)
		}
		for _, c := range claims {
			if c.Check != CheckGovulncheckUnreachable || c.Status != StatusVerified || c.Reason != reason {
				t.Fatalf("synthesized claim = %+v", c)
			}
			if !reflect.DeepEqual(c.Observations, []string{"gov-1"}) {
				t.Fatalf("synthesized claim does not cite the scan: %+v", c)
			}
			if !strings.HasSuffix(c.ID, "-gvc") {
				t.Fatalf("synthesized claim id = %q", c.ID)
			}
		}
	})

	t.Run("module present without findings", func(t *testing.T) {
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), presentStream)
		if claims := synthesize(t, t.TempDir(), bin); len(claims) != 0 {
			t.Fatalf("claims = %+v, want none for a loaded module", claims)
		}
	})

	t.Run("partial root", func(t *testing.T) {
		repo := govulncheckRootsRepo(t)
		script := "case \" $* \" in\n" +
			"  *\" ./... \"*)\n" +
			"    printf 'govulncheck: loading packages: \\nThere are errors with the provided package patterns\\n' >&2\n" +
			"    exit 1;;\n" +
			"  *\" ./build/... \"*)\n" +
			"    printf 'govulncheck: loading packages: \\nbuild tools do not compile\\n' >&2\n" +
			"    exit 1;;\n" +
			"  *\" ./cmd/... \"*)\n" +
			"    printf '%s\\n' '" + absentStream + "';;\n" +
			"  *\" ./pkg/... \"*)\n" +
			"    printf '%s\\n' '" + absentStream + "';;\n" +
			"esac\n" +
			"exit 0\n"
		bin, _ := writeGovulncheckFake(t, t.TempDir(), script)
		claims := synthesize(t, repo, bin)
		if len(claims) != 0 {
			t.Fatalf("claims = %+v, want none for a partial scan", claims)
		}
	})

	t.Run("observation fails replay", func(t *testing.T) {
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), absentStream)
		cache := t.TempDir()
		cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
		env := Env{
			Repo:        t.TempDir(),
			CacheDir:    cache,
			Advisory:    adv,
			Graph:       &ModuleGraph{Modules: []Module{{Path: module, Version: "v0.3.7"}}},
			Govulncheck: cfg,
		}
		scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
		if scan.Status != govulncheckStatusOK {
			t.Fatalf("scan = %s (%s)", scan.Status, scan.Reason)
		}
		env.GovulncheckScan = scan
		o := govulncheckObservation("gov-1", adv, scan)
		if err := os.RemoveAll(cache); err != nil {
			t.Fatal(err)
		}
		claims := appendSynthesizedGovulncheckClaims(context.Background(), env, adv, nil,
			map[string]Observation{o.ID: o})
		if len(claims) != 0 {
			t.Fatalf("claims = %+v, want none when the scan no longer replays", claims)
		}
	})
}

func TestVerifyClaimsGovulncheckSupportGate(t *testing.T) {
	repo := t.TempDir()
	cache := t.TempDir()
	bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
	cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
	env := Env{
		Repo:        repo,
		CacheDir:    cache,
		Advisory:    &Advisory{ID: "CVE-2024-2611", Related: []string{"GO-2025-3735"}},
		Govulncheck: cfg,
	}
	scan := RunGovulncheck(context.Background(), env, cfg, GovulncheckDeciding, nil)
	if scan.Status != govulncheckStatusOK {
		t.Fatalf("scan = %+v", scan)
	}
	env.GovulncheckScan = scan
	result := RenderGovulncheck(env.Advisory, scan)
	obs := map[string]Observation{
		"pre-1": {
			ID:     "pre-1",
			Kind:   KindGovulncheck,
			Args:   map[string]any{"modules": []string{"google.golang.org/protobuf"}},
			Result: result,
			Hash:   obsHashText(result),
		},
	}

	claims := VerifyClaims(context.Background(), env, []Claim{{
		ID:           "c1",
		Role:         RoleDecisive,
		Check:        CheckGovulncheckUnreachable,
		Subject:      "CVE-2024-2611",
		Observations: []string{"pre-1"},
	}}, obs)
	if len(claims) != 1 || claims[0].Status != StatusVerified {
		t.Fatalf("supported claim = %+v", claims)
	}

	unsupported := VerifyClaims(context.Background(), env, []Claim{{
		ID:           "c1",
		Role:         RoleDecisive,
		Check:        CheckGovulncheckUnreachable,
		Subject:      "CVE-2024-9999",
		Observations: []string{"pre-1"},
	}}, obs)
	if len(unsupported) != 1 || unsupported[0].Status != StatusUnverified ||
		unsupported[0].Reason != "no cited observation supports this check" {
		t.Fatalf("unsupported claim = %+v", unsupported)
	}

	tampered := map[string]Observation{"pre-1": {
		ID:     "pre-1",
		Kind:   KindGovulncheck,
		Args:   map[string]any{"modules": []string{"google.golang.org/protobuf"}},
		Result: result,
		Hash:   obsHashText(result + "tampered"),
	}}
	replayed := VerifyClaims(context.Background(), env, []Claim{{
		ID:           "c1",
		Role:         RoleDecisive,
		Check:        CheckGovulncheckUnreachable,
		Subject:      "CVE-2024-2611",
		Observations: []string{"pre-1"},
	}}, tampered)
	if len(replayed) != 1 || replayed[0].Status != StatusUnverified ||
		replayed[0].Reason != "observation does not replay" {
		t.Fatalf("tampered claim = %+v", replayed)
	}
}

func TestDecideGovulncheckForms(t *testing.T) {
	gv := func(id, subject string, check CheckKind) Claim {
		return Claim{ID: id, Role: RoleDecisive, Status: StatusVerified, Check: check, Subject: subject}
	}
	reachable := gv("gv1", "GO-2025-0001", CheckGovulncheckReachable)
	unreachable := gv("gv2", "GO-2025-0001", CheckGovulncheckUnreachable)
	lexical := Claim{
		ID: "c1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckOccurrence, Scope: ScopeFirstParty, Subject: "Run",
	}

	// Reachability is a call-path fact, not exploitability: on the bench the
	// non-exploitable cases are reachable too, so a reachable finding alone
	// must not decide vulnerable.
	vulnerable := Decide(CategoryVulnerable, []Claim{reachable})
	if vulnerable.Accepted {
		t.Fatalf("reachable alone decided vulnerable: %+v", vulnerable)
	}

	notReachable := Decide(CategoryCodeNotReachable, []Claim{unreachable})
	if !notReachable.Accepted || !reflect.DeepEqual(notReachable.Basis, []string{"govulncheck_unreachable"}) {
		t.Fatalf("form d = %+v", notReachable)
	}

	contradicted := Decide(CategoryVulnerable, []Claim{lexical, unreachable})
	if contradicted.Accepted {
		t.Fatalf("lexical reachability survived govulncheck: %+v", contradicted)
	}
	if !hasReason(contradicted.Reasons, "govulncheck finds no reachable vulnerable symbol (GO-2025-0001); lexical reachability contradicted") {
		t.Fatalf("contradiction reason = %v", contradicted.Reasons)
	}
	if len(contradicted.Basis) != 0 {
		t.Fatalf("rejected policy carries a basis: %v", contradicted.Basis)
	}

	both := Decide(CategoryVulnerable, []Claim{reachable, lexical})
	if !both.Accepted || !reflect.DeepEqual(both.Basis, []string{"govulncheck_reachable", "lexical:symbol_occurrence"}) {
		t.Fatalf("reachable plus lexical = %+v", both)
	}

	withSymbols := &Advisory{ID: "GO-2025-0001", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "example.com/dep", Symbols: []string{"ServeAgent"},
	}}}
	negativeContradicted := decide(CategoryCodeNotReachable, []Claim{unreachable, reachable}, withSymbols, nil)
	if negativeContradicted.Accepted {
		t.Fatalf("negative survived a reachable named symbol: %+v", negativeContradicted)
	}
	// A package-level record makes govulncheck mark every function of the
	// module vulnerable; a trace to any of them must not veto a lexical
	// negative (trivy calling docker's client, helm importing containerd).
	packageLevel := &Advisory{ID: "GO-2025-0002", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "example.com/dep",
	}}}
	importAbsent := Claim{ID: "c2", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckAbsence, Scope: ScopeFirstParty, Subject: "example.com/dep", Bound: true}
	symbolAbsent := Claim{ID: "c3", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckSymbolAbsent, Scope: ScopeFirstParty, Subject: "ServeAgent", Bound: true}
	if got := decide(CategoryCodeNotReachable, []Claim{reachable, importAbsent, symbolAbsent}, packageLevel, nil); !got.Accepted {
		t.Fatalf("package-level reachable trace vetoed a lexical negative: %+v", got)
	}
	if !hasReason(negativeContradicted.Reasons, "govulncheck finds a reachable vulnerable symbol (GO-2025-0001)") {
		t.Fatalf("negative contradiction reason = %v", negativeContradicted.Reasons)
	}
}

func hasReason(reasons []string, want string) bool {
	for _, reason := range reasons {
		if strings.Contains(reason, want) {
			return true
		}
	}
	return false
}

func TestPromptListsGovulncheckObservation(t *testing.T) {
	adv := &Advisory{ID: "CVE-2025-0001", Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/dep",
	}}}
	result := "govulncheck status=ok db=https://vuln.go.dev db_modified=2026-11-24T15:56:00Z tool=v1.9.0 go=go1.26.1 patterns=./... modules=1\n" +
		"CVE-2025-0001: level=package module=example.com/dep fixed=v1.2.0 package=example.com/dep\n" +
		strings.Repeat("x", 4000) + "\nTAIL-OF-SCAN\n"
	seed := []Observation{{
		ID:     "pre-1",
		Kind:   KindGovulncheck,
		Args:   map[string]any{"modules": []string{"example.com/dep"}},
		Result: result,
		Hash:   obsHashText(result),
	}}
	prompt := BuildUserPrompt(&Config{Case: Case{CVE: "CVE-2025-0001"}}, adv, &ModuleGraph{MainPath: "example.com/app"}, seed)
	for _, want := range []string{
		"pre-1 | govulncheck |",
		"govulncheck status=ok",
		"CVE-2025-0001: level=package",
		"TAIL-OF-SCAN",
		"- govulncheck {",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("user prompt missing %q", want)
		}
	}
	system := BuildSystemPrompt()
	for _, want := range []string{"authoritative call-graph", "govulncheck_reachable", "govulncheck_unreachable", "corroborates"} {
		if !strings.Contains(system, want) {
			t.Fatalf("system prompt missing %q", want)
		}
	}

	// A govulncheck block may use 6 KiB; an ordinary observation keeps its
	// smaller limit.
	block := preMeasurePromptBlock(seed[0])
	if !strings.Contains(block, "TAIL-OF-SCAN") {
		t.Fatalf("govulncheck block was truncated too early: %d bytes", len(block))
	}
	long := strings.Repeat("y", govulncheckPromptLimit+100)
	if got := preMeasurePromptBlock(Observation{ID: "pre-2", Kind: KindGovulncheck, Args: map[string]any{}, Result: long}); !strings.Contains(got, "[truncated]") {
		t.Fatalf("long govulncheck block was not truncated: %d bytes", len(got))
	}
	small := preMeasurePromptBlock(Observation{ID: "pre-3", Kind: KindSearch, Args: map[string]any{}, Result: strings.Repeat("z", preMeasureResultPromptLimit+100)})
	if !strings.Contains(small, "[truncated]") {
		t.Fatalf("ordinary block lost its limit: %d bytes", len(small))
	}
}

// govulncheckLeanStream matches the advisory served by leanAdvisoryServer:
// the finding's own record is the primary CVE-2024-0001 record (GO-2024-0001
// is recorded as an alias) and reaches only package level, so the call graph
// says the vulnerable symbol is not called.
const govulncheckLeanStream = `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","db":"https://vuln.go.dev","db_last_modified":"2026-11-24T15:56:00Z"}}
{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"example.com/vulnlib","version":"v1.0.0"}]}}
{"osv":{"id":"CVE-2024-0001","aliases":["GO-2024-0001"]}}
{"finding":{"osv":"CVE-2024-0001","fixed_version":"v1.2.0","trace":[{"module":"example.com/vulnlib","package":"example.com/vulnlib"}]}}
`

func TestRunSynthesizesGovulncheckClaims(t *testing.T) {
	const vulnerableFinal = `{"final":{"category":"vulnerable","confidence":"high",` +
		`"summary":"First-party code calls the affected vulnlib.Run.",` +
		`"claims":[` +
		`{"id":"c1","statement":"Run occurs in first-party code",` +
		`"role":"decisive","check":"occurrence","subject":"Run",` +
		`"scope":"first_party","observations":["obs-1"]},` +
		`{"id":"c2","statement":"vulnlib is pinned at an affected version",` +
		`"role":"decisive","check":"module_version","subject":"example.com/vulnlib",` +
		`"want":"v1.0.0","observations":["pre-2"]}` +
		`],"open_questions":[]}}`

	t.Run("lexical reachability contradicted", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"tool":"search","args":{"subject":"Run","scope":"first_party"},"why":"locate the call site"}`},
			{Content: vulnerableFinal},
			{Content: vulnerableFinal},
		}}
		d, err := Run(context.Background(), Config{
			Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: filepath.Join(t.TempDir(), "out")},
			Completer: stub,
			HTTP:      client,
			CacheDir:  t.TempDir(),
			Govulncheck: GovulncheckConfig{
				Mode:    GovulncheckModeAlways,
				Bin:     bin,
				Timeout: time.Minute,
			},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		if d.Category != CategoryVulnerable || d.Verdict != VerdictUnknown {
			t.Fatalf("category/verdict = %s/%s, want vulnerable/UNKNOWN", d.Category, d.Verdict)
		}
		if d.Policy.Accepted {
			t.Fatalf("lexical reachability survived the call graph: %+v", d.Policy)
		}
		if !hasReason(d.Policy.Reasons, "govulncheck finds no reachable vulnerable symbol (CVE-2024-0001); lexical reachability contradicted") {
			t.Fatalf("policy reasons = %v", d.Policy.Reasons)
		}
		var synth *Claim
		for i := range d.Claims {
			if d.Claims[i].Check == CheckGovulncheckUnreachable {
				synth = &d.Claims[i]
			}
		}
		if synth == nil || synth.Status != StatusVerified {
			t.Fatalf("synthesized claim missing or unverified: %+v", d.Claims)
		}
		if !strings.HasSuffix(synth.ID, "-gvc") || !reflect.DeepEqual(synth.Observations, []string{"pre-1"}) {
			t.Fatalf("synthesized claim = %+v", synth)
		}
		if synth.Statement == "" || synth.Statement != synth.Reason {
			t.Fatalf("synthesized statement is not the check reason: %+v", synth)
		}
	})

	t.Run("code_not_reachable through form d", func(t *testing.T) {
		repo := leanTriageFixtureRepo(t)
		_, client := leanAdvisoryServer(t)
		bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
		stub := &scriptedTriageCompleter{replies: []Reply{
			{Content: `{"final":{"category":"code_not_reachable","confidence":"high",` +
				`"summary":"The call graph does not reach the vulnerable symbol.",` +
				`"claims":[{"id":"c1","statement":"explanation only","role":"supporting",` +
				`"check":"other","subject":"example.com/vulnlib"}],"open_questions":[]}}`},
		}}
		d, err := Run(context.Background(), Config{
			Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: filepath.Join(t.TempDir(), "out")},
			Completer: stub,
			HTTP:      client,
			CacheDir:  t.TempDir(),
			Govulncheck: GovulncheckConfig{
				Mode:    GovulncheckModeAlways,
				Bin:     bin,
				Timeout: time.Minute,
			},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Verdict != VerdictNotAffected || d.Category != CategoryCodeNotReachable || !d.Policy.Accepted {
			t.Fatalf("verdict/category/policy = %s/%s/%+v", d.Verdict, d.Category, d.Policy)
		}
		if !reflect.DeepEqual(d.Policy.Basis, []string{"govulncheck_unreachable"}) {
			t.Fatalf("basis = %v", d.Policy.Basis)
		}
		found := false
		for _, c := range d.Claims {
			if c.Check == CheckGovulncheckUnreachable && c.Status == StatusVerified {
				found = true
			}
		}
		if !found {
			t.Fatalf("no verified synthesized claim: %+v", d.Claims)
		}
		if d.Usage.LLMCalls != 1 {
			t.Fatalf("llm calls = %d, want only the final answer", d.Usage.LLMCalls)
		}
	})
}

func TestRunPackageLevelReachableClaim(t *testing.T) {
	const reason = "package-level record: govulncheck counts every function of the module as vulnerable; the trace does not show that the vulnerable function is reached"
	const final = `{"final":{"category":"vulnerable","confidence":"high",` +
		`"summary":"govulncheck reaches vulnlib.Run from ServeAgent.",` +
		`"claims":[{"id":"c1","statement":"The call graph reaches the vulnerable function",` +
		`"role":"decisive","check":"govulncheck_reachable","subject":"CVE-2024-0001",` +
		`"observations":["pre-1"]}],"open_questions":[]}}`
	repo := leanTriageFixtureRepo(t)
	_, client := leanAdvisoryServer(t)
	bin, _ := writeFakeGovulncheck(t, t.TempDir(), govulncheckPackageWideStream)
	stub := &scriptedTriageCompleter{replies: []Reply{{Content: final}, {Content: final}}}

	d, err := Run(context.Background(), Config{
		Case:      Case{CVE: "CVE-2024-0001", RepoPath: repo, OutDir: filepath.Join(t.TempDir(), "out")},
		Completer: stub,
		HTTP:      client,
		CacheDir:  t.TempDir(),
		Govulncheck: GovulncheckConfig{
			Mode:    GovulncheckModeAlways,
			Bin:     bin,
			Timeout: time.Minute,
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Verdict != VerdictUnknown || d.Policy.Accepted {
		t.Fatalf("verdict/policy = %s/%+v, want UNKNOWN rejected", d.Verdict, d.Policy)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("model calls = %d, want one repair turn", len(stub.calls))
	}
	if feedback := lastUserMessage(t, stub.calls[1]); !strings.Contains(feedback, reason) {
		t.Fatalf("repair feedback lost the package-level reason:\n%s", feedback)
	}
	var claim *Claim
	for i := range d.Claims {
		c := &d.Claims[i]
		if strings.HasSuffix(c.ID, "-gvc") {
			t.Fatalf("synthesized claim from a package-wide record: %+v", *c)
		}
		if c.Check == CheckGovulncheckReachable {
			claim = c
		}
	}
	if claim == nil {
		t.Fatalf("the model's reachable claim was dropped: %+v", d.Claims)
	}
	if claim.Status != StatusUnverified || claim.Reason != reason {
		t.Fatalf("reachable claim = %s (%s)", claim.Status, claim.Reason)
	}
}

func TestReportAndBenchCarryPolicyBasis(t *testing.T) {
	d := &Decision{
		SchemaVersion: SchemaVersion,
		Case:          CaseInfo{CVE: "CVE-2025-0001", RepoPath: "/repos/product"},
		Verdict:       VerdictNotAffected,
		Category:      CategoryCodeNotReachable,
		Summary:       "No first-party call path reaches the vulnerable symbol.",
		Policy: PolicyResult{
			Accepted: true,
			Basis:    []string{"govulncheck_unreachable"},
		},
	}
	card := decisionMarkdown(d)
	if !strings.Contains(card, "Basis: govulncheck_unreachable") {
		t.Fatalf("decision.md lacks the basis line:\n%s", card)
	}

	out := t.TempDir()
	if err := writeBenchOutputs(out, []BenchCase{{TaskID: "CVE-2025-0001"}}, map[string]*Decision{"CVE-2025-0001": d}, BenchSummary{}); err != nil {
		t.Fatalf("writeBenchOutputs: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "cases.jsonl"))
	if err != nil {
		t.Fatalf("read cases.jsonl: %v", err)
	}
	if !strings.Contains(string(raw), `"basis":["govulncheck_unreachable"]`) {
		t.Fatalf("cases.jsonl lacks the basis: %s", raw)
	}
}

func TestGovulncheckReplayNeverScans(t *testing.T) {
	repo := t.TempDir()
	cache := t.TempDir()
	bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckLeanStream)
	adv := &Advisory{ID: "CVE-2024-0001"}
	cfg := GovulncheckConfig{Bin: bin, Timeout: time.Minute}
	scan := RunGovulncheck(context.Background(), Env{Repo: repo, CacheDir: cache, Advisory: adv}, cfg, GovulncheckDeciding, nil)
	if scan.Status != govulncheckStatusOK || scan.cacheKey == "" {
		t.Fatalf("measured scan = %+v", scan)
	}
	env := Env{Repo: repo, CacheDir: cache, Advisory: adv, Govulncheck: cfg, GovulncheckScan: scan}
	result := RenderGovulncheck(adv, scan)
	obs := Observation{
		ID:     "gov-1",
		Kind:   KindGovulncheck,
		Args:   map[string]any{"modules": []string{"example.com/vulnlib"}},
		Result: result,
		Hash:   obsHashText(result),
	}
	scansBefore := fakeGovulncheckScanCount(t, logPath)

	streamPath := govulncheckCachedStreamPath(t, cache, scan.cacheKey)
	if err := os.Remove(streamPath); err != nil {
		t.Fatalf("remove raw stream: %v", err)
	}
	if _, err := ReplayObservation(context.Background(), env, obs); err == nil {
		t.Fatal("a missing raw stream still replayed the observation")
	}
	if got := fakeGovulncheckScanCount(t, logPath); got != scansBefore {
		t.Fatalf("replay executed %d extra scans", got-scansBefore)
	}
	claims := VerifyClaims(context.Background(), env, []Claim{{
		ID: "c1", Role: RoleDecisive, Check: CheckGovulncheckUnreachable,
		Subject: "CVE-2024-0001", Observations: []string{"gov-1"},
	}}, map[string]Observation{"gov-1": obs})
	if len(claims) != 1 || claims[0].Status != StatusUnverified || claims[0].Reason != "observation does not replay" {
		t.Fatalf("claim after the stream removal = %+v", claims)
	}
	if got := fakeGovulncheckScanCount(t, logPath); got != scansBefore {
		t.Fatalf("verification executed %d extra scans", got-scansBefore)
	}

	noScan := env
	noScan.GovulncheckScan = nil
	if _, _, err := ExecuteObservation(context.Background(), noScan, KindGovulncheck, map[string]any{"modules": []string{"example.com/vulnlib"}}); err == nil ||
		err.Error() != govulncheckUnavailableReason {
		t.Fatalf("unmeasured tool request error = %v, want %q", err, govulncheckUnavailableReason)
	}
	if got := fakeGovulncheckScanCount(t, logPath); got != scansBefore {
		t.Fatalf("an unmeasured tool request executed %d scans", got-scansBefore)
	}
}
