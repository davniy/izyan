package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestMain disables the ambient govulncheck binary: unit tests must never run
// the real tool or reach the vulnerability database. Tests that need a scan
// point GovulncheckConfig.Bin at a fake script.
func TestMain(m *testing.M) {
	govulncheckLookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	govulncheckHomeDir = func() (string, error) { return "", nil }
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
{"osv":{"id":"GO-2025-3735","aliases":["CVE-2025-3735"]}}
{"finding":{"osv":"GO-2025-3735","fixed_version":"v0.50.1","trace":[{"module":"github.com/quic-go/quic-go","package":"github.com/quic-go/quic-go/internal/ackhandler","function":"OnLossDetectionTimeout","receiver":"sentPacketHandler","position":{"filename":"internal/ackhandler/sent_packet_handler.go","offset":100,"line":412,"column":2}},{"module":"github.com/quic-go/quic-go","package":"github.com/quic-go/quic-go","function":"SetToken","position":{"filename":"internal/server/handler.go","offset":10,"line":56,"column":1}}]}}
{"osv":{"id":"GO-2025-9999","aliases":["CVE-2025-9999"]}}
{"finding":{"osv":"GO-2025-9999","trace":[{"module":"example.com/other"}]}}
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

func TestParseGovulncheckStream(t *testing.T) {
	repo := t.TempDir()
	stream := govulncheckCanned + `{"finding":{"osv":"GO-2025-VENDOR","trace":[{"module":"example.com/dep","package":"example.com/dep","function":"Call","position":{"filename":"vendor/example.com/dep/dep.go","line":7}},{"module":"example.com/dep","package":"example.com/dep","function":"Main","position":{"filename":"vendor/example.com/dep/main.go","line":9}}]}}
{"finding":{"osv":"GO-2025-TEST","trace":[{"module":"example.com/dep","package":"example.com/dep","function":"Call","position":{"filename":"pkg/run.go","line":7}},{"module":"example.com/dep","package":"example.com/dep","function":"TestCall","position":{"filename":"pkg/run_test.go","line":9}}]}}
{"finding":{"osv":"GO-2025-ABS","trace":[{"module":"example.com/dep","function":"Call","position":{"filename":"/outside/snapshot/file.go","line":7}},{"module":"example.com/dep","function":"Main","position":{"filename":"/outside/snapshot/main.go","line":9}}]}}
{"finding":`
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
	if best := bestGovulncheckFinding(scan, "CVE-2024-2611"); best == nil || best.Level != govulncheckLevelPackage {
		t.Fatalf("alias lookup = %+v", best)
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

func TestRunGovulncheckCacheHitNoSecondRun(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	cache := t.TempDir()
	bin, logPath := writeFakeGovulncheck(t, t.TempDir(), govulncheckCanned)
	env := Env{Repo: repo, CacheDir: cache, Advisory: &Advisory{ID: "CVE-2024-2611"}}
	cfg := GovulncheckConfig{Bin: bin, DB: "file:///tmp/vulndb", Tags: "containers_image_openpgp", Timeout: time.Minute}

	first := RunGovulncheck(context.Background(), env, cfg, nil)
	second := RunGovulncheck(context.Background(), env, cfg, nil)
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
	matches, err := filepath.Glob(filepath.Join(cache, "govulncheck", "*.json"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("raw stream not cached: %v %v", matches, err)
	}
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

	scan := RunGovulncheck(context.Background(), env, cfg, nil)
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
	cached := RunGovulncheck(context.Background(), env, cfg, nil)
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

	scan := RunGovulncheck(context.Background(), env, GovulncheckConfig{Bin: bin, Timeout: time.Minute}, nil)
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
	scan := RunGovulncheck(context.Background(), env, GovulncheckConfig{Bin: filepath.Join(t.TempDir(), "missing-govulncheck")}, nil)
	if scan.Status != govulncheckStatusUnavailable || scan.Reason != "govulncheck binary not found" {
		t.Fatalf("unavailable scan = %+v", scan)
	}

	noCache := RunGovulncheck(context.Background(), Env{Repo: t.TempDir()}, GovulncheckConfig{Bin: "/bin/true"}, nil)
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
	if status, reason := check(partialEnv, CheckGovulncheckUnreachable); status != StatusVerified {
		t.Fatalf("unreachable on a partial scan = %s (%s)", status, reason)
	} else if !strings.HasSuffix(reason, "; not scanned: ./build/..., ./cluster/...") {
		t.Fatalf("partial scan reason did not name the failed roots: %s", reason)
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
		!strings.Contains(reason, "generator") {
		t.Fatalf("plugin guard = %s (%s)", status, reason)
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
	scan := RunGovulncheck(context.Background(), env, cfg, nil)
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
	negativeContradicted := decide(CategoryCodeNotReachable, []Claim{unreachable, reachable}, withSymbols)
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
		Check: CheckAbsence, Scope: ScopeFirstParty, Subject: "example.com/dep/api", Bound: true}
	if got := decide(CategoryCodeNotReachable, []Claim{reachable, importAbsent}, packageLevel); !got.Accepted {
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
// GO-2024-0001 is an alias of CVE-2024-0001 and reaches only package level, so
// the call graph says the vulnerable symbol is not called.
const govulncheckLeanStream = `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","db":"https://vuln.go.dev","db_last_modified":"2026-11-24T15:56:00Z"}}
{"SBOM":{"go_version":"go1.26.1","modules":[{"path":"example.com/vulnlib","version":"v1.0.0"}]}}
{"osv":{"id":"GO-2024-0001","aliases":["CVE-2024-0001"]}}
{"finding":{"osv":"GO-2024-0001","fixed_version":"v1.2.0","trace":[{"module":"example.com/vulnlib","package":"example.com/vulnlib"}]}}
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
