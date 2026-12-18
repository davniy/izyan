package goanalysis

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
)

func TestFindingHasCallPath(t *testing.T) {
	// Finding with function-level call path
	fWithFunc := Finding{
		OSV: "GO-2026-1234",
		Trace: []TraceFrame{
			{Package: "example.com/lib", Function: "VulnFunc"},
			{Package: "example.com/app", Function: "main"},
		},
	}
	if !fWithFunc.HasCallPath() {
		t.Fatalf("expected HasCallPath to be true for finding with functions")
	}
	cp := fWithFunc.CallPath()
	if len(cp.Frames) != 2 {
		t.Fatalf("expected 2 frames, got %d", len(cp.Frames))
	}

	// Finding with only package/module level trace (no function)
	fWithoutFunc := Finding{
		OSV: "GO-2026-1234",
		Trace: []TraceFrame{
			{Package: "example.com/lib", Function: ""},
			{Module: "example.com/lib", Function: ""},
		},
	}
	if fWithoutFunc.HasCallPath() {
		t.Fatalf("expected HasCallPath to be false for package/module-only finding")
	}
	cpEmpty := fWithoutFunc.CallPath()
	if len(cpEmpty.Frames) != 0 {
		t.Fatalf("expected 0 frames for package/module-only finding, got %d", len(cpEmpty.Frames))
	}
}

func TestApplyGovulncheckLimits(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	t.Setenv("GOGC", "")

	env := applyGovulncheckLimits(nil, "")
	if !hasEnvKey(env, "GOMEMLIMIT") || !hasEnvKey(env, "GOGC") {
		t.Fatalf("expected default GOMEMLIMIT and GOGC, got %v", env)
	}

	custom := applyGovulncheckLimits([]string{"GOMEMLIMIT=4GiB"}, "2GiB")
	count := 0
	for _, kv := range custom {
		if kv == "GOMEMLIMIT=4GiB" {
			count++
		}
		if kv == "GOMEMLIMIT=2GiB" {
			t.Fatalf("explicit env GOMEMLIMIT should not be overwritten: %v", custom)
		}
	}
	if count != 1 {
		t.Fatalf("expected explicit GOMEMLIMIT preserved, got %v", custom)
	}

	disabled := applyGovulncheckLimits(nil, "off")
	if hasEnvKey(disabled, "GOMEMLIMIT") || hasEnvKey(disabled, "GOGC") {
		t.Fatalf("expected off to skip default limits, got %v", disabled)
	}

	if cap7 := govulncheckRSSCapBytes("7GiB"); cap7 != 7<<30 {
		t.Fatalf("expected 7GiB hard RSS cap, got %d", cap7)
	}
	env7 := applyGovulncheckLimits(nil, "7GiB")
	foundSoft := false
	for _, kv := range env7 {
		if kv == "GOMEMLIMIT=5376MiB" {
			foundSoft = true
		}
	}
	if !foundSoft {
		t.Fatalf("expected 75%% soft GOMEMLIMIT=5376MiB for 7GiB cap, got %v", env7)
	}
}

func TestExecRunnerPatternsAndFallbackPatterns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake govulncheck requires POSIX sh")
	}
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "fake-govulncheck")
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "./..." ]; then
    echo "simulated cgo failure on ./..." >&2
    exit 1
  fi
done
echo '{"config":{"protocol_version":"v1.0.0","scan_level":"symbol"}}'
exit 0
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Default "./..." fails -> falls back to supplied FallbackPatterns (e.g. discovered main pkgs).
	runnerFB := ExecRunner{
		Bin:              fakeBin,
		MemLimit:         "off",
		FallbackPatterns: []string{"./cmd/api", "./cmd/worker"},
	}
	raw, pat, err := runnerFB.RunGovulncheck(context.Background(), tmp, domain.ProductSnapshot{})
	if err != nil {
		t.Fatalf("expected FallbackPatterns to succeed, got err=%v", err)
	}
	if pat != "./cmd/api ./cmd/worker" {
		t.Fatalf("expected fallback pattern './cmd/api ./cmd/worker', got %q", pat)
	}
	if !strings.Contains(string(raw), "scan_level") {
		t.Fatalf("unexpected stdout: %s", string(raw))
	}

	// 2. Explicit Patterns runs directly without falling back.
	runnerExp := ExecRunner{
		Bin:      fakeBin,
		MemLimit: "off",
		Patterns: []string{"./cmd/api"},
	}
	_, patExp, err := runnerExp.RunGovulncheck(context.Background(), tmp, domain.ProductSnapshot{})
	if err != nil {
		t.Fatalf("expected explicit Patterns to succeed, got err=%v", err)
	}
	if patExp != "./cmd/api" {
		t.Fatalf("expected pattern './cmd/api', got %q", patExp)
	}
}

func TestParseCapturesScanLevelAndMode(t *testing.T) {
	symStream := `{"config":{"protocol_version":"v1.0.0","scan_level":"symbol","scan_mode":"binary"}}
{"osv":{"id":"GO-2026-1234","aliases":["CVE-2026-9999"]}}`
	res, err := Parse([]byte(symStream))
	if err != nil {
		t.Fatalf("Parse symbol stream: %v", err)
	}
	if !res.IsSymbolLevel() || res.ScanLevel != "symbol" || res.ScanMode != "binary" {
		t.Fatalf("unexpected symbol-level parse result: %+v", res)
	}

	pkgStream := `{"config":{"protocol_version":"v1.0.0","scan_level":"package","scan_mode":"binary"}}
{"osv":{"id":"GO-2026-1234"}}`
	resPkg, err := Parse([]byte(pkgStream))
	if err != nil {
		t.Fatalf("Parse package stream: %v", err)
	}
	if resPkg.IsSymbolLevel() || resPkg.ScanLevel != "package" {
		t.Fatalf("stripped package-level scan must report IsSymbolLevel()=false, got %+v", resPkg)
	}
}
