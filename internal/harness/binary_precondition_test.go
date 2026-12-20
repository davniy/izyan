package harness

import (
	"archive/zip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
)

func TestInspectArtifactZipAndBinaryModuleAbsence(t *testing.T) {
	// Compile the current test binary's own tiny Go helper so we have a genuine
	// executable with debug/buildinfo (works offline, fast, cross-platform).
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/sampleapp\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(tmp, "sampleapp")
	cmd := exec.Command("go", "build", "-tags", "customtag", "-o", binPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build sampleapp failed: %v\n%s", err, out)
	}

	// Wrap binary inside a nested ZIP distribution archive alongside non-binary files.
	innerZip := filepath.Join(tmp, "inner.zip")
	createZipWithFiles(t, innerZip, map[string][]byte{
		"package/bh/sampleapp": mustReadFile(t, binPath),
		"package/README.txt":   []byte("not a binary"),
	})
	outerZip := filepath.Join(tmp, "dist.zip")
	createZipWithFiles(t, outerZip, map[string][]byte{
		"owned-distrib.zip": mustReadFile(t, innerZip),
		"meta.json":         []byte(`{"ok":true}`),
	})

	insp, err := InspectArtifact(outerZip)
	if err != nil {
		t.Fatalf("InspectArtifact(outerZip): %v", err)
	}
	if insp.Truncated {
		t.Fatalf("expected non-truncated inspection, warnings=%v", insp.Warnings)
	}
	if len(insp.Binaries) != 1 {
		t.Fatalf("expected 1 binary, got %d: %+v", len(insp.Binaries), insp.Binaries)
	}
	b := insp.Binaries[0]
	if b.Member != "owned-distrib.zip::package/bh/sampleapp" {
		t.Fatalf("unexpected member path: %q", b.Member)
	}
	if b.MainModule != "example.com/sampleapp" || b.GoVersion == "" || b.GOOS == "" || b.GOARCH == "" {
		t.Fatalf("missing buildinfo metadata: %+v", b)
	}
	if len(b.BuildTags) != 1 || b.BuildTags[0] != "customtag" {
		t.Fatalf("expected build_tags=[customtag], got %+v", b.BuildTags)
	}

	// Test CheckBinaryModuleAbsence safety invariants using synthetic BinaryRecord with Deps.
	rec := BinaryRecord{
		Member:     "package/bh/sampleapp",
		MainModule: "example.com/sampleapp",
		Deps: []BinaryDep{
			{Path: "example.com/used", Version: "v1.2.3"},
		},
	}
	// 1. Third-party module absent -> true.
	ok, reason := CheckBinaryModuleAbsence([]BinaryRecord{rec}, false, &domain.Vulnerability{
		ID:     "GO-2026-0001",
		Module: "example.com/testonly",
	})
	if !ok || !strings.Contains(reason, "example.com/testonly") {
		t.Fatalf("expected absent third-party module to close, got ok=%t reason=%q", ok, reason)
	}
	// 2. Third-party module present -> false.
	if ok, _ := CheckBinaryModuleAbsence([]BinaryRecord{rec}, false, &domain.Vulnerability{
		ID:     "GO-2026-0002",
		Module: "example.com/used",
	}); ok {
		t.Fatalf("present module must NOT be reported absent")
	}
	// 3. Stdlib advisory -> false (never closed by third-party Dep absence).
	if ok, _ := CheckBinaryModuleAbsence([]BinaryRecord{rec}, false, &domain.Vulnerability{
		ID:     "GO-2026-0003",
		Module: "stdlib",
	}); ok {
		t.Fatalf("stdlib advisory must NOT be closed by binary module absence")
	}
	// 4. Truncated inspection -> false.
	if ok, _ := CheckBinaryModuleAbsence([]BinaryRecord{rec}, true, &domain.Vulnerability{
		ID:     "GO-2026-0004",
		Module: "example.com/testonly",
	}); ok {
		t.Fatalf("truncated inspection must NOT close")
	}
	// 5. Empty deps list (no embedded dep metadata) -> false.
	if ok, _ := CheckBinaryModuleAbsence([]BinaryRecord{{Member: "bin"}}, false, &domain.Vulnerability{
		ID:     "GO-2026-0005",
		Module: "example.com/testonly",
	}); ok {
		t.Fatalf("binary without embedded Deps must NOT close")
	}
}

func TestVerifyPreconditionNotUsedGatesAndClosure(t *testing.T) {
	// Create a self-contained Go repo with a vendored dependency that has two
	// subpackages: `core` (imported by main) and `xds` (NOT imported by main),
	// declaring package-level func `xds.NewServer()`.
	repo := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("go.mod", "module example.com/prod\n\ngo 1.21\n\nrequire example.com/lib v1.0.0\n")
	mustWrite("vendor/modules.txt", "# example.com/lib v1.0.0\n## explicit; go 1.21\nexample.com/lib/core\nexample.com/lib/xds\n")
	mustWrite("vendor/example.com/lib/core/core.go", "package core\nfunc Serve() {}\n")
	mustWrite("vendor/example.com/lib/xds/server.go", "package xds\nfunc NewServer() {}\n")
	mustWrite("main.go", "package main\nimport \"example.com/lib/core\"\nfunc main() { core.Serve() }\n")

	facts := Facts{
		SchemaVersion: FactsSchemaVersion,
		CaseID:        "precond-test",
		RepoDir:       repo,
		Advisory: AdvisoryBrief{
			ID:      "GHSA-test-precond",
			Module:  "example.com/lib",
			Summary: "DoS in servers configured with xds.NewServer()",
			Details: "Servers built with xds.NewServer() panic on malformed requests. Plain core.Serve() is unaffected.",
		},
		Product: ProductBrief{
			MainModule:           "example.com/prod",
			DepVersion:           "example.com/lib@v1.0.0",
			GovulncheckReachable: true, // even with a shared transport trace, unused exclusive precondition closes
		},
	}

	makeAnalysis := func(api, quote string) *Result {
		return &Result{
			Submitted: true,
			Observations: []Observation{
				{ID: "ev-1", Tool: "read_file", RawOutput: "1: package main\n2: import \"example.com/lib/core\"\n3: func main() { core.Serve() }"},
			},
			Submission: &Submission{
				Assessment:                "not_exploitable",
				Summary:                   "Product uses core.Serve() only and never calls xds.NewServer().",
				Entrypoint:                "main",
				InputOrigin:               "untrusted_network",
				MitigationOrGate:          "xds.NewServer not used",
				PreconditionAPI:           api,
				PreconditionAdvisoryQuote: quote,
				Citations: []Citation{
					{EvID: "ev-1", File: "main.go", Line: 3, Quote: "func main() { core.Serve() }"},
				},
			},
		}
	}

	// 1. Valid exclusive precondition absent from compiled build graph -> NO_EXPLOIT_PATH_FOUND.
	v := VerifyWithContext(context.Background(), facts, makeAnalysis(
		"xds.NewServer()",
		"Servers built with xds.NewServer() panic on malformed requests.",
	))
	if v.FinalVerdict != VerdictNoExploitPathFound || !v.DeterministicClosure || v.ClosureBasis != "api_precondition_not_used" {
		t.Fatalf("expected deterministic api_precondition_not_used closure, got %+v", v)
	}

	// 2. Concrete method selector ("MapClaims.VerifyAudience") -> rejected -> UNKNOWN.
	fMethod := facts
	fMethod.Advisory.Details = "Calls to MapClaims.VerifyAudience fail to validate audiences."
	vMethod := VerifyWithContext(context.Background(), fMethod, makeAnalysis(
		"MapClaims.VerifyAudience",
		"Calls to MapClaims.VerifyAudience fail to validate audiences.",
	))
	if vMethod.FinalVerdict != VerdictUnknown || vMethod.DeterministicClosure {
		t.Fatalf("concrete method precondition must be rejected, got %+v", vMethod)
	}

	// 3. Non-exclusive example quote ("such as ... or custom") -> rejected -> UNKNOWN.
	fExample := facts
	fExample.Advisory.Details = "Affects servers using interceptors such as xds.NewServer or custom interceptors."
	vExample := VerifyWithContext(context.Background(), fExample, makeAnalysis(
		"xds.NewServer",
		"Affects servers using interceptors such as xds.NewServer or custom interceptors.",
	))
	if vExample.FinalVerdict != VerdictUnknown || vExample.DeterministicClosure {
		t.Fatalf("non-exclusive example quote must be rejected, got %+v", vExample)
	}

	// 4. Present function ("core.Serve") -> rejected -> UNKNOWN.
	vPresent := VerifyWithContext(context.Background(), facts, makeAnalysis(
		"core.Serve",
		"Plain core.Serve() is unaffected.",
	))
	if vPresent.FinalVerdict != VerdictUnknown || vPresent.DeterministicClosure {
		t.Fatalf("present precondition function must be rejected, got %+v", vPresent)
	}

	// 5. MissingCall guard active -> rejected unconditionally -> UNKNOWN.
	fGuard := facts
	fGuard.Guards.MissingCall = true
	vGuard := VerifyWithContext(context.Background(), fGuard, makeAnalysis(
		"xds.NewServer()",
		"Servers built with xds.NewServer() panic on malformed requests.",
	))
	if vGuard.FinalVerdict != VerdictUnknown || vGuard.DeterministicClosure {
		t.Fatalf("missing_call guard must block precondition closure, got %+v", vGuard)
	}
}

func TestLedgerAllowsShortGoVersionQuote(t *testing.T) {
	l := NewEvidenceLedger(nil)
	obs := l.Record(Observation{
		Tool:      "read_file",
		RawOutput: "read_file go.mod:1-5\n1: module example.com/app\n3: go 1.25",
	})
	errs := l.ValidateSubmission(Submission{
		Assessment:       "not_exploitable",
		Summary:          "Module targets Go 1.25.",
		Entrypoint:       "none",
		InputOrigin:      "internal",
		MitigationOrGate: "Go 1.25 default TLS 1.2",
		Citations:        []Citation{{EvID: obs.ID, File: "go.mod", Line: 3, Quote: "go 1.25"}},
	})
	if len(errs) > 0 {
		t.Fatalf("expected 'go 1.25' (7 chars) to be accepted, got %v", errs)
	}
	errsShort := l.ValidateSubmission(Submission{
		Assessment:       "not_exploitable",
		Summary:          "too short",
		Entrypoint:       "none",
		InputOrigin:      "internal",
		MitigationOrGate: "none",
		Citations:        []Citation{{EvID: obs.ID, File: "go.mod", Line: 3, Quote: "go 1."}},
	})
	if len(errsShort) == 0 {
		t.Fatalf("expected 5-char quote 'go 1.' to be rejected")
	}
}

func createZipWithFiles(t *testing.T, dst string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type fakeGovulncheckCall struct {
	binaryPath string
	goos       string
}

type fakeGovulncheckRunner struct {
	calls  []fakeGovulncheckCall
	handle func(build domain.ProductSnapshot) ([]byte, string, error)
}

func (f *fakeGovulncheckRunner) RunGovulncheck(_ context.Context, _ string, build domain.ProductSnapshot) ([]byte, string, error) {
	f.calls = append(f.calls, fakeGovulncheckCall{binaryPath: build.BinaryPath, goos: build.GOOS})
	return f.handle(build)
}

func TestCollectFactsBinaryModeGovulncheckAndStrippedFallback(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/sampleapp\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(tmp, "sampleapp")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build sampleapp failed: %v\n%s", err, out)
	}

	inspUnstripped, err := InspectArtifact(binPath)
	if err != nil || len(inspUnstripped.Binaries) != 1 {
		t.Fatalf("InspectArtifact(binPath): err=%v bins=%+v", err, inspUnstripped)
	}
	if inspUnstripped.Binaries[0].Stripped {
		t.Fatalf("expected unstripped test binary to have Stripped=false")
	}

	vuln := domain.Vulnerability{
		ID:     "GO-2026-5001",
		Module: "stdlib",
		AffectedModules: []domain.AffectedModule{{
			Module: "stdlib",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "net/http",
				Symbols: []string{"ListenAndServe"},
			}},
		}},
	}
	aff := domain.AffectedResult{
		SelectedModule:  "stdlib",
		SelectedModules: []string{"stdlib"},
		ResolvedVersion: inspUnstripped.Binaries[0].GoVersion,
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimTrue,
		BuildRelevant:   domain.ClaimTrue,
	}

	// 1. Symbol-level binary scan succeeds -> uses binary mode directly, no source fallback.
	symRunner := &fakeGovulncheckRunner{
		handle: func(build domain.ProductSnapshot) ([]byte, string, error) {
			if build.BinaryPath == "" {
				t.Errorf("unexpected source-mode fallback when binary scan_level=symbol")
			}
			return []byte(`{"config":{"scan_level":"symbol","scan_mode":"binary"}}
{"osv":{"id":"GO-2026-5001"}}`), build.BinaryPath, nil
		},
	}
	factsSym, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:            "bin-gv-symbol",
		RepoDir:           srcDir,
		VulnID:            vuln.ID,
		BinaryPath:        binPath,
		VulnSource:        staticVulnSource{vuln: vuln},
		AffectedResolver:  &capturingAffectedResolver{res: aff},
		GovulncheckRunner: symRunner,
	})
	if err != nil {
		t.Fatalf("CollectFacts symbol binary mode: %v", err)
	}
	if len(symRunner.calls) != 1 || symRunner.calls[0].binaryPath == "" {
		t.Fatalf("expected exactly 1 binary-mode govulncheck call, got %+v", symRunner.calls)
	}
	if !strings.HasPrefix(factsSym.Product.GovulncheckMode, "binary:") || !factsSym.Product.GovulncheckCovered {
		t.Fatalf("expected binary-mode covered result, got mode=%q covered=%t note=%q",
			factsSym.Product.GovulncheckMode, factsSym.Product.GovulncheckCovered, factsSym.Product.GovulncheckNote)
	}

	// 2. Stripped binary (scan_level="package") -> falls back cleanly to source mode.
	strippedRunner := &fakeGovulncheckRunner{
		handle: func(build domain.ProductSnapshot) ([]byte, string, error) {
			if build.BinaryPath != "" {
				return []byte(`{"config":{"scan_level":"package","scan_mode":"binary"}}
{"osv":{"id":"GO-2026-5001"}}`), build.BinaryPath, nil
			}
			return []byte(`{"config":{"scan_level":"symbol","scan_mode":"source"}}
{"osv":{"id":"GO-2026-5001"}}`), ".", nil
		},
	}
	factsStripped, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:            "bin-gv-stripped",
		RepoDir:           srcDir,
		VulnID:            vuln.ID,
		BinaryPath:        binPath,
		VulnSource:        staticVulnSource{vuln: vuln},
		AffectedResolver:  &capturingAffectedResolver{res: aff},
		GovulncheckRunner: strippedRunner,
	})
	if err != nil {
		t.Fatalf("CollectFacts stripped binary fallback: %v", err)
	}
	if len(strippedRunner.calls) != 2 || strippedRunner.calls[0].binaryPath == "" || strippedRunner.calls[1].binaryPath != "" {
		t.Fatalf("expected binary attempt followed by source fallback, got %+v", strippedRunner.calls)
	}
	if factsStripped.Product.GovulncheckMode != "." {
		t.Fatalf("expected fallback source mode '.', got %q", factsStripped.Product.GovulncheckMode)
	}
	foundStrippedNote := false
	for _, lim := range factsStripped.Limitations {
		if strings.Contains(lim, "stripped binary") {
			foundStrippedNote = true
		}
	}
	if !foundStrippedNote {
		t.Fatalf("expected stripped binary limitation note, got %v", factsStripped.Limitations)
	}

	// 3. Stripped binary built with -ldflags="-s -w" is detected before spawning
	//    govulncheck (preventing govulncheck -mode=binary from falsely reporting
	//    every advisory symbol in the linked module as REACHABLE) and routes
	//    directly to source-mode govulncheck.
	strippedBinPath := filepath.Join(tmp, "sampleapp-stripped")
	stripCmd := exec.Command("go", "build", "-ldflags", "-s -w", "-o", strippedBinPath, ".")
	stripCmd.Dir = srcDir
	if out, err := stripCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build stripped sampleapp failed: %v\n%s", err, out)
	}
	inspStripped, err := InspectArtifact(strippedBinPath)
	if err != nil || len(inspStripped.Binaries) != 1 {
		t.Fatalf("InspectArtifact(strippedBinPath): err=%v bins=%+v", err, inspStripped)
	}
	if !inspStripped.Binaries[0].Stripped {
		t.Fatalf("expected stripped binary to report Stripped=true, got %+v", inspStripped.Binaries[0])
	}
	strippedSkipRunner := &fakeGovulncheckRunner{
		handle: func(build domain.ProductSnapshot) ([]byte, string, error) {
			if build.BinaryPath != "" {
				t.Errorf("binary-mode govulncheck must be skipped on stripped binary")
			}
			return []byte(`{"config":{"scan_level":"symbol","scan_mode":"source"}}
{"osv":{"id":"GO-2026-5001"}}`), ".", nil
		},
	}
	factsSkipStripped, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:            "bin-gv-skip-stripped",
		RepoDir:           srcDir,
		VulnID:            vuln.ID,
		BinaryPath:        strippedBinPath,
		VulnSource:        staticVulnSource{vuln: vuln},
		AffectedResolver:  &capturingAffectedResolver{res: aff},
		GovulncheckRunner: strippedSkipRunner,
	})
	if err != nil {
		t.Fatalf("CollectFacts stripped binary skip: %v", err)
	}
	if len(strippedSkipRunner.calls) != 1 || strippedSkipRunner.calls[0].binaryPath != "" {
		t.Fatalf("expected direct source-mode call without binary attempt, got %+v", strippedSkipRunner.calls)
	}
	if factsSkipStripped.Product.GovulncheckMode != "." {
		t.Fatalf("expected source mode '.', got %q", factsSkipStripped.Product.GovulncheckMode)
	}

	// 4. canUseBinaryGovulncheck blocks binary mode when binary and source dep versions differ
	//    or when the binary lacks a symbol table.
	if canUseBinaryGovulncheck(binPath, []BinaryRecord{{Member: "app"}}, "example.com/lib@v1.0.0", "example.com/lib@v1.1.0") {
		t.Fatalf("expected binary mode disabled when binary dep version differs from source dep version")
	}
	if canUseBinaryGovulncheck(binPath, []BinaryRecord{{Member: "app", Stripped: true}}, "", "") {
		t.Fatalf("expected binary mode disabled when Stripped is true")
	}
}
