package harness

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/domain"
	"golang.org/x/mod/module"
)

func TestConfirmSourceAgainstBinary(t *testing.T) {
	t.Run("matching module and vendored deps", func(t *testing.T) {
		repo := setupVendoredTestRepo(t, map[string]string{
			"go.mod":             "module example.com/app\n\ngo 1.22\n",
			"vendor/modules.txt": "# example.com/dep v1.2.0\n## explicit; go 1.22\nexample.com/dep\n",
		})
		conf, err := ConfirmSourceAgainstBinary(repo, BinaryRecord{
			Member:     "bin/app",
			MainModule: "example.com/app",
			MainPath:   "example.com/app/cmd/app",
			Deps:       []BinaryDep{{Path: "example.com/dep", Version: "v1.2.0"}},
		})
		if err != nil {
			t.Fatalf("ConfirmSourceAgainstBinary: %v", err)
		}
		if !conf.Confirmed || !conf.Vendored || conf.DepsChecked != 1 || conf.DepsMatched != 1 || len(conf.Conflicts) != 0 {
			t.Fatalf("unexpected confirmation: %+v", conf)
		}
	})

	t.Run("module mismatch rejected", func(t *testing.T) {
		repo := setupVendoredTestRepo(t, map[string]string{
			"go.mod": "module example.com/other\n\ngo 1.22\n",
		})
		conf, err := ConfirmSourceAgainstBinary(repo, BinaryRecord{
			Member:     "bin/app",
			MainModule: "example.com/app",
			Deps:       []BinaryDep{{Path: "example.com/dep", Version: "v1.2.0"}},
		})
		if !errors.Is(err, ErrSourceModuleMismatch) || conf.Confirmed {
			t.Fatalf("expected ErrSourceModuleMismatch, got conf=%+v err=%v", conf, err)
		}
	})

	t.Run("dependency version conflict rejected", func(t *testing.T) {
		repo := setupVendoredTestRepo(t, map[string]string{
			"go.mod":             "module example.com/app\n\ngo 1.22\n",
			"vendor/modules.txt": "# example.com/dep v1.3.0\n",
		})
		conf, err := ConfirmSourceAgainstBinary(repo, BinaryRecord{
			Member:     "bin/app",
			MainModule: "example.com/app",
			Deps:       []BinaryDep{{Path: "example.com/dep", Version: "v1.2.0"}},
		})
		if !errors.Is(err, ErrSourceDependencyConflict) || conf.Confirmed {
			t.Fatalf("expected ErrSourceDependencyConflict, got conf=%+v err=%v", conf, err)
		}
		if len(conf.Conflicts) != 1 || conf.Conflicts[0] != "example.com/dep: binary=v1.2.0 tree=v1.3.0" {
			t.Fatalf("unexpected conflicts: %v", conf.Conflicts)
		}
	})

	t.Run("no main module requires all binary deps present", func(t *testing.T) {
		repo := setupVendoredTestRepo(t, map[string]string{
			"go.mod": "module example.com/app\n\ngo 1.22\n\nrequire example.com/other v1.0.0\n",
		})
		conf, err := ConfirmSourceAgainstBinary(repo, BinaryRecord{
			Member:     "bin/app",
			MainModule: "command-line-arguments",
			Deps: []BinaryDep{
				{Path: "example.com/app", Version: "(devel)"},
				{Path: "example.com/dep", Version: "v1.2.0"},
				{Path: "example.com/other", Version: "v1.0.0"},
			},
		})
		if !errors.Is(err, ErrSourceDependencyConflict) {
			t.Fatalf("expected ErrSourceDependencyConflict for absent dep without main module, got %v", err)
		}
		if len(conf.Conflicts) != 1 || conf.Conflicts[0] != "example.com/dep: binary=v1.2.0 tree=absent" {
			t.Fatalf("unexpected conflicts: %v", conf.Conflicts)
		}
		if len(conf.Limitations) != 1 || !strings.Contains(conf.Limitations[0], "dependency list") {
			t.Fatalf("expected implicit main module limitation, got %v", conf.Limitations)
		}
	})
}

func makePublishedCacheDir(t *testing.T, modCache, modPath, version string, files map[string]string) string {
	t.Helper()
	ep, err := module.EscapePath(modPath)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := module.EscapeVersion(version)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(modCache, ep+"@"+ev)
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestVendorFixCheckAndReleaseCheckIntegration(t *testing.T) {
	modCache := t.TempDir()
	modPath := "example.com/vulnlib"

	// Publish fixed release v1.2.0 and vulnerable release v1.1.0 in local mock GOMODCACHE.
	makePublishedCacheDir(t, modCache, modPath, "v1.2.0", map[string]string{
		"pkg/parse.go": "package pkg\n\nfunc Parse(s string) string { return \"fixed:\" + s }\n",
	})
	makePublishedCacheDir(t, modCache, modPath, "v1.3.0", map[string]string{
		"pkg/parse.go": "package pkg\n\nfunc Parse(s string) string { return \"upstream-v1.3.0:\" + s }\n",
	})

	vuln := domain.Vulnerability{
		ID:     "GO-2026-7777",
		Module: modPath,
		AffectedModules: []domain.AffectedModule{{
			Module: modPath,
			AffectedVersions: []domain.VersionRange{
				{Introduced: "0", Fixed: "1.2.0"},
			},
			AffectedPackages: []domain.AffectedPackage{{
				Path:    modPath + "/pkg",
				Symbols: []string{"Parse"},
			}},
		}},
	}

	// 1. Vendored pseudo-version carrying the exact bytes of fixed v1.2.0 ->
	//    CollectFacts closes deterministically as NOT_AFFECTED (vendor_fix_identical).
	repoFixedVendor := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n\nrequire example.com/vulnlib v1.1.1-0.20260101000000-abcdef123456\n",
		"vendor/modules.txt": strings.Join([]string{
			"# example.com/vulnlib v1.1.1-0.20260101000000-abcdef123456",
			"## explicit; go 1.22",
			"example.com/vulnlib/pkg",
			"",
		}, "\n"),
		"vendor/example.com/vulnlib/pkg/parse.go": "package pkg\n\nfunc Parse(s string) string { return \"fixed:\" + s }\n",
		"main.go": "package main\nimport \"example.com/vulnlib/pkg\"\nfunc main() { _ = pkg.Parse(\"hi\") }\n",
	})

	affTrue := domain.AffectedResult{
		SelectedModule:  modPath,
		SelectedModules: []string{modPath},
		ResolvedVersion: "v1.1.1-0.20260101000000-abcdef123456",
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimTrue,
		BuildRelevant:   domain.ClaimTrue,
	}

	factsFixed, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:                  "vendor-fix-identical",
		RepoDir:                 repoFixedVendor,
		VulnID:                  vuln.ID,
		SkipGovulncheck:         true,
		VendorCompareGoModCache: modCache,
		VulnSource:              staticVulnSource{vuln: vuln},
		AffectedResolver:        &capturingAffectedResolver{res: affTrue},
	})
	if err != nil {
		t.Fatalf("CollectFacts vendor fixcheck: %v", err)
	}
	if factsFixed.FastPathVerdict != VerdictNotAffected || factsFixed.FastPathBasis != "vendor_fix_identical" {
		t.Fatalf("expected NOT_AFFECTED via vendor_fix_identical, got verdict=%q basis=%q reason=%q",
			factsFixed.FastPathVerdict, factsFixed.FastPathBasis, factsFixed.FastPathReason)
	}
	verdictFixed := Verify(factsFixed, nil)
	if verdictFixed.VEXStatus != VEXStatusNotAffected || verdictFixed.VEXJustification != VEXJustVulnerableCodeNotPresent {
		t.Fatalf("expected OpenVEX not_affected/vulnerable_code_not_present, got %+v", verdictFixed)
	}

	// 2. Vendored files differ from fixed v1.2.0 -> MUST NOT close.
	repoDiffVendor := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n\nrequire example.com/vulnlib v1.1.0\n",
		"vendor/modules.txt": strings.Join([]string{
			"# example.com/vulnlib v1.1.0",
			"## explicit; go 1.22",
			"example.com/vulnlib/pkg",
			"",
		}, "\n"),
		"vendor/example.com/vulnlib/pkg/parse.go": "package pkg\n\nfunc Parse(s string) string { return \"vuln:\" + s }\n",
		"main.go": "package main\nimport \"example.com/vulnlib/pkg\"\nfunc main() { _ = pkg.Parse(\"hi\") }\n",
	})
	factsDiff, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:                  "vendor-fix-differs",
		RepoDir:                 repoDiffVendor,
		VulnID:                  vuln.ID,
		SkipGovulncheck:         true,
		VendorCompareGoModCache: modCache,
		VulnSource:              staticVulnSource{vuln: vuln},
		AffectedResolver:        &capturingAffectedResolver{res: affTrue},
	})
	if err != nil {
		t.Fatalf("CollectFacts vendor diff: %v", err)
	}
	if factsDiff.FastPathVerdict != "" {
		t.Fatalf("differing vendored package must NOT close via fixcheck, got %q (%s)", factsDiff.FastPathVerdict, factsDiff.FastPathReason)
	}

	// 3. Releasecheck safety veto: go.mod/modules.txt claims fixed v1.3.0,
	//    but vendor/ files diverge from published v1.3.0 -> blocks version-only NOT_AFFECTED!
	repoForkedVendor := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n\nrequire example.com/vulnlib v1.3.0\n",
		"vendor/modules.txt": strings.Join([]string{
			"# example.com/vulnlib v1.3.0",
			"## explicit; go 1.22",
			"example.com/vulnlib/pkg",
			"",
		}, "\n"),
		"vendor/example.com/vulnlib/pkg/parse.go": "package pkg\n\nfunc Parse(s string) string { return \"locally-modified:\" + s }\n",
		"main.go": "package main\nimport \"example.com/vulnlib/pkg\"\nfunc main() { _ = pkg.Parse(\"hi\") }\n",
	})
	affFalse := domain.AffectedResult{
		SelectedModule:  modPath,
		SelectedModules: []string{modPath},
		ResolvedVersion: "v1.3.0",
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimFalse,
		PackagePresent:  domain.ClaimTrue,
		BuildRelevant:   domain.ClaimTrue,
	}
	factsForked, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:                  "vendor-releasecheck-veto",
		RepoDir:                 repoForkedVendor,
		VulnID:                  vuln.ID,
		SkipGovulncheck:         true,
		VendorCompareGoModCache: modCache,
		VulnSource:              staticVulnSource{vuln: vuln},
		AffectedResolver:        &capturingAffectedResolver{res: affFalse},
	})
	if err != nil {
		t.Fatalf("CollectFacts releasecheck veto: %v", err)
	}
	if factsForked.FastPathVerdict != "" {
		t.Fatalf("locally modified vendored package must block version-only NOT_AFFECTED fast-path, got %q (%s)",
			factsForked.FastPathVerdict, factsForked.FastPathReason)
	}
	foundReleaseBlock := false
	for _, lim := range factsForked.Limitations {
		if strings.Contains(lim, "releasecheck blocked") {
			foundReleaseBlock = true
			break
		}
	}
	if !foundReleaseBlock {
		t.Fatalf("expected releasecheck limitation note, got %v", factsForked.Limitations)
	}
}

func TestLoadGoEnvAndURLCredentialRedaction(t *testing.T) {
	t.Setenv("GOPROXY", "https://ambient.example")
	t.Setenv("GOSUMDB", "sum.golang.org")
	t.Setenv("LLM_BASE_URL", "https://keep-ambient-llm.example")
	t.Setenv("GOMODCACHE", "/keep-ambient-cache")

	dir := t.TempDir()
	llmEnv := filepath.Join(dir, "llm.env")
	goEnv := filepath.Join(dir, "go.env")
	if err := os.WriteFile(llmEnv, []byte(strings.Join([]string{
		"LLM_BASE_URL=https://from-llm-env.example",
		"GOPROXY=https://from-llm-proxy.example",
		"GOSUMDB=off",
		"GOMODCACHE=/ignored-by-go-env",
	}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goEnv, []byte("export GOPROXY=\"https://user:s3cr3t@corp-proxy.example/go\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. llmEnv alone must NOT override ambient proxy/GOPROXY settings.
	if err := LoadRunEnv(llmEnv, ""); err != nil {
		t.Fatalf("LoadRunEnv(llmEnv, \"\"): %v", err)
	}
	if got := os.Getenv("GOPROXY"); got != "https://ambient.example" {
		t.Fatalf("llmEnv alone must preserve ambient GOPROXY, got %q", got)
	}

	// 2. Explicit goEnv overrides Go proxy keys without touching LLM/non-proxy keys.
	if err := LoadRunEnv(llmEnv, goEnv); err != nil {
		t.Fatalf("LoadRunEnv(llmEnv, goEnv): %v", err)
	}
	if got := os.Getenv("GOPROXY"); got != "https://user:s3cr3t@corp-proxy.example/go" {
		t.Fatalf("explicit goEnv should win for GOPROXY, got %q", got)
	}
	if got := os.Getenv("GOMODCACHE"); got != "/keep-ambient-cache" {
		t.Fatalf("LoadGoEnv must NOT overwrite non-proxy keys like GOMODCACHE, got %q", got)
	}
	if got := os.Getenv("LLM_BASE_URL"); got != "https://keep-ambient-llm.example" {
		t.Fatalf("LoadDotEnv must preserve ambient LLM_BASE_URL, got %q", got)
	}

	// RedactURLCredentials and RedactSecrets must scrub both URL userinfo and JWT tokens.
	in := "go: GET https://svc:mysecret@proxy.example/mod failed with token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig123"
	got := RedactSecrets(in)
	if strings.Contains(got, "mysecret") || strings.Contains(got, "eyJhbGciOiJIUzI1NiJ9") {
		t.Fatalf("RedactSecrets leaked credential or JWT: %q", got)
	}
	if !strings.Contains(got, "https://svc:[REDACTED]@proxy.example/mod") || !strings.Contains(got, "[REDACTED_JWT]") {
		t.Fatalf("unexpected redaction result: %q", got)
	}
}

type blockingGovulncheckRunner struct {
	calls     atomic.Int32
	started   chan struct{}
	release   chan struct{}
	stream    []byte
	pattern   string
	returnErr error
}

func (b *blockingGovulncheckRunner) RunGovulncheck(ctx context.Context, _ string, _ domain.ProductSnapshot) ([]byte, string, error) {
	b.calls.Add(1)
	if b.started != nil {
		select {
		case b.started <- struct{}{}:
		default:
		}
	}
	if b.release != nil {
		select {
		case <-b.release:
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	return b.stream, b.pattern, b.returnErr
}

func TestGovulncheckSingleFlightDiskCacheAndAdvisoryCache(t *testing.T) {
	cacheDir := t.TempDir()
	repo := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/cached\n\ngo 1.22\n",
	})
	snap := domain.ProductSnapshot{
		Repository: repo,
		GOOS:       "linux",
		GOARCH:     "amd64",
	}

	// 1. Two concurrent callers for the same snapshot share ONE flight and write disk cache.
	runner := &blockingGovulncheckRunner{
		started: make(chan struct{}, 2),
		release: make(chan struct{}),
		stream:  []byte(`{"config":{"scan_level":"symbol","scan_mode":"source"}}` + "\n"),
		pattern: "./...",
	}
	var wg sync.WaitGroup
	wg.Add(2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		go func(idx int) {
			defer wg.Done()
			raw, pat, err := runGovulncheckCached(context.Background(), runner, repo, snap, nil, cacheDir, "4GiB", 2)
			if err != nil {
				errs[idx] = err
				return
			}
			if pat != "./..." || !strings.Contains(string(raw), "symbol") {
				errs[idx] = errors.New("unexpected cached output")
			}
		}(i)
	}
	<-runner.started
	time.Sleep(25 * time.Millisecond)
	close(runner.release)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d failed: %v", i, err)
		}
	}
	if got := runner.calls.Load(); got != 1 {
		t.Fatalf("expected 1 single-flight govulncheck execution, got %d", got)
	}

	// 2. Subsequent call hits disk cache (0 additional runner calls).
	raw2, pat2, err := runGovulncheckCached(context.Background(), runner, repo, snap, nil, cacheDir, "4GiB", 2)
	if err != nil || pat2 != "./..." || !strings.Contains(string(raw2), "symbol") {
		t.Fatalf("disk cache hit failed: pat=%q raw=%q err=%v", pat2, string(raw2), err)
	}
	if got := runner.calls.Load(); got != 1 {
		t.Fatalf("expected disk cache hit without re-running govulncheck, got %d calls", got)
	}

	// 3. Modifying go.mod invalidates the cache key cleanly.
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/cached\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err = runGovulncheckCached(context.Background(), runner, repo, snap, nil, cacheDir, "4GiB", 2)
	if err != nil {
		t.Fatalf("post-edit runGovulncheckCached: %v", err)
	}
	if got := runner.calls.Load(); got != 2 {
		t.Fatalf("expected go.mod edit to invalidate cache and re-run govulncheck, got %d calls", got)
	}

	// 4. Binary-mode cache key hashes binary content so identical binaries
	//    extracted to fresh temp paths share the disk cache.
	binA := filepath.Join(t.TempDir(), "app-bin")
	binB := filepath.Join(t.TempDir(), "app-bin")
	if err := os.WriteFile(binA, []byte("identical-elf-payload"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binB, []byte("identical-elf-payload"), 0o755); err != nil {
		t.Fatal(err)
	}
	snapA := snap
	snapA.BinaryPath = binA
	snapB := snap
	snapB.BinaryPath = binB
	if kA, kB := govulncheckCacheKey(repo, snapA, nil), govulncheckCacheKey(repo, snapB, nil); kA != kB {
		t.Fatalf("identical binaries at different temp paths should share cache key: %s != %s", kA, kB)
	}
	if err := os.WriteFile(binB, []byte("different-elf-payload"), 0o755); err != nil {
		t.Fatal(err)
	}
	if kA, kB := govulncheckCacheKey(repo, snapA, nil), govulncheckCacheKey(repo, snapB, nil); kA == kB {
		t.Fatalf("different binary bytes must invalidate cache key: %s", kA)
	}

	// 5. Advisory disk cache round-trip.
	adv := &domain.Vulnerability{ID: "GO-2026-8888", Summary: "cached advisory", Module: "example.com/lib"}
	writeCachedAdvisory(cacheDir, "GO-2026-8888", adv)
	gotAdv, ok := readCachedAdvisory(cacheDir, "go-2026-8888")
	if !ok || gotAdv == nil || gotAdv.ID != "GO-2026-8888" || gotAdv.Summary != "cached advisory" {
		t.Fatalf("advisory disk cache round-trip mismatch: ok=%t adv=%+v", ok, gotAdv)
	}
}
