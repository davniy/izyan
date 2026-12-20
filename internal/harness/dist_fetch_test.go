package harness

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
)

func makeValidZipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestDistributionAcquirer_LocalLookupAndValidation(t *testing.T) {
	zipBytes := makeValidZipBytes(t, map[string]string{"README.txt": "ok"})

	// 1. Direct match in Dir.
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "app-1.0.0-distrib.zip")
	if err := os.WriteFile(zipPath, zipBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	acq := &DistributionAcquirer{Dir: dir}
	got, attempts, err := acq.Acquire(context.Background(), "https://artifacts.example.com/repo/app-1.0.0-distrib.zip")
	if err != nil {
		t.Fatalf("Acquire local: %v (attempts=%+v)", err, attempts)
	}
	if got != zipPath {
		t.Fatalf("Acquire local got %q, want %q", got, zipPath)
	}

	// 2. Subdirectory match (1 level deep).
	subDir := filepath.Join(dir, "release-1")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	subZip := filepath.Join(subDir, "nested-2.0.0-distrib.zip")
	if err := os.WriteFile(subZip, zipBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	got, _, err = acq.Acquire(context.Background(), "https://artifacts.example.com/repo/nested-2.0.0-distrib.zip")
	if err != nil || got != subZip {
		t.Fatalf("Acquire subdir got (%q, %v), want (%q, nil)", got, err, subZip)
	}

	// 3. Missing local with Download=false returns ErrDistributionNotAllowed.
	_, _, err = acq.Acquire(context.Background(), "https://artifacts.example.com/repo/missing-3.0.0-distrib.zip")
	if !errors.Is(err, ErrDistributionNotAllowed) {
		t.Fatalf("expected ErrDistributionNotAllowed, got %v", err)
	}

	// 4. Corrupt non-ZIP local file is rejected.
	badZip := filepath.Join(dir, "bad-1.0.0-distrib.zip")
	if err := os.WriteFile(badZip, []byte("not a zip archive at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, attempts, err = acq.Acquire(context.Background(), "https://artifacts.example.com/repo/bad-1.0.0-distrib.zip")
	if !errors.Is(err, ErrDistributionNotAllowed) {
		t.Fatalf("expected ErrDistributionNotAllowed after invalid local zip, got %v", err)
	}
	if len(attempts) == 0 || attempts[0].Result != "invalid" {
		t.Fatalf("expected invalid attempt on corrupt local zip, got %+v", attempts)
	}
}

func TestDistributionAcquirer_HTTPSDownloadBasicRetryAndCrossOriginStrip(t *testing.T) {
	zipBytes := makeValidZipBytes(t, map[string]string{"bin/app": "payload"})

	// 1. HTTPS 401 Basic challenge -> reactive retry with NEXUS_USERNAME/NEXUS_PASSWORD.
	t.Setenv("NEXUS_USERNAME", "ci-reader")
	t.Setenv("NEXUS_PASSWORD", "s3cret-token")

	var reqCount int
	var sawAuth bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount++
		u, p, ok := r.BasicAuth()
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="artifacts"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if u == "ci-reader" && p == "s3cret-token" {
			sawAuth = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(zipBytes)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	dir := t.TempDir()
	acq := &DistributionAcquirer{
		Dir:          dir,
		Download:     true,
		AllowedHosts: []string{srv.URL},
		Client:       srv.Client(),
	}
	got, attempts, err := acq.Acquire(context.Background(), srv.URL+"/files/app-1.2.3-distrib.zip")
	if err != nil {
		t.Fatalf("HTTPS Basic retry download failed: %v (attempts=%+v)", err, attempts)
	}
	if reqCount != 2 || !sawAuth {
		t.Fatalf("expected 2 requests with reactive Basic retry, got reqCount=%d sawAuth=%t", reqCount, sawAuth)
	}
	if filepath.Base(got) != "app-1.2.3-distrib.zip" {
		t.Fatalf("unexpected saved path: %q", got)
	}

	// 2. Non-HTTPS URL denied even when Download=true.
	_, attempts, err = acq.Acquire(context.Background(), "http://artifacts.example.com/app.zip")
	if err == nil || len(attempts) == 0 || attempts[len(attempts)-1].Result != "http_scheme_denied" {
		t.Fatalf("expected http_scheme_denied, got err=%v attempts=%+v", err, attempts)
	}

	// 3. Cross-origin redirect strips Authorization header so credentials never leak.
	var targetSawAuth string
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetSawAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(zipBytes)
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="artifacts"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, targetSrv.URL+"/actual/other.zip", http.StatusFound)
	}))
	defer redirSrv.Close()

	// Share a TLS client trusting both httptest servers.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true
	acqRedir := &DistributionAcquirer{
		Dir:          t.TempDir(),
		Download:     true,
		AllowedHosts: []string{redirSrv.URL, targetSrv.URL},
		Client:       &http.Client{Transport: tr},
	}
	_, _, err = acqRedir.Acquire(context.Background(), redirSrv.URL+"/files/redir-1.0.0-distrib.zip")
	if err != nil {
		t.Fatalf("cross-origin redirect download failed: %v", err)
	}
	if targetSawAuth != "" {
		t.Fatalf("Authorization header leaked across origin redirect: %q", targetSawAuth)
	}
}

func TestCollectFacts_MissingDistributionFallsBackToSourceOnly(t *testing.T) {
	repo := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/lib v1.0.0\n",
		"vendor/modules.txt": `# example.com/lib v1.0.0
## explicit; go 1.21
example.com/lib/safe
example.com/lib/vuln
`,
		"vendor/example.com/lib/safe/safe.go": "package safe\nfunc Ping() string { return \"ok\" }\n",
		"vendor/example.com/lib/vuln/vuln.go": "package vuln\nfunc Parse(s string) string { return s }\n",
		"main.go":                             "package main\nimport \"example.com/lib/safe\"\nfunc main() { _ = safe.Ping() }\n",
	})

	vuln := domain.Vulnerability{
		ID:     "GO-2026-9200",
		Module: "example.com/lib",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/lib",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "example.com/lib/vuln",
				Symbols: []string{"Parse"},
			}},
		}},
	}
	aff := domain.AffectedResult{
		SelectedModule:  "example.com/lib",
		SelectedModules: []string{"example.com/lib"},
		ResolvedVersion: "v1.0.0",
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimUnknown,
	}

	facts, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:           "missing-distrib-source-fallback",
		RepoDir:          repo,
		VulnID:           vuln.ID,
		ArtifactURL:      "https://artifacts.example.com/repo/not-present-1.0.0-distrib.zip",
		DistributionsDir: t.TempDir(),
		DownloadInputs:   false,
		SkipGovulncheck:  true,
		VulnSource:       staticVulnSource{vuln: vuln},
		AffectedResolver: &capturingAffectedResolver{res: aff},
	})
	if err != nil {
		t.Fatalf("CollectFacts must fall back to source-only instead of erroring when distribution is missing: %v", err)
	}
	if facts.FastPathVerdict != VerdictNotAffected || facts.FastPathBasis != "all_go_package_absent" {
		t.Fatalf("expected source-only all_go_package_absent closure, got verdict=%q basis=%q", facts.FastPathVerdict, facts.FastPathBasis)
	}
	hasFallbackLim := false
	for _, lim := range facts.Limitations {
		if strings.Contains(lim, "proceeding with source-only analysis") {
			hasFallbackLim = true
			break
		}
	}
	if !hasFallbackLim {
		t.Fatalf("expected source-only fallback limitation, got %+v", facts.Limitations)
	}
}
