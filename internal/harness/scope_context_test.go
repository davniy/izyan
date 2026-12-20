package harness

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/domain"
)

func TestDiscoverMainPackagesAndBinaryResolution(t *testing.T) {
	repo := setupVendoredTestRepo(t, map[string]string{
		"go.mod":                 "module example.com/multi\n\ngo 1.21\n",
		"main.go":                "package main\nfunc main() {}\n",
		"cmd/api/main.go":        "package main\nfunc main() {}\n",
		"cmd/worker/worker.go":   "package main\nfunc main() {}\n",
		"pkg/lib/lib.go":         "package lib\nfunc Help() {}\n",
		"pkg/lib/main_test.go":   "package main\n",
		"testdata/demo/main.go":  "package main\nfunc main() {}\n",
		"vendor/dep/main.go":     "package main\nfunc main() {}\n",
		"submod/go.mod":          "module example.com/multi/submod\n\ngo 1.21\n",
		"submod/cmd/sub/main.go": "package main\nfunc main() {}\n",
	})

	got := DiscoverMainPackages(repo)
	want := []string{".", "./cmd/api", "./cmd/worker"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DiscoverMainPackages=%v want %v", got, want)
	}

	if pat := ResolveBinaryMainPattern(repo, "example.com/multi", "example.com/multi"); pat != "." {
		t.Fatalf("root main pattern=%q want .", pat)
	}
	if pat := ResolveBinaryMainPattern(repo, "example.com/multi", "example.com/multi/cmd/api"); pat != "./cmd/api" {
		t.Fatalf("cmd/api pattern=%q want ./cmd/api", pat)
	}
	if pat := ResolveBinaryMainPattern(repo, "example.com/multi", "command-line-arguments"); pat != "" {
		t.Fatalf("command-line-arguments must return empty, got %q", pat)
	}
	if pat := ResolveBinaryMainPattern(repo, "example.com/multi", "example.com/multi/submod/cmd/sub"); pat != "" {
		t.Fatalf("nested go.mod path must be refused, got %q", pat)
	}
	if pat := ResolveBinaryMainPattern(repo, "example.com/multi", "example.com/other/cmd/api"); pat != "" {
		t.Fatalf("foreign module must be refused, got %q", pat)
	}
	if pat := ResolveBinaryMainPattern(repo, "example.com/multi", "example.com/multi/cmd/nonexistent"); pat != "" {
		t.Fatalf("missing dir must return empty, got %q", pat)
	}

	binsOK := []BinaryRecord{
		{Member: "api", MainPath: "example.com/multi/cmd/api"},
		{Member: "worker", MainPath: "example.com/multi/cmd/worker"},
	}
	if pats := ResolveBinaryMainPatterns(repo, "example.com/multi", binsOK); !reflect.DeepEqual(pats, []string{"./cmd/api", "./cmd/worker"}) {
		t.Fatalf("ResolveBinaryMainPatterns=%v", pats)
	}
	binsAmb := append(binsOK, BinaryRecord{Member: "mystery", MainPath: "command-line-arguments"})
	if pats := ResolveBinaryMainPatterns(repo, "example.com/multi", binsAmb); pats != nil {
		t.Fatalf("unresolved binary must fall back to nil scope, got %v", pats)
	}

	norm := NormalizeTargetPackagePatterns("example.com/multi", []string{
		"cmd/api",
		"./cmd/api",
		"example.com/multi/cmd/worker",
		"example.com/multi",
		".",
	})
	wantNorm := []string{"./cmd/api", "./cmd/worker", "."}
	if !reflect.DeepEqual(norm, wantNorm) {
		t.Fatalf("NormalizeTargetPackagePatterns=%v want %v", norm, wantNorm)
	}
}

func TestProductContextAutoDiscoveryPrecedenceAndRendering(t *testing.T) {
	repo := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/svc\n\ngo 1.21\n",
		".izyan/context.json": `{
			"component": "edge-service",
			"target_packages": ["./cmd/api"],
			"deployment_context": {
				"target_os": "Linux",
				"network_exposure": "internal_mesh",
				"ingress_auth": "mTLS",
				"enabled_features": ["grpc", "metrics"],
				"disabled_features": ["xds", "debug_pprof"],
				"notes": "Bearer super-secret-token-value-99999999 internal cluster only"
			}
		}`,
	})

	in := TriageInput{
		VulnID:   "GO-2026-0001",
		RepoPath: repo,
	}
	merged, usedFile, err := ApplyProductContext(in, "")
	if err != nil {
		t.Fatalf("ApplyProductContext auto-discovery failed: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(usedFile), ".izyan/context.json") {
		t.Fatalf("unexpected context file path: %q", usedFile)
	}
	if merged.Component != "edge-service" || merged.GOOS != "linux" {
		t.Fatalf("expected component=edge-service goos=linux, got %+v", merged)
	}
	if !reflect.DeepEqual(merged.TargetPackages, []string{"./cmd/api"}) {
		t.Fatalf("expected target_packages=[./cmd/api], got %v", merged.TargetPackages)
	}
	if merged.DeploymentContext == nil || merged.DeploymentContext.NetworkExposure != "internal_mesh" ||
		merged.DeploymentContext.IngressAuth != "mTLS" {
		t.Fatalf("unexpected deployment_context: %+v", merged.DeploymentContext)
	}
	if strings.Contains(merged.DeploymentContext.Notes, "super-secret-token") ||
		!strings.Contains(merged.DeploymentContext.Notes, "[REDACTED]") {
		t.Fatalf("deployment notes must redact secrets: %q", merged.DeploymentContext.Notes)
	}

	// Explicit CLI overrides must win over auto-discovered .izyan/context.json.
	inOverride := TriageInput{
		VulnID:         "GO-2026-0001",
		RepoPath:       repo,
		GOOS:           "darwin",
		TargetPackages: []string{"./cmd/worker"},
	}
	over, _, err := ApplyProductContext(inOverride, "")
	if err != nil {
		t.Fatalf("ApplyProductContext with overrides failed: %v", err)
	}
	if over.GOOS != "darwin" || !reflect.DeepEqual(over.TargetPackages, []string{"./cmd/worker"}) {
		t.Fatalf("CLI overrides did not win: goos=%q targets=%v", over.GOOS, over.TargetPackages)
	}

	// Verify Step 3 brief, Step 5 critic prompt, and decision.md surface <product_context>.
	facts := Facts{
		CaseID:            "ctx-render",
		RepoDir:           repo,
		DeploymentContext: merged.DeploymentContext,
		Advisory:          AdvisoryBrief{ID: "GO-2026-0001", Summary: "Test flaw"},
		Product: ProductBrief{
			MainModule:     "example.com/svc",
			GOOS:           "linux",
			GOARCH:         "amd64",
			TargetPackages: []string{"./cmd/api"},
			ScanScope:      "target_packages",
		},
	}
	brief := BuildUserBrief(facts)
	for _, want := range []string{
		"Target packages (target_packages): ./cmd/api",
		"<product_context>",
		"Target OS: linux",
		"Network exposure: internal_mesh",
		"Ingress authentication: mTLS",
		"Disabled features: xds, debug_pprof",
	} {
		if !strings.Contains(brief, want) {
			t.Fatalf("BuildUserBrief missing %q:\n%s", want, brief)
		}
	}

	analysis := &Result{
		Submitted:    true,
		Observations: []Observation{{ID: "ev-1", Tool: "read_file", RawOutput: "1: func main() {}"}},
		Submission: &Submission{
			Assessment: "exploitable",
			Summary:    "test",
			Citations:  []Citation{{EvID: "ev-1", Quote: "func main() {}"}},
		},
	}
	criticPrompt := buildCriticPrompt(facts, analysis, Verdict{FinalVerdict: VerdictExploitable})
	if !strings.Contains(criticPrompt, "<product_context>") || !strings.Contains(criticPrompt, "Ingress authentication: mTLS") {
		t.Fatalf("buildCriticPrompt missing <product_context>:\n%s", criticPrompt)
	}

	md := RenderDecisionMarkdown(facts, Verdict{AdvisoryID: "GO-2026-0001", FinalVerdict: VerdictUnknown}, analysis)
	if !strings.Contains(md, "| Target Packages |") || !strings.Contains(md, "**Deployment context:**") || !strings.Contains(md, "internal_mesh") {
		t.Fatalf("decision.md missing product context / target packages:\n%s", md)
	}
}

func TestScopedAllGoASTExcludesUnshippedEntrypointAndKeepsBuildTagSafety(t *testing.T) {
	baseFiles := map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/lib v1.0.0\n",
		"vendor/modules.txt": `# example.com/lib v1.0.0
## explicit; go 1.21
example.com/lib/safe
example.com/lib/vuln
`,
		"vendor/example.com/lib/safe/safe.go": "package safe\nfunc Ping() string { return \"ok\" }\n",
		"vendor/example.com/lib/vuln/vuln.go": "package vuln\nfunc Parse(s string) string { return s }\n",
		"internal/shared/shared.go":           "package shared\nimport \"example.com/lib/safe\"\nfunc Run() string { return safe.Ping() }\n",
		"cmd/api/main.go":                     "package main\nimport \"example.com/app/internal/shared\"\nfunc main() { _ = shared.Run() }\n",
		"cmd/admin/main.go":                   "package main\nimport \"example.com/lib/vuln\"\nfunc main() { _ = vuln.Parse(\"x\") }\n",
	}

	vuln := &domain.Vulnerability{
		ID:     "GO-2026-9100",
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
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimTrue,
	}

	// 1. Full repo (unscoped): cmd/admin calls vuln.Parse -> MUST NOT close.
	repo := setupVendoredTestRepo(t, baseFiles)
	fullRes := CheckAllGoASTAbsenceWithScope(context.Background(), repo, vuln, aff, domain.ProductSnapshot{}, false, nil)
	if fullRes.Closed {
		t.Fatalf("unscoped repo with cmd/admin caller MUST NOT close, got %+v", fullRes)
	}

	// 2. Scoped to shipped ./cmd/api: cmd/admin is excluded -> NOT_AFFECTED via all_go_package_absent.
	apiRes := CheckAllGoASTAbsenceWithScope(context.Background(), repo, vuln, aff, domain.ProductSnapshot{}, false, []string{"./cmd/api"})
	if !apiRes.Closed || apiRes.Verdict != VerdictNotAffected || apiRes.Basis != "all_go_package_absent" {
		t.Fatalf("scoped ./cmd/api should close as all_go_package_absent, got %+v", apiRes)
	}

	// 3. Counterfixture: scoped to ./cmd/admin -> MUST NOT close!
	adminRes := CheckAllGoASTAbsenceWithScope(context.Background(), repo, vuln, aff, domain.ProductSnapshot{}, false, []string{"./cmd/admin"})
	if adminRes.Closed {
		t.Fatalf("scoped ./cmd/admin imports vuln.Parse and MUST NOT close, got %+v", adminRes)
	}

	// 4. Build-tag safety inside scoped transitive closure: internal/shared gets a
	// build-tag-gated file importing example.com/lib/vuln -> MUST NOT close even when scoped to ./cmd/api!
	taggedFiles := cloneStringMap(baseFiles)
	taggedFiles["internal/shared/shared_extra.go"] = "//go:build extra\n\npackage shared\nimport \"example.com/lib/vuln\"\nfunc Extra() string { return vuln.Parse(\"x\") }\n"
	repoTagged := setupVendoredTestRepo(t, taggedFiles)
	taggedRes := CheckAllGoASTAbsenceWithScope(context.Background(), repoTagged, vuln, aff, domain.ProductSnapshot{}, false, []string{"./cmd/api"})
	if taggedRes.Closed {
		t.Fatalf("build-tag-gated import inside scoped closure MUST NOT close, got %+v", taggedRes)
	}
}

func TestCollectFactsUsesContextFileTargetOSAndTargetPackages(t *testing.T) {
	// Darwin-only vulnerable symbol in vendored dep + .izyan/context.json pinning target_os=linux.
	repo := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/osdep v1.0.0\n",
		"vendor/modules.txt": `# example.com/osdep v1.0.0
## explicit; go 1.21
example.com/osdep/hostid
`,
		"vendor/example.com/osdep/hostid/hostid_linux.go":  "//go:build linux\n\npackage hostid\nfunc Read() string { return \"linux\" }\n",
		"vendor/example.com/osdep/hostid/hostid_darwin.go": "//go:build darwin\n\npackage hostid\nfunc Read() string { return readDarwin() }\nfunc readDarwin() string { return \"mac\" }\n",
		"cmd/api/main.go": "package main\nimport \"example.com/osdep/hostid\"\nfunc main() { _ = hostid.Read() }\n",
		".izyan/context.json": `{
			"target_packages": ["./cmd/api"],
			"deployment_context": {
				"target_os": "linux",
				"network_exposure": "internal"
			}
		}`,
	})

	vuln := domain.Vulnerability{
		ID:     "GO-2026-9101",
		Module: "example.com/osdep",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/osdep",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "example.com/osdep/hostid",
				Symbols: []string{"readDarwin"},
			}},
		}},
	}
	resolver := &capturingAffectedResolver{
		res: domain.AffectedResult{
			SelectedModule:  "example.com/osdep",
			SelectedModules: []string{"example.com/osdep"},
			ResolvedVersion: "v1.0.0",
			ModulePresent:   domain.ClaimTrue,
			VersionAffected: domain.ClaimTrue,
			PackagePresent:  domain.ClaimTrue,
			BuildRelevant:   domain.ClaimTrue,
		},
	}

	facts, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:           "ctx-os-excluded",
		RepoDir:          repo,
		VulnID:           vuln.ID,
		SkipGovulncheck:  true,
		VulnSource:       staticVulnSource{vuln: vuln},
		AffectedResolver: resolver,
	})
	if err != nil {
		t.Fatalf("CollectFacts failed: %v", err)
	}
	if facts.FastPathVerdict != VerdictNotAffected || facts.FastPathBasis != "all_go_os_excluded" {
		t.Fatalf("expected NOT_AFFECTED via all_go_os_excluded from .izyan/context.json target_os=linux, got %+v", facts)
	}
	if facts.Product.GOOS != "linux" || !reflect.DeepEqual(facts.Product.TargetPackages, []string{"./cmd/api"}) {
		t.Fatalf("expected GOOS=linux and target_packages=[./cmd/api], got %+v", facts.Product)
	}
	if facts.DeploymentContext == nil || facts.DeploymentContext.NetworkExposure != "internal" {
		t.Fatalf("expected DeploymentContext populated on Facts, got %+v", facts.DeploymentContext)
	}
}
