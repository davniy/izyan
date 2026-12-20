package harness

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/domain"
)

func setupVendoredTestRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	return dir
}

func TestAllGoASTPackageAbsentAndBuildTagGuard(t *testing.T) {
	baseFiles := map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/lib v1.0.0\n",
		"vendor/modules.txt": `# example.com/lib v1.0.0
## explicit; go 1.21
example.com/lib/safe
example.com/lib/vuln
`,
		"vendor/example.com/lib/safe/safe.go": "package safe\nfunc Ping() string { return \"ok\" }\n",
		"vendor/example.com/lib/vuln/vuln.go": "package vuln\nfunc Parse(s string) string { return s }\n",
		"main.go":                             "package main\nimport \"example.com/lib/safe\"\nfunc main() { _ = safe.Ping() }\n",
	}

	vuln := &domain.Vulnerability{
		ID:     "GO-2026-9001",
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
		PackagePresent:  domain.ClaimUnknown,
	}

	// 1. Clean absence -> NOT_AFFECTED via all_go_package_absent.
	repoClean := setupVendoredTestRepo(t, baseFiles)
	res := CheckAllGoASTAbsence(context.Background(), repoClean, vuln, aff, domain.ProductSnapshot{}, false)
	if !res.Closed || res.Verdict != VerdictNotAffected || res.Basis != "all_go_package_absent" {
		t.Fatalf("expected NOT_AFFECTED all_go_package_absent, got %+v", res)
	}

	// 2. Build-tag-gated product file imports and calls vuln.Parse -> MUST NOT close!
	filesTaggedCall := cloneStringMap(baseFiles)
	filesTaggedCall["extra_custom.go"] = "//go:build customtag\n\npackage main\nimport \"example.com/lib/vuln\"\nfunc use() { _ = vuln.Parse(\"x\") }\n"
	repoTaggedCall := setupVendoredTestRepo(t, filesTaggedCall)
	res = CheckAllGoASTAbsence(context.Background(), repoTaggedCall, vuln, aff, domain.ProductSnapshot{}, false)
	if res.Closed {
		t.Fatalf("build-tag-gated caller MUST NOT be closed as safe, got %+v", res)
	}

	// 3. Build-tag-gated product file imports vuln without calling Parse -> closes via Mode 2 (all_go_ast_unreferenced), NOT package_absent.
	filesTaggedUnused := cloneStringMap(baseFiles)
	filesTaggedUnused["vendor/example.com/lib/vuln/vuln.go"] = "package vuln\nfunc Safe() {}\nfunc Parse(s string) string { return s }\n"
	filesTaggedUnused["extra_custom.go"] = "//go:build customtag\n\npackage main\nimport \"example.com/lib/vuln\"\nfunc use() { vuln.Safe() }\n"
	repoTaggedUnused := setupVendoredTestRepo(t, filesTaggedUnused)
	res = CheckAllGoASTAbsence(context.Background(), repoTaggedUnused, vuln, aff, domain.ProductSnapshot{}, false)
	if !res.Closed || res.Verdict != VerdictNoExploitPathFound || res.Basis != "all_go_ast_unreferenced" {
		t.Fatalf("expected all_go_ast_unreferenced when build-tagged file only calls Safe(), got %+v", res)
	}

	// 4. Product imports "plugin" -> MUST NOT close (dynamic escape).
	filesPlugin := cloneStringMap(baseFiles)
	filesPlugin["plug.go"] = "package main\nimport _ \"plugin\"\n"
	repoPlugin := setupVendoredTestRepo(t, filesPlugin)
	res = CheckAllGoASTAbsence(context.Background(), repoPlugin, vuln, aff, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "plugin") {
		t.Fatalf("plugin import MUST block all_go AST closure, got %+v", res)
	}

	// 5. Product has //go:linkname targeting vuln pkg -> MUST NOT close.
	filesLinkname := cloneStringMap(baseFiles)
	filesLinkname["link.go"] = "package main\nimport _ \"unsafe\"\n//go:linkname sneaky example.com/lib/vuln.Parse\nfunc sneaky(string) string\n"
	repoLinkname := setupVendoredTestRepo(t, filesLinkname)
	res = CheckAllGoASTAbsence(context.Background(), repoLinkname, vuln, aff, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "linkname") {
		t.Fatalf("go:linkname MUST block all_go AST closure, got %+v", res)
	}
}

func TestAllGoASTUnreferencedEntrypointsAndCounterfixtures(t *testing.T) {
	// Transitive dependency imports example.com/lib/parser, calling only SafeTokenize(),
	// while the vulnerability is in Parse() -> parseHelper() -> parseInternal().
	baseFiles := map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire (\n\texample.com/lib v1.0.0\n\texample.com/mid v1.0.0\n)\n",
		"vendor/modules.txt": `# example.com/lib v1.0.0
## explicit; go 1.21
example.com/lib/parser
# example.com/mid v1.0.0
## explicit; go 1.21
example.com/mid/helper
`,
		"vendor/example.com/lib/parser/parser.go": `package parser

func SafeTokenize(s string) string { return s }
func Parse(s string) string        { return parseHelper(s) }
func parseHelper(s string) string  { return parseInternal(s) }
func parseInternal(s string) string { return s }
`,
		"vendor/example.com/mid/helper/helper.go": `package helper
import "example.com/lib/parser"
func Run(s string) string { return parser.SafeTokenize(s) }
`,
		"main.go": `package main
import "example.com/mid/helper"
func main() { _ = helper.Run("hi") }
`,
	}

	vuln := &domain.Vulnerability{
		ID:     "GO-2026-9002",
		Module: "example.com/lib",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/lib",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "example.com/lib/parser",
				Symbols: []string{"Parse", "parseInternal"},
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

	// 1. Transitive importer calls only SafeTokenize, never Parse -> NO_EXPLOIT_PATH_FOUND.
	repoSafe := setupVendoredTestRepo(t, baseFiles)
	res := CheckAllGoASTAbsence(context.Background(), repoSafe, vuln, aff, domain.ProductSnapshot{}, false)
	if !res.Closed || res.Verdict != VerdictNoExploitPathFound || res.Basis != "all_go_ast_unreferenced" {
		t.Fatalf("expected all_go_ast_unreferenced closure, got %+v", res)
	}

	// 2. Transitive importer calls Parse via aliased import -> MUST NOT close!
	filesAliasedCall := cloneStringMap(baseFiles)
	filesAliasedCall["vendor/example.com/mid/helper/helper.go"] = `package helper
import p "example.com/lib/parser"
func Run(s string) string { return p.Parse(s) }
`
	repoAliasedCall := setupVendoredTestRepo(t, filesAliasedCall)
	res = CheckAllGoASTAbsence(context.Background(), repoAliasedCall, vuln, aff, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "live reference") {
		t.Fatalf("aliased live call MUST block closure, got %+v", res)
	}

	// 3. Transitive importer uses dot-import -> MUST NOT close!
	filesDotImport := cloneStringMap(baseFiles)
	filesDotImport["vendor/example.com/mid/helper/helper.go"] = `package helper
import . "example.com/lib/parser"
func Run(s string) string { return SafeTokenize(s) }
`
	repoDotImport := setupVendoredTestRepo(t, filesDotImport)
	res = CheckAllGoASTAbsence(context.Background(), repoDotImport, vuln, aff, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "dot-import") {
		t.Fatalf("dot-import MUST block closure, got %+v", res)
	}

	// 4. Vulnerable symbol reachable from exported method (e.g. missing-call or method receiver) -> MUST NOT close!
	filesMethod := cloneStringMap(baseFiles)
	filesMethod["vendor/example.com/lib/parser/parser.go"] = `package parser
type Tokenizer struct{}
func (t *Tokenizer) Next(s string) string { return parseInternal(s) }
func SafeTokenize(s string) string        { return s }
func Parse(s string) string               { return parseInternal(s) }
func parseInternal(s string) string       { return s }
`
	repoMethod := setupVendoredTestRepo(t, filesMethod)
	res = CheckAllGoASTAbsence(context.Background(), repoMethod, vuln, aff, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "exported method") {
		t.Fatalf("exported method entrypoint MUST block closure, got %+v", res)
	}

	// 5. Vulnerable symbol reachable from init() -> MUST NOT close!
	filesInit := cloneStringMap(baseFiles)
	filesInit["vendor/example.com/lib/parser/parser.go"] = `package parser
func init()                         { _ = parseInternal("boot") }
func SafeTokenize(s string) string  { return s }
func Parse(s string) string         { return parseInternal(s) }
func parseInternal(s string) string { return s }
`
	repoInit := setupVendoredTestRepo(t, filesInit)
	res = CheckAllGoASTAbsence(context.Background(), repoInit, vuln, aff, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "init()") {
		t.Fatalf("init() entrypoint MUST block closure, got %+v", res)
	}

	// 6. Vulnerable symbol reachable from package-level var -> MUST NOT close!
	filesVar := cloneStringMap(baseFiles)
	filesVar["vendor/example.com/lib/parser/parser.go"] = `package parser
var defaultFn = parseInternal
func SafeTokenize(s string) string  { return s }
func Parse(s string) string         { return parseInternal(s) }
func parseInternal(s string) string { return s }
`
	repoVar := setupVendoredTestRepo(t, filesVar)
	res = CheckAllGoASTAbsence(context.Background(), repoVar, vuln, aff, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "package-level var") {
		t.Fatalf("package-level var MUST block closure, got %+v", res)
	}

	// 7. Declared symbol missing from package (version/rename mismatch) -> MUST NOT close!
	vulnMissingSym := &domain.Vulnerability{
		ID:     "GO-2026-9003",
		Module: "example.com/lib",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/lib",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "example.com/lib/parser",
				Symbols: []string{"Parse", "RenamedSymbolNotFound"},
			}},
		}},
	}
	res = CheckAllGoASTAbsence(context.Background(), repoSafe, vulnMissingSym, aff, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "not declared") {
		t.Fatalf("undeclared symbol MUST block closure, got %+v", res)
	}

	// 8. Package-level-only advisory (no declared symbols) with linked package -> MUST NOT close!
	vulnPkgOnly := &domain.Vulnerability{
		ID:     "GO-2026-9004",
		Module: "example.com/lib",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/lib",
			AffectedPackages: []domain.AffectedPackage{{
				Path: "example.com/lib/parser",
			}},
		}},
	}
	res = CheckAllGoASTAbsence(context.Background(), repoSafe, vulnPkgOnly, aff, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "package-level only") {
		t.Fatalf("linked package-level-only advisory MUST block closure, got %+v", res)
	}

	// 9. Stdlib advisory -> MUST NOT close!
	vulnStd := &domain.Vulnerability{
		ID:     "GO-2026-9005",
		Module: "stdlib",
		AffectedModules: []domain.AffectedModule{{
			Module: "stdlib",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "net/http",
				Symbols: []string{"ListenAndServe"},
			}},
		}},
	}
	affStd := domain.AffectedResult{
		SelectedModule:  "stdlib",
		SelectedModules: []string{"stdlib"},
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimTrue,
	}
	res = CheckAllGoASTAbsence(context.Background(), repoSafe, vulnStd, affStd, domain.ProductSnapshot{}, false)
	if res.Closed {
		t.Fatalf("stdlib advisory MUST NOT close via all_go AST, got %+v", res)
	}
}

func TestAllGoASTIntegrationWithCollectFactsAndVerify(t *testing.T) {
	// Verify end-to-end CollectFacts -> Verify -> RenderOpenVEX without running govulncheck.
	repo := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire (\n\texample.com/lib v1.0.0\n\texample.com/mid v1.0.0\n)\n",
		"vendor/modules.txt": `# example.com/lib v1.0.0
## explicit; go 1.21
example.com/lib/parser
# example.com/mid v1.0.0
## explicit; go 1.21
example.com/mid/helper
`,
		"vendor/example.com/lib/parser/parser.go": "package parser\nfunc Safe(s string) string { return s }\nfunc Parse(s string) string { return parseInner(s) }\nfunc parseInner(s string) string { return s }\n",
		"vendor/example.com/mid/helper/helper.go": "package helper\nimport \"example.com/lib/parser\"\nfunc Run(s string) string { return parser.Safe(s) }\n",
		"main.go": "package main\nimport \"example.com/mid/helper\"\nfunc main() { _ = helper.Run(\"hi\") }\n",
	})

	vuln := domain.Vulnerability{
		ID:     "GO-2026-9010",
		Module: "example.com/lib",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/lib",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "example.com/lib/parser",
				Symbols: []string{"Parse", "parseInner"},
			}},
		}},
	}
	resolver := &capturingAffectedResolver{
		res: domain.AffectedResult{
			SelectedModule:  "example.com/lib",
			SelectedModules: []string{"example.com/lib"},
			ResolvedVersion: "v1.0.0",
			ModulePresent:   domain.ClaimTrue,
			VersionAffected: domain.ClaimTrue,
			PackagePresent:  domain.ClaimTrue,
			BuildRelevant:   domain.ClaimTrue,
		},
	}

	facts, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:           "allgo-e2e",
		RepoDir:          repo,
		VulnID:           vuln.ID,
		VulnSource:       staticVulnSource{vuln: vuln},
		AffectedResolver: resolver,
	})
	if err != nil {
		t.Fatalf("CollectFacts: %v", err)
	}
	if facts.FastPathVerdict != VerdictNoExploitPathFound || facts.FastPathBasis != "all_go_ast_unreferenced" {
		t.Fatalf("expected fast-path NO_EXPLOIT_PATH_FOUND via all_go_ast_unreferenced, got %+v", facts)
	}
	if !facts.Guards.AllGoASTUnreferenced {
		t.Fatalf("expected Guards.AllGoASTUnreferenced=true, got %+v", facts.Guards)
	}
	// govulncheck should have been skipped completely (0 RAM / 0s).
	if facts.Product.GovulncheckMode != "" {
		t.Fatalf("expected govulncheck to be skipped on all_go fast-path, got mode=%q", facts.Product.GovulncheckMode)
	}

	verdict := Verify(facts, nil)
	if verdict.FinalVerdict != VerdictNoExploitPathFound || !verdict.DeterministicClosure || verdict.ClosureBasis != "all_go_ast_unreferenced" {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
	vex, err := RenderOpenVEX(facts, verdict, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("RenderOpenVEX: %v", err)
	}
	if !strings.Contains(string(vex), `"status": "not_affected"`) ||
		!strings.Contains(string(vex), `"justification": "vulnerable_code_not_in_execute_path"`) {
		t.Fatalf("unexpected OpenVEX output:\n%s", string(vex))
	}
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func TestAllGoASTExplicitGOOSExcludesOSSpecificSymbol(t *testing.T) {
	base := map[string]string{
		"go.mod": "module example.com/srv\n\ngo 1.22\n\nrequire example.com/otel v1.0.0\n",
		"vendor/modules.txt": strings.Join([]string{
			"# example.com/otel v1.0.0",
			"## explicit; go 1.22",
			"example.com/otel/resource",
			"",
		}, "\n"),
		"vendor/example.com/otel/resource/common.go": `package resource
func New() string { return platformRead() }
`,
		"vendor/example.com/otel/resource/host_linux.go": `//go:build linux

package resource
func platformRead() string { return "linux" }
`,
		"vendor/example.com/otel/resource/host_darwin.go": `//go:build darwin

package resource
type darwinReader struct{}
func (darwinReader) read() string { return "darwin" }
func platformRead() string { return (darwinReader{}).read() }
`,
		"main.go": `package main
import "example.com/otel/resource"
func main() { _ = resource.New() }
`,
	}

	repo := setupVendoredTestRepo(t, base)
	vuln := &domain.Vulnerability{
		ID:     "GO-2026-OS01",
		Module: "example.com/otel",
		AffectedPackages: []domain.AffectedPackage{
			{Path: "example.com/otel/resource", Symbols: []string{"darwinReader.read"}},
		},
	}
	aff := domain.AffectedResult{
		SelectedModule:  "example.com/otel",
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimTrue,
		BuildRelevant:   domain.ClaimTrue,
	}

	// 1. Explicit GOOS=linux -> darwinReader.read lives only in IgnoredGoFiles -> CLOSED as NOT_AFFECTED.
	resLinux := CheckAllGoASTAbsence(context.Background(), repo, vuln, aff, domain.ProductSnapshot{
		GOOS:   "linux",
		GOARCH: "amd64",
	}, true)
	if !resLinux.Closed || resLinux.Verdict != VerdictNotAffected || resLinux.Basis != "all_go_os_excluded" {
		t.Fatalf("expected all_go_os_excluded under explicit GOOS=linux, got %+v", resLinux)
	}

	// 2. Implicit GOOS (explicitGOOS=false) -> must NOT close (target OS could be darwin).
	resImplicit := CheckAllGoASTAbsence(context.Background(), repo, vuln, aff, domain.ProductSnapshot{
		GOOS:   "linux",
		GOARCH: "amd64",
	}, false)
	if resImplicit.Closed {
		t.Fatalf("implicit GOOS must NOT close OS-specific vulnerability, got %+v", resImplicit)
	}

	// 3. Explicit GOOS=darwin -> darwinReader.read IS compiled -> must NOT close.
	resDarwin := CheckAllGoASTAbsence(context.Background(), repo, vuln, aff, domain.ProductSnapshot{
		GOOS:   "darwin",
		GOARCH: "arm64",
	}, true)
	if resDarwin.Closed {
		t.Fatalf("explicit GOOS=darwin compiles darwinReader.read and must NOT close, got %+v", resDarwin)
	}

	// 4. Multi-symbol advisory where one symbol ("New") IS compiled on linux -> must NOT close,
	//    and should surface product CallSites for Step 3.
	vulnMixed := &domain.Vulnerability{
		ID:     "GO-2026-OS02",
		Module: "example.com/otel",
		AffectedPackages: []domain.AffectedPackage{
			{Path: "example.com/otel/resource", Symbols: []string{"New", "darwinReader.read"}},
		},
	}
	resMixed := CheckAllGoASTAbsence(context.Background(), repo, vulnMixed, aff, domain.ProductSnapshot{
		GOOS:   "linux",
		GOARCH: "amd64",
	}, true)
	if resMixed.Closed {
		t.Fatalf("mixed compiled+ignored symbols must NOT close, got %+v", resMixed)
	}
	if len(resMixed.CallSites) == 0 || resMixed.CallSites[0].File != "main.go" {
		t.Fatalf("expected all_go AST to surface main.go call site on open case, got %+v", resMixed.CallSites)
	}
}

func TestVerifyStdlibGoModFallbackDemotesExploitableFP(t *testing.T) {
	facts := Facts{
		CaseID:   "stdlib-fallback-fp",
		Advisory: AdvisoryBrief{ID: "CVE-2022-41717", Module: "stdlib"},
		Product: ProductBrief{
			MainModule: "example.com/srv",
			GoVersion:  "1.19",
			DepVersion: "stdlib@go1.19",
		},
		Limitations: []string{
			"stdlib version check fell back to the go.mod minimum — actual release toolchain unknown",
		},
	}
	analysis := &Result{
		Submitted: true,
		Observations: []Observation{{
			ID:        "ev-1",
			Tool:      "read_file",
			RawOutput: "read_file server.go:1-20\n12: srv.ListenAndServeTLS(cert, key)",
			ReadRange: &ReadRange{File: "server.go", StartLine: 1, EndLine: 20},
		}},
		Submission: &Submission{
			Assessment:       "exploitable",
			Summary:          "HTTP/2 server enabled on Go 1.19",
			Entrypoint:       "HTTPS server",
			InputOrigin:      "untrusted_network",
			MitigationOrGate: "none",
			Citations:        []Citation{{EvID: "ev-1", File: "server.go", Line: 12, Quote: "srv.ListenAndServeTLS(cert, key)"}},
		},
	}

	v := Verify(facts, analysis)
	if v.FinalVerdict != VerdictNeedsEnvConfirmation || v.VEXStatus != VEXStatusUnderInvestigation {
		t.Fatalf("expected stdlib go.mod fallback EXPLOITABLE to demote to NEEDS_ENV_CONFIRMATION/under_investigation, got %+v", v)
	}
	if v.DemotedFrom != VerdictExploitable || v.ExternalQuestion == "" {
		t.Fatalf("expected demotion metadata and toolchain question, got %+v", v)
	}

	// When binary measured the Go version (no fallback limitation), EXPLOITABLE stays EXPLOITABLE/affected.
	factsMeasured := facts
	factsMeasured.Limitations = nil
	vMeasured := Verify(factsMeasured, analysis)
	if vMeasured.FinalVerdict != VerdictExploitable || vMeasured.VEXStatus != VEXStatusAffected {
		t.Fatalf("measured stdlib EXPLOITABLE must stay EXPLOITABLE/affected, got %+v", vMeasured)
	}

	// When the primary affected dependency is a third-party module (known version from go.mod),
	// EXPLOITABLE stays EXPLOITABLE/affected even if a stdlib fallback note also exists.
	factsThirdParty := facts
	factsThirdParty.Product.DepVersion = "google.golang.org/grpc@v1.55.0"
	vThirdParty := Verify(factsThirdParty, analysis)
	if vThirdParty.FinalVerdict != VerdictExploitable || vThirdParty.VEXStatus != VEXStatusAffected {
		t.Fatalf("third-party affected dep must stay EXPLOITABLE, got %+v", vThirdParty)
	}
}

func TestQuoteMentionsAPIPackagePathAndCriticLibraryHint(t *testing.T) {
	if !quoteMentionsAPI(
		"This vulnerability only affects users of the timestamp-authority/v2/pkg/verification package",
		"github.com/sigstore/timestamp-authority/v2/pkg/verification.VerifyTimestampResponse",
	) {
		t.Fatal("expected quote mentioning package path suffix to match full pkg.Func API")
	}

	// Verify critic prompt explicitly notes library modules (no package main).
	facts := Facts{
		Advisory: AdvisoryBrief{ID: "CVE-2022-28948", Summary: "YAML panic"},
		Product:  ProductBrief{MainModule: "example.com/assertlib", IsLibrary: true},
	}
	analysis := &Result{
		Submitted: true,
		Submission: &Submission{
			Assessment: "exploitable",
			Summary:    "Exported helper passes caller string to yaml.Unmarshal",
		},
	}
	v := Verdict{FinalVerdict: VerdictExploitable, Reason: analysis.Submission.Summary}
	prompt := buildCriticPrompt(facts, analysis, v)
	if !strings.Contains(prompt, "Module shape: Go library") {
		t.Fatalf("expected library hint in critic prompt:\n%s", prompt)
	}
}

func TestAllGoASTCodeGeneratorPluginGuardAndImportersFact(t *testing.T) {
	// 1. Code-generator plugin package (e.g. protobuf plugin/unmarshal) is NOT imported at runtime,
	//    yet MUST NOT be closed by all_go_package_absent or affected_chain package-absence fast-path.
	codegenRepo := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/proto v1.3.1\n",
		"vendor/modules.txt": `# example.com/proto v1.3.1
## explicit; go 1.21
example.com/proto/runtime
`,
		"vendor/example.com/proto/runtime/rt.go": "package runtime\nfunc Wire() {}\n",
		"main.go":                                "package main\nimport \"example.com/proto/runtime\"\nfunc main() { runtime.Wire() }\n",
	})
	codegenVuln := domain.Vulnerability{
		ID:     "GO-2021-0053",
		Module: "example.com/proto",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/proto",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "example.com/proto/plugin/unmarshal",
				Symbols: []string{"unmarshal.Generate"},
			}},
		}},
	}
	affAbsent := domain.AffectedResult{
		SelectedModule:  "example.com/proto",
		SelectedModules: []string{"example.com/proto"},
		ResolvedVersion: "v1.3.1",
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimFalse,
		BuildRelevant:   domain.ClaimFalse,
	}
	res := CheckAllGoASTAbsence(context.Background(), codegenRepo, &codegenVuln, affAbsent, domain.ProductSnapshot{}, false)
	if res.Closed || !strings.Contains(res.Note, "code-generator plugin") {
		t.Fatalf("expected code-generator plugin package to block all_go closure, got %+v", res)
	}

	facts, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:           "codegen-guard",
		RepoDir:          codegenRepo,
		VulnID:           codegenVuln.ID,
		SkipGovulncheck:  true,
		VulnSource:       staticVulnSource{vuln: codegenVuln},
		AffectedResolver: &capturingAffectedResolver{res: affAbsent},
	})
	if err != nil {
		t.Fatalf("CollectFacts: %v", err)
	}
	if facts.FastPathVerdict != "" {
		t.Fatalf("code-generator plugin must block NOT_AFFECTED fast-path, got %q (%s)", facts.FastPathVerdict, facts.FastPathReason)
	}
	if !facts.Guards.CodeGenerator {
		t.Fatalf("expected Guards.CodeGenerator=true, got %+v", facts.Guards)
	}

	// 1b. Code-generator plugin that imports a generator framework (e.g.
	//     protoc-gen-gogo/generator) without go/format must ALSO trigger the guard.
	protoPluginRepo := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/proto v1.3.1\n",
		"vendor/modules.txt": `# example.com/proto v1.3.1
## explicit; go 1.21
example.com/proto/runtime
example.com/proto/plugin/unmarshal
`,
		"vendor/example.com/proto/runtime/rt.go":         "package runtime\nfunc Wire() {}\n",
		"vendor/example.com/proto/plugin/unmarshal/u.go": "package unmarshal\nimport \"example.com/proto/protoc-gen-gogo/generator\"\nvar _ = generator.Version\nfunc Generate() {}\n",
		"main.go": "package main\nimport \"example.com/proto/runtime\"\nfunc main() { runtime.Wire() }\n",
	})
	protoVuln := domain.Vulnerability{
		ID:     "GO-2026-9098",
		Module: "example.com/proto",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/proto",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "example.com/proto/plugin/unmarshal",
				Symbols: []string{"Generate"},
			}},
		}},
	}
	protoRes := CheckAllGoASTAbsence(context.Background(), protoPluginRepo, &protoVuln, domain.AffectedResult{
		SelectedModule:  "example.com/proto",
		SelectedModules: []string{"example.com/proto"},
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimUnknown,
	}, domain.ProductSnapshot{}, false)
	if protoRes.Closed || !strings.Contains(protoRes.Note, "code-generator plugin") {
		t.Fatalf("protoc-gen-gogo/generator plugin must trigger code-generator guard, got %+v", protoRes)
	}

	// 2. Ordinary non-generator vendored */plugin/* package (no go/format, text/template, etc.)
	//    releases the veto and still allows all_go_package_absent closure.
	plainPluginRepo := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/auth v1.0.0\n",
		"vendor/modules.txt": `# example.com/auth v1.0.0
## explicit; go 1.21
example.com/auth/core
example.com/auth/plugin/ldap
`,
		"vendor/example.com/auth/core/core.go":        "package core\nfunc Init() {}\n",
		"vendor/example.com/auth/plugin/ldap/ldap.go": "package ldap\nfunc Auth(u string) bool { return u != \"\" }\n",
		"main.go": "package main\nimport \"example.com/auth/core\"\nfunc main() { core.Init() }\n",
	})
	plainPluginVuln := domain.Vulnerability{
		ID:     "GO-2026-9099",
		Module: "example.com/auth",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/auth",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "example.com/auth/plugin/ldap",
				Symbols: []string{"Auth"},
			}},
		}},
	}
	plainRes := CheckAllGoASTAbsence(context.Background(), plainPluginRepo, &plainPluginVuln, domain.AffectedResult{
		SelectedModule:  "example.com/auth",
		SelectedModules: []string{"example.com/auth"},
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimUnknown,
	}, domain.ProductSnapshot{}, false)
	if !plainRes.Closed || plainRes.Basis != "all_go_package_absent" {
		t.Fatalf("ordinary non-generator vendored plugin package should allow all_go_package_absent, got %+v", plainRes)
	}

	// 3. When all_go does NOT close (transitive importer calls vulnerable symbol), ImportersByPkg
	//    must be populated and surfaced into Facts, BuildUserBrief, and buildCriticPrompt.
	openRepo := setupVendoredTestRepo(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire (\n\texample.com/otel v1.0.0\n\texample.com/mid v1.0.0\n)\n",
		"vendor/modules.txt": `# example.com/otel v1.0.0
## explicit; go 1.21
example.com/otel/resource
# example.com/mid v1.0.0
## explicit; go 1.21
example.com/mid/trace
`,
		"vendor/example.com/otel/resource/res.go": "package resource\nfunc Detect() string { return \"host\" }\n",
		"vendor/example.com/mid/trace/trace.go":   "package trace\nimport \"example.com/otel/resource\"\nfunc Start() string { return resource.Detect() }\n",
		"main.go":                                 "package main\nimport \"example.com/mid/trace\"\nfunc main() { _ = trace.Start() }\n",
	})
	otelVuln := domain.Vulnerability{
		ID:     "GO-2026-9100",
		Module: "example.com/otel",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/otel",
			AffectedPackages: []domain.AffectedPackage{{
				Path:    "example.com/otel/resource",
				Symbols: []string{"Detect"},
			}},
		}},
	}
	otelAff := domain.AffectedResult{
		SelectedModule:  "example.com/otel",
		SelectedModules: []string{"example.com/otel"},
		ResolvedVersion: "v1.0.0",
		ModulePresent:   domain.ClaimTrue,
		VersionAffected: domain.ClaimTrue,
		PackagePresent:  domain.ClaimTrue,
		BuildRelevant:   domain.ClaimTrue,
	}
	openFacts, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:           "importers-surfaced",
		RepoDir:          openRepo,
		VulnID:           otelVuln.ID,
		SkipGovulncheck:  true,
		VulnSource:       staticVulnSource{vuln: otelVuln},
		AffectedResolver: &capturingAffectedResolver{res: otelAff},
	})
	if err != nil {
		t.Fatalf("CollectFacts openRepo: %v", err)
	}
	foundImporterFact := false
	for _, f := range openFacts.Deterministic {
		if strings.HasPrefix(f.ID, "allgo-importers-") && strings.Contains(f.Text, "example.com/mid/trace") {
			foundImporterFact = true
			break
		}
	}
	if !foundImporterFact {
		t.Fatalf("expected allgo-importers-* fact listing example.com/mid/trace, got %+v", openFacts.Deterministic)
	}
	brief := BuildUserBrief(openFacts)
	if !strings.Contains(brief, "example.com/mid/trace") {
		t.Fatalf("BuildUserBrief missing allgo-importers fact:\n%s", brief)
	}
	criticPrompt := buildCriticPrompt(openFacts, &Result{
		Submitted:  true,
		Submission: &Submission{Assessment: "not_exploitable", Summary: "not used"},
	}, Verdict{FinalVerdict: VerdictUnknown, DemotedFrom: "not_exploitable"})
	if !strings.Contains(criticPrompt, "allgo-importers-") || !strings.Contains(criticPrompt, "example.com/mid/trace") {
		t.Fatalf("buildCriticPrompt missing allgo-importers fact:\n%s", criticPrompt)
	}

	// 4. Multi-package advisory where one package is linked and another is absent
	//    must emit allgo-absent-* in Facts, BuildUserBrief, and buildCriticPrompt.
	multiVuln := domain.Vulnerability{
		ID:     "GO-2026-9101",
		Module: "example.com/otel",
		AffectedModules: []domain.AffectedModule{{
			Module: "example.com/otel",
			AffectedPackages: []domain.AffectedPackage{
				{Path: "example.com/otel/resource", Symbols: []string{"Detect"}},
				{Path: "example.com/otel/xds", Symbols: []string{"NewServer"}},
			},
		}},
	}
	multiFacts, err := CollectFacts(context.Background(), CollectFactsRequest{
		CaseID:           "absent-pkg-surfaced",
		RepoDir:          openRepo,
		VulnID:           multiVuln.ID,
		SkipGovulncheck:  true,
		VulnSource:       staticVulnSource{vuln: multiVuln},
		AffectedResolver: &capturingAffectedResolver{res: otelAff},
	})
	if err != nil {
		t.Fatalf("CollectFacts multiVuln: %v", err)
	}
	foundAbsent := false
	for _, f := range multiFacts.Deterministic {
		if strings.HasPrefix(f.ID, "allgo-absent-") && strings.Contains(f.Text, "example.com/otel/xds") {
			foundAbsent = true
			break
		}
	}
	if !foundAbsent {
		t.Fatalf("expected allgo-absent-* fact for example.com/otel/xds, got %+v", multiFacts.Deterministic)
	}
	multiBrief := BuildUserBrief(multiFacts)
	if !strings.Contains(multiBrief, "allgo-absent-") || !strings.Contains(multiBrief, "example.com/otel/xds") {
		t.Fatalf("BuildUserBrief missing allgo-absent fact:\n%s", multiBrief)
	}
	multiCritic := buildCriticPrompt(multiFacts, &Result{
		Submitted:  true,
		Submission: &Submission{Assessment: "not_exploitable", Summary: "xds absent"},
	}, Verdict{FinalVerdict: VerdictUnknown, DemotedFrom: "not_exploitable"})
	if !strings.Contains(multiCritic, "allgo-absent-") || !strings.Contains(multiCritic, "example.com/otel/xds") {
		t.Fatalf("buildCriticPrompt missing allgo-absent fact:\n%s", multiCritic)
	}
}
