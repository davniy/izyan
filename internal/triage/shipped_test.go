package triage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// shippedFixtureRepo is the acceptance fixture: a root module with one main
// package importing internal/a, a vendored advisory dependency, and a fuzz
// tree that imports and calls the vulnerable code without being shipped.
func shippedFixtureRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vuln v1.2.3
`)
	writeLeanTriageFile(t, repo, "cmd/app/main.go", `package main

import "example.com/product/internal/a"

func main() {
	a.Serve()
}
`)
	writeLeanTriageFile(t, repo, "internal/a/a.go", `package a

func Serve() {}
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/vuln v1.2.3
## explicit; go 1.22
example.com/vuln
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/vuln/vuln.go", `package vuln

func Vulnerable() {}
`)
	writeLeanTriageFile(t, repo, "testtools/x/x.go", `package x

import "example.com/vuln"

func Fuzz() {
	vuln.Vulnerable()
}
`)
	return repo
}

func shippedTestAdvisory() *Advisory {
	return &Advisory{
		ID:      "CVE-2026-9001",
		Summary: "example.com/vuln is callable",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vuln",
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.3.0"}},
			Symbols:     []string{"Vulnerable"},
			ImportPaths: []string{"example.com/vuln"},
		}},
	}
}

func TestShippedPackagesApplicationClosure(t *testing.T) {
	repo := shippedFixtureRepo(t)
	got, err := ShippedPackages(repo)
	if err != nil {
		t.Fatalf("ShippedPackages: %v", err)
	}
	if !got.Complete {
		t.Fatalf("complete = false, reasons = %v", got.UnknownReasons)
	}
	if !reflect.DeepEqual(got.Roots, []string{"cmd/app"}) {
		t.Fatalf("roots = %v, want [cmd/app]", got.Roots)
	}
	wantDirs := map[string]bool{"cmd/app": true, "internal/a": true}
	if !reflect.DeepEqual(got.Dirs, wantDirs) {
		t.Fatalf("dirs = %v, want %v", got.Dirs, wantDirs)
	}
	if !reflect.DeepEqual(got.OutsideDirs(), []string{"testtools/x"}) {
		t.Fatalf("outside = %v, want [testtools/x]", got.OutsideDirs())
	}
	if got.ProductShape() != "application" || !got.Restricted() {
		t.Fatalf("shape/restricted = %s/%v, want application/true", got.ProductShape(), got.Restricted())
	}

	ctx := context.Background()
	env := Env{Repo: repo, Shipped: &got}
	status, reason := CheckClaim(ctx, env, &Claim{
		Check: CheckOccurrence, Subject: "example.com/vuln", Scope: ScopeFirstParty,
	})
	if status != StatusRefuted {
		t.Fatalf("first_party occurrence = %s (%s), want REFUTED", status, reason)
	}
	status, reason = CheckClaim(ctx, env, &Claim{
		Check: CheckOccurrence, Subject: "example.com/vuln", Scope: ScopeAllGo,
	})
	if status != StatusVerified {
		t.Fatalf("all_go occurrence = %s (%s), want VERIFIED", status, reason)
	}
}

func TestShippedPackagesRootlessIsLibrary(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "internal/a/a.go", "package a\n\nfunc Vulnerable() {}\n")
	writeLeanTriageFile(t, repo, "internal/b/b.go", "package b\n\nconst name = \"Vulnerable\"\n")

	got, err := ShippedPackages(repo)
	if err != nil {
		t.Fatalf("ShippedPackages: %v", err)
	}
	if !got.Complete || len(got.Roots) != 0 || got.Restricted() {
		t.Fatalf("rootless measurement = %+v, want complete and unrestricted", got)
	}
	if got.ProductShape() != "library_or_unknown" {
		t.Fatalf("shape = %s, want library_or_unknown", got.ProductShape())
	}
	status, reason := CheckClaim(context.Background(), Env{Repo: repo, Shipped: &got}, &Claim{
		Check: CheckOccurrence, Subject: "Vulnerable", Scope: ScopeFirstParty,
	})
	if status != StatusVerified {
		t.Fatalf("sibling-package occurrence = %s (%s), want VERIFIED", status, reason)
	}
}

func TestShippedPackagesIncompleteIsUnrestricted(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "cmd/app/main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "mixed/a.go", "package a\n")
	writeLeanTriageFile(t, repo, "mixed/b.go", "package b\n")

	got, err := ShippedPackages(repo)
	if err != nil {
		t.Fatalf("ShippedPackages: %v", err)
	}
	if got.Complete || got.Restricted() {
		t.Fatalf("mixed-package measurement = %+v, want incomplete and unrestricted", got)
	}
	if !strings.Contains(strings.Join(got.UnknownReasons, " "), "mixes package clauses") {
		t.Fatalf("reasons = %v, want a mixed-clause reason", got.UnknownReasons)
	}
}

func TestShippedPackagesUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a 0000 directory")
	}
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "cmd/app/main.go", "package main\n\nfunc main() {}\n")
	locked := filepath.Join(repo, "locked")
	writeLeanTriageFile(t, repo, "locked/x.go", "package locked\n")
	if err := os.Chmod(locked, 0); err != nil {
		t.Skipf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	got, err := ShippedPackages(repo)
	if err != nil {
		t.Fatalf("ShippedPackages: %v", err)
	}
	if got.Complete || got.Restricted() {
		t.Fatalf("unreadable-directory measurement = %+v, want incomplete and unrestricted", got)
	}
	if !strings.Contains(strings.Join(got.UnknownReasons, " "), "locked") {
		t.Fatalf("reasons = %v, want the unreadable directory", got.UnknownReasons)
	}
}

func TestShippedPackagesNestedModuleIsNotRoot(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "cmd/app/main.go", `package main

import "example.com/product/internal/a"

func main() { a.Serve() }
`)
	writeLeanTriageFile(t, repo, "internal/a/a.go", "package a\n\nfunc Serve() {}\n")
	writeLeanTriageFile(t, repo, "tools/go.mod", "module example.com/tools\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "tools/cmd/tool/main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "tools/internal/t/t.go", "package t\n\nconst shippedByTools = \"toolsClosureMarker\"\n")

	got, err := ShippedPackages(repo)
	if err != nil {
		t.Fatalf("ShippedPackages: %v", err)
	}
	if !got.Complete {
		t.Fatalf("complete = false, reasons = %v", got.UnknownReasons)
	}
	if !reflect.DeepEqual(got.Roots, []string{"cmd/app"}) {
		t.Fatalf("roots = %v, want only cmd/app", got.Roots)
	}
	if got.Dirs["tools/cmd/tool"] || got.Dirs["tools/internal/t"] {
		t.Fatalf("nested-module dirs shipped: %v", got.Dirs)
	}
	env := Env{Repo: repo, Shipped: &got}
	status, reason := CheckClaim(context.Background(), env, &Claim{
		Check: CheckOccurrence, Subject: "shippedByTools", Scope: ScopeFirstParty,
	})
	if status != StatusRefuted {
		t.Fatalf("nested-module occurrence = %s (%s), want REFUTED", status, reason)
	}
	if status, reason := CheckClaim(context.Background(), env, &Claim{
		Check: CheckOccurrence, Subject: "Serve", Scope: ScopeFirstParty,
	}); status != StatusVerified {
		t.Fatalf("root-module occurrence = %s (%s), want VERIFIED", status, reason)
	}
}

func TestShippedPackagesSkipsTestdataAndVendorMains(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "cmd/app/main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "testdata/tool/main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "vendor/example.com/tool/main.go", "package main\n\nfunc main() {}\n")

	got, err := ShippedPackages(repo)
	if err != nil {
		t.Fatalf("ShippedPackages: %v", err)
	}
	if !got.Complete {
		t.Fatalf("complete = false, reasons = %v", got.UnknownReasons)
	}
	if !reflect.DeepEqual(got.Roots, []string{"cmd/app"}) {
		t.Fatalf("roots = %v, want only cmd/app", got.Roots)
	}
	if !reflect.DeepEqual(got.Dirs, map[string]bool{"cmd/app": true}) {
		t.Fatalf("dirs = %v, want only cmd/app", got.Dirs)
	}
}

func TestShippedPackagesReplaceDirectives(t *testing.T) {
	const (
		rootReplacement = `module example.com/product

go 1.22

require example.com/alias v0.0.0

replace example.com/alias => .
`
		localReplacement = `module example.com/product

go 1.22

require example.com/alias v0.0.0

replace example.com/alias => ./local
`
		externalReplacement = `module example.com/product

go 1.22

require example.com/alias v0.0.0

replace example.com/alias => example.com/other v1.0.0
`
		rootAtVersionReplacement = `module example.com/product

go 1.22

require example.com/alias v0.0.0

replace example.com/alias => example.com/product@v0.0.0
`
		unresolvableReplacement = `module example.com/product

go 1.22

require example.com/alias v0.0.0

replace example.com/alias => ./local v1.0.0
`
	)
	cases := []struct {
		name         string
		goMod        string
		files        map[string]string
		wantDirs     map[string]bool
		wantComplete bool
		wantReason   string
	}{
		{
			name:  "directory target is the repository root",
			goMod: rootReplacement,
			files: map[string]string{
				"secret/secret.go": "package secret\n",
			},
			wantDirs:     map[string]bool{"cmd/app": true, "secret": true},
			wantComplete: true,
		},
		{
			name:  "relative directory target",
			goMod: localReplacement,
			files: map[string]string{
				"local/secret/secret.go": "package secret\n",
			},
			wantDirs:     map[string]bool{"cmd/app": true, "local/secret": true},
			wantComplete: true,
		},
		{
			name:  "nested-module directory target is still a member",
			goMod: localReplacement,
			files: map[string]string{
				"local/go.mod":           "module example.com/local\n\ngo 1.22\n",
				"local/secret/secret.go": "package secret\n",
			},
			wantDirs:     map[string]bool{"cmd/app": true, "local/secret": true},
			wantComplete: true,
		},
		{
			name:         "replacement to another module leaves the snapshot",
			goMod:        externalReplacement,
			wantDirs:     map[string]bool{"cmd/app": true},
			wantComplete: true,
		},
		{
			name:  "replacement to the root module at a version",
			goMod: rootAtVersionReplacement,
			files: map[string]string{
				"secret/secret.go": "package secret\n",
			},
			wantDirs:     map[string]bool{"cmd/app": true, "secret": true},
			wantComplete: true,
		},
		{
			name:  "unresolvable target is incomplete",
			goMod: unresolvableReplacement,
			files: map[string]string{
				"local/secret/secret.go": "package secret\n",
			},
			wantDirs:     map[string]bool{"cmd/app": true},
			wantComplete: false,
			wantReason:   "replace directive example.com/alias => ./local v1.0.0 cannot be resolved to a snapshot directory",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			writeLeanTriageFile(t, repo, "go.mod", tc.goMod)
			writeLeanTriageFile(t, repo, "cmd/app/main.go", `package main

import _ "example.com/alias/secret"

func main() {}
`)
			for rel, content := range tc.files {
				writeLeanTriageFile(t, repo, rel, content)
			}
			got, err := ShippedPackages(repo)
			if err != nil {
				t.Fatalf("ShippedPackages: %v", err)
			}
			if !reflect.DeepEqual(got.Roots, []string{"cmd/app"}) {
				t.Fatalf("roots = %v, want [cmd/app]", got.Roots)
			}
			if !reflect.DeepEqual(got.Dirs, tc.wantDirs) {
				t.Fatalf("dirs = %v, want %v", got.Dirs, tc.wantDirs)
			}
			if got.Complete != tc.wantComplete {
				t.Fatalf("complete = %v, want %v (reasons %v)", got.Complete, tc.wantComplete, got.UnknownReasons)
			}
			if tc.wantReason != "" {
				if !strings.Contains(strings.Join(got.UnknownReasons, " "), tc.wantReason) {
					t.Fatalf("reasons = %v, want %q", got.UnknownReasons, tc.wantReason)
				}
				if got.Restricted() {
					t.Fatal("an incomplete closure must stay unrestricted")
				}
			}
		})
	}
}

func TestShippedPackagesBuildTaggedMainIsRoot(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "cmd/app/main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "platform/main_plan9.go", "//go:build plan9\n\npackage main\n\nfunc main() {}\n")

	got, err := ShippedPackages(repo)
	if err != nil {
		t.Fatalf("ShippedPackages: %v", err)
	}
	if !got.Complete {
		t.Fatalf("complete = false, reasons = %v", got.UnknownReasons)
	}
	if !reflect.DeepEqual(got.Roots, []string{"cmd/app", "platform"}) {
		t.Fatalf("roots = %v, want the syntactic union over build tags", got.Roots)
	}
}

func TestShippedSystemPrompt(t *testing.T) {
	defaultPrompt := BuildSystemPrompt()
	if !strings.Contains(defaultPrompt, "- first_party = non-test .go outside vendor/ and testdata/") {
		t.Fatal("default prompt lost the unrestricted first_party line")
	}
	shipped := &Shipped{Complete: true, Roots: []string{"cmd/app"}}
	restricted := BuildSystemPromptFor(shipped)
	for _, want := range []string{"import closure of the product's main packages", "cannot carry a positive"} {
		if !strings.Contains(restricted, want) {
			t.Fatalf("restricted prompt lacks %q:\n%s", want, restricted)
		}
	}
	if strings.Contains(restricted, "- first_party = non-test .go") {
		t.Fatal("restricted prompt kept the unrestricted first_party line")
	}
}

// TestShippedNegativeRule is the reviewer's fixture (h): on a restricted
// surface the first-party-only import absence plus symbol absence must not
// close code_not_reachable, while the all_go forms remain available.
func TestShippedNegativeRule(t *testing.T) {
	repo := shippedFixtureRepo(t)
	shipped, err := ShippedPackages(repo)
	if err != nil {
		t.Fatalf("ShippedPackages: %v", err)
	}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	adv := shippedTestAdvisory()
	ctx := context.Background()
	env := Env{Repo: repo, Advisory: adv, Graph: graph, Shipped: &shipped}

	verify := func(check CheckKind, scope Scope, subject string) Claim {
		t.Helper()
		c := Claim{ID: "c", Role: RoleDecisive, Check: check, Subject: subject, Scope: scope}
		status, reason := CheckClaim(ctx, env, &c)
		c.Status = status
		c.Reason = reason
		return c
	}
	importFirstParty := verify(CheckAbsence, ScopeFirstParty, "example.com/vuln")
	if importFirstParty.Status != StatusVerified {
		t.Fatalf("first_party import absence = %s (%s), want VERIFIED", importFirstParty.Status, importFirstParty.Reason)
	}
	symbolAbsent := verify(CheckSymbolAbsent, ScopeFirstParty, "Vulnerable")
	if symbolAbsent.Status != StatusVerified {
		t.Fatalf("first_party symbol absence = %s (%s), want VERIFIED", symbolAbsent.Status, symbolAbsent.Reason)
	}
	importAllGo := verify(CheckAbsence, ScopeAllGo, "example.com/vuln")
	if importAllGo.Status != StatusRefuted {
		t.Fatalf("all_go import absence = %s (%s), want REFUTED by the fuzz import", importAllGo.Status, importAllGo.Reason)
	}
	notLive := verify(CheckSymbolNotLive, ScopeAllGo, "Vulnerable")
	if notLive.Status != StatusRefuted {
		t.Fatalf("all_go symbol_not_live = %s (%s), want REFUTED by the fuzz call", notLive.Status, notLive.Reason)
	}

	got := decideWithShipped(CategoryCodeNotReachable, []Claim{importFirstParty, symbolAbsent}, adv, graph, &shipped)
	if got.Accepted {
		t.Fatalf("first-party-only negative accepted on a restricted surface: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "needs the all_go import absence") {
		t.Fatalf("reasons = %v, want the shipped-closure reason", got.Reasons)
	}

	got = decideWithShipped(CategoryCodeNotReachable, []Claim{importFirstParty, symbolAbsent, notLive}, adv, graph, &shipped)
	if got.Accepted {
		t.Fatalf("a refuted all_go half must not close the negative: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "refuted") {
		t.Fatalf("reasons = %v, want the refuted claim", got.Reasons)
	}

	// The all_go half is the allowed way out: an all_go import absence plus
	// the first_party symbol absence closes, as does the verified all_go
	// symbol_not_live pair.
	allGoAbsence := importAllGo
	allGoAbsence.Status = StatusVerified
	if got := decideWithShipped(CategoryCodeNotReachable, []Claim{allGoAbsence, symbolAbsent}, adv, graph, &shipped); !got.Accepted {
		t.Fatalf("all_go import absence + symbol absence rejected: %+v", got)
	}
	notLiveVerified := notLive
	notLiveVerified.Status = StatusVerified
	if got := decideWithShipped(CategoryCodeNotReachable, []Claim{notLiveVerified, symbolAbsent}, adv, graph, &shipped); !got.Accepted {
		t.Fatalf("all_go symbol_not_live + symbol absence rejected: %+v", got)
	}

	// Without the restriction the first-party form keeps its previous
	// behaviour, and the same first-party absence is no longer an absence at
	// all because the fuzz tree is first-party.
	if got := decideWithShipped(CategoryCodeNotReachable, []Claim{importFirstParty, symbolAbsent}, adv, graph, nil); !got.Accepted {
		t.Fatalf("unrestricted first-party form rejected: %+v", got)
	}
	unrestricted := Env{Repo: repo, Advisory: adv, Graph: graph}
	status, reason := CheckClaim(ctx, unrestricted, &Claim{
		Check: CheckAbsence, Subject: "example.com/vuln", Scope: ScopeFirstParty,
	})
	if status != StatusRefuted {
		t.Fatalf("unrestricted first_party import absence = %s (%s), want REFUTED", status, reason)
	}
}

// TestRunRecordsShippedCaseInfo pins the decision output: the measured
// roots, the excluded first-party directories and the application shape.
func TestRunRecordsShippedCaseInfo(t *testing.T) {
	repo := shippedFixtureRepo(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vulns/CVE-2026-9001" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
  "id": "CVE-2026-9001",
  "summary": "example.com/vuln is callable",
  "details": "The Vulnerable function is exposed.",
  "affected": [
    {
      "package": {"ecosystem": "Go", "name": "example.com/vuln"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}],
      "ecosystem_specific": {"imports": [{"path": "example.com/vuln", "symbols": ["Vulnerable"]}]}
    }
  ]
}`))
	}))
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: advisoryRewriteTransport{target: target}}
	stub := &scriptedTriageCompleter{replies: []Reply{{
		Content: `{"final":{"category":"uncertain","confidence":"low","summary":"no decisive evidence","claims":[],"open_questions":[]}}`,
	}}}
	d, err := Run(context.Background(), Config{
		Case:        Case{CVE: "CVE-2026-9001", RepoPath: repo, OutDir: filepath.Join(t.TempDir(), "out")},
		Completer:   stub,
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Error != "" {
		t.Fatalf("decision error = %q", d.Error)
	}
	if !reflect.DeepEqual(d.Case.ShippedRoots, []string{"cmd/app"}) {
		t.Fatalf("case shipped roots = %v, want [cmd/app]", d.Case.ShippedRoots)
	}
	if !reflect.DeepEqual(d.Case.OutsideShipped, []string{"testtools/x"}) {
		t.Fatalf("case outside_shipped = %v, want [testtools/x]", d.Case.OutsideShipped)
	}
	if !d.Case.ShippedComplete || len(d.Case.ShippedUnknownReasons) != 0 {
		t.Fatalf("case shipped completeness = %v %v, want complete", d.Case.ShippedComplete, d.Case.ShippedUnknownReasons)
	}
	if d.Case.ProductShape != "application" {
		t.Fatalf("product shape = %q, want application", d.Case.ProductShape)
	}
}
