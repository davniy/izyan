package triage

import (
	"strings"
	"testing"
)

func TestBuildUserPromptContainsFacts(t *testing.T) {
	ticket := strings.Repeat("T", 5000)
	cfg := &Config{Case: Case{
		CVE:      "CVE-2024-1234",
		RepoPath: "/snapshots/product",
		Commit:   "abcdef0123456789",
		Ticket:   ticket,
	}}
	details := strings.Repeat("D", 10000)
	adv := &Advisory{
		SchemaVersion: "advisory.v1",
		ID:            "CVE-2024-1234",
		Summary:       "vulnlib mishandles agent requests",
		Details:       details,
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:     []string{"vulnlib.ServeAgent"},
			ImportPaths: []string{"example.com/vulnlib/agent"},
		}},
		References: []AdvisoryReference{{Type: "WEB", URL: "https://example.test/advisory"}},
	}
	g := &ModuleGraph{
		MainPath:  "example.com/product",
		GoVersion: "1.22",
		Vendored:  true,
		Source:    "vendor",
		Modules: []Module{
			{Path: "example.com/product"},
			{Path: "example.com/vulnlib", Version: "v1.0.0"},
		},
	}

	got := BuildUserPrompt(cfg, adv, g, nil)
	for _, want := range []string{
		"CVE-2024-1234",
		"/snapshots/product",
		"abcdef0123456789",
		"example.com/product",
		"Go version: 1.22",
		"Vendored: yes",
		"Module source: vendor",
		"example.com/vulnlib",
		"v1.0.0",
		"status=affected",
		"## Advisory (JSON)",
		"intervals",
		`"id":"CVE-2024-1234"`,
		"## Dependency sources",
		"no dependency sources materialized",
		"## Tool reference",
		"read {",
		"search {",
		"symbols {",
		"modules {",
		"releasecheck {",
		"fetch {",
		"first_party",
		"all_go",
		"vendor",
		"repo",
		"module:<module path>",
		"obs-1",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("user prompt missing %q\n--- prompt ---\n%s", want, got)
		}
	}

	if strings.Contains(got, strings.Repeat("T", ticketPromptLimit+64)) {
		t.Fatal("ticket was not truncated")
	}
	if !strings.Contains(got, strings.Repeat("T", 1024)) {
		t.Fatal("ticket content missing from prompt")
	}
	if strings.Contains(got, strings.Repeat("D", advisoryDetailsPromptLimit+64)) {
		t.Fatal("advisory details were not truncated")
	}
	if !strings.Contains(got, strings.Repeat("D", 1024)) {
		t.Fatal("advisory details missing from prompt")
	}
	if !strings.Contains(got, "... [truncated]") {
		t.Fatal("truncation marker missing")
	}

	system := BuildSystemPrompt()
	for _, want := range []string{
		`{"tool":"search"`,
		`{"final":{`,
		"symbol_present",
		"symbol_absent",
		"symbol_live",
		"symbol_not_live",
		"transitive_import",
		"module_version",
		"release_code_matches",
		"releasecheck",
		"quote",
		"code_not_present",
		"four forms",
		"release-not-affected",
		"A version fact alone never clears a product",
		"code_not_reachable",
		"requires_configuration",
		"compiler_protected",
		"false_positive",
		`"decisive"`,
		"## Method",
		"## Pitfalls",
		"Binding rule",
		"module:<module path>",
		"Never assume what library internals",
		"Generated files",
		"decisive on its own",
		"package-level record",
		"cannot prove absence",
	} {
		if !strings.Contains(system, want) {
			t.Fatalf("system prompt missing %q", want)
		}
	}
	if method, categories := strings.Index(system, "## Method"), strings.Index(system, "## Categories"); method < 0 || method > categories {
		t.Fatalf("## Method must appear before ## Categories (method=%d categories=%d)", method, categories)
	}
}

func TestBuildUserPromptNilInputs(t *testing.T) {
	got := BuildUserPrompt(nil, nil, nil, nil)
	for _, want := range []string{
		"## Case",
		"## Product",
		"## Relevant Go modules",
		"## Dependency sources",
		"no dependency sources materialized",
		"null",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("nil prompt missing %q", want)
		}
	}
}

func TestBuildUserPromptDependencySources(t *testing.T) {
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
		Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
	}}}

	cases := []struct {
		name    string
		sources *ModuleSources
		want    string
	}{
		{
			name:    "vendored",
			sources: &ModuleSources{Vendored: map[string]bool{"example.com/vulnlib": true}},
			want:    "example.com/vulnlib: vendored at vendor/example.com/vulnlib",
		},
		{
			name: "readable",
			sources: &ModuleSources{
				Dirs:     map[string]string{"example.com/vulnlib": "/cache/gomod/example.com/vulnlib@v1.0.0"},
				Versions: map[string]string{"example.com/vulnlib": "v1.0.0"},
			},
			want: `example.com/vulnlib: module example.com/vulnlib@v1.0.0 readable, scope "module:example.com/vulnlib"`,
		},
		{
			name:    "unavailable",
			sources: &ModuleSources{Versions: map[string]string{"example.com/vulnlib": "v1.0.0"}},
			want:    "example.com/vulnlib: source unavailable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{Case: Case{CVE: "CVE-2024-1234"}, Sources: tc.sources}
			got := BuildUserPrompt(cfg, adv, nil, nil)
			if !strings.Contains(got, "## Dependency sources") {
				t.Fatalf("dependency sources section missing:\n%s", got)
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("dependency sources line missing %q\n--- prompt ---\n%s", tc.want, got)
			}
		})
	}

	t.Run("subpackage resolves to module prefix", func(t *testing.T) {
		subAdv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/vulnlib/agent",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
		}}}
		cfg := &Config{Sources: &ModuleSources{
			Dirs:     map[string]string{"example.com/vulnlib": "/cache/mod"},
			Versions: map[string]string{"example.com/vulnlib": "v2.0.0"},
		}}
		got := BuildUserPrompt(cfg, subAdv, nil, nil)
		want := `example.com/vulnlib/agent: module example.com/vulnlib@v2.0.0 readable, scope "module:example.com/vulnlib"`
		if !strings.Contains(got, want) {
			t.Fatalf("module prefix resolution missing %q\n--- prompt ---\n%s", want, got)
		}
	})
}

func TestPromptPackageLevelRecord(t *testing.T) {
	const sentence = "A record=package-level line is not reachability evidence: the record names no symbols, so decide from the lexical forms."
	system := BuildSystemPrompt()
	flat := strings.Join(strings.Fields(system), " ")
	if !strings.Contains(flat, sentence) {
		t.Fatalf("system prompt lacks the package-level sentence:\n%s", system)
	}
	if strings.Contains(flat, "For an advisory that names no symbols,") {
		t.Fatal("system prompt keeps the replaced no-symbol example")
	}
	if got := strings.Count(system, "record=package-level"); got != 1 {
		t.Fatalf("system prompt names record=package-level %d times, want one sentence", got)
	}

	adv := &Advisory{ID: "CVE-2025-0001", Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/dep",
	}}}
	result := "govulncheck status=ok db=https://vuln.go.dev db_modified=2026-11-24T15:56:00Z tool=v1.9.0 go=go1.26.1 patterns=./... modules=1\n" +
		"CVE-2025-0001: level=symbol module=example.com/dep record=package-level\n" +
		"  note: the record names no symbols; govulncheck counts every function of the module as vulnerable, so no trace can show that the vulnerable function is reached\n" +
		"other findings: 0\n"
	seed := []Observation{{
		ID:     "pre-1",
		Kind:   KindGovulncheck,
		Args:   map[string]any{"modules": []string{"example.com/dep"}},
		Result: result,
		Hash:   obsHashText(result),
	}}
	prompt := BuildUserPrompt(&Config{Case: Case{CVE: "CVE-2025-0001"}}, adv, &ModuleGraph{MainPath: "example.com/app"}, seed)
	for _, want := range []string{"record=package-level", "note: the record names no symbols"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("user prompt missing %q\n--- prompt ---\n%s", want, prompt)
		}
	}
}

func TestModuleForPackageFallback(t *testing.T) {
	g := &ModuleGraph{Modules: []Module{
		{Path: "example.com/a", Version: "v1.0.0"},
		{Path: "example.com/a/b", Version: "v2.0.0"},
	}}
	m, ok := moduleForPackage(g, "example.com/a/b/sub")
	if !ok || m.Path != "example.com/a/b" {
		t.Fatalf("longest module prefix not selected: %+v %v", m, ok)
	}
	if _, ok := moduleForPackage(g, "example.com/other"); ok {
		t.Fatal("unrelated package resolved to a module")
	}
}

func TestUserPromptListsRelatedAdvisories(t *testing.T) {
	adv := &Advisory{
		ID:      "CVE-2023-44487",
		Summary: "HTTP/2 rapid reset",
		Related: []string{"GO-2023-2153", "GHSA-unused-related"},
		Affected: []AffectedPackage{
			{
				Ecosystem: "Go",
				Package:   "golang.org/x/net",
				Source:    "CVE-2023-44487",
			},
			{
				Ecosystem:   "Go",
				Package:     "google.golang.org/grpc",
				ImportPaths: []string{"google.golang.org/grpc/internal/transport"},
				Symbols:     []string{"http2Server.NewServer"},
				Source:      "GO-2023-2153",
			},
		},
	}
	got := BuildUserPrompt(&Config{Case: Case{CVE: adv.ID}}, adv, nil, nil)
	if !strings.Contains(got, "## Related advisories") {
		t.Fatalf("related advisories section missing:\n%s", got)
	}
	for _, want := range []string{
		"GO-2023-2153",
		"google.golang.org/grpc",
		"google.golang.org/grpc/internal/transport",
		"http2Server.NewServer",
		"GHSA-unused-related: no Go affected entries merged",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("user prompt missing %q\n--- prompt ---\n%s", want, got)
		}
	}
	start := strings.Index(got, "## Related advisories")
	if start < 0 {
		t.Fatalf("related advisories section missing:\n%s", got)
	}
	end := strings.Index(got[start:], "## Tool reference")
	if end < 0 {
		t.Fatalf("cannot delimit related advisories section:\n%s", got)
	}
	section := got[start : start+end]
	if strings.Contains(section, "golang.org/x/net") {
		t.Fatalf("primary advisory entry listed as related:\n%s", section)
	}

	noRelated := &Advisory{ID: "CVE-2023-44487", Affected: adv.Affected[:1]}
	if strings.Contains(BuildUserPrompt(nil, noRelated, nil, nil), "## Related advisories") {
		t.Fatal("related advisories section must be absent when nothing is related")
	}
}

func TestPromptUnmeasuredGovulncheck(t *testing.T) {
	system := BuildSystemPrompt()
	for _, want := range []string{
		"call graph was not measured",
		"decide from the lexical forms",
		"govulncheck_* claims",
		"may show the measurement later",
	} {
		if !strings.Contains(system, want) {
			t.Fatalf("system prompt does not describe an unmeasured call graph (%q)", want)
		}
	}
	if strings.Contains(system, "The pre-measured govulncheck observation is the authoritative") {
		t.Fatal("system prompt still makes a pre-measured scan unconditional")
	}

	adv := &Advisory{ID: "CVE-2025-0001", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "example.com/dep", Symbols: []string{"Run"},
	}}}
	prompt := BuildUserPrompt(&Config{Case: Case{CVE: "CVE-2025-0001"}}, adv, &ModuleGraph{MainPath: "example.com/app"}, nil)
	for _, want := range []string{
		"When it carries none, the call graph was not measured",
		"do not cite govulncheck_* claims",
		"may show it later",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("tool reference does not describe an unmeasured call graph (%q):\n%s", want, prompt)
		}
	}
	if strings.Contains(prompt, "| govulncheck |") {
		t.Fatal("an unmeasured case rendered a govulncheck observation")
	}
}
