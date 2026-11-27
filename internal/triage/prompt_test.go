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
		"quote",
		"code_not_present",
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
