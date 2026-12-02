package triage

import (
	"encoding/json"
	"fmt"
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
		"advisory import path and package path over all_go",
		"A subset, a parent or a shorthand proves nothing",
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

func TestPromptUnmeasuredObligationsAndGeneratorLimit(t *testing.T) {
	const (
		generatorLimit = "A generator's output is invisible to govulncheck: for an advisory whose vulnerable code is generated, " +
			"govulncheck_unreachable returns UNVERIFIED (generator) and cannot carry a negative; use the lexical forms."
		obligationRule = "When the runtime lists unmeasured paths and symbols, measure them with the tools before answering; " +
			"an answer that leaves a listed path of a present advisory entry unmeasured is rejected."
	)
	flat := strings.Join(strings.Fields(BuildSystemPrompt()), " ")
	for _, want := range []string{generatorLimit, obligationRule} {
		if !strings.Contains(flat, want) {
			t.Fatalf("system prompt lacks %q", want)
		}
	}
	user := strings.Join(strings.Fields(BuildUserPrompt(nil, nil, nil, nil)), " ")
	if !strings.Contains(user, generatorLimit) {
		t.Fatalf("tool reference lacks the generator limit:\n%s", user)
	}
}

func TestPromptReachingSites(t *testing.T) {
	cfg := &Config{Case: Case{CVE: "CVE-2024-0001", RepoPath: "/repo"}}
	readObservation := func(i int, result string) Observation {
		return Observation{
			ID:     fmt.Sprintf("pre-%d", i),
			Kind:   KindRead,
			Args:   map[string]any{"path": fmt.Sprintf("f%d.go", i), "start": 1, "end": 80},
			Result: result,
		}
	}
	searchObservation := func(i int, result string) Observation {
		return Observation{
			ID:     fmt.Sprintf("pre-%d", i),
			Kind:   KindSearch,
			Args:   map[string]any{"subject": "Run", "scope": "first_party"},
			Result: result,
		}
	}
	section := func(prompt, startMarker, endMarker string) string {
		t.Helper()
		start := strings.Index(prompt, startMarker)
		if start < 0 {
			return ""
		}
		end := strings.Index(prompt[start:], endMarker)
		if end < 0 {
			return ""
		}
		return prompt[start : start+end]
	}

	t.Run("group order and single rendering", func(t *testing.T) {
		seed := []Observation{
			readObservation(1, "read f1.go:1-80\n1: func One() {"),
			searchObservation(2, "search Run scope=first_party hits=0 files=1 skipped=0"),
		}
		got := BuildUserPrompt(cfg, nil, nil, seed)
		reachingPos := strings.Index(got, "## Reaching sites")
		prePos := strings.Index(got, "## Pre-measured observations")
		advisoryPos := strings.Index(got, "## Advisory (JSON)")
		if reachingPos < 0 || prePos < 0 || advisoryPos < 0 {
			t.Fatalf("prompt sections missing:\n%s", got)
		}
		if !(reachingPos < prePos && prePos < advisoryPos) {
			t.Fatalf("reaching group order = %d < %d < %d, want Reaching sites first", reachingPos, prePos, advisoryPos)
		}
		if count := strings.Count(got, "pre-1 | read"); count != 1 {
			t.Fatalf("reaching read rendered %d times, want once:\n%s", count, got)
		}
		if count := strings.Count(got, "pre-2 | search"); count != 1 {
			t.Fatalf("ordinary observation rendered %d times, want once:\n%s", count, got)
		}
		reachingGroup := section(got, "## Reaching sites", "## Pre-measured observations")
		if strings.Contains(reachingGroup, "pre-2 | search") {
			t.Fatalf("a session-style search is in the reaching group:\n%s", reachingGroup)
		}
		ordinaryGroup := section(got, "## Pre-measured observations", "## Advisory (JSON)")
		if strings.Contains(ordinaryGroup, "pre-1 | read") {
			t.Fatalf("a reaching read is in the ordinary group:\n%s", ordinaryGroup)
		}

		onlyOrdinary := BuildUserPrompt(cfg, nil, nil, []Observation{searchObservation(1, "search Run scope=first_party hits=0 files=1 skipped=0")})
		if strings.Contains(onlyOrdinary, "## Reaching sites") {
			t.Fatal("empty reaching group rendered a heading")
		}
		onlyReaching := BuildUserPrompt(cfg, nil, nil, []Observation{readObservation(1, "read f1.go:1-80")})
		if strings.Contains(onlyReaching, "## Pre-measured observations") {
			t.Fatal("empty ordinary group rendered a heading")
		}
	})

	t.Run("result budgets", func(t *testing.T) {
		longRead := strings.Repeat("r", reachingResultPromptLimit+4096)
		block := preMeasurePromptBlock(readObservation(1, longRead), reachingReadMeta{})
		if !strings.Contains(block, "... [truncated]") {
			t.Fatalf("long reaching read kept every byte: %d", len(block))
		}
		if len(block) > reachingResultPromptLimit+256 {
			t.Fatalf("reaching block = %d bytes, want the %d budget", len(block), reachingResultPromptLimit)
		}
		longScan := strings.Repeat("s", preMeasureResultPromptLimit+4096)
		block = preMeasurePromptBlock(searchObservation(2, longScan), reachingReadMeta{})
		if len(block) > preMeasureResultPromptLimit+256 {
			t.Fatalf("ordinary block = %d bytes, want the %d budget", len(block), preMeasureResultPromptLimit)
		}
	})

	t.Run("independent section budgets", func(t *testing.T) {
		reachingHeavy := make([]Observation, 0, 8)
		for i := range 8 {
			reachingHeavy = append(reachingHeavy, readObservation(i+1, strings.Repeat("r", 3500)))
		}
		ordinary := make([]Observation, 0, 15)
		for i := range 15 {
			ordinary = append(ordinary, searchObservation(i+1, strings.Repeat("s", 1400)))
		}
		ordinaryHeavy := func() []Observation {
			out := make([]Observation, 0, 25)
			for i := range 25 {
				out = append(out, searchObservation(i+200, strings.Repeat("h", 1400)))
			}
			return out
		}

		got := BuildUserPrompt(cfg, nil, nil, append(append([]Observation{}, reachingHeavy...), ordinary...))
		reachingGroup := section(got, "## Reaching sites", "## Pre-measured observations")
		ordinaryGroup := section(got, "## Pre-measured observations", "## Advisory (JSON)")
		if len(reachingGroup) > reachingSectionPromptLimit {
			t.Fatalf("reaching group = %d bytes, want <= %d", len(reachingGroup), reachingSectionPromptLimit)
		}
		if len(ordinaryGroup) > preMeasureSectionPromptLimit {
			t.Fatalf("ordinary group = %d bytes, want <= %d", len(ordinaryGroup), preMeasureSectionPromptLimit)
		}
		if !strings.Contains(reachingGroup, "reaching-site reads omitted (section cap)") {
			t.Fatalf("truncated reaching group does not say what was omitted:\n%s", reachingGroup)
		}
		if strings.Contains(ordinaryGroup, "pre-measured observations omitted") {
			t.Fatalf("the reaching group consumed the ordinary allowance:\n%s", ordinaryGroup)
		}

		got = BuildUserPrompt(cfg, nil, nil, append(append([]Observation{}, ordinaryHeavy()...), []Observation{
			readObservation(100, "read f100.go:1-80\n1: func Gate() {"),
			readObservation(101, "read f101.go:1-80\n1: func Caller() {"),
		}...))
		reachingGroup = section(got, "## Reaching sites", "## Pre-measured observations")
		ordinaryGroup = section(got, "## Pre-measured observations", "## Advisory (JSON)")
		if !strings.Contains(reachingGroup, "pre-100 | read") || !strings.Contains(reachingGroup, "pre-101 | read") {
			t.Fatalf("ordinary overflow dropped reaching reads:\n%s", reachingGroup)
		}
		if strings.Contains(reachingGroup, "omitted (section cap)") {
			t.Fatalf("small reaching group was truncated:\n%s", reachingGroup)
		}
		if !strings.Contains(ordinaryGroup, "pre-measured observations omitted (section cap)") {
			t.Fatalf("overflowing ordinary group does not say what was omitted:\n%s", ordinaryGroup)
		}
		if len(reachingGroup) > reachingSectionPromptLimit || len(ordinaryGroup) > preMeasureSectionPromptLimit {
			t.Fatalf("section budgets exceeded: reaching=%d ordinary=%d", len(reachingGroup), len(ordinaryGroup))
		}
	})
}

func TestPromptGateRule(t *testing.T) {
	system := BuildSystemPrompt()
	flat := strings.Join(strings.Fields(system), " ")
	for _, want := range []string{
		"Reaching sites group holds the gate sites",
		"on symbol_live or transitive_import, read it before answering vulnerable",
		"library reachability is not the bug",
		"an opt-in flag or configuration value that is off by default",
		"quote the blocking condition, flag or registration",
		"The runtime annotates whether the quote matches the narrow opt-in flag rule",
		"judging whether it blocks the exploit is your job",
		"A default-on or unknown default is not a gate",
		"A functional condition (err != nil, a non-empty list, an address, a string comparison) is not a gate",
		"advisory-named mechanism with no occurrence in the build closure is reported as an open question or a supporting claim, never as the proof of a negative",
		"a verified quote from a first-party or non-vendor, non-test file plus presence",
		"it does not reject another quote",
		"the judgment that the quoted condition blocks the exploit is yours",
		"occurrence of the advisory import path in vendor",
		"symbol_present in a module scope",
		"transitive_import plus the decisive first-party occurrence of that dependency",
	} {
		if !strings.Contains(flat, want) {
			t.Fatalf("system prompt lacks %q", want)
		}
	}
	if strings.Contains(flat, "Quote the condition expression itself") ||
		strings.Contains(flat, "only the narrow shape") ||
		strings.Contains(flat, "a verified opt-in gate quote plus presence") {
		t.Fatal("the prompt still presents the narrow gate as an admission rule")
	}
	if strings.Contains(flat, "those categories accept any verified quote plus presence") {
		t.Fatal("the prompt still advertises the protected-category shortcut")
	}
	if strings.Contains(flat, "a line of a reaching function plus a verified absence") {
		t.Fatal("the prompt still describes the removed prerequisite shape")
	}
	if strings.Contains(flat, "the same quote and presence requirements as the requires_* categories") {
		t.Fatal("protected categories still refer to the requires_* rule")
	}
	if !strings.Contains(flat, "compiler_protected, runtime_protected, perimeter_protected, mitigating_control_protected: a verified quote of the control") {
		t.Fatal("protected categories lost their own generic quote rule")
	}
}

// TestPromptDecisionTable is E17.3(a): the prompt carries the four policy
// shapes with their exact scopes, the negative-row condition, the uncertain
// sentence and the citation sentence; the table stays within twelve lines.
func TestPromptDecisionTable(t *testing.T) {
	prompt := BuildSystemPrompt()
	flat := strings.Join(strings.Fields(prompt), " ")
	for _, want := range []string{
		"## Decision table",
		"(1) vulnerable: a first-party govulncheck trace + the same-entry lexical half",
		"first_party occurrence/symbol_present",
		"symbol_live in module:<path> or vendor + a first-party import occurrence",
		"transitive_import + its first-party occurrence",
		"generated_code(D) + transitive_import(D) + first-party occurrence(D)",
		"an affected module_version of that same entry (stdlib: the measured toolchain)",
		"(2) code_not_present: every advisory entry closed by its own claims",
		"module_version want=absent + every closure path absent over all_go",
		"release_code_matches when vendored",
		"first_party absence of every listed symbol or path",
		"(3) code_not_reachable: symbol_not_live over all_go + symbol_absent over first_party",
		"every present entry whose advisory symbol a dependency declares with no first-party call",
		"(4) requires_configuration: precondition_not_used + a decisive symbol_present or occurrence of the vulnerable code in module:<path> or vendor, same entry",
		"Rows (2) and (3) only when the required measurement is complete over the required closure",
		"every advisory entry is covered by its own claims",
		"no first-party govulncheck trace to the advisory and no first-party import chain into the advisory's package (a vendored or module dependency importing it counts)",
		"no decisive claim is refuted or unverified",
		"a missing path, symbol, source or entry means uncertain — name the missing fact",
		"uncertain is for a missing fact the table cannot measure; name it",
		"Every claim cites the observation that measured it; a claim without a citation is not an answer",
	} {
		if !strings.Contains(flat, want) {
			t.Fatalf("system prompt lacks %q", want)
		}
	}
	// The table sits under the category rules, before the pitfalls.
	table := strings.Index(prompt, "## Decision table")
	if table < 0 || table < strings.Index(prompt, "## Categories and what they need") ||
		table > strings.Index(prompt, "## Pitfalls") {
		t.Fatal("the decision table is not under the category rules")
	}
	// E17.3(d): the insertion changes no other prompt text.
	for _, want := range []string{
		"## Categories and what they need",
		"## Pitfalls",
		"Never force a category: report",
		"first_party = non-test .go outside vendor/ and testdata/",
		"- code_not_present: ANY ONE of four forms",
		"- code_not_reachable: ANY ONE of four forms",
	} {
		if !strings.Contains(flat, want) {
			t.Fatalf("an existing prompt rule changed or vanished: %q", want)
		}
	}
	if lines := len(strings.Split(decisionTable, "\n")); lines > 12 {
		t.Fatalf("decision table = %d lines, want <= 12", lines)
	}
	if strings.Count(prompt, decisionTable) != 1 {
		t.Fatal("the decision table is not embedded exactly once")
	}
}

func TestPromptGeneratedCode(t *testing.T) {
	flat := strings.Join(strings.Fields(BuildSystemPrompt()), " ")
	for _, want := range []string{
		`- generated {"dependency":"example.com/gen/wrapper"}`,
		"Code generated by",
		"generated_code for D",
		"answer vulnerable citing all four facts",
		"plugin's absence from first-party imports proves nothing",
		"generated_code supports no negative category",
		"The generated form replaces the transitive form when a decisive generated_code is offered",
		// Reaching sites must be read for a control, and a present control is
		// quoted with the matching protected category. The prompt never
		// advertises that any verified quote plus presence suffices.
		"Before answering vulnerable, also look in the Reaching sites reads for a control the product applies at that site",
		"a TLS configuration, a sanitizer, an input size limit, an explicit validation",
		"quote it with the matching *_protected category when one is present",
		"generated_code(D) + transitive_import(D) + first-party occurrence(D)",
	} {
		if !strings.Contains(flat, want) {
			t.Fatalf("system prompt lacks %q", want)
		}
	}
	if strings.Contains(flat, "those categories accept any verified quote plus presence") {
		t.Fatal("the control instruction still advertises the shortcut")
	}
	user := BuildUserPrompt(nil, nil, nil, nil)
	for _, want := range []string{
		`- generated {"dependency":"example.com/gen/wrapper"}`,
		"positive evidence only",
		"installed-only and fixed-only emitted lines",
	} {
		if !strings.Contains(strings.ToLower(user), strings.ToLower(want)) {
			t.Fatalf("user prompt lacks %q", want)
		}
	}
}

func TestPromptReachingReadShowsCall(t *testing.T) {
	var result strings.Builder
	result.WriteString("read main.go:10-90\n")
	for line := 10; line <= 90; line++ {
		if line == 80 {
			result.WriteString("80: func Reaching() { vuln.Run() }\n")
			continue
		}
		fmt.Fprintf(&result, "%d: %s\n", line, strings.Repeat("x", 120))
	}
	o := Observation{
		ID:     "pre-1",
		Kind:   KindRead,
		Args:   map[string]any{"path": "main.go", "start": 10, "end": 90},
		Result: result.String(),
	}
	block := preMeasurePromptBlock(o, reachingReadMeta{callLine: 80})
	if !strings.Contains(block, "80: func Reaching() { vuln.Run() }") {
		t.Fatalf("reaching call was cut from the prompt block:\n%s", block)
	}
	if len(block) > reachingResultPromptLimit+256 {
		t.Fatalf("reaching block = %d bytes, want the %d budget", len(block), reachingResultPromptLimit)
	}
	if !strings.Contains(block, "leading lines omitted") {
		t.Fatalf("moved window does not explain the omission:\n%s", block)
	}

	contextBlock := preMeasurePromptBlock(o, reachingReadMeta{callLine: 80, context: true})
	if !strings.Contains(contextBlock, "caller frame is context") {
		t.Fatalf("heuristic caller frame is not labelled:\n%s", contextBlock)
	}
}

func TestPromptOmissionNamesObservations(t *testing.T) {
	obs := make([]Observation, 0, 6)
	for i := 0; i < 6; i++ {
		obs = append(obs, Observation{
			ID:     fmt.Sprintf("pre-%d", i+1),
			Kind:   KindRead,
			Args:   map[string]any{"path": fmt.Sprintf("file%d.go", i+1), "start": 10 * (i + 1), "end": 10*(i+1) + 5},
			Result: strings.Repeat("line\n", 300),
		})
	}
	var b strings.Builder
	writeObservationGroup(&b, "## Reaching sites\n", "", 700, "reaching-site reads", obs, "")
	got := b.String()
	for _, want := range []string{
		"omitted (section cap); read them directly",
		"- pre-6 read",
		`"path":"file6.go"`,
		`"start":60`,
		`"end":65`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("omission notice lacks %q:\n%s", want, got)
		}
	}
}

// TestPromptReachingArguments pins the display-only argument headers: one arg
// line per traced argument, a built-by line for a builder declaration read and
// a footer that stays last. None of it changes the canonical read bytes, Args
// or Hash.
func TestPromptReachingArguments(t *testing.T) {
	builder := &reachingDeclRef{path: "pkg/tlsbuild/build.go", name: "Default", declLine: 6, endLine: 9}
	result := "read main.go:1-40\n" +
		"10: \tvuln.Run(alias.Default(), cfg.TLS)\n" +
		"11: \tvuln.Run(raw)\n"
	o := Observation{
		ID:     "pre-1",
		Kind:   KindRead,
		Args:   map[string]any{"path": "main.go", "start": 1, "end": 40},
		Result: result,
		Hash:   obsHashText(result),
		readMeta: &reachingReadMeta{
			callLine: 10,
			args: []reachingArg{
				{pos: 1, text: "alias.Default()", kind: reachingArgCall, description: "first-party call Default", builder: builder, callPos: 100, callLine: 10},
				{pos: 2, text: "cfg.TLS", kind: reachingArgField, description: "configuration field cfg.TLS", config: true, callPos: 100, callLine: 10},
				{pos: 1, text: "raw", kind: reachingArgUnknown, description: "parameter raw", callPos: 140, callLine: 11},
			},
		},
	}
	block := preMeasurePromptBlock(o)
	for _, want := range []string{
		"call at line 10:",
		"arg 1: alias.Default() <- call first-party call Default",
		"arg 2: cfg.TLS <- field configuration field cfg.TLS",
		"call at line 11:",
		"arg 1: raw <- unknown parameter raw",
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("read block lacks %q:\n%s", want, block)
		}
	}

	built := Observation{
		ID:     "pre-2",
		Kind:   KindRead,
		Args:   map[string]any{"path": "pkg/tlsbuild/build.go", "start": 6, "end": 9},
		Result: "read pkg/tlsbuild/build.go:6-9\n6: func Default() *config.TLSConfig {\n",
		Hash:   obsHashText("read pkg/tlsbuild/build.go:6-9\n6: func Default() *config.TLSConfig {\n"),
		readMeta: &reachingReadMeta{
			built: true,
			args:  []reachingArg{{pos: 1, text: "alias.Default()", kind: reachingArgCall, description: "first-party call Default", builder: builder, callPos: 100, callLine: 10}},
		},
	}
	builtBlock := preMeasurePromptBlock(built)
	if !strings.Contains(builtBlock, "arg 1 built by Default at pkg/tlsbuild/build.go:6") {
		t.Fatalf("builder read lacks its built-by line:\n%s", builtBlock)
	}

	// The headers share the 4 KiB read budget with the body; a header cannot
	// push the canonical result past the presentation limit.
	long := strings.Repeat("x", reachingResultPromptLimit+2048)
	args := make([]reachingArg, 0, 4)
	for i := 1; i <= 4; i++ {
		args = append(args, reachingArg{
			pos: i, text: "alias.Default()", kind: reachingArgCall,
			description: "first-party call Default", callPos: 1, callLine: 10,
		})
	}
	big := Observation{
		ID: "pre-3", Kind: KindRead,
		Args:     map[string]any{"path": "main.go", "start": 1, "end": 80},
		Result:   long,
		readMeta: &reachingReadMeta{callLine: 10, args: args},
	}
	bigBlock := preMeasurePromptBlock(big)
	if len(bigBlock) > reachingResultPromptLimit+512 {
		t.Fatalf("read block with headers = %d bytes, want the %d shared budget", len(bigBlock), reachingResultPromptLimit)
	}
	if !strings.Contains(bigBlock, "arg 4:") {
		t.Fatalf("argument headers were dropped instead of sharing the budget:\n%s", bigBlock)
	}
	if !strings.Contains(bigBlock, "... [truncated]") {
		t.Fatal("the long body was not cut to leave room for the headers")
	}

	// Display context never enters the observation document or the canonical
	// text.
	encoded, err := json.Marshal(o)
	if err != nil {
		t.Fatalf("marshal observation: %v", err)
	}
	if strings.Contains(string(encoded), "readMeta") || strings.Contains(string(encoded), "arg 1") {
		t.Fatalf("observation JSON carried display context: %s", encoded)
	}
	if o.Result != result || o.Hash != obsHashText(result) {
		t.Fatalf("prompt rendering changed the canonical read: %+v", o)
	}

	// A footer that cannot fit the group is dropped by whole lines, with a
	// notice, and the separators stay inside the cap.
	var footerGroup strings.Builder
	footer := "control candidate: One at components/one/config.go:10\n" +
		"control candidate: Two at components/two/config.go:20\n" +
		"control candidate: Three at components/three/config.go:30\n"
	writeObservationGroup(&footerGroup, "## H\n", "intro\n", 120, "reads", nil, footer)
	bounded := footerGroup.String()
	if len(bounded) > 120 {
		t.Fatalf("bounded group = %d bytes, want <= 120:\n%s", len(bounded), bounded)
	}
	if !strings.Contains(bounded, "footer truncated (section cap)") {
		t.Fatalf("dropped footer lines were not named:\n%s", bounded)
	}
	if !strings.Contains(bounded, "control candidate: One at components/one/config.go:10\n") {
		t.Fatalf("the first whole footer line was dropped or cut:\n%s", bounded)
	}
	if strings.Contains(bounded, "control candidate: Two") {
		t.Fatalf("an over-budget footer line survived:\n%s", bounded)
	}

	// A long argument header must never push the reaching call out of the
	// read: its line is reserved first.
	callText := "vuln.Run(" + strings.Repeat("x", 2600) + ")"
	var callResult strings.Builder
	callResult.WriteString("read main.go:1-80\n")
	for line := 1; line <= 80; line++ {
		if line == 40 {
			fmt.Fprintf(&callResult, "40: %s\n", callText)
			continue
		}
		fmt.Fprintf(&callResult, "%d: \t%s\n", line, strings.Repeat("y", 80))
	}
	callArgs := make([]reachingArg, 0, 8)
	for i := 1; i <= 8; i++ {
		callArgs = append(callArgs, reachingArg{
			pos: i, text: strings.Repeat("t", 120), kind: reachingArgUnknown,
			description: strings.Repeat("d", 120), callPos: 1, callLine: 40,
		})
	}
	callObs := Observation{
		ID: "pre-call", Kind: KindRead,
		Args:     map[string]any{"path": "main.go", "start": 1, "end": 80},
		Result:   callResult.String(),
		readMeta: &reachingReadMeta{callLine: 40, args: callArgs},
	}
	callBlock := preMeasurePromptBlock(callObs)
	if !strings.Contains(callBlock, "40: "+callText+"\n") {
		t.Fatalf("the reserved reaching call was cut by the argument header:\n%s", callBlock)
	}
	if !strings.Contains(callBlock, "call at line 40:") {
		t.Fatalf("the argument header was dropped instead of bounded:\n%s", callBlock)
	}
	if len(callBlock) > reachingResultPromptLimit+512 {
		t.Fatalf("read block = %d bytes, want the %d budget", len(callBlock), reachingResultPromptLimit)
	}

	// A call that alone fills the budget drops the argument header instead of
	// cutting the call.
	nearLimit := strings.Repeat("z", reachingResultPromptLimit-30)
	nearObs := Observation{
		ID: "pre-near", Kind: KindRead,
		Args:     map[string]any{"path": "main.go", "start": 1, "end": 2},
		Result:   "read main.go:1-2\n1: \tprefix\n2: " + nearLimit + "\n",
		readMeta: &reachingReadMeta{callLine: 2, args: callArgs},
	}
	nearBlock := preMeasurePromptBlock(nearObs)
	if !strings.Contains(nearBlock, "2: "+nearLimit) {
		t.Fatalf("the near-limit call was cut by the argument header:\n%s", nearBlock)
	}
	if strings.Contains(nearBlock, "arg 1:") {
		t.Fatalf("argument headers survived with no room for the call:\n%s", nearBlock)
	}
	if len(nearBlock) > reachingResultPromptLimit+512 {
		t.Fatalf("near-limit block = %d bytes, want the %d budget", len(nearBlock), reachingResultPromptLimit)
	}

	// The control footer is the last line of the reaching group.
	var b strings.Builder
	writePreMeasuredObservations(&b, []Observation{o}, []controlHit{{token: "MinVersion", path: "pkg/tls/type.go", line: 9}})
	group := b.String()
	wants := []string{
		"pre-1 | read",
		"arg 1: alias.Default() <- call first-party call Default",
		"control candidate: MinVersion at pkg/tls/type.go:9",
	}
	for _, want := range wants {
		if !strings.Contains(group, want) {
			t.Fatalf("reaching group lacks %q:\n%s", want, group)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(group), "control candidate: MinVersion at pkg/tls/type.go:9") {
		t.Fatalf("reaching group does not end with the footer:\n%s", group)
	}
}

// TestPromptControlCategories pins the method and category rules that put the
// measured argument origins and the control/environment categories in front of
// the investigator.
func TestPromptControlCategories(t *testing.T) {
	flat := strings.Join(strings.Fields(BuildSystemPrompt()), " ")
	for _, want := range []string{
		// Method: the argument headers explain where each argument comes from.
		"Each reaching read header shows where every argument of the reaching call comes from",
		`arg <position>: <text> <- call|field| literal|unknown <description>`,
		"arg <position> built by <function> at <path>:<line>",
		// Method: a first-party builder applying the missing control is a
		// protected-category candidate and quotes its construction.
		"A first-party builder that applies the missing minimum protocol version, sanitizer, size limit or explicit validation is a control",
		"answer the matching *_protected category and quote the construction",
		// Method: a configuration-only origin is an environment fact whose
		// trust is an assumption.
		"An argument that comes only from configuration files is an environment fact",
		"answer requires_environment, quote the configuration load, and state in the summary that trust in that configuration is an assumption",
		"A field tag alone, recommended mTLS, or a control on only one branch does not establish either conclusion",
		// requires_environment carries its own sentence.
		"For requires_environment, an argument the reaching-site reads show coming only from configuration files is an environment fact",
		// The protected categories name the builder construction and the
		// runtime annotation without turning it into a verdict rule.
		"A first-party function that builds the reaching call's argument and applies what the advisory says is missing",
		"quote the construction",
		"A field tag alone, recommended mTLS, or a control on only one branch does not establish the category",
		"The runtime annotates whether the quoted line lies on the measured reaching path as control_on_path",
		"that location fact never judges whether the control blocks this vulnerability",
	} {
		if !strings.Contains(flat, want) {
			t.Fatalf("system prompt lacks %q", want)
		}
	}
	// The annotation is location evidence, not an admission rule.
	for _, forbidden := range []string{
		"control_on_path alone establishes",
		"control_on_path decides the category",
		"a control_on_path quote plus presence",
	} {
		if strings.Contains(flat, forbidden) {
			t.Fatalf("the prompt advertises the annotation as evidence: %q", forbidden)
		}
	}
}
