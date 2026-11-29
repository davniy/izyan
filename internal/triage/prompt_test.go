package triage

import (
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

	commit := strings.Join(strings.Fields(commitInstruction), " ")
	for _, want := range []string{
		"a verified quote of the blocking condition or control from a first-party file",
		"an occurrence or symbol_present of advisory code",
	} {
		if !strings.Contains(commit, want) {
			t.Fatalf("commit instruction lacks %q", want)
		}
	}
	if strings.Contains(commit, "prerequisite token") || strings.Contains(commit, "opt-in gate quote") {
		t.Fatal("commit instruction still describes the removed gate requirement")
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
	commit := strings.Join(strings.Fields(commitInstruction), " ")
	for _, want := range []string{
		"generated_code(D) with transitive_import(D)",
		"a first-party occurrence of D",
		"an affected module_version of the module that owns the generator package",
	} {
		if !strings.Contains(commit, want) {
			t.Fatalf("commit instruction lacks %q", want)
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
	writeObservationGroup(&b, "## Reaching sites\n", "", 700, "reaching-site reads", obs, nil)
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
