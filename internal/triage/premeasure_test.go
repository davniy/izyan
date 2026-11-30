package triage

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// preMeasureVendoredRepo writes a vendored snapshot: a main module that
// imports example.com/vulnlib, plus the library source under vendor/.
func preMeasureVendoredRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.0.0
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

func Serve() {
	vulnlib.Run("x")
}
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/vulnlib v1.0.0
## explicit; go 1.22
example.com/vulnlib
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/vuln.go", `package vulnlib

func Run(s string) {
	_ = s
}

func Exec() {}

func CallRun() {
	Run("x")
}
`)
	return repo
}

func TestPreMeasureBuildsCitableView(t *testing.T) {
	repo := preMeasureVendoredRepo(t)
	adv := &Advisory{
		ID: "CVE-2024-0002",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			ImportPaths: []string{"example.com/vulnlib"},
			Symbols:     []string{"Run", "Exec"},
		}},
	}
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	if !g.Vendored {
		t.Fatalf("fixture is not vendored: %+v", g)
	}
	sources := MaterializeAdvisoryModules(context.Background(), repo, "", g, adv, false, nil)
	env := Env{Repo: repo, Sources: sources, Advisory: adv}

	obs, scan := PreMeasure(context.Background(), env, adv, GovulncheckConfig{Mode: GovulncheckModeAlways}, nil)
	env.GovulncheckScan = scan

	if len(obs) != 17 {
		t.Fatalf("observations = %d, want 17: %+v", len(obs), obs)
	}
	for i, o := range obs {
		if o.ID != fmt.Sprintf("pre-%d", i+1) {
			t.Fatalf("observation %d id = %q", i, o.ID)
		}
		if o.Error != "" {
			t.Fatalf("observation %s errored: %s", o.ID, o.Error)
		}
	}
	if obs[0].Kind != KindGovulncheck {
		t.Fatalf("first observation kind = %s, want govulncheck", obs[0].Kind)
	}
	if !strings.HasPrefix(obs[0].Result, "govulncheck status=") {
		t.Fatalf("first observation is not the govulncheck scan: %s", obs[0].Result)
	}

	indexOf := func(match func(Observation) bool) int {
		t.Helper()
		for i, o := range obs {
			if match(o) {
				return i
			}
		}
		return -1
	}
	modules := indexOf(func(o Observation) bool { return o.Kind == KindModules && o.Args["path"] == "example.com/vulnlib" })
	comparison := indexOf(func(o Observation) bool { return o.Kind == KindFixCheck && o.Args["module"] == "example.com/vulnlib" })
	reachingRead := indexOf(func(o Observation) bool { return o.Kind == KindRead })
	importFirst := indexOf(func(o Observation) bool {
		return o.Kind == KindSearch && o.Args["subject"] == "example.com/vulnlib" && o.Args["scope"] == string(ScopeFirstParty)
	})
	importAllGo := indexOf(func(o Observation) bool {
		return o.Kind == KindSearch && o.Args["subject"] == "example.com/vulnlib" && o.Args["scope"] == string(ScopeAllGo)
	})
	importVendor := indexOf(func(o Observation) bool {
		return o.Kind == KindSearch && o.Args["subject"] == "example.com/vulnlib" && o.Args["scope"] == string(ScopeVendor)
	})
	runSymbols := indexOf(func(o Observation) bool { return o.Kind == KindSymbols && o.Args["subject"] == "Run" })
	execSymbols := indexOf(func(o Observation) bool { return o.Kind == KindSymbols && o.Args["subject"] == "Exec" })
	for name, index := range map[string]int{
		"modules": modules, "fixcheck": comparison, "reaching read": reachingRead,
		"first_party import search": importFirst, "all_go import search": importAllGo,
		"vendor import search": importVendor, "Run symbols": runSymbols, "Exec symbols": execSymbols,
	} {
		if index < 0 {
			t.Fatalf("missing %s in %+v", name, obs)
		}
	}
	if !(modules < comparison && comparison < reachingRead && reachingRead < importFirst &&
		importFirst < importAllGo && importAllGo < importVendor &&
		importVendor < runSymbols && runSymbols < execSymbols) {
		t.Fatalf("seed order modules=%d comparison=%d read=%d imports=(%d,%d,%d) symbols=(%d,%d)",
			modules, comparison, reachingRead, importFirst, importAllGo, importVendor, runSymbols, execSymbols)
	}

	// modules first, then the fixed-release comparison, then the reaching-site
	// read, then the import-path searches, then the symbols.
	if got := obs[modules].Args["path"]; got != "example.com/vulnlib" {
		t.Fatalf("modules path = %v", got)
	}
	if !strings.Contains(obs[comparison].Result, "status=unknown") {
		t.Fatalf("fixcheck without a fixed source should be unknown: %s", obs[comparison].Result)
	}
	if got := obs[reachingRead].Args["path"]; got != "main.go" {
		t.Fatalf("reaching read path = %v, want main.go", got)
	}
	if got, want := obs[reachingRead].Args["start"], 5; got != want {
		t.Fatalf("reaching read start = %v, want %d (the declaration, because the call is inside the lookback)", got, want)
	}
	if got, want := obs[reachingRead].Args["end"], 7; got != want {
		t.Fatalf("reaching read end = %v, want %d (the function end)", got, want)
	}
	if result := obs[reachingRead].Result; !strings.Contains(result, `vulnlib.Run("x")`) {
		t.Fatalf("reaching read missed the call site: %s", result)
	}
	if got, want := obs[runSymbols].Args["scope"], "module:example.com/vulnlib"; got != want {
		t.Fatalf("first symbol scope = %v, want %s (module source is readable)", got, want)
	}
	if !strings.Contains(obs[runSymbols].Result, "decls=1") {
		t.Fatalf("symbols result did not declare Run: %s", obs[runSymbols].Result)
	}
	callSite := obs[runSymbols+1]
	if callSite.Kind != KindSearch || callSite.Args["subject"] != "Run(" ||
		callSite.Args["scope"] != "module:example.com/vulnlib" {
		t.Fatalf("call-site search = %s %v, want search Run( in the module scope", callSite.Kind, callSite.Args)
	}
	if !strings.Contains(callSite.Result, "mod:example.com/vulnlib@v1.0.0/") {
		t.Fatalf("call-site search used the wrong prefix: %s", callSite.Result)
	}
	if !strings.Contains(obs[runSymbols+2].Result, "main.go") {
		t.Fatalf("first-party Run search missed the call site: %s", obs[runSymbols+2].Result)
	}
	if !strings.Contains(obs[runSymbols+4].Result, "mod:example.com/vulnlib@v1.0.0/") {
		t.Fatalf("module Run search used the wrong prefix: %s", obs[runSymbols+4].Result)
	}
	if !strings.Contains(obs[modules].Result, "affected") {
		t.Fatalf("modules result lost the advisory status: %s", obs[modules].Result)
	}

	for _, o := range obs {
		replayed, err := ReplayObservation(context.Background(), env, o)
		if err != nil {
			t.Fatalf("replay %s: %v", o.ID, err)
		}
		if replayed != o.Result {
			t.Fatalf("replay %s differs:\n--- recorded ---\n%s\n--- replayed ---\n%s", o.ID, o.Result, replayed)
		}
		if obsHashText(replayed) != o.Hash {
			t.Fatalf("replay %s hash = %s, want %s", o.ID, obsHashText(replayed), o.Hash)
		}
	}
}

func TestPreMeasureIncludesCallSiteSearches(t *testing.T) {
	repo := preMeasureVendoredRepo(t)
	adv := &Advisory{
		ID: "CVE-2024-0002",
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/vulnlib",
			Symbols:   []string{"Run"},
		}},
	}
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	sources := MaterializeAdvisoryModules(context.Background(), repo, "", g, adv, false, nil)
	env := Env{Repo: repo, Sources: sources, Advisory: adv}
	obs, _ := PreMeasure(context.Background(), env, adv, GovulncheckConfig{Mode: GovulncheckModeAlways}, nil)

	symbolIndex := -1
	for i, o := range obs {
		if o.Kind == KindSymbols && o.Args["subject"] == "Run" {
			symbolIndex = i
			break
		}
	}
	if symbolIndex < 0 || symbolIndex+2 >= len(obs) {
		t.Fatalf("symbols observation for Run not followed by its searches: %+v", obs)
	}
	callSite := obs[symbolIndex+1]
	if callSite.Kind != KindSearch || callSite.Args["subject"] != "Run(" ||
		callSite.Args["scope"] != "module:example.com/vulnlib" {
		t.Fatalf("call-site search = %s %v, want search Run( in the module scope", callSite.Kind, callSite.Args)
	}
	allGo := obs[symbolIndex+2]
	if allGo.Kind != KindSearch || allGo.Args["subject"] != "Run(" ||
		allGo.Args["scope"] != string(ScopeAllGo) {
		t.Fatalf("whole-closure call-site search = %s %v, want search Run( in all_go", allGo.Kind, allGo.Args)
	}
	firstParty := obs[symbolIndex+3]
	if firstParty.Kind != KindSearch || firstParty.Args["subject"] != "Run" ||
		firstParty.Args["scope"] != string(ScopeFirstParty) {
		t.Fatalf("first-party search = %s %v, want search Run in first_party", firstParty.Kind, firstParty.Args)
	}
}

func TestPreMeasureIncludesVendorImportSearch(t *testing.T) {
	repo := preMeasureVendoredRepo(t)
	adv := &Advisory{
		ID: "CVE-2024-0002",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"example.com/vulnlib"},
		}},
	}
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	sources := MaterializeAdvisoryModules(context.Background(), repo, "", g, adv, false, nil)
	env := Env{Repo: repo, Sources: sources, Advisory: adv}
	obs, _ := PreMeasure(context.Background(), env, adv, GovulncheckConfig{Mode: GovulncheckModeAlways}, nil)

	var scopes []string
	for _, o := range obs {
		if o.Kind == KindSearch && o.Args["subject"] == "example.com/vulnlib" {
			scope, _ := o.Args["scope"].(string)
			scopes = append(scopes, scope)
		}
	}
	want := []string{string(ScopeFirstParty), string(ScopeAllGo), string(ScopeVendor)}
	if len(scopes) != len(want) {
		t.Fatalf("import-path scopes = %v, want %v", scopes, want)
	}
	for i := range want {
		if scopes[i] != want[i] {
			t.Fatalf("import-path scopes = %v, want %v", scopes, want)
		}
	}
}

func TestPreMeasureCapsAndSkipsErrors(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22
`)
	symbols := make([]string, 0, 15)
	for i := range 15 {
		symbols = append(symbols, fmt.Sprintf("Sym%d", i))
	}
	// A newline makes every scan of this symbol a measured error, which must
	// be returned to the model rather than aborting the pass. It sits at the
	// seventh symbol so all five of its scans fit inside the seed cap.
	symbols[6] = "Bad\nSubject"
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/missing",
		Symbols:   symbols,
	}}}
	env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}

	var logs []string
	obs, _ := PreMeasure(context.Background(), env, adv, GovulncheckConfig{Mode: GovulncheckModeAlways}, func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	})

	if len(obs) > preMeasureMaxObservations {
		t.Fatalf("observations = %d, want <= %d", len(obs), preMeasureMaxObservations)
	}
	if len(obs) != preMeasureMaxObservations {
		t.Fatalf("observations = %d, want the full cap %d", len(obs), preMeasureMaxObservations)
	}
	errs := 0
	for i, o := range obs {
		if o.ID != fmt.Sprintf("pre-%d", i+1) {
			t.Fatalf("observation %d id = %q", i, o.ID)
		}
		if o.Kind == KindGovulncheck {
			continue
		}
		scope, _ := o.Args["scope"].(string)
		if strings.HasPrefix(scope, moduleScopePrefix) {
			t.Fatalf("%s scope = %v, want vendor when the module cannot be resolved", o.ID, scope)
		}
		if scope != string(ScopeVendor) && scope != string(ScopeFirstParty) && scope != string(ScopeAllGo) {
			t.Fatalf("%s scope = %v, want vendor, first_party or all_go", o.ID, scope)
		}
		if o.Error != "" {
			errs++
			if o.Hash != "" || o.Result != "" {
				t.Fatalf("%s carries a result and an error: %+v", o.ID, o)
			}
		}
	}
	if errs != 5 {
		t.Fatalf("errored observations = %d, want 5 (one symbol and its four searches)", errs)
	}
	if len(logs) != errs {
		t.Fatalf("logs = %d, want one per errored scan (%d): %v", len(logs), errs, logs)
	}
}

func TestUserPromptListsSeed(t *testing.T) {
	cfg := &Config{Case: Case{CVE: "CVE-2024-0001", RepoPath: "/repo"}}
	long := strings.Repeat("x", 4096)
	seed := []Observation{
		{
			ID:     "pre-1",
			Kind:   KindModules,
			Args:   map[string]any{"path": "example.com/vulnlib"},
			Result: long,
			Hash:   obsHashText(long),
		},
		{
			ID:     "pre-2",
			Kind:   KindSearch,
			Args:   map[string]any{"subject": "Run", "scope": "first_party"},
			Result: "search Run scope=first_party hits=1 files=1 skipped=0\nmain.go:6: vulnlib.Run()",
		},
	}

	got := BuildUserPrompt(cfg, nil, nil, seed)
	deps := strings.Index(got, "## Dependency sources")
	pre := strings.Index(got, "## Pre-measured observations")
	adv := strings.Index(got, "## Advisory (JSON)")
	if deps < 0 || pre < 0 || adv < 0 {
		t.Fatalf("prompt sections missing:\n%s", got)
	}
	if !(deps < pre && pre < adv) {
		t.Fatalf("pre-measured section is out of order: deps=%d pre=%d advisory=%d", deps, pre, adv)
	}
	for _, want := range []string{
		`pre-1 | modules | {"path":"example.com/vulnlib"}`,
		`pre-2 | search | {"scope":"first_party","subject":"Run"}`,
		"... [truncated]",
		`"observations":["pre-7"]`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("prompt missing %q\n--- prompt ---\n%s", want, got)
		}
	}
	if strings.Contains(got, strings.Repeat("x", 2048)) {
		t.Fatal("pre-measured result was not truncated")
	}

	if plain := BuildUserPrompt(cfg, nil, nil, nil); strings.Contains(plain, "## Pre-measured observations") {
		t.Fatal("pre-measured section rendered without a seed")
	}
	if empty := BuildUserPrompt(cfg, nil, nil, []Observation{}); strings.Contains(empty, "## Pre-measured observations") {
		t.Fatal("pre-measured section rendered for an empty seed")
	}

	many := make([]Observation, 0, 30)
	for i := range 30 {
		many = append(many, Observation{
			ID:     fmt.Sprintf("pre-%d", i+1),
			Kind:   KindSearch,
			Args:   map[string]any{"subject": "Run", "scope": "first_party"},
			Result: strings.Repeat("y", 1500),
		})
	}
	capped := BuildUserPrompt(cfg, nil, nil, many)
	start := strings.Index(capped, "## Pre-measured observations")
	end := strings.Index(capped, "## Advisory (JSON)")
	if start < 0 || end <= start {
		t.Fatalf("capped prompt lost the seed section:\n%s", capped)
	}
	section := capped[start:end]
	if len(section) > preMeasureSectionPromptLimit {
		t.Fatalf("seed section = %d bytes, want <= %d", len(section), preMeasureSectionPromptLimit)
	}
	if !strings.Contains(section, "pre-measured observations omitted (section cap)") {
		t.Fatalf("capped seed section does not say what was omitted:\n%s", section)
	}

	system := BuildSystemPrompt()
	for _, want := range []string{
		"import alone is not reachability.",
		"pre-measured vendor search",
		"call modules yourself.",
	} {
		if !strings.Contains(system, want) {
			t.Fatalf("system prompt missing %q", want)
		}
	}
}

func TestPreMeasureReleaseCheck(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/rel/safe v1.3.0
	example.com/rel/unknown v1.0.0
	example.com/rel/vuln v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/rel/safe v1.3.0
## explicit; go 1.22
example.com/rel/safe
# example.com/rel/unknown v1.0.0
## explicit; go 1.22
example.com/rel/unknown
# example.com/rel/vuln v1.0.0
## explicit; go 1.22
example.com/rel/vuln
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/rel/safe/safe.go", "package safe\n\nfunc Surface() {}\n")
	writeLeanTriageFile(t, repo, "vendor/example.com/rel/unknown/unknown.go", "package unknown\n\nfunc Surface() {}\n")
	writeLeanTriageFile(t, repo, "vendor/example.com/rel/vuln/vuln.go", "package vuln\n\nfunc Surface() {}\n")

	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/rel/safe", ImportPaths: []string{"example.com/rel/safe"}, Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}}},
		{Ecosystem: "Go", Package: "example.com/rel/safe", Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}}},
		{Ecosystem: "Go", Package: "example.com/rel/vuln", ImportPaths: []string{"example.com/rel/vuln"}, Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}}},
		{Ecosystem: "Go", Package: "example.com/rel/unknown", ImportPaths: []string{"example.com/rel/unknown"}},
	}}
	g, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	sources := MaterializeAdvisoryModules(context.Background(), repo, "", g, adv, false, nil)
	safeRelease := t.TempDir()
	writeLeanTriageFile(t, safeRelease, "safe.go", "package safe\n\nfunc Surface() {}\n")
	vulnRelease := t.TempDir()
	writeLeanTriageFile(t, vulnRelease, "vuln.go", "package vuln\n\nfunc Surface() {}\n")
	sources.ReleaseDirs = map[string]string{
		"example.com/rel/safe@v1.3.0": safeRelease,
		"example.com/rel/vuln@v1.0.0": vulnRelease,
	}
	env := Env{Repo: repo, Sources: sources, Advisory: adv}
	obs, _ := PreMeasure(context.Background(), env, adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)

	wantKinds := []ObservationKind{
		KindModules, KindReleaseCheck, KindModules,
		KindModules, KindFixCheck, KindModules,
		KindSearch, KindSearch, KindSearch,
		KindSearch, KindSearch, KindSearch,
		KindSearch, KindSearch, KindSearch,
	}
	if len(obs) != len(wantKinds) {
		t.Fatalf("observations = %d, want %d: %+v", len(obs), len(wantKinds), obs)
	}
	for i, want := range wantKinds {
		if obs[i].ID != fmt.Sprintf("pre-%d", i+1) {
			t.Fatalf("observation %d id = %q", i, obs[i].ID)
		}
		if obs[i].Kind != want {
			t.Fatalf("observation %s kind = %s, want %s", obs[i].ID, obs[i].Kind, want)
		}
		if obs[i].Error != "" {
			t.Fatalf("observation %s errored: %s", obs[i].ID, obs[i].Error)
		}
	}
	if got := obs[1].Args["module"]; got != "example.com/rel/safe" {
		t.Fatalf("releasecheck module = %v", got)
	}
	if !strings.Contains(obs[1].Result, "status=identical") {
		t.Fatalf("materialized release comparison = %s, want identical", obs[1].Result)
	}
	if got := obs[4].Args["module"]; got != "example.com/rel/vuln" {
		t.Fatalf("fixcheck module = %v", got)
	}
	releaseChecks := 0
	for _, o := range obs {
		if o.Kind != KindReleaseCheck {
			continue
		}
		releaseChecks++
		if o.Args["module"] != "example.com/rel/safe" {
			t.Fatalf("releasecheck seeded for %v, want only the not-affected module", o.Args["module"])
		}
	}
	if releaseChecks != 1 {
		t.Fatalf("releasechecks = %d, want one after deduplication", releaseChecks)
	}

	// The seed exists even when no published copy was materialized: the
	// measurement is unknown, not absent.
	bareSources := MaterializeAdvisoryModules(context.Background(), repo, "", g, adv, false, nil)
	bare, _ := PreMeasure(context.Background(), Env{Repo: repo, Sources: bareSources, Advisory: adv}, adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)
	found := false
	for _, o := range bare {
		if o.Kind != KindReleaseCheck {
			continue
		}
		found = true
		if !strings.Contains(o.Result, "status=unknown") {
			t.Fatalf("unmaterialized release comparison = %s, want unknown", o.Result)
		}
	}
	if !found {
		t.Fatalf("no releasecheck seeded without a materialized release: %+v", bare)
	}

	t.Run("comparison cap", func(t *testing.T) {
		const modules = 6
		repo := t.TempDir()
		var goMod, vendorModules strings.Builder
		goMod.WriteString("module example.com/product\n\ngo 1.22\n\nrequire (\n")
		var packages []AffectedPackage
		for i := range modules {
			mod := fmt.Sprintf("example.com/rel/mod%d", i)
			fmt.Fprintf(&goMod, "\t%s v1.3.0\n", mod)
			fmt.Fprintf(&vendorModules, "# %s v1.3.0\n## explicit; go 1.22\n%s\n", mod, mod)
			writeLeanTriageFile(t, repo, "vendor/"+mod+"/lib.go", "package lib\n")
			packages = append(packages, AffectedPackage{
				Ecosystem: "Go",
				Package:   mod,
				Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}},
			})
		}
		goMod.WriteString(")\n")
		writeLeanTriageFile(t, repo, "go.mod", goMod.String())
		writeLeanTriageFile(t, repo, "vendor/modules.txt", vendorModules.String())
		adv := &Advisory{Affected: packages}
		g, err := LoadModuleGraph(repo)
		if err != nil {
			t.Fatalf("LoadModuleGraph: %v", err)
		}
		sources := MaterializeAdvisoryModules(context.Background(), repo, "", g, adv, false, nil)
		obs, _ := PreMeasure(context.Background(), Env{Repo: repo, Sources: sources, Advisory: adv}, adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)
		releaseChecks := 0
		for _, o := range obs {
			if o.Kind == KindReleaseCheck {
				releaseChecks++
			}
		}
		if releaseChecks != preMeasureMaxFixChecks {
			t.Fatalf("releasechecks = %d, want the comparison cap %d", releaseChecks, preMeasureMaxFixChecks)
		}
	})
}

func TestPreMeasureGenerated(t *testing.T) {
	t.Run("eligible wrappers seed generated observations and their occurrence", func(t *testing.T) {
		f := newGeneratedFixture(t)
		writeLeanTriageFile(t, f.repo, "vendor/example.com/gen/wrapper/other/other.go", `package other

import _ "example.com/gen/plugin/emit"
`)
		writeLeanTriageFile(t, f.repo, "tools/gen2/main.go", `package main

import "example.com/gen/wrapper/other"

func main() {
	_ = other.Name
}
`)
		writeLeanTriageFile(t, f.repo, "pkg/generated2.go", "// Code generated by gen2. DO NOT EDIT.\n\npackage pkg\n\nfunc decode2() {\n\t"+generatedPrefixLine+"\n\t}\n}\n")
		obs, _ := PreMeasure(context.Background(), f.env, f.adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)
		if len(obs) > preMeasureMaxObservations {
			t.Fatalf("observations = %d, want <= %d", len(obs), preMeasureMaxObservations)
		}
		var generated []Observation
		searchCount := 0
		generatedIndex := -1
		bulkIndex := -1
		for i, o := range obs {
			if o.Kind == KindGenerated {
				generated = append(generated, o)
				if generatedIndex < 0 {
					generatedIndex = i
				}
			}
			if o.Kind == KindSearch && o.Args["subject"] == f.dependency && o.Args["scope"] == string(ScopeFirstParty) {
				searchCount++
			}
			if o.Kind == KindSearch && o.Args["subject"] == f.advisoryPath && o.Args["scope"] == string(ScopeFirstParty) && bulkIndex < 0 {
				bulkIndex = i
			}
		}
		if len(generated) != 2 {
			t.Fatalf("generated observations = %d, want 2: %+v", len(generated), generated)
		}
		wantDeps := []string{f.dependency, "example.com/gen/wrapper/other"}
		for i, o := range generated {
			if got := o.Args["dependency"]; got != wantDeps[i] {
				t.Fatalf("generated %d dependency = %v, want %s", i, got, wantDeps[i])
			}
			if !strings.Contains(o.Result, "status=pre_fix") {
				t.Fatalf("generated %d result = %q", i, o.Result)
			}
		}
		if searchCount != 1 {
			t.Fatalf("companion first-party search of D = %d, want once (under the bulk scan's dedupe)", searchCount)
		}
		if generatedIndex < 0 || bulkIndex < 0 || generatedIndex > bulkIndex {
			t.Fatalf("generated seeds must precede the bulk import scans: generated=%d bulk=%d", generatedIndex, bulkIndex)
		}
	})

	t.Run("search dedupe across companion and bulk imports", func(t *testing.T) {
		specs := preMeasureSpecs([]preMeasurePackage{{
			imports: []string{"example.com/gen/wrapper/command"},
		}}, false, nil, nil, nil, []string{"example.com/gen/wrapper/command"})
		searches := 0
		generated := -1
		companion := -1
		for i, spec := range specs {
			if spec.kind == KindGenerated {
				generated = i
			}
			if spec.kind == KindSearch && spec.args["subject"] == "example.com/gen/wrapper/command" && spec.args["scope"] == string(ScopeFirstParty) {
				searches++
				if companion < 0 {
					companion = i
				}
			}
		}
		if searches != 1 {
			t.Fatalf("first-party searches = %d, want one: %+v", searches, specs)
		}
		if generated < 0 || companion != generated+1 {
			t.Fatalf("companion search is not paired after the generated seed: %+v", specs)
		}
	})

	t.Run("two-hop and importable paths are not triggers", func(t *testing.T) {
		f := newGeneratedFixture(t)
		// D2 imports D, and first-party code imports D2: a two-hop chain is
		// not a generator trigger.
		writeLeanTriageFile(t, f.repo, "vendor/example.com/gen/wrapper/outer/outer.go", `package outer

import _ "example.com/gen/wrapper/command"
`)
		writeLeanTriageFile(t, f.repo, "tools/gen/main.go", `package main

import "example.com/gen/wrapper/outer"

func main() {
	_ = outer.Name
}
`)
		obs, _ := PreMeasure(context.Background(), f.env, f.adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)
		for _, o := range obs {
			if o.Kind == KindGenerated {
				t.Fatalf("two-hop wrapper seeded generated: %+v", o)
			}
		}

		// The same direct edge with an importable advisory path is not a
		// generator trigger either.
		f = newGeneratedFixture(t)
		f.adv.Affected[0].ImportPaths = []string{f.module + "/pkg/emit"}
		f.env.Advisory = f.adv
		writeLeanTriageFile(t, f.repo, "vendor/example.com/gen/wrapper/command/command.go", `package command

import _ "example.com/gen/pkg/emit"
`)
		obs, _ = PreMeasure(context.Background(), f.env, f.adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)
		for _, o := range obs {
			if o.Kind == KindGenerated {
				t.Fatalf("importable advisory path seeded generated: %+v", o)
			}
		}
	})

	t.Run("no first-party import seeds nothing", func(t *testing.T) {
		f := newGeneratedFixture(t)
		if err := os.RemoveAll(filepath.Join(f.repo, "tools")); err != nil {
			t.Fatal(err)
		}
		obs, _ := PreMeasure(context.Background(), f.env, f.adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)
		for _, o := range obs {
			if o.Kind == KindGenerated {
				t.Fatalf("unused wrapper seeded generated: %+v", o)
			}
		}
	})
}

func TestPreMeasureReachingBudget(t *testing.T) {
	t.Run("read extents and caps", func(t *testing.T) {
		sites := []reachingSite{
			{path: "b.go", declLine: 100, endLine: 300, depth: 0, callLines: []int{120}},
			{path: "a.go", declLine: 10, endLine: 40, depth: 0, callLines: []int{12}},
			{path: "c.go", declLine: 5, endLine: 500, depth: 0, callLines: []int{200}},
			{path: "d.go", declLine: 1, endLine: 10, depth: 0, callLines: []int{2}},
			{path: "e.go", declLine: 1, endLine: 10, depth: 1, callLines: []int{2}},
			{path: "f.go", declLine: 1, endLine: 10, depth: 1, callLines: []int{3}},
			{path: "g.go", declLine: 1, endLine: 10, depth: 1, callLines: []int{4}},
			{path: "h.go", declLine: 1, endLine: 10, depth: 1, callLines: []int{5}},
			{path: "i.go", declLine: 1, endLine: 10, depth: 2, callLines: []int{6}},
			{path: "a.go", declLine: 10, endLine: 40, depth: 1, callLines: []int{12}},
		}
		specs := reachingReadSpecs(sites)
		if len(specs) != preMeasureMaxReachingReads {
			t.Fatalf("reads = %d, want %d: %+v", len(specs), preMeasureMaxReachingReads, specs)
		}
		want := []struct {
			path       string
			start, end int
		}{
			{"a.go", 10, 40},   // the declaration bounds the lookback and the end
			{"b.go", 100, 179}, // the lookback starts at the declaration, 80 lines
			{"c.go", 175, 254}, // the call starts the lookback, 80 lines
			{"e.go", 1, 10},
			{"f.go", 1, 10},
			{"g.go", 1, 10},
		}
		for i, expected := range want {
			spec := specs[i]
			if spec.kind != KindRead {
				t.Fatalf("read %d kind = %s, want read", i, spec.kind)
			}
			if len(spec.args) != 3 {
				t.Fatalf("read %d args = %v, want only path/start/end", i, spec.args)
			}
			if spec.args["path"] != expected.path || spec.args["start"] != expected.start || spec.args["end"] != expected.end {
				t.Fatalf("read %d args = %v, want %s:%d-%d", i, spec.args, expected.path, expected.start, expected.end)
			}
		}
		for _, spec := range specs {
			start, _ := spec.args["start"].(int)
			end, _ := spec.args["end"].(int)
			if end < start || end-start+1 > reachingReadMaxLines {
				t.Fatalf("read %v spans %d lines, want <= %d", spec.args, end-start+1, reachingReadMaxLines)
			}
		}
		if got := reachingReadSpecs([]reachingSite{{path: "frame.go", declLine: 1, endLine: 2, depth: 1}}); got != nil {
			t.Fatalf("reads without a root = %+v, want none", got)
		}
		if got := reachingReadSpecs(nil); got != nil {
			t.Fatalf("reads without sites = %+v, want none", got)
		}
	})

	t.Run("seed order and caps in PreMeasure", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.0.0
`)
		writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/vulnlib v1.0.0
## explicit; go 1.22
example.com/vulnlib
`)
		writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/vuln.go", `package vuln

func Run(s string) { _ = s }
`)
		writeLeanTriageFile(t, repo, "a/one.go", `package a

import "example.com/vulnlib"

func RootA() {
	for i := 0; i < 3; i++ {
		_ = i
	}
	vuln.Run("a")
}

func CallA() {
	RootA()
}
`)
		for _, tc := range []struct{ dir, pkg, root string }{
			{"b", "b", "RootB"},
			{"c", "c", "RootC"},
			{"d", "d", "RootD"},
		} {
			writeLeanTriageFile(t, repo, tc.dir+"/file.go", `package `+tc.pkg+`

import "example.com/vulnlib"

func `+tc.root+`() {
	vuln.Run("`+tc.pkg+`")
}

func Call`+tc.pkg+`() {
	`+tc.root+`()
}
`)
		}
		adv := &Advisory{
			ID:      "CVE-2024-0002",
			Summary: "The path is only protected by `example.com/mechanism/authz`.",
			Details: "Requires `example.com/mechanism/authz` and `example.com/mechanism/audit`.",
			Affected: []AffectedPackage{{
				Ecosystem:   "Go",
				Package:     "example.com/vulnlib",
				ImportPaths: []string{"example.com/vulnlib"},
				Symbols:     []string{"Run"},
				Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			}},
		}
		env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}
		obs, _ := PreMeasure(context.Background(), env, adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)

		if len(obs) > preMeasureMaxObservations {
			t.Fatalf("observations = %d, want <= %d", len(obs), preMeasureMaxObservations)
		}
		if len(obs) < 6 || obs[0].Kind != KindModules || obs[0].Args["path"] != "example.com/vulnlib" {
			t.Fatalf("seed does not open with modules: %+v", obs)
		}
		wantTokens := []string{"example.com/mechanism/authz", "example.com/mechanism/audit"}
		for i, token := range wantTokens {
			fp := obs[1+2*i]
			all := obs[2+2*i]
			if fp.Kind != KindSearch || fp.Args["subject"] != token || fp.Args["scope"] != string(ScopeFirstParty) {
				t.Fatalf("prerequisite %d first search = %s %v, want search %s first_party", i, fp.Kind, fp.Args, token)
			}
			if all.Kind != KindSearch || all.Args["subject"] != token || all.Args["scope"] != string(ScopeAllGo) {
				t.Fatalf("prerequisite %d second search = %s %v, want search %s all_go", i, all.Kind, all.Args, token)
			}
		}
		comparison := obs[1+2*len(wantTokens)]
		if comparison.Kind != KindFixCheck || comparison.Args["module"] != "example.com/vulnlib" {
			t.Fatalf("comparison after prerequisites = %s %v, want fixcheck of the advisory module", comparison.Kind, comparison.Args)
		}

		var reads []Observation
		for _, o := range obs {
			if o.Kind == KindRead {
				reads = append(reads, o)
			}
		}
		if len(reads) != preMeasureMaxReachingReads {
			t.Fatalf("reaching reads = %d, want %d: %+v", len(reads), preMeasureMaxReachingReads, reads)
		}
		for i, wantPath := range []string{"a/one.go", "b/file.go", "c/file.go", "a/one.go", "b/file.go", "c/file.go"} {
			if got := reads[i].Args["path"]; got != wantPath {
				t.Fatalf("read %d path = %v, want %s (three selected roots first, then breadth-first frames)", i, got, wantPath)
			}
			if len(reads[i].Args) != 3 {
				t.Fatalf("read %d args = %v, want only path/start/end", i, reads[i].Args)
			}
		}
		if got, want := reads[0].Args["start"], 5; got != want {
			t.Fatalf("RootA read start = %v, want %d (the declaration)", got, want)
		}
		if got, want := reads[0].Args["end"], 10; got != want {
			t.Fatalf("RootA read end = %v, want %d (the function end)", got, want)
		}
		if got, want := reads[3].Args["start"], 12; got != want {
			t.Fatalf("CallA read start = %v, want %d (the declaration)", got, want)
		}
		if got, want := reads[3].Args["end"], 14; got != want {
			t.Fatalf("CallA read end = %v, want %d (the function end)", got, want)
		}
		for _, read := range reads {
			if strings.Contains(fmt.Sprint(read.Args["path"]), "d/") {
				t.Fatalf("a fourth root was read: %+v", read)
			}
		}
		symbols := 0
		for _, o := range obs {
			if o.Kind == KindSymbols && o.Args["subject"] == "Run" {
				symbols++
			}
		}
		if symbols != 1 {
			t.Fatalf("symbol measurements = %d, want the existing Run measurement kept", symbols)
		}
	})

	t.Run("prerequisites open the lexical work without modules", func(t *testing.T) {
		repo := t.TempDir()
		adv := &Advisory{
			Summary: "The gate is `example.com/mechanism/authz`.",
			Affected: []AffectedPackage{{
				Ecosystem: "Go",
				Package:   "example.com/missing",
			}},
		}
		obs, _ := PreMeasure(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)
		if len(obs) < 2 {
			t.Fatalf("observations = %+v, want the prerequisite searches", obs)
		}
		for i, scope := range []Scope{ScopeFirstParty, ScopeAllGo} {
			o := obs[i]
			if o.Kind != KindSearch || o.Args["subject"] != "example.com/mechanism/authz" || o.Args["scope"] != string(scope) {
				t.Fatalf("search %d = %s %v, want the prerequisite over %s first", i, o.Kind, o.Args, scope)
			}
		}
	})
}

// TestPreMeasureSpecsToolchainSeed pins the toolchain seed: one observation at
// the head of lexical work iff a normalized Go entry is stdlib, and none
// otherwise. The eager govulncheck observation is prepended outside this list.
func TestPreMeasureSpecsToolchainSeed(t *testing.T) {
	packages := []preMeasurePackage{{modulePath: "example.com/dep", inGraph: true}}
	specs := preMeasureSpecs(packages, true, []string{"Run"}, nil, nil, nil)
	if len(specs) == 0 || specs[0].kind != KindToolchain || len(specs[0].args) != 0 {
		t.Fatalf("toolchain seed is not the first lexical spec: %+v", specs)
	}
	toolchains := 0
	for _, spec := range specs {
		if spec.kind == KindToolchain {
			toolchains++
		}
	}
	if toolchains != 1 {
		t.Fatalf("toolchain seeds = %d, want exactly one", toolchains)
	}
	without := preMeasureSpecs(packages, false, []string{"Run"}, nil, nil, nil)
	for _, spec := range without {
		if spec.kind == KindToolchain {
			t.Fatalf("toolchain seeded without a stdlib entry: %+v", without)
		}
	}
}

// controlCandidateRepo writes a vendored product with a first-party reaching
// call and a control-tagged configuration package.
func controlCandidateRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.0.0
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/vulnlib v1.0.0
## explicit; go 1.22
example.com/vulnlib
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/vuln.go", `package vuln

// DialTimeout is a library constant, not first-party code.
func Run(v any) { _ = v }
`)
	writeLeanTriageFile(t, repo, "components/amqp/config.go", `package amqp

type TLSConfig struct {
	MinVersion string
}

type Config struct {
	TLS           *TLSConfig `+"`mapstructure:\"tls\"`"+`
	BrokerAddress string     `+"`mapstructure:\"broker_address\"`"+`
}
`)
	writeLeanTriageFile(t, repo, "components/amqp/helper.go", `package amqp

import "example.com/vulnlib"

func Dial(cfg *Config) {
	vuln.Run(cfg.TLS)
}
`)
	writeLeanTriageFile(t, repo, "pkg/tls/type.go", `package tls

import "crypto/tls"

type Config struct {
	MinVersion string
}

func Default() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
`)
	return repo
}

// controlCandidateAdvisory names prose controls: TLS is repeated on several
// lines, MinVersion and tls.Config are unbackticked controls, BrokerAddress is
// a config field, UnusedControl has no hit and DialTimeout exists only in
// vendor code.
func controlCandidateAdvisory() *Advisory {
	return &Advisory{
		ID:      "CVE-2026-77405",
		Summary: "The TLS configuration must set MinVersion; tls.Config values without it are unsafe.",
		Details: "A BrokerAddress comes from the configuration. An UnusedControl is never named here. " +
			"DialTimeout is used by the library. `TLSConfig` is code.",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"example.com/vulnlib"},
			Symbols:     []string{"Run"},
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
		}},
	}
}

func TestPreMeasureControlCandidates(t *testing.T) {
	repo := controlCandidateRepo(t)
	adv := controlCandidateAdvisory()
	env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}
	obs, _ := PreMeasure(context.Background(), env, adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)

	t.Run("searches follow the prerequisites", func(t *testing.T) {
		wantTokens := []string{"TLS", "MinVersion", "tls.Config", "BrokerAddress", "UnusedControl", "DialTimeout"}
		if len(obs) < 1+len(wantTokens) || obs[0].Kind != KindModules {
			t.Fatalf("seed does not open with the module fact: %+v", obs)
		}
		for i, token := range wantTokens {
			o := obs[1+i]
			if o.Kind != KindSearch || o.Args["subject"] != token || o.Args["scope"] != string(ScopeFirstParty) {
				t.Fatalf("control %d = %s %v, want search %s first_party", i, o.Kind, o.Args, token)
			}
		}
		comparison := obs[1+len(wantTokens)]
		if comparison.Kind != KindFixCheck || comparison.Args["module"] != "example.com/vulnlib" {
			t.Fatalf("comparison after controls = %s %v, want the advisory fixcheck", comparison.Kind, comparison.Args)
		}

		hits := controlHits(adv, obs)
		wantPaths := []struct {
			token string
			path  string
			line  int
		}{
			{"TLS", "components/amqp/config.go", reachingSourceLine(controlCandidateConfigSource, "type TLSConfig struct")},
			{"MinVersion", "components/amqp/config.go", reachingSourceLine(controlCandidateConfigSource, "MinVersion string")},
			{"tls.Config", "pkg/tls/type.go", reachingSourceLine(controlCandidateTLSSource, "func Default() *tls.Config")},
			{"BrokerAddress", "components/amqp/config.go", reachingSourceLine(controlCandidateConfigSource, "BrokerAddress string")},
		}
		if len(hits) != len(wantPaths) {
			t.Fatalf("control hits = %+v, want %d (zero-hit and vendor-only tokens are absent)", hits, len(wantPaths))
		}
		for i, want := range wantPaths {
			if hits[i] != want {
				t.Fatalf("control hit %d = %+v, want %+v", i, hits[i], want)
			}
		}
	})

	t.Run("prompt footer and argument headers", func(t *testing.T) {
		g, err := LoadModuleGraph(repo)
		if err != nil {
			t.Fatalf("LoadModuleGraph: %v", err)
		}
		cfg := &Config{Case: Case{CVE: adv.ID, RepoPath: repo}}
		prompt := BuildUserPrompt(cfg, adv, g, obs)
		start := strings.Index(prompt, "## Reaching sites")
		end := strings.Index(prompt[start:], "## Pre-measured observations")
		if start < 0 || end < 0 {
			t.Fatalf("prompt sections missing:\n%s", prompt)
		}
		group := prompt[start : start+end]
		if !strings.Contains(group, "arg 1: cfg.TLS <- field configuration field cfg.TLS") {
			t.Fatalf("reaching read lacks the argument origin header:\n%s", group)
		}
		for _, want := range []string{
			"control candidate: TLS at components/amqp/config.go:3",
			"control candidate: MinVersion at components/amqp/config.go:4",
			"control candidate: tls.Config at pkg/tls/type.go:9",
			"control candidate: BrokerAddress at components/amqp/config.go:9",
		} {
			if !strings.Contains(group, want) {
				t.Fatalf("reaching group lacks %q:\n%s", want, group)
			}
		}
		if got := strings.Count(group, "control candidate: TLS at "); got != 1 {
			t.Fatalf("repeated token rendered %d footers, want one:\n%s", got, group)
		}
		if !strings.HasSuffix(strings.TrimSpace(group), "control candidate: BrokerAddress at components/amqp/config.go:9") {
			t.Fatalf("reaching group does not end with the last control candidate:\n%s", group)
		}
		for _, absent := range []string{"control candidate: UnusedControl", "control candidate: DialTimeout"} {
			if strings.Contains(prompt, absent) {
				t.Fatalf("prompt names a zero-hit or vendor-only control %q:\n%s", absent, prompt)
			}
		}
		ordinaryStart := start + end
		ordinaryEnd := strings.Index(prompt[ordinaryStart:], "## Advisory (JSON)")
		ordinary := prompt[ordinaryStart : ordinaryStart+ordinaryEnd]
		if got := strings.Count(ordinary, `"subject":"MinVersion"`); got != 1 {
			t.Fatalf("the citable MinVersion search appears %d times in the ordinary group, want once:\n%s", got, ordinary)
		}
		if strings.Count(prompt, `"subject":"MinVersion"`) != 1 {
			t.Fatalf("the MinVersion search is rendered more than once:\n%s", prompt)
		}

		// The headers are display-only: canonical bytes, args and hash are the
		// measured read.
		for _, o := range obs {
			if o.Kind != KindRead {
				continue
			}
			replayed, err := ReplayObservation(context.Background(), env, o)
			if err != nil {
				t.Fatalf("replay %s: %v", o.ID, err)
			}
			if replayed != o.Result || obsHashText(replayed) != o.Hash {
				t.Fatalf("read %s changed its canonical contract: replay=%q hash=%s want %s", o.ID, replayed, obsHashText(replayed), o.Hash)
			}
			break
		}
	})

	t.Run("hit without a reaching read", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.0.0
`)
		writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/vulnlib v1.0.0
## explicit; go 1.22
example.com/vulnlib
`)
		writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/vuln.go", "package vuln\n\nfunc Run(v any) { _ = v }\n")
		writeLeanTriageFile(t, repo, "main.go", `package product

var BrokerAddress = "amqp://localhost"
`)
		adv := &Advisory{
			ID:      "CVE-2026-77405",
			Summary: "The BrokerAddress comes from configuration.",
			Affected: []AffectedPackage{{
				Ecosystem: "Go", Package: "example.com/vulnlib", ImportPaths: []string{"example.com/vulnlib"},
			}},
		}
		env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}
		obs, _ := PreMeasure(context.Background(), env, adv, GovulncheckConfig{Mode: GovulncheckModeOff}, nil)
		for _, o := range obs {
			if o.Kind == KindRead {
				t.Fatalf("fixture seeded a reaching read: %+v", o)
			}
		}
		g, _ := LoadModuleGraph(repo)
		prompt := BuildUserPrompt(&Config{Case: Case{RepoPath: repo}}, adv, g, obs)
		start := strings.Index(prompt, "## Reaching sites")
		end := strings.Index(prompt[start:], "## Pre-measured observations")
		if start < 0 || end < 0 {
			t.Fatalf("the footer group is missing without reads:\n%s", prompt)
		}
		group := prompt[start : start+end]
		if !strings.HasSuffix(strings.TrimSpace(group), "control candidate: BrokerAddress at main.go:3") {
			t.Fatalf("reaching group = %q, want the control candidate footer", group)
		}
	})

	t.Run("footer is reserved inside the section budget", func(t *testing.T) {
		seed := make([]Observation, 0, 8)
		for i := range 8 {
			seed = append(seed, Observation{
				ID:     fmt.Sprintf("pre-%d", i+1),
				Kind:   KindRead,
				Args:   map[string]any{"path": fmt.Sprintf("f%d.go", i+1), "start": 1, "end": 80},
				Result: strings.Repeat("r", 3500),
			})
		}
		hits := []controlHit{{token: "MinVersion", path: "pkg/tls/type.go", line: 9}}
		var b strings.Builder
		writePreMeasuredObservations(&b, seed, hits)
		group := b.String()
		if len(group) > reachingSectionPromptLimit {
			t.Fatalf("reaching group = %d bytes, want <= %d", len(group), reachingSectionPromptLimit)
		}
		if !strings.Contains(group, "reaching-site reads omitted (section cap)") {
			t.Fatalf("overflowing group does not name its omissions:\n%s", group)
		}
		if !strings.HasSuffix(strings.TrimSpace(group), "control candidate: MinVersion at pkg/tls/type.go:9") {
			t.Fatalf("the footer was not reserved and kept last:\n%s", group)
		}
	})
}

const controlCandidateConfigSource = `package amqp

type TLSConfig struct {
	MinVersion string
}

type Config struct {
	TLS           *TLSConfig ` + "`mapstructure:\"tls\"`" + `
	BrokerAddress string     ` + "`mapstructure:\"broker_address\"`" + `
}
`

const controlCandidateTLSSource = `package tls

import "crypto/tls"

type Config struct {
	MinVersion string
}

func Default() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
`
