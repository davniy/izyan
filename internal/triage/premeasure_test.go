package triage

import (
	"context"
	"fmt"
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

	wantKinds := []ObservationKind{
		KindGovulncheck,
		KindModules, KindFixCheck,
		KindSearch, KindSearch, KindSearch,
		KindSymbols, KindSearch, KindSearch, KindSearch, KindSearch,
		KindSymbols, KindSearch, KindSearch, KindSearch, KindSearch,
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
	if !strings.HasPrefix(obs[0].Result, "govulncheck status=") {
		t.Fatalf("first observation is not the govulncheck scan: %s", obs[0].Result)
	}

	// modules first, then the fixed-release comparison, then the import-path
	// searches, then the symbols.
	if got := obs[1].Args["path"]; got != "example.com/vulnlib" {
		t.Fatalf("modules path = %v", got)
	}
	if got := obs[2].Args["module"]; got != "example.com/vulnlib" {
		t.Fatalf("fixcheck module = %v", got)
	}
	if !strings.Contains(obs[2].Result, "status=unknown") {
		t.Fatalf("fixcheck without a fixed source should be unknown: %s", obs[2].Result)
	}
	for _, i := range []int{3, 4, 5} {
		if got := obs[i].Args["subject"]; got != "example.com/vulnlib" {
			t.Fatalf("import search %s subject = %v", obs[i].ID, got)
		}
	}
	if got, want := obs[3].Args["scope"], string(ScopeFirstParty); got != want {
		t.Fatalf("first import search scope = %v, want %s", got, want)
	}
	if got, want := obs[4].Args["scope"], string(ScopeAllGo); got != want {
		t.Fatalf("all_go import search scope = %v, want %s", got, want)
	}
	if got, want := obs[5].Args["scope"], string(ScopeVendor); got != want {
		t.Fatalf("vendor import search scope = %v, want %s", got, want)
	}
	if got := obs[6].Args["subject"]; got != "Run" {
		t.Fatalf("first symbol = %v", got)
	}
	if got, want := obs[6].Args["scope"], "module:example.com/vulnlib"; got != want {
		t.Fatalf("first symbol scope = %v, want %s (module source is readable)", got, want)
	}
	if !strings.Contains(obs[6].Result, "decls=1") {
		t.Fatalf("symbols result did not declare Run: %s", obs[6].Result)
	}
	if got := obs[7].Args["subject"]; got != "Run(" {
		t.Fatalf("call-site search subject = %v, want Run(", got)
	}
	if got, want := obs[7].Args["scope"], "module:example.com/vulnlib"; got != want {
		t.Fatalf("call-site search scope = %v, want %s", got, want)
	}
	if !strings.Contains(obs[7].Result, "mod:example.com/vulnlib@v1.0.0/") {
		t.Fatalf("call-site search used the wrong prefix: %s", obs[7].Result)
	}
	if !strings.Contains(obs[8].Result, "main.go") {
		t.Fatalf("first-party Run search missed the call site: %s", obs[8].Result)
	}
	if !strings.Contains(obs[10].Result, "mod:example.com/vulnlib@v1.0.0/") {
		t.Fatalf("module Run search used the wrong prefix: %s", obs[10].Result)
	}
	if !strings.Contains(obs[1].Result, "affected") {
		t.Fatalf("modules result lost the advisory status: %s", obs[1].Result)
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
