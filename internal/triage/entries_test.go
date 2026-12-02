package triage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// advisoryEntriesTestAdvisory is the two-entry shape the corpus false-safe
// had: a stdlib entry whose route is an actual Go import, and a separate
// module entry with its own package, symbol and version.
func advisoryEntriesTestAdvisory() *Advisory {
	return &Advisory{
		ID: "CVE-2026-46600",
		Affected: []AffectedPackage{
			{
				Ecosystem:   "Go",
				Package:     stdlibPackage,
				Intervals:   []VersionInterval{{Introduced: "1.26.0-0", Fixed: "1.26.6"}},
				ImportPaths: []string{"net"},
				Symbols:     []string{"LookupCNAME", "Run"},
			},
			{
				Ecosystem:   "Go",
				Package:     "example.com/ml",
				Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
				ImportPaths: []string{"example.com/ml/agent", "example.com/ml/unused"},
				Symbols:     []string{"ServeAgent", "Run"},
			},
		},
	}
}

// advisoryEntriesFixtureRepo builds a vendored product with a direct wrapper
// edge to net, a two-hop chain into the module entry, and first-party callers
// of both entries.
func advisoryEntriesFixtureRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.26.6

require (
	example.com/hop v1.0.0
	example.com/inter v1.0.0
	example.com/ml v1.0.0
	example.com/wrapper v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/hop v1.0.0
## explicit; go 1.25
example.com/hop
# example.com/inter v1.0.0
## explicit; go 1.25
example.com/inter
# example.com/ml v1.0.0
## explicit; go 1.25
example.com/ml
example.com/ml/agent
# example.com/wrapper v1.0.0
## explicit; go 1.25
example.com/wrapper
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/ml/ml.go", `package ml

func Run() {}

func ServeAgent() {}

func Use() {
	Run()
}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/ml/agent/agent.go", `package agent

func Run() {}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/wrapper/wrapper.go", `package wrapper

import "net"

func Wrap() {
	net.LookupCNAME("example.test")
}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/inter/inter.go", `package inter

import "example.com/ml/agent"

func Use() {
	agent.Run()
}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/hop/hop.go", `package hop

import "example.com/inter"

func Hop() {
	inter.Use()
}
`)
	writeLeanTriageFile(t, repo, "lookup.go", `package product

import (
	"net"

	"example.com/wrapper"
)

func Lookup() {
	net.LookupCNAME("example.test")
	wrapper.Wrap()
	Run()
}

func UnboundSymbol() {}
`)
	writeLeanTriageFile(t, repo, "agent.go", `package product

import "example.com/ml/agent"

func Agent() {
	agent.Run()
	ServeAgent()
}
`)
	return repo
}

// entryFixtureEnv is the measured environment shared by the verification
// cases: vendored sources recorded as readable module dirs.
func entryFixtureEnv(t *testing.T, repo string, adv *Advisory) Env {
	t.Helper()
	// Only the advisory module is recorded as advisory material. The other
	// vendored modules are third-party reachability evidence, not excluded
	// advisory source.
	dirs := map[string]string{"example.com/ml": filepath.Join(repo, "vendor", "example.com", "ml")}
	versions := map[string]string{"example.com/ml": "v1.0.0"}
	vendored := map[string]bool{"example.com/ml": true}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("load graph: %v", err)
	}
	return Env{
		Repo:     repo,
		Advisory: adv,
		Graph:    graph,
		Sources:  &ModuleSources{Dirs: dirs, Versions: versions, Vendored: vendored},
	}
}

func entryObservation(t *testing.T, ctx context.Context, env Env, id string, kind ObservationKind, args map[string]any) Observation {
	t.Helper()
	result, hash, err := ExecuteObservation(ctx, env, kind, args)
	if err != nil {
		t.Fatalf("%s %v: %v", kind, args, err)
	}
	return Observation{ID: id, Kind: kind, Args: args, Result: result, Hash: hash}
}

func claimByID(t *testing.T, claims []Claim, id string) Claim {
	t.Helper()
	for _, c := range claims {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("claim %s missing from %+v", id, claims)
	return Claim{}
}

// TestAdvisoryEntryVerification runs the real verifier over replayable
// observations and asserts the entry stamp before any policy call.
func TestAdvisoryEntryVerification(t *testing.T) {
	ctx := context.Background()
	repo := advisoryEntriesFixtureRepo(t)
	adv := advisoryEntriesTestAdvisory()
	env := entryFixtureEnv(t, repo, adv)

	obs := map[string]Observation{}
	add := func(id string, kind ObservationKind, args map[string]any) {
		obs[id] = entryObservation(t, ctx, env, id, kind, args)
	}
	add("obs-wrapper", KindSearch, map[string]any{"subject": "example.com/wrapper", "scope": string(ScopeFirstParty)})
	add("obs-hop", KindSearch, map[string]any{"subject": "example.com/hop", "scope": string(ScopeFirstParty)})
	add("obs-modules-ml", KindModules, map[string]any{"path": "example.com/ml"})
	add("obs-toolchain", KindToolchain, map[string]any{})
	add("obs-symbol-presence", KindSymbols, map[string]any{"subject": "ServeAgent", "scope": string(ScopeVendor)})
	add("obs-symbol-live", KindSearch, map[string]any{"subject": "Run(", "scope": string(ScopeVendor)})
	add("obs-symbol-run", KindSymbols, map[string]any{"subject": "Run", "scope": string(ScopeFirstParty)})
	add("obs-lookup", KindSearch, map[string]any{"subject": "LookupCNAME", "scope": string(ScopeFirstParty)})
	add("obs-occurrence-run", KindSearch, map[string]any{"subject": "Run", "scope": string(ScopeFirstParty)})
	add("obs-agent-occurrence", KindSearch, map[string]any{"subject": `"example.com/ml/agent"`, "scope": string(ScopeFirstParty)})
	add("obs-unused", KindSearch, map[string]any{"subject": `"example.com/ml/unused"`, "scope": string(ScopeFirstParty)})
	add("obs-unbound", KindSearch, map[string]any{"subject": "UnboundSymbol", "scope": string(ScopeFirstParty)})

	claims := []Claim{
		{ID: "direct", Role: RoleDecisive, Check: CheckTransitiveImport, Subject: "example.com/wrapper", Observations: []string{"obs-wrapper"}},
		{ID: "two-hop", Role: RoleDecisive, Check: CheckTransitiveImport, Subject: "example.com/hop", Observations: []string{"obs-hop"}},
		{ID: "wrapper-use", Role: RoleDecisive, Check: CheckOccurrence, Subject: "example.com/wrapper", Scope: ScopeFirstParty, Observations: []string{"obs-wrapper"}},
		{ID: "version", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/ml", Want: "v1.0.0", Observations: []string{"obs-modules-ml"}},
		{ID: "stdlib-version", Role: RoleDecisive, Check: CheckModuleVersion, Subject: stdlibPackage, Want: "not_affected", Observations: []string{"obs-toolchain"}, Entry: 42},
		{ID: "symbol-presence", Role: RoleDecisive, Check: CheckSymbolPresent, Subject: "ServeAgent", Scope: ScopeVendor, Observations: []string{"obs-symbol-presence"}},
		{ID: "symbol-live", Role: RoleDecisive, Check: CheckSymbolLive, Subject: "Run", Scope: ScopeVendor, Observations: []string{"obs-symbol-live"}},
		{ID: "symbol-absent-run", Role: RoleDecisive, Check: CheckSymbolAbsent, Subject: "Run", Scope: ScopeFirstParty, Observations: []string{"obs-symbol-run"}},
		{ID: "lookup-occurrence", Role: RoleDecisive, Check: CheckOccurrence, Subject: "LookupCNAME", Scope: ScopeFirstParty, Observations: []string{"obs-lookup"}},
		{ID: "shared-occurrence", Role: RoleSupporting, Check: CheckOccurrence, Subject: "Run", Scope: ScopeFirstParty, Observations: []string{"obs-occurrence-run"}},
		{ID: "quoted-path-occurrence", Role: RoleSupporting, Check: CheckOccurrence, Subject: `"example.com/ml/agent"`, Scope: ScopeFirstParty, Observations: []string{"obs-agent-occurrence"}},
		{ID: "quoted-absence", Role: RoleSupporting, Check: CheckAbsence, Subject: `"example.com/ml/unused"`, Scope: ScopeFirstParty, Observations: []string{"obs-unused"}},
		{ID: "unbound", Role: RoleSupporting, Check: CheckOccurrence, Subject: "UnboundSymbol", Scope: ScopeFirstParty, Observations: []string{"obs-unbound"}},
		{ID: "forged", Role: RoleDecisive, Check: CheckOccurrence, Subject: "LookupCNAME", Scope: ScopeFirstParty, Observations: []string{"obs-lookup"}, Entry: 41},
	}
	verified := VerifyClaims(ctx, env, claims, obs)
	byID := func(id string) Claim { return claimByID(t, verified, id) }

	// Direct and two-hop edges are different entries: the terminal import,
	// not the wrapper or the intermediate module, owns the fact.
	if got := byID("direct"); got.Status != StatusVerified || got.Entry != 0 {
		t.Fatalf("direct transitive claim = %s entry=%d (%s), want VERIFIED entry 0", got.Status, got.Entry, got.Reason)
	}
	if got := byID("two-hop"); got.Status != StatusVerified || got.Entry != 1 {
		t.Fatalf("two-hop transitive claim = %s entry=%d (%s), want VERIFIED entry 1", got.Status, got.Entry, got.Reason)
	}
	if got := byID("version"); got.Status != StatusVerified || got.Entry != 1 || got.VersionStatus != VersionAffected {
		t.Fatalf("module_version = %s entry=%d status=%s, want VERIFIED entry 1 affected", got.Status, got.Entry, got.VersionStatus)
	}
	if got := byID("stdlib-version"); got.Status != StatusVerified || got.Entry != 0 || got.VersionStatus != VersionNotAffected {
		t.Fatalf("stdlib module_version = %s entry=%d status=%s (%s), want VERIFIED entry 0 not_affected", got.Status, got.Entry, got.VersionStatus, got.Reason)
	}
	if got := byID("symbol-presence"); got.Status != StatusVerified || got.Entry != 1 {
		t.Fatalf("symbol_present = %s entry=%d, want VERIFIED entry 1", got.Status, got.Entry)
	}
	if got := byID("symbol-live"); got.Status != StatusVerified || got.Entry != 1 {
		t.Fatalf("symbol_live = %s entry=%d, want VERIFIED entry 1", got.Status, got.Entry)
	}
	if got := byID("symbol-absent-run"); got.Status != StatusVerified || got.Entry != noAdvisoryEntry {
		t.Fatalf("shared symbol_absent = %s entry=%d, want VERIFIED ambiguous entry -1", got.Status, got.Entry)
	}
	if got := byID("lookup-occurrence"); got.Status != StatusVerified || got.Entry != 0 {
		t.Fatalf("LookupCNAME occurrence = %s entry=%d, want VERIFIED entry 0", got.Status, got.Entry)
	}
	// Both files name Run and import different entries: the single claim
	// matched two entries and owns neither.
	if got := byID("shared-occurrence"); got.Status != StatusVerified || got.Entry != noAdvisoryEntry {
		t.Fatalf("shared Run occurrence = %s entry=%d, want VERIFIED ambiguous -1", got.Status, got.Entry)
	}
	// A quoted path is normalized before measurement and still stamps its
	// entry.
	if got := byID("quoted-path-occurrence"); got.Status != StatusVerified || got.Entry != 1 {
		t.Fatalf("quoted path occurrence = %s entry=%d (%s), want VERIFIED entry 1", got.Status, got.Entry, got.Reason)
	}
	if got := byID("quoted-absence"); got.Status != StatusVerified || got.Entry != 1 {
		t.Fatalf("quoted absence = %s entry=%d (%s), want VERIFIED entry 1", got.Status, got.Entry, got.Reason)
	}
	if got := byID("unbound"); got.Status != StatusVerified || got.Entry != noAdvisoryEntry {
		t.Fatalf("unbound subject = %s entry=%d, want VERIFIED entry -1", got.Status, got.Entry)
	}
	if got := byID("forged"); got.Entry != 0 {
		t.Fatalf("forged entry survived verification: %d, want 0", got.Entry)
	}

	// A wrapper-use occurrence inherits the entry only from a verified
	// transitive edge of that exact dependency.
	typed := append([]Claim(nil), verified...)
	bindTransitiveUseEntries(typed)
	if got := claimByID(t, typed, "wrapper-use"); got.Entry != 0 {
		t.Fatalf("wrapper-use entry = %d, want the transitive edge's entry 0", got.Entry)
	}

	// The same shared symbol absence verifies per entry with a distinct claim
	// id and obligation; the target is checked, never merely stamped.
	for _, want := range []int{0, 1} {
		c := Claim{
			ID:           "run-at-" + itoa(want),
			Role:         RoleDecisive,
			Check:        CheckSymbolAbsent,
			Subject:      "Run",
			Scope:        ScopeFirstParty,
			Observations: []string{"obs-symbol-run"},
		}
		got := verifyClaimsAtEntry(ctx, env, []Claim{c}, obs, want)
		if len(got) != 1 || got[0].Status != StatusVerified || got[0].Entry != want {
			t.Fatalf("verifyClaimsAtEntry(%d) = %+v, want VERIFIED entry %d", want, got, want)
		}
		if got[0].ID != c.ID {
			t.Fatalf("entry-specific claim lost its id: %q", got[0].ID)
		}
	}
	// A target the predicate did not measure is not stamped.
	c := Claim{
		ID:           "run-at-0-version",
		Role:         RoleDecisive,
		Check:        CheckModuleVersion,
		Subject:      "example.com/ml",
		Want:         "v1.0.0",
		Observations: []string{"obs-modules-ml"},
	}
	scoped := verifyClaimsAtEntry(ctx, env, []Claim{c}, obs, 0)
	if len(scoped) != 1 || scoped[0].Status != StatusUnverified || scoped[0].Entry != noAdvisoryEntry {
		t.Fatalf("cross-entry module_version = %+v, want UNVERIFIED without the target stamp", scoped)
	}

	// An early replay failure clears the forged entry before anything is
	// measured.
	broken := VerifyClaims(ctx, env, []Claim{{
		ID: "broken", Role: RoleDecisive, Check: CheckOccurrence, Subject: "LookupCNAME",
		Scope: ScopeFirstParty, Observations: []string{"obs-missing"}, Entry: 1,
	}}, obs)
	if broken[0].Status != StatusUnverified || broken[0].Entry != noAdvisoryEntry {
		t.Fatalf("early replay failure = %s entry=%d, want UNVERIFIED -1", broken[0].Status, broken[0].Entry)
	}
}

// TestAdvisoryEntryPolicy partitions forms by entry: the version and every
// offered route must name one entry, and a negative must close every entry.
func TestAdvisoryEntryPolicy(t *testing.T) {
	adv := advisoryEntriesTestAdvisory()

	version0 := Claim{
		ID: "m0", Role: RoleDecisive, Status: StatusVerified, Check: CheckModuleVersion,
		Subject: stdlibPackage, Want: "not_affected", VersionStatus: VersionNotAffected, Entry: 0,
	}
	version1 := Claim{
		ID: "m1", Role: RoleDecisive, Status: StatusVerified, Check: CheckModuleVersion,
		Subject: "example.com/ml", Want: "v1.0.0", VersionStatus: VersionAffected, Entry: 1,
	}
	route0 := Claim{
		ID: "t0", Role: RoleDecisive, Status: StatusVerified, Check: CheckTransitiveImport,
		Subject: "example.com/wrapper", Scope: ScopeVendor, Entry: 0,
	}
	use0 := Claim{
		ID: "u0", Role: RoleDecisive, Status: StatusVerified, Check: CheckOccurrence,
		Subject: "example.com/wrapper", Scope: ScopeFirstParty, Entry: 0,
	}
	route1 := Claim{
		ID: "s1", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolPresent,
		Subject: "ServeAgent", Scope: ScopeFirstParty, Entry: 1,
	}

	if got := decide(CategoryVulnerable, []Claim{version1, route1}, adv, nil); !got.Accepted {
		t.Fatalf("same-entry vulnerable form rejected: %+v", got)
	}
	// E16.4: entry 1 earns the positive on its own. Entry 0's route pairs
	// with a not_affected stdlib version and stays a non-winning diagnostic;
	// it no longer contradicts the entry that earns.
	mixed := []Claim{version0, route0, use0, version1, route1}
	got := decide(CategoryVulnerable, mixed, adv, nil)
	if !got.Accepted {
		t.Fatalf("an earning entry did not carry the positive: %+v", got)
	}
	if !basisContains(got.Basis, "module_version:affected entry 1") {
		t.Fatalf("basis = %v, want the entry-naming version fact", got.Basis)
	}
	wantMixed := "vulnerable needs the module version and the reachability from one advisory entry; mixed: 0, 1"
	// A second differently bound route is not hidden by choosing the first
	// complete form.
	got = decide(CategoryVulnerable, []Claim{version0, route0, use0, route1}, adv, nil)
	if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "), wantMixed) {
		t.Fatalf("extra route did not force the mixed reason: %+v", got)
	}
	// The stdlib version is paired with the stdlib route, but the version
	// itself is not_affected: it cannot carry a positive.
	if got := decide(CategoryVulnerable, []Claim{version1, route0, use0}, adv, nil); got.Accepted {
		t.Fatalf("module version paired with the stdlib route: %+v", got)
	}
	if got := decide(CategoryVulnerable, []Claim{version0, route0, use0}, adv, nil); got.Accepted {
		t.Fatalf("a not_affected stdlib version carried a positive: %+v", got)
	}
	// An affected version for another entry does not rescue the reaching
	// entry's not_affected version.
	got = decide(CategoryVulnerable, []Claim{version0, route0, use0, version1}, adv, nil)
	if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "), "mixed: 0, 1") {
		t.Fatalf("unrelated affected version rescued the positive: %+v", got)
	}

	// code_not_present: one entry closed is not a category.
	closePresent0 := []Claim{
		{ID: "a0", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence, Subject: "net", Scope: ScopeAllGo, Entry: 0},
		{ID: "s0", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent, Subject: "LookupCNAME", Scope: ScopeAllGo, Entry: 0},
	}
	got = decide(CategoryCodeNotPresent, closePresent0, adv, nil)
	if got.Accepted {
		t.Fatalf("one closed code_not_present entry was accepted: %+v", got)
	}
	wantPartial := "code_not_present closes entry 0 (stdlib) but not entry 1 (example.com/ml)"
	if !strings.Contains(strings.Join(got.Reasons, " "), wantPartial) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, wantPartial)
	}
	closePresent1 := []Claim{
		{ID: "a1", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence, Subject: "example.com/ml/agent", Scope: ScopeAllGo, Entry: 1},
		{ID: "a1b", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence, Subject: "example.com/ml/unused", Scope: ScopeAllGo, Entry: 1},
		{ID: "s1b", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent, Subject: "ServeAgent", Scope: ScopeAllGo, Entry: 1},
	}
	if got := decide(CategoryCodeNotPresent, append(append([]Claim(nil), closePresent0...), closePresent1...), adv, nil); !got.Accepted {
		t.Fatalf("two differently proven code_not_present entries rejected: %+v", got)
	}

	// code_not_reachable: form (a) per entry; a shared CVE id is no coverage.
	closeReach0 := []Claim{
		{ID: "r0", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence, Subject: "net", Scope: ScopeAllGo, Entry: 0},
	}
	got = decide(CategoryCodeNotReachable, closeReach0, adv, &ModuleGraph{Vendored: true})
	if got.Accepted {
		t.Fatalf("one closed code_not_reachable entry was accepted: %+v", got)
	}
	wantPartial = "code_not_reachable closes entry 0 (stdlib) but not entry 1 (example.com/ml)"
	if !strings.Contains(strings.Join(got.Reasons, " "), wantPartial) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, wantPartial)
	}
	sharedID := Claim{
		ID: "gv", Role: RoleDecisive, Status: StatusVerified, Check: CheckGovulncheckUnreachable,
		Subject: "CVE-2026-46600", Entry: noAdvisoryEntry,
	}
	got = decide(CategoryCodeNotReachable, []Claim{sharedID}, adv, &ModuleGraph{Vendored: true})
	if got.Accepted {
		t.Fatalf("a shared OSV id closed every entry: %+v", got)
	}
	// A finding for the second entry's package is not a negative for the
	// stdlib entry.
	got = decide(CategoryCodeNotReachable, []Claim{{
		ID: "gv1-only", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckGovulncheckUnreachable, Subject: "CVE-2026-46600", Entry: 1,
	}}, adv, &ModuleGraph{Vendored: true})
	if got.Accepted {
		t.Fatalf("one package-level finding closed both entries: %+v", got)
	}
	if want := "code_not_reachable closes entry 1 (example.com/ml) but not entry 0 (stdlib)"; !strings.Contains(strings.Join(got.Reasons, " "), want) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, want)
	}
	// Different complete forms for the two entries decide together.
	gvEntry1 := Claim{
		ID: "gv1", Role: RoleDecisive, Status: StatusVerified, Check: CheckGovulncheckUnreachable,
		Subject: "CVE-2026-46600", Entry: 1,
	}
	if got := decide(CategoryCodeNotReachable, []Claim{closeReach0[0], gvEntry1}, adv, &ModuleGraph{Vendored: true}); !got.Accepted {
		t.Fatalf("different complete forms for two entries rejected: %+v", got)
	}
}

// TestCodeNotReachableMergedSamePackageEntry pins the negative consequence of
// the assembly merge: two records list one package with different symbols, and
// a whole-closure not-live fact about one symbol plus a first-party absence of
// the other closes the single merged entry. Split entries leave both open.
func TestCodeNotReachableMergedSamePackageEntry(t *testing.T) {
	vulnlib := func(introduced, fixed, path string, symbols ...string) osvAffected {
		return osvAffected{
			Package: osvPackage{Ecosystem: "Go", Name: "example.com/vulnlib"},
			Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: introduced}, {Fixed: fixed}}}},
			EcosystemSpecific: osvEcosystemSpecific{Imports: []osvImport{{
				Path: path, Symbols: symbols,
			}}},
		}
	}
	adv := mergeAdvisories("CVE-2024-7003",
		[]advisoryDocument{{source: "CVE-2024-7003", doc: &osvDocument{ID: "CVE-2024-7003",
			Affected: []osvAffected{vulnlib("0", "1.2.0", "example.com/vulnlib", "Alpha")}}}},
		[]advisoryDocument{{source: "GO-2024-7003", doc: &osvDocument{ID: "GO-2024-7003",
			Affected: []osvAffected{vulnlib("2.0.0", "2.1.0", "example.com/vulnlib", "Beta")}}}},
	)
	if got := advisoryEntryCount(adv); got != 1 {
		t.Fatalf("entries = %d, want the same package merged", got)
	}
	claims := []Claim{
		{ID: "not-live", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolNotLive,
			Subject: "Alpha", Scope: ScopeAllGo, Entry: 0},
		{ID: "absent", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent,
			Subject: "Beta", Scope: ScopeFirstParty, Entry: 0},
	}
	got := decide(CategoryCodeNotReachable, claims, adv, &ModuleGraph{Vendored: true})
	if !got.Accepted {
		t.Fatalf("the merged entry's symbols did not close it: %+v", got)
	}
	if !basisContains(got.Basis, "lexical:symbol_not_live+symbol_absence") {
		t.Fatalf("basis = %v, want lexical:symbol_not_live+symbol_absence", got.Basis)
	}
}

// TestVulnerableUnattributedRouteBindsNothing pins E16.4: a reachability
// claim that names no advisory entry binds nothing, so an affected version of
// the only present entry cannot carry it. Two eligible entries keep the
// mixed-entry rejection as well.
func TestVulnerableUnattributedRouteBindsNothing(t *testing.T) {
	adv := &Advisory{ID: "CVE-2024-7004", Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/one",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"One"}},
		{Ecosystem: "Go", Package: "example.com/two",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"Two"}},
	}}
	route := func() []Claim {
		// The wrapper dependency imports an advisory package, and first-party
		// code uses it; the subject names the wrapper, not either entry.
		return []Claim{
			{ID: "edge", Role: RoleDecisive, Status: StatusVerified, Check: CheckTransitiveImport,
				Subject: "example.com/wrapper", Entry: noAdvisoryEntry},
			{ID: "use", Role: RoleDecisive, Status: StatusVerified, Check: CheckOccurrence,
				Subject: "example.com/wrapper", Scope: ScopeFirstParty, Entry: noAdvisoryEntry},
		}
	}
	version := func(id, module string, entry int) Claim {
		c := claimOn(id, RoleDecisive, StatusVerified, CheckModuleVersion, "", module)
		c.Want = "v1.0.0"
		c.VersionStatus = VersionAffected
		c.Entry = entry
		return c
	}

	claims := append(route(), version("v0", "example.com/one", 0))
	got := decide(CategoryVulnerable, claims, adv, nil)
	if got.Accepted {
		t.Fatalf("an unattributed route carried the positive: %+v", got)
	}
	if want := "mixed: -1, 0"; !strings.Contains(strings.Join(got.Reasons, " "), want) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, want)
	}
	for _, note := range got.Routes {
		if note.Result != "unbound" {
			t.Fatalf("unattributed route = %+v, want an unbound diagnostic", note)
		}
	}

	claims = append(route(), version("v0", "example.com/one", 0), version("v1", "example.com/two", 1))
	got = decide(CategoryVulnerable, claims, adv, nil)
	if got.Accepted {
		t.Fatalf("two eligible entries carried an unattributed route: %+v", got)
	}
	if want := "vulnerable needs the module version and the reachability from one advisory entry; mixed: -1, 0, 1"; !strings.Contains(strings.Join(got.Reasons, " "), want) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, want)
	}
}

// TestEntryReachPathsAreListedImportPaths pins form (a) per entry: the paths
// to prove absent are the import paths the entry lists; its module path alone
// names no package to measure. A present entry whose listed paths are all
// absent closes without a claim for the module root, and an entry whose
// module is not selected closes as absent.
func TestEntryReachPathsAreListedImportPaths(t *testing.T) {
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/docker",
			ImportPaths: []string{"example.com/docker/builder/dockerfile", "example.com/docker/image"},
			Symbols:     []string{"isMatch"}},
		{Ecosystem: "Go", Package: "example.com/moby",
			ImportPaths: []string{"example.com/moby/builder/dockerfile", "example.com/moby/image"},
			Symbols:     []string{"isMatch"}},
	}}
	graph := &ModuleGraph{MainPath: "example.com/product",
		Modules: []Module{{Path: "example.com/docker", Version: "v28.0.1"}}}
	claims := []Claim{
		{ID: "a0", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
			Subject: "example.com/docker/builder/dockerfile", Scope: ScopeAllGo, Entry: 0},
		{ID: "a1", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
			Subject: "example.com/docker/image", Scope: ScopeAllGo, Entry: 0},
	}
	got := decide(CategoryCodeNotReachable, claims, adv, graph)
	if !got.Accepted {
		t.Fatalf("a present entry whose listed import paths are absent stayed open: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Basis, " "), "lexical:import_absence_all_go") || !basisContains(got.Basis, "module_not_in_build") {
		t.Fatalf("basis = %v, want import_absence_all_go and module_not_in_build", got.Basis)
	}
}

// TestVulnerableSinglePresentEntryHasNothingToMix pins that the entry pairing
// applies only when the product contains more than one entry: with one
// present entry, a route that names it together with a route that names no
// entry and the entry's eligible version decide.
func TestVulnerableSinglePresentEntryHasNothingToMix(t *testing.T) {
	adv := &Advisory{ID: "CVE-2024-7004", Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/one",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"One"}},
		{Ecosystem: "Go", Package: "example.com/two",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"Two"}},
	}}
	version := claimOn("v0", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/one")
	version.Want, version.VersionStatus, version.Entry = "v1.0.0", VersionAffected, 0
	// The first party names the advisory symbol; the wrapper dependency that
	// imports the advisory package is named by no entry.
	route := []Claim{
		claimOn("use", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "One"),
		{ID: "edge", Role: RoleDecisive, Status: StatusVerified, Check: CheckTransitiveImport,
			Subject: "example.com/wrapper", Entry: noAdvisoryEntry},
	}
	route[0].Entry = 0

	onePresent := &ModuleGraph{MainPath: "example.com/product", Modules: []Module{{Path: "example.com/one", Version: "v1.0.0"}}}
	if got := decide(CategoryVulnerable, append(route, version), adv, onePresent); !got.Accepted {
		t.Fatalf("a single present entry was rejected as mixed: %+v", got)
	}
	// A route measured in another module's code pairs with nothing.
	otherOwner := append([]Claim{}, route...)
	otherOwner[0].OwnerModule = "example.com/two"
	if got := decide(CategoryVulnerable, append(otherOwner, version), adv, onePresent); got.Accepted {
		t.Fatalf("a route measured in another module carried the positive: %+v", got)
	}
}

// TestAdvisoryEntryGraphCoverage pins the measured scope of a graph negative:
// a package finding covers its package, a module-level finding covers only the
// finding's own OSV record, and the outside-build-graph rule covers one entry
// only when every path it names is absent from the scanned inventory.
func TestAdvisoryEntryGraphCoverage(t *testing.T) {
	ctx := context.Background()
	check := func(t *testing.T, adv *Advisory, scan *GovulncheckScan, subject string) Claim {
		t.Helper()
		claim := Claim{ID: "gv", Role: RoleDecisive, Check: CheckGovulncheckUnreachable, Subject: subject, Entry: 42}
		status, reason := CheckClaim(ctx, Env{Repo: t.TempDir(), Advisory: adv, GovulncheckScan: scan}, &claim)
		claim.Status = status
		claim.Reason = reason
		if claim.Status != StatusVerified {
			t.Fatalf("graph claim = %s (%q), want VERIFIED", claim.Status, claim.Reason)
		}
		return claim
	}

	t.Run("package finding covers its package only", func(t *testing.T) {
		adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/mod/a"},
			{Ecosystem: "Go", Package: "example.com/mod/b"},
		}}
		scan := &GovulncheckScan{
			Status:  govulncheckStatusOK,
			Modules: map[string]string{"example.com/mod": "v1.0.0"},
			OSV:     map[string]GovulncheckOSV{"CVE-2024-0001": {}},
			Findings: map[string][]GovulncheckFinding{"CVE-2024-0001": {{
				Level: govulncheckLevelPackage,
				Trace: []GovulncheckFrame{{Module: "example.com/mod", Package: "example.com/mod/a"}},
			}}},
		}
		claim := check(t, adv, scan, "CVE-2024-0001")
		if claim.Entry != 0 || len(claim.graphEntries) != 1 || claim.graphEntries[0] != 0 {
			t.Fatalf("package coverage = entry %d %v, want [0]", claim.Entry, claim.graphEntries)
		}
		got := decide(CategoryCodeNotReachable, []Claim{claim}, adv, &ModuleGraph{Vendored: true})
		if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "),
			"code_not_reachable closes entry 0 (example.com/mod/a) but not entry 1 (example.com/mod/b)") {
			t.Fatalf("package finding closed both entries: %+v", got)
		}
	})

	t.Run("shared alias does not grant the primary record's entry", func(t *testing.T) {
		adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/mod/a", Source: "CVE-2024-0001"},
			{Ecosystem: "Go", Package: "example.com/mod/b", Source: "GO-2024-0001"},
		}}
		scan := &GovulncheckScan{
			Status:  govulncheckStatusOK,
			Modules: map[string]string{"example.com/mod": "v1.0.0"},
			OSV:     map[string]GovulncheckOSV{"GO-2024-0001": {Aliases: []string{"CVE-2024-0001"}}},
			Findings: map[string][]GovulncheckFinding{"GO-2024-0001": {{
				Level: govulncheckLevelModule,
				Trace: []GovulncheckFrame{{Module: "example.com/mod"}},
			}}},
		}
		claim := check(t, adv, scan, "CVE-2024-0001")
		if len(claim.graphEntries) != 1 || claim.graphEntries[0] != 1 {
			t.Fatalf("shared alias covered %v, want only the GO record's entry 1", claim.graphEntries)
		}
		got := decide(CategoryCodeNotReachable, []Claim{claim}, adv, &ModuleGraph{Vendored: true})
		if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "),
			"code_not_reachable closes entry 1 (example.com/mod/b) but not entry 0 (example.com/mod/a)") {
			t.Fatalf("shared alias closed the primary entry: %+v", got)
		}
	})

	t.Run("module finding must measure every entry path across selected modules", func(t *testing.T) {
		adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/parent",
			ImportPaths: []string{"example.com/nested/sub"},
		}}}
		// The checkout graph does not list the nested module; only the scan
		// inventory knows the scan loaded it.
		graph := &ModuleGraph{Modules: []Module{
			{Path: "example.com/parent", Version: "v2.0.0"},
		}}
		scan := &GovulncheckScan{
			Status: govulncheckStatusOK,
			Modules: map[string]string{
				"example.com/parent": "v2.0.0",
				"example.com/nested": "v1.0.0",
			},
			OSV:      map[string]GovulncheckOSV{"CVE-2024-0001": {}},
			Findings: map[string][]GovulncheckFinding{"CVE-2024-0001": {{Level: govulncheckLevelModule, Trace: []GovulncheckFrame{{Module: "example.com/parent"}}}}},
		}
		claim := Claim{Check: CheckGovulncheckUnreachable, Subject: "CVE-2024-0001"}
		status, reason := CheckClaim(context.Background(), Env{Repo: t.TempDir(), Advisory: adv, Graph: graph, GovulncheckScan: scan}, &claim)
		if status != StatusVerified || len(claim.graphEntries) != 0 {
			t.Fatalf("parent module finding covered the nested entry path: %s (%q) %v", status, reason, claim.graphEntries)
		}
	})

	t.Run("one measured import path does not cover the entry's other paths", func(t *testing.T) {
		adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/mod",
			ImportPaths: []string{"example.com/mod/a", "example.com/mod/b"},
		}}}
		scan := &GovulncheckScan{
			Status:  govulncheckStatusOK,
			Modules: map[string]string{"example.com/mod": "v1.0.0"},
			OSV:     map[string]GovulncheckOSV{"CVE-2024-0001": {}},
			Findings: map[string][]GovulncheckFinding{"CVE-2024-0001": {{
				Level: govulncheckLevelPackage,
				Trace: []GovulncheckFrame{{Module: "example.com/mod", Package: "example.com/mod/a"}},
			}}},
		}
		claim := check(t, adv, scan, "CVE-2024-0001")
		if claim.Entry != noAdvisoryEntry || len(claim.graphEntries) != 0 {
			t.Fatalf("one measured import path covered the entry: %v", claim.graphEntries)
		}
		// An import-only entry needs every listed path measured too.
		adv.Affected[0].Package = ""
		claim = check(t, adv, scan, "CVE-2024-0001")
		if len(claim.graphEntries) != 0 {
			t.Fatalf("import-only entry covered on one path: %v", claim.graphEntries)
		}
	})

	t.Run("import-only entry stays unresolved in finding coverage", func(t *testing.T) {
		adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			ImportPaths: []string{"example.com/mod/a"},
		}}}
		scan := &GovulncheckScan{
			Status:  govulncheckStatusOK,
			Modules: map[string]string{"example.com/mod": "v1.0.0"},
			OSV:     map[string]GovulncheckOSV{"CVE-2024-0001": {}},
			Findings: map[string][]GovulncheckFinding{"CVE-2024-0001": {{
				Level: govulncheckLevelPackage,
				Trace: []GovulncheckFrame{{Module: "example.com/mod", Package: "example.com/mod/a"}},
			}}},
		}
		claim := check(t, adv, scan, "CVE-2024-0001")
		if claim.Entry != noAdvisoryEntry || len(claim.graphEntries) != 0 {
			t.Fatalf("import-only entry gained finding coverage: %v", claim.graphEntries)
		}
	})

	t.Run("package finding does not fall back to the module", func(t *testing.T) {
		adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{{
			Ecosystem: "Go", Package: "example.com/mod",
			ImportPaths: []string{"example.com/mod/a"},
		}}}
		scan := &GovulncheckScan{
			Status:  govulncheckStatusOK,
			Modules: map[string]string{"example.com/mod": "v1.0.0"},
			OSV:     map[string]GovulncheckOSV{"CVE-2024-0001": {}},
			Findings: map[string][]GovulncheckFinding{"CVE-2024-0001": {{
				Level: govulncheckLevelPackage,
				Trace: []GovulncheckFrame{{Module: "example.com/mod", Package: "example.com/mod/b"}},
			}}},
		}
		claim := check(t, adv, scan, "CVE-2024-0001")
		if claim.Entry != noAdvisoryEntry || len(claim.graphEntries) != 0 {
			t.Fatalf("unmeasured sibling package covered entry %d %v", claim.Entry, claim.graphEntries)
		}
	})

	t.Run("module finding covers only its record", func(t *testing.T) {
		adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/mod/a", Source: "CVE-2024-0001"},
			{Ecosystem: "Go", Package: "example.com/mod/b", Source: "GO-2024-0002"},
		}}
		scan := &GovulncheckScan{
			Status:  govulncheckStatusOK,
			Modules: map[string]string{"example.com/mod": "v1.0.0"},
			OSV: map[string]GovulncheckOSV{
				"CVE-2024-0001": {Aliases: []string{"GO-2024-0001"}},
				"GO-2024-0002":  {Aliases: []string{"CVE-2024-0002"}},
			},
			Findings: map[string][]GovulncheckFinding{"CVE-2024-0001": {{
				Level: govulncheckLevelModule,
				Trace: []GovulncheckFrame{{Module: "example.com/mod"}},
			}}},
		}
		claim := check(t, adv, scan, "CVE-2024-0001")
		if claim.Entry != 0 || len(claim.graphEntries) != 1 || claim.graphEntries[0] != 0 {
			t.Fatalf("record coverage = entry %d %v, want [0]", claim.Entry, claim.graphEntries)
		}
		if claim.graphRecord != "CVE-2024-0001" || claim.graphModule != "example.com/mod" {
			t.Fatalf("finding identity = record %q module %q", claim.graphRecord, claim.graphModule)
		}
	})

	t.Run("outside graph covers only entries with every path absent", func(t *testing.T) {
		adv := &Advisory{ID: "CVE-2024-0001", Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/absent"},
			{Ecosystem: "Go", Package: "example.com/loaded/sub"},
			{Ecosystem: "Go", Package: stdlibPackage, ImportPaths: []string{"net"}},
			{Ecosystem: "Go"},
		}}
		scan := &GovulncheckScan{
			Status:  govulncheckStatusOK,
			Modules: map[string]string{"example.com/loaded": "v1.0.0"},
			OSV:     map[string]GovulncheckOSV{"CVE-2024-0001": {}},
		}
		claim := check(t, adv, scan, "CVE-2024-0001")
		if len(claim.graphEntries) != 1 || claim.graphEntries[0] != 0 || claim.Entry != 0 {
			t.Fatalf("outside-graph coverage = entry %d %v, want only [0]", claim.Entry, claim.graphEntries)
		}
		got := decide(CategoryCodeNotReachable, []Claim{claim}, adv, &ModuleGraph{Vendored: true})
		if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "),
			"code_not_reachable closes entry 0 (example.com/absent) but not entry 1 (example.com/loaded/sub)") {
			t.Fatalf("outside-graph claim covered a loaded or unresolved entry: %+v", got)
		}
	})
}

// TestAdvisoryEntrySymbolWitness pins the measured witness rule: a same-named
// declaration in another module owns no advisory entry, and a vendor scope is
// not an owner without a located declaration.
func TestAdvisoryEntrySymbolWitness(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/advisory v1.0.0
	example.com/other v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/advisory v1.0.0
## explicit; go 1.22
example.com/advisory
# example.com/other v1.0.0
## explicit; go 1.22
example.com/other
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/advisory/ad.go", `package advisory

func Run() {}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/other/other.go", `package other

func Run() {}

func Unnamed() {}

func Use() {
	Run()
}
`)
	adv := &Advisory{ID: "CVE-1", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "example.com/advisory", Symbols: []string{"Run"},
	}}}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("graph: %v", err)
	}
	env := Env{Repo: repo, Advisory: adv, Graph: graph, Sources: &ModuleSources{}}
	ctx := context.Background()

	// The only textual owner is example.com/advisory, but the call site lives
	// in example.com/other: no advisory entry owns it.
	live := Claim{Check: CheckSymbolLive, Subject: "Run", Scope: ScopeVendor}
	status, reason := CheckClaim(ctx, env, &live)
	if status != StatusVerified || live.Entry != noAdvisoryEntry {
		t.Fatalf("same-named symbol_live = %s entry=%d (%q), want VERIFIED entry -1", status, live.Entry, reason)
	}

	// The declaration binder locates Unnamed in example.com/other, which the
	// advisory entry does not provide. It is bound as affected source only if
	// the located module is the entry's own; here it is not.
	absent := Claim{Check: CheckSymbolAbsent, Subject: "Unnamed", Scope: ScopeFirstParty, Role: RoleDecisive}
	obs := map[string]Observation{}
	result, hash, err := ExecuteObservation(ctx, env, KindSymbols, map[string]any{"subject": "Unnamed", "scope": string(ScopeFirstParty)})
	if err != nil {
		t.Fatalf("symbols: %v", err)
	}
	obs["obs-1"] = Observation{ID: "obs-1", Kind: KindSymbols, Args: map[string]any{"subject": "Unnamed", "scope": string(ScopeFirstParty)}, Result: result, Hash: hash}
	verified := VerifyClaims(ctx, env, []Claim{absent}, obs)
	if verified[0].Status != StatusVerified || verified[0].Bound || verified[0].Entry != noAdvisoryEntry {
		t.Fatalf("declaration in another module = %+v, want VERIFIED unbound entry -1", verified[0])
	}

	// A wrapper-use edge must not overwrite a different proven owner.
	claims := []Claim{
		{ID: "use", Status: StatusVerified, Check: CheckOccurrence, Scope: ScopeFirstParty, Subject: "example.com/dep", Entry: 0},
		{ID: "edge", Status: StatusVerified, Check: CheckTransitiveImport, Subject: "example.com/dep", Entry: 1},
	}
	bindTransitiveUseEntries(claims)
	if claims[0].Entry != noAdvisoryEntry {
		t.Fatalf("transitive use overwrote entry 0 with %d", claims[0].Entry)
	}
}

// TestAdvisoryEntrySymbolOwnership pins the package-wide entry rule: an
// invented symbol is not an obligation of an entry that names no symbols, and
// a Go lexical negative cannot close an advisory with no Go entry. The same
// binding filter applies to supporting and decisive claims.
func TestAdvisoryEntrySymbolOwnership(t *testing.T) {
	adv := &Advisory{ID: "CVE-1", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "example.com/vulnlib",
	}}}
	for _, role := range []ClaimRole{RoleDecisive, RoleSupporting} {
		claims := []Claim{
			{ID: "child", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
				Subject: "example.com/vulnlib/sub", Scope: ScopeAllGo, Entry: 0},
			{ID: "invented", Role: role, Status: StatusVerified, Check: CheckSymbolAbsent,
				Subject: "Invented", Scope: ScopeFirstParty, Entry: 0},
		}
		if got := decide(CategoryCodeNotPresent, claims, adv, nil); got.Accepted {
			t.Fatalf("%s invented symbol closed a package-wide entry: %+v", role, got)
		}
	}

	// A bounded declaration in the entry's own source is the exception.
	bound := Claim{ID: "bounded", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent,
		Subject: "Declared", Scope: ScopeAllGo, Entry: 0, Bound: true}
	child := Claim{ID: "child", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
		Subject: "example.com/vulnlib", Scope: ScopeAllGo, Entry: 0}
	if got := decide(CategoryCodeNotPresent, []Claim{child, bound}, adv, nil); !got.Accepted {
		t.Fatalf("a measured declaration in the entry's source was rejected: %+v", got)
	}

	nonGo := &Advisory{ID: "CVE-2", Affected: []AffectedPackage{{
		Ecosystem: "npm", Package: "left-pad",
	}}}
	lexical := []Claim{
		{ID: "path", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
			Subject: "left-pad", Scope: ScopeAllGo},
		{ID: "symbol", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent,
			Subject: "pad", Scope: ScopeAllGo},
	}
	got := decide(CategoryCodeNotPresent, lexical, nonGo, nil)
	if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "), "requires a Go advisory entry") {
		t.Fatalf("a Go lexical negative closed a non-Go advisory: %+v", got)
	}
}

// TestAdvisoryEntryPackageIdentity pins that ownership is package identity,
// not module membership: a symbol measured in M/unrelated never owns an entry
// for M/vulnerable, an unlocated hit stays unbound, and a first-party
// symbol_present needs an entry that lists the symbol.
func TestAdvisoryEntryPackageIdentity(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/mod v1.0.0
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/mod v1.0.0
## explicit; go 1.22
example.com/mod
example.com/mod/vulnerable
example.com/mod/unrelated
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/mod/vulnerable/ad.go", `package vulnerable

func Run() {}

func Secret() {}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/mod/unrelated/un.go", `package unrelated

func Run() {}

func Unnamed() {}

func Use() {
	Run()
}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/unlisted/un.go", `package unlisted

func Missing() {}
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

func Run() {}
`)
	adv := &Advisory{ID: "CVE-1", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "example.com/mod/vulnerable", Symbols: []string{"Run"},
	}}}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("graph: %v", err)
	}
	env := Env{Repo: repo, Advisory: adv, Graph: graph, Sources: &ModuleSources{}}
	ctx := context.Background()

	live := Claim{Check: CheckSymbolLive, Subject: "Run", Scope: ScopeVendor}
	status, reason := CheckClaim(ctx, env, &live)
	if status != StatusVerified || live.Entry != noAdvisoryEntry {
		t.Fatalf("symbol_live in M/unrelated = %s entry=%d (%q), want VERIFIED entry -1", status, live.Entry, reason)
	}
	if live.OwnerModule != "" {
		t.Fatalf("unowned symbol_live carried owner %q", live.OwnerModule)
	}

	// The unnameable declaration lives in M/unrelated, not the entry's
	// package: the binder must not turn that into entry evidence.
	absent := Claim{Check: CheckSymbolAbsent, Subject: "Unnamed", Scope: ScopeFirstParty, Role: RoleDecisive}
	obs := map[string]Observation{}
	result, hash, err := ExecuteObservation(ctx, env, KindSymbols, map[string]any{"subject": "Unnamed", "scope": string(ScopeFirstParty)})
	if err != nil {
		t.Fatalf("symbols: %v", err)
	}
	obs["obs-1"] = Observation{ID: "obs-1", Kind: KindSymbols, Args: map[string]any{"subject": "Unnamed", "scope": string(ScopeFirstParty)}, Result: result, Hash: hash}
	verified := VerifyClaims(ctx, env, []Claim{absent}, obs)
	if verified[0].Status != StatusVerified || verified[0].Bound || verified[0].Entry != noAdvisoryEntry {
		t.Fatalf("declaration in M/unrelated = %+v, want VERIFIED unbound entry -1", verified[0])
	}

	// A declaration in the entry's own package binds with its package and
	// declaration location.
	secret := Claim{Check: CheckSymbolAbsent, Subject: "Secret", Scope: ScopeFirstParty, Role: RoleDecisive}
	result, hash, err = ExecuteObservation(ctx, env, KindSymbols, map[string]any{"subject": "Secret", "scope": string(ScopeFirstParty)})
	if err != nil {
		t.Fatalf("symbols: %v", err)
	}
	obs["obs-2"] = Observation{ID: "obs-2", Kind: KindSymbols, Args: map[string]any{"subject": "Secret", "scope": string(ScopeFirstParty)}, Result: result, Hash: hash}
	secret.Observations = []string{"obs-2"}
	verified = VerifyClaims(ctx, env, []Claim{secret}, obs)
	if verified[0].Status != StatusVerified || !verified[0].Bound || verified[0].Entry != 0 {
		t.Fatalf("declaration in M/vulnerable = %+v, want VERIFIED bound entry 0", verified[0])
	}
	if verified[0].boundPackage != "example.com/mod/vulnerable" ||
		!strings.Contains(verified[0].boundDeclaration, "vendor/example.com/mod/vulnerable/ad.go:") {
		t.Fatalf("binding witness = package %q declaration %q", verified[0].boundPackage, verified[0].boundDeclaration)
	}

	// An unlocated vendor hit (the module is not in the graph) is no measured
	// binding, even with no competing owner.
	missing := Claim{Check: CheckSymbolAbsent, Subject: "Missing", Scope: ScopeFirstParty, Role: RoleDecisive}
	result, hash, err = ExecuteObservation(ctx, env, KindSymbols, map[string]any{"subject": "Missing", "scope": string(ScopeFirstParty)})
	if err != nil {
		t.Fatalf("symbols: %v", err)
	}
	obs["obs-3"] = Observation{ID: "obs-3", Kind: KindSymbols, Args: map[string]any{"subject": "Missing", "scope": string(ScopeFirstParty)}, Result: result, Hash: hash}
	missing.Observations = []string{"obs-3"}
	verified = VerifyClaims(ctx, env, []Claim{missing}, obs)
	if verified[0].Status != StatusVerified || verified[0].Bound || verified[0].Entry != noAdvisoryEntry {
		t.Fatalf("unlocated declaration = %+v, want VERIFIED unbound entry -1", verified[0])
	}

	// A first-party symbol_present hit needs an entry that lists the symbol;
	// a package-wide entry cannot take it by name.
	wide := &Advisory{ID: "CVE-2", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "example.com/mod/vulnerable",
	}}}
	wideEnv := env
	wideEnv.Advisory = wide
	present := Claim{Check: CheckSymbolPresent, Subject: "Run", Scope: ScopeFirstParty}
	status, reason = CheckClaim(ctx, wideEnv, &present)
	if status != StatusVerified || present.Entry != noAdvisoryEntry {
		t.Fatalf("package-wide first-party symbol_present = %s entry=%d (%q), want VERIFIED entry -1", status, present.Entry, reason)
	}
	listed := Claim{Check: CheckSymbolPresent, Subject: "Run", Scope: ScopeFirstParty}
	status, reason = CheckClaim(ctx, env, &listed)
	if status != StatusVerified || listed.Entry != 0 {
		t.Fatalf("listed first-party symbol_present = %s entry=%d (%q), want VERIFIED entry 0", status, listed.Entry, reason)
	}
}

// TestAdvisoryEntryWitnessOwner pins that the entry owner comes from the hit
// that established the entry, not the first unfiltered call site.
func TestAdvisoryEntryWitnessOwner(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/m v1.0.0
	example.com/n v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/m v1.0.0
## explicit; go 1.22
example.com/m
example.com/m/vulnerable
example.com/m/unrelated
# example.com/n v1.0.0
## explicit; go 1.22
example.com/n
example.com/n/vulnerable
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/m/vulnerable/v.go", `package vulnerable

func Run() {}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/m/unrelated/u.go", `package unrelated

func Run() {}

func Use() {
	Run()
}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/n/vulnerable/v.go", `package vulnerable

func Run() {}

func Use() {
	Run()
}
`)
	adv := &Advisory{ID: "CVE-1", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/m/vulnerable",
		ImportPaths: []string{"example.com/n/vulnerable"},
		Symbols:     []string{"Run"},
	}}}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("graph: %v", err)
	}
	env := Env{Repo: repo, Advisory: adv, Graph: graph, Sources: &ModuleSources{}}

	live := Claim{Check: CheckSymbolLive, Subject: "Run", Scope: ScopeVendor}
	status, reason := CheckClaim(context.Background(), env, &live)
	if status != StatusVerified || live.Entry != 0 || live.OwnerModule != "example.com/n" {
		t.Fatalf("symbol_live witness = %s entry=%d owner=%q (%q), want entry 0 owner example.com/n",
			status, live.Entry, live.OwnerModule, reason)
	}
}

// TestAdvisoryEntryWitnessAmbiguity pins that two matching owners leave the
// entry/owner ambiguous rather than selecting the first witness.
func TestAdvisoryEntryWitnessAmbiguity(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/p v1.0.0
	example.com/q v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/p v1.0.0
## explicit; go 1.22
example.com/p/a
# example.com/q v1.0.0
## explicit; go 1.22
example.com/q/b
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

import (
	"example.com/p/a"
	"example.com/q/b"
)

func Use() {
	New()
	_ = a.X
	_ = b.Y
}
`)
	adv := &Advisory{ID: "CVE-1", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/p",
		ImportPaths: []string{"example.com/p/a", "example.com/q/b"},
		Symbols:     []string{"New"},
	}}}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("graph: %v", err)
	}
	env := Env{Repo: repo, Advisory: adv, Graph: graph}
	claim := Claim{Check: CheckOccurrence, Subject: "New", Scope: ScopeFirstParty}
	status, reason := CheckClaim(context.Background(), env, &claim)
	if status != StatusVerified || claim.Entry != noAdvisoryEntry || claim.OwnerModule != "" {
		t.Fatalf("two-owner import occurrence = %s entry=%d owner=%q (%q), want VERIFIED entry -1 owner empty",
			status, claim.Entry, claim.OwnerModule, reason)
	}
}

// TestSymbolLiveQualifiedReceiverIdentity pins that Server.Run and Other.Run
// are different methods in one package.
func TestSymbolLiveQualifiedReceiverIdentity(t *testing.T) {
	repo := t.TempDir()
	modDir := t.TempDir()
	writeLeanTriageFile(t, modDir, "dep.go", `package dep

type Server struct{}

func (s Server) Run() {}

type Other struct{}

func (o Other) Run() {}

func call() {
	Other{}.Run()
}
`)
	env := Env{Repo: repo, Advisory: &Advisory{ID: "CVE-X", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "example.com/dep", Symbols: []string{"Server.Run"},
	}}}, Sources: &ModuleSources{
		Dirs:     map[string]string{"example.com/dep": modDir},
		Versions: map[string]string{"example.com/dep": "v1.0.0"},
	}}
	scope := Scope(moduleScopePrefix + "example.com/dep")
	server := Claim{Check: CheckSymbolLive, Subject: "Server.Run", Scope: scope}
	if status, reason := CheckClaim(context.Background(), env, &server); status != StatusRefuted {
		t.Fatalf("Server.Run = %s (%q), want REFUTED for an Other.Run call", status, reason)
	}
	other := Claim{Check: CheckSymbolLive, Subject: "Other.Run", Scope: scope}
	if status, reason := CheckClaim(context.Background(), env, &other); status != StatusVerified {
		t.Fatalf("Other.Run = %s (%q), want VERIFIED", status, reason)
	}
}

// TestAdvisoryEntryAbsentModuleIsNotPathAbsence pins review-4 blocker 1 at the
// policy end: an absent module is only the lexical form's companion fact, so
// it never substitutes for a measured absence of one of the entry's paths.
func TestAdvisoryEntryAbsentModuleIsNotPathAbsence(t *testing.T) {
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/p",
		ImportPaths: []string{"example.com/p/a", "example.com/q/b"},
		Symbols:     []string{"ServeAgent"},
	}}}
	graph := &ModuleGraph{Modules: []Module{
		{Path: "example.com/p", Version: "v1.0.0"},
	}}
	base := []Claim{
		{ID: "pa", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
			Subject: "example.com/p/a", Scope: ScopeAllGo, Entry: 0},
		{ID: "qm", Role: RoleDecisive, Status: StatusVerified, Check: CheckModuleVersion,
			Subject: "example.com/q", Want: "absent", Entry: 0},
	}
	if got := decide(CategoryCodeNotPresent, base, adv, graph); got.Accepted {
		t.Fatalf("absent module q stood in for q/b's measured absence: %+v", got)
	}
	complete := append([]Claim(nil), base...)
	complete = append(complete, Claim{ID: "qb", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckAbsence, Subject: "example.com/q/b", Scope: ScopeAllGo, Entry: 0})
	if got := decide(CategoryCodeNotPresent, complete, adv, graph); !got.Accepted {
		t.Fatalf("a measured absence of every path was rejected: %+v", got)
	}
}

// TestEntryPresentInProduct pins the candidate rule used by stamping and the
// negative closures: no measured selection proves nothing absent, a selected
// module makes its entry present, an unselected module does not, and a stdlib
// entry is always present.
func TestEntryPresentInProduct(t *testing.T) {
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/present"},
		{Ecosystem: "Go", Package: "example.com/absent"},
		{Ecosystem: "Go", Package: stdlibPackage, ImportPaths: []string{"net"}},
		{Ecosystem: "Go", Package: "example.com/product/pkg"},
		{Ecosystem: "Go", Package: "example.com/present/v2"},
	}}
	graph := &ModuleGraph{Modules: []Module{{Path: "example.com/present", Version: "v1.0.0"}}}
	if !entryPresentInProduct(adv, nil, 1) || !entryPresentInProduct(adv, &ModuleGraph{}, 1) {
		t.Fatal("an unmeasured graph marked an entry absent")
	}
	if !entryPresentInProduct(adv, graph, 0) {
		t.Fatal("an entry whose module is selected was marked absent")
	}
	if entryPresentInProduct(adv, graph, 1) {
		t.Fatal("an entry whose module is not selected was marked present")
	}
	if !entryPresentInProduct(adv, graph, 2) {
		t.Fatal("a stdlib entry was marked absent")
	}
	// The product's own module is not a selected module, yet it is present.
	graph.MainPath = "example.com/product"
	if !entryPresentInProduct(adv, graph, 3) {
		t.Fatal("an entry under the product's own module was marked absent")
	}
	// A major-version path is its own module; the parent module never
	// provides it.
	if entryPresentInProduct(adv, graph, 4) {
		t.Fatal("a major-version path was resolved to its parent module")
	}
	graph.Modules = append(graph.Modules, Module{Path: "example.com/present/v2", Version: "v2.0.0"})
	if !entryPresentInProduct(adv, graph, 4) {
		t.Fatal("a selected major-version module was marked absent")
	}
	env := Env{Advisory: adv, Graph: graph}
	if got, ok := chooseEntry(env, []int{0, 1}); !ok || got != 0 {
		t.Fatalf("chooseEntry([0 1]) = %d, %v, want the single present owner 0", got, ok)
	}
	if got, ok := chooseEntry(env, []int{0, 2}); !ok || got != noAdvisoryEntry {
		t.Fatalf("chooseEntry([0 2]) = %d, %v, want ambiguous -1", got, ok)
	}
	if got, ok := chooseEntry(env, []int{1}); !ok || got != noAdvisoryEntry {
		t.Fatalf("chooseEntry([1]) = %d, %v, want -1 for an absent owner", got, ok)
	}
	c := Claim{ID: "c", Role: RoleDecisive}
	if !stampEntry(env, &c, []int{0, 1}) || c.Entry != 0 || len(c.entryOwners) != 1 || c.entryOwners[0] != 0 {
		t.Fatalf("stampEntry([0 1]) = entry %d owners %v, want entry 0 owner [0]", c.Entry, c.entryOwners)
	}
}

// TestAdvisoryEntryPresentOwnership pins E16.4's ownership rule on the
// positive side: two present entries name the same symbol, so the route is
// multi-owned and binds neither entry. The shared fact still closes both
// entries on the negative side (TestAdvisoryEntryAmbiguousClosesEveryOwner).
func TestAdvisoryEntryPresentOwnership(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/alias v1.0.0
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/alias"

func Use() {
	alias.Dial()
}
`)
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{
		{
			Ecosystem: "Go",
			Package:   "example.com/alias",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"Dial"},
		},
		{
			Ecosystem: "Go",
			Package:   "example.com/alias",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"Dial"},
		},
	}}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("load graph: %v", err)
	}
	env := Env{Repo: repo, Advisory: adv, Graph: graph}
	ctx := context.Background()

	route := Claim{ID: "route", Role: RoleDecisive, Check: CheckOccurrence,
		Subject: "Dial", Scope: ScopeFirstParty}
	if status, reason := CheckClaim(ctx, env, &route); status != StatusVerified {
		t.Fatalf("route = %s (%q), want VERIFIED", status, reason)
	}
	route.Status = StatusVerified
	if route.Entry != noAdvisoryEntry {
		t.Fatalf("the claim of a subject two present entries name was stamped %d, want ambiguous -1", route.Entry)
	}
	version := Claim{ID: "version", Role: RoleDecisive, Check: CheckModuleVersion,
		Subject: "example.com/alias", Want: "v1.0.0"}
	if status, reason := CheckClaim(ctx, env, &version); status != StatusVerified {
		t.Fatalf("module_version = %s (%q), want VERIFIED", status, reason)
	}
	version.Status = StatusVerified
	got := decide(CategoryVulnerable, []Claim{route, version}, adv, graph)
	if got.Accepted {
		t.Fatalf("a multi-owned route carried the positive: %+v", got)
	}
	if len(got.Routes) != 1 || len(got.Routes[0].Entries) != 2 || got.Routes[0].Result != "unbound" {
		t.Fatalf("routes = %+v, want one unbound route naming both entries", got.Routes)
	}
}

// TestAdvisoryEntryAmbiguousClosesEveryOwner pins the coverage half: a
// symbol_absent/symbol_not_live measurement of a symbol two present entries
// name is a fact about both entries, so the pair closes a two-entry negative.
func TestAdvisoryEntryAmbiguousClosesEveryOwner(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vuln v1.0.0
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/vuln v1.0.0
## explicit; go 1.22
example.com/vuln
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/vuln/vuln.go", `package vuln

func ServeAgent() {}
`)
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{
		{
			Ecosystem: "Go",
			Package:   "example.com/vuln",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"ServeAgent"},
		},
		{
			Ecosystem: "Go",
			Package:   "example.com/vuln",
			Intervals: []VersionInterval{{Introduced: "2.0.0", Fixed: "2.1.0"}},
			Symbols:   []string{"ServeAgent"},
		},
	}}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("load graph: %v", err)
	}
	env := Env{Repo: repo, Advisory: adv, Graph: graph}
	ctx := context.Background()

	notLive := Claim{ID: "not-live", Role: RoleDecisive, Check: CheckSymbolNotLive,
		Subject: "ServeAgent", Scope: ScopeAllGo}
	if status, reason := CheckClaim(ctx, env, &notLive); status != StatusVerified {
		t.Fatalf("symbol_not_live = %s (%q), want VERIFIED", status, reason)
	}
	notLive.Status = StatusVerified
	absent := Claim{ID: "absent", Role: RoleDecisive, Check: CheckSymbolAbsent,
		Subject: "ServeAgent", Scope: ScopeFirstParty}
	if status, reason := CheckClaim(ctx, env, &absent); status != StatusVerified {
		t.Fatalf("symbol_absent = %s (%q), want VERIFIED", status, reason)
	}
	absent.Status = StatusVerified
	if notLive.Entry != noAdvisoryEntry || absent.Entry != noAdvisoryEntry {
		t.Fatalf("entries = %d, %d, want both ambiguous -1", notLive.Entry, absent.Entry)
	}
	got := decide(CategoryCodeNotReachable, []Claim{notLive, absent}, adv, graph)
	if !got.Accepted {
		t.Fatalf("a symbol both present entries name did not close them: %+v", got)
	}
	if !basisContains(got.Basis, "lexical:symbol_not_live+symbol_absence") {
		t.Fatalf("basis = %v, want lexical:symbol_not_live+symbol_absence", got.Basis)
	}
}
