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

go 1.25

toolchain go1.26.6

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
	mixed := []Claim{version0, route0, use0, version1, route1}
	got := decide(CategoryVulnerable, mixed, adv, nil)
	if got.Accepted {
		t.Fatalf("mixed-entry vulnerable form accepted: %+v", got)
	}
	wantMixed := "vulnerable needs the module version and the reachability from one advisory entry; mixed: 0, 1"
	if !strings.Contains(strings.Join(got.Reasons, " "), wantMixed) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, wantMixed)
	}
	// A second differently bound route is not hidden by choosing the first
	// complete form.
	got = decide(CategoryVulnerable, []Claim{version0, route0, use0, route1}, adv, nil)
	if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "), wantMixed) {
		t.Fatalf("extra route did not force the mixed reason: %+v", got)
	}
	// The stdlib version is paired with the stdlib route, not the module's.
	if got := decide(CategoryVulnerable, []Claim{version1, route0, use0}, adv, nil); got.Accepted {
		t.Fatalf("module version paired with the stdlib route: %+v", got)
	}
	if got := decide(CategoryVulnerable, []Claim{version0, route0, use0}, adv, nil); !got.Accepted {
		t.Fatalf("stdlib version with the stdlib route rejected: %+v", got)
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
