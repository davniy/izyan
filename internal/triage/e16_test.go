package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// e16Advisory has the two-entry shape of the measured case: one module entry
// with an affected installed release and one stdlib entry whose measured
// toolchain is at the fixed release.
func e16Advisory() *Advisory {
	return &Advisory{ID: "CVE-2026-1600", Affected: []AffectedPackage{
		{
			Ecosystem:   "Go",
			Package:     "example.com/xnet",
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			ImportPaths: []string{"example.com/xnet/http2"},
			Symbols:     []string{"ServeAgent"},
		},
		{
			Ecosystem:   "Go",
			Package:     stdlibPackage,
			Intervals:   []VersionInterval{{Introduced: "1.0.0", Fixed: "1.26.6"}},
			ImportPaths: []string{"net/http"},
			Symbols:     []string{"ServeHTTP"},
		},
	}}
}

func e16Version(id, subject string, status VersionStatus, entry int, owner string) Claim {
	return Claim{
		ID: id, Role: RoleDecisive, Status: StatusVerified, Check: CheckModuleVersion,
		Subject: subject, Want: "v1.0.0", VersionStatus: status, Entry: entry, OwnerModule: owner,
	}
}

// TestE16FixtureOneEntryEarnsPositive is E16.3(a): a lexical route plus an
// affected version earns entry 0 while the trace to entry 1's fixed-release
// stdlib is recorded as a non-winning route. The mixed rejection must not fire.
func TestE16FixtureOneEntryEarnsPositive(t *testing.T) {
	adv := e16Advisory()
	lexical := Claim{
		ID: "lex", Role: RoleDecisive, Status: StatusVerified, Check: CheckOccurrence,
		Subject: "ServeAgent", Scope: ScopeFirstParty, Entry: 0, OwnerModule: "example.com/xnet",
	}
	version0 := e16Version("v0", "example.com/xnet", VersionAffected, 0, "example.com/xnet")
	trace := Claim{
		ID: "trace", Role: RoleDecisive, Status: StatusVerified, Check: CheckGovulncheckReachable,
		Subject: "CVE-2026-1600", Entry: 1, OwnerModule: stdlibPackage,
	}
	version1 := e16Version("v1", stdlibPackage, VersionNotAffected, 1, stdlibPackage)

	got := decide(CategoryVulnerable, []Claim{lexical, version0, trace, version1}, adv, nil)
	if !got.Accepted {
		t.Fatalf("entry 0 with a lexical route and an affected version was rejected: %+v", got)
	}
	if !basisContains(got.Basis, "lexical:symbol_occurrence") ||
		!basisContains(got.Basis, "module_version:affected entry 0") {
		t.Fatalf("basis = %v, want the lexical form and the entry-naming version fact", got.Basis)
	}
	if len(got.Reasons) != 0 {
		t.Fatalf("accepted answer carries rejection reasons: %v", got.Reasons)
	}
	var stdlibRoute *RouteNote
	for i := range got.Routes {
		if got.Routes[i].Check == CheckGovulncheckReachable {
			stdlibRoute = &got.Routes[i]
		}
	}
	if stdlibRoute == nil {
		t.Fatalf("routes = %+v, want the stdlib trace recorded", got.Routes)
	}
	if len(stdlibRoute.Entries) != 1 || stdlibRoute.Entries[0] != 1 ||
		stdlibRoute.Owner != stdlibPackage || stdlibRoute.Result != "version not affected" {
		t.Fatalf("stdlib route = %+v, want entry 1, owner stdlib, version not affected", *stdlibRoute)
	}
	encoded, err := json.Marshal(Decision{Policy: got})
	if err != nil {
		t.Fatalf("marshal decision: %v", err)
	}
	if !strings.Contains(string(encoded), `"routes":[{`) ||
		!strings.Contains(string(encoded), `"result":"version not affected"`) {
		t.Fatalf("policy.routes missing from the decision document: %s", encoded)
	}
}

// TestE16RoutePairingResults pins the five policy.routes outcomes: a route is
// earned only by an affected version of the entry it binds, while the other
// outcomes name the exact fact that stopped it.
func TestE16RoutePairingResults(t *testing.T) {
	adv := e16Advisory()
	route := func(owner string) Claim {
		return Claim{ID: "route", Role: RoleDecisive, Status: StatusVerified, Check: CheckOccurrence,
			Subject: "ServeAgent", Scope: ScopeFirstParty, Entry: 0, OwnerModule: owner}
	}
	version := func(status VersionStatus, owner string) Claim {
		return e16Version("v0", "example.com/xnet", status, 0, owner)
	}
	cases := []struct {
		name     string
		owner    string
		versions []Claim
		want     string
	}{
		{"affected owner", "example.com/xnet", []Claim{version(VersionAffected, "example.com/xnet")}, "earned"},
		{"not affected", "example.com/xnet", []Claim{version(VersionNotAffected, "example.com/xnet")}, "version not affected"},
		{"unknown", "example.com/xnet", []Claim{version(VersionUnknown, "example.com/xnet")}, "version unknown"},
		{"different owner", "example.com/other", []Claim{version(VersionAffected, "example.com/xnet")}, "owner mismatch"},
		{"no version", "", nil, "unbound"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := append([]Claim{route(tc.owner)}, tc.versions...)
			got := decide(CategoryVulnerable, claims, adv, nil)
			if len(got.Routes) != 1 {
				t.Fatalf("routes = %+v, want one route", got.Routes)
			}
			if got.Routes[0].Result != tc.want {
				t.Fatalf("result = %q, want %q (route %+v)", got.Routes[0].Result, tc.want, got.Routes[0])
			}
		})
	}
}

// TestE16FixtureUnverifiedVersionStaysUnknown is E16.3(b): the trace's entry
// has no verified version and the other entry's route has no version at all.
// No entry earns the positive.
func TestE16FixtureUnverifiedVersionStaysUnknown(t *testing.T) {
	adv := e16Advisory()
	trace := Claim{
		ID: "trace", Role: RoleDecisive, Status: StatusVerified, Check: CheckGovulncheckReachable,
		Subject: "CVE-2026-1600", Entry: 0, OwnerModule: "example.com/xnet",
	}
	unverifiedVersion := e16Version("v0", "example.com/xnet", VersionAffected, 0, "example.com/xnet")
	unverifiedVersion.Status = StatusUnverified
	// Supporting, so the answer is judged by the positive form instead of the
	// decisive-unverified veto; the route diagnostics stay observable.
	unverifiedVersion.Role = RoleSupporting
	route := Claim{
		ID: "route", Role: RoleDecisive, Status: StatusVerified, Check: CheckOccurrence,
		Subject: "ServeHTTP", Scope: ScopeFirstParty, Entry: 1,
	}
	got := decide(CategoryVulnerable, []Claim{trace, unverifiedVersion, route}, adv, nil)
	if got.Accepted {
		t.Fatalf("an unverified version carried a positive route: %+v", got)
	}
	if len(got.Routes) != 2 {
		t.Fatalf("routes = %+v, want both verified routes recorded", got.Routes)
	}
	for _, note := range got.Routes {
		if note.Result != "unbound" {
			t.Fatalf("route = %+v, want an unbound diagnostic", note)
		}
	}
}

// TestE16FixturePackageLevelFindingIsNoRoute is E16.3(c): a package-level
// govulncheck record verifies no reachability route, so the lexical form alone
// carries the entry and policy.routes lists no govulncheck trace.
func TestE16FixturePackageLevelFindingIsNoRoute(t *testing.T) {
	adv := e16Advisory()
	scan := &GovulncheckScan{
		Status:  govulncheckStatusOK,
		Modules: map[string]string{"example.com/xnet": "v1.0.0"},
		OSV:     map[string]GovulncheckOSV{"CVE-2026-1600": {PackageLevel: true}},
		Findings: map[string][]GovulncheckFinding{"CVE-2026-1600": {{
			Level: govulncheckLevelPackage,
			Trace: []GovulncheckFrame{{Module: "example.com/xnet", Package: "example.com/xnet"}},
		}}},
	}
	trace := Claim{ID: "trace", Role: RoleDecisive, Check: CheckGovulncheckReachable, Subject: "CVE-2026-1600"}
	status, reason := CheckClaim(context.Background(), Env{Advisory: adv, GovulncheckScan: scan}, &trace)
	if status != StatusUnverified || !strings.Contains(reason, "package-level record") {
		t.Fatalf("package-level trace = %s (%s), want UNVERIFIED", status, reason)
	}
	// VerifyClaims records the status and reason the policy reads to classify
	// this as a tool limit rather than invalid evidence.
	trace.Status, trace.Reason = status, reason
	lexical := Claim{
		ID: "lex", Role: RoleDecisive, Status: StatusVerified, Check: CheckOccurrence,
		Subject: "ServeAgent", Scope: ScopeFirstParty, Entry: 0, OwnerModule: "example.com/xnet",
	}
	version := e16Version("v0", "example.com/xnet", VersionAffected, 0, "example.com/xnet")
	got := decide(CategoryVulnerable, []Claim{lexical, version, trace}, adv, nil)
	if !got.Accepted {
		t.Fatalf("the lexical form did not carry entry 0: %+v", got)
	}
	for _, route := range got.Routes {
		if route.Check == CheckGovulncheckReachable {
			t.Fatalf("a package-level finding was recorded as a route: %+v", route)
		}
	}
}

// e16TransitiveRepo builds a vendored product whose dependency imports every
// given path. First-party code uses that dependency.
func e16TransitiveRepo(t *testing.T, imports ...string) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/dep v1.0.0
	example.com/xnet v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/dep v1.0.0
## explicit; go 1.22
example.com/dep
# example.com/xnet v1.0.0
## explicit; go 1.22
example.com/xnet
example.com/xnet/http2
`)
	var dep strings.Builder
	dep.WriteString("package dep\n\nimport (\n")
	for _, importPath := range imports {
		fmt.Fprintf(&dep, "\t%q\n", importPath)
	}
	dep.WriteString(")\n\nfunc Use() {}\n")
	writeLeanTriageFile(t, repo, "vendor/example.com/dep/dep.go", dep.String())
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/dep"

var _ = dep.Use
`)
	return repo
}

// e16TransitiveClaims measures the dependency edge and binds its first-party
// use with the same helper the run path uses.
func e16TransitiveClaims(t *testing.T, repo string, adv *Advisory) []Claim {
	t.Helper()
	claims := []Claim{
		{ID: "edge", Role: RoleDecisive, Check: CheckTransitiveImport, Subject: "example.com/dep", Scope: ScopeVendor},
		{ID: "use", Role: RoleDecisive, Status: StatusVerified, Check: CheckOccurrence,
			Subject: "example.com/dep", Scope: ScopeFirstParty, Entry: noAdvisoryEntry},
	}
	status, reason := CheckClaim(context.Background(), Env{Repo: repo, Advisory: adv}, &claims[0])
	if status != StatusVerified {
		t.Fatalf("transitive_import = %s (%q), want VERIFIED", status, reason)
	}
	claims[0].Status, claims[0].Reason = status, reason
	bindTransitiveUseEntries(claims)
	return claims
}

// TestE16FixtureTransitiveBindsEveryImportedEntry is the binding correction:
// one verified dependency edge imports both entries' paths, so the transitive
// route names entries [0, 1] and entry 0's affected version earns the
// positive. Entry 1's fixed toolchain is a non-winning diagnostic.
func TestE16FixtureTransitiveBindsEveryImportedEntry(t *testing.T) {
	adv := e16Advisory()
	repo := e16TransitiveRepo(t, "net/http", "example.com/xnet/http2")
	claims := e16TransitiveClaims(t, repo, adv)
	if got := claimEntryOwners(claims[0]); !slices.Equal(got, []int{0, 1}) {
		t.Fatalf("transitive route entries = %v, want [0 1]", got)
	}
	if got := claimEntryOwners(claims[1]); !slices.Equal(got, []int{0, 1}) {
		t.Fatalf("first-party use entries = %v, want [0 1]", got)
	}
	if reason := claims[0].Reason; !strings.Contains(reason, "imports net/http") ||
		!strings.Contains(reason, "imports example.com/xnet/http2") {
		t.Fatalf("reason = %q, want every imported advisory path", reason)
	}
	v0 := e16Version("v0", "example.com/xnet", VersionAffected, 0, "example.com/xnet")
	v1 := e16Version("v1", stdlibPackage, VersionNotAffected, 1, stdlibPackage)

	got := decide(CategoryVulnerable, append(claims, v0, v1), adv, nil)
	if !got.Accepted {
		t.Fatalf("entry 0 with a two-entry transitive route was rejected: %+v", got)
	}
	if !basisContains(got.Basis, "module_version:affected entry 0") {
		t.Fatalf("basis = %v, want module_version:affected entry 0", got.Basis)
	}
	var edge *RouteNote
	for i := range got.Routes {
		if got.Routes[i].Check == CheckTransitiveImport {
			edge = &got.Routes[i]
		}
	}
	if edge == nil || !slices.Equal(edge.Entries, []int{0, 1}) || edge.Result != "earned" {
		t.Fatalf("transitive route = %+v, want entries [0 1] and earned", edge)
	}
}

// TestE16FixtureTransitiveSingleEntryStaysMixed is the control: a dependency
// importing only entry 1's path binds entry 1 alone, so entry 0's affected
// version still has no route and the answer stays mixed.
func TestE16FixtureTransitiveSingleEntryStaysMixed(t *testing.T) {
	adv := e16Advisory()
	repo := e16TransitiveRepo(t, "net/http")
	claims := e16TransitiveClaims(t, repo, adv)
	if got := claimEntryOwners(claims[0]); !slices.Equal(got, []int{1}) || claims[0].OwnerModule != stdlibPackage {
		t.Fatalf("transitive route = entries %v owner %q, want [1] stdlib", claimEntryOwners(claims[0]), claims[0].OwnerModule)
	}
	v0 := e16Version("v0", "example.com/xnet", VersionAffected, 0, "example.com/xnet")
	v1 := e16Version("v1", stdlibPackage, VersionNotAffected, 1, stdlibPackage)

	got := decide(CategoryVulnerable, append(claims, v0, v1), adv, nil)
	if got.Accepted {
		t.Fatalf("the stdlib-only route carried entry 0: %+v", got)
	}
	if want := "mixed: 0, 1"; !strings.Contains(strings.Join(got.Reasons, " "), want) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, want)
	}
}

// TestE16FixtureTransitiveRouteDoesNotCloseNegative is E16.3(c): a transitive
// route bound to two entries is still only positive evidence; a negative must
// close every present entry through its own form.
func TestE16FixtureTransitiveRouteDoesNotCloseNegative(t *testing.T) {
	adv := e16Advisory()
	repo := e16TransitiveRepo(t, "net/http", "example.com/xnet/http2")
	claims := e16TransitiveClaims(t, repo, adv)
	close0 := []Claim{
		{ID: "a0", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
			Subject: "example.com/xnet/http2", Scope: ScopeAllGo, Entry: 0},
		{ID: "s0", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent,
			Subject: "ServeAgent", Scope: ScopeAllGo, Entry: 0},
	}
	got := decide(CategoryCodeNotPresent, append(append([]Claim(nil), claims...), close0...), adv, nil)
	if got.Accepted {
		t.Fatalf("a two-entry transitive route closed the negative: %+v", got)
	}
	want := "code_not_present closes entry 0 (example.com/xnet) but not entry 1 (stdlib)"
	if !strings.Contains(strings.Join(got.Reasons, " "), want) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, want)
	}
	close1 := []Claim{
		{ID: "a1", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
			Subject: "net/http", Scope: ScopeAllGo, Entry: 1},
		{ID: "s1", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent,
			Subject: "ServeHTTP", Scope: ScopeAllGo, Entry: 1},
	}
	all := append(append([]Claim(nil), claims...), close0...)
	all = append(all, close1...)
	if got := decide(CategoryCodeNotPresent, all, adv, nil); !got.Accepted {
		t.Fatalf("both entries closed but the negative was rejected: %+v", got)
	}
}

// TestE16FixtureMixedNegativeUnchanged is E16.3(d): the per-entry positive
// does not loosen the negative side. Closing one of two entries still rejects
// and names the open entry.
func TestE16FixtureMixedNegativeUnchanged(t *testing.T) {
	adv := e16Advisory()
	claims := []Claim{
		{ID: "a0", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
			Subject: "example.com/xnet/http2", Scope: ScopeAllGo, Entry: 0},
		{ID: "s0", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent,
			Subject: "ServeAgent", Scope: ScopeAllGo, Entry: 0},
	}
	got := decide(CategoryCodeNotPresent, claims, adv, nil)
	if got.Accepted {
		t.Fatalf("one closed entry accepted a code_not_present answer: %+v", got)
	}
	want := "code_not_present closes entry 0 (example.com/xnet) but not entry 1 (stdlib)"
	if !strings.Contains(strings.Join(got.Reasons, " "), want) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, want)
	}
}
