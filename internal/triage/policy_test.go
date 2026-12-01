package triage

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func policyClaim(id string, role ClaimRole, status VerifyStatus, check CheckKind, scope Scope) Claim {
	return Claim{
		ID:     id,
		Role:   role,
		Status: status,
		Check:  check,
		Scope:  scope,
		// A policy test authors verified evidence; entry 0 is a real measured
		// entry. Tests that mean a second entry or no owner set it explicitly.
		Entry: 0,
	}
}

// onEntry re-stamps one authored-as-verified claim with a measured entry.
func onEntry(c Claim, entry int) Claim {
	c.Entry = entry
	return c
}

func claimOn(id string, role ClaimRole, status VerifyStatus, check CheckKind, scope Scope, subject string) Claim {
	c := policyClaim(id, role, status, check, scope)
	c.Subject = subject
	return c
}

// vendoredFormAGraph is the measured state form (a) needs: on a vendored
// snapshot all_go covers the build closure.
func vendoredFormAGraph() *ModuleGraph {
	return &ModuleGraph{MainPath: "example.com/product", Source: "vendor", Vendored: true}
}

func policyAdvisory() *Advisory {
	return &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
		Symbols:     []string{"vulnlib.ServeAgent", "Handler"},
		ImportPaths: []string{"example.com/vulnlib/agent"},
	}}}
}

func importPathAdvisory() *Advisory {
	return &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
		Symbols:     []string{"vulnlib.ServeAgent"},
		ImportPaths: []string{"example.com/vulnlib/agent", "example.com/vulnlib/internal/agent"},
	}}}
}

func TestPolicyTable(t *testing.T) {
	adv := policyAdvisory()

	occurrence := claimOn("c1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	symbol := claimOn("c1", RoleDecisive, StatusVerified, CheckSymbolPresent, ScopeFirstParty, "ServeAgent")
	quote := claimOn("c2", RoleDecisive, StatusVerified, CheckQuote, "", "internal/server.go")
	gateQuote := quote
	module := claimOn("c3", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	module.Want = "v1.0.0"
	module.VersionStatus = VersionAffected
	absentModule := module
	absentModule.Want = "absent"
	refuted := claimOn("bad", RoleDecisive, StatusRefuted, CheckOccurrence, ScopeFirstParty, "ServeAgent")

	importAbsenceVendor := claimOn("i1", RoleDecisive, StatusVerified, CheckAbsence, ScopeVendor, "example.com/vulnlib/agent")
	symbolAbsentVendor := claimOn("s1", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeVendor, "ServeAgent")
	importAbsenceFirstParty := claimOn("i2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent")
	importAbsenceVendorFP := claimOn("i3", RoleDecisive, StatusVerified, CheckAbsence, ScopeVendor, "example.com/vulnlib/agent")
	symbolAbsenceFirstParty := claimOn("s2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "ServeAgent")
	symbolAbsentFirstParty := claimOn("s3", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "ServeAgent")
	symbolAbsentAllGo := claimOn("s5", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeAllGo, "ServeAgent")
	symbolAbsentVendorFP := claimOn("s6", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeAllGo, "ServeAgent")
	unboundPresence := claimOn("u1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "UnrelatedFunction")
	presenceAllGo := claimOn("a1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeAllGo, "ServeAgent")
	unverifiedClaim := claimOn("v1", RoleDecisive, StatusUnverified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	symbolLive := claimOn("l1", RoleDecisive, StatusVerified, CheckSymbolLive, Scope("module:example.com/vulnlib"), "ServeAgent")
	symbolNotLive := claimOn("n1", RoleDecisive, StatusVerified, CheckSymbolNotLive, ScopeAllGo, "ServeAgent")
	importedFirstParty := claimOn("p1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "example.com/vulnlib/agent")
	transitiveImport := claimOn("t1", RoleDecisive, StatusVerified, CheckTransitiveImport, Scope("module:example.org/wrapper"), "example.org/wrapper/spdy")
	transitiveUse := claimOn("t2", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "example.org/wrapper/spdy")

	cases := []struct {
		name     string
		category Category
		claims   []Claim
		adv      *Advisory
		accepted bool
		reason   string
	}{
		{
			name:     "empty category",
			category: "",
			claims:   []Claim{occurrence},
			reason:   "category is empty",
		},
		{
			name:     "unknown category",
			category: Category("definitely_not_a_category"),
			claims:   []Claim{occurrence},
			reason:   "unknown category",
		},
		{
			name:     "supporting quote satisfies the form",
			category: CategoryFalsePositive,
			claims:   []Claim{claimOn("c1", RoleSupporting, StatusVerified, CheckQuote, "", "main.go")},
			accepted: true,
		},
		{
			name:     "decisive refuted vetoes verified evidence",
			category: CategoryCodeNotPresent,
			claims:   []Claim{importAbsenceVendorFP, symbolAbsentVendor, refuted},
			adv:      adv,
			reason:   "bad",
		},
		{
			name:     "decisive unverified vetoes verified evidence",
			category: CategoryFalsePositive,
			claims:   []Claim{quote, unverifiedClaim},
			reason:   "decisive claims unverified",
		},
		{
			name:     "uncertain always abstains",
			category: CategoryUncertain,
			claims:   []Claim{quote},
			reason:   "uncertain",
		},
		{
			name:     "vulnerable presence",
			category: CategoryVulnerable,
			claims:   []Claim{occurrence},
			accepted: true,
		},
		{
			name:     "vulnerable symbol",
			category: CategoryVulnerable,
			claims:   []Claim{symbol},
			accepted: true,
		},
		{
			name:     "vulnerable presence outside first party",
			category: CategoryVulnerable,
			claims:   []Claim{presenceAllGo},
			reason:   "first_party",
		},
		{
			name:     "vulnerable subject not named by advisory",
			category: CategoryVulnerable,
			claims:   []Claim{unboundPresence, module},
			adv:      adv,
			reason:   "not named by the advisory",
		},
		{
			name:     "vulnerable with advisory needs module version",
			category: CategoryVulnerable,
			claims:   []Claim{occurrence},
			adv:      adv,
			reason:   "module_version",
		},
		{
			name:     "vulnerable with advisory and module version",
			category: CategoryVulnerable,
			claims:   []Claim{occurrence, module},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "vulnerable cannot rest on an absent module",
			category: CategoryVulnerable,
			claims:   []Claim{occurrence, absentModule},
			adv:      adv,
			reason:   "module_version",
		},
		{
			name:     "vulnerable symbol_live and first-party import",
			category: CategoryVulnerable,
			claims:   []Claim{module, symbolLive, importedFirstParty},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "vulnerable transitive import form",
			category: CategoryVulnerable,
			claims:   []Claim{module, transitiveImport, transitiveUse},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "vulnerable import path alone is not enough",
			category: CategoryVulnerable,
			claims:   []Claim{module, importedFirstParty},
			adv:      adv,
			reason:   "symbol_live",
		},
		{
			name:     "code not present in vendor",
			category: CategoryCodeNotPresent,
			claims:   []Claim{importAbsenceVendor, symbolAbsentVendor},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "code not present in all_go",
			category: CategoryCodeNotPresent,
			claims: []Claim{
				claimOn("i4", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent"),
				symbolAbsentAllGo,
			},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "code not present with absent module",
			category: CategoryCodeNotPresent,
			claims:   []Claim{importAbsenceVendor, absentModule},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "code not present in first_party scope is too narrow",
			category: CategoryCodeNotPresent,
			claims:   []Claim{importAbsenceFirstParty, symbolAbsentVendorFP},
			adv:      adv,
			reason:   "all_go, vendor or repo",
		},
		{
			name:     "code not present version only",
			category: CategoryCodeNotPresent,
			claims:   []Claim{absentModule},
			adv:      adv,
			reason:   "version fact alone",
		},
		{
			name:     "code not reachable in first_party",
			category: CategoryCodeNotReachable,
			claims:   []Claim{importAbsenceFirstParty, symbolAbsenceFirstParty},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "code not reachable all_go absence needs a measured graph",
			category: CategoryCodeNotReachable,
			claims:   []Claim{claimOn("i5", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")},
			adv:      adv,
			reason:   "needs a measured module graph",
		},
		{
			name:     "code not reachable import absent from first_party alone",
			category: CategoryCodeNotReachable,
			claims:   []Claim{importAbsenceFirstParty},
			adv:      adv,
			reason:   "all_go",
		},
		{
			name:     "code not reachable symbol absent",
			category: CategoryCodeNotReachable,
			claims:   []Claim{importAbsenceFirstParty, symbolAbsentFirstParty},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "code not reachable symbol_not_live",
			category: CategoryCodeNotReachable,
			claims:   []Claim{symbolNotLive, symbolAbsenceFirstParty},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "code not reachable from vendor is wrong scope",
			category: CategoryCodeNotReachable,
			claims:   []Claim{importAbsenceVendor, symbolAbsenceFirstParty},
			adv:      adv,
			reason:   "first_party",
		},
		{
			name:     "requires configuration gate and code",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{gateQuote, occurrence},
			accepted: true,
		},
		{
			name:     "requires configuration transitive presence",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{gateQuote, transitiveImport, transitiveUse},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "requires dependency needs code presence",
			category: CategoryRequiresDependency,
			claims:   []Claim{gateQuote},
			reason:   "occurrence or symbol_present",
		},
		{
			name:     "requires environment symbol presence",
			category: CategoryRequiresEnvironment,
			claims:   []Claim{gateQuote, symbol},
			accepted: true,
		},
		{
			name:     "requires configuration admits a verified quote with presence",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{quote, occurrence},
			accepted: true,
		},
		{
			name:     "compiler protected quote and code",
			category: CategoryCompilerProtected,
			claims:   []Claim{quote, occurrence},
			accepted: true,
		},
		{
			name:     "runtime protected needs quote",
			category: CategoryRuntimeProtected,
			claims:   []Claim{occurrence},
			reason:   "quote",
		},
		{
			name:     "perimeter protected symbol presence",
			category: CategoryPerimeterProtected,
			claims:   []Claim{quote, symbol},
			accepted: true,
		},
		{
			name:     "mitigating control protected",
			category: CategoryMitigatingControlProtected,
			claims:   []Claim{quote, occurrence},
			accepted: true,
		},
		{
			name:     "false positive quote",
			category: CategoryFalsePositive,
			claims:   []Claim{quote},
			accepted: true,
		},
		{
			name:     "false positive needs quote",
			category: CategoryFalsePositive,
			claims:   []Claim{occurrence, module},
			reason:   "quote",
		},
		{
			name:     "false positive rejects vendor quote",
			category: CategoryFalsePositive,
			claims:   []Claim{claimOn("c9", RoleDecisive, StatusVerified, CheckQuote, "", "vendor/example.com/vulnlib/agent/client.go")},
			reason:   "quote",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := decide(tc.category, tc.claims, tc.adv, nil)
			if got.Accepted != tc.accepted {
				t.Fatalf("accepted=%v want %v (reasons=%v)", got.Accepted, tc.accepted, got.Reasons)
			}
			if tc.reason != "" {
				if len(got.Reasons) == 0 {
					t.Fatalf("expected reason containing %q, got none", tc.reason)
				}
				if !strings.Contains(strings.Join(got.Reasons, " "), tc.reason) {
					t.Fatalf("reasons=%v do not mention %q", got.Reasons, tc.reason)
				}
			}
			if tc.accepted && len(got.Reasons) != 0 {
				t.Fatalf("accepted category carries rejection reasons: %v", got.Reasons)
			}
		})
	}
}

func TestDecideUnverifiedDecisiveVeto(t *testing.T) {
	verified := claimOn("c1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	unverified := claimOn("c2", RoleDecisive, StatusUnverified, CheckQuote, "", "internal/server.go")
	unset := claimOn("c3", RoleDecisive, "", CheckQuote, "", "internal/server.go")

	got := Decide(CategoryVulnerable, []Claim{verified, unverified})
	if got.Accepted {
		t.Fatal("an unverified decisive claim must not be accepted")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "decisive claims unverified: c2") {
		t.Fatalf("unverified claim id missing from reasons: %v", got.Reasons)
	}

	got = Decide(CategoryVulnerable, []Claim{verified, unset})
	if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "), "c3") {
		t.Fatalf("a decisive claim with no status must be vetoed: %+v", got)
	}

	supporting := claimOn("s1", RoleSupporting, StatusUnverified, CheckOther, "", "notes")
	got = Decide(CategoryVulnerable, []Claim{verified, supporting})
	if !got.Accepted {
		t.Fatalf("a supporting other claim does not veto: %+v", got)
	}
}

func TestDecideAdvisoryBinding(t *testing.T) {
	adv := policyAdvisory()

	unbound := claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeVendor, "example.org/unrelated/pkg")
	got := decide(CategoryCodeNotPresent, []Claim{unbound}, adv, nil)
	if got.Accepted {
		t.Fatal("an unbound absence must not be accepted")
	}
	want := "c1: subject example.org/unrelated/pkg is not named by the advisory"
	if !strings.Contains(strings.Join(got.Reasons, " "), want) {
		t.Fatalf("reasons=%v do not mention %q", got.Reasons, want)
	}

	bound := []Claim{
		claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeVendor, "example.com/vulnlib/agent"),
		claimOn("c2", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeVendor, "ServeAgent"),
	}
	if got := decide(CategoryCodeNotPresent, bound, adv, nil); !got.Accepted {
		t.Fatalf("bound absence should be accepted: %+v", got)
	}

	quotedUnbound := claimOn("c4", RoleDecisive, StatusVerified, CheckAbsence, ScopeVendor,
		`"example.org/unrelated/pkg"`)
	got = decide(CategoryCodeNotPresent, []Claim{quotedUnbound}, adv, nil)
	wantQuoted := "c4: subject example.org/unrelated/pkg is not named by the advisory"
	if !strings.Contains(strings.Join(got.Reasons, " "), wantQuoted) {
		t.Fatalf("reasons=%v do not mention the normalized subject %q", got.Reasons, wantQuoted)
	}

	presence := claimOn("c3", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	if got := Decide(CategoryVulnerable, []Claim{presence}); !got.Accepted {
		t.Fatalf("nil advisory has nothing to bind to: %+v", got)
	}
	if got := decide(CategoryVulnerable, []Claim{presence}, &Advisory{}, nil); !got.Accepted {
		t.Fatalf("advisory without names has nothing to bind to: %+v", got)
	}

	qualified := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
		Symbols:   []string{"MapClaims.VerifyAudience"},
	}}}
	segment := claimOn("c4", RoleDecisive, StatusVerified, CheckSymbolPresent, ScopeFirstParty, "VerifyAudience")
	if !boundToAdvisory(segment, qualified) {
		t.Fatal("a symbol's last dot segment must bind")
	}

	subpackage := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib/agent",
	}}}
	if !moduleVersionBound("example.com/vulnlib", subpackage) {
		t.Fatal("a module that provides an advisory package must bind a module_version claim")
	}
	if moduleVersionBound("example.com/other", subpackage) {
		t.Fatal("an unrelated module must not bind a module_version claim")
	}
}

func TestDecideCodeNotReachableRequiresImportAndSymbolAbsence(t *testing.T) {
	adv := policyAdvisory()
	importAbsence := claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent")
	symbolAbsence := claimOn("c2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "ServeAgent")
	symbolAbsent := claimOn("c3", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "ServeAgent")

	got := decide(CategoryCodeNotReachable, []Claim{importAbsence}, adv, nil)
	if got.Accepted {
		t.Fatal("code_not_reachable needs a symbol absence too")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "symbol") {
		t.Fatalf("missing symbol-absence reason: %v", got.Reasons)
	}

	got = decide(CategoryCodeNotReachable, []Claim{symbolAbsence}, adv, nil)
	if got.Accepted {
		t.Fatal("code_not_reachable needs the import absence too")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "import path") {
		t.Fatalf("missing import-absence reason: %v", got.Reasons)
	}

	if got := decide(CategoryCodeNotReachable, []Claim{importAbsence, symbolAbsence}, adv, nil); !got.Accepted {
		t.Fatalf("import and symbol absence should be accepted: %+v", got)
	}

	importAllGo := claimOn("c4", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")
	if got := decide(CategoryCodeNotReachable, []Claim{importAllGo, symbolAbsent}, adv, nil); !got.Accepted {
		t.Fatalf("all_go import absence and first_party symbol_absent should be accepted: %+v", got)
	}
}

func TestDecideVulnerableRequiresFirstPartyScope(t *testing.T) {
	adv := policyAdvisory()
	module := claimOn("c3", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	module.Want = "v1.0.0"
	module.VersionStatus = VersionAffected

	allGo := claimOn("c1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeAllGo, "ServeAgent")
	got := decide(CategoryVulnerable, []Claim{allGo, module}, adv, nil)
	if got.Accepted {
		t.Fatal("an all_go hit is not first-party usage")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "first_party") {
		t.Fatalf("missing first_party reason: %v", got.Reasons)
	}

	moduleScope := claimOn("c2", RoleDecisive, StatusVerified, CheckOccurrence, Scope("module:example.com/vulnlib"), "ServeAgent")
	if got := decide(CategoryVulnerable, []Claim{moduleScope, module}, adv, nil); got.Accepted {
		t.Fatal("a module-scope hit is not first-party usage")
	}

	firstParty := claimOn("c4", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	if got := decide(CategoryVulnerable, []Claim{firstParty, module}, adv, nil); !got.Accepted {
		t.Fatalf("a first-party hit should be accepted: %+v", got)
	}
}

func TestDecideQuoteRejectsVendorPath(t *testing.T) {
	bad := []string{
		"vendor/github.com/example/dep/client.go",
		"testdata/fixtures/handler.go",
		"internal/server_test.go",
	}
	for _, path := range bad {
		got := Decide(CategoryFalsePositive, []Claim{
			claimOn("q1", RoleDecisive, StatusVerified, CheckQuote, "", path),
		})
		if got.Accepted {
			t.Fatalf("quote from %s should not be accepted", path)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "quote") {
			t.Fatalf("quote rejection reason missing for %s: %v", path, got.Reasons)
		}
	}

	got := Decide(CategoryFalsePositive, []Claim{
		claimOn("q1", RoleDecisive, StatusVerified, CheckQuote, "", "internal/server.go"),
	})
	if !got.Accepted {
		t.Fatalf("a first-party quote should be accepted: %+v", got)
	}
}

func TestDecideCounters(t *testing.T) {
	claims := []Claim{
		policyClaim("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty),
		policyClaim("c2", RoleDecisive, StatusRefuted, CheckQuote, ""),
		policyClaim("c3", RoleDecisive, StatusUnverified, CheckOccurrence, ScopeFirstParty),
		policyClaim("c4", RoleSupporting, StatusVerified, CheckQuote, ""),
	}
	got := Decide(CategoryCodeNotReachable, claims)
	if got.Accepted {
		t.Fatal("a refuted decisive claim must not be accepted")
	}
	if got.DecisiveVerified != 1 || got.DecisiveRefuted != 1 || got.DecisiveUnverified != 1 {
		t.Fatalf("counters = %+v, want verified=1 refuted=1 unverified=1", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "c2") {
		t.Fatalf("refuted claim id missing from reasons: %v", got.Reasons)
	}
}

func TestDecideEmptyRoleIsDecisive(t *testing.T) {
	c := claimOn("c1", "", StatusVerified, CheckQuote, "", "main.go")
	if got := Decide(CategoryFalsePositive, []Claim{c}); !got.Accepted {
		t.Fatalf("unset role should default to decisive: %+v", got)
	}
}

func TestDecideVulnerableSymbolLiveForm(t *testing.T) {
	adv := importPathAdvisory()
	module := claimOn("c1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	module.Want = "v1.0.0"
	module.VersionStatus = VersionAffected
	live := claimOn("c2", RoleDecisive, StatusVerified, CheckSymbolLive, Scope(moduleScopePrefix+"example.com/vulnlib"), "ServeAgent")
	imported := claimOn("c3", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "example.com/vulnlib/agent")

	if got := decide(CategoryVulnerable, []Claim{module, live, imported}, adv, nil); !got.Accepted {
		t.Fatalf("symbol_live plus a first-party import should be accepted: %+v", got)
	}

	internal := claimOn("c4", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "example.com/vulnlib/internal/agent")
	got := decide(CategoryVulnerable, []Claim{module, live, internal}, adv, nil)
	if got.Accepted {
		t.Fatal("an internal/ import subject cannot show the product reaches the dependency")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "symbol_live") {
		t.Fatalf("missing symbol_live reason: %v", got.Reasons)
	}
}

func TestDecideVulnerableImportPathAloneIsNotEnough(t *testing.T) {
	adv := policyAdvisory()
	module := claimOn("c1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	module.Want = "v1.0.0"
	module.VersionStatus = VersionAffected
	imported := claimOn("c2", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "example.com/vulnlib/agent")

	got := decide(CategoryVulnerable, []Claim{module, imported}, adv, nil)
	if got.Accepted {
		t.Fatal("an import-path occurrence alone does not show the vulnerable symbol is referenced")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "advisory symbol") {
		t.Fatalf("missing advisory-symbol reason: %v", got.Reasons)
	}
}

func TestDecideCodeNotReachableNotLiveForm(t *testing.T) {
	adv := policyAdvisory()
	notLive := claimOn("c1", RoleDecisive, StatusVerified, CheckSymbolNotLive, ScopeAllGo, "ServeAgent")
	symbolAbsent := claimOn("c2", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "ServeAgent")

	if got := decide(CategoryCodeNotReachable, []Claim{notLive, symbolAbsent}, adv, nil); !got.Accepted {
		t.Fatalf("symbol_not_live plus a first-party symbol absence should be accepted: %+v", got)
	}

	if got := decide(CategoryCodeNotReachable, []Claim{notLive}, adv, nil); got.Accepted {
		t.Fatal("symbol_not_live alone is not code_not_reachable")
	}
}

func TestDecideCodeNotReachableInternalImportAbsenceRejected(t *testing.T) {
	adv := importPathAdvisory()
	internalAbsence := claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/internal/agent")
	symbolAbsence := claimOn("c2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "ServeAgent")

	got := decide(CategoryCodeNotReachable, []Claim{internalAbsence, symbolAbsence}, adv, nil)
	if got.Accepted {
		t.Fatal("absence of an internal/ import path cannot prove unreachability")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_reachable needs") {
		t.Fatalf("missing code_not_reachable reason: %v", got.Reasons)
	}

	onlyImportable := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		Symbols:     []string{"ServeAgent"},
		ImportPaths: []string{"example.com/vulnlib/agent"},
	}}}
	importableAbsence := claimOn("c3", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent")
	if got := decide(CategoryCodeNotReachable, []Claim{importableAbsence, symbolAbsence}, onlyImportable, nil); !got.Accepted {
		t.Fatalf("an importable advisory path absence should be accepted: %+v", got)
	}
}

func TestDecideImportable(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"example.com/vulnlib/agent", true},
		{"example.com/vulnlib/internal/agent", false},
		{"internal/agent", false},
		{"example.com/vulnlib/plugin/agent", false},
		{"example.com/vulnlib/plugins/agent", true},
		{"example.com/vulnlib/foointernal/agent", true},
	}
	for _, tc := range cases {
		if got := importable(tc.path); got != tc.want {
			t.Errorf("importable(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestDecideVulnerableTransitiveForm(t *testing.T) {
	adv := policyAdvisory()
	module := claimOn("c1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	module.Want = "v1.0.0"
	module.VersionStatus = VersionAffected
	dependency := "k8s.io/apimachinery/pkg/util/httpstream/spdy"
	transitive := claimOn("c2", RoleDecisive, StatusVerified, CheckTransitiveImport, Scope(moduleScopePrefix+"k8s.io/apimachinery"), dependency)
	used := claimOn("c3", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, dependency)

	if got := decide(CategoryVulnerable, []Claim{module, transitive, used}, adv, nil); !got.Accepted {
		t.Fatalf("a transitive_import dependency plus its first-party occurrence should be accepted: %+v", got)
	}

	got := decide(CategoryVulnerable, []Claim{module, transitive}, adv, nil)
	if got.Accepted {
		t.Fatal("a transitive_import claim without first-party usage must not be accepted")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "transitive_import") {
		t.Fatalf("missing transitive_import reason: %v", got.Reasons)
	}

	other := claimOn("c4", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "k8s.io/apimachinery/pkg/util/httpstream")
	if got := decide(CategoryVulnerable, []Claim{module, transitive, other}, adv, nil); got.Accepted {
		t.Fatal("an occurrence of a different dependency must not pair with the transitive claim")
	}
}

func TestDecideGeneratedCode(t *testing.T) {
	adv := policyAdvisory()
	adv.Affected = append(adv.Affected, AffectedPackage{
		Ecosystem: "Go", Package: "example.com/otherlib",
		Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
	})
	module := claimOn("m1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	module.Want = "v1.0.0"
	module.VersionStatus = VersionAffected
	otherModule := claimOn("m2", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/otherlib")
	otherModule.Want = "v1.0.0"
	otherModule.VersionStatus = VersionAffected
	dependency := "github.com/gogo/protobuf/vanity/command"
	transitive := claimOn("t1", RoleDecisive, StatusVerified, CheckTransitiveImport, Scope(moduleScopePrefix+"github.com/gogo/protobuf"), dependency)
	used := claimOn("u1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, dependency)
	generated := claimOn("g1", RoleDecisive, StatusVerified, CheckGeneratedCode, "", dependency)
	generated.generatedModules = []string{"example.com/vulnlib"}

	got := decide(CategoryVulnerable, []Claim{module, transitive, used, generated}, adv, nil)
	if !got.Accepted {
		t.Fatalf("generated form rejected: %+v", got)
	}
	basis := strings.Join(got.Basis, ",")
	if !strings.Contains(basis, "generated_code") || strings.Contains(basis, "lexical:transitive_import") {
		t.Fatalf("basis = %q, want generated_code without the transitive basis", basis)
	}

	// The installed generator's version may be unclassified (a pseudo-version
	// or a range the advisory cannot order): the pre-fix emission is code
	// evidence about that generator, so the form still holds.
	unclassified := module
	unclassified.VersionStatus = VersionUnknown
	if got := decide(CategoryVulnerable, []Claim{unclassified, transitive, used, generated}, adv, nil); !got.Accepted {
		t.Fatalf("generated form rejected an unclassified generator version: %+v", got)
	}

	// A replace of the module with itself is a version pin; another module's
	// code under the same import path is not the measured release.
	pinned := module
	pinned.ReplacedBy = "example.com/vulnlib v1.0.0"
	if got := decide(CategoryVulnerable, []Claim{pinned, transitive, used, generated}, adv, nil); !got.Accepted {
		t.Fatalf("generated form rejected a self-replaced generator module: %+v", got)
	}
	forked := module
	forked.ReplacedBy = "example.com/fork v1.0.0"
	if got := decide(CategoryVulnerable, []Claim{forked, transitive, used, generated}, adv, nil); got.Accepted {
		t.Fatalf("generated form accepted a foreign replacement: %+v", got)
	}

	// An affected module_version for a different advisory module must not
	// pair with the generated claim: the matched generator module is the
	// measured one.
	got = decide(CategoryVulnerable, []Claim{otherModule, transitive, used, generated}, adv, nil)
	if got.Accepted {
		t.Fatalf("wrong-but-affected module carried the generated form: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "generated_code form") {
		t.Fatalf("reasons = %v, want the generated-form rejection", got.Reasons)
	}

	// A supporting generated claim does not select the quartet: the
	// independent transitive form still decides.
	supporting := generated
	supporting.Role = RoleSupporting
	got = decide(CategoryVulnerable, []Claim{module, transitive, used, supporting}, adv, nil)
	if !got.Accepted || !strings.Contains(strings.Join(got.Basis, ","), "lexical:transitive_import") {
		t.Fatalf("supporting generated claim suppressed the transitive form: %+v", got)
	}

	// A transitive_import for another dependency must not stand in for the
	// generated claim's D.
	otherDependency := "example.org/other/wrapper"
	otherTransitive := claimOn("t2", RoleDecisive, StatusVerified, CheckTransitiveImport, Scope(moduleScopePrefix+"example.org/other"), otherDependency)
	otherUsed := claimOn("u2", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, otherDependency)
	got = decide(CategoryVulnerable, []Claim{module, otherTransitive, otherUsed, generated}, adv, nil)
	if got.Accepted {
		t.Fatalf("mismatched dependency carried the generated form: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "generated_code form") {
		t.Fatalf("reasons = %v, want the generated-form rejection", got.Reasons)
	}

	// A complete negative form must reject a decisive generated_code rather
	// than absorb it as supporting evidence. The advisory has two entries, so
	// the negative needs a fixed-code proof for each of them.
	fixed := onEntry(claimOn("f1", RoleDecisive, StatusVerified, CheckFixedCodePresent, Scope(moduleScopePrefix+"example.com/vulnlib"), "example.com/vulnlib"), 0)
	fixedOther := onEntry(claimOn("f2", RoleDecisive, StatusVerified, CheckFixedCodePresent, Scope(moduleScopePrefix+"example.com/otherlib"), "example.com/otherlib"), 1)
	otherVersion := onEntry(claimOn("m3", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/otherlib"), 1)
	otherVersion.Want = "v1.0.0"
	if got := decide(CategoryCodeNotPresent, []Claim{fixed, module, fixedOther, otherVersion}, adv, nil); !got.Accepted {
		t.Fatalf("fixed-code negative rejected without generated: %+v", got)
	}
	got = decide(CategoryCodeNotPresent, []Claim{fixed, module, fixedOther, otherVersion, generated}, adv, nil)
	if got.Accepted {
		t.Fatalf("negative accepted with a decisive generated_code: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "generated_code supports no negative category") {
		t.Fatalf("reasons = %v, want the negative-category rejection", got.Reasons)
	}
}

func TestDecideRequiresConfigurationTransitivePresence(t *testing.T) {
	adv := policyAdvisory()
	quote := claimOn("q1", RoleDecisive, StatusVerified, CheckQuote, "", "internal/server.go")
	dependency := "example.org/wrapper/spdy"
	transitive := claimOn("t1", RoleDecisive, StatusVerified, CheckTransitiveImport, Scope(moduleScopePrefix+"example.org/wrapper"), dependency)
	used := claimOn("t2", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, dependency)

	if got := decide(CategoryRequiresConfiguration, []Claim{quote, transitive, used}, adv, nil); !got.Accepted {
		t.Fatalf("a quote of the gate plus a transitive dependency used in first_party should be accepted: %+v", got)
	}

	got := decide(CategoryRequiresConfiguration, []Claim{quote, used}, adv, nil)
	if got.Accepted {
		t.Fatal("an unbound first-party occurrence must not satisfy presence")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "not named by the advisory") {
		t.Fatalf("missing binding reason: %v", got.Reasons)
	}
}

func TestDecideGateQuote(t *testing.T) {
	adv := policyAdvisory()
	adv.Summary = "The exploit requires `example.org/guard/authz`."
	presence := claimOn("p1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	supportingPresence := presence
	supportingPresence.ID = "p2"
	supportingPresence.Role = RoleSupporting
	quote := claimOn("q1", RoleDecisive, StatusVerified, CheckQuote, "", "internal/server.go")
	supportingQuote := quote
	supportingQuote.ID = "q2"
	supportingQuote.Role = RoleSupporting
	annotated := quote
	annotated.ID = "q3"
	annotated.GateVerified = true
	unannotated := quote
	unannotated.ID = "q4"
	unannotated.GateVerified = false
	requirement := claimOn("a1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.org/guard/authz")
	refutedRequirement := requirement
	refutedRequirement.ID = "a2"
	refutedRequirement.Status = StatusRefuted
	unverifiedRequirement := requirement
	unverifiedRequirement.ID = "a3"
	unverifiedRequirement.Status = StatusUnverified
	transitive := claimOn("t1", RoleDecisive, StatusVerified, CheckTransitiveImport, Scope(moduleScopePrefix+"example.org/wrapper"), "example.org/wrapper/spdy")
	used := claimOn("t2", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "example.org/wrapper/spdy")
	wantQuoteReason := "requires_configuration requires a verified decisive quote of the gate from a first-party or non-vendor, non-test file"

	cases := []struct {
		name     string
		category Category
		claims   []Claim
		accepted bool
		reason   string
	}{
		{
			name:     "verified quote and presence",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{quote, presence},
			accepted: true,
		},
		{
			name:     "verified quote with dependency evidence",
			category: CategoryRequiresDependency,
			claims:   []Claim{transitive, quote, used},
			accepted: true,
		},
		{
			name:     "verified quote without presence",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{quote},
			reason:   "occurrence or symbol_present",
		},
		{
			name:     "supporting presence satisfies the form but not the decisive basis",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{quote, supportingPresence},
			accepted: true,
		},
		{
			name:     "gate annotation true is not required",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{annotated, presence},
			accepted: true,
		},
		{
			name:     "gate annotation false is not rejected",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{unannotated, presence},
			accepted: true,
		},
		{
			name:     "supporting quote counts with a supporting basis",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{supportingQuote, presence},
			accepted: true,
		},
		{
			name:     "prerequisite absence is not presence",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{quote, requirement},
			reason:   "occurrence or symbol_present",
		},
		{
			name:     "refuted prerequisite absence is ignored",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{quote, presence, refutedRequirement},
			accepted: true,
		},
		{
			name:     "unverified prerequisite absence is ignored",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{quote, presence, unverifiedRequirement},
			accepted: true,
		},
		{
			name:     "dependency without first-party use",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{quote, transitive},
			reason:   "occurrence or symbol_present",
		},
		{
			name:     "missing quote with presence",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{presence},
			reason:   wantQuoteReason,
		},
		{
			name:     "protected categories keep the generic quote rule",
			category: CategoryCompilerProtected,
			claims:   []Claim{quote, presence},
			accepted: true,
		},
		{
			name:     "false positive keeps the generic quote rule",
			category: CategoryFalsePositive,
			claims:   []Claim{quote},
			accepted: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := decide(tc.category, tc.claims, adv, nil)
			if got.Accepted != tc.accepted {
				t.Fatalf("accepted=%v want %v (reasons=%v)", got.Accepted, tc.accepted, got.Reasons)
			}
			if tc.reason != "" && !strings.Contains(strings.Join(got.Reasons, " "), tc.reason) {
				t.Fatalf("reasons=%v do not mention %q", got.Reasons, tc.reason)
			}
			if tc.accepted && len(got.Basis) == 0 {
				t.Fatalf("accepted category carries no basis: %+v", got)
			}
		})
	}

	// The R1 token absence is a fact: it cannot stand in for presence, and
	// its refuted/unverified status cannot veto a verified quote.
	if got := decide(CategoryRequiresConfiguration, []Claim{quote, presence, refutedRequirement}, adv, nil); !got.Accepted {
		t.Fatalf("valid quote rejected by a demoted prerequisite absence: %+v", got)
	}
	got := decide(CategoryCodeNotReachable, []Claim{requirement}, adv, nil)
	if got.Accepted {
		t.Fatal("a prerequisite token must not become a general negative")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_reachable needs") {
		t.Fatalf("the R1 fact was not excluded from the import-absence form: %v", got.Reasons)
	}
	if requirement.Role != RoleDecisive {
		t.Fatalf("decide relabelled an R1 fact: %s", requirement.Role)
	}

	for _, category := range []Category{CategoryRequiresConfiguration, CategoryRequiresDependency, CategoryRequiresEnvironment} {
		if !requiresGate(category) {
			t.Fatalf("%s must carry the gate annotation", category)
		}
	}
	for _, category := range []Category{CategoryCompilerProtected, CategoryRuntimeProtected, CategoryPerimeterProtected, CategoryMitigatingControlProtected, CategoryFalsePositive} {
		if requiresGate(category) {
			t.Fatalf("%s must not carry the opt-in gate annotation", category)
		}
	}
}

func TestDecideBoundFlagOverridesNames(t *testing.T) {
	adv := policyAdvisory()
	importAbsent := claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib")
	importAbsent.Bound = true
	symbolAbsent := claimOn("c2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "UnrelatedHandler")
	symbolAbsent.Bound = true

	// A source-bound relative path is admissible only for a module-level
	// advisory entry; a precise entry admits only its exact paths.
	moduleLevel := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
	}}}
	if got := decide(CategoryCodeNotReachable, []Claim{importAbsent, symbolAbsent}, moduleLevel, nil); !got.Accepted {
		t.Fatalf("a subject bound by measurement should satisfy a module-level binding: %+v", got)
	}

	importAbsent.Bound = false
	symbolAbsent.Bound = false
	got := decide(CategoryCodeNotReachable, []Claim{importAbsent, symbolAbsent}, adv, nil)
	if got.Accepted {
		t.Fatal("subjects named by nothing in the advisory must not be accepted")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "not named by the advisory") {
		t.Fatalf("missing binding reason: %v", got.Reasons)
	}

	// The measured binding is role-specific: the flag does not let a bound
	// identifier stand in for an import absence, nor a bound path for a symbol
	// absence.
	boundImport := importAbsent
	boundImport.Bound = true
	boundSymbol := symbolAbsent
	boundSymbol.Bound = true
	swappedImport := claimOn("c3", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "UnrelatedHandler")
	swappedImport.Bound = true
	swappedSymbol := claimOn("c4", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.org/lookalike/lib")
	swappedSymbol.Bound = true
	if isImportSubject(swappedImport, adv) {
		t.Fatal("a bound identifier must not stand in for an import absence")
	}
	if isSymbolSubject(swappedSymbol, adv) {
		t.Fatal("a bound path must not stand in for a symbol absence")
	}
	for _, tc := range []struct {
		name   string
		claims []Claim
	}{
		// The identifier cannot supply the import-absence role even when the
		// other claim is a correct symbol absence.
		{"bound identifier as import absence", []Claim{swappedImport, boundSymbol}},
		// The path cannot supply the symbol-absence role even when the other
		// claim is a correct import absence.
		{"bound path as symbol absence", []Claim{boundImport, swappedSymbol}},
	} {
		got := decide(CategoryCodeNotReachable, tc.claims, adv, nil)
		if got.Accepted {
			t.Fatalf("%s roles must not satisfy a negative: %+v", tc.name, got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_reachable needs") {
			t.Fatalf("%s missing form reason: %v", tc.name, got.Reasons)
		}
	}
}

func TestDecideImportBindingChildAndParent(t *testing.T) {
	adv := policyAdvisory()
	child := claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent/sub")
	symbolAbsent := claimOn("c2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "ServeAgent")
	if isImportSubject(child, adv) {
		t.Fatal("a child of an entry that names symbols or import paths must not bind")
	}
	if got := decide(CategoryCodeNotReachable, []Claim{child, symbolAbsent}, adv, nil); got.Accepted {
		t.Fatalf("a structured-entry child absence was accepted: %+v", got)
	}

	moduleLevel := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
	}}}
	if !isImportSubject(child, moduleLevel) {
		t.Fatal("a child of a module-level advisory entry must bind")
	}

	parentAdv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib/agent",
		Symbols:     []string{"ServeAgent"},
		ImportPaths: []string{"example.com/vulnlib/agent/client"},
	}}}
	parent := claimOn("p1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib")
	if isImportSubject(parent, parentAdv) {
		t.Fatal("a precise entry must not admit a parent of a listed import path")
	}
	parentModuleLevel := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib/agent",
	}}}
	if !isImportSubject(parent, parentModuleLevel) {
		t.Fatal("a module-level entry must admit its parent package")
	}

	nearMiss := claimOn("n1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnli")
	if isImportSubject(nearMiss, adv) {
		t.Fatal("a path that is not a slash-prefix of an advisory path must not bind")
	}
}

func TestDecideCodeNotReachableAllGoImportAbsenceAlone(t *testing.T) {
	adv := importPathAdvisory()
	vendored := vendoredFormAGraph()
	allGo := claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")
	got := decide(CategoryCodeNotReachable, []Claim{allGo}, adv, vendored)
	if got.Accepted {
		t.Fatalf("one absent path of a two-path advisory must not decide: %+v", got)
	}
	want := "code_not_reachable through import absence needs every advisory import path absent from all_go; present: example.com/vulnlib, example.com/vulnlib/internal/agent"
	if !strings.Contains(strings.Join(got.Reasons, " "), want) {
		t.Fatalf("reasons = %v, want %q", got.Reasons, want)
	}

	// The same advisory's complete, importable path set decides.
	completeAdv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		ImportPaths: []string{"example.com/vulnlib/agent", "example.com/vulnlib/client"},
	}}}
	complete := []Claim{
		claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib"),
		claimOn("c2", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent"),
		claimOn("c3", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/client"),
	}
	got = decide(CategoryCodeNotReachable, complete, completeAdv, vendored)
	if !got.Accepted {
		t.Fatalf("every advisory path absent from all_go should decide on a vendored snapshot: %+v", got)
	}
	if !basisContains(got.Basis, "lexical:import_absence_all_go") {
		t.Fatalf("basis = %v, want lexical:import_absence_all_go", got.Basis)
	}
	got = decide(CategoryCodeNotReachable, complete, completeAdv, nil)
	if got.Accepted {
		t.Fatalf("the all_go form decided without a measured graph: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "needs a measured module graph") {
		t.Fatalf("reasons = %v, want the nil-graph form-a rejection", got.Reasons)
	}

	unvendored := &ModuleGraph{MainPath: "example.com/product", Source: "gomod"}
	got = decide(CategoryCodeNotReachable, complete, completeAdv, unvendored)
	if !got.Accepted {
		t.Fatalf("every advisory path absent from all_go should decide on an unvendored checkout: %+v", got)
	}
	if !basisContains(got.Basis, "lexical:import_absence_all_go (checkout only)") {
		t.Fatalf("basis = %v, want the checkout-only suffix", got.Basis)
	}
	supporting := []Claim{
		{ID: "c1", Role: RoleSupporting, Status: StatusVerified, Check: CheckAbsence, Subject: "example.com/vulnlib", Scope: ScopeAllGo},
		{ID: "c2", Role: RoleSupporting, Status: StatusVerified, Check: CheckAbsence, Subject: "example.com/vulnlib/agent", Scope: ScopeAllGo},
		{ID: "c3", Role: RoleSupporting, Status: StatusVerified, Check: CheckAbsence, Subject: "example.com/vulnlib/client", Scope: ScopeAllGo},
	}
	got = decide(CategoryCodeNotReachable, supporting, completeAdv, unvendored)
	if !got.Accepted {
		t.Fatalf("a complete supporting checkout proof was rejected: %+v", got)
	}
	if !basisContains(got.Basis, "lexical:import_absence_all_go (checkout only; supporting claims)") {
		t.Fatalf("basis = %v, want both suffixes joined", got.Basis)
	}

	firstParty := claimOn("c2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent")
	got = decide(CategoryCodeNotReachable, []Claim{firstParty}, adv, nil)
	if got.Accepted {
		t.Fatal("a first_party import absence with no symbol absence must not be accepted")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_reachable needs") {
		t.Fatalf("missing code_not_reachable reason: %v", got.Reasons)
	}

	internal := claimOn("c3", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/internal/agent")
	got = decide(CategoryCodeNotReachable, []Claim{internal}, adv, vendored)
	if got.Accepted {
		t.Fatal("absence of a non-importable path over all_go must not be decisive")
	}
	var internalReason []string
	for _, r := range got.Reasons {
		if strings.Contains(r, "needs every advisory import path absent from all_go") {
			internalReason = append(internalReason, r)
		}
	}
	if len(internalReason) != 1 ||
		!strings.Contains(internalReason[0], "example.com/vulnlib/internal/agent") {
		t.Fatalf("reasons = %v, want the non-importable path named as uncovered", got.Reasons)
	}

	packageAdv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
	}}}
	pkgAbsence := claimOn("c4", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib")
	if got := decide(CategoryCodeNotReachable, []Claim{pkgAbsence}, packageAdv, vendored); !got.Accepted {
		t.Fatalf("a package path absence over all_go must be decisive when no import paths are listed: %+v", got)
	}

	unrelated := claimOn("c5", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.org/unrelated")
	got = decide(CategoryCodeNotReachable, []Claim{unrelated}, packageAdv, vendored)
	if got.Accepted {
		t.Fatal("an absence of an unnamed package must not be decisive")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "present: example.com/vulnlib") {
		t.Fatalf("missing uncovered-path reason: %v", got.Reasons)
	}
}

// wideFallbackAdvisory is two present Go entries, each naming its selected
// module path and one import path below it. On an unvendored checkout the
// module's source is not in the scan, so every listed path can be measured
// absent over all_go while the entry itself remains present.
func wideFallbackAdvisory() *Advisory {
	return &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/vulnlib", ImportPaths: []string{"example.com/vulnlib/agent"}},
		{Ecosystem: "Go", Package: "example.com/vulnlib/extra", ImportPaths: []string{"example.com/vulnlib/extra/client"}},
	}}
}

// wideFallbackGraph selects both advisory modules in an unvendored checkout:
// the entries are present, while their source stays outside the scan.
func wideFallbackGraph() *ModuleGraph {
	return &ModuleGraph{
		MainPath: "example.com/product",
		Source:   "gomod",
		Modules: []Module{
			{Path: "example.com/vulnlib"},
			{Path: "example.com/vulnlib/extra"},
		},
	}
}

// wideAbsenceClaim is a measured all_go absence with no single entry owner:
// the verifier measured the path but stamped no entry (or several), the state
// the per-entry forms cannot use.
func wideAbsenceClaim(id, subject string) Claim {
	c := claimOn(id, RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, subject)
	c.Entry = noAdvisoryEntry
	return c
}

// wideFallbackAbsenceClaims covers every package and import path of the two
// entries in wideFallbackAdvisory.
func wideFallbackAbsenceClaims() []Claim {
	return []Claim{
		wideAbsenceClaim("a1", "example.com/vulnlib"),
		wideAbsenceClaim("a2", "example.com/vulnlib/agent"),
		wideAbsenceClaim("a3", "example.com/vulnlib/extra"),
		wideAbsenceClaim("a4", "example.com/vulnlib/extra/client"),
	}
}

func TestDecideWideNegativeFallback(t *testing.T) {
	t.Run("code_not_reachable closes every present entry on the wide absence", func(t *testing.T) {
		got := decide(CategoryCodeNotReachable, wideFallbackAbsenceClaims(), wideFallbackAdvisory(), wideFallbackGraph())
		if !got.Accepted {
			t.Fatalf("the advisory-wide all-go absence of every present entry was rejected: %+v", got)
		}
		if len(got.Basis) != 1 || got.Basis[0] != "lexical:import_absence_all_go (checkout only)" {
			t.Fatalf("basis = %v, want the checkout-only advisory-wide form", got.Basis)
		}
	})

	t.Run("code_not_present closes present entries beside an absent advisory module", func(t *testing.T) {
		adv := wideFallbackAdvisory()
		adv.Affected = append(adv.Affected, AffectedPackage{Ecosystem: "Go", Package: "example.com/absentlib"})
		absent := claimOn("m1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/absentlib")
		absent.Want = "absent"
		absent.Entry = noAdvisoryEntry
		claims := append(wideFallbackAbsenceClaims(), absent)
		got := decide(CategoryCodeNotPresent, claims, adv, wideFallbackGraph())
		if !got.Accepted {
			t.Fatalf("the advisory-wide absence plus an absent advisory module was rejected: %+v", got)
		}
		if !basisContains(got.Basis, "lexical:import_absence_all_go") {
			t.Fatalf("basis = %v, want lexical:import_absence_all_go", got.Basis)
		}
		for _, b := range got.Basis {
			if strings.Contains(b, "checkout only") {
				t.Fatalf("code_not_present basis = %v, want no checkout suffix", got.Basis)
			}
		}
		if !basisContains(got.Basis, "module_not_in_build") {
			t.Fatalf("basis = %v, want the absent entry closed by module_not_in_build", got.Basis)
		}
	})

	t.Run("code_not_present symbol companion names the import-plus-symbol basis", func(t *testing.T) {
		adv := wideFallbackAdvisory()
		for i := range adv.Affected {
			adv.Affected[i].Symbols = []string{"Vuln"}
		}
		symbol := claimOn("s1", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeAllGo, "Vuln")
		symbol.Entry = noAdvisoryEntry
		claims := append(wideFallbackAbsenceClaims(), symbol)
		got := decide(CategoryCodeNotPresent, claims, adv, wideFallbackGraph())
		if !got.Accepted {
			t.Fatalf("the advisory-wide absence plus a symbol absence was rejected: %+v", got)
		}
		if len(got.Basis) != 1 || got.Basis[0] != "lexical:import_absence+symbol_absence" {
			t.Fatalf("basis = %v, want the import-plus-symbol form", got.Basis)
		}
	})

	t.Run("a listed path that is present blocks the wide form", func(t *testing.T) {
		// The whole entry's import path is present, so it has no verified
		// absence: the advisory-wide path set is incomplete and the answer
		// keeps the established missing-path rejection.
		present := claimOn("p1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeAllGo, "example.com/vulnlib/extra/client")
		present.Entry = 1
		claims := []Claim{
			wideAbsenceClaim("a1", "example.com/vulnlib"),
			wideAbsenceClaim("a2", "example.com/vulnlib/agent"),
			wideAbsenceClaim("a3", "example.com/vulnlib/extra"),
			present,
		}
		got := decide(CategoryCodeNotReachable, claims, wideFallbackAdvisory(), wideFallbackGraph())
		if got.Accepted {
			t.Fatalf("a present listed path must not close the wide form: %+v", got)
		}
		reason := strings.Join(got.Reasons, " ")
		if !strings.Contains(reason, "needs every advisory import path absent from all_go") ||
			!strings.Contains(reason, "example.com/vulnlib/extra/client") {
			t.Fatalf("reasons = %v, want the missing present path named", got.Reasons)
		}
	})

	t.Run("a partial per-entry closure keeps its partial reason", func(t *testing.T) {
		// Entry 0 closes through its own stamps; entry 1's complete path set
		// is measured but not stamped. The per-entry form is first: its
		// partial reason must not be replaced by the wide fallback.
		claims := []Claim{
			onEntry(wideAbsenceClaim("a1", "example.com/vulnlib"), 0),
			onEntry(wideAbsenceClaim("a2", "example.com/vulnlib/agent"), 0),
			wideAbsenceClaim("a3", "example.com/vulnlib/extra"),
			wideAbsenceClaim("a4", "example.com/vulnlib/extra/client"),
		}
		got := decide(CategoryCodeNotReachable, claims, wideFallbackAdvisory(), wideFallbackGraph())
		if got.Accepted {
			t.Fatalf("a partially closed entry set must stay rejected: %+v", got)
		}
		reason := strings.Join(got.Reasons, " ")
		if !strings.Contains(reason, "closes entry 0") || !strings.Contains(reason, "but not entry 1") {
			t.Fatalf("reasons = %v, want the established partial-entry reason", got.Reasons)
		}
	})

	t.Run("a refuted decisive claim still vetoes", func(t *testing.T) {
		refuted := claimOn("bad", RoleDecisive, StatusRefuted, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")
		claims := append(wideFallbackAbsenceClaims(), refuted)
		got := decide(CategoryCodeNotReachable, claims, wideFallbackAdvisory(), wideFallbackGraph())
		if got.Accepted {
			t.Fatalf("the wide fallback overrode a refuted decisive claim: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "decisive claims refuted: bad") {
			t.Fatalf("reasons = %v, want the global veto", got.Reasons)
		}
	})
}

// TestDecideObligations pins the named obligations of a rejected negative:
// the paths no exact absence measured (with their per-path symbols), the
// entry symbols no verified symbol fact covers, and the empty result for an
// accepted negative or an absent entry.
func TestDecideObligations(t *testing.T) {
	grpcAdvisory := func() *Advisory {
		return &Advisory{ID: "GO-2023-2153", Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "google.golang.org/grpc",
			ImportPaths: []string{
				"google.golang.org/grpc/internal/xds/server",
				"google.golang.org/grpc/internal/transport",
			},
			Symbols: []string{"RouteAndProcess", "http2Server.HandleStreams", "http2Server.operateHeaders"},
			PathSymbols: []PathSymbols{
				{Path: "google.golang.org/grpc/internal/xds/server", Symbols: []string{"RouteAndProcess"}},
				{Path: "google.golang.org/grpc/internal/transport", Symbols: []string{"http2Server.HandleStreams", "http2Server.operateHeaders"}},
			},
		}}}
	}
	grpcGraph := func() *ModuleGraph {
		return &ModuleGraph{
			MainPath: "example.com/product",
			Vendored: true,
			Modules:  []Module{{Path: "google.golang.org/grpc", Version: "v1.58.0"}},
		}
	}

	t.Run("grpc shape names the unmeasured path and its symbols", func(t *testing.T) {
		claims := []Claim{
			claimOn("xds-absent", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo,
				"google.golang.org/grpc/internal/xds/server"),
			claimOn("route-absent", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "RouteAndProcess"),
		}
		got := decide(CategoryCodeNotReachable, claims, grpcAdvisory(), grpcGraph())
		if got.Accepted {
			t.Fatalf("the grpc negative was accepted: %+v", got)
		}
		if len(got.Obligations) != 1 {
			t.Fatalf("obligations = %+v, want the one open entry", got.Obligations)
		}
		ob := got.Obligations[0]
		if ob.Entry != 0 || ob.Package != "google.golang.org/grpc" {
			t.Fatalf("obligation entry = %+v, want entry 0 and the grpc package", ob)
		}
		wantPaths := []PathObligation{{
			Path:    "google.golang.org/grpc/internal/transport",
			Symbols: []string{"http2Server.HandleStreams", "http2Server.operateHeaders"},
		}}
		if !reflect.DeepEqual(ob.Paths, wantPaths) {
			t.Fatalf("obligation paths = %+v, want only the unmeasured transport path", ob.Paths)
		}
		if want := []string{"http2Server.HandleStreams", "http2Server.operateHeaders"}; !reflect.DeepEqual(ob.Missing, want) {
			t.Fatalf("missing symbols = %v, want the unclaimed path symbols", ob.Missing)
		}
		instructions := got.ObligationInstructions()
		wantLine := "- google.golang.org/grpc: unmeasured path google.golang.org/grpc/internal/transport " +
			"(symbols http2Server.HandleStreams, http2Server.operateHeaders) — measure absence of the path over all_go, " +
			"or that each listed symbol is absent from first_party and not live in all_go"
		if !strings.Contains(instructions, wantLine) {
			t.Fatalf("instructions = %q, want the transport obligation line", instructions)
		}
		if strings.Contains(instructions, "RouteAndProcess") {
			t.Fatalf("instructions = %q, name RouteAndProcess although a verified symbol absence covers it", instructions)
		}
	})

	t.Run("an accepted negative has no obligations", func(t *testing.T) {
		adv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"example.com/vulnlib/agent"},
		}}}
		graph := &ModuleGraph{
			MainPath: "example.com/product",
			Vendored: true,
			Modules:  []Module{{Path: "example.com/vulnlib", Version: "v1.0.0"}},
		}
		claims := []Claim{claimOn("absent", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")}
		got := decide(CategoryCodeNotReachable, claims, adv, graph)
		if !got.Accepted {
			t.Fatalf("the complete exact absence was rejected: %+v", got)
		}
		if len(got.Obligations) != 0 {
			t.Fatalf("accepted negative obligations = %+v, want none", got.Obligations)
		}
		if got := got.ObligationInstructions(); got != "" {
			t.Fatalf("accepted negative instructions = %q, want empty", got)
		}
	})

	t.Run("an absent entry produces no obligation", func(t *testing.T) {
		adv := &Advisory{Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/absentlib"},
			{Ecosystem: "Go", Package: "example.com/presentlib",
				ImportPaths: []string{"example.com/presentlib/agent"}, Symbols: []string{"Present"}},
		}}
		graph := &ModuleGraph{
			MainPath: "example.com/product",
			Modules:  []Module{{Path: "example.com/presentlib", Version: "v1.0.0"}},
		}
		got := decide(CategoryCodeNotReachable, nil, adv, graph)
		if got.Accepted {
			t.Fatalf("an open present entry was accepted: %+v", got)
		}
		if len(got.Obligations) != 1 {
			t.Fatalf("obligations = %+v, want only the present open entry", got.Obligations)
		}
		ob := got.Obligations[0]
		if ob.Entry != 1 || ob.Package != "example.com/presentlib" {
			t.Fatalf("obligation = %+v, want entry 1 (the absent entry names no obligation)", ob)
		}
		want := []PathObligation{{Path: "example.com/presentlib/agent", Symbols: []string{"Present"}}}
		if !reflect.DeepEqual(ob.Paths, want) {
			t.Fatalf("obligation paths = %+v, want the entry-level symbols as the no-attribution fallback", ob.Paths)
		}
	})

	t.Run("instructions cap paths, symbols and entries", func(t *testing.T) {
		paths := make([]PathObligation, 0, 7)
		for i := range 7 {
			paths = append(paths, PathObligation{
				Path:    fmt.Sprintf("example.com/vulnlib/p%d", i),
				Symbols: []string{"A", "B"},
			})
		}
		res := PolicyResult{Obligations: []Obligation{{
			Entry: 0, Package: "example.com/vulnlib", Paths: paths,
		}}}
		got := res.ObligationInstructions()
		if strings.Count(got, "unmeasured path") != 6 {
			t.Fatalf("instructions = %q, want at most six paths", got)
		}
		if !strings.Contains(got, "(+1 more)") {
			t.Fatalf("instructions = %q, want the path cap marker", got)
		}
	})
}

// TestSymbolAbsenceMatching pins the negative-form matching rules measured on
// a ticket (GO-2026-6441, grpc xDS RBAC filter): a bare
// last dot segment covers a receiver-qualified advisory symbol, an all_go
// absence satisfies the first-party half, and a non-importable advisory path
// absent from the whole closure closes the entry instead of demanding a
// declaration-level not-live fact the closure cannot have.
func TestSymbolAbsenceMatching(t *testing.T) {
	stsAdvisory := func() *Advisory {
		return &Advisory{ID: "GO-2026-6441", Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "google.golang.org/grpc",
			ImportPaths: []string{"google.golang.org/grpc/internal/xds/httpfilter/rbac"},
			Symbols:     []string{"builder.ParseFilterConfig", "builder.ParseFilterConfigOverride", "parseConfig"},
		}}}
	}
	stsGraph := func() *ModuleGraph {
		return &ModuleGraph{
			MainPath: "example.com/product",
			Vendored: true,
			Modules:  []Module{{Path: "google.golang.org/grpc", Version: "v1.58.3"}},
		}
	}
	stsClaims := func() []Claim {
		return []Claim{
			claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo,
				"google.golang.org/grpc/internal/xds/httpfilter/rbac"),
			claimOn("c2", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeAllGo, "ParseFilterConfig"),
			claimOn("c3", RoleSupporting, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "ParseFilterConfigOverride"),
			claimOn("c4", RoleSupporting, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "parseConfig"),
		}
	}

	t.Run("xds-rbac-filter code_not_present closes on import and symbol absence", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, stsClaims(), stsAdvisory(), stsGraph())
		if !got.Accepted {
			t.Fatalf("the complete rbac-filter negative was rejected: %+v", got)
		}
		if !basisContains(got.Basis, "lexical:import_absence+symbol_absence") {
			t.Fatalf("basis = %v, want lexical:import_absence+symbol_absence", got.Basis)
		}
		if len(got.Obligations) != 0 {
			t.Fatalf("accepted negative obligations = %+v, want none", got.Obligations)
		}
	})

	t.Run("absence leniency stays out of positives", func(t *testing.T) {
		adv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go", Package: "google.golang.org/grpc",
			Symbols: []string{"builder.ParseFilterConfigOverride"},
		}}}
		absent := claimOn("a", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeAllGo, "ParseFilterConfigOverride")
		if !symbolAbsenceSubject(absent, adv) {
			t.Fatal("the bare last segment must satisfy the symbol-absence rule")
		}
		for _, check := range []CheckKind{CheckSymbolPresent, CheckOccurrence, CheckSymbolLive} {
			positive := claimOn("p", RoleDecisive, StatusVerified, check, ScopeFirstParty, "ParseFilterConfigOverride")
			if symbolAbsenceSubject(positive, adv) {
				t.Fatalf("%s took the absence-only last-segment rule", check)
			}
			if !isSymbolSubject(positive, adv) {
				t.Fatalf("%s must keep the isSymbolSubject binding", check)
			}
		}
	})

	t.Run("all_go symbol_absent satisfies the first-party half", func(t *testing.T) {
		pathAbsent := claimOn("p1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty,
			"example.com/vulnlib/agent")
		symbolAllGo := claimOn("s1", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeAllGo, "ServeAgent")
		got := decide(CategoryCodeNotReachable, []Claim{pathAbsent, symbolAllGo}, policyAdvisory(), nil)
		if !got.Accepted {
			t.Fatalf("an all_go symbol absence did not satisfy the first-party half: %+v", got)
		}
		if !basisContains(got.Basis, "lexical:import_absence+symbol_absence") {
			t.Fatalf("basis = %v, want lexical:import_absence+symbol_absence", got.Basis)
		}
	})

	t.Run("obligations for an absent path demand no not-live fact", func(t *testing.T) {
		adv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"example.com/vulnlib/agent"},
			Symbols:     []string{"vulnlib.ServeAgent"},
		}}}
		graph := &ModuleGraph{
			MainPath: "example.com/product",
			Vendored: true,
			Modules:  []Module{{Path: "example.com/vulnlib", Version: "v1.0.0"}},
		}
		pathAbsent := claimOn("p1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo,
			"example.com/vulnlib/agent")
		got := decide(CategoryCodeNotPresent, []Claim{pathAbsent}, adv, graph)
		if got.Accepted {
			t.Fatalf("a path-only negative was accepted: %+v", got)
		}
		if len(got.Obligations) != 1 || len(got.Obligations[0].Paths) != 0 {
			t.Fatalf("obligations = %+v, want the entry open only on its symbols", got.Obligations)
		}
		if want := []string{"vulnlib.ServeAgent"}; !reflect.DeepEqual(got.Obligations[0].Missing, want) {
			t.Fatalf("missing symbols = %v, want %v", got.Obligations[0].Missing, want)
		}
		instructions := got.ObligationInstructions()
		if strings.Contains(instructions, "symbol_not_live") {
			t.Fatalf("instructions = %q, demand symbol_not_live for an absent path", instructions)
		}
		if !strings.Contains(instructions, "measure symbol_absent in first_party or all_go") {
			t.Fatalf("instructions = %q, want the symbol-absence instruction", instructions)
		}
	})
}

func TestClosingPolicyEvidence(t *testing.T) {
	adv := releaseNotAffectedAdvisory()
	release := claimOn("r1", RoleDecisive, StatusVerified, CheckReleaseCodeMatches, "", "example.com/vulnlib")
	supportingVersion := releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected)
	supportingVersion.Role = RoleSupporting
	supportingSymbol1 := releaseSymbolClaim("s1", "ServeAgent")
	supportingSymbol1.Role = RoleSupporting
	supportingSymbol2 := releaseSymbolClaim("s2", "Handler")
	supportingSymbol2.Role = RoleSupporting

	t.Run("complete supporting proof carries the suffix", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{supportingVersion, supportingSymbol1, supportingSymbol2},
			adv, releaseNotAffectedGraph(false))
		if !got.Accepted {
			t.Fatalf("a complete supporting-only form rejected: %+v", got)
		}
		if len(got.Basis) != 1 || got.Basis[0] != "module_version:not_affected (supporting claims)" {
			t.Fatalf("basis = %v, want one suffixed release basis", got.Basis)
		}
		if got.DecisiveVerified != 0 {
			t.Fatalf("supporting claims inflated the decisive counter: %+v", got)
		}
	})

	t.Run("refuting a required supporting claim fails the form", func(t *testing.T) {
		refuted := supportingSymbol2
		refuted.Status = StatusRefuted
		got := decide(CategoryCodeNotPresent, []Claim{supportingVersion, supportingSymbol1, refuted},
			adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("a refuted supporting requirement was accepted: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_present requires") {
			t.Fatalf("missing unmet-form reason: %v", got.Reasons)
		}
	})

	for _, tc := range []struct {
		name   string
		status VerifyStatus
		want   string
	}{
		{name: "refuted", status: StatusRefuted, want: "decisive claims refuted: veto"},
		{name: "unverified", status: StatusUnverified, want: "decisive claims unverified: veto"},
	} {
		t.Run(tc.name+" decisive claim vetoes supporting proof", func(t *testing.T) {
			veto := claimOn("veto", RoleDecisive, tc.status, CheckOccurrence, ScopeFirstParty, "ServeAgent")
			got := decide(CategoryCodeNotPresent,
				[]Claim{supportingVersion, supportingSymbol1, supportingSymbol2, veto},
				adv, releaseNotAffectedGraph(false))
			if got.Accepted {
				t.Fatalf("a failed decisive claim did not veto: %+v", got)
			}
			if !strings.Contains(strings.Join(got.Reasons, " "), tc.want) {
				t.Fatalf("reasons = %v, want %q", got.Reasons, tc.want)
			}
		})
	}

	t.Run("mixed transitive pair and supporting version carry the suffix", func(t *testing.T) {
		dependency := "example.org/wrapper/spdy"
		module := claimOn("m1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
		module.Want = "v1.0.0"
		module.VersionStatus = VersionAffected
		edge := claimOn("t1", RoleSupporting, StatusVerified, CheckTransitiveImport,
			Scope(moduleScopePrefix+"example.org/wrapper"), dependency)
		use := claimOn("u1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, dependency)
		got := decide(CategoryVulnerable, []Claim{module, edge, use}, adv, nil)
		if !got.Accepted {
			t.Fatalf("a mixed transitive pair should still be a form: %+v", got)
		}
		if !basisContains(got.Basis, "lexical:transitive_import (supporting claims)") {
			t.Fatalf("basis = %v, want the supporting suffix on the transitive form", got.Basis)
		}

		supportingModule := claimOn("m2", RoleSupporting, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
		supportingModule.Want = "v1.0.0"
		supportingModule.VersionStatus = VersionAffected
		presence := claimOn("p1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
		got = decide(CategoryVulnerable, []Claim{presence, supportingModule}, adv, nil)
		if !got.Accepted {
			t.Fatalf("a supporting module version should satisfy the mandatory module fact: %+v", got)
		}
		if !basisContains(got.Basis, "lexical:symbol_occurrence (supporting claims)") {
			t.Fatalf("basis = %v, want the suffix for the supporting-only version", got.Basis)
		}
	})

	t.Run("supporting quote records the suffix on its own basis", func(t *testing.T) {
		supportingQuote := claimOn("q1", RoleSupporting, StatusVerified, CheckQuote, "", "internal/server.go")
		presence := claimOn("p1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
		got := decide(CategoryRequiresConfiguration, []Claim{supportingQuote, presence}, policyAdvisory(), nil)
		if !got.Accepted {
			t.Fatalf("a verified supporting gate quote should count: %+v", got)
		}
		if len(got.Basis) != 1 || got.Basis[0] != "lexical:quote+presence (supporting claims)" {
			t.Fatalf("basis = %v, want one suffixed gate basis", got.Basis)
		}
	})

	t.Run("irrelevant supporting claim keeps the decisive basis", func(t *testing.T) {
		irrelevant := claimOn("extra", RoleSupporting, StatusVerified, CheckOther, "", "notes")
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
			release,
			irrelevant,
		}, adv, releaseNotAffectedGraph(true))
		if !got.Accepted {
			t.Fatalf("decisive proof rejected beside an irrelevant supporting claim: %+v", got)
		}
		if !basisContains(got.Basis, "module_version:not_affected") {
			t.Fatalf("basis = %v, want the unsuffixed release basis", got.Basis)
		}
		for _, b := range got.Basis {
			if strings.Contains(b, "supporting claims") {
				t.Fatalf("an irrelevant supporting claim changed the basis: %v", got.Basis)
			}
		}
	})

	t.Run("partial all-path set fails and names the missing path", func(t *testing.T) {
		pathAdv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"example.com/vulnlib/agent", "example.com/vulnlib/client"},
		}}}
		got := decide(CategoryCodeNotReachable, []Claim{
			claimOn("p1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib"),
			claimOn("p2", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent"),
		}, pathAdv, vendoredFormAGraph())
		if got.Accepted {
			t.Fatalf("a partial path set was accepted: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "present: example.com/vulnlib/client") {
			t.Fatalf("reasons = %v, want the missing path named", got.Reasons)
		}
	})

	t.Run("a separate complete form still decides", func(t *testing.T) {
		pathAdv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"example.com/vulnlib/agent", "example.com/vulnlib/client"},
			Symbols:     []string{"ServeAgent"},
		}}}
		got := decide(CategoryCodeNotReachable, []Claim{
			claimOn("p1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib"),
			claimOn("p2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent"),
			claimOn("p3", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/client"),
			claimOn("s1", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "ServeAgent"),
		}, pathAdv, nil)
		if !got.Accepted {
			t.Fatalf("the import-plus-symbol form was vetoed by the incomplete path set: %+v", got)
		}
		if !basisContains(got.Basis, "lexical:import_absence+symbol_absence") {
			t.Fatalf("basis = %v, want the import-plus-symbol form", got.Basis)
		}
	})
}

func TestDecideRelativeChildPathAbsenceBinding(t *testing.T) {
	// A relative child of an entry that names a symbol is not admissible.
	moby := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "github.com/sigstore/timestamp-authority/v2",
		Symbols:   []string{"Verify"},
	}}}
	relativeChild := claimOn("m1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "timestamp-authority/v2/pkg/verification")
	if isImportSubject(relativeChild, moby) {
		t.Fatal("a structured entry must not admit a relative child path")
	}

	// The same path is admissible when the entry names neither symbols nor
	// import paths.
	mobyModule := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "github.com/sigstore/timestamp-authority/v2",
	}}}
	if !isImportSubject(relativeChild, mobyModule) {
		t.Fatal("a module-level entry must admit a relative child path")
	}

	// A suffix of a listed import path is not the exact path; an entry that
	// names import paths admits no shorthand child.
	docker := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "github.com/docker/docker",
		ImportPaths: []string{"github.com/docker/docker/libnetwork/osl"},
		Symbols:     []string{"OSL"},
	}}}
	suffix := claimOn("d1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "libnetwork/osl")
	if isImportSubject(suffix, docker) {
		t.Fatal("a structured entry must not admit a suffix child path")
	}

	// A relative child that starts with a tail of the package path binds for
	// a module-level entry.
	packageOnly := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "github.com/docker/docker",
	}}}
	tailChild := claimOn("d3", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "docker/libnetwork/osl")
	if !isImportSubject(tailChild, packageOnly) {
		t.Fatal("a relative child starting with an advisory path tail must bind a module-level entry")
	}

	unrelated := claimOn("u1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "libnetwork/other")
	if isImportSubject(unrelated, docker) {
		t.Fatal("an unrelated relative path must not bind")
	}
}

// A model may copy an import path in its quoted source spelling. The quoted
// subject binds a precise entry's exact path, while a quoted child path stays
// outside the entry's exact set.
func TestDecideQuotedSubjectBinding(t *testing.T) {
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "github.com/containerd/containerd",
		ImportPaths: []string{"github.com/containerd/containerd"},
		Symbols:     []string{"New"},
	}}}
	symbol := claimOn("s1", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "New")
	quotedExact := claimOn("e1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty,
		`"github.com/containerd/containerd"`)
	got := decide(CategoryCodeNotReachable, []Claim{quotedExact, symbol}, adv, nil)
	if !got.Accepted {
		t.Fatalf("a quoted exact path was not admitted: %+v", got)
	}
	if !basisContains(got.Basis, "lexical:import_absence+symbol_absence") {
		t.Fatalf("basis = %v, want the import-plus-symbol form", got.Basis)
	}

	quotedChild := claimOn("e2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty,
		`"github.com/containerd/containerd/content"`)
	got = decide(CategoryCodeNotReachable, []Claim{quotedChild, symbol}, adv, nil)
	if got.Accepted {
		t.Fatalf("a quoted child path was admitted by a precise entry: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "is not named by the advisory") {
		t.Fatalf("reasons = %v, want the unbound child diagnostic", got.Reasons)
	}

	// code_not_present compares the absence subject to the exact path set too.
	allGoQuoted := claimOn("a1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo,
		`"github.com/containerd/containerd"`)
	allGoSymbol := claimOn("a2", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeAllGo, "New")
	got = decide(CategoryCodeNotPresent, []Claim{allGoQuoted, allGoSymbol}, adv, nil)
	if !got.Accepted {
		t.Fatalf("code_not_present rejected a quoted exact path: %+v", got)
	}
}

// A measured binding to the affected module must never turn a non-importable
// path (plugin/ or internal/) into evidence of absence: k8s CVE-2021-3121 was
// closed this way by a first-party absence of gogo's plugin/unmarshal while
// the vulnerable generator's output was compiled into the product.
func TestDecideBoundDoesNotBypassImportability(t *testing.T) {
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "github.com/x/y",
		ImportPaths: []string{"github.com/x/y/plugin/gen"}, Symbols: []string{"gen.Generate"},
	}}}
	claims := []Claim{
		{ID: "c1", Role: RoleDecisive, Check: CheckAbsence, Subject: "github.com/x/y/plugin/gen", Scope: ScopeFirstParty, Status: StatusVerified, Bound: true},
		{ID: "c2", Role: RoleDecisive, Check: CheckAbsence, Subject: "Generate", Scope: ScopeFirstParty, Status: StatusVerified, Bound: true},
	}
	if res := decide(CategoryCodeNotReachable, claims, adv, nil); res.Accepted {
		t.Fatalf("non-importable path closed the case: %+v", res)
	}
	if res := decide(CategoryCodeNotPresent, claims, adv, nil); res.Accepted {
		t.Fatalf("non-importable path closed code_not_present: %+v", res)
	}
	// The same shape with an importable path stays decidable.
	claims[0].Subject = "github.com/x/y/api"
	claims[0].Bound = false
	adv.Affected[0].ImportPaths = []string{"github.com/x/y/api"}
	if res := decide(CategoryCodeNotReachable, claims, adv, nil); !res.Accepted {
		t.Fatalf("importable path with symbol absence rejected: %+v", res)
	}
}

// A pseudo-version can sit inside an affected semver range while already
// carrying the fixed code: fixed_code_present plus the module's version is a
// complete code_not_present form, and the same pair refutes vulnerable.
func TestDecideCodeNotPresentFixedCodeForm(t *testing.T) {
	adv := policyAdvisory()
	fixed := claimOn("f1", RoleDecisive, StatusVerified, CheckFixedCodePresent, Scope("module:example.com/vulnlib"), "example.com/vulnlib")
	version := claimOn("m1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	version.Want = "v0.3.1-0.20240101000000-abcdefabcdef"

	got := decide(CategoryCodeNotPresent, []Claim{fixed, version}, adv, nil)
	if !got.Accepted {
		t.Fatalf("fixed-code form rejected: %+v", got)
	}
	if strings.Contains(strings.Join(got.Reasons, " "), "version fact alone") {
		t.Fatalf("fixed-code form hit the version-only veto: %+v", got)
	}

	vuln := decide(CategoryVulnerable, []Claim{fixed, version}, adv, nil)
	if vuln.Accepted {
		t.Fatalf("vulnerable accepted for a module carrying the fix: %+v", vuln)
	}
	if !strings.Contains(strings.Join(vuln.Reasons, " "), "fixed code present in example.com/vulnlib") {
		t.Fatalf("reasons = %v, want the fixed-code rejection", vuln.Reasons)
	}

	// A fixed_code_present for a module the advisory does not name cannot
	// carry the form.
	unrelated := claimOn("f2", RoleDecisive, StatusVerified, CheckFixedCodePresent, Scope("module:example.org/unrelated"), "example.org/unrelated")
	got = decide(CategoryCodeNotPresent, []Claim{unrelated, version}, adv, nil)
	if got.Accepted {
		t.Fatalf("unrelated module carried the fixed-code form: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "not a module that provides an advisory package") {
		t.Fatalf("reasons = %v, want the fixed-code binding rejection", got.Reasons)
	}

	// The form also composes with the existing absence evidence.
	absence := claimOn("a1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")
	if got := decide(CategoryCodeNotPresent, []Claim{absence, fixed, version}, adv, nil); !got.Accepted {
		t.Fatalf("absence plus fixed-code form rejected: %+v", got)
	}
}

// A dotted symbol bound by advisory text must not double as the import-path
// absence: the first k8s CVE-2021-3121 close paired a non-importable plugin
// path with `unmarshal.Generate`, and the symbol satisfied both roles.
func TestDecideSymbolAbsenceIsNotImportAbsence(t *testing.T) {
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{{
		Ecosystem: "Go", Package: "github.com/gogo/protobuf",
		ImportPaths: []string{"github.com/gogo/protobuf/plugin/unmarshal"},
		Symbols:     []string{"unmarshal.Generate", "unmarshal.field"},
	}}}
	claims := []Claim{
		{ID: "c1", Role: RoleDecisive, Check: CheckAbsence, Subject: "github.com/gogo/protobuf/plugin/unmarshal", Scope: ScopeFirstParty, Status: StatusVerified},
		{ID: "c2", Role: RoleDecisive, Check: CheckAbsence, Subject: "unmarshal.Generate", Scope: ScopeFirstParty, Status: StatusVerified},
	}
	if res := decide(CategoryCodeNotReachable, claims, adv, nil); res.Accepted {
		t.Fatalf("symbol absence stood in for the import absence: %+v", res)
	}
}

func releaseNotAffectedAdvisory() *Advisory {
	return &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
		Symbols:     []string{"vulnlib.ServeAgent", "Handler"},
		ImportPaths: []string{"example.com/vulnlib/agent"},
	}}}
}

func releaseNotAffectedGraph(vendored bool) *ModuleGraph {
	source := "gomod"
	if vendored {
		source = "vendor"
	}
	return &ModuleGraph{
		MainPath: "example.com/product",
		Source:   source,
		Vendored: vendored,
		Modules: []Module{
			{Path: "example.com/vulnlib", Version: "v1.3.0"},
			{Path: "example.com/otherlib", Version: "v2.0.0"},
		},
	}
}

func releaseVersionClaim(id, module string, status VersionStatus) Claim {
	return releaseVersionClaimOn(id, module, status, 0)
}

// releaseVersionClaimOn is the same fact stamped for a named entry.
func releaseVersionClaimOn(id, module string, status VersionStatus, entry int) Claim {
	c := claimOn(id, RoleDecisive, StatusVerified, CheckModuleVersion, "", module)
	c.Want = "v1.3.0"
	c.VersionStatus = status
	c.Entry = entry
	return c
}

func releaseSymbolClaim(id, subject string) Claim {
	return claimOn(id, RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, subject)
}

// releaseSymbolClaimOn is the same fact for a named advisory entry.
func releaseSymbolClaimOn(id, subject string, entry int) Claim {
	c := releaseSymbolClaim(id, subject)
	c.Entry = entry
	return c
}

func releaseAbsenceClaim(id, subject string) Claim {
	return claimOn(id, RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, subject)
}

func basisContains(basis []string, want string) bool {
	for _, b := range basis {
		if b == want {
			return true
		}
	}
	return false
}

func TestDecideReleaseNotAffected(t *testing.T) {
	adv := releaseNotAffectedAdvisory()

	t.Run("unvendored with every listed symbol absent", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
		}, adv, releaseNotAffectedGraph(false))
		if !got.Accepted {
			t.Fatalf("release-not-affected form rejected: %+v", got)
		}
		if !basisContains(got.Basis, "module_version:not_affected") {
			t.Fatalf("basis = %v, want module_version:not_affected", got.Basis)
		}
	})

	t.Run("missing one listed symbol", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("one symbol absence carried every listed symbol: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_present requires") {
			t.Fatalf("missing unmet-form reason: %v", got.Reasons)
		}
	})

	t.Run("raw absence cannot stand in for symbol_absent", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseAbsenceClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("a raw absence satisfied a listed symbol: %+v", got)
		}
	})

	t.Run("symbol absence over vendor is the wrong scope", func(t *testing.T) {
		wrong := releaseSymbolClaim("s1", "ServeAgent")
		wrong.Scope = ScopeVendor
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			wrong,
			releaseSymbolClaim("s2", "Handler"),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("vendor scope satisfied first-party symbol absence: %+v", got)
		}
	})

	t.Run("supporting symbol absence counts", func(t *testing.T) {
		supporting := releaseSymbolClaim("s2", "Handler")
		supporting.Role = RoleSupporting
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			supporting,
		}, adv, releaseNotAffectedGraph(false))
		if !got.Accepted {
			t.Fatalf("a verified supporting requirement should count: %+v", got)
		}
		if !basisContains(got.Basis, "module_version:not_affected (supporting claims)") {
			t.Fatalf("basis = %v, want the supporting provenance suffix", got.Basis)
		}
	})

	t.Run("vendored needs the release match", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
		}, adv, releaseNotAffectedGraph(true))
		if got.Accepted {
			t.Fatalf("vendored release closed without release_code_matches: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_present requires") {
			t.Fatalf("missing unmet-form reason: %v", got.Reasons)
		}
	})

	t.Run("vendored release match for another module", func(t *testing.T) {
		other := claimOn("r1", RoleDecisive, StatusVerified, CheckReleaseCodeMatches, "", "example.com/otherlib")
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
			other,
		}, adv, releaseNotAffectedGraph(true))
		if got.Accepted {
			t.Fatalf("another module's release match carried the form: %+v", got)
		}
	})

	t.Run("vendored supporting release match counts", func(t *testing.T) {
		release := claimOn("r1", RoleSupporting, StatusVerified, CheckReleaseCodeMatches, "", "example.com/vulnlib")
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
			release,
		}, adv, releaseNotAffectedGraph(true))
		if !got.Accepted {
			t.Fatalf("a verified supporting release match should count: %+v", got)
		}
		if !basisContains(got.Basis, "module_version:not_affected (supporting claims)") {
			t.Fatalf("basis = %v, want the supporting provenance suffix", got.Basis)
		}
	})

	t.Run("vendored release match closes the form", func(t *testing.T) {
		release := claimOn("r1", RoleDecisive, StatusVerified, CheckReleaseCodeMatches, "", "example.com/vulnlib")
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
			release,
		}, adv, releaseNotAffectedGraph(true))
		if !got.Accepted {
			t.Fatalf("vendored release-not-affected form rejected: %+v", got)
		}
		if !basisContains(got.Basis, "module_version:not_affected") {
			t.Fatalf("basis = %v, want module_version:not_affected", got.Basis)
		}
	})

	t.Run("vendored identical release needs no first-party symbol absence", func(t *testing.T) {
		release := claimOn("r1", RoleDecisive, StatusVerified, CheckReleaseCodeMatches, "", "example.com/vulnlib")
		// A first-party declaration refutes a symbol absence, but the verified
		// release match is the code proof and the absence is not required.
		declared := claimOn("s1", RoleSupporting, StatusRefuted, CheckSymbolAbsent, ScopeFirstParty, "Handler")
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			release,
			declared,
		}, adv, releaseNotAffectedGraph(true))
		if !got.Accepted {
			t.Fatalf("a verified vendored release match still required symbol absence: %+v", got)
		}
		if !basisContains(got.Basis, "module_version:not_affected") {
			t.Fatalf("basis = %v, want module_version:not_affected", got.Basis)
		}
	})

	t.Run("vendored differing release does not close", func(t *testing.T) {
		release := claimOn("r1", RoleSupporting, StatusRefuted, CheckReleaseCodeMatches, "", "example.com/vulnlib")
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
			release,
		}, adv, releaseNotAffectedGraph(true))
		if got.Accepted {
			t.Fatalf("a differing release with symbol absence was accepted: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_present requires") {
			t.Fatalf("missing unmet-form reason: %v", got.Reasons)
		}
	})

	t.Run("unvendored present symbol does not close", func(t *testing.T) {
		present := claimOn("p1", RoleDecisive, StatusVerified, CheckSymbolPresent, ScopeFirstParty, "New")
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			present,
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("an unvendored present symbol was accepted: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_present requires") {
			t.Fatalf("missing unmet-form reason: %v", got.Reasons)
		}
	})

	t.Run("patched vendor refutes the release match", func(t *testing.T) {
		release := claimOn("r1", RoleDecisive, StatusRefuted, CheckReleaseCodeMatches, "", "example.com/vulnlib")
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
			release,
		}, adv, releaseNotAffectedGraph(true))
		if got.Accepted {
			t.Fatalf("a refuted release match was accepted: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "decisive claims refuted") {
			t.Fatalf("missing refutation reason: %v", got.Reasons)
		}
	})

	t.Run("locally replaced module never qualifies", func(t *testing.T) {
		version := releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected)
		version.ReplacedBy = "./local/vulnlib"
		got := decide(CategoryCodeNotPresent, []Claim{
			version,
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("a replaced module qualified: %+v", got)
		}
	})

	t.Run("unvendored graph replacement never qualifies even with a forged empty annotation", func(t *testing.T) {
		version := releaseVersionClaim("m1", "  example.com/vulnlib  ", VersionNotAffected)
		graph := releaseNotAffectedGraph(false)
		graph.Replacements = map[string]string{"example.com/vulnlib": "../fork"}
		got := decide(CategoryCodeNotPresent, []Claim{
			version,
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
		}, adv, graph)
		if got.Accepted {
			t.Fatalf("an unvendored replaced module qualified on the claim annotation: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_present requires") {
			t.Fatalf("missing unmet-form reason: %v", got.Reasons)
		}
	})

	t.Run("vendored graph replacement never qualifies even with a release match", func(t *testing.T) {
		release := claimOn("r1", RoleDecisive, StatusVerified, CheckReleaseCodeMatches, "", "example.com/vulnlib")
		graph := releaseNotAffectedGraph(true)
		graph.Replacements = map[string]string{"example.com/vulnlib": "../fork"}
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
			release,
		}, adv, graph)
		if got.Accepted {
			t.Fatalf("a vendored replaced module qualified on the claim annotation: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_present requires") {
			t.Fatalf("missing unmet-form reason: %v", got.Reasons)
		}
	})

	t.Run("nil graph is not known unvendored", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
		}, adv, nil)
		if got.Accepted {
			t.Fatalf("nil graph closed the release form: %+v", got)
		}
	})

	t.Run("unknown version status never qualifies", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionUnknown),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("unknown version status closed the release form: %+v", got)
		}
	})

	t.Run("module outside the advisory never qualifies", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/otherlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("an unrelated module closed the release form: %+v", got)
		}
	})

	t.Run("version alone is rejected", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("a version fact alone closed the case: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "version fact alone") {
			t.Fatalf("missing version-only veto: %v", got.Reasons)
		}
	})

	pathAdv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
		ImportPaths: []string{"example.com/vulnlib/agent", "example.com/vulnlib/client"},
	}}}
	pathClaims := func() []Claim {
		return []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseAbsenceClaim("a1", "example.com/vulnlib/agent"),
			releaseAbsenceClaim("a2", "example.com/vulnlib/client"),
		}
	}

	t.Run("every advisory import path absent", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, pathClaims(), pathAdv, releaseNotAffectedGraph(false))
		if !got.Accepted {
			t.Fatalf("import-path release form rejected: %+v", got)
		}
		if !basisContains(got.Basis, "module_version:not_affected") {
			t.Fatalf("basis = %v, want module_version:not_affected", got.Basis)
		}
	})

	t.Run("missing one advisory import path", func(t *testing.T) {
		claims := pathClaims()[:2]
		got := decide(CategoryCodeNotPresent, claims, pathAdv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("one path absence carried every path: %+v", got)
		}
	})

	t.Run("parent package absence is not an advisory path", func(t *testing.T) {
		claims := pathClaims()
		claims[1].Subject = "example.com/vulnlib"
		got := decide(CategoryCodeNotPresent, claims, pathAdv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("a parent package stood in for an advisory import path: %+v", got)
		}
	})

	t.Run("sibling package absence is not an advisory path", func(t *testing.T) {
		claims := pathClaims()
		claims[1].Subject = "example.com/vulnlib/other"
		got := decide(CategoryCodeNotPresent, claims, pathAdv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("a sibling package stood in for an advisory import path: %+v", got)
		}
	})

	pkgAdv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
		Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
	}}}
	t.Run("package path stands in when no import path is listed", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseAbsenceClaim("a1", "example.com/vulnlib"),
		}, pkgAdv, releaseNotAffectedGraph(false))
		if !got.Accepted {
			t.Fatalf("package-path release form rejected: %+v", got)
		}
	})
	t.Run("empty code evidence is not an empty set", func(t *testing.T) {
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
		}, pkgAdv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("no code evidence closed the release form: %+v", got)
		}
	})
}

func TestDecideVulnerableOutsideRanges(t *testing.T) {
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/vulnlib", Symbols: []string{"ServeAgent"}},
		{Ecosystem: "Go", Package: "example.com/otherlib", Symbols: []string{"ServeAgent"}},
	}}
	positive := claimOn("p1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	reason := "the installed release of "

	t.Run("one outside release rejects the positive", func(t *testing.T) {
		got := decide(CategoryVulnerable, []Claim{
			positive,
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("vulnerable accepted for an outside-range release: %+v", got)
		}
		want := "the installed release of example.com/vulnlib is outside the advisory's affected ranges"
		if !strings.Contains(strings.Join(got.Reasons, " "), want) {
			t.Fatalf("reasons = %v, want %q", got.Reasons, want)
		}
	})

	t.Run("all outside releases are listed sorted and distinct", func(t *testing.T) {
		got := decide(CategoryVulnerable, []Claim{
			positive,
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseVersionClaimOn("m2", "example.com/otherlib", VersionNotAffected, 1),
			releaseVersionClaim("m3", "example.com/vulnlib", VersionNotAffected),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("vulnerable accepted for outside-range releases: %+v", got)
		}
		want := "the installed release of example.com/otherlib, example.com/vulnlib is outside the advisory's affected ranges"
		if !strings.Contains(strings.Join(got.Reasons, " "), want) {
			t.Fatalf("reasons = %v, want %q", got.Reasons, want)
		}
	})

	t.Run("an affected entry does not rescue a not_affected reaching entry", func(t *testing.T) {
		got := decide(CategoryVulnerable, []Claim{
			positive,
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseVersionClaimOn("m2", "example.com/otherlib", VersionAffected, 1),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("an unrelated affected entry rescued the positive: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "mixed: 0, 1") {
			t.Fatalf("reasons = %v, want the mixed-entry rejection", got.Reasons)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("outside-range reason fired on a mixed set: %v", got.Reasons)
		}
	})

	t.Run("an unknown claim prevents the veto", func(t *testing.T) {
		got := decide(CategoryVulnerable, []Claim{
			positive,
			releaseVersionClaim("m1", "example.com/vulnlib", VersionUnknown),
		}, adv, releaseNotAffectedGraph(false))
		if !got.Accepted {
			t.Fatalf("an unknown release vetoed vulnerable: %+v", got)
		}
	})

	t.Run("a replaced version does not carry a positive", func(t *testing.T) {
		replaced := releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected)
		replaced.ReplacedBy = "./local/vulnlib"
		got := decide(CategoryVulnerable, []Claim{positive, replaced}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("a replaced version carried the positive: %+v", got)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("outside-range reason fired on a replaced module: %v", got.Reasons)
		}
	})

	t.Run("a graph replacement leaves the version ineligible", func(t *testing.T) {
		version := releaseVersionClaim("m1", "  example.com/vulnlib  ", VersionNotAffected)
		graph := releaseNotAffectedGraph(false)
		graph.Replacements = map[string]string{"example.com/vulnlib": "../fork"}
		got := decide(CategoryVulnerable, []Claim{positive, version}, adv, graph)
		if got.Accepted {
			t.Fatalf("a replaced version carried the positive: %+v", got)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("outside-range reason fired on a graph replacement: %v", got.Reasons)
		}
	})

	t.Run("a replaced entry plus an outside entry does not carry the positive", func(t *testing.T) {
		replaced := releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected)
		outside := releaseVersionClaimOn("m2", "example.com/otherlib", VersionNotAffected, 1)
		graph := releaseNotAffectedGraph(false)
		graph.Replacements = map[string]string{"example.com/vulnlib": "../fork"}
		got := decide(CategoryVulnerable, []Claim{positive, replaced, outside}, adv, graph)
		if got.Accepted {
			t.Fatalf("a replaced/outside set carried the positive: %+v", got)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("outside-range reason fired with a replaced module in the set: %v", got.Reasons)
		}
	})

	t.Run("a nil graph does not make a not_affected version positive", func(t *testing.T) {
		got := decide(CategoryVulnerable, []Claim{
			positive,
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
		}, adv, nil)
		if got.Accepted {
			t.Fatalf("a known not_affected version carried the positive: %+v", got)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("outside-range reason fired without a graph: %v", got.Reasons)
		}
	})

	t.Run("zero applicable claims never fire the veto", func(t *testing.T) {
		got := decide(CategoryVulnerable, []Claim{
			positive,
			releaseVersionClaim("m1", "example.org/unrelated", VersionNotAffected),
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("vulnerable accepted without an advisory module version: %+v", got)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("outside-range reason fired with no applicable claim: %v", got.Reasons)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "advisory names Go affected packages") {
			t.Fatalf("missing module requirement reason: %v", got.Reasons)
		}
	})

	t.Run("a supporting claim qualifies", func(t *testing.T) {
		supporting := releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected)
		supporting.Role = RoleSupporting
		got := decide(CategoryVulnerable, []Claim{positive, supporting}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("vulnerable accepted for an outside-range release: %+v", got)
		}
		want := "the installed release of example.com/vulnlib is outside the advisory's affected ranges"
		if !strings.Contains(strings.Join(got.Reasons, " "), want) {
			t.Fatalf("reasons = %v, want the outside-range veto from the supporting claim", got.Reasons)
		}
	})
}

// A complete release proof never outranks a verified reachable trace: the
// graph contradicts the entry's absence whether the proof was authored by the
// model or synthesized by the runtime.
func TestDecideReleaseFormRejectsReachableTrace(t *testing.T) {
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
		ImportPaths: []string{"example.com/vulnlib/agent"},
	}}}
	graph := releaseNotAffectedGraph(false)
	version := releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected)
	absence := releaseAbsenceClaim("a1", "example.com/vulnlib/agent")
	if got := decide(CategoryCodeNotPresent, []Claim{version, absence}, adv, graph); !got.Accepted {
		t.Fatalf("the complete release proof alone was rejected: %+v", got)
	}
	reachable := Claim{
		ID: "gv", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckGovulncheckReachable, Subject: "CVE-X", Entry: 0,
	}
	got := decide(CategoryCodeNotPresent, []Claim{version, absence, reachable}, adv, graph)
	if got.Accepted {
		t.Fatalf("a complete release proof survived a verified reachable trace: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_present requires") {
		t.Fatalf("reasons = %v, want the release-form rejection", got.Reasons)
	}
}

// An entry can span a parent and a nested selected module. A version for one
// owner must not carry a route measured through the other owner's release.
func TestDecideVulnerableOwnerPairing(t *testing.T) {
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/parent",
		ImportPaths: []string{"example.com/nested/sub"},
	}}}
	graph := &ModuleGraph{
		Source: "gomod",
		Modules: []Module{
			{Path: "example.com/parent", Version: "v2.0.0"},
			{Path: "example.com/nested", Version: "v1.0.0"},
		},
	}
	route := Claim{
		ID: "t", Role: RoleDecisive, Status: StatusVerified, Check: CheckTransitiveImport,
		Subject: "example.com/dep", Entry: 0, OwnerModule: "example.com/nested",
	}
	use := Claim{
		ID: "u", Role: RoleDecisive, Status: StatusVerified, Check: CheckOccurrence,
		Subject: "example.com/dep", Scope: ScopeFirstParty, Entry: 0, OwnerModule: "example.com/nested",
	}
	version := func(id, module string, status VersionStatus) Claim {
		return Claim{
			ID: id, Role: RoleDecisive, Status: StatusVerified, Check: CheckModuleVersion,
			Subject: module, Want: "v1.0.0", VersionStatus: status, Entry: 0, OwnerModule: module,
		}
	}
	// The route goes through the nested module; its release is not_affected.
	// The parent's affected version is a different owner and must not rescue it.
	got := decide(CategoryVulnerable, []Claim{
		version("vn", "example.com/nested", VersionNotAffected),
		version("vp", "example.com/parent", VersionAffected),
		route, use,
	}, adv, graph)
	if got.Accepted {
		t.Fatalf("parent affected version rescued the nested route: %+v", got)
	}
	// The nested owner's own affected version carries the route.
	if got := decide(CategoryVulnerable, []Claim{
		version("vn", "example.com/nested", VersionAffected),
		route, use,
	}, adv, graph); !got.Accepted {
		t.Fatalf("nested affected version did not carry the nested route: %+v", got)
	}
}

// TestAdvisoryEntryNegativeOwnerCoverage pins that one owner's absent module
// and path never close another owner's path in a multi-owner entry.
func TestAdvisoryEntryNegativeOwnerCoverage(t *testing.T) {
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/p",
		ImportPaths: []string{"example.com/p/a", "example.com/q/b"},
		Symbols:     []string{"ServeAgent"},
	}}}
	graph := &ModuleGraph{Modules: []Module{
		{Path: "example.com/p", Version: "v1.0.0"},
		{Path: "example.com/q", Version: "v1.0.0"},
	}}
	claims := []Claim{
		{ID: "qa", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
			Subject: "example.com/q/b", Scope: ScopeAllGo, Entry: 0},
		{ID: "qm", Role: RoleDecisive, Status: StatusVerified, Check: CheckModuleVersion,
			Subject: "example.com/q", Want: "absent", Entry: 0},
	}
	if got := decide(CategoryCodeNotPresent, claims, adv, graph); got.Accepted {
		t.Fatalf("Q's absent module/path closed P/a: %+v", got)
	}
	// The same evidence plus P/a's own absence closes the entry.
	complete := append([]Claim(nil), claims...)
	complete = append(complete, Claim{ID: "pa", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
		Subject: "example.com/p/a", Scope: ScopeAllGo, Entry: 0})
	if got := decide(CategoryCodeNotPresent, complete, adv, graph); !got.Accepted {
		t.Fatalf("both owners closed but the entry was rejected: %+v", got)
	}

	// The fixed-code form also needs one fixed release per owner.
	fixedP := Claim{ID: "fp", Role: RoleDecisive, Status: StatusVerified, Check: CheckFixedCodePresent,
		Subject: "example.com/p", Entry: 0}
	versionP := Claim{ID: "vp", Role: RoleDecisive, Status: StatusVerified, Check: CheckModuleVersion,
		Subject: "example.com/p", Want: "v1.0.0", Entry: 0}
	if got := decide(CategoryCodeNotPresent, []Claim{fixedP, versionP}, adv, graph); got.Accepted {
		t.Fatalf("P's fixed code closed the Q path: %+v", got)
	}
	fixedQ := Claim{ID: "fq", Role: RoleDecisive, Status: StatusVerified, Check: CheckFixedCodePresent,
		Subject: "example.com/q", Entry: 0}
	versionQ := Claim{ID: "vq", Role: RoleDecisive, Status: StatusVerified, Check: CheckModuleVersion,
		Subject: "example.com/q", Want: "v1.0.0", Entry: 0}
	if got := decide(CategoryCodeNotPresent, []Claim{fixedP, versionP, fixedQ, versionQ}, adv, graph); !got.Accepted {
		t.Fatalf("both owners' fixed code rejected: %+v", got)
	}

	// The not-live symbol form covers one owner's declaration; a multi-owner
	// entry also needs every path absent.
	notLive := []Claim{
		{ID: "nl", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolNotLive,
			Subject: "ServeAgent", Scope: ScopeAllGo, Entry: 0},
		{ID: "sym", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent,
			Subject: "ServeAgent", Scope: ScopeFirstParty, Entry: 0},
	}
	if got := decide(CategoryCodeNotReachable, notLive, adv, graph); got.Accepted {
		t.Fatalf("one owner's not-live symbol closed the multi-owner entry: %+v", got)
	}

	// code_not_reachable's import+symbol form also needs every path absent.
	reach := []Claim{
		{ID: "qa", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
			Subject: "example.com/q/b", Scope: ScopeFirstParty, Entry: 0},
		{ID: "sym", Role: RoleDecisive, Status: StatusVerified, Check: CheckSymbolAbsent,
			Subject: "ServeAgent", Scope: ScopeFirstParty, Entry: 0},
	}
	if got := decide(CategoryCodeNotReachable, reach, adv, graph); got.Accepted {
		t.Fatalf("one reachable path's absence closed the entry: %+v", got)
	}
	reach = append(reach, Claim{ID: "pa", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
		Subject: "example.com/p/a", Scope: ScopeFirstParty, Entry: 0})
	if got := decide(CategoryCodeNotReachable, reach, adv, graph); !got.Accepted {
		t.Fatalf("both paths absent but reachability rejected: %+v", got)
	}
	notLive = append(notLive, Claim{ID: "pa2", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
		Subject: "example.com/p/a", Scope: ScopeFirstParty, Entry: 0})
	notLive = append(notLive, Claim{ID: "qb2", Role: RoleDecisive, Status: StatusVerified, Check: CheckAbsence,
		Subject: "example.com/q/b", Scope: ScopeFirstParty, Entry: 0})
	if got := decide(CategoryCodeNotReachable, notLive, adv, graph); !got.Accepted {
		t.Fatalf("multi-owner not-live with both paths absent rejected: %+v", got)
	}
}

// TestDecideAbsentEntryIsNotOpen pins that an advisory entry whose module the
// product does not select cannot keep a negative open: a complete clearing of
// the present entry decides, and the absent entry contributes its own
// module_not_in_build basis.
func TestDecideAbsentEntryIsNotOpen(t *testing.T) {
	adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{
		{
			Ecosystem: "Go",
			Package:   "example.com/vulnlib",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"ServeAgent"},
		},
		{
			Ecosystem: "Go",
			Package:   "example.com/missing",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"Other"},
		},
	}}
	graph := releaseNotAffectedGraph(false)
	got := decide(CategoryCodeNotPresent, []Claim{
		releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
		releaseSymbolClaim("s1", "ServeAgent"),
	}, adv, graph)
	if !got.Accepted {
		t.Fatalf("an entry outside the build kept the negative open: %+v", got)
	}
	if !basisContains(got.Basis, "module_not_in_build") {
		t.Fatalf("basis = %v, want module_not_in_build for the absent entry", got.Basis)
	}
	if !basisContains(got.Basis, "module_version:not_affected") {
		t.Fatalf("basis = %v, want the present entry's release form", got.Basis)
	}
}

// TestDecideControlOnPathRequired pins the control-category rule: a verified
// reachable trace is closed only by a decisive control quote measured on that
// path. An off-path control leaves the reachable symbol open.
func TestDecideControlOnPathRequired(t *testing.T) {
	adv := policyAdvisory()
	quote := claimOn("q1", RoleDecisive, StatusVerified, CheckQuote, "", "internal/server.go")
	presence := claimOn("p1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	reachable := Claim{ID: "gv1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckGovulncheckReachable, Subject: "CVE-X"}
	wantGap := "govulncheck finds a reachable vulnerable symbol (CVE-X) and no quoted control is measured on that path; answer vulnerable and name the control as an open question"
	categories := []Category{
		CategoryRequiresConfiguration, CategoryRequiresDependency, CategoryRequiresEnvironment,
		CategoryCompilerProtected, CategoryRuntimeProtected, CategoryPerimeterProtected,
		CategoryMitigatingControlProtected,
	}
	for _, category := range categories {
		t.Run(string(category), func(t *testing.T) {
			offPath := quote
			offPath.ControlOnPath = false
			got := decide(category, []Claim{offPath, presence, reachable}, adv, nil)
			if got.Accepted {
				t.Fatalf("an off-path control closed a reachable symbol: %+v", got)
			}
			if !strings.Contains(strings.Join(got.Reasons, " "), wantGap) {
				t.Fatalf("reasons = %v, want the control_on_path open question", got.Reasons)
			}
			onPath := quote
			onPath.ControlOnPath = true
			if got := decide(category, []Claim{onPath, presence, reachable}, adv, nil); !got.Accepted {
				t.Fatalf("a control measured on the reaching path was rejected: %+v", got)
			}
		})
	}
	// Without a verified reachable trace the categories keep their rule: the
	// quote annotation does not change admission.
	if got := decide(CategoryRequiresConfiguration, []Claim{quote, presence}, adv, nil); !got.Accepted {
		t.Fatalf("an off-path annotate did change the unmeasured rule: %+v", got)
	}
}
