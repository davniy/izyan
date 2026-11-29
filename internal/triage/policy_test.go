package triage

import (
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
	}
}

func claimOn(id string, role ClaimRole, status VerifyStatus, check CheckKind, scope Scope, subject string) Claim {
	c := policyClaim(id, role, status, check, scope)
	c.Subject = subject
	return c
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
	module := claimOn("c3", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	module.Want = "v1.0.0"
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
			name:     "no decisive claims",
			category: CategoryFalsePositive,
			claims:   []Claim{claimOn("c1", RoleSupporting, StatusVerified, CheckQuote, "", "main.go")},
			reason:   "no decisive claims",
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
			name:     "code not reachable import absent from all_go alone",
			category: CategoryCodeNotReachable,
			claims:   []Claim{claimOn("i5", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")},
			adv:      adv,
			accepted: true,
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
			claims:   []Claim{quote, occurrence},
			accepted: true,
		},
		{
			name:     "requires configuration transitive presence",
			category: CategoryRequiresConfiguration,
			claims:   []Claim{quote, transitiveImport, transitiveUse},
			adv:      adv,
			accepted: true,
		},
		{
			name:     "requires dependency needs code presence",
			category: CategoryRequiresDependency,
			claims:   []Claim{quote},
			reason:   "occurrence or symbol_present",
		},
		{
			name:     "requires environment symbol presence",
			category: CategoryRequiresEnvironment,
			claims:   []Claim{quote, symbol},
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

	importableAbsence := claimOn("c3", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent")
	if got := decide(CategoryCodeNotReachable, []Claim{importableAbsence, symbolAbsence}, adv, nil); !got.Accepted {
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

func TestDecideRequiresConfigurationTransitivePresence(t *testing.T) {
	adv := policyAdvisory()
	quote := claimOn("q1", RoleDecisive, StatusVerified, CheckQuote, "", "internal/server.go")
	dependency := "example.org/wrapper/spdy"
	transitive := claimOn("t1", RoleDecisive, StatusVerified, CheckTransitiveImport, Scope(moduleScopePrefix+"example.org/wrapper"), dependency)
	used := claimOn("t2", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, dependency)

	if got := decide(CategoryRequiresConfiguration, []Claim{quote, transitive, used}, adv, nil); !got.Accepted {
		t.Fatalf("a gate quote plus a transitive dependency used in first_party should be accepted: %+v", got)
	}

	got := decide(CategoryRequiresConfiguration, []Claim{quote, used}, adv, nil)
	if got.Accepted {
		t.Fatal("an unbound first-party occurrence must not satisfy presence")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "not named by the advisory") {
		t.Fatalf("missing binding reason: %v", got.Reasons)
	}
}

func TestDecideBoundFlagOverridesNames(t *testing.T) {
	adv := policyAdvisory()
	importAbsent := claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.org/lookalike/lib")
	importAbsent.Bound = true
	symbolAbsent := claimOn("c2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "UnrelatedHandler")
	symbolAbsent.Bound = true

	if got := decide(CategoryCodeNotReachable, []Claim{importAbsent, symbolAbsent}, adv, nil); !got.Accepted {
		t.Fatalf("a subject bound by measurement should satisfy binding: %+v", got)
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
}

func TestDecideImportBindingChildAndParent(t *testing.T) {
	adv := policyAdvisory()
	child := claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent/sub")
	symbolAbsent := claimOn("c2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "ServeAgent")
	if !isImportSubject(child, adv) {
		t.Fatal("a child package of an advisory package must bind")
	}
	if got := decide(CategoryCodeNotReachable, []Claim{child, symbolAbsent}, adv, nil); !got.Accepted {
		t.Fatalf("a child package absence should be accepted: %+v", got)
	}

	parentAdv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib/agent",
		Symbols:     []string{"ServeAgent"},
		ImportPaths: []string{"example.com/vulnlib/agent/client"},
	}}}
	parent := claimOn("p1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib")
	if !isImportSubject(parent, parentAdv) {
		t.Fatal("a parent package of an advisory import path must bind")
	}
	parentSymbolAbsent := claimOn("p2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "ServeAgent")
	if got := decide(CategoryCodeNotReachable, []Claim{parent, parentSymbolAbsent}, parentAdv, nil); !got.Accepted {
		t.Fatalf("a parent package absence should be accepted: %+v", got)
	}

	nearMiss := claimOn("n1", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnli")
	if isImportSubject(nearMiss, adv) {
		t.Fatal("a path that is not a slash-prefix of an advisory path must not bind")
	}
}

func TestDecideCodeNotReachableAllGoImportAbsenceAlone(t *testing.T) {
	adv := importPathAdvisory()
	allGo := claimOn("c1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")
	if got := decide(CategoryCodeNotReachable, []Claim{allGo}, adv, nil); !got.Accepted {
		t.Fatalf("an import absence over all_go must be decisive on its own: %+v", got)
	}

	firstParty := claimOn("c2", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "example.com/vulnlib/agent")
	got := decide(CategoryCodeNotReachable, []Claim{firstParty}, adv, nil)
	if got.Accepted {
		t.Fatal("a first_party import absence with no symbol absence must not be accepted")
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_reachable needs") {
		t.Fatalf("missing code_not_reachable reason: %v", got.Reasons)
	}

	internal := claimOn("c3", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/internal/agent")
	if got := decide(CategoryCodeNotReachable, []Claim{internal}, adv, nil); got.Accepted {
		t.Fatal("absence of a non-importable path over all_go must not be decisive")
	}

	packageAdv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
	}}}
	pkgAbsence := claimOn("c4", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib")
	if got := decide(CategoryCodeNotReachable, []Claim{pkgAbsence}, packageAdv, nil); !got.Accepted {
		t.Fatalf("a package path absence over all_go must be decisive when no import paths are listed: %+v", got)
	}

	unrelated := claimOn("c5", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.org/unrelated")
	if got := decide(CategoryCodeNotReachable, []Claim{unrelated}, packageAdv, nil); got.Accepted {
		t.Fatal("an absence of an unnamed package must not be decisive")
	}
}

func TestDecideRelativeChildPathAbsenceBinding(t *testing.T) {
	// moby shape: the advisory names the module, the model quotes a
	// sub-package path relative to it.
	moby := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "github.com/sigstore/timestamp-authority/v2",
		Symbols:   []string{"Verify"},
	}}}
	relativeChild := claimOn("m1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "timestamp-authority/v2/pkg/verification")
	if !isImportSubject(relativeChild, moby) {
		t.Fatal("a relative child path of an advisory package must bind an absence")
	}
	symbolAbsent := claimOn("m2", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "Verify")
	if got := decide(CategoryCodeNotReachable, []Claim{relativeChild, symbolAbsent}, moby, nil); !got.Accepted {
		t.Fatalf("a relative child absence plus a symbol absence should be accepted: %+v", got)
	}
	firstPartyChild := claimOn("m3", RoleDecisive, StatusVerified, CheckAbsence, ScopeFirstParty, "timestamp-authority/v2/pkg/verification")
	if got := decide(CategoryCodeNotReachable, []Claim{firstPartyChild}, moby, nil); got.Accepted {
		t.Fatal("a relative child absence over first_party alone is not decisive")
	}

	// docker shape: the subject is a suffix of an advisory import path.
	docker := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "github.com/docker/docker",
		ImportPaths: []string{"github.com/docker/docker/libnetwork/osl"},
		Symbols:     []string{"OSL"},
	}}}
	suffix := claimOn("d1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "libnetwork/osl")
	if !isImportSubject(suffix, docker) {
		t.Fatal("a subject that is a suffix of an advisory import path must bind an absence")
	}
	dockerSymbolAbsent := claimOn("d2", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "OSL")
	if got := decide(CategoryCodeNotReachable, []Claim{suffix, dockerSymbolAbsent}, docker, nil); !got.Accepted {
		t.Fatalf("a suffix-of-import-path absence plus a symbol absence should be accepted: %+v", got)
	}

	// A relative child that starts with a tail of the package path also
	// binds even when the advisory lists no import paths.
	packageOnly := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "github.com/docker/docker",
	}}}
	tailChild := claimOn("d3", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "docker/libnetwork/osl")
	if !isImportSubject(tailChild, packageOnly) {
		t.Fatal("a relative child starting with an advisory path tail must bind")
	}

	unrelated := claimOn("u1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "libnetwork/other")
	if isImportSubject(unrelated, docker) {
		t.Fatal("an unrelated relative path must not bind")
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
	c := claimOn(id, RoleDecisive, StatusVerified, CheckModuleVersion, "", module)
	c.Want = "v1.3.0"
	c.VersionStatus = status
	return c
}

func releaseSymbolClaim(id, subject string) Claim {
	return claimOn(id, RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, subject)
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

	t.Run("supporting symbol absence is not decisive", func(t *testing.T) {
		supporting := releaseSymbolClaim("s2", "Handler")
		supporting.Role = RoleSupporting
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			supporting,
		}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("a supporting claim carried a decisive requirement: %+v", got)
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

	t.Run("vendored release match is supporting only", func(t *testing.T) {
		release := claimOn("r1", RoleSupporting, StatusVerified, CheckReleaseCodeMatches, "", "example.com/vulnlib")
		got := decide(CategoryCodeNotPresent, []Claim{
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseSymbolClaim("s1", "ServeAgent"),
			releaseSymbolClaim("s2", "Handler"),
			release,
		}, adv, releaseNotAffectedGraph(true))
		if got.Accepted {
			t.Fatalf("a supporting release match carried the form: %+v", got)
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
			releaseVersionClaim("m2", "example.com/otherlib", VersionNotAffected),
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

	t.Run("an affected claim prevents the veto", func(t *testing.T) {
		got := decide(CategoryVulnerable, []Claim{
			positive,
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
			releaseVersionClaim("m2", "example.com/otherlib", VersionAffected),
		}, adv, releaseNotAffectedGraph(false))
		if !got.Accepted {
			t.Fatalf("a mixed release set vetoed vulnerable: %+v", got)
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

	t.Run("a replaced claim prevents the veto", func(t *testing.T) {
		replaced := releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected)
		replaced.ReplacedBy = "./local/vulnlib"
		got := decide(CategoryVulnerable, []Claim{positive, replaced}, adv, releaseNotAffectedGraph(false))
		if !got.Accepted {
			t.Fatalf("a replaced module vetoed vulnerable: %+v", got)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("outside-range reason fired on a replaced module: %v", got.Reasons)
		}
	})

	t.Run("a graph replacement prevents the veto despite a forged empty annotation", func(t *testing.T) {
		version := releaseVersionClaim("m1", "  example.com/vulnlib  ", VersionNotAffected)
		graph := releaseNotAffectedGraph(false)
		graph.Replacements = map[string]string{"example.com/vulnlib": "../fork"}
		got := decide(CategoryVulnerable, []Claim{positive, version}, adv, graph)
		if !got.Accepted {
			t.Fatalf("a graph replacement vetoed vulnerable: %+v", got)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("outside-range reason fired on a graph replacement: %v", got.Reasons)
		}
	})

	t.Run("a graph replacement blocks the veto for the whole set", func(t *testing.T) {
		replaced := releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected)
		outside := releaseVersionClaim("m2", "example.com/otherlib", VersionNotAffected)
		graph := releaseNotAffectedGraph(false)
		graph.Replacements = map[string]string{"example.com/vulnlib": "../fork"}
		got := decide(CategoryVulnerable, []Claim{positive, replaced, outside}, adv, graph)
		if !got.Accepted {
			t.Fatalf("a replaced module plus an outside module vetoed vulnerable: %+v", got)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("outside-range reason fired with a replaced module in the set: %v", got.Reasons)
		}
	})

	t.Run("nil graph never fires the veto", func(t *testing.T) {
		got := decide(CategoryVulnerable, []Claim{
			positive,
			releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected),
		}, adv, nil)
		if !got.Accepted {
			t.Fatalf("a nil graph vetoed vulnerable: %+v", got)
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

	t.Run("a supporting claim does not qualify", func(t *testing.T) {
		supporting := releaseVersionClaim("m1", "example.com/vulnlib", VersionNotAffected)
		supporting.Role = RoleSupporting
		got := decide(CategoryVulnerable, []Claim{positive, supporting}, adv, releaseNotAffectedGraph(false))
		if got.Accepted {
			t.Fatalf("vulnerable accepted without a decisive module claim: %+v", got)
		}
		if strings.Contains(strings.Join(got.Reasons, " "), reason) {
			t.Fatalf("a supporting claim fired the outside-range veto: %v", got.Reasons)
		}
	})
}
