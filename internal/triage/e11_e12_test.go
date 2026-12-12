package triage

import (
	"context"
	"strings"
	"testing"
)

// e11Advisory is the CVE-2026-33997 shape: one Go entry with an importable
// package path and one affected module.
func e11Advisory() *Advisory {
	return &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2026-33997",
		Summary:       "vulnlib generator path",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:     []string{"vulnlib.ServeAgent"},
			ImportPaths: []string{"example.com/vulnlib/agent"},
		}},
	}
}

// e11VendoredGraph is a measured vendored snapshot whose all_go scope covers
// the whole build closure. No selected modules keeps every advisory entry
// present.
func e11VendoredGraph() *ModuleGraph {
	return &ModuleGraph{MainPath: "example.com/product", Source: "vendor", Vendored: true}
}

// runAbsentClosure runs closure (a) without an observation store: the
// authored verified claims already carry the facts.
func runAbsentClosure(env Env, adv *Advisory, answer *verifiedAnswer) {
	applyAbsentModulesClosure(context.Background(), env, adv, nil, answer)
}

// runFixedClosure runs closure (b) without an observation store.
func runFixedClosure(env Env, adv *Advisory, answer *verifiedAnswer) {
	applyFixedCodeClosure(context.Background(), env, adv, nil, answer)
}

func e11UnmeasuredGovulncheck(check CheckKind, reason string) Claim {
	return claimOn("g1", RoleDecisive, StatusUnverified, check, "", "CVE-2026-33997").
		withReason(reason)
}

// withReason is a small fluent helper for the test-authored verifier reason.
func (c Claim) withReason(reason string) Claim {
	c.Reason = reason
	return c
}

func e11AllGoAgentAbsence() Claim {
	return claimOn("a1", RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, "example.com/vulnlib/agent")
}

func TestGovulncheckUnmeasuredClassification(t *testing.T) {
	allowed := []string{
		govulncheckUnavailableReason,
		"govulncheck status=failed reason=no scan",
		"govulncheck status=timeout reason=govulncheck did not start: context deadline exceeded",
		"govulncheck status=failed reason=/cache/govulncheck/x: level=package",
		"govulncheck did not scan: ./build/..., ./cluster/...",
		govulncheckGeneratorReason,
		govulncheckPackageLevelReason,
		"govulncheck symbol-level findings for CVE-2026-33997 have no first-party entry point (vendor, test or fileless entries only)",
		"govulncheck symbol-level findings for CVE-2026-33997 exist only for vendor or test entry points",
		"module not loaded or not affected per govulncheck",
		"govulncheck findings for CVE-2026-33997 are inconclusive (level=package)",
	}
	for _, reason := range allowed {
		for _, check := range []CheckKind{CheckGovulncheckReachable, CheckGovulncheckUnreachable} {
			c := Claim{Check: check, Status: StatusUnverified, Role: RoleDecisive, Subject: "CVE-2026-33997", Reason: reason}
			if !govulncheckUnmeasured(c) {
				t.Errorf("%s %q is not classified as unmeasured", check, reason)
			}
		}
	}
	denied := []string{
		"subject is not an id of this advisory",
		"claim does not measure an advisory entry",
		"claim does not measure advisory entry 2",
		"observation does not replay",
		"no cited observation supports this check",
		`unknown govulncheck check "govulncheck_unreachable"`,
		"",
		"govulncheck status=ok db=https://vuln.go.dev tool=v1.9.0 go=go1.26.1 patterns=./... modules=3",
		"govulncheck status=ok",
		"govulncheck found no symbol-level finding for CVE-2026-33997 (level=none)",
		"something else entirely",
	}
	for _, reason := range denied {
		c := Claim{Check: CheckGovulncheckUnreachable, Status: StatusUnverified, Role: RoleDecisive, Subject: "CVE-2026-33997", Reason: reason}
		if govulncheckUnmeasured(c) {
			t.Errorf("denied reason %q classified as unmeasured", reason)
		}
	}
	// The status and check guards: only a decisive UNVERIFIED govulncheck
	// claim can be unmeasured.
	c := Claim{Check: CheckGovulncheckUnreachable, Status: StatusRefuted, Role: RoleDecisive, Subject: "CVE-1", Reason: govulncheckUnavailableReason}
	if govulncheckUnmeasured(c) {
		t.Fatal("a REFUTED govulncheck claim was classified as unmeasured")
	}
	c.Status = StatusVerified
	if govulncheckUnmeasured(c) {
		t.Fatal("a VERIFIED govulncheck claim was classified as unmeasured")
	}
	c.Status = StatusUnverified
	c.Role = RoleSupporting
	if govulncheckUnmeasured(c) {
		t.Fatal("a supporting govulncheck claim was classified as unmeasured")
	}
	c.Role = RoleDecisive
	c.Check = CheckAbsence
	if govulncheckUnmeasured(c) {
		t.Fatal("a non-govulncheck claim was classified as unmeasured")
	}
}

// E11.3(a): a decisive generator-limit unreachable claim beside a complete
// lexical form decides code_not_reachable; the claim is recorded, not failed.
func TestPolicyUnmeasuredGeneratorLimitAccepted(t *testing.T) {
	got := decideWithGoVersion(CategoryCodeNotReachable,
		[]Claim{e11AllGoAgentAbsence(), e11UnmeasuredGovulncheck(CheckGovulncheckUnreachable, govulncheckGeneratorReason)},
		e11Advisory(), e11VendoredGraph(), nil, "")
	if !got.Accepted {
		t.Fatalf("tool-limit claim rejected a complete lexical form: %+v", got)
	}
	if !basisContains(got.Basis, "lexical:import_absence_all_go") || basisContains(got.Basis, "govulncheck_unreachable") {
		t.Fatalf("basis = %v, want only the lexical form", got.Basis)
	}
	if len(got.Unmeasured) != 1 || !strings.HasPrefix(got.Unmeasured[0], "govulncheck_unreachable CVE-2026-33997") ||
		!strings.Contains(got.Unmeasured[0], govulncheckGeneratorReason) {
		t.Fatalf("unmeasured = %v, want the claim label, subject and reason", got.Unmeasured)
	}
	if got.DecisiveUnverified != 1 {
		t.Fatalf("decisive unverified = %d, want the claim still counted", got.DecisiveUnverified)
	}
}

// E11.3(b): a REFUTED govulncheck claim still rejects, even beside the same
// complete lexical form.
func TestPolicyUnmeasuredRefutedStillRejects(t *testing.T) {
	refuted := claimOn("g2", RoleDecisive, StatusRefuted, CheckGovulncheckReachable, "", "CVE-2026-33997").
		withReason("govulncheck finds a first-party vulnerable symbol for CVE-2026-33997: x")
	got := decideWithGoVersion(CategoryCodeNotReachable,
		[]Claim{e11AllGoAgentAbsence(), refuted}, e11Advisory(), e11VendoredGraph(), nil, "")
	if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "), "decisive claims refuted") {
		t.Fatalf("refuted claim did not reject: %+v", got)
	}
}

// E11.3(c): a tool-limit claim alone completes no form and stays rejected.
func TestPolicyUnmeasuredAloneRejects(t *testing.T) {
	got := decideWithGoVersion(CategoryCodeNotReachable,
		[]Claim{e11UnmeasuredGovulncheck(CheckGovulncheckUnreachable, govulncheckUnavailableReason)},
		e11Advisory(), e11VendoredGraph(), nil, "")
	if got.Accepted {
		t.Fatalf("a tool-limit claim completed a form: %+v", got)
	}
	if len(got.Unmeasured) != 1 {
		t.Fatalf("unmeasured = %v, want the tool-limit claim recorded", got.Unmeasured)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "code_not_reachable needs") {
		t.Fatalf("reasons = %v, want the missing-form rejection", got.Reasons)
	}
}

// E11.3(d): an unmeasured govulncheck_reachable beside a complete lexical
// positive still decides EXPLOITABLE.
func TestPolicyUnmeasuredPositiveAccepted(t *testing.T) {
	occurrence := claimOn("o1", RoleDecisive, StatusVerified, CheckOccurrence, ScopeFirstParty, "ServeAgent")
	version := claimOn("m1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	version.Want = "v1.0.0"
	version.VersionStatus = VersionAffected
	got := decideWithGoVersion(CategoryVulnerable,
		[]Claim{occurrence, version, e11UnmeasuredGovulncheck(CheckGovulncheckReachable, govulncheckUnavailableReason)},
		e11Advisory(), e11VendoredGraph(), nil, "")
	if !got.Accepted {
		t.Fatalf("tool-limit positive rejected a complete lexical form: %+v", got)
	}
	if !basisContains(got.Basis, "lexical:symbol_occurrence") || basisContains(got.Basis, "govulncheck_reachable") {
		t.Fatalf("basis = %v, want the lexical form only", got.Basis)
	}
	if len(got.Unmeasured) != 1 {
		t.Fatalf("unmeasured = %v, want the positive claim recorded", got.Unmeasured)
	}
}

// Review fixture: on an unvendored checkout the all_go absence covers the
// checkout alone, so it cannot waive a partial scan.
func TestPolicyUnmeasuredUnvendoredCheckoutRejects(t *testing.T) {
	graph := &ModuleGraph{MainPath: "example.com/product", Source: "gomod"}
	got := decideWithGoVersion(CategoryCodeNotReachable,
		[]Claim{e11AllGoAgentAbsence(), e11UnmeasuredGovulncheck(CheckGovulncheckUnreachable, "govulncheck did not scan: ./providers/...")},
		e11Advisory(), graph, nil, "")
	if got.Accepted {
		t.Fatalf("checkout-only import absence waived a partial scan: %+v", got)
	}
	if len(got.Unmeasured) != 1 || !strings.Contains(strings.Join(got.Reasons, " "), "do not waive the checkout-only import absence") {
		t.Fatalf("reasons = %v, unmeasured = %v; want the waiver refusal", got.Reasons, got.Unmeasured)
	}
}

// Review fixture: module-not-loaded is a tool limit and a complete lexical
// form accepts beside it.
func TestPolicyUnmeasuredModuleNotLoadedAccepted(t *testing.T) {
	got := decideWithGoVersion(CategoryCodeNotReachable,
		[]Claim{e11AllGoAgentAbsence(), e11UnmeasuredGovulncheck(CheckGovulncheckUnreachable, "module not loaded or not affected per govulncheck")},
		e11Advisory(), e11VendoredGraph(), nil, "")
	if !got.Accepted {
		t.Fatalf("module-not-loaded tool limit rejected a complete form: %+v", got)
	}
	if len(got.Unmeasured) != 1 || !strings.Contains(got.Unmeasured[0], "module not loaded") {
		t.Fatalf("unmeasured = %v, want the module-not-loaded claim", got.Unmeasured)
	}
}

// Review fixture: a decisive claim whose observation does not support it is
// invalid evidence, not a tool limit, and still rejects.
func TestPolicyUnmeasuredInvalidEvidenceRejects(t *testing.T) {
	got := decideWithGoVersion(CategoryCodeNotReachable,
		[]Claim{e11AllGoAgentAbsence(), e11UnmeasuredGovulncheck(CheckGovulncheckUnreachable, "no cited observation supports this check")},
		e11Advisory(), e11VendoredGraph(), nil, "")
	if got.Accepted || !strings.Contains(strings.Join(got.Reasons, " "), "decisive claims unverified: g1") {
		t.Fatalf("invalid evidence did not reject: %+v", got)
	}
	if len(got.Unmeasured) != 0 {
		t.Fatalf("unmeasured = %v, want invalid evidence excluded", got.Unmeasured)
	}
}

func e12AbsentAnswer(claims []Claim) verifiedAnswer {
	return verifiedAnswer{
		Category: CategoryUncertain,
		Summary:  "abstained",
		Claims:   claims,
		Policy:   PolicyResult{Reasons: []string{"category uncertain always yields UNKNOWN"}},
	}
}

func e12AbsentModulesAdvisory() *Advisory {
	return &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2026-39882",
		Summary:       "two advisory modules absent",
		Affected: []AffectedPackage{
			{
				Ecosystem:   "Go",
				Package:     "example.com/alpha/vuln",
				Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
				ImportPaths: []string{"example.com/alpha/vuln/agent"},
			},
			{
				Ecosystem: "Go",
				Package:   "example.com/beta/vuln",
				Intervals: []VersionInterval{{Introduced: "0", Fixed: "2.0.0"}},
			},
		},
	}
}

func e12Graph(modules ...Module) *ModuleGraph {
	return &ModuleGraph{
		MainPath: "example.com/product",
		Source:   "gomod",
		Modules:  append([]Module{{Path: "example.com/product", Version: "v0.0.0"}}, modules...),
	}
}

func e12AbsentModule(subject string) Claim {
	c := claimOn("m-"+subject, RoleDecisive, StatusVerified, CheckModuleVersion, "", subject)
	c.Want = "absent"
	return c
}

func e12AllGoAbsence(path string) Claim {
	return claimOn("a-"+path, RoleDecisive, StatusVerified, CheckAbsence, ScopeAllGo, path)
}

func TestApplyAbsentModulesClosure(t *testing.T) {
	adv := e12AbsentModulesAdvisory()
	env := Env{Advisory: adv, Graph: e12Graph()}
	answer := e12AbsentAnswer([]Claim{
		e12AbsentModule("example.com/alpha/vuln"),
		e12AllGoAbsence("example.com/alpha/vuln/agent"),
		e12AbsentModule("example.com/beta/vuln"),
		e12AllGoAbsence("example.com/beta/vuln"),
	})
	runAbsentClosure(env, adv, &answer)
	if answer.Category != CategoryCodeNotPresent || !answer.Policy.Accepted {
		t.Fatalf("closure did not fire: %s %+v", answer.Category, answer.Policy)
	}
	if answer.Category.Verdict() != VerdictNotAffected {
		t.Fatalf("verdict = %s, want NOT_AFFECTED", answer.Category.Verdict())
	}
	if answer.Policy.Closed != "absent_modules" || answer.Policy.ModelCategory != CategoryUncertain {
		t.Fatalf("policy = %+v, want closed=absent_modules and the model category", answer.Policy)
	}
	want := []string{"lexical:import_absence_all_go", "module_not_in_build"}
	if len(answer.Policy.Basis) != len(want) {
		t.Fatalf("basis = %v, want %v", answer.Policy.Basis, want)
	}
	for i := range want {
		if answer.Policy.Basis[i] != want[i] {
			t.Fatalf("basis = %v, want %v", answer.Policy.Basis, want)
		}
	}

	// A stdlib entry is covered by its complete toolchain proof: a release
	// outside every affected range plus first-party absence of its symbols.
	stdlibAdv := &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2026-0002",
		Affected: []AffectedPackage{
			{
				Ecosystem: "Go",
				Package:   stdlibPackage,
				Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.22.0"}},
				Symbols:   []string{"LookupCNAME"},
			},
			{
				Ecosystem:   "Go",
				Package:     "example.com/absent/vuln",
				Intervals:   []VersionInterval{{Introduced: "0", Fixed: "2.0.0"}},
				ImportPaths: []string{"example.com/absent/vuln/pkg"},
			},
		},
	}
	stdlibGraph := e12Graph()
	stdlibGraph.GoVersion = "1.26.7"
	stdlib := claimOn("stdlib", RoleDecisive, StatusVerified, CheckModuleVersion, "", stdlibPackage)
	stdlib.Want = "not_affected"
	stdlib.VersionStatus = VersionNotAffected
	symbol := claimOn("sym", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "LookupCNAME")
	incomplete := e12AbsentAnswer([]Claim{stdlib})
	runAbsentClosure(Env{Advisory: stdlibAdv, Graph: stdlibGraph}, stdlibAdv, &incomplete)
	if incomplete.Policy.Closed != "" {
		t.Fatalf("a stdlib version alone closed the case: %+v", incomplete.Policy)
	}
	if gap := closureGapFor(incomplete.Policy, "absent_modules"); !strings.Contains(gap, "symbol_absent LookupCNAME") {
		t.Fatalf("closure gap = %q, want the unmeasured stdlib symbol", gap)
	}
	moduleMissing := e12AbsentAnswer([]Claim{stdlib, symbol})
	runAbsentClosure(Env{Advisory: stdlibAdv, Graph: stdlibGraph}, stdlibAdv, &moduleMissing)
	if gap := closureGapFor(moduleMissing.Policy, "absent_modules"); !strings.Contains(gap, "absence example.com/absent/vuln/pkg") {
		t.Fatalf("closure gap = %q, want the unmeasured module path", gap)
	}
	stdlibAnswer := e12AbsentAnswer([]Claim{
		stdlib, symbol,
		e12AbsentModule("example.com/absent/vuln"),
		e12AllGoAbsence("example.com/absent/vuln/pkg"),
	})
	runAbsentClosure(Env{Advisory: stdlibAdv, Graph: stdlibGraph}, stdlibAdv, &stdlibAnswer)
	if stdlibAnswer.Category != CategoryCodeNotPresent || !stdlibAnswer.Policy.Accepted {
		t.Fatalf("stdlib closure did not fire: %s %+v", stdlibAnswer.Category, stdlibAnswer.Policy)
	}

	// A stdlib-only advisory is the release closure's case, not a module
	// absence: closure (a) names that in its gap and fires nothing.
	stdlibOnly := &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2026-0003",
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   stdlibPackage,
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.22.0"}},
			Symbols:   []string{"LookupCNAME"},
		}},
	}
	onlyAnswer := e12AbsentAnswer([]Claim{stdlib, symbol})
	runAbsentClosure(Env{Advisory: stdlibOnly, Graph: stdlibGraph}, stdlibOnly, &onlyAnswer)
	if onlyAnswer.Policy.Closed != "" {
		t.Fatalf("stdlib-only advisory closed through the absent-module closure: %+v", onlyAnswer.Policy)
	}
	if gap := closureGapFor(onlyAnswer.Policy, "absent_modules"); !strings.Contains(gap, "no non-stdlib advisory entry") {
		t.Fatalf("closure gap = %q, want the stdlib-only diagnostic", gap)
	}
}

// E12.3(b) and the review fixture: one present entry keeps the closure off.
func TestApplyAbsentModulesClosurePresentEntry(t *testing.T) {
	adv := e12AbsentModulesAdvisory()
	env := Env{Advisory: adv, Graph: e12Graph(Module{Path: "example.com/beta/vuln", Version: "v1.5.0"})}
	present := claimOn("m-beta", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/beta/vuln")
	present.Want = "v1.5.0"
	present.VersionStatus = VersionAffected
	answer := e12AbsentAnswer([]Claim{
		e12AbsentModule("example.com/alpha/vuln"),
		e12AllGoAbsence("example.com/alpha/vuln/agent"),
		present,
		e12AllGoAbsence("example.com/beta/vuln"),
	})
	before := answer.Policy
	runAbsentClosure(env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Accepted || answer.Policy.Closed != "" {
		t.Fatalf("present entry did not keep the closure off: %s %+v", answer.Category, answer.Policy)
	}
	if len(answer.Policy.Reasons) != len(before.Reasons) {
		t.Fatalf("rejected answer policy changed: %+v", answer.Policy)
	}
	if gap := closureGapFor(answer.Policy, "absent_modules"); !strings.Contains(gap, "module present") {
		t.Fatalf("closure gap = %q, want the present module named", gap)
	}
}

// E12.3(a) with a verified reachable trace: closure (a) never overrides it.
func TestApplyAbsentModulesClosureReachableTrace(t *testing.T) {
	adv := e12AbsentModulesAdvisory()
	env := Env{Advisory: adv, Graph: e12Graph()}
	reachable := Claim{
		ID: "g1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckGovulncheckReachable, Subject: "CVE-2026-39882",
	}
	answer := e12AbsentAnswer([]Claim{
		e12AbsentModule("example.com/alpha/vuln"),
		e12AllGoAbsence("example.com/alpha/vuln/agent"),
		e12AbsentModule("example.com/beta/vuln"),
		e12AllGoAbsence("example.com/beta/vuln"),
		reachable,
	})
	runAbsentClosure(env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("reachable trace did not keep closure (a) off: %s %+v", answer.Category, answer.Policy)
	}
	// Closure (b) has no present entry to close, so it stays off too.
	runFixedClosure(env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("closure (b) fired with no present entry: %s %+v", answer.Category, answer.Policy)
	}
}

func e12FixedAdvisory(importPaths ...string) *Advisory {
	return &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2022-41717",
		Summary:       "fixed vulnerable package",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:     []string{"vulnlib.Run"},
			ImportPaths: importPaths,
		}},
	}
}

func e12FixedAnswer(adv *Advisory, extra ...Claim) verifiedAnswer {
	version := claimOn("m1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/vulnlib")
	version.Want = "v1.1.0"
	version.VersionStatus = VersionAffected
	fixed := claimOn("f1", RoleDecisive, StatusVerified, CheckFixedCodePresent,
		Scope(moduleScopePrefix+"example.com/vulnlib"), "example.com/vulnlib")
	fixed.fixedCodeComplete = true
	fixed.fixedCodeCompared, fixed.fixedCodeExpected = 1, 1
	claims := []Claim{version, fixed}
	claims = append(claims, extra...)
	answer := e12AbsentAnswer(claims)
	return answer
}

func e12FixedEnv(adv *Advisory) Env {
	return Env{Advisory: adv, Graph: e12Graph(Module{Path: "example.com/vulnlib", Version: "v1.1.0"})}
}

// E12.3(c): uncertain with a verified govulncheck_reachable still closes on
// the complete fixed-code comparison, and the reachable finding is recorded
// as superseded.
func TestApplyFixedCodeClosureSupersedesReachable(t *testing.T) {
	adv := e12FixedAdvisory()
	env := e12FixedEnv(adv)
	reachable := Claim{ID: "g1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckGovulncheckReachable, Subject: "CVE-2022-41717"}
	answer := e12FixedAnswer(adv, reachable)
	runAbsentClosure(env, adv, &answer)
	if answer.Policy.Closed != "" {
		t.Fatalf("closure (a) fired for a present module: %+v", answer.Policy)
	}
	runFixedClosure(env, adv, &answer)
	if answer.Category != CategoryCodeNotPresent || !answer.Policy.Accepted {
		t.Fatalf("fixed-code closure did not fire: %s %+v", answer.Category, answer.Policy)
	}
	if answer.Policy.Closed != "fixed_code" || answer.Policy.ModelCategory != CategoryUncertain {
		t.Fatalf("policy = %+v, want closed=fixed_code and the model category", answer.Policy)
	}
	if len(answer.Policy.Basis) != 1 || answer.Policy.Basis[0] != "fixed_code_present+module_version" {
		t.Fatalf("basis = %v, want fixed_code_present+module_version", answer.Policy.Basis)
	}
	if len(answer.Policy.Superseded) != 1 || !strings.HasPrefix(answer.Policy.Superseded[0], "govulncheck_reachable CVE-2022-41717") {
		t.Fatalf("superseded = %v, want the reachable finding", answer.Policy.Superseded)
	}
	if len(answer.Policy.Closures) != 0 {
		t.Fatalf("closures = %+v, want none after a closure fired", answer.Policy.Closures)
	}
}

// E12.3(d): a verified fixed comparison without a verified module_version
// closes nothing.
func TestApplyFixedCodeClosureNeedsPresentVersion(t *testing.T) {
	adv := e12FixedAdvisory()
	env := e12FixedEnv(adv)
	answer := e12FixedAnswer(adv)
	for i := range answer.Claims {
		if answer.Claims[i].Check == CheckModuleVersion {
			answer.Claims[i].Status = StatusUnverified
			answer.Claims[i].Reason = "module example.com/vulnlib is v1.2.0; want v1.1.0"
		}
	}
	runFixedClosure(env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("unverified version did not keep the closure off: %s %+v", answer.Category, answer.Policy)
	}
}

// E12.3(e) and the same gate for closure (a): a REFUTED decisive claim closes
// nothing.
func TestClosuresRefutedDecisive(t *testing.T) {
	adv := e12AbsentModulesAdvisory()
	env := Env{Advisory: adv, Graph: e12Graph()}
	refuted := claimOn("bad", RoleDecisive, StatusRefuted, CheckAbsence, ScopeAllGo, "example.com/alpha/vuln/agent")
	answer := e12AbsentAnswer([]Claim{
		e12AbsentModule("example.com/alpha/vuln"),
		refuted,
		e12AbsentModule("example.com/beta/vuln"),
		e12AllGoAbsence("example.com/beta/vuln"),
	})
	runAbsentClosure(env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("refuted claim did not keep closure (a) off: %s %+v", answer.Category, answer.Policy)
	}

	fixedAdv := e12FixedAdvisory()
	fixedEnv := e12FixedEnv(fixedAdv)
	fixedAnswer := e12FixedAnswer(fixedAdv, refuted)
	runFixedClosure(fixedEnv, fixedAdv, &fixedAnswer)
	if fixedAnswer.Category != CategoryUncertain || fixedAnswer.Policy.Closed != "" {
		t.Fatalf("refuted claim did not keep closure (b) off: %s %+v", fixedAnswer.Category, fixedAnswer.Policy)
	}
}

// Review fixture: a non-tool-limit UNVERIFIED decisive claim closes nothing.
func TestClosuresNonToolLimitUnverified(t *testing.T) {
	adv := e12AbsentModulesAdvisory()
	env := Env{Advisory: adv, Graph: e12Graph()}
	failed := claimOn("bad", RoleDecisive, StatusUnverified, CheckAbsence, ScopeAllGo, "example.com/alpha/vuln/agent")
	failed.Reason = "scan incomplete: 2 files skipped"
	answer := e12AbsentAnswer([]Claim{
		e12AbsentModule("example.com/alpha/vuln"),
		e12AllGoAbsence("example.com/alpha/vuln/agent"),
		e12AbsentModule("example.com/beta/vuln"),
		e12AllGoAbsence("example.com/beta/vuln"),
		failed,
	})
	runAbsentClosure(env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("non-tool-limit UNVERIFIED claim did not keep the closure off: %s %+v", answer.Category, answer.Policy)
	}
}

// Review fixture: two advisory packages with one compared closes nothing.
func TestApplyFixedCodeClosurePartialComparison(t *testing.T) {
	adv := e12FixedAdvisory("example.com/vulnlib/a", "example.com/vulnlib/b", "example.com/vulnlib/c")
	env := e12FixedEnv(adv)
	answer := e12FixedAnswer(adv)
	for i := range answer.Claims {
		if answer.Claims[i].Check == CheckFixedCodePresent {
			answer.Claims[i].fixedCodeComplete = false
			answer.Claims[i].fixedCodeCompared, answer.Claims[i].fixedCodeExpected = 1, 3
		}
	}
	runFixedClosure(env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("partial comparison closed the case: %s %+v", answer.Category, answer.Policy)
	}
	if gap := closureGapFor(answer.Policy, "fixed_code"); !strings.Contains(gap, "advisory paths compared 1 of 3") {
		t.Fatalf("closure gap = %q, want the compared-path count", gap)
	}
}

// A verified reachable trace beside an incomplete fixed comparison names the
// combination as the closure gap.
func TestFixedCodeClosureGapReachableWithoutCompleteProof(t *testing.T) {
	adv := e12FixedAdvisory("example.com/vulnlib/a", "example.com/vulnlib/b")
	env := e12FixedEnv(adv)
	reachable := Claim{ID: "g1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckGovulncheckReachable, Subject: "CVE-2022-41717"}
	answer := e12FixedAnswer(adv, reachable)
	for i := range answer.Claims {
		if answer.Claims[i].Check == CheckFixedCodePresent {
			answer.Claims[i].fixedCodeComplete = false
			answer.Claims[i].fixedCodeCompared, answer.Claims[i].fixedCodeExpected = 1, 2
		}
	}
	runFixedClosure(env, adv, &answer)
	if gap := closureGapFor(answer.Policy, "fixed_code"); gap != "verified govulncheck_reachable without complete fixed-code proof" {
		t.Fatalf("closure gap = %q, want the reachable-without-proof diagnostic", gap)
	}
}

func TestFixCheckCoverage(t *testing.T) {
	adv := e12FixedAdvisory("example.com/vulnlib/a", "example.com/vulnlib/b")
	graph := e12Graph(Module{Path: "example.com/vulnlib", Version: "v1.1.0"})
	one := fixCheckResult{
		module: "example.com/vulnlib", status: fixCheckIdentical,
		symbols: []fixCheckSymbolResult{{symbol: "example.com/vulnlib/a", status: fixCheckIdentical}},
	}
	if compared, expected := fixCheckCoverage(adv, graph, "example.com/vulnlib", one); compared != 1 || expected != 2 {
		t.Fatalf("coverage = %d of %d, want 1 of 2", compared, expected)
	}
	both := one
	both.symbols = append(both.symbols,
		fixCheckSymbolResult{symbol: "example.com/vulnlib/b", status: fixCheckIdentical})
	if compared, expected := fixCheckCoverage(adv, graph, "example.com/vulnlib", both); compared != 2 || expected != 2 {
		t.Fatalf("coverage = %d of %d, want 2 of 2", compared, expected)
	}
	unknown := fixCheckResult{module: "example.com/vulnlib", status: fixCheckUnknown}
	if compared, expected := fixCheckCoverage(adv, graph, "example.com/vulnlib", unknown); compared != 0 || expected != 0 {
		t.Fatalf("unknown coverage = %d of %d, want 0 of 0", compared, expected)
	}
}

func closureGapFor(policy PolicyResult, name string) string {
	for _, note := range policy.Closures {
		if note.Name == name {
			return note.Gap
		}
	}
	return ""
}

// Review fixture: a verified generated_code positive keeps closure (b) off.
func TestApplyFixedCodeClosureGeneratedPositive(t *testing.T) {
	adv := e12FixedAdvisory()
	env := e12FixedEnv(adv)
	generated := claimOn("gen", RoleDecisive, StatusVerified, CheckGeneratedCode, "", "example.com/generator")
	answer := e12FixedAnswer(adv, generated)
	runFixedClosure(env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("generated_code positive did not keep the closure off: %s %+v", answer.Category, answer.Policy)
	}
}

// Review fixture: closure (b) needs every present entry; one present entry
// with no fixed comparison keeps it off even when the other entries are
// absent.
func TestApplyFixedCodeClosureNeedsEveryPresentEntry(t *testing.T) {
	adv := e12AbsentModulesAdvisory()
	env := Env{Advisory: adv, Graph: e12Graph(
		Module{Path: "example.com/alpha/vuln", Version: "v1.0.0"},
	)}
	version := claimOn("m1", RoleDecisive, StatusVerified, CheckModuleVersion, "", "example.com/alpha/vuln")
	version.Want = "v1.0.0"
	version.VersionStatus = VersionAffected
	answer := e12AbsentAnswer([]Claim{
		version,
		e12AbsentModule("example.com/beta/vuln"),
		e12AllGoAbsence("example.com/beta/vuln"),
	})
	runFixedClosure(env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("closure (b) fired without covering the present entry: %s %+v", answer.Category, answer.Policy)
	}
}

// E12(b) absent entries must be covered by closure (a)'s condition.
func TestApplyFixedCodeClosureAbsentEntryGap(t *testing.T) {
	adv := e12FixedAdvisory()
	env := Env{Advisory: adv, Graph: e12Graph(
		Module{Path: "example.com/vulnlib", Version: "v1.1.0"},
		Module{Path: "example.com/other", Version: "v0.1.0"},
	)}
	// A second present advisory entry without a fixed comparison keeps the
	// closure off; the absent side has no claim either.
	two := *adv
	two.Affected = append(append([]AffectedPackage(nil), adv.Affected...), AffectedPackage{
		Ecosystem:   "Go",
		Package:     "example.com/other/vuln",
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "0.2.0"}},
		ImportPaths: []string{"example.com/other/vuln/pkg"},
	})
	answer := e12FixedAnswer(&two)
	runFixedClosure(env, &two, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("uncovered second entry closed the case: %s %+v", answer.Category, answer.Policy)
	}
}

// 278647 shape: a vendored snapshot where the model never claimed the absent
// modules, so closure (a) measures the module and path facts itself, verifies
// them, and publishes the runtime claims with their runtime observations.
func TestAbsentModulesClosureSynthesizesFacts(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n\nrequire example.com/other v1.0.0\n")
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "vendor/modules.txt", "# example.com/other v1.0.0\n## explicit; go 1.22\n")
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	if !graph.Vendored {
		t.Fatal("the fixture snapshot is not vendored")
	}
	adv := e12AbsentModulesAdvisory()
	env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv, Graph: graph}
	unmeasured := []Claim{
		{ID: "g1", Role: RoleDecisive, Status: StatusUnverified, Check: CheckGovulncheckReachable,
			Subject: "CVE-2026-39882", Reason: "govulncheck did not scan: ./providers/..."},
		{ID: "g2", Role: RoleDecisive, Status: StatusUnverified, Check: CheckGovulncheckUnreachable,
			Subject: "CVE-2026-39882", Reason: "module not loaded or not affected per govulncheck"},
		{ID: "g3", Role: RoleDecisive, Status: StatusUnverified, Check: CheckGovulncheckUnreachable,
			Subject: "CVE-2026-39882", Reason: "govulncheck status=failed reason=no scan"},
	}
	answer := e12AbsentAnswer(unmeasured)
	answer.Category = CategoryCodeNotReachable
	answer.Policy.Unmeasured = []string{"govulncheck_reachable CVE-2026-39882: govulncheck did not scan: ./providers/..."}
	obs := map[string]Observation{}
	applyAbsentModulesClosure(context.Background(), env, adv, obs, &answer)
	if answer.Category != CategoryCodeNotPresent || answer.Policy.Closed != "absent_modules" {
		t.Fatalf("synthesized closure did not fire: %s %+v", answer.Category, answer.Policy)
	}
	if !answer.Policy.Accepted || answer.Category.Verdict() != VerdictNotAffected {
		t.Fatalf("closure policy = %+v, want an accepted NOT_AFFECTED decision", answer.Policy)
	}
	if len(answer.Policy.Unmeasured) != 1 {
		t.Fatalf("unmeasured = %v, want the model's tool-limit record preserved", answer.Policy.Unmeasured)
	}
	modules, absences, runtimeClaims := 0, 0, 0
	for _, c := range answer.Claims {
		if strings.HasPrefix(c.ID, "rt-c") {
			runtimeClaims++
		}
		if c.Status == StatusVerified && c.Check == CheckModuleVersion &&
			strings.EqualFold(strings.TrimSpace(c.Want), "absent") {
			modules++
		}
		if c.Status == StatusVerified && c.Check == CheckAbsence && c.Scope == ScopeAllGo {
			absences++
		}
	}
	if modules < 2 || absences < 2 || runtimeClaims < 4 {
		t.Fatalf("synthesized claims: modules=%d absences=%d runtime=%d; want both modules, both paths and their ids", modules, absences, runtimeClaims)
	}
	if len(answer.RuntimeObservations) == 0 {
		t.Fatal("runtime observations are not published with the synthesized claims")
	}
	for _, c := range answer.Claims {
		if strings.HasPrefix(c.ID, "rt-c") && len(c.Observations) == 0 {
			t.Fatalf("synthesized claim %s carries no observation", c.ID)
		}
	}
}

// E11.4: on an unvendored checkout the closure's all_go absence covers the
// checkout alone, so it cannot waive an unmeasured govulncheck claim. The
// same module and path absences stand on their own without that claim.
func TestAbsentModulesClosureUnvendoredUnmeasuredGap(t *testing.T) {
	adv := e11Advisory()
	graph := &ModuleGraph{MainPath: "example.com/product", Source: "gomod"}
	answer := e12AbsentAnswer([]Claim{
		e12AbsentModule("example.com/vulnlib"),
		e11AllGoAgentAbsence(),
		e11UnmeasuredGovulncheck(CheckGovulncheckUnreachable, "govulncheck did not scan: ./providers/..."),
	})
	answer.Category = CategoryCodeNotReachable
	runAbsentClosure(Env{Advisory: adv, Graph: graph}, adv, &answer)
	// An unaccepted, unclosed answer publishes UNKNOWN in the decision.
	if answer.Policy.Accepted || answer.Policy.Closed != "" {
		t.Fatalf("unvendored checkout published a decision over the unmeasured scan: %s %+v", answer.Category, answer.Policy)
	}
	want := "unvendored checkout: the checkout-only absence cannot waive the unmeasured govulncheck claim " +
		"govulncheck_unreachable CVE-2026-33997: govulncheck did not scan: ./providers/..."
	if gap := closureGapFor(answer.Policy, "absent_modules"); gap != want {
		t.Fatalf("closure gap = %q, want %q", gap, want)
	}

	clean := e12AbsentAnswer([]Claim{
		e12AbsentModule("example.com/vulnlib"),
		e11AllGoAgentAbsence(),
	})
	clean.Category = CategoryCodeNotReachable
	runAbsentClosure(Env{Advisory: adv, Graph: graph}, adv, &clean)
	if clean.Category != CategoryCodeNotPresent || clean.Policy.Closed != "absent_modules" ||
		!clean.Policy.Accepted || clean.Category.Verdict() != VerdictNotAffected {
		t.Fatalf("module and path absences did not close without an unmeasured claim: %s %+v", clean.Category, clean.Policy)
	}
}

const k8sNetModule = "golang.org/x/net"

// k8sFixRepo is the VEX kubernetes 6d4b94f shape: a vendored snapshot with
// the installed x/net pseudo-version inside the advisory's affected range and
// a byte-identical fixed release materialized beside it.
func k8sFixRepo(t *testing.T) (string, *ModuleSources) {
	t.Helper()
	const installed = "v0.3.1-0.20221206200815-1e63c2f08a10"
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module k8s.io/kubernetes\n\ngo 1.19\n")
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "vendor/modules.txt",
		"# "+k8sNetModule+" "+installed+"\n## explicit; go 1.17\n"+k8sNetModule+"/http2\n")
	writeLeanTriageFile(t, repo, "vendor/"+k8sNetModule+"/http2/http2.go", "package http2\n\nfunc ServeConn() {}\n")
	installedDir := t.TempDir()
	fixedDir := t.TempDir()
	for _, dir := range []string{installedDir, fixedDir} {
		writeLeanTriageFile(t, dir, "http2/http2.go", "package http2\n\nfunc ServeConn() {}\n")
	}
	sources := &ModuleSources{
		Dirs:          map[string]string{k8sNetModule: installedDir},
		Versions:      map[string]string{k8sNetModule: installed},
		FixedDirs:     map[string]string{k8sNetModule: fixedDir},
		FixedVersions: map[string]string{k8sNetModule: "v0.4.0"},
	}
	return repo, sources
}

// k8sFixAdvisory is the merged GO-2022-1144 / GHSA-xrjj-mj9h-534m shape: the
// stdlib entry plus the x/net module entry plus the GHSA package entry.
func k8sFixAdvisory() *Advisory {
	return &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2022-41717",
		Summary:       "excessive memory growth in net/http and x/net/http2",
		Affected: []AffectedPackage{
			{
				Ecosystem:   "Go",
				Package:     stdlibPackage,
				Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.18.9"}, {Introduced: "1.19.0-0", Fixed: "1.19.4"}},
				ImportPaths: []string{"net/http"},
				Symbols:     []string{"ListenAndServe", "Server.Serve"},
			},
			{
				Ecosystem:   "Go",
				Package:     k8sNetModule,
				Intervals:   []VersionInterval{{Introduced: "0", Fixed: "0.4.0"}},
				ImportPaths: []string{k8sNetModule + "/http2"},
				Symbols:     []string{"Server.ServeConn"},
			},
			{
				Ecosystem: "Go",
				Package:   k8sNetModule + "/http2",
				Intervals: []VersionInterval{{Introduced: "0", Fixed: "0.4.0"}},
			},
		},
	}
}

func k8sFixClaims() []Claim {
	version := Claim{
		ID: "m1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckModuleVersion, Subject: k8sNetModule,
		Want: "v0.3.1-0.20221206200815-1e63c2f08a10", VersionStatus: VersionAffected,
		Entry: noAdvisoryEntry, entryOwners: []int{1, 2},
	}
	fixed := Claim{
		ID: "f1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckFixedCodePresent, Subject: k8sNetModule,
		Scope: Scope(moduleScopePrefix + k8sNetModule),
		Entry: noAdvisoryEntry, entryOwners: []int{1, 2}, coverageModule: k8sNetModule,
		fixedCodeComplete: true, fixedCodeCompared: 1, fixedCodeExpected: 1,
	}
	reachable1 := Claim{ID: "g1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckGovulncheckReachable, Subject: "GO-2022-1144"}
	reachable2 := Claim{ID: "g2", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckGovulncheckReachable, Subject: "GHSA-xrjj-mj9h-534m"}
	return []Claim{version, fixed, reachable1, reachable2}
}

func k8sFixEnv(t *testing.T, goVersion string) Env {
	t.Helper()
	repo, sources := k8sFixRepo(t)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	return Env{Repo: repo, Sources: sources, Advisory: k8sFixAdvisory(), Graph: graph, GoVersion: goVersion}
}

// The measured k8s shape: with only the go directive (go 1.19) the stdlib
// entry cannot be proven outside the affected ranges, so the fixed-code
// closure legitimately stays off and names that gap.
func TestFixedCodeClosureK8sStdlibBlocks(t *testing.T) {
	env := k8sFixEnv(t, "")
	adv := env.Advisory
	answer := e12AbsentAnswer(k8sFixClaims())
	obs := map[string]Observation{}
	applyAbsentModulesClosure(context.Background(), env, adv, obs, &answer)
	applyFixedCodeClosure(context.Background(), env, adv, obs, &answer)
	if answer.Policy.Closed != "" || answer.Category != CategoryUncertain {
		t.Fatalf("a go 1.19 snapshot closed through fixed code: %s %+v", answer.Category, answer.Policy)
	}
	gap := closureGapFor(answer.Policy, "fixed_code")
	if !strings.Contains(gap, "entry 0 (stdlib)") || !strings.Contains(gap, "not proven outside the advisory's affected ranges") {
		t.Fatalf("closure gap = %q, want the stdlib toolchain blocker", gap)
	}
}

// The same vendored snapshot with a measured fixed toolchain: the stdlib
// proof is synthesized, the model's fixed/version facts carry x/net, and the
// closure publishes NOT_AFFECTED while superseding both reachable findings.
func TestFixedCodeClosureK8sMeasuredToolchain(t *testing.T) {
	env := k8sFixEnv(t, "1.19.4")
	adv := env.Advisory
	answer := e12AbsentAnswer(k8sFixClaims())
	obs := map[string]Observation{}
	applyAbsentModulesClosure(context.Background(), env, adv, obs, &answer)
	applyFixedCodeClosure(context.Background(), env, adv, obs, &answer)
	if answer.Category != CategoryCodeNotPresent || answer.Policy.Closed != "fixed_code" {
		t.Fatalf("fixed-code closure did not fire on the real shape: %s %+v", answer.Category, answer.Policy)
	}
	if len(answer.Policy.Basis) != 1 || answer.Policy.Basis[0] != "fixed_code_present+module_version" {
		t.Fatalf("basis = %v", answer.Policy.Basis)
	}
	if len(answer.Policy.Superseded) != 2 {
		t.Fatalf("superseded = %v, want both reachable findings", answer.Policy.Superseded)
	}
	if len(answer.Policy.Closures) != 0 {
		t.Fatalf("closures = %+v, want none after the closure fired", answer.Policy.Closures)
	}
	stdlibClaims := 0
	for _, c := range answer.Claims {
		if strings.HasPrefix(c.ID, "rt-c") && c.Status == StatusVerified {
			if c.Check == CheckModuleVersion && normalizeSubject(c.Subject) == stdlibPackage {
				stdlibClaims++
			}
			if c.Check == CheckSymbolAbsent && c.Scope == ScopeFirstParty {
				stdlibClaims++
			}
		}
	}
	if stdlibClaims < 3 {
		t.Fatalf("runtime stdlib claims = %d, want the version and both symbol absences", stdlibClaims)
	}
	if len(answer.RuntimeObservations) == 0 {
		t.Fatal("synthesized stdlib observations are not published")
	}
}

// Without any model fixed/version claim the closure measures both facts,
// including the per-path completeness annotation the real fixcheck provides.
func TestFixedCodeClosureK8sSynthesizesFixcheck(t *testing.T) {
	env := k8sFixEnv(t, "1.19.4")
	adv := env.Advisory
	claims := k8sFixClaims()
	// Keep only the two reachable findings: the x/net version and fixed-code
	// facts are synthesized by the runtime.
	answer := e12AbsentAnswer([]Claim{claims[2], claims[3]})
	obs := map[string]Observation{}
	applyFixedCodeClosure(context.Background(), env, adv, obs, &answer)
	if answer.Category != CategoryCodeNotPresent || answer.Policy.Closed != "fixed_code" {
		t.Fatalf("synthesized fixcheck did not close: %s %+v", answer.Category, answer.Policy)
	}
	fixedSeen, versionSeen := false, false
	for _, c := range answer.Claims {
		if !strings.HasPrefix(c.ID, "rt-c") || c.Status != StatusVerified {
			continue
		}
		if c.Check == CheckModuleVersion && strings.TrimSpace(c.Subject) == k8sNetModule {
			versionSeen = true
		}
		if c.Check == CheckFixedCodePresent {
			fixedSeen = true
			if !c.fixedCodeComplete || c.fixedCodeCompared != 1 || c.fixedCodeExpected != 1 {
				t.Fatalf("synthesized fixcheck coverage = %d of %d complete=%t, want 1 of 1",
					c.fixedCodeCompared, c.fixedCodeExpected, c.fixedCodeComplete)
			}
		}
	}
	if !fixedSeen || !versionSeen {
		t.Fatalf("synthesized claims: fixed=%t version=%t; want both measured", fixedSeen, versionSeen)
	}
}

func TestFixedCodeClosureRequiresMeasuredStdlibPackage(t *testing.T) {
	env := k8sFixEnv(t, "1.19.4")
	writeLeanTriageFile(t, env.Repo, "main.go", "package main\n\nfunc ListenAndServe() {}\nfunc main() {}\n")
	for _, tc := range []struct {
		name, release, source, pkg string
		accepted                   bool
	}{
		{"measured package", "1.19.4", goVersionSourceBuild, "net/http", true},
		{"other package", "1.19.4", goVersionSourceBuild, "net/url", false},
		{"declared version", "1.19.4", goVersionSourceMetadata, "net/http", false},
		{"affected release", "1.19.3", goVersionSourceBuild, "net/http", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env.GoVersion, env.GoVersionSource, env.buildStdlibPaths = tc.release, tc.source, []string{tc.pkg}
			answer := e12AbsentAnswer(k8sFixClaims())
			applyFixedCodeClosure(context.Background(), env, env.Advisory, map[string]Observation{}, &answer)
			if answer.Policy.Accepted != tc.accepted {
				t.Fatalf("closure = %+v, want accepted=%t", answer.Policy, tc.accepted)
			}
		})
	}
}
