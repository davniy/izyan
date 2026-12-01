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
	applyAbsentModulesClosure(context.Background(), env, adv, &answer)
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
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   stdlibPackage,
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.22.0"}},
			Symbols:   []string{"LookupCNAME"},
		}},
	}
	stdlibGraph := e12Graph()
	stdlibGraph.GoVersion = "1.26.7"
	stdlib := claimOn("stdlib", RoleDecisive, StatusVerified, CheckModuleVersion, "", stdlibPackage)
	stdlib.Want = "not_affected"
	stdlib.VersionStatus = VersionNotAffected
	symbol := claimOn("sym", RoleDecisive, StatusVerified, CheckSymbolAbsent, ScopeFirstParty, "LookupCNAME")
	incomplete := e12AbsentAnswer([]Claim{stdlib})
	applyAbsentModulesClosure(context.Background(), Env{Advisory: stdlibAdv, Graph: stdlibGraph}, stdlibAdv, &incomplete)
	if incomplete.Policy.Closed != "" {
		t.Fatalf("a stdlib version alone closed the case: %+v", incomplete.Policy)
	}
	stdlibAnswer := e12AbsentAnswer([]Claim{stdlib, symbol})
	applyAbsentModulesClosure(context.Background(), Env{Advisory: stdlibAdv, Graph: stdlibGraph}, stdlibAdv, &stdlibAnswer)
	if stdlibAnswer.Category != CategoryCodeNotPresent || !stdlibAnswer.Policy.Accepted {
		t.Fatalf("stdlib closure did not fire: %s %+v", stdlibAnswer.Category, stdlibAnswer.Policy)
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
	applyAbsentModulesClosure(context.Background(), env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Accepted || answer.Policy.Closed != "" {
		t.Fatalf("present entry did not keep the closure off: %s %+v", answer.Category, answer.Policy)
	}
	if len(answer.Policy.Reasons) != len(before.Reasons) {
		t.Fatalf("rejected answer policy changed: %+v", answer.Policy)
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
	applyAbsentModulesClosure(context.Background(), env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("reachable trace did not keep closure (a) off: %s %+v", answer.Category, answer.Policy)
	}
	// Closure (b) has no present entry to close, so it stays off too.
	applyFixedCodeClosure(context.Background(), env, adv, &answer)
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
	applyAbsentModulesClosure(context.Background(), env, adv, &answer)
	if answer.Policy.Closed != "" {
		t.Fatalf("closure (a) fired for a present module: %+v", answer.Policy)
	}
	applyFixedCodeClosure(context.Background(), env, adv, &answer)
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
	applyFixedCodeClosure(context.Background(), env, adv, &answer)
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
	applyAbsentModulesClosure(context.Background(), env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("refuted claim did not keep closure (a) off: %s %+v", answer.Category, answer.Policy)
	}

	fixedAdv := e12FixedAdvisory()
	fixedEnv := e12FixedEnv(fixedAdv)
	fixedAnswer := e12FixedAnswer(fixedAdv, refuted)
	applyFixedCodeClosure(context.Background(), fixedEnv, fixedAdv, &fixedAnswer)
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
	applyAbsentModulesClosure(context.Background(), env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("non-tool-limit UNVERIFIED claim did not keep the closure off: %s %+v", answer.Category, answer.Policy)
	}
}

// Review fixture: two advisory packages with one compared closes nothing.
func TestApplyFixedCodeClosurePartialComparison(t *testing.T) {
	adv := e12FixedAdvisory("example.com/vulnlib/a", "example.com/vulnlib/b")
	env := e12FixedEnv(adv)
	answer := e12FixedAnswer(adv)
	for i := range answer.Claims {
		if answer.Claims[i].Check == CheckFixedCodePresent {
			answer.Claims[i].fixedCodeComplete = false
		}
	}
	applyFixedCodeClosure(context.Background(), env, adv, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("partial comparison closed the case: %s %+v", answer.Category, answer.Policy)
	}
}

func TestFixCheckCoversAdvisoryPaths(t *testing.T) {
	adv := e12FixedAdvisory("example.com/vulnlib/a", "example.com/vulnlib/b")
	graph := e12Graph(Module{Path: "example.com/vulnlib", Version: "v1.1.0"})
	one := fixCheckResult{
		module: "example.com/vulnlib", status: fixCheckIdentical,
		symbols: []fixCheckSymbolResult{{symbol: "example.com/vulnlib/a", status: fixCheckIdentical}},
	}
	if fixCheckCoversAdvisoryPaths(adv, graph, "example.com/vulnlib", one) {
		t.Fatal("one of two advisory packages counted as complete")
	}
	both := one
	both.symbols = append(both.symbols,
		fixCheckSymbolResult{symbol: "example.com/vulnlib/b", status: fixCheckIdentical})
	if !fixCheckCoversAdvisoryPaths(adv, graph, "example.com/vulnlib", both) {
		t.Fatal("both identical advisory packages did not count as complete")
	}
	unknown := fixCheckResult{module: "example.com/vulnlib", status: fixCheckUnknown}
	if fixCheckCoversAdvisoryPaths(adv, graph, "example.com/vulnlib", unknown) {
		t.Fatal("an unknown comparison counted as complete")
	}
}

// Review fixture: a verified generated_code positive keeps closure (b) off.
func TestApplyFixedCodeClosureGeneratedPositive(t *testing.T) {
	adv := e12FixedAdvisory()
	env := e12FixedEnv(adv)
	generated := claimOn("gen", RoleDecisive, StatusVerified, CheckGeneratedCode, "", "example.com/generator")
	answer := e12FixedAnswer(adv, generated)
	applyFixedCodeClosure(context.Background(), env, adv, &answer)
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
	applyFixedCodeClosure(context.Background(), env, adv, &answer)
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
	applyFixedCodeClosure(context.Background(), env, &two, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Closed != "" {
		t.Fatalf("uncovered second entry closed the case: %s %+v", answer.Category, answer.Policy)
	}
}
