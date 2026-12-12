package triage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// e14Advisory is one present dependency entry with an importable package, a
// listed symbol and a fixed release the fixture module does not carry.
func e14Advisory() *Advisory {
	return &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2026-44100",
		Summary:       "completion pass shape",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:     []string{"ServeAgent"},
			ImportPaths: []string{"example.com/vulnlib/agent"},
		}},
	}
}

// e14VendoredRepo is a vendored snapshot that contains the advisory module's
// declaring source but never imports its package.
func e14VendoredRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n\nrequire example.com/vulnlib v1.1.0\n")
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "vendor/modules.txt", "# example.com/vulnlib v1.1.0\n## explicit; go 1.22\n")
	writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/agent/agent.go", "package agent\n\nfunc ServeAgent() {}\n")
	return repo
}

func e14VendoredEnv(t *testing.T) (Env, *Advisory) {
	t.Helper()
	return e14VendoredEnvFor(t, e14VendoredRepo(t))
}

func e14VendoredEnvFor(t *testing.T, repo string) (Env, *Advisory) {
	t.Helper()
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	if !graph.Vendored {
		t.Fatal("the fixture snapshot is not vendored")
	}
	adv := e14Advisory()
	return Env{
		Repo:     repo,
		Advisory: adv,
		Graph:    graph,
		Sources:  &ModuleSources{Vendored: map[string]bool{"example.com/vulnlib": true}},
	}, adv
}

// e14Answer builds the answer the policy would have rejected, so the pass
// starts from the state Run publishes.
func e14Answer(category Category, env Env, adv *Advisory, claims []Claim) verifiedAnswer {
	return verifiedAnswer{
		Category: category,
		Summary:  "the model proposed a category without the measured half",
		Claims:   claims,
		Policy: decideWithGoVersionSource(category, claims, adv, env.Graph,
			env.Shipped, env.GoVersion, env.GoVersionSource),
	}
}

func e14SynthesizedFor(policy PolicyResult, check CheckKind, subject string) (SynthesizedClaim, bool) {
	for _, c := range policy.Synthesized {
		if c.Check == check && c.Subject == subject {
			return c, true
		}
	}
	return SynthesizedClaim{}, false
}

func e14SynthesizedByID(policy PolicyResult, id string) (SynthesizedClaim, bool) {
	for _, c := range policy.Synthesized {
		if c.ID == id {
			return c, true
		}
	}
	return SynthesizedClaim{}, false
}

// E14.4 (a'): a code_not_reachable answer whose only symbol claims failed
// citation is completed by the two measured lexical halves.
func TestCompletionPassCompletesCodeNotReachable(t *testing.T) {
	env, adv := e14VendoredEnv(t)
	answer := e14Answer(CategoryCodeNotReachable, env, adv, []Claim{
		{ID: "m1", Role: RoleSupporting, Check: CheckSymbolAbsent, Subject: "ServeAgent",
			Scope: ScopeFirstParty, Status: StatusUnverified, Reason: "observation does not replay",
			Observations: []string{"missing"}},
		{ID: "m2", Role: RoleSupporting, Check: CheckSymbolNotLive, Subject: "ServeAgent",
			Scope: ScopeAllGo, Status: StatusUnverified, Reason: "observation does not replay",
			Observations: []string{"missing"}},
	})
	if answer.Policy.Accepted {
		t.Fatalf("the fixture answer was accepted before the pass: %+v", answer.Policy)
	}
	obs := map[string]Observation{}
	applyCompletionPass(context.Background(), env, adv, obs, &answer)
	if !answer.Policy.Accepted {
		t.Fatalf("the completion pass did not accept: %+v", answer.Policy)
	}
	if answer.Category != CategoryCodeNotReachable || answer.Policy.Closed != "completed" {
		t.Fatalf("category/closed = %s/%q, want code_not_reachable/completed", answer.Category, answer.Policy.Closed)
	}
	if answer.Category.Verdict() != VerdictNotAffected {
		t.Fatalf("verdict = %s, want NOT_AFFECTED", answer.Category.Verdict())
	}
	if answer.Policy.ModelCategory != CategoryCodeNotReachable {
		t.Fatalf("model category = %q, want the unchanged proposal", answer.Policy.ModelCategory)
	}
	if !strings.HasPrefix(answer.Summary, "[runtime] completed by measurement") {
		t.Fatalf("summary = %q, want the completion prefix", answer.Summary)
	}
	if !basisContains(answer.Policy.Basis, "lexical:symbol_not_live+symbol_absence") {
		t.Fatalf("basis = %v, want the lexical symbol form", answer.Policy.Basis)
	}
	for _, want := range []struct {
		check   CheckKind
		subject string
		used    bool
	}{
		{CheckSymbolAbsent, "ServeAgent", true},
		{CheckSymbolNotLive, "ServeAgent", true},
	} {
		got, ok := e14SynthesizedFor(answer.Policy, want.check, want.subject)
		if !ok || got.Status != StatusVerified {
			t.Fatalf("synthesized %s = %+v (found=%t), want VERIFIED", want.check, got, ok)
		}
		if got.Used != want.used {
			t.Fatalf("synthesized %s used = %t, want %t", want.check, got.Used, want.used)
		}
	}
	module, ok := e14SynthesizedFor(answer.Policy, CheckModuleVersion, "example.com/vulnlib")
	if !ok || module.Status != StatusVerified {
		t.Fatalf("module_version record = %+v (found=%t), want the measured version", module, ok)
	}
	// The accepted symbol form does not need the version fact; it is
	// measured and listed, not part of the basis.
	if module.Used {
		t.Fatalf("module_version used = true, want the unused measured fact")
	}
	// The fixed-code comparison cannot be measured for this snapshot; it is
	// an attempt with a reason, not a silent omission.
	if fixed, ok := e14SynthesizedFor(answer.Policy, CheckFixedCodePresent, "example.com/vulnlib"); !ok ||
		fixed.Status == StatusVerified || strings.TrimSpace(fixed.Reason) == "" {
		t.Fatalf("fixed_code_present record = %+v (found=%t), want a recorded failed attempt", fixed, ok)
	}
	runtimeClaims := 0
	for _, c := range answer.Claims {
		if strings.HasPrefix(c.ID, "rt-c") {
			runtimeClaims++
		}
	}
	if runtimeClaims < 3 {
		t.Fatalf("runtime claims = %d, want the verified synthesized facts", runtimeClaims)
	}
	if len(answer.RuntimeObservations) == 0 {
		t.Fatal("runtime observations were not published with the synthesized claims")
	}
}

// E14.4 (a): the measured shape. A code_not_reachable answer whose decisive
// symbol_not_live is VERIFIED and whose decisive symbol_absent is UNVERIFIED
// for a missing citation is completed by the pass: the synthesized
// symbol_absent stands in for the model's claim, which is recorded as
// replaced.
func TestCompletionPassReplacesUnverifiedDecisiveClaim(t *testing.T) {
	env, adv := e14VendoredEnv(t)
	answer := e14Answer(CategoryCodeNotReachable, env, adv, []Claim{
		{ID: "c1", Role: RoleDecisive, Status: StatusVerified,
			Check: CheckSymbolNotLive, Subject: "ServeAgent", Scope: ScopeAllGo},
		{ID: "c2", Role: RoleDecisive, Status: StatusUnverified,
			Check: CheckSymbolAbsent, Subject: "ServeAgent", Scope: ScopeFirstParty,
			Reason: "no cited observation supports this check"},
	})
	if answer.Policy.Accepted {
		t.Fatalf("the fixture answer was accepted before the pass: %+v", answer.Policy)
	}
	applyCompletionPass(context.Background(), env, adv, map[string]Observation{}, &answer)
	if !answer.Policy.Accepted || answer.Policy.Closed != "completed" {
		t.Fatalf("the completion pass did not accept: %s %+v", answer.Category, answer.Policy)
	}
	if answer.Category.Verdict() != VerdictNotAffected {
		t.Fatalf("verdict = %s, want NOT_AFFECTED", answer.Category.Verdict())
	}
	if !basisContains(answer.Policy.Basis, "lexical:symbol_not_live+symbol_absence") {
		t.Fatalf("basis = %v, want the lexical symbol form", answer.Policy.Basis)
	}
	absent, ok := e14SynthesizedFor(answer.Policy, CheckSymbolAbsent, "ServeAgent")
	if !ok || absent.Status != StatusVerified || !absent.Used || !strings.HasPrefix(absent.ID, "rt-") {
		t.Fatalf("synthesized symbol_absent = %+v (found=%t), want a used runtime fact", absent, ok)
	}
	replaced, ok := e14SynthesizedByID(answer.Policy, "c2")
	if !ok || replaced.Status != StatusUnverified || replaced.Used {
		t.Fatalf("replacement record = %+v (found=%t), want the dropped unverified claim", replaced, ok)
	}
	if replaced.Check != CheckSymbolAbsent || replaced.Subject != "ServeAgent" || replaced.Scope != ScopeFirstParty {
		t.Fatalf("replacement record = %+v, want the model claim's check, subject and scope", replaced)
	}
	if replaced.Reason != "replaced by "+absent.ID {
		t.Fatalf("replacement reason = %q, want the stand-in %s", replaced.Reason, absent.ID)
	}
	for _, c := range answer.Claims {
		if c.ID == "c2" {
			t.Fatalf("the replaced model claim stayed in the evidence: %+v", c)
		}
	}
}

// E14.4 (b): the synthesized stand-in is REFUTED (the symbol is declared in
// first-party code), so the answer stays rejected and both the refuted
// synthesis and the replaced model claim stay in the record.
func TestCompletionPassRefutedReplacementStillRejects(t *testing.T) {
	repo := e14VendoredRepo(t)
	writeLeanTriageFile(t, repo, "runner.go", "package main\n\nfunc ServeAgent() {}\n")
	env, adv := e14VendoredEnvFor(t, repo)
	answer := e14Answer(CategoryCodeNotReachable, env, adv, []Claim{
		{ID: "c1", Role: RoleDecisive, Status: StatusVerified,
			Check: CheckSymbolNotLive, Subject: "ServeAgent", Scope: ScopeAllGo},
		{ID: "c2", Role: RoleDecisive, Status: StatusUnverified,
			Check: CheckSymbolAbsent, Subject: "ServeAgent", Scope: ScopeFirstParty,
			Reason: "no cited observation supports this check"},
	})
	applyCompletionPass(context.Background(), env, adv, map[string]Observation{}, &answer)
	if answer.Policy.Accepted || answer.Policy.Closed != "" {
		t.Fatalf("a refuted stand-in was accepted: %+v", answer.Policy)
	}
	var refuted SynthesizedClaim
	found := false
	for _, c := range answer.Policy.Synthesized {
		if c.Check == CheckSymbolAbsent && c.Subject == "ServeAgent" && c.Status == StatusRefuted {
			refuted, found = c, true
		}
	}
	if !found || strings.TrimSpace(refuted.Reason) == "" {
		t.Fatalf("synthesized = %+v, want the refuted symbol_absent with its reason", answer.Policy.Synthesized)
	}
	replaced, ok := e14SynthesizedByID(answer.Policy, "c2")
	if !ok || replaced.Status != StatusUnverified || replaced.Reason != "replaced by "+refuted.ID {
		t.Fatalf("replacement record = %+v (found=%t), want the model claim replaced by %s", replaced, ok, refuted.ID)
	}
}

// E14.4: a decisive UNVERIFIED claim of a check the pass does not synthesize
// (a quote) still vetoes before any measurement.
func TestCompletionPassNonSynthesizableClaimVetoes(t *testing.T) {
	env, adv := e14VendoredEnv(t)
	answer := e14Answer(CategoryCodeNotReachable, env, adv, []Claim{
		{ID: "c1", Role: RoleDecisive, Status: StatusVerified,
			Check: CheckSymbolNotLive, Subject: "ServeAgent", Scope: ScopeAllGo},
		{ID: "q1", Role: RoleDecisive, Status: StatusUnverified,
			Check: CheckQuote, Subject: "main.go", Reason: "no cited observation supports this check"},
	})
	applyCompletionPass(context.Background(), env, adv, map[string]Observation{}, &answer)
	if answer.Policy.Accepted || answer.Policy.Closed != "" {
		t.Fatalf("a non-synthesizable unverified claim was overridden: %+v", answer.Policy)
	}
	if len(answer.Policy.Synthesized) != 0 {
		t.Fatalf("synthesized = %+v, want nothing measured past the veto", answer.Policy.Synthesized)
	}
	if gap := closureGapFor(answer.Policy, "completion"); !strings.Contains(gap, "non-tool-limit unverified decisive claim q1") {
		t.Fatalf("closure gap = %q, want the unverified claim named", gap)
	}
}

// E14.4 (b): a vulnerable answer with a verified govulncheck reachable trace
// and no module_version is completed when the synthesized version verifies
// affected and the lexical half stands.
func TestCompletionPassCompletesVulnerable(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	adv := e14Advisory()
	env := Env{Repo: repo, Advisory: adv, Graph: graph}
	occurrence := Claim{ID: "o1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckOccurrence, Subject: "ServeAgent", Scope: ScopeFirstParty, Entry: 0}
	reachable := Claim{ID: "g1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckGovulncheckReachable, Subject: "CVE-2026-44100", Entry: 0}
	answer := e14Answer(CategoryVulnerable, env, adv, []Claim{occurrence, reachable})
	if answer.Policy.Accepted {
		t.Fatalf("the fixture answer was accepted before the pass: %+v", answer.Policy)
	}
	obs := map[string]Observation{}
	applyCompletionPass(context.Background(), env, adv, obs, &answer)
	if !answer.Policy.Accepted || answer.Policy.Closed != "completed" {
		t.Fatalf("the vulnerable answer was not completed: %s %+v", answer.Category, answer.Policy)
	}
	if answer.Category != CategoryVulnerable {
		t.Fatalf("category = %s, want the model's vulnerable", answer.Category)
	}
	if answer.Category.Verdict() != VerdictExploitable {
		t.Fatalf("verdict = %s, want EXPLOITABLE", answer.Category.Verdict())
	}
	version, ok := e14SynthesizedFor(answer.Policy, CheckModuleVersion, "example.com/vulnlib")
	if !ok || version.Status != StatusVerified || !version.Used {
		t.Fatalf("module_version record = %+v (found=%t), want a used VERIFIED version", version, ok)
	}
	if answer.Policy.ModelCategory != CategoryVulnerable {
		t.Fatalf("model category = %q, want vulnerable", answer.Policy.ModelCategory)
	}
}

func TestCompletionPassMeasuresDependencyCallSite(t *testing.T) {
	for _, test := range []struct {
		name, dependencyBody string
		accepted             bool
	}{
		{"verified call site", "ServeAgent()", true},
		{"declaration only", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			repo := e14VendoredRepo(t)
			writeLeanTriageFile(t, repo, "main.go", "package main\nimport \"example.com/vulnlib/agent\"\nfunc main(){ agent.Start() }\n")
			writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/agent/agent.go", "package agent\nfunc ServeAgent() {}\nfunc Start() {\n"+test.dependencyBody+"\n}\n")
			env, adv := e14VendoredEnvFor(t, repo)
			env.Sources.Dirs = map[string]string{"example.com/vulnlib": filepath.Join(repo, "vendor", "example.com", "vulnlib")}
			env.Sources.Versions = map[string]string{"example.com/vulnlib": "v1.1.0"}
			ctx := context.Background()
			args := map[string]any{"subject": "example.com/vulnlib/agent", "scope": string(ScopeFirstParty)}
			result, hash, err := ExecuteObservation(ctx, env, KindSearch, args)
			if err != nil {
				t.Fatal(err)
			}
			observations := map[string]Observation{"obs-1": {ID: "obs-1", Kind: KindSearch, Args: args, Result: result, Hash: hash}}
			claims := VerifyClaims(ctx, env, []Claim{{ID: "o1", Role: RoleDecisive, Check: CheckOccurrence,
				Subject: "example.com/vulnlib/agent", Scope: ScopeFirstParty, Observations: []string{"obs-1"}}}, observations)
			claims = append(claims, Claim{ID: "g1", Role: RoleDecisive, Status: StatusVerified, Check: CheckGovulncheckReachable, Subject: adv.ID, Entry: 0})
			answer := e14Answer(CategoryVulnerable, env, adv, claims)
			if answer.Policy.Accepted {
				t.Fatal("accepted the proposal before measuring the source call site")
			}
			applyCompletionPass(ctx, env, adv, observations, &answer)
			if answer.Policy.Accepted != test.accepted {
				t.Fatalf("accepted = %v, want %v: %+v", answer.Policy.Accepted, test.accepted, answer.Policy)
			}
		})
	}
}

// E14.4 (b) with a stdlib entry the directives cannot classify: the stdlib
// version stays unverified and the answer is unchanged.
func TestCompletionPassStdlibUnmeasuredUnchanged(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.19\n\nrequire example.com/vulnlib v1.0.0\n")
	writeLeanTriageFile(t, repo, "main.go", "package main\n\nfunc main() {}\n")
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	adv := &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2026-44101",
		Affected: []AffectedPackage{
			{
				Ecosystem: "Go",
				Package:   stdlibPackage,
				Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.20.0"}},
				Symbols:   []string{"LookupCNAME"},
			},
			{
				Ecosystem:   "Go",
				Package:     "example.com/vulnlib",
				Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
				ImportPaths: []string{"example.com/vulnlib/agent"},
				Symbols:     []string{"ServeAgent"},
			},
		},
	}
	env := Env{Repo: repo, Advisory: adv, Graph: graph}
	occurrence := Claim{ID: "o1", Role: RoleDecisive, Status: StatusVerified,
		Check: CheckOccurrence, Subject: "LookupCNAME", Scope: ScopeFirstParty, Entry: 0}
	answer := e14Answer(CategoryVulnerable, env, adv, []Claim{occurrence})
	before := answer.Summary
	obs := map[string]Observation{}
	applyCompletionPass(context.Background(), env, adv, obs, &answer)
	if answer.Policy.Accepted || answer.Policy.Closed != "" || answer.Category != CategoryVulnerable {
		t.Fatalf("an unmeasured stdlib toolchain closed the case: %s %+v", answer.Category, answer.Policy)
	}
	if answer.Summary != before {
		t.Fatalf("summary = %q, want it unchanged", answer.Summary)
	}
	stdlib, ok := e14SynthesizedFor(answer.Policy, CheckModuleVersion, stdlibPackage)
	if !ok || stdlib.Status == StatusVerified {
		t.Fatalf("stdlib record = %+v (found=%t), want a recorded unverified attempt", stdlib, ok)
	}
}

// E14.4 (d): a REFUTED decisive model claim stops the pass; the answer stays
// rejected and the claim stays published with its measured reason.
func TestCompletionPassRefutedDecisiveStops(t *testing.T) {
	env, adv := e14VendoredEnv(t)
	refuted := Claim{ID: "bad", Role: RoleDecisive, Status: StatusRefuted,
		Check: CheckAbsence, Subject: "example.com/vulnlib/agent", Scope: ScopeAllGo,
		Reason: "the package is imported"}
	answer := e14Answer(CategoryCodeNotReachable, env, adv, []Claim{refuted})
	obs := map[string]Observation{}
	applyCompletionPass(context.Background(), env, adv, obs, &answer)
	if answer.Policy.Accepted || answer.Policy.Closed != "" || answer.Category != CategoryCodeNotReachable {
		t.Fatalf("a refuted decisive claim was overridden: %s %+v", answer.Category, answer.Policy)
	}
	if len(answer.Policy.Synthesized) != 0 {
		t.Fatalf("synthesized = %+v, want nothing measured past a refuted decisive claim", answer.Policy.Synthesized)
	}
	if len(answer.Claims) != 1 || answer.Claims[0].Status != StatusRefuted {
		t.Fatalf("claims = %+v, want the refuted claim recorded", answer.Claims)
	}
	if gap := closureGapFor(answer.Policy, "completion"); !strings.Contains(gap, "refuted decisive claim") {
		t.Fatalf("closure gap = %q, want the refuted claim named", gap)
	}
}

// E14.4 (e): an abstention runs no completion pass.
func TestCompletionPassSkipsUncertain(t *testing.T) {
	env, adv := e14VendoredEnv(t)
	answer := e14Answer(CategoryUncertain, env, adv, []Claim{
		{ID: "m1", Role: RoleSupporting, Check: CheckSymbolNotLive, Subject: "ServeAgent",
			Scope: ScopeAllGo, Status: StatusUnverified, Reason: "observation does not replay"},
	})
	obs := map[string]Observation{}
	applyCompletionPass(context.Background(), env, adv, obs, &answer)
	if answer.Category != CategoryUncertain || answer.Policy.Accepted || answer.Policy.Closed != "" {
		t.Fatalf("uncertain answer changed: %s %+v", answer.Category, answer.Policy)
	}
	if len(answer.Policy.Synthesized) != 0 || len(answer.Policy.Closures) != 0 {
		t.Fatalf("uncertain answer recorded a pass: synthesized=%+v closures=%+v",
			answer.Policy.Synthesized, answer.Policy.Closures)
	}
}

// E14.4 (f'): a first-party file that imports reflect and names the symbol as
// a string refuses the symbol_not_live synthesis; the answer stays UNKNOWN.
func TestCompletionPassReflectGuardRefuses(t *testing.T) {
	repo := e14VendoredRepo(t)
	writeLeanTriageFile(t, repo, "main.go",
		"package main\n\nimport \"reflect\"\n\nvar runnerName = \"ServeAgent\"\n\nfunc main() { _ = reflect.TypeOf(runnerName) }\n")
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	adv := e14Advisory()
	env := Env{Repo: repo, Advisory: adv, Graph: graph,
		Sources: &ModuleSources{Vendored: map[string]bool{"example.com/vulnlib": true}}}
	answer := e14Answer(CategoryCodeNotReachable, env, adv, []Claim{
		{ID: "m1", Role: RoleSupporting, Check: CheckSymbolNotLive, Subject: "ServeAgent",
			Scope: ScopeAllGo, Status: StatusUnverified, Reason: "observation does not replay"},
	})
	obs := map[string]Observation{}
	applyCompletionPass(context.Background(), env, adv, obs, &answer)
	if answer.Policy.Accepted || answer.Policy.Closed != "" || answer.Category != CategoryCodeNotReachable {
		t.Fatalf("the reflect guard was bypassed: %s %+v", answer.Category, answer.Policy)
	}
	refused, ok := e14SynthesizedFor(answer.Policy, CheckSymbolNotLive, "ServeAgent")
	if !ok {
		t.Fatalf("synthesized = %+v, want the refused attempt recorded", answer.Policy.Synthesized)
	}
	if refused.Status == StatusVerified || !strings.Contains(refused.Reason, "reflect") {
		t.Fatalf("refused record = %+v, want an unverified reflect reason", refused)
	}
	// The model never claimed symbol_absent, so the pass introduces no
	// second reachability subject to close the form.
	if _, ok := e14SynthesizedFor(answer.Policy, CheckSymbolAbsent, "ServeAgent"); ok {
		t.Fatalf("the pass synthesized a subject the model never claimed: %+v", answer.Policy.Synthesized)
	}
}

// E14.4 (h): a completion decision is complete; the release closure leaves its
// category, summary and record alone.
func TestCompletionPassClosesBeforeRelease(t *testing.T) {
	env, adv := e14VendoredEnv(t)
	answer := e14Answer(CategoryCodeNotReachable, env, adv, []Claim{
		{ID: "m1", Role: RoleSupporting, Check: CheckSymbolAbsent, Subject: "ServeAgent",
			Scope: ScopeFirstParty, Status: StatusUnverified, Reason: "observation does not replay"},
		{ID: "m2", Role: RoleSupporting, Check: CheckSymbolNotLive, Subject: "ServeAgent",
			Scope: ScopeAllGo, Status: StatusUnverified, Reason: "observation does not replay"},
	})
	obs := map[string]Observation{}
	applyRuntimeClosures(context.Background(), env, adv, obs, &answer)
	if answer.Policy.Closed != "completed" || !answer.Policy.Accepted {
		t.Fatalf("the runtime sequence did not settle on completion: %+v", answer.Policy)
	}
	before := answer
	applyReleaseClosure(context.Background(), env, adv, obs, &answer)
	if answer.Category != before.Category || answer.Summary != before.Summary ||
		answer.Policy.Closed != "completed" || len(answer.Policy.Synthesized) != len(before.Policy.Synthesized) {
		t.Fatalf("the release closure changed a completed answer: before=%+v after=%+v", before.Policy, answer.Policy)
	}
}

// E14.4 record: a synthesized claim the product contradicts is dropped from
// the evidence but stays in policy.synthesized with its measured reason.
func TestCompletionPassRecordsRefutedSynthesis(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	adv := &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2026-44102",
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/vulnlib",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"Run"},
		}},
	}
	env := Env{Repo: repo, Advisory: adv, Graph: graph}
	answer := e14Answer(CategoryCodeNotReachable, env, adv, []Claim{
		{ID: "m1", Role: RoleSupporting, Check: CheckAbsence, Subject: "example.com/vulnlib",
			Scope: ScopeFirstParty, Status: StatusUnverified, Reason: "observation does not replay"},
	})
	obs := map[string]Observation{}
	applyCompletionPass(context.Background(), env, adv, obs, &answer)
	if answer.Policy.Accepted || answer.Policy.Closed != "" {
		t.Fatalf("a refuted absence closed the case: %+v", answer.Policy)
	}
	refuted, ok := e14SynthesizedFor(answer.Policy, CheckAbsence, "example.com/vulnlib")
	if !ok || refuted.Status != StatusRefuted || strings.TrimSpace(refuted.Reason) == "" {
		t.Fatalf("synthesized = %+v, want the refuted all_go absence with its reason", answer.Policy.Synthesized)
	}
	for _, c := range answer.Claims {
		if c.ID == refuted.ID {
			t.Fatalf("the refuted synthesized claim %s joined the evidence: %+v", c.ID, c)
		}
	}
}

// E14.4 guard and E12 condition: a generator entry's fixed-code comparison
// proves nothing about the output, so the completion pass never synthesizes
// it and the category stays rejected.
func TestCompletionPassGeneratorSkipsFixedCode(t *testing.T) {
	const (
		module       = "example.com/gen"
		advisoryPath = module + "/plugin/emit"
	)
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n\nrequire "+module+" v1.3.1\n")
	writeLeanTriageFile(t, repo, "vendor/modules.txt",
		"# "+module+" v1.3.1\n## explicit; go 1.22\n"+advisoryPath+"\n")
	body := "// Code generated by gen. DO NOT EDIT.\n\npackage emit\n\nfunc Generate() {}\n"
	writeLeanTriageFile(t, repo, "vendor/"+advisoryPath+"/emit.go", "package emit\n\nfunc Generate() {}\n")
	installedDir := t.TempDir()
	fixedDir := t.TempDir()
	writeLeanTriageFile(t, installedDir, "plugin/emit/emit.go", body)
	writeLeanTriageFile(t, fixedDir, "plugin/emit/emit.go", body)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	adv := &Advisory{
		SchemaVersion: AdvisorySchemaVersion,
		ID:            "CVE-2026-44103",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     module,
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "v1.3.2"}},
			ImportPaths: []string{advisoryPath},
			Symbols:     []string{"emit.Generate"},
		}},
	}
	env := Env{Repo: repo, Advisory: adv, Graph: graph, Sources: &ModuleSources{
		Dirs:          map[string]string{module: installedDir},
		Versions:      map[string]string{module: "v1.3.1"},
		FixedDirs:     map[string]string{module: fixedDir},
		FixedVersions: map[string]string{module: "v1.3.2"},
	}}
	ctx := context.Background()
	if !entryVulnerableCodeIsGenerator(ctx, env, adv, 0) {
		t.Fatal("the fixture entry is not measured as a generator")
	}
	// Without the guard the fixed comparison would verify and the fixed-code
	// form would close code_not_present; the guard is what stops it.
	probe := Claim{Check: CheckFixedCodePresent, Subject: module,
		Scope: Scope(moduleScopePrefix + module)}
	if status, reason := CheckClaim(ctx, env, &probe); status != StatusVerified {
		t.Fatalf("fixed comparison probe = %s (%q), want the identical source", status, reason)
	}
	answer := e14Answer(CategoryCodeNotPresent, env, adv, nil)
	obs := map[string]Observation{}
	applyCompletionPass(ctx, env, adv, obs, &answer)
	if answer.Policy.Accepted || answer.Policy.Closed != "" {
		t.Fatalf("a generator entry closed through fixed code: %+v", answer.Policy)
	}
	if _, ok := e14SynthesizedFor(answer.Policy, CheckFixedCodePresent, module); ok {
		t.Fatalf("synthesized = %+v, want no fixed_code_present for a generator entry", answer.Policy.Synthesized)
	}
}

// E14.4 (i): the second investigator runs the same runtime sequence.
func TestFallbackRunsCompletionPass(t *testing.T) {
	env, adv := e14VendoredEnv(t)
	graph := env.Graph
	final := `{"final":{"category":"code_not_reachable","confidence":"low",` +
		`"summary":"the lexical halves are the only evidence",` +
		`"claims":[` +
		`{"id":"c1","statement":"ServeAgent is not declared in first-party code","role":"supporting",` +
		`"check":"symbol_absent","subject":"ServeAgent","scope":"first_party"},` +
		`{"id":"c2","statement":"ServeAgent has no call site in the build closure","role":"supporting",` +
		`"check":"symbol_not_live","subject":"ServeAgent","scope":"all_go"}` +
		`],"open_questions":[]}}`
	stub := &scriptedTriageCompleter{replies: []Reply{{Content: final}, {Content: final}, {Content: final}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out := investigateFallback(ctx, Config{Completer: stub, Model: "fallback-model", MaxLLMCalls: 4},
		env, adv, graph, nil, 0, FallbackSpec{Model: "fallback-model", Completer: stub})
	if out.result.Error != "" {
		t.Fatalf("fallback error = %q", out.result.Error)
	}
	if !out.result.Accepted || out.result.Category != CategoryCodeNotReachable {
		t.Fatalf("fallback result = %+v, want the completed NOT_AFFECTED answer", out.result)
	}
	if out.answer.Policy.Closed != "completed" || !strings.HasPrefix(out.answer.Summary, "[runtime] completed by measurement") {
		t.Fatalf("fallback answer = %+v, want the completion record", out.answer.Policy)
	}
	if _, ok := e14SynthesizedFor(out.answer.Policy, CheckSymbolNotLive, "ServeAgent"); !ok {
		t.Fatalf("fallback synthesized = %+v, want the measured symbol_not_live", out.answer.Policy.Synthesized)
	}
}
