package triage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func toolchainRepo(t *testing.T, goMod string) string {
	t.Helper()
	repo := t.TempDir()
	if goMod != "" {
		writeLeanTriageFile(t, repo, "go.mod", goMod)
	}
	return repo
}

func stdlibVersionAdvisory() *Advisory {
	return &Advisory{ID: "CVE-2026-46600", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     stdlibPackage,
		Intervals:   []VersionInterval{{Introduced: "1.26.0-0", Fixed: "1.26.6"}, {Introduced: "1.27.0-0", Fixed: "1.27.0-rc.3"}},
		ImportPaths: []string{"net"},
		Symbols:     []string{"LookupCNAME"},
	}}}
}

func TestToolchainObservation(t *testing.T) {
	ctx := context.Background()

	t.Run("pin exact canonical bytes and hash", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n\ntoolchain go1.26.6\n")
		obs := entryObservation(t, ctx, Env{Repo: repo}, "pre-1", KindToolchain, map[string]any{})
		want := "toolchain minimum=1.25 toolchain=go1.26.6 status=measured"
		if obs.Result != want {
			t.Fatalf("result = %q, want %q", obs.Result, want)
		}
		if obs.Hash != obsHashText(want) {
			t.Fatalf("hash = %q, want SHA-256 of the canonical text", obs.Hash)
		}
	})

	t.Run("minimum exact canonical bytes and limitation", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n")
		obs := entryObservation(t, ctx, Env{Repo: repo}, "pre-1", KindToolchain, map[string]any{})
		want := "toolchain minimum=1.25 toolchain=none status=minimum\nlimitation " + toolchainMinimumLimitation
		if obs.Result != want {
			t.Fatalf("result = %q, want %q", obs.Result, want)
		}
		if obs.Hash != obsHashText(want) {
			t.Fatalf("hash = %q, want SHA-256 of the canonical text", obs.Hash)
		}
	})

	t.Run("missing go.mod is unknown", func(t *testing.T) {
		repo := t.TempDir()
		obs := entryObservation(t, ctx, Env{Repo: repo}, "pre-1", KindToolchain, map[string]any{})
		want := "toolchain minimum=none toolchain=none status=unknown\nlimitation " + toolchainUnknownLimitation
		if obs.Result != want {
			t.Fatalf("result = %q, want %q", obs.Result, want)
		}
	})

	t.Run("malformed and keyword pins are not measured", func(t *testing.T) {
		for _, directive := range []string{"latest", "default", "go-bad"} {
			repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n\ntoolchain "+directive+"\n")
			fact := measureToolchain(repo)
			if fact.status != toolchainStatusMinimum || fact.directive != directive {
				t.Fatalf("directive %q = %+v, want minimum with the spelling preserved", directive, fact)
			}
		}
	})

	t.Run("nonempty args are rejected", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n")
		if _, _, err := ExecuteObservation(ctx, Env{Repo: repo}, KindToolchain, map[string]any{"scope": "first_party"}); err == nil {
			t.Fatal("toolchain accepted a model argument")
		}
	})

	t.Run("mutation of go.mod breaks replay", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n\ntoolchain go1.26.6\n")
		env := Env{Repo: repo, Advisory: stdlibVersionAdvisory()}
		o := entryObservation(t, ctx, env, "pre-1", KindToolchain, map[string]any{})
		obs := map[string]Observation{"pre-1": o}
		claim := Claim{
			ID: "c1", Role: RoleDecisive, Check: CheckModuleVersion, Subject: stdlibPackage,
			Want: "not_affected", Observations: []string{"pre-1"},
		}
		first := VerifyClaims(ctx, env, []Claim{claim}, obs)
		if first[0].Status != StatusVerified {
			t.Fatalf("baseline toolchain claim = %s (%s), want VERIFIED", first[0].Status, first[0].Reason)
		}
		writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.25\n")
		second := VerifyClaims(ctx, env, []Claim{claim}, obs)
		if second[0].Status != StatusUnverified || second[0].Reason != "observation does not replay" {
			t.Fatalf("mutated go.mod claim = %s (%q), want UNVERIFIED replay failure", second[0].Status, second[0].Reason)
		}
		if second[0].Entry != noAdvisoryEntry {
			t.Fatalf("failed replay kept entry %d", second[0].Entry)
		}
	})

	t.Run("modules stdlib is not toolchain support", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n\nrequire example.com/dep v1.0.0\n")
		env := Env{Repo: repo, Advisory: stdlibVersionAdvisory()}
		modules := entryObservation(t, ctx, env, "pre-1", KindModules, map[string]any{"path": stdlibPackage})
		if strings.Contains(modules.Result, "absent") {
			t.Fatalf("modules stdlib described the standard library as absent: %q", modules.Result)
		}
		obs := map[string]Observation{"pre-1": modules}
		claim := Claim{
			ID: "c1", Role: RoleDecisive, Check: CheckModuleVersion, Subject: stdlibPackage,
			Want: "not_affected", Observations: []string{"pre-1"},
		}
		got := VerifyClaims(ctx, env, []Claim{claim}, obs)
		if got[0].Status != StatusUnverified || !strings.Contains(got[0].Reason, "no cited observation supports") {
			t.Fatalf("modules stdlib supported a stdlib version claim: %+v", got[0])
		}
	})

	t.Run("vendor fast path reads the root go.mod directives", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.25\n\ntoolchain go1.26.6\n")
		writeLeanTriageFile(t, repo, "vendor/modules.txt", "# example.com/dep v1.0.0\n## explicit; go 1.25\nexample.com/dep\n")
		graph, err := LoadModuleGraph(repo)
		if err != nil {
			t.Fatalf("vendor graph: %v", err)
		}
		if !graph.Vendored || graph.GoVersion != "1.25" || graph.Toolchain != "go1.26.6" {
			t.Fatalf("vendor graph = %+v, want vendored with go/toolchain directives", graph)
		}
		// A missing go.mod cannot invalidate the vendor selection.
		if err := os.Remove(filepath.Join(repo, "go.mod")); err != nil {
			t.Fatal(err)
		}
		graph, err = LoadModuleGraph(repo)
		if err != nil || !graph.Vendored || len(graph.Modules) != 1 {
			t.Fatalf("vendor graph without go.mod = %+v, %v", graph, err)
		}
	})
}

func TestStdlibModuleVersion(t *testing.T) {
	ctx := context.Background()
	check := func(t *testing.T, repo string, adv *Advisory, want string) Claim {
		t.Helper()
		claim := Claim{Check: CheckModuleVersion, Subject: stdlibPackage, Want: want, Entry: 33}
		status, reason := CheckClaim(ctx, Env{Repo: repo, Advisory: adv}, &claim)
		claim.Status = status
		claim.Reason = reason
		return claim
	}

	t.Run("pinned releases compare with the intervals", func(t *testing.T) {
		cases := []struct {
			name          string
			goMod         string
			want          string
			status        VerifyStatus
			versionStatus VersionStatus
			entry         int
		}{
			{"pin at the fixed release is not affected", "module x\n\ngo 1.25\n\ntoolchain go1.26.6\n", "not_affected", StatusVerified, VersionNotAffected, 0},
			{"pin below the fix is affected", "module x\n\ngo 1.25\n\ntoolchain go1.26.5\n", "not_affected", StatusRefuted, "", 0},
			{"exact pin is a version fact", "module x\n\ngo 1.25\n\ntoolchain go1.26.5\n", "go1.26.5", StatusVerified, VersionAffected, 0},
			{"release candidate inside the range", "module x\n\ngo 1.25\n\ntoolchain go1.27rc2\n", "affected", StatusVerified, VersionAffected, 0},
			{"release candidate at the fixed bound", "module x\n\ngo 1.25\n\ntoolchain go1.27rc3\n", "not_affected", StatusVerified, VersionNotAffected, 0},
			{"a malformed want is not a release", "module x\n\ngo 1.25\n\ntoolchain go1.26.6\n", "latest", StatusUnverified, "", 0},
			{"absent stdlib is never verified", "module x\n\ngo 1.25\n\ntoolchain go1.26.6\n", "absent", StatusRefuted, "", 0},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				adv := stdlibVersionAdvisory()
				got := check(t, toolchainRepo(t, tc.goMod), adv, tc.want)
				if got.Status != tc.status {
					t.Fatalf("status = %s (%q), want %s", got.Status, got.Reason, tc.status)
				}
				if tc.status == StatusVerified {
					if got.VersionStatus != tc.versionStatus {
						t.Fatalf("version_status = %q, want %q", got.VersionStatus, tc.versionStatus)
					}
					if got.Entry != tc.entry {
						t.Fatalf("entry = %d, want %d", got.Entry, tc.entry)
					}
				}
			})
		}
	})

	t.Run("a language minimum only proves not_affected when it clears every fix", func(t *testing.T) {
		adv := stdlibVersionAdvisory()
		below := check(t, toolchainRepo(t, "module x\n\ngo 1.25\n"), adv, "not_affected")
		if below.Status != StatusUnverified || !strings.Contains(below.Reason, toolchainMinimumLimitation) {
			t.Fatalf("minimum below fixes = %s (%q), want UNVERIFIED with the limitation", below.Status, below.Reason)
		}
		at := check(t, toolchainRepo(t, "module x\n\ngo 1.27\n"), adv, "not_affected")
		if at.Status != StatusVerified || at.VersionStatus != VersionNotAffected || !strings.Contains(at.Reason, "minimum=1.27") {
			t.Fatalf("minimum at fixes = %s status=%q (%q), want VERIFIED not_affected", at.Status, at.VersionStatus, at.Reason)
		}
		affected := check(t, toolchainRepo(t, "module x\n\ngo 1.27\n"), adv, "affected")
		if affected.Status != StatusUnverified || !strings.Contains(affected.Reason, toolchainMinimumLimitation) {
			t.Fatalf("minimum as affected = %s (%q), want UNVERIFIED", affected.Status, affected.Reason)
		}
		// An open interval keeps the proof open.
		open := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go", Package: stdlibPackage,
			Intervals: []VersionInterval{{Introduced: "1.27.0"}},
		}}}
		if got := check(t, toolchainRepo(t, "module x\n\ngo 1.30\n"), open, "not_affected"); got.Status != StatusUnverified {
			t.Fatalf("open interval minimum = %s (%q), want UNVERIFIED", got.Status, got.Reason)
		}
		// A closed last_affected interval is a usable inclusive upper bound.
		lastAffected := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go", Package: stdlibPackage,
			Intervals: []VersionInterval{{Introduced: "0", LastAffected: "1.26.5"}},
		}}}
		if got := check(t, toolchainRepo(t, "module x\n\ngo 1.26.6\n"), lastAffected, "not_affected"); got.Status != StatusVerified || got.VersionStatus != VersionNotAffected {
			t.Fatalf("last_affected minimum = %s status=%q (%q), want VERIFIED not_affected", got.Status, got.VersionStatus, got.Reason)
		}
		// A listed affected version at or above the minimum defeats it too.
		listed := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go", Package: stdlibPackage,
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.26.6"}},
			Versions:  []string{"1.28.0"},
		}}}
		if got := check(t, toolchainRepo(t, "module x\n\ngo 1.27\n"), listed, "not_affected"); got.Status != StatusUnverified {
			t.Fatalf("listed version minimum = %s (%q), want UNVERIFIED", got.Status, got.Reason)
		}
	})

	t.Run("unknown toolchain and no stdlib entry are unverified", func(t *testing.T) {
		adv := stdlibVersionAdvisory()
		missing := check(t, t.TempDir(), adv, "not_affected")
		if missing.Status != StatusUnverified || !strings.Contains(missing.Reason, toolchainUnknownLimitation) {
			t.Fatalf("missing go.mod = %s (%q), want UNVERIFIED unknown limitation", missing.Status, missing.Reason)
		}
		noStdlib := &Advisory{Affected: []AffectedPackage{{Ecosystem: "Go", Package: "example.com/other"}}}
		got := check(t, toolchainRepo(t, "module x\n\ngo 1.25\n"), noStdlib, "not_affected")
		if got.Status != StatusUnverified || got.Reason != "the advisory names no stdlib entry" {
			t.Fatalf("no stdlib entry = %s (%q), want the no-entry reason", got.Status, got.Reason)
		}
	})

	t.Run("stdlib beyond the first four entries keeps its own index", func(t *testing.T) {
		adv := stdlibVersionAdvisory()
		base := adv.Affected[0]
		adv.Affected = []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/a"},
			{Ecosystem: "Go", Package: "example.com/b"},
			{Ecosystem: "Go", Package: "example.com/c"},
			{Ecosystem: "Go", Package: "example.com/d"},
			base,
		}
		got := check(t, toolchainRepo(t, "module x\n\ngo 1.25\n\ntoolchain go1.26.6\n"), adv, "not_affected")
		if got.Status != StatusVerified || got.Entry != 4 {
			t.Fatalf("stdlib beyond four entries = %s entry=%d (%q), want VERIFIED entry 4", got.Status, got.Entry, got.Reason)
		}
	})

	t.Run("a measured pin with indeterminate advisory facts stays unknown", func(t *testing.T) {
		adv := &Advisory{Affected: []AffectedPackage{{Ecosystem: "Go", Package: stdlibPackage}}}
		exact := check(t, toolchainRepo(t, "module x\n\ngo 1.25\n\ntoolchain go1.26.6\n"), adv, "go1.26.6")
		if exact.Status != StatusVerified || exact.VersionStatus != VersionUnknown {
			t.Fatalf("exact pin with no ranges = %s status=%q (%q), want VERIFIED unknown", exact.Status, exact.VersionStatus, exact.Reason)
		}
		classification := check(t, toolchainRepo(t, "module x\n\ngo 1.25\n\ntoolchain go1.26.6\n"), adv, "affected")
		if classification.Status != StatusUnverified {
			t.Fatalf("affected want with no ranges = %s (%q), want UNVERIFIED", classification.Status, classification.Reason)
		}
	})
}

func TestRunStdlibReleaseClosure(t *testing.T) {
	closureAdv := func() *Advisory {
		return &Advisory{
			SchemaVersion: AdvisorySchemaVersion,
			ID:            "CVE-2024-0001",
			Summary:       "standard library net vulnerability",
			Affected: []AffectedPackage{{
				Ecosystem:   "Go",
				Package:     stdlibPackage,
				Intervals:   []VersionInterval{{Introduced: "1.26.0-0", Fixed: "1.26.6"}},
				ImportPaths: []string{"net"},
				Symbols:     []string{"LookupCNAME"},
			}},
		}
	}
	stdlibRepo := func(t *testing.T, goMod string, vendored bool) string {
		t.Helper()
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "go.mod", goMod)
		writeLeanTriageFile(t, repo, "main.go", `package product

func Serve() {}
`)
		if vendored {
			writeLeanTriageFile(t, repo, "vendor/modules.txt", "# example.com/dep v1.0.0\n## explicit; go 1.25\nexample.com/dep\n")
		}
		return repo
	}

	t.Run("minimum at the fix closes in a non-vendored layout", func(t *testing.T) {
		adv := closureAdv()
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.26.6\n", false)
		replies := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		d := runReleaseClosure(t, repo, t.TempDir(), adv, replies, Config{})
		if d.Category != CategoryCodeNotPresent || !d.Policy.Accepted || !strings.HasPrefix(d.Summary, "[runtime] ") {
			t.Fatalf("stdlib minimum closure = %s accepted=%t summary=%q", d.Category, d.Policy.Accepted, d.Summary)
		}
		if !strings.Contains(d.Summary, "go directive is at or above every fixed release") {
			t.Fatalf("summary = %q, want the truthful minimum wording", d.Summary)
		}
		version := claimForSubject(d, CheckModuleVersion, stdlibPackage)
		if version == nil || version.Entry != 0 || version.VersionStatus != VersionNotAffected {
			t.Fatalf("stdlib module_version claim = %+v, want entry 0 not_affected", version)
		}
		symbol := claimForSubject(d, CheckSymbolAbsent, "LookupCNAME")
		if symbol == nil || symbol.Entry != 0 || symbol.Status != StatusVerified {
			t.Fatalf("stdlib symbol claim = %+v, want verified entry 0", symbol)
		}
		if release := claimForSubject(d, CheckReleaseCodeMatches, stdlibPackage); release != nil {
			t.Fatalf("stdlib closure demanded a release match: %+v", release)
		}
	})

	t.Run("pinned toolchain closes and names the measurement", func(t *testing.T) {
		adv := closureAdv()
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.25\n\ntoolchain go1.26.6\n", false)
		replies := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		d := runReleaseClosure(t, repo, t.TempDir(), adv, replies, Config{})
		if d.Category != CategoryCodeNotPresent || !d.Policy.Accepted {
			t.Fatalf("pinned stdlib closure = %s accepted=%t %v", d.Category, d.Policy.Accepted, d.Policy.Reasons)
		}
		if !strings.Contains(d.Summary, "measured toolchain") {
			t.Fatalf("summary = %q, want the measured-toolchain wording", d.Summary)
		}
	})

	t.Run("vendored layout still does not require a stdlib release match", func(t *testing.T) {
		adv := closureAdv()
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.26.6\n", true)
		graph, err := LoadModuleGraph(repo)
		if err != nil || !graph.Vendored || graph.Toolchain != "" || graph.GoVersion != "1.26.6" {
			t.Fatalf("vendored graph = %+v, %v", graph, err)
		}
		replies := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		stub := &scriptedTriageCompleter{replies: replies}
		cfg := Config{Case: Case{CVE: adv.ID, RepoPath: repo}, Completer: stub, CacheDir: t.TempDir()}
		cacheReleaseClosureAdvisory(t, cfg.CacheDir, adv)
		d, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		if d.Category != CategoryCodeNotPresent || !d.Policy.Accepted {
			t.Fatalf("vendored stdlib closure = %s accepted=%t %v", d.Category, d.Policy.Accepted, d.Policy.Reasons)
		}
		if len(stub.calls) == 0 || !strings.Contains(stub.calls[0].Messages[0].Content, "toolchain minimum=1.26.6") {
			t.Fatalf("toolchain observation was not pre-measured into the prompt: %+v", stub.calls)
		}
	})

	t.Run("minimum below the fix does not close", func(t *testing.T) {
		adv := closureAdv()
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.25\n", false)
		replies := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		d := runReleaseClosure(t, repo, t.TempDir(), adv, replies, Config{})
		if d.Category == CategoryCodeNotPresent && d.Policy.Accepted {
			t.Fatalf("minimum below the fix closed the case: %+v", d.Policy)
		}
	})

	t.Run("stdlib proof does not clear a second entry", func(t *testing.T) {
		adv := closureAdv()
		adv.Affected = append(adv.Affected, AffectedPackage{
			Ecosystem: "Go", Package: "example.com/vulnlib",
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
			Symbols:   []string{"Run"},
		})
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.26.6\n\nrequire example.com/vulnlib v1.0.0\n", false)
		replies := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		d := runReleaseClosure(t, repo, t.TempDir(), adv, replies, Config{})
		if d.Policy.Accepted && strings.HasPrefix(d.Summary, "[runtime] ") {
			t.Fatalf("the stdlib proof cleared the affected second entry: %+v", d.Policy)
		}
		if !openQuestionNames(d.OpenQuestions, "example.com/vulnlib") {
			t.Fatalf("open questions = %v, want the open second entry named", d.OpenQuestions)
		}
	})

	t.Run("version claim alone is rejected before the closure measures the code half", func(t *testing.T) {
		adv := closureAdv()
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.26.6\n", false)
		final := `{"final":{"category":"code_not_present","confidence":"medium",` +
			`"summary":"The toolchain is at the fixed release.",` +
			`"claims":[{"id":"c1","statement":"stdlib is outside the affected range",` +
			`"role":"decisive","check":"module_version","subject":"stdlib","want":"not_affected",` +
			`"observations":["pre-1"]}],"open_questions":[]}}`
		replies := []Reply{{Content: final}, {Content: final}}
		d := runReleaseClosure(t, repo, t.TempDir(), adv, replies, Config{})
		version := claimForSubject(d, CheckModuleVersion, stdlibPackage)
		if version == nil || version.Status != StatusVerified {
			t.Fatalf("model stdlib version claim = %+v, want verified", version)
		}
		graph, err := LoadModuleGraph(repo)
		if err != nil {
			t.Fatalf("graph: %v", err)
		}
		if got := decide(CategoryCodeNotPresent, []Claim{*version}, adv, graph); got.Accepted {
			t.Fatalf("a stdlib version fact alone closed the policy: %+v", got)
		}
		// The runtime closure may publish only by measuring and verifying the
		// missing code half itself.
		if claimForSubject(d, CheckSymbolAbsent, "LookupCNAME") == nil {
			t.Fatalf("runtime closure did not measure the stdlib code evidence: %+v", d.Claims)
		}
		if !strings.HasPrefix(d.Summary, "[runtime] ") || !d.Policy.Accepted {
			t.Fatalf("closure did not publish after measuring the code half: %+v %q", d.Policy, d.Summary)
		}
	})
}
