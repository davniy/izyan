package triage

import (
	"context"
	"strings"
	"sync"
	"testing"
)

func TestVerifyClaimsReplayMismatch(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	env := Env{Repo: repo}
	const subject = "ServeAgent"
	args := map[string]any{"subject": subject, "scope": string(ScopeFirstParty)}
	result, hash, err := ExecuteObservation(context.Background(), env, KindSearch, args)
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}

	good := Observation{ID: "obs-1", Kind: KindSearch, Args: args, Result: result, Hash: hash}
	tampered := good
	tampered.ID = "obs-2"
	if tampered.Hash != "" {
		last := tampered.Hash[len(tampered.Hash)-1]
		replacement := byte('0')
		if last == '0' {
			replacement = '1'
		}
		tampered.Hash = tampered.Hash[:len(tampered.Hash)-1] + string(replacement)
	}
	obs := map[string]Observation{"obs-1": good, "obs-2": tampered}

	claims := []Claim{
		{
			ID: "c1", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: subject, Scope: ScopeFirstParty, Observations: []string{"obs-1"},
		},
		{
			ID: "c2", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: subject, Scope: ScopeFirstParty, Observations: []string{"obs-2"},
		},
		{
			ID: "c3", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: subject, Scope: ScopeFirstParty, Observations: []string{"obs-99"},
		},
		{
			ID: "c4", Role: RoleDecisive, Check: CheckAbsence,
			Subject: subject, Scope: ScopeFirstParty, Observations: []string{"obs-1"},
		},
		{
			ID: "c5", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: subject, Scope: ScopeFirstParty, Observations: []string{"obs-1"},
		},
	}
	got := VerifyClaims(context.Background(), env, claims, obs)
	if len(got) != len(claims) {
		t.Fatalf("claims = %d, want %d", len(got), len(claims))
	}
	if got[0].Status != StatusVerified || got[0].Reason == "" {
		t.Fatalf("c1 = %+v, want VERIFIED with a check reason", got[0])
	}
	for _, i := range []int{1, 2} {
		if got[i].Status != StatusUnverified {
			t.Fatalf("claim %s status = %s, want UNVERIFIED", got[i].ID, got[i].Status)
		}
		if got[i].Reason != "observation does not replay" {
			t.Fatalf("claim %s reason = %q, want exact replay reason", got[i].ID, got[i].Reason)
		}
	}
	if got[3].Status != StatusRefuted {
		t.Fatalf("c4 status = %s, want REFUTED by CheckClaim", got[3].Status)
	}
	if got[4].Status != StatusVerified {
		t.Fatalf("c5 status = %s, want VERIFIED by re-measurement", got[4].Status)
	}
	if claims[0].Status != "" {
		t.Fatalf("VerifyClaims mutated its input: %+v", claims[0])
	}
}

func TestVerifyClaimsNoObservationsMap(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	claims := []Claim{{
		ID: "c1", Role: RoleDecisive, Check: CheckSymbolPresent,
		Subject: "ServeAgent", Scope: ScopeFirstParty, Observations: []string{"obs-1"},
	}}
	got := VerifyClaims(context.Background(), Env{Repo: repo}, claims, nil)
	if len(got) != 1 || got[0].Status != StatusUnverified || got[0].Reason != "observation does not replay" {
		t.Fatalf("unrecorded observation accepted: %+v", got)
	}
}

func TestVerifyClaimsSymbolLiveSupportGate(t *testing.T) {
	repo := t.TempDir()
	modDir := t.TempDir()
	writeLeanTriageFile(t, modDir, "dep.go", `package dep

func Live() {}

func Caller() {
	Live()
}

func Quiet() {}
`)
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/dep": modDir},
		Versions: map[string]string{"example.com/dep": "v1.0.0"},
	}
	env := Env{Repo: repo, Sources: sources}
	ctx := context.Background()
	scope := Scope("module:example.com/dep")
	record := func(kind ObservationKind, args map[string]any) Observation {
		t.Helper()
		result, hash, err := ExecuteObservation(ctx, env, kind, args)
		if err != nil {
			t.Fatalf("ExecuteObservation(%s): %v", kind, err)
		}
		return Observation{Kind: kind, Args: args, Result: result, Hash: hash}
	}
	obs := map[string]Observation{
		"obs-live":    record(KindSearch, map[string]any{"subject": "Live(", "scope": string(scope)}),
		"obs-quiet":   record(KindSearch, map[string]any{"subject": "Quiet(", "scope": string(scope)}),
		"obs-bare":    record(KindSearch, map[string]any{"subject": "Live", "scope": string(scope)}),
		"obs-first":   record(KindSearch, map[string]any{"subject": "Live(", "scope": string(ScopeFirstParty)}),
		"obs-symbols": record(KindSymbols, map[string]any{"subject": "Live", "scope": string(scope)}),
	}
	claims := []Claim{
		{ID: "supported live", Role: RoleDecisive, Check: CheckSymbolLive, Subject: "Live", Scope: scope, Observations: []string{"obs-live"}},
		{ID: "supported not live", Role: RoleDecisive, Check: CheckSymbolNotLive, Subject: "Quiet", Scope: scope, Observations: []string{"obs-quiet"}},
		{ID: "semantic subject mismatch", Role: RoleDecisive, Check: CheckSymbolLive, Subject: "Live", Scope: scope, Observations: []string{"obs-bare"}},
		{ID: "scope mismatch", Role: RoleDecisive, Check: CheckSymbolLive, Subject: "Live", Scope: scope, Observations: []string{"obs-first"}},
		{ID: "kind mismatch", Role: RoleDecisive, Check: CheckSymbolLive, Subject: "Live", Scope: scope, Observations: []string{"obs-symbols"}},
		{ID: "qualified subject needs its method name", Role: RoleDecisive, Check: CheckSymbolLive, Subject: "T.Other", Scope: scope, Observations: []string{"obs-live"}},
		{ID: "supported live refutes not live", Role: RoleDecisive, Check: CheckSymbolNotLive, Subject: "Live", Scope: scope, Observations: []string{"obs-live"}},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if len(got) != len(claims) {
		t.Fatalf("claims = %d, want %d", len(got), len(claims))
	}
	for _, i := range []int{2, 3, 4, 5} {
		if got[i].Status != StatusUnverified {
			t.Fatalf("%s status = %s, want UNVERIFIED", got[i].ID, got[i].Status)
		}
		if got[i].Reason != "no cited observation supports this check" {
			t.Fatalf("%s reason = %q, want support-gate reason", got[i].ID, got[i].Reason)
		}
	}
	if got[0].Status != StatusVerified {
		t.Fatalf("%s = %+v, want VERIFIED", got[0].ID, got[0])
	}
	if got[1].Status != StatusVerified {
		t.Fatalf("%s = %+v, want VERIFIED", got[1].ID, got[1])
	}
	if got[6].Status != StatusRefuted {
		t.Fatalf("%s = %+v, want REFUTED by the call site", got[6].ID, got[6])
	}
}

func TestVerifyClaimsBoundByDeclaration(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.0.0
`)
	writeLeanTriageFile(t, repo, "main.go", "package product\n")
	modDir := t.TempDir()
	writeLeanTriageFile(t, modDir, "dep.go", `package vulnlib

func Danger() {}

func Safe() {}
`)
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/vulnlib": modDir},
		Versions: map[string]string{"example.com/vulnlib": "v1.0.0"},
	}
	// The advisory names only the package: no symbol, no import path. A
	// declaration inside the affected module still binds the subject.
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
	}}}
	env := Env{Repo: repo, Sources: sources, Advisory: adv}
	ctx := context.Background()

	record := func(kind ObservationKind, args map[string]any) Observation {
		t.Helper()
		result, hash, err := ExecuteObservation(ctx, env, kind, args)
		if err != nil {
			t.Fatalf("ExecuteObservation(%s): %v", kind, err)
		}
		return Observation{Kind: kind, Args: args, Result: result, Hash: hash}
	}
	obs := map[string]Observation{
		"obs-danger":  record(KindSymbols, map[string]any{"subject": "Danger", "scope": string(ScopeFirstParty)}),
		"obs-missing": record(KindSymbols, map[string]any{"subject": "Harmless", "scope": string(ScopeFirstParty)}),
	}
	claims := []Claim{
		{ID: "declared", Role: RoleDecisive, Check: CheckSymbolAbsent, Subject: "Danger", Scope: ScopeFirstParty, Observations: []string{"obs-danger"}},
		{ID: "undeclared", Role: RoleDecisive, Check: CheckSymbolAbsent, Subject: "Harmless", Scope: ScopeFirstParty, Observations: []string{"obs-missing"}},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if len(got) != 2 {
		t.Fatalf("claims = %d", len(got))
	}
	if !got[0].Bound {
		t.Fatalf("declared subject was not bound: %+v", got[0])
	}
	if got[0].Status != StatusVerified {
		t.Fatalf("declared subject = %s (%q), want VERIFIED", got[0].Status, got[0].Reason)
	}
	if got[1].Bound {
		t.Fatalf("undeclared subject was bound: %+v", got[1])
	}
	if got[1].Status != StatusVerified {
		t.Fatalf("undeclared subject = %s (%q), want the measured absence", got[1].Status, got[1].Reason)
	}
}

func TestVerifyClaimsBindsRelativePackageBySource(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/upstream v1.0.0
`)
	writeLeanTriageFile(t, repo, "main.go", "package product\n")
	modDir := t.TempDir()
	writeLeanTriageFile(t, modDir, "dep.go", `package upstream

func Check() {}
`)
	writeLeanTriageFile(t, modDir, "pkg/verification/verify.go", `package verification

func Verify() {}
`)
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/upstream": modDir},
		Versions: map[string]string{"example.com/upstream": "v1.0.0"},
	}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/upstream",
		ImportPaths: []string{"example.com/upstream"},
	}}}
	env := Env{Repo: repo, Sources: sources, Advisory: adv}
	ctx := context.Background()
	record := func(kind ObservationKind, args map[string]any) Observation {
		t.Helper()
		result, hash, err := ExecuteObservation(ctx, env, kind, args)
		if err != nil {
			t.Fatalf("ExecuteObservation(%s): %v", kind, err)
		}
		return Observation{Kind: kind, Args: args, Result: result, Hash: hash}
	}
	obs := map[string]Observation{
		"obs-present": record(KindSearch, map[string]any{"subject": "pkg/verification", "scope": string(ScopeFirstParty)}),
		"obs-missing": record(KindSearch, map[string]any{"subject": "pkg/absent", "scope": string(ScopeFirstParty)}),
	}
	claims := []Claim{
		{ID: "relative child package", Role: RoleDecisive, Check: CheckAbsence,
			Subject: "pkg/verification", Scope: ScopeFirstParty, Observations: []string{"obs-present"}},
		{ID: "unknown sub-package", Role: RoleDecisive, Check: CheckAbsence,
			Subject: "pkg/absent", Scope: ScopeFirstParty, Observations: []string{"obs-missing"}},
	}

	got := VerifyClaims(ctx, env, claims, obs)
	if len(got) != len(claims) {
		t.Fatalf("claims = %d, want %d", len(got), len(claims))
	}
	if !got[0].Bound {
		t.Fatalf("relative sub-package was not bound by its source directory: %+v", got[0])
	}
	if got[0].Status != StatusVerified {
		t.Fatalf("relative absence = %s (%q), want VERIFIED", got[0].Status, got[0].Reason)
	}
	if got[1].Bound {
		t.Fatalf("absent sub-package was bound: %+v", got[1])
	}
	if got[1].Status != StatusVerified {
		t.Fatalf("unknown sub-package absence = %s (%q), want the measured absence", got[1].Status, got[1].Reason)
	}
}

func TestVerifyClaimsThirdPartyGuard(t *testing.T) {
	newRepo := func(t *testing.T, firstPartyUsesTool bool) string {
		t.Helper()
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	github.com/moby/spdystream v0.2.0
	github.com/third/tool v1.0.0
)
`)
		writeLeanTriageFile(t, repo, "vendor/modules.txt", `# github.com/moby/spdystream v0.2.0
## explicit; go 1.22
github.com/moby/spdystream
# github.com/third/tool v1.0.0
## explicit; go 1.22
github.com/third/tool
`)
		writeLeanTriageFile(t, repo, "vendor/github.com/moby/spdystream/stream.go", `package spdystream

func NewStream() {}
`)
		writeLeanTriageFile(t, repo, "vendor/github.com/third/tool/tool.go", `package tool

import "github.com/moby/spdystream"

func Use() {
	spdystream.NewStream()
}
`)
		main := "package product\n"
		if firstPartyUsesTool {
			main = `package product

import "github.com/third/tool"

var _ = tool.Use
`
		}
		writeLeanTriageFile(t, repo, "main.go", main)
		return repo
	}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "github.com/moby/spdystream",
		ImportPaths: []string{"github.com/moby/spdystream"},
	}}}
	ctx := context.Background()

	verify := func(t *testing.T, repo string) Claim {
		t.Helper()
		env := Env{Repo: repo, Advisory: adv}
		result, hash, err := ExecuteObservation(ctx, env, KindSearch, map[string]any{
			"subject": "github.com/moby/spdystream", "scope": string(ScopeFirstParty),
		})
		if err != nil {
			t.Fatalf("ExecuteObservation: %v", err)
		}
		obs := map[string]Observation{
			"obs-1": {ID: "obs-1", Kind: KindSearch, Args: map[string]any{
				"subject": "github.com/moby/spdystream", "scope": string(ScopeFirstParty),
			}, Result: result, Hash: hash},
		}
		claim := Claim{
			ID: "c1", Role: RoleDecisive, Check: CheckAbsence,
			Subject: "github.com/moby/spdystream", Scope: ScopeFirstParty, Observations: []string{"obs-1"},
		}
		return VerifyClaims(ctx, env, []Claim{claim}, obs)[0]
	}

	got := verify(t, newRepo(t, true))
	if got.Status != StatusRefuted {
		t.Fatalf("guarded absence = %s (%q), want REFUTED", got.Status, got.Reason)
	}
	for _, want := range []string{
		"third-party github.com/third/tool imports github.com/moby/spdystream",
		"vendor/github.com/third/tool/tool.go:3",
		"first-party code imports github.com/third/tool",
		"main.go:3",
		"reachability through github.com/third/tool must be shown or excluded",
	} {
		if !strings.Contains(got.Reason, want) {
			t.Fatalf("reason = %q, want mention of %q", got.Reason, want)
		}
	}

	// Without a first-party import of the third party, the dependency is not
	// a reachability path and the measured absence stands.
	got = verify(t, newRepo(t, false))
	if got.Status != StatusVerified {
		t.Fatalf("absence without first-party use = %s (%q), want VERIFIED", got.Status, got.Reason)
	}
}

func TestVerifyClaimsTransitiveImportSupportGate(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	github.com/moby/spdystream v0.2.0
	github.com/third/tool v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# github.com/moby/spdystream v0.2.0
## explicit; go 1.22
github.com/moby/spdystream
# github.com/third/tool v1.0.0
## explicit; go 1.22
github.com/third/tool
`)
	writeLeanTriageFile(t, repo, "vendor/github.com/third/tool/tool.go", `package tool

import "github.com/moby/spdystream"

var _ = spdystream.NewStream
`)
	writeLeanTriageFile(t, repo, "vendor/github.com/moby/spdystream/stream.go", "package spdystream\n\nfunc NewStream() {}\n")
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "github.com/moby/spdystream",
		ImportPaths: []string{"github.com/moby/spdystream"},
	}}}
	env := Env{Repo: repo, Advisory: adv}
	ctx := context.Background()
	record := func(kind ObservationKind, args map[string]any) Observation {
		t.Helper()
		result, hash, err := ExecuteObservation(ctx, env, kind, args)
		if err != nil {
			t.Fatalf("ExecuteObservation(%s): %v", kind, err)
		}
		return Observation{Kind: kind, Args: args, Result: result, Hash: hash}
	}
	obs := map[string]Observation{
		"subject-match":        record(KindSearch, map[string]any{"subject": "github.com/third/tool", "scope": string(ScopeFirstParty)}),
		"vendor-advisory-path": record(KindSearch, map[string]any{"subject": "github.com/moby/spdystream", "scope": string(ScopeVendor)}),
		"wrong-scope":          record(KindSearch, map[string]any{"subject": "github.com/moby/spdystream", "scope": string(ScopeFirstParty)}),
		"wrong-kind":           record(KindSymbols, map[string]any{"subject": "github.com/third/tool", "scope": string(ScopeVendor)}),
	}
	claims := []Claim{
		{ID: "subject match", Role: RoleDecisive, Check: CheckTransitiveImport, Subject: "github.com/third/tool", Observations: []string{"subject-match"}},
		{ID: "vendor advisory path", Role: RoleDecisive, Check: CheckTransitiveImport, Subject: "github.com/third/tool", Observations: []string{"vendor-advisory-path"}},
		{ID: "scope mismatch", Role: RoleDecisive, Check: CheckTransitiveImport, Subject: "github.com/third/tool", Observations: []string{"wrong-scope"}},
		{ID: "kind mismatch", Role: RoleDecisive, Check: CheckTransitiveImport, Subject: "github.com/third/tool", Observations: []string{"wrong-kind"}},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if len(got) != len(claims) {
		t.Fatalf("claims = %d", len(got))
	}
	for _, i := range []int{0, 1} {
		if got[i].Status != StatusVerified {
			t.Fatalf("%s = %s (%q), want VERIFIED", got[i].ID, got[i].Status, got[i].Reason)
		}
	}
	for _, i := range []int{2, 3} {
		if got[i].Status != StatusUnverified || got[i].Reason != "no cited observation supports this check" {
			t.Fatalf("%s = %s (%q), want unsupported", got[i].ID, got[i].Status, got[i].Reason)
		}
	}
}

func TestVerifyClaimsConcurrent(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	modDir := t.TempDir()
	writeLeanTriageFile(t, modDir, "dep.go", "package vulnlib\n\nfunc Run() {}\n")
	env := Env{Repo: repo, Advisory: &Advisory{
		ID: "CVE-2024-0001",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			Symbols:     []string{"Run"},
			ImportPaths: []string{"example.com/vulnlib"},
		}},
	}, Sources: &ModuleSources{
		Dirs:     map[string]string{"example.com/vulnlib": modDir},
		Versions: map[string]string{"example.com/vulnlib": "v1.0.0"},
	}}
	ctx := context.Background()
	record := func(kind ObservationKind, args map[string]any) Observation {
		t.Helper()
		result, hash, err := ExecuteObservation(ctx, env, kind, args)
		if err != nil {
			t.Fatalf("ExecuteObservation(%s): %v", kind, err)
		}
		return Observation{Kind: kind, Args: args, Result: result, Hash: hash}
	}
	moduleScope := Scope(moduleScopePrefix + "example.com/vulnlib")
	obs := map[string]Observation{
		"obs-1": record(KindSearch, map[string]any{"subject": "Run", "scope": string(ScopeFirstParty)}),
		"obs-2": record(KindSymbols, map[string]any{"subject": "ServeAgent", "scope": string(ScopeFirstParty)}),
		"obs-3": record(KindModules, map[string]any{"path": "example.com/vulnlib"}),
		"obs-4": record(KindRead, map[string]any{"path": "main.go", "start": 1, "end": 20}),
		"obs-5": record(KindSymbols, map[string]any{"subject": "Run", "scope": string(moduleScope)}),
	}
	claims := []Claim{
		{ID: "c1", Role: RoleDecisive, Check: CheckOccurrence, Subject: "Run", Scope: ScopeFirstParty, Observations: []string{"obs-1"}},
		{ID: "c2", Role: RoleDecisive, Check: CheckSymbolPresent, Subject: "ServeAgent", Scope: ScopeFirstParty, Observations: []string{"obs-2"}},
		{ID: "c3", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/vulnlib", Want: "v1.0.0", Observations: []string{"obs-3"}},
		{ID: "c4", Role: RoleDecisive, Check: CheckQuote, Subject: "main.go", Quote: "func ServeAgent", Observations: []string{"obs-4"}},
		{ID: "c5", Role: RoleDecisive, Check: CheckSymbolPresent, Subject: "Run", Scope: moduleScope, Observations: []string{"obs-5"}},
	}

	const workers = 4
	var wg sync.WaitGroup
	problems := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := VerifyClaims(context.Background(), env, claims, obs)
			if len(got) != len(claims) {
				problems <- "claim count changed"
				return
			}
			for _, c := range got {
				if c.Status != StatusVerified {
					problems <- c.ID + ": " + string(c.Status) + " (" + c.Reason + ")"
				}
			}
		}()
	}
	wg.Wait()
	close(problems)
	for problem := range problems {
		t.Errorf("concurrent VerifyClaims: %s", problem)
	}
}

func TestVerifyClaimsFixedCodeSupportGate(t *testing.T) {
	const modPath = "example.com/vulnlib"
	installedDir := t.TempDir()
	fixedDir := t.TempDir()
	writeLeanTriageFile(t, installedDir, "lib.go", "package vulnlib\n\nfunc Gated() {}\n")
	writeLeanTriageFile(t, fixedDir, "lib.go", "package vulnlib\n\nfunc Gated() {}\n")
	sources := &ModuleSources{
		Dirs:          map[string]string{modPath: installedDir},
		Versions:      map[string]string{modPath: "v1.0.0"},
		FixedDirs:     map[string]string{modPath: fixedDir},
		FixedVersions: map[string]string{modPath: "v1.2.0"},
	}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   modPath,
		Symbols:   []string{"Gated"},
	}}}
	env := Env{Sources: sources, Advisory: adv}
	ctx := context.Background()

	measure := func(module, id string) Observation {
		args := map[string]any{"module": module}
		result, hash, err := ExecuteObservation(ctx, env, KindFixCheck, args)
		if err != nil {
			t.Fatalf("ExecuteObservation %s: %v", id, err)
		}
		return Observation{ID: id, Kind: KindFixCheck, Args: args, Result: result, Hash: hash}
	}
	obs := map[string]Observation{
		"obs-1": measure(modPath, "obs-1"),
		"obs-2": measure("example.com/other", "obs-2"),
	}
	claims := []Claim{
		{ID: "c1", Role: RoleDecisive, Check: CheckFixedCodePresent, Subject: modPath, Observations: []string{"obs-1"}},
		{ID: "c2", Role: RoleDecisive, Check: CheckFixedCodePresent, Subject: modPath, Observations: []string{"obs-2"}},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if got[0].Status != StatusVerified {
		t.Fatalf("claim with a matching fixcheck = %s (%q), want VERIFIED", got[0].Status, got[0].Reason)
	}
	if got[1].Status != StatusUnverified || got[1].Reason != "no cited observation supports this check" {
		t.Fatalf("claim with another module's fixcheck = %s (%q), want the support-gate rejection", got[1].Status, got[1].Reason)
	}
}

func TestVerifyClaimsSupportGate(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	env := Env{Repo: repo}
	ctx := context.Background()
	record := func(kind ObservationKind, args map[string]any) Observation {
		t.Helper()
		result, hash, err := ExecuteObservation(ctx, env, kind, args)
		if err != nil {
			t.Fatalf("ExecuteObservation(%s): %v", kind, err)
		}
		return Observation{Kind: kind, Args: args, Result: result, Hash: hash}
	}
	search := record(KindSearch, map[string]any{"subject": "ServeAgent", "scope": "first_party"})
	unrelated := record(KindSearch, map[string]any{"subject": "OtherSymbol", "scope": "first_party"})
	symbols := record(KindSymbols, map[string]any{"subject": "ServeAgent", "scope": "first_party"})
	modules := record(KindModules, map[string]any{"path": "example.com/vulnlib"})
	read := record(KindRead, map[string]any{"path": "main.go", "start": 1, "end": 20})
	obs := map[string]Observation{
		"obs-1": search, "obs-2": unrelated, "obs-3": symbols, "obs-4": modules, "obs-5": read,
	}

	claims := []Claim{
		{ID: "unsupported subject", Role: RoleDecisive, Check: CheckOccurrence, Subject: "ServeAgent", Scope: ScopeFirstParty, Observations: []string{"obs-2"}},
		{ID: "unsupported kind", Role: RoleDecisive, Check: CheckOccurrence, Subject: "ServeAgent", Scope: ScopeFirstParty, Observations: []string{"obs-4"}},
		{ID: "empty observations", Role: RoleDecisive, Check: CheckOccurrence, Subject: "ServeAgent", Scope: ScopeFirstParty},
		{ID: "supported occurrence", Role: RoleDecisive, Check: CheckOccurrence, Subject: "ServeAgent", Scope: ScopeFirstParty, Observations: []string{"obs-1"}},
		{ID: "symbol cited a search", Role: RoleDecisive, Check: CheckSymbolAbsent, Subject: "Missing", Scope: ScopeFirstParty, Observations: []string{"obs-1"}},
		{ID: "supported quote", Role: RoleDecisive, Check: CheckQuote, Subject: "main.go", Quote: "func ServeAgent", Observations: []string{"obs-5"}},
		{ID: "quote cited a search", Role: RoleDecisive, Check: CheckQuote, Subject: "main.go", Quote: "func ServeAgent", Observations: []string{"obs-1"}},
		{ID: "supported module", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/vulnlib", Want: "v1.0.0", Observations: []string{"obs-4"}},
		{ID: "module cited a read", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/vulnlib", Want: "v1.0.0", Observations: []string{"obs-5"}},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if len(got) != len(claims) {
		t.Fatalf("claims = %d, want %d", len(got), len(claims))
	}
	for _, i := range []int{0, 1, 2, 4, 6, 8} {
		if got[i].Status != StatusUnverified {
			t.Fatalf("%s status = %s, want UNVERIFIED", got[i].ID, got[i].Status)
		}
		if got[i].Reason != "no cited observation supports this check" {
			t.Fatalf("%s reason = %q, want support-gate reason", got[i].ID, got[i].Reason)
		}
	}
	for _, i := range []int{3, 5, 7} {
		if got[i].Status != StatusVerified {
			t.Fatalf("%s = %+v, want VERIFIED", got[i].ID, got[i])
		}
	}
	if !strings.Contains(got[5].Reason, "main.go") {
		t.Fatalf("quote reason = %q", got[5].Reason)
	}
}
