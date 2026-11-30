package triage

import (
	"context"
	"encoding/json"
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

// TestVerifyClaimsDiscardsVersionAnnotations pins Q3.2's other half: the
// annotations are output of re-measurement, never model input. A forged claim
// loses them on every early return, and a re-measured claim carries only the
// verifier's own facts.
func TestVerifyClaimsDiscardsVersionAnnotations(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/app

go 1.22

require (
	example.com/vuln v1.2.0
	example.com/replaced v2.0.0
)

replace example.com/replaced v2.0.0 => ../local
`)
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/vuln", Intervals: []VersionInterval{{Introduced: "0", Fixed: "2.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/replaced", Intervals: []VersionInterval{{Introduced: "0", Fixed: "2.0.0"}}},
	}}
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
	modulesVuln := record(KindModules, map[string]any{"path": "example.com/vuln"})
	modulesReplaced := record(KindModules, map[string]any{"path": "example.com/replaced"})
	search := record(KindSearch, map[string]any{"subject": "NothingHere", "scope": string(ScopeFirstParty)})
	tampered := modulesVuln
	tampered.ID = "obs-4"
	if tampered.Hash == "" {
		t.Fatal("modules observation has no hash")
	}
	last := tampered.Hash[len(tampered.Hash)-1]
	replacement := byte('0')
	if last == '0' {
		replacement = '1'
	}
	tampered.Hash = tampered.Hash[:len(tampered.Hash)-1] + string(replacement)
	obs := map[string]Observation{
		"obs-1": modulesVuln,
		"obs-2": search,
		"obs-3": modulesReplaced,
		"obs-4": tampered,
	}

	claims := []Claim{
		{ID: "failed replay", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/vuln", Want: "v1.2.0", Observations: []string{"obs-4"}, VersionStatus: VersionAffected, ReplacedBy: "../forged"},
		{ID: "unsupported citation", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/other", Want: "v1.0.0", Observations: []string{"obs-2"}, VersionStatus: VersionAffected, ReplacedBy: "../forged"},
		{ID: "refuted measurement", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/vuln", Want: "v9.9.9", Observations: []string{"obs-1"}, VersionStatus: VersionNotAffected, ReplacedBy: "../forged"},
		{ID: "verified measurement", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/vuln", Want: "v1.2.0", Observations: []string{"obs-1"}, VersionStatus: VersionNotAffected, ReplacedBy: "../forged"},
		{ID: "replaced measurement", Role: RoleDecisive, Check: CheckModuleVersion, Subject: "example.com/replaced", Want: "v2.0.0", Observations: []string{"obs-3"}, VersionStatus: VersionAffected, ReplacedBy: "../forged"},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if len(got) != len(claims) {
		t.Fatalf("claims = %d, want %d", len(got), len(claims))
	}
	if got[0].Status != StatusUnverified || got[0].Reason != "observation does not replay" {
		t.Fatalf("failed replay = %s (%q), want UNVERIFIED", got[0].Status, got[0].Reason)
	}
	if got[1].Status != StatusUnverified || got[1].Reason != "no cited observation supports this check" {
		t.Fatalf("unsupported citation = %s (%q), want the support-gate rejection", got[1].Status, got[1].Reason)
	}
	for _, i := range []int{0, 1, 2} {
		if got[i].VersionStatus != "" || got[i].ReplacedBy != "" {
			t.Fatalf("claim %q kept annotations on a non-verified result: %+v", got[i].ID, got[i])
		}
	}
	if got[2].Status != StatusRefuted {
		t.Fatalf("refuted measurement = %s, want REFUTED", got[2].Status)
	}
	if got[3].Status != StatusVerified || got[3].VersionStatus != VersionAffected || got[3].ReplacedBy != "" {
		t.Fatalf("verified measurement = %+v, want affected with no replacement", got[3])
	}
	if got[4].Status != StatusVerified || got[4].VersionStatus != VersionNotAffected || got[4].ReplacedBy != "../local" {
		t.Fatalf("replaced measurement = %+v, want not_affected replaced by ../local", got[4])
	}
	if claims[0].VersionStatus != VersionAffected || claims[0].ReplacedBy != "../forged" {
		t.Fatalf("VerifyClaims mutated the input annotations: %+v", claims[0])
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
	// A wrong citation recovers when the shared observation map holds one that
	// measures this claim: the mismatched kind, scope and bare subject are
	// re-cited to the replayed call-site search.
	for _, i := range []int{2, 3, 4} {
		if got[i].Status != StatusVerified {
			t.Fatalf("%s = %s (%q), want VERIFIED after recitation", got[i].ID, got[i].Status, got[i].Reason)
		}
		if len(got[i].Observations) != 1 || got[i].Observations[0] != "obs-live" {
			t.Fatalf("%s observations = %v, want the supporting call-site search", got[i].ID, got[i].Observations)
		}
	}
	// No observation supports a call-site claim for another method name.
	if got[5].Status != StatusUnverified {
		t.Fatalf("%s status = %s, want UNVERIFIED", got[5].ID, got[5].Status)
	}
	if got[5].Reason != "no cited observation supports this check" {
		t.Fatalf("%s reason = %q, want support-gate reason", got[5].ID, got[5].Reason)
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
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/upstream/pkg/verification"
`)
	modDir := t.TempDir()
	writeLeanTriageFile(t, modDir, "dep.go", `package upstream

func Check() {}
`)
	writeLeanTriageFile(t, modDir, "pkg/verification/verify.go", `package verification

func Verify() {}
`)
	writeLeanTriageFile(t, modDir, "pkg/other/other.go", `package other

func Other() {}
`)
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/upstream": modDir},
		Versions: map[string]string{"example.com/upstream": "v1.0.0"},
	}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/upstream",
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
		"obs-full":    record(KindSearch, map[string]any{"subject": "example.com/upstream/pkg/verification", "scope": string(ScopeFirstParty)}),
		"obs-present": record(KindSearch, map[string]any{"subject": "pkg/verification", "scope": string(ScopeFirstParty)}),
		"obs-other":   record(KindSearch, map[string]any{"subject": "pkg/other", "scope": string(ScopeFirstParty)}),
		"obs-missing": record(KindSearch, map[string]any{"subject": "pkg/absent", "scope": string(ScopeFirstParty)}),
	}
	claims := []Claim{
		{ID: "full import occurrence", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: "example.com/upstream/pkg/verification", Scope: ScopeFirstParty, Observations: []string{"obs-full"}},
		{ID: "relative child package", Role: RoleDecisive, Check: CheckAbsence,
			Subject: "pkg/verification", Scope: ScopeFirstParty, Observations: []string{"obs-present"}},
		{ID: "unused sub-package", Role: RoleDecisive, Check: CheckAbsence,
			Subject: "pkg/other", Scope: ScopeFirstParty, Observations: []string{"obs-other"}},
		{ID: "unknown sub-package", Role: RoleDecisive, Check: CheckAbsence,
			Subject: "pkg/absent", Scope: ScopeFirstParty, Observations: []string{"obs-missing"}},
	}

	got := VerifyClaims(ctx, env, claims, obs)
	if len(got) != len(claims) {
		t.Fatalf("claims = %d, want %d", len(got), len(claims))
	}
	// The full import is exercised first: it is a real first-party use, so the
	// relative spelling of the same package is no longer evidence of absence.
	// The quoted predicate sees no complete "pkg/verification" literal, but the
	// raw string occurs inside the full import and the binding must stay off.
	if got[0].Status != StatusVerified {
		t.Fatalf("full import occurrence = %s (%q), want VERIFIED", got[0].Status, got[0].Reason)
	}
	if got[1].Bound {
		t.Fatalf("relative package bound although the full import is present: %+v", got[1])
	}
	if got[1].Status != StatusVerified || !strings.Contains(got[1].Reason, "0 quoted occurrences") {
		t.Fatalf("relative absence = %s (%q), want the quoted absence", got[1].Status, got[1].Reason)
	}
	// A source directory the shorter string never occurs in still binds: the
	// full path cannot occur when the shorter string does not.
	if !got[2].Bound {
		t.Fatalf("unused sub-package was not bound by its source directory: %+v", got[2])
	}
	if got[2].Status != StatusVerified {
		t.Fatalf("unused sub-package absence = %s (%q), want VERIFIED", got[2].Status, got[2].Reason)
	}
	if got[3].Bound {
		t.Fatalf("absent sub-package was bound: %+v", got[3])
	}
	if got[3].Status != StatusVerified {
		t.Fatalf("unknown sub-package absence = %s (%q), want the measured absence", got[3].Status, got[3].Reason)
	}
}

func TestVerifyClaimsThirdPartyGuard(t *testing.T) {
	newRepo := func(t *testing.T, main, toolImport string) string {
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
		writeLeanTriageFile(t, repo, "vendor/github.com/third/tool/tool.go",
			"package tool\n\nimport "+toolImport+"\n\nfunc Use() {\n\tspdystream.NewStream()\n}\n")
		writeLeanTriageFile(t, repo, "main.go", main)
		return repo
	}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "github.com/moby/spdystream",
		ImportPaths: []string{"github.com/moby/spdystream"},
	}}}
	ctx := context.Background()

	verify := func(t *testing.T, env Env, subject string, bound bool) Claim {
		t.Helper()
		args := map[string]any{"subject": subject, "scope": string(ScopeFirstParty)}
		result, hash, err := ExecuteObservation(ctx, env, KindSearch, args)
		if err != nil {
			t.Fatalf("ExecuteObservation: %v", err)
		}
		obs := map[string]Observation{
			"obs-1": {ID: "obs-1", Kind: KindSearch, Args: args, Result: result, Hash: hash},
		}
		claim := Claim{
			ID: "c1", Role: RoleDecisive, Check: CheckAbsence,
			Subject: subject, Scope: ScopeFirstParty, Observations: []string{"obs-1"}, Bound: bound,
		}
		return VerifyClaims(ctx, env, []Claim{claim}, obs)[0]
	}
	assertRefutedAt := func(t *testing.T, got Claim, advisoryPath string) {
		t.Helper()
		if got.Status != StatusRefuted {
			t.Fatalf("guarded absence = %s (%q), want REFUTED", got.Status, got.Reason)
		}
		for _, want := range []string{
			"third-party github.com/third/tool imports " + advisoryPath,
			"vendor/github.com/third/tool/tool.go:3",
			"first-party code imports github.com/third/tool",
			"main.go:3",
			"reachability through github.com/third/tool must be shown or excluded",
		} {
			if !strings.Contains(got.Reason, want) {
				t.Fatalf("reason = %q, want mention of %q", got.Reason, want)
			}
		}
	}

	t.Run("backtick vendor import and a child first-party import refute", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool/sub\"\n",
			"`github.com/moby/spdystream`")
		got := verify(t, Env{Repo: repo, Advisory: adv}, "github.com/moby/spdystream", false)
		assertRefutedAt(t, got, "github.com/moby/spdystream")
	})

	t.Run("exact and last-segment spellings refute the same package", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`github.com/moby/spdystream`")
		env := Env{Repo: repo, Advisory: adv}
		got := verify(t, env, "github.com/moby/spdystream", false)
		assertRefutedAt(t, got, "github.com/moby/spdystream")
		// The entry names an import path, so last-segment, child and parent
		// spellings are not admissible absence subjects and the guard has no
		// candidate.
		for _, subject := range []string{
			"spdystream",
			"github.com/moby/spdystream/spdy",
		} {
			got := verify(t, env, subject, false)
			if got.Status != StatusVerified {
				t.Fatalf("structured shorthand %q = %s (%q), want the unguarded fact", subject, got.Status, got.Reason)
			}
		}
	})

	t.Run("a quoted exact subject reaches the guard", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`github.com/moby/spdystream`")
		got := verify(t, Env{Repo: repo, Advisory: adv}, `"github.com/moby/spdystream"`, false)
		assertRefutedAt(t, got, "github.com/moby/spdystream")
	})

	t.Run("a precise entry does not admit the parent of a listed import", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`github.com/moby/spdystream/wrapper/spdy`")
		parentAdv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "github.com/moby/spdystream/wrapper",
			ImportPaths: []string{"github.com/moby/spdystream/wrapper/spdy"},
		}}}
		got := verify(t, Env{Repo: repo, Advisory: parentAdv}, "github.com/moby/spdystream", false)
		if got.Status != StatusVerified {
			t.Fatalf("precise-entry parent absence = %s (%q), want the unguarded fact", got.Status, got.Reason)
		}
	})

	t.Run("a module-level entry admits and refutes its parent and last segment", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`github.com/moby/spdystream/wrapper/spdy`")
		moduleAdv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "github.com/moby/spdystream/wrapper/spdy",
		}}}
		for _, subject := range []string{
			"github.com/moby/spdystream/wrapper/spdy",
			"spdy",
			"github.com/moby/spdystream/wrapper",
		} {
			got := verify(t, Env{Repo: repo, Advisory: moduleAdv}, subject, false)
			assertRefutedAt(t, got, "github.com/moby/spdystream/wrapper/spdy")
		}
	})

	t.Run("a module-level entry admits and refutes a relative child", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`github.com/moby/spdystream`")
		moduleLevel := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "github.com/moby/spdystream",
		}}}
		for _, subject := range []string{
			"github.com/moby/spdystream/spdy",
			"spdystream/spdy",
		} {
			got := verify(t, Env{Repo: repo, Advisory: moduleLevel}, subject, false)
			assertRefutedAt(t, got, "github.com/moby/spdystream")
		}
	})

	t.Run("an ambiguous last segment refutes on the imported advisory path", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`example.com/two/stream`")
		twoAdv := &Advisory{Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/one/stream"},
			{Ecosystem: "Go", Package: "example.com/two/stream"},
		}}
		got := verify(t, Env{Repo: repo, Advisory: twoAdv}, "stream", false)
		assertRefutedAt(t, got, "example.com/two/stream")
		if strings.Contains(got.Reason, "imports example.com/one/stream") {
			t.Fatalf("reason named the unimported advisory path: %q", got.Reason)
		}
	})

	t.Run("a source-bound relative directory refutes through its owning module", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`example.com/two`")
		oneDir := t.TempDir()
		writeLeanTriageFile(t, oneDir, "other/other.go", "package other\n\nfunc Other() {}\n")
		twoDir := t.TempDir()
		writeLeanTriageFile(t, twoDir, "pkg/verification/verify.go", "package verification\n\nfunc Verify() {}\n")
		sources := &ModuleSources{
			Dirs: map[string]string{
				"example.com/one": oneDir,
				"example.com/two": twoDir,
			},
			Versions: map[string]string{
				"example.com/one": "v1.0.0",
				"example.com/two": "v1.0.0",
			},
		}
		twoAdv := &Advisory{Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/one"},
			{Ecosystem: "Go", Package: "example.com/two"},
		}}
		got := verify(t, Env{Repo: repo, Advisory: twoAdv, Sources: sources}, "pkg/verification", false)
		assertRefutedAt(t, got, "example.com/two")
		if !got.Bound {
			t.Fatalf("the relative subject was not bound by source layout: %+v", got)
		}
		if strings.Contains(got.Reason, "imports example.com/one") {
			t.Fatalf("reason named the wrong owning module: %q", got.Reason)
		}
	})

	t.Run("a bound relative subject without source ownership refutes nothing", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`example.com/two`")
		oneDir := t.TempDir()
		writeLeanTriageFile(t, oneDir, "other/other.go", "package other\n\nfunc Other() {}\n")
		twoDir := t.TempDir()
		writeLeanTriageFile(t, twoDir, "other/other.go", "package other\n\nfunc Other() {}\n")
		sources := &ModuleSources{
			Dirs: map[string]string{
				"example.com/one": oneDir,
				"example.com/two": twoDir,
			},
			Versions: map[string]string{
				"example.com/one": "v1.0.0",
				"example.com/two": "v1.0.0",
			},
		}
		twoAdv := &Advisory{Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/one"},
			{Ecosystem: "Go", Package: "example.com/two"},
		}}
		// The model may claim a measurement the binder never made; VerifyClaims
		// clears the decoded flag before binding, and the guard re-executes
		// source ownership and maps no path.
		got := verify(t, Env{Repo: repo, Advisory: twoAdv, Sources: sources}, "pkg/absent", true)
		if got.Status != StatusVerified {
			t.Fatalf("forged binding refuted a measured absence: %s (%q)", got.Status, got.Reason)
		}
		if got.Bound {
			t.Fatalf("a model-supplied Bound survived verification: %+v", got)
		}
		if !strings.Contains(got.Reason, "0 quoted occurrences") {
			t.Fatalf("reason = %q, want the measured quoted absence", got.Reason)
		}
	})

	t.Run("an exact non-importable advisory path stays guarded", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`github.com/moby/spdystream/plugin/gen`")
		nonImportable := &Advisory{Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "github.com/moby/spdystream",
			ImportPaths: []string{"github.com/moby/spdystream/plugin/gen"},
		}}}
		got := verify(t, Env{Repo: repo, Advisory: nonImportable},
			"github.com/moby/spdystream/plugin/gen", false)
		assertRefutedAt(t, got, "github.com/moby/spdystream/plugin/gen")
	})

	t.Run("a first-party sibling prefix is not a dependency use", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/toolkit\"\n",
			"`github.com/moby/spdystream`")
		got := verify(t, Env{Repo: repo, Advisory: adv}, "github.com/moby/spdystream", false)
		if got.Status != StatusVerified {
			t.Fatalf("sibling import = %s (%q), want the measured absence to stand", got.Status, got.Reason)
		}
	})

	t.Run("a vendor child import is not the advisory package", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`github.com/moby/spdystream/stream`")
		got := verify(t, Env{Repo: repo, Advisory: adv}, "github.com/moby/spdystream", false)
		if got.Status != StatusVerified {
			t.Fatalf("vendor child import = %s (%q), want no refutation", got.Status, got.Reason)
		}
	})

	t.Run("without a first-party use the absence stands", func(t *testing.T) {
		repo := newRepo(t, "package product\n", "`github.com/moby/spdystream`")
		got := verify(t, Env{Repo: repo, Advisory: adv}, "github.com/moby/spdystream", false)
		if got.Status != StatusVerified {
			t.Fatalf("absence without first-party use = %s (%q), want VERIFIED", got.Status, got.Reason)
		}
	})

	t.Run("an incomplete vendor scan refutes nothing", func(t *testing.T) {
		repo := newRepo(t,
			"package product\n\nimport \"github.com/third/tool\"\n",
			"`github.com/moby/spdystream`")
		writeLeanTriageFile(t, repo, "vendor/github.com/third/tool/pad.go",
			strings.Repeat("// pad\n", scanMaxFileBytes/7+10))
		got := verify(t, Env{Repo: repo, Advisory: adv}, "github.com/moby/spdystream", false)
		if got.Status != StatusUnverified ||
			!strings.Contains(got.Reason, "third-party guard incomplete: 1 files skipped") {
			t.Fatalf("incomplete vendor scan = %s (%q), want UNVERIFIED", got.Status, got.Reason)
		}
	})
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
	// Wrong citations recover from the shared map: the vendor search of the
	// advisory path and the first-party search of the dependency both measure
	// the claim; the lowest id wins.
	for _, i := range []int{0, 1, 2, 3} {
		if got[i].Status != StatusVerified {
			t.Fatalf("%s = %s (%q), want VERIFIED", got[i].ID, got[i].Status, got[i].Reason)
		}
	}
	for _, i := range []int{2, 3} {
		if len(got[i].Observations) != 1 || got[i].Observations[0] != "subject-match" {
			t.Fatalf("%s observations = %v, want the lowest supporting id", got[i].ID, got[i].Observations)
		}
	}

	// A claim whose subject and advisory have no supporting observation stays
	// unsupported: recitation never invents evidence.
	none := VerifyClaims(ctx, env, []Claim{{
		ID: "no support", Role: RoleDecisive, Check: CheckTransitiveImport,
		Subject: "github.com/other/tool", Observations: []string{"wrong-scope"},
	}}, map[string]Observation{
		"wrong-kind":  obs["wrong-kind"],
		"wrong-scope": obs["wrong-scope"],
	})
	if len(none) != 1 || none[0].Status != StatusUnverified ||
		none[0].Reason != "no cited observation supports this check" {
		t.Fatalf("unsupported transitive claim = %+v", none)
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
		{ID: "c3", Role: RoleDecisive, Check: CheckFixedCodePresent, Subject: "example.com/absent", Observations: []string{"obs-2"}},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if got[0].Status != StatusVerified {
		t.Fatalf("claim with a matching fixcheck = %s (%q), want VERIFIED", got[0].Status, got[0].Reason)
	}
	// Another module's fixcheck still replays and the shared map holds the
	// matching one, so the citation is corrected rather than the claim faked.
	if got[1].Status != StatusVerified || len(got[1].Observations) != 1 || got[1].Observations[0] != "obs-1" {
		t.Fatalf("claim with another module's fixcheck = %+v, want recitation to obs-1", got[1])
	}
	// Nothing measures a module the observations do not cover.
	if got[2].Status != StatusUnverified || got[2].Reason != "no cited observation supports this check" {
		t.Fatalf("claim without any fixcheck = %s (%q), want the support-gate rejection", got[2].Status, got[2].Reason)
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
		{ID: "quote no observation holds", Role: RoleDecisive, Check: CheckQuote, Subject: "main.go", Quote: "not in any measured excerpt", Observations: []string{"obs-1"}},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if len(got) != len(claims) {
		t.Fatalf("claims = %d, want %d", len(got), len(claims))
	}
	// A replayable but mismatched citation recovers from the same map.
	for _, i := range []int{0, 1, 2} {
		if got[i].Status != StatusVerified || len(got[i].Observations) != 1 || got[i].Observations[0] != "obs-1" {
			t.Fatalf("%s = %+v, want recitation to the supporting search", got[i].ID, got[i])
		}
	}
	if got[6].Status != StatusVerified || got[6].Observations[0] != "obs-5" {
		t.Fatalf("%s = %+v, want recitation to the read observation", got[6].ID, got[6])
	}
	if got[8].Status != StatusVerified || got[8].Observations[0] != "obs-4" {
		t.Fatalf("%s = %+v, want recitation to the modules observation", got[8].ID, got[8])
	}
	// Genuine gaps stay unsupported: no observation measures the symbol, and
	// no read result contains the quoted text.
	for _, i := range []int{4, 9} {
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

// TestVerifyClaimsRecitation pins Q2's recovery rule: a citation that replays
// but does not measure the claim is replaced by the lowest-id observation that
// does and replays. A broken original citation never recovers, and a quoted
// subject supports only the search and symbols spellings.
func TestVerifyClaimsRecitation(t *testing.T) {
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
	search := func(subject, scope string) Observation {
		return record(KindSearch, map[string]any{"subject": subject, "scope": scope})
	}
	withID := func(o Observation, id string) Observation {
		o.ID = id
		return o
	}
	broken := func(o Observation, id string) Observation {
		o = withID(o, id)
		last := o.Hash[len(o.Hash)-1]
		replacement := byte('0')
		if last == '0' {
			replacement = '1'
		}
		o.Hash = o.Hash[:len(o.Hash)-1] + string(replacement)
		return o
	}

	serveAgent := search("ServeAgent", "first_party")
	run := search("Run", "first_party")
	other := search("OtherSymbol", "first_party")
	quotedSearch := search(`"example.com/vulnlib"`, "first_party")
	quotedSymbols := record(KindSymbols, map[string]any{"subject": `"ServeAgent"`, "scope": "first_party"})
	obs := map[string]Observation{
		"obs-1": broken(serveAgent, "obs-1"),
		"obs-2": withID(run, "obs-2"),
		"obs-3": withID(serveAgent, "obs-3"),
		"obs-4": withID(other, "obs-4"),
		"obs-5": withID(serveAgent, "obs-5"),
		"obs-6": withID(quotedSymbols, "obs-6"),
		"obs-7": withID(quotedSearch, "obs-7"),
		"obs-9": broken(run, "obs-9"),
	}
	claims := []Claim{
		{ID: "wrong but replayable", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: "Run", Scope: ScopeFirstParty, Observations: []string{"obs-4"}},
		{ID: "empty citations", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: "Run", Scope: ScopeFirstParty},
		{ID: "two eligible ids", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: "ServeAgent", Scope: ScopeFirstParty, Observations: []string{"obs-4"}},
		{ID: "quoted search subject", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: "example.com/vulnlib", Scope: ScopeFirstParty, Observations: []string{"obs-7"}},
		{ID: "quoted symbols subject", Role: RoleDecisive, Check: CheckSymbolPresent,
			Subject: "ServeAgent", Scope: ScopeFirstParty, Observations: []string{"obs-6"}},
		{ID: "no support", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: "MissingSymbol", Scope: ScopeFirstParty, Observations: []string{"obs-4"}},
		{ID: "broken original", Role: RoleDecisive, Check: CheckOccurrence,
			Subject: "Run", Scope: ScopeFirstParty, Observations: []string{"obs-9"}},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if len(got) != len(claims) {
		t.Fatalf("claims = %d, want %d", len(got), len(claims))
	}

	for _, tc := range []struct {
		index int
		id    string
	}{
		{0, "obs-2"},
		{1, "obs-2"},
		{2, "obs-3"}, // obs-1 is lower but its hash does not replay
	} {
		if got[tc.index].Status != StatusVerified {
			t.Fatalf("%s = %s (%q), want VERIFIED after recitation",
				got[tc.index].ID, got[tc.index].Status, got[tc.index].Reason)
		}
		if len(got[tc.index].Observations) != 1 || got[tc.index].Observations[0] != tc.id {
			t.Fatalf("%s observations = %v, want [%s]",
				got[tc.index].ID, got[tc.index].Observations, tc.id)
		}
	}

	// A quoted spelling is accepted for a search subject and a symbols
	// subject; the claim itself is still measured by CheckClaim.
	if got[3].Status != StatusVerified {
		t.Fatalf("%s = %s (%q), want VERIFIED", got[3].ID, got[3].Status, got[3].Reason)
	}
	if len(got[3].Observations) != 1 || got[3].Observations[0] != "obs-7" {
		t.Fatalf("%s observations = %v, want the cited quoted search", got[3].ID, got[3].Observations)
	}
	if got[4].Status != StatusVerified {
		t.Fatalf("%s = %s (%q), want VERIFIED", got[4].ID, got[4].Status, got[4].Reason)
	}
	if len(got[4].Observations) != 1 || got[4].Observations[0] != "obs-6" {
		t.Fatalf("%s observations = %v, want the cited quoted symbols", got[4].ID, got[4].Observations)
	}

	if got[5].Status != StatusUnverified || got[5].Reason != "no cited observation supports this check" {
		t.Fatalf("%s = %+v, want the support-gate rejection", got[5].ID, got[5])
	}
	if len(got[5].Observations) != 1 || got[5].Observations[0] != "obs-4" {
		t.Fatalf("%s citations changed without support: %v", got[5].ID, got[5].Observations)
	}

	// A broken original citation fails the claim before any re-citation, even
	// though obs-2 supports it.
	if got[6].Status != StatusUnverified || got[6].Reason != "observation does not replay" {
		t.Fatalf("%s = %+v, want the replay failure", got[6].ID, got[6])
	}
	if len(got[6].Observations) != 1 || got[6].Observations[0] != "obs-9" {
		t.Fatalf("%s citations changed after a failed replay: %v", got[6].ID, got[6].Observations)
	}

	if claims[0].Observations[0] != "obs-4" || claims[2].Observations[0] != "obs-4" {
		t.Fatalf("VerifyClaims mutated its input: %+v", claims)
	}
}

func TestVerifyClaimsQuotedSubjectMeasuresBarePath(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n")
	writeLeanTriageFile(t, repo, "main.go", "package product\n\nimport \"example.com/vulnlib\"\n")
	env := Env{Repo: repo}
	ctx := context.Background()
	args := map[string]any{"subject": `"example.com/vulnlib"`, "scope": string(ScopeFirstParty)}
	result, hash, err := ExecuteObservation(ctx, env, KindSearch, args)
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	obs := map[string]Observation{
		"obs-1": {ID: "obs-1", Kind: KindSearch, Args: args, Result: result, Hash: hash},
	}
	claims := []Claim{{
		ID: "c1", Role: RoleDecisive, Check: CheckAbsence,
		Subject: `"example.com/vulnlib"`, Scope: ScopeFirstParty, Observations: []string{"obs-1"},
	}}
	got := VerifyClaims(ctx, env, claims, obs)[0]
	if got.Status != StatusRefuted {
		t.Fatalf("quoted absence of an imported path = %s (%q), want REFUTED", got.Status, got.Reason)
	}
	if got.Subject != "example.com/vulnlib" {
		t.Fatalf("subject = %q, want the measured bare path", got.Subject)
	}
	if claims[0].Subject != `"example.com/vulnlib"` {
		t.Fatalf("VerifyClaims mutated its input subject: %q", claims[0].Subject)
	}
}

func TestVerifyGeneratedCodeSupport(t *testing.T) {
	f := newGeneratedFixture(t)
	ctx := context.Background()
	generated, hash, err := ExecuteObservation(ctx, f.env, KindGenerated, map[string]any{"dependency": f.dependency})
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	search, searchHash, err := ExecuteObservation(ctx, f.env, KindSearch, map[string]any{"subject": f.dependency, "scope": string(ScopeFirstParty)})
	if err != nil {
		t.Fatalf("ExecuteObservation search: %v", err)
	}
	obs := map[string]Observation{
		"obs-1": {Kind: KindGenerated, Args: map[string]any{"dependency": f.dependency}, Result: generated, Hash: hash},
		"obs-2": {Kind: KindSearch, Args: map[string]any{"subject": f.dependency, "scope": string(ScopeFirstParty)}, Result: search, Hash: searchHash},
	}
	claims := []Claim{
		{ID: "c1", Role: RoleDecisive, Check: CheckGeneratedCode, Subject: f.dependency, Observations: []string{"obs-1"}},
		{ID: "c2", Role: RoleDecisive, Check: CheckGeneratedCode, Subject: "example.com/other", Observations: []string{"obs-1"}},
		{ID: "c3", Role: RoleDecisive, Check: CheckGeneratedCode, Subject: f.dependency, Observations: []string{"obs-2"}},
	}
	got := VerifyClaims(ctx, f.env, claims, obs)
	if got[0].Status != StatusVerified {
		t.Fatalf("generated claim = %s (%q), want VERIFIED", got[0].Status, got[0].Reason)
	}
	if len(got[0].generatedModules) != 1 || got[0].generatedModules[0] != f.module {
		t.Fatalf("verified claim modules = %v", got[0].generatedModules)
	}
	if got[1].Status != StatusUnverified || !strings.Contains(got[1].Reason, "no cited observation supports") {
		t.Fatalf("wrong-dependency claim = %+v, want the support rejection", got[1])
	}
	// With no generated observation in the map there is nothing to re-cite,
	// so the search citation stays unsupported.
	wrongKind := VerifyClaims(ctx, f.env, []Claim{claims[2]}, map[string]Observation{"obs-2": obs["obs-2"]})
	if len(wrongKind) != 1 || wrongKind[0].Status != StatusUnverified || !strings.Contains(wrongKind[0].Reason, "no cited observation supports") {
		t.Fatalf("wrong-kind claim = %+v, want the support rejection", wrongKind)
	}

	// A mutated snapshot is not the measured one: the recorded hash no
	// longer replays, so the claim cannot verify.
	f.writeArtifact(t, generatedFixedLine)
	got = VerifyClaims(ctx, f.env, []Claim{{ID: "c4", Role: RoleDecisive, Check: CheckGeneratedCode, Subject: f.dependency, Observations: []string{"obs-1"}}}, obs)
	if len(got) != 1 || got[0].Status != StatusUnverified || got[0].Reason != "observation does not replay" {
		t.Fatalf("mutated claim = %+v, want the replay failure", got)
	}

	// Category-aware verification refuses a decisive generated_code for a
	// negative category, and still verifies it for vulnerable.
	f = newGeneratedFixture(t)
	generated, hash, err = ExecuteObservation(ctx, f.env, KindGenerated, map[string]any{"dependency": f.dependency})
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	obs = map[string]Observation{
		"obs-1": {Kind: KindGenerated, Args: map[string]any{"dependency": f.dependency}, Result: generated, Hash: hash},
	}
	claim := Claim{ID: "c5", Role: RoleDecisive, Check: CheckGeneratedCode, Subject: f.dependency, Observations: []string{"obs-1"}}
	negative := verifyClaimsForCategory(ctx, f.env, CategoryCodeNotPresent, []Claim{claim}, obs)
	if len(negative) != 1 || negative[0].Status != StatusUnverified || negative[0].Reason != "generated_code supports no negative category" {
		t.Fatalf("negative-category generated claim = %+v, want the category rejection", negative)
	}
	if len(negative[0].generatedModules) != 0 {
		t.Fatalf("negative-category claim retained modules: %v", negative[0].generatedModules)
	}
	positive := verifyClaimsForCategory(ctx, f.env, CategoryVulnerable, []Claim{claim}, obs)
	if len(positive) != 1 || positive[0].Status != StatusVerified {
		t.Fatalf("vulnerable-category generated claim = %+v, want VERIFIED", positive)
	}
}

func TestVerifyReleaseCheckSupport(t *testing.T) {
	const alphaMod = "example.com/alpha"
	const betaMod = "example.com/beta"
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/alpha v1.0.0
	example.com/beta v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/alpha v1.0.0
## explicit; go 1.22
example.com/alpha
# example.com/beta v1.0.0
## explicit; go 1.22
example.com/beta
`)
	alphaBody := "package alpha\n\nfunc Same() {}\n"
	betaBody := "package beta\n\nfunc Same() {}\n"
	writeLeanTriageFile(t, repo, "vendor/example.com/alpha/lib.go", alphaBody)
	writeLeanTriageFile(t, repo, "vendor/example.com/beta/lib.go", betaBody)
	alphaRelease := t.TempDir()
	writeLeanTriageFile(t, alphaRelease, "lib.go", alphaBody)
	betaRelease := t.TempDir()
	writeLeanTriageFile(t, betaRelease, "lib.go", "package beta\n\nfunc Changed() {}\n")
	sources := &ModuleSources{ReleaseDirs: map[string]string{
		alphaMod + "@v1.0.0": alphaRelease,
		betaMod + "@v1.0.0":  betaRelease,
	}}
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: alphaMod, ImportPaths: []string{alphaMod}, Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}}},
		{Ecosystem: "Go", Package: betaMod, ImportPaths: []string{betaMod}, Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}}},
	}}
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
		"obs-1": record(KindReleaseCheck, map[string]any{"module": alphaMod}),
		"obs-2": record(KindReleaseCheck, map[string]any{"module": betaMod}),
		"obs-3": record(KindFixCheck, map[string]any{"module": alphaMod}),
		"obs-4": record(KindFixCheck, map[string]any{"module": "example.com/absent"}),
	}
	claims := []Claim{
		{ID: "c1", Role: RoleDecisive, Check: CheckReleaseCodeMatches, Subject: alphaMod, Observations: []string{"obs-1"}},
		{ID: "c2", Role: RoleDecisive, Check: CheckReleaseCodeMatches, Subject: alphaMod, Observations: []string{"obs-2"}},
		{ID: "c3", Role: RoleDecisive, Check: CheckReleaseCodeMatches, Subject: alphaMod, Observations: []string{"obs-3"}},
		{ID: "c4", Role: RoleDecisive, Check: CheckReleaseCodeMatches, Subject: "example.com/absent", Observations: []string{"obs-4"}},
	}
	got := VerifyClaims(ctx, env, claims, obs)
	if got[0].Status != StatusVerified {
		t.Fatalf("claim with a matching releasecheck = %s (%q), want VERIFIED", got[0].Status, got[0].Reason)
	}
	// Another module's releasecheck replays but measures the wrong module; the
	// shared map holds the matching one, so the citation is corrected rather
	// than the claim faked.
	if got[1].Status != StatusVerified || len(got[1].Observations) != 1 || got[1].Observations[0] != "obs-1" {
		t.Fatalf("claim citing another module's releasecheck = %+v, want recitation to obs-1", got[1])
	}
	// A fixcheck for the same module is a different measurement: only the
	// releasecheck supplies support.
	if got[2].Status != StatusVerified || got[2].Observations[0] != "obs-1" {
		t.Fatalf("claim citing the module's fixcheck = %+v, want recitation to obs-1", got[2])
	}
	if got[3].Status != StatusUnverified || got[3].Reason != "no cited observation supports this check" {
		t.Fatalf("claim without any releasecheck = %s (%q), want the support-gate rejection", got[3].Status, got[3].Reason)
	}

	// With only another module's releasecheck in the map there is nothing to
	// re-cite, so the claim stays unsupported.
	onlyAlpha := map[string]Observation{"obs-1": obs["obs-1"]}
	wrong := VerifyClaims(ctx, env, []Claim{
		{ID: "c5", Role: RoleDecisive, Check: CheckReleaseCodeMatches, Subject: betaMod, Observations: []string{"obs-1"}},
	}, onlyAlpha)
	if wrong[0].Status != StatusUnverified || wrong[0].Reason != "no cited observation supports this check" {
		t.Fatalf("wrong-module-only citation = %s (%q), want the support-gate rejection", wrong[0].Status, wrong[0].Reason)
	}

	// Once the snapshot changes, the recorded measurement no longer replays:
	// the claim fails on the citation, never on a re-measured match.
	writeLeanTriageFile(t, repo, "vendor/example.com/alpha/lib.go", "package alpha\n\nfunc Patched() {}\n")
	changed := VerifyClaims(ctx, env, []Claim{
		{ID: "c6", Role: RoleDecisive, Check: CheckReleaseCodeMatches, Subject: alphaMod, Observations: []string{"obs-1"}},
	}, obs)
	if changed[0].Status != StatusUnverified || changed[0].Reason != "observation does not replay" {
		t.Fatalf("changed snapshot = %s (%q), want a failed replay", changed[0].Status, changed[0].Reason)
	}
	writeLeanTriageFile(t, repo, "vendor/example.com/alpha/lib.go", alphaBody)
}

// gateFixture writes the supplied first-party files into a vendored product
// and records one whole-file read observation for each Go file. The gate tests
// use only literal Bool/BoolP registrations and literal GetBool conditions.
func gateFixture(t *testing.T, files map[string]string) (Env, map[string]Observation) {
	t.Helper()
	repo := reachingVendoredRepo(t)
	for path, content := range files {
		writeLeanTriageFile(t, repo, path, content)
	}
	adv := reachingVulnAdvisory()
	env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}
	ctx := context.Background()
	obs := map[string]Observation{}
	for path := range files {
		if !strings.HasSuffix(path, ".go") {
			continue
		}
		id := gateObsID(path)
		args := map[string]any{"path": path, "start": 1, "end": 240}
		result, hash, err := ExecuteObservation(ctx, env, KindRead, args)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		obs[id] = Observation{ID: id, Kind: KindRead, Args: args, Result: result, Hash: hash}
	}
	return env, obs
}

func gateObsID(path string) string {
	return strings.TrimSuffix(strings.ReplaceAll(path, "/", "-"), ".go")
}

func gateQuoteClaim(id, path, text string) Claim {
	return Claim{ID: id, Role: RoleDecisive, Check: CheckQuote, Subject: path, Quote: text, Observations: []string{gateObsID(path)}}
}

const gateFalseRegistration = `package product

import "flag"

var Enable = flag.Bool("feature", false, "")
`

func TestVerifyGateQuote(t *testing.T) {
	ctx := context.Background()
	gateMain := func(body string) string {
		return `package product

import "example.com/vulnlib"

func Reach() {
` + body + `
}
`
	}
	gatedBody := `	if flag.GetBool("feature") {
		vuln.Run()
	}`
	cases := []struct {
		name  string
		files map[string]string
		path  string
		text  string
		gate  bool
	}{
		{
			name: "getbool condition and sibling false registration",
			files: map[string]string{
				"main.go":  gateMain(gatedBody),
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: true,
		},
		{
			name: "full if header does not identify the condition expression",
			files: map[string]string{
				"main.go":  gateMain(gatedBody),
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `if flag.GetBool("feature") {`, gate: false,
		},
		{
			name: "registration quote",
			files: map[string]string{
				"main.go":  gateMain(gatedBody),
				"flags.go": gateFalseRegistration,
			},
			path: "flags.go", text: `flag.Bool("feature", false, "")`, gate: true,
		},
		{
			name: "registration key quote",
			files: map[string]string{
				"main.go":  gateMain(gatedBody),
				"flags.go": gateFalseRegistration,
			},
			path: "flags.go", text: `"feature"`, gate: true,
		},
		{
			name: "boolp registration",
			files: map[string]string{
				"main.go": gateMain(gatedBody),
				"flags.go": `package product

import "flag"

var Enable = flag.BoolP("feature", "f", false, "")
`,
			},
			path: "flags.go", text: `flag.BoolP("feature", "f", false, "")`, gate: true,
		},
		{
			name: "config-package registration",
			files: map[string]string{
				"main.go": `package product

import (
	"example.com/product/config"
	"example.com/vulnlib"
)

func Reach() {
	if config.GetBool("feature") {
		vuln.Run()
	}
}
`,
				"config/config.go": `package config

import "flag"

var Enable = flag.Bool("feature", false, "")
`,
			},
			path: "main.go", text: `config.GetBool("feature")`, gate: true,
		},
		{
			name: "every depth-zero function gated",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func ReachA() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}

func ReachB() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: true,
		},
		{
			name: "second reaching function unconditional",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func ReachA() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}

func ReachB() {
	vuln.Run()
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "else branch",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if flag.GetBool("feature") {
		_ = true
	} else {
		vuln.Run()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "call outside the if",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if flag.GetBool("feature") {
		_ = true
	}
	vuln.Run()
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "call on the same line outside the if",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if flag.GetBool("feature") {
		_ = true
	}; vuln.Run()
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "inverted GetBool condition",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if !flag.GetBool("feature") {
		vuln.Run()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `!flag.GetBool("feature")`, gate: false,
		},
		{
			name: "registration quote over an inverted condition",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if !flag.GetBool("feature") {
		vuln.Run()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "flags.go", text: `flag.Bool("feature", false, "")`, gate: false,
		},
		{
			name: "GetBool compared to false",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if flag.GetBool("feature") == false {
		vuln.Run()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature") == false`, gate: false,
		},
		{
			name: "GetBool conjunct with a literal",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if flag.GetBool("feature") && true {
		vuln.Run()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature") && true`, gate: true,
		},
		{
			name: "default true",
			files: map[string]string{
				"main.go": gateMain(gatedBody),
				"flags.go": `package product

import "flag"

var Enable = flag.Bool("feature", true, "")
`,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "unknown default",
			files: map[string]string{
				"main.go": gateMain(gatedBody),
				"flags.go": `package product

import "flag"

var Enable = flag.Bool("feature", computedDefault(), "")
`,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "named constant key",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if flag.GetBool(KeyFeature) {
		vuln.Run()
	}
}
`,
				"flags.go": `package product

import "flag"

const KeyFeature = "feature"

var Enable = flag.Bool(KeyFeature, false, "")
`,
			},
			path: "main.go", text: `flag.GetBool(KeyFeature)`, gate: false,
		},
		{
			name: "parameter shadowing the flag name",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach(enabled bool) {
	if enabled {
		vuln.Run()
	}
}
`,
				"flags.go": `package product

import "flag"

var enabled = flag.Bool("enabled", false, "")
`,
			},
			path: "main.go", text: "enabled", gate: false,
		},
		{
			name: "switch never qualifies",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	switch flag.GetBool("feature") {
	case false:
		fallthrough
	case true:
		vuln.Run()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "caller frame never qualifies",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Root() {
	vuln.Run()
}

func Caller() {
	if flag.GetBool("feature") {
		Root()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "GetBool through a variable",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if flag.GetBool(keyVar) {
		vuln.Run()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool(keyVar)`, gate: false,
		},
		{
			name: "GetBool with more than one argument",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if flag.GetBool("feature", true) {
		vuln.Run()
	}
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature", true)`, gate: false,
		},
		{
			name: "key mismatch",
			files: map[string]string{
				"main.go": gateMain(gatedBody),
				"flags.go": `package product

import "flag"

var Enable = flag.Bool("other", false, "")
`,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "registration with no gating if",
			files: map[string]string{
				"main.go":  gateMain(`	vuln.Run()`),
				"flags.go": gateFalseRegistration,
			},
			path: "flags.go", text: `flag.Bool("feature", false, "")`, gate: false,
		},
		{
			name: "fourth reaching function is ungated",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func ReachA() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}

func ReachB() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}

func ReachC() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}

func ReachD() {
	vuln.Run()
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "registration requires every reaching function",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func ReachA() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}

func ReachB() {
	vuln.Run()
}
`,
				"flags.go": gateFalseRegistration,
			},
			path: "flags.go", text: `flag.Bool("feature", false, "")`, gate: false,
		},
		{
			name: "named constant registration",
			files: map[string]string{
				"main.go": `package product

import "example.com/vulnlib"

func Reach() {
	if flag.GetBool(KeyFeature) {
		vuln.Run()
	}
}
`,
				"flags.go": `package product

import "flag"

const KeyFeature = "feature"

var Enable = flag.Bool(KeyFeature, false, "")
`,
			},
			path: "flags.go", text: `flag.Bool(KeyFeature, false, "")`, gate: false,
		},
		{
			name: "same key false in one package and true in another",
			files: map[string]string{
				"main.go":  gateMain(gatedBody),
				"flags.go": gateFalseRegistration,
				"other/flags.go": `package other

import "flag"

var Enable = flag.Bool("feature", true, "")
`,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "same key registration quote with a conflicting true default",
			files: map[string]string{
				"main.go":  gateMain(gatedBody),
				"flags.go": gateFalseRegistration,
				"other/flags.go": `package other

import "flag"

var Enable = flag.Bool("feature", true, "")
`,
			},
			path: "flags.go", text: `flag.Bool("feature", false, "")`, gate: false,
		},
		{
			name: "BoolP default outside the positional slot",
			files: map[string]string{
				"main.go": gateMain(gatedBody),
				"flags.go": `package product

import "flag"

var Enable = flag.BoolP("feature", false, "usage", "")
`,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "BoolP non-literal default",
			files: map[string]string{
				"main.go": gateMain(gatedBody),
				"flags.go": `package product

import "flag"

var Enable = flag.BoolP("feature", "", computedDefault(), "")
`,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "gated direct call beside ungated dependency route",
			files: map[string]string{
				"main.go": `package product

import (
	"flag"

	"example.com/vulnlib"
	"example.com/wrap"
)

var Enable = flag.Bool("feature", false, "")

func Direct() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}

func ViaDependency() {
	wrap.Use()
}
`,
				"vendor/example.com/wrap/wrap.go": `package wrap

import "example.com/vulnlib"

func Use() { vuln.Run() }
`,
			},
			path: "main.go", text: `flag.GetBool("feature")`, gate: false,
		},
		{
			name: "registration quote beside ungated dependency route",
			files: map[string]string{
				"main.go": `package product

import (
	"flag"

	"example.com/vulnlib"
	"example.com/wrap"
)

var Enable = flag.Bool("feature", false, "")

func Direct() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}

func ViaDependency() {
	wrap.Use()
}
`,
				"vendor/example.com/wrap/wrap.go": `package wrap

import "example.com/vulnlib"

func Use() { vuln.Run() }
`,
			},
			path: "main.go", text: `flag.Bool("feature", false, "")`, gate: false,
		},
		{
			name: "registration default true quote",
			files: map[string]string{
				"main.go": gateMain(gatedBody),
				"flags.go": `package product

import "flag"

var Enable = flag.Bool("feature", true, "")
`,
			},
			path: "flags.go", text: `flag.Bool("feature", true, "")`, gate: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, obs := gateFixture(t, tc.files)
			claims := verifyClaimsForCategory(ctx, env, CategoryRequiresConfiguration, []Claim{gateQuoteClaim(tc.name, tc.path, tc.text)}, obs)
			if len(claims) != 1 || claims[0].Status != StatusVerified {
				t.Fatalf("%s = %+v, want VERIFIED as text", tc.name, claims)
			}
			if claims[0].GateVerified != tc.gate {
				t.Fatalf("%s GateVerified = %v, want %v (%s)", tc.name, claims[0].GateVerified, tc.gate, claims[0].Reason)
			}
			wantSuffix := "; runtime: quote verified; the gate is not machine-verified"
			if tc.gate {
				wantSuffix = "; runtime: opt-in flag gate verified"
			}
			if !strings.HasSuffix(claims[0].Reason, wantSuffix) {
				t.Fatalf("%s reason = %q, want suffix %q", tc.name, claims[0].Reason, wantSuffix)
			}
		})
	}
}

func TestVerifyPrerequisiteAbsenceIsSupporting(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/vulnlib v1.0.0
	github.com/third/tool v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/vulnlib v1.0.0
## explicit; go 1.22
example.com/vulnlib
# github.com/third/tool v1.0.0
## explicit; go 1.22
github.com/third/tool
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/vuln.go", "package vuln\n\nfunc Run() {}\n")
	writeLeanTriageFile(t, repo, "vendor/github.com/third/tool/tool.go", `package tool

import "example.com/vulnlib"

func Use() { vuln.Run() }
`)
	writeLeanTriageFile(t, repo, "notes.go", "package product\n\nconst guard = \"example.com/vulnlib/authz\"\n")
	writeLeanTriageFile(t, repo, "main.go", `package product

import (
	"flag"

	"github.com/third/tool"
	"example.com/vulnlib"
)

var Enable = flag.Bool("feature", false, "")

var _ = tool.Use

func Gate() {
	if flag.GetBool("feature") {
		vuln.Run()
	}
}
`)
	adv := &Advisory{
		ID:      "CVE-2024-0777",
		Summary: "The exploit requires `example.com/vulnlib/authz` and `example.com/vulnlib/other`.",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"example.com/vulnlib"},
			Symbols:     []string{"Run"},
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
		}},
	}
	env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}
	record := func(id string, kind ObservationKind, args map[string]any) Observation {
		t.Helper()
		result, hash, err := ExecuteObservation(ctx, env, kind, args)
		if err != nil {
			t.Fatalf("ExecuteObservation: %v", err)
		}
		return Observation{ID: id, Kind: kind, Args: args, Result: result, Hash: hash}
	}
	obs := map[string]Observation{
		"read":   record("read", KindRead, map[string]any{"path": "main.go", "start": 1, "end": 30}),
		"run":    record("run", KindSearch, map[string]any{"subject": "Run", "scope": string(ScopeFirstParty)}),
		"failed": record("failed", KindSearch, map[string]any{"subject": "example.com/vulnlib/authz", "scope": string(ScopeAllGo)}),
		"absent": record("absent", KindSearch, map[string]any{"subject": "example.com/vulnlib/other", "scope": string(ScopeAllGo)}),
	}
	claims := []Claim{
		{ID: "gate", Role: RoleDecisive, Check: CheckQuote, Subject: "main.go", Quote: `flag.GetBool("feature")`, Observations: []string{"read"}},
		{ID: "presence", Role: RoleDecisive, Check: CheckOccurrence, Subject: "Run", Scope: ScopeFirstParty, Observations: []string{"run"}},
		{ID: "failed-token", Role: RoleDecisive, Check: CheckAbsence, Subject: "example.com/vulnlib/authz", Scope: ScopeAllGo, Observations: []string{"failed"}},
		{ID: "absent-token", Role: RoleDecisive, Check: CheckAbsence, Subject: "example.com/vulnlib/other", Scope: ScopeAllGo, Observations: []string{"absent"}},
	}
	got := verifyClaimsForCategory(ctx, env, CategoryRequiresConfiguration, claims, obs)
	if len(got) != 4 {
		t.Fatalf("claims = %d", len(got))
	}
	if got[0].Status != StatusVerified || !got[0].GateVerified {
		t.Fatalf("gate = %+v", got[0])
	}
	if got[2].Role != RoleDecisive || got[2].Status != StatusRefuted {
		t.Fatalf("failed R1 claim = role %s status %s (%s), want the submitted decisive role and a fact-level refutation", got[2].Role, got[2].Status, got[2].Reason)
	}
	if got[3].Role != RoleDecisive || got[3].Status != StatusVerified {
		t.Fatalf("absent R1 claim = role %s status %s (%s), want the submitted decisive role and a fact-level verification", got[3].Role, got[3].Status, got[3].Reason)
	}
	if res := decide(CategoryRequiresConfiguration, got, adv, nil); !res.Accepted {
		t.Fatalf("a failed R1 fact vetoed a valid gate and presence: %+v", res)
	}

	// The same R1 absence is not an import-absence half of
	// code_not_reachable: policy gives it no form.
	guarded := verifyClaimsForCategory(ctx, env, CategoryCodeNotReachable, []Claim{got[3]}, obs)
	if guarded[0].Status != StatusVerified || guarded[0].Role != RoleDecisive {
		t.Fatalf("code_not_reachable R1 fact = %+v, want its role and measurement unchanged", guarded[0])
	}
	res := decide(CategoryCodeNotReachable, guarded, adv, nil)
	if res.Accepted {
		t.Fatalf("an R1 absence supplied the import-absence form: %+v", res)
	}
	if strings.Contains(strings.Join(res.Reasons, " "), "not named by the advisory") {
		t.Fatalf("an R1 fact was treated as an unbound ordinary subject: %v", res.Reasons)
	}
}

func TestVerifyBoundCannotBeForged(t *testing.T) {
	env, obs := gateFixture(t, map[string]string{
		"main.go": "package product\n\nfunc Inside() {}\n",
	})
	ctx := context.Background()
	args := map[string]any{"subject": "func Inside", "scope": string(ScopeFirstParty)}
	result, hash, err := ExecuteObservation(ctx, env, KindSearch, args)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	obs["text"] = Observation{ID: "text", Kind: KindSearch, Args: args, Result: result, Hash: hash}
	var final finalAnswer
	raw := `{"category":"vulnerable","claims":[{"id":"p","statement":"unrelated text occurs","role":"decisive","check":"occurrence","subject":"func Inside","scope":"first_party","observations":["text"],"entry":7,"bound":true,"gate_verified":true,"control_on_path":"forged","version_status":"affected"}]}`
	if err := json.Unmarshal([]byte(raw), &final); err != nil {
		t.Fatalf("decode final answer: %v", err)
	}
	if len(final.Claims) != 1 {
		t.Fatalf("final claims = %+v", final.Claims)
	}
	decoded := final.Claims[0]
	if decoded.Bound {
		t.Fatal("the JSON decoder accepted a model-supplied Bound")
	}
	if decoded.GateVerified || decoded.ControlOnPath {
		t.Fatalf("intake accepted a runtime annotation: gate=%t control=%t", decoded.GateVerified, decoded.ControlOnPath)
	}
	if decoded.Entry != noAdvisoryEntry {
		t.Fatalf("intake accepted a model-supplied entry: %d", decoded.Entry)
	}
	got := VerifyClaims(ctx, env, []Claim{decoded}, obs)
	if got[0].Bound {
		t.Fatalf("VerifyClaims kept a model-supplied Bound: %+v", got[0])
	}
	if got[0].GateVerified {
		t.Fatalf("VerifyClaims kept a model-supplied gate annotation: %+v", got[0])
	}
	if got[0].Status != StatusVerified {
		t.Fatalf("unrelated occurrence = %s (%s), want verified text", got[0].Status, got[0].Reason)
	}
	gate := Claim{ID: "g", Role: RoleDecisive, Status: StatusVerified, Check: CheckQuote, Subject: "main.go"}
	res := decide(CategoryRequiresConfiguration, []Claim{gate, got[0]}, env.Advisory, nil)
	if res.Accepted {
		t.Fatalf("a forged Bound supplied presence: %+v", res)
	}
	if !strings.Contains(strings.Join(res.Reasons, " "), "not named by the advisory") {
		t.Fatalf("reasons = %v, want the binding rejection", res.Reasons)
	}
}

// A slash-containing dotted subject (P/child.Run) is a qualified symbol, not
// an import path. A declaration in advisory source must not bind it, and
// neither a precise nor a module-level entry may admit it as an import subject.
func TestVerifySlashDottedSubjectIsNotImportBinding(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	modDir := t.TempDir()
	writeLeanTriageFile(t, modDir, "pkg/child/child.go", "package child\n\nfunc Run() {}\n")
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/upstream": modDir},
		Versions: map[string]string{"example.com/upstream": "v1.0.0"},
	}
	subject := "example.com/upstream/pkg/child.Run"
	advisories := []*Advisory{
		{Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/upstream",
			Symbols:   []string{"Run"},
		}}},
		{Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/upstream",
		}}},
	}
	for _, adv := range advisories {
		env := Env{Repo: repo, Sources: sources, Advisory: adv}
		args := map[string]any{"subject": subject, "scope": string(ScopeFirstParty)}
		result, hash, err := ExecuteObservation(ctx, env, KindSearch, args)
		if err != nil {
			t.Fatalf("search: %v", err)
		}
		obs := map[string]Observation{
			"obs": {ID: "obs", Kind: KindSearch, Args: args, Result: result, Hash: hash},
		}
		claim := Claim{ID: "c1", Role: RoleDecisive, Check: CheckAbsence, Subject: subject, Scope: ScopeFirstParty, Observations: []string{"obs"}}
		got := VerifyClaims(ctx, env, []Claim{claim}, obs)
		if got[0].Bound {
			t.Fatalf("slash-dotted subject was bound by a declaration: %+v", got[0])
		}
		if got[0].Status != StatusVerified {
			t.Fatalf("slash-dotted absence = %s (%q), want the measured absence", got[0].Status, got[0].Reason)
		}
		if isImportSubject(got[0], adv) {
			t.Fatalf("slash-dotted subject was admitted as an import subject: %+v", adv)
		}
	}
}

// controlOnPathFixture writes one reaching function, one proven caller, one
// name-only (context) caller and off-path declarations with repeated text.
func controlOnPathFixture(t *testing.T) string {
	t.Helper()
	repo := reachingVendoredRepo(t)
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

type config struct {
	Enabled bool
}

func ServeAgent() {
	cfg := config{Enabled: true}
	vuln.Run(buildOption())
	_ = cfg
} // trailingNote

func buildOption() string {
	return "controlled"
}

func otherText() string {
	return "controlled"
}
`)
	writeLeanTriageFile(t, repo, "caller.go", `package product

func Caller() {
	ServeAgent()
}
`)
	writeLeanTriageFile(t, repo, "shadow.go", `package product

func ShadowCaller() {
	ServeAgent := func() {}
	ServeAgent()
}
`)
	writeLeanTriageFile(t, repo, "unrelated.go", `package product

func Unrelated() {
	Enabled := true
	_ = Enabled
}
`)
	return repo
}

func TestVerifyControlOnPath(t *testing.T) {
	ctx := context.Background()
	repo := controlOnPathFixture(t)
	adv := reachingVulnAdvisory()
	env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}
	sites, err := reachingSites(ctx, env, adv)
	if err != nil {
		t.Fatalf("reachingSites: %v", err)
	}
	byName := reachingSitesByName(t, sites)
	root, ok := byName["ServeAgent"]
	if !ok || root.depth != 0 || len(root.args) != 1 || root.args[0].builder == nil {
		t.Fatalf("root = %+v, want one builder argument", root)
	}
	if caller := byName["Caller"]; caller.depth == 0 || !caller.proven {
		t.Fatalf("Caller = %+v, want a proven caller frame", caller)
	}
	if shadow := byName["ShadowCaller"]; shadow.depth == 0 || shadow.proven {
		t.Fatalf("ShadowCaller = %+v, want a name-only context frame", shadow)
	}

	obs := map[string]Observation{}
	read := func(id, path string, start, end int) {
		t.Helper()
		args := map[string]any{"path": path, "start": start, "end": end}
		result, hash, rerr := ExecuteObservation(ctx, env, KindRead, args)
		if rerr != nil {
			t.Fatalf("read %s: %v", path, rerr)
		}
		obs[id] = Observation{ID: id, Kind: KindRead, Args: args, Result: result, Hash: hash}
	}
	read("read-main", "main.go", 1, 21)
	read("read-main-builder", "main.go", 15, 17)
	read("read-main-outside", "main.go", 19, 21)
	read("read-caller", "caller.go", 1, 10)
	read("read-shadow", "shadow.go", 1, 10)
	read("read-unrelated", "unrelated.go", 1, 10)
	read("read-gomod", "go.mod", 1, 10)
	read("read-vendor", "vendor/example.com/vulnlib/vuln.go", 1, 10)

	claims := []Claim{
		{ID: "q-root", Check: CheckQuote, Subject: "main.go", Quote: "Enabled: true", Observations: []string{"read-main"}},
		{ID: "q-brace", ControlOnPath: true, Check: CheckQuote, Subject: "main.go", Quote: "trailingNote", Observations: []string{"read-main"}},
		{ID: "q-builder", Check: CheckQuote, Subject: "main.go", Quote: `return "controlled"`, Observations: []string{"read-main-builder"}},
		{ID: "q-outside", ControlOnPath: true, Check: CheckQuote, Subject: "main.go", Quote: `return "controlled"`, Observations: []string{"read-main-outside"}},
		{ID: "q-both", Check: CheckQuote, Subject: "main.go", Quote: `return "controlled"`, Observations: []string{"read-main"}},
		{ID: "q-caller", Check: CheckQuote, Subject: "caller.go", Quote: "ServeAgent()", Observations: []string{"read-caller"}},
		{ID: "q-context", Check: CheckQuote, Subject: "shadow.go", Quote: "ServeAgent := func() {}", Observations: []string{"read-shadow"}},
		{ID: "q-unrelated", Check: CheckQuote, Subject: "unrelated.go", Quote: "Enabled := true", Observations: []string{"read-unrelated"}},
		{ID: "q-nongo", Check: CheckQuote, Subject: "go.mod", Quote: "module example.com/product", Observations: []string{"read-gomod"}},
		{ID: "q-vendor", Check: CheckQuote, Subject: "vendor/example.com/vulnlib/vuln.go", Quote: "func Run(s string) {", Observations: []string{"read-vendor"}},
	}
	verified := verifyClaimsForCategory(ctx, env, CategoryRequiresEnvironment, claims, obs)
	if len(verified) != len(claims) {
		t.Fatalf("verified claims = %d, want %d", len(verified), len(claims))
	}
	want := map[string]bool{
		"q-root":      true,
		"q-brace":     false,
		"q-builder":   true,
		"q-outside":   false,
		"q-both":      true,
		"q-caller":    true,
		"q-context":   false,
		"q-unrelated": false,
		"q-nongo":     false,
		"q-vendor":    false,
	}
	for i := range verified {
		c := &verified[i]
		if c.Status != StatusVerified {
			t.Fatalf("quote %s = %s (%s), want VERIFIED: the annotation never changes admission",
				c.ID, c.Status, c.Reason)
		}
		if got, ok := want[c.ID]; !ok || c.ControlOnPath != got {
			t.Fatalf("control_on_path[%s] = %t, want %t", c.ID, c.ControlOnPath, got)
		}
	}

	// A missing source and a non-file subject are off the path, never errors.
	if classifyControlQuote(ctx, env, Claim{Quote: "x", Subject: "missing.go"}, obs, sites) {
		t.Fatal("a missing source produced control_on_path=true")
	}

	// The annotation is decision-neutral: the same verified evidence is
	// admitted, and a control-category answer reports each boolean.
	d := &Decision{
		Case:     CaseInfo{CVE: "CVE-2024-0002"},
		Verdict:  VerdictNotAffected,
		Category: CategoryRequiresEnvironment,
		Claims:   verified,
		Policy:   PolicyResult{Accepted: true},
	}
	md := decisionMarkdown(d)
	for _, line := range []string{
		"- control_on_path:",
		"q-root (main.go) = true",
		"q-outside (main.go) = false",
		"q-context (shadow.go) = false",
	} {
		if !strings.Contains(md, line) {
			t.Fatalf("decision.md lacks %q:\n%s", line, md)
		}
	}
	d.Policy.Accepted = false
	if md := decisionMarkdown(d); strings.Contains(md, "control_on_path:") {
		t.Fatalf("a rejected answer reported a control annotation:\n%s", md)
	}

	// The JSON always carries the boolean, including false, and a decoded
	// value never survives the replay's clearing.
	raw, err := json.Marshal(Claim{ID: "q", Check: CheckQuote, Subject: "main.go", Status: StatusVerified})
	if err != nil {
		t.Fatalf("marshal claim: %v", err)
	}
	if !strings.Contains(string(raw), `"control_on_path":false`) {
		t.Fatalf("claim JSON omits the false annotation: %s", raw)
	}
	var forged Claim
	if err := json.Unmarshal([]byte(`{"id":"x","statement":"s","role":"decisive","check":"quote","subject":"main.go","status":"VERIFIED","control_on_path":true}`), &forged); err != nil {
		t.Fatalf("decode forged claim: %v", err)
	}
	if !forged.ControlOnPath {
		t.Fatal("report readback lost a saved control_on_path annotation")
	}
	clearDerivedClaimAnnotations(&forged)
	if forged.ControlOnPath {
		t.Fatal("a decoded control_on_path survived clearDerivedClaimAnnotations")
	}
}
