package triage

import (
	"context"
	"fmt"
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

// singleFixStdlibAdvisory is one stdlib interval with one fixed release.
func singleFixStdlibAdvisory(fixed string) *Advisory {
	return &Advisory{ID: "CVE-2026-46600", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     stdlibPackage,
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: fixed}},
		ImportPaths: []string{"net"},
		Symbols:     []string{"LookupCNAME"},
	}}}
}

func TestToolchainObservation(t *testing.T) {
	ctx := context.Background()

	t.Run("enforced minimum exact canonical bytes and hash", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.26.6\n")
		obs := entryObservation(t, ctx, Env{Repo: repo}, "pre-1", KindToolchain, map[string]any{})
		want := "toolchain minimum=1.26.6 toolchain=none status=minimum toolchain_status=enforced\nlimitation " + toolchainMinimumLimitation
		if obs.Result != want {
			t.Fatalf("result = %q, want %q", obs.Result, want)
		}
		if obs.Hash != obsHashText(want) {
			t.Fatalf("hash = %q, want SHA-256 of the canonical text", obs.Hash)
		}
	})

	t.Run("toolchain directive is recorded as a suggestion", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n\ntoolchain go1.26.6\n")
		obs := entryObservation(t, ctx, Env{Repo: repo}, "pre-1", KindToolchain, map[string]any{})
		want := "toolchain minimum=1.25 toolchain=go1.26.6 status=minimum toolchain_status=suggested\nlimitation " + toolchainSuggestionLimitation
		if obs.Result != want {
			t.Fatalf("result = %q, want %q", obs.Result, want)
		}
	})

	t.Run("missing go.mod is unknown", func(t *testing.T) {
		repo := t.TempDir()
		obs := entryObservation(t, ctx, Env{Repo: repo}, "pre-1", KindToolchain, map[string]any{})
		want := "toolchain minimum=none toolchain=none status=unknown toolchain_status=none\nlimitation " + toolchainUnknownLimitation
		if obs.Result != want {
			t.Fatalf("result = %q, want %q", obs.Result, want)
		}
	})

	t.Run("malformed and keyword pins are not measured", func(t *testing.T) {
		for _, directive := range []string{"latest", "default", "go-bad"} {
			repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n\ntoolchain "+directive+"\n")
			fact := measureToolchain(repo, "")
			if fact.status != toolchainStatusMinimum || fact.directive != directive ||
				fact.toolchainStatus != toolchainStatusEnforced {
				t.Fatalf("directive %q = %+v, want enforced minimum with the spelling preserved", directive, fact)
			}
		}
		// go1.26 is a language spelling, not a suggested release.
		fact := measureToolchain(toolchainRepo(t, "module example.com/product\n\ngo 1.25\n\ntoolchain go1.26\n"), "")
		if fact.toolchainStatus != toolchainStatusEnforced {
			t.Fatalf("toolchain go1.26 = %+v, want enforced minimum", fact)
		}
	})

	t.Run("nonempty args are rejected", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n")
		if _, _, err := ExecuteObservation(ctx, Env{Repo: repo}, KindToolchain, map[string]any{"scope": "first_party"}); err == nil {
			t.Fatal("toolchain accepted a model argument")
		}
	})

	t.Run("mutation of go.mod breaks replay", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.26.6\n")
		env := Env{Repo: repo, Advisory: singleFixStdlibAdvisory("1.26.6")}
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
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.26.6\n\nrequire example.com/dep v1.0.0\n")
		env := Env{Repo: repo, Advisory: singleFixStdlibAdvisory("1.26.6")}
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

func TestTicketGoVersion(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"go prefix", "built with go1.25.1", "1.25.1"},
		{"go v prefix", "built with go v1.24.2", "1.24.2"},
		{"upper Go", "Built with Go 1.24.2", "1.24.2"},
		{"golang", "golang 1.24.2 was used", "1.24.2"},
		{"go_version", "go_version: 1.24.2", "1.24.2"},
		{"quoted go_version", `{"go_version": "1.24.2"}`, "1.24.2"},
		{"case insensitive", "GO_VERSION: 1.24.2", "1.24.2"},
		{"same release twice", "go1.24.2; built by Go 1.24.2", "1.24.2"},
		{"two distinct releases", "go1.24.2 and go1.25.1", ""},
		{"pre-release", "built with go1.25.0-rc1", ""},
		{"range", "needs go1.24.2 or later", ""},
		{"range prefix", "needs >= go1.24.2", ""},
		{"greater equal", "Go >= 1.26.1", ""},
		{"planned qualifier", `go_version: "1.26.1 (planned)"`, ""},
		{"expected qualifier", "Go 1.26.1 (expected)", ""},
		{"target qualifier", "go1.26.1 (target)", ""},
		{"minimum qualifier", "go1.26.1 min", ""},
		{"at least qualifier", "go1.26.1 at least", ""},
		{"up to qualifier", "go1.26.1 up to", ""},
		{"beta qualifier", "go1.26.1 beta", ""},
		{"language version", "Go 1.24", ""},
		{"no version", "upgrade the decoder", ""},
		{"embedded word", "cargo1.2.3 is not Go", ""},
		{"download path", "see https://go.dev/dl/go1.24.2/ for the archive", ""},
		{"punctuation", "(go1.24.2), tested", "1.24.2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ticketGoVersion(tc.text); got != tc.want {
				t.Fatalf("ticketGoVersion(%q) = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}

func TestResolveCaseGoVersion(t *testing.T) {
	cases := []struct {
		name       string
		c          Case
		want       string
		wantSource string
	}{
		{"metadata wins", Case{GoVersion: "1.25.1", Ticket: "built with go1.24.2"}, "1.25.1", goVersionSourceMetadata},
		{"ticket when metadata is empty", Case{Ticket: "built with go1.24.2"}, "1.24.2", goVersionSourceTicket},
		{"invalid metadata falls back to the ticket", Case{GoVersion: "1.25", Ticket: "built with go1.24.2"}, "1.24.2", goVersionSourceTicket},
		{"typed pre-release is a concrete release", Case{GoVersion: "go1.27.0-rc.3"}, "1.27.0-rc.3", goVersionSourceMetadata},
		{"nothing", Case{Ticket: "upgrade"}, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			release, source := resolveCaseGoVersion(tc.c)
			if release != tc.want || source != tc.wantSource {
				t.Fatalf("resolveCaseGoVersion = %q/%q, want %q/%q", release, source, tc.want, tc.wantSource)
			}
		})
	}
}

func TestToolchainTicketFact(t *testing.T) {
	ctx := context.Background()

	t.Run("ticket release is the measured fact", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.24\n")
		obs := entryObservation(t, ctx, Env{Repo: repo, GoVersion: "1.25.1"}, "pre-1", KindToolchain, map[string]any{})
		want := "toolchain minimum=1.24 toolchain=ticket go=1.25.1 status=minimum toolchain_status=ticket"
		if obs.Result != want {
			t.Fatalf("result = %q, want %q", obs.Result, want)
		}
	})

	t.Run("ticket without a go directive is the only evidence", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n")
		obs := entryObservation(t, ctx, Env{Repo: repo, GoVersion: "1.25.1"}, "pre-1", KindToolchain, map[string]any{})
		want := "toolchain minimum=none toolchain=ticket go=1.25.1 status=unknown toolchain_status=ticket"
		if obs.Result != want {
			t.Fatalf("result = %q, want %q", obs.Result, want)
		}
	})

	t.Run("ticket below the go directive is ignored", func(t *testing.T) {
		repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n")
		fact := measureToolchain(repo, "1.24.2")
		if fact.ticket != "" || fact.toolchainStatus != toolchainStatusEnforced {
			t.Fatalf("fact = %+v, want the directive fact without a ticket release", fact)
		}
		want := fmt.Sprintf(toolchainTicketBelowMinimumLimitation, "1.24.2", "1.25")
		if fact.limitation != want {
			t.Fatalf("limitation = %q, want %q", fact.limitation, want)
		}
		obs := entryObservation(t, ctx, Env{Repo: repo, GoVersion: "1.24.2"}, "pre-1", KindToolchain, map[string]any{})
		if !strings.HasSuffix(obs.Result, "\nlimitation "+want) {
			t.Fatalf("result = %q, want the consistency limitation", obs.Result)
		}
	})
}

func TestStdlibTicketModuleVersion(t *testing.T) {
	ctx := context.Background()
	check := func(t *testing.T, repo, ticket string, adv *Advisory, want string) Claim {
		t.Helper()
		claim := Claim{Check: CheckModuleVersion, Subject: stdlibPackage, Want: want, Entry: 33}
		env := Env{Repo: repo, Advisory: adv, GoVersion: ticketGoVersion(ticket)}
		status, reason := CheckClaim(ctx, env, &claim)
		claim.Status = status
		claim.Reason = reason
		return claim
	}

	t.Run("ticket release in range verifies affected", func(t *testing.T) {
		got := check(t, toolchainRepo(t, "module x\n\ngo 1.24\n"), "built with go1.25.1", singleFixStdlibAdvisory("1.25.5"), "affected")
		if got.Status != StatusVerified || got.VersionStatus != VersionAffected {
			t.Fatalf("ticket affected = %s status=%q (%q), want VERIFIED affected", got.Status, got.VersionStatus, got.Reason)
		}
		if !strings.Contains(got.Reason, "toolchain=ticket go=1.25.1") {
			t.Fatalf("reason = %q, want the ticket source", got.Reason)
		}
		if strings.HasSuffix(got.Reason, "; the release is the one the ticket states") {
			t.Fatalf("affected reason = %q, want no ticket-reliance suffix", got.Reason)
		}
	})

	t.Run("ticket at the fixed release verifies not_affected", func(t *testing.T) {
		got := check(t, toolchainRepo(t, "module x\n\ngo 1.24\n"), "built with go1.25.1", singleFixStdlibAdvisory("1.25.1"), "not_affected")
		if got.Status != StatusVerified || got.VersionStatus != VersionNotAffected {
			t.Fatalf("ticket not_affected = %s status=%q (%q), want VERIFIED not_affected", got.Status, got.VersionStatus, got.Reason)
		}
		if !strings.HasSuffix(got.Reason, "; the release is the one the ticket states") {
			t.Fatalf("reason = %q, want the ticket-reliance suffix", got.Reason)
		}
	})

	t.Run("ticket below every introduced bound is not affected", func(t *testing.T) {
		got := check(t, toolchainRepo(t, "module x\n\ngo 1.24\n"), "go1.25.1", stdlibVersionAdvisory(), "not_affected")
		if got.Status != StatusVerified || got.VersionStatus != VersionNotAffected {
			t.Fatalf("ticket below introduced = %s status=%q (%q), want VERIFIED not_affected", got.Status, got.VersionStatus, got.Reason)
		}
	})

	t.Run("two ticket releases fall back to go.mod", func(t *testing.T) {
		got := check(t, toolchainRepo(t, "module x\n\ngo 1.26.6\n"), "go1.24.2 and go1.25.1", singleFixStdlibAdvisory("1.26.6"), "not_affected")
		if got.Status != StatusVerified || got.VersionStatus != VersionNotAffected {
			t.Fatalf("ambiguous ticket = %s status=%q (%q), want the verified go.mod minimum", got.Status, got.VersionStatus, got.Reason)
		}
		if strings.Contains(got.Reason, "toolchain=ticket") {
			t.Fatalf("reason = %q, want no ticket source", got.Reason)
		}
	})

	t.Run("no ticket release keeps the lower-bound limitation", func(t *testing.T) {
		got := check(t, toolchainRepo(t, "module x\n\ngo 1.25\n"), "upgrade the decoder", singleFixStdlibAdvisory("1.26.6"), "not_affected")
		if got.Status != StatusUnverified || !strings.Contains(got.Reason, toolchainMinimumLimitation) {
			t.Fatalf("no ticket = %s (%q), want UNVERIFIED with the lower-bound limitation", got.Status, got.Reason)
		}
	})

	t.Run("ticket below the go directive stays unknown with the consistency limitation", func(t *testing.T) {
		limitation := fmt.Sprintf(toolchainTicketBelowMinimumLimitation, "1.24.2", "1.25")
		// The minimum 1.25 clears the fix at 1.24.6, so only the rejected
		// ticket stands between this fixture and a minimum proof.
		for _, want := range []string{"not_affected", "affected"} {
			got := check(t, toolchainRepo(t, "module x\n\ngo 1.25\n"), "built with go1.24.2", singleFixStdlibAdvisory("1.24.6"), want)
			if got.Status != StatusUnverified || !strings.Contains(got.Reason, limitation) {
				t.Fatalf("inconsistent ticket want=%s = %s (%q), want UNVERIFIED with %q", want, got.Status, got.Reason, limitation)
			}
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

	t.Run("only the enforced language minimum proves not_affected", func(t *testing.T) {
		cases := []struct {
			name          string
			goMod         string
			want          string
			status        VerifyStatus
			limitation    string
			versionStatus VersionStatus
			entry         int
		}{
			{"go at the fix", "module x\n\ngo 1.26.6\n", "not_affected", StatusVerified, "", VersionNotAffected, 0},
			{"go above the fix", "module x\n\ngo 1.27\n", "not_affected", StatusVerified, "", VersionNotAffected, 0},
			{"toolchain suggestion is not a measurement", "module x\n\ngo 1.25\n\ntoolchain go1.26.6\n", "not_affected", StatusUnverified, toolchainSuggestionLimitation, "", 0},
			{"language version 1.26 is below release 1.26.0", "module x\n\ngo 1.26\n", "not_affected", StatusUnverified, toolchainMinimumLimitation, "", 0},
			{"go below the fix", "module x\n\ngo 1.26.5\n", "not_affected", StatusUnverified, toolchainMinimumLimitation, "", 0},
			{"affected is not measured", "module x\n\ngo 1.26.5\n", "affected", StatusUnverified, toolchainMinimumLimitation, "", 0},
			{"an exact release is not measured", "module x\n\ngo 1.26.5\n", "go1.26.5", StatusUnverified, toolchainMinimumLimitation, "", 0},
			{"absent stdlib is never verified", "module x\n\ngo 1.26.6\n", "absent", StatusRefuted, "", "", 0},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := check(t, toolchainRepo(t, tc.goMod), singleFixStdlibAdvisory("1.26.6"), tc.want)
				if got.Status != tc.status {
					t.Fatalf("status = %s (%q), want %s", got.Status, got.Reason, tc.status)
				}
				if tc.limitation != "" && !strings.Contains(got.Reason, tc.limitation) {
					t.Fatalf("reason = %q, want limitation %q", got.Reason, tc.limitation)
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

	t.Run("language versions sort below their release", func(t *testing.T) {
		oneFix := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go", Package: stdlibPackage,
			Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.26.0"}},
		}}}
		if got := check(t, toolchainRepo(t, "module x\n\ngo 1.26\n"), oneFix, "not_affected"); got.Status != StatusUnverified || !strings.Contains(got.Reason, toolchainMinimumLimitation) {
			t.Fatalf("language 1.26 against fixed 1.26.0 = %s (%q), want UNVERIFIED", got.Status, got.Reason)
		}
		if got := check(t, toolchainRepo(t, "module x\n\ngo 1.26.0\n"), oneFix, "not_affected"); got.Status != StatusVerified {
			t.Fatalf("release 1.26.0 against fixed 1.26.0 = %s (%q), want VERIFIED", got.Status, got.Reason)
		}
	})

	t.Run("release candidates and inclusive bounds use Go ordering", func(t *testing.T) {
		adv := stdlibVersionAdvisory()
		// go 1.27 (language) sorts below go1.27rc3, so the entry stays open.
		if got := check(t, toolchainRepo(t, "module x\n\ngo 1.27\n"), adv, "not_affected"); got.Status != StatusUnverified {
			t.Fatalf("language 1.27 against rc3 = %s (%q), want UNVERIFIED", got.Status, got.Reason)
		}
		// go 1.27.0 is a release above rc3 and clears both fixes.
		if got := check(t, toolchainRepo(t, "module x\n\ngo 1.27.0\n"), adv, "not_affected"); got.Status != StatusVerified || got.VersionStatus != VersionNotAffected {
			t.Fatalf("release 1.27.0 against rc3 = %s status=%q (%q), want VERIFIED", got.Status, got.VersionStatus, got.Reason)
		}
		lastAffected := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go", Package: stdlibPackage,
			Intervals: []VersionInterval{{Introduced: "0", LastAffected: "1.26.5"}},
		}}}
		if got := check(t, toolchainRepo(t, "module x\n\ngo 1.26.6\n"), lastAffected, "not_affected"); got.Status != StatusVerified || got.VersionStatus != VersionNotAffected {
			t.Fatalf("last_affected minimum = %s status=%q (%q), want VERIFIED not_affected", got.Status, got.VersionStatus, got.Reason)
		}
	})

	t.Run("open intervals and listed versions keep the proof open", func(t *testing.T) {
		open := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go", Package: stdlibPackage,
			Intervals: []VersionInterval{{Introduced: "1.27.0"}},
		}}}
		if got := check(t, toolchainRepo(t, "module x\n\ngo 1.30\n"), open, "not_affected"); got.Status != StatusUnverified {
			t.Fatalf("open interval minimum = %s (%q), want UNVERIFIED", got.Status, got.Reason)
		}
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
		missing := check(t, t.TempDir(), stdlibVersionAdvisory(), "not_affected")
		if missing.Status != StatusUnverified || !strings.Contains(missing.Reason, toolchainUnknownLimitation) {
			t.Fatalf("missing go.mod = %s (%q), want UNVERIFIED unknown limitation", missing.Status, missing.Reason)
		}
		noStdlib := &Advisory{Affected: []AffectedPackage{{Ecosystem: "Go", Package: "example.com/other"}}}
		got := check(t, toolchainRepo(t, "module x\n\ngo 1.25\n"), noStdlib, "not_affected")
		if got.Status != StatusUnverified || got.Reason != "the advisory names no stdlib entry" {
			t.Fatalf("no stdlib entry = %s (%q), want the no-entry reason", got.Status, got.Reason)
		}
	})

	t.Run("two stdlib entries use their own intervals", func(t *testing.T) {
		adv := singleFixStdlibAdvisory("1.26.6")
		adv.Affected = append(adv.Affected,
			AffectedPackage{Ecosystem: "Go", Package: stdlibPackage, Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.27.2"}}})
		base := adv.Affected[0]
		adv.Affected = []AffectedPackage{base, adv.Affected[1]}
		ctx := context.Background()
		env := Env{Repo: toolchainRepo(t, "module x\n\ngo 1.26.6\n"), Advisory: adv}
		obs := map[string]Observation{}
		result, hash, err := ExecuteObservation(ctx, env, KindToolchain, map[string]any{})
		if err != nil {
			t.Fatalf("toolchain: %v", err)
		}
		obs["pre-1"] = Observation{ID: "pre-1", Kind: KindToolchain, Args: map[string]any{}, Result: result, Hash: hash}
		claim := Claim{
			ID: "c1", Role: RoleDecisive, Check: CheckModuleVersion, Subject: stdlibPackage,
			Want: "not_affected", Observations: []string{"pre-1"},
		}
		// The fact clears entry 0 but not entry 1; an unscoped claim owns no
		// single entry and is ambiguous.
		if got := VerifyClaims(ctx, env, []Claim{claim}, obs); got[0].Status != StatusUnverified {
			t.Fatalf("unscoped two-entry stdlib fact = %+v, want UNVERIFIED", got[0])
		}
		for entry, want := range map[int]VerifyStatus{0: StatusVerified, 1: StatusUnverified} {
			scoped := claim
			scoped.ID = "c-entry-" + itoa(entry)
			got := verifyClaimsAtEntry(ctx, env, []Claim{scoped}, obs, entry)
			if len(got) != 1 || got[0].Status != want {
				t.Fatalf("entry %d stdlib claim = %+v, want %s", entry, got, want)
			}
			if want == StatusVerified && got[0].Entry != entry {
				t.Fatalf("entry %d claim stamped %d", entry, got[0].Entry)
			}
		}
		// When the minimum clears both entries they agree; the unscoped fact
		// is verified but owns no single index.
		env = Env{Repo: toolchainRepo(t, "module x\n\ngo 1.27.2\n"), Advisory: adv}
		result, hash, err = ExecuteObservation(ctx, env, KindToolchain, map[string]any{})
		if err != nil {
			t.Fatalf("toolchain: %v", err)
		}
		obs["pre-1"] = Observation{ID: "pre-1", Kind: KindToolchain, Args: map[string]any{}, Result: result, Hash: hash}
		got := VerifyClaims(ctx, env, []Claim{claim}, obs)
		if got[0].Status != StatusVerified || got[0].Entry != noAdvisoryEntry {
			t.Fatalf("agreed two-entry stdlib fact = %+v, want VERIFIED entry -1", got[0])
		}
	})

	t.Run("stdlib beyond the first four entries keeps its own index", func(t *testing.T) {
		adv := singleFixStdlibAdvisory("1.26.6")
		base := adv.Affected[0]
		adv.Affected = []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/a"},
			{Ecosystem: "Go", Package: "example.com/b"},
			{Ecosystem: "Go", Package: "example.com/c"},
			{Ecosystem: "Go", Package: "example.com/d"},
			base,
		}
		got := check(t, toolchainRepo(t, "module x\n\ngo 1.26.6\n"), adv, "not_affected")
		if got.Status != StatusVerified || got.Entry != 4 {
			t.Fatalf("stdlib beyond four entries = %s entry=%d (%q), want VERIFIED entry 4", got.Status, got.Entry, got.Reason)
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

	t.Run("enforced minimum at the fix closes in a non-vendored layout", func(t *testing.T) {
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

	t.Run("a toolchain suggestion does not close", func(t *testing.T) {
		adv := closureAdv()
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.25\n\ntoolchain go1.26.6\n", false)
		replies := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		d := runReleaseClosure(t, repo, t.TempDir(), adv, replies, Config{})
		if d.Category == CategoryCodeNotPresent && d.Policy.Accepted {
			t.Fatalf("a toolchain suggestion closed the case: %+v", d.Policy)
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
		if len(stub.calls) == 0 || !strings.Contains(stub.calls[0].Messages[0].Content, "toolchain minimum=1.26.6 toolchain=none status=minimum toolchain_status=enforced") {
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

	t.Run("version claim alone is rejected before the closure measures the code half", func(t *testing.T) {
		adv := closureAdv()
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.26.6\n", false)
		final := `{"final":{"category":"code_not_present","confidence":"medium",` +
			`"summary":"The go directive is at the fixed release.",` +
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
		if claimForSubject(d, CheckSymbolAbsent, "LookupCNAME") == nil {
			t.Fatalf("runtime closure did not measure the stdlib code evidence: %+v", d.Claims)
		}
		if !strings.HasPrefix(d.Summary, "[runtime] ") || !d.Policy.Accepted {
			t.Fatalf("closure did not publish after measuring the code half: %+v %q", d.Policy, d.Summary)
		}
	})

	t.Run("case go version reaches the stdlib check", func(t *testing.T) {
		adv := closureAdv()
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.24\n", false)
		replies := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		stub := &scriptedTriageCompleter{replies: replies}
		// The ticket states a release below the fix; the typed value wins and
		// the release 1.26.7 is beyond the advisory's only fixed release.
		cfg := Config{
			Case:        Case{CVE: adv.ID, RepoPath: repo, GoVersion: "1.26.7", Ticket: "built with go1.24.2"},
			Completer:   stub,
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		}
		cacheReleaseClosureAdvisory(t, cfg.CacheDir, adv)
		d, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		if d.Case.GoVersion != "1.26.7" || d.Case.GoVersionSource != goVersionSourceMetadata {
			t.Fatalf("case go version = %q/%q, want 1.26.7/metadata", d.Case.GoVersion, d.Case.GoVersionSource)
		}
		version := claimForSubject(d, CheckModuleVersion, stdlibPackage)
		if version == nil || version.Status != StatusVerified || version.VersionStatus != VersionNotAffected {
			t.Fatalf("stdlib module_version = %+v, want verified not_affected from the typed release", version)
		}
		if !strings.Contains(version.Reason, "toolchain=ticket go=1.26.7") {
			t.Fatalf("reason = %q, want the measured ticket release", version.Reason)
		}
		if !strings.Contains(d.Summary, "go1.26.7") {
			t.Fatalf("summary = %q, want the measured release named", d.Summary)
		}
	})

	t.Run("rejected ticket forbids the go.mod minimum proof", func(t *testing.T) {
		adv := closureAdv()
		// The go directive 1.25 clears this fix; only the contradictory
		// ticket (1.24.2) keeps the stdlib version unknown.
		adv.Affected[0].Intervals = []VersionInterval{{Introduced: "0", Fixed: "1.24.6"}}
		repo := stdlibRepo(t, "module example.com/product\n\ngo 1.25\n", false)
		replies := []Reply{{Content: fallbackUncertainFinal}, {Content: fallbackUncertainFinal}}
		cfg := Config{
			Case:        Case{CVE: adv.ID, RepoPath: repo, Ticket: "built with go1.24.2"},
			Completer:   &scriptedTriageCompleter{replies: replies},
			CacheDir:    t.TempDir(),
			Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
		}
		cacheReleaseClosureAdvisory(t, cfg.CacheDir, adv)
		d, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if d.Error != "" {
			t.Fatalf("decision error = %q", d.Error)
		}
		if d.Category == CategoryCodeNotPresent && d.Policy.Accepted {
			t.Fatalf("the rejected ticket still closed the stdlib entry: %+v", d.Policy)
		}
		if version := claimForSubject(d, CheckModuleVersion, stdlibPackage); version != nil {
			t.Fatalf("release closure measured the stdlib version through the rejected ticket: %+v", version)
		}
		if strings.HasPrefix(d.Summary, "[runtime] ") {
			t.Fatalf("release closure fired despite the rejected ticket: %q", d.Summary)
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
}
