package triage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckClaimAllKinds(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "go.mod", `module example.com/app

go 1.22

require (
	example.com/safe v3.0.0
	example.com/vuln v1.2.0
)
`)
	coreFactsWriteFile(t, repo, "main.go", `package main

func VulnerableFunc() {}

const Secret = "some gated " + "feature"
`)
	coreFactsWriteFile(t, repo, "big.txt", strings.Repeat("a", 3<<20)+"NEEDLE")
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/vuln", Intervals: []VersionInterval{{Introduced: "0", Fixed: "2.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/safe", Intervals: []VersionInterval{{Introduced: "1.0.0", Fixed: "2.0.0"}}},
	}}
	env := Env{Repo: repo, Advisory: adv}

	cases := []struct {
		name              string
		claim             Claim
		wantStatus        VerifyStatus
		reasonPart        string
		reasonSuffix      string
		wantVersionStatus VersionStatus
		wantReplacedBy    string
	}{
		{
			name:       "symbol present",
			claim:      Claim{Check: CheckSymbolPresent, Subject: "VulnerableFunc", Scope: ScopeFirstParty, Observations: []string{"ignored"}},
			wantStatus: StatusVerified, reasonPart: "1 declaration",
		},
		{
			name:       "symbol missing",
			claim:      Claim{Check: CheckSymbolPresent, Subject: "MissingFunc", Scope: ScopeFirstParty},
			wantStatus: StatusRefuted, reasonPart: "0 declarations",
		},
		{
			name:       "symbol absent",
			claim:      Claim{Check: CheckSymbolAbsent, Subject: "MissingFunc", Scope: ScopeFirstParty},
			wantStatus: StatusVerified, reasonPart: "0 declarations",
		},
		{
			name:       "symbol present refutes absent",
			claim:      Claim{Check: CheckSymbolAbsent, Subject: "VulnerableFunc", Scope: ScopeFirstParty},
			wantStatus: StatusRefuted, reasonPart: "declaration",
		},
		{
			name:       "occurrence",
			claim:      Claim{Check: CheckOccurrence, Subject: "VulnerableFunc", Scope: ScopeFirstParty},
			wantStatus: StatusVerified, reasonPart: "occurrence",
		},
		{
			name:       "occurrence missing",
			claim:      Claim{Check: CheckOccurrence, Subject: "NotInCode", Scope: ScopeFirstParty},
			wantStatus: StatusRefuted, reasonPart: "0 occurrences",
		},
		{
			name:       "absence",
			claim:      Claim{Check: CheckAbsence, Subject: "NotInCode", Scope: ScopeFirstParty},
			wantStatus: StatusVerified, reasonPart: "0 occurrences",
		},
		{
			name:       "occurrence refutes absence",
			claim:      Claim{Check: CheckAbsence, Subject: "VulnerableFunc", Scope: ScopeFirstParty},
			wantStatus: StatusRefuted, reasonPart: "occurrence",
		},
		{
			name:       "module version exact",
			claim:      Claim{Check: CheckModuleVersion, Subject: "example.com/vuln", Want: "v1.2.0"},
			wantStatus: StatusVerified, reasonPart: "affected",
			reasonSuffix:      "version_status=affected replaced_by=",
			wantVersionStatus: VersionAffected,
		},
		{
			name:       "module version optional v",
			claim:      Claim{Check: CheckModuleVersion, Subject: "example.com/vuln", Want: "1.2.0"},
			wantStatus: StatusVerified, reasonPart: "affected",
			reasonSuffix:      "version_status=affected replaced_by=",
			wantVersionStatus: VersionAffected,
		},
		{
			name:       "module version mismatch",
			claim:      Claim{Check: CheckModuleVersion, Subject: "example.com/vuln", Want: "v9.9.9"},
			wantStatus: StatusRefuted, reasonPart: "affected",
		},
		{
			name:       "module claimed absent but present",
			claim:      Claim{Check: CheckModuleVersion, Subject: "example.com/vuln", Want: "absent"},
			wantStatus: StatusRefuted, reasonPart: "affected",
		},
		{
			name:       "safe module version",
			claim:      Claim{Check: CheckModuleVersion, Subject: "example.com/safe", Want: "v3.0.0"},
			wantStatus: StatusVerified, reasonPart: "not_affected",
			reasonSuffix:      "version_status=not_affected replaced_by=",
			wantVersionStatus: VersionNotAffected,
		},
		{
			name:       "missing module absent",
			claim:      Claim{Check: CheckModuleVersion, Subject: "example.com/missing", Want: "absent"},
			wantStatus: StatusVerified, reasonPart: "unknown",
			reasonSuffix:      "version_status=unknown replaced_by=",
			wantVersionStatus: VersionUnknown,
		},
		{
			name:       "missing module version",
			claim:      Claim{Check: CheckModuleVersion, Subject: "example.com/missing", Want: "v1.0.0"},
			wantStatus: StatusRefuted, reasonPart: "unknown",
		},
		{
			name:       "quote",
			claim:      Claim{Check: CheckQuote, Subject: "main.go", Quote: "func VulnerableFunc() {}"},
			wantStatus: StatusVerified, reasonPart: "main.go",
		},
		{
			name:       "multi-line quote",
			claim:      Claim{Check: CheckQuote, Subject: "main.go", Quote: "func VulnerableFunc() {}\n\nconst Secret"},
			wantStatus: StatusVerified, reasonPart: "main.go",
		},
		{
			name:       "quote mismatch",
			claim:      Claim{Check: CheckQuote, Subject: "main.go", Quote: "not present at all"},
			wantStatus: StatusRefuted, reasonPart: "not found",
		},
		{
			name:       "empty quote",
			claim:      Claim{Check: CheckQuote, Subject: "main.go", Quote: ""},
			wantStatus: StatusUnverified, reasonPart: "quote",
		},
		{
			name:       "quote missing file",
			claim:      Claim{Check: CheckQuote, Subject: "nope.go", Quote: "x"},
			wantStatus: StatusRefuted, reasonPart: "not found",
		},
		{
			name:       "quote uses real file bytes",
			claim:      Claim{Check: CheckQuote, Subject: "big.txt", Quote: "NEEDLE"},
			wantStatus: StatusVerified, reasonPart: "big.txt",
		},
		{
			name:       "quote absolute path",
			claim:      Claim{Check: CheckQuote, Subject: "/etc/passwd", Quote: "root"},
			wantStatus: StatusUnverified, reasonPart: "absolute",
		},
		{
			name:       "empty subject",
			claim:      Claim{Check: CheckSymbolPresent, Subject: "", Scope: ScopeFirstParty},
			wantStatus: StatusUnverified, reasonPart: "subject",
		},
		{
			name:       "invalid scope",
			claim:      Claim{Check: CheckOccurrence, Subject: "VulnerableFunc", Scope: Scope("bogus")},
			wantStatus: StatusUnverified, reasonPart: "scope",
		},
		{
			name:       "other",
			claim:      Claim{Check: CheckOther, Subject: "whatever"},
			wantStatus: StatusUnverified, reasonPart: "supporting",
		},
		{
			name:       "unknown check",
			claim:      Claim{Check: CheckKind("bogus"), Subject: "whatever"},
			wantStatus: StatusUnverified, reasonPart: "unknown check",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, reason := CheckClaim(context.Background(), env, &tc.claim)
			if status != tc.wantStatus {
				t.Fatalf("status = %s (%q), want %s", status, reason, tc.wantStatus)
			}
			if reason == "" {
				t.Fatal("reason is empty")
			}
			if tc.reasonPart != "" && !strings.Contains(reason, tc.reasonPart) {
				t.Fatalf("reason = %q, want mention of %q", reason, tc.reasonPart)
			}
			if tc.reasonSuffix != "" && !strings.HasSuffix(reason, tc.reasonSuffix) {
				t.Fatalf("reason = %q, want suffix %q", reason, tc.reasonSuffix)
			}
			if tc.wantVersionStatus != "" {
				if tc.claim.VersionStatus != tc.wantVersionStatus {
					t.Fatalf("version_status = %q, want %q", tc.claim.VersionStatus, tc.wantVersionStatus)
				}
				if tc.claim.ReplacedBy != tc.wantReplacedBy {
					t.Fatalf("replaced_by = %q, want %q", tc.claim.ReplacedBy, tc.wantReplacedBy)
				}
			}
		})
	}

	if status, _ := CheckClaim(context.Background(), env, nil); status != StatusUnverified {
		t.Fatalf("nil claim status = %s, want UNVERIFIED", status)
	}
}

// TestModuleVersionAnnotation pins Q3.2: a verified module_version claim
// reports the advisory verdict on the selected release and the replacement
// target as separate facts. The advisory ranges classify the selected release;
// a locally replaced module can therefore be not_affected and still be
// replaced, so policy must require both facts before treating it as published.
func TestModuleVersionAnnotation(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "go.mod", `module example.com/app

go 1.22

require (
	example.com/affected v1.2.0
	example.com/fixed v2.5.0
	example.com/unknown v1.0.0
	example.com/local v3.1.0
	example.com/stale v2.0.0
	example.com/any_aff v2.0.0
	example.com/any_unknown v2.0.0
	example.com/all_not v2.0.0
)

replace (
	example.com/local v3.1.0 => ../local
	example.com/stale v1.0.0 => ../stale
)
`)
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/affected", Intervals: []VersionInterval{{Introduced: "0", Fixed: "2.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/fixed", Intervals: []VersionInterval{{Introduced: "0", Fixed: "2.5.0"}}},
		{Ecosystem: "Go", Package: "example.com/unknown"},
		{Ecosystem: "Go", Package: "example.com/local", Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/stale", Intervals: []VersionInterval{{Introduced: "0", Fixed: "2.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/any_aff", Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/any_aff/sub", Intervals: []VersionInterval{{Introduced: "0", Fixed: "3.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/any_unknown", Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/any_unknown/sub"},
		{Ecosystem: "Go", Package: "example.com/all_not", Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/all_not/sub", Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.5.0"}}},
	}}
	env := Env{Repo: repo, Advisory: adv}

	cases := []struct {
		name         string
		subject      string
		want         string
		wantStatus   VerifyStatus
		wantVersion  VersionStatus
		wantReplaced string
	}{
		{name: "affected", subject: "example.com/affected", want: "v1.2.0", wantStatus: StatusVerified, wantVersion: VersionAffected},
		{name: "not affected", subject: "example.com/fixed", want: "v2.5.0", wantStatus: StatusVerified, wantVersion: VersionNotAffected},
		{name: "unknown facts", subject: "example.com/unknown", want: "v1.0.0", wantStatus: StatusVerified, wantVersion: VersionUnknown},
		{name: "verified absent", subject: "example.com/absent", want: "absent", wantStatus: StatusVerified, wantVersion: VersionUnknown},
		{name: "local replacement", subject: "example.com/local", want: "v3.1.0", wantStatus: StatusVerified, wantVersion: VersionNotAffected, wantReplaced: "../local"},
		{name: "old-version mismatch", subject: "example.com/stale", want: "v2.0.0", wantStatus: StatusVerified, wantVersion: VersionNotAffected},
		// The module provides two entries; a single version claim names no one
		// selected entry, so its entry-local status is unknown even though the
		// aggregate inventory says affected.
		{name: "affected sub-package leaves the module ambiguous", subject: "example.com/any_aff", want: "v2.0.0", wantStatus: StatusVerified, wantVersion: VersionUnknown},
		{name: "unknown sub-package leaves the module ambiguous", subject: "example.com/any_unknown", want: "v2.0.0", wantStatus: StatusVerified, wantVersion: VersionUnknown},
		{name: "every entry outside ranges is still ambiguous", subject: "example.com/all_not", want: "v2.0.0", wantStatus: StatusVerified, wantVersion: VersionUnknown},
		{name: "refuted version", subject: "example.com/affected", want: "v9.9.9", wantStatus: StatusRefuted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim := Claim{Check: CheckModuleVersion, Subject: tc.subject, Want: tc.want, VersionStatus: VersionAffected, ReplacedBy: "../forged"}
			status, reason := CheckClaim(context.Background(), env, &claim)
			if status != tc.wantStatus {
				t.Fatalf("status = %s (%q), want %s", status, reason, tc.wantStatus)
			}
			if status != StatusVerified {
				if claim.VersionStatus != "" || claim.ReplacedBy != "" {
					t.Fatalf("refuted claim kept annotations: %+v", claim)
				}
				return
			}
			if claim.VersionStatus != tc.wantVersion {
				t.Fatalf("version_status = %q, want %q (reason %q)", claim.VersionStatus, tc.wantVersion, reason)
			}
			if claim.ReplacedBy != tc.wantReplaced {
				t.Fatalf("replaced_by = %q, want %q (reason %q)", claim.ReplacedBy, tc.wantReplaced, reason)
			}
			suffix := "version_status=" + string(tc.wantVersion) + " replaced_by=" + tc.wantReplaced
			if !strings.HasSuffix(reason, suffix) {
				t.Fatalf("reason = %q, want suffix %q", reason, suffix)
			}
		})
	}

	// The aggregate inventory keeps its own meaning: the verifier's
	// entry-local status above is not the module inventory's classification.
	inventory := &ModuleGraph{Modules: []Module{
		{Path: "example.com/any_aff", Version: "v2.0.0"},
		{Path: "example.com/all_not", Version: "v2.0.0"},
	}}
	if got := moduleVersionStatus(adv, inventory, "example.com/any_aff", ""); got != VersionAffected {
		t.Fatalf("aggregate inventory of any_aff = %s, want affected", got)
	}
	if got := moduleVersionStatus(adv, inventory, "example.com/all_not", ""); got != VersionNotAffected {
		t.Fatalf("aggregate inventory of all_not = %s, want not_affected", got)
	}

	var encoded map[string]any
	b, err := json.Marshal(Claim{Check: CheckModuleVersion, Subject: "example.com/local", VersionStatus: VersionNotAffected, ReplacedBy: "../local"})
	if err != nil {
		t.Fatalf("marshal annotated claim: %v", err)
	}
	if err := json.Unmarshal(b, &encoded); err != nil {
		t.Fatalf("unmarshal annotated claim: %v", err)
	}
	if encoded["version_status"] != "not_affected" || encoded["replaced_by"] != "../local" {
		t.Fatalf("json annotations = %s, want version_status and replaced_by names", b)
	}
	b, err = json.Marshal(Claim{Check: CheckModuleVersion, Subject: "example.com/local"})
	if err != nil {
		t.Fatalf("marshal plain claim: %v", err)
	}
	for _, key := range []string{"version_status", "replaced_by"} {
		if strings.Contains(string(b), `"`+key+`"`) {
			t.Fatalf("empty annotation encoded %q: %s", key, b)
		}
	}
}

func TestCheckQuoteModuleFile(t *testing.T) {
	repo := t.TempDir()
	modDir := t.TempDir()
	coreFactsWriteFile(t, modDir, "mod.go", "package dep\n\nfunc Gated() {}\n\n// "+strings.Repeat("x", readMaxLineBytes)+" SECRET\n")
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/dep": modDir},
		Versions: map[string]string{"example.com/dep": "v1.2.3"},
	}
	env := Env{Repo: repo, Sources: sources}

	status, reason := CheckClaim(context.Background(), env, &Claim{
		Check: CheckQuote, Subject: "example.com/dep/mod.go", Quote: "func Gated() {}\n",
	})
	if status != StatusVerified {
		t.Fatalf("status = %s (%q), want VERIFIED", status, reason)
	}
	if !strings.Contains(reason, "mod:example.com/dep@v1.2.3/mod.go") {
		t.Fatalf("reason = %q, want module display path", reason)
	}
	// The quote sits beyond the 512-byte read clipping point; verification
	// reads the real file bytes.
	status, reason = CheckClaim(context.Background(), env, &Claim{
		Check: CheckQuote, Subject: "example.com/dep/mod.go", Quote: "SECRET",
	})
	if status != StatusVerified {
		t.Fatalf("long-line quote status = %s (%q), want VERIFIED", status, reason)
	}
}

func TestOccurrenceImportScoped(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/vulnlib v1.0.0
`)
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

func Serve() {
	vulnlib.Decode("x")
}
`)
	writeLeanTriageFile(t, repo, "other.go", `package product

func Decode() {}

func Use() {
	Decode()
}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/decode.go", `package vulnlib

func Decode(s string) {}
`)
	writeLeanTriageFile(t, repo, "fresh.go", `package product

func Fresh() {}
`)
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		ImportPaths: []string{"example.com/vulnlib"},
		Symbols:     []string{"Decode"},
	}}}
	env := Env{Repo: repo, Advisory: adv}
	ctx := context.Background()

	// The plain search sees the declaration and the call in other.go too; only
	// the occurrence inside the file that imports vulnlib can be reachability.
	hits, cov, err := SearchHits(ctx, env, ScopeFirstParty, "Decode")
	if err != nil {
		t.Fatalf("SearchHits: %v", err)
	}
	if len(hits) != 3 || cov.Skipped != 0 {
		t.Fatalf("unscoped hits = %+v cov=%+v, want 3 hits (declaration plus two uses)", hits, cov)
	}

	status, reason := CheckClaim(ctx, env, &Claim{
		Check: CheckOccurrence, Subject: "Decode", Scope: ScopeFirstParty,
	})
	if status != StatusVerified {
		t.Fatalf("scoped occurrence = %s (%q), want VERIFIED", status, reason)
	}
	if !strings.Contains(reason, "1 of 3 occurrences are in files importing example.com/vulnlib") {
		t.Fatalf("reason = %q, want the importing-file count", reason)
	}

	// A same-named occurrence in a file that does not import the vulnerable
	// package is ignored. Only the vendor copy remains, and vendor is outside
	// first_party, so nothing importing the package is left.
	writeLeanTriageFile(t, repo, "main.go", `package product

func Serve() {}
`)
	status, reason = CheckClaim(ctx, env, &Claim{
		Check: CheckOccurrence, Subject: "Decode", Scope: ScopeFirstParty,
	})
	if status != StatusRefuted {
		t.Fatalf("occurrence without an importer = %s (%q), want REFUTED", status, reason)
	}
	if !strings.Contains(reason, "no occurrence") || !strings.Contains(reason, "files importing the vulnerable package") {
		t.Fatalf("reason = %q, want the no-importer refutation", reason)
	}

	// An import-path subject is the import itself; it keeps the plain count.
	status, reason = CheckClaim(ctx, env, &Claim{
		Check: CheckOccurrence, Subject: "example.com/vulnlib", Scope: ScopeFirstParty,
	})
	if status != StatusRefuted {
		t.Fatalf("import path occurrence = %s (%q), want REFUTED after the import was removed", status, reason)
	}
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

func Serve() {
	vulnlib.Decode("x")
}
`)
	status, reason = CheckClaim(ctx, env, &Claim{
		Check: CheckOccurrence, Subject: "example.com/vulnlib", Scope: ScopeFirstParty,
	})
	if status != StatusVerified || !strings.Contains(reason, "occurrence") {
		t.Fatalf("import path occurrence = %s (%q), want plain VERIFIED count", status, reason)
	}
}

func TestSymbolLiveRestrictedToDeclaringPackage(t *testing.T) {
	repo := t.TempDir()
	modDir := t.TempDir()
	writeLeanTriageFile(t, modDir, "api/api.go", `package api

func Target() {}

func Caller() {
	Target()
}

func Idle() {}
`)
	writeLeanTriageFile(t, modDir, "other/other.go", `package other

import "example.com/dep/api"

func Use() {
	api.Target()
	api.Idle()
}
`)
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/dep": modDir},
		Versions: map[string]string{"example.com/dep": "v1.0.0"},
	}
	env := Env{Repo: repo, Sources: sources}
	scope := Scope("module:example.com/dep")
	ctx := context.Background()

	status, reason := CheckClaim(ctx, env, &Claim{Check: CheckSymbolLive, Subject: "Target", Scope: scope})
	if status != StatusVerified {
		t.Fatalf("Target live = %s (%q), want VERIFIED", status, reason)
	}
	if !strings.Contains(reason, "1 call site") {
		t.Fatalf("reason = %q, want exactly the declaring-package call", reason)
	}
	if !strings.Contains(reason, "api/api.go") || strings.Contains(reason, "other/other.go") {
		t.Fatalf("reason = %q, want the call in api only", reason)
	}
	if !strings.Contains(reason, "declaring package") || !strings.Contains(reason, "mod:example.com/dep@v1.0.0/api") {
		t.Fatalf("reason = %q, want the declaring package named", reason)
	}

	// Idle is declared and called in other/, but its declaring package is api/
	// only; the same-named call in other/ does not make it live.
	status, reason = CheckClaim(ctx, env, &Claim{Check: CheckSymbolLive, Subject: "Idle", Scope: scope})
	if status != StatusRefuted || !strings.Contains(reason, "no call site") {
		t.Fatalf("Idle live = %s (%q), want REFUTED", status, reason)
	}
	if strings.Contains(reason, "other/other.go") {
		t.Fatalf("reason = %q, the other package must not count", reason)
	}

	status, reason = CheckClaim(ctx, env, &Claim{Check: CheckSymbolNotLive, Subject: "Idle", Scope: scope})
	if status != StatusVerified || !strings.Contains(reason, "0 call sites") {
		t.Fatalf("Idle not live = %s (%q), want VERIFIED", status, reason)
	}

	status, reason = CheckClaim(ctx, env, &Claim{Check: CheckSymbolLive, Subject: "Absent", Scope: scope})
	if status != StatusUnverified || !strings.Contains(reason, "not declared") {
		t.Fatalf("undeclared symbol = %s (%q), want UNVERIFIED", status, reason)
	}
}

func TestCheckTransitiveImport(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	github.com/moby/spdystream v0.2.0
	github.com/third/tool v1.0.0
	example.com/top v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# github.com/moby/spdystream v0.2.0
## explicit; go 1.22
github.com/moby/spdystream
# github.com/third/tool v1.0.0
## explicit; go 1.22
github.com/third/tool
# example.com/quiet v1.0.0
## explicit; go 1.22
example.com/quiet
# example.com/top v1.0.0
## explicit; go 1.22
example.com/top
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
	writeLeanTriageFile(t, repo, "vendor/example.com/quiet/quiet.go", `package quiet

func Quiet() {}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/top/top.go", `package top

import "github.com/third/tool"

func Use() {
	tool.Use()
}
`)
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "github.com/moby/spdystream",
		ImportPaths: []string{"github.com/moby/spdystream"},
	}}}
	env := Env{Repo: repo, Advisory: adv}
	ctx := context.Background()

	status, reason := CheckClaim(ctx, env, &Claim{
		Check: CheckTransitiveImport, Subject: "github.com/third/tool", Scope: ScopeVendor,
	})
	if status != StatusVerified {
		t.Fatalf("transitive import = %s (%q), want VERIFIED", status, reason)
	}
	if !strings.Contains(reason, "vendor/github.com/third/tool/tool.go:3 imports github.com/moby/spdystream") {
		t.Fatalf("reason = %q, want file:line and import path", reason)
	}

	// The top module does not import the advisory package itself; it imports
	// the tool module, which does. The two-hop closure verifies it.
	status, reason = CheckClaim(ctx, env, &Claim{
		Check: CheckTransitiveImport, Subject: "example.com/top",
	})
	if status != StatusVerified {
		t.Fatalf("two-hop transitive import = %s (%q), want VERIFIED", status, reason)
	}
	if !strings.Contains(reason, "vendor/example.com/top/top.go:3 imports github.com/third/tool, which imports github.com/moby/spdystream") {
		t.Fatalf("reason = %q, want the two-hop edge and the advisory path", reason)
	}

	status, reason = CheckClaim(ctx, env, &Claim{
		Check: CheckTransitiveImport, Subject: "example.com/quiet",
	})
	if status != StatusRefuted || !strings.Contains(reason, "no file under example.com/quiet imports an advisory package") {
		t.Fatalf("quiet dependency = %s (%q), want REFUTED", status, reason)
	}

	status, reason = CheckClaim(ctx, env, &Claim{
		Check: CheckTransitiveImport, Subject: "example.com/unresolvable",
	})
	if status != StatusUnverified || !strings.Contains(reason, "source of example.com/unresolvable is unavailable") {
		t.Fatalf("unresolvable dependency = %s (%q), want UNVERIFIED", status, reason)
	}
}

func TestOccurrenceScopedByAdvisoryImportPaths(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "child.go", `package product

import "example.com/vulnlib/agent/trace"

func Trace() {
	New()
}
`)
	writeLeanTriageFile(t, repo, "direct.go", `package product

import "example.com/vulnlib/agent"

func Agent() {
	New()
}
`)
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		ImportPaths: []string{"example.com/vulnlib/agent"},
		Symbols:     []string{"New"},
	}}}
	env := Env{Repo: repo, Advisory: adv}
	ctx := context.Background()

	status, reason := CheckClaim(ctx, env, &Claim{Check: CheckOccurrence, Subject: "New", Scope: ScopeFirstParty})
	if status != StatusVerified {
		t.Fatalf("scoped occurrence = %s (%q), want VERIFIED", status, reason)
	}
	if !strings.Contains(reason, "1 of 2 occurrences are in files importing example.com/vulnlib/agent") {
		t.Fatalf("reason = %q, want only the exact-import-path file counted", reason)
	}

	// A file importing only a child of the advisory package does not count
	// when the advisory lists exact import paths.
	writeLeanTriageFile(t, repo, "direct.go", `package product

func Agent() {
	New()
}
`)
	status, reason = CheckClaim(ctx, env, &Claim{Check: CheckOccurrence, Subject: "New", Scope: ScopeFirstParty})
	if status != StatusRefuted {
		t.Fatalf("child-import occurrence = %s (%q), want REFUTED", status, reason)
	}

	// Without import paths the advisory package path stands for its children.
	env.Advisory = &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
		Symbols:   []string{"New"},
	}}}
	status, reason = CheckClaim(ctx, env, &Claim{Check: CheckOccurrence, Subject: "New", Scope: ScopeFirstParty})
	if status != StatusVerified {
		t.Fatalf("package-scoped occurrence = %s (%q), want VERIFIED", status, reason)
	}
	if !strings.Contains(reason, "example.com/vulnlib and its subpackages") {
		t.Fatalf("reason = %q, want the package-path scope named", reason)
	}
}

func TestCheckTransitiveImportExactImportPathOnly(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/tool v1.0.0
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/tool v1.0.0
## explicit; go 1.22
example.com/tool
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/tool/tool.go", `package tool

import "example.com/vulnlib/proto"

func Use() {
	proto.Encode()
}
`)
	env := Env{Repo: repo, Advisory: &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     "example.com/vulnlib",
		ImportPaths: []string{"example.com/vulnlib/encoding/protojson"},
	}}}}
	ctx := context.Background()

	status, reason := CheckClaim(ctx, env, &Claim{Check: CheckTransitiveImport, Subject: "example.com/tool"})
	if status != StatusRefuted {
		t.Fatalf("sibling-package import = %s (%q), want REFUTED when import paths are listed", status, reason)
	}

	// An advisory without import paths falls back to the package path and its
	// children, so the same import now verifies.
	env.Advisory = &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/vulnlib",
	}}}
	status, reason = CheckClaim(ctx, env, &Claim{Check: CheckTransitiveImport, Subject: "example.com/tool"})
	if status != StatusVerified {
		t.Fatalf("child-package import = %s (%q), want VERIFIED without import paths", status, reason)
	}
	if !strings.Contains(reason, "imports example.com/vulnlib/proto") {
		t.Fatalf("reason = %q, want the imported package named", reason)
	}
}

func TestCheckGeneratedCode(t *testing.T) {
	ctx := context.Background()

	t.Run("pre-fix artifact verifies with the two paired facts", func(t *testing.T) {
		f := newGeneratedFixture(t)
		claim := Claim{Check: CheckGeneratedCode, Subject: f.dependency}
		status, reason := CheckClaim(ctx, f.env, &claim)
		if status != StatusVerified {
			t.Fatalf("status = %s (%q), want VERIFIED", status, reason)
		}
		for _, want := range []string{"pre_fix", f.dependency, "artifact among", "imports", "occurrence"} {
			if !strings.Contains(reason, want) {
				t.Fatalf("reason = %q, want %q", reason, want)
			}
		}
		if len(claim.generatedModules) != 1 || claim.generatedModules[0] != f.module {
			t.Fatalf("generatedModules = %v, want [%s]", claim.generatedModules, f.module)
		}
	})

	t.Run("a fixed emission refutes", func(t *testing.T) {
		f := newGeneratedFixture(t)
		f.writeArtifact(t, generatedFixedLine)
		claim := Claim{Check: CheckGeneratedCode, Subject: f.dependency}
		status, reason := CheckClaim(ctx, f.env, &claim)
		if status != StatusRefuted || !strings.Contains(reason, "fixed") {
			t.Fatalf("status/reason = %s (%q), want REFUTED with fixed", status, reason)
		}
		if len(claim.generatedModules) != 0 {
			t.Fatalf("refuted claim carried modules: %v", claim.generatedModules)
		}
	})

	t.Run("missing sources and artifacts are unverified", func(t *testing.T) {
		f := newGeneratedFixture(t)
		if err := os.RemoveAll(f.fixedDir); err != nil {
			t.Fatal(err)
		}
		claim := Claim{Check: CheckGeneratedCode, Subject: f.dependency}
		if status, reason := CheckClaim(ctx, f.env, &claim); status != StatusUnverified || !strings.Contains(reason, "unknown") {
			t.Fatalf("missing fixed source = %s (%q), want UNVERIFIED unknown", status, reason)
		}

		f = newGeneratedFixture(t)
		f.removeArtifact(t)
		claim = Claim{Check: CheckGeneratedCode, Subject: f.dependency}
		if status, reason := CheckClaim(ctx, f.env, &claim); status != StatusUnverified || !strings.Contains(reason, "unknown") {
			t.Fatalf("missing artifact = %s (%q), want UNVERIFIED unknown", status, reason)
		}
	})

	t.Run("mutated generator source and absent first-party use do not verify", func(t *testing.T) {
		f := newGeneratedFixture(t)
		writeLeanTriageFile(t, f.installedDir, "plugin/emit/emit.go", generatedEmitterBody(generatedFixedLine))
		claim := Claim{Check: CheckGeneratedCode, Subject: f.dependency}
		if status, reason := CheckClaim(ctx, f.env, &claim); status != StatusUnverified {
			t.Fatalf("mutated emitter = %s (%q), want UNVERIFIED", status, reason)
		}

		f = newGeneratedFixture(t)
		if err := os.RemoveAll(filepath.Join(f.repo, "tools")); err != nil {
			t.Fatal(err)
		}
		claim = Claim{Check: CheckGeneratedCode, Subject: f.dependency}
		if status, reason := CheckClaim(ctx, f.env, &claim); status != StatusUnverified || !strings.Contains(reason, "first-party code does not import") {
			t.Fatalf("absent first-party use = %s (%q), want UNVERIFIED", status, reason)
		}
	})

	t.Run("ineligible and unsafe subjects do not verify", func(t *testing.T) {
		f := newGeneratedFixture(t)
		for _, subject := range []string{"example.com/other", "../escape", ""} {
			claim := Claim{Check: CheckGeneratedCode, Subject: subject}
			if status, reason := CheckClaim(ctx, f.env, &claim); status != StatusUnverified {
				t.Fatalf("subject %q = %s (%q), want UNVERIFIED", subject, status, reason)
			}
		}
	})
}

func TestCheckFixedCodePresent(t *testing.T) {
	const modPath = "example.com/vulnlib"
	installedDir := t.TempDir()
	fixedDir := t.TempDir()
	writeLeanTriageFile(t, installedDir, "lib.go", `package vulnlib

func Gated() {
	old()
}

func Old() {}
`)
	writeLeanTriageFile(t, fixedDir, "lib.go", `package vulnlib

func Gated() {
	old()
}

func Old() {}
`)
	sources := &ModuleSources{
		Dirs:          map[string]string{modPath: installedDir},
		Versions:      map[string]string{modPath: "v1.0.0"},
		FixedDirs:     map[string]string{modPath: fixedDir},
		FixedVersions: map[string]string{modPath: "v1.2.0"},
	}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   modPath,
		Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}},
		Symbols:   []string{"Gated"},
	}}}
	env := Env{Repo: t.TempDir(), Sources: sources, Advisory: adv}
	ctx := context.Background()

	claim := Claim{Check: CheckFixedCodePresent, Subject: modPath}
	status, reason := CheckClaim(ctx, env, &claim)
	if status != StatusVerified {
		t.Fatalf("identical fixed code = %s (%q), want VERIFIED", status, reason)
	}
	for _, want := range []string{"identical", "example.com/vulnlib", "v1.0.0", "v1.2.0"} {
		if !strings.Contains(reason, want) {
			t.Fatalf("reason = %q, want %q", reason, want)
		}
	}

	claim.Scope = Scope("module:" + modPath)
	if status, reason = CheckClaim(ctx, env, &claim); status != StatusVerified {
		t.Fatalf("module-scoped fixed code = %s (%q), want VERIFIED", status, reason)
	}

	writeLeanTriageFile(t, fixedDir, "lib.go", `package vulnlib

func Gated() {
	next()
}
`)
	claim.Scope = ""
	status, reason = CheckClaim(ctx, env, &claim)
	if status != StatusRefuted {
		t.Fatalf("changed fixed code = %s (%q), want REFUTED", status, reason)
	}
	if !strings.Contains(reason, "differ") || !strings.Contains(reason, "example.com/vulnlib") {
		t.Fatalf("reason = %q, want the differing package named", reason)
	}

	writeLeanTriageFile(t, fixedDir, "lib.go", `package vulnlib

func New() {}
`)
	status, reason = CheckClaim(ctx, env, &claim)
	// A fixed release whose package lost the installed files is not the same
	// code: the package differs, which refutes fixed presence rather than
	// leaving it unknown.
	if status != StatusRefuted || !strings.Contains(reason, "differ") {
		t.Fatalf("package missing from the fixed release = %s (%q), want REFUTED with the differing package", status, reason)
	}

	claim.Scope = ScopeVendor
	status, reason = CheckClaim(ctx, env, &claim)
	if status != StatusUnverified || !strings.Contains(reason, "scope must be empty or module:") {
		t.Fatalf("wrong scope = %s (%q), want UNVERIFIED with the scope rule", status, reason)
	}
}

func TestCheckSymbolLiveAndNotLive(t *testing.T) {
	repo := t.TempDir()
	modDir := t.TempDir()
	writeLeanTriageFile(t, modDir, "dep.go", `package dep

// Target() is only mentioned here.
func Target() {}

func Caller() {
	Target()
}

// Quiet() is only mentioned here.
func Quiet() {}

type QuietAPI interface {
	Quiet
}
`)
	writeLeanTriageFile(t, modDir, "method.go", `package dep

type T struct{}

func (t T) M() {}

func callMethod(t T) {
	t.M()
}
`)
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/dep": modDir},
		Versions: map[string]string{"example.com/dep": "v1.0.0"},
	}
	env := Env{Repo: repo, Sources: sources}
	scope := Scope("module:example.com/dep")
	ctx := context.Background()

	cases := []struct {
		name       string
		check      CheckKind
		subject    string
		scope      Scope
		wantStatus VerifyStatus
		reasonPart string
	}{
		{
			name: "declaration and call site", check: CheckSymbolLive, subject: "Target", scope: scope,
			wantStatus: StatusVerified, reasonPart: "1 call site",
		},
		{
			name: "comment and declaration are not call sites", check: CheckSymbolNotLive, subject: "Quiet", scope: scope,
			wantStatus: StatusVerified, reasonPart: "0 call sites",
		},
		{
			name: "a call site refutes not_live", check: CheckSymbolNotLive, subject: "Target", scope: scope,
			wantStatus: StatusRefuted, reasonPart: "call site",
		},
		{
			name: "no call site refutes live", check: CheckSymbolLive, subject: "Quiet", scope: scope,
			wantStatus: StatusRefuted, reasonPart: "no call site",
		},
		{
			name: "qualified method searches its last segment", check: CheckSymbolLive, subject: "T.M", scope: scope,
			wantStatus: StatusVerified, reasonPart: "1 call site",
		},
		{
			name: "first-party scope is not a dependency scope", check: CheckSymbolLive, subject: "Target", scope: ScopeFirstParty,
			wantStatus: StatusUnverified, reasonPart: "dependency source scope",
		},
		{
			name: "empty subject", check: CheckSymbolNotLive, subject: "", scope: scope,
			wantStatus: StatusUnverified, reasonPart: "subject",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim := Claim{Check: tc.check, Subject: tc.subject, Scope: tc.scope}
			status, reason := CheckClaim(ctx, env, &claim)
			if status != tc.wantStatus {
				t.Fatalf("status = %s (%q), want %s", status, reason, tc.wantStatus)
			}
			if !strings.Contains(reason, tc.reasonPart) {
				t.Fatalf("reason = %q, want mention of %q", reason, tc.reasonPart)
			}
		})
	}

	t.Run("skipped file makes the scan incomplete", func(t *testing.T) {
		modDir := t.TempDir()
		writeLeanTriageFile(t, modDir, "quiet.go", "package dep\n\nfunc Quiet() {}\n")
		writeLeanTriageFile(t, modDir, "huge.go", strings.Repeat("x", scanMaxLineBytes+16)+"\n")
		env := Env{Repo: repo, Sources: &ModuleSources{
			Dirs:     map[string]string{"example.com/dep": modDir},
			Versions: map[string]string{"example.com/dep": "v1.0.0"},
		}}
		for _, check := range []CheckKind{CheckSymbolLive, CheckSymbolNotLive} {
			claim := Claim{Check: check, Subject: "Quiet", Scope: scope}
			status, reason := CheckClaim(ctx, env, &claim)
			if status != StatusUnverified || !strings.Contains(reason, "scan incomplete: 1 files skipped") {
				t.Fatalf("%s = %s (%q), want UNVERIFIED incomplete scan", check, status, reason)
			}
		}
	})
}

func TestSymbolNotLiveBuildClosure(t *testing.T) {
	repo := t.TempDir()
	modDir := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/dep v1.0.0
`)
	// A same-named product declaration must not end the search: the advisory
	// symbol is declared, and called, in the dependency's own source.
	writeLeanTriageFile(t, repo, "app/target.go", `package app

func Target() {}
`)
	writeLeanTriageFile(t, modDir, "api/api.go", `package api

func Target() {}
`)
	writeLeanTriageFile(t, modDir, "other/other.go", `package other

import "example.com/dep/api"

func Use() {
	api.Target()
}
`)
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/dep": modDir},
		Versions: map[string]string{"example.com/dep": "v1.0.0"},
	}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   "example.com/dep/api",
		Symbols:   []string{"Target"},
	}}}
	env := Env{Repo: repo, Sources: sources, Advisory: adv}
	ctx := context.Background()
	claim := &Claim{Check: CheckSymbolNotLive, Subject: "Target", Scope: ScopeAllGo}

	// The only caller is a sibling package of the declaring module, outside
	// the snapshot; a measurement that stops at all_go calls this not live.
	status, reason := CheckClaim(ctx, env, claim)
	if status != StatusRefuted {
		t.Fatalf("external sibling-package caller = %s (%q), want REFUTED", status, reason)
	}
	if !strings.Contains(reason, "mod:example.com/dep@v1.0.0/other/other.go") {
		t.Fatalf("reason = %q, want the external call location", reason)
	}

	// Without the call the dependency source still declares the symbol, so a
	// complete closure verifies zero call sites.
	writeLeanTriageFile(t, modDir, "other/other.go", `package other

func Use() {}
`)
	status, reason = CheckClaim(ctx, env, claim)
	if status != StatusVerified || !strings.Contains(reason, "0 call sites") {
		t.Fatalf("dependency source without caller = %s (%q), want VERIFIED 0 call sites", status, reason)
	}
	if !strings.Contains(reason, "mod:example.com/dep@v1.0.0/api") {
		t.Fatalf("reason = %q, want the external declaring package", reason)
	}

	// A required module whose source is not available makes the closure
	// incomplete; it is never a zero.
	env.Sources = &ModuleSources{}
	status, reason = CheckClaim(ctx, env, claim)
	if status != StatusUnverified {
		t.Fatalf("missing dependency source = %s (%q), want UNVERIFIED", status, reason)
	}
	if reason != "build closure incomplete: source of example.com/dep unavailable" {
		t.Fatalf("reason = %q, want the build-closure reason", reason)
	}

	// Readable source that never declares the symbol: the product's
	// same-named function is declared in all_go, so the complete closure
	// still measures zero calls of that name.
	quietDir := t.TempDir()
	writeLeanTriageFile(t, quietDir, "api/api.go", `package api

func Other() {}
`)
	env.Sources = &ModuleSources{
		Dirs:     map[string]string{"example.com/dep": quietDir},
		Versions: map[string]string{"example.com/dep": "v1.0.0"},
	}
	status, reason = CheckClaim(ctx, env, claim)
	if status != StatusVerified || !strings.Contains(reason, "0 call sites") {
		t.Fatalf("source without the declaration = %s (%q), want VERIFIED 0 call sites", status, reason)
	}

	// With no declaration anywhere the same measurement stays UNVERIFIED.
	writeLeanTriageFile(t, repo, "app/target.go", `package app

func Unrelated() {}
`)
	status, reason = CheckClaim(ctx, env, claim)
	if status != StatusUnverified {
		t.Fatalf("symbol declared nowhere = %s (%q), want UNVERIFIED", status, reason)
	}
	if reason != "symbol not declared in all_go nor in an affected module source: Target" {
		t.Fatalf("reason = %q, want the not-declared reason", reason)
	}

	// An unreadable or unparseable file in the declaring module makes the
	// closure incomplete even when all_go has a same-named declaration.
	writeLeanTriageFile(t, repo, "app/target.go", `package app

func Target() {}
`)
	writeLeanTriageFile(t, modDir, "other/other.go", `package other

func Use() {}
`)
	writeLeanTriageFile(t, modDir, "broken/broken.go", strings.Repeat("x", scanMaxLineBytes+16)+"\n")
	env.Sources = sources
	status, reason = CheckClaim(ctx, env, claim)
	if status != StatusUnverified || !strings.Contains(reason, "scan incomplete") {
		t.Fatalf("unreadable declaring source = %s (%q), want UNVERIFIED incomplete scan", status, reason)
	}

	// Cancellation is a measurement failure, not a zero.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	status, reason = CheckClaim(canceled, env, claim)
	if status != StatusUnverified || !strings.Contains(reason, context.Canceled.Error()) {
		t.Fatalf("canceled measurement = %s (%q), want UNVERIFIED cancellation", status, reason)
	}

	t.Run("vendored declaring source is measured once in all_go", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/vendored v1.0.0
## explicit; go 1.22
example.com/vendored/api
example.com/vendored/other
`)
		writeLeanTriageFile(t, repo, "vendor/example.com/vendored/api/api.go", `package api

func Target() {}
`)
		writeLeanTriageFile(t, repo, "vendor/example.com/vendored/other/other.go", `package other

import "example.com/vendored/api"

func Use() {
	api.Target()
}
`)
		adv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/vendored",
			Symbols:   []string{"Target"},
		}}}
		claim := &Claim{Check: CheckSymbolNotLive, Subject: "Target", Scope: ScopeAllGo}
		env := Env{Repo: repo, Advisory: adv}
		status, reason := CheckClaim(context.Background(), env, claim)
		if status != StatusRefuted || !strings.Contains(reason, "vendor/example.com/vendored/other/other.go") {
			t.Fatalf("vendored caller = %s (%q), want REFUTED at the vendored call", status, reason)
		}
		// Recording the same tree as the module's source must not count the
		// one call twice.
		env.Sources = &ModuleSources{
			Vendored: map[string]bool{"example.com/vendored": true},
			Dirs: map[string]string{"example.com/vendored": filepath.Join(
				repo, "vendor", "example.com", "vendored")},
			Versions: map[string]string{"example.com/vendored": "v1.0.0"},
		}
		status, reason = CheckClaim(context.Background(), env, claim)
		if status != StatusRefuted || !strings.Contains(reason, "1 call site") {
			t.Fatalf("recorded vendored source = %s (%q), want one measured call site", status, reason)
		}
	})

	t.Run("an unlisted advisory module is still part of the closure", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22
`)
		// A same-named product declaration must not verify a zero while the
		// module that owns the advisory symbol is invisible to the graph and
		// the recorded sources.
		writeLeanTriageFile(t, repo, "app/target.go", `package app

func Target() {}
`)
		adv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/indirect/api",
			Symbols:   []string{"Target"},
		}}}
		claim := &Claim{Check: CheckSymbolNotLive, Subject: "Target", Scope: ScopeAllGo}
		env := Env{Repo: repo, Advisory: adv}
		status, reason := CheckClaim(context.Background(), env, claim)
		if status != StatusUnverified || !strings.Contains(reason, "build closure incomplete: source of ") {
			t.Fatalf("unlisted advisory module = %s (%q), want UNVERIFIED closure reason", status, reason)
		}
		if !strings.Contains(reason, "example.com/indirect/api") {
			t.Fatalf("reason = %q, want the unclaimed advisory path named", reason)
		}

		// Once a source key resolves the module by longest prefix, every
		// package is measured: the sibling-package caller refutes the
		// negative even though the graph never listed the module.
		modDir := t.TempDir()
		writeLeanTriageFile(t, modDir, "api/api.go", `package api

func Target() {}
`)
		writeLeanTriageFile(t, modDir, "other/other.go", `package other

import "example.com/indirect/api"

func Use() {
	api.Target()
}
`)
		env.Sources = &ModuleSources{
			Dirs:     map[string]string{"example.com/indirect": modDir},
			Versions: map[string]string{"example.com/indirect": "v1.0.0"},
		}
		status, reason = CheckClaim(context.Background(), env, claim)
		if status != StatusRefuted || !strings.Contains(reason, "mod:example.com/indirect@v1.0.0/other/other.go") {
			t.Fatalf("readable unlisted module = %s (%q), want REFUTED at the sibling caller", status, reason)
		}
	})

	t.Run("a textual sibling is not the declaring module", func(t *testing.T) {
		repo := t.TempDir()
		xDir := t.TempDir()
		writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/x v1.0.0
`)
		writeLeanTriageFile(t, repo, "app/target.go", `package app

func Target() {}
`)
		writeLeanTriageFile(t, xDir, "x.go", `package x

func Other() {}
`)
		adv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/x2/pkg",
			Symbols:   []string{"Target"},
		}}}
		env := Env{
			Repo:     repo,
			Advisory: adv,
			Sources: &ModuleSources{
				Dirs:     map[string]string{"example.com/x": xDir},
				Versions: map[string]string{"example.com/x": "v1.0.0"},
			},
		}
		claim := &Claim{Check: CheckSymbolNotLive, Subject: "Target", Scope: ScopeAllGo}
		status, reason := CheckClaim(context.Background(), env, claim)
		if status != StatusUnverified || !strings.Contains(reason, "build closure incomplete") {
			t.Fatalf("textual sibling = %s (%q), want UNVERIFIED closure reason", status, reason)
		}
		// example.com/x shares only a string prefix; it must not stand in for
		// the module that owns example.com/x2/pkg.
		if strings.Contains(reason, "source of example.com/x unavailable") {
			t.Fatalf("reason = %q, the textual sibling must not be the unavailable module", reason)
		}
	})
}

func TestClassifyVersionIntervals(t *testing.T) {
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/two", Intervals: []VersionInterval{
			{Introduced: "0", Fixed: "1.2.3"},
			{Introduced: "1.4.0", Fixed: "1.5.0"},
		}},
		{Ecosystem: "Go", Package: "example.com/last", Intervals: []VersionInterval{
			{Introduced: "1.0.0", LastAffected: "1.3.0"},
		}},
		{Ecosystem: "Go", Package: "example.com/pinned", Versions: []string{"1.0.0", "1.1.0"}},
		{Ecosystem: "Go", Package: "example.com/open", Intervals: []VersionInterval{{Introduced: "2.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/bad", Intervals: []VersionInterval{{Introduced: "not-semver", Fixed: "also-bad"}}},
		{Ecosystem: "Go", Package: "example.com/multi", Intervals: []VersionInterval{
			{Introduced: "0", Fixed: "2.0.0"},
			{Introduced: "bad"},
		}},
		{Ecosystem: "npm", Package: "example.com/two", Intervals: []VersionInterval{{Introduced: "9.0.0", Fixed: "10.0.0"}}},
	}}
	cases := []struct {
		pkg     string
		version string
		want    VersionStatus
	}{
		{"example.com/two", "v1.0.0", VersionAffected},
		{"example.com/two", "1.2.2", VersionAffected},
		{"example.com/two", "v1.2.3", VersionNotAffected},
		{"example.com/two", "v1.3.9", VersionNotAffected},
		{"example.com/two", "v1.4.0", VersionAffected},
		{"example.com/two", "v1.4.99", VersionAffected},
		{"example.com/two", "v1.5.0", VersionNotAffected},
		{"example.com/two", "v2.0.0", VersionNotAffected},
		{"example.com/two", "1.2.3+incompatible", VersionNotAffected},
		{"example.com/two", "", VersionUnknown},
		{"example.com/two", "not-a-version", VersionUnknown},
		{"example.com/last", "v1.0.0", VersionAffected},
		{"example.com/last", "v1.3.0", VersionAffected},
		{"example.com/last", "v1.3.1", VersionNotAffected},
		{"example.com/pinned", "v1.0.0", VersionAffected},
		{"example.com/pinned", "1.1.0", VersionAffected},
		{"example.com/pinned", "v1.2.0", VersionNotAffected},
		{"example.com/open", "v2.0.0", VersionAffected},
		{"example.com/open", "v2.5.0", VersionAffected},
		{"example.com/open", "v1.9.9", VersionNotAffected},
		{"example.com/bad", "v1.0.0", VersionUnknown},
		{"example.com/multi", "v1.0.0", VersionAffected},
		{"example.com/multi", "v3.0.0", VersionUnknown},
		{"example.com/nope", "v1.0.0", VersionUnknown},
		{"", "v1.0.0", VersionUnknown},
	}
	for _, tc := range cases {
		if got := ClassifyVersion(adv, tc.pkg, tc.version); got != tc.want {
			t.Errorf("ClassifyVersion(%q, %q) = %s, want %s", tc.pkg, tc.version, got, tc.want)
		}
	}
	if got := ClassifyVersion(nil, "example.com/two", "v1.0.0"); got != VersionUnknown {
		t.Errorf("nil advisory = %s, want unknown", got)
	}
}

// TestImportPathAbsenceQuoted pins the Q2 predicate: a path absence is measured
// on complete string literals, not on any raw substring, and the raw search
// stays unchanged so a model can cite it.
func TestImportPathAbsenceQuoted(t *testing.T) {
	const subject = "example.com/vuln/api"
	ctx := context.Background()

	for _, tc := range []struct {
		subject string
		want    bool
	}{
		{subject, true},
		{"pkg/verification", true},
		{"ServeAgent", false},
		{"two words/x", false},
		{"tab\tpath/x", false},
	} {
		if got := importPathSubject(tc.subject); got != tc.want {
			t.Errorf("importPathSubject(%q) = %v, want %v", tc.subject, got, tc.want)
		}
	}

	t.Run("only complete literals refute the root absence", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vuln/api/child"

import "example.com/vuln/api"

// example.com/vuln/api is mentioned in a comment.
var path = `+"`example.com/vuln/api`"+`
`)
		env := Env{Repo: repo}
		hits, cov, err := SearchHits(ctx, env, ScopeFirstParty, subject)
		if err != nil {
			t.Fatalf("SearchHits: %v", err)
		}
		if len(hits) != 4 || cov.Skipped != 0 {
			t.Fatalf("raw hits/coverage = %+v/%+v, want all four occurrences", hits, cov)
		}
		quoted := quotedPathHits(hits, subject)
		if len(quoted) != 2 {
			t.Fatalf("quoted hits = %+v, want the two complete literals", quoted)
		}
		if quoted[0].Path != "main.go" || quoted[0].Line != 5 ||
			quoted[1].Path != "main.go" || quoted[1].Line != 8 {
			t.Fatalf("quoted locations = %+v, want main.go:5 and main.go:8", quoted)
		}

		status, reason := CheckClaim(ctx, env, &Claim{
			Check: CheckAbsence, Subject: subject, Scope: ScopeFirstParty,
		})
		if status != StatusRefuted {
			t.Fatalf("path absence = %s (%q), want REFUTED by the complete literals", status, reason)
		}
		for _, want := range []string{"2 quoted occurrences", "main.go:5"} {
			if !strings.Contains(reason, want) {
				t.Fatalf("reason = %q, want mention of %q", reason, want)
			}
		}
		for _, rawOnly := range []string{"main.go:3", "main.go:7"} {
			if strings.Contains(reason, rawOnly) {
				t.Fatalf("reason = %q, cites raw-only match %q", reason, rawOnly)
			}
		}

		// The raw occurrence is a positive measurement and keeps the whole
		// search, including the child import and the comment mention.
		status, reason = CheckClaim(ctx, env, &Claim{
			Check: CheckOccurrence, Subject: subject, Scope: ScopeFirstParty,
		})
		if status != StatusVerified || !strings.Contains(reason, "4 occurrences") {
			t.Fatalf("path occurrence = %s (%q), want the raw count", status, reason)
		}

		result, hash, err := ExecuteObservation(ctx, env, KindSearch, map[string]any{
			"subject": subject, "scope": string(ScopeFirstParty),
		})
		if err != nil {
			t.Fatalf("ExecuteObservation: %v", err)
		}
		for _, want := range []string{
			"hits=4 ",
			`main.go:3: import "example.com/vuln/api/child"`,
			`main.go:5: import "example.com/vuln/api"`,
			"main.go:7: // example.com/vuln/api is mentioned in a comment.",
			"main.go:8: var path = `example.com/vuln/api`",
		} {
			if !strings.Contains(result, want) {
				t.Fatalf("raw search result lost %q:\n%s", want, result)
			}
		}

		// The recorded raw search replays and is accepted as support: the
		// claim is decided by the runtime's own quoted measurement, not by
		// changing the observation's bytes.
		obs := map[string]Observation{"obs-1": {
			ID: "obs-1", Kind: KindSearch,
			Args:   map[string]any{"subject": subject, "scope": string(ScopeFirstParty)},
			Result: result, Hash: hash,
		}}
		got := VerifyClaims(ctx, env, []Claim{{
			ID: "c1", Role: RoleDecisive, Check: CheckAbsence,
			Subject: subject, Scope: ScopeFirstParty, Observations: []string{"obs-1"},
		}}, obs)
		if len(got) != 1 || got[0].Status != StatusRefuted {
			t.Fatalf("cited raw search = %+v, want the verified quoted measurement to refute", got)
		}
	})

	t.Run("a child import and a comment mention do not refute the root absence", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vuln/api/child"

// example.com/vuln/api is mentioned but never imported.
`)
		env := Env{Repo: repo}
		status, reason := CheckClaim(ctx, env, &Claim{
			Check: CheckAbsence, Subject: subject, Scope: ScopeFirstParty,
		})
		if status != StatusVerified || !strings.Contains(reason, "0 quoted occurrences") {
			t.Fatalf("root absence = %s (%q), want verified quoted absence", status, reason)
		}
		status, reason = CheckClaim(ctx, env, &Claim{
			Check: CheckOccurrence, Subject: subject, Scope: ScopeFirstParty,
		})
		if status != StatusVerified || !strings.Contains(reason, "2 occurrences") {
			t.Fatalf("raw occurrence = %s (%q), want the two raw mentions", status, reason)
		}
		result, _, err := ExecuteObservation(ctx, env, KindSearch, map[string]any{
			"subject": subject, "scope": string(ScopeFirstParty),
		})
		if err != nil {
			t.Fatalf("ExecuteObservation: %v", err)
		}
		if !strings.Contains(result, "hits=2 ") ||
			!strings.Contains(result, `main.go:3: import "example.com/vuln/api/child"`) {
			t.Fatalf("raw search hid the child import:\n%s", result)
		}
	})

	t.Run("an incomplete scan supports no path absence", func(t *testing.T) {
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "pad.go", strings.Repeat("// pad\n", scanMaxFileBytes/7+10))
		status, reason := CheckClaim(ctx, Env{Repo: repo}, &Claim{
			Check: CheckAbsence, Subject: subject, Scope: ScopeFirstParty,
		})
		if status != StatusUnverified || !strings.Contains(reason, "scan incomplete: 1 files skipped") {
			t.Fatalf("incomplete absence = %s (%q), want UNVERIFIED", status, reason)
		}
	})
}

// releaseCheckRepo writes a vendored snapshot whose graph selects module at
// version and returns the repository root and the vendor source directory.
func releaseCheckRepo(t *testing.T, module, version string) (repo, vendorDir string) {
	t.Helper()
	repo = t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.22\n\nrequire "+module+" "+version+"\n")
	writeLeanTriageFile(t, repo, "vendor/modules.txt", "# "+module+" "+version+"\n## explicit; go 1.22\n"+module+"\n")
	vendorDir = filepath.Join(repo, "vendor", filepath.FromSlash(module))
	return repo, vendorDir
}

func TestCheckReleaseCodeMatches(t *testing.T) {
	const modPath = "example.com/demo"
	repo, vendorDir := releaseCheckRepo(t, modPath, "v1.0.0")
	lib := "package demo\n\nfunc Same() {\n\tprintln(\"same\")\n}\n"
	extra := "package demo\n\nfunc Helper() {}\n"
	sub := "package sub\n\nfunc Sub() {}\n"
	writeLeanTriageFile(t, vendorDir, "lib.go", lib)
	writeLeanTriageFile(t, vendorDir, "extra.go", extra)
	writeLeanTriageFile(t, vendorDir, "lib_test.go", "package demo\n\nfunc TestSame() {}\n")
	writeLeanTriageFile(t, vendorDir, "sub/sub.go", sub)
	releaseDir := t.TempDir()
	writeLeanTriageFile(t, releaseDir, "lib.go", lib)
	writeLeanTriageFile(t, releaseDir, "extra.go", extra)
	writeLeanTriageFile(t, releaseDir, "lib_test.go", "package demo\n\nfunc TestSame() { panic(\"only the test file differs\") }\n")
	writeLeanTriageFile(t, releaseDir, "sub/sub.go", sub)

	sources := &ModuleSources{ReleaseDirs: map[string]string{modPath + "@v1.0.0": releaseDir}}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     modPath,
		ImportPaths: []string{modPath, modPath + "/sub"},
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}},
	}}}
	env := Env{Repo: repo, Sources: sources, Advisory: adv}
	ctx := context.Background()
	args := map[string]any{"module": modPath}

	result, hash, err := ExecuteObservation(ctx, env, KindReleaseCheck, args)
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	want := "releasecheck example.com/demo installed=v1.0.0 status=identical\n" +
		"example.com/demo: identical (2 files)\n" +
		"example.com/demo/sub: identical (1 files)"
	if result != want {
		t.Fatalf("result = %q, want %q", result, want)
	}
	if hash != coreFactsSHA(want) {
		t.Fatalf("hash = %q", hash)
	}
	replayed, err := ReplayObservation(ctx, env, Observation{Kind: KindReleaseCheck, Args: args})
	if err != nil || replayed != result {
		t.Fatalf("replay = %q, %v", replayed, err)
	}

	claim := Claim{Check: CheckReleaseCodeMatches, Subject: modPath}
	status, reason := CheckClaim(ctx, env, &claim)
	if status != StatusVerified {
		t.Fatalf("identical vendor and release = %s (%q), want VERIFIED", status, reason)
	}
	for _, part := range []string{"byte-identical", "v1.0.0", modPath, modPath + "/sub"} {
		if !strings.Contains(reason, part) {
			t.Fatalf("reason = %q, want %q", reason, part)
		}
	}
	claim.Scope = Scope("module:" + modPath)
	if status, reason = CheckClaim(ctx, env, &claim); status != StatusVerified {
		t.Fatalf("module-scoped release match = %s (%q), want VERIFIED", status, reason)
	}
	claim.Scope = ScopeVendor
	if status, reason = CheckClaim(ctx, env, &claim); status != StatusUnverified || !strings.Contains(reason, "scope must be empty or module:") {
		t.Fatalf("wrong scope = %s (%q), want the scope rule", status, reason)
	}
	claim.Scope = ""

	// A patched callee in the same package refutes the match even though the
	// advisory names neither the file nor the function.
	writeLeanTriageFile(t, vendorDir, "extra.go", "package demo\n\nfunc Helper() { panic(\"patched\") }\n")
	status, reason = CheckClaim(ctx, env, &claim)
	if status != StatusRefuted || !strings.Contains(reason, "differs") || !strings.Contains(reason, modPath) {
		t.Fatalf("patched vendor = %s (%q), want REFUTED with the differing package", status, reason)
	}
	result, _, err = ExecuteObservation(ctx, env, KindReleaseCheck, args)
	if err != nil {
		t.Fatalf("ExecuteObservation patched: %v", err)
	}
	if !strings.Contains(result, "status=differs") || !strings.Contains(result, "example.com/demo: differs (extra.go)") {
		t.Fatalf("patched result = %q, want a per-package difference", result)
	}
	writeLeanTriageFile(t, vendorDir, "extra.go", extra)

	// A file present on only one side is a measured difference, not an
	// unavailable comparison.
	writeLeanTriageFile(t, vendorDir, "onlyvendor.go", "package demo\n")
	if status, reason = CheckClaim(ctx, env, &claim); status != StatusRefuted || !strings.Contains(reason, "differs") {
		t.Fatalf("vendor-only file = %s (%q), want REFUTED", status, reason)
	}
	result, _, err = ExecuteObservation(ctx, env, KindReleaseCheck, args)
	if err != nil {
		t.Fatalf("ExecuteObservation vendor-only file: %v", err)
	}
	if !strings.Contains(result, "onlyvendor.go (missing in comparison)") {
		t.Fatalf("vendor-only result = %q, want the missing file named", result)
	}
	if err := os.Remove(filepath.Join(vendorDir, "onlyvendor.go")); err != nil {
		t.Fatal(err)
	}
	writeLeanTriageFile(t, releaseDir, "onlyrelease.go", "package demo\n")
	if status, reason = CheckClaim(ctx, env, &claim); status != StatusRefuted || !strings.Contains(reason, "differs") {
		t.Fatalf("release-only file = %s (%q), want REFUTED", status, reason)
	}
	result, _, err = ExecuteObservation(ctx, env, KindReleaseCheck, args)
	if err != nil {
		t.Fatalf("ExecuteObservation release-only file: %v", err)
	}
	if !strings.Contains(result, "onlyrelease.go (missing in installed)") {
		t.Fatalf("release-only result = %q, want the missing file named", result)
	}
	if err := os.Remove(filepath.Join(releaseDir, "onlyrelease.go")); err != nil {
		t.Fatal(err)
	}

	// A missing advisory package leaves the measurement unknown.
	adv.Affected[0].ImportPaths = []string{modPath, modPath + "/missing"}
	status, reason = CheckClaim(ctx, env, &claim)
	if status != StatusUnverified || !strings.Contains(reason, "unknown") || !strings.Contains(reason, "1 of 2") {
		t.Fatalf("missing package = %s (%q), want UNVERIFIED with the unavailable comparison", status, reason)
	}
	result, _, err = ExecuteObservation(ctx, env, KindReleaseCheck, args)
	if err != nil {
		t.Fatalf("ExecuteObservation missing package: %v", err)
	}
	if !strings.Contains(result, "example.com/demo/missing: unknown (missing from vendor and the published release)") {
		t.Fatalf("missing-package result = %q, want the unavailable comparison named", result)
	}
	adv.Affected[0].ImportPaths = []string{modPath}

	// Without a published copy of the selected version the comparison cannot
	// be made.
	sources.ReleaseDirs = map[string]string{}
	status, reason = CheckClaim(ctx, env, &claim)
	if status != StatusUnverified || !strings.Contains(reason, "published release") {
		t.Fatalf("absent release = %s (%q), want UNVERIFIED", status, reason)
	}
	// A materialized installed source or the first fixed release is not the
	// published copy: neither can establish the vendor match, even when its
	// bytes happen to equal the vendor tree.
	fixedDir := t.TempDir()
	writeLeanTriageFile(t, fixedDir, "lib.go", lib)
	writeLeanTriageFile(t, fixedDir, "extra.go", extra)
	writeLeanTriageFile(t, fixedDir, "lib_test.go", "package demo\n\nfunc TestSame() { panic(\"only the test file differs\") }\n")
	writeLeanTriageFile(t, fixedDir, "sub/sub.go", sub)
	sources.Dirs = map[string]string{modPath: vendorDir}
	sources.Versions = map[string]string{modPath: "v1.0.0"}
	sources.FixedDirs = map[string]string{modPath: fixedDir}
	sources.FixedVersions = map[string]string{modPath: "v1.2.0"}
	status, reason = CheckClaim(ctx, env, &claim)
	if status != StatusUnverified || !strings.Contains(reason, "published release") {
		t.Fatalf("installed or fixed source used as the published release = %s (%q), want UNVERIFIED", status, reason)
	}
	sources.Dirs = nil
	sources.Versions = nil
	sources.FixedDirs = nil
	sources.FixedVersions = nil
	sources.ReleaseDirs = map[string]string{modPath + "@v1.2.0": releaseDir}
	status, reason = CheckClaim(ctx, env, &claim)
	if status != StatusUnverified || !strings.Contains(reason, "v1.0.0") {
		t.Fatalf("wrong-version release = %s (%q), want UNVERIFIED", status, reason)
	}
	sources.ReleaseDirs = map[string]string{modPath + "@v1.0.0": releaseDir}

	// A non-vendored snapshot has no left side; the check stays unknown even
	// with a published copy on disk.
	nonVendored := t.TempDir()
	writeLeanTriageFile(t, nonVendored, "go.mod", "module example.com/product\n\ngo 1.22\n\nrequire example.com/demo v1.0.0\n")
	env.Repo = nonVendored
	status, reason = CheckClaim(ctx, env, &claim)
	if status != StatusUnverified || !strings.Contains(reason, "not vendored") {
		t.Fatalf("non-vendored release = %s (%q), want UNVERIFIED", status, reason)
	}
	env.Repo = repo

	// A canceled comparison is an error, never a partial result.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	status, reason = CheckClaim(canceled, env, &claim)
	if status != StatusUnverified || !strings.Contains(reason, "context canceled") {
		t.Fatalf("canceled comparison = %s (%q), want UNVERIFIED with the cancellation", status, reason)
	}
	if !CheckReleaseCodeMatches.Valid() {
		t.Fatal("release_code_matches is not a valid check")
	}
}

// TestStdlibEntryIsNeverClearedAsAnAbsentModule pins review-4 blocker 1: the
// standard library is not a selected module, so a stdlib package such as net
// is never an absent module. An absent module_version must neither verify for
// the stdlib entry's package nor substitute for a measured path absence.
func TestStdlibEntryIsNeverClearedAsAnAbsentModule(t *testing.T) {
	ctx := context.Background()
	adv := &Advisory{ID: "CVE-2026-46600", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     stdlibPackage,
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.26.6"}},
		ImportPaths: []string{"net"},
		Symbols:     []string{"LookupCNAME"},
	}}}
	repo := toolchainRepo(t, "module example.com/product\n\ngo 1.25\n")
	claim := Claim{
		ID: "m0", Role: RoleSupporting, Check: CheckModuleVersion,
		Subject: "net", Want: "absent",
	}
	status, reason := CheckClaim(ctx, Env{Repo: repo, Advisory: adv}, &claim)
	if status == StatusVerified {
		t.Fatalf("a stdlib package verified as an absent module: %q", reason)
	}
	if !strings.Contains(reason, "standard-library package") {
		t.Fatalf("reason = %q, want the stdlib-package rejection", reason)
	}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("graph: %v", err)
	}
	// The measurement the old predicate produced, replayed through the
	// policy: a module absence is never a measured path absence.
	old := Claim{
		ID: "m1", Role: RoleSupporting, Status: StatusVerified,
		Check: CheckModuleVersion, Subject: "net", Want: "absent", Entry: 0,
	}
	if got := decide(CategoryCodeNotPresent, []Claim{old}, adv, graph); got.Accepted {
		t.Fatalf("an absent-module claim closed a stdlib entry: %+v", got)
	}
}

// TestStdlibGoMinimumStillCloses pins the honest stdlib shape: the enforced go
// language minimum at the fix plus the required first-party absence closes the
// entry, without any absent-module fact.
func TestStdlibGoMinimumStillCloses(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.26.6\n")
	writeLeanTriageFile(t, repo, "main.go", "package product\n\nfunc use() {}\n")
	adv := &Advisory{ID: "CVE-2026-46600", Affected: []AffectedPackage{{
		Ecosystem:   "Go",
		Package:     stdlibPackage,
		Intervals:   []VersionInterval{{Introduced: "0", Fixed: "1.26.6"}},
		ImportPaths: []string{"net"},
	}}}
	env := Env{Repo: repo, Advisory: adv}
	version := Claim{
		ID: "v", Role: RoleDecisive, Check: CheckModuleVersion,
		Subject: stdlibPackage, Want: string(VersionNotAffected),
	}
	status, reason := CheckClaim(ctx, env, &version)
	if status != StatusVerified || version.VersionStatus != VersionNotAffected || version.Entry != 0 {
		t.Fatalf("stdlib go minimum = %s entry=%d status=%q (%q), want VERIFIED entry 0",
			status, version.Entry, version.VersionStatus, reason)
	}
	version.Status = status
	version.Reason = reason
	absence := Claim{
		ID: "a", Role: RoleDecisive, Check: CheckAbsence,
		Subject: "net", Scope: ScopeFirstParty,
	}
	status, reason = CheckClaim(ctx, env, &absence)
	if status != StatusVerified {
		t.Fatalf("first-party absence of net = %s (%q), want VERIFIED", status, reason)
	}
	absence.Status = status
	absence.Reason = reason
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("graph: %v", err)
	}
	if got := decide(CategoryCodeNotPresent, []Claim{version, absence}, adv, graph); !got.Accepted {
		t.Fatalf("the honest stdlib proof was rejected: %+v", got)
	}
}

// TestSymbolNotLiveClassifiesIndividualCalls pins review-4 blocker 2: a line
// that calls the symbol on a different receiver does not erase a matching
// call on the same line, and a receiver the syntax cannot resolve stays live.
func TestSymbolNotLiveClassifiesIndividualCalls(t *testing.T) {
	ctx := context.Background()
	const firstParty = `package product

func use() {}
`
	setup := func(t *testing.T, dep string) (Env, *Advisory, string) {
		t.Helper()
		repo := t.TempDir()
		writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.21\n")
		writeLeanTriageFile(t, repo, "main.go", firstParty)
		modDir := t.TempDir()
		writeLeanTriageFile(t, modDir, "dep.go", dep)
		adv := &Advisory{ID: "CVE-X", Affected: []AffectedPackage{{
			Ecosystem: "Go", Package: "example.com/dep", Symbols: []string{"Server.Run"},
		}}}
		env := Env{Repo: repo, Advisory: adv, Sources: &ModuleSources{
			Dirs:     map[string]string{"example.com/dep": modDir},
			Versions: map[string]string{"example.com/dep": "v1.0.0"},
		}}
		return env, adv, modDir
	}
	check := func(t *testing.T, env Env, check CheckKind, scope Scope) Claim {
		t.Helper()
		claim := Claim{ID: "c", Role: RoleDecisive, Check: check, Subject: "Server.Run", Scope: scope}
		status, reason := CheckClaim(ctx, env, &claim)
		claim.Status = status
		claim.Reason = reason
		return claim
	}
	decideReach := func(t *testing.T, env Env, adv *Advisory, claims ...Claim) PolicyResult {
		t.Helper()
		graph, err := LoadModuleGraph(env.Repo)
		if err != nil {
			t.Fatalf("graph: %v", err)
		}
		return decide(CategoryCodeNotReachable, claims, adv, graph)
	}

	t.Run("a matching call survives another receiver on the line", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Server struct{}

func (s Server) Run() {}

type Other struct{}

func (o Other) Run() {}

func call(s Server, o Other) {
	Server.Run(s); Other.Run(o)
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status != StatusRefuted {
			t.Fatalf("symbol_not_live with Server.Run present = %s (%q), want REFUTED", notLive.Status, notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if absent.Status != StatusVerified {
			t.Fatalf("first-party symbol absence = %s (%q), want VERIFIED", absent.Status, absent.Reason)
		}
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("the blocked answer was accepted as code_not_reachable: %+v", got)
		}
	})

	t.Run("an explicit different receiver alone is not live", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Server struct{}

func (s Server) Run() {}

type Other struct{}

func (o Other) Run() {}

func call(o Other) {
	Other.Run(o)
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status != StatusVerified {
			t.Fatalf("symbol_not_live with only Other.Run = %s (%q), want VERIFIED", notLive.Status, notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); !got.Accepted {
			t.Fatalf("an honest not-live negative was rejected: %+v", got)
		}
	})

	t.Run("a receiver the syntax cannot resolve stays live", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Server struct{}

func (s Server) Run() {}

type Other struct{}

func (o Other) Run() {}

func call(x Other) {
	x.Run()
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("an unresolved receiver became absence: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("an unresolved receiver closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a method value on the receiver type stays live", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Server struct{}

func (s Server) Run() {}

func call() {
	f := Server.Run
	_ = f
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a method value on Server became absence: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a method value closed code_not_reachable: %+v", got)
		}
	})

	t.Run("an indexed receiver stays live", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Server struct{}

func (s Server) Run() {}

type Other struct{}

func (o Other) Run() {}

func Invoke(Other []Server) {
	Other[0].Run()
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("an indexed receiver became absence: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("an indexed receiver closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a variable, an interface and an embedding struct are not another type", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Server struct{}

func (s Server) Run() {}

type Runner interface{ Run() }

type Holder struct{ Server }

func call(Thing Server, r Runner, h Holder) {
	Thing.Run()
	Runner.Run(r)
	Holder.Run(h)
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("an unresolved receiver became absence: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("an unresolved receiver closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a type declared in another file of the package is not resolved", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Server struct{}

func (s Server) Run() {}

func call(o Other) {
	Other.Run(o)
}
`)
		writeLeanTriageFile(t, modDir, "other.go", "package dep\n\ntype Other struct{}\n\nfunc (o Other) Run() {}\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a type the hit file does not declare became another type: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("an unresolved receiver closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a selector on an import stays live: the import may re-export the method", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Server struct{}

func (s Server) Run() {}
`)
		writeLeanTriageFile(t, modDir, "bridge/bridge.go", "package bridge\n\nimport \"example.com/dep\"\n\nvar Run = dep.Server.Run\n")
		writeLeanTriageFile(t, modDir, "consumer/consumer.go", "package consumer\n\nimport (\n\tb \"example.com/dep/bridge\"\n\n\t\"example.com/dep\"\n)\n\nfunc Invoke(s dep.Server) {\n\tb.Run(s)\n}\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a selector on an import became another symbol: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a re-exported method closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a local binding that shadows a type or an import stays live", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

import d "example.com/other"

type Server struct{}

func (s Server) Run() {}

type other struct{}

func (o other) Run() {}

func Invoke(other Server, d Server) {
	other.Run()
	d.Run()
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a shadowing binding became another type: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a shadowing binding closed code_not_reachable: %+v", got)
		}
	})

	t.Run("the advisory receiver may be an alias of the called struct", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type actual struct{}

func Invoke() {
	actual{}.Run()
}
`)
		writeLeanTriageFile(t, modDir, "alias.go", "package dep\n\ntype Server = actual\n\nfunc (Server) Run() {}\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a struct the receiver is aliased to became another type: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("an aliased receiver closed code_not_reachable: %+v", got)
		}
	})

	t.Run("the advisory receiver may be an alias to a pointer to the called type", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type actual struct{}

func Invoke(p *actual) {
	(*actual).Run(p)
}
`)
		writeLeanTriageFile(t, modDir, "alias.go", "package dep\n\ntype Server = *actual\n\nfunc (*actual) Run() {}\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a type the receiver is a pointer alias of became another type: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a pointer-aliased receiver closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a receiver aliased to another type leaves the called struct another type", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Other struct{}

func (o Other) Run() {}

func Invoke() {
	Other{}.Run()
}
`)
		writeLeanTriageFile(t, modDir, "alias.go", "package dep\n\ntype real struct{}\n\nfunc (r real) Run() {}\n\ntype Server = real\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status != StatusVerified {
			t.Fatalf("symbol_not_live with only Other.Run = %s (%q), want VERIFIED", notLive.Status, notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); !got.Accepted {
			t.Fatalf("an honest not-live negative was rejected: %+v", got)
		}
	})

	t.Run("a receiver declared under build constraints in two ways stays unresolved", func(t *testing.T) {
		env, adv, modDir := setup(t, `//go:build !windows

package dep

type actual struct{}

type Server = actual

func (Server) Run() {}

func Invoke() {
	actual{}.Run()
}
`)
		writeLeanTriageFile(t, modDir, "z_windows.go", "package dep\n\ntype Server struct{}\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("an inactive declaration of the receiver decided the identity: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a conflicting receiver declaration closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a receiver declared in another file of the package is still resolved", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Other struct{}

func (o Other) Run() {}

func Invoke() {
	Other{}.Run()
}
`)
		writeLeanTriageFile(t, modDir, "server.go", "package dep\n\ntype Server struct{}\n\nfunc (s Server) Run() {}\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status != StatusVerified {
			t.Fatalf("symbol_not_live with only Other.Run = %s (%q), want VERIFIED", notLive.Status, notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); !got.Accepted {
			t.Fatalf("an honest not-live negative was rejected: %+v", got)
		}
	})

	t.Run("a receiver the hit package does not declare stays unresolved", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Other struct{}

func (o Other) Run() {}

func Invoke() {
	Other{}.Run()
}
`)
		// Another package may expose the called type under the advisory's name.
		writeLeanTriageFile(t, modDir, "api/api.go", "package api\n\nimport \"example.com/dep\"\n\ntype Server = dep.Other\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a receiver absent from the hit package became another type: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("an absent receiver closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a same-named type in another package is not the advisory receiver", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Actual struct{}

type Server struct{}

func (a Actual) Run() {}

func Invoke() {
	Actual{}.Run()
}
`)
		writeLeanTriageFile(t, modDir, "api/api.go", "package api\n\nimport \"example.com/dep\"\n\ntype Server = dep.Actual\n")
		// The advisory names api as the package that declares Server.Run.
		adv.Affected[0].ImportPaths = []string{"example.com/dep/api"}
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a same-named type in the hit package stood in for the advisory receiver: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a same-named type in another package closed code_not_reachable: %+v", got)
		}
	})

	t.Run("the advisory receiver may promote the called struct's method", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Actual struct{}

func (Actual) Run() {}

type Server struct{ Actual }

func Invoke() {
	Actual{}.Run()
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a method promoted through the receiver became another type's: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a promoted method closed code_not_reachable: %+v", got)
		}
	})

	t.Run("an interface receiver leaves the called struct's method live", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Other struct{}

func (o Other) Run() {}

type Server interface{ Run() }

func Invoke() {
	Other{}.Run()
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("an interface receiver became another type's implementation: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("an interface receiver closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a receiver that embeds but declares the method itself is another implementation", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Other struct{}

func (o Other) Run() {}

type Server struct{ Other }

func (s Server) Run() {}

func Invoke() {
	Other{}.Run()
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status != StatusVerified {
			t.Fatalf("symbol_not_live with only Other.Run = %s (%q), want VERIFIED", notLive.Status, notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); !got.Accepted {
			t.Fatalf("an honest not-live negative was rejected: %+v", got)
		}
	})

	t.Run("a receiver defined over a struct that embeds may still promote the called struct's method", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Actual struct{}

func (Actual) Run() {}

type wrapper struct{ Actual }

type Server wrapper

func Invoke() {
	Actual{}.Run()
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("an embedded field under a defined type became another type's implementation: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a method promoted through an underlying struct closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a receiver defined over a plain struct and declaring the method itself is another implementation", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Other struct{}

func (o Other) Run() {}

type plain struct{}

type Server plain

func (s Server) Run() {}

func Invoke() {
	Other{}.Run()
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status != StatusVerified {
			t.Fatalf("symbol_not_live with only Other.Run = %s (%q), want VERIFIED", notLive.Status, notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); !got.Accepted {
			t.Fatalf("an honest not-live negative was rejected: %+v", got)
		}
	})

	t.Run("a receiver defined over a type of another package stays unresolved", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

import "example.com/other"

type Actual struct{}

func (Actual) Run() error { return nil }

type Server other.Runner

var _ Server = Actual{}

func Invoke() {
	_ = Actual{}.Run()
}
`)
		// other.Runner is an interface with Run; the classifier does not read
		// the other package, so the receiver's structure is unknown to it.
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("an interface of another package became another type's implementation: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("an interface of another package closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a method declared only in a platform-specific file does not override the promoted one", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Actual struct{}

func (Actual) Run() {}

type Server struct{ Actual }

func Invoke() {
	Actual{}.Run()
}
`)
		writeLeanTriageFile(t, modDir, "override_windows.go", "package dep\n\nfunc (Server) Run() {}\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a method of a platform-specific file was taken for the build's override: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a platform-specific override closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a method declared only in a cgo file does not override the promoted one", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Actual struct{}

func (Actual) Run() {}

type Server struct{ Actual }

func Invoke() {
	Actual{}.Run()
}
`)
		writeLeanTriageFile(t, modDir, "override.go", "package dep\n\nimport `C`\n\nfunc (Server) Run() { _ = C.int(0) }\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a method of a cgo file was taken for the build's override: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a cgo-only override closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a method under a constraint the sampled platforms all satisfy does not override the promoted one", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Actual struct{}

func (Actual) Run() {}

type Server struct{ Actual }

func Invoke() {
	Actual{}.Run()
}
`)
		writeLeanTriageFile(t, modDir, "override.go", "//go:build !freebsd\n\npackage dep\n\nfunc (Server) Run() {}\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a method under a build constraint was taken for the build's override: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a constrained override closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a legacy build constraint with its optional whitespace is still a constraint", func(t *testing.T) {
		env, adv, modDir := setup(t, `package dep

type Actual struct{}

func (Actual) Run() {}

type Server struct{ Actual }

func Invoke() {
	Actual{}.Run()
}
`)
		writeLeanTriageFile(t, modDir, "override.go", "//  +build !freebsd\n\npackage dep\n\nfunc (Server) Run() {}\n")
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a method under a legacy build constraint was taken for the build's override: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a legacy-constrained override closed code_not_reachable: %+v", got)
		}
	})

	t.Run("a struct with a function field of the method's name may hold the method value", func(t *testing.T) {
		env, adv, _ := setup(t, `package dep

type Server struct{}

func (Server) Run() {}

type Holder struct {
	Run func()
}

func Invoke() {
	run := Server{}.Run
	Holder{Run: run}.Run()
}
`)
		notLive := check(t, env, CheckSymbolNotLive, ScopeAllGo)
		if notLive.Status == StatusVerified {
			t.Fatalf("a selector on a same-named function field became another type's method: %q", notLive.Reason)
		}
		absent := check(t, env, CheckSymbolAbsent, ScopeFirstParty)
		if got := decideReach(t, env, adv, notLive, absent); got.Accepted {
			t.Fatalf("a held method value closed code_not_reachable: %+v", got)
		}
	})
}
