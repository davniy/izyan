package triage

import (
	"context"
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
		name       string
		claim      Claim
		wantStatus VerifyStatus
		reasonPart string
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
		},
		{
			name:       "module version optional v",
			claim:      Claim{Check: CheckModuleVersion, Subject: "example.com/vuln", Want: "1.2.0"},
			wantStatus: StatusVerified, reasonPart: "affected",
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
		},
		{
			name:       "missing module absent",
			claim:      Claim{Check: CheckModuleVersion, Subject: "example.com/missing", Want: "absent"},
			wantStatus: StatusVerified, reasonPart: "unknown",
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
		})
	}

	if status, _ := CheckClaim(context.Background(), env, nil); status != StatusUnverified {
		t.Fatalf("nil claim status = %s, want UNVERIFIED", status)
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
