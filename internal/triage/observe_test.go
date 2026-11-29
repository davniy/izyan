package triage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func coreFactsSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestExecuteRead(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "a.go", "line1\nline2\nline3\nline4\nline5\n")
	env := Env{Repo: repo}
	args := map[string]any{"path": "a.go", "start": float64(2), "end": float64(4)}
	result, hash, err := ExecuteObservation(context.Background(), env, KindRead, args)
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	want := "read a.go:2-4\n2: line2\n3: line3\n4: line4"
	if result != want {
		t.Fatalf("result = %q, want %q", result, want)
	}
	if hash != coreFactsSHA(want) {
		t.Fatalf("hash = %q, want sha256(%q)", hash, want)
	}
	replayed, err := ReplayObservation(context.Background(), env, Observation{Kind: KindRead, Args: args})
	if err != nil {
		t.Fatalf("ReplayObservation: %v", err)
	}
	if replayed != result {
		t.Fatalf("replay = %q, want %q", replayed, result)
	}

	coreFactsWriteFile(t, repo, "long.go", strings.Repeat("x", readMaxLineBytes+88)+"\n")
	result, _, err = ExecuteObservation(context.Background(), env, KindRead, map[string]any{"path": "long.go", "start": 1, "end": 1})
	if err != nil {
		t.Fatalf("long line read: %v", err)
	}
	wantLong := "read long.go:1-1\n1: " + strings.Repeat("x", readMaxLineBytes) + "…"
	if result != wantLong {
		t.Fatalf("long line result = %q, want %q", result, wantLong)
	}

	outside := filepath.Join(t.TempDir(), "outside.go")
	if err := os.WriteFile(outside, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "link.go")); err != nil {
		t.Fatal(err)
	}
	coreFactsWriteFile(t, repo, "many.go", strings.Repeat("x\n", readMaxLines+1))
	coreFactsWriteFile(t, repo, "huge.go", strings.Repeat("x", readMaxBytes+1)+"\n")

	bad := []struct {
		name string
		args map[string]any
		part string
	}{
		{"absolute", map[string]any{"path": outside, "start": 1, "end": 1}, "absolute"},
		{"parent", map[string]any{"path": "../a.go", "start": 1, "end": 1}, ".."},
		{"nested parent", map[string]any{"path": "sub/../../a.go", "start": 1, "end": 1}, ".."},
		{"symlink escape", map[string]any{"path": "link.go", "start": 1, "end": 1}, "outside"},
		{"zero start", map[string]any{"path": "a.go", "start": 0, "end": 1}, "start"},
		{"reversed", map[string]any{"path": "a.go", "start": 3, "end": 2}, "end"},
		{"too many lines", map[string]any{"path": "many.go", "start": 1, "end": readMaxLines + 1}, "240"},
		{"too many bytes", map[string]any{"path": "huge.go", "start": 1, "end": 1}, "65536"},
		{"missing path", map[string]any{"start": 1, "end": 1}, "path"},
		{"missing file", map[string]any{"path": "nope.go", "start": 1, "end": 1}, "nope.go"},
		{"unresolved module", map[string]any{"module": "example.com/dep", "path": "a.go", "start": 1, "end": 1}, "module source unavailable"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ExecuteObservation(context.Background(), env, KindRead, tc.args); err == nil || !strings.Contains(err.Error(), tc.part) {
				t.Fatalf("err = %v, want mention of %q", err, tc.part)
			}
		})
	}
}

func TestSymlinkedRepoRoot(t *testing.T) {
	real := t.TempDir()
	coreFactsWriteFile(t, real, "main.go", "package main\n// Needle\n")
	linkParent := t.TempDir()
	link := filepath.Join(linkParent, "repo")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	env := Env{Repo: link}
	hits, cov, err := SearchHits(context.Background(), env, ScopeFirstParty, "Needle")
	if err != nil {
		t.Fatalf("SearchHits via symlinked root: %v", err)
	}
	coreFactsAssertHits(t, hits, []Hit{{Path: "main.go", Line: 2, Text: "// Needle"}})
	if cov.Files != 1 || cov.Skipped != 0 {
		t.Fatalf("coverage = %+v, want files=1 skipped=0", cov)
	}
	result, _, err := ExecuteObservation(context.Background(), env, KindRead, map[string]any{"path": "main.go", "start": 1, "end": 2})
	if err != nil {
		t.Fatalf("read via symlinked root: %v", err)
	}
	if !strings.Contains(result, "1: package main") {
		t.Fatalf("read result = %q", result)
	}
}

func TestExecuteSearchScopes(t *testing.T) {
	repo := t.TempDir()
	files := map[string]string{
		"main.go":                 "package main\n\nfunc Needle() {}\n",
		"main_test.go":            "package main\n// Needle test\n",
		"pkg/impl.go":             "package pkg\n// Needle impl\n",
		"pkg/impl_test.go":        "package pkg\n// Needle impl test\n",
		"vendor/dep/dep.go":       "package dep\n// Needle vendor\n",
		"vendor/dep/dep_test.go":  "package dep\n// Needle vendor test\n",
		"pkg/testdata/fixture.go": "package fixture\n// Needle testdata\n",
		"notes.txt":               "Needle notes\n",
		"binary.dat":              "Needle\x00binary\n",
		"huge.go":                 strings.Repeat("// pad\n", scanMaxFileBytes/7+10) + "Needle\n",
	}
	for rel, content := range files {
		coreFactsWriteFile(t, repo, rel, content)
	}
	env := Env{Repo: repo}

	cases := []struct {
		scope Scope
		want  []Hit
		cov   Coverage
	}{
		{ScopeFirstParty, []Hit{
			{Path: "main.go", Line: 3, Text: "func Needle() {}"},
			{Path: "pkg/impl.go", Line: 2, Text: "// Needle impl"},
		}, Coverage{Files: 3, Skipped: 1}},
		{ScopeAllGo, []Hit{
			{Path: "main.go", Line: 3, Text: "func Needle() {}"},
			{Path: "main_test.go", Line: 2, Text: "// Needle test"},
			{Path: "pkg/impl.go", Line: 2, Text: "// Needle impl"},
			{Path: "pkg/impl_test.go", Line: 2, Text: "// Needle impl test"},
			{Path: "pkg/testdata/fixture.go", Line: 2, Text: "// Needle testdata"},
			{Path: "vendor/dep/dep.go", Line: 2, Text: "// Needle vendor"},
			{Path: "vendor/dep/dep_test.go", Line: 2, Text: "// Needle vendor test"},
		}, Coverage{Files: 8, Skipped: 1}},
		{ScopeVendor, []Hit{
			{Path: "vendor/dep/dep.go", Line: 2, Text: "// Needle vendor"},
			{Path: "vendor/dep/dep_test.go", Line: 2, Text: "// Needle vendor test"},
		}, Coverage{Files: 2, Skipped: 0}},
		{ScopeRepo, []Hit{
			{Path: "binary.dat", Line: 1, Text: "Needle\x00binary"},
			{Path: "main.go", Line: 3, Text: "func Needle() {}"},
			{Path: "main_test.go", Line: 2, Text: "// Needle test"},
			{Path: "notes.txt", Line: 1, Text: "Needle notes"},
			{Path: "pkg/impl.go", Line: 2, Text: "// Needle impl"},
			{Path: "pkg/impl_test.go", Line: 2, Text: "// Needle impl test"},
			{Path: "pkg/testdata/fixture.go", Line: 2, Text: "// Needle testdata"},
			{Path: "vendor/dep/dep.go", Line: 2, Text: "// Needle vendor"},
			{Path: "vendor/dep/dep_test.go", Line: 2, Text: "// Needle vendor test"},
		}, Coverage{Files: 10, Skipped: 1}},
	}
	for _, tc := range cases {
		t.Run(string(tc.scope), func(t *testing.T) {
			hits, cov, err := SearchHits(context.Background(), env, tc.scope, "Needle")
			if err != nil {
				t.Fatalf("SearchHits: %v", err)
			}
			coreFactsAssertHits(t, hits, tc.want)
			if cov != tc.cov {
				t.Fatalf("coverage = %+v, want %+v", cov, tc.cov)
			}
		})
	}

	result, hash, err := ExecuteObservation(context.Background(), env, KindSearch, map[string]any{
		"subject": "Needle", "scope": string(ScopeFirstParty),
	})
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	want := "search Needle scope=first_party hits=2 files=3 skipped=1\n" +
		"main.go:3: func Needle() {}\n" +
		"pkg/impl.go:2: // Needle impl\n" +
		"incomplete: 1 files could not be scanned"
	if result != want {
		t.Fatalf("result = %q, want %q", result, want)
	}
	if hash != coreFactsSHA(want) {
		t.Fatalf("hash = %q", hash)
	}

	t.Run("invalid inputs", func(t *testing.T) {
		if _, _, err := ExecuteObservation(context.Background(), env, KindSearch, map[string]any{"subject": "", "scope": "first_party"}); err == nil {
			t.Fatal("empty subject succeeded")
		}
		long := strings.Repeat("x", searchMaxSubject+1)
		if _, _, err := ExecuteObservation(context.Background(), env, KindSearch, map[string]any{"subject": long, "scope": "first_party"}); err == nil {
			t.Fatal("oversized subject succeeded")
		}
		if _, _, err := ExecuteObservation(context.Background(), env, KindSearch, map[string]any{"subject": "Needle", "scope": "bogus"}); err == nil {
			t.Fatal("invalid scope succeeded")
		}
	})

	t.Run("cap and truncation marker", func(t *testing.T) {
		manyRepo := t.TempDir()
		coreFactsWriteFile(t, manyRepo, "many.go", strings.Repeat("Needle\n", searchMaxHits+5))
		hits, cov, err := SearchHits(context.Background(), Env{Repo: manyRepo}, ScopeFirstParty, "Needle")
		if err != nil {
			t.Fatalf("SearchHits: %v", err)
		}
		if len(hits) != searchMaxHits+5 {
			t.Fatalf("hits = %d, want %d", len(hits), searchMaxHits+5)
		}
		if cov != (Coverage{Files: 1}) {
			t.Fatalf("coverage = %+v", cov)
		}
		result, _, err := ExecuteObservation(context.Background(), Env{Repo: manyRepo}, KindSearch, map[string]any{
			"subject": "Needle", "scope": string(ScopeFirstParty),
		})
		if err != nil {
			t.Fatalf("ExecuteObservation: %v", err)
		}
		if !strings.HasPrefix(result, "search Needle scope=first_party hits=200 files=1 skipped=0\n") {
			t.Fatalf("result header = %q", strings.SplitN(result, "\n", 2)[0])
		}
		if !strings.HasSuffix(result, "\n... truncated") {
			t.Fatalf("result does not end with the truncation marker")
		}
		if got := strings.Count(result, "\n"); got != searchMaxHits+1 {
			t.Fatalf("newlines = %d, want %d", got, searchMaxHits+1)
		}
	})
}

func TestSearchRejectsMultilineSubject(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "a.go", "package a\n")
	env := Env{Repo: repo}
	if _, _, err := SearchHits(context.Background(), env, ScopeFirstParty, "one\ntwo"); err == nil || !strings.Contains(err.Error(), "single line") {
		t.Fatalf("SearchHits err = %v, want single-line rejection", err)
	}
	if _, _, err := DeclarationHits(context.Background(), env, ScopeFirstParty, "one\r\ntwo"); err == nil || !strings.Contains(err.Error(), "single line") {
		t.Fatalf("DeclarationHits err = %v, want single-line rejection", err)
	}
	if _, _, err := ExecuteObservation(context.Background(), env, KindSearch, map[string]any{
		"subject": "one\ntwo", "scope": string(ScopeFirstParty),
	}); err == nil || !strings.Contains(err.Error(), "single line") {
		t.Fatalf("ExecuteObservation err = %v, want single-line rejection", err)
	}
}

func TestExecuteSymbols(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "demo.go", `package demo

import "fmt"

type Target struct{}

func TargetFunc() {}

func (t Target) TargetMethod() {}

var TargetVar = 1

const (
	TargetConst = 1
	OtherConst = 2
)

func other() { fmt.Println("other") }
`)
	env := Env{Repo: repo}
	cases := []struct {
		subject string
		want    string
	}{
		{"Target", "symbols Target scope=first_party decls=1 files=1 skipped=0\ndemo.go:5: type Target struct{}"},
		{"TargetFunc", "symbols TargetFunc scope=first_party decls=1 files=1 skipped=0\ndemo.go:7: func TargetFunc() {}"},
		{"demo.TargetFunc", "symbols demo.TargetFunc scope=first_party decls=0 files=1 skipped=0"},
		{"demo.Target", "symbols demo.Target scope=first_party decls=0 files=1 skipped=0"},
		{"TargetMethod", "symbols TargetMethod scope=first_party decls=1 files=1 skipped=0\ndemo.go:9: func (t Target) TargetMethod() {}"},
		{"Target.TargetMethod", "symbols Target.TargetMethod scope=first_party decls=1 files=1 skipped=0\ndemo.go:9: func (t Target) TargetMethod() {}"},
		{"TargetVar", "symbols TargetVar scope=first_party decls=1 files=1 skipped=0\ndemo.go:11: var TargetVar = 1"},
		{"demo.TargetVar", "symbols demo.TargetVar scope=first_party decls=0 files=1 skipped=0"},
		{"TargetConst", "symbols TargetConst scope=first_party decls=1 files=1 skipped=0\ndemo.go:14: TargetConst = 1"},
		{"Missing", "symbols Missing scope=first_party decls=0 files=1 skipped=0"},
	}
	for _, tc := range cases {
		result, hash, err := ExecuteObservation(context.Background(), env, KindSymbols, map[string]any{
			"subject": tc.subject, "scope": string(ScopeFirstParty),
		})
		if err != nil {
			t.Fatalf("ExecuteObservation(%s): %v", tc.subject, err)
		}
		if result != tc.want {
			t.Fatalf("result(%s) = %q, want %q", tc.subject, result, tc.want)
		}
		if hash != coreFactsSHA(tc.want) {
			t.Fatalf("hash(%s) = %q", tc.subject, hash)
		}
	}

	coreFactsWriteFile(t, repo, "zz.go", "package demo\n\nfunc TargetFunc() {}\n")
	hits, cov, err := DeclarationHits(context.Background(), env, ScopeFirstParty, "TargetFunc")
	if err != nil {
		t.Fatalf("DeclarationHits: %v", err)
	}
	wantHits := []Hit{
		{Path: "demo.go", Line: 7, Text: "func TargetFunc() {}"},
		{Path: "zz.go", Line: 3, Text: "func TargetFunc() {}"},
	}
	coreFactsAssertHits(t, hits, wantHits)
	if cov != (Coverage{Files: 2}) {
		t.Fatalf("coverage = %+v", cov)
	}

	if _, _, err := ExecuteObservation(context.Background(), env, KindSymbols, map[string]any{"subject": "", "scope": "first_party"}); err == nil {
		t.Fatal("empty subject succeeded")
	}
	if _, _, err := ExecuteObservation(context.Background(), env, KindSymbols, map[string]any{"subject": "Target", "scope": "bogus"}); err == nil {
		t.Fatal("invalid scope succeeded")
	}

	t.Run("cap", func(t *testing.T) {
		manyRepo := t.TempDir()
		coreFactsWriteFile(t, manyRepo, "many.go", "package many\n\n"+strings.Repeat("func Dup() {}\n", symbolMaxHits+5))
		result, _, err := ExecuteObservation(context.Background(), Env{Repo: manyRepo}, KindSymbols, map[string]any{
			"subject": "Dup", "scope": string(ScopeFirstParty),
		})
		if err != nil {
			t.Fatalf("ExecuteObservation: %v", err)
		}
		if !strings.HasPrefix(result, "symbols Dup scope=first_party decls=100 files=1 skipped=0\n") {
			t.Fatalf("result header = %q", strings.SplitN(result, "\n", 2)[0])
		}
		if got := strings.Count(result, "\n"); got != symbolMaxHits+1 {
			t.Fatalf("declaration lines = %d, want %d (cap plus truncation marker)", got, symbolMaxHits+1)
		}
	})
}

func TestSymbolsReceiverQualified(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "types.go", `package demo

type T struct{}

type U struct{}

type Pair[A any] struct{}

func M() {}

func (t T) M() {}

func (u U) M() {}

func (t *T) P() {}

func (p *Pair[A]) Gen() {}
`)
	env := Env{Repo: repo}
	cases := []struct {
		subject string
		lines   []int
		text    string
	}{
		{"T.M", []int{11}, "(t T) M()"},
		{"demo.T.M", []int{11}, "(t T) M()"},
		{"U.M", []int{13}, "(u U) M()"},
		{"T.P", []int{15}, "(t *T) P()"},
		{"demo.Pair.Gen", []int{17}, "(p *Pair[A]) Gen()"},
		{"demo.M", nil, ""},
		{"M", []int{9, 11, 13}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.subject, func(t *testing.T) {
			hits, _, err := DeclarationHits(context.Background(), env, ScopeFirstParty, tc.subject)
			if err != nil {
				t.Fatalf("DeclarationHits: %v", err)
			}
			if len(hits) != len(tc.lines) {
				t.Fatalf("hits = %+v, want lines %v", hits, tc.lines)
			}
			for i, line := range tc.lines {
				if hits[i].Line != line {
					t.Fatalf("hit[%d] = %+v, want line %d", i, hits[i], line)
				}
				if tc.text != "" && !strings.Contains(hits[i].Text, tc.text) {
					t.Fatalf("hit[%d] text = %q, want %q", i, hits[i].Text, tc.text)
				}
			}
		})
	}
}

func TestSearchCoverageSkipped(t *testing.T) {
	ctx := context.Background()

	t.Run("symbol parse failure", func(t *testing.T) {
		repo := t.TempDir()
		coreFactsWriteFile(t, repo, "good.go", "package good\n")
		coreFactsWriteFile(t, repo, "broken.go", "package broken\n\nfunc Missing( {\n")
		env := Env{Repo: repo}
		hits, cov, err := DeclarationHits(ctx, env, ScopeFirstParty, "Missing")
		if err != nil {
			t.Fatalf("DeclarationHits: %v", err)
		}
		if len(hits) != 0 {
			t.Fatalf("hits = %+v, want none", hits)
		}
		if cov != (Coverage{Files: 2, Skipped: 1}) {
			t.Fatalf("coverage = %+v, want files=2 skipped=1", cov)
		}
		result, _, err := ExecuteObservation(ctx, env, KindSymbols, map[string]any{
			"subject": "Missing", "scope": string(ScopeFirstParty),
		})
		if err != nil {
			t.Fatalf("ExecuteObservation: %v", err)
		}
		want := "symbols Missing scope=first_party decls=0 files=2 skipped=1\nincomplete: 1 files could not be scanned"
		if result != want {
			t.Fatalf("result = %q, want %q", result, want)
		}
		status, reason := CheckClaim(ctx, env, &Claim{
			Check: CheckSymbolAbsent, Subject: "Missing", Scope: ScopeFirstParty,
		})
		if status != StatusUnverified || !strings.Contains(reason, "scan incomplete: 1 files skipped") {
			t.Fatalf("symbol absence = %s (%q), want UNVERIFIED incomplete scan", status, reason)
		}
	})

	t.Run("oversized search file", func(t *testing.T) {
		repo := t.TempDir()
		coreFactsWriteFile(t, repo, "good.go", "package good\n")
		coreFactsWriteFile(t, repo, "huge.go", strings.Repeat("// pad\n", scanMaxFileBytes/7+10))
		env := Env{Repo: repo}
		hits, cov, err := SearchHits(ctx, env, ScopeFirstParty, "Missing")
		if err != nil {
			t.Fatalf("SearchHits: %v", err)
		}
		if len(hits) != 0 || cov != (Coverage{Files: 2, Skipped: 1}) {
			t.Fatalf("hits/coverage = %+v/%+v, want none files=2 skipped=1", hits, cov)
		}
		status, reason := CheckClaim(ctx, env, &Claim{
			Check: CheckAbsence, Subject: "Missing", Scope: ScopeFirstParty,
		})
		if status != StatusUnverified || !strings.Contains(reason, "scan incomplete: 1 files skipped") {
			t.Fatalf("absence = %s (%q), want UNVERIFIED incomplete scan", status, reason)
		}
	})

	t.Run("line over scanner buffer", func(t *testing.T) {
		repo := t.TempDir()
		coreFactsWriteFile(t, repo, "one.go", strings.Repeat("x", scanMaxLineBytes+16)+"\n")
		_, cov, err := SearchHits(ctx, Env{Repo: repo}, ScopeFirstParty, "x")
		if err != nil {
			t.Fatalf("SearchHits: %v", err)
		}
		if cov != (Coverage{Files: 1, Skipped: 1}) {
			t.Fatalf("coverage = %+v, want skipped", cov)
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		repo := t.TempDir()
		coreFactsWriteFile(t, repo, "a.go", "package a\n")
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := SearchHits(cancelled, Env{Repo: repo}, ScopeFirstParty, "a"); err == nil {
			t.Fatal("cancelled search succeeded")
		} else if err != context.Canceled {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

func TestReadViaModule(t *testing.T) {
	modDir := t.TempDir()
	coreFactsWriteFile(t, modDir, "dep.go", "package dep\n\nfunc Gated() {}\n\nfunc Open() {}\n")
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/dep": modDir},
		Versions: map[string]string{"example.com/dep": "v1.2.3"},
	}
	env := Env{Sources: sources}
	args := map[string]any{"module": "example.com/dep", "path": "dep.go", "start": 2, "end": 3}
	result, hash, err := ExecuteObservation(context.Background(), env, KindRead, args)
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	want := "read mod:example.com/dep@v1.2.3/dep.go:2-3\n2: \n3: func Gated() {}"
	if result != want {
		t.Fatalf("result = %q, want %q", result, want)
	}
	if hash != coreFactsSHA(want) {
		t.Fatalf("hash = %q", hash)
	}
	replayed, err := ReplayObservation(context.Background(), env, Observation{Kind: KindRead, Args: args})
	if err != nil || replayed != result {
		t.Fatalf("replay = %q, %v", replayed, err)
	}

	bad := []struct {
		name string
		args map[string]any
		part string
	}{
		{"unresolved", map[string]any{"module": "example.com/absent", "path": "dep.go", "start": 1, "end": 1}, "module source unavailable for example.com/absent; rerun with --download-modules"},
		{"no sources", map[string]any{"module": "example.com/dep", "path": "dep.go", "start": 1, "end": 1}, "module source unavailable"},
		{"parent", map[string]any{"module": "example.com/dep", "path": "../dep.go", "start": 1, "end": 1}, ".."},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			useEnv := env
			if tc.name == "no sources" {
				useEnv = Env{}
			}
			if _, _, err := ExecuteObservation(context.Background(), useEnv, KindRead, tc.args); err == nil || !strings.Contains(err.Error(), tc.part) {
				t.Fatalf("err = %v, want mention of %q", err, tc.part)
			}
		})
	}
}

func TestSearchModuleScope(t *testing.T) {
	modDir := t.TempDir()
	coreFactsWriteFile(t, modDir, "dep.go", "package dep\n// Needle dep\n")
	coreFactsWriteFile(t, modDir, "dep_test.go", "package dep\n// Needle test\n")
	coreFactsWriteFile(t, modDir, "sub/util.go", "package sub\n// Needle util\n")
	coreFactsWriteFile(t, modDir, "notes.txt", "Needle notes\n")
	sources := &ModuleSources{
		Dirs:     map[string]string{"example.com/dep": modDir},
		Versions: map[string]string{"example.com/dep": "v1.2.3"},
	}
	env := Env{Sources: sources}
	hits, cov, err := SearchHits(context.Background(), env, Scope("module:example.com/dep"), "Needle")
	if err != nil {
		t.Fatalf("SearchHits: %v", err)
	}
	want := []Hit{
		{Path: "mod:example.com/dep@v1.2.3/dep.go", Line: 2, Text: "// Needle dep"},
		{Path: "mod:example.com/dep@v1.2.3/sub/util.go", Line: 2, Text: "// Needle util"},
	}
	coreFactsAssertHits(t, hits, want)
	if cov != (Coverage{Files: 2}) {
		t.Fatalf("coverage = %+v, want files=2 skipped=0 (tests excluded)", cov)
	}
	result, _, err := ExecuteObservation(context.Background(), env, KindSearch, map[string]any{
		"subject": "Needle", "scope": "module:example.com/dep",
	})
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	if !strings.Contains(result, "mod:example.com/dep@v1.2.3/dep.go:2:") {
		t.Fatalf("module-scoped result = %q", result)
	}
	if _, _, err := SearchHits(context.Background(), env, Scope("module:example.com/missing"), "Needle"); err == nil ||
		!strings.Contains(err.Error(), "module source unavailable for example.com/missing; rerun with --download-modules") {
		t.Fatalf("unresolved module scope err = %v", err)
	}
}

func TestExecuteModules(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "go.mod", `module example.com/app

go 1.22

require (
	example.com/other v0.5.0 // indirect
	example.com/safe v3.0.0
	example.com/vuln v1.2.0
)
`)
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/vuln", Intervals: []VersionInterval{{Introduced: "1.0.0", Fixed: "2.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/safe", Intervals: []VersionInterval{{Introduced: "1.0.0", Fixed: "2.0.0"}}},
		{Ecosystem: "Go", Package: "example.com/absent", Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.0.0"}}},
	}}
	env := Env{Repo: repo, Advisory: adv}

	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"all", nil, "modules all\n" +
			"example.com/other v0.5.0 unknown\n" +
			"example.com/safe v3.0.0 not_affected\n" +
			"example.com/vuln v1.2.0 affected\n" +
			"example.com/absent absent\n" +
			"example.com/safe present v3.0.0\n" +
			"example.com/vuln present v1.2.0"},
		{"affected path", map[string]any{"path": "example.com/vuln"},
			"modules example.com/vuln\nexample.com/vuln v1.2.0 affected"},
		{"unknown path", map[string]any{"path": "example.com/other"},
			"modules example.com/other\nexample.com/other v0.5.0 unknown"},
		{"absent path", map[string]any{"path": "example.com/missing"},
			"modules example.com/missing\nexample.com/missing absent unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, hash, err := ExecuteObservation(context.Background(), env, KindModules, tc.args)
			if err != nil {
				t.Fatalf("ExecuteObservation: %v", err)
			}
			if result != tc.want {
				t.Fatalf("result = %q, want %q", result, tc.want)
			}
			if hash != coreFactsSHA(tc.want) {
				t.Fatalf("hash = %q", hash)
			}
			replayed, err := ReplayObservation(context.Background(), env, Observation{Kind: KindModules, Args: tc.args})
			if err != nil || replayed != result {
				t.Fatalf("replay = %q, %v", replayed, err)
			}
		})
	}

	emptyRepo := t.TempDir()
	coreFactsWriteFile(t, emptyRepo, "go.mod", "module example.com/empty\n\ngo 1.22\n")
	if _, _, err := ExecuteObservation(context.Background(), Env{Repo: emptyRepo, Advisory: adv}, KindModules, nil); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty graph err = %v", err)
	}
}

func TestExecuteFixCheckIdenticalAndDiffers(t *testing.T) {
	const modPath = "example.com/demo"
	installedDir := t.TempDir()
	fixedDir := t.TempDir()
	writeLeanTriageFile(t, installedDir, "lib.go", `package demo

func Same() {
	println("same")
}

func Changed() {
	println("old")
}

type T struct{}

func (T) Run() {
	println("run")
}
`)
	writeLeanTriageFile(t, fixedDir, "lib.go", `package demo

func Same() {
	println("same")
}

func Changed() {
	println("new")
}

type T struct{}

func (T) Run() {
	println("run")
}
`)
	sources := &ModuleSources{
		Dirs:          map[string]string{modPath: installedDir},
		Versions:      map[string]string{modPath: "v1.0.0"},
		FixedDirs:     map[string]string{modPath: fixedDir},
		FixedVersions: map[string]string{modPath: "v1.1.0"},
	}
	env := Env{Sources: sources, Advisory: &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   modPath,
		Symbols:   []string{"Same", "Changed"},
	}}}}
	ctx := context.Background()

	result, hash, err := ExecuteObservation(ctx, env, KindFixCheck, map[string]any{"module": modPath})
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	want := "fixcheck example.com/demo installed=v1.0.0 fixed=v1.1.0 status=differs\n" +
		"example.com/demo: differs (lib.go)"
	if result != want {
		t.Fatalf("result = %q, want %q", result, want)
	}
	if hash != coreFactsSHA(want) {
		t.Fatalf("hash = %q", hash)
	}
	replayed, err := ReplayObservation(ctx, env, Observation{Kind: KindFixCheck, Args: map[string]any{"module": modPath}})
	if err != nil || replayed != result {
		t.Fatalf("replay = %q, %v", replayed, err)
	}

	// The comparison unit is the package: a fix that lands in a callee of
	// the listed symbol changes a file, so the package differs even when the
	// listed symbols' own text did not change. Only a byte-identical package
	// counts as fixed code.
	sources.FixedDirs[modPath] = installedDir
	env.Advisory = &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   modPath,
		Symbols:   []string{"Same", "T.Run"},
	}}}
	result, _, err = ExecuteObservation(ctx, env, KindFixCheck, map[string]any{"module": modPath})
	if err != nil {
		t.Fatalf("ExecuteObservation identical: %v", err)
	}
	want = "fixcheck example.com/demo installed=v1.0.0 fixed=v1.1.0 status=identical\n" +
		"example.com/demo: identical (1 files)"
	if result != want {
		t.Fatalf("identical result = %q, want %q", result, want)
	}

	env.Advisory = &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   modPath,
		Symbols:   []string{"Gone"},
	}}}
	result, _, err = ExecuteObservation(ctx, env, KindFixCheck, map[string]any{"module": modPath})
	if err != nil {
		t.Fatalf("ExecuteObservation missing symbol: %v", err)
	}
	want = "fixcheck example.com/demo installed=v1.0.0 fixed=v1.1.0 status=unknown\n" +
		"note: advisory names no import path or declared symbol for example.com/demo"
	if result != want {
		t.Fatalf("unknown result = %q, want %q", result, want)
	}
}

func TestExecuteFetchAllowlistAndReplay(t *testing.T) {
	var htmlBody atomic.Value
	htmlBody.Store(`<html><head><style>.x{color:red}</style><script>alert('bad')</script></head><body><b>Hello</b> &amp; <i>world</i></body></html>`)
	var hits atomic.Int32
	bigBody := strings.Repeat("z", fetchMaxBytes+100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/html":
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, htmlBody.Load().(string))
		case "/plain":
			hits.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "plain body")
		case "/big":
			hits.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, bigBody)
		default:
			http.NotFound(w, r)
		}
	}))
	htmlURL := srv.URL + "/html"
	plainURL := srv.URL + "/plain"
	bigURL := srv.URL + "/big"
	missingURL := srv.URL + "/missing"
	adv := &Advisory{References: []AdvisoryReference{
		{URL: htmlURL}, {URL: plainURL}, {URL: bigURL}, {URL: missingURL},
	}}
	cacheDir := t.TempDir()
	env := Env{Repo: t.TempDir(), CacheDir: cacheDir, Advisory: adv}

	result, hash, err := ExecuteObservation(context.Background(), env, KindFetch, map[string]any{"url": htmlURL})
	if err != nil {
		t.Fatalf("fetch html: %v", err)
	}
	header, body, ok := strings.Cut(result, "\n")
	if !ok {
		t.Fatalf("html result has no body: %q", result)
	}
	wantHeader := fmt.Sprintf("fetch %s bytes=%d sha256=%s", htmlURL, len(body), coreFactsSHA(body))
	if header != wantHeader {
		t.Fatalf("header = %q, want %q", header, wantHeader)
	}
	if hash != coreFactsSHA(result) {
		t.Fatalf("hash = %q", hash)
	}
	for _, want := range []string{"Hello", "world", "&"} {
		if !strings.Contains(body, want) {
			t.Fatalf("stripped body %q missing %q", body, want)
		}
	}
	for _, unwanted := range []string{"alert", "bad", "color:red", "<b>", "&amp;"} {
		if strings.Contains(body, unwanted) {
			t.Fatalf("stripped body %q still contains %q", body, unwanted)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits after fetch = %d, want 1", hits.Load())
	}
	htmlResult := result

	htmlBody.Store(`<html><body>changed on the wire</body></html>`)
	replayed, err := ReplayObservation(context.Background(), env, Observation{Kind: KindFetch, Args: map[string]any{"url": htmlURL}})
	if err != nil {
		t.Fatalf("replay html: %v", err)
	}
	if replayed != htmlResult {
		t.Fatalf("replay changed after the server body changed")
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits after replay = %d, want 1", hits.Load())
	}

	result, _, err = ExecuteObservation(context.Background(), env, KindFetch, map[string]any{"url": plainURL})
	if err != nil {
		t.Fatalf("fetch plain: %v", err)
	}
	if got := strings.SplitN(result, "\n", 2); len(got) != 2 || got[1] != "plain body" {
		t.Fatalf("plain result = %q", result)
	}
	result, _, err = ExecuteObservation(context.Background(), env, KindFetch, map[string]any{"url": bigURL})
	if err != nil {
		t.Fatalf("fetch big: %v", err)
	}
	if got := strings.SplitN(result, "\n", 2); len(got) != 2 || len(got[1]) != fetchMaxBytes {
		t.Fatalf("big body length = %d, want %d", len(got[1]), fetchMaxBytes)
	}
	if _, _, err := ExecuteObservation(context.Background(), env, KindFetch, map[string]any{"url": missingURL}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("non-200 err = %v", err)
	}
	if _, _, err := ExecuteObservation(context.Background(), env, KindFetch, map[string]any{"url": "https://not-allowed.example/x"}); err == nil || !strings.Contains(err.Error(), "allowed") {
		t.Fatalf("allowlist err = %v", err)
	}

	srv.Close()
	replayed, err = ReplayObservation(context.Background(), env, Observation{Kind: KindFetch, Args: map[string]any{"url": htmlURL}})
	if err != nil {
		t.Fatalf("offline replay html: %v", err)
	}
	if replayed != htmlResult {
		t.Fatalf("offline replay changed the cached html result: %q", replayed)
	}
	plainReplay, err := ReplayObservation(context.Background(), env, Observation{Kind: KindFetch, Args: map[string]any{"url": plainURL}})
	if err != nil {
		t.Fatalf("offline replay plain: %v", err)
	}
	if !strings.HasSuffix(plainReplay, "\nplain body") {
		t.Fatalf("offline plain replay = %q", plainReplay)
	}
}

func coreFactsAssertHits(t *testing.T, got, want []Hit) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("hits = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("hit[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestReleaseCheckPackages(t *testing.T) {
	const modulePath = "example.com/demo"
	graph := &ModuleGraph{Modules: []Module{{Path: modulePath, Version: "v1.0.0"}}}
	bulk := make([]string, 0, 25)
	for i := range 25 {
		bulk = append(bulk, fmt.Sprintf("%s/pkg%02d", modulePath, i))
	}
	adv := &Advisory{Affected: []AffectedPackage{
		{
			Ecosystem:   "Go",
			Package:     modulePath,
			ImportPaths: []string{modulePath + "/sub", modulePath, modulePath + "/sub", "example.com/other/pkg", modulePath + "/../escape", modulePath + "/pkg00"},
		},
		{Ecosystem: "Go", Package: modulePath + "/named"},
		{Ecosystem: "Go", Package: "example.com/other"},
		{Ecosystem: "Go", Package: modulePath + "/bulk", ImportPaths: bulk},
	}}

	want := []string{".", "named"}
	for i := range 25 {
		want = append(want, fmt.Sprintf("pkg%02d", i))
	}
	want = append(want, "sub")
	got := releaseCheckPackages(adv, graph, modulePath)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("packages = %v, want %v", got, want)
	}
	if len(got) != 28 {
		t.Fatalf("packages = %d, want every owned package without a symbol cap (28)", len(got))
	}
	if other := releaseCheckPackages(adv, graph, "example.com/absent"); len(other) != 0 {
		t.Fatalf("packages for an unowned module = %v, want none", other)
	}
}

// generatedFixture is a vendored product whose wrapper package D imports a
// non-importable generator package P in the same module. First-party main code
// imports D and a checked-in artifact carries the installed generator's
// emission.
type generatedFixture struct {
	repo         string
	module       string
	dependency   string
	advisoryPath string
	fixedVersion string
	installedDir string
	fixedDir     string
	adv          *Advisory
	env          Env
}

func newGeneratedFixture(t *testing.T) *generatedFixture {
	t.Helper()
	const (
		module       = "example.com/gen"
		dependency   = module + "/wrapper/command"
		advisoryPath = module + "/plugin/emit"
	)
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/gen v1.3.1
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/gen v1.3.1
## explicit; go 1.22
example.com/gen/plugin/emit
example.com/gen/wrapper/command
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/gen/wrapper/command/command.go", `package command

import _ "example.com/gen/plugin/emit"

func Read() string { return "" }

func Generate(in string) string { return in }

func Write(string) {}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/gen/plugin/emit/emit.go", `package emit

func Generate() {}
`)
	writeLeanTriageFile(t, repo, "tools/gen/main.go", `package main

import "example.com/gen/wrapper/command"

func main() {
	command.Write(command.Generate(command.Read()))
}
`)
	writeLeanTriageFile(t, repo, generatedArtifactPath, generatedArtifactBody(generatedPrefixLine))

	installedDir := t.TempDir()
	writeLeanTriageFile(t, installedDir, "plugin/emit/emit.go", generatedEmitterBody(generatedPrefixLine))
	fixedDir := t.TempDir()
	writeLeanTriageFile(t, fixedDir, "plugin/emit/emit.go", generatedEmitterBody(generatedFixedLine))
	adv := &Advisory{
		ID: "CVE-2024-0099",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     module,
			ImportPaths: []string{advisoryPath},
			Symbols:     []string{"emit.Generate"},
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "v1.3.2"}},
		}},
	}
	sources := &ModuleSources{
		Dirs:          map[string]string{module: installedDir},
		Versions:      map[string]string{module: "v1.3.1"},
		FixedDirs:     map[string]string{module: fixedDir},
		FixedVersions: map[string]string{module: "v1.3.2"},
	}
	return &generatedFixture{
		repo:         repo,
		module:       module,
		dependency:   dependency,
		advisoryPath: advisoryPath,
		fixedVersion: "v1.3.2",
		installedDir: installedDir,
		fixedDir:     fixedDir,
		adv:          adv,
		env:          Env{Repo: repo, Sources: sources, Advisory: adv},
	}
}

const (
	generatedArtifactPath = "pkg/generated.go"
	generatedPrefixLine   = "if (iNdEx + skippy) > postIndex {"
	generatedFixedLine    = "if (skippy < 0) || (iNdEx + skippy) < 0 {"
	generatedArtifactHead = "// Code generated by gen. DO NOT EDIT.\n\npackage pkg\n\nfunc decode() {\n"
)

func generatedArtifactBody(line string) string {
	return generatedArtifactHead + "\t" + line + "\n\t}\n}\n"
}

func generatedEmitterBody(line string) string {
	return "package emit\n\nvar template = `" + line + "\nreturn err\n}`\n"
}

func (f *generatedFixture) writeArtifact(t *testing.T, line string) {
	t.Helper()
	writeLeanTriageFile(t, f.repo, generatedArtifactPath, generatedArtifactBody(line))
}

func (f *generatedFixture) removeArtifact(t *testing.T) {
	t.Helper()
	if err := os.Remove(filepath.Join(f.repo, generatedArtifactPath)); err != nil {
		t.Fatal(err)
	}
}

// newCrossModuleGeneratedFixture places the wrapper D in one vendored module
// and the non-importable generator package P in another: the generated
// measurement must resolve P's own module, not D's.
func newCrossModuleGeneratedFixture(t *testing.T) *generatedFixture {
	t.Helper()
	const (
		module       = "example.com/gen"
		wrapper      = "example.com/wrap"
		dependency   = wrapper + "/command"
		advisoryPath = module + "/plugin/emit"
	)
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/gen v1.3.1
	example.com/wrap v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/gen v1.3.1
## explicit; go 1.22
example.com/gen/plugin/emit
# example.com/wrap v1.0.0
## explicit; go 1.22
example.com/wrap/command
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/wrap/command/command.go", `package command

import _ "example.com/gen/plugin/emit"
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/gen/plugin/emit/emit.go", `package emit

func Generate() {}
`)
	writeLeanTriageFile(t, repo, "tools/gen/main.go", `package main

import "example.com/wrap/command"

func main() {
	_ = command.Name
}
`)
	writeLeanTriageFile(t, repo, generatedArtifactPath, generatedArtifactBody(generatedPrefixLine))
	installedDir := t.TempDir()
	writeLeanTriageFile(t, installedDir, "plugin/emit/emit.go", generatedEmitterBody(generatedPrefixLine))
	fixedDir := t.TempDir()
	writeLeanTriageFile(t, fixedDir, "plugin/emit/emit.go", generatedEmitterBody(generatedFixedLine))
	adv := &Advisory{
		ID: "CVE-2024-0098",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     module,
			ImportPaths: []string{advisoryPath},
			Intervals:   []VersionInterval{{Introduced: "0", Fixed: "v1.3.2"}},
		}},
	}
	sources := &ModuleSources{
		Dirs:          map[string]string{module: installedDir},
		Versions:      map[string]string{module: "v1.3.1"},
		FixedDirs:     map[string]string{module: fixedDir},
		FixedVersions: map[string]string{module: "v1.3.2"},
	}
	return &generatedFixture{
		repo:         repo,
		module:       module,
		dependency:   dependency,
		advisoryPath: advisoryPath,
		fixedVersion: "v1.3.2",
		installedDir: installedDir,
		fixedDir:     fixedDir,
		adv:          adv,
		env:          Env{Repo: repo, Sources: sources, Advisory: adv},
	}
}

func TestGeneratedObservation(t *testing.T) {
	ctx := context.Background()
	f := newGeneratedFixture(t)
	args := map[string]any{"dependency": f.dependency}

	result, hash, err := ExecuteObservation(ctx, f.env, KindGenerated, args)
	if err != nil {
		t.Fatalf("ExecuteObservation: %v", err)
	}
	want := "generated dependency=" + f.dependency + " binaries=gen artifacts=1 prefix_lines=1 fixed_lines=1 status=pre_fix\n" +
		"  " + generatedArtifactPath + ":6: " + generatedPrefixLine
	if result != want {
		t.Fatalf("result = %q, want %q", result, want)
	}
	if hash != coreFactsSHA(want) {
		t.Fatalf("hash = %q", hash)
	}
	replayed, err := ReplayObservation(ctx, f.env, Observation{Kind: KindGenerated, Args: args})
	if err != nil || replayed != result {
		t.Fatalf("replay = %q, %v", replayed, err)
	}

	// All binary names of first-party main directories that import D are
	// measured; the header must name the whole binary, not a prefix.
	writeLeanTriageFile(t, f.repo, "tools/gen-plus/main.go", `package main

import "example.com/gen/wrapper/command"

func main() {
	command.Write(command.Generate(command.Read()))
}
`)
	writeLeanTriageFile(t, f.repo, "pkg/other.go", "// Code generated by genesis. DO NOT EDIT.\n\npackage pkg\n")
	result, _, err = ExecuteObservation(ctx, f.env, KindGenerated, args)
	if err != nil {
		t.Fatalf("ExecuteObservation with two binaries: %v", err)
	}
	if !strings.Contains(result, "binaries=gen,gen-plus artifacts=1") {
		t.Fatalf("two-binary result = %q", result)
	}

	// A fixed emission in the same artifact defeats the prefix witness: the
	// prefix line stays present, and adding the fixed line reports fixed.
	writeLeanTriageFile(t, f.repo, generatedArtifactPath,
		generatedArtifactHead+"\t"+generatedPrefixLine+"\n\t"+generatedFixedLine+"\n\t}\n\t}\n}\n")
	result, _, err = ExecuteObservation(ctx, f.env, KindGenerated, args)
	if err != nil {
		t.Fatalf("ExecuteObservation fixed artifact: %v", err)
	}
	if !strings.Contains(result, "status=fixed") || !strings.Contains(result, "prefix_lines=1 fixed_lines=1") {
		t.Fatalf("fixed artifact result = %q", result)
	}
	if strings.Contains(result, ": "+generatedPrefixLine) {
		t.Fatalf("fixed artifact printed a prefix witness: %q", result)
	}

	// Missing artifacts and missing fixed source are unknown, never a
	// conclusion of safety.
	f.removeArtifact(t)
	result, _, err = ExecuteObservation(ctx, f.env, KindGenerated, args)
	if err != nil {
		t.Fatalf("ExecuteObservation without artifact: %v", err)
	}
	if !strings.Contains(result, "artifacts=0") || !strings.Contains(result, "status=unknown") {
		t.Fatalf("artifact-less result = %q", result)
	}
	f.writeArtifact(t, generatedPrefixLine)
	if err := os.RemoveAll(f.fixedDir); err != nil {
		t.Fatal(err)
	}
	result, _, err = ExecuteObservation(ctx, f.env, KindGenerated, args)
	if err != nil {
		t.Fatalf("ExecuteObservation without fixed source: %v", err)
	}
	if !strings.Contains(result, "status=unknown") {
		t.Fatalf("fixed-source-less result = %q", result)
	}

	// The argument is a package path, and eligibility is re-measured.
	if _, _, err := ExecuteObservation(ctx, f.env, KindGenerated, map[string]any{"dependency": "../escape"}); err == nil {
		t.Fatal("unsafe dependency path was accepted")
	}
	if _, _, err := ExecuteObservation(ctx, f.env, KindGenerated, map[string]any{"dependency": "example.com/other"}); err == nil {
		t.Fatal("ineligible dependency was accepted")
	}

	// The generator package may live in another module than its wrapper; the
	// matched owner is P's module, not D's.
	cross := newCrossModuleGeneratedFixture(t)
	res, err := measureGenerated(ctx, cross.env, cross.dependency)
	if err != nil {
		t.Fatalf("measureGenerated cross-module: %v", err)
	}
	if res.status != generatedPreFix || len(res.modules) != 1 || res.modules[0] != cross.module {
		t.Fatalf("cross-module result = %+v, want pre_fix with module %s", res, cross.module)
	}
}
