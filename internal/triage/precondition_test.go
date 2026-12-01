package triage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const preconditionSentence = "servers created with `xds.NewGRPCServer()` allow internal/transport/http2_server.go to accept an RPC … while `RouteAndProcess` … indexes the empty slice; `HandleStreams` is the internal entry point"

func preconditionAdvisory() *Advisory {
	return &Advisory{
		ID:      "CVE-2026-9001",
		Summary: "grpc xDS server vulnerability",
		Details: preconditionSentence,
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/grpc",
			ImportPaths: []string{"example.com/grpc"},
			Symbols:     []string{"RouteAndProcess"},
		}},
	}
}

// preconditionVendoredRepo writes a product whose affected module declares the
// advisory's callable precondition in its xds package and its vulnerable
// symbol in the root package. The vulnerable symbol is live through the
// library's own code, like the grpc case.
func preconditionVendoredRepo(t *testing.T, mainSource string) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require example.com/grpc v1.0.0
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/grpc v1.0.0
## explicit; go 1.22
example.com/grpc
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/grpc/xds/server.go", `package xds

func NewGRPCServer() {}
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/grpc/server.go", `package grpc

func RouteAndProcess() {}

func serve() {
	RouteAndProcess()
}
`)
	writeLeanTriageFile(t, repo, "main.go", mainSource)
	return repo
}

func preconditionSources(repo string) *ModuleSources {
	return &ModuleSources{
		Vendored: map[string]bool{"example.com/grpc": true},
		Dirs:     map[string]string{"example.com/grpc": filepath.Join(repo, "vendor", "example.com", "grpc")},
		Versions: map[string]string{"example.com/grpc": "v1.0.0"},
	}
}

const preconditionPlainMain = `package product

func Serve() {}
`

func TestCheckPreconditionNotUsed(t *testing.T) {
	ctx := context.Background()
	advisory := preconditionAdvisory()
	claimFor := func(token string) Claim {
		return Claim{
			Role:    RoleDecisive,
			Check:   CheckPreconditionNotUsed,
			Subject: token,
			Quote:   preconditionSentence,
		}
	}

	t.Run("grpc xds constructor is not used", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("xds.NewGRPCServer")
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusVerified {
			t.Fatalf("status = %s (%q), want VERIFIED", status, reason)
		}
		want := "advisory precondition xds.NewGRPCServer: quoted in details; declared in example.com/grpc/xds; absent from first_party; NewGRPCServer not live in all_go"
		if reason != want {
			t.Fatalf("reason = %q, want %q", reason, want)
		}
		if claim.Entry != 0 {
			t.Fatalf("entry = %d, want the declaring advisory entry 0", claim.Entry)
		}
	})

	t.Run("vendored product pruned the declaring package", func(t *testing.T) {
		// `go mod vendor` keeps only the packages the product imports: the
		// callable is declared only in the published copy of the installed
		// version, which places it outside the build closure entirely.
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		if err := os.RemoveAll(filepath.Join(repo, "vendor", "example.com", "grpc", "xds")); err != nil {
			t.Fatal(err)
		}
		sources := preconditionSources(repo)
		env := Env{Repo: repo, Advisory: advisory, Sources: sources, Graph: &ModuleGraph{Vendored: true}}
		claim := claimFor("xds.NewGRPCServer")
		if status, reason := CheckClaim(ctx, env, &claim); status != StatusUnverified {
			t.Fatalf("without the published copy status = %s (%q), want UNVERIFIED", status, reason)
		}
		release := t.TempDir()
		writeLeanTriageFile(t, release, "xds/server.go", "package xds\n\nfunc NewGRPCServer() {}\n")
		sources.ReleaseDirs = map[string]string{"example.com/grpc@v1.0.0": release}
		claim = claimFor("xds.NewGRPCServer")
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusVerified {
			t.Fatalf("status = %s (%q), want VERIFIED", status, reason)
		}
		if !strings.Contains(reason, "declared in example.com/grpc/xds; absent from first_party; NewGRPCServer not live in all_go") {
			t.Fatalf("reason = %q, want the binding through the published copy", reason)
		}
	})

	t.Run("root-package qualifier matches the package clause", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		writeLeanTriageFile(t, repo, "vendor/example.com/grpc/server.go", `package grpc

func NewServer() {}
`)
		rootAdvisory := &Advisory{
			Details: "applications that use `grpc.NewServer` are affected",
			Affected: []AffectedPackage{{
				Ecosystem: "Go",
				Package:   "example.com/grpc",
				Symbols:   []string{"RouteAndProcess"},
			}},
		}
		env := Env{Repo: repo, Advisory: rootAdvisory, Sources: preconditionSources(repo)}
		claim := Claim{
			Role:    RoleDecisive,
			Check:   CheckPreconditionNotUsed,
			Subject: "grpc.NewServer",
			Quote:   "applications that use `grpc.NewServer` are affected",
		}
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusVerified {
			t.Fatalf("status = %s (%q), want VERIFIED", status, reason)
		}
	})

	t.Run("first-party alias call refutes the form", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, `package product

import gx "example.com/grpc/xds"

func Serve() {
	gx.NewGRPCServer()
}
`)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("xds.NewGRPCServer")
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusRefuted {
			t.Fatalf("status = %s (%q), want REFUTED", status, reason)
		}
		want := "advisory precondition token xds.NewGRPCServer is referenced in the build closure (main.go:6); a wrapper, alias or function value may use it"
		if reason != want {
			t.Fatalf("reason = %q, want %q", reason, want)
		}
	})

	t.Run("function value reference refutes the form", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, `package product

import gx "example.com/grpc/xds"

var constructor func() = gx.NewGRPCServer

func Serve() {
	constructor()
}
`)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("xds.NewGRPCServer")
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusRefuted {
			t.Fatalf("status = %s (%q), want REFUTED", status, reason)
		}
		want := "advisory precondition token xds.NewGRPCServer is referenced in the build closure (main.go:5); a wrapper, alias or function value may use it"
		if reason != want {
			t.Fatalf("reason = %q, want %q", reason, want)
		}
	})

	t.Run("first-party exact spelling refutes the form", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, `package product

import "example.com/grpc/xds"

func Serve() {
	xds.NewGRPCServer()
}
`)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("xds.NewGRPCServer")
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusRefuted || !strings.Contains(reason, "occurs in first_party") {
			t.Fatalf("status = %s (%q), want REFUTED first-party occurrence", status, reason)
		}
	})

	t.Run("vulnerable symbol is not a callable precondition", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("RouteAndProcess")
		claim.Quote = "while `RouteAndProcess` … indexes the empty slice"
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusRefuted || !strings.Contains(reason, "not a uniquely resolved callable") {
			t.Fatalf("status = %s (%q), want REFUTED token binding", status, reason)
		}
	})

	t.Run("qualified spelling of an advisory symbol is refused", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		symbolAdvisory := &Advisory{
			Details: "servers created with `xds.NewGRPCServer()` are affected",
			Affected: []AffectedPackage{{
				Ecosystem: "Go",
				Package:   "example.com/grpc",
				Symbols:   []string{"NewGRPCServer"},
			}},
		}
		env := Env{Repo: repo, Advisory: symbolAdvisory, Sources: preconditionSources(repo)}
		claim := claimFor("xds.NewGRPCServer")
		claim.Quote = "servers created with `xds.NewGRPCServer()` are affected"
		status, reason := CheckClaim(ctx, env, &claim)
		want := "precondition token xds.NewGRPCServer is not a uniquely resolved callable in an advisory-named dependency"
		if status != StatusRefuted || reason != want {
			t.Fatalf("status = %s (%q), want REFUTED %q", status, reason, want)
		}
	})

	t.Run("bare advisory package name is not a token", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		bare := &Advisory{
			Details: "applications that use `grpc` are affected",
			Affected: []AffectedPackage{{
				Ecosystem: "Go",
				Package:   "example.com/grpc",
			}},
		}
		env := Env{Repo: repo, Advisory: bare, Sources: preconditionSources(repo)}
		claim := Claim{
			Role:    RoleDecisive,
			Check:   CheckPreconditionNotUsed,
			Subject: "grpc",
			Quote:   "applications that use `grpc` are affected",
		}
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusRefuted || !strings.Contains(reason, "not a uniquely resolved callable") {
			t.Fatalf("status = %s (%q), want REFUTED token binding", status, reason)
		}
	})

	t.Run("unrelated symbol is not a callable precondition", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("HandleStreams")
		claim.Quote = "while `RouteAndProcess` … indexes the empty slice; `HandleStreams` is the internal entry point"
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusRefuted || !strings.Contains(reason, "not a uniquely resolved callable") {
			t.Fatalf("status = %s (%q), want REFUTED token binding", status, reason)
		}
	})

	t.Run("qualified token must match the declaring package", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		if err := os.Remove(filepath.Join(repo, "vendor", "example.com", "grpc", "xds", "server.go")); err != nil {
			t.Fatal(err)
		}
		writeLeanTriageFile(t, repo, "vendor/example.com/grpc/other/server.go", `package other

func NewGRPCServer() {}
`)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("xds.NewGRPCServer")
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusRefuted || !strings.Contains(reason, "not a uniquely resolved callable") {
			t.Fatalf("status = %s (%q), want REFUTED package binding", status, reason)
		}
	})

	t.Run("unavailable module source never verifies", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		env := Env{Repo: repo, Advisory: advisory, Sources: &ModuleSources{}}
		claim := claimFor("xds.NewGRPCServer")
		status, reason := CheckClaim(ctx, env, &claim)
		want := "cannot prove advisory precondition xds.NewGRPCServer unused: call-graph/source coverage is incomplete"
		if status != StatusUnverified || reason != want {
			t.Fatalf("status = %s (%q), want UNVERIFIED %q", status, reason, want)
		}
	})

	t.Run("non-causal advisory sentence is refused", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		nonCausal := &Advisory{
			Summary: "grpc xDS server vulnerability",
			Details: "Callers of xds.NewGRPCServer are unaffected. The vulnerable path is reached by grpc.NewServer and RouteAndProcess processes the request.",
			Affected: []AffectedPackage{{
				Ecosystem: "Go",
				Package:   "example.com/grpc",
				Symbols:   []string{"RouteAndProcess"},
			}},
		}
		env := Env{Repo: repo, Advisory: nonCausal, Sources: preconditionSources(repo)}
		claim := claimFor("xds.NewGRPCServer")
		claim.Quote = "Callers of xds.NewGRPCServer are unaffected."
		status, reason := CheckClaim(ctx, env, &claim)
		want := "advisory quote for xds.NewGRPCServer does not state a supported causal precondition"
		if status != StatusRefuted || reason != want {
			t.Fatalf("status = %s (%q), want REFUTED %q", status, reason, want)
		}
	})

	t.Run("quote must be the advisory's own word", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("xds.NewGRPCServer")
		claim.Quote = "servers created with xds.NewGRPCServer allow an RPC"
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusRefuted || !strings.Contains(reason, "not a verbatim span of the advisory") {
			t.Fatalf("status = %s (%q), want REFUTED quote span", status, reason)
		}
	})

	t.Run("want selects the advisory field", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("xds.NewGRPCServer")
		claim.Want = "summary"
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusRefuted || !strings.Contains(reason, "not a verbatim span") {
			t.Fatalf("status = %s (%q), want REFUTED in the summary", status, reason)
		}
	})

	t.Run("package path is not a token", func(t *testing.T) {
		repo := preconditionVendoredRepo(t, preconditionPlainMain)
		env := Env{Repo: repo, Advisory: advisory, Sources: preconditionSources(repo)}
		claim := claimFor("example.com/grpc")
		claim.Quote = "servers created with `xds.NewGRPCServer()`"
		status, reason := CheckClaim(ctx, env, &claim)
		if status != StatusUnverified || !strings.Contains(reason, "not a uniquely resolved callable") {
			t.Fatalf("status = %s (%q), want UNVERIFIED invalid token", status, reason)
		}
	})
}

func TestDecidePreconditionNotUsed(t *testing.T) {
	advisory := preconditionAdvisory()
	precondition := func() Claim {
		c := claimOn("c1", RoleDecisive, StatusVerified, CheckPreconditionNotUsed, "", "xds.NewGRPCServer")
		c.Quote = preconditionSentence
		return c
	}
	presence := func(entry int, scope Scope) Claim {
		c := claimOn("c2", RoleDecisive, StatusVerified, CheckSymbolPresent, scope, "RouteAndProcess")
		c.Entry = entry
		c.Bound = true
		return c
	}
	gv := claimOn("g1", RoleDecisive, StatusVerified, CheckGovulncheckReachable, "", "CVE-2026-9001")

	t.Run("a complete pair accepts and skips the control veto", func(t *testing.T) {
		got := decide(CategoryRequiresConfiguration, []Claim{
			precondition(), presence(0, Scope(moduleScopePrefix+"example.com/grpc")), gv,
		}, advisory, nil)
		if !got.Accepted {
			t.Fatalf("complete precondition pair rejected: %+v", got)
		}
		if strings.Join(got.Basis, ",") != "precondition_not_used" {
			t.Fatalf("basis = %v, want precondition_not_used", got.Basis)
		}
	})

	t.Run("an incomplete pair alone is rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			claims []Claim
		}{
			{"no presence", []Claim{precondition()}},
			{"first-party presence", []Claim{precondition(), presence(0, ScopeFirstParty)}},
		} {
			got := decide(CategoryRequiresConfiguration, tc.claims, advisory, nil)
			if got.Accepted {
				t.Fatalf("%s: accepted %+v", tc.name, got)
			}
			if !strings.Contains(strings.Join(got.Reasons, " "), "requires a verified decisive quote of the gate") {
				t.Fatalf("%s: reasons = %v", tc.name, got.Reasons)
			}
		}
	})

	t.Run("an incomplete pair falls back to the gate form", func(t *testing.T) {
		gate := claimOn("c3", RoleDecisive, StatusVerified, CheckQuote, "", "main.go")
		gate.Quote = `if h3ok {`
		got := decide(CategoryRequiresConfiguration, []Claim{
			precondition(), presence(0, ScopeFirstParty), gate,
		}, advisory, nil)
		if !got.Accepted || strings.Join(got.Basis, ",") != "lexical:quote+presence" {
			t.Fatalf("incomplete pair did not fall back to the gate form: %+v", got)
		}
	})

	t.Run("an incomplete pair keeps the control veto on the gate form", func(t *testing.T) {
		gate := claimOn("c3", RoleDecisive, StatusVerified, CheckQuote, "", "main.go")
		gate.Quote = `if h3ok {`
		got := decide(CategoryRequiresConfiguration, []Claim{
			precondition(), presence(0, ScopeFirstParty), gate, gv,
		}, advisory, nil)
		if got.Accepted {
			t.Fatalf("off-path gate accepted beside an incomplete pair: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "no quoted control is measured on that path") {
			t.Fatalf("reasons = %v, want the control-on-path veto", got.Reasons)
		}
	})

	t.Run("a failed composite claim vetoes the answer", func(t *testing.T) {
		claim := precondition()
		claim.Status = StatusRefuted
		got := decide(CategoryRequiresConfiguration, []Claim{claim, presence(0, Scope(moduleScopePrefix+"example.com/grpc"))}, advisory, nil)
		if got.Accepted {
			t.Fatalf("a refuted precondition claim was accepted: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "decisive claims refuted") {
			t.Fatalf("reasons = %v, want the decisive veto", got.Reasons)
		}
	})

	t.Run("one complete entry of two is a partial refusal", func(t *testing.T) {
		two := &Advisory{Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/grpc", Symbols: []string{"RouteAndProcess"}},
			{Ecosystem: "Go", Package: "example.com/other", Symbols: []string{"Run"}},
		}}
		got := decide(CategoryRequiresConfiguration, []Claim{
			precondition(), presence(0, Scope(moduleScopePrefix+"example.com/grpc")),
		}, two, nil)
		if got.Accepted {
			t.Fatalf("partial precondition answer accepted: %+v", got)
		}
		want := "requires_configuration closes entry 0 (example.com/grpc) but not entry 1 (example.com/other)"
		if !strings.Contains(strings.Join(got.Reasons, " "), want) {
			t.Fatalf("reasons = %v, want %q", got.Reasons, want)
		}
		if len(got.Obligations) != 1 || got.Obligations[0].Entry != 1 {
			t.Fatalf("obligations = %+v, want only entry 1", got.Obligations)
		}
	})

	t.Run("caddy gate counter-case keeps the control veto", func(t *testing.T) {
		gate := claimOn("c1", RoleDecisive, StatusVerified, CheckQuote, "", "main.go")
		gate.Quote = `if h3ok {`
		got := decide(CategoryRequiresConfiguration, []Claim{
			gate, presence(0, ScopeFirstParty), gv,
		}, advisory, nil)
		if got.Accepted {
			t.Fatalf("off-path gate accepted: %+v", got)
		}
		if !strings.Contains(strings.Join(got.Reasons, " "), "no quoted control is measured on that path") {
			t.Fatalf("reasons = %v, want the control-on-path veto", got.Reasons)
		}
	})
}

const preconditionTestOSV = `{
  "id": "CVE-2026-9001",
  "summary": "grpc xDS server vulnerability",
  "details": "servers created with ` + "`xds.NewGRPCServer()`" + ` allow internal/transport/http2_server.go to accept an RPC … while ` + "`RouteAndProcess`" + ` … indexes the empty slice; ` + "`HandleStreams`" + ` is the internal entry point",
  "affected": [
    {
      "package": {"ecosystem": "Go", "name": "example.com/grpc"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
      "ecosystem_specific": {"imports": [{"path": "example.com/grpc", "symbols": ["RouteAndProcess"]}]}
    }
  ]
}`

func TestRunPreconditionNotUsed(t *testing.T) {
	repo := preconditionVendoredRepo(t, preconditionPlainMain)
	client := leanAdvisoryServerFor(t, "CVE-2026-9001", preconditionTestOSV)
	searchToken := `{"tool":"search","args":{"subject":"xds.NewGRPCServer","scope":"first_party"},"why":"measure the exact advisory spelling in first-party code"}`
	symbolsPresence := `{"tool":"symbols","args":{"subject":"RouteAndProcess","scope":"module:example.com/grpc"},"why":"measure the vulnerable symbol in the affected module"}`
	final := `{"final":{"category":"requires_configuration","confidence":"high",` +
		`"summary":"The advisory requires the xDS constructor the product never uses.",` +
		`"claims":[` +
		`{"id":"c1","statement":"the advisory states the callable precondition and the product never uses it","role":"decisive",` +
		`"check":"precondition_not_used","subject":"xds.NewGRPCServer",` +
		`"quote":"` + preconditionSentence + `","observations":["obs-1"]},` +
		`{"id":"c2","statement":"RouteAndProcess is declared in the affected module","role":"decisive",` +
		`"check":"symbol_present","subject":"RouteAndProcess","scope":"module:example.com/grpc","observations":["obs-2"]}` +
		`],"open_questions":[]}}`
	d, err := Run(context.Background(), Config{
		Case:        Case{CVE: "CVE-2026-9001", RepoPath: repo},
		Completer:   &scriptedTriageCompleter{replies: []Reply{{Content: searchToken}, {Content: symbolsPresence}, {Content: final}}},
		HTTP:        client,
		CacheDir:    t.TempDir(),
		Govulncheck: GovulncheckConfig{Mode: GovulncheckModeOff},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d.Verdict != VerdictNotAffected || d.Category != CategoryRequiresConfiguration || !d.Policy.Accepted {
		t.Fatalf("decision = %s/%s accepted=%v reasons=%v error=%s", d.Verdict, d.Category, d.Policy.Accepted, d.Policy.Reasons, d.Error)
	}
	if !strings.Contains(strings.Join(d.Policy.Basis, ","), "precondition_not_used") {
		t.Fatalf("basis = %v, want precondition_not_used", d.Policy.Basis)
	}
	var precondition Claim
	for _, c := range d.Claims {
		if c.ID == "c1" {
			precondition = c
		}
	}
	if precondition.Check != CheckPreconditionNotUsed || precondition.Status != StatusVerified {
		t.Fatalf("precondition claim = %+v, want verified", precondition)
	}
	if precondition.Entry != 0 {
		t.Fatalf("precondition entry = %d, want 0", precondition.Entry)
	}
	want := "advisory precondition xds.NewGRPCServer: quoted in details; declared in example.com/grpc/xds; absent from first_party; NewGRPCServer not live in all_go"
	if precondition.Reason != want {
		t.Fatalf("reason = %q, want %q", precondition.Reason, want)
	}
	for _, o := range d.RuntimeObservations {
		if strings.Contains(o.Result, "NewGRPCServer") {
			t.Fatalf("the composite check synthesized a runtime guard observation: %+v", o)
		}
	}
}
