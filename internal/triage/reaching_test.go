package triage

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// reachingVendoredRepo writes the shell of a vendored snapshot: the main
// module, the vendor manifest and one advisory package whose declared name
// (vuln) differs from its path basename (vulnlib).
func reachingVendoredRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", `module example.com/product

go 1.22

require (
	example.com/gen v1.0.0
	example.com/vulnlib v1.0.0
	example.com/wrap v1.0.0
)
`)
	writeLeanTriageFile(t, repo, "vendor/modules.txt", `# example.com/gen v1.0.0
## explicit; go 1.22
example.com/gen
# example.com/vulnlib v1.0.0
## explicit; go 1.22
example.com/vulnlib
# example.com/wrap v1.0.0
## explicit; go 1.22
example.com/wrap
`)
	writeLeanTriageFile(t, repo, "vendor/example.com/vulnlib/vuln.go", `package vuln

func Run(s string) {
	_ = s
}
`)
	return repo
}

func reachingVulnAdvisory() *Advisory {
	return &Advisory{
		ID: "CVE-2024-0002",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"example.com/vulnlib"},
			Symbols:     []string{"Run"},
		}},
	}
}

// reachingSitesByName indexes the analysis and fails on a duplicate name so a
// test cannot silently assert against the wrong declaration.
func reachingSitesByName(t *testing.T, sites []reachingSite) map[string]reachingSite {
	t.Helper()
	byName := map[string]reachingSite{}
	for _, site := range sites {
		if _, dup := byName[site.name]; dup {
			t.Fatalf("duplicate site %q: %+v", site.name, sites)
		}
		byName[site.name] = site
	}
	return byName
}

// reachingDistinctPositions asserts that a site carries the expected number of
// exact call positions and that they are distinct.
func reachingDistinctPositions(t *testing.T, site reachingSite) {
	t.Helper()
	if len(site.callPos) < len(site.callLines) {
		t.Fatalf("%s carries %d positions for %d call lines", site.name, len(site.callPos), len(site.callLines))
	}
	for i := 1; i < len(site.callPos); i++ {
		if site.callPos[i] <= site.callPos[i-1] {
			t.Fatalf("%s call positions are not strictly ordered: %v", site.name, site.callPos)
		}
	}
}

func TestAdvisoryPrerequisiteTokens(t *testing.T) {
	adv := &Advisory{
		Summary: "The gate is `google.golang.org/grpc/authz`; ids are `CVE-2024-0001/x` " +
			"and `GO-2024-0002`; `pkg.Call(ctx)` is an expression; `example.com/vulnlib` " +
			"is the advisory package.",
		Details: "`google.golang.org/grpc/authz` repeats; `info.FullMethod`, " +
			"`example.com/vulnlib/agent`, `example.com/vulnlib`, `weird token`, " +
			"`nodot`, `a_b-c.d/e`, `CVE-2024-9999.com/x` and `GHSA-abcd.efgh`.",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"example.com/vulnlib"},
		}},
	}
	want := []string{
		"google.golang.org/grpc/authz",
		"info.FullMethod",
		"example.com/vulnlib/agent",
		"a_b-c.d/e",
	}
	if got := advisoryPrerequisiteTokens(adv); !reflect.DeepEqual(got, want) {
		t.Fatalf("tokens = %v, want %v", got, want)
	}

	many := &Advisory{Summary: "`z.example/a` `a.example/b` `m.example/c` `b.example/d` " +
		"`y.example/e` `c.example/f` `q.example/g` `a.example/b`"}
	want = []string{"z.example/a", "a.example/b", "m.example/c", "b.example/d", "y.example/e", "c.example/f"}
	if got := advisoryPrerequisiteTokens(many); !reflect.DeepEqual(got, want) {
		t.Fatalf("capped tokens = %v, want %v (order of appearance, no sorting)", got, want)
	}

	if got := advisoryPrerequisiteTokens(nil); got != nil {
		t.Fatalf("nil advisory tokens = %v, want nil", got)
	}
	excluded := &Advisory{
		Summary:  "`example.com/vulnlib` `example.com/vulnlib/agent`",
		Affected: []AffectedPackage{{Ecosystem: "Go", Package: "example.com/vulnlib", ImportPaths: []string{"example.com/vulnlib/agent"}}},
	}
	if got := advisoryPrerequisiteTokens(excluded); len(got) != 0 {
		t.Fatalf("excluded-package tokens = %v, want none", got)
	}
}

func TestAdvisoryControlTokens(t *testing.T) {
	adv := &Advisory{
		Summary: "Builds using tls.Config values without setting MinVersion to tls.VersionTLS12 " +
			"can negotiate TLS 1.0. A `GetNonToggled` helper is not prose.",
		Details: "MinVersion repeats. GHSA-abcd-efgh-1234 is an id. getBoolValue and GetBool " +
			"read config; e.g. i.e. v1.26.6.",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"golang.org/x/net/dns/dnsmessage"},
			Symbols:     []string{"LookupCNAME", "Resolver.LookupCNAME"},
		}},
	}
	want := []string{"tls.Config", "MinVersion", "tls.VersionTLS12", "TLS", "getBoolValue", "GetBool"}
	if got := advisoryControlTokens(adv); !reflect.DeepEqual(got, want) {
		t.Fatalf("control tokens = %v, want %v", got, want)
	}
	for _, forbidden := range []string{
		"GetNonToggled", "CVE-2026-77405", "GO-2026-5942", "GHSA-abcd-efgh-1234",
		"e.g", "i.e", "v1.26.6", "golang.org", "LookupCNAME", "example.com/vulnlib",
	} {
		for _, token := range advisoryControlTokens(adv) {
			if token == forbidden {
				t.Fatalf("control tokens contain %q: %v", forbidden, advisoryControlTokens(adv))
			}
		}
	}

	// An excluded advisory path, its domain and an excluded symbol never leak
	// fragments; a backticked control is code, not prose.
	excluded := &Advisory{
		Summary: "The Resolver.LookupCNAME method and LookupCNAME call " +
			"golang.org/x/net/dns/dnsmessage; tls.Config and `DefaultTLS` are mentioned.",
		Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/vulnlib",
			ImportPaths: []string{"golang.org/x/net/dns/dnsmessage"},
			Symbols:     []string{"Resolver.LookupCNAME"},
		}},
	}
	if got, want := advisoryControlTokens(excluded), []string{"tls.Config"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("excluded control tokens = %v, want %v", got, want)
	}

	many := &Advisory{Summary: "OneTwo ThreeFour FiveSix SevenEight NineTen ElevenTwelve " +
		"ThirteenFourteen FifteenSixteen OneTwo"}
	want = []string{"OneTwo", "ThreeFour", "FiveSix", "SevenEight", "NineTen", "ElevenTwelve"}
	if got := advisoryControlTokens(many); !reflect.DeepEqual(got, want) {
		t.Fatalf("capped control tokens = %v, want %v (order of appearance, deduplicated, six)", got, want)
	}

	// A package-qualified spelling of an advisory symbol is the symbol the
	// seeds already measure only when the qualifier names an advisory package;
	// a genuine `tls.Config` survives an unrelated `Config` symbol.
	unrelated := &Advisory{
		Summary: "The wrapper pkg.Run delegates to Run; tls.Config is the control.",
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/vulnlib",
			Symbols:   []string{"Run"},
		}},
	}
	if got, want := advisoryControlTokens(unrelated), []string{"pkg.Run", "tls.Config"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unrelated-qualifier tokens = %v, want %v", got, want)
	}
	qualified := &Advisory{
		Summary: "The wrapper pkg.Run delegates to Run; tls.Config is the control.",
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/pkg",
			Symbols:   []string{"Run"},
		}},
	}
	if got, want := advisoryControlTokens(qualified), []string{"tls.Config"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("qualified-symbol control tokens = %v, want %v", got, want)
	}
	configSymbol := &Advisory{
		Summary: "tls.Config and Config are both mentioned.",
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "example.com/vulnlib",
			Symbols:   []string{"Config"},
		}},
	}
	if got, want := advisoryControlTokens(configSymbol), []string{"tls.Config"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unrelated Config symbol tokens = %v, want %v", got, want)
	}

	// Qualifier and symbol must come from the same advisory entry.
	crossEntry := &Advisory{
		Summary: "tls.Config is the control.",
		Affected: []AffectedPackage{
			{Ecosystem: "Go", Package: "example.com/one", Symbols: []string{"Config"}},
			{Ecosystem: "Go", Package: "crypto/tls"},
		},
	}
	if got, want := advisoryControlTokens(crossEntry), []string{"tls.Config"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("cross-entry qualifier tokens = %v, want %v", got, want)
	}
	sameEntry := &Advisory{
		Summary: "tls.Config is the control.",
		Affected: []AffectedPackage{{
			Ecosystem: "Go",
			Package:   "crypto/tls",
			Symbols:   []string{"Config"},
		}},
	}
	if got := advisoryControlTokens(sameEntry); len(got) != 0 {
		t.Fatalf("same-entry qualifier tokens = %v, want none", got)
	}

	if got := advisoryControlTokens(nil); got != nil {
		t.Fatalf("nil advisory control tokens = %v, want nil", got)
	}
}

func TestReachingSites(t *testing.T) {
	t.Run("bound roots, aliases, cycles and multiple calls", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

func Serve() {
	vuln.Run("x")
	vuln.Run("y")
}

func Loop() {
	Serve()
	Loop()
}

func Outer() {
	Loop()
}

func Generic() {
	(vuln.Run)("p")
	vuln.Run[string]("g")
}

type fake struct{}

func (fake) Run(string) {}

func Shadowed() {
	vuln := fake{}
	vuln.Run("z")
}
`)
		writeLeanTriageFile(t, repo, "alias.go", `package product

import vl "example.com/vulnlib"

func Aliased() {
	vl.Run("a")
}
`)
		writeLeanTriageFile(t, repo, "notes.go", `package product

// vuln.Run("comment mention")
var note = "vuln.Run(string mention)"
`)
		adv := reachingVulnAdvisory()
		env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}

		sites, err := reachingSites(context.Background(), env, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		if len(sites) != 5 {
			t.Fatalf("sites = %d, want Serve, Aliased, Loop, Outer, Generic: %+v", len(sites), sites)
		}
		byName := reachingSitesByName(t, sites)

		serve, ok := byName["Serve"]
		if !ok {
			t.Fatalf("missing reaching function Serve: %+v", sites)
		}
		if serve.path != "main.go" || serve.pkg != "product" || serve.depth != 0 || !serve.proven {
			t.Fatalf("Serve = %+v", serve)
		}
		if serve.declLine != 5 || serve.endLine != 8 || !reflect.DeepEqual(serve.callLines, []int{6, 7}) {
			t.Fatalf("Serve extent = decl %d end %d calls %v, want decl 5 end 8 calls [6 7]",
				serve.declLine, serve.endLine, serve.callLines)
		}
		if len(serve.callPos) != 2 {
			t.Fatalf("Serve positions = %v, want one per call", serve.callPos)
		}
		reachingDistinctPositions(t, serve)
		if _, ok := byName["Aliased"]; !ok {
			t.Fatalf("aliased import did not produce a reaching function: %+v", sites)
		}
		loop, ok := byName["Loop"]
		if !ok {
			t.Fatalf("missing caller frame Loop: %+v", sites)
		}
		if loop.depth != 1 || !loop.proven || !reflect.DeepEqual(loop.callLines, []int{11}) {
			t.Fatalf("Loop = %+v, want depth 1 proven call at 11", loop)
		}
		outer, ok := byName["Outer"]
		if !ok {
			t.Fatalf("missing caller frame Outer: %+v", sites)
		}
		if outer.depth != 2 || !outer.proven || !reflect.DeepEqual(outer.callLines, []int{16}) {
			t.Fatalf("Outer = %+v, want depth 2 proven call at 16", outer)
		}
		generic, ok := byName["Generic"]
		if !ok {
			t.Fatalf("parenthesized/generic calls were not unwrapped: %+v", sites)
		}
		if generic.depth != 0 || !reflect.DeepEqual(generic.callLines, []int{20, 21}) {
			t.Fatalf("Generic = %+v, want calls at 20 and 21", generic)
		}
		for name, site := range byName {
			if strings.HasPrefix(site.path, "vendor/") {
				t.Fatalf("%s attributed to a vendored file: %+v", name, site)
			}
		}
	})

	t.Run("vendor imports survive raw and escaped spellings", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		// A raw-string import keeps the decoded path verbatim.
		writeLeanTriageFile(t, repo, "vendor/example.com/wrap/raw/raw.go", `package raw

import `+"`example.com/vulnlib`"+`

func Start() {}
`)
		// An interpreted import whose spelling escapes one byte still decodes
		// to the advisory path.
		writeLeanTriageFile(t, repo, "vendor/example.com/wrap/escaped/escaped.go", `package escaped

import "example.com/vulnli\x62"

func Start() {}
`)
		writeLeanTriageFile(t, repo, "vendor/example.com/wrap/sub/sub.go", `package sub

func Go() {}
`)
		writeLeanTriageFile(t, repo, "vendor/example.com/bogus/bogus.go", `package bogus

var Mention = "example.com/vulnlib"

func F() {}
`)
		writeLeanTriageFile(t, repo, "main.go", `package product

import (
	"example.com/bogus"
	"example.com/wrap/raw"
	"example.com/wrap/escaped"
	"example.com/wrap/sub"
)

func UseRaw() {
	raw.Start()
}

func UseEscaped() {
	escaped.Start()
}

func UseSub() {
	sub.Go()
}

func UseBogus() {
	bogus.F()
}
`)
		adv := reachingVulnAdvisory()
		edges, err := vendoredAdvisoryEdges(context.Background(), Env{Repo: repo}, adv)
		if err != nil {
			t.Fatalf("vendoredAdvisoryEdges: %v", err)
		}
		want := []vendorImportEdge{
			{module: "example.com/wrap", dependency: "example.com/wrap/escaped", advisoryPath: "example.com/vulnlib"},
			{module: "example.com/wrap", dependency: "example.com/wrap/raw", advisoryPath: "example.com/vulnlib"},
		}
		if !reflect.DeepEqual(edges, want) {
			t.Fatalf("edges = %+v, want the raw and escaped imports and no string literal: %+v", edges, want)
		}
		sites, err := reachingSites(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		names := map[string]reachingSite{}
		for _, site := range sites {
			names[site.name] = site
		}
		for _, name := range []string{"UseRaw", "UseEscaped", "UseSub"} {
			if _, ok := names[name]; !ok {
				t.Fatalf("%s is not a reaching function: %+v", name, sites)
			}
		}
		if _, ok := names["UseBogus"]; ok {
			t.Fatalf("a quoted string in a vendored package made a reaching function: %+v", sites)
		}
	})

	t.Run("vendor edges keep sibling packages and the advisory module", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		writeLeanTriageFile(t, repo, "vendor/example.com/gen/a/a.go", `package a

import _ "example.com/gen/plugin"

func Emit() {}
`)
		writeLeanTriageFile(t, repo, "vendor/example.com/gen/b/b.go", `package b

import _ "example.com/gen/plugin"

func Emit() {}
`)
		writeLeanTriageFile(t, repo, "vendor/example.com/gen/plugin/plugin.go", `package plugin

func Generate() {}
`)
		writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/gen/a"

func UseGen() {
	a.Emit()
}
`)
		adv := &Advisory{Affected: []AffectedPackage{{
			Ecosystem:   "Go",
			Package:     "example.com/gen/plugin",
			ImportPaths: []string{"example.com/gen/plugin"},
		}}}
		edges, err := vendoredAdvisoryEdges(context.Background(), Env{Repo: repo}, adv)
		if err != nil {
			t.Fatalf("vendoredAdvisoryEdges: %v", err)
		}
		want := []vendorImportEdge{
			{module: "example.com/gen", dependency: "example.com/gen/a", advisoryPath: "example.com/gen/plugin"},
			{module: "example.com/gen", dependency: "example.com/gen/b", advisoryPath: "example.com/gen/plugin"},
		}
		if !reflect.DeepEqual(edges, want) {
			t.Fatalf("edges = %+v, want both sibling packages of the advisory module: %+v", edges, want)
		}
		sites, err := reachingSites(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		if len(sites) != 1 || sites[0].name != "UseGen" {
			t.Fatalf("sites = %+v, want one UseGen root", sites)
		}
	})

	t.Run("methods need receiver evidence at the call site", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

type Server struct{}

type Admin struct{}

type Holder struct {
	S *Server
}

func (s *Server) Run() {
	vuln.Run("s")
}

func (s *Server) Start() {
	s.Run()
}

func (a *Admin) Run() {}

func (a *Admin) Go() {
	a.Run()
}

func Unknown(load func() *Server) {
	x := load()
	x.Run()
}

func UseAlias(s *Server) {
	x := s
	x.Run()
}

func UseLiteral() {
	s := &Server{}
	s.Run()
}

func UseField(h Holder) {
	h.S.Run()
}

func UseMethodExpr() {
	Server.Run(&Server{})
}

func UseLocalType() {
	type Server struct{}
	var s Server
	s.Run()
}

func UseTypeParam[Server any](s Server) {
	s.Run()
}
`)
		writeLeanTriageFile(t, repo, "other/other.go", `package other

type Fake struct{}

func (f *Fake) Run() {}

func Use(f *Fake) {
	f.Run()
}
`)
		writeLeanTriageFile(t, repo, "consumer/use.go", `package consumer

import "example.com/product"

func UseParam(s *product.Server) {
	s.Run()
}

func UseVar() {
	var s *product.Server
	s.Run()
}
`)
		adv := reachingVulnAdvisory()
		sites, err := reachingSites(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		byName := reachingSitesByName(t, sites)
		run, ok := byName["Run"]
		if !ok || run.path != "main.go" || run.receiver != "Server" || run.depth != 0 {
			t.Fatalf("Run = %+v, want the Server method root: %+v", run, sites)
		}
		for _, name := range []string{"Start", "UseAlias", "UseLiteral", "UseField", "UseMethodExpr", "UseParam", "UseVar"} {
			site, ok := byName[name]
			if !ok || site.depth != 1 || !site.proven {
				t.Fatalf("%s = %+v, want a proven frame whose receiver type resolves to Server: %+v", name, site, sites)
			}
		}
		unknown, ok := byName["Unknown"]
		if !ok || unknown.depth != 1 || unknown.proven {
			t.Fatalf("Unknown = %+v, want depth-1 context, not a bound edge", unknown)
		}
		for _, name := range []string{"UseLocalType", "UseTypeParam"} {
			if _, ok := byName[name]; ok {
				t.Fatalf("%s bound a receiver whose type name a local type or type parameter shadows: %+v", name, sites)
			}
		}
		if _, ok := byName["Use"]; ok {
			t.Fatalf("same-named method in another package bound by name: %+v", sites)
		}
		for _, site := range sites {
			if strings.HasPrefix(site.path, "other/") {
				t.Fatalf("method identified in another package by name: %+v", site)
			}
		}
	})

	t.Run("shadowed identifiers and stale receivers are unproven", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		src := `package product

import "example.com/vulnlib"

type Server struct{}

func (s *Server) Run() {
	vuln.Run("s")
}

func Serve() {
	vuln.Run("bare")
}

func ShadowBare() {
	Serve := func() {}
	Serve()
}

func ShadowParam(Serve func()) {
	Serve()
}

func ShadowInner() {
	{
		Serve := func() {}
		Serve()
	}
}

func StaleReceiver(s *Admin) {
	s.Run()
	{
		s := &Server{}
		_ = s
	}
}

func InnerReceiver(s *Admin) {
	s.Run()
	{
		s := &Server{}
		s.Run()
	}
}

type Admin struct{}
`
		writeLeanTriageFile(t, repo, "main.go", src)
		adv := reachingVulnAdvisory()
		sites, err := reachingSites(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		byName := reachingSitesByName(t, sites)

		for _, name := range []string{"ShadowBare", "ShadowParam", "ShadowInner"} {
			shadow, ok := byName[name]
			if !ok {
				t.Fatalf("the shadowed bare call in %s was not kept as context: %+v", name, sites)
			}
			if shadow.depth != 1 || shadow.proven {
				t.Fatalf("%s = %+v, want a context frame, not proof", name, shadow)
			}
		}

		if _, ok := byName["StaleReceiver"]; ok {
			t.Fatalf("a call made before an inner redeclaration was attributed to the later receiver type: %+v", sites)
		}
		inner, ok := byName["InnerReceiver"]
		if !ok || inner.depth != 1 || !inner.proven {
			t.Fatalf("InnerReceiver = %+v, want the inner *Server call proven: %+v", inner, sites)
		}
		adminCall := strings.Index(src, "s.Run()")
		innerCall := strings.LastIndex(src, "s.Run()")
		if adminCall < 0 || innerCall <= adminCall {
			t.Fatalf("fixture offsets admin=%d inner=%d", adminCall, innerCall)
		}
		if len(inner.callPos) != 1 || int(inner.callPos[0])-1 != innerCall {
			t.Fatalf("InnerReceiver positions = %v, want only the inner *Server call at offset %d", inner.callPos, innerCall)
		}
		if len(inner.callLines) != 1 {
			t.Fatalf("InnerReceiver calls = %v, want only the inner *Server call", inner.callLines)
		}
	})

	t.Run("context chains never become proven at the next frame", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

type Server struct{}

func (s *Server) Run() {
	vuln.Run("s")
}

func Fire(load func() *Server) {
	x := load()
	x.Run()
}

func Wrapper() {
	Fire(nil)
}

func Mixed(s *Server, load func() *Server) {
	s.Run()
	x := load()
	x.Run()
}
`)
		adv := reachingVulnAdvisory()
		sites, err := reachingSites(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		byName := reachingSitesByName(t, sites)

		fire, ok := byName["Fire"]
		if !ok || fire.depth != 1 || fire.proven {
			t.Fatalf("Fire = %+v, want a context frame", fire)
		}
		wrapper, ok := byName["Wrapper"]
		if !ok {
			t.Fatalf("Wrapper was not kept as a caller of the context frame: %+v", sites)
		}
		if wrapper.depth != 2 || wrapper.proven {
			t.Fatalf("Wrapper = %+v, want depth-2 context; a name-only chain must not become proven", wrapper)
		}

		mixed, ok := byName["Mixed"]
		if !ok || mixed.depth != 1 || !mixed.proven {
			t.Fatalf("Mixed = %+v, want the proven call edge to prove the frame", mixed)
		}
		if !reflect.DeepEqual(mixed.callLines, []int{21}) {
			t.Fatalf("Mixed calls = %v, want only the proven *Server call at 21, not the context call at 23", mixed.callLines)
		}
		if len(mixed.callPos) != 1 {
			t.Fatalf("Mixed positions = %v, want only the proven call position", mixed.callPos)
		}
	})

	t.Run("same-line calls keep distinct positions", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		src := `package product

import "example.com/vulnlib"

func Ready() bool { return true }

func SameLine() {
	if Ready() { vuln.Run("in") }; vuln.Run("out")
}
`
		writeLeanTriageFile(t, repo, "main.go", src)
		adv := reachingVulnAdvisory()
		sites, err := reachingSites(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		if len(sites) != 1 || sites[0].name != "SameLine" {
			t.Fatalf("sites = %+v, want one SameLine root", sites)
		}
		site := sites[0]
		if !reflect.DeepEqual(site.callLines, []int{8}) {
			t.Fatalf("SameLine lines = %v, want both calls on line 8", site.callLines)
		}
		if len(site.callPos) != 2 {
			t.Fatalf("SameLine positions = %v, want two call nodes on one line", site.callPos)
		}
		// Each file is parsed into its own FileSet, so the call position is
		// the source offset plus one. Both calls share line 8 but their exact
		// positions point at the two distinct call nodes, one inside the if.
		inside := strings.Index(src, `vuln.Run("in")`)
		outside := strings.Index(src, `vuln.Run("out")`)
		if inside < 0 || outside < 0 || inside >= outside {
			t.Fatalf("fixture offsets inside=%d outside=%d", inside, outside)
		}
		if got := int(site.callPos[0]) - 1; got != inside {
			t.Fatalf("first call offset = %d, want the call inside the if at %d", got, inside)
		}
		if got := int(site.callPos[1]) - 1; got != outside {
			t.Fatalf("second call offset = %d, want the call outside the if at %d", got, outside)
		}
	})

	t.Run("same-named functions scope bare calls to the package", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		writeLeanTriageFile(t, repo, "alpha/a.go", `package renamed

import "example.com/vulnlib"

func Serve() {
	vuln.Run("a")
}
`)
		writeLeanTriageFile(t, repo, "alpha/c.go", `package renamed

func Caller() {
	Serve()
}
`)
		writeLeanTriageFile(t, repo, "beta/b.go", `package beta

func Serve() {}
`)
		writeLeanTriageFile(t, repo, "beta/d.go", `package beta

func Caller() {
	Serve()
}
`)
		adv := reachingVulnAdvisory()
		sites, err := reachingSites(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		if len(sites) != 2 {
			t.Fatalf("sites = %+v, want alpha Serve and alpha Caller only; beta's same-named function must not bind", sites)
		}
		root := sites[0]
		if root.path != "alpha/a.go" || root.pkg != "renamed" || root.depth != 0 {
			t.Fatalf("root = %+v, want the alpha declaration with its declared package name", root)
		}
		frame := sites[1]
		if frame.path != "alpha/c.go" || frame.depth != 1 || !frame.proven {
			t.Fatalf("frame = %+v, want the same-directory Caller", frame)
		}
	})

	t.Run("frames of unselected roots are never read", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		for _, dir := range []string{"a", "b", "c", "d"} {
			root := "Root" + strings.ToUpper(dir)
			writeLeanTriageFile(t, repo, dir+"/root.go", "package "+dir+`

import "example.com/vulnlib"

func `+root+`() {
	vuln.Run("`+dir+`")
}
`)
			if dir == "d" {
				writeLeanTriageFile(t, repo, dir+"/caller.go", "package "+dir+`

func CallD() {
	RootD()
}
`)
			}
		}
		adv := reachingVulnAdvisory()
		sites, err := reachingSites(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		names := map[string]reachingSite{}
		for _, site := range sites {
			names[site.name] = site
		}
		if _, ok := names["CallD"]; !ok {
			t.Fatalf("the analysis should still find the fourth root's caller: %+v", sites)
		}
		specs := reachingReadSpecs(sites)
		if len(specs) != preMeasureMaxReachingFunctions {
			t.Fatalf("reads = %d, want only the three selected roots: %+v", len(specs), specs)
		}
		for i, want := range []string{"a/root.go", "b/root.go", "c/root.go"} {
			if got := specs[i].args["path"]; got != want {
				t.Fatalf("read %d path = %v, want %s", i, got, want)
			}
		}
	})

	t.Run("no targets", func(t *testing.T) {
		repo := reachingVendoredRepo(t)
		writeLeanTriageFile(t, repo, "main.go", `package product

import _ "example.com/vulnlib"

func Nothing() {}
`)
		adv := reachingVulnAdvisory()
		sites, err := reachingSites(context.Background(), Env{Repo: repo, Sources: &ModuleSources{}, Advisory: adv}, adv)
		if err != nil {
			t.Fatalf("reachingSites: %v", err)
		}
		if len(sites) != 0 {
			t.Fatalf("sites = %+v, want none without a reaching call", sites)
		}
		if specs := reachingReadSpecs(sites); specs != nil {
			t.Fatalf("read specs = %+v, want none without a reaching call", specs)
		}

		noGo := &Advisory{ID: "CVE-2024-9999", Summary: "no Go packages"}
		if sites, err := reachingSites(context.Background(), Env{Repo: t.TempDir()}, noGo); err != nil || len(sites) != 0 {
			t.Fatalf("sites = %+v, err = %v; want an empty analysis without a Go advisory", sites, err)
		}
	})
}

// A local new that shadows the builtin, with an argument that is a value
// rather than a type, must not prove a receiver edge.
func TestReachingShadowedNewIsNotReceiverProof(t *testing.T) {
	repo := reachingVendoredRepo(t)
	writeLeanTriageFile(t, repo, "main.go", `package product

import "example.com/vulnlib"

type Server struct{}
type Admin struct{}

func (s *Server) Run() { vuln.Run() }

func (a *Admin) Run() {}

func ShadowedNew() {
	Server := &Admin{}
	new := func(*Admin) *Admin { return &Admin{} }
	s := new(Server)
	s.Run()
}
`)
	env := Env{Repo: repo, Sources: &ModuleSources{}, Advisory: reachingVulnAdvisory()}
	sites, err := reachingSites(context.Background(), env, reachingVulnAdvisory())
	if err != nil {
		t.Fatalf("reachingSites: %v", err)
	}
	byName := map[string]reachingSite{}
	for _, site := range sites {
		byName[site.name] = site
	}
	shadowed, ok := byName["ShadowedNew"]
	if !ok {
		t.Fatalf("missing ShadowedNew frame: %+v", sites)
	}
	if shadowed.depth != 1 || shadowed.proven {
		t.Fatalf("ShadowedNew = depth %d proven %v, want a depth-1 context frame", shadowed.depth, shadowed.proven)
	}
	if len(shadowed.callPos) == 0 {
		t.Fatalf("ShadowedNew lost its context call: %+v", shadowed)
	}
}
