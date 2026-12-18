package goanalysis

import (
	"context"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/davniy/izyan/internal/domain"
)

var vulnSym = domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "Parse"}

func fixture(t *testing.T, name string) *Index {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	ix := &Index{Dir: abs}
	return ix
}

func TestModuleUsageAttributesNestedDependency(t *testing.T) {
	ix := fixture(t, "nestedprod")
	parent, err := ix.ModuleUsage(context.Background(), "example.com/nesteddep")
	if err != nil {
		t.Fatal(err)
	}
	if len(parent) != 1 || parent[0].ModuleOwner != "example.com/nesteddep/v2" {
		t.Fatalf("parent prefix scan must retain foreign-owner site as uncertain: %+v", parent)
	}
	child, err := ix.ModuleUsage(context.Background(), "example.com/nesteddep/v2")
	if err != nil {
		t.Fatal(err)
	}
	if len(child) != 1 || child[0].Callee != "example.com/nesteddep/v2.Child" {
		t.Fatalf("child usage=%+v, want Child call", child)
	}
}

func TestFindCallers(t *testing.T) {
	ix := fixture(t, "constprod")
	sites, err := ix.FindCallers(context.Background(), vulnSym)
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 1 {
		t.Fatalf("callers=%+v", sites)
	}
	if sites[0].Function != "main" {
		t.Fatalf("enclosing=%q", sites[0].Function)
	}
}

func TestFindSymbol(t *testing.T) {
	ix := fixture(t, "constprod")
	cs, err := ix.FindSymbol(context.Background(), vulnSym)
	if err != nil {
		t.Fatal(err)
	}
	if cs.Function != "Parse" || !filepath.IsAbs(cs.File) {
		t.Fatalf("got %+v", cs)
	}
}

func TestEnclosingFuncAt(t *testing.T) {
	ix := fixture(t, "constprod")
	cs, err := ix.FindSymbol(context.Background(), vulnSym)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ix.EnclosingFuncAt(context.Background(), vulnSym.Package, filepath.Base(cs.File), cs.Line)
	if err != nil {
		t.Fatalf("EnclosingFuncAt failed: %v", err)
	}
	if ref.Symbol != "Parse" {
		t.Fatalf("expected Parse, got %+v", ref)
	}
}

func TestTraceArgumentConstant(t *testing.T) {
	ix := fixture(t, "constprod")
	sites, _ := ix.FindCallers(context.Background(), vulnSym)
	flow, ev, err := ix.TraceArgument(context.Background(), sites[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	if flow.Origin != domain.OriginConstant {
		t.Fatalf("origin=%s want CONSTANT (%s)", flow.Origin, flow.Summary)
	}
	if len(ev) == 0 {
		t.Fatal("expected source evidence")
	}
}

func TestTraceArgumentExternal(t *testing.T) {
	ix := fixture(t, "extprod")
	sites, _ := ix.FindCallers(context.Background(), vulnSym)
	flow, _, err := ix.TraceArgument(context.Background(), sites[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	if flow.Origin != domain.OriginExternalUntrusted {
		t.Fatalf("origin=%s want EXTERNAL_UNTRUSTED (%s)", flow.Origin, flow.Summary)
	}
}

func TestTraceParamHop(t *testing.T) {
	ix := fixture(t, "validprod")
	sites, err := ix.FindCallers(context.Background(), vulnSym)
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites=%v err=%v", sites, err)
	}
	flow, _, err := ix.TraceArgument(context.Background(), sites[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	// arg of vuln.Parse in handle(s) is parameter s -> caller passes "abcdef"
	if flow.Origin != domain.OriginConstant {
		t.Fatalf("origin=%s want CONSTANT via caller hop (%s)", flow.Origin, flow.Summary)
	}
}

func TestFindValidations(t *testing.T) {
	ix := fixture(t, "validprod")
	sites, _ := ix.FindCallers(context.Background(), vulnSym)
	vals, _, err := ix.FindValidations(context.Background(), sites[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(vals) != 1 {
		t.Fatalf("validations=%+v", vals)
	}
	if vals[0].Property != "len(s) < 4" {
		t.Fatalf("property=%q", vals[0].Property)
	}
}

func TestScanDynamicFuncValue(t *testing.T) {
	ix := fixture(t, "funcvalprod")
	markers, err := ix.ScanDynamic(context.Background(), vulnSym)
	if err != nil {
		t.Fatal(err)
	}
	var fv bool
	for _, m := range markers {
		if m.Kind == "func_value" {
			fv = true
		}
	}
	if !fv {
		t.Fatalf("expected func_value marker, got %+v", markers)
	}
}

func TestFindEntrypoints(t *testing.T) {
	ix := fixture(t, "constprod")
	eps, err := ix.FindEntrypoints(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 || eps[0].Kind != "main" {
		t.Fatalf("entrypoints=%+v", eps)
	}
}

func TestFindListeners(t *testing.T) {
	ix := fixture(t, "srvprod")
	eps, err := ix.FindListeners(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 {
		t.Fatalf("listeners=%+v", eps)
	}
	if eps[0].Kind != "listener" || eps[0].Function != "serve" {
		t.Fatalf("got %+v", eps[0])
	}
}

func TestTraceFieldOrigin(t *testing.T) {
	ix := fixture(t, "fieldprod")
	sites, err := ix.FindCallers(context.Background(), vulnSym)
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites=%v err=%v", sites, err)
	}
	// the field-hop chain needs the deep-trace budget (default is 2).
	flow, _, err := ix.TraceArgumentBound(context.Background(), sites[0], 0, 6)
	if err != nil {
		t.Fatal(err)
	}
	// r.s <- setS param <- cfg.s <- mapstructure tag (no literal writes).
	if flow.Origin != domain.OriginConfiguration {
		t.Fatalf("origin=%s want CONFIGURATION via field write sites (%s)",
			flow.Origin, flow.Summary)
	}
	if !strings.Contains(flow.Summary, "mapstructure") {
		t.Fatalf("tag-based provenance missing from summary: %s", flow.Summary)
	}
}

func TestFieldWriteGuards(t *testing.T) {
	ix := fixture(t, "fieldprod")
	sites, err := ix.FindCallers(context.Background(), vulnSym)
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites=%v err=%v", sites, err)
	}
	vals, _, err := ix.FindValidations(context.Background(), sites[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	var sanitize, covers bool
	for _, v := range vals {
		if v.Guard && strings.Contains(v.Property, "sanitize-switch") {
			sanitize = true
		}
		if v.Covers != nil && v.Covers.Line == sites[0].Line {
			covers = true
		}
	}
	if !sanitize {
		t.Fatalf("no sanitize-switch guard recorded: %+v", vals)
	}
	if !covers {
		t.Fatalf("field write sites fully bounded but no Covers record: %+v", vals)
	}
}

// The rm6m setPrefetchSize shape: the switch compares `size` while every
// clause assigns a different sanitized var; the field write wraps the
// local in `int(fs.Bytes())`. Covers must still be emitted — the compared
// var is bounded on both sides and the default converts it.
func TestFieldWriteGuardsRangeGated(t *testing.T) {
	ix := fixture(t, "fieldprod")
	sites, err := ix.FindCallers(context.Background(),
		domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "Qos"})
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites=%v err=%v", sites, err)
	}
	vals, _, err := ix.FindValidations(context.Background(), sites[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	var gated, covers bool
	for _, v := range vals {
		if v.Guard && strings.Contains(v.Property, "range-gated") {
			gated = true
		}
		if v.Covers != nil && v.Covers.Line == sites[0].Line {
			covers = true
		}
	}
	if !gated {
		t.Fatalf("no range-gated sanitize-switch guard recorded: %+v", vals)
	}
	if !covers {
		t.Fatalf("range-gated write sites fully bounded but no Covers record: %+v", vals)
	}
	// The range-gated guard must carry its enforced numeric range:
	// size<0 → fs=0, size>1024 → fs=1024, default fs=size → [0,1024].
	var gotLo, gotHi bool
	for _, v := range vals {
		if v.BoundLow != nil && *v.BoundLow == 0 {
			gotLo = true
		}
		if v.BoundHigh != nil && *v.BoundHigh == 1024 {
			gotHi = true
		}
	}
	if !gotLo || !gotHi {
		t.Fatalf("expected bound range [0,1024] on guard records: %+v", vals)
	}
}

// A switch that bounds the compared var on one side only must not be a
// guard for a different var — the default assignment of an unbounded
// half-range is not bounded.
func TestSanitizeSwitchOneSidedNoGuard(t *testing.T) {
	ix := fixture(t, "onesidedprod")
	sites, err := ix.FindCallers(context.Background(),
		domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "Qos"})
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites=%v err=%v", sites, err)
	}
	vals, _, err := ix.FindValidations(context.Background(), sites[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vals {
		if v.Covers != nil && v.Covers.Line == sites[0].Line {
			t.Fatalf("one-sided switch wrongly covers the sink: %+v", vals)
		}
	}
}

// &r.limit hands out a writable alias — fieldWriteGuards must refuse to
// emit a Covers record even though the only syntactic write is clamped.
func TestFieldWriteGuardsAddressTaken(t *testing.T) {
	ix := fixture(t, "addrtakenprod")
	sites, err := ix.FindCallers(context.Background(),
		domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "Qos"})
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites=%v err=%v", sites, err)
	}
	vals, _, err := ix.FindValidations(context.Background(), sites[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	var noted bool
	for _, v := range vals {
		if v.Covers != nil && v.Covers.Line == sites[0].Line {
			t.Fatalf("address-taken field wrongly covers the sink: %+v", vals)
		}
		if strings.Contains(v.Property, "address taken") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("expected address-taken limitation record: %+v", vals)
	}
}

// reflectprod imports reflect for both a read-only TypeOf call and a
// reflect.Value.SetInt write — the import marker and the write marker are
// distinct kinds.
func TestScanDynamicReflectWrite(t *testing.T) {
	ix := fixture(t, "reflectprod")
	markers, err := ix.ScanDynamic(context.Background(), vulnSym)
	if err != nil {
		t.Fatal(err)
	}
	var bare, write, uwrite, uptr bool
	for _, m := range markers {
		switch m.Kind {
		case "reflect":
			bare = true
		case "reflect_write":
			write = true
			if !strings.Contains(m.Detail, "SetInt") {
				t.Fatalf("reflect_write detail=%q", m.Detail)
			}
		case "unsafe_write":
			uwrite = true
		case "unsafe_ptr":
			uptr = true
		}
	}
	if !bare {
		t.Fatal("expected bare reflect import marker")
	}
	if !write {
		t.Fatalf("expected reflect_write marker for Value.SetInt, got %+v", markers)
	}
	if !uwrite {
		t.Fatalf("expected unsafe_write marker for deref store, got %+v", markers)
	}
	if !uptr {
		t.Fatalf("expected unsafe_ptr marker for Pointer conversion, got %+v", markers)
	}
}

// hasExportedCoveredField gates whether a reflect_write marker weakens a
// guard-based FALSE: only an exported covered field is reachable to
// reflect.Value.Set*.
func TestHasExportedCoveredField(t *testing.T) {
	mkCase := func(props ...string) *domain.AnalysisCase {
		c := &domain.AnalysisCase{}
		for _, p := range props {
			c.EvidenceGraph.Validations = append(c.EvidenceGraph.Validations,
				domain.Validation{Property: p})
		}
		return c
	}
	claim := domain.Claim{ConditionID: "C1"}

	if !hasExportedCoveredField(
		mkCase("cond=C1 field-write Mode: sanitize-switch"), claim) {
		t.Fatal("exported covered field must report true")
	}
	if hasExportedCoveredField(
		mkCase("cond=C1 field-write mode: sanitize-switch"), claim) {
		t.Fatal("unexported covered field must report false")
	}
	if hasExportedCoveredField(
		mkCase("cond=C2 field-write Mode: sanitize-switch"), claim) {
		t.Fatal("field covered for a different condition must not count")
	}
	if hasExportedCoveredField(mkCase("cond=C1 count > max → count = max"), claim) {
		t.Fatal("no field-backed guard must report false")
	}
}

// Dep-internal provenance (backlog B3): an unexported subject has no
// product callers — its arguments are fed inside the dependency itself.
// The chain `c.r` <- bufio.NewReader(conn) <- net.Dial must resolve to
// EXTERNAL_UNTRUSTED: the peer boundary is the net.Conn value.
func TestTraceDepInternalPeerOrigin(t *testing.T) {
	ix := fixture(t, "wireprod")
	subj := domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "readRecord"}
	sites, err := ix.FindDepCallers(context.Background(), subj)
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 1 || sites[0].Function != "Next" {
		t.Fatalf("dep callers=%+v", sites)
	}
	flow, _, err := ix.TraceArgumentBound(context.Background(), sites[0], 0, 16)
	if err != nil {
		t.Fatal(err)
	}
	if flow.Origin != domain.OriginExternalUntrusted {
		t.Fatalf("origin=%s want EXTERNAL_UNTRUSTED (%s)", flow.Origin, flow.Summary)
	}
}

// Instantiation narrowing: an interface impl that is never created in
// non-test code cannot be a dispatch target — depCone must not contain
// it, and its methods must not inherit the interface's call sites.
func TestInstantiatedNarrowing(t *testing.T) {
	ix := fixture(t, "regprod")
	if err := ix.load(context.Background()); err != nil {
		t.Fatal(err)
	}
	cone := ix.depCone("example.com/dep")
	if cone == nil {
		t.Fatal("depCone nil — module load failed")
	}
	if !cone["example.com/dep/vuln.RealRunner.Run"] {
		t.Fatal("RealRunner.Run missing from cone — registered impl dropped")
	}
	if cone["example.com/dep/vuln.NeverRunner.Run"] {
		t.Fatal("NeverRunner.Run in cone — uninstantiated impl dispatched")
	}
	dead := domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "NeverRunner.Run"}
	if got := ix.ifaceCallerRefs(dead); len(got) != 0 {
		t.Fatalf("NeverRunner.Run inherited iface callers: %+v", got)
	}
	live := domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "RealRunner.Run"}
	if got := ix.ifaceCallerRefs(live); len(got) == 0 {
		t.Fatal("RealRunner.Run lost its iface callers — narrowing over-fired")
	}
}

// Dispatch-key narrowing: an impl registered under a key the product
// never passes cannot be a target of the `runners[name].Run` site —
// even though it is instantiated (the registry literal counts).
func TestDispatchKeyNarrowing(t *testing.T) {
	ix := fixture(t, "regprod")
	if err := ix.load(context.Background()); err != nil {
		t.Fatal(err)
	}
	cone := ix.depCone("example.com/dep")
	if cone == nil {
		t.Fatal("depCone nil — module load failed")
	}
	if !cone["example.com/dep/vuln.RealRunner.Run"] {
		t.Fatal("RealRunner.Run missing — key 'real' must dispatch to it")
	}
	if cone["example.com/dep/vuln.OtherRunner.Run"] {
		t.Fatal("OtherRunner.Run in cone — unreachable key 'other' dispatched")
	}
	off := domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "OtherRunner.Run"}
	depPkg := ix.pkgByPath(context.Background(), "example.com/dep/vuln")
	if depPkg == nil {
		t.Fatal("dep pkg not loaded")
	}
	if got := ix.callersOf(depPkg, off); len(got) != 0 {
		t.Fatalf("OtherRunner.Run inherited iface callers past key narrowing: %+v", got)
	}
}

// The dep-internal caller may live in a sibling package of the same
// module — a package-scoped scan would miss it and keep a false VERIFIED.
func TestDepCallerSiblingPackage(t *testing.T) {
	ix := fixture(t, "xmodprod")
	v := Verifier{Source: ix}
	c := &domain.AnalysisCase{}
	c.Vulnerability.Module = "example.com/dep5"

	subj := domain.SymbolRef{Package: "example.com/dep5/deep", Symbol: "Sink"}
	callers, _, unbounded, err := ix.DepInvocationState(context.Background(), subj)
	if err != nil {
		t.Fatal(err)
	}
	if callers == 0 {
		t.Fatal("dep caller in sibling package dep5/driver not found — scan stayed package-scoped")
	}
	if unbounded {
		t.Fatal("dep5/deep is imported only inside its own module — caller set is bounded")
	}
	nv := &domain.NegativeVerification{Status: domain.NegativeVerified}
	claim := domain.Claim{ConditionID: "C-REACH", Result: domain.ClaimFalse}
	out := v.verifyReachableFalse(context.Background(), c, claim, nv,
		[]domain.SymbolRef{subj}, map[string][]domain.CallSite{})
	got := out.NegativeVerification
	if got == nil || got.Status != domain.NegativeInsufficientScope {
		t.Fatalf("nv=%+v — sibling-package dep caller must demote the falsifier", got)
	}
}

// With a multi-module advisory whose entries are BOTH linked, the dep
// invocation gate must cover subjects of every selected module — a
// second module's live dep caller is not excused by Vulnerability.Module
// naming only the first.
func TestDepCallerMultiModuleUnion(t *testing.T) {
	ix := fixture(t, "xmodprod")
	v := Verifier{Source: ix}
	c := &domain.AnalysisCase{}
	c.Vulnerability.Module = "example.com/dep" // first module — not the
	// one owning the subject
	c.Affected = &domain.AffectedResult{
		SelectedModules: []string{"example.com/dep", "example.com/dep5"},
	}
	subj := domain.SymbolRef{Package: "example.com/dep5/deep", Symbol: "Sink"}
	nv := &domain.NegativeVerification{Status: domain.NegativeVerified}
	claim := domain.Claim{ConditionID: "C-REACH", Result: domain.ClaimFalse}
	out := v.verifyReachableFalse(context.Background(), c, claim, nv,
		[]domain.SymbolRef{subj}, map[string][]domain.CallSite{})
	got := out.NegativeVerification
	if got == nil || got.Status != domain.NegativeInsufficientScope {
		t.Fatalf("nv=%+v — second-module subject's dep caller must demote the falsifier", got)
	}
}

// Same dep scope, opposite origin: a subject only invoked with constants
// inside the dep resolves a non-external origin — traced evidence that
// contradicts the unexported+peer heuristic.
func TestTraceDepInternalConstantOrigin(t *testing.T) {
	ix := fixture(t, "wireprod")
	subj := domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "parseConstant"}
	sites, err := ix.FindDepCallers(context.Background(), subj)
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 1 || sites[0].Function != "Fixed" {
		t.Fatalf("dep callers=%+v", sites)
	}
	flow, _, err := ix.TraceArgumentBound(context.Background(), sites[0], 0, 16)
	if err != nil {
		t.Fatal(err)
	}
	if flow.Origin != domain.OriginConstant {
		t.Fatalf("origin=%s want CONSTANT (%s)", flow.Origin, flow.Summary)
	}
}

// Input-verification FALSE must trace dep-internal callers for subjects
// of EVERY selected module: subject one has only a safe product call,
// subject two lives in the second module and is invoked solely inside
// the dependency with external input — a single-module membership check
// would skip it and keep VERIFIED-FALSE.
func TestVerifyInputFalseSecondModule(t *testing.T) {
	ix := fixture(t, "duomod")
	v := Verifier{Source: ix}
	c := &domain.AnalysisCase{}
	c.Vulnerability.Module = "example.com/dep"
	c.Affected = &domain.AffectedResult{
		SelectedModules: []string{"example.com/dep", "example.com/dep5"},
	}
	subjects := []domain.SymbolRef{
		{Package: "example.com/dep/vuln", Symbol: "Parse"},
		{Package: "example.com/dep5/deep", Symbol: "Sink"},
	}
	nv := &domain.NegativeVerification{Status: domain.NegativeVerified}
	claim := domain.Claim{ConditionID: "C-INPUT", Result: domain.ClaimFalse}
	out := v.verifyInputFalse(context.Background(), c, claim, nv, subjects, 0)
	got := out.NegativeVerification
	if got == nil || got.Status != domain.NegativeContradicted {
		t.Fatalf("nv=%+v — external input through a second-module dep caller must contradict FALSE", got)
	}
}

func TestInputOriginVerificationUnknownValue(t *testing.T) {
	for _, origin := range []domain.DataOrigin{"", domain.OriginUnknown, "FUTURE_ORIGIN"} {
		if got := inputOriginVerification(origin, ""); got != domain.NegativeInsufficientScope {
			t.Errorf("origin %q: status = %s, want INSUFFICIENT_SCOPE", origin, got)
		}
	}
	for _, origin := range []domain.DataOrigin{domain.OriginConstant, domain.OriginGenerated} {
		if got := inputOriginVerification(origin, ""); got != domain.NegativeVerified {
			t.Errorf("origin %q: status = %s, want VERIFIED", origin, got)
		}
	}
	if got := inputOriginVerification(domain.OriginConfiguration, ""); got != domain.NegativeContradicted {
		t.Errorf("OriginConfiguration with empty falsifier: got %s, want CONTRADICTED", got)
	}
	if got := inputOriginVerification(domain.OriginConfiguration, domain.FalsifierTrustedInfrastructure); got != domain.NegativeVerified {
		t.Errorf("OriginConfiguration with FalsifierTrustedInfrastructure: got %s, want VERIFIED", got)
	}
}

func TestMethodInAnyInterface(t *testing.T) {
	ix := fixture(t, "constprod")
	if err := ix.load(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Standard library interface methods
	for _, m := range []string{"Read", "Write", "Close", "ServeHTTP", "String"} {
		if !ix.methodInAnyInterface(m) {
			t.Errorf("expected %s to be recognized as an interface method", m)
		}
	}

	// Concrete non-interface methods
	for _, m := range []string{"SendFileBytes", "SendFileUncompressed", "NonExistentMethod123"} {
		if ix.methodInAnyInterface(m) {
			t.Errorf("expected %s NOT to be recognized as an interface method", m)
		}
	}
}

func TestModuleEdges_LocalMethodValue(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

type Greeter interface {
	Greet() string
}

type greeterImpl struct{}

func (greeterImpl) Greet() string { return "hello" }

var _ Greeter = greeterImpl{}

func Run(g Greeter) string {
	fn := g.Greet
	return fn()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	edges, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	// 1. Run -> Greeter.Greet edge
	if !edges["example.com/testpkg.Run"]["example.com/testpkg.Greeter.Greet"] {
		t.Fatalf("expected edge Run -> Greeter.Greet, got: %v", edges["example.com/testpkg.Run"])
	}
	// 2. Greeter.Greet -> greeterImpl.Greet edge
	if !edges["example.com/testpkg.Greeter.Greet"]["example.com/testpkg.greeterImpl.Greet"] {
		t.Fatalf("expected edge Greeter.Greet -> greeterImpl.Greet, got: %v", edges["example.com/testpkg.Greeter.Greet"])
	}
	// 3. Run is NOT in opaque callers
	if opaque["example.com/testpkg.Run"] {
		t.Fatalf("Run should not be marked opaque")
	}
}

func TestModuleEdges_LocalFuncVariable(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

func Target(s string) string { return s }

func Caller() string {
	fn := Target
	return fn("test")
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	edges, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	if !edges["example.com/testpkg.Caller"]["example.com/testpkg.Target"] {
		t.Fatalf("expected edge Caller -> Target, got: %v", edges["example.com/testpkg.Caller"])
	}
	if opaque["example.com/testpkg.Caller"] {
		t.Fatalf("Caller should not be marked opaque")
	}
}

func TestModuleEdges_LocalMethodValue_Concrete(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

type Service struct{}

func (s *Service) DoWork() string { return "done" }

func Caller(s *Service) string {
	fn := s.DoWork
	return fn()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	edges, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	if !edges["example.com/testpkg.Caller"]["example.com/testpkg.Service.DoWork"] {
		t.Fatalf("expected edge Caller -> Service.DoWork, got: %v", edges["example.com/testpkg.Caller"])
	}
	if opaque["example.com/testpkg.Caller"] {
		t.Fatalf("Caller should not be marked opaque")
	}
}

func TestModuleEdges_UnresolvableFuncVar(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

func Caller(fn func() string) string {
	return fn()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	_, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	if !opaque["example.com/testpkg.Caller"] {
		t.Fatalf("Caller should be marked opaque when func var is unresolvable")
	}
}

func TestModuleEdges_ExternalInterfaceCall(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

import "io"

func Caller(c io.Closer) error {
	return c.Close()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	_, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	if opaque["example.com/testpkg.Caller"] {
		t.Fatalf("Caller should not be marked opaque when invoking external interface method")
	}
}

func TestModuleEdges_ConditionalBranchAssignment(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

func BranchA() string { return "a" }
func BranchB() string { return "b" }

func Caller(cond bool) string {
	var fn func() string
	if cond {
		fn = BranchA
	} else {
		fn = BranchB
	}
	return fn()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	edges, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	if !edges["example.com/testpkg.Caller"]["example.com/testpkg.BranchA"] {
		t.Fatalf("expected edge Caller -> BranchA, got: %v", edges["example.com/testpkg.Caller"])
	}
	if !edges["example.com/testpkg.Caller"]["example.com/testpkg.BranchB"] {
		t.Fatalf("expected edge Caller -> BranchB, got: %v", edges["example.com/testpkg.Caller"])
	}
	if opaque["example.com/testpkg.Caller"] {
		t.Fatalf("Caller should not be marked opaque")
	}
}

func TestModuleEdges_StructFieldFunc(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

type Target struct{}
func (Target) Action() {}

type Runner struct {
	runFn func()
}

func NewRunner(t *Target) *Runner {
	return &Runner{runFn: t.Action}
}

func (r *Runner) Execute() {
	r.runFn()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	edges, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	if !edges["example.com/testpkg.Runner.Execute"]["example.com/testpkg.Target.Action"] {
		t.Fatalf("expected edge Runner.Execute -> Target.Action, got: %v", edges["example.com/testpkg.Runner.Execute"])
	}
	if opaque["example.com/testpkg.Runner.Execute"] {
		t.Fatalf("Runner.Execute should not be marked opaque")
	}
}

func TestModuleEdges_StructFieldFunc_AssignStmt(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

type Target struct{}
func (Target) Action() {}

type Runner struct {
	runFn func()
}

func Setup(r *Runner, t *Target) {
	r.runFn = t.Action
}

func (r *Runner) Execute() {
	r.runFn()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	edges, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	if !edges["example.com/testpkg.Runner.Execute"]["example.com/testpkg.Target.Action"] {
		t.Fatalf("expected edge Runner.Execute -> Target.Action, got: %v", edges["example.com/testpkg.Runner.Execute"])
	}
	if opaque["example.com/testpkg.Runner.Execute"] {
		t.Fatalf("Runner.Execute should not be marked opaque")
	}
}

func TestModuleEdges_StructFieldFunc_Interface(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

type Greeter interface {
	Greet() string
}

type greeterImpl struct{}

func (greeterImpl) Greet() string { return "hello" }

var _ Greeter = greeterImpl{}

type Runner struct {
	greetFn func() string
}

func NewRunner(g Greeter) *Runner {
	return &Runner{greetFn: g.Greet}
}

func (r *Runner) Execute() string {
	return r.greetFn()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	edges, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	// 1. Runner.Execute -> Greeter.Greet
	if !edges["example.com/testpkg.Runner.Execute"]["example.com/testpkg.Greeter.Greet"] {
		t.Fatalf("expected edge Runner.Execute -> Greeter.Greet, got: %v", edges["example.com/testpkg.Runner.Execute"])
	}
	// 2. Greeter.Greet -> greeterImpl.Greet
	if !edges["example.com/testpkg.Greeter.Greet"]["example.com/testpkg.greeterImpl.Greet"] {
		t.Fatalf("expected edge Greeter.Greet -> greeterImpl.Greet, got: %v", edges["example.com/testpkg.Greeter.Greet"])
	}
	// 3. Runner.Execute is not opaque
	if opaque["example.com/testpkg.Runner.Execute"] {
		t.Fatalf("Runner.Execute should not be marked opaque")
	}
}

func TestModuleEdges_PackageLevelFuncVar(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

func Target() string { return "target" }

var fn = Target

func Caller() string {
	return fn()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	edges, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	if !edges["example.com/testpkg.Caller"]["example.com/testpkg.Target"] {
		t.Fatalf("expected edge Caller -> Target, got: %v", edges["example.com/testpkg.Caller"])
	}
	if opaque["example.com/testpkg.Caller"] {
		t.Fatalf("Caller should not be marked opaque")
	}
}

func TestModuleEdges_StructFieldFunc_Unresolvable(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/testpkg

go 1.22
`
	src := `package testpkg

type Runner struct {
	runFn func()
}

func (r *Runner) Execute() {
	r.runFn()
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testpkg.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: loadMode,
		Dir:  dir,
		Fset: fset,
	}
	pkgs, err := packages.Load(cfg, "example.com/testpkg")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load testpkg: pkgs=%d err=%v", len(pkgs), err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("package load had errors")
	}

	ix := &Index{Dir: dir, pkgs: pkgs, fset: fset}
	_, opaque := ix.moduleEdges(pkgs, "example.com/testpkg")

	if !opaque["example.com/testpkg.Runner.Execute"] {
		t.Fatalf("Runner.Execute should be marked opaque when struct field func is unresolvable")
	}
}

func TestConcreteReceiverUninstantiatedPruningAndSafetyControls(t *testing.T) {
	// Models the OpenTelemetry propagation.Baggage shape:
	// - dep/vuln defines Parse()
	// - dep/prop defines interface Propagator{Extract(string)}, TraceContext (used),
	//   and Baggage (concrete type with blank interface check `var _ Propagator = Baggage{}`
	//   whose Extract method calls helper -> vuln.Parse).
	// - dep/mid imports dep/prop and invokes Propagator.Extract dynamically via an interface.
	baseFiles := map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n\nrequire (\n\texample.com/dep v1.0.0\n\texample.com/mid v1.0.0\n)\n",
		"vendor/modules.txt": `# example.com/dep v1.0.0
## explicit; go 1.22
example.com/dep/vuln
example.com/dep/prop
# example.com/mid v1.0.0
## explicit; go 1.22
example.com/mid/httpwrap
`,
		"vendor/example.com/dep/vuln/vuln.go": `package vuln

func Parse(s string) string { return s }
`,
		"vendor/example.com/dep/prop/prop.go": `package prop

import "example.com/dep/vuln"

type Propagator interface {
	Extract(s string) string
}

type TraceContext struct{}
var _ Propagator = TraceContext{}
func (TraceContext) Extract(s string) string { return s }

type Baggage struct{}
var _ Propagator = Baggage{}
func (Baggage) Extract(s string) string { return extractHelper(s) }
func extractHelper(s string) string     { return vuln.Parse(s) }
`,
		"vendor/example.com/mid/httpwrap/wrap.go": `package httpwrap

import "example.com/dep/prop"

var global prop.Propagator = prop.TraceContext{}

func Set(p prop.Propagator) { global = p }
func Handle(s string) string { return global.Extract(s) }
`,
		"main.go": `package main

import (
	"example.com/dep/prop"
	"example.com/mid/httpwrap"
)

func main() {
	httpwrap.Set(prop.TraceContext{})
	_ = httpwrap.Handle("in")
}
`,
	}

	writeRepo := func(t *testing.T, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for rel, body := range files {
			full := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}

	parseSym := domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "Parse"}
	extractSym := domain.SymbolRef{Package: "example.com/dep/prop", Symbol: "Baggage.Extract"}

	// 1. Positive case: Baggage is never instantiated anywhere -> both Baggage.Extract and vuln.Parse have 0 live callers.
	t.Run("uninstantiated_pruned", func(t *testing.T) {
		dir := writeRepo(t, baseFiles)
		ix := &Index{Dir: dir}
		c1, sib1, unb1, err := ix.DepInvocationState(context.Background(), extractSym)
		if err != nil {
			t.Fatalf("DepInvocationState(Extract): %v", err)
		}
		if c1 != 0 || sib1 || unb1 {
			t.Fatalf("expected Extract uninstantiated -> (0,false,false), got (%d,%t,%t)", c1, sib1, unb1)
		}
		c2, sib2, unb2, err := ix.DepInvocationState(context.Background(), parseSym)
		if err != nil {
			t.Fatalf("DepInvocationState(Parse): %v", err)
		}
		if c2 != 0 || sib2 || unb2 {
			t.Fatalf("expected Parse pruned via uninstantiated Baggage -> (0,false,false), got (%d,%t,%t)", c2, sib2, unb2)
		}
	})

	// 2. Safety controls (false-safe = 0): every form of instantiation or dynamic
	// materialization MUST keep vuln.Parse live (callers > 0 or unbounded).
	controls := []struct {
		name  string
		file  string
		patch string
	}{
		{
			name: "composite_literal_in_product",
			file: "main.go",
			patch: `package main
import ("example.com/dep/prop"; "example.com/mid/httpwrap")
func main() { httpwrap.Set(prop.Baggage{}); _ = httpwrap.Handle("in") }
`,
		},
		{
			name: "zero_value_var_in_product",
			file: "main.go",
			patch: `package main
import ("example.com/dep/prop"; "example.com/mid/httpwrap")
func main() { var b prop.Baggage; httpwrap.Set(b); _ = httpwrap.Handle("in") }
`,
		},
		{
			name: "new_in_product",
			file: "main.go",
			patch: `package main
import ("example.com/dep/prop"; "example.com/mid/httpwrap")
func main() { httpwrap.Set(new(prop.Baggage)); _ = httpwrap.Handle("in") }
`,
		},
		{
			name: "embedded_in_struct_in_mid",
			file: "vendor/example.com/mid/httpwrap/wrap.go",
			patch: `package httpwrap
import "example.com/dep/prop"
type custom struct { prop.Baggage }
var global prop.Propagator = custom{}
func Set(p prop.Propagator) { global = p }
func Handle(s string) string { return global.Extract(s) }
`,
		},
		{
			name: "unsafe_in_importer_disables_pruning",
			file: "vendor/example.com/mid/httpwrap/wrap.go",
			patch: `package httpwrap
import ("unsafe"; "example.com/dep/prop")
var _ = unsafe.Sizeof(0)
var global prop.Propagator = prop.TraceContext{}
func Set(p prop.Propagator) { global = p }
func Handle(s string) string { return global.Extract(s) }
`,
		},
		{
			name: "reflect_new_in_importer_disables_pruning",
			file: "vendor/example.com/mid/httpwrap/wrap.go",
			patch: `package httpwrap
import ("reflect"; "example.com/dep/prop")
var global prop.Propagator = prop.TraceContext{}
func Set(p prop.Propagator) { _ = reflect.New(reflect.TypeOf(p)); global = p }
func Handle(s string) string { return global.Extract(s) }
`,
		},
	}

	for _, tc := range controls {
		t.Run(tc.name, func(t *testing.T) {
			files := make(map[string]string, len(baseFiles))
			for k, v := range baseFiles {
				files[k] = v
			}
			files[tc.file] = tc.patch
			dir := writeRepo(t, files)
			ix := &Index{Dir: dir}
			c, _, unb, err := ix.DepInvocationState(context.Background(), parseSym)
			if err != nil {
				t.Fatalf("DepInvocationState(Parse): %v", err)
			}
			if c == 0 && !unb {
				t.Fatalf("%s: FALSE-SAFE — vuln.Parse must stay live/unbounded, got callers=%d unbounded=%t", tc.name, c, unb)
			}
		})
	}
}

func TestIsCheckMemberPrecision(t *testing.T) {
	shouldMatch := []string{
		"VerifyAudience", "VerifyExpiresAt", "Validate", "ValidateToken",
		"CheckSignature", "Authenticate", "AuthorizeRequest",
		"IsValid", "IsAuthorized", "IsAuthenticated", "IsAllowed", "HasPermission", "HasRole",
	}
	for _, name := range shouldMatch {
		if !IsCheckMember(name) {
			t.Errorf("IsCheckMember(%q) = false, want true", name)
		}
	}
	shouldNotMatch := []string{
		"IsNormal", "IsNormalString", "IsEmpty", "IsZero", "HasPrefix", "HasSuffix",
		"Parse", "ServeFile", "SendFile", "Write", "String",
	}
	for _, name := range shouldNotMatch {
		if IsCheckMember(name) {
			t.Errorf("IsCheckMember(%q) = true, want false (non-security predicate)", name)
		}
	}
}

func TestIndexPatternsScopeExcludesUnrelatedPackages(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": `module example.com/app

go 1.22

require (
	example.com/dep v1.0.0
	example.com/other v1.0.0
)
`,
		"vendor/modules.txt": `# example.com/dep v1.0.0
## explicit; go 1.22
example.com/dep/vuln
# example.com/other v1.0.0
## explicit; go 1.22
example.com/other/helper
`,
		"vendor/example.com/dep/vuln/vuln.go": `package vuln

func Safe() string { return "ok" }
func Danger(s string) string { return s }
`,
		"vendor/example.com/other/helper/helper.go": `package helper

import "example.com/dep/vuln"

func Invoke(s string) string { return vuln.Danger(s) }
`,
		"internal/svc/svc.go": `package svc

import "example.com/dep/vuln"

func Run() string { return vuln.Safe() }
`,
		"cmd/server/main.go": `package main

import "example.com/app/internal/svc"

func main() { _ = svc.Run() }
`,
		"test_fuzz/fuzz.go": `package test_fuzz

import (
	"example.com/dep/vuln"
	"example.com/other/helper"
)

func Fuzz(s string) string { return vuln.Danger(s) + helper.Invoke(s) }
`,
	}
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	sym := domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "Danger"}

	// Unscoped index sees test_fuzz calling Danger and other/helper calling Danger.
	unscoped := &Index{Dir: dir}
	refsAll, err := unscoped.SearchSymbol(context.Background(), sym)
	if err != nil {
		t.Fatalf("unscoped SearchSymbol: %v", err)
	}
	if len(refsAll) == 0 {
		t.Fatalf("expected unscoped SearchSymbol to find test_fuzz reference")
	}

	// Scoped to ./cmd/server: must still load internal/svc, ignore test_fuzz,
	// and exclude example.com/other/helper from depImporters.
	scoped := &Index{
		Dir:      dir,
		Patterns: []string{"./cmd/server"},
	}
	safeSym := domain.SymbolRef{Package: "example.com/dep/vuln", Symbol: "Safe"}
	safeRefs, err := scoped.SearchSymbol(context.Background(), safeSym)
	if err != nil {
		t.Fatalf("scoped SearchSymbol Safe: %v", err)
	}
	if len(safeRefs) != 1 {
		t.Fatalf("expected scoped SearchSymbol to find internal/svc call to Safe, got %+v", safeRefs)
	}
	dangerRefs, err := scoped.SearchSymbol(context.Background(), sym)
	if err != nil {
		t.Fatalf("scoped SearchSymbol Danger: %v", err)
	}
	if len(dangerRefs) != 0 {
		t.Fatalf("expected scoped SearchSymbol to ignore test_fuzz, got %+v", dangerRefs)
	}
	depCallers, siblingLive, unbounded, err := scoped.DepInvocationState(context.Background(), sym)
	if err != nil {
		t.Fatalf("scoped DepInvocationState Danger: %v", err)
	}
	if depCallers != 0 || siblingLive || unbounded {
		t.Fatalf("expected scoped DepInvocationState=(0, false, false), got (%d, %t, %t)", depCallers, siblingLive, unbounded)
	}
}
