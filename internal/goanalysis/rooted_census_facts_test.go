package goanalysis

import (
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/davniy/izyan/internal/rootedproof"
)

func rootedCensusTestFile(t *testing.T, path, body string) RootedCensusFile {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	return RootedCensusFile{Path: path, Digest: hex.EncodeToString(sum[:]), Bytes: []byte(body)}
}

func TestRootedCensusFactsGuardCut(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

var enabled = false

func init() {
	if enabled {
		launcher.Start()
	}
}

func main() {}
`)
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant:        rootedproof.VariantLauncher,
		RootKind:       rootedproof.BuildRootReleaseMain,
		RootImportPath: "example.test/app",
		Entrypoint:     ".",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Proof) != 1 {
		t.Fatalf("proof steps = %+v", inventory.Proof)
	}
	cut := inventory.Proof[0].Cut
	if cut == nil || cut.Rule != rootedproof.FalseCutConstantValue || cut.Branch.Kind != rootedproof.EdgeBranchTrue {
		t.Fatalf("cut = %+v", cut)
	}
	if cut.Branch.From.Kind != rootedproof.UnitSite || cut.Branch.To.Kind != rootedproof.UnitSite {
		t.Fatalf("cut identities = %+v", cut.Branch)
	}
	// The signed root initializer must target the exact value the branch
	// consumes, and the predicate value must resolve to false through it.
	if len(inventory.Roots) != 3 {
		t.Fatalf("roots = %+v", inventory.Roots)
	}
	seenVar := false
	for _, root := range inventory.Roots {
		if root.Root.Kind != rootedproof.RootInitializer || root.Root.Symbol != "enabled" {
			continue
		}
		seenVar = true
		if len(root.Events) != 1 || root.Events[0].Root == nil || len(root.Events[0].Root.Initialization) != 1 {
			t.Fatalf("var root events = %+v", root.Events)
		}
		transfer := root.Events[0].Root.Initialization[0]
		if transfer.Target.Unit.Package != "example.test/app" || transfer.Target.Symbol != "pkg_enabled" {
			t.Fatalf("transfer target = %+v", transfer.Target)
		}
		if transfer.Source.Literal == nil || transfer.Source.Literal.Boolean == nil || *transfer.Source.Literal.Boolean {
			t.Fatalf("transfer source = %+v", transfer.Source)
		}
		if transfer.Target != cut.Value {
			t.Fatalf("cut value %+v does not match the signed initializer %+v", cut.Value, transfer.Target)
		}
	}
	if !seenVar {
		t.Fatal("no signed package-variable initializer")
	}
	unitByKey := map[string]rootedproof.UnitID{}
	for _, unit := range inventory.Units {
		unitByKey[rootedCensusUnitKey(unit.Unit)] = unit.Unit
	}
	if unitByKey[rootedCensusUnitKey(cut.Branch.From)].Kind != rootedproof.UnitSite {
		t.Fatalf("branch source is not a signed site: %+v", cut.Branch.From)
	}
	if _, ok := unitByKey[rootedCensusUnitKey(cut.Branch.To)]; !ok {
		t.Fatalf("launcher target is not a signed site: %+v", cut.Branch.To)
	}
}

func TestRootedCensusFactsOperationDirectCall(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/operation"

func main() {
	operation.Danger()
}
`)
	operation := rootedCensusTestFile(t, "operation/operation.go", `package operation

func Danger() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant:        rootedproof.VariantOperation,
		RootKind:       rootedproof.BuildRootReleaseMain,
		RootImportPath: "example.test/app",
		Entrypoint:     ".",
		OperationSelectors: []rootedproof.OperationSelector{
			{Package: "example.test/app/operation", Member: "Danger"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/operation", Owner: "example.test/app", Name: "operation", Files: []RootedCensusFile{operation}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, unit := range inventory.Units {
		for _, event := range unit.Events {
			if event.Call != nil && event.Call.Callee.Package == "example.test/app/operation" && event.Call.Callee.Member == "Danger" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("direct operation call was not signed: %+v", inventory.Units)
	}
	if len(inventory.Proof) != 0 {
		t.Fatalf("unguarded operation emitted a cut: %+v", inventory.Proof)
	}
}

func TestRootedCensusFactsExpressionCall(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

func Run() {
	_ = launcher.Start()
}
`)
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() int { return 0 }
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
		RootImportPath: "example.test/app",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, unit := range inventory.Units {
		for _, event := range unit.Events {
			if event.Call != nil && event.Call.Callee.Package == "example.test/app/launcher" && event.Call.Callee.Member == "Start" {
				return
			}
		}
	}
	t.Fatalf("ignored-result launcher call was not signed: %+v", inventory.Units)
}

func TestRootedCensusFactsParameterIsNotPackageVar(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

var enabled = false

func Run(enabled bool) {
	if enabled {
		launcher.Start()
	}
}
`)
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
		RootImportPath: "example.test/app",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Proof) != 0 {
		t.Fatalf("a parameter shadowing a package var must not emit a constant cut: %+v", inventory.Proof)
	}
	foundUnknown := false
	for _, unit := range inventory.Units {
		for _, event := range unit.Events {
			if event.Write != nil && event.Write.Value.Kind == rootedproof.ValueSourceUnknown {
				foundUnknown = true
			}
		}
	}
	if !foundUnknown {
		t.Fatal("parameter storage was not signed as unknown")
	}
}

func TestRootedCensusFactsNestedCalls(t *testing.T) {
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() int { return 0 }
`)
	cases := map[string]string{
		"argument": `consume(launcher.Start())`,
		"go":       `go consume(launcher.Start())`,
		"defer":    `defer consume(launcher.Start())`,
		"labeled": `goto label
label:
	launcher.Start()`,
		"send": `ch := make(chan int); ch <- launcher.Start()`,
	}
	for name, statement := range cases {
		t.Run(name, func(t *testing.T) {
			app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

func consume(_ int) {}

func Run() {
	`+statement+`
}
`)
			inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
				Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
				RootImportPath: "example.test/app",
				LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
					{Package: "example.test/app/launcher", Member: "Start"},
				},
				Packages: []RootedCensusPackage{
					{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
					{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if !rootedCensusHasCall(inventory, "example.test/app/launcher", "Start") {
				t.Fatalf("nested launcher call was not signed: %+v", inventory)
			}
		})
	}
}

func rootedCensusHasCall(inventory RootedCensusInventory, pkg, member string) bool {
	for _, root := range inventory.Roots {
		for _, event := range root.Events {
			if event.Call != nil && event.Call.Callee.Package == pkg && event.Call.Callee.Member == member {
				return true
			}
		}
	}
	for _, unit := range inventory.Units {
		for _, event := range unit.Events {
			if event.Call != nil && event.Call.Callee.Package == pkg && event.Call.Callee.Member == member {
				return true
			}
		}
	}
	return false
}

func TestRootedCensusFactsImportedPackageGuard(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import (
	"example.test/app/config"
	"example.test/app/launcher"
)

func Run() {
	if config.Enabled {
		launcher.Start()
	}
}
`)
	config := rootedCensusTestFile(t, "config/config.go", `package config

var Enabled = true

func Noop() {}
`)
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
		RootImportPath: "example.test/app",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/config", Owner: "example.test/app", Name: "config", Files: []RootedCensusFile{config}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var initializer *rootedproof.ValueTransfer
	for _, root := range inventory.Roots {
		if root.Root.Symbol != "Enabled" {
			continue
		}
		for _, event := range root.Events {
			if event.Root != nil && len(event.Root.Initialization) == 1 {
				initializer = &event.Root.Initialization[0]
			}
		}
	}
	if initializer == nil {
		t.Fatal("imported package variable has no signed initializer")
	}
	var predicate *rootedproof.ValueOperand
	for _, unit := range inventory.Units {
		for _, event := range unit.Events {
			if event.Successor != nil && event.Successor.Predicate != nil {
				predicate = event.Successor.Predicate
			}
		}
	}
	if predicate == nil {
		t.Fatal("imported package-variable guard has no typed predicate")
	}
	if predicate.Value != initializer.Target {
		t.Fatalf("guard %+v does not match its initializer target %+v", predicate.Value, initializer.Target)
	}
}

func TestRootedCensusFactsPackageInitializerEffects(t *testing.T) {
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() int { return 0 }
`)
	t.Run("non-literal guard is unknown", func(t *testing.T) {
		app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

func configure() bool { return true }

var enabled = configure()

func Run() {
	if enabled {
		launcher.Start()
	}
}
`)
		inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
			Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
			RootImportPath: "example.test/app",
			LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
				{Package: "example.test/app/launcher", Member: "Start"},
			},
			Packages: []RootedCensusPackage{
				{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
				{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, root := range inventory.Roots {
			if root.Root.Symbol != "enabled" {
				continue
			}
			for _, event := range root.Events {
				if event.Root == nil {
					continue
				}
				for _, transfer := range event.Root.Initialization {
					if transfer.Source.Kind == rootedproof.ValueSourceUnknown {
						found = true
					}
				}
			}
		}
		if !found {
			t.Fatal("non-literal package variable was not signed as unknown")
		}
	})

	t.Run("initializer launcher call is signed", func(t *testing.T) {
		app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

var _ = launcher.Start()

func Run() {}
`)
		inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
			Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
			RootImportPath: "example.test/app",
			LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
				{Package: "example.test/app/launcher", Member: "Start"},
			},
			Packages: []RootedCensusPackage{
				{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
				{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !rootedCensusHasCall(inventory, "example.test/app/launcher", "Start") {
			t.Fatalf("initializer launcher call was not signed: %+v", inventory)
		}
	})
}

func TestRootedCensusFactsIfInit(t *testing.T) {
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	cases := map[string]string{
		"literal": `if enabled := true; enabled {
		launcher.Start()
	}`,
		"multi": `func() {}()
	if _, enabled := configure(); enabled {
		launcher.Start()
	}`,
	}
	for name, statement := range cases {
		t.Run(name, func(t *testing.T) {
			app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

func configure() (int, bool) { return 0, true }

func Run() {
	`+statement+`
}
`)
			inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
				Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
				RootImportPath: "example.test/app",
				LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
					{Package: "example.test/app/launcher", Member: "Start"},
				},
				Packages: []RootedCensusPackage{
					{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
					{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			var predicate *rootedproof.ValueOperand
			var write *rootedproof.WriteEvent
			for _, unit := range inventory.Units {
				for _, event := range unit.Events {
					if event.Successor != nil && event.Successor.Predicate != nil {
						predicate = event.Successor.Predicate
					}
					if event.Write != nil {
						write = event.Write
					}
				}
			}
			if predicate == nil || write == nil || predicate.Value != write.Target {
				t.Fatalf("if-init guard/write = %+v / %+v", predicate, write)
			}
			if name == "literal" && (write.Value.Kind != rootedproof.ValueSourceLiteral || write.Value.Literal == nil || write.Value.Literal.Boolean == nil || !*write.Value.Literal.Boolean) {
				t.Fatalf("literal if-init write = %+v", write.Value)
			}
			if name == "multi" && write.Value.Kind != rootedproof.ValueSourceUnknown {
				t.Fatalf("multi-value if-init write = %+v", write.Value)
			}
		})
	}
}

func TestRootedCensusFactsSummarizedMarker(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/framework"

func Run() { framework.Run() }
`)
	framework := rootedCensusTestFile(t, "framework/framework.go", `package framework

func Run() {}
`)
	frameworkFile, frameworkSpan := rootedCensusFuncSpanForTest(t, framework, "Run")
	descriptor := rootedproof.CensusSummaryDescriptor{
		Digest:             testDigestForCensusFacts("summary"),
		BuildRequestDigest: testDigestForCensusFacts("build"),
		Code:               rootedproof.SelectedCodeRef{File: frameworkFile, Span: frameworkSpan, Symbol: "Run"},
		Effects: rootedproof.SummaryEffects{
			Callbacks: []rootedproof.UnitID{}, Returns: []rootedproof.ValueRef{},
			Writes: []rootedproof.WriteRef{}, Escapes: []rootedproof.ValueRef{},
			SubjectEntries: []rootedproof.UnitID{},
		},
	}
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
		RootImportPath: "example.test/app",
		Summaries:      []rootedproof.CensusSummaryDescriptor{descriptor},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/framework", Owner: "example.test/app", Name: "framework", Files: []RootedCensusFile{framework}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, unit := range inventory.Units {
		if !unit.Summarized {
			continue
		}
		found = true
		if len(unit.Events) != 1 || unit.Events[0].Kind != rootedproof.EventUnsupportedTransfer {
			t.Fatalf("summarized unit marker = %+v", unit.Events)
		}
	}
	if !found {
		t.Fatal("summarized unit was not flagged")
	}
	if len(inventory.Proof) != 1 || inventory.Proof[0].Kind != rootedproof.ProofSummary {
		t.Fatalf("summary proof = %+v", inventory.Proof)
	}
}

func rootedCensusFuncSpanForTest(t *testing.T, file RootedCensusFile, name string) (rootedproof.SelectedFileBinding, rootedproof.ByteSpan) {
	t.Helper()
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file.Path, file.Bytes, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		return rootedproof.SelectedFileBinding{Path: file.Path, Digest: file.Digest},
			rootedproof.ByteSpan{Start: fset.PositionFor(fn.Pos(), false).Offset, End: fset.PositionFor(fn.End(), false).Offset}
	}
	t.Fatalf("function %s not found", name)
	return rootedproof.SelectedFileBinding{}, rootedproof.ByteSpan{}
}

func testDigestForCensusFacts(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func TestRootedCensusFactsTupleInitializer(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

func configure() (int, bool) { return 0, true }

var count, enabled = configure()

func Run() {
	if enabled {
		launcher.Start()
	}
}
`)
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
		RootImportPath: "example.test/app",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string]rootedproof.ValueSource{}
	for _, root := range inventory.Roots {
		for _, event := range root.Events {
			if event.Root == nil {
				continue
			}
			for _, transfer := range event.Root.Initialization {
				targets[transfer.Target.Symbol] = transfer.Source
			}
		}
	}
	for _, name := range []string{"pkg_count", "pkg_enabled"} {
		source, ok := targets[name]
		if !ok || source.Kind != rootedproof.ValueSourceUnknown {
			t.Fatalf("tuple target %s source = %+v (all=%+v)", name, source, targets)
		}
	}
}

func TestRootedCensusFactsIfBodyWriteOrder(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

var enabled = true

func Run() {
	if enabled {
		enabled = false
		launcher.Start()
	}
}
`)
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
		RootImportPath: "example.test/app",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var predicate *rootedproof.ValueOperand
	branchKey := ""
	for _, unit := range inventory.Units {
		for _, event := range unit.Events {
			if event.Successor != nil && event.Successor.Predicate != nil {
				predicate = event.Successor.Predicate
				branchKey = rootedCensusUnitKey(unit.Unit)
			}
		}
	}
	if predicate == nil || branchKey == "" {
		t.Fatalf("branch decision not found: %+v", inventory.Units)
	}
	for _, unit := range inventory.Units {
		if rootedCensusUnitKey(unit.Unit) != branchKey {
			continue
		}
		for _, event := range unit.Events {
			if event.Write != nil && event.Write.Target == predicate.Value {
				t.Fatalf("body write shares the branch decision bucket: %+v", unit.Events)
			}
		}
	}
}

func TestRootedCensusFactsRootInitializerEventIndices(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

func f() bool { return true }
func g() bool { return true }

var a = f()
var b = g()

func main() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootReleaseMain,
		RootImportPath: "example.test/app", Entrypoint: ".",
		Packages: []RootedCensusPackage{{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range inventory.Roots {
		for index, event := range root.Events {
			if event.Index != index {
				t.Fatalf("root %s event %d has index %d", root.Root.Symbol, index, event.Index)
			}
		}
	}
}

func TestRootedCensusFactsSameOffsetInitializersStayDistinct(t *testing.T) {
	first := rootedCensusTestFile(t, "a.go", "package main\n\nfunc init() {}\n")
	second := rootedCensusTestFile(t, "b.go", "package main\n\nfunc init() {}\n")
	third := rootedCensusTestFile(t, "c.go", "package main\n\nfunc main() {}\n")
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootReleaseMain,
		RootImportPath: "example.test/app", Entrypoint: ".",
		Packages: []RootedCensusPackage{{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{first, second, third}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	inits := 0
	for _, unit := range inventory.Units {
		if unit.Unit.Declaration.Symbol == "init" {
			inits++
		}
	}
	if inits != 2 {
		t.Fatalf("retained %d init units, want 2", inits)
	}
}

func TestRootedCensusFactsTypeOnlyTargetSummary(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "net/http"

func main() { http.ListenAndServe(":0", nil) }
`)
	httpPkg := rootedCensusTestFile(t, "http.go", `package http

func ListenAndServe(addr string, handler any) error { return nil }
`)
	file, span := rootedCensusFuncSpanForTest(t, httpPkg, "ListenAndServe")
	descriptor := rootedproof.CensusSummaryDescriptor{
		Digest: testDigestForCensusFacts("type-only-summary"), BuildRequestDigest: testDigestForCensusFacts("build"),
		Code: rootedproof.SelectedCodeRef{File: file, Span: span, Symbol: "ListenAndServe"},
		Effects: rootedproof.SummaryEffects{
			Callbacks: []rootedproof.UnitID{}, Returns: []rootedproof.ValueRef{},
			Writes: []rootedproof.WriteRef{}, Escapes: []rootedproof.ValueRef{},
			SubjectEntries: []rootedproof.UnitID{},
		},
	}
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootReleaseMain,
		RootImportPath: "example.test/app", Entrypoint: ".",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{{Package: "net/http", Member: "ListenAndServe"}},
		Summaries:         []rootedproof.CensusSummaryDescriptor{descriptor},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "net/http", Owner: "std", Name: "http", TypeOnly: true, Files: []RootedCensusFile{httpPkg}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	foundUnit, foundProof := false, false
	for _, unit := range inventory.Units {
		if unit.Unit.Package == "net/http" && unit.Unit.Declaration.Symbol == "ListenAndServe" {
			foundUnit = unit.Summarized
		}
	}
	for _, step := range inventory.Proof {
		if step.Kind == rootedproof.ProofSummary {
			foundProof = true
		}
	}
	if !foundUnit || !foundProof {
		t.Fatalf("type-only summary unit=%v proof=%v", foundUnit, foundProof)
	}
}

// TestRootedCensusFactsUnmodeledGuardsArePossible covers the P0-2/P0-3
// producer obligation: a launcher reached only through an unmodeled guard is
// signed as a possible invocation (and a guard marker), never as an
// unconditional direct call. A direct static launcher remains definite.
func TestRootedCensusFactsUnmodeledGuardsArePossible(t *testing.T) {
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	cases := []struct {
		name    string
		source  string
		guarded bool
	}{
		{
			name: "selector field",
			source: `package main

import "example.test/app/launcher"

type C struct{ Enabled bool }

func Run() {
	c := C{Enabled: true}
	if c.Enabled {
		launcher.Start()
	}
}
`,
			guarded: true,
		},
		{
			name: "selector field comparison",
			source: `package main

import "example.test/app/launcher"

type C struct{ Enabled bool }

func Run() {
	c := C{Enabled: true}
	if c.Enabled == false {
		launcher.Start()
	}
}
`,
			guarded: true,
		},
		{
			name: "call predicate",
			source: `package main

import "example.test/app/launcher"

func configure() bool { return true }

func Run() {
	if configure() {
		launcher.Start()
	}
}
`,
			guarded: true,
		},
		{
			name: "comparison predicate",
			source: `package main

import "example.test/app/launcher"

func Run() {
	if 1 == 2 {
		launcher.Start()
	}
}
`,
			guarded: true,
		},
		{
			name: "switch case",
			source: `package main

import "example.test/app/launcher"

func Run() {
	switch 1 {
	case 2:
		launcher.Start()
	}
}
`,
			guarded: true,
		},
		{
			name: "type switch case",
			source: `package main

import "example.test/app/launcher"

func Run(value any) {
	switch value.(type) {
	case int:
		launcher.Start()
	}
}
`,
			guarded: true,
		},
		{
			name: "for body",
			source: `package main

import "example.test/app/launcher"

func Run() {
	for i := 0; i < 1; i++ {
		launcher.Start()
	}
}
`,
			guarded: true,
		},
		{
			name: "range body",
			source: `package main

import "example.test/app/launcher"

func Run() {
	for range []int{1} {
		launcher.Start()
	}
}
`,
			guarded: true,
		},
		{
			name: "select case",
			source: `package main

import "example.test/app/launcher"

func Run(ch chan int) {
	select {
	case <-ch:
		launcher.Start()
	default:
	}
}
`,
			guarded: true,
		},
		{
			name: "direct static",
			source: `package main

import "example.test/app/launcher"

func Run() {
	launcher.Start()
}
`,
			guarded: false,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			app := rootedCensusTestFile(t, "main.go", test.source)
			inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
				Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
				RootImportPath: "example.test/app",
				LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
					{Package: "example.test/app/launcher", Member: "Start"},
				},
				Packages: []RootedCensusPackage{
					{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
					{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			var kind rootedproof.CallKind
			found := false
			for _, unit := range inventory.Units {
				for _, event := range unit.Events {
					if event.Call != nil && event.Call.Callee.Package == "example.test/app/launcher" &&
						event.Call.Callee.Member == "Start" {
						kind = event.Call.Kind
						found = true
					}
				}
			}
			if !found {
				t.Fatalf("launcher call was not signed: %+v", inventory.Units)
			}
			guarded := false
			for _, unit := range inventory.Units {
				for _, event := range unit.Events {
					if event.Unsupported != nil && event.Unsupported.Reason == rootedproof.UnsupportedUnknownGuard {
						guarded = true
					}
				}
			}
			if test.guarded {
				if kind != rootedproof.CallKindUnknown {
					t.Fatalf("guarded launcher call kind = %q, want unknown", kind)
				}
				if !guarded {
					t.Fatal("unmodeled guard did not sign an unsupported guard marker")
				}
				return
			}
			if kind != rootedproof.CallKindStatic {
				t.Fatalf("direct launcher call kind = %q, want static", kind)
			}
			if guarded {
				t.Fatal("direct static launcher was signed as an unmodeled guard")
			}
		})
	}
}

// TestRootedCensusFactsGuardedHelperCall covers the P0-2 producer boundary:
// a field guard makes the call to the helper possible, while the static
// launcher inside the helper remains an ordinary static call. The checker must
// combine the possible incoming call with that site and stay OPEN.
func TestRootedCensusFactsGuardedHelperCall(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

type config struct{ Enabled bool }

func directStaticLauncher() {
	launcher.Start()
}

func Run() {
	c := config{Enabled: true}
	if c.Enabled {
		directStaticLauncher()
	}
}
`)
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
		RootImportPath: "example.test/app",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var helperKind, launcherKind rootedproof.CallKind
	var hasHelper, hasLauncher, hasGuard, fieldPredicate bool
	visit := func(events []rootedproof.EventRow) {
		for _, event := range events {
			if event.Call != nil {
				switch {
				case event.Call.Callee.Package == "example.test/app" && event.Call.Callee.Member == "directStaticLauncher":
					helperKind, hasHelper = event.Call.Kind, true
				case event.Call.Callee.Package == "example.test/app/launcher" && event.Call.Callee.Member == "Start":
					launcherKind, hasLauncher = event.Call.Kind, true
				}
			}
			if event.Unsupported != nil && event.Unsupported.Reason == rootedproof.UnsupportedUnknownGuard {
				hasGuard = true
			}
			if event.Successor != nil && event.Successor.Predicate != nil &&
				event.Successor.Predicate.Value.Field != "" {
				fieldPredicate = true
			}
		}
	}
	for _, root := range inventory.Roots {
		visit(root.Events)
	}
	for _, unit := range inventory.Units {
		visit(unit.Events)
	}
	if !hasHelper || helperKind != rootedproof.CallKindUnknown {
		t.Fatalf("guarded helper call = %q (found=%v), want unknown", helperKind, hasHelper)
	}
	if !hasLauncher || launcherKind != rootedproof.CallKindStatic {
		t.Fatalf("helper launcher call = %q (found=%v), want static", launcherKind, hasLauncher)
	}
	if !hasGuard {
		t.Fatal("field guard did not sign an unsupported guard marker")
	}
	if fieldPredicate {
		t.Fatal("field read was signed as an exact predicate")
	}
}

// TestRootedCensusFactsGoFuncLiteralIsNotInvoked covers the P0-1/P0-2 closure
// boundary: a launcher inside a goroutine function literal has no site and the
// enclosing function keeps an unresolved-callback obligation.
func TestRootedCensusFactsGoFuncLiteralIsNotInvoked(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

func Run() {
	go func() {
		launcher.Start()
	}()
}
`)
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
		RootImportPath: "example.test/app",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rootedCensusHasCall(inventory, "example.test/app/launcher", "Start") {
		t.Fatalf("function-literal body was signed as a launcher call: %+v", inventory.Units)
	}
	unresolved := false
	for _, unit := range inventory.Units {
		for _, event := range unit.Events {
			if event.Unsupported != nil && event.Unsupported.Reason == rootedproof.UnsupportedUnresolvedCallback {
				unresolved = true
			}
		}
	}
	if !unresolved {
		t.Fatal("goroutine function literal did not sign an unresolved-callback obligation")
	}
}

// TestRootedCensusFactsTermination covers unconditional and conditional
// statement termination: a return or panic stops lowering the remainder of a
// block, while a conditional return or goto keeps later calls possible rather
// than definite.
func TestRootedCensusFactsTermination(t *testing.T) {
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	cases := []struct {
		name           string
		body           string
		wantCall       bool
		wantKind       rootedproof.CallKind
		wantOpenMarker bool
	}{
		{
			name: "return stops lowering",
			body: `return
	launcher.Start()`,
		},
		{
			name: "panic stops lowering",
			body: `panic("stop")
	launcher.Start()`,
			wantOpenMarker: true,
		},
		{
			name: "both if arms return",
			body: `if cond {
		return
	} else {
		return
	}
	launcher.Start()`,
		},
		{
			name: "conditional return guards continuation",
			body: `if cond {
		return
	}
	launcher.Start()`,
			wantCall:       true,
			wantKind:       rootedproof.CallKindUnknown,
			wantOpenMarker: true,
		},
		{
			name: "conditional panic guards continuation",
			body: `if cond {
		panic("stop")
	}
	launcher.Start()`,
			wantCall:       true,
			wantKind:       rootedproof.CallKindUnknown,
			wantOpenMarker: true,
		},
		{
			name: "goto guards continuation",
			body: `goto end
	launcher.Start()
end:`,
			wantCall:       true,
			wantKind:       rootedproof.CallKindUnknown,
			wantOpenMarker: true,
		},
		{
			name: "switch return guards continuation",
			body: `switch value {
	case 1:
		return
	}
	launcher.Start()`,
			wantCall:       true,
			wantKind:       rootedproof.CallKindUnknown,
			wantOpenMarker: true,
		},
		{
			name: "switch panic guards continuation",
			body: `switch value {
	case 1:
		panic("stop")
	}
	launcher.Start()`,
			wantCall:       true,
			wantKind:       rootedproof.CallKindUnknown,
			wantOpenMarker: true,
		},
		{
			name: "loop return guards continuation",
			body: `for {
		return
	}
	launcher.Start()`,
			wantCall:       true,
			wantKind:       rootedproof.CallKindUnknown,
			wantOpenMarker: true,
		},
		{
			name:     "direct static control",
			body:     `launcher.Start()`,
			wantCall: true,
			wantKind: rootedproof.CallKindStatic,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

func Run(cond bool, value int) {
	`+test.body+`
}
`)
			inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
				Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
				RootImportPath: "example.test/app",
				LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
					{Package: "example.test/app/launcher", Member: "Start"},
				},
				Packages: []RootedCensusPackage{
					{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
					{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			var kind rootedproof.CallKind
			opened := false
			for _, unit := range inventory.Units {
				for _, event := range unit.Events {
					if event.Call != nil && event.Call.Callee.Package == "example.test/app/launcher" &&
						event.Call.Callee.Member == "Start" {
						calls++
						kind = event.Call.Kind
					}
					if event.Unsupported != nil {
						opened = true
					}
				}
			}
			if test.wantCall {
				if calls != 1 {
					t.Fatalf("launcher call count = %d, want 1: %+v", calls, inventory.Units)
				}
				if kind != test.wantKind {
					t.Fatalf("launcher call kind = %q, want %q", kind, test.wantKind)
				}
			} else if calls != 0 {
				t.Fatalf("terminated launcher was still signed (%d calls): %+v", calls, inventory.Units)
			}
			if opened != test.wantOpenMarker {
				t.Fatalf("open marker = %v, want %v", opened, test.wantOpenMarker)
			}
		})
	}
}

// TestRootedCensusFactsShortCircuitAndSchedules covers the follow-up
// definite-site gaps: a call in the right operand of &&/|| is conditional, a
// deferred call is possible until the function returns, while a direct call
// and a goroutine start remain static/definite.
func TestRootedCensusFactsShortCircuitAndSchedules(t *testing.T) {
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() bool { return true }
`)
	cases := []struct {
		name       string
		statement  string
		wantKind   rootedproof.CallKind
		wantGuard  bool
		wantSched  rootedproof.ScheduleMode
		wantDirect bool
	}{
		{
			name:       "and right operand",
			statement:  `if ok && launcher.Start() {}`,
			wantKind:   rootedproof.CallKindUnknown,
			wantGuard:  true,
			wantDirect: true,
		},
		{
			name:       "or right operand",
			statement:  `if ok || launcher.Start() {}`,
			wantKind:   rootedproof.CallKindUnknown,
			wantGuard:  true,
			wantDirect: true,
		},
		{
			// The launcher is reached only through other()'s possible return
			// edge, so it is not a direct evaluation successor of the anchor.
			name:       "nested short circuit",
			statement:  `if ok && (other() || launcher.Start()) {}`,
			wantKind:   rootedproof.CallKindUnknown,
			wantGuard:  true,
			wantDirect: false,
		},
		{
			name:       "parenthesized right operand",
			statement:  `if ok && (launcher.Start()) {}`,
			wantKind:   rootedproof.CallKindUnknown,
			wantGuard:  true,
			wantDirect: true,
		},
		{
			name:       "left operand",
			statement:  `if launcher.Start() && ok {}`,
			wantKind:   rootedproof.CallKindStatic,
			wantGuard:  true,
			wantDirect: true,
		},
		{
			name:       "direct call",
			statement:  `_ = launcher.Start()`,
			wantKind:   rootedproof.CallKindStatic,
			wantDirect: true,
		},
		{
			name:      "deferred call",
			statement: `defer launcher.Start()`,
			wantKind:  rootedproof.CallKindUnknown,
			wantSched: rootedproof.ScheduleDefer,
		},
		{
			name:       "goroutine call",
			statement:  `go launcher.Start()`,
			wantKind:   rootedproof.CallKindStatic,
			wantSched:  rootedproof.ScheduleGo,
			wantDirect: true,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

func other() bool { return true }

func Run(ok bool) {
	`+test.statement+`
}
`)
			inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
				Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
				RootImportPath: "example.test/app",
				LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
					{Package: "example.test/app/launcher", Member: "Start"},
				},
				Packages: []RootedCensusPackage{
					{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
					{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			var callKind rootedproof.CallKind
			var siteUnit rootedproof.UnitID
			found := false
			for _, unit := range inventory.Units {
				for _, event := range unit.Events {
					if event.Call != nil && event.Call.Callee.Package == "example.test/app/launcher" &&
						event.Call.Callee.Member == "Start" {
						callKind = event.Call.Kind
						siteUnit = unit.Unit
						found = true
					}
				}
			}
			if !found {
				t.Fatalf("launcher call was not signed: %+v", inventory.Units)
			}
			if callKind != test.wantKind {
				t.Fatalf("launcher call kind = %q, want %q", callKind, test.wantKind)
			}
			guarded := false
			var schedule *rootedproof.ScheduleEvent
			for _, unit := range inventory.Units {
				for _, event := range unit.Events {
					if event.Unsupported != nil && event.Unsupported.Reason == rootedproof.UnsupportedUnknownGuard {
						guarded = true
					}
					if event.Schedule != nil && event.Schedule.Call == siteUnit {
						schedule = event.Schedule
					}
				}
			}
			if guarded != test.wantGuard {
				t.Fatalf("guard marker = %v, want %v", guarded, test.wantGuard)
			}
			if test.wantSched != "" {
				if schedule == nil || schedule.Mode != test.wantSched {
					t.Fatalf("schedule = %+v, want mode %q", schedule, test.wantSched)
				}
			} else if schedule != nil {
				t.Fatalf("unexpected schedule = %+v", schedule)
			}
			direct := false
			for _, unit := range inventory.Units {
				for _, event := range unit.Events {
					if event.Successor != nil && event.Successor.To == siteUnit {
						direct = true
					}
				}
			}
			if direct != test.wantDirect {
				t.Fatalf("direct evaluation successor = %v, want %v", direct, test.wantDirect)
			}
		})
	}
}

// TestRootedCensusFactsInitializerShortCircuit covers the same right-operand
// guard in a package-variable initializer root, whose calls are lowered by the
// root scanner rather than the function emitter.
func TestRootedCensusFactsInitializerShortCircuit(t *testing.T) {
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() bool { return true }
`)
	cases := map[string]string{
		"right operand": `var enabled = ok() && launcher.Start()`,
		"left operand":  `var enabled = launcher.Start() && ok()`,
	}
	for name, declaration := range cases {
		t.Run(name, func(t *testing.T) {
			app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

func ok() bool { return true }

`+declaration+`

func main() {}
`)
			inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
				Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootReleaseMain,
				RootImportPath: "example.test/app", Entrypoint: ".",
				LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
					{Package: "example.test/app/launcher", Member: "Start"},
				},
				Packages: []RootedCensusPackage{
					{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
					{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			var kind rootedproof.CallKind
			found := false
			for _, root := range inventory.Roots {
				for _, event := range root.Events {
					if event.Call != nil && event.Call.Callee.Package == "example.test/app/launcher" &&
						event.Call.Callee.Member == "Start" {
						kind = event.Call.Kind
						found = true
					}
				}
			}
			if !found {
				t.Fatalf("initializer launcher call was not signed: %+v", inventory.Roots)
			}
			want := rootedproof.CallKindUnknown
			if name == "left operand" {
				want = rootedproof.CallKindStatic
			}
			if kind != want {
				t.Fatalf("initializer launcher call kind = %q, want %q", kind, want)
			}
		})
	}
}

// TestRootedCensusFactsInitializerFuncLitIsNotInvoked covers a residual
// definite-site gap: a function literal stored by an initializer does not run
// its body at initialization, so its launcher call must not become a root call.
func TestRootedCensusFactsInitializerFuncLitIsNotInvoked(t *testing.T) {
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

var holder = func() {
	launcher.Start()
}

func main() {}
`)
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootReleaseMain,
		RootImportPath: "example.test/app", Entrypoint: ".",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rootedCensusHasCall(inventory, "example.test/app/launcher", "Start") {
		t.Fatalf("function-literal body was signed as an initializer call: %+v", inventory)
	}
	opened := false
	for _, root := range inventory.Roots {
		for _, event := range root.Events {
			if event.Unsupported != nil && event.Unsupported.Reason == rootedproof.UnsupportedUnresolvedCallback {
				opened = true
			}
		}
	}
	if !opened {
		t.Fatal("function-literal initializer did not sign an unresolved-callback obligation")
	}
}

// TestRootedCensusFactsContinuationControls covers the continuation boundary:
// a launcher after any call or blocking evaluation is reached only possibly,
// while a direct launcher with simple arguments remains definite.
func TestRootedCensusFactsContinuationControls(t *testing.T) {
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start(...any) {}
`)
	osPkg := rootedCensusTestFile(t, "os/os.go", `package os

func Exit(code int) {}
`)
	logPkg := rootedCensusTestFile(t, "log/log.go", `package log

func Fatal(values ...any) {}
`)
	runtimePkg := rootedCensusTestFile(t, "runtime/runtime.go", `package runtime

func Goexit() {}
`)
	cases := []struct {
		name        string
		imports     string
		prelude     string
		statement   string
		wantKind    rootedproof.CallKind
		wantOpen    bool
		wantChained bool
	}{
		{
			name: "panicking helper before launcher", prelude: "func helper() { panic(1) }\n",
			statement: "helper()\n\tlauncher.Start()",
			wantKind:  rootedproof.CallKindUnknown, wantOpen: true,
		},
		{
			name: "switch arm call before launcher", prelude: "func helper() { for {} }\n",
			statement: "switch 1 {\n\tcase 1:\n\t\thelper()\n\t}\n\tlauncher.Start()",
			wantKind:  rootedproof.CallKindUnknown, wantOpen: true,
		},
		{
			name:      "switch arm loop before launcher",
			statement: "switch 1 {\n\tcase 1:\n\t\tfor {\n\t\t}\n\t}\n\tlauncher.Start()",
			wantKind:  rootedproof.CallKindUnknown, wantOpen: true,
		},
		{
			name:      "switch arm blocking send before launcher",
			statement: "var ch chan int\n\tswitch 1 {\n\tcase 1:\n\t\tch <- 1\n\t}\n\tlauncher.Start()",
			wantKind:  rootedproof.CallKindUnknown, wantOpen: true,
		},
		{
			name: "os exit before launcher", imports: `"os"`,
			statement: "os.Exit(1)\n\tlauncher.Start()",
			wantKind:  rootedproof.CallKindUnknown, wantOpen: true,
		},
		{
			name: "log fatal before launcher", imports: `"log"`,
			statement: "log.Fatal(1)\n\tlauncher.Start()",
			wantKind:  rootedproof.CallKindUnknown, wantOpen: true,
		},
		{
			name: "runtime goexit before launcher", imports: `"runtime"`,
			statement: "runtime.Goexit()\n\tlauncher.Start()",
			wantKind:  rootedproof.CallKindUnknown, wantOpen: true,
		},
		{
			name:      "blocking channel send before launcher",
			statement: "var ch chan int\n\tch <- 1\n\tlauncher.Start()",
			wantKind:  rootedproof.CallKindUnknown, wantOpen: true,
		},
		{
			name:      "blocking channel receive before launcher",
			statement: "var ch chan int\n\t<-ch\n\tlauncher.Start()",
			wantKind:  rootedproof.CallKindUnknown, wantOpen: true,
		},
		{
			name: "non-returning launcher argument", prelude: "func die() int { for {} }\n",
			statement: "launcher.Start(die())",
			wantKind:  rootedproof.CallKindStatic, wantChained: true,
		},
		{
			name:      "direct launcher with simple arguments",
			statement: "launcher.Start(1)",
			wantKind:  rootedproof.CallKindStatic,
		},
		{
			// Creating a function literal value cannot prevent the invocation;
			// the unexecuted body remains a separate open obligation.
			name:      "direct launcher with function literal argument",
			statement: "launcher.Start(func() {})",
			wantKind:  rootedproof.CallKindStatic, wantOpen: true,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			imports := ""
			if test.imports != "" {
				imports = "import " + test.imports + "\n"
			}
			app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"
`+imports+`
`+test.prelude+`
func Run() {
	`+test.statement+`
}
`)
			inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
				Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
				RootImportPath: "example.test/app",
				LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
					{Package: "example.test/app/launcher", Member: "Start"},
				},
				Packages: []RootedCensusPackage{
					{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
					{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
					{ImportPath: "os", Owner: "std", Name: "os", TypeOnly: true, Files: []RootedCensusFile{osPkg}},
					{ImportPath: "log", Owner: "std", Name: "log", TypeOnly: true, Files: []RootedCensusFile{logPkg}},
					{ImportPath: "runtime", Owner: "std", Name: "runtime", TypeOnly: true, Files: []RootedCensusFile{runtimePkg}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			launcherKey := ""
			calls := 0
			opened := false
			for _, unit := range inventory.Units {
				for _, event := range unit.Events {
					if event.Call != nil && event.Call.Callee.Package == "example.test/app/launcher" &&
						event.Call.Callee.Member == "Start" {
						calls++
						launcherKey = rootedCensusUnitKey(unit.Unit)
						if event.Call.Kind != test.wantKind {
							t.Fatalf("launcher kind = %q, want %q: %+v", event.Call.Kind, test.wantKind, unit)
						}
					}
					if event.Unsupported != nil {
						opened = true
					}
				}
			}
			if calls != 1 {
				t.Fatalf("launcher call count = %d, want 1: %+v", calls, inventory.Units)
			}
			if opened != test.wantOpen {
				t.Fatalf("open marker = %v, want %v: %+v", opened, test.wantOpen, inventory.Units)
			}
			direct, chained := false, false
			for _, unit := range inventory.Units {
				for _, event := range unit.Events {
					if event.Successor != nil && rootedCensusUnitKey(event.Successor.To) == launcherKey {
						direct = true
					}
					if event.Call != nil && rootedCensusUnitKey(event.Call.ReturnTo) == launcherKey &&
						event.Call.Callee.Member == "die" {
						chained = true
					}
				}
			}
			if direct == test.wantChained {
				t.Fatalf("launcher direct=%v chained=%v (want chained=%v): %+v",
					direct, chained, test.wantChained, inventory.Units)
			}
			if chained != test.wantChained {
				t.Fatalf("launcher predecessor return chain = %v, want %v: %+v",
					chained, test.wantChained, inventory.Units)
			}
		})
	}
}

// TestRootedCensusFactsFallbackWrites covers loop/switch fallback assignments:
// exact destinations become unknown writes and unnameable writes become an
// explicit unknown-writer obligation.
func TestRootedCensusFactsFallbackWrites(t *testing.T) {
	launcher := rootedCensusTestFile(t, "launcher/launcher.go", `package launcher

func Start() {}
`)
	app := rootedCensusTestFile(t, "main.go", `package main

import "example.test/app/launcher"

var enabled bool

type state struct{ value bool }

var sink state

func Run() {
	switch 1 {
	case 1:
		enabled = true
		sink.value = true
	}
	if enabled {
		launcher.Start()
	}
}
`)
	inventory, err := DeriveRootedCensusInventory(t.Context(), RootedCensusSource{
		Variant: rootedproof.VariantLauncher, RootKind: rootedproof.BuildRootLibraryAPI,
		RootImportPath: "example.test/app",
		LauncherCatalogue: []rootedproof.LauncherCatalogueRow{
			{Package: "example.test/app/launcher", Member: "Start"},
		},
		Packages: []RootedCensusPackage{
			{ImportPath: "example.test/app", Owner: "example.test/app", Name: "main", Files: []RootedCensusFile{app}},
			{ImportPath: "example.test/app/launcher", Owner: "example.test/app", Name: "launcher", Files: []RootedCensusFile{launcher}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var enabledWrite *rootedproof.WriteEvent
	unknownWriter := false
	for _, unit := range inventory.Units {
		for _, event := range unit.Events {
			if event.Write != nil && event.Write.Target.Symbol == "pkg_enabled" {
				enabledWrite = event.Write
			}
			if event.Unsupported != nil && event.Unsupported.Reason == rootedproof.UnsupportedUnknownWriter {
				unknownWriter = true
			}
		}
	}
	if enabledWrite == nil || enabledWrite.Value.Kind != rootedproof.ValueSourceUnknown {
		t.Fatalf("fallback enabled write = %+v, want an unknown exact write", enabledWrite)
	}
	if !unknownWriter {
		t.Fatal("fallback selector assignment did not sign an unknown-writer obligation")
	}
}
