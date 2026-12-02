package goanalysis

import (
	"context"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/affected"
)

func launcherCensusFiles() map[string]string {
	return map[string]string{
		"shapes.go": `package shapes

type Foreign struct{}

var started = boot()

func boot() bool {
	Serve()
	return true
}

func Serve() { ServeOn("wrapper") }

func ServeOn(mode string) { _ = mode }

func Listen() {}

func Dial() {}

func NativeServe()

func Register(cb func()) { cb() }

func (Foreign) Serve() {}
`,
		"cmd/selected/main.go": `package main

import "example.test/shapes"

func main() {
	shapes.Serve()
	go shapes.ServeOn("go")
	defer shapes.ServeOn("defer")
	shapes.Listen()
	shapes.Dial()
	shapes.Foreign{}.Serve()
}
`,
		"cmd/other/main.go": `package main

import "example.test/shapes"

func main() { shapes.Serve() }
`,
	}
}

func launcherServeSymbols() []LauncherSymbol {
	return []LauncherSymbol{
		{Package: censusModule, Member: "Serve"},
		{Package: censusModule, Member: "ServeOn"},
	}
}

func launcherPins(fixture *operationCensusFixture, catalogue ...LauncherSymbol) LauncherCensusPins {
	return LauncherCensusPins{
		Binding:              fixture.binding,
		ExpectedInventoryRef: fixture.inventory.RawReference,
		Catalogue:            catalogue,
	}
}

func buildLauncherFixture(t *testing.T, fixture *operationCensusFixture, catalogue ...LauncherSymbol) *launcherGraph {
	t.Helper()
	graph, err := buildLauncherGraph(context.Background(), launcherPins(fixture, catalogue...), fixture.inventory, fixture.bundle)
	if err != nil {
		t.Fatalf("build launcher graph: %v", err)
	}
	return graph
}

func launcherSiteFor(t *testing.T, graph *launcherGraph, symbol LauncherSymbol) launcherSite {
	t.Helper()
	for _, site := range graph.Sites {
		if site.Symbol == symbol {
			return site
		}
	}
	t.Fatalf("launcher site %s missing from %+v", symbol, graph.Sites)
	return launcherSite{}
}

func hasLauncherEdge(graph *launcherGraph, symbol LauncherSymbol, edge string) bool {
	for _, row := range graph.Edges {
		if !row.Resolved || row.Edge != edge {
			continue
		}
		if row.Callee.Package == symbol.Package && row.Callee.Receiver == symbol.Receiver &&
			row.Callee.Pointer == symbol.Pointer && row.Callee.Member == symbol.Member {
			return true
		}
	}
	return false
}

func hasLauncherResidual(graph *launcherGraph, kind launcherResidualKind) bool {
	for _, residual := range graph.Residuals {
		if residual.Kind == kind {
			return true
		}
	}
	return false
}

func hasLauncherExclusion(graph *launcherGraph, symbol LauncherSymbol) bool {
	for _, exclusion := range graph.Exclusions {
		if exclusion.Symbol == symbol {
			return true
		}
	}
	return false
}

func TestRootedLauncherCensusGraph(t *testing.T) {
	t.Run("inventories typed sites and distinct routes", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherCensusFiles())
		graph := buildLauncherFixture(t, fixture, launcherServeSymbols()...)

		if graph.ContentHash != fixture.snapshot.ContentHash || graph.SnapshotRoot != fixture.root {
			t.Fatalf("graph coordinates = %q/%q", graph.ContentHash, graph.SnapshotRoot)
		}
		if graph.InventoryReference != fixture.inventory.RawReference || graph.CatalogueDigest == "" {
			t.Fatalf("graph pins = inventory %q digest %q", graph.InventoryReference, graph.CatalogueDigest)
		}
		if len(graph.Sites) != 2 {
			t.Fatalf("sites = %+v, want exactly Serve and ServeOn", graph.Sites)
		}
		if len(graph.Exclusions) != 0 {
			t.Fatalf("unexpected exclusions: %+v", graph.Exclusions)
		}
		if len(graph.Residuals) != 0 {
			t.Fatalf("unexpected residuals in a fully anchored graph: %+v", graph.Residuals)
		}

		serve := launcherSiteFor(t, graph, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if serve.Declaration.File != "shapes.go" || serve.Declaration.Digest == "" ||
			serve.Declaration.ByteEnd <= serve.Declaration.ByteStart {
			t.Fatalf("Serve declaration = %+v", serve.Declaration)
		}
		callers := map[string]bool{}
		for _, incoming := range serve.Incoming {
			callers[incoming.CallerUnit] = true
			if incoming.Site.File == "" || incoming.Site.Digest == "" ||
				incoming.Site.ByteEnd <= incoming.Site.ByteStart {
				t.Fatalf("Serve incoming site = %+v", incoming)
			}
		}
		if len(callers) < 2 {
			t.Fatalf("Serve callers = %v, want the initializer wrapper and main", callers)
		}
		if !hasLauncherEdge(graph, LauncherSymbol{Package: censusModule, Member: "Serve"}, launcherEdgeDirect) {
			t.Fatalf("Serve direct edge missing: %+v", graph.Edges)
		}

		serveOn := launcherSiteFor(t, graph, LauncherSymbol{Package: censusModule, Member: "ServeOn"})
		kinds := map[string]int{}
		for _, incoming := range serveOn.Incoming {
			kinds[incoming.Edge]++
		}
		if kinds[launcherEdgeDirect] == 0 || kinds[launcherEdgeGo] == 0 || kinds[launcherEdgeDefer] == 0 {
			t.Fatalf("ServeOn route kinds = %v, want direct, go and defer routes", kinds)
		}

		if !hasLauncherEdge(graph, LauncherSymbol{Package: censusModule, Member: "Listen"}, launcherEdgeDirect) {
			t.Fatalf("bare Listen call edge missing: %+v", graph.Edges)
		}
		if !hasLauncherEdge(graph, LauncherSymbol{Package: censusModule, Member: "Dial"}, launcherEdgeDirect) {
			t.Fatalf("client Dial call edge missing: %+v", graph.Edges)
		}
		if !hasLauncherEdge(graph, LauncherSymbol{Package: censusModule, Receiver: "Foreign", Member: "Serve"}, launcherEdgeDirect) {
			t.Fatalf("foreign Serve call edge missing: %+v", graph.Edges)
		}
		for _, site := range graph.Sites {
			if site.Symbol.Receiver == "Foreign" {
				t.Fatalf("same-named foreign method became a launcher site: %+v", site)
			}
		}
		for _, edge := range graph.Edges {
			if edge.CallerPackage == censusModule+"/cmd/other" {
				t.Fatalf("unselected entrypoint contributed a route: %+v", edge)
			}
		}

		roots := map[string]bool{}
		for _, root := range graph.Roots {
			roots[root.Kind+"|"+root.Package+"|"+root.Name] = true
		}
		if !roots["main|"+censusModule+"/cmd/selected|main"] {
			t.Fatalf("pinned main root missing: %+v", graph.Roots)
		}
		if !roots["initializer|"+censusModule+"|var:started"] {
			t.Fatalf("package-variable initializer root missing: %+v", graph.Roots)
		}

		surveyed := map[string]bool{}
		for _, unit := range graph.Surveyed {
			surveyed[unit.Name] = true
			if unit.File == "" || unit.Digest == "" || unit.ByteEnd <= unit.ByteStart {
				t.Fatalf("surveyed unit span = %+v", unit)
			}
		}
		for _, name := range []string{"main", "boot", "Serve", "ServeOn"} {
			if !surveyed[name] {
				t.Fatalf("unit %q was not surveyed: %+v", name, graph.Surveyed)
			}
		}
	})

	t.Run("callback stays open", func(t *testing.T) {
		files := launcherCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() {
	shapes.Serve()
	shapes.Register(func() { shapes.Serve() })
}
`
		fixture := newCensusFixture(t, censusGoMod, files)
		graph := buildLauncherFixture(t, fixture, launcherServeSymbols()...)
		if !hasLauncherResidual(graph, launcherResidualCallback) {
			t.Fatalf("callback residual missing: %+v", graph.Residuals)
		}
		if !hasLauncherResidual(graph, launcherResidualIndirectCall) {
			t.Fatalf("indirect callback invocation residual missing: %+v", graph.Residuals)
		}
		if len(graph.Sites) != 2 {
			t.Fatalf("callback scenario lost launcher candidates: %+v", graph.Sites)
		}
	})

	t.Run("native or missing body stays open", func(t *testing.T) {
		files := launcherCensusFiles()
		files["cmd/selected/main.go"] = `package main

import "example.test/shapes"

func main() {
	shapes.Serve()
	shapes.NativeServe()
}
`
		catalogue := append(launcherServeSymbols(), LauncherSymbol{Package: censusModule, Member: "NativeServe"})
		fixture := newCensusFixture(t, censusGoMod, files)
		graph := buildLauncherFixture(t, fixture, catalogue...)
		if !hasLauncherResidual(graph, launcherResidualNativeBody) {
			t.Fatalf("native/missing body residual missing: %+v", graph.Residuals)
		}
		site := launcherSiteFor(t, graph, LauncherSymbol{Package: censusModule, Member: "NativeServe"})
		if site.Declaration.File != "shapes.go" {
			t.Fatalf("native launcher site = %+v", site)
		}
		if len(site.Incoming) == 0 {
			t.Fatalf("native launcher route was not retained: %+v", site)
		}
	})

	t.Run("unlinked catalogue package is excluded", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherCensusFiles())
		absent := LauncherSymbol{Package: "example.test/absent", Member: "Serve"}
		catalogue := append(launcherServeSymbols(), absent)
		graph := buildLauncherFixture(t, fixture, catalogue...)
		if !hasLauncherExclusion(graph, absent) {
			t.Fatalf("unlinked catalogue package was not excluded: %+v", graph.Exclusions)
		}
		for _, residual := range graph.Residuals {
			if strings.Contains(residual.Callee, "example.test/absent") {
				t.Fatalf("unlinked catalogue package produced a residual: %+v", residual)
			}
		}
		if len(graph.Sites) != 2 {
			t.Fatalf("sites = %+v, want the two linked launchers", graph.Sites)
		}
	})

	t.Run("foreign inventory reference is rejected", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherCensusFiles())
		pins := launcherPins(fixture, launcherServeSymbols()...)
		pins.ExpectedInventoryRef = "sha256:" + strings.Repeat("0", 64)
		graph, err := buildLauncherGraph(context.Background(), pins, fixture.inventory, fixture.bundle)
		if err == nil || !strings.Contains(err.Error(), "inventory reference") {
			t.Fatalf("foreign inventory reference = graph %+v, err %v", graph, err)
		}
	})

	t.Run("tampered inventory bytes are rejected by the pinned reference", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherCensusFiles())
		tampered := affected.RecordEntrypointPackageInventory(
			append([]byte(fixture.inventory.RawStream), '\n'), nil, fixture.snapshot, fixture.binding)
		graph, err := buildLauncherGraph(context.Background(), launcherPins(fixture, launcherServeSymbols()...), tampered, fixture.bundle)
		if err == nil || !strings.Contains(err.Error(), "inventory reference") {
			t.Fatalf("tampered inventory = graph %+v, err %v", graph, err)
		}
	})

	t.Run("tampered binding pin is rejected", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherCensusFiles())
		pins := launcherPins(fixture, launcherServeSymbols()...)
		pins.Binding.ScopeHash = strings.Repeat("0", 64)
		graph, err := buildLauncherGraph(context.Background(), pins, fixture.inventory, fixture.bundle)
		if err == nil || !strings.Contains(err.Error(), "release scope binding") {
			t.Fatalf("tampered binding = graph %+v, err %v", graph, err)
		}
	})

	t.Run("empty catalogue is rejected", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherCensusFiles())
		graph, err := buildLauncherGraph(context.Background(), launcherPins(fixture), fixture.inventory, fixture.bundle)
		if err == nil || !strings.Contains(err.Error(), "catalogue") {
			t.Fatalf("empty catalogue = graph %+v, err %v", graph, err)
		}
	})

	t.Run("missing roots are rejected", func(t *testing.T) {
		files := map[string]string{
			"cmd/selected/main.go": "package main\n\nfunc helper() {}\n",
		}
		fixture := newCensusFixture(t, censusGoMod, files)
		graph, err := buildLauncherGraph(context.Background(), launcherPins(fixture, launcherServeSymbols()...), fixture.inventory, fixture.bundle)
		if err == nil || !strings.Contains(err.Error(), "main roots") {
			t.Fatalf("missing roots = graph %+v, err %v", graph, err)
		}
	})

	t.Run("altered source bytes are rejected", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherCensusFiles())
		bundle := cloneCensusBundle(t, fixture.bundle)
		altered := false
		for i := range bundle.Packages {
			for j := range bundle.Packages[i].Files {
				if strings.HasSuffix(bundle.Packages[i].Files[j].Path, ".go") {
					bundle.Packages[i].Files[j].Bytes = append(bundle.Packages[i].Files[j].Bytes, '\n')
					altered = true
					break
				}
			}
			if altered {
				break
			}
		}
		if !altered {
			t.Fatal("no captured Go file to alter")
		}
		graph, err := buildLauncherGraph(context.Background(), launcherPins(fixture, launcherServeSymbols()...), fixture.inventory, bundle)
		if err == nil || !strings.Contains(err.Error(), "manifest") {
			t.Fatalf("altered source = graph %+v, err %v", graph, err)
		}
	})
}
