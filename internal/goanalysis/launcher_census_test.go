package goanalysis

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/affected"
)

func launcherGuardFiles(body string) map[string]string {
	return map[string]string{
		"shapes.go": `package shapes

func Serve() {}

func ServeOn(mode string) { _ = mode }

func Ping() {}

func Unknown() bool { return true }
`,
		"cmd/selected/main.go": "package main\n\nimport \"example.test/shapes\"\n\n" + body,
	}
}

func deriveLauncherCensus(t *testing.T, fixture *operationCensusFixture, catalogue ...LauncherSymbol) RootedLauncherCensus {
	t.Helper()
	census, err := DeriveRootedLauncherCensus(context.Background(),
		launcherPins(fixture, catalogue...), fixture.inventory, fixture.bundle)
	if err != nil {
		t.Fatalf("derive launcher census: %v", err)
	}
	return census
}

func launcherCertificateSite(t *testing.T, census RootedLauncherCensus, symbol LauncherSymbol) LauncherCertificateSite {
	t.Helper()
	for _, site := range census.Sites {
		if site.Symbol == symbol {
			return site
		}
	}
	t.Fatalf("launcher certificate site %s missing from %+v", symbol, census.Sites)
	return LauncherCertificateSite{}
}

func launcherCertificateRouteValues(site LauncherCertificateSite) map[LauncherProofValue]int {
	values := map[LauncherProofValue]int{}
	for _, route := range site.Routes {
		values[route.Value]++
	}
	return values
}

func launcherCertificateResidual(census RootedLauncherCensus, kind string) bool {
	for _, residual := range census.Residuals {
		if residual.Kind == kind {
			return true
		}
	}
	return false
}

func launcherCertificateAllRoutes(census RootedLauncherCensus) []LauncherCertificateRoute {
	var routes []LauncherCertificateRoute
	for _, site := range census.Sites {
		routes = append(routes, site.Routes...)
	}
	return routes
}

func launcherCertificateGuard(t *testing.T, route LauncherCertificateRoute, edge string) LauncherGuardProof {
	t.Helper()
	for _, guard := range route.Guards {
		if guard.Edge == edge {
			return guard
		}
	}
	t.Fatalf("guard edge %q missing from route %+v", edge, route)
	return LauncherGuardProof{}
}

func requireNegativeStatus(t *testing.T, census RootedLauncherCensus, status LauncherCensusStatus) {
	t.Helper()
	if census.Status != status {
		t.Fatalf("status = %s (%s), want %s; residuals=%+v sites=%+v",
			census.Status, census.Reason, status, census.Residuals, census.Sites)
	}
	if !census.Complete || !census.Coverage.Closed {
		t.Fatalf("negative status %s is not closed: complete=%t closed=%t", status, census.Complete, census.Coverage.Closed)
	}
	if len(census.Residuals) != 0 {
		t.Fatalf("negative status %s retained residuals: %+v", status, census.Residuals)
	}
}

func TestRootedLauncherCensusPolarity(t *testing.T) {
	catalogue := launcherServeSymbols()

	t.Run("complete empty", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() { shapes.Ping() }`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		requireNegativeStatus(t, census, LauncherCensusCompleteEmpty)
		if census.Schema != LauncherCensusSchema || census.SourceProfile != LauncherCensusSourceProfile {
			t.Fatalf("certificate schema/profile = %q/%q", census.Schema, census.SourceProfile)
		}
		if census.CatalogueDigest == "" || census.InventoryReference != fixture.inventory.RawReference {
			t.Fatalf("certificate pins = digest %q inventory %q", census.CatalogueDigest, census.InventoryReference)
		}
		if census.Coverage.Roots == 0 || census.Coverage.SurveyedUnits == 0 {
			t.Fatalf("certificate coverage = %+v", census.Coverage)
		}
		if len(census.Roots) != census.Coverage.Roots || len(census.Surveyed) != census.Coverage.SurveyedUnits {
			t.Fatalf("certificate rows disagree with coverage: roots=%d/%d surveyed=%d/%d",
				len(census.Roots), census.Coverage.Roots, len(census.Surveyed), census.Coverage.SurveyedUnits)
		}
		mainSurveyed := false
		for _, unit := range census.Surveyed {
			if unit.Name == "main" {
				mainSurveyed = true
			}
			if unit.File == "" || unit.Digest == "" || unit.ByteEnd <= unit.ByteStart {
				t.Fatalf("surveyed unit span = %+v", unit)
			}
		}
		if !mainSurveyed {
			t.Fatalf("pinned main was not recorded: %+v", census.Surveyed)
		}
		if len(census.Sites) != 0 {
			t.Fatalf("sites = %+v, want none", census.Sites)
		}
	})

	t.Run("complete all disabled", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	if enabled {
		shapes.Serve()
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		requireNegativeStatus(t, census, LauncherCensusAllDisabled)
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if len(serve.Routes) != 1 || serve.Routes[0].Value != LauncherProofFalse {
			t.Fatalf("Serve routes = %+v", serve.Routes)
		}
		guard := launcherCertificateGuard(t, serve.Routes[0], "true")
		if guard.Value != LauncherProofFalse {
			t.Fatalf("guard = %+v", guard)
		}
		if !reflect.DeepEqual(guard.Consumed, []string{"enabled"}) {
			t.Fatalf("consumed = %+v", guard.Consumed)
		}
		if !reflect.DeepEqual(guard.Defaults, []string{"enabled=false"}) {
			t.Fatalf("defaults = %+v", guard.Defaults)
		}
		if len(guard.Writes) != 1 || guard.Writes[0].Value != "false" || guard.Writes[0].Object != "enabled" {
			t.Fatalf("writes = %+v", guard.Writes)
		}
		if guard.Predicate.ByteEnd <= guard.Predicate.ByteStart {
			t.Fatalf("predicate span = %+v", guard.Predicate)
		}
	})

	t.Run("every site has a measured false cut", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	mode := "metrics"
	if enabled {
		shapes.Serve()
	}
	if mode == "http" {
		shapes.ServeOn(mode)
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		requireNegativeStatus(t, census, LauncherCensusAllDisabled)
		if len(census.Sites) != 2 {
			t.Fatalf("sites = %+v", census.Sites)
		}
		for _, site := range census.Sites {
			if len(site.Routes) == 0 {
				t.Fatalf("site %s has no routes", site.Symbol)
			}
			for _, route := range site.Routes {
				if route.Value != LauncherProofFalse {
					t.Fatalf("site %s route = %+v", site.Symbol, route)
				}
			}
		}
	})

	t.Run("second ungated site keeps an enabled route", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	if enabled {
		shapes.Serve()
	}
	shapes.ServeOn("http")
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusEnabledRoute {
			t.Fatalf("status = %s complete=%t (%s); sites=%+v", census.Status, census.Complete, census.Reason, census.Sites)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if values := launcherCertificateRouteValues(serve); values[LauncherProofTrue] != 0 {
			t.Fatalf("gated Serve values = %v", values)
		}
		serveOn := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "ServeOn"})
		if values := launcherCertificateRouteValues(serveOn); values[LauncherProofTrue] == 0 {
			t.Fatalf("ungated ServeOn values = %v", values)
		}
	})

	t.Run("mixed callers of one deduplicated site", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func launch(enabled bool) {
	if enabled {
		shapes.Serve()
	}
}

func main() {
	launch(false)
	launch(true)
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusEnabledRoute {
			t.Fatalf("status = %s (%s)", census.Status, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if len(serve.Routes) != 2 {
			t.Fatalf("Serve routes = %+v, want the two caller contexts", serve.Routes)
		}
		values := launcherCertificateRouteValues(serve)
		if values[LauncherProofTrue] != 1 || values[LauncherProofFalse] != 1 {
			t.Fatalf("Serve route values = %v", values)
		}
		defaults := map[string]bool{}
		for _, route := range serve.Routes {
			if len(route.Path) != 2 {
				t.Fatalf("route path = %+v, want caller and wrapper steps", route.Path)
			}
			guard := launcherCertificateGuard(t, route, "true")
			for _, value := range guard.Defaults {
				defaults[value] = true
			}
		}
		if !defaults["enabled=false"] || !defaults["enabled=true"] {
			t.Fatalf("by-value wrapper bindings = %v", defaults)
		}
	})

	t.Run("inverted else is a measured false cut", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := true
	if enabled {
		shapes.Ping()
	} else {
		shapes.Serve()
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		requireNegativeStatus(t, census, LauncherCensusAllDisabled)
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		guard := launcherCertificateGuard(t, serve.Routes[0], "false")
		if guard.Value != LauncherProofFalse {
			t.Fatalf("else guard = %+v", guard)
		}
	})

	t.Run("early return edge is measured", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := true
	if !enabled {
		return
	}
	shapes.Serve()
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusEnabledRoute {
			t.Fatalf("status = %s (%s)", census.Status, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		guard := launcherCertificateGuard(t, serve.Routes[0], "false")
		if guard.Value != LauncherProofTrue || !reflect.DeepEqual(guard.Consumed, []string{"enabled"}) {
			t.Fatalf("early-return guard = %+v", guard)
		}
	})

	t.Run("early return disables the route", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	if !enabled {
		return
	}
	shapes.Serve()
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		requireNegativeStatus(t, census, LauncherCensusAllDisabled)
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if len(serve.Routes) != 1 || serve.Routes[0].Value != LauncherProofFalse {
			t.Fatalf("Serve routes = %+v", serve.Routes)
		}
	})

	t.Run("ordered write enables launch", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	enabled = true
	if enabled {
		shapes.Serve()
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusEnabledRoute {
			t.Fatalf("status = %s (%s)", census.Status, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		guard := launcherCertificateGuard(t, serve.Routes[0], "true")
		if guard.Value != LauncherProofTrue {
			t.Fatalf("guard = %+v", guard)
		}
		if len(guard.Writes) < 2 {
			t.Fatalf("ordered writes = %+v, want declaration and assignment", guard.Writes)
		}
		if guard.Writes[len(guard.Writes)-1].Value != "true" {
			t.Fatalf("last write = %+v", guard.Writes[len(guard.Writes)-1])
		}
		if !reflect.DeepEqual(guard.Defaults, []string{"enabled=false"}) {
			t.Fatalf("defaults = %+v", guard.Defaults)
		}
	})

	t.Run("unsupported override stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := shapes.Unknown()
	if enabled {
		shapes.Serve()
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if values := launcherCertificateRouteValues(serve); values[LauncherProofUnknown] == 0 {
			t.Fatalf("unknown override values = %v", values)
		}
	})

	t.Run("enabled configuration with a nonservice mode", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := true
	mode := "metrics"
	if enabled && mode == "http" {
		shapes.ServeOn(mode)
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		requireNegativeStatus(t, census, LauncherCensusAllDisabled)
		serveOn := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "ServeOn"})
		guard := launcherCertificateGuard(t, serveOn.Routes[0], "true")
		if guard.Value != LauncherProofFalse {
			t.Fatalf("mode guard = %+v", guard)
		}
		if !reflect.DeepEqual(guard.Consumed, []string{"enabled", "mode"}) {
			t.Fatalf("consumed = %+v", guard.Consumed)
		}
		if !reflect.DeepEqual(guard.Defaults, []string{`enabled=false`, `mode=""`}) {
			t.Fatalf("defaults = %+v", guard.Defaults)
		}
	})

	t.Run("service mode enables the route", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := true
	mode := "http"
	if enabled && mode == "http" {
		shapes.ServeOn(mode)
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusEnabledRoute {
			t.Fatalf("status = %s (%s)", census.Status, census.Reason)
		}
	})

	t.Run("non-escaping value struct fields", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`type config struct {
	Enabled bool
	Mode    string
}

func main() {
	cfg := config{Enabled: true, Mode: "metrics"}
	if cfg.Enabled && cfg.Mode == "http" {
		shapes.ServeOn(cfg.Mode)
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		requireNegativeStatus(t, census, LauncherCensusAllDisabled)
		serveOn := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "ServeOn"})
		guard := launcherCertificateGuard(t, serveOn.Routes[0], "true")
		if guard.Value != LauncherProofFalse {
			t.Fatalf("struct guard = %+v", guard)
		}
		if !reflect.DeepEqual(guard.Consumed, []string{"cfg.Enabled", "cfg.Mode"}) {
			t.Fatalf("consumed = %+v", guard.Consumed)
		}
		if !reflect.DeepEqual(guard.Defaults, []string{`cfg.Enabled=false`, `cfg.Mode=""`}) {
			t.Fatalf("defaults = %+v", guard.Defaults)
		}
	})

	t.Run("go and defer use scheduling values", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func launch(enabled bool) {
	if enabled {
		shapes.Serve()
	}
}

func main() {
	enabled := false
	go launch(enabled)
	enabled = true
	defer launch(enabled)
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusEnabledRoute {
			t.Fatalf("status = %s (%s)", census.Status, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if len(serve.Routes) != 2 {
			t.Fatalf("Serve routes = %+v", serve.Routes)
		}
		var sawGo, sawDefer bool
		for _, route := range serve.Routes {
			if !route.Scheduled {
				t.Fatalf("scheduled route lost its flag: %+v", route)
			}
			for _, step := range route.Path {
				if step.Edge == launcherEdgeGo {
					sawGo = true
					if route.Value != LauncherProofFalse {
						t.Fatalf("go route captured a later value: %+v", route)
					}
				}
				if step.Edge == launcherEdgeDefer {
					sawDefer = true
					if route.Value != LauncherProofTrue {
						t.Fatalf("defer route value = %+v", route)
					}
				}
			}
		}
		if !sawGo || !sawDefer {
			t.Fatalf("route edges = %+v", serve.Routes)
		}
	})

	t.Run("global override stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`var enabled bool

func main() {
	enabled = true
	if enabled {
		shapes.Serve()
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if values := launcherCertificateRouteValues(serve); values[LauncherProofUnknown] == 0 {
			t.Fatalf("global guard values = %v", values)
		}
	})

	t.Run("closure capture stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	func() { enabled = true }()
	if enabled {
		shapes.Serve()
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if values := launcherCertificateRouteValues(serve); values[LauncherProofUnknown] == 0 {
			t.Fatalf("closure guard values = %v", values)
		}
	})

	t.Run("panicking callee does not create an enabled route", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func die() { panic("stop") }

func main() {
	die()
	shapes.Serve()
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if values := launcherCertificateRouteValues(serve); values[LauncherProofTrue] != 0 {
			t.Fatalf("panicking caller produced an enabled route: %v", values)
		}
	})

	t.Run("direct panic cuts later routes", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	panic("stop")
	shapes.Serve()
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		requireNegativeStatus(t, census, LauncherCensusAllDisabled)
	})

	t.Run("loop-carried value stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	for {
		if enabled {
			shapes.Serve()
		}
		enabled = true
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if values := launcherCertificateRouteValues(serve); values[LauncherProofFalse] != 0 {
			t.Fatalf("loop-carried value produced a false route: %v", values)
		}
		if values := launcherCertificateRouteValues(serve); values[LauncherProofUnknown] == 0 {
			t.Fatalf("loop-carried value was not kept open: %v", values)
		}
	})

	t.Run("loop-carried condition stays open", func(t *testing.T) {
		files := launcherGuardFiles(`func main() {
	enabled := false
	for !enabled || shapes.ServeFlag() {
		enabled = true
	}
}`)
		files["shapes.go"] += "\nfunc ServeFlag() bool { return true }\n"
		fixture := newCensusFixture(t, censusGoMod, files)
		extended := append(launcherServeSymbols(), LauncherSymbol{Package: censusModule, Member: "ServeFlag"})
		census := deriveLauncherCensus(t, fixture, extended...)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		flag := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "ServeFlag"})
		if values := launcherCertificateRouteValues(flag); values[LauncherProofFalse] != 0 {
			t.Fatalf("loop-carried condition produced a false route: %v", values)
		}
		if values := launcherCertificateRouteValues(flag); values[LauncherProofUnknown] == 0 {
			t.Fatalf("loop-carried condition was not kept open: %v", values)
		}
	})

	t.Run("channel input stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	ch := make(chan bool)
	enabled := <-ch
	if enabled {
		shapes.Serve()
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if values := launcherCertificateRouteValues(serve); values[LauncherProofTrue] != 0 {
			t.Fatalf("channel input produced an enabled route: %v", values)
		}
	})

	t.Run("non-returning callee stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func spin() {
	for {
	}
}

func main() {
	spin()
	shapes.Serve()
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if values := launcherCertificateRouteValues(serve); values[LauncherProofTrue] != 0 {
			t.Fatalf("non-returning callee produced an enabled route: %v", values)
		}
	})

	t.Run("goto control transfer stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
again:
	if enabled {
		shapes.Serve()
	}
	enabled = true
	goto again
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		if !launcherCertificateResidual(census, string(launcherResidualUnsupportedControl)) {
			t.Fatalf("goto residual missing: %+v", census.Residuals)
		}
	})

	t.Run("recursion preserves enabled routes but stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func recurse() {
	if true {
		shapes.Serve()
	}
	recurse()
}

func main() { recurse() }`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusOpen || census.Complete || census.Coverage.Closed {
			t.Fatalf("status = %s complete=%t closed=%t (%s)", census.Status, census.Complete, census.Coverage.Closed, census.Reason)
		}
		if !launcherCertificateResidual(census, launcherCensusResidualRecursion) {
			t.Fatalf("recursion residual missing: %+v", census.Residuals)
		}
		serve := launcherCertificateSite(t, census, LauncherSymbol{Package: censusModule, Member: "Serve"})
		if values := launcherCertificateRouteValues(serve); values[LauncherProofTrue] == 0 {
			t.Fatalf("measured enabled route was not preserved: %v", values)
		}
	})
}

func TestRootedLauncherCensusOffline(t *testing.T) {
	fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func launch(enabled bool) {
	if enabled {
		shapes.Serve()
	}
}

func main() {
	launch(false)
	launch(true)
}`))
	first := deriveLauncherCensus(t, fixture, launcherServeSymbols()...)
	if first.Status != LauncherCensusEnabledRoute {
		t.Fatalf("first status = %s (%s)", first.Status, first.Reason)
	}
	if first.ContentHash != fixture.snapshot.ContentHash || first.SnapshotRoot != fixture.root {
		t.Fatalf("certificate coordinates = %q/%q", first.ContentHash, first.SnapshotRoot)
	}

	bundleRaw, err := json.Marshal(fixture.bundle)
	if err != nil {
		t.Fatal(err)
	}
	var bundle OperationSourceBundle
	if err := json.Unmarshal(bundleRaw, &bundle); err != nil {
		t.Fatal(err)
	}
	inventoryRaw, err := json.Marshal(fixture.inventory)
	if err != nil {
		t.Fatal(err)
	}
	var inventory affected.PackageInventoryMeasurement
	if err := json.Unmarshal(inventoryRaw, &inventory); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(fixture.root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fixture.root); !os.IsNotExist(err) {
		t.Fatalf("source tree still exists: %v", err)
	}
	second, err := DeriveRootedLauncherCensus(context.Background(),
		launcherPins(fixture, launcherServeSymbols()...), inventory, bundle)
	if err != nil {
		t.Fatalf("offline derive: %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("offline derivation differs:\nfirst=%+v\nsecond=%+v", first, second)
	}

	t.Run("altered pins are not decisive", func(t *testing.T) {
		pins := launcherPins(fixture, launcherServeSymbols()...)
		pins.Binding.ScopeHash = strings.Repeat("0", 64)
		census, err := DeriveRootedLauncherCensus(context.Background(), pins, inventory, bundle)
		if err == nil {
			t.Fatal("altered binding pin was admitted")
		}
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("altered binding result = %s complete=%t", census.Status, census.Complete)
		}
	})

	t.Run("foreign inventory reference is not decisive", func(t *testing.T) {
		pins := launcherPins(fixture, launcherServeSymbols()...)
		pins.ExpectedInventoryRef = "sha256:" + strings.Repeat("0", 64)
		census, err := DeriveRootedLauncherCensus(context.Background(), pins, inventory, bundle)
		if err == nil {
			t.Fatal("foreign inventory reference was admitted")
		}
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("foreign inventory result = %s complete=%t", census.Status, census.Complete)
		}
	})

	t.Run("altered source bytes are not decisive", func(t *testing.T) {
		altered := cloneCensusBundle(t, bundle)
		if len(altered.Packages) == 0 || len(altered.Packages[0].Files) == 0 {
			t.Fatal("bundle has no captured file to alter")
		}
		altered.Packages[0].Files[0].Bytes = append(altered.Packages[0].Files[0].Bytes, '\n')
		census, err := DeriveRootedLauncherCensus(context.Background(),
			launcherPins(fixture, launcherServeSymbols()...), inventory, altered)
		if err == nil {
			t.Fatal("altered source bytes were admitted")
		}
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("altered source result = %s complete=%t", census.Status, census.Complete)
		}
	})
}

func TestRootedLauncherCensusBudget(t *testing.T) {
	t.Run("source budget", func(t *testing.T) {
		files := launcherGuardFiles(`func main() { shapes.Ping() }`)
		files["shapes.go"] = "package shapes\n\n// " + strings.Repeat("x", operationCensusMaxSourceBytes) + "\n"
		fixture := newCensusFixture(t, censusGoMod, files)
		census, _ := DeriveRootedLauncherCensus(context.Background(),
			launcherPins(fixture, launcherServeSymbols()...), fixture.inventory, fixture.bundle)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("oversized source result = %s complete=%t", census.Status, census.Complete)
		}
		if census.Status == LauncherCensusAllDisabled || census.Status == LauncherCensusCompleteEmpty {
			t.Fatalf("oversized source produced a negative: %+v", census)
		}
	})

	t.Run("route work budget", func(t *testing.T) {
		var body strings.Builder
		body.WriteString("func main() {\n")
		for range 14 {
			body.WriteString("\tif shapes.Unknown() {\n")
			body.WriteString("\t\tshapes.Ping()\n")
			body.WriteString("\t}\n")
		}
		body.WriteString("\tshapes.Serve()\n")
		body.WriteString("}\n")
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(body.String()))
		census, err := DeriveRootedLauncherCensus(context.Background(),
			launcherPins(fixture, launcherServeSymbols()...), fixture.inventory, fixture.bundle)
		if err != nil {
			t.Fatalf("route budget derive: %v", err)
		}
		if census.Status != LauncherCensusOpen || census.Complete || census.Coverage.Closed {
			t.Fatalf("route budget result = %s complete=%t closed=%t states=%d (%s); residuals=%+v",
				census.Status, census.Complete, census.Coverage.Closed, census.Coverage.RouteStates, census.Reason, census.Residuals)
		}
		if !launcherCertificateResidual(census, launcherCensusResidualRouteBudget) {
			t.Fatalf("route budget residual missing: %+v", census.Residuals)
		}
	})

	t.Run("serialized output budget", func(t *testing.T) {
		var shapesSource, mainSource strings.Builder
		shapesSource.WriteString("package shapes\n\n")
		mainSource.WriteString("func main() {\n")
		var catalogue []LauncherSymbol
		const count = 220
		for index := range count {
			name := fmt.Sprintf("Serve%03d", index)
			fmt.Fprintf(&shapesSource, "func %s() {}\n\n", name)
			fmt.Fprintf(&mainSource, "\tshapes.%s()\n", name)
			catalogue = append(catalogue, LauncherSymbol{Package: censusModule, Member: name})
		}
		mainSource.WriteString("}\n")
		files := map[string]string{
			"shapes.go":            shapesSource.String(),
			"cmd/selected/main.go": "package main\n\nimport \"example.test/shapes\"\n\n" + mainSource.String(),
		}
		fixture := newCensusFixture(t, censusGoMod, files)
		census, err := DeriveRootedLauncherCensus(context.Background(),
			launcherPins(fixture, catalogue...), fixture.inventory, fixture.bundle)
		if err != nil {
			t.Fatalf("output budget derive: %v", err)
		}
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("output budget result = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		if !launcherCertificateResidual(census, launcherCensusResidualOutputLimit) {
			t.Fatalf("output limit residual missing: %+v", census.Residuals)
		}
		if len(census.Sites) != 0 {
			t.Fatalf("output budget retained a truncated certificate: %d sites", len(census.Sites))
		}
		encoded, err := json.Marshal(census)
		if err != nil {
			t.Fatalf("encode limited certificate: %v", err)
		}
		if len(encoded) > operationCensusMaxOutputBytes {
			t.Fatalf("limited certificate is %d bytes, over the %d-byte cap", len(encoded), operationCensusMaxOutputBytes)
		}
	})

	t.Run("canceled context is not decisive", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() { shapes.Serve() }`))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		census, _ := DeriveRootedLauncherCensus(ctx,
			launcherPins(fixture, launcherServeSymbols()...), fixture.inventory, fixture.bundle)
		if census.Status != LauncherCensusOpen || census.Complete {
			t.Fatalf("canceled census = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
		}
		if len(census.Sites) != 0 {
			t.Fatalf("canceled census retained sites: %+v", census.Sites)
		}
	})
}

func TestRootedLauncherCensusMissingRoute(t *testing.T) {
	fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	if enabled {
		shapes.Serve()
	}
}`))
	graph, err := buildLauncherGraph(context.Background(),
		launcherPins(fixture, launcherServeSymbols()...), fixture.inventory, fixture.bundle)
	if err != nil {
		t.Fatalf("build launcher graph: %v", err)
	}
	if len(graph.Sites) != 1 {
		t.Fatalf("sites = %+v", graph.Sites)
	}
	// Simulate an inventoried caller that the route measurement could not
	// reach. A missing route must keep the certificate open even when the
	// other routes have measured false cuts.
	graph.Sites[0].Incoming = append(graph.Sites[0].Incoming, launcherIncoming{
		CallerPackage: "example.test/missing",
		CallerUnit:    "example.test/missing:phantom@missing.go:1-2",
		Site: OperationCensusSite{
			Package: "example.test/missing", File: "missing.go",
			Digest: "sha256:missing", ByteStart: 1, ByteEnd: 2,
		},
		Edge: launcherEdgeDirect,
	})
	analysis := newLauncherAnalyzer(graph)
	analysis.run()
	sites, residuals, closed := analysis.certificates(graph)
	if closed {
		t.Fatalf("missing route did not keep coverage open")
	}
	found := false
	for _, residual := range residuals {
		if residual.Kind == launcherCensusResidualUncoveredRoute {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing route residual absent: %+v", residuals)
	}
	status, reason := launcherCensusAggregate(sites, closed, residuals)
	if status != LauncherCensusOpen {
		t.Fatalf("missing route status = %s (%s)", status, reason)
	}
	if len(sites) != 1 || len(sites[0].Routes) == 0 {
		t.Fatalf("measured cuts were not preserved: %+v", sites)
	}
	for _, route := range sites[0].Routes {
		if route.Value != LauncherProofFalse {
			t.Fatalf("measured route changed: %+v", route)
		}
	}
}

func requireOpenRoute(t *testing.T, census RootedLauncherCensus, symbol LauncherSymbol) LauncherCertificateSite {
	t.Helper()
	if census.Status != LauncherCensusOpen || census.Complete {
		t.Fatalf("status = %s complete=%t (%s)", census.Status, census.Complete, census.Reason)
	}
	site := launcherCertificateSite(t, census, symbol)
	values := launcherCertificateRouteValues(site)
	if values[LauncherProofFalse] != 0 {
		t.Fatalf("unsupported semantics produced a false cut: %v; routes=%+v", values, site.Routes)
	}
	if values[LauncherProofUnknown] == 0 {
		t.Fatalf("unsupported semantics was not kept open: %v", values)
	}
	return site
}

func TestRootedLauncherCensusReviewRegressions(t *testing.T) {
	catalogue := launcherServeSymbols()
	serve := LauncherSymbol{Package: censusModule, Member: "Serve"}

	t.Run("switch writes do not leave a stale cut", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	switch {
	default:
		enabled = true
	}
	if enabled {
		shapes.Serve()
	}
}`))
		requireOpenRoute(t, deriveLauncherCensus(t, fixture, catalogue...), serve)
	})

	t.Run("type switch writes do not leave a stale cut", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	var value any = 1
	switch value := value.(type) {
	default:
		_ = value
		enabled = true
	}
	if enabled {
		shapes.Serve()
	}
}`))
		requireOpenRoute(t, deriveLauncherCensus(t, fixture, catalogue...), serve)
	})

	t.Run("select writes do not leave a stale cut", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	select {
	default:
		enabled = true
	}
	if enabled {
		shapes.Serve()
	}
}`))
		requireOpenRoute(t, deriveLauncherCensus(t, fixture, catalogue...), serve)
	})

	t.Run("range target write stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	for _, enabled = range []bool{true} {
	}
	if enabled {
		shapes.Serve()
	}
}`))
		requireOpenRoute(t, deriveLauncherCensus(t, fixture, catalogue...), serve)
	})

	t.Run("wrapper does not drop loop uncertainty", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func launch(enabled bool) {
	if enabled {
		shapes.Serve()
	}
}

func main() {
	enabled := false
	for index := 0; index < 2; index++ {
		launch(enabled)
		enabled = true
	}
}`))
		requireOpenRoute(t, deriveLauncherCensus(t, fixture, catalogue...), serve)
	})

	t.Run("direct receiver projection stays measured", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`type Server struct{ Enabled bool }

func (server Server) launch() {
	if server.Enabled {
		shapes.Serve()
	}
}

func main() {
	Server{Enabled: true}.launch()
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusEnabledRoute {
			t.Fatalf("status = %s (%s)", census.Status, census.Reason)
		}
		site := launcherCertificateSite(t, census, serve)
		if values := launcherCertificateRouteValues(site); values[LauncherProofTrue] == 0 {
			t.Fatalf("direct receiver values = %v", values)
		}
	})

	t.Run("promoted receiver projection stays open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`type Inner struct{ Enabled bool }

func (inner Inner) launch() {
	if inner.Enabled {
		shapes.Serve()
	}
}

type Outer struct {
	Inner
	Enabled bool
}

func main() {
	Outer{Inner: Inner{Enabled: true}}.launch()
	Outer.launch(Outer{Inner: Inner{Enabled: true}})
}`))
		requireOpenRoute(t, deriveLauncherCensus(t, fixture, catalogue...), serve)
	})

	t.Run("interface dynamic types stay open", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`type Flag bool

func main() {
	var left any = true
	var right any = Flag(true)
	if left != right {
		shapes.Serve()
	}
}`))
		requireOpenRoute(t, deriveLauncherCensus(t, fixture, catalogue...), serve)
	})

	t.Run("dead double return retains later call edges", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func launch(enabled bool) {
	if enabled {
		shapes.Serve()
	}
}

func main() {
	launch(false)
	return
	return
	launch(true)
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		requireNegativeStatus(t, census, LauncherCensusAllDisabled)
		if launcherCertificateResidual(census, launcherCensusResidualUncoveredEdge) {
			t.Fatalf("dead traversal left an uncovered edge: %+v", census.Residuals)
		}
		site := launcherCertificateSite(t, census, serve)
		if len(site.Routes) != 2 {
			t.Fatalf("routes = %+v, want the live call and the dead-code cut", site.Routes)
		}
		for _, route := range site.Routes {
			if route.Value != LauncherProofFalse {
				t.Fatalf("dead-code route = %+v", route)
			}
		}
	})

	t.Run("distinct call sites retain separate evidence", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	if false {
		shapes.Serve()
	}
	if true {
		shapes.Serve()
	}
}`))
		census := deriveLauncherCensus(t, fixture, catalogue...)
		if census.Status != LauncherCensusEnabledRoute {
			t.Fatalf("status = %s (%s)", census.Status, census.Reason)
		}
		site := launcherCertificateSite(t, census, serve)
		if len(site.Routes) != 2 {
			t.Fatalf("declaration routes = %+v", site.Routes)
		}
		if len(census.CallSites) != 2 {
			t.Fatalf("call sites = %+v", census.CallSites)
		}
		spans := map[int]bool{}
		routes := 0
		for _, callSite := range census.CallSites {
			spans[callSite.Site.ByteStart] = true
			routes += callSite.Routes
			if callSite.Symbol != serve || callSite.Site.Digest == "" {
				t.Fatalf("call site evidence = %+v", callSite)
			}
		}
		if len(spans) != 2 || routes != 2 {
			t.Fatalf("call site spans/routes = %v/%d", spans, routes)
		}
	})

	t.Run("literal invocations are inventoried edges", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	func() { shapes.Serve() }()
	go func() { shapes.Serve() }()
	defer func() { shapes.Serve() }()
}`))
		graph, err := buildLauncherGraph(context.Background(),
			launcherPins(fixture, catalogue...), fixture.inventory, fixture.bundle)
		if err != nil {
			t.Fatalf("build launcher graph: %v", err)
		}
		kinds := map[string]bool{}
		for _, edge := range graph.Edges {
			if edge.Resolved && edge.Callee.Member == "func literal" {
				kinds[edge.Edge] = true
			}
		}
		for _, kind := range []string{launcherEdgeDirect, launcherEdgeGo, launcherEdgeDefer} {
			if !kinds[kind] {
				t.Fatalf("literal %s edge missing: %+v", kind, graph.Edges)
			}
		}
		census, err := DeriveRootedLauncherCensus(context.Background(),
			launcherPins(fixture, catalogue...), fixture.inventory, fixture.bundle)
		if err != nil {
			t.Fatalf("derive: %v", err)
		}
		if census.Status != LauncherCensusEnabledRoute {
			t.Fatalf("status = %s (%s); residuals=%+v", census.Status, census.Reason, census.Residuals)
		}
		if launcherCertificateResidual(census, launcherCensusResidualUncoveredEdge) {
			t.Fatalf("literal edges stayed uncovered: %+v", census.Residuals)
		}
	})

	t.Run("literal range iterator is an inventoried edge", func(t *testing.T) {
		fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	shapes.Ping()
	for range func(yield func(int) bool) {
	} {
	}
}`))
		graph, err := buildLauncherGraph(context.Background(),
			launcherPins(fixture, catalogue...), fixture.inventory, fixture.bundle)
		if err != nil {
			t.Fatalf("build launcher graph: %v", err)
		}
		found := false
		for _, edge := range graph.Edges {
			if edge.Resolved && edge.Edge == launcherEdgeRange && edge.Callee.Member == "func literal" {
				found = true
			}
		}
		if !found {
			t.Fatalf("literal range edge missing: %+v", graph.Edges)
		}
		census, err := DeriveRootedLauncherCensus(context.Background(),
			launcherPins(fixture, catalogue...), fixture.inventory, fixture.bundle)
		if err != nil {
			t.Fatalf("derive: %v", err)
		}
		if census.Status != LauncherCensusCompleteEmpty {
			t.Fatalf("status = %s (%s); residuals=%+v", census.Status, census.Reason, census.Residuals)
		}
		if launcherCertificateResidual(census, launcherCensusResidualUncoveredEdge) {
			t.Fatalf("literal range edge stayed uncovered: %+v", census.Residuals)
		}
	})
}

func TestRootedLauncherCensusCallSiteBudget(t *testing.T) {
	symbol := LauncherSymbol{Package: censusModule, Member: "Serve"}
	declaration := OperationDeclaration{Package: censusModule, Member: "Serve", File: "shapes.go", Digest: "sha256:serve", ByteStart: 1, ByteEnd: 10}
	graph := &launcherGraph{
		Sites: []launcherSite{{Symbol: symbol, Declaration: declaration}},
	}
	builder := &launcherGraphBuilder{
		graph: graph,
		siteIndex: map[string]int{
			launcherSiteKey(symbol, declaration): 0,
		},
		routeSeen: map[string]bool{},
	}
	target := launcherTarget{symbol: symbol, declaration: declaration}
	for index := 0; index <= launcherCensusMaxCallSites; index++ {
		builder.addIncoming(target, launcherIncoming{
			CallerPackage: censusModule + "/cmd/selected",
			CallerUnit:    "unit",
			Site: OperationCensusSite{
				Package: censusModule + "/cmd/selected", File: "cmd/selected/main.go",
				Digest: "sha256:call", ByteStart: index, ByteEnd: index + 1,
			},
			Edge: launcherEdgeDirect,
		})
	}
	if builder.limitErr == nil {
		t.Fatalf("call-site budget was not enforced at %d sites", launcherCensusMaxCallSites)
	}
	if len(graph.Sites[0].Incoming) != launcherCensusMaxCallSites {
		t.Fatalf("retained incoming rows = %d, want %d", len(graph.Sites[0].Incoming), launcherCensusMaxCallSites)
	}
}

func TestRootedLauncherCensusCatalogueIdentity(t *testing.T) {
	left := LauncherSymbol{Package: "example.test/shapes:bad", Receiver: "Config", Member: "Serve"}
	right := LauncherSymbol{Package: "example.test/shapes", Receiver: "bad:Config", Member: "Serve"}
	if left.key() == right.key() {
		t.Fatalf("ambiguous catalogue coordinates share a key: %q", left.key())
	}
	if left.validate() == nil || right.validate() == nil {
		t.Fatalf("malformed catalogue coordinates were admitted: %v / %v", left.validate(), right.validate())
	}
	valid := LauncherSymbol{Package: censusModule, Receiver: "Server", Pointer: true, Member: "Serve"}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid catalogue symbol rejected: %v", err)
	}

	fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() { shapes.Ping() }`))
	census, err := DeriveRootedLauncherCensus(context.Background(),
		launcherPins(fixture, LauncherSymbol{Package: censusModule, Receiver: "bad:Config", Member: "Serve"}),
		fixture.inventory, fixture.bundle)
	if err == nil {
		t.Fatal("malformed catalogue was admitted")
	}
	if census.Status != LauncherCensusOpen || census.Complete {
		t.Fatalf("malformed catalogue result = %s complete=%t", census.Status, census.Complete)
	}
}

func TestRootedLauncherCensusMissingEdge(t *testing.T) {
	fixture := newCensusFixture(t, censusGoMod, launcherGuardFiles(`func main() {
	enabled := false
	if enabled {
		shapes.Serve()
	}
}`))
	graph, err := buildLauncherGraph(context.Background(),
		launcherPins(fixture, launcherServeSymbols()...), fixture.inventory, fixture.bundle)
	if err != nil {
		t.Fatalf("build launcher graph: %v", err)
	}
	graph.Edges = append(graph.Edges, launcherCallEdge{
		CallerPackage: "example.test/missing",
		CallerUnit:    "example.test/missing:phantom@missing.go:1-2",
		Site: OperationCensusSite{
			Package: "example.test/missing", File: "missing.go",
			Digest: "sha256:missing", ByteStart: 1, ByteEnd: 2,
		},
		Callee:   OperationDeclaration{Package: "example.test/missing", Member: "phantom"},
		Edge:     launcherEdgeDirect,
		Resolved: true,
	})
	analysis := newLauncherAnalyzer(graph)
	analysis.run()
	sites, residuals, closed := analysis.certificates(graph)
	if closed {
		t.Fatal("uncovered call edge did not keep coverage open")
	}
	found := false
	for _, residual := range residuals {
		if residual.Kind == launcherCensusResidualUncoveredEdge {
			found = true
		}
	}
	if !found {
		t.Fatalf("uncovered edge residual absent: %+v", residuals)
	}
	status, reason := launcherCensusAggregate(sites, closed, residuals)
	if status != LauncherCensusOpen {
		t.Fatalf("uncovered edge status = %s (%s)", status, reason)
	}
	if len(sites) != 1 || len(sites[0].Routes) == 0 {
		t.Fatalf("measured cuts were not preserved: %+v", sites)
	}
}
