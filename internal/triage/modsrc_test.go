package triage

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func resetGoModCache(t *testing.T) {
	t.Helper()
	goModCacheOnce = sync.Once{}
	goModCacheDir = ""
	t.Cleanup(func() {
		goModCacheOnce = sync.Once{}
		goModCacheDir = ""
	})
}

func TestModuleSourcesResolve(t *testing.T) {
	ctx := context.Background()
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/dep/sub"},
	}}

	t.Run("vendored", func(t *testing.T) {
		repo := t.TempDir()
		coreFactsWriteFile(t, repo, "vendor/example.com/dep/dep.go", "package dep\n")
		graph := &ModuleGraph{
			Modules:  []Module{{Path: "example.com/dep", Version: "v1.2.3"}},
			Vendored: true,
		}
		sources := MaterializeAdvisoryModules(ctx, repo, t.TempDir(), graph, adv, false, nil)
		dir, version, ok := sources.Resolve("example.com/dep")
		if !ok {
			t.Fatalf("Resolve failed: %+v", sources)
		}
		if dir != filepath.Join(repo, "vendor", "example.com", "dep") || version != "v1.2.3" {
			t.Fatalf("Resolve = %q %q", dir, version)
		}
		if !sources.Vendored["example.com/dep"] {
			t.Fatalf("module not marked vendored: %+v", sources)
		}
	})

	t.Run("hermetic cache", func(t *testing.T) {
		cacheDir := t.TempDir()
		coreFactsWriteFile(t, cacheDir, "gomod/example.com/dep@v1.2.3/dep.go", "package dep\n")
		graph := &ModuleGraph{Modules: []Module{{Path: "example.com/dep", Version: "v1.2.3"}}}
		sources := MaterializeAdvisoryModules(ctx, t.TempDir(), cacheDir, graph, adv, false, nil)
		dir, version, ok := sources.Resolve("example.com/dep")
		if !ok {
			t.Fatalf("Resolve failed: %+v", sources)
		}
		wantDir := filepath.Join(cacheDir, "gomod", "example.com", "dep@v1.2.3")
		if dir != wantDir || version != "v1.2.3" {
			t.Fatalf("Resolve = %q %q, want %q", dir, version, wantDir)
		}
	})

	t.Run("global cache", func(t *testing.T) {
		globalRoot := t.TempDir()
		t.Setenv("GOMODCACHE", globalRoot)
		resetGoModCache(t)
		coreFactsWriteFile(t, globalRoot, "example.com/dep@v1.2.3/dep.go", "package dep\n")
		graph := &ModuleGraph{Modules: []Module{{Path: "example.com/dep", Version: "v1.2.3"}}}
		sources := MaterializeAdvisoryModules(ctx, t.TempDir(), t.TempDir(), graph, adv, false, nil)
		dir, version, ok := sources.Resolve("example.com/dep")
		if !ok {
			t.Fatalf("Resolve failed: %+v", sources)
		}
		wantDir := filepath.Join(globalRoot, "example.com", "dep@v1.2.3")
		if dir != wantDir || version != "v1.2.3" {
			t.Fatalf("Resolve = %q %q, want %q", dir, version, wantDir)
		}
		if GoModCache() != globalRoot {
			t.Fatalf("GoModCache = %q, want %q", GoModCache(), globalRoot)
		}
		// Resolve also probes the global cache when only a version is known.
		direct := &ModuleSources{Versions: map[string]string{"example.com/dep": "v1.2.3"}}
		if got, _, ok := direct.Resolve("example.com/dep"); !ok || got != wantDir {
			t.Fatalf("direct Resolve = %q %v, want %q", got, ok, wantDir)
		}
	})
}

func TestMaterializeAdvisoryModulesOffline(t *testing.T) {
	globalRoot := t.TempDir()
	t.Setenv("GOMODCACHE", globalRoot)
	resetGoModCache(t)

	const modPath = "example.com/izyan-test-missing-module"
	repo := t.TempDir()
	cacheDir := t.TempDir()
	graph := &ModuleGraph{Modules: []Module{{Path: modPath, Version: "v1.0.0"}}}
	adv := &Advisory{Affected: []AffectedPackage{{Ecosystem: "Go", Package: modPath + "/subpkg"}}}
	var logs []string
	sources := MaterializeAdvisoryModules(context.Background(), repo, cacheDir, graph, adv, false, func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	})
	if sources == nil {
		t.Fatal("MaterializeAdvisoryModules returned nil")
	}
	if _, ok := sources.Dirs[modPath]; ok {
		t.Fatalf("missing module was recorded: %+v", sources.Dirs)
	}
	if _, _, ok := sources.Resolve(modPath); ok {
		t.Fatalf("Resolve succeeded for a missing module: %+v", sources)
	}
	if len(logs) == 0 || !strings.Contains(strings.Join(logs, "\n"), "module source unavailable") {
		t.Fatalf("logs = %v, want an unavailable-source skip", logs)
	}
}

func TestMaterializeFixedVersions(t *testing.T) {
	globalRoot := t.TempDir()
	t.Setenv("GOMODCACHE", globalRoot)
	resetGoModCache(t)

	const modPath = "example.com/fixedmod"
	cacheDir := t.TempDir()
	fixed := "v1.2.0"
	fixedDir := moduleCacheDir(filepath.Join(cacheDir, "gomod"), modPath, fixed)
	if fixedDir == "" {
		t.Fatal("moduleCacheDir returned an empty path")
	}
	writeLeanTriageFile(t, fixedDir, "lib.go", "package fixedmod\n\nfunc Gated() {}\n")

	graph := &ModuleGraph{Modules: []Module{{Path: modPath, Version: "v1.0.0"}}}
	adv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   modPath,
		Intervals: []VersionInterval{{Introduced: "0", Fixed: fixed}},
		Symbols:   []string{"Gated"},
	}}}
	sources := &ModuleSources{Dirs: map[string]string{}, Versions: map[string]string{}}
	MaterializeFixedVersions(context.Background(), t.TempDir(), cacheDir, graph, adv, sources, false, nil)
	dir, version, ok := sources.FixedDir(modPath)
	if !ok || dir != fixedDir || version != fixed {
		t.Fatalf("FixedDir = (%q, %q, %t), want (%q, %q, true)", dir, version, ok, fixedDir, fixed)
	}

	// A fixed release that is neither in the hermetic cache nor downloadable
	// offline is logged and left unrecorded; it never fails the run.
	missingPath := "example.com/nofixmod"
	missingGraph := &ModuleGraph{Modules: []Module{{Path: missingPath, Version: "v1.0.0"}}}
	missingAdv := &Advisory{Affected: []AffectedPackage{{
		Ecosystem: "Go",
		Package:   missingPath,
		Intervals: []VersionInterval{{Introduced: "0", Fixed: "v2.0.0"}},
	}}}
	missingSources := &ModuleSources{}
	var logs []string
	MaterializeFixedVersions(context.Background(), t.TempDir(), cacheDir, missingGraph, missingAdv, missingSources, false, func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	})
	if _, _, ok := missingSources.FixedDir(missingPath); ok {
		t.Fatalf("missing fixed source was recorded: %+v", missingSources.FixedDirs)
	}
	if len(missingSources.FixedDirs) != 0 {
		t.Fatalf("missing fixed source populated FixedDirs: %+v", missingSources.FixedDirs)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "fixed module source unavailable") {
		t.Fatalf("logs = %v, want an unavailable fixed-source skip", logs)
	}
}

func TestModuleSourcesNilAndEmpty(t *testing.T) {
	var nilSources *ModuleSources
	if _, _, ok := nilSources.Resolve("example.com/dep"); ok {
		t.Fatal("nil sources resolved a module")
	}
	empty := MaterializeAdvisoryModules(context.Background(), t.TempDir(), "", nil, nil, false, nil)
	if empty == nil {
		t.Fatal("MaterializeAdvisoryModules(nil) returned nil")
	}
	if _, _, ok := empty.Resolve("example.com/dep"); ok {
		t.Fatal("empty sources resolved a module")
	}
}

func TestMaterializeInstalledReleases(t *testing.T) {
	globalRoot := t.TempDir()
	t.Setenv("GOMODCACHE", globalRoot)
	resetGoModCache(t)

	const safeMod = "example.com/releasemod"
	const affectedMod = "example.com/affectedmod"
	const missingMod = "example.com/missingrelease"
	cacheDir := t.TempDir()

	safeVersion := "v1.3.0"
	safeDir := moduleCacheDir(filepath.Join(cacheDir, "gomod"), safeMod, safeVersion)
	if safeDir == "" {
		t.Fatal("moduleCacheDir returned an empty path")
	}
	writeLeanTriageFile(t, safeDir, "lib.go", "package releasemod\n\nfunc Same() {}\n")
	affectedDir := moduleCacheDir(filepath.Join(cacheDir, "gomod"), affectedMod, "v1.0.0")
	if affectedDir == "" {
		t.Fatal("moduleCacheDir returned an empty path")
	}
	writeLeanTriageFile(t, affectedDir, "lib.go", "package affectedmod\n\nfunc Same() {}\n")
	writeLeanTriageFile(t, moduleCacheDir(filepath.Join(cacheDir, "gomod"), missingMod, "v1.2.0"), "lib.go", "package missingrelease\n")

	graph := &ModuleGraph{Vendored: true, Modules: []Module{
		{Path: safeMod, Version: safeVersion},
		{Path: affectedMod, Version: "v1.0.0"},
		{Path: missingMod, Version: "v1.3.0"},
	}}
	adv := &Advisory{Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: safeMod, Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}}},
		{Ecosystem: "Go", Package: affectedMod, Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}}},
		{Ecosystem: "Go", Package: missingMod, Intervals: []VersionInterval{{Introduced: "0", Fixed: "v1.2.0"}}},
	}}
	sources := &ModuleSources{Dirs: map[string]string{}, Versions: map[string]string{}}
	var logs []string
	MaterializeInstalledReleases(context.Background(), cacheDir, graph, adv, sources, false, func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	})

	dir, ok := sources.ReleaseDir(safeMod, safeVersion)
	if !ok || dir != safeDir {
		t.Fatalf("ReleaseDir = (%q, %t), want (%q, true)", dir, ok, safeDir)
	}
	if got := sources.ReleaseDirs[safeMod+"@"+safeVersion]; got != safeDir {
		t.Fatalf("ReleaseDirs key = %q, want the exact module@version key", got)
	}
	// The published copy of an affected version is recorded too: the
	// precondition form binds an advisory-named callable the vendor tree
	// pruned to it, while the release form still needs the not-affected
	// version fact before it compares.
	if dir, ok := sources.ReleaseDir(affectedMod, "v1.0.0"); !ok || dir != affectedDir {
		t.Fatalf("ReleaseDir(affected) = (%q, %t), want (%q, true)", dir, ok, affectedDir)
	}
	if _, ok := sources.ReleaseDir(missingMod, "v1.0.0"); ok {
		t.Fatal("a version the product does not select was recorded")
	}
	if _, ok := sources.ReleaseDir(missingMod, "v1.2.0"); ok {
		t.Fatal("a wrong-version published source was recorded")
	}
	if !strings.Contains(strings.Join(logs, "\n"), "installed release source unavailable") {
		t.Fatalf("logs = %v, want an unavailable installed-release skip", logs)
	}
	// The published release is never the product's installed or fixed source.
	if _, _, ok := sources.Resolve(safeMod); ok {
		t.Fatalf("release source leaked into Resolve: %+v", sources)
	}
	if len(sources.Dirs) != 0 || len(sources.FixedDirs) != 0 {
		t.Fatalf("release source leaked into Dirs/FixedDirs: %+v", sources)
	}
	sources.ReleaseDirs["example.com/broken@v1.0.0"] = filepath.Join(t.TempDir(), "gone")
	if _, ok := sources.ReleaseDir("example.com/broken", "v1.0.0"); ok {
		t.Fatal("an unreadable release directory was accepted")
	}
	var nilSources *ModuleSources
	if _, ok := nilSources.ReleaseDir(safeMod, safeVersion); ok {
		t.Fatal("nil sources resolved a release")
	}

	// Only a vendored snapshot has a vendor side to compare.
	nonVendored := &ModuleGraph{Modules: graph.Modules}
	other := &ModuleSources{}
	MaterializeInstalledReleases(context.Background(), cacheDir, nonVendored, adv, other, false, nil)
	if len(other.ReleaseDirs) != 0 {
		t.Fatalf("non-vendored graph materialized releases: %+v", other.ReleaseDirs)
	}
}
