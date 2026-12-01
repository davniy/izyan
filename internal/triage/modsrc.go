package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

const (
	goModCacheDetectTimeout = 10 * time.Second
	goModDownloadTimeout    = 90 * time.Second
)

var (
	goModCacheOnce sync.Once
	goModCacheDir  string
)

// GoModCache returns the Go module cache root: $GOMODCACHE, $GOPATH/pkg/mod,
// `go env GOMODCACHE`, or $HOME/go/pkg/mod, in that order. The lookup runs at
// most once per process.
func GoModCache() string {
	goModCacheOnce.Do(func() {
		goModCacheDir = detectGoModCache()
	})
	return goModCacheDir
}

func detectGoModCache() string {
	if dir := strings.TrimSpace(os.Getenv("GOMODCACHE")); dir != "" {
		return dir
	}
	if gopath := strings.TrimSpace(os.Getenv("GOPATH")); gopath != "" {
		if idx := strings.IndexByte(gopath, os.PathListSeparator); idx >= 0 {
			gopath = gopath[:idx]
		}
		if gopath != "" {
			return filepath.Join(gopath, "pkg", "mod")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), goModCacheDetectTimeout)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "go", "env", "GOMODCACHE").Output(); err == nil {
		if dir := strings.TrimSpace(string(out)); dir != "" {
			return dir
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, "go", "pkg", "mod")
}

// Resolve returns the readable source directory and pinned version of a
// dependency module. Directories recorded by MaterializeAdvisoryModules win;
// when only a version is known the global module cache is probed by its
// escaped directory name. The vendor tree is recorded as an ordinary Dir.
func (s *ModuleSources) Resolve(modPath string) (dir, version string, ok bool) {
	if s == nil || strings.TrimSpace(modPath) == "" {
		return "", "", false
	}
	if recorded := strings.TrimSpace(s.Dirs[modPath]); recorded != "" {
		if isSourceDir(recorded) {
			return recorded, s.Versions[modPath], true
		}
	}
	version = strings.TrimSpace(s.Versions[modPath])
	if version == "" {
		return "", "", false
	}
	if candidate := moduleCacheDir(GoModCache(), modPath, version); candidate != "" && isSourceDir(candidate) {
		return candidate, version, true
	}
	return "", "", false
}

// FixedDir returns the readable source directory and version of the first
// fixed release recorded for modPath.
func (s *ModuleSources) FixedDir(modPath string) (dir, version string, ok bool) {
	if s == nil {
		return "", "", false
	}
	modPath = strings.TrimSpace(modPath)
	if modPath == "" {
		return "", "", false
	}
	recorded := strings.TrimSpace(s.FixedDirs[modPath])
	if recorded == "" || !isSourceDir(recorded) {
		return "", "", false
	}
	return recorded, strings.TrimSpace(s.FixedVersions[modPath]), true
}

// ReleaseDir returns the readable source directory of the published release
// module@version materialized for this run. The lookup is keyed by the exact
// selected version: a published copy of another version is not the installed
// release.
func (s *ModuleSources) ReleaseDir(module, version string) (string, bool) {
	if s == nil {
		return "", false
	}
	module = strings.TrimSpace(module)
	version = strings.TrimSpace(version)
	if module == "" || version == "" {
		return "", false
	}
	recorded := strings.TrimSpace(s.ReleaseDirs[module+"@"+version])
	if recorded == "" || !isSourceDir(recorded) {
		return "", false
	}
	return recorded, true
}

// MaterializeAdvisoryModules finds the source of every advisory Go package
// that maps to a module in the product graph. It tries the snapshot's vendor
// tree, the hermetic cache under <cacheDir>/gomod, and the global Go module
// cache; with download it may run `go mod download` into the hermetic cache.
// It never fails: unresolved modules are logged and omitted.
func MaterializeAdvisoryModules(ctx context.Context, repo, cacheDir string, g *ModuleGraph, adv *Advisory, download bool, log func(format string, args ...any)) *ModuleSources {
	sources := &ModuleSources{
		Vendored: map[string]bool{},
		Dirs:     map[string]string{},
		Versions: map[string]string{},
	}
	if g == nil || adv == nil {
		return sources
	}
	logf := func(format string, args ...any) {
		if log != nil {
			log(format, args...)
		}
	}
	seen := map[string]bool{}
	for _, p := range adv.GoPackages() {
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" {
			continue
		}
		m, ok := advisoryModuleFor(g, pkg)
		if !ok || seen[m.Path] {
			continue
		}
		seen[m.Path] = true

		if g.Vendored {
			vendorDir := filepath.Join(repo, "vendor", filepath.FromSlash(m.Path))
			if isSourceDir(vendorDir) {
				sources.Vendored[m.Path] = true
				sources.Dirs[m.Path] = vendorDir
				sources.Versions[m.Path] = m.Version
				continue
			}
		}
		if cacheDir != "" {
			if dir := moduleCacheDir(filepath.Join(cacheDir, "gomod"), m.Path, m.Version); dir != "" && isSourceDir(dir) {
				sources.Dirs[m.Path] = dir
				sources.Versions[m.Path] = m.Version
				continue
			}
		}
		if dir := moduleCacheDir(GoModCache(), m.Path, m.Version); dir != "" && isSourceDir(dir) {
			sources.Dirs[m.Path] = dir
			sources.Versions[m.Path] = m.Version
			continue
		}
		if download && cacheDir != "" {
			dir, err := downloadModule(ctx, cacheDir, m.Path, m.Version)
			if err == nil && dir != "" {
				sources.Dirs[m.Path] = dir
				sources.Versions[m.Path] = m.Version
				continue
			}
			if err != nil {
				logf("triage: module source unavailable for %s@%s: %v", m.Path, m.Version, err)
				continue
			}
		}
		logf("triage: module source unavailable for %s@%s; rerun with --download-modules", m.Path, m.Version)
	}
	return sources
}

// MaterializeFixedVersions finds the source of the first fixed release the
// advisory names for every affected advisory module in the product graph. The
// target is the smallest `fixed` semver above the installed version. It uses
// the hermetic cache first, then the global module cache; with download it may
// fetch into <cacheDir>/gomod. It never fails: an unavailable fixed release is
// logged and left unrecorded.
func MaterializeFixedVersions(ctx context.Context, repo, cacheDir string, g *ModuleGraph, adv *Advisory, src *ModuleSources, download bool, log func(format string, args ...any)) {
	if g == nil || adv == nil || src == nil {
		return
	}
	logf := func(format string, args ...any) {
		if log != nil {
			log(format, args...)
		}
	}
	targets := map[string]string{}
	for _, p := range adv.GoPackages() {
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" {
			continue
		}
		m, ok := advisoryModuleFor(g, pkg)
		if !ok || m.Path == "" {
			continue
		}
		if ClassifyVersion(adv, pkg, m.Version) != VersionAffected {
			continue
		}
		fixed := fixedReleaseFor(adv, g, m.Path, m.Version)
		if fixed == "" {
			continue
		}
		if prev, found := targets[m.Path]; !found || semver.Compare(fixed, prev) < 0 {
			targets[m.Path] = fixed
		}
	}
	if len(targets) == 0 {
		return
	}
	modules := make([]string, 0, len(targets))
	for module := range targets {
		modules = append(modules, module)
	}
	sort.Strings(modules)
	for _, module := range modules {
		fixed := targets[module]
		if _, _, ok := src.FixedDir(module); ok {
			continue
		}
		dir, err := materializedModuleSource(ctx, cacheDir, module, fixed, download)
		if err != nil {
			logf("triage: fixed module source unavailable for %s@%s: %v", module, fixed, err)
			continue
		}
		if dir == "" {
			logf("triage: fixed module source unavailable for %s@%s; rerun with --download-modules", module, fixed)
			continue
		}
		if src.FixedDirs == nil {
			src.FixedDirs = map[string]string{}
		}
		if src.FixedVersions == nil {
			src.FixedVersions = map[string]string{}
		}
		src.FixedDirs[module] = dir
		src.FixedVersions[module] = fixed
	}
}

// MaterializeInstalledReleases finds the published source of the installed
// release of every advisory module of a vendored product graph. The "release
// not affected" form compares it for a version the advisory classifies as not
// affected; the precondition form binds an advisory-named callable to it for
// any version, because `go mod vendor` keeps only the packages the product
// imports. The published copy comes only from the hermetic cache, the global
// module cache, or a download into <cacheDir>/gomod: never from the vendor
// tree, the advisory module sources or a replacement. It never fails: an
// unavailable release is logged and left unrecorded, and the observation
// reports it as unknown.
func MaterializeInstalledReleases(ctx context.Context, cacheDir string, g *ModuleGraph, adv *Advisory, src *ModuleSources, download bool, log func(format string, args ...any)) {
	if g == nil || adv == nil || src == nil || !g.Vendored {
		return
	}
	logf := func(format string, args ...any) {
		if log != nil {
			log(format, args...)
		}
	}
	targets := map[string]string{}
	for _, p := range adv.GoPackages() {
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" {
			continue
		}
		m, ok := advisoryModuleFor(g, pkg)
		if !ok || m.Path == "" || strings.TrimSpace(m.Version) == "" {
			continue
		}
		targets[m.Path] = strings.TrimSpace(m.Version)
	}
	if len(targets) == 0 {
		return
	}
	modules := make([]string, 0, len(targets))
	for module := range targets {
		modules = append(modules, module)
	}
	sort.Strings(modules)
	for _, module := range modules {
		version := targets[module]
		if _, ok := src.ReleaseDir(module, version); ok {
			continue
		}
		dir, err := publishedReleaseDir(ctx, cacheDir, module, version, download)
		if err != nil {
			logf("triage: installed release source unavailable for %s@%s: %v", module, version, err)
			continue
		}
		if src.ReleaseDirs == nil {
			src.ReleaseDirs = map[string]string{}
		}
		src.ReleaseDirs[module+"@"+version] = dir
	}
}

// publishedReleaseDir returns the readable source directory of module@version
// as published: the hermetic cache first, then the global module cache, then a
// download into the hermetic cache when downloads are enabled.
func publishedReleaseDir(ctx context.Context, cacheDir, module, version string, download bool) (string, error) {
	module = strings.TrimSpace(module)
	version = strings.TrimSpace(version)
	if module == "" || version == "" {
		return "", fmt.Errorf("published release needs a module and a version")
	}
	dir, err := materializedModuleSource(ctx, cacheDir, module, version, download)
	if err != nil {
		return "", err
	}
	if dir == "" {
		return "", fmt.Errorf("published release %s@%s is unavailable; rerun with --download-modules", module, version)
	}
	return dir, nil
}

// materializedModuleSource is the shared cache acquisition: <cacheDir>/gomod,
// then the global Go module cache, then one download into the hermetic cache
// only when downloads are enabled and a hermetic cache exists.
func materializedModuleSource(ctx context.Context, cacheDir, module, version string, download bool) (string, error) {
	if cacheDir != "" {
		if candidate := moduleCacheDir(filepath.Join(cacheDir, "gomod"), module, version); candidate != "" && isSourceDir(candidate) {
			return candidate, nil
		}
	}
	if candidate := moduleCacheDir(GoModCache(), module, version); candidate != "" && isSourceDir(candidate) {
		return candidate, nil
	}
	if !download || cacheDir == "" {
		return "", nil
	}
	return downloadModule(ctx, cacheDir, module, version)
}

// fixedReleaseFor returns the smallest `fixed` semver above installed across
// the advisory entries provided by module. Only an entry that classifies the
// installed version as affected contributes: without that fact there is no
// "first fixed release after this version".
func fixedReleaseFor(adv *Advisory, g *ModuleGraph, module, installed string) string {
	installedV := semverVersion(installed)
	if adv == nil || installedV == "" {
		return ""
	}
	best := ""
	for _, p := range adv.GoPackages() {
		if !affectedPackageProvidedBy(p, g, module) {
			continue
		}
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" {
			continue
		}
		if ClassifyVersion(adv, pkg, installed) != VersionAffected {
			continue
		}
		for _, iv := range p.Intervals {
			fixed := semverVersion(iv.Fixed)
			if fixed == "" || semver.Compare(fixed, installedV) <= 0 {
				continue
			}
			if best == "" || semver.Compare(fixed, best) < 0 {
				best = fixed
			}
		}
	}
	return best
}

// affectedPackageProvidedBy reports whether an advisory Go entry names module
// itself or a package inside it.
func affectedPackageProvidedBy(p AffectedPackage, g *ModuleGraph, module string) bool {
	if module == "" {
		return false
	}
	keys := make([]string, 0, 1+len(p.ImportPaths))
	keys = append(keys, strings.TrimSpace(p.Package))
	for _, ip := range p.ImportPaths {
		keys = append(keys, strings.TrimSpace(ip))
	}
	for _, key := range keys {
		if key == "" {
			continue
		}
		// The module graph resolves a package path to the longest module that
		// provides it, which keeps a nested module distinct from its parent.
		if m, ok := advisoryModuleFor(g, key); ok {
			if m.Path == module {
				return true
			}
			continue
		}
		if key == module || strings.HasPrefix(key, module+"/") {
			return true
		}
	}
	return false
}

// semverVersion returns v with a leading "v" when it is valid semantic-version
// syntax. Build metadata such as +incompatible is preserved: the module cache
// and go mod download need the exact Go version spelling.
func semverVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return ""
	}
	return v
}

// advisoryModuleFor resolves an advisory package (possibly a subpackage) to
// the selected module that provides it: exact path first, then the longest
// module-path prefix.
func advisoryModuleFor(g *ModuleGraph, pkg string) (Module, bool) {
	if g == nil || pkg == "" {
		return Module{}, false
	}
	if m, ok := g.Lookup(pkg); ok {
		return m, true
	}
	var best Module
	found := false
	for _, m := range g.Modules {
		if m.Path == "" || !strings.HasPrefix(pkg, m.Path+"/") {
			continue
		}
		if !found || len(m.Path) > len(best.Path) {
			best = m
			found = true
		}
	}
	return best, found
}

// moduleCacheDir is <cache>/<escaped path>@<escaped version>, the layout of
// the Go module cache. An unescapable path or version yields "".
func moduleCacheDir(cache, modPath, version string) string {
	cache = strings.TrimSpace(cache)
	version = strings.TrimSpace(version)
	if cache == "" || modPath == "" || version == "" {
		return ""
	}
	escapedPath, err := module.EscapePath(modPath)
	if err != nil {
		return ""
	}
	escapedVersion, err := module.EscapeVersion(version)
	if err != nil {
		return ""
	}
	return filepath.Join(cache, escapedPath+"@"+escapedVersion)
}

func isSourceDir(dir string) bool {
	if dir == "" {
		return false
	}
	info, err := os.Stat(dir)
	return err == nil && info.IsDir()
}

func downloadModule(ctx context.Context, cacheDir, modPath, version string) (string, error) {
	tmp, err := os.MkdirTemp("", "izyan-module-*")
	if err != nil {
		return "", fmt.Errorf("create temp module dir: %w", err)
	}
	defer os.RemoveAll(tmp)

	cacheRoot, err := filepath.Abs(filepath.Join(cacheDir, "gomod"))
	if err != nil {
		return "", fmt.Errorf("resolve module cache: %w", err)
	}
	gopathRoot, err := filepath.Abs(filepath.Join(cacheDir, "gopath"))
	if err != nil {
		return "", fmt.Errorf("resolve gopath: %w", err)
	}

	dlCtx, cancel := context.WithTimeout(ctx, goModDownloadTimeout)
	defer cancel()
	cmd := exec.CommandContext(dlCtx, "go", "mod", "download", "-json", modPath+"@"+version)
	cmd.Dir = tmp
	cmd.Env = mergeEnv(os.Environ(), [][2]string{
		{"GOFLAGS", ""},
		{"GOWORK", "off"},
		{"GO111MODULE", "on"},
		{"GOMODCACHE", cacheRoot},
		{"GOPATH", gopathRoot},
		{"GOTOOLCHAIN", "local"},
	})
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		if detail != "" {
			return "", fmt.Errorf("%v: %s", err, detail)
		}
		return "", err
	}
	var payload struct {
		Dir   string
		Error string
	}
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		return "", fmt.Errorf("decode go mod download output: %w", err)
	}
	if payload.Error != "" {
		return "", fmt.Errorf("%s", payload.Error)
	}
	if payload.Dir == "" {
		return "", fmt.Errorf("go mod download returned no directory")
	}
	return payload.Dir, nil
}

// mergeEnv overlays overrides on base without leaving duplicate keys behind:
// a duplicate would make the effective value depend on the OS's env handling.
func mergeEnv(base []string, overrides [][2]string) []string {
	skip := make(map[string]bool, len(overrides))
	for _, kv := range overrides {
		skip[kv[0]] = true
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		key := kv
		if idx := strings.IndexByte(kv, '='); idx >= 0 {
			key = kv[:idx]
		}
		if skip[key] {
			continue
		}
		out = append(out, kv)
	}
	for _, kv := range overrides {
		out = append(out, kv[0]+"="+kv[1])
	}
	return out
}
