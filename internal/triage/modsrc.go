package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/module"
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
