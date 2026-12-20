package harness

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DiscoverMainPackages walks the root Go module at repoDir and returns sorted
// Go package patterns (e.g. ".", "./cmd/server") for every directory that
// contains a non-test `package main` source file. It skips .git, vendor,
// testdata, node_modules, editor dirs, and nested sub-modules (directories
// containing their own go.mod).
func DiscoverMainPackages(repoDir string) []string {
	repoDir = strings.TrimSpace(repoDir)
	if repoDir == "" {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(repoDir); err == nil {
		repoDir = resolved
	}
	fset := token.NewFileSet()
	mainDirs := map[string]bool{}

	_ = filepath.WalkDir(repoDir, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if skipDirs[name] || name == "testdata" {
				return filepath.SkipDir
			}
			if p != repoDir {
				if _, sErr := os.Stat(filepath.Join(p, "go.mod")); sErr == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		dir := filepath.Dir(p)
		if mainDirs[dir] {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.PackageClauseOnly)
		if err != nil || f == nil || f.Name == nil {
			return nil
		}
		if f.Name.Name == "main" {
			mainDirs[dir] = true
		}
		return nil
	})

	if len(mainDirs) == 0 {
		return nil
	}
	out := make([]string, 0, len(mainDirs))
	for dir := range mainDirs {
		rel, err := filepath.Rel(repoDir, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		rel = filepath.ToSlash(rel)
		if rel == "." || rel == "" {
			out = append(out, ".")
		} else {
			out = append(out, "./"+strings.TrimPrefix(rel, "./"))
		}
	}
	sort.Strings(out)
	return out
}

// ResolveBinaryMainPattern maps a BinaryRecord.MainPath (e.g.
// "example.com/app/cmd/server") into a repo-relative Go package pattern
// ("./cmd/server" or ".") when it belongs to mainModule and exists in repoDir
// without crossing a nested go.mod boundary. Returns "" if unresolved (for
// example "command-line-arguments" or a different module).
func ResolveBinaryMainPattern(repoDir, mainModule, binaryMainPath string) string {
	repoDir = strings.TrimSpace(repoDir)
	mainModule = strings.TrimSpace(mainModule)
	binaryMainPath = strings.TrimSpace(binaryMainPath)
	if repoDir == "" || mainModule == "" || binaryMainPath == "" || binaryMainPath == "command-line-arguments" {
		return ""
	}
	var rel string
	switch {
	case binaryMainPath == mainModule:
		rel = "."
	case strings.HasPrefix(binaryMainPath, mainModule+"/"):
		rel = strings.TrimPrefix(binaryMainPath, mainModule+"/")
	default:
		return ""
	}
	targetDir := repoDir
	if rel != "." {
		cleanRel := filepath.Clean(filepath.FromSlash(rel))
		if cleanRel == "." || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			return ""
		}
		targetDir = filepath.Join(repoDir, cleanRel)
		// Refuse to cross a nested go.mod boundary between repoDir and targetDir.
		cur := targetDir
		for cur != repoDir && cur != filepath.Dir(cur) {
			if _, err := os.Stat(filepath.Join(cur, "go.mod")); err == nil {
				return ""
			}
			cur = filepath.Dir(cur)
		}
		rel = filepath.ToSlash(cleanRel)
	}
	st, err := os.Stat(targetDir)
	if err != nil || !st.IsDir() {
		return ""
	}
	if rel == "." {
		return "."
	}
	return "./" + rel
}

// ResolveBinaryMainPatterns returns repo-relative target package patterns when
// every matched binary resolves cleanly to a package inside repoDir. If any
// binary is unresolved (e.g. "command-line-arguments"), it returns nil so the
// analyzer conservatively keeps the full repository scope.
func ResolveBinaryMainPatterns(repoDir, mainModule string, bins []BinaryRecord) []string {
	if len(bins) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, b := range bins {
		pat := ResolveBinaryMainPattern(repoDir, mainModule, b.MainPath)
		if pat == "" {
			return nil
		}
		if !seen[pat] {
			seen[pat] = true
			out = append(out, pat)
		}
	}
	sort.Strings(out)
	return out
}

// NormalizeTargetPackagePatterns canonicalizes user-supplied target package
// patterns (e.g. "cmd/api", "./cmd/api", "example.com/app/cmd/api", ".") into
// deduplicated Go package patterns suitable for `go list` and `govulncheck`.
func NormalizeTargetPackagePatterns(mainModule string, raw []string) []string {
	mainModule = strings.TrimSpace(mainModule)
	seen := map[string]bool{}
	var out []string
	for _, item := range raw {
		p := strings.TrimSpace(item)
		if p == "" {
			continue
		}
		p = filepath.ToSlash(p)
		if mainModule != "" {
			if p == mainModule {
				p = "."
			} else if strings.HasPrefix(p, mainModule+"/") {
				p = "./" + strings.TrimPrefix(p, mainModule+"/")
			}
		}
		if p != "." && !strings.HasPrefix(p, "./") && !strings.HasPrefix(p, "../") && !strings.Contains(strings.SplitN(p, "/", 2)[0], ".") {
			p = "./" + strings.TrimPrefix(p, "/")
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// resolveScopedRootDirs expands target package patterns (e.g. "./cmd/api",
// "./cmd/...", ".") into the complete syntactic first-party directory closure
// across ALL build tags (so build-tag-gated imports inside scoped packages are
// never missed, while unshipped sibling entrypoints like ./cmd/admin are
// cleanly excluded).
//
// Returns (dirs, true) on a complete, unambiguous closure. If any pattern
// cannot be resolved cleanly or a parse error occurs, returns (nil, false) so
// callers conservatively fall back to scanning the full repository.
func resolveScopedRootDirs(repoDir, mainMod string, patterns []string, pkgByPath map[string]goListPkg) (map[string]bool, bool) {
	if len(patterns) == 0 || strings.TrimSpace(repoDir) == "" || strings.TrimSpace(mainMod) == "" {
		return nil, false
	}
	if resolved, err := filepath.EvalSymlinks(repoDir); err == nil {
		repoDir = resolved
	}

	seeds := map[string]bool{}
	addDir := func(dir string) {
		if dir == "" {
			return
		}
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			dir = resolved
		}
		if dir != repoDir && !strings.HasPrefix(dir, repoDir+string(filepath.Separator)) {
			return
		}
		seeds[dir] = true
	}

	for _, pat := range patterns {
		p := strings.TrimSpace(filepath.ToSlash(pat))
		if p == "" {
			continue
		}
		if p == "./..." || p == "..." {
			// Full-repo pattern — no narrowing.
			return nil, false
		}
		recursive := false
		if strings.HasSuffix(p, "/...") {
			recursive = true
			p = strings.TrimSuffix(p, "/...")
		}
		if p == mainMod {
			p = "."
		} else if strings.HasPrefix(p, mainMod+"/") {
			p = strings.TrimPrefix(p, mainMod+"/")
		}
		p = strings.TrimPrefix(p, "./")
		var baseDir string
		if p == "" || p == "." {
			baseDir = repoDir
		} else {
			clean := filepath.Clean(filepath.FromSlash(p))
			if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
				return nil, false
			}
			baseDir = filepath.Join(repoDir, clean)
		}
		st, err := os.Stat(baseDir)
		if err != nil || !st.IsDir() {
			return nil, false
		}
		if !recursive {
			addDir(baseDir)
			continue
		}
		walkErr := filepath.WalkDir(baseDir, func(curr string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if !d.IsDir() {
				return nil
			}
			name := d.Name()
			if skipDirs[name] || name == "testdata" {
				return filepath.SkipDir
			}
			if curr != repoDir {
				if _, sErr := os.Stat(filepath.Join(curr, "go.mod")); sErr == nil {
					return filepath.SkipDir
				}
			}
			addDir(curr)
			return nil
		})
		if walkErr != nil {
			return nil, false
		}
	}

	// Also seed any root-module package directories already returned by go list.
	for impPath, p := range pkgByPath {
		if p.Dir == "" {
			continue
		}
		if impPath == mainMod || strings.HasPrefix(impPath, mainMod+"/") {
			addDir(p.Dir)
		}
	}
	if len(seeds) == 0 {
		return nil, false
	}

	// BFS over all non-test .go files in visited dirs (all build tags) to
	// include every root-module package transitively imported under any tag.
	visited := map[string]bool{}
	queue := make([]string, 0, len(seeds))
	for dir := range seeds {
		visited[dir] = true
		queue = append(queue, dir)
	}
	sort.Strings(queue)

	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, false
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			imps, _, pErr := parseFileImportsAndLinkname(filepath.Join(dir, name), nil)
			if pErr != nil {
				return nil, false
			}
			for _, imp := range imps {
				var targetDir string
				if imp == mainMod {
					targetDir = repoDir
				} else if strings.HasPrefix(imp, mainMod+"/") {
					rel := strings.TrimPrefix(imp, mainMod+"/")
					clean := filepath.Clean(filepath.FromSlash(rel))
					if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
						continue
					}
					targetDir = filepath.Join(repoDir, clean)
				} else {
					continue
				}
				if resolved, err := filepath.EvalSymlinks(targetDir); err == nil {
					targetDir = resolved
				}
				if visited[targetDir] {
					continue
				}
				st, sErr := os.Stat(targetDir)
				if sErr != nil || !st.IsDir() {
					// Could be a nested submodule or missing dir — keep conservative.
					continue
				}
				visited[targetDir] = true
				queue = append(queue, targetDir)
			}
		}
	}
	return visited, true
}
