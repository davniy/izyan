package triage

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Shipped is the measured first-party surface of the product: the directories
// of the root module reachable from every package main directory (L2, the
// syntactic union over build tags). nil, incomplete or rootless measurements
// leave first_party unrestricted.
type Shipped struct {
	// Roots are the main-package directories, slash-relative and sorted.
	Roots []string
	// Dirs is the closure: every slash-relative directory that ships.
	Dirs map[string]bool
	// Complete is false when any part of the discovery could not be measured.
	// An incomplete closure never restricts a measurement.
	Complete       bool
	UnknownReasons []string
	// outside is the sorted first-party directory set the closure excludes,
	// recorded while walking the root module.
	outside []string
}

// Restricted reports whether the measurement narrows first_party: it must be
// complete and have at least one main-package root.
func (s *Shipped) Restricted() bool {
	return s != nil && s.Complete && len(s.Roots) > 0
}

// ProductShape names the case shape the measurement established.
func (s *Shipped) ProductShape() string {
	if s.Restricted() {
		return "application"
	}
	return "library_or_unknown"
}

// OutsideDirs returns the sorted first-party directories the closure excludes.
func (s Shipped) OutsideDirs() []string {
	return append([]string(nil), s.outside...)
}

// ShippedPackages measures the first-party surface of repo: the package main
// directories of the root module and their import closure. A nested go.mod
// ends the root module at that directory. The discovery uses the first-party
// exclusions (vendor, testdata, _test.go) and is deliberately over-inclusive
// across build tags. Any measurement gap leaves Complete=false; the caller
// must then keep first_party unrestricted.
func ShippedPackages(repo string) (Shipped, error) {
	return shippedPackages(repo, nil)
}

// shippedPackages is ShippedPackages with an already-loaded module graph. Run
// passes the graph it loaded once; nil makes the function load it.
func shippedPackages(repo string, graph *ModuleGraph) (Shipped, error) {
	if strings.TrimSpace(repo) == "" {
		return Shipped{}, fmt.Errorf("shipped: repo path is empty")
	}
	root, err := filepath.EvalSymlinks(repo)
	if err != nil {
		return Shipped{}, fmt.Errorf("shipped: resolve repository path: %w", err)
	}
	var reasons reasonSet
	if graph == nil {
		loaded, err := LoadModuleGraph(repo)
		if err == nil {
			graph = loaded
		} else {
			// Without the graph the replace directives are unknown; the
			// closure cannot claim completeness.
			reasons.add("cannot load module graph: " + err.Error())
		}
	}
	modulePath := shippedModulePath(repo, graph, &reasons)
	packages, walkReasons := shippedPackagesUnder(root)
	for _, reason := range walkReasons {
		reasons.add(reason)
	}
	out := Shipped{Complete: true, Dirs: map[string]bool{}}
	var roots []string
	for rel, pkg := range packages {
		if len(pkg.names) > 1 {
			names := make([]string, 0, len(pkg.names))
			for name := range pkg.names {
				names = append(names, name)
			}
			sort.Strings(names)
			reasons.add(fmt.Sprintf("directory %s mixes package clauses: %s", rel, strings.Join(names, ", ")))
		}
		if pkg.names["main"] {
			roots = append(roots, rel)
		}
	}
	sort.Strings(roots)
	out.Roots = roots
	if modulePath != "" && len(roots) > 0 {
		for rel := range shippedClosure(packages, roots, modulePath, root, graph, &reasons) {
			out.Dirs[rel] = true
		}
	}
	if reasons.Len() > 0 {
		out.Complete = false
		out.UnknownReasons = reasons.Sorted()
	}
	if out.Restricted() {
		for rel := range packages {
			if !out.Dirs[rel] {
				out.outside = append(out.outside, rel)
			}
		}
		sort.Strings(out.outside)
	}
	return out, nil
}

// shippedModulePath reads the root module path from the measured graph,
// falling back to the go.mod module line. Every failure is a completeness
// reason: the closure cannot resolve import paths without the path.
func shippedModulePath(repo string, graph *ModuleGraph, reasons *reasonSet) string {
	if graph != nil {
		if modulePath := strings.TrimSpace(graph.MainPath); modulePath != "" {
			return modulePath
		}
	}
	b, err := os.ReadFile(filepath.Join(repo, "go.mod"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			reasons.add("root go.mod is missing")
		} else {
			reasons.add("cannot read root go.mod: " + err.Error())
		}
		return ""
	}
	parsed, err := parseGoModFile(b)
	if err != nil {
		reasons.add("root go.mod is malformed: " + err.Error())
		return ""
	}
	modulePath := strings.TrimSpace(parsed.MainPath)
	if modulePath == "" {
		reasons.add("root go.mod module line is empty")
	}
	return modulePath
}

// shippedPackage is one directory's syntactic package facts: the non-test Go
// files whose package clause parsed, and the union of their package names.
type shippedPackage struct {
	files []string
	names map[string]bool
}

// shippedPackagesUnder walks the root module and records every first-party
// package directory. vendor and testdata subtrees are pruned, _test.go files
// are ignored, and a nested go.mod skips that directory and everything below
// it. A walk, symlink or special-file gap is returned as a reason.
func shippedPackagesUnder(root string) (map[string]*shippedPackage, []string) {
	var reasons reasonSet
	packages := map[string]*shippedPackage{}
	fset := token.NewFileSet()
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			rel := slashRel(root, p)
			reasons.add(fmt.Sprintf("cannot walk %s: %v", rel, err))
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == root {
			return nil
		}
		rel := slashRel(root, p)
		if d.IsDir() {
			if shippedDirExcluded(rel) {
				return fs.SkipDir
			}
			if nested, inspectErr := shippedNestedModule(root, p); inspectErr != "" {
				reasons.add(inspectErr)
				return fs.SkipDir
			} else if nested {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if shippedSymlinkRelevant(p, rel) {
				reasons.add("symlink skipped where a package may live: " + rel)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			if scopeAccepts(ScopeFirstParty, rel) {
				reasons.add("special file skipped where a package may live: " + rel)
			}
			return nil
		}
		if !scopeAccepts(ScopeFirstParty, rel) {
			return nil
		}
		dir := path.Dir(rel)
		pkg := packages[dir]
		if pkg == nil {
			pkg = &shippedPackage{names: map[string]bool{}}
			packages[dir] = pkg
		}
		parsed, parseErr := parser.ParseFile(fset, p, nil, parser.PackageClauseOnly)
		if parseErr != nil {
			reasons.add(fmt.Sprintf("cannot parse package clause in %s: %v", rel, parseErr))
			return nil
		}
		pkg.files = append(pkg.files, p)
		pkg.names[parsed.Name.Name] = true
		return nil
	})
	if walkErr != nil {
		reasons.add(fmt.Sprintf("cannot walk root module: %v", walkErr))
	}
	return packages, reasons.Sorted()
}

// shippedClosure follows the import edges of the roots through root-module
// directories. Every unparseable import edge is a completeness reason, and a
// replace directive that resolves to no snapshot directory is one too.
func shippedClosure(packages map[string]*shippedPackage, roots []string, modulePath, repo string, graph *ModuleGraph, reasons *reasonSet) map[string]bool {
	closed := map[string]bool{}
	queue := append([]string(nil), roots...)
	for len(queue) > 0 {
		rel := queue[0]
		queue = queue[1:]
		if closed[rel] {
			continue
		}
		closed[rel] = true
		pkg := packages[rel]
		if pkg == nil {
			continue
		}
		imports, importReasons := shippedImports(pkg.files)
		for _, reason := range importReasons {
			reasons.add(reason)
		}
		sort.Strings(imports)
		for _, imported := range imports {
			target, ok, reason := shippedImportDir(imported, modulePath, repo, graph)
			if reason != "" {
				reasons.add(reason)
				continue
			}
			if !ok {
				continue
			}
			// A replacement directory is linked into the binary even when
			// the discovery walk did not see it as a root-module package
			// (for example because it holds its own go.mod).
			if !target.replacement {
				if _, exists := packages[target.rel]; !exists {
					continue
				}
			}
			if !closed[target.rel] {
				queue = append(queue, target.rel)
			}
		}
	}
	return closed
}

// shippedImports parses the import block of every file in a package. The
// closure is a union over build tags: an import under any tag keeps its
// package shipped.
func shippedImports(files []string) ([]string, []string) {
	var imports []string
	var reasons []string
	fset := token.NewFileSet()
	for _, file := range files {
		parsed, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			reasons = append(reasons, "cannot parse import in "+file+": "+err.Error())
			continue
		}
		for _, spec := range parsed.Imports {
			unquoted, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				reasons = append(reasons, "cannot parse import in "+file+": "+err.Error())
				continue
			}
			imports = append(imports, unquoted)
		}
	}
	return imports, reasons
}

// shippedImport is one resolved import that lands inside the snapshot. A
// replacement target is a closure member even when the discovery walk did not
// see it as a root-module package (for example a directory with its own
// go.mod): the replace directive links it into the binary.
type shippedImport struct {
	rel         string
	replacement bool
}

// shippedImportDir maps one import path to a slash-relative directory when it
// resolves into the snapshot. A replace directive wins over the root-module
// prefix. A target in another module, or a replaced directory outside the
// snapshot, is external: no member and no completeness reason. An
// unclassifiable replacement target is a completeness reason.
func shippedImportDir(importPath, modulePath, repo string, graph *ModuleGraph) (shippedImport, bool, string) {
	modulePath = strings.TrimSuffix(strings.TrimSpace(modulePath), "/")
	if modulePath == "" {
		return shippedImport{}, false, ""
	}
	if old, target, ok := shippedReplacement(importPath, graph); ok {
		return shippedReplacementDir(old, target, strings.TrimPrefix(importPath, old), modulePath, repo)
	}
	rel, ok := shippedRootModuleDir(importPath, modulePath)
	return shippedImport{rel: rel}, ok, ""
}

// shippedReplacement finds the longest replace directive whose old module
// path covers the import. The root module prefix is only consulted when no
// directive covers it.
func shippedReplacement(importPath string, graph *ModuleGraph) (old, target string, ok bool) {
	if graph == nil {
		return "", "", false
	}
	for key, value := range graph.Replacements {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if importPath != key && !strings.HasPrefix(importPath, key+"/") {
			continue
		}
		if !ok || len(key) > len(old) {
			old, target, ok = key, value, true
		}
	}
	return old, target, ok
}

// shippedReplacementDir classifies one replace target. suffix is the import
// path remainder after the old module path, including its leading slash.
func shippedReplacementDir(old, target, suffix, modulePath, repo string) (shippedImport, bool, string) {
	unresolved := func() (shippedImport, bool, string) {
		return shippedImport{}, false, fmt.Sprintf(
			"replace directive %s => %s cannot be resolved to a snapshot directory", old, target)
	}
	raw := strings.TrimSpace(target)
	if raw == "" {
		return unresolved()
	}
	fields := strings.Fields(raw)
	if shippedDirectoryTarget(raw) {
		// A directory target takes no version; anything after it is not a
		// snapshot directory the closure can follow.
		if len(fields) != 1 {
			return unresolved()
		}
		base := raw
		if !filepath.IsAbs(base) {
			base = filepath.Join(repo, base)
		}
		dir := filepath.Clean(base)
		if suffix = strings.TrimPrefix(suffix, "/"); suffix != "" {
			dir = filepath.Clean(dir + string(filepath.Separator) + filepath.FromSlash(suffix))
		}
		rel, err := filepath.Rel(repo, dir)
		if err != nil {
			return unresolved()
		}
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			// The replacement leaves the snapshot: no member, no gap.
			return shippedImport{}, false, ""
		}
		return shippedImport{rel: filepath.ToSlash(rel), replacement: true}, true, ""
	}
	if len(fields) > 2 {
		return unresolved()
	}
	targetPath := fields[0]
	if at := strings.LastIndex(targetPath, "@"); at >= 0 {
		if at == 0 || at == len(targetPath)-1 || len(fields) > 1 {
			return unresolved()
		}
		targetPath = targetPath[:at]
	}
	if targetPath == "" || targetPath == "." || targetPath == ".." ||
		strings.HasPrefix(targetPath, "./") || strings.HasPrefix(targetPath, "../") ||
		filepath.IsAbs(targetPath) {
		return unresolved()
	}
	rel, ok := shippedRootModuleDir(targetPath, modulePath)
	if !ok {
		// Another module: its source is not in the snapshot.
		return shippedImport{}, false, ""
	}
	joined := shippedJoinSuffix(rel, suffix)
	if joined == "" || joined == ".." || strings.HasPrefix(joined, "../") {
		return unresolved()
	}
	return shippedImport{rel: joined, replacement: true}, true, ""
}

// shippedDirectoryTarget reports whether a replace target names a directory
// in the Go module syntax: "." or a path starting with "./", "../" or the
// filesystem root.
func shippedDirectoryTarget(target string) bool {
	return target == "." || target == ".." ||
		strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") ||
		filepath.IsAbs(target)
}

// shippedRootModuleDir maps an import or replacement module path to the
// slash-relative root-module directory. The module path alone is the
// repository root.
func shippedRootModuleDir(importPath, modulePath string) (string, bool) {
	if importPath == modulePath {
		return ".", true
	}
	prefix := modulePath + "/"
	if !strings.HasPrefix(importPath, prefix) {
		return "", false
	}
	rel := path.Clean(strings.TrimPrefix(importPath, prefix))
	if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}

// shippedJoinSuffix appends an import-path remainder to a root-module
// directory; the empty suffix means the import names the directory itself.
func shippedJoinSuffix(rel, suffix string) string {
	suffix = strings.TrimPrefix(suffix, "/")
	switch {
	case rel == "." && suffix == "":
		return "."
	case rel == ".":
		return path.Clean(suffix)
	case suffix == "":
		return path.Clean(rel)
	default:
		return path.Clean(rel + "/" + suffix)
	}
}

// shippedDirExcluded reports whether a relative directory is outside the
// first-party file set: vendor and testdata end the tree.
func shippedDirExcluded(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if seg == "vendor" || seg == "testdata" {
			return true
		}
	}
	return false
}

// shippedNestedModule reports whether dir contains its own go.mod; such a
// directory and everything below it are not root-module packages. The root
// go.mod is not nested. An inspect failure is a completeness reason.
func shippedNestedModule(root, dir string) (bool, string) {
	if dir == root {
		return false, ""
	}
	info, err := os.Lstat(filepath.Join(dir, "go.mod"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, ""
		}
		return false, fmt.Sprintf("cannot inspect nested module marker in %s: %v", slashRel(root, dir), err)
	}
	if info.IsDir() {
		return false, ""
	}
	return true, ""
}

// shippedSymlinkRelevant reports whether a skipped symlink could carry a
// package: a first-party Go file or a directory. Symlinks inside vendor or
// testdata are already outside the walk.
func shippedSymlinkRelevant(p, rel string) bool {
	if scopeAccepts(ScopeFirstParty, rel) {
		return true
	}
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func slashRel(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(rel)
}

// reasonSet collects unique completeness reasons in stable order.
type reasonSet struct {
	seen map[string]bool
	list []string
}

func (r *reasonSet) add(reason string) {
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	if r.seen[reason] {
		return
	}
	r.seen[reason] = true
	r.list = append(r.list, reason)
}

func (r *reasonSet) Len() int { return len(r.list) }

func (r *reasonSet) Sorted() []string {
	out := append([]string(nil), r.list...)
	sort.Strings(out)
	return out
}
