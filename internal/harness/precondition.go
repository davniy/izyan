package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
)

// nonExclusiveQuoteMarkers reject advisory quotes that cite an API merely as
// one example among alternatives (e.g. "such as `grpc/authz` or custom
// interceptors"), where absence of that single API does not prove safety.
var nonExclusiveQuoteMarkers = []string{
	"such as",
	"for example",
	"e.g.",
	"including",
	"among others",
	"or custom",
	"or similar",
}

// VerifyPreconditionNotUsed deterministically verifies an LLM-nominated
// api_precondition_not_used falsifier.
//
// Safety invariants (false-safe = 0):
//  1. Blocked unconditionally if MissingCall or DynamicEscape guards are active.
//  2. The advisory quote must appear verbatim in Advisory.Summary or
//     Advisory.Details, must name the precondition API, and must not be an
//     example/non-exclusive list ("such as ... or custom ...").
//  3. The API must resolve to either:
//     - a subpackage path inside the affected module(s), OR
//     - an exported package-level function/constructor (decl.Recv == nil;
//     concrete methods are strictly forbidden to avoid missing-call false-safes).
//  4. Absence is verified across the entire compiled build graph (product +
//     dependencies) with dynamic-escape and linkname guards.
func VerifyPreconditionNotUsed(ctx context.Context, facts Facts, sub Submission) (bool, string, []string) {
	api := strings.TrimSpace(sub.PreconditionAPI)
	quote := strings.TrimSpace(sub.PreconditionAdvisoryQuote)
	if api == "" || quote == "" {
		return false, "", nil
	}
	if facts.Guards.MissingCall {
		return false, "", []string{"precondition rejected: missing_call guard is active"}
	}
	if facts.Guards.DynamicEscape {
		return false, "", []string{"precondition rejected: dynamic_escape guard is active"}
	}
	if facts.Guards.CodeGenerator {
		return false, "", []string{"precondition rejected: code_generator guard is active"}
	}
	if strings.TrimSpace(facts.RepoDir) == "" {
		return false, "", []string{"precondition rejected: repo_dir is empty"}
	}

	// Clean common call suffix like "xds.NewGRPCServer()" -> "xds.NewGRPCServer".
	apiClean := strings.TrimSuffix(strings.Trim(api, "`\"' "), "()")
	if apiClean == "" {
		return false, "", []string{"precondition rejected: empty precondition_api"}
	}

	// 1. Verbatim advisory quote verification.
	normQuote := normalizeWhitespace(quote)
	if len(normQuote) < 12 {
		return false, "", []string{"precondition rejected: advisory quote too short (need >= 12 chars)"}
	}
	advCombined := normalizeWhitespace(facts.Advisory.Summary) + "\n" + normalizeWhitespace(facts.Advisory.Details)
	if !strings.Contains(advCombined, normQuote) {
		return false, "", []string{"precondition rejected: precondition_advisory_quote not found verbatim in advisory"}
	}
	if !quoteMentionsAPI(normQuote, apiClean) {
		return false, "", []string{fmt.Sprintf("precondition rejected: quote does not mention %q", apiClean)}
	}
	lowerQuote := strings.ToLower(normQuote)
	for _, marker := range nonExclusiveQuoteMarkers {
		if strings.Contains(lowerQuote, marker) {
			return false, "", []string{fmt.Sprintf("precondition rejected: advisory quote is non-exclusive (%q)", marker)}
		}
	}

	// 2. Parse precondition API into package path + optional exported function name.
	pkgPath, fnName, err := resolvePreconditionTarget(ctx, facts, apiClean)
	if err != nil {
		return false, "", []string{"precondition rejected: " + err.Error()}
	}

	// 3. Load complete package dependency graph using compile-free all_go
	// `go list -e -deps -json ./...` with CGO_ENABLED=1 (and GOOS=linux fallback
	// when host GOOS fails Linux build constraints), plus root all_go scan so
	// CGO monorepos work reliably and build-tag-excluded files cannot hide imports.
	listCtx, cancelList := context.WithTimeout(ctx, defaultAllGoListTimeout)
	defer cancelList()
	snap := domain.ProductSnapshot{
		Repository:       facts.RepoDir,
		GOOS:             facts.Product.GOOS,
		GOARCH:           facts.Product.GOARCH,
		BuildTags:        facts.Product.BuildTags,
		ReleaseGoVersion: facts.Product.GoVersion,
	}
	explicitGOOS := strings.TrimSpace(facts.Product.BinaryMember) != "" ||
		(facts.DeploymentContext != nil && strings.TrimSpace(facts.DeploymentContext.TargetOS) != "")
	targetPatterns := facts.Product.TargetPackages
	pkgs, _, _, err := loadCompleteGoListGraph(listCtx, facts.RepoDir, snap, explicitGOOS, targetPatterns)
	if err != nil {
		return false, "", []string{"precondition rejected: list compiled packages failed: " + err.Error()}
	}
	pkgByPath := make(map[string]goListPkg, len(pkgs))
	for _, p := range pkgs {
		if p.ImportPath != "" {
			pkgByPath[p.ImportPath] = p
		}
	}

	targetMods := []string{}
	if mod := strings.TrimSpace(facts.Advisory.Module); mod != "" {
		targetMods = append(targetMods, mod)
	}
	prodScan, scanErr := scanRootModuleAllGo(facts.RepoDir, []string{pkgPath}, targetMods, pkgByPath, targetPatterns)
	if scanErr != nil {
		return false, "", []string{"precondition rejected: root all_go scan failed: " + scanErr.Error()}
	}
	if prodScan.hasPlugin {
		return false, "", []string{"precondition rejected: product imports plugin package"}
	}
	if prodScan.hasLinkname {
		return false, "", []string{fmt.Sprintf("precondition rejected: go:linkname references %s", pkgPath)}
	}

	importers := map[string]string{}
	for _, p := range pkgs {
		for _, imp := range p.Imports {
			if imp == pkgPath {
				importers[p.ImportPath] = p.Dir
			}
		}
		if p.Standard || p.Dir == "" || len(p.IgnoredGoFiles) == 0 {
			continue
		}
		for _, name := range p.IgnoredGoFiles {
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			full := filepath.Join(p.Dir, name)
			imps, hasLN, pErr := parseFileImportsAndLinkname(full, []string{pkgPath})
			if pErr != nil {
				return false, "", []string{fmt.Sprintf("precondition rejected: parse ignored file %s: %v", full, pErr)}
			}
			if hasLN {
				return false, "", []string{fmt.Sprintf("precondition rejected: go:linkname references %s in %s", pkgPath, full)}
			}
			for _, imp := range imps {
				if imp == pkgPath {
					importers[p.ImportPath] = p.Dir
				}
			}
		}
	}
	for dir := range prodScan.directTargetDirs[pkgPath] {
		rel, _ := filepath.Rel(facts.RepoDir, dir)
		importers["product:"+filepath.ToSlash(rel)] = dir
	}
	if len(prodScan.extraThirdPartyImports) > 0 {
		if !isDir(filepath.Join(facts.RepoDir, "vendor")) {
			return false, "", []string{fmt.Sprintf("precondition rejected: %d build-tag-excluded third-party import(s) outside go list graph without vendor/", len(prodScan.extraThirdPartyImports))}
		}
		vendorHits, vErr := expandVendoredImports(facts.RepoDir, prodScan.extraThirdPartyImports, map[string]bool{pkgPath: true}, targetMods, pkgByPath)
		if vErr != nil {
			return false, "", []string{"precondition rejected: " + vErr.Error()}
		}
		for impPath, dir := range vendorHits[pkgPath] {
			importers[impPath] = dir
		}
	}

	// 4a. If the precondition package is NOT imported anywhere in the compiled
	// build graph or build-tagged product files, neither the product nor any
	// linked dependency can call it.
	pInfo, inGraph := pkgByPath[pkgPath]
	if !inGraph && len(importers) == 0 {
		targetLabel := pkgPath
		if fnName != "" {
			targetLabel = pkgPath + "." + fnName
		}
		return true, fmt.Sprintf(
			"advisory-stated precondition API %s is absent from complete dependency graph (%d packages) and all build-tagged product files",
			targetLabel, len(pkgs),
		), nil
	}

	// 4b. Package IS linked in build graph.
	if fnName == "" {
		return false, "", []string{fmt.Sprintf("precondition rejected: package %s is present in compiled build graph (%d importer(s))", pkgPath, len(importers))}
	}

	// Confirm fnName is a package-level exported function (NOT a method or type).
	pkgDir := pInfo.Dir
	if pkgDir == "" && isDir(filepath.Join(facts.RepoDir, "vendor", filepath.FromSlash(pkgPath))) {
		pkgDir = filepath.Join(facts.RepoDir, "vendor", filepath.FromSlash(pkgPath))
	}
	if pkgDir == "" {
		return false, "", []string{fmt.Sprintf("precondition rejected: source directory for %s unavailable", pkgPath)}
	}
	if err := verifyExportedPackageFunc(pkgDir, fnName); err != nil {
		return false, "", []string{"precondition rejected: " + err.Error()}
	}

	// 4c. Fast compile-free all_go AST check across all direct importers of pkgPath.
	// Works on giant CGO monorepos without needing go/packages type-loading.
	pkgName := pInfo.Name
	if len(pInfo.SFiles) == 0 && len(pInfo.CgoFiles) == 0 {
		if ep, epErr := computePackageEntrypoints(pkgDir, pkgName, []string{fnName}); epErr == nil && len(ep.expFuncs) > 0 {
			if pkgName == "" {
				pkgName = ep.pkgName
			}
			if pkgName != "" {
				astOK := true
				var astBlock string
				for impName, impDir := range importers {
					if impDir == "" {
						astOK = false
						astBlock = fmt.Sprintf("source dir missing for importer %s", impName)
						break
					}
					hit, scanErr := checkImporterDirForFuncs(impDir, pkgPath, pkgName, ep.expFuncs)
					if scanErr != nil {
						astOK = false
						astBlock = fmt.Sprintf("scan importer %s: %v", impName, scanErr)
						break
					}
					if hit != "" {
						return false, "", []string{fmt.Sprintf("precondition rejected: %s.%s is referenced in %s (%s)", pkgPath, fnName, impName, hit)}
					}
				}
				if astOK {
					return true, fmt.Sprintf(
						"advisory-stated precondition function %s.%s has 0 references across all %d direct importer(s) in complete dependency graph (%d packages)",
						pkgPath, fnName, len(importers), len(pkgs),
					), nil
				}
				// Fall through to typed goanalysis check when AST encountered an
				// inconclusive boundary (e.g. dot-import), preserving safety.
				_ = astBlock
			}
		}
	}

	// 4d. Fallback to typed goanalysis check.
	ix := &goanalysis.Index{Dir: facts.RepoDir, Build: snap, Patterns: targetPatterns}
	sym := domain.SymbolRef{Package: pkgPath, Symbol: fnName}

	refs, err := ix.SearchSymbol(ctx, sym)
	if err != nil {
		return false, "", []string{fmt.Sprintf("precondition rejected: search %s.%s: %v", pkgPath, fnName, err)}
	}
	if len(refs) > 0 {
		return false, "", []string{fmt.Sprintf("precondition rejected: %s.%s has %d reference(s) in product code", pkgPath, fnName, len(refs))}
	}

	markers, mErr := ix.ScanDynamic(ctx, sym)
	if mErr != nil {
		return false, "", []string{fmt.Sprintf("precondition rejected: dynamic scan %s.%s: %v", pkgPath, fnName, mErr)}
	}
	for _, m := range markers {
		if m.Kind == "func_value" || m.Kind == "plugin" || (m.Kind == "linkname" && strings.Contains(m.Detail, pkgPath)) {
			return false, "", []string{fmt.Sprintf("precondition rejected: dynamic marker %s on %s.%s", m.Kind, pkgPath, fnName)}
		}
	}

	depCallers, siblingLive, unbounded, dErr := ix.DepInvocationState(ctx, sym)
	if dErr != nil {
		return false, "", []string{fmt.Sprintf("precondition rejected: dep invocation state %s.%s: %v", pkgPath, fnName, dErr)}
	}
	if depCallers > 0 || siblingLive || unbounded {
		return false, "", []string{fmt.Sprintf(
			"precondition rejected: %s.%s is invoked or unbounded inside dependencies (depCallers=%d, siblingLive=%t, unbounded=%t)",
			pkgPath, fnName, depCallers, siblingLive, unbounded,
		)}
	}

	return true, fmt.Sprintf(
		"advisory-stated precondition function %s.%s has 0 references in product code and 0 live dependency callers (dynamic escapes: 0)",
		pkgPath, fnName,
	), nil
}

func quoteMentionsAPI(normQuote, api string) bool {
	if strings.Contains(normQuote, api) {
		return true
	}
	// Allow full package path in api when quote writes short "pkg.Func",
	// package suffix "mod/subpkg", or just the exported function name (when
	// api specifies pkg/path.ExportedFunc and the quote names that package path).
	if slash := strings.LastIndexByte(api, '/'); slash >= 0 {
		tail := api[slash+1:]
		if len(tail) >= 3 && strings.Contains(normQuote, tail) {
			return true
		}
		// Handle "github.com/org/mod/v2/pkg/sub.Func" when quote mentions
		// "mod/v2/pkg/sub" (package-scoped quote) or "pkg/sub" + "Func".
		if dot := strings.LastIndexByte(tail, '.'); dot > 0 && ast.IsExported(tail[dot+1:]) {
			pkgOnly := api[:slash+1+dot]
			fnOnly := tail[dot+1:]
			// Match a multi-segment package suffix (at least 2 segments, e.g. "pkg/verification")
			// so a generic word like "net" cannot spuriously match.
			parts := strings.Split(pkgOnly, "/")
			if len(parts) >= 2 {
				suffix2 := parts[len(parts)-2] + "/" + parts[len(parts)-1]
				if len(suffix2) >= 6 && strings.Contains(normQuote, suffix2) {
					return true
				}
			}
			if len(fnOnly) >= 6 && strings.Contains(normQuote, fnOnly) {
				return true
			}
		}
	}
	return false
}

// resolvePreconditionTarget maps an API token (e.g. "xds.NewGRPCServer",
// "google.golang.org/grpc/xds.NewGRPCServer", "google.golang.org/grpc/authz")
// to a canonical (packagePath, exportedFuncName) pair inside the affected module.
// Concrete methods (e.g. "MapClaims.VerifyAudience" or "pkg.Type.Method") are
// rejected unconditionally.
func resolvePreconditionTarget(ctx context.Context, facts Facts, api string) (pkgPath, fnName string, err error) {
	mod := strings.TrimSpace(facts.Advisory.Module)
	if mod == "" {
		if dep := strings.TrimSpace(facts.Product.DepVersion); dep != "" {
			if at := strings.IndexByte(dep, '@'); at > 0 {
				mod = dep[:at]
			}
		}
	}

	// Case 1: API contains a slash (full or module-relative package path, with optional .Func).
	if strings.Contains(api, "/") {
		lastSlash := strings.LastIndexByte(api, '/')
		tail := api[lastSlash+1:]
		dotParts := strings.Split(tail, ".")
		switch len(dotParts) {
		case 1:
			// Pure package path (e.g. "google.golang.org/grpc/authz" or "grpc/authz").
			pkgPath = expandModulePrefix(api, mod)
			if !isPlausibleGoImportPath(pkgPath) {
				return "", "", fmt.Errorf("invalid precondition package path %q", api)
			}
			return pkgPath, "", nil
		case 2:
			// Package path + exported function (e.g. "google.golang.org/grpc/xds.NewGRPCServer").
			// Note: "gopkg.in/yaml.v2" has a dot in the package version suffix, not a symbol!
			if !ast.IsExported(dotParts[1]) {
				// Could be a package path with version/dot suffix like "gopkg.in/yaml.v2".
				pkgPath = expandModulePrefix(api, mod)
				if !isPlausibleGoImportPath(pkgPath) {
					return "", "", fmt.Errorf("invalid precondition symbol %q", api)
				}
				return pkgPath, "", nil
			}
			pkgPath = expandModulePrefix(api[:lastSlash+1]+dotParts[0], mod)
			return pkgPath, dotParts[1], nil
		default:
			// Three or more dot parts (e.g. pkg.Type.Method) — concrete method rejected.
			return "", "", fmt.Errorf("concrete method %q is not eligible for precondition_not_used", api)
		}
	}

	// Case 2: Short selector "pkg.Func" (e.g. "xds.NewGRPCServer").
	parts := strings.Split(api, ".")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("precondition %q must be a package path or pkg.ExportedFunc", api)
	}
	pkgShort, sym := parts[0], parts[1]
	// Reject "Type.Method" where the receiver starts with an uppercase letter.
	if pkgShort == "" || ast.IsExported(pkgShort) {
		return "", "", fmt.Errorf("method selector %q (exported receiver type) is not eligible for precondition_not_used", api)
	}
	if !ast.IsExported(sym) {
		return "", "", fmt.Errorf("unexported symbol %q is not eligible for precondition_not_used", api)
	}
	if mod == "" {
		return "", "", fmt.Errorf("cannot resolve short selector %q without affected module path", api)
	}

	// Resolve short package name uniquely within the affected module's source tree
	// (vendor/ or module cache via `go list -m -f {{.Dir}} <mod>`).
	modDir := findModuleSourceDir(ctx, facts.RepoDir, mod)
	if modDir == "" {
		// Fall back to direct subpackage `<mod>/<pkgShort>` only if we can confirm
		// it is not a random identifier by checking advisory packages or standard layout.
		return "", "", fmt.Errorf("module source for %s unavailable to resolve %q", mod, api)
	}
	matches, err := findDeclaringPackagesInModule(modDir, mod, pkgShort, sym)
	if err != nil {
		return "", "", err
	}
	if len(matches) == 0 {
		return "", "", fmt.Errorf("no package-level func %s.%s found in module %s", pkgShort, sym, mod)
	}
	if len(matches) > 1 {
		return "", "", fmt.Errorf("ambiguous precondition %q matched %d packages in %s", api, len(matches), mod)
	}
	return matches[0], sym, nil
}

func expandModulePrefix(raw, mod string) string {
	raw = strings.TrimSpace(raw)
	if mod == "" || raw == mod || strings.HasPrefix(raw, mod+"/") {
		return raw
	}
	// If raw is already a full domain-qualified import path (first segment has '.'), keep as is.
	first := raw
	if i := strings.IndexByte(raw, '/'); i >= 0 {
		first = raw[:i]
	}
	if strings.Contains(first, ".") {
		return raw
	}
	// Handle shortened module suffixes like "grpc/authz" when mod is "google.golang.org/grpc".
	modBase := mod
	if i := strings.LastIndexByte(mod, '/'); i >= 0 {
		modBase = mod[i+1:]
	}
	if raw == modBase {
		return mod
	}
	if strings.HasPrefix(raw, modBase+"/") {
		return mod + strings.TrimPrefix(raw, modBase)
	}
	return mod + "/" + raw
}

func isPlausibleGoImportPath(p string) bool {
	if p == "" || strings.ContainsAny(p, " \t\n\r()[]{}") {
		return false
	}
	first := p
	if i := strings.IndexByte(p, '/'); i >= 0 {
		first = p[:i]
	}
	return strings.Contains(first, ".")
}

func findModuleSourceDir(ctx context.Context, repoDir, mod string) string {
	vendorDir := filepath.Join(repoDir, "vendor", filepath.FromSlash(mod))
	if st, err := os.Stat(vendorDir); err == nil && st.IsDir() {
		return vendorDir
	}
	cmd := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Dir}}", mod)
	cmd.Dir = repoDir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	dir := strings.TrimSpace(string(out))
	if dir != "" {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	return ""
}

// findDeclaringPackagesInModule searches modDir for non-internal Go packages
// named pkgShort that declare a package-level exported function sym (Recv == nil).
func findDeclaringPackagesInModule(modDir, modPath, pkgShort, sym string) ([]string, error) {
	var matches []string
	seen := map[string]bool{}
	fset := token.NewFileSet()

	err := filepath.WalkDir(modDir, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "testdata" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		dir := filepath.Dir(p)
		rel, rErr := filepath.Rel(modDir, dir)
		if rErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == "internal" || strings.HasPrefix(relSlash, "internal/") || strings.Contains(relSlash, "/internal/") {
			return nil
		}
		pkgImport := modPath
		if relSlash != "." && relSlash != "" {
			pkgImport = modPath + "/" + relSlash
		}
		if seen[pkgImport] {
			return nil
		}

		f, pErr := parser.ParseFile(fset, p, nil, 0)
		if pErr != nil || f.Name == nil || f.Name.Name != pkgShort {
			return nil
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || fd.Name == nil {
				continue
			}
			if fd.Name.Name == sym {
				seen[pkgImport] = true
				matches = append(matches, pkgImport)
				return nil
			}
		}
		return nil
	})
	return matches, err
}

func verifyExportedPackageFunc(pkgDir, fnName string) error {
	if !ast.IsExported(fnName) {
		return fmt.Errorf("%q is not exported", fnName)
	}
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return fmt.Errorf("read package dir %s: %w", pkgDir, err)
	}
	fset := token.NewFileSet()
	foundFunc := false
	foundMethod := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, pErr := parser.ParseFile(fset, filepath.Join(pkgDir, e.Name()), nil, 0)
		if pErr != nil {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Name == nil || fd.Name.Name != fnName {
				continue
			}
			if fd.Recv == nil {
				foundFunc = true
			} else {
				foundMethod = true
			}
		}
	}
	if !foundFunc {
		if foundMethod {
			return fmt.Errorf("%s is a method, not a package-level function", fnName)
		}
		return fmt.Errorf("package-level func %s not found in %s", fnName, pkgDir)
	}
	return nil
}

func listCompiledPackages(ctx context.Context, facts Facts) (map[string]bool, map[string]string, error) {
	run := func(pattern string) ([]byte, error) {
		args := []string{"list", "-deps", "-json"}
		if len(facts.Product.BuildTags) > 0 {
			args = append(args, "-tags", strings.Join(facts.Product.BuildTags, ","))
		}
		args = append(args, pattern)
		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Dir = facts.RepoDir
		env := os.Environ()
		if facts.Product.GOOS != "" {
			env = append(env, "GOOS="+facts.Product.GOOS)
		}
		if facts.Product.GOARCH != "" {
			env = append(env, "GOARCH="+facts.Product.GOARCH)
		}
		cmd.Env = env
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return stdout.Bytes(), nil
	}

	raw, err := run("./...")
	if err != nil {
		if st, sErr := os.Stat(filepath.Join(facts.RepoDir, "cmd")); sErr == nil && st.IsDir() {
			raw, err = run("./cmd/...")
		}
	}
	if err != nil {
		return nil, nil, err
	}

	pkgs := map[string]bool{}
	dirs := map[string]string{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var p struct {
			ImportPath string `json:"ImportPath"`
			Dir        string `json:"Dir"`
		}
		if dErr := dec.Decode(&p); dErr != nil {
			if errors.Is(dErr, io.EOF) {
				break
			}
			return nil, nil, dErr
		}
		if p.ImportPath != "" {
			pkgs[p.ImportPath] = true
			if p.Dir != "" {
				dirs[p.ImportPath] = p.Dir
			}
		}
	}
	return pkgs, dirs, nil
}

func hasLinknameTarget(repoDir, pkgPath string) bool {
	found := false
	_ = filepath.WalkDir(repoDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || found {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			return nil
		}
		if bytes.Contains(raw, []byte("//go:linkname")) && bytes.Contains(raw, []byte(pkgPath)) {
			found = true
		}
		return nil
	})
	return found
}
