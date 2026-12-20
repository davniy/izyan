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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/domain"
)

const defaultAllGoListTimeout = 45 * time.Second

// AllGoASTResult describes the outcome of the compile-free all_go AST absence
// falsifier. It is strictly conservative (false-safe = 0): any ambiguity,
// incomplete package graph, dynamic escape, method/init/var entrypoint, or
// unresolvable build-tag import causes Closed=false so normal govulncheck /
// typed analysis / LLM investigation proceeds unchanged.
type AllGoASTResult struct {
	Closed         bool
	Verdict        string // VerdictNotAffected or VerdictNoExploitPathFound
	Basis          string // "all_go_package_absent", "all_go_os_excluded", or "all_go_ast_unreferenced"
	Reason         string
	Note           string
	PackageList    int
	Importers      int
	UsedGOOS       string
	UsedGOARCH     string
	CallSites      []CallSite          // Product-level AST references found when not closed (fast fallback when govulncheck/index fail)
	ExcludedSyms   []string            // Affected symbols absent from GoFiles and only in IgnoredGoFiles under explicit GOOS
	ImportersByPkg map[string][]string // Direct importers per affected package from the complete all_go graph (surfaced when not closed)
	AbsentPackages []string            // Affected packages completely absent from the all_go graph and all build-tagged product files (surfaced when partially linked)
}

type goListPkg struct {
	ImportPath     string   `json:"ImportPath"`
	Name           string   `json:"Name"`
	Dir            string   `json:"Dir"`
	Standard       bool     `json:"Standard"`
	Incomplete     bool     `json:"Incomplete"`
	Imports        []string `json:"Imports"`
	GoFiles        []string `json:"GoFiles"`
	CgoFiles       []string `json:"CgoFiles"`
	IgnoredGoFiles []string `json:"IgnoredGoFiles"`
	SFiles         []string `json:"SFiles"`
	Error          *struct {
		Err string `json:"Err"`
	} `json:"Error"`
	Module *struct {
		Path string `json:"Path"`
		Dir  string `json:"Dir"`
	} `json:"Module"`
}

// CheckAllGoASTAbsence runs a fast, compile-free, memory-bounded AST absence
// check across the entire non-test dependency graph and all build-tagged
// product .go files (all_go).
//
// Two strictly sound closing forms are supported for third-party advisories:
//  1. all_go_package_absent (NOT_AFFECTED):
//     Every affected package is absent from the complete dependency graph AND
//     absent from every build-tagged non-test .go file in the repo (and any
//     vendored transitive closure of build-tag-excluded imports), with zero
//     //go:linkname and zero product "plugin" imports.
//  2. all_go_ast_unreferenced (NO_EXPLOIT_PATH_FOUND):
//     For every linked affected package, intra-package AST reverse-reachability
//     proves that all declared affected symbols are reachable ONLY through
//     exported package-level functions (0 init, 0 package-level vars, 0 exported
//     methods, 0 assembly/cgo/linkname/reflect-call in the target package), AND
//     AST inspection of every direct importer (across the dependency graph,
//     IgnoredGoFiles, build-tagged product files, and vendored extras) finds 0
//     references to those exported functions (and 0 dot-imports / linknames).
func CheckAllGoASTAbsence(
	ctx context.Context,
	repoDir string,
	vuln *domain.Vulnerability,
	aff domain.AffectedResult,
	snap domain.ProductSnapshot,
	explicitGOOS bool,
) AllGoASTResult {
	return CheckAllGoASTAbsenceWithScope(ctx, repoDir, vuln, aff, snap, explicitGOOS, nil)
}

// CheckAllGoASTAbsenceWithScope runs CheckAllGoASTAbsence scoped to explicit
// targetPatterns (e.g. ["./cmd/server"]) when non-empty, or across the full
// repository ("./...") when empty.
func CheckAllGoASTAbsenceWithScope(
	ctx context.Context,
	repoDir string,
	vuln *domain.Vulnerability,
	aff domain.AffectedResult,
	snap domain.ProductSnapshot,
	explicitGOOS bool,
	targetPatterns []string,
) AllGoASTResult {
	if vuln == nil || strings.TrimSpace(repoDir) == "" {
		return AllGoASTResult{}
	}

	// 1. Collect all selected affected modules, packages, and symbols.
	// Every selected affected module must be a third-party module with explicit
	// affected packages; stdlib or package-less entries cannot be closed here.
	targetMods, targetPkgs, symsByPkg, ok := collectAllGoTargets(vuln, aff)
	if !ok || len(targetPkgs) == 0 {
		return AllGoASTResult{}
	}

	// Refuse code-generator plugin packages (e.g. gogo/protobuf/plugin/unmarshal):
	// generated runtime files (*.pb.go) embed vulnerable logic without importing
	// the generator plugin at runtime, so AST import absence is not proof of safety.
	if genPaths := detectCodeGeneratorPluginPaths(repoDir, targetPkgs); len(genPaths) > 0 {
		return AllGoASTResult{Note: fmt.Sprintf("all_go AST blocked: advisory targets code-generator plugin package(s) [%s]", strings.Join(genPaths, ", "))}
	}

	listCtx, cancel := context.WithTimeout(ctx, defaultAllGoListTimeout)
	defer cancel()

	// 2. Load full non-test dependency graph via `go list -e -deps -json <patterns...>`
	// with CGO_ENABLED=1 (pure import-graph query; never invokes a C compiler).
	// If host GOOS (e.g. darwin) fails Linux-only build constraints and GOOS was
	// not pinned by --goos or a binary, retry once with GOOS=linux GOARCH=amd64.
	pkgs, usedGOOS, usedGOARCH, err := loadCompleteGoListGraph(listCtx, repoDir, snap, explicitGOOS, targetPatterns)
	if err != nil {
		return AllGoASTResult{Note: "all_go AST skipped: " + err.Error()}
	}

	pkgByPath := make(map[string]goListPkg, len(pkgs))
	for _, p := range pkgs {
		if p.ImportPath != "" {
			pkgByPath[p.ImportPath] = p
		}
	}

	// 3. Scan ALL non-test .go files in the scoped root module (all OSes / build tags)
	// for direct target imports, //go:linkname, "plugin", and extra third-party
	// imports excluded from the current go list build context.
	hasVendor := isDir(filepath.Join(repoDir, "vendor"))
	prodScan, err := scanRootModuleAllGo(repoDir, targetPkgs, targetMods, pkgByPath, targetPatterns)
	if err != nil {
		return AllGoASTResult{Note: "all_go AST root scan failed: " + err.Error()}
	}
	if prodScan.hasPlugin {
		return AllGoASTResult{Note: "all_go AST blocked: product imports plugin package"}
	}
	if prodScan.hasLinkname {
		return AllGoASTResult{Note: "all_go AST blocked: product contains //go:linkname targeting affected package"}
	}

	// Build direct-importer directories per target package from:
	// (a) complete go list dependency graph,
	// (b) IgnoredGoFiles in every listed package,
	// (c) build-tag-excluded product files,
	// (d) vendored transitive closure of build-tag-excluded third-party imports.
	importersByTarget := make(map[string]map[string]string) // targetPkg -> importPath -> dir
	addImporter := func(targetPkg, impPath, dir string) {
		if importersByTarget[targetPkg] == nil {
			importersByTarget[targetPkg] = make(map[string]string)
		}
		if importersByTarget[targetPkg][impPath] == "" {
			importersByTarget[targetPkg][impPath] = dir
		}
	}

	targetSet := make(map[string]bool, len(targetPkgs))
	for _, tp := range targetPkgs {
		targetSet[tp] = true
	}

	// (a) Listed package imports.
	for _, p := range pkgs {
		for _, imp := range p.Imports {
			if targetSet[imp] {
				addImporter(imp, p.ImportPath, p.Dir)
			}
		}
	}

	// (b) IgnoredGoFiles in non-stdlib listed packages: ensure no build-tag-excluded
	// file inside a dependency imports a target package or an unlisted package from
	// an affected module. Standard-library packages are skipped because stdlib
	// imports of golang.org/x/... resolve to GOROOT/src/vendor, never to a product's
	// third-party module dependencies.
	for _, p := range pkgs {
		if p.Standard || p.Dir == "" || len(p.IgnoredGoFiles) == 0 {
			continue
		}
		for _, name := range p.IgnoredGoFiles {
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			full := filepath.Join(p.Dir, name)
			imps, hasLN, pErr := parseFileImportsAndLinkname(full, targetPkgs)
			if pErr != nil {
				return AllGoASTResult{Note: fmt.Sprintf("all_go AST blocked: parse ignored file %s: %v", full, pErr)}
			}
			if hasLN {
				return AllGoASTResult{Note: fmt.Sprintf("all_go AST blocked: //go:linkname in ignored file %s", full)}
			}
			for _, imp := range imps {
				if targetSet[imp] {
					addImporter(imp, p.ImportPath, p.Dir)
				} else if !pkgByPath[imp].Standard && pkgByPath[imp].ImportPath == "" && belongsToAnyModule(imp, targetMods) {
					return AllGoASTResult{Note: fmt.Sprintf("all_go AST blocked: ignored file %s imports unlisted affected-module package %s", full, imp)}
				}
			}
		}
	}

	// (c) Direct imports from build-tag-excluded product files.
	for targetPkg, dirs := range prodScan.directTargetDirs {
		for dir := range dirs {
			rel, _ := filepath.Rel(repoDir, dir)
			addImporter(targetPkg, "product:"+filepath.ToSlash(rel), dir)
		}
	}

	// (d) Build-tag-excluded third-party imports in product files not present in
	// the go list graph. If vendored, expand their import closure inside vendor/;
	// otherwise abstain conservatively unless GOOS was explicitly pinned.
	if len(prodScan.extraThirdPartyImports) > 0 {
		if !hasVendor {
			return AllGoASTResult{
				Note: fmt.Sprintf("all_go AST blocked: %d build-tag-excluded third-party import(s) outside go list graph without vendor/", len(prodScan.extraThirdPartyImports)),
			}
		}
		vendorHits, vErr := expandVendoredImports(repoDir, prodScan.extraThirdPartyImports, targetSet, targetMods, pkgByPath)
		if vErr != nil {
			return AllGoASTResult{Note: "all_go AST blocked: " + vErr.Error()}
		}
		for targetPkg, dirs := range vendorHits {
			for impPath, dir := range dirs {
				addImporter(targetPkg, impPath, dir)
			}
		}
	}

	// 4. Mode 1: all_go_package_absent (NOT_AFFECTED).
	// If NO target package is present in the go list graph and NO importer exists
	// across IgnoredGoFiles, build-tagged product files, or vendored extras.
	anyPresent := false
	for _, tp := range targetPkgs {
		if _, inGraph := pkgByPath[tp]; inGraph {
			anyPresent = true
			break
		}
		if len(importersByTarget[tp]) > 0 {
			anyPresent = true
			break
		}
	}
	if !anyPresent {
		return AllGoASTResult{
			Closed:      true,
			Verdict:     VerdictNotAffected,
			Basis:       "all_go_package_absent",
			Reason:      fmt.Sprintf("affected package(s) %s absent from complete dependency graph (%d packages) and all build-tagged product .go files", strings.Join(targetPkgs, ", "), len(pkgs)),
			PackageList: len(pkgs),
			UsedGOOS:    usedGOOS,
			UsedGOARCH:  usedGOARCH,
		}
	}

	// 5. Mode 1b: all_go_os_excluded (NOT_AFFECTED) — ONLY when target GOOS was
	// explicitly provided (--goos or measured from a shipped binary).
	// If for every linked affected package, 100% of declared affected symbols are
	// absent from compiled GoFiles/CgoFiles and present ONLY in IgnoredGoFiles,
	// the vulnerable code is excluded by build constraints on this target OS.
	var osExcludedSyms []string
	if explicitGOOS {
		allOSExcluded := true
		var osSummary []string
		for _, tp := range targetPkgs {
			pInfo, inGraph := pkgByPath[tp]
			importers := importersByTarget[tp]
			if !inGraph && len(importers) == 0 {
				osSummary = append(osSummary, tp+" (absent)")
				continue
			}
			syms := symsByPkg[tp]
			if len(syms) == 0 || pInfo.Dir == "" || len(pInfo.SFiles) > 0 || len(pInfo.IgnoredGoFiles) == 0 {
				allOSExcluded = false
				continue
			}
			compiledSet, ignoredSet, err := classifySymbolsByBuildFiles(pInfo)
			if err != nil {
				allOSExcluded = false
				continue
			}
			pkgAllExcluded := true
			var pkgOnlyIgnored []string
			for _, sym := range syms {
				clean := normalizeSymLookup(sym)
				if compiledSet[clean] {
					pkgAllExcluded = false
				} else if ignoredSet[clean] {
					pkgOnlyIgnored = append(pkgOnlyIgnored, sym)
				} else {
					// Symbol not found in either compiled or ignored files — cannot prove OS exclusion.
					pkgAllExcluded = false
				}
			}
			if len(pkgOnlyIgnored) > 0 {
				sort.Strings(pkgOnlyIgnored)
				osExcludedSyms = append(osExcludedSyms, fmt.Sprintf("%s:[%s]", tp, strings.Join(pkgOnlyIgnored, ", ")))
			}
			if !pkgAllExcluded || len(pkgOnlyIgnored) == 0 {
				allOSExcluded = false
			} else {
				osSummary = append(osSummary, fmt.Sprintf("%s symbols [%s] excluded under GOOS=%s", tp, strings.Join(pkgOnlyIgnored, ", "), usedGOOS))
			}
		}
		if allOSExcluded && len(osSummary) > 0 {
			return AllGoASTResult{
				Closed:       true,
				Verdict:      VerdictNotAffected,
				Basis:        "all_go_os_excluded",
				Reason:       fmt.Sprintf("all declared affected symbols are excluded by target GOOS=%s build constraints: %s", usedGOOS, strings.Join(osSummary, "; ")),
				PackageList:  len(pkgs),
				UsedGOOS:     usedGOOS,
				UsedGOARCH:   usedGOARCH,
				ExcludedSyms: osExcludedSyms,
			}
		}
	}

	// Collect product-level AST call sites and sorted direct importers as a fast
	// fallback for Step 3 / Step 5 whenever all_go does not close the advisory
	// (e.g., when govulncheck OOMs or typed goanalysis times out on monorepos).
	collectProductSites := func() []CallSite {
		return collectAllGoProductCallSites(repoDir, targetPkgs, symsByPkg, pkgByPath, importersByTarget, 12)
	}
	collectImporters := func() map[string][]string {
		out := make(map[string][]string)
		for _, tp := range targetPkgs {
			imps := importersByTarget[tp]
			if len(imps) == 0 {
				continue
			}
			names := make([]string, 0, len(imps))
			for name := range imps {
				names = append(names, name)
			}
			sort.Strings(names)
			out[tp] = names
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	collectAbsent := func() []string {
		var out []string
		for _, tp := range targetPkgs {
			if _, inGraph := pkgByPath[tp]; inGraph {
				continue
			}
			if len(importersByTarget[tp]) > 0 {
				continue
			}
			out = append(out, tp)
		}
		sort.Strings(out)
		return out
	}
	blockedResult := func(note string) AllGoASTResult {
		return AllGoASTResult{
			Note:           note,
			PackageList:    len(pkgs),
			UsedGOOS:       usedGOOS,
			UsedGOARCH:     usedGOARCH,
			CallSites:      collectProductSites(),
			ExcludedSyms:   osExcludedSyms,
			ImportersByPkg: collectImporters(),
			AbsentPackages: collectAbsent(),
		}
	}

	// 6. Mode 2: all_go_ast_unreferenced (NO_EXPLOIT_PATH_FOUND).
	// Every linked affected package must have declared symbols whose reverse
	// intra-package reachability terminates ONLY at exported package-level
	// functions (no init, no package vars, no exported methods, no asm/cgo/
	// linkname/reflect-call), and ZERO direct importers may reference any of
	// those exported functions.
	totalImporters := 0
	var closedSummary []string
	for _, tp := range targetPkgs {
		importers := importersByTarget[tp]
		pInfo, inGraph := pkgByPath[tp]
		if !inGraph && len(importers) == 0 {
			closedSummary = append(closedSummary, tp+" (absent)")
			continue
		}
		syms := symsByPkg[tp]
		if len(syms) == 0 {
			return blockedResult(fmt.Sprintf("all_go AST blocked: linked package %s has no declared symbols (package-level only)", tp))
		}
		pkgDir := pInfo.Dir
		if pkgDir == "" && hasVendor {
			cand := filepath.Join(repoDir, "vendor", filepath.FromSlash(tp))
			if isDir(cand) {
				pkgDir = cand
			}
		}
		if pkgDir == "" {
			return blockedResult(fmt.Sprintf("all_go AST blocked: source directory unavailable for linked package %s", tp))
		}
		if len(pInfo.SFiles) > 0 || len(pInfo.CgoFiles) > 0 {
			return blockedResult(fmt.Sprintf("all_go AST blocked: target package %s contains assembly or cgo files", tp))
		}

		ep, epErr := computePackageEntrypoints(pkgDir, pInfo.Name, syms)
		if epErr != nil {
			return blockedResult(fmt.Sprintf("all_go AST blocked on %s: %v", tp, epErr))
		}
		if len(ep.expFuncs) == 0 {
			return blockedResult(fmt.Sprintf("all_go AST blocked on %s: no exported package-level entrypoint functions found", tp))
		}
		pkgName := pInfo.Name
		if pkgName == "" {
			pkgName = ep.pkgName
		}
		if pkgName == "" {
			return blockedResult(fmt.Sprintf("all_go AST blocked on %s: unknown Go package name", tp))
		}

		// Verify every direct importer of tp has 0 references to ep.expFuncs.
		impNames := make([]string, 0, len(importers))
		for name := range importers {
			impNames = append(impNames, name)
		}
		sort.Strings(impNames)
		for _, impName := range impNames {
			impDir := importers[impName]
			if impDir == "" {
				return blockedResult(fmt.Sprintf("all_go AST blocked: source dir missing for importer %s of %s", impName, tp))
			}
			hit, scanErr := checkImporterDirForFuncs(impDir, tp, pkgName, ep.expFuncs)
			if scanErr != nil {
				return blockedResult(fmt.Sprintf("all_go AST blocked scanning importer %s of %s: %v", impName, tp, scanErr))
			}
			if hit != "" {
				return blockedResult(fmt.Sprintf("all_go AST found live reference to %s in %s (%s)", tp, impName, hit))
			}
			totalImporters++
		}

		fnList := make([]string, 0, len(ep.expFuncs))
		for fn := range ep.expFuncs {
			fnList = append(fnList, fn)
		}
		sort.Strings(fnList)
		closedSummary = append(closedSummary, fmt.Sprintf("%s entrypoints [%s] unreferenced across %d direct importer(s)", tp, strings.Join(fnList, ", "), len(impNames)))
	}

	return AllGoASTResult{
		Closed:       true,
		Verdict:      VerdictNoExploitPathFound,
		Basis:        "all_go_ast_unreferenced",
		Reason:       fmt.Sprintf("compile-free all_go AST analysis (%d packages, 0 build errors): %s", len(pkgs), strings.Join(closedSummary, "; ")),
		PackageList:  len(pkgs),
		Importers:    totalImporters,
		UsedGOOS:     usedGOOS,
		UsedGOARCH:   usedGOARCH,
		ExcludedSyms: osExcludedSyms,
	}
}

func collectAllGoTargets(v *domain.Vulnerability, aff domain.AffectedResult) (mods []string, pkgs []string, symsByPkg map[string][]string, ok bool) {
	selectedMods := map[string]bool{}
	for _, m := range aff.SelectedModules {
		if strings.TrimSpace(m) != "" {
			selectedMods[m] = true
		}
	}
	if len(selectedMods) == 0 && strings.TrimSpace(aff.SelectedModule) != "" {
		selectedMods[aff.SelectedModule] = true
	}
	if len(selectedMods) == 0 && strings.TrimSpace(v.Module) != "" {
		selectedMods[v.Module] = true
	}
	if len(selectedMods) == 0 {
		return nil, nil, nil, false
	}

	for m := range selectedMods {
		if !isThirdPartyModulePath(m) {
			return nil, nil, nil, false
		}
		mods = append(mods, m)
	}
	sort.Strings(mods)

	pkgSet := map[string]bool{}
	symsByPkg = map[string][]string{}
	symSeen := map[string]map[string]bool{}
	addPkg := func(p string) {
		p = strings.TrimSpace(p)
		if p != "" && !pkgSet[p] {
			pkgSet[p] = true
			pkgs = append(pkgs, p)
		}
	}
	addSym := func(p, s string) {
		p = strings.TrimSpace(p)
		s = strings.TrimSpace(s)
		if p == "" || s == "" {
			return
		}
		addPkg(p)
		if symSeen[p] == nil {
			symSeen[p] = map[string]bool{}
		}
		if !symSeen[p][s] {
			symSeen[p][s] = true
			symsByPkg[p] = append(symsByPkg[p], s)
		}
	}

	if len(v.AffectedModules) > 0 {
		for _, am := range v.AffectedModules {
			if !selectedMods[am.Module] {
				continue
			}
			modHasPkg := false
			for _, ap := range am.AffectedPackages {
				if strings.TrimSpace(ap.Path) != "" {
					modHasPkg = true
					addPkg(ap.Path)
					for _, s := range ap.Symbols {
						addSym(ap.Path, s)
					}
				}
			}
			for _, s := range am.AffectedSymbols {
				if strings.TrimSpace(s.Package) != "" {
					modHasPkg = true
					addSym(s.Package, s.Symbol)
				}
			}
			// Every selected affected module must declare affected packages;
			// if one selected module is module-only (no packages), bail out.
			if !modHasPkg {
				return nil, nil, nil, false
			}
		}
	}
	if len(pkgs) == 0 {
		for _, ap := range v.AffectedPackages {
			addPkg(ap.Path)
			for _, s := range ap.Symbols {
				addSym(ap.Path, s)
			}
		}
		for _, s := range v.AffectedSymbols {
			addSym(s.Package, s.Symbol)
		}
	}
	if len(pkgs) == 0 {
		return nil, nil, nil, false
	}
	for _, p := range pkgs {
		if !isThirdPartyModulePath(p) {
			return nil, nil, nil, false
		}
	}
	sort.Strings(pkgs)
	return mods, pkgs, symsByPkg, true
}

func loadCompleteGoListGraph(ctx context.Context, repoDir string, snap domain.ProductSnapshot, explicitGOOS bool, targetPatterns []string) ([]goListPkg, string, string, error) {
	listPatterns := targetPatterns
	if len(listPatterns) == 0 {
		listPatterns = []string{"./..."}
	}
	run := func(goos, goarch string, tags []string) ([]goListPkg, error) {
		args := []string{"list", "-e", "-deps", "-json"}
		if len(tags) > 0 {
			args = append(args, "-tags", strings.Join(tags, ","))
		}
		args = append(args, listPatterns...)
		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Dir = repoDir
		env := append([]string{}, os.Environ()...)
		if goos != "" {
			env = append(env, "GOOS="+goos)
		}
		if goarch != "" {
			env = append(env, "GOARCH="+goarch)
		}
		// CGO_ENABLED=1 lets `go list` resolve import edges of cgo packages
		// (like vendor/github.com/proglottis/gpgme) without invoking gcc.
		env = append(env, "CGO_ENABLED=1")
		cmd.Env = env

		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("go list -e -deps failed: %w: %s", err, strings.TrimSpace(stderr.String()))
		}

		var out []goListPkg
		dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
		errCount := 0
		var firstErr string
		for {
			var p goListPkg
			if err := dec.Decode(&p); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return nil, fmt.Errorf("decode go list json: %w", err)
			}
			if p.Error != nil || p.Incomplete {
				errCount++
				if firstErr == "" {
					if p.Error != nil && p.Error.Err != "" {
						firstErr = fmt.Sprintf("%s: %s", p.ImportPath, p.Error.Err)
					} else {
						firstErr = fmt.Sprintf("%s: incomplete", p.ImportPath)
					}
				}
			}
			out = append(out, p)
		}
		if len(out) == 0 {
			return nil, errors.New("go list returned 0 packages")
		}
		if errCount > 0 {
			return nil, fmt.Errorf("go list graph incomplete (%d package error(s), e.g. %s)", errCount, firstErr)
		}
		return out, nil
	}

	pkgs, err := run(snap.GOOS, snap.GOARCH, snap.BuildTags)
	if err == nil {
		return pkgs, snap.GOOS, snap.GOARCH, nil
	}
	if !explicitGOOS && snap.GOOS != "linux" {
		linuxArch := snap.GOARCH
		if linuxArch == "" || snap.GOOS == "darwin" {
			linuxArch = "amd64"
		}
		if lPkgs, lErr := run("linux", linuxArch, snap.BuildTags); lErr == nil {
			return lPkgs, "linux", linuxArch, nil
		}
	}
	return nil, snap.GOOS, snap.GOARCH, err
}

type rootAllGoScan struct {
	hasPlugin              bool
	hasLinkname            bool
	directTargetDirs       map[string]map[string]bool // targetPkg -> set of dirs
	extraThirdPartyImports map[string]bool            // third-party imports not in go list graph
}

func scanRootModuleAllGo(repoDir string, targetPkgs, targetMods []string, pkgByPath map[string]goListPkg, targetPatterns []string) (rootAllGoScan, error) {
	res := rootAllGoScan{
		directTargetDirs:       map[string]map[string]bool{},
		extraThirdPartyImports: map[string]bool{},
	}
	targetSet := map[string]bool{}
	for _, tp := range targetPkgs {
		targetSet[tp] = true
	}
	mainMod := readMainModulePath(repoDir)

	scanFile := func(p string) error {
		imps, hasLN, pErr := parseFileImportsAndLinkname(p, targetPkgs)
		if pErr != nil {
			return fmt.Errorf("parse %s: %w", p, pErr)
		}
		if hasLN {
			res.hasLinkname = true
		}
		for _, imp := range imps {
			if imp == "plugin" {
				res.hasPlugin = true
			}
			if targetSet[imp] {
				if res.directTargetDirs[imp] == nil {
					res.directTargetDirs[imp] = map[string]bool{}
				}
				res.directTargetDirs[imp][filepath.Dir(p)] = true
				continue
			}
			if _, inGraph := pkgByPath[imp]; inGraph {
				continue
			}
			if mainMod != "" && (imp == mainMod || strings.HasPrefix(imp, mainMod+"/")) {
				continue
			}
			if isThirdPartyModulePath(imp) || belongsToAnyModule(imp, targetMods) {
				res.extraThirdPartyImports[imp] = true
			}
		}
		return nil
	}

	// When explicit target package patterns are active and their complete
	// syntactic all-build-tags closure resolves cleanly, scan ONLY those
	// directories so unshipped sibling entrypoints (e.g. ./cmd/admin) do not
	// pollute the scoped target (e.g. ./cmd/api).
	if len(targetPatterns) > 0 {
		if allowedDirs, ok := resolveScopedRootDirs(repoDir, mainMod, targetPatterns, pkgByPath); ok {
			dirs := make([]string, 0, len(allowedDirs))
			for d := range allowedDirs {
				dirs = append(dirs, d)
			}
			sort.Strings(dirs)
			for _, dir := range dirs {
				entries, err := os.ReadDir(dir)
				if err != nil {
					return res, err
				}
				for _, e := range entries {
					if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
						continue
					}
					if err := scanFile(filepath.Join(dir, e.Name())); err != nil {
						return res, err
					}
				}
			}
			return res, nil
		}
	}

	err := filepath.WalkDir(repoDir, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.IsDir() {
			name := d.Name()
			if skipDirs[name] {
				return filepath.SkipDir
			}
			// Respect nested go.mod module boundaries (separate Go modules are
			// outside the root module's `./...` scope unless imported by root,
			// in which case go list already includes them).
			if p != repoDir {
				if _, sErr := os.Stat(filepath.Join(p, "go.mod")); sErr == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		return scanFile(p)
	})
	return res, err
}

func parseFileImportsAndLinkname(path string, targetPkgs []string) (imports []string, hasLinkname bool, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	if bytes.Contains(raw, []byte("//go:linkname")) {
		for _, tp := range targetPkgs {
			if bytes.Contains(raw, []byte(tp)) {
				hasLinkname = true
				break
			}
		}
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, raw, parser.ImportsOnly)
	if err != nil {
		return nil, hasLinkname, err
	}
	for _, spec := range f.Imports {
		if spec.Path == nil {
			continue
		}
		u, uErr := strconv.Unquote(spec.Path.Value)
		if uErr == nil && u != "" {
			imports = append(imports, u)
		}
	}
	return imports, hasLinkname, nil
}

// expandVendoredImports performs a bounded all_go BFS through vendor/ starting
// from build-tag-excluded third-party imports not in the go list graph. If any
// reachable vendored package imports a target package, it is recorded so Mode 1
// rejects package absence and Mode 2 scans it for references. If any reachable
// third-party package is missing from vendor/, it returns an error (abstain).
func expandVendoredImports(
	repoDir string,
	seeds map[string]bool,
	targetSet map[string]bool,
	targetMods []string,
	pkgByPath map[string]goListPkg,
) (map[string]map[string]string, error) {
	vendorRoot := filepath.Join(repoDir, "vendor")
	hits := map[string]map[string]string{}
	visited := map[string]bool{}
	queue := make([]string, 0, len(seeds))
	for imp := range seeds {
		queue = append(queue, imp)
	}
	sort.Strings(queue)

	targetPkgs := make([]string, 0, len(targetSet))
	for tp := range targetSet {
		targetPkgs = append(targetPkgs, tp)
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur] {
			continue
		}
		visited[cur] = true
		if _, inGraph := pkgByPath[cur]; inGraph {
			continue
		}
		if !isThirdPartyModulePath(cur) && !belongsToAnyModule(cur, targetMods) {
			continue
		}
		dir := filepath.Join(vendorRoot, filepath.FromSlash(cur))
		if !isDir(dir) {
			return nil, fmt.Errorf("build-tag-excluded import %s not found in vendor/", cur)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("read vendored pkg %s: %w", cur, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			full := filepath.Join(dir, e.Name())
			imps, hasLN, pErr := parseFileImportsAndLinkname(full, targetPkgs)
			if pErr != nil {
				return nil, fmt.Errorf("parse vendored file %s: %w", full, pErr)
			}
			if hasLN {
				return nil, fmt.Errorf("vendored file %s contains //go:linkname targeting affected package", full)
			}
			for _, imp := range imps {
				if targetSet[imp] {
					if hits[imp] == nil {
						hits[imp] = map[string]string{}
					}
					hits[imp][cur] = dir
				} else if !visited[imp] {
					if _, inGraph := pkgByPath[imp]; !inGraph && (isThirdPartyModulePath(imp) || belongsToAnyModule(imp, targetMods)) {
						queue = append(queue, imp)
					}
				}
			}
		}
	}
	return hits, nil
}

type pkgEntrypoints struct {
	pkgName  string
	expFuncs map[string]bool
}

// computePackageEntrypoints parses every non-test .go file in targetPkgDir and
// computes the conservative backward-reachability closure of targetSyms inside
// the package. It succeeds ONLY when:
//   - targetPkgDir has zero .s assembly files, zero //go:linkname, zero cgo,
//     and zero reflective method/function invocations;
//   - every symbol in targetSyms matches a declaration in targetPkgDir;
//   - the reverse-reachable closure contains 0 init() functions, 0 package-level
//     vars, and 0 exported methods (leaving ONLY exported package-level functions).
func computePackageEntrypoints(targetPkgDir, expectedPkgName string, targetSyms []string) (pkgEntrypoints, error) {
	entries, err := os.ReadDir(targetPkgDir)
	if err != nil {
		return pkgEntrypoints{}, fmt.Errorf("read package dir: %w", err)
	}

	type declNode struct {
		id       string // "func:Name", "method:Recv.Name", "init:N", "var:Name#N"
		kind     string // "func" | "method" | "init" | "var"
		name     string // func or method name
		recv     string // receiver type name (for method)
		exported bool
		idents   map[string]bool
		selNames map[string]bool
	}

	fset := token.NewFileSet()
	var nodes []*declNode
	nodesByName := map[string][]*declNode{}   // func name -> nodes
	methodsByName := map[string][]*declNode{} // method name -> nodes
	nodesBySym := map[string][]*declNode{}    // "Name" or "Recv.Name" -> nodes
	pkgName := expectedPkgName
	initSeq := 0
	varSeq := 0

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".s") || strings.HasSuffix(name, ".S") {
			return pkgEntrypoints{}, fmt.Errorf("contains assembly file %s", name)
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		full := filepath.Join(targetPkgDir, name)
		raw, rErr := os.ReadFile(full)
		if rErr != nil {
			return pkgEntrypoints{}, fmt.Errorf("read %s: %w", name, rErr)
		}
		f, pErr := parser.ParseFile(fset, full, raw, 0)
		if pErr != nil {
			return pkgEntrypoints{}, fmt.Errorf("parse %s: %w", name, pErr)
		}
		if f.Name != nil && f.Name.Name != "" {
			if strings.HasSuffix(f.Name.Name, "_test") {
				continue
			}
			// Skip build-ignored standalone tool/generator `package main` files
			// sitting alongside a library package directory.
			if expectedPkgName != "" && expectedPkgName != "main" && f.Name.Name == "main" {
				continue
			}
			if pkgName == "" {
				pkgName = f.Name.Name
			}
		}
		if bytes.Contains(raw, []byte("//go:linkname")) {
			return pkgEntrypoints{}, fmt.Errorf("contains //go:linkname in %s", name)
		}

		// Guard against cgo and dynamic reflect method/call dispatch in target package.
		hasReflect := false
		for _, imp := range f.Imports {
			if imp.Path == nil {
				continue
			}
			u, _ := strconv.Unquote(imp.Path.Value)
			if u == "C" {
				return pkgEntrypoints{}, fmt.Errorf("uses cgo in %s", name)
			}
			if u == "reflect" {
				hasReflect = true
			}
		}
		if hasReflect && fileHasReflectInvoke(f) {
			return pkgEntrypoints{}, fmt.Errorf("uses reflective call/method lookup in %s", name)
		}

		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name == nil {
					continue
				}
				dn := &declNode{
					name:     d.Name.Name,
					idents:   map[string]bool{},
					selNames: map[string]bool{},
				}
				if d.Recv == nil && d.Name.Name == "init" {
					initSeq++
					dn.id = fmt.Sprintf("init:%d", initSeq)
					dn.kind = "init"
				} else if d.Recv == nil {
					dn.id = "func:" + d.Name.Name
					dn.kind = "func"
					dn.exported = ast.IsExported(d.Name.Name)
					nodesByName[d.Name.Name] = append(nodesByName[d.Name.Name], dn)
					nodesBySym[d.Name.Name] = append(nodesBySym[d.Name.Name], dn)
				} else {
					recv := extractRecvTypeName(d.Recv)
					dn.id = fmt.Sprintf("method:%s.%s#%d", recv, d.Name.Name, len(nodes))
					dn.kind = "method"
					dn.recv = recv
					dn.exported = ast.IsExported(d.Name.Name)
					methodsByName[d.Name.Name] = append(methodsByName[d.Name.Name], dn)
					if recv != "" {
						nodesBySym[recv+"."+d.Name.Name] = append(nodesBySym[recv+"."+d.Name.Name], dn)
					}
				}
				if d.Body != nil {
					collectASTRefs(d.Body, dn.idents, dn.selNames)
				}
				nodes = append(nodes, dn)

			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, sp := range d.Specs {
					vs, ok := sp.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, ident := range vs.Names {
						varSeq++
						dn := &declNode{
							id:       fmt.Sprintf("var:%s#%d", ident.Name, varSeq),
							kind:     "var",
							name:     ident.Name,
							exported: ast.IsExported(ident.Name),
							idents:   map[string]bool{},
							selNames: map[string]bool{},
						}
						if i < len(vs.Values) {
							collectASTRefs(vs.Values[i], dn.idents, dn.selNames)
						} else if len(vs.Values) == 1 && len(vs.Names) > 1 {
							collectASTRefs(vs.Values[0], dn.idents, dn.selNames)
						}
						if vs.Type != nil {
							collectASTRefs(vs.Type, dn.idents, dn.selNames)
						}
						nodesByName[ident.Name] = append(nodesByName[ident.Name], dn)
						nodesBySym[ident.Name] = append(nodesBySym[ident.Name], dn)
						nodes = append(nodes, dn)
					}
				}
			}
		}
	}

	// Build conservative reverse edges: calleeNode.id -> callerNodes.
	revEdges := map[string][]*declNode{}
	for _, caller := range nodes {
		seenCallee := map[string]bool{}
		for id := range caller.idents {
			for _, callee := range nodesByName[id] {
				if callee.id != caller.id && !seenCallee[callee.id] {
					seenCallee[callee.id] = true
					revEdges[callee.id] = append(revEdges[callee.id], caller)
				}
			}
		}
		for sel := range caller.selNames {
			for _, callee := range methodsByName[sel] {
				if callee.id != caller.id && !seenCallee[callee.id] {
					seenCallee[callee.id] = true
					revEdges[callee.id] = append(revEdges[callee.id], caller)
				}
			}
		}
	}

	// Seed BFS with every declared affected symbol. Every symbol MUST match
	// at least one declaration in this package, otherwise abstain conservatively.
	visited := map[string]*declNode{}
	var queue []*declNode
	for _, rawSym := range targetSyms {
		sym := strings.TrimSpace(rawSym)
		if sym == "" {
			continue
		}
		matched := nodesBySym[sym]
		if len(matched) == 0 && strings.Contains(sym, ".") {
			// Handle pointer-style or nested receiver notation like "(*Type).Method".
			clean := strings.NewReplacer("*", "", "(", "", ")", "").Replace(sym)
			matched = nodesBySym[clean]
		}
		if len(matched) == 0 {
			return pkgEntrypoints{}, fmt.Errorf("affected symbol %q not declared in %s", sym, targetPkgDir)
		}
		for _, n := range matched {
			if visited[n.id] == nil {
				visited[n.id] = n
				queue = append(queue, n)
			}
		}
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, caller := range revEdges[cur.id] {
			if visited[caller.id] == nil {
				visited[caller.id] = caller
				queue = append(queue, caller)
			}
		}
	}

	expFuncs := map[string]bool{}
	for _, n := range visited {
		switch n.kind {
		case "init":
			return pkgEntrypoints{}, errors.New("affected symbol is reachable from package init()")
		case "var":
			return pkgEntrypoints{}, fmt.Errorf("affected symbol is reachable from package-level var %s", n.name)
		case "method":
			if n.exported {
				return pkgEntrypoints{}, fmt.Errorf("affected symbol is reachable from exported method %s.%s", n.recv, n.name)
			}
		case "func":
			if n.exported {
				expFuncs[n.name] = true
			}
		}
	}

	return pkgEntrypoints{
		pkgName:  pkgName,
		expFuncs: expFuncs,
	}, nil
}

func collectASTRefs(node ast.Node, idents, selNames map[string]bool) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if x.Name != "" && x.Name != "_" {
				idents[x.Name] = true
			}
		case *ast.SelectorExpr:
			if x.Sel != nil && x.Sel.Name != "" {
				selNames[x.Sel.Name] = true
			}
		}
		return true
	})
}

func extractRecvTypeName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	return exprTypeIdent(recv.List[0].Type)
}

func exprTypeIdent(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return exprTypeIdent(t.X)
	case *ast.IndexExpr:
		return exprTypeIdent(t.X)
	case *ast.IndexListExpr:
		return exprTypeIdent(t.X)
	default:
		return ""
	}
}

func fileHasReflectInvoke(f *ast.File) bool {
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		if found {
			return false
		}
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil {
			return true
		}
		switch sel.Sel.Name {
		case "MethodByName", "Method", "Call", "CallSlice":
			found = true
			return false
		}
		return true
	})
	return found
}

// checkImporterDirForFuncs parses every non-test .go file in impDir (all build
// tags) and checks whether any file importing targetPkg references any exported
// function in expFuncs. Dot-imports and //go:linkname targeting targetPkg are
// conservatively rejected with an error.
func checkImporterDirForFuncs(impDir, targetPkg, targetPkgName string, expFuncs map[string]bool) (hit string, err error) {
	entries, err := os.ReadDir(impDir)
	if err != nil {
		return "", fmt.Errorf("read importer dir: %w", err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		full := filepath.Join(impDir, e.Name())
		raw, rErr := os.ReadFile(full)
		if rErr != nil {
			return "", fmt.Errorf("read %s: %w", full, rErr)
		}
		if bytes.Contains(raw, []byte("//go:linkname")) && bytes.Contains(raw, []byte(targetPkg)) {
			return "", fmt.Errorf("//go:linkname targeting %s in %s", targetPkg, e.Name())
		}
		// Fast imports-only AST parse first: skips full AST parsing for files that
		// do not import targetPkg while handling any valid Go string literal syntax.
		impFile, pErr := parser.ParseFile(fset, full, raw, parser.ImportsOnly)
		if pErr != nil {
			return "", fmt.Errorf("parse %s: %w", full, pErr)
		}
		var aliases []string
		for _, imp := range impFile.Imports {
			if imp.Path == nil {
				continue
			}
			u, uErr := strconv.Unquote(imp.Path.Value)
			if uErr != nil || u != targetPkg {
				continue
			}
			if imp.Name == nil {
				aliases = append(aliases, targetPkgName)
			} else {
				switch imp.Name.Name {
				case "_":
					// Blank import only runs init()/vars, already proven empty in targetPkg.
				case ".":
					return "", fmt.Errorf("dot-import of %s in %s", targetPkg, e.Name())
				default:
					aliases = append(aliases, imp.Name.Name)
				}
			}
		}
		if len(aliases) == 0 {
			continue
		}
		f, pErr := parser.ParseFile(fset, full, raw, 0)
		if pErr != nil {
			return "", fmt.Errorf("parse %s: %w", full, pErr)
		}
		aliasSet := map[string]bool{}
		for _, a := range aliases {
			aliasSet[a] = true
		}

		var foundHit string
		ast.Inspect(f, func(n ast.Node) bool {
			if foundHit != "" {
				return false
			}
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || sel.Sel == nil {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if aliasSet[id.Name] && expFuncs[sel.Sel.Name] {
				pos := fset.Position(sel.Pos())
				foundHit = fmt.Sprintf("%s:%d: %s.%s", e.Name(), pos.Line, id.Name, sel.Sel.Name)
				return false
			}
			return true
		})
		if foundHit != "" {
			return foundHit, nil
		}
	}
	return "", nil
}

func belongsToAnyModule(importPath string, mods []string) bool {
	for _, m := range mods {
		if importPath == m || strings.HasPrefix(importPath, m+"/") {
			return true
		}
	}
	return false
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func normalizeSymLookup(sym string) string {
	return strings.NewReplacer("*", "", "(", "", ")", "").Replace(strings.TrimSpace(sym))
}

// classifySymbolsByBuildFiles parses compiled (GoFiles/CgoFiles) and excluded
// (IgnoredGoFiles) non-test Go files in pInfo.Dir and returns the declared
// symbol sets ("Func" and "Recv.Method") for each group.
func classifySymbolsByBuildFiles(pInfo goListPkg) (compiled, ignored map[string]bool, err error) {
	compiled = map[string]bool{}
	ignored = map[string]bool{}
	fset := token.NewFileSet()

	scanFiles := func(files []string, dst map[string]bool) error {
		for _, name := range files {
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			full := filepath.Join(pInfo.Dir, name)
			f, pErr := parser.ParseFile(fset, full, nil, 0)
			if pErr != nil {
				return pErr
			}
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Name == nil {
						continue
					}
					if d.Recv == nil {
						dst[d.Name.Name] = true
					} else if recv := extractRecvTypeName(d.Recv); recv != "" {
						dst[recv+"."+d.Name.Name] = true
					}
				case *ast.GenDecl:
					if d.Tok != token.VAR {
						continue
					}
					for _, sp := range d.Specs {
						vs, ok := sp.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for _, id := range vs.Names {
							if id.Name != "" && id.Name != "_" {
								dst[id.Name] = true
							}
						}
					}
				}
			}
		}
		return nil
	}

	compiledFiles := append(append([]string{}, pInfo.GoFiles...), pInfo.CgoFiles...)
	if err := scanFiles(compiledFiles, compiled); err != nil {
		return nil, nil, err
	}
	if err := scanFiles(pInfo.IgnoredGoFiles, ignored); err != nil {
		return nil, nil, err
	}
	return compiled, ignored, nil
}

// collectAllGoProductCallSites scans direct product importers (dirs inside
// repoDir, excluding vendor/) for references to declared exported symbols of
// targetPkgs so Step 3 gets immediate file:line pointers even when govulncheck
// OOMs or typed goanalysis times out on huge monorepos.
func collectAllGoProductCallSites(
	repoDir string,
	targetPkgs []string,
	symsByPkg map[string][]string,
	pkgByPath map[string]goListPkg,
	importersByTarget map[string]map[string]string,
	maxSites int,
) []CallSite {
	if maxSites <= 0 {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(repoDir); err == nil {
		repoDir = resolved
	}
	var out []CallSite
	seen := map[string]bool{}
	fset := token.NewFileSet()

	for _, tp := range targetPkgs {
		importers := importersByTarget[tp]
		if len(importers) == 0 {
			continue
		}
		pkgName := pkgByPath[tp].Name
		if pkgName == "" {
			if i := strings.LastIndexByte(tp, '/'); i >= 0 {
				pkgName = tp[i+1:]
			} else {
				pkgName = tp
			}
		}
		// Build set of interesting exported names (functions + method names + type names).
		wantNames := map[string]bool{}
		for _, rawSym := range symsByPkg[tp] {
			clean := normalizeSymLookup(rawSym)
			if clean == "" {
				continue
			}
			parts := strings.Split(clean, ".")
			for _, p := range parts {
				if p != "" && ast.IsExported(p) {
					wantNames[p] = true
				}
			}
		}

		impNames := make([]string, 0, len(importers))
		for name := range importers {
			impNames = append(impNames, name)
		}
		sort.Strings(impNames)

		for _, impName := range impNames {
			impDir := importers[impName]
			if impDir == "" {
				continue
			}
			relDir := repoRelativePath(repoDir, impDir)
			if relDir == "" || strings.HasPrefix(relDir, "vendor/") || relDir == "vendor" {
				continue
			}
			entries, err := os.ReadDir(impDir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
					continue
				}
				full := filepath.Join(impDir, e.Name())
				relFile := repoRelativeFile(repoDir, full)
				if relFile == "" {
					continue
				}
				raw, rErr := os.ReadFile(full)
				if rErr != nil {
					continue
				}
				impFile, pErr := parser.ParseFile(fset, full, raw, parser.ImportsOnly)
				if pErr != nil {
					continue
				}
				aliasSet := map[string]bool{}
				for _, imp := range impFile.Imports {
					if imp.Path == nil {
						continue
					}
					u, uErr := strconv.Unquote(imp.Path.Value)
					if uErr != nil || u != tp {
						continue
					}
					if imp.Name == nil {
						aliasSet[pkgName] = true
					} else if imp.Name.Name != "_" && imp.Name.Name != "." {
						aliasSet[imp.Name.Name] = true
					}
				}
				if len(aliasSet) == 0 {
					continue
				}
				f, pErr := parser.ParseFile(fset, full, raw, 0)
				if pErr != nil {
					continue
				}
				for _, decl := range f.Decls {
					fd, ok := decl.(*ast.FuncDecl)
					if !ok || fd.Body == nil {
						continue
					}
					fnName := ""
					if fd.Name != nil {
						fnName = fd.Name.Name
					}
					ast.Inspect(fd.Body, func(n ast.Node) bool {
						if len(out) >= maxSites {
							return false
						}
						sel, ok := n.(*ast.SelectorExpr)
						if !ok || sel.Sel == nil {
							return true
						}
						matchedSym := ""
						if id, ok := sel.X.(*ast.Ident); ok && aliasSet[id.Name] {
							if len(wantNames) == 0 || wantNames[sel.Sel.Name] {
								matchedSym = tp + "." + sel.Sel.Name
							}
						} else if len(wantNames) > 0 && wantNames[sel.Sel.Name] && ast.IsExported(sel.Sel.Name) {
							// Also catch method calls like dec.Decode(...) or srv.Serve(...) inside files importing tp.
							matchedSym = tp + "." + sel.Sel.Name
						}
						if matchedSym == "" {
							return true
						}
						pos := fset.Position(sel.Pos())
						key := fmt.Sprintf("%s:%d", relFile, pos.Line)
						if seen[key] {
							return true
						}
						seen[key] = true
						out = append(out, CallSite{
							File:     relFile,
							Line:     pos.Line,
							Function: fnName,
							Symbol:   matchedSym,
							Source:   "all_go_ast",
						})
						return true
					})
					if len(out) >= maxSites {
						return out
					}
				}
			}
		}
	}
	return out
}
