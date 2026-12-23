package harness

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
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/davniy/izyan/internal/domain"
)

const vendorCompareDownloadTimeout = 90 * time.Second

// VendorCompareStatus describes the result of comparing vendored Go package
// files against a published module release (either the first fixed version for
// fixcheck, or the installed version itself for releasecheck).
type VendorCompareStatus string

const (
	VendorCompareUnknown   VendorCompareStatus = "unknown"
	VendorCompareIdentical VendorCompareStatus = "identical"
	VendorCompareDiffers   VendorCompareStatus = "differs"
)

// VendorCompareResult captures one deterministic byte-level package comparison
// between <repo>/vendor/<module> and a published module source directory.
type VendorCompareResult struct {
	Kind             string              `json:"kind"` // "fixcheck" or "releasecheck"
	Module           string              `json:"module"`
	InstalledVersion string              `json:"installed_version,omitempty"`
	TargetVersion    string              `json:"target_version,omitempty"`
	Status           VendorCompareStatus `json:"status"`
	PackagesCompared int                 `json:"packages_compared,omitempty"`
	DiffFiles        []string            `json:"diff_files,omitempty"`
	Note             string              `json:"note,omitempty"`
}

// VendorCompareOptions configures where published reference module sources are
// located (local module cache, optional hermetic cache dir, optional download).
type VendorCompareOptions struct {
	CacheDir        string // optional hermetic cache root (<CacheDir>/gomod)
	GoModCache      string // optional override for GOMODCACHE (used by tests)
	DownloadModules bool   // allow `go mod download` into <CacheDir>/gomod when missing
}

// CheckVendorFixIdentical compares every affected package of a vendored
// third-party module against the smallest fixed release named by the advisory
// above the installed version.
//
// Safety invariant (false-safe = 0):
//   - Returns VendorCompareIdentical ONLY when the repo is vendored, EVERY
//     affected package of the module exists in both vendor and the published
//     fixed release, EVERY non-test .go file in those packages is readable and
//     byte-identical, and no extra/missing non-test .go file exists on either side.
//   - Never operates on stdlib/toolchain or advisories with no named packages.
func CheckVendorFixIdentical(
	ctx context.Context,
	repoDir string,
	vuln *domain.Vulnerability,
	modPath string,
	installedVersion string,
	opts VendorCompareOptions,
) VendorCompareResult {
	res := VendorCompareResult{
		Kind:             "fixcheck",
		Module:           strings.TrimSpace(modPath),
		InstalledVersion: strings.TrimSpace(installedVersion),
		Status:           VendorCompareUnknown,
	}
	if vuln == nil || !isThirdPartyModulePath(res.Module) || res.InstalledVersion == "" {
		return res
	}
	fixedVer := firstFixedVersionForModule(vuln, res.Module, res.InstalledVersion)
	if fixedVer == "" {
		res.Note = fmt.Sprintf("advisory names no fixed release above %s for %s", res.InstalledVersion, res.Module)
		return res
	}
	res.TargetVersion = fixedVer
	return compareVendoredPackagesToPublished(ctx, repoDir, vuln, res, opts)
}

// CheckVendorReleaseMatch compares every affected package of a vendored
// third-party module against the published copy of its own installed version.
// This detects locally modified/forked vendored code whose go.mod/modules.txt
// version looks fixed while vendor/ files diverge from the upstream release.
func CheckVendorReleaseMatch(
	ctx context.Context,
	repoDir string,
	vuln *domain.Vulnerability,
	modPath string,
	installedVersion string,
	opts VendorCompareOptions,
) VendorCompareResult {
	res := VendorCompareResult{
		Kind:             "releasecheck",
		Module:           strings.TrimSpace(modPath),
		InstalledVersion: strings.TrimSpace(installedVersion),
		TargetVersion:    strings.TrimSpace(installedVersion),
		Status:           VendorCompareUnknown,
	}
	if vuln == nil || !isThirdPartyModulePath(res.Module) || res.InstalledVersion == "" {
		return res
	}
	return compareVendoredPackagesToPublished(ctx, repoDir, vuln, res, opts)
}

func compareVendoredPackagesToPublished(
	ctx context.Context,
	repoDir string,
	vuln *domain.Vulnerability,
	res VendorCompareResult,
	opts VendorCompareOptions,
) VendorCompareResult {
	vendorRoot := filepath.Join(repoDir, "vendor", filepath.FromSlash(res.Module))
	if !isDir(vendorRoot) {
		res.Note = fmt.Sprintf("vendor source unavailable for %s@%s", res.Module, res.InstalledVersion)
		return res
	}
	relPkgs := moduleRelativeAffectedPackages(vuln, res.Module)
	if len(relPkgs) == 0 {
		res.Note = fmt.Sprintf("advisory names no affected package paths under %s", res.Module)
		return res
	}
	pubDir, err := locatePublishedModuleDir(ctx, res.Module, res.TargetVersion, opts)
	if err != nil {
		res.Note = fmt.Sprintf("published release %s@%s unavailable: %v", res.Module, res.TargetVersion, err)
		return res
	}
	if pubDir == "" {
		res.Note = fmt.Sprintf("published release %s@%s not found in local module cache", res.Module, res.TargetVersion)
		return res
	}

	compared, differing, missing, unreadable := 0, 0, 0, 0
	var diffFiles []string
	for _, rel := range relPkgs {
		if ctx.Err() != nil {
			res.Note = ctx.Err().Error()
			return res
		}
		vFiles, vOK := listPackageNonTestGoFiles(vendorRoot, rel)
		pFiles, pOK := listPackageNonTestGoFiles(pubDir, rel)
		pkgLabel := res.Module
		if rel != "." {
			pkgLabel = res.Module + "/" + rel
		}
		switch {
		case vOK && pOK:
			changed, complete := diffPackageGoFiles(vendorRoot, pubDir, rel, vFiles, pFiles)
			switch {
			case len(changed) > 0:
				differing++
				for _, ch := range changed {
					if len(diffFiles) < 6 {
						diffFiles = append(diffFiles, pkgLabel+": "+ch)
					}
				}
			case complete:
				compared++
			default:
				unreadable++
			}
		case vOK || pOK:
			missing++
		default:
			missing++
		}
	}

	res.PackagesCompared = compared
	res.DiffFiles = diffFiles
	switch {
	case differing > 0:
		res.Status = VendorCompareDiffers
		res.Note = fmt.Sprintf("vendored %s@%s differs from published %s (%s)", res.Module, res.InstalledVersion, res.TargetVersion, strings.Join(diffFiles, "; "))
	case compared > 0 && missing == 0 && unreadable == 0:
		res.Status = VendorCompareIdentical
		res.Note = fmt.Sprintf("all %d affected package(s) of vendored %s@%s are byte-identical to published %s", compared, res.Module, res.InstalledVersion, res.TargetVersion)
	case unreadable > 0:
		res.Note = fmt.Sprintf("%d of %d affected package(s) could not be read", unreadable, len(relPkgs))
	default:
		res.Note = fmt.Sprintf("%d of %d affected package(s) missing from vendor or published %s@%s", missing, len(relPkgs), res.Module, res.TargetVersion)
	}
	return res
}

func firstFixedVersionForModule(vuln *domain.Vulnerability, modPath, installed string) string {
	instV := canonicalSemver(installed)
	if vuln == nil || instV == "" {
		return ""
	}
	var candidates []string
	addRange := func(r domain.VersionRange) {
		if fv := canonicalSemver(r.Fixed); fv != "" && semver.Compare(fv, instV) > 0 {
			candidates = append(candidates, fv)
		}
	}
	if len(vuln.AffectedModules) > 0 {
		for _, am := range vuln.AffectedModules {
			if strings.TrimSpace(am.Module) != modPath {
				continue
			}
			for _, r := range am.AffectedVersions {
				addRange(r)
			}
			for _, f := range am.FixedVersions {
				if fv := canonicalSemver(f); fv != "" && semver.Compare(fv, instV) > 0 {
					candidates = append(candidates, fv)
				}
			}
		}
	} else if strings.TrimSpace(vuln.Module) == modPath {
		for _, r := range vuln.AffectedVersions {
			addRange(r)
		}
		for _, f := range vuln.FixedVersions {
			if fv := canonicalSemver(f); fv != "" && semver.Compare(fv, instV) > 0 {
				candidates = append(candidates, fv)
			}
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	best := candidates[0]
	for _, c := range candidates[1:] {
		if semver.Compare(c, best) < 0 {
			best = c
		}
	}
	return best
}

func canonicalSemver(v string) string {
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

func moduleRelativeAffectedPackages(vuln *domain.Vulnerability, modPath string) []string {
	if vuln == nil || modPath == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(pkg string) {
		pkg = strings.TrimSpace(pkg)
		if pkg == "" {
			return
		}
		rel := ""
		switch {
		case pkg == modPath:
			rel = "."
		case strings.HasPrefix(pkg, modPath+"/"):
			rel = strings.TrimPrefix(pkg, modPath+"/")
			if strings.Contains(rel, "..") || filepath.IsAbs(rel) {
				return
			}
		default:
			return
		}
		if !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	if len(vuln.AffectedModules) > 0 {
		for _, am := range vuln.AffectedModules {
			if strings.TrimSpace(am.Module) != modPath {
				continue
			}
			for _, ap := range am.AffectedPackages {
				add(ap.Path)
			}
			for _, sym := range am.AffectedSymbols {
				add(sym.Package)
			}
		}
	}
	if len(out) == 0 && strings.TrimSpace(vuln.Module) == modPath {
		for _, ap := range vuln.AffectedPackages {
			add(ap.Path)
		}
		for _, sym := range vuln.AffectedSymbols {
			add(sym.Package)
		}
	}
	sort.Strings(out)
	return out
}

func listPackageNonTestGoFiles(moduleDir, rel string) ([]string, bool) {
	entries, err := os.ReadDir(filepath.Join(moduleDir, filepath.FromSlash(rel)))
	if err != nil {
		return nil, false
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files = append(files, name)
	}
	sort.Strings(files)
	return files, len(files) > 0
}

func diffPackageGoFiles(dirA, dirB, rel string, filesA, filesB []string) (changed []string, complete bool) {
	setA := make(map[string]bool, len(filesA))
	for _, f := range filesA {
		setA[f] = true
	}
	setB := make(map[string]bool, len(filesB))
	for _, f := range filesB {
		setB[f] = true
	}
	complete = true
	note := func(s string) {
		if len(changed) < 4 {
			changed = append(changed, s)
		}
	}
	for _, name := range filesA {
		if !setB[name] {
			note(name + " (only in vendor)")
			continue
		}
		a, errA := os.ReadFile(filepath.Join(dirA, filepath.FromSlash(rel), name))
		b, errB := os.ReadFile(filepath.Join(dirB, filepath.FromSlash(rel), name))
		if errA != nil || errB != nil {
			complete = false
			continue
		}
		if !bytes.Equal(a, b) {
			note(name)
		}
	}
	for _, name := range filesB {
		if !setA[name] {
			note(name + " (only in published)")
		}
	}
	return changed, complete
}

func locatePublishedModuleDir(ctx context.Context, modPath, version string, opts VendorCompareOptions) (string, error) {
	if cacheDir := strings.TrimSpace(opts.CacheDir); cacheDir != "" {
		if dir := goModCacheEntryDir(filepath.Join(cacheDir, "gomod"), modPath, version); dir != "" && isDir(dir) {
			return dir, nil
		}
	}
	modCache := strings.TrimSpace(opts.GoModCache)
	if modCache == "" {
		modCache = resolveLocalGoModCache()
	}
	if modCache != "" {
		if dir := goModCacheEntryDir(modCache, modPath, version); dir != "" && isDir(dir) {
			return dir, nil
		}
	}
	if !opts.DownloadModules || strings.TrimSpace(opts.CacheDir) == "" {
		return "", nil
	}
	return downloadPublishedModule(ctx, opts.CacheDir, modPath, version)
}

func goModCacheEntryDir(cacheRoot, modPath, version string) string {
	cacheRoot = strings.TrimSpace(cacheRoot)
	if cacheRoot == "" || modPath == "" || version == "" {
		return ""
	}
	ep, err := module.EscapePath(modPath)
	if err != nil {
		return ""
	}
	ev, err := module.EscapeVersion(version)
	if err != nil {
		return ""
	}
	return filepath.Join(cacheRoot, ep+"@"+ev)
}

func resolveLocalGoModCache() string {
	if d := strings.TrimSpace(os.Getenv("GOMODCACHE")); d != "" {
		return d
	}
	if gopath := strings.TrimSpace(os.Getenv("GOPATH")); gopath != "" {
		if idx := strings.IndexByte(gopath, os.PathListSeparator); idx >= 0 {
			gopath = gopath[:idx]
		}
		if gopath != "" {
			return filepath.Join(gopath, "pkg", "mod")
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "go", "pkg", "mod")
	}
	return ""
}

func downloadPublishedModule(ctx context.Context, cacheDir, modPath, version string) (string, error) {
	tmp, err := os.MkdirTemp("", "izyan-moddl-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	gomodRoot, err := filepath.Abs(filepath.Join(cacheDir, "gomod"))
	if err != nil {
		return "", err
	}
	gopathRoot, err := filepath.Abs(filepath.Join(cacheDir, "gopath"))
	if err != nil {
		return "", err
	}
	dlCtx, cancel := context.WithTimeout(ctx, vendorCompareDownloadTimeout)
	defer cancel()
	cmd := exec.CommandContext(dlCtx, "go", "mod", "download", "-json", modPath+"@"+version)
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(),
		"GOFLAGS=",
		"GOWORK=off",
		"GO111MODULE=on",
		"GOMODCACHE="+gomodRoot,
		"GOPATH="+gopathRoot,
		"GOTOOLCHAIN=local",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		if detail != "" {
			return "", fmt.Errorf("%w: %s", err, RedactURLCredentials(detail))
		}
		return "", err
	}
	var payload struct {
		Dir   string `json:"Dir"`
		Error string `json:"Error"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		return "", err
	}
	if payload.Error != "" {
		return "", fmt.Errorf("%s", RedactURLCredentials(payload.Error))
	}
	return strings.TrimSpace(payload.Dir), nil
}
