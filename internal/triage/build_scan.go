package triage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
)

func runBuildScan(ctx context.Context, cfg Config, env Env, d *Decision) error {
	scope, err := prepareBuildScope(ctx, cfg, env)
	if err != nil {
		return err
	}
	d.Case.BuildScope = scope
	d.BuildVerdict = VerdictUnknown
	cfg.Govulncheck.Target = scope.Target
	cfg.Govulncheck.Tags = scope.Tags
	cfg.Govulncheck.buildScope = scope
	started := time.Now()
	if cfg.DownloadModules && env.Graph.Vendored && advisoryHasStdlibEntry(env.Advisory) && scope.Target != "./..." {
		roots, err := measureBuildPackages(ctx, cfg, env, scope)
		switch {
		case err != nil:
			logf(cfg, "triage: fixed source build proof unavailable for %s: %v", scope.Target, err)
		case !slices.Equal(roots, []string{scope.Package}):
			logf(cfg, "triage: fixed source build proof did not verify root package coverage for %s", scope.Target)
		default:
			answer := verifiedAnswer{Category: CategoryUncertain}
			applyBuildFixedCode(ctx, cfg, env, scope, &answer)
			if answer.Policy.Accepted && answer.Policy.Closed == "fixed_code" {
				if err := scope.verifySnapshot(ctx, env.Repo); err != nil {
					return err
				}
				d.Case.GoVersion, d.Case.GoVersionSource = strings.TrimPrefix(scope.GoVersion, "go"), goVersionSourceBuild
				d.setAnswer(answer)
				d.BuildVerdict = VerdictNotAffected
				d.Timing.ScanMS = time.Since(started).Milliseconds()
				return nil
			}
			logf(cfg, "triage: fixed source build proof incomplete for %s: %v", scope.Target, answer.Policy.Closures)
		}
	}
	scan := RunGovulncheck(ctx, env, cfg.Govulncheck, GovulncheckDeciding, cfg.Log)
	d.Timing.ScanMS = time.Since(started).Milliseconds()
	scope.GoVersion = scan.GoVersion
	d.Case.GoVersion = strings.TrimPrefix(scope.GoVersion, "go")
	observation := govulncheckObservation("gov-1", env.Advisory, scan)
	d.RuntimeObservations = []Observation{observation}
	if scan.Status != govulncheckStatusOK {
		return fmt.Errorf("build scan for %s: %s", scope.Target, observation.Result)
	}
	if scan.ScanMode != "source" || scan.ScanLevel != "symbol" {
		return fmt.Errorf("build scan did not record a source-level symbol analysis for %s", scope.Target)
	}
	if scan.Patterns != scope.Target || len(scan.FailedRoots) != 0 || scope.GoVersion == "" {
		return fmt.Errorf("build scan did not verify coverage for %s", scope.Target)
	}
	roots := []string{scope.Package}
	if scope.Target == "./..." {
		roots, err = measureBuildPackages(ctx, cfg, env, scope)
		if err != nil {
			return err
		}
	}
	if len(roots) == 0 || !slices.Equal(scan.Roots, roots) {
		return fmt.Errorf("build scan did not verify root package coverage for %s", scope.Target)
	}
	if _, ok := scan.Modules[env.Graph.MainPath]; !ok {
		return fmt.Errorf("build scan did not record the main module for %s", scope.Target)
	}
	logf(cfg, "triage: govulncheck status=%s patterns=%q", scan.Status, scan.Patterns)
	env.GovulncheckScan = scan
	env.Graph = buildMeasuredModuleGraph(env.Graph, scan)
	if scope.Target == "./..." {
		env.buildPackagePaths = scope.Packages
	}
	final := &finalAnswer{Category: CategoryCodeNotReachable}
	observations := map[string]Observation{observation.ID: observation}
	answer := verifyAnswer(ctx, env, env.Advisory, final, observations)
	if !answer.Policy.Accepted && len(answer.Policy.Obligations) > 0 {
		if alias := verifyBuildAdvisoryAlias(ctx, cfg.HTTP, env); alias != nil {
			scope.AdvisoryAlias = alias
			env.buildAdvisoryAlias = alias
			answer = verifyAnswer(ctx, env, env.Advisory, final, observations)
		}
	}
	if err := scope.verifySnapshot(ctx, env.Repo); err != nil {
		return err
	}
	d.setAnswer(answer)
	d.RuntimeObservations = append([]Observation{observation}, answer.RuntimeObservations...)
	if answer.Policy.Accepted && answer.Category == CategoryCodeNotReachable {
		d.BuildVerdict = VerdictNotAffected
	} else {
		d.Category = CategoryUncertain
	}
	return nil
}

func measureBuildPackages(ctx context.Context, cfg Config, env Env, scope *BuildScope) ([]string, error) {
	cmd := exec.CommandContext(ctx, "go", "list", "-deps", "-buildvcs=false", "-f", "{{.ImportPath}} {{.DepOnly}} {{.Standard}}", "-tags="+scope.Tags, scope.Target)
	cmd.Dir, cmd.Env = env.Repo, govulncheckRunEnv(env, cfg.Govulncheck, env.Repo)
	listed, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok && len(exit.Stderr) > 0 {
			return nil, fmt.Errorf("enumerate build profile roots: %w: %s", err, truncateForPrompt(strings.TrimSpace(string(exit.Stderr)), 1200))
		}
		return nil, fmt.Errorf("enumerate build profile roots: %w", err)
	}
	var roots []string
	for _, row := range strings.Split(strings.TrimSpace(string(listed)), "\n") {
		fields := strings.Fields(row)
		if len(fields) != 3 || (fields[1] != "true" && fields[1] != "false") || (fields[2] != "true" && fields[2] != "false") {
			return nil, fmt.Errorf("malformed package inventory for %s", scope.Target)
		}
		scope.Packages = append(scope.Packages, fields[0])
		if fields[1] == "false" {
			roots = append(roots, fields[0])
		}
		if fields[2] == "true" {
			scope.StdlibPackages = append(scope.StdlibPackages, fields[0])
		}
	}
	slices.Sort(scope.Packages)
	slices.Sort(scope.StdlibPackages)
	slices.Sort(roots)
	return roots, nil
}

func applyBuildFixedCode(ctx context.Context, cfg Config, env Env, scope *BuildScope, answer *verifiedAnswer) {
	for i := range advisoryEntries(env.Advisory) {
		if !entryPresentInProduct(env.Advisory, env.Graph, i) {
			return
		}
	}
	cmd := exec.CommandContext(ctx, "go", "env", "GOVERSION")
	cmd.Dir, cmd.Env = env.Repo, govulncheckRunEnv(env, cfg.Govulncheck, env.Repo)
	measured, err := cmd.Output()
	version := normalizeGoRelease(string(measured))
	if err != nil || version == "" {
		return
	}
	env.GoVersion, env.GoVersionSource = version, goVersionSourceBuild
	env.buildStdlibPaths = scope.StdlibPackages
	env.Sources = MaterializeAdvisoryModules(ctx, env.Repo, env.CacheDir, env.Graph, env.Advisory, true, cfg.Log)
	MaterializeFixedVersions(ctx, env.Repo, env.CacheDir, env.Graph, env.Advisory, env.Sources, true, cfg.Log)
	applyFixedCodeClosure(ctx, env, env.Advisory, make(map[string]Observation), answer)
	if answer.Policy.Closed == "fixed_code" {
		scope.GoVersion = strings.TrimSpace(string(measured))
	}
}

func buildMeasuredModuleGraph(base *ModuleGraph, scan *GovulncheckScan) *ModuleGraph {
	graph := *base
	graph.Modules = slices.Clone(base.Modules)
	for path, version := range scan.Modules {
		if path != graph.MainPath {
			if _, present := base.Lookup(path); !present {
				graph.Modules = append(graph.Modules, Module{Path: path, Version: version})
			}
		}
	}
	slices.SortFunc(graph.Modules, func(a, b Module) int { return strings.Compare(a.Path, b.Path) })
	return &graph
}

func (scope *BuildScope) verifySnapshot(ctx context.Context, repo string) error {
	digest, err := buildSnapshotDigest(ctx, firstNonEmpty(scope.snapshotRoot, repo))
	if err != nil {
		return err
	}
	if digest != scope.SnapshotSHA256 {
		return fmt.Errorf("build scan snapshot changed while measuring %s", scope.Target)
	}
	return nil
}

func prepareBuildScope(ctx context.Context, cfg Config, env Env) (*BuildScope, error) {
	if cfg.ArgumentCheck == nil && cfg.Govulncheck.Mode.effective() == GovulncheckModeOff {
		return nil, fmt.Errorf("a build target requires govulncheck")
	}
	target := strings.TrimSpace(cfg.Govulncheck.Target)
	rel := strings.TrimPrefix(target, "./")
	wholeModule := cfg.Govulncheck.buildProfile != nil && target == "./..."
	if wholeModule {
		rel = "."
	} else if target != "." && (!strings.HasPrefix(target, "./") || rel == "." || !fs.ValidPath(rel) || strings.ContainsAny(rel, "\\ \t\r\n") || strings.Contains(rel, "...")) {
		return nil, fmt.Errorf("build target must be one package directory relative to the snapshot, such as ./cmd/app")
	}
	dir := filepath.Join(env.Repo, filepath.FromSlash(rel))
	if st, err := os.Stat(dir); err != nil || !st.IsDir() || !pathWithinRoot(env.Repo, dir) {
		return nil, fmt.Errorf("build target %q must be a directory in the snapshot", target)
	}
	root := firstNonEmpty(env.snapshotRoot, env.Repo)
	if pathWithinRoot(root, cfg.CacheDir) || pathWithinRoot(root, cfg.Case.OutDir) {
		return nil, fmt.Errorf("build scan cache and report must be outside the measured snapshot")
	}
	if !env.Graph.Vendored {
		data, err := os.ReadFile(filepath.Join(env.Repo, "go.mod"))
		if err != nil {
			return nil, err
		}
		mod, err := modfile.Parse("go.mod", data, nil)
		if err != nil {
			return nil, err
		}
		for _, replace := range mod.Replace {
			path := replace.New.Path
			if !filepath.IsAbs(path) {
				path = filepath.Join(env.Repo, path)
			}
			if replace.New.Version == "" && !pathWithinRoot(root, path) {
				return nil, fmt.Errorf("local replacement for %s is outside the measured snapshot", replace.Old.Path)
			}
		}
	}
	digest, err := buildSnapshotDigest(ctx, root)
	if err != nil {
		return nil, err
	}
	if env.Graph.MainPath == "" {
		return nil, fmt.Errorf("build snapshot is missing a root Go module path")
	}
	pkg := env.Graph.MainPath
	if rel != "." {
		pkg += "/" + rel
	}
	scope := &BuildScope{Target: target, Package: pkg, GOOS: "linux", GOARCH: runtime.GOARCH,
		Tags: strings.TrimSpace(cfg.Govulncheck.Tags), SnapshotSHA256: digest, snapshotRoot: root}
	if profile := cfg.Govulncheck.buildProfile; profile != nil {
		scope.GOOS, scope.GOARCH, scope.GOARM = profile.GOOS, profile.GOARCH, profile.GOARM
		scope.ModuleDir = profile.ModuleDir
	}
	return scope, nil
}

func buildSnapshotDigest(ctx context.Context, root string) (string, error) {
	files := sha256.New()
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == filepath.Join(root, ".git") {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(name)
			if err != nil || !pathWithinRoot(root, target) {
				return fmt.Errorf("build snapshot link %q must resolve within the snapshot", rel)
			}
			if target == filepath.Join(root, ".git") || pathWithinRoot(filepath.Join(root, ".git"), target) {
				return fmt.Errorf("build snapshot link %q resolves to repository metadata", rel)
			}
			link, err := os.Readlink(name)
			if err != nil {
				return err
			}
			fmt.Fprintf(files, "link %q %q\n", filepath.ToSlash(rel), link)
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("build snapshot contains non-regular file %q", rel)
		}
		file, err := os.Open(name)
		if err != nil {
			return err
		}
		defer file.Close()
		content := sha256.New()
		if _, err := io.Copy(content, file); err != nil {
			return err
		}
		fmt.Fprintf(files, "file %q %x\n", filepath.ToSlash(rel), content.Sum(nil))
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("measure build snapshot: %w", err)
	}
	return hex.EncodeToString(files.Sum(nil)), nil
}
