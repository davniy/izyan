package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
)

const kindPackageGraph ObservationKind = "package_graph"

type packageGraphProfile struct {
	Packages         []string `json:"packages"`
	GOOS             string   `json:"goos"`
	GOARCH           string   `json:"goarch"`
	Tags             []string `json:"tags"`
	ModuleMode       string   `json:"module_mode"`
	Pattern          string   `json:"pattern"`
	Tests            bool     `json:"tests"`
	SelectedGoFiles  bool     `json:"selected_go_files"`
	PackageInventory bool     `json:"package_inventory"`
}

func measureSemanticPackageGraph(ctx context.Context, env Env, cfg Config) *Observation {
	var paths []string
	for _, entry := range env.Advisory.GoPackages() {
		if entry.Package == stdlibPackage {
			continue
		}
		if len(entry.ImportPaths) > 0 {
			paths = append(paths, entry.ImportPaths...)
		} else if entry.Package != "" {
			paths = append(paths, entry.Package)
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	if len(paths) == 0 {
		return nil
	}
	tags := strings.FieldsFunc(cfg.Govulncheck.Tags, func(r rune) bool { return r == ',' || r == ' ' })
	arch := nonEmpty(os.Getenv("GOARCH"), runtime.GOARCH)
	mode := "readonly"
	if env.Graph != nil && env.Graph.Vendored {
		mode = "vendor"
	}
	observation := &Observation{
		ID:   "build-graph-1",
		Kind: kindPackageGraph,
		Args: map[string]any{
			"packages": paths, "pattern": "./...", "tests": false, "goos": "linux", "goarch": arch,
			"tags": tags, "module_mode": mode, "selected_go_files": true, "package_inventory": true,
		},
	}
	result, err := replayPackageGraph(ctx, env, observation.Args)
	if err != nil {
		observation.Error = truncateForPrompt(err.Error(), 1400)
	} else {
		observation.Result = result
		observation.Hash = obsHashText(result)
	}
	return observation
}

func replayPackageGraph(ctx context.Context, env Env, args map[string]any) (string, error) {
	var profile packageGraphProfile
	raw, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(raw, &profile); err != nil {
		return "", err
	}
	if len(profile.Packages) == 0 || profile.GOOS != "linux" || profile.GOARCH == "" ||
		profile.Pattern != "./..." || (profile.ModuleMode != "readonly" && profile.ModuleMode != "vendor") {
		return "", fmt.Errorf("invalid package graph build profile")
	}
	tool := affected.ExecGoTool{
		Env:       []string{"GOFLAGS=-mod=" + profile.ModuleMode + " -buildvcs=false", "GOWORK=off", "GOTOOLCHAIN=local", "LLM_API_KEY="},
		SkipTests: !profile.Tests,
	}
	scanCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	raw, err = tool.ListPackages(scanCtx, env.Repo, domain.ProductSnapshot{
		GOOS: profile.GOOS, GOARCH: profile.GOARCH, BuildTags: profile.Tags,
	})
	if err != nil {
		return "", err
	}
	packages, err := affected.DecodePackages(raw)
	if err != nil {
		return "", err
	}
	if len(packages) == 0 {
		return "", fmt.Errorf("go list returned an empty package graph")
	}
	return fmt.Sprintf("Build profile: root module, %s/%s, CGO disabled, module mode %s, tags %q. Nested modules and workspace builds are outside this measurement.\n%s",
		profile.GOOS, profile.GOARCH, profile.ModuleMode, profile.Tags,
		renderSemanticPackageGraph(packages, profile)), nil
}

func renderSemanticPackageGraph(packages []affected.Package, profile packageGraphProfile) string {
	const inventoryLimit = 64
	var b strings.Builder
	command := "go list -deps ./..."
	if profile.Tests {
		command = "go list -deps -test ./..."
	}
	if profile.SelectedGoFiles {
		fmt.Fprintf(&b, "Measured %s package inclusion, direct importers and selected files for exact listed packages.", command)
	} else {
		fmt.Fprintf(&b, "Measured %s import graph (package inclusion only, including paths below each listed import path).", command)
	}
	for _, path := range profile.Packages {
		importers := map[string]bool{}
		var present bool
		var exact *affected.Package
		var importedPackages []string
		matches := func(candidate string) bool { return candidate == path || strings.HasPrefix(candidate, path+"/") }
		for i := range packages {
			pkg := &packages[i]
			if matches(pkg.ImportPath) {
				present = true
				if profile.PackageInventory && pkg.ForTest == "" {
					importedPackages = append(importedPackages, pkg.ImportPath)
				}
			}
			if pkg.ImportPath == path && pkg.ForTest == "" {
				exact = pkg
			}
			for _, imported := range pkg.Imports {
				if matches(imported) {
					importers[pkg.ImportPath] = true
				}
			}
		}
		fmt.Fprintf(&b, "\n%s: in_graph=%t", path, present)
		var names []string
		for importer := range importers {
			names = append(names, importer)
		}
		sort.Strings(names)
		if len(names) != 0 {
			fmt.Fprintf(&b, " direct_importers=%s", strings.Join(names, ", "))
		}
		if profile.PackageInventory {
			slices.Sort(importedPackages)
			importedPackages = slices.Compact(importedPackages)
			fmt.Fprintf(&b, "\n  matched_packages=%q package_count=%d inventory_complete=%t",
				importedPackages[:min(inventoryLimit, len(importedPackages))], len(importedPackages), len(importedPackages) <= inventoryLimit)
		}
		if profile.SelectedGoFiles && exact != nil {
			fmt.Fprintf(&b, "\n  go_files=%q ignored_go_files=%q", exact.GoFiles, exact.IgnoredGoFiles)
		}
	}
	return b.String()
}
