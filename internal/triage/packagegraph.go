package triage

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
)

const kindPackageGraph ObservationKind = "package_graph"

func measureSemanticPackageGraph(ctx context.Context, env Env, cfg Config) *Observation {
	var paths []string
	for _, path := range advisoryGoPackagePaths(env.Advisory) {
		if path != stdlibPackage {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	tags := strings.FieldsFunc(cfg.Govulncheck.Tags, func(r rune) bool { return r == ',' || r == ' ' })
	arch := nonEmpty(os.Getenv("GOARCH"), runtime.GOARCH)
	observation := &Observation{
		ID:   "build-graph-1",
		Kind: kindPackageGraph,
		Args: map[string]any{"packages": paths, "pattern": "./...", "tests": true, "goos": "linux", "goarch": arch, "tags": tags},
	}
	flags := "-mod=readonly -buildvcs=false"
	if env.Graph != nil && env.Graph.Vendored {
		flags = "-mod=vendor -buildvcs=false"
	}
	tool := affected.ExecGoTool{Env: []string{"GOFLAGS=" + flags, "GOTOOLCHAIN=local", "LLM_API_KEY="}}
	scanCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	raw, err := tool.ListPackages(scanCtx, env.Repo, domain.ProductSnapshot{
		GOOS: "linux", GOARCH: arch, BuildTags: tags,
	})
	if err != nil {
		observation.Error = truncateForPrompt(err.Error(), 1400)
		return observation
	}
	packages, err := affected.DecodePackages(raw)
	if err != nil {
		observation.Error = err.Error()
		return observation
	}
	if len(packages) == 0 {
		observation.Error = "go list returned an empty package graph"
		return observation
	}
	observation.Result = renderSemanticPackageGraph(packages, paths)
	observation.Hash = obsHashText(observation.Result)
	return observation
}

func renderSemanticPackageGraph(packages []affected.Package, paths []string) string {
	var b strings.Builder
	b.WriteString("Measured go list -deps -test ./... import graph (package inclusion only).")
	for _, path := range paths {
		importers := map[string]bool{}
		var present bool
		for _, pkg := range packages {
			present = present || pkg.ImportPath == path
			for _, imported := range pkg.Imports {
				if imported == path {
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
	}
	return b.String()
}
