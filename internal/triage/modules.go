package triage

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// LoadModuleGraph reads the product's selected modules without invoking the
// Go toolchain: vendor/modules.txt when the snapshot is vendored, else the
// main go.mod. Replace directives are intentionally ignored: the selected
// module identity is what the build uses.
func LoadModuleGraph(repo string) (*ModuleGraph, error) {
	if strings.TrimSpace(repo) == "" {
		return nil, fmt.Errorf("modules: repo path is empty")
	}
	vendorPath := filepath.Join(repo, "vendor", "modules.txt")
	if info, err := os.Stat(vendorPath); err == nil && !info.IsDir() {
		b, err := os.ReadFile(vendorPath)
		if err != nil {
			return nil, fmt.Errorf("modules: read vendor/modules.txt: %w", err)
		}
		mods := parseVendorModulesFile(b)
		sort.Slice(mods, func(i, j int) bool { return mods[i].Path < mods[j].Path })
		return &ModuleGraph{Modules: mods, Source: "vendor", Vendored: true}, nil
	}

	goModPath := filepath.Join(repo, "go.mod")
	b, err := os.ReadFile(goModPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("modules: no go.mod or vendor/modules.txt in %s", repo)
		}
		return nil, fmt.Errorf("modules: read go.mod: %w", err)
	}
	graph, err := parseGoModFile(b)
	if err != nil {
		return nil, err
	}
	graph.Source = "gomod"
	sort.Slice(graph.Modules, func(i, j int) bool { return graph.Modules[i].Path < graph.Modules[j].Path })
	return graph, nil
}

// parseVendorModulesFile reads the "# <path> <version>" headers of
// vendor/modules.txt. A following "## explicit" meta line marks the module as
// a direct requirement; every other selected module is indirect.
func parseVendorModulesFile(b []byte) []Module {
	var mods []Module
	current := -1
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "##"):
			if current >= 0 && strings.Contains(line, "explicit") {
				mods[current].Indirect = false
			}
			continue
		case !strings.HasPrefix(line, "# "):
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "# "))
		if len(fields) < 2 || fields[0] == "" || fields[1] == "" {
			current = -1
			continue
		}
		mods = append(mods, Module{Path: fields[0], Version: fields[1], Indirect: true})
		current = len(mods) - 1
	}
	return mods
}

// parseGoModFile extracts the main module, the go directive and every require
// (single-line and block form). Replace/exclude/retract directives are not
// selected-module facts and are ignored.
func parseGoModFile(b []byte) (*ModuleGraph, error) {
	graph := &ModuleGraph{}
	inRequire := false
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if inRequire {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[0] == ")" {
				inRequire = false
				continue
			}
			if mod, ok := parseRequireLine(line); ok {
				graph.Modules = append(graph.Modules, mod)
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "module":
			if len(fields) >= 2 {
				graph.MainPath = unquoteGoModToken(fields[1])
			}
		case "go":
			if len(fields) >= 2 {
				graph.GoVersion = unquoteGoModToken(fields[1])
			}
		case "require":
			if len(fields) >= 2 && fields[1] == "(" {
				inRequire = true
				continue
			}
			if mod, ok := parseRequireLine(line); ok {
				graph.Modules = append(graph.Modules, mod)
			}
		}
	}
	if inRequire {
		return nil, fmt.Errorf("modules: unterminated require block in go.mod")
	}
	return graph, nil
}

func parseRequireLine(line string) (Module, bool) {
	fields := strings.Fields(line)
	if len(fields) > 0 && fields[0] == "require" {
		fields = fields[1:]
	}
	if len(fields) < 2 {
		return Module{}, false
	}
	path := unquoteGoModToken(fields[0])
	version := unquoteGoModToken(fields[1])
	if path == "" || version == "" {
		return Module{}, false
	}
	indirect := false
	if idx := strings.Index(line, "//"); idx >= 0 {
		indirect = strings.Contains(line[idx+2:], "indirect")
	}
	return Module{Path: path, Version: version, Indirect: indirect}, true
}

func unquoteGoModToken(token string) string {
	if !strings.HasPrefix(token, `"`) && !strings.HasPrefix(token, "`") {
		return token
	}
	unquoted, err := strconv.Unquote(token)
	if err != nil {
		return token
	}
	return unquoted
}
