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
// main go.mod. Replacement directives are recorded separately: the selected
// module identity stays what the build selects.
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
		mods, replacements := parseVendorModulesFile(b)
		sort.Slice(mods, func(i, j int) bool { return mods[i].Path < mods[j].Path })
		// The vendor file selects the modules; the root go.mod still carries
		// the module path, the language minimum and the toolchain pin. An
		// unreadable or unusable go.mod leaves them unknown but never
		// invalidates the vendor graph.
		mainPath, goVersion, toolchain := readGoModToolchain(repo)
		return &ModuleGraph{
			MainPath:     mainPath,
			GoVersion:    goVersion,
			Toolchain:    toolchain,
			Modules:      mods,
			Replacements: replacements,
			Source:       "vendor",
			Vendored:     true,
		}, nil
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

// readGoModToolchain reads the module path and the two version directives
// from the root go.mod. It is used on the vendor fast path, where the module
// selection comes from vendor/modules.txt and a missing or unusable go.mod
// must not fail the graph.
func readGoModToolchain(repo string) (mainPath, goVersion, toolchain string) {
	b, err := os.ReadFile(filepath.Join(repo, "go.mod"))
	if err != nil {
		return "", "", ""
	}
	graph, err := parseGoModFile(b)
	if err != nil || graph == nil {
		return "", "", ""
	}
	return strings.TrimSpace(graph.MainPath), strings.TrimSpace(graph.GoVersion), strings.TrimSpace(graph.Toolchain)
}

// parseVendorModulesFile reads the "# <path> <version> [=> <replacement>]"
// headers of vendor/modules.txt. A following "## explicit" meta line marks the
// module as a direct requirement; every other selected module is indirect. A
// header with no old version ("# <path> => <replacement>") is only a
// replacement marker for an unselected module: it is not a selected module
// and its target stays out of the graph.
func parseVendorModulesFile(b []byte) ([]Module, map[string]string) {
	var mods []Module
	var replacements map[string]string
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
		if len(fields) < 2 || fields[0] == "" || fields[1] == "" || fields[1] == "=>" {
			current = -1
			continue
		}
		mods = append(mods, Module{Path: fields[0], Version: fields[1], Indirect: true})
		current = len(mods) - 1
		if target, ok := goModArrowTarget(line); ok && target != "" {
			if replacements == nil {
				replacements = map[string]string{}
			}
			replacements[fields[0]] = target
		}
	}
	return mods, replacements
}

// parseGoModFile extracts the main module, the go directive, every require
// (single-line and block form) and the replacement of each selected module
// (single-line and block form). A version-specific replacement applies only
// when its old version is the selected one; a versionless one applies to every
// selected version. Directive order does not decide which one wins.
func parseGoModFile(b []byte) (*ModuleGraph, error) {
	graph := &ModuleGraph{}
	inRequire := false
	inReplace := false
	var replacements []goModReplace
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
		if inReplace {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[0] == ")" {
				inReplace = false
				continue
			}
			if directive, ok := parseReplaceLine(line); ok {
				replacements = append(replacements, directive)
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
		case "toolchain":
			if len(fields) >= 2 {
				graph.Toolchain = unquoteGoModToken(fields[1])
			}
		case "require":
			if len(fields) >= 2 && fields[1] == "(" {
				inRequire = true
				continue
			}
			if mod, ok := parseRequireLine(line); ok {
				graph.Modules = append(graph.Modules, mod)
			}
		case "replace":
			if len(fields) >= 2 && fields[1] == "(" {
				inReplace = true
				continue
			}
			if directive, ok := parseReplaceLine(line); ok {
				replacements = append(replacements, directive)
			}
		}
	}
	if inRequire {
		return nil, fmt.Errorf("modules: unterminated require block in go.mod")
	}
	if inReplace {
		return nil, fmt.Errorf("modules: unterminated replace block in go.mod")
	}
	graph.Replacements = resolveGoModReplacements(graph.Modules, replacements)
	return graph, nil
}

// goModReplace is one replace directive: old path and optional old version on
// the left, target as written on the right.
type goModReplace struct {
	oldPath    string
	oldVersion string
	target     string
}

func parseReplaceLine(line string) (goModReplace, bool) {
	line = strings.TrimSpace(stripGoModComment(line))
	arrow := strings.Index(line, "=>")
	if arrow < 0 {
		return goModReplace{}, false
	}
	lhs := strings.Fields(strings.TrimSpace(line[:arrow]))
	rhs := strings.TrimSpace(line[arrow+2:])
	if len(lhs) > 0 && lhs[0] == "replace" {
		lhs = lhs[1:]
	}
	if len(lhs) == 0 || len(lhs) > 2 || rhs == "" {
		return goModReplace{}, false
	}
	directive := goModReplace{oldPath: unquoteGoModToken(lhs[0]), target: rhs}
	if len(lhs) == 2 {
		directive.oldVersion = unquoteGoModToken(lhs[1])
	}
	if directive.oldPath == "" {
		return goModReplace{}, false
	}
	return directive, true
}

// resolveGoModReplacements keeps only replacements that apply to a selected
// module version. A version-specific directive for another version is not an
// installed replacement. A matching version-specific directive wins over a
// versionless one whatever their order in the file.
func resolveGoModReplacements(mods []Module, directives []goModReplace) map[string]string {
	if len(directives) == 0 {
		return nil
	}
	selected := make(map[string]string, len(mods))
	for _, m := range mods {
		if m.Path != "" {
			selected[m.Path] = m.Version
		}
	}
	type choice struct {
		target string
		exact  bool
	}
	chosen := map[string]choice{}
	for _, d := range directives {
		version, ok := selected[d.oldPath]
		if !ok || d.target == "" {
			continue
		}
		if d.oldVersion == "" {
			if prev, exists := chosen[d.oldPath]; !exists || !prev.exact {
				chosen[d.oldPath] = choice{target: d.target}
			}
			continue
		}
		if d.oldVersion != version {
			continue
		}
		chosen[d.oldPath] = choice{target: d.target, exact: true}
	}
	if len(chosen) == 0 {
		return nil
	}
	replacements := make(map[string]string, len(chosen))
	for path, c := range chosen {
		if c.target != "" {
			replacements[path] = c.target
		}
	}
	if len(replacements) == 0 {
		return nil
	}
	return replacements
}

// goModArrowTarget returns the text after the first "=>" outside a directive
// comment, with exterior whitespace removed and interior spelling preserved.
func goModArrowTarget(line string) (string, bool) {
	line = stripGoModComment(line)
	arrow := strings.Index(line, "=>")
	if arrow < 0 {
		return "", false
	}
	return strings.TrimSpace(line[arrow+2:]), true
}

// stripGoModComment removes a "//" comment that starts outside a quoted
// token.
func stripGoModComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if quote == '"' && ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '`':
			quote = ch
		case '/':
			if i+1 < len(line) && line[i+1] == '/' {
				return line[:i]
			}
		}
	}
	return line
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
