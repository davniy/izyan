package harness

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/module"
)

const (
	sourceNoMainModuleLimitation       = "binary declares no main module"
	sourceImplicitMainModuleLimitation = "binary declares no main module; module identity taken from its dependency list"
)

var (
	// ErrSourceModuleMismatch reports that the repository main module or binary
	// entry path does not match the inspected shipped binary.
	ErrSourceModuleMismatch = errors.New("source module does not match the binary")
	// ErrSourceDependencyConflict reports that one or more dependency versions
	// recorded in the binary conflict with the repository's go.mod / vendor/modules.txt.
	ErrSourceDependencyConflict = errors.New("source dependency versions conflict with the binary")
	// ErrSourceEntryPathInvalid reports that the binary's MainPath is not a valid Go import path.
	ErrSourceEntryPathInvalid = errors.New("source entry path is not a canonical import path")
)

// SourceConfirmation summarizes deterministic binary-vs-source verification
// performed without invoking the Go toolchain.
type SourceConfirmation struct {
	Confirmed   bool     `json:"confirmed"`
	Module      string   `json:"module,omitempty"`
	Binary      string   `json:"binary,omitempty"`
	Vendored    bool     `json:"vendored,omitempty"`
	DepsChecked int      `json:"deps_checked,omitempty"`
	DepsMatched int      `json:"deps_matched,omitempty"`
	DepsAbsent  int      `json:"deps_absent,omitempty"`
	Conflicts   []string `json:"conflicts,omitempty"`
	Limitations []string `json:"limitations,omitempty"`
}

type sourceModuleGraph struct {
	MainPath string
	Vendored bool
	Modules  map[string]string // module path -> selected version
}

// ConfirmSourceAgainstBinary verifies that repoDir's module identity and
// declared dependencies (vendor/modules.txt when vendored, otherwise go.mod)
// are consistent with the shipped Go binary's embedded debug/buildinfo.
//
// Rules:
//  1. When binary.MainModule is declared (not empty / "command-line-arguments"),
//     repoDir's main module MUST equal binary.MainModule, and binary.MainPath
//     (when non-empty) MUST be a canonical import path inside MainModule.
//  2. Every dependency recorded in binary.Deps that repoDir declares MUST have
//     the exact same version (comparing selected module path + version).
//  3. When binary.MainModule is absent, every binary dependency (other than an
//     implicit self-entry matching repoDir's main module) MUST be present in
//     repoDir with the exact same version.
func ConfirmSourceAgainstBinary(repoDir string, bin BinaryRecord) (SourceConfirmation, error) {
	graph, err := readSourceModuleGraph(repoDir)
	if err != nil {
		return SourceConfirmation{Binary: bin.Member}, err
	}
	conf := SourceConfirmation{
		Module:   strings.TrimSpace(graph.MainPath),
		Binary:   bin.Member,
		Vendored: graph.Vendored,
	}

	depMap := make(map[string]string, len(bin.Deps))
	for _, d := range bin.Deps {
		p := strings.TrimSpace(d.Path)
		if p == "" {
			continue
		}
		depMap[p] = strings.TrimSpace(d.Version)
	}

	mainModule := strings.TrimSpace(bin.MainModule)
	if mainModule == "command-line-arguments" {
		mainModule = ""
	}
	noMainModule := mainModule == ""
	implicitMainModule := ""
	if noMainModule {
		if conf.Module != "" {
			if _, ok := depMap[conf.Module]; ok {
				implicitMainModule = conf.Module
			}
		}
		if implicitMainModule != "" {
			conf.Limitations = append(conf.Limitations, sourceImplicitMainModuleLimitation)
		} else {
			conf.Limitations = append(conf.Limitations, sourceNoMainModuleLimitation)
		}
	} else {
		if conf.Module != mainModule {
			return conf, ErrSourceModuleMismatch
		}
		if entry := strings.TrimSpace(bin.MainPath); entry != "" && entry != "command-line-arguments" {
			if module.CheckImportPath(entry) != nil {
				return conf, ErrSourceEntryPathInvalid
			}
			if entry != mainModule && !strings.HasPrefix(entry, mainModule+"/") {
				return conf, ErrSourceModuleMismatch
			}
		}
	}

	paths := make([]string, 0, len(depMap))
	for p := range depMap {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if noMainModule && p == implicitMainModule {
			continue
		}
		binVer := depMap[p]
		conf.DepsChecked++
		treeVer, present := graph.Modules[p]
		if !present {
			conf.DepsAbsent++
			if noMainModule {
				conf.Conflicts = append(conf.Conflicts, fmt.Sprintf("%s: binary=%s tree=absent", p, binVer))
			}
			continue
		}
		if treeVer == binVer {
			conf.DepsMatched++
			continue
		}
		conf.Conflicts = append(conf.Conflicts, fmt.Sprintf("%s: binary=%s tree=%s", p, binVer, treeVer))
	}
	if len(conf.Conflicts) > 0 {
		return conf, ErrSourceDependencyConflict
	}
	conf.Confirmed = true
	return conf, nil
}

// readSourceModuleGraph reads the selected module versions from repoDir
// without running the Go toolchain: vendor/modules.txt if present, else go.mod.
func readSourceModuleGraph(repoDir string) (*sourceModuleGraph, error) {
	if strings.TrimSpace(repoDir) == "" {
		return nil, errors.New("source tree path is empty")
	}
	mainPath, goModVersions, goModErr := parseGoModSelected(filepath.Join(repoDir, "go.mod"))
	vendorPath := filepath.Join(repoDir, "vendor", "modules.txt")
	if info, err := os.Stat(vendorPath); err == nil && !info.IsDir() {
		raw, err := os.ReadFile(vendorPath)
		if err != nil {
			return nil, errors.New("source tree: vendor/modules.txt is unreadable")
		}
		return &sourceModuleGraph{
			MainPath: mainPath,
			Vendored: true,
			Modules:  parseVendorModulesSelected(raw),
		}, nil
	}
	if goModErr != nil {
		if errors.Is(goModErr, os.ErrNotExist) {
			return nil, errors.New("source tree has no go.mod or vendor/modules.txt")
		}
		return nil, fmt.Errorf("source tree: %w", goModErr)
	}
	return &sourceModuleGraph{
		MainPath: mainPath,
		Vendored: false,
		Modules:  goModVersions,
	}, nil
}

func parseVendorModulesSelected(raw []byte) map[string]string {
	mods := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "# ") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "# "))
		if len(fields) < 2 || fields[0] == "" || fields[1] == "" || fields[1] == "=>" {
			continue
		}
		// Match debug/buildinfo replacement version semantics: if a header has
		// `# mod oldver => repl replver`, BinaryRecord.DepVersion uses replver
		// when replver is non-empty, otherwise oldver.
		ver := fields[1]
		for i := 2; i < len(fields); i++ {
			if fields[i] == "=>" && i+2 < len(fields) {
				if v := strings.TrimSpace(fields[i+2]); v != "" && !isLocalPath(v) {
					ver = v
				}
				break
			}
		}
		mods[fields[0]] = ver
	}
	return mods
}

func parseGoModSelected(path string) (string, map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	mods := make(map[string]string)
	type replaceDir struct {
		oldPath string
		oldVer  string
		newVer  string
	}
	var replaces []replaceDir
	mainPath := ""
	inRequire := false
	inReplace := false

	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(stripGoModCommentLine(line))
		if line == "" {
			continue
		}
		if inRequire {
			if line == ")" || strings.HasPrefix(line, ")") {
				inRequire = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				mods[unquoteToken(fields[0])] = unquoteToken(fields[1])
			}
			continue
		}
		if inReplace {
			if line == ")" || strings.HasPrefix(line, ")") {
				inReplace = false
				continue
			}
			if rd, ok := parseGoModReplaceEntry(line); ok {
				replaces = append(replaces, rd)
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
				mainPath = unquoteToken(fields[1])
			}
		case "require":
			if len(fields) >= 2 && fields[1] == "(" {
				inRequire = true
			} else if len(fields) >= 3 {
				mods[unquoteToken(fields[1])] = unquoteToken(fields[2])
			}
		case "replace":
			if len(fields) >= 2 && fields[1] == "(" {
				inReplace = true
			} else if rd, ok := parseGoModReplaceEntry(strings.TrimSpace(strings.TrimPrefix(line, "replace"))); ok {
				replaces = append(replaces, rd)
			}
		}
	}
	// Apply module-version replacements to match BinaryRecord.Deps semantics.
	for _, rd := range replaces {
		if rd.newVer == "" {
			continue
		}
		cur, ok := mods[rd.oldPath]
		if !ok {
			continue
		}
		if rd.oldVer == "" || rd.oldVer == cur {
			mods[rd.oldPath] = rd.newVer
		}
	}
	return mainPath, mods, nil
}

func parseGoModReplaceEntry(line string) (struct {
	oldPath string
	oldVer  string
	newVer  string
}, bool) {
	var out struct {
		oldPath string
		oldVer  string
		newVer  string
	}
	lhsStr, rhsStr, ok := strings.Cut(line, "=>")
	if !ok {
		return out, false
	}
	lhs := strings.Fields(strings.TrimSpace(lhsStr))
	rhs := strings.Fields(strings.TrimSpace(rhsStr))
	if len(lhs) == 0 || len(lhs) > 2 || len(rhs) == 0 {
		return out, false
	}
	out.oldPath = unquoteToken(lhs[0])
	if len(lhs) == 2 {
		out.oldVer = unquoteToken(lhs[1])
	}
	if len(rhs) >= 2 {
		target := unquoteToken(rhs[0])
		if !isLocalPath(target) {
			out.newVer = unquoteToken(rhs[1])
		}
	}
	return out, out.oldPath != ""
}

func stripGoModCommentLine(line string) string {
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

func unquoteToken(tok string) string {
	if strings.HasPrefix(tok, `"`) || strings.HasPrefix(tok, "`") {
		if u, err := strconv.Unquote(tok); err == nil {
			return u
		}
	}
	return tok
}
