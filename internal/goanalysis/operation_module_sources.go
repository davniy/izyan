package goanalysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"go/version"
	"io"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/repository"
)

// OperationModuleArchiveLegacyCaseV1 is the only supported versioned legacy
// archive case: the ZIP has no root go.mod and the module-only download .mod
// bytes supply the module declaration and language. Ordinary archives leave
// OperationModuleArchive.Legacy nil and keep their existing form.
const OperationModuleArchiveLegacyCaseV1 = "module-only-go-mod.v1"

// OperationModuleDefaultGoLanguage is the language version the Go command
// assigns to a module file that has no go directive: go1.16 semantics. It is
// the explicit default exposed on a verified legacy tree, never an empty or
// unspecified language.
const OperationModuleDefaultGoLanguage = "go1.16"

// OperationModuleArchiveLegacy is the versioned legacy archive payload. Case
// must be OperationModuleArchiveLegacyCaseV1 and GoMod is the exact
// <version>.mod download bytes read under the same confined cache root and
// receipt budget as the ZIP.
type OperationModuleArchiveLegacy struct {
	Case  string `json:"case"`
	GoMod []byte `json:"go_mod"`
}

// OperationModuleArchive is one captured module ZIP addressed by its effective
// module coordinate. The bytes are the complete archive transport; they are
// not extracted from a module cache directory. Legacy is present only for the
// versioned module-only go.mod case.
type OperationModuleArchive struct {
	Path    string                        `json:"path"`
	Version string                        `json:"version"`
	ZIP     []byte                        `json:"zip"`
	Legacy  *OperationModuleArchiveLegacy `json:"legacy,omitempty"`
}

// OperationModuleArchiveCapture is the source-only attachment for one release
// scope: the anchored go.sum bytes, the exact selection reference of the
// pass-one selected-module measurement, and the complete effective module
// archives. An archive whose ZIP has no root go.mod carries the versioned
// module-only .mod case instead. It carries no package-list or completeness
// claim of its own.
type OperationModuleArchiveCapture struct {
	SelectionReference string                   `json:"selection_reference"`
	GoSum              []byte                   `json:"go_sum"`
	Modules            []OperationModuleArchive `json:"modules"`
}

// OperationModuleSourceFile is one authenticated module-relative regular file.
// Bytes are the exact inflated content; Digest is the independent SHA-256 of
// that content.
type OperationModuleSourceFile struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Bytes  []byte `json:"bytes"`
}

// VerifiedOperationModuleTree is the complete authenticated ZIP tree for one
// effective module coordinate. It says nothing about which files a build
// selected. ModuleFile, GoLanguage and ArchiveCase are set only for the
// versioned legacy case, where the ZIP has no root go.mod; ordinary trees
// authenticate go.mod inside Files and leave them empty.
type VerifiedOperationModuleTree struct {
	Module      module.Version              `json:"module"`
	H1          string                      `json:"h1"`
	Files       []OperationModuleSourceFile `json:"files"`
	ModuleFile  []byte                      `json:"module_file,omitempty"`
	GoLanguage  string                      `json:"go_language,omitempty"`
	ArchiveCase string                      `json:"archive_case,omitempty"`
}

// VerifiedOperationModulePackage is one measured remote package whose exact
// selected Go file set and import set agree with the authenticated effective
// module tree. Directory, Files and Imports are module-relative; the import
// set is the union declared by the selected files.
type VerifiedOperationModulePackage struct {
	ImportPath string         `json:"import_path"`
	Declared   module.Version `json:"declared"`
	Effective  module.Version `json:"effective"`
	Directory  string         `json:"directory"`
	Files      []string       `json:"files"`
	Imports    []string       `json:"imports"`
}

// VerifiedOperationModuleSources is an in-memory result with two separate
// collections: authenticated module trees and the exact measured remote
// package file/import sets they cover. It deliberately has no closure or
// completeness flag.
type VerifiedOperationModuleSources struct {
	Trees    []VerifiedOperationModuleTree    `json:"trees"`
	Packages []VerifiedOperationModulePackage `json:"packages"`
}

// operationModuleBuild is the frozen in-memory build selection used to check
// filename eligibility. No host build context or filesystem is consulted.
type operationModuleBuild struct {
	goos        string
	goarch      string
	cgo         bool
	buildTags   []string
	releaseTags []string
}

// operationModulePlan is one effective coordinate that must be captured.
type operationModulePlan struct {
	effective    module.Version
	allowedPaths []string
}

// operationModulePackagePlan is one measured remote package joined to its
// declared and effective owners.
type operationModulePackagePlan struct {
	importPath string
	name       string
	declared   module.Version
	effective  module.Version
	directory  string
	goFiles    []string
	imports    []string
}

// OperationModuleArchivePlan is private validated state for one release scope.
// It is created only by PlanOperationModuleArchives; an empty plan means no
// source attachment is needed.
type OperationModuleArchivePlan struct {
	valid              bool
	selectionReference string
	goSum              []byte
	modules            []operationModulePlan
	packages           []operationModulePackagePlan
	build              operationModuleBuild
	localFiles         int
	localBytes         int64
}

// Coordinates returns the sorted, unique effective module coordinates that
// cover every remote-owned package in the admitted rooted inventory. Modules
// reached only through a local replacement are not remote-owned and do not
// appear.
func (p OperationModuleArchivePlan) Coordinates() []module.Version {
	out := make([]module.Version, 0, len(p.modules))
	for _, m := range p.modules {
		out = append(out, m.effective)
	}
	return out
}

// operationModuleLocal is the anchored local evidence this planner needs: the
// release module's own go.mod/go.sum bytes and the parsed root module file.
type operationModuleLocal struct {
	goSum []byte
	root  *modfile.File
	files int
	bytes int64
}

// PlanOperationModuleArchives joins the admitted release measurements to the
// pinned root module declaration and derives the effective module coordinates
// whose complete archives are required. It rereads both archived raw streams;
// cached package rows and positive-prefix projections are never consulted.
// The local bundle must carry the anchored <ModuleRoot>/go.mod and
// <ModuleRoot>/go.sum bytes in captured package files; Verify later requires
// the captured go.sum to equal those anchored bytes.
func PlanOperationModuleArchives(
	ctx context.Context,
	binding affected.ReleasePackageScopeBinding,
	inventory affected.PackageInventoryMeasurement,
	selection *affected.ModuleSelectionMeasurement,
	local OperationSourceBundle,
) (OperationModuleArchivePlan, error) {
	if ctx == nil {
		return OperationModuleArchivePlan{}, fmt.Errorf("module source planning requires a context")
	}
	if err := ctx.Err(); err != nil {
		return OperationModuleArchivePlan{}, fmt.Errorf("plan module sources: %w", err)
	}
	if err := binding.Validate(); err != nil {
		return OperationModuleArchivePlan{}, fmt.Errorf("release scope binding: %w", err)
	}

	inv, err := inventory.AdmitScope(binding)
	if err != nil {
		return OperationModuleArchivePlan{}, fmt.Errorf("package scope inventory: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return OperationModuleArchivePlan{}, fmt.Errorf("plan module sources: %w", err)
	}

	var remote []*affected.Package
	for i := range inv.Packages {
		p := &inv.Packages[i]
		if p.Standard {
			continue
		}
		if p.Module == nil {
			return OperationModuleArchivePlan{}, fmt.Errorf("inventory package %q has no module ownership", p.ImportPath)
		}
		if p.Module.Main {
			if p.Module.Path != binding.ModulePath || p.Module.Version != "" || p.Module.Replace != nil {
				return OperationModuleArchivePlan{}, fmt.Errorf(
					"inventory package %q claims main-module ownership that does not match the release module", p.ImportPath)
			}
			continue
		}
		if strings.TrimSpace(p.Module.Path) == "" {
			return OperationModuleArchivePlan{}, fmt.Errorf("inventory package %q has an empty declared module path", p.ImportPath)
		}
		remote = append(remote, p)
	}

	// With no non-main package there is no remote source to attach. A
	// supplied measurement is still admitted so a malformed stream cannot be
	// silently ignored when the caller offers one.
	if len(remote) == 0 {
		if selection != nil {
			if _, err := selection.AdmitRelease(binding); err != nil {
				return OperationModuleArchivePlan{}, fmt.Errorf("release selected-module stream: %w", err)
			}
		}
		return OperationModuleArchivePlan{valid: true}, nil
	}
	if selection == nil {
		return OperationModuleArchivePlan{}, fmt.Errorf("remote module source planning requires the pass-one selected-module stream")
	}
	selected, err := selection.AdmitRelease(binding)
	if err != nil {
		return OperationModuleArchivePlan{}, fmt.Errorf("release selected-module stream: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return OperationModuleArchivePlan{}, fmt.Errorf("plan module sources: %w", err)
	}

	anc, err := anchorOperationModuleLocal(ctx, binding, local)
	if err != nil {
		return OperationModuleArchivePlan{}, err
	}
	build, err := operationModuleBuildFor(binding)
	if err != nil {
		return OperationModuleArchivePlan{}, err
	}

	// `go list -m all` selects at most one version per module path. Indexing
	// by path first keeps a stream that claims two versions of the same path
	// from looking unambiguous, and lets each package's declared version be
	// checked against the single selected version.
	selectedByPath := map[string]affected.Module{}
	for _, mod := range selected {
		if mod.Main {
			continue
		}
		if previous, ok := selectedByPath[mod.Path]; ok {
			return OperationModuleArchivePlan{}, fmt.Errorf(
				"duplicate selected module path %s (versions %s and %s)",
				mod.Path, previous.Version, mod.Version)
		}
		selectedByPath[mod.Path] = mod
	}

	modulePlans := map[module.Version]*operationModulePlan{}
	packagePlans := make([]operationModulePackagePlan, 0, len(remote))
	seenDirectory := map[string]string{}
	for _, p := range remote {
		if err := ctx.Err(); err != nil {
			return OperationModuleArchivePlan{}, fmt.Errorf("plan module sources: %w", err)
		}
		declared := module.Version{Path: p.Module.Path, Version: p.Module.Version}
		if err := checkOperationArchiveCoordinate(declared); err != nil {
			return OperationModuleArchivePlan{}, fmt.Errorf("inventory package %q declared owner: %w", p.ImportPath, err)
		}
		row, ok := selectedByPath[declared.Path]
		if !ok {
			return OperationModuleArchivePlan{}, fmt.Errorf(
				"inventory package %q declared owner %s@%s is not selected by the release stream",
				p.ImportPath, declared.Path, declared.Version)
		}
		if row.Version != declared.Version {
			return OperationModuleArchivePlan{}, fmt.Errorf(
				"inventory package %q declared owner %s@%s is not the selected version %s",
				p.ImportPath, declared.Path, declared.Version, row.Version)
		}
		replacement, err := operationRootReplacement(anc.root, declared)
		if err != nil {
			return OperationModuleArchivePlan{}, err
		}
		effective, isRemote, err := operationEffectiveModule(declared, replacement, row, p)
		if err != nil {
			return OperationModuleArchivePlan{}, err
		}
		if !isRemote {
			continue
		}
		directory, err := operationModulePackageDirectory(p.ImportPath, declared.Path)
		if err != nil {
			return OperationModuleArchivePlan{}, fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
		}
		name, goFiles, imports, err := operationModulePackageSelection(p, directory)
		if err != nil {
			return OperationModuleArchivePlan{}, err
		}
		key := effective.Path + "@" + effective.Version + "/" + directory
		if previous, ok := seenDirectory[key]; ok && previous != p.ImportPath {
			return OperationModuleArchivePlan{}, fmt.Errorf(
				"packages %q and %q share module directory %q under %s@%s",
				previous, p.ImportPath, directory, effective.Path, effective.Version)
		}
		seenDirectory[key] = p.ImportPath

		packagePlans = append(packagePlans, operationModulePackagePlan{
			importPath: p.ImportPath,
			name:       name,
			declared:   declared,
			effective:  effective,
			directory:  directory,
			goFiles:    goFiles,
			imports:    imports,
		})
		mp := modulePlans[effective]
		if mp == nil {
			mp = &operationModulePlan{effective: effective}
			modulePlans[effective] = mp
		}
		mp.allowedPaths = appendUniqueString(mp.allowedPaths, effective.Path, declared.Path)
	}

	if len(packagePlans) == 0 {
		return OperationModuleArchivePlan{
			valid:      true,
			modules:    nil,
			packages:   nil,
			build:      build,
			localFiles: anc.files,
			localBytes: anc.bytes,
			goSum:      append([]byte(nil), anc.goSum...),
		}, nil
	}

	modules := make([]operationModulePlan, 0, len(modulePlans))
	for _, mp := range modulePlans {
		sort.Strings(mp.allowedPaths)
		modules = append(modules, *mp)
	}
	sort.Slice(modules, func(i, j int) bool {
		if modules[i].effective.Path != modules[j].effective.Path {
			return modules[i].effective.Path < modules[j].effective.Path
		}
		return modules[i].effective.Version < modules[j].effective.Version
	})
	sort.Slice(packagePlans, func(i, j int) bool {
		if packagePlans[i].importPath != packagePlans[j].importPath {
			return packagePlans[i].importPath < packagePlans[j].importPath
		}
		return packagePlans[i].declared.Version < packagePlans[j].declared.Version
	})
	return OperationModuleArchivePlan{
		valid:              true,
		selectionReference: "sha256:" + selection.RawSHA256,
		goSum:              append([]byte(nil), anc.goSum...),
		modules:            modules,
		packages:           packagePlans,
		build:              build,
		localFiles:         anc.files,
		localBytes:         anc.bytes,
	}, nil
}

// Verify authenticates every planned effective archive against the anchored
// go.sum, then checks the exact measured file and import sets for each remote
// package. A valid archive alone never rescues a disagreeing package list and
// a coherent package list never rescues an invalid archive.
func (p OperationModuleArchivePlan) Verify(
	ctx context.Context,
	capture OperationModuleArchiveCapture,
) (VerifiedOperationModuleSources, error) {
	if !p.valid {
		return VerifiedOperationModuleSources{}, fmt.Errorf("module source plan was not created by PlanOperationModuleArchives")
	}
	if ctx == nil {
		return VerifiedOperationModuleSources{}, fmt.Errorf("module source verification requires a context")
	}
	if err := ctx.Err(); err != nil {
		return VerifiedOperationModuleSources{}, fmt.Errorf("verify module sources: %w", err)
	}
	if len(p.modules) == 0 {
		if len(capture.Modules) != 0 {
			return VerifiedOperationModuleSources{}, fmt.Errorf("module source capture holds archives but the plan requires none")
		}
		return VerifiedOperationModuleSources{}, nil
	}
	if capture.SelectionReference != p.selectionReference {
		return VerifiedOperationModuleSources{}, fmt.Errorf(
			"captured selection reference %q does not match the admitted selection %q",
			capture.SelectionReference, p.selectionReference)
	}
	if !bytes.Equal(capture.GoSum, p.goSum) {
		return VerifiedOperationModuleSources{}, fmt.Errorf("captured go.sum does not match the anchored release module go.sum")
	}

	remainingBytes := int64(operationCensusMaxSourceBytes) - p.localBytes
	remainingFiles := operationCensusMaxFiles - p.localFiles
	if remainingBytes < 0 || remainingFiles < 0 {
		return VerifiedOperationModuleSources{}, fmt.Errorf("module source capture exceeds the shared source budget")
	}
	budget := &operationArchiveBudget{RemainingBytes: remainingBytes, RemainingFiles: remainingFiles}

	coords := make([]module.Version, 0, len(p.modules))
	for _, m := range p.modules {
		coords = append(coords, m.effective)
	}
	sums, err := operationModuleSums(capture.GoSum, coords)
	if err != nil {
		return VerifiedOperationModuleSources{}, err
	}

	archives := make(map[module.Version]OperationModuleArchive, len(capture.Modules))
	for _, archive := range capture.Modules {
		coord := module.Version{Path: archive.Path, Version: archive.Version}
		if err := checkOperationArchiveCoordinate(coord); err != nil {
			return VerifiedOperationModuleSources{}, fmt.Errorf("captured module archive: %w", err)
		}
		if _, dup := archives[coord]; dup {
			return VerifiedOperationModuleSources{}, fmt.Errorf("duplicate captured module archive for %s@%s", coord.Path, coord.Version)
		}
		archives[coord] = archive
	}
	var extras []string
	for coord := range archives {
		if !operationModulePlanned(p.modules, coord) {
			extras = append(extras, coord.Path+"@"+coord.Version)
		}
	}
	if len(extras) > 0 {
		sort.Strings(extras)
		return VerifiedOperationModuleSources{}, fmt.Errorf("captured module archive is outside the plan: %s", extras[0])
	}
	if len(archives) != len(p.modules) {
		var missing []string
		for _, mp := range p.modules {
			if _, ok := archives[mp.effective]; !ok {
				missing = append(missing, mp.effective.Path+"@"+mp.effective.Version)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			return VerifiedOperationModuleSources{}, fmt.Errorf("planned module archive is missing: %s", missing[0])
		}
		return VerifiedOperationModuleSources{}, fmt.Errorf(
			"module source capture holds %d archives; the plan requires %d", len(archives), len(p.modules))
	}

	verified := VerifiedOperationModuleSources{
		Trees:    make([]VerifiedOperationModuleTree, 0, len(p.modules)),
		Packages: make([]VerifiedOperationModulePackage, 0, len(p.packages)),
	}
	trees := make(map[module.Version]map[string]operationArchiveFile, len(p.modules))
	for _, mp := range p.modules {
		if err := ctx.Err(); err != nil {
			return VerifiedOperationModuleSources{}, fmt.Errorf("verify module sources: %w", err)
		}
		archive := archives[mp.effective]
		sum := sums[mp.effective]
		files, err := verifyOperationModuleZip(ctx, mp.effective, archive.ZIP, sum.full, budget)
		if err != nil {
			return VerifiedOperationModuleSources{}, err
		}
		index := make(map[string]operationArchiveFile, len(files))
		tree := VerifiedOperationModuleTree{
			Module: mp.effective,
			H1:     sum.full,
			Files:  make([]OperationModuleSourceFile, 0, len(files)),
		}
		for _, f := range files {
			index[f.Path] = f
			tree.Files = append(tree.Files, OperationModuleSourceFile{
				Path:   f.Path,
				Digest: "sha256:" + hex.EncodeToString(f.SHA256[:]),
				Bytes:  f.Bytes,
			})
		}
		if archive.Legacy != nil {
			language, err := operationModuleCheckLegacyArchive(mp, archive.Legacy, index, sum.goMod, budget)
			if err != nil {
				return VerifiedOperationModuleSources{}, err
			}
			tree.ModuleFile = append([]byte(nil), archive.Legacy.GoMod...)
			tree.GoLanguage = language
			tree.ArchiveCase = archive.Legacy.Case
		} else if err := operationModuleCheckRootGoMod(mp, index, sum.goMod); err != nil {
			return VerifiedOperationModuleSources{}, err
		}
		trees[mp.effective] = index
		verified.Trees = append(verified.Trees, tree)
	}

	for _, pp := range p.packages {
		if err := ctx.Err(); err != nil {
			return VerifiedOperationModuleSources{}, fmt.Errorf("verify module sources: %w", err)
		}
		tree := trees[pp.effective]
		if tree == nil {
			return VerifiedOperationModuleSources{}, fmt.Errorf(
				"package %q effective module %s@%s has no authenticated tree", pp.importPath, pp.effective.Path, pp.effective.Version)
		}
		row, err := operationModuleVerifyPackage(ctx, pp, tree, p.build)
		if err != nil {
			return VerifiedOperationModuleSources{}, err
		}
		verified.Packages = append(verified.Packages, row)
	}
	return verified, nil
}

// anchorOperationModuleLocal verifies the local go.mod/go.sum bytes against
// the snapshot manifest and digest anchored in the release binding. Every
// captured local byte used to share the source budget is checked as it is
// indexed; nothing is read from the filesystem.
func anchorOperationModuleLocal(
	ctx context.Context,
	binding affected.ReleasePackageScopeBinding,
	local OperationSourceBundle,
) (operationModuleLocal, error) {
	hash := strings.TrimSpace(binding.Build.ContentHash)
	if len(hash) != 64 {
		return operationModuleLocal{}, fmt.Errorf("independent snapshot hash is missing or malformed")
	}
	for _, c := range hash {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return operationModuleLocal{}, fmt.Errorf("independent snapshot hash is not lowercase sha256 hex")
		}
	}
	root := strings.TrimSpace(binding.Build.Repository)
	if root == "" || !filepath.IsAbs(root) {
		return operationModuleLocal{}, fmt.Errorf("independent release build has no canonical absolute snapshot root")
	}
	if recorded := strings.TrimSpace(local.ContentHash); recorded != "" && recorded != hash {
		return operationModuleLocal{}, fmt.Errorf("source bundle snapshot hash does not match the independent release build hash")
	}
	if recorded := strings.TrimSpace(local.SnapshotRoot); recorded != "" {
		if !filepath.IsAbs(recorded) || filepath.Clean(recorded) != filepath.Clean(root) {
			return operationModuleLocal{}, fmt.Errorf("source bundle snapshot root does not match the independent release build root")
		}
	}
	if local.Schema != OperationSourceBundleSchema {
		return operationModuleLocal{}, fmt.Errorf("unsupported source bundle schema %q", local.Schema)
	}
	if len(local.Manifest) > operationCensusMaxManifestBytes {
		return operationModuleLocal{}, fmt.Errorf("module source budget exceeded: manifest exceeds %d bytes", operationCensusMaxManifestBytes)
	}
	entries, err := repository.ValidateContentManifest(local.Manifest, hash)
	if err != nil {
		return operationModuleLocal{}, fmt.Errorf("snapshot manifest: %w", err)
	}
	manifest := make(map[string]repository.ContentManifestEntry, len(entries))
	for _, entry := range entries {
		if _, dup := manifest[entry.Path]; dup {
			return operationModuleLocal{}, fmt.Errorf("duplicate snapshot manifest entry %q", entry.Path)
		}
		manifest[entry.Path] = entry
	}
	moduleRoot := path.Clean(binding.Scope.ModuleRoot)
	if err := operationModuleCheckAncestry(manifest, moduleRoot); err != nil {
		return operationModuleLocal{}, err
	}
	moduleFile := path.Join(moduleRoot, "go.mod")
	if moduleRoot == "." {
		moduleFile = "go.mod"
	}
	sumFile := path.Join(moduleRoot, "go.sum")
	if moduleRoot == "." {
		sumFile = "go.sum"
	}
	for _, file := range []string{moduleFile, sumFile} {
		entry, ok := manifest[file]
		if !ok || entry.Kind != "file" {
			return operationModuleLocal{}, fmt.Errorf("release module file %q is not an anchored regular snapshot file", file)
		}
	}

	files := map[string][]byte{}
	var total int64
	for i := range local.Packages {
		if err := ctx.Err(); err != nil {
			return operationModuleLocal{}, fmt.Errorf("plan module sources: %w", err)
		}
		p := &local.Packages[i]
		for _, file := range p.Files {
			if err := ctx.Err(); err != nil {
				return operationModuleLocal{}, fmt.Errorf("plan module sources: %w", err)
			}
			if file.Path == "" || filepath.IsAbs(file.Path) {
				return operationModuleLocal{}, fmt.Errorf("captured file path %q is not snapshot-relative", file.Path)
			}
			cleaned := path.Clean(file.Path)
			if cleaned != file.Path || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
				return operationModuleLocal{}, fmt.Errorf("captured file path %q is not canonical", file.Path)
			}
			entry, ok := manifest[file.Path]
			if !ok || entry.Kind != "file" {
				return operationModuleLocal{}, fmt.Errorf("captured file %q is not an anchored regular snapshot file", file.Path)
			}
			if int64(len(file.Bytes)) != entry.Size {
				return operationModuleLocal{}, fmt.Errorf("captured file %q length disagrees with the snapshot manifest", file.Path)
			}
			sum := sha256.Sum256(file.Bytes)
			if hex.EncodeToString(sum[:]) != entry.Payload {
				return operationModuleLocal{}, fmt.Errorf("captured file %q bytes disagree with the snapshot manifest", file.Path)
			}
			if previous, ok := files[file.Path]; ok {
				if !bytes.Equal(previous, file.Bytes) {
					return operationModuleLocal{}, fmt.Errorf("captured file %q has conflicting bytes", file.Path)
				}
				continue
			}
			if len(files) >= operationCensusMaxFiles {
				return operationModuleLocal{}, fmt.Errorf("module source budget exceeded: captured files exceed %d", operationCensusMaxFiles)
			}
			if int64(len(file.Bytes)) > int64(operationCensusMaxSourceBytes)-total {
				return operationModuleLocal{}, fmt.Errorf("module source budget exceeded: captured source exceeds %d bytes", operationCensusMaxSourceBytes)
			}
			files[file.Path] = file.Bytes
			total += int64(len(file.Bytes))
		}
	}
	goMod, ok := files[moduleFile]
	if !ok {
		return operationModuleLocal{}, fmt.Errorf("release module go.mod %q is not captured", moduleFile)
	}
	goSum, ok := files[sumFile]
	if !ok {
		return operationModuleLocal{}, fmt.Errorf("release module go.sum %q is not captured", sumFile)
	}
	parsed, err := modfile.Parse(moduleFile, goMod, nil)
	if err != nil {
		return operationModuleLocal{}, fmt.Errorf("release module %q: %w", moduleFile, err)
	}
	if parsed.Module == nil || parsed.Module.Mod.Path != binding.ModulePath {
		return operationModuleLocal{}, fmt.Errorf("root module declaration disagrees with the release module path")
	}
	if binding.Build.GoModDirective == "" {
		return operationModuleLocal{}, fmt.Errorf("independent language directive is missing")
	}
	if parsed.Go == nil || parsed.Go.Version != binding.Build.GoModDirective {
		return operationModuleLocal{}, fmt.Errorf("root module language directive disagrees with the independent release build")
	}
	if lang := version.Lang("go" + parsed.Go.Version); !version.IsValid(lang) {
		return operationModuleLocal{}, fmt.Errorf("root module language directive %q is invalid", parsed.Go.Version)
	}
	return operationModuleLocal{
		goSum: append([]byte(nil), goSum...),
		root:  parsed,
		files: len(files),
		bytes: total,
	}, nil
}

// operationModuleCheckAncestry requires every directory component of the
// release module root to be an anchored directory entry.
func operationModuleCheckAncestry(manifest map[string]repository.ContentManifestEntry, dir string) error {
	if dir == "." || dir == "" {
		return nil
	}
	entry, ok := manifest[dir]
	if !ok || entry.Kind != "dir" {
		return fmt.Errorf("release module directory %q is not an anchored directory entry", dir)
	}
	parent := path.Dir(dir)
	if parent == "." {
		return nil
	}
	return operationModuleCheckAncestry(manifest, parent)
}

// operationModuleBuildFor freezes the pinned platform, tags and compiler
// release floor used for filename eligibility.
func operationModuleBuildFor(binding affected.ReleasePackageScopeBinding) (operationModuleBuild, error) {
	if binding.Build.GOOS == "" || binding.Build.GOARCH == "" {
		return operationModuleBuild{}, fmt.Errorf("pinned build has no GOOS/GOARCH")
	}
	lang, err := operationCompilerLanguage(binding.Compiler)
	if err != nil {
		return operationModuleBuild{}, err
	}
	releaseTags, err := operationModuleReleaseTags(lang)
	if err != nil {
		return operationModuleBuild{}, err
	}
	return operationModuleBuild{
		goos:        binding.Build.GOOS,
		goarch:      binding.Build.GOARCH,
		cgo:         binding.Build.CGOEnabled,
		buildTags:   append([]string(nil), binding.Build.BuildTags...),
		releaseTags: releaseTags,
	}, nil
}

func operationModuleReleaseTags(lang string) ([]string, error) {
	if !version.IsValid(lang) {
		return nil, fmt.Errorf("pinned compiler language %q is invalid", lang)
	}
	var tags []string
	for minor := 1; minor < 1000; minor++ {
		tag := "go1." + strconv.Itoa(minor)
		if version.Compare(tag, lang) > 0 {
			break
		}
		tags = append(tags, tag)
	}
	if len(tags) == 0 {
		return nil, fmt.Errorf("pinned compiler language %q has no release tags", lang)
	}
	return tags, nil
}

// operationRootReplacement recomputes the controlling replacement from the
// pinned root go.mod. An exact old-version directive takes precedence over a
// wildcard directive; duplicate directives at the winning precedence are
// ambiguous.
func operationRootReplacement(file *modfile.File, declared module.Version) (*modfile.Replace, error) {
	if file == nil {
		return nil, fmt.Errorf("root module declaration is unavailable")
	}
	var exact, wildcard *modfile.Replace
	for _, replace := range file.Replace {
		if replace.Old.Path != declared.Path {
			continue
		}
		switch replace.Old.Version {
		case "":
			if wildcard != nil {
				return nil, fmt.Errorf("ambiguous wildcard replacements for %s", declared.Path)
			}
			wildcard = replace
		case declared.Version:
			if exact != nil {
				return nil, fmt.Errorf("ambiguous versioned replacements for %s@%s", declared.Path, declared.Version)
			}
			exact = replace
		}
	}
	if exact != nil {
		return exact, nil
	}
	return wildcard, nil
}

// operationEffectiveModule requires the inventory record and selected-module
// row to agree with the root go.mod replacement. A local replacement is
// consistent but not remote-owned, so it produces no archive coordinate.
func operationEffectiveModule(
	declared module.Version,
	replacement *modfile.Replace,
	row affected.Module,
	p *affected.Package,
) (module.Version, bool, error) {
	if replacement == nil {
		if err := operationReplacementRecordMatches(row.Replace, nil); err != nil {
			return module.Version{}, false, fmt.Errorf("inventory package %q selection record: %w", p.ImportPath, err)
		}
		if err := operationReplacementRecordMatches(p.Module.Replace, nil); err != nil {
			return module.Version{}, false, fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
		}
		return declared, true, nil
	}
	target := module.Version{Path: replacement.New.Path, Version: replacement.New.Version}
	if target.Path == "" {
		return module.Version{}, false, fmt.Errorf("replacement for %s@%s has no target path", declared.Path, declared.Version)
	}
	if target.Version == "" {
		if err := operationReplacementRecordMatches(row.Replace, &target); err != nil {
			return module.Version{}, false, fmt.Errorf("inventory package %q selection record: %w", p.ImportPath, err)
		}
		if err := operationReplacementRecordMatches(p.Module.Replace, &target); err != nil {
			return module.Version{}, false, fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
		}
		return module.Version{}, false, nil
	}
	if err := module.Check(target.Path, target.Version); err != nil {
		return module.Version{}, false, fmt.Errorf(
			"replacement %s@%s => %s@%s is not a supported versioned module coordinate: %w",
			declared.Path, declared.Version, target.Path, target.Version, err)
	}
	if err := operationReplacementRecordMatches(row.Replace, &target); err != nil {
		return module.Version{}, false, fmt.Errorf("inventory package %q selection record: %w", p.ImportPath, err)
	}
	if err := operationReplacementRecordMatches(p.Module.Replace, &target); err != nil {
		return module.Version{}, false, fmt.Errorf("inventory package %q: %w", p.ImportPath, err)
	}
	return target, true, nil
}

func operationReplacementRecordMatches(record *affected.Module, want *module.Version) error {
	if want == nil {
		if record != nil && record.Path != "" {
			return fmt.Errorf("records replacement %s@%s but the root module has none", record.Path, record.Version)
		}
		return nil
	}
	if record == nil || record.Path != want.Path || record.Version != want.Version {
		got := "none"
		if record != nil {
			got = record.Path + "@" + record.Version
		}
		return fmt.Errorf("replacement %s does not match the root module replacement %s@%s", got, want.Path, want.Version)
	}
	return nil
}

// operationModulePackageDirectory derives the module-relative directory from
// the declared import-path prefix at a slash boundary.
func operationModulePackageDirectory(importPath, declaredPath string) (string, error) {
	if importPath == declaredPath {
		return "", nil
	}
	prefix := declaredPath + "/"
	if !strings.HasPrefix(importPath, prefix) {
		return "", fmt.Errorf("import path %q is not inside the declared module %q", importPath, declaredPath)
	}
	dir := strings.TrimPrefix(importPath, prefix)
	if dir == "" || dir == "." || path.Clean(dir) != dir || strings.HasPrefix(dir, "/") ||
		dir == ".." || strings.HasPrefix(dir, "../") || strings.ContainsAny(dir, "\\\x00") {
		return "", fmt.Errorf("import path %q does not name a canonical module-relative package directory", importPath)
	}
	if err := module.CheckImportPath(importPath); err != nil {
		return "", fmt.Errorf("import path %q is invalid: %w", importPath, err)
	}
	return dir, nil
}

// operationModulePackageSelection validates the measured package rows that may
// safely be compared with one authenticated directory.
func operationModulePackageSelection(p *affected.Package, directory string) (string, []string, []string, error) {
	if p.Name == "" || !token.IsIdentifier(p.Name) {
		return "", nil, nil, fmt.Errorf("inventory package %q has an invalid package name %q", p.ImportPath, p.Name)
	}
	if len(p.CgoFiles)+len(p.SFiles)+len(p.SysoFiles) > 0 {
		return "", nil, nil, fmt.Errorf("inventory package %q carries native source", p.ImportPath)
	}
	if len(p.CompiledGoFiles) > 0 {
		return "", nil, nil, fmt.Errorf("inventory package %q carries compiled source substitutions", p.ImportPath)
	}
	if len(p.IgnoredGoFiles) > 0 {
		return "", nil, nil, fmt.Errorf("inventory package %q has build-sensitive alternative source", p.ImportPath)
	}
	if len(p.GoFiles) == 0 {
		return "", nil, nil, fmt.Errorf("inventory package %q has no selected source", p.ImportPath)
	}
	goFiles := append([]string(nil), p.GoFiles...)
	seenFiles := map[string]bool{}
	for _, name := range goFiles {
		if name == "" || path.Base(name) != name || strings.HasSuffix(name, "_test.go") ||
			!strings.HasSuffix(name, ".go") || strings.ContainsAny(name, "\\/\x00") ||
			strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return "", nil, nil, fmt.Errorf("inventory package %q has ambiguous selected source %q", p.ImportPath, name)
		}
		if seenFiles[name] {
			return "", nil, nil, fmt.Errorf("inventory package %q repeats selected source %q", p.ImportPath, name)
		}
		seenFiles[name] = true
		if err := module.CheckFilePath(path.Join(directory, name)); err != nil {
			return "", nil, nil, fmt.Errorf("inventory package %q selected source %q is not a valid module file path: %w", p.ImportPath, name, err)
		}
	}
	sort.Strings(goFiles)

	imports := append([]string(nil), p.Imports...)
	seenImports := map[string]bool{}
	for _, imported := range imports {
		if imported == "" || strings.ContainsAny(imported, " \t\r\n\x00") {
			return "", nil, nil, fmt.Errorf("inventory package %q has an invalid import path %q", p.ImportPath, imported)
		}
		if seenImports[imported] {
			return "", nil, nil, fmt.Errorf("inventory package %q repeats import %q", p.ImportPath, imported)
		}
		seenImports[imported] = true
		if imported == "C" {
			return "", nil, nil, fmt.Errorf("inventory package %q records native code", p.ImportPath)
		}
		if imported == "unsafe" {
			return "", nil, nil, fmt.Errorf("inventory package %q imports unsafe", p.ImportPath)
		}
		if err := module.CheckImportPath(imported); err != nil {
			return "", nil, nil, fmt.Errorf("inventory package %q import %q is invalid: %w", p.ImportPath, imported, err)
		}
	}
	sort.Strings(imports)
	return p.Name, goFiles, imports, nil
}

// operationModuleSums extracts the full-archive and version/go.mod h1 lines
// for the planned effective coordinates. Only the exact full version supplies
// archive authority; a /go.mod-only or conflicting record is refused.
func operationModuleSums(goSum []byte, coords []module.Version) (map[module.Version]operationModuleSum, error) {
	wanted := make(map[module.Version]bool, len(coords))
	for _, coord := range coords {
		wanted[coord] = true
	}
	out := make(map[module.Version]operationModuleSum, len(coords))
	for i, raw := range strings.Split(string(goSum), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, fmt.Errorf("go.sum line %d is not a module checksum line", i+1)
		}
		versionField := fields[1]
		isGoMod := strings.HasSuffix(versionField, "/go.mod")
		fullVersion := versionField
		if isGoMod {
			fullVersion = strings.TrimSuffix(versionField, "/go.mod")
		}
		coord := module.Version{Path: fields[0], Version: fullVersion}
		if !wanted[coord] {
			continue
		}
		if _, err := decodeOperationArchiveH1(fields[2]); err != nil {
			return nil, fmt.Errorf("go.sum entry for %s@%s: %w", coord.Path, coord.Version, err)
		}
		sum := out[coord]
		if isGoMod {
			if sum.goMod != "" && sum.goMod != fields[2] {
				return nil, fmt.Errorf("conflicting go.sum /go.mod checksums for %s@%s", coord.Path, coord.Version)
			}
			sum.goMod = fields[2]
		} else {
			if sum.full != "" && sum.full != fields[2] {
				return nil, fmt.Errorf("conflicting go.sum archive checksums for %s@%s", coord.Path, coord.Version)
			}
			sum.full = fields[2]
		}
		out[coord] = sum
	}
	for _, coord := range coords {
		sum := out[coord]
		if sum.full == "" {
			return nil, fmt.Errorf("go.sum has no full-version archive checksum for %s@%s", coord.Path, coord.Version)
		}
		if sum.goMod == "" {
			return nil, fmt.Errorf("go.sum has no /go.mod checksum for %s@%s", coord.Path, coord.Version)
		}
	}
	return out, nil
}

type operationModuleSum struct {
	full  string
	goMod string
}

// operationModuleCheckRootGoMod requires the archive-root go.mod bytes to
// match the separate version/go.mod checksum using Go's single-file h1 rule.
// A versioned replacement may declare either the declared or effective path.
// Ordinary modules keep this exact path: the root go.mod must be in the ZIP.
func operationModuleCheckRootGoMod(mp operationModulePlan, tree map[string]operationArchiveFile, wantGoMod string) error {
	file, ok := tree["go.mod"]
	if !ok {
		return fmt.Errorf("authenticated module %s@%s has no root go.mod", mp.effective.Path, mp.effective.Version)
	}
	if got := operationModuleGoModH1(file.Bytes); got != wantGoMod {
		return fmt.Errorf("authenticated module %s@%s root go.mod checksum mismatch", mp.effective.Path, mp.effective.Version)
	}
	_, err := operationModuleCheckGoModIdentity(mp, file.Bytes, "root go.mod")
	return err
}

// operationModuleCheckLegacyArchive authenticates the module-only go.mod for
// the versioned legacy case. The ZIP must not also carry a root go.mod, so
// exactly one authenticated file supplies the module declaration and
// language. The module-only bytes share the archive attachment's source
// budget.
func operationModuleCheckLegacyArchive(
	mp operationModulePlan,
	legacy *OperationModuleArchiveLegacy,
	tree map[string]operationArchiveFile,
	wantGoMod string,
	budget *operationArchiveBudget,
) (string, error) {
	if legacy.Case != OperationModuleArchiveLegacyCaseV1 {
		return "", fmt.Errorf(
			"authenticated module %s@%s legacy archive case %q is not %q",
			mp.effective.Path, mp.effective.Version, legacy.Case, OperationModuleArchiveLegacyCaseV1)
	}
	if len(legacy.GoMod) == 0 {
		return "", fmt.Errorf(
			"authenticated module %s@%s legacy archive has no module-only go.mod bytes",
			mp.effective.Path, mp.effective.Version)
	}
	if _, ok := tree["go.mod"]; ok {
		return "", fmt.Errorf(
			"authenticated module %s@%s legacy archive also carries a root go.mod",
			mp.effective.Path, mp.effective.Version)
	}
	if budget == nil {
		return "", fmt.Errorf("legacy module-only go.mod verification requires a budget")
	}
	if budget.RemainingFiles < 1 {
		return "", fmt.Errorf("module archive %s@%s exceeds the remaining file budget", mp.effective.Path, mp.effective.Version)
	}
	if int64(len(legacy.GoMod)) > budget.RemainingBytes {
		return "", fmt.Errorf("module archive %s@%s exceeds the remaining expansion budget", mp.effective.Path, mp.effective.Version)
	}
	budget.RemainingFiles--
	budget.RemainingBytes -= int64(len(legacy.GoMod))
	if got := operationModuleGoModH1(legacy.GoMod); got != wantGoMod {
		return "", fmt.Errorf(
			"authenticated module %s@%s module-only go.mod checksum mismatch",
			mp.effective.Path, mp.effective.Version)
	}
	parsed, err := operationModuleCheckGoModIdentity(mp, legacy.GoMod, "module-only go.mod")
	if err != nil {
		return "", err
	}
	language, err := operationModuleGoModLanguage(parsed)
	if err != nil {
		return "", fmt.Errorf("authenticated module %s@%s module-only go.mod: %w",
			mp.effective.Path, mp.effective.Version, err)
	}
	return language, nil
}

// operationModuleCheckGoModIdentity parses one authenticated go.mod and
// requires its module declaration to name the declared or effective owner.
// label distinguishes the in-ZIP root file from the legacy module-only file.
func operationModuleCheckGoModIdentity(mp operationModulePlan, raw []byte, label string) (*modfile.File, error) {
	parsed, err := modfile.Parse("go.mod", raw, nil)
	if err != nil {
		return nil, fmt.Errorf("authenticated module %s@%s %s: %w", mp.effective.Path, mp.effective.Version, label, err)
	}
	if parsed.Module == nil || parsed.Module.Mod.Path == "" {
		return nil, fmt.Errorf("authenticated module %s@%s %s has no module declaration",
			mp.effective.Path, mp.effective.Version, label)
	}
	if err := module.CheckPath(parsed.Module.Mod.Path); err != nil {
		return nil, fmt.Errorf("authenticated module %s@%s %s module path is invalid: %w",
			mp.effective.Path, mp.effective.Version, label, err)
	}
	for _, allowed := range mp.allowedPaths {
		if parsed.Module.Mod.Path == allowed {
			return parsed, nil
		}
	}
	return nil, fmt.Errorf(
		"authenticated module %s@%s %s module path %q does not match the declared or effective owner",
		mp.effective.Path, mp.effective.Version, label, parsed.Module.Mod.Path)
}

// operationModuleGoModLanguage derives the canonical language version from an
// authenticated module file. A missing go directive has explicit go1.16
// semantics; it is never an empty or unspecified language.
func operationModuleGoModLanguage(file *modfile.File) (string, error) {
	if file == nil {
		return "", fmt.Errorf("module file is unavailable")
	}
	if file.Go == nil || strings.TrimSpace(file.Go.Version) == "" {
		return OperationModuleDefaultGoLanguage, nil
	}
	language := version.Lang("go" + file.Go.Version)
	if !version.IsValid(language) {
		return "", fmt.Errorf("language directive %q is invalid", file.Go.Version)
	}
	return language, nil
}

// operationModuleGoModH1 derives a version/go.mod checksum exactly as the Go
// command does: a single-file directory hash over the literal name "go.mod".
// Unlike the module archive checksum, the coordinate prefix is not part of
// this hash.
func operationModuleGoModH1(raw []byte) string {
	sum := sha256.Sum256(raw)
	h := sha256.New()
	fmt.Fprintf(h, "%x  %s\n", sum[:], "go.mod")
	return "h1:" + base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// operationModuleVerifyPackage compares one measured package with the
// authenticated directory: exact non-test Go file set, pinned filename
// eligibility, exact package name and exact import set.
func operationModuleVerifyPackage(
	ctx context.Context,
	pp operationModulePackagePlan,
	tree map[string]operationArchiveFile,
	build operationModuleBuild,
) (VerifiedOperationModulePackage, error) {
	if err := ctx.Err(); err != nil {
		return VerifiedOperationModulePackage{}, fmt.Errorf("verify module sources: %w", err)
	}
	var candidates []string
	for rel := range tree {
		if operationModuleFileDir(rel) != pp.directory {
			continue
		}
		ext := strings.ToLower(path.Ext(path.Base(rel)))
		if operationModuleNativeExtension(ext) {
			return VerifiedOperationModulePackage{}, fmt.Errorf(
				"package %q directory holds native or compiled input %q", pp.importPath, rel)
		}
		base := path.Base(rel)
		if !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go") {
			continue
		}
		candidates = append(candidates, rel)
	}
	sort.Strings(candidates)

	expected := make([]string, 0, len(pp.goFiles))
	for _, name := range pp.goFiles {
		expected = append(expected, path.Join(pp.directory, name))
	}
	sort.Strings(expected)
	expectedSet := make(map[string]bool, len(expected))
	for _, rel := range expected {
		expectedSet[rel] = true
	}
	candidateSet := make(map[string]bool, len(candidates))
	for _, rel := range candidates {
		candidateSet[rel] = true
	}
	for _, rel := range expected {
		if !candidateSet[rel] {
			return VerifiedOperationModulePackage{}, fmt.Errorf(
				"package %q selected Go file %q is missing from the authenticated module tree", pp.importPath, rel)
		}
	}
	for _, rel := range candidates {
		if !expectedSet[rel] {
			return VerifiedOperationModulePackage{}, fmt.Errorf(
				"package %q authenticated directory holds eligible Go file %q outside the measured selection", pp.importPath, rel)
		}
	}

	syntheticDir := "/module/" + pp.effective.Path + "@" + pp.effective.Version
	if pp.directory != "" {
		syntheticDir += "/" + pp.directory
	}
	sourceImports := make(map[string]bool)
	for _, rel := range expected {
		if err := ctx.Err(); err != nil {
			return VerifiedOperationModulePackage{}, fmt.Errorf("verify module sources: %w", err)
		}
		file := tree[rel]
		if err := operationModuleCheckSourceDirectives(rel, file.Bytes); err != nil {
			return VerifiedOperationModulePackage{}, err
		}
		base := path.Base(rel)
		target := syntheticDir + "/" + base
		bctx := build.context(func(name string) (io.ReadCloser, error) {
			if name != target {
				return nil, fmt.Errorf("unexpected module file read %q", name)
			}
			return io.NopCloser(bytes.NewReader(file.Bytes)), nil
		})
		match, err := bctx.MatchFile(syntheticDir, base)
		if err != nil {
			return VerifiedOperationModulePackage{}, fmt.Errorf("package %q source %q: %w", pp.importPath, rel, err)
		}
		if !match {
			return VerifiedOperationModulePackage{}, fmt.Errorf(
				"package %q source %q is not selected by the pinned build", pp.importPath, rel)
		}
		imports, err := operationModuleCheckSourceBody(rel, file.Bytes, pp.name)
		if err != nil {
			return VerifiedOperationModulePackage{}, fmt.Errorf("package %q: %w", pp.importPath, err)
		}
		for _, imported := range imports {
			sourceImports[imported] = true
		}
	}
	// Package-wide Imports is the union of the selected files' imports, not
	// an expectation repeated by every file.
	union := make([]string, 0, len(sourceImports))
	for imported := range sourceImports {
		union = append(union, imported)
	}
	sort.Strings(union)
	if !slices.Equal(union, pp.imports) {
		return VerifiedOperationModulePackage{}, fmt.Errorf(
			"package %q source import set disagrees with the admitted inventory", pp.importPath)
	}
	return VerifiedOperationModulePackage{
		ImportPath: pp.importPath,
		Declared:   pp.declared,
		Effective:  pp.effective,
		Directory:  pp.directory,
		Files:      append([]string(nil), expected...),
		Imports:    append([]string(nil), pp.imports...),
	}, nil
}

func (b operationModuleBuild) context(open func(string) (io.ReadCloser, error)) *build.Context {
	return &build.Context{
		GOOS:        b.goos,
		GOARCH:      b.goarch,
		Compiler:    "gc",
		CgoEnabled:  b.cgo,
		BuildTags:   append([]string(nil), b.buildTags...),
		ReleaseTags: append([]string(nil), b.releaseTags...),
		JoinPath:    func(elem ...string) string { return strings.Join(elem, "/") },
		OpenFile:    open,
	}
}

func operationModuleCheckSourceDirectives(rel string, raw []byte) error {
	if bytes.Contains(raw, []byte("//go:")) ||
		bytes.Contains(raw, []byte("//line ")) || bytes.Contains(raw, []byte("/*line ")) {
		return fmt.Errorf("module source %q carries a compiler/build/source-coordinate directive", rel)
	}
	// Go accepts the legacy form with or without a space after "//" and after
	// trimming leading whitespace. Recognize both forms with the same
	// predicate the toolchain uses.
	for _, line := range bytes.Split(raw, []byte("\n")) {
		text := strings.TrimSpace(string(line))
		if constraint.IsGoBuild(text) || constraint.IsPlusBuild(text) {
			return fmt.Errorf("module source %q carries a compiler/build/source-coordinate directive", rel)
		}
	}
	return nil
}

func operationModuleCheckSourceBody(rel string, raw []byte, wantName string) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), rel, raw, 0)
	if err != nil {
		return nil, fmt.Errorf("module source %q: %w", rel, err)
	}
	if file.Name.Name != wantName {
		return nil, fmt.Errorf("module source %q package name %q disagrees with inventory %q", rel, file.Name.Name, wantName)
	}
	var imports []string
	seen := map[string]bool{}
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, fmt.Errorf("module source %q has an invalid import path", rel)
		}
		if imported == "C" {
			return nil, fmt.Errorf("module source %q imports native code", rel)
		}
		if imported == "unsafe" {
			return nil, fmt.Errorf("module source %q imports unsafe", rel)
		}
		if err := module.CheckImportPath(imported); err != nil {
			return nil, fmt.Errorf("module source %q import %q is invalid: %w", rel, imported, err)
		}
		if seen[imported] {
			return nil, fmt.Errorf("module source %q repeats import %q", rel, imported)
		}
		seen[imported] = true
		imports = append(imports, imported)
	}
	sort.Strings(imports)
	return imports, nil
}

func operationModuleFileDir(rel string) string {
	dir := path.Dir(rel)
	if dir == "." {
		return ""
	}
	return dir
}

func operationModuleNativeExtension(ext string) bool {
	switch ext {
	case ".c", ".h", ".hh", ".hpp", ".hxx", ".s", ".sx", ".syso",
		".cc", ".cpp", ".cxx", ".m", ".f", ".for", ".f90",
		".swig", ".swigcxx", ".o", ".a":
		return true
	default:
		return false
	}
}

func operationModulePlanned(modules []operationModulePlan, coord module.Version) bool {
	for _, mp := range modules {
		if mp.effective == coord {
			return true
		}
	}
	return false
}

func appendUniqueString(list []string, values ...string) []string {
	for _, value := range values {
		if value == "" {
			continue
		}
		found := false
		for _, existing := range list {
			if existing == value {
				found = true
				break
			}
		}
		if !found {
			list = append(list, value)
		}
	}
	return list
}
