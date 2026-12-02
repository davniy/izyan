package affected

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/toolaudit"
)

// Module mirrors the `go list -m -json` output subset we rely on.
type Module struct {
	Path     string  `json:"Path"`
	Version  string  `json:"Version"`
	Main     bool    `json:"Main"`
	Indirect bool    `json:"Indirect"`
	Replace  *Module `json:"Replace"`
}

// EffectivePath/EffectiveVersion unwrap replace directives: the version that
// actually lands in the build is what matters for range matching.
func (m Module) EffectivePath() string {
	if m.Replace != nil && m.Replace.Path != "" {
		return m.Replace.Path
	}
	return m.Path
}

func (m Module) EffectiveVersion() string {
	if m.Replace != nil && m.Replace.Version != "" {
		return m.Replace.Version
	}
	return m.Version
}

// Package mirrors `go list -json` subset.
type Package struct {
	ImportPath      string   `json:"ImportPath"`
	Name            string   `json:"Name"`
	Standard        bool     `json:"Standard"`
	DepOnly         bool     `json:"DepOnly"`
	Dir             string   `json:"Dir"`
	GoFiles         []string `json:"GoFiles"`
	CompiledGoFiles []string `json:"CompiledGoFiles"`
	CgoFiles        []string `json:"CgoFiles"`
	SFiles          []string `json:"SFiles"`
	SysoFiles       []string `json:"SysoFiles"`
	// IgnoredGoFiles are source files excluded by the current build
	// constraints — they can import the affected package under another
	// tag set, so package absence is a claim about this configuration only.
	IgnoredGoFiles []string `json:"IgnoredGoFiles"`
	Module         *Module  `json:"Module"`
	Imports        []string `json:"Imports"`
	Deps           []string `json:"Deps"`
	ForTest        string   `json:"ForTest"`
	// Incomplete/Error/DepsErrors mirror `go list` package-error fields. A
	// node carrying them (or one whose deps failed to resolve) is evidence
	// the stream is not a closed graph — never a proof of absence.
	Incomplete bool            `json:"Incomplete"`
	Error      *PackageError   `json:"Error"`
	DepsErrors []*PackageError `json:"DepsErrors"`
}

// PackageError mirrors `go list`'s error object.
type PackageError struct {
	ImportStack []string `json:"ImportStack"`
	Pos         string   `json:"Pos"`
	Err         string   `json:"Err"`
}

// GoTool runs the go toolchain inside the analyzed repository. Implementations
// must return raw stdout; callers persist it as evidence. The string result
// names the actual evidence source (go list output vs vendor/modules.txt).
type GoTool interface {
	ListModules(ctx context.Context, dir string, build domain.ProductSnapshot) (raw []byte, source string, err error)
	// ListPackages is the existing resolver entry point: the merged
	// `go list -deps -test -json ./...` stream. It delegates to
	// ListPackagesScope(..., true).
	ListPackages(ctx context.Context, dir string, build domain.ProductSnapshot) ([]byte, error)
	// ListPackagesScope returns the package stream for one build-closure
	// scope: withTests=false runs `go list -deps -json ./...` (product
	// closure), withTests=true runs `go list -deps -test -json ./...`
	// (merged stream the test closure is derived from).
	ListPackagesScope(ctx context.Context, dir string, build domain.ProductSnapshot, withTests bool) ([]byte, error)
}

// EntrypointGoTool is the optional entrypoint-closure capability. It is a
// separate interface so the existing repository-wide GoTool fakes do not
// grow a method they never implement; a tool without it yields no
// entrypoint measurement (and therefore no absence claim).
type EntrypointGoTool interface {
	ListEntrypointPackages(ctx context.Context, dir string, build domain.ProductSnapshot, entrypoint string) ([]byte, error)
}

// ExecGoTool runs `go` subprocesses. Bin overrides the go binary and Env
// carries toolchain env (PATH/GOTOOLCHAIN) so checks execute under the
// target toolchain, not whatever happens to be in PATH. Version tags
// audit records with the resolved toolchain version.
type ExecGoTool struct {
	Bin     string
	Env     []string
	Version string
}

func (t ExecGoTool) bin() string {
	if t.Bin != "" {
		return t.Bin
	}
	return "go"
}

func (t ExecGoTool) ListModules(ctx context.Context, dir string, build domain.ProductSnapshot) ([]byte, string, error) {
	const goList = "go list -m -json all"
	raw, err := runGo(ctx, t.bin(), t.Version, dir, buildToolEnv(build, t.Env), "list", "-m", "-json", "all")
	if err == nil {
		return raw, goList, nil
	}
	// Vendor mode: `go list -m all` refuses to run. modules.txt is the
	// authoritative record of what is actually vendored.
	mods, vErr := loadVendorModules(dir)
	if vErr != nil {
		return raw, goList, err
	}
	var buf bytes.Buffer
	for _, m := range mods {
		b, mErr := json.Marshal(m)
		if mErr != nil {
			return nil, goList, mErr
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), "vendor/modules.txt", nil
}

func (t ExecGoTool) ListPackages(ctx context.Context, dir string, build domain.ProductSnapshot) ([]byte, error) {
	return t.ListPackagesScope(ctx, dir, build, true)
}

func (t ExecGoTool) ListPackagesScope(ctx context.Context, dir string, build domain.ProductSnapshot, withTests bool) ([]byte, error) {
	args := []string{"list", "-deps"}
	if withTests {
		args = append(args, "-test")
	}
	args = append(args, "-json")
	if len(build.BuildTags) > 0 {
		args = append(args, "-tags", strings.Join(build.BuildTags, ","))
	}
	args = append(args, "./...")
	return runGo(ctx, t.bin(), t.Version, dir, buildToolEnv(build, t.Env), args...)
}

// ListEntrypointPackages runs the one pinned release-closure command over a
// literal package directory. It shares buildToolEnv with ListPackagesScope so
// the toolchain policy, platform, tags, workspace and module selection are
// the same class of input; -mod=readonly is explicit because the release
// recipe selected it. No -test, no ./... and no project hooks, generators or
// binaries participate.
func (t ExecGoTool) ListEntrypointPackages(ctx context.Context, dir string, build domain.ProductSnapshot, entrypoint string) ([]byte, error) {
	args, err := EntrypointListArgs(build, entrypoint)
	if err != nil {
		return nil, err
	}
	env := append(buildToolEnv(build, t.Env), releasePlatformEnv(build)...)
	return runGo(ctx, t.bin(), t.Version, dir, env, args...)
}

// ListEntrypointModules runs the release-recipe selected-module command in
// the same literal module directory and under the same build environment as
// ListEntrypointPackages. The returned bytes are exactly the stdout of the
// recorded argv; the caller archives them with RecordReleaseModuleSelection.
func (t ExecGoTool) ListEntrypointModules(ctx context.Context, dir string, build domain.ProductSnapshot, binding ReleasePackageScopeBinding) ([]byte, error) {
	args := ReleaseModuleSelectionArgs(binding.Build)
	env := append(buildToolEnv(build, t.Env), releasePlatformEnv(build)...)
	return runGo(ctx, t.bin(), t.Version, dir, env, args...)
}

// buildToolEnv orders the subprocess environment: the toolchain policy env
// first, then the snapshot's resolved build selection (GOOS/GOARCH/CGO,
// workspace mode, effective GOFLAGS) so the snapshot is the last word.
func buildToolEnv(build domain.ProductSnapshot, policyEnv []string) []string {
	env := make([]string, 0, len(policyEnv)+5)
	env = append(env, policyEnv...)
	env = append(env, domain.BuildEnv(build)...)
	return env
}

func runGo(ctx context.Context, bin, version, dir string, env []string, args ...string) ([]byte, error) {
	stdout, stderr, err := toolaudit.Run(ctx, "go", version, dir, bin, env, args...)
	if err != nil {
		return stdout, fmt.Errorf("go %v: %w: %s", args, err, stderr)
	}
	return stdout, nil
}

// DecodeModules parses the `go list -m -json` stream into modules.
func DecodeModules(b []byte) ([]Module, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	var out []Module
	for dec.More() {
		var m Module
		if err := dec.Decode(&m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// ModuleSelectionCommand is the only selected-module measurement this
// package admits. The display module graph also accepts vendor/modules.txt and
// go.mod/go.sum declaration projections; those are not selected-list
// measurements and can never establish that an exact module is NOT_SELECTED.
const ModuleSelectionCommand = "go list -m -json all"

// ReleaseModuleSelectionBase is the release-recipe selected-module command
// before build tags are appended. It pins the same module mode and platform
// environment as the entrypoint import-closure command; a generic `go list`
// result is not a release-build measurement.
const ReleaseModuleSelectionBase = "go list -m -json -mod=readonly"

// ReleaseModuleSelectionArgs is the exact argv for a selected-module
// measurement under one effective build. Build tags participate even though
// they do not change `go list -m` output today, so the recorded argv describes
// the precise release recipe rather than a generic local default.
func ReleaseModuleSelectionArgs(build domain.BuildContext) []string {
	args := []string{"list", "-m", "-json", "-mod=readonly"}
	if len(build.BuildTags) > 0 {
		tags := append([]string(nil), build.BuildTags...)
		sort.Strings(tags)
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	return append(args, "all")
}

// ReleaseModuleSelectionCommand renders the exact selected-module command for
// one effective build. The display never substitutes for the stored argv.
func ReleaseModuleSelectionCommand(build domain.BuildContext) string {
	return "go " + strings.Join(ReleaseModuleSelectionArgs(build), " ")
}

// EntrypointModuleTool is the optional release-specific selected-module
// capability. It is separate from GoTool so existing fakes do not grow a
// method, and a tool without it cannot produce a release selection measurement.
type EntrypointModuleTool interface {
	ListEntrypointModules(ctx context.Context, dir string, build domain.ProductSnapshot, binding ReleasePackageScopeBinding) ([]byte, error)
}

// ModuleSelectionMeasurement archives one full selected-module stream for a
// pinned module directory and build. Unlike the display ModuleGraph projection,
// the raw bytes, their digest, the producing command and the directory are
// retained so selection can be replayed offline.
type ModuleSelectionMeasurement struct {
	RawStream string              `json:"raw_stream"`
	RawSHA256 string              `json:"raw_sha256"`
	RawSize   int                 `json:"raw_size"`
	Command   string              `json:"command"`
	Source    string              `json:"source"`
	ModuleDir string              `json:"module_dir"`
	Completed bool                `json:"completed"`
	Error     string              `json:"error,omitempty"`
	Build     domain.BuildContext `json:"build"`
	// Release-only execution pins. They are omitted from generic display
	// measurements, whose admission path does not claim a release build.
	Argv             []string `json:"argv,omitempty"`
	ModuleMode       string   `json:"module_mode,omitempty"`
	PlatformFeatures string   `json:"platform_features,omitempty"`
}

// RecordModuleSelection binds captured module-list stdout to the actual
// command outcome, source, module directory and effective build. Admission,
// not this constructor, decides whether the record is a replayable
// selected-list measurement.
func RecordModuleSelection(raw []byte, source string, runErr error, moduleDir string, build domain.ProductSnapshot) ModuleSelectionMeasurement {
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	m := ModuleSelectionMeasurement{
		RawStream: string(raw), RawSHA256: digest, RawSize: len(raw),
		Command: ModuleSelectionCommand, Source: source, ModuleDir: moduleDir,
		Completed: runErr == nil,
		Build:     domain.EffectiveBuildContext(build),
	}
	if runErr != nil {
		m.Error = runErr.Error()
	}
	return m
}

// RecordReleaseModuleSelection binds stdout from the release-specific
// selected-module command, preserving the exact argv, module mode and
// platform-feature pins that admission requires.
func RecordReleaseModuleSelection(raw []byte, runErr error, moduleDir string, build domain.ProductSnapshot, binding ReleasePackageScopeBinding) ModuleSelectionMeasurement {
	m := RecordModuleSelection(raw, ReleaseModuleSelectionCommand(binding.Build), runErr, moduleDir, build)
	m.Command = ReleaseModuleSelectionCommand(binding.Build)
	m.Argv = ReleaseModuleSelectionArgs(binding.Build)
	m.ModuleMode = binding.ModuleMode
	m.PlatformFeatures = binding.PlatformFeatures
	return m
}

// Admit replays one archived selected-module stream against an independently
// pinned release scope binding. Only the exact go-list command, run to
// completion in the binding's module directory under the matching build, is a
// selection measurement. A digest mismatch, vendor/go.mod/go.sum fallback,
// failed or truncated command and a foreign directory all refuse admission;
// selection remains UNKNOWN rather than being inferred from the display graph.
func (m ModuleSelectionMeasurement) Admit(binding ReleasePackageScopeBinding) ([]Module, error) {
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	if m.Command != ModuleSelectionCommand {
		return nil, fmt.Errorf("selected-module measurement command %q != %q", m.Command, ModuleSelectionCommand)
	}
	if m.Source != ModuleSelectionCommand {
		return nil, fmt.Errorf("selected-module measurement source %q is not %q; vendor and manifest projections are not selected-module measurements", m.Source, ModuleSelectionCommand)
	}
	return m.admitStream(binding)
}

// AdmitRelease replays a selected-module stream that claims the release
// recipe build. It requires the exact release argv, module mode and platform
// features in addition to the common stream/build/directory checks; a generic
// `go list -m` result is never promoted to release selection.
func (m ModuleSelectionMeasurement) AdmitRelease(binding ReleasePackageScopeBinding) ([]Module, error) {
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	wantCommand := ReleaseModuleSelectionCommand(binding.Build)
	if m.Command != wantCommand {
		return nil, fmt.Errorf("release selected-module command %q != %q", m.Command, wantCommand)
	}
	if m.Source != wantCommand {
		return nil, fmt.Errorf("release selected-module source %q is not %q; a generic module list is not a release measurement", m.Source, wantCommand)
	}
	if !sameArgv(m.Argv, ReleaseModuleSelectionArgs(binding.Build)) {
		return nil, fmt.Errorf("release selected-module argv %v does not match the pinned recipe %v", m.Argv, ReleaseModuleSelectionArgs(binding.Build))
	}
	if m.ModuleMode != binding.ModuleMode || m.PlatformFeatures != binding.PlatformFeatures {
		return nil, fmt.Errorf("release selected-module pins module=%q features=%q do not match binding module=%q features=%q",
			m.ModuleMode, m.PlatformFeatures, binding.ModuleMode, binding.PlatformFeatures)
	}
	return m.admitStream(binding)
}

func (m ModuleSelectionMeasurement) admitStream(binding ReleasePackageScopeBinding) ([]Module, error) {
	sum := sha256.Sum256([]byte(m.RawStream))
	if m.RawSize != len(m.RawStream) || m.RawSHA256 != hex.EncodeToString(sum[:]) {
		return nil, fmt.Errorf("selected-module raw stream binding mismatch")
	}
	if !m.Completed || m.Error != "" {
		return nil, fmt.Errorf("selected-module command did not complete: %s", strings.TrimSpace(m.Error))
	}
	if err := m.Build.Matches(binding.Build); err != nil {
		return nil, err
	}
	if !selectionModuleDirMatches(m.ModuleDir, binding) {
		return nil, fmt.Errorf("selected-module measurement directory %q does not match the release module root %q", m.ModuleDir, binding.Scope.ModuleRoot)
	}
	modules, err := decodeModuleSelection(m.RawStream)
	if err != nil {
		return nil, err
	}
	mainCount := 0
	for _, mod := range modules {
		if !mod.Main {
			continue
		}
		mainCount++
		if mod.Path != binding.ModulePath {
			return nil, fmt.Errorf("selected-module main %q does not match release module %q", mod.Path, binding.ModulePath)
		}
	}
	if mainCount != 1 {
		return nil, fmt.Errorf("selected-module stream has %d main modules; exactly one expected", mainCount)
	}
	return modules, nil
}

// decodeModuleSelection is the strict stream decoder for an archived selected-
// module measurement. Empty output, the array form, a null/empty module path,
// a truncated value or trailing junk is not a completed `go list -m -json`
// stream.
func decodeModuleSelection(raw string) ([]Module, error) {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("selected-module stream is empty")
	}
	if trimmed[0] == '[' {
		return nil, fmt.Errorf("selected-module stream is a JSON array, not `go list -m -json` output")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var out []Module
	for {
		var m Module
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decode selected-module stream: %w", err)
		}
		if strings.TrimSpace(m.Path) == "" {
			return nil, fmt.Errorf("selected-module stream has an entry with empty Path")
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("selected-module stream decoded zero modules")
	}
	return out, nil
}

// selectionModuleDirMatches accepts a snapshot-relative canonical module
// directory (`ModuleRoot`) or the absolute directory the archive actually ran
// in. Both must name the binding's one module root; a repository-root list for
// a submodule release is a different measurement.
func selectionModuleDirMatches(recorded string, binding ReleasePackageScopeBinding) bool {
	recorded = strings.TrimSpace(recorded)
	if recorded == "" {
		return false
	}
	want := path.Clean(strings.ReplaceAll(binding.Scope.ModuleRoot, `\`, "/"))
	got := path.Clean(strings.ReplaceAll(recorded, `\`, "/"))
	if !filepath.IsAbs(recorded) && filepath.VolumeName(recorded) == "" && !strings.HasPrefix(recorded, "/") {
		return got == want
	}
	if binding.Build.Repository == "" {
		return false
	}
	recordedAbs, err := filepath.Abs(recorded)
	if err != nil {
		return false
	}
	wantAbs, err := filepath.Abs(filepath.Join(binding.Build.Repository, filepath.FromSlash(want)))
	if err != nil {
		return false
	}
	return recordedAbs == wantAbs
}

// decodePackages parses one `go list -json` stream (or the legacy array
// form) and consumes the input through EOF: a valid prefix followed by a
// truncated value, a stray token or trailing junk is a decode error, never
// a complete stream. On error the successfully decoded prefix is returned
// for positive-only observations — callers must not read it as a closed
// inventory.
func decodePackages(b []byte) ([]Package, error) {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		// The array form is a single JSON value; Unmarshal already rejects
		// trailing content. It is all-or-nothing, so no prefix survives.
		var out []Package
		if err := json.Unmarshal(trimmed, &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var out []Package
	for {
		var p Package
		if err := dec.Decode(&p); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
		out = append(out, p)
	}
}

// PackageInventory is one decoded `go list -deps [-test] -json` inventory.
// Packages and Paths are populated even when the completeness check fails
// so callers can preserve a witnessed positive observation; an errored
// inventory MUST NOT ground an absence conclusion.
type PackageInventory struct {
	Packages []Package
	Paths    map[string]bool
}

// CompletePackageInventory decodes a package stream and admits it only when
// buildPackageGraph accepts it as a complete, edge-closed inventory. It
// reuses that validator instead of restating its completeness rules: decode
// failures, package-error nodes, duplicate nodes, dangling edges,
// inconsistent dependency inventories and orphan nodes all return an error.
func CompletePackageInventory(raw []byte, command string) (PackageInventory, error) {
	if command == "" {
		command = "go list -deps -json"
	}
	pkgs, err := decodePackages(raw)
	if err != nil {
		inv := packageInventoryOf(pkgs)
		return inv, fmt.Errorf("%s: decode package stream: %w", command, err)
	}
	inv := packageInventoryOf(pkgs)
	if _, err := buildPackageGraphPackages(pkgs, command); err != nil {
		return inv, err
	}
	return inv, nil
}

// PackageInventoryMeasurement preserves the full Go stdout, not a display
// prefix. Run.Complete covers only the declared build package graph; it says
// nothing about source/load coverage, module graphs or upstream source trees.
type PackageInventoryMeasurement struct {
	RawStream    string                `json:"raw_stream"`
	RawSHA256    string                `json:"raw_sha256"`
	RawReference string                `json:"raw_reference"`
	RawSize      int                   `json:"raw_size"`
	Run          domain.PackageListRun `json:"run"`
	Packages     []Package             `json:"packages"`
	Build        domain.BuildContext   `json:"build"`
	Scope        string                `json:"scope"`
	// Entrypoint-scoped measurements additionally pin the literal package
	// directory, its expected root import path, the admitted scope hash and
	// the exact argv. Empty fields mark a repository-wide ./... inventory.
	Entrypoint       string   `json:"entrypoint,omitempty"`
	ModuleRoot       string   `json:"module_root,omitempty"`
	RootImportPath   string   `json:"root_import_path,omitempty"`
	ReleaseScopeHash string   `json:"release_scope_hash,omitempty"`
	Argv             []string `json:"argv,omitempty"`
}

// MeasurePackageInventory is the shared command-success and strict decoding
// decision. Even failed commands retain witnessed nodes, never a closed empty
// universe. A vendor module derivation cannot enter this package-stream path.
func MeasurePackageInventory(ctx context.Context, tool GoTool, dir string, build domain.ProductSnapshot, withTests bool) PackageInventoryMeasurement {
	raw, runErr := tool.ListPackagesScope(ctx, dir, build, withTests)
	return RecordPackageInventory(raw, runErr, build, withTests)
}

// RecordPackageInventory binds already captured stdout to its actual command
// outcome and effective build, using the same admission decision as live calls.
func RecordPackageInventory(raw []byte, runErr error, build domain.ProductSnapshot, withTests bool) PackageInventoryMeasurement {
	inv, decodeErr := CompletePackageInventory(raw, "go list -deps [-test] -json ./...")
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	run := domain.PackageListRun{Completed: runErr == nil, Complete: runErr == nil && decodeErr == nil, WithTests: withTests, Pattern: "./...", RawSHA256: digest}
	if runErr != nil {
		run.Error = runErr.Error()
	}
	if decodeErr != nil {
		if run.Error != "" {
			run.Error += "; "
		}
		run.Error += decodeErr.Error()
	}
	return PackageInventoryMeasurement{
		RawStream: string(raw), RawSHA256: digest, RawReference: "sha256:" + digest,
		RawSize: len(raw), Run: run, Packages: inv.Packages,
		Build: domain.EffectiveBuildContext(build),
		Scope: "./... plus transitive dependencies; one effective build; tests selected explicitly",
	}
}

// Admit replays the exact stream and effective build. Neither serialized
// completeness nor a caller-supplied decoded package list grants admission.
func (d PackageInventoryMeasurement) Admit(product domain.ProductSnapshot) (PackageInventory, error) {
	return d.AdmitBuild(domain.EffectiveBuildContext(product))
}

// AdmitBuild checks persisted inventory against an independently recorded build.
func (d PackageInventoryMeasurement) AdmitBuild(build domain.BuildContext) (PackageInventory, error) {
	sum := sha256.Sum256([]byte(d.RawStream))
	if d.RawSize != len(d.RawStream) || d.RawSHA256 != hex.EncodeToString(sum[:]) || d.RawReference != "sha256:"+d.RawSHA256 || d.Run.RawSHA256 != d.RawSHA256 {
		return PackageInventory{}, fmt.Errorf("inventory raw stream binding mismatch")
	}
	if err := d.Build.Matches(build); err != nil {
		return PackageInventory{}, err
	}
	if !d.Run.Completed || !d.Run.Complete || d.Run.Pattern != "./..." || d.Run.Error != "" {
		return PackageInventory{}, fmt.Errorf("inventory did not complete the declared build scope")
	}
	return CompletePackageInventory([]byte(d.RawStream), "go list -deps [-test] -json ./...")
}

// MeasureEntrypointPackageInventory runs the one pinned entrypoint closure
// against an already admitted release scope binding. The root argument is
// the snapshot root; the command runs in the binding's module directory.
func MeasureEntrypointPackageInventory(
	ctx context.Context,
	tool GoTool,
	root string,
	build domain.ProductSnapshot,
	binding ReleasePackageScopeBinding,
) PackageInventoryMeasurement {
	if err := binding.Validate(); err != nil {
		return RecordEntrypointPackageInventory(nil, err, build, binding)
	}
	argv, err := EntrypointListArgs(build, binding.Scope.Entrypoint)
	if err != nil {
		return RecordEntrypointPackageInventory(nil, err, build, binding)
	}
	if !sameArgv(argv, binding.Argv) {
		return RecordEntrypointPackageInventory(nil, fmt.Errorf("entrypoint argv %v does not match the admitted scope %v", argv, binding.Argv), build, binding)
	}
	et, ok := tool.(EntrypointGoTool)
	if !ok {
		return RecordEntrypointPackageInventory(nil, fmt.Errorf("go tool does not support literal entrypoint listings"), build, binding)
	}
	moduleDir := filepath.Join(root, filepath.FromSlash(binding.Scope.ModuleRoot))
	raw, runErr := et.ListEntrypointPackages(ctx, moduleDir, build, binding.Scope.Entrypoint)
	return RecordEntrypointPackageInventory(raw, runErr, build, binding)
}

// RecordEntrypointPackageInventory binds captured stdout to the actual
// command outcome, its admitted scope binding and the effective build. Even a
// failed command keeps the raw prefix for positive witnesses; admission still
// refuses it as a closed negative.
func RecordEntrypointPackageInventory(raw []byte, runErr error, build domain.ProductSnapshot, binding ReleasePackageScopeBinding) PackageInventoryMeasurement {
	command := "go list -deps -json " + binding.Scope.Entrypoint
	inv, decodeErr := CompletePackageInventory(raw, command)
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	run := domain.PackageListRun{
		Completed: runErr == nil,
		Complete:  runErr == nil && decodeErr == nil,
		WithTests: false,
		Pattern:   binding.Scope.Entrypoint,
		RawSHA256: digest,
	}
	if runErr != nil {
		run.Error = runErr.Error()
	}
	if decodeErr != nil {
		if run.Error != "" {
			run.Error += "; "
		}
		run.Error += decodeErr.Error()
	}
	scope := "release entrypoint " + binding.Scope.Entrypoint + " plus its transitive dependencies; one effective build; no tests"
	if binding.Scope.IsLibraryRoot() {
		scope = "library root " + binding.Scope.Entrypoint + " plus its transitive dependencies; one effective build; no tests"
	}
	return PackageInventoryMeasurement{
		RawStream: string(raw), RawSHA256: digest, RawReference: "sha256:" + digest,
		RawSize: len(raw), Run: run, Packages: inv.Packages,
		Build:            domain.EffectiveBuildContext(build),
		Scope:            scope,
		Entrypoint:       binding.Scope.Entrypoint,
		ModuleRoot:       binding.Scope.ModuleRoot,
		RootImportPath:   binding.RootImportPath,
		ReleaseScopeHash: binding.ScopeHash,
		Argv:             append([]string(nil), binding.Argv...),
	}
}

// AdmitEntrypointWitness replays only the positive-observation binding: the
// raw stream digest, effective build, literal entrypoint, argv and scope hash
// must match, and the decoded prefix preserves every witnessed package node.
// It deliberately does not require a completed command or a closed graph, so
// a failed listing can still refute package absence. The boolean result of
// AdmitEntrypoint — not this method — is what may ground absence.
func (d PackageInventoryMeasurement) AdmitEntrypointWitness(binding ReleasePackageScopeBinding) (PackageInventory, error) {
	if err := binding.Validate(); err != nil {
		return PackageInventory{}, err
	}
	sum := sha256.Sum256([]byte(d.RawStream))
	if d.RawSize != len(d.RawStream) || d.RawSHA256 != hex.EncodeToString(sum[:]) || d.RawReference != "sha256:"+d.RawSHA256 || d.Run.RawSHA256 != d.RawSHA256 {
		return PackageInventory{}, fmt.Errorf("inventory raw stream binding mismatch")
	}
	if err := d.Build.Matches(binding.Build); err != nil {
		return PackageInventory{}, err
	}
	if d.Entrypoint != binding.Scope.Entrypoint || d.ModuleRoot != binding.Scope.ModuleRoot ||
		d.RootImportPath != binding.RootImportPath || d.ReleaseScopeHash != binding.ScopeHash {
		return PackageInventory{}, fmt.Errorf("inventory does not describe the admitted release scope")
	}
	if !sameArgv(d.Argv, binding.Argv) {
		return PackageInventory{}, fmt.Errorf("inventory argv %v does not match the admitted scope %v", d.Argv, binding.Argv)
	}
	pkgs, decodeErr := decodePackages([]byte(d.RawStream))
	inv := packageInventoryOf(pkgs)
	if decodeErr != nil {
		return inv, fmt.Errorf("inventory stream has no strict decode: %w", decodeErr)
	}
	return inv, nil
}

// AdmitEntrypoint replays one persisted entrypoint measurement against an
// independently rebuilt release scope binding. It is not a relaxation of
// AdmitBuild: the pattern, root identity, argv and scope hash must all match
// exactly, the stream must close with one expected main root, and every edge
// must resolve. A failed command can preserve a witnessed import but can
// never establish absence.
func (d PackageInventoryMeasurement) AdmitEntrypoint(binding ReleasePackageScopeBinding) (PackageInventory, error) {
	if binding.Scope.Kind != ReleaseScopeKindReleasePackage {
		return PackageInventory{}, fmt.Errorf("release entrypoint admission requires the release scope kind, got %q", binding.Scope.Kind)
	}
	inv, err := d.AdmitEntrypointWitness(binding)
	if err != nil {
		return PackageInventory{}, err
	}
	if !d.Run.Completed || !d.Run.Complete || d.Run.WithTests || d.Run.Pattern != binding.Scope.Entrypoint || d.Run.Error != "" {
		return PackageInventory{}, fmt.Errorf("inventory did not complete the declared release entrypoint closure")
	}
	inv, err = CompletePackageInventory([]byte(d.RawStream), "go list -deps -json "+binding.Scope.Entrypoint)
	if err != nil {
		return PackageInventory{}, err
	}
	var roots []Package
	for _, p := range inv.Packages {
		if p.ForTest != "" || isTestDriverPath(&p) {
			return PackageInventory{}, fmt.Errorf("entrypoint inventory contains test variant %q", p.ImportPath)
		}
		if isProductRoot(&p) {
			roots = append(roots, p)
		}
	}
	if len(roots) != 1 {
		return PackageInventory{}, fmt.Errorf("entrypoint inventory has %d product roots; exactly one expected", len(roots))
	}
	root := roots[0]
	if root.Name != "main" {
		return PackageInventory{}, fmt.Errorf("entrypoint root %q is not a main package", root.ImportPath)
	}
	if root.ImportPath != binding.RootImportPath {
		return PackageInventory{}, fmt.Errorf("entrypoint root %q != pinned %q", root.ImportPath, binding.RootImportPath)
	}
	return inv, nil
}

// AdmitLibraryRoot replays one persisted library/API-root measurement against
// an independently rebuilt library-root binding. It applies the same raw
// stream, scope identity, argv and closure-completeness replay as
// AdmitEntrypoint, but the admitted root is exactly one non-test package with
// the pinned import path and carries no main-package requirement. A
// release-kind binding is refused, so the library kind never relaxes release
// admission.
func (d PackageInventoryMeasurement) AdmitLibraryRoot(binding ReleasePackageScopeBinding) (PackageInventory, error) {
	if binding.Scope.Kind != ReleaseScopeKindLibraryRoot {
		return PackageInventory{}, fmt.Errorf("library-root admission requires the %q scope kind, got %q", ReleaseScopeKindLibraryRoot, binding.Scope.Kind)
	}
	inv, err := d.AdmitEntrypointWitness(binding)
	if err != nil {
		return PackageInventory{}, err
	}
	if !d.Run.Completed || !d.Run.Complete || d.Run.WithTests || d.Run.Pattern != binding.Scope.Entrypoint || d.Run.Error != "" {
		return PackageInventory{}, fmt.Errorf("inventory did not complete the declared library root closure")
	}
	inv, err = CompletePackageInventory([]byte(d.RawStream), "go list -deps -json "+binding.Scope.Entrypoint)
	if err != nil {
		return PackageInventory{}, err
	}
	var roots []Package
	for _, p := range inv.Packages {
		if p.ForTest != "" || isTestDriverPath(&p) {
			return PackageInventory{}, fmt.Errorf("library root inventory contains test variant %q", p.ImportPath)
		}
		if isProductRoot(&p) {
			roots = append(roots, p)
		}
	}
	if len(roots) != 1 {
		return PackageInventory{}, fmt.Errorf("library root inventory has %d product roots; exactly one expected", len(roots))
	}
	root := roots[0]
	if root.ImportPath != binding.RootImportPath {
		return PackageInventory{}, fmt.Errorf("library root %q != pinned %q", root.ImportPath, binding.RootImportPath)
	}
	return inv, nil
}

// AdmitScope dispatches the one inventory admission selected by the exact
// scope kind. A release binding keeps the pinned main-root gate; a library
// binding uses the API-root gate. No other kind is admitted.
func (d PackageInventoryMeasurement) AdmitScope(binding ReleasePackageScopeBinding) (PackageInventory, error) {
	switch binding.Scope.Kind {
	case ReleaseScopeKindReleasePackage:
		return d.AdmitEntrypoint(binding)
	case ReleaseScopeKindLibraryRoot:
		return d.AdmitLibraryRoot(binding)
	default:
		return PackageInventory{}, fmt.Errorf("inventory scope kind %q is not admissible", binding.Scope.Kind)
	}
}

// ModuleSelectionStatus is the admitted selected-list fact for one exact
// module path. It stays separate from linkage: a selected module need not own
// a linked package, and a module missing from the selected list is not thereby
// absent.
type ModuleSelectionStatus string

const (
	ModuleSelected         ModuleSelectionStatus = "SELECTED"
	ModuleNotSelected      ModuleSelectionStatus = "NOT_SELECTED"
	ModuleSelectionUnknown ModuleSelectionStatus = "UNKNOWN"
)

// ModuleLinkageStatus is the admitted rooted-closure fact for one exact
// module path. NOT_LINKED requires a complete, edge-closed closure whose
// ownership is unambiguous; an incomplete stream or an unresolved owner is
// UNKNOWN, never a closed negative.
type ModuleLinkageStatus string

const (
	ModuleLinked         ModuleLinkageStatus = "LINKED"
	ModuleNotLinked      ModuleLinkageStatus = "NOT_LINKED"
	ModuleLinkageUnknown ModuleLinkageStatus = "UNKNOWN"
)

// RootedModuleCoordinate is one exact declared/effective module identity. A
// remote replacement keeps both coordinates; a local replacement has no
// effective version (the declared version is never substituted) and is marked
// unverified.
type RootedModuleCoordinate struct {
	DeclaredPath     string `json:"declared_path"`
	DeclaredVersion  string `json:"declared_version,omitempty"`
	EffectivePath    string `json:"effective_path"`
	EffectiveVersion string `json:"effective_version,omitempty"`
	LocalReplacement bool   `json:"local_replacement,omitempty"`
}

// RootedModuleOwner is one linked package and the exact module record that
// owns it. The package's import path is never used to infer ownership.
type RootedModuleOwner struct {
	ImportPath string                 `json:"import_path"`
	Module     RootedModuleCoordinate `json:"module"`
}

// RootedModuleMembership separates the two facts an exclusion needs: whether
// the exact module coordinate is selected, and whether any package the
// closure attributes to that coordinate is linked. Both are replay-derived
// from archived bytes; Unknowns names every missing proof.
type RootedModuleMembership struct {
	ModulePath string                   `json:"module_path"`
	Selection  ModuleSelectionStatus    `json:"selection"`
	Linkage    ModuleLinkageStatus      `json:"linkage"`
	Selected   []RootedModuleCoordinate `json:"selected,omitempty"`
	Owners     []RootedModuleOwner      `json:"owners,omitempty"`
	Unknowns   []string                 `json:"unknowns,omitempty"`
}

// QualifiedExclusion reports whether this membership admits excluding the
// exact module entry from the release product. It is true only when an
// admitted selected-module measurement and an admitted rooted closure agree,
// the exact coordinate is not linked, and no ownership ambiguity remains.
func (m RootedModuleMembership) QualifiedExclusion() (bool, []string) {
	reasons := append([]string(nil), m.Unknowns...)
	switch m.Selection {
	case ModuleSelected, ModuleNotSelected:
	case ModuleSelectionUnknown:
		reasons = append(reasons, "selection is UNKNOWN: no admitted selected-module measurement")
	default:
		reasons = append(reasons, "selection status "+string(m.Selection)+" is not admissible")
	}
	switch m.Linkage {
	case ModuleLinked:
		reasons = append(reasons, "module is LINKED in the rooted release closure")
	case ModuleNotLinked:
	case ModuleLinkageUnknown:
		if len(m.Unknowns) == 0 {
			reasons = append(reasons, "rooted linkage is UNKNOWN")
		}
	default:
		reasons = append(reasons, "linkage status "+string(m.Linkage)+" is not admissible")
	}
	if len(reasons) > 0 {
		return false, mergeReasons(reasons)
	}
	return true, nil
}

// ProjectRootedModuleMembership replays one archived entrypoint inventory and
// projects selection and linkage for one exact module path. The measurement's
// cached Packages field is never consulted: only RawStream is re-decoded after
// admission against the independently bound release scope.
func (d PackageInventoryMeasurement) ProjectRootedModuleMembership(
	binding ReleasePackageScopeBinding,
	selection *ModuleSelectionMeasurement,
	modulePath string,
) RootedModuleMembership {
	out := d.ProjectRootedModuleMemberships(binding, selection, []string{modulePath})
	return out[0]
}

// ProjectRootedModuleMemberships replays the archived inventory once and
// projects every exact module path, so a multi-entry evaluation does not
// decode or admit the same closure per entry.
func (d PackageInventoryMeasurement) ProjectRootedModuleMemberships(
	binding ReleasePackageScopeBinding,
	selection *ModuleSelectionMeasurement,
	modulePaths []string,
) []RootedModuleMembership {
	inventory := analyzeRootedInventory(d, binding)
	selected := analyzeModuleSelection(binding, selection)
	out := make([]RootedModuleMembership, 0, len(modulePaths))
	for _, modulePath := range modulePaths {
		out = append(out, projectRootedModuleMembership(inventory, selected, modulePath))
	}
	return out
}

// ProjectRootedReleaseModuleMembership replays a release-recipe entrypoint
// inventory and the release-specific selected-module stream. Unlike the
// generic projection, selection admission requires the exact release argv,
// module mode and platform features; a generic `go list -m` stream stays
// UNKNOWN here.
func (d PackageInventoryMeasurement) ProjectRootedReleaseModuleMembership(
	binding ReleasePackageScopeBinding,
	selection *ModuleSelectionMeasurement,
	modulePath string,
) RootedModuleMembership {
	out := d.ProjectRootedReleaseModuleMemberships(binding, selection, []string{modulePath})
	return out[0]
}

// ProjectRootedReleaseModuleMemberships projects every exact module path from
// one admitted release closure and one release-specific selection stream.
func (d PackageInventoryMeasurement) ProjectRootedReleaseModuleMemberships(
	binding ReleasePackageScopeBinding,
	selection *ModuleSelectionMeasurement,
	modulePaths []string,
) []RootedModuleMembership {
	inventory := analyzeRootedInventory(d, binding)
	selected := analyzeReleaseModuleSelection(binding, selection)
	out := make([]RootedModuleMembership, 0, len(modulePaths))
	for _, modulePath := range modulePaths {
		out = append(out, projectRootedModuleMembership(inventory, selected, modulePath))
	}
	return out
}

type rootedOwnerRecord struct {
	packagePath string
	coordinate  RootedModuleCoordinate
}

type rootedInventoryAnalysis struct {
	admitted    bool
	complete    bool
	admitErr    string
	completeErr string
	owners      []rootedOwnerRecord
	unresolved  []string
}

type rootedSelectionAnalysis struct {
	admitted bool
	mods     []Module
	reason   string
}

func analyzeRootedInventory(d PackageInventoryMeasurement, binding ReleasePackageScopeBinding) rootedInventoryAnalysis {
	var a rootedInventoryAnalysis
	full, err := d.AdmitScope(binding)
	if err == nil {
		a.admitted, a.complete = true, true
		a.addPackages(full.Packages)
		return a
	}
	a.completeErr = err.Error()
	witness, witnessErr := d.AdmitEntrypointWitness(binding)
	if witnessErr != nil {
		a.admitErr = witnessErr.Error()
		return a
	}
	a.admitted = true
	a.addPackages(witness.Packages)
	return a
}

func analyzeModuleSelection(binding ReleasePackageScopeBinding, selection *ModuleSelectionMeasurement) rootedSelectionAnalysis {
	if selection == nil {
		return rootedSelectionAnalysis{reason: "no archived selected-module stream; selection is UNKNOWN (a go.mod, go.sum or vendor/modules.txt projection is not a selected-module measurement)"}
	}
	mods, err := selection.Admit(binding)
	if err != nil {
		return rootedSelectionAnalysis{reason: "selected-module stream not admitted: " + err.Error()}
	}
	return rootedSelectionAnalysis{admitted: true, mods: mods}
}

func analyzeReleaseModuleSelection(binding ReleasePackageScopeBinding, selection *ModuleSelectionMeasurement) rootedSelectionAnalysis {
	if selection == nil {
		return rootedSelectionAnalysis{reason: "no archived release selected-module stream; selection is UNKNOWN"}
	}
	mods, err := selection.AdmitRelease(binding)
	if err != nil {
		return rootedSelectionAnalysis{reason: "release selected-module stream not admitted: " + err.Error()}
	}
	return rootedSelectionAnalysis{admitted: true, mods: mods}
}

func (a *rootedInventoryAnalysis) addPackages(pkgs []Package) {
	for i := range pkgs {
		p := &pkgs[i]
		if p.ImportPath == "" || p.ForTest != "" || isTestDriverPath(p) {
			continue
		}
		if p.Standard {
			continue
		}
		if p.Module == nil || strings.TrimSpace(p.Module.Path) == "" {
			a.unresolved = append(a.unresolved, p.ImportPath)
			continue
		}
		a.owners = append(a.owners, rootedOwnerRecord{
			packagePath: p.ImportPath,
			coordinate:  rootedModuleCoordinate(*p.Module),
		})
	}
	sort.Slice(a.owners, func(i, j int) bool { return a.owners[i].packagePath < a.owners[j].packagePath })
	sort.Strings(a.unresolved)
}

func projectRootedModuleMembership(inventory rootedInventoryAnalysis, selection rootedSelectionAnalysis, modulePath string) RootedModuleMembership {
	m := RootedModuleMembership{ModulePath: modulePath}
	if strings.TrimSpace(modulePath) == "" {
		m.Selection, m.Linkage = ModuleSelectionUnknown, ModuleLinkageUnknown
		m.Unknowns = []string{"module path is empty; no exact coordinate can be projected"}
		return m
	}
	m.Selection, m.Selected, m.Unknowns = projectModuleSelection(selection, modulePath)
	linkage, owners, linkUnknowns := projectModuleLinkage(inventory, modulePath, m.Selection, m.Selected)
	m.Linkage, m.Owners = linkage, owners
	m.Unknowns = mergeReasons(m.Unknowns, linkUnknowns)
	return m
}

func projectModuleSelection(selection rootedSelectionAnalysis, modulePath string) (ModuleSelectionStatus, []RootedModuleCoordinate, []string) {
	if !selection.admitted {
		return ModuleSelectionUnknown, nil, []string{selection.reason}
	}
	var matches []RootedModuleCoordinate
	for _, mod := range selection.mods {
		c := rootedModuleCoordinate(mod)
		if c.matches(modulePath) {
			matches = append(matches, c)
		}
	}
	distinct := distinctCoordinates(matches)
	switch len(distinct) {
	case 0:
		return ModuleNotSelected, nil, nil
	case 1:
	default:
		return ModuleSelectionUnknown, distinct, []string{
			"conflicting selected-module records match " + modulePath + ": " + formatCoordinateList(distinct),
		}
	}
	unknowns := []string(nil)
	if distinct[0].LocalReplacement {
		unknowns = append(unknowns, "selected module "+formatCoordinate(distinct[0])+" has an unverified local replacement")
	}
	return ModuleSelected, distinct, unknowns
}

func projectModuleLinkage(a rootedInventoryAnalysis, modulePath string, selection ModuleSelectionStatus, selected []RootedModuleCoordinate) (ModuleLinkageStatus, []RootedModuleOwner, []string) {
	var matched []rootedOwnerRecord
	for _, owner := range a.owners {
		if owner.coordinate.matches(modulePath) {
			matched = append(matched, owner)
		}
	}
	owners := make([]RootedModuleOwner, 0, len(matched))
	for _, owner := range matched {
		owners = append(owners, RootedModuleOwner{ImportPath: owner.packagePath, Module: owner.coordinate})
	}

	var unknowns []string
	switch selection {
	case ModuleSelected:
		matchedCoordinates := make([]RootedModuleCoordinate, 0, len(matched))
		for _, owner := range matched {
			matchedCoordinates = append(matchedCoordinates, owner.coordinate)
		}
		if distinct := distinctCoordinates(matchedCoordinates); len(distinct) > 1 {
			unknowns = append(unknowns, "conflicting package ownership for "+modulePath+": "+formatCoordinateList(distinct))
		}
		for _, owner := range matched {
			if !coordinateIn(selected, owner.coordinate) {
				unknowns = append(unknowns, "package "+owner.packagePath+" is owned by "+formatCoordinate(owner.coordinate)+
					" but the selected-module record is "+formatCoordinateList(selected))
			}
		}
		// A selected replacement record must own the same closure coordinate.
		// In particular, a package owned by the declared path without the
		// recorded Replace metadata cannot verify the effective coordinate.
		for _, sel := range selected {
			for _, owner := range a.owners {
				if owner.coordinate == sel {
					continue
				}
				switch {
				case owner.coordinate.DeclaredPath == sel.DeclaredPath:
					unknowns = append(unknowns, "package "+owner.packagePath+" module record "+formatCoordinate(owner.coordinate)+
						" conflicts with selected "+formatCoordinate(sel))
				case sel.replacement() && owner.coordinate.DeclaredPath == sel.EffectivePath && !owner.coordinate.replacement():
					// A closure that names only the effective coordinate without
					// the replacement record leaves the two identities
					// indistinguishable; neither may be excluded.
					unknowns = append(unknowns, "package "+owner.packagePath+" is owned by "+formatCoordinate(owner.coordinate)+
						" but the selected record attributes that effective path to "+formatCoordinate(sel))
				}
			}
		}
	case ModuleNotSelected:
		for _, owner := range matched {
			unknowns = append(unknowns, "package "+owner.packagePath+" is owned by "+formatCoordinate(owner.coordinate)+
				" but the selected-module stream does not select it")
		}
	}
	for _, owner := range matched {
		if owner.coordinate.LocalReplacement {
			unknowns = append(unknowns, "package "+owner.packagePath+" is owned by "+formatCoordinate(owner.coordinate)+
				"; the local replacement source is unverified")
		}
	}

	if len(matched) > 0 {
		return ModuleLinked, owners, mergeReasons(unknowns)
	}
	if !a.admitted {
		unknowns = append(unknowns, "rooted inventory is not admitted: "+a.admitErr)
		return ModuleLinkageUnknown, nil, mergeReasons(unknowns)
	}
	if !a.complete {
		unknowns = append(unknowns, "rooted inventory is incomplete and cannot establish NOT_LINKED: "+a.completeErr)
	}
	if len(a.unresolved) > 0 {
		unknowns = append(unknowns, "missing module ownership for non-stdlib package(s): "+strings.Join(a.unresolved, ", "))
	}
	for _, sel := range selected {
		if sel.LocalReplacement {
			unknowns = append(unknowns, "selected module "+formatCoordinate(sel)+" has an unverified local replacement and cannot establish NOT_LINKED")
		}
	}
	if len(unknowns) > 0 {
		return ModuleLinkageUnknown, nil, mergeReasons(unknowns)
	}
	return ModuleNotLinked, nil, nil
}

func rootedModuleCoordinate(m Module) RootedModuleCoordinate {
	c := RootedModuleCoordinate{
		DeclaredPath: m.Path, DeclaredVersion: m.Version,
		EffectivePath: m.Path, EffectiveVersion: m.Version,
	}
	if m.Replace != nil && m.Replace.Path != "" {
		c.EffectivePath = m.Replace.Path
		// A local replacement has no version. Do not substitute the declared
		// version: the source is not the declared module release.
		c.EffectiveVersion = m.Replace.Version
		c.LocalReplacement = m.Replace.Version == ""
	}
	return c
}

func (c RootedModuleCoordinate) matches(modulePath string) bool {
	if modulePath == "" {
		return false
	}
	if c.DeclaredPath == modulePath {
		return true
	}
	if c.LocalReplacement {
		// A local filesystem replacement target is not a module coordinate.
		return false
	}
	return c.EffectivePath == modulePath
}

// replacement reports whether the record names more than one module
// identity. A local replacement is always a replacement even though its
// effective path is a filesystem location rather than a module path.
func (c RootedModuleCoordinate) replacement() bool {
	return c.LocalReplacement || c.EffectivePath != c.DeclaredPath || c.EffectiveVersion != c.DeclaredVersion
}

func distinctCoordinates(in []RootedModuleCoordinate) []RootedModuleCoordinate {
	out := make([]RootedModuleCoordinate, 0, len(in))
	for _, c := range in {
		found := false
		for _, seen := range out {
			if seen == c {
				found = true
				break
			}
		}
		if !found {
			out = append(out, c)
		}
	}
	return out
}

func coordinateIn(list []RootedModuleCoordinate, want RootedModuleCoordinate) bool {
	for _, c := range list {
		if c == want {
			return true
		}
	}
	return false
}

func formatCoordinate(c RootedModuleCoordinate) string {
	var b strings.Builder
	b.WriteString(c.DeclaredPath)
	if c.DeclaredVersion != "" {
		b.WriteString("@")
		b.WriteString(c.DeclaredVersion)
	}
	if c.LocalReplacement {
		b.WriteString(" => ")
		b.WriteString(c.EffectivePath)
		b.WriteString(" (local replacement, unverified)")
		return b.String()
	}
	if c.EffectivePath != c.DeclaredPath || c.EffectiveVersion != c.DeclaredVersion {
		b.WriteString(" => ")
		b.WriteString(c.EffectivePath)
		if c.EffectiveVersion != "" {
			b.WriteString("@")
			b.WriteString(c.EffectiveVersion)
		}
	}
	return b.String()
}

func formatCoordinateList(coords []RootedModuleCoordinate) string {
	parts := make([]string, 0, len(coords))
	for _, c := range coords {
		parts = append(parts, formatCoordinate(c))
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

func mergeReasons(groups ...[]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, group := range groups {
		for _, reason := range group {
			reason = strings.TrimSpace(reason)
			if reason == "" || seen[reason] {
				continue
			}
			seen[reason] = true
			out = append(out, reason)
		}
	}
	return out
}

// packageInventoryOf projects decoded package nodes onto their import-path
// set. Empty paths (a `null` stream value) are not package identities.
func packageInventoryOf(pkgs []Package) PackageInventory {
	inv := PackageInventory{
		Packages: pkgs,
		Paths:    make(map[string]bool, len(pkgs)),
	}
	for i := range pkgs {
		if pkgs[i].ImportPath != "" {
			inv.Paths[pkgs[i].ImportPath] = true
		}
	}
	return inv
}

// PackageImportPaths decodes a `go list -deps -json` stream (already
// persisted as package-list evidence) into the set of import paths the
// snapshot's build graph links — under the build context (GOOS/GOARCH/
// tags) the list was produced with. It is the absence check of the
// defect-locus contract, so the stream must be a complete, edge-closed
// inventory: a partial stdout, package-error node or inconsistent graph is
// an error, and callers must not treat it as evidence of absence.
func PackageImportPaths(b []byte) (map[string]bool, error) {
	inv, err := CompletePackageInventory(b, "go list -deps -json")
	if err != nil {
		return nil, err
	}
	return inv.Paths, nil
}

// AdmittedBuildGraph is the single decoder every absence consumer uses to turn
// persisted evidence into the admitted build graph the shared absence admission
// is measured against. It selects only a completed, complete package-list
// inventory whose recorded build context matches the snapshot; a missing,
// context-mismatched or undecodable inventory is reported as not admitted and
// never degrades into an empty graph that would read as universal absence.
func AdmittedBuildGraph(product domain.ProductSnapshot, evidence []domain.Evidence) domain.AbsenceBuildGraph {
	e, err := domain.SelectCompletePackageList(product, evidence)
	if err != nil {
		return domain.AbsenceBuildGraph{Reason: err.Error()}
	}
	set, derr := PackageImportPaths([]byte(e.Content))
	if derr != nil {
		return domain.AbsenceBuildGraph{
			EvidenceID: e.ID,
			Reason:     fmt.Sprintf("package list %s is not a complete inventory: %v", e.ID, derr),
		}
	}
	return domain.AbsenceBuildGraph{Paths: set, EvidenceID: e.ID, Admitted: true}
}

// loadVendorModules parses vendor/modules.txt — the authoritative
// module list when the repository builds in vendor mode.
func loadVendorModules(dir string) ([]Module, error) {
	b, err := os.ReadFile(filepath.Join(dir, "vendor", "modules.txt"))
	if err != nil {
		return nil, err
	}
	return ParseVendorModules(b), nil
}

// ParseVendorModules extracts module entries from vendor/modules.txt.
// Header lines look like:
//
//	# example.com/mod v1.2.3
//	# old.com/mod v1.0.0 => fork.com/mod v1.5.0
//	# old.com/mod v1.0.0 => ./local/dir
func ParseVendorModules(b []byte) []Module {
	var mods []Module
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "# ") {
			continue // package line, meta line (##) or blank
		}
		fields := strings.Fields(strings.TrimPrefix(line, "# "))
		if len(fields) < 2 {
			continue
		}
		m := Module{Path: fields[0], Version: fields[1]}
		if len(fields) >= 4 && fields[2] == "=>" {
			m.Replace = &Module{Path: fields[3]}
			if len(fields) >= 5 {
				m.Replace.Version = fields[4]
			}
		}
		mods = append(mods, m)
	}
	return mods
}

// CachingTool memoizes GoTool results for one (repo, build) pair — in
// scan mode the same module/package listing serves every advisory.
func CachingTool(inner GoTool) GoTool { return &cachingTool{inner: inner} }

type cachingTool struct {
	inner GoTool
	// The cache serves exactly one build. The first call captures its
	// repository directory and effective build context; a later call for a
	// different one is refused instead of returning output produced under
	// another build. Kept single-build by design — no multi-key cache.
	mu       sync.Mutex
	bound    bool
	boundDir string
	boundCtx domain.BuildContext
	mOnce    sync.Once
	mRaw     []byte
	mSrc     string
	mErr     error
	// The two package streams are cached separately: a cached `-test`
	// result must never answer a no-test request.
	pOnce     sync.Once
	pRaw      []byte
	pErr      error
	pTestOnce sync.Once
	pTestRaw  []byte
	pTestErr  error
	// Entrypoint closures are cached per literal entrypoint under the same
	// single admitted (dir, build) pair. The key includes the full context
	// because admit() rejects a second dir/build before a cached value is
	// ever served.
	eMu      sync.Mutex
	eEntries map[string]entrypointCacheEntry
	emOnce   sync.Once
	emRaw    []byte
	emErr    error
}

type entrypointCacheEntry struct {
	raw []byte
	err error
}

// admit locks the cache to one (dir, build) pair. Callers must not hold the
// cache mutex around the inner call: the inner tool may be slow, but the
// binding decision is made before any cached value can be served.
func (t *cachingTool) admit(dir string, build domain.ProductSnapshot) error {
	ctx := domain.EffectiveBuildContext(build)
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.bound {
		t.bound, t.boundDir, t.boundCtx = true, dir, ctx
		return nil
	}
	if t.boundDir != dir {
		return fmt.Errorf("go tool cache: repository %q != %q: %w", dir, t.boundDir, domain.ErrBuildContextMismatch)
	}
	if err := t.boundCtx.Matches(ctx); err != nil {
		return fmt.Errorf("go tool cache: %w", err)
	}
	return nil
}

func (t *cachingTool) ListModules(ctx context.Context, dir string, build domain.ProductSnapshot) ([]byte, string, error) {
	if err := t.admit(dir, build); err != nil {
		return nil, "", err
	}
	t.mOnce.Do(func() {
		t.mRaw, t.mSrc, t.mErr = t.inner.ListModules(ctx, dir, build)
	})
	return t.mRaw, t.mSrc, t.mErr
}

func (t *cachingTool) ListPackages(ctx context.Context, dir string, build domain.ProductSnapshot) ([]byte, error) {
	return t.ListPackagesScope(ctx, dir, build, true)
}

func (t *cachingTool) ListPackagesScope(ctx context.Context, dir string, build domain.ProductSnapshot, withTests bool) ([]byte, error) {
	if err := t.admit(dir, build); err != nil {
		return nil, err
	}
	if !withTests {
		t.pOnce.Do(func() {
			t.pRaw, t.pErr = t.inner.ListPackagesScope(ctx, dir, build, false)
		})
		return t.pRaw, t.pErr
	}
	t.pTestOnce.Do(func() {
		t.pTestRaw, t.pTestErr = t.inner.ListPackagesScope(ctx, dir, build, true)
	})
	return t.pTestRaw, t.pTestErr
}

func (t *cachingTool) ListEntrypointPackages(ctx context.Context, dir string, build domain.ProductSnapshot, entrypoint string) ([]byte, error) {
	if err := t.admit(dir, build); err != nil {
		return nil, err
	}
	if err := ValidateReleaseEntrypoint(entrypoint); err != nil {
		return nil, err
	}
	t.eMu.Lock()
	if entry, ok := t.eEntries[entrypoint]; ok {
		t.eMu.Unlock()
		return entry.raw, entry.err
	}
	t.eMu.Unlock()
	inner, ok := t.inner.(EntrypointGoTool)
	if !ok {
		return nil, fmt.Errorf("go tool does not support literal entrypoint listings")
	}
	raw, err := inner.ListEntrypointPackages(ctx, dir, build, entrypoint)
	t.eMu.Lock()
	if t.eEntries == nil {
		t.eEntries = map[string]entrypointCacheEntry{}
	}
	// A concurrent first call may have won the race; both results describe
	// the same admitted context and entrypoint, so either is canonical.
	if existing, ok := t.eEntries[entrypoint]; ok {
		t.eMu.Unlock()
		return existing.raw, existing.err
	}
	t.eEntries[entrypoint] = entrypointCacheEntry{raw: raw, err: err}
	t.eMu.Unlock()
	return raw, err
}

func (t *cachingTool) ListEntrypointModules(ctx context.Context, dir string, build domain.ProductSnapshot, binding ReleasePackageScopeBinding) ([]byte, error) {
	if err := t.admit(dir, build); err != nil {
		return nil, err
	}
	inner, ok := t.inner.(EntrypointModuleTool)
	if !ok {
		return nil, fmt.Errorf("go tool does not support release selected-module listings")
	}
	t.emOnce.Do(func() {
		t.emRaw, t.emErr = inner.ListEntrypointModules(ctx, dir, build, binding)
	})
	return t.emRaw, t.emErr
}

// ReleaseModulesFor selects the module graph that grounds release-version
// applicability for this snapshot. The release binary's build-info module
// list — recorded on the snapshot as ReleaseModules — is the authoritative
// graph: a released artifact may carry dependency versions the checkout's
// own go list/vendor resolution never produced. The returned bool reports
// whether such a graph was present; the string names its status, or the
// reason the release graph is unavailable (a fail-closed
// ARTIFACT_*/RELEASE_* code when an explicitly requested channel did not
// resolve, ARTIFACT_NOT_REQUESTED when none was asked for). A nil summary
// under an explicit request is treated as a failed channel: the evidence
// contract requires a recorded outcome. Callers that need the status
// without the module list may use releaseAxisStatus.
func ReleaseModulesFor(product domain.ProductSnapshot) ([]Module, bool, string) {
	if len(product.ReleaseModules) > 0 {
		return releaseModulesToModules(product.ReleaseModules), true, "RESOLVED"
	}
	return nil, false, releaseAxisStatus(product)
}

// releaseAxisStatus composes the "STATUS" or "STATUS/REASON" name for the
// release evidence axis of a snapshot.
func releaseAxisStatus(product domain.ProductSnapshot) string {
	re := product.ReleaseEvidence
	if re == nil {
		if product.ReleaseEvidenceRequired {
			return string(domain.ReleaseStatusNotRun) + "/" + domain.ReleaseReasonAbsent
		}
		return string(domain.ReleaseStatusNotRequested) + "/" + domain.ReleaseReasonArtifactNotRequested
	}
	if len(re.RequiredChannelFailures) > 0 {
		return string(domain.ReleaseStatusNotRun) + "/" + re.RequiredChannelFailures[0]
	}
	status := re.Status
	if status == "" {
		status = domain.ReleaseStatusUnknown
	}
	if re.ReasonCode != "" {
		return string(status) + "/" + re.ReasonCode
	}
	return string(status)
}

// releaseToolchainStatus composes the toolchain axis's own "STATUS" or
// "STATUS/REASON" name. Unlike releaseAxisStatus it is never upgraded to
// RESOLVED by the presence of an authoritative release module graph: the
// toolchain and module axes are independent, so a SUPPORTING-only or
// failed toolchain outcome keeps naming itself even when the module graph
// is authoritative. A CONFLICTED toolchain outcome outranks a competing
// module-channel failure — the conflict is what leaves the toolchain
// undecided.
func releaseToolchainStatus(product domain.ProductSnapshot) string {
	re := product.ReleaseEvidence
	if re == nil {
		if product.ReleaseEvidenceRequired {
			return string(domain.ReleaseStatusNotRun) + "/" + domain.ReleaseReasonAbsent
		}
		return string(domain.ReleaseStatusNotRequested) + "/" + domain.ReleaseReasonArtifactNotRequested
	}
	status := re.Status
	if status == "" {
		status = domain.ReleaseStatusUnknown
	}
	if len(re.RequiredChannelFailures) > 0 &&
		status != domain.ReleaseStatusResolved &&
		status != domain.ReleaseStatusConflicted {
		return string(domain.ReleaseStatusNotRun) + "/" + re.RequiredChannelFailures[0]
	}
	if re.ReasonCode != "" {
		return string(status) + "/" + re.ReasonCode
	}
	return string(status)
}

// ReleaseVersionAxisBlocked reports whether an explicitly requested
// release-evidence channel failed to produce an authoritative module
// graph. In that state the source checkout's own module resolution must
// NOT substitute for release-version facts: the product's declared
// dependency versions are provenance, not evidence of what shipped.
// A RESOLVED channel that legitimately produced no module list (a plain
// --binary toolchain read) keeps the historical source-graph fallback.
func ReleaseVersionAxisBlocked(product domain.ProductSnapshot) bool {
	if len(product.ReleaseModules) > 0 || !product.ReleaseEvidenceRequired {
		return false
	}
	re := product.ReleaseEvidence
	if re == nil {
		return true
	}
	if len(re.RequiredChannelFailures) > 0 {
		return true
	}
	if re.Status == domain.ReleaseStatusResolved {
		return false
	}
	return true
}

// releaseModulesToModules converts release build-info modules into the
// resolver's internal module representation. Replace is preserved —
// effective coordinates, not declared ones, decide range matching.
func releaseModulesToModules(rms []domain.ReleaseModule) []Module {
	mods := make([]Module, 0, len(rms))
	for _, rm := range rms {
		mods = append(mods, releaseModuleToModule(rm))
	}
	return mods
}

func releaseModuleToModule(rm domain.ReleaseModule) Module {
	m := Module{Path: rm.Path, Version: rm.Version, Main: rm.Main}
	if rm.Replace != nil {
		r := releaseModuleToModule(*rm.Replace)
		m.Replace = &r
	}
	return m
}

// releaseModuleVersions returns the first module entry matching path plus
// the distinct effective versions the release module graph records for
// it, in graph order. Duplicates with one effective version are a single
// observation; more than one distinct effective version is a conflict —
// release evidence that disagrees with itself resolves nothing.
func releaseModuleVersions(mods []Module, path string) (Module, []string, bool) {
	var first Module
	foundFirst := false
	var versions []string
	for _, m := range mods {
		if m.Path != path && m.EffectivePath() != path {
			continue
		}
		if !foundFirst {
			first, foundFirst = m, true
		}
		v := m.EffectiveVersion()
		found := false
		for _, seen := range versions {
			if seen == v {
				found = true
				break
			}
		}
		if !found {
			versions = append(versions, v)
		}
	}
	return first, versions, len(versions) > 1
}
