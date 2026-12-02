package affected

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/davniy/izyan/internal/domain"
)

// ReleaseScopeKind names the admitted root boundary of one package scope.
// The zero value is the historical release-package scope: one main package
// named by a release recipe, with its recipe identity pinned. A library-root
// scope names one exact non-test API package and carries no main requirement.
type ReleaseScopeKind string

const (
	// ReleaseScopeKindReleasePackage is the zero kind. It must stay the zero
	// value so bindings recorded before the kind existed keep their hashes.
	ReleaseScopeKindReleasePackage ReleaseScopeKind = ""
	// ReleaseScopeKindLibraryRoot admits one non-test library/API root package.
	// It selects a source profile and never claims a release executable.
	ReleaseScopeKindLibraryRoot ReleaseScopeKind = "library-root"
)

// ReleasePackageScope is one selected package boundary of one build: the
// literal entrypoint the recipe (release kind) or source profile (library
// kind) names, bound to the recipe file digest where one exists and the
// snapshot's effective build context. It is deliberately a single selection —
// not a recipe interpreter — so wildcard patterns, file lists, caller flags
// and path escapes cannot become a closure claim.
type ReleasePackageScope struct {
	Target        domain.ProductTarget `json:"target"`
	Kind          ReleaseScopeKind     `json:"kind,omitempty"`
	RecipeRef     string               `json:"recipe_ref"`
	RecipeSHA256  string               `json:"recipe_sha256"`
	RecipeBuildID string               `json:"recipe_build_id"`
	ModuleRoot    string               `json:"module_root"`
	Entrypoint    string               `json:"entrypoint"`
}

// Validate rejects a scope kind this record cannot admit. The empty kind is
// the release-package scope; the only other admitted kind is the library root.
func (k ReleaseScopeKind) Validate() error {
	switch k {
	case ReleaseScopeKindReleasePackage, ReleaseScopeKindLibraryRoot:
		return nil
	default:
		return fmt.Errorf("release scope kind %q is not admissible", string(k))
	}
}

// IsLibraryRoot reports whether the scope measures a library/API root rather
// than a release main package.
func (s ReleasePackageScope) IsLibraryRoot() bool {
	return s.Kind == ReleaseScopeKindLibraryRoot
}

// ReleasePackageScopeBinding is the admitted identity of one package scope
// measurement (release main package or library/API root): the scope inputs
// plus every graph-changing build fact the package closure was produced under.
// ScopeHash is a canonical digest of the binding; every consumer recomputes it
// instead of trusting a serialized boolean.
type ReleasePackageScopeBinding struct {
	Scope            ReleasePackageScope `json:"scope"`
	ScopeHash        string              `json:"scope_hash"`
	ModulePath       string              `json:"module_path"`
	RootImportPath   string              `json:"root_import_path"`
	PackageDir       string              `json:"package_dir"`
	ModuleMode       string              `json:"module_mode"`
	WorkspaceMode    string              `json:"workspace_mode"`
	Compiler         string              `json:"compiler"`
	PlatformFeatures string              `json:"platform_features"`
	Overlays         string              `json:"overlays"`
	Argv             []string            `json:"argv"`
	Build            domain.BuildContext `json:"build"`
}

const releaseScopeHashSchema = "release-package-scope.v1"
const releaseScopeModuleMode = "-mod=readonly"
const releaseScopeOverlays = "none-admitted"

// Validate enforces the closed scope record: one concrete scoped target, one
// admitted kind, a bounded recipe identity for the release kind only, a module
// root and exactly one literal Go package entrypoint.
func (s ReleasePackageScope) Validate() error {
	if err := s.Target.Validate(); err != nil {
		return fmt.Errorf("release scope target: %w", err)
	}
	if !s.Target.Scoped() {
		return fmt.Errorf("release scope target source %q has no product scope", s.Target.Source)
	}
	if err := s.Kind.Validate(); err != nil {
		return err
	}
	switch s.Kind {
	case ReleaseScopeKindReleasePackage:
		if err := s.validateReleaseRecipeIdentity(); err != nil {
			return err
		}
	case ReleaseScopeKindLibraryRoot:
		// A library root is a source profile, not a release build: carrying a
		// recipe identity would pin bytes that admission never verifies.
		if strings.TrimSpace(s.RecipeRef) != "" || strings.TrimSpace(s.RecipeSHA256) != "" || strings.TrimSpace(s.RecipeBuildID) != "" {
			return fmt.Errorf("library scope must not carry release recipe identity")
		}
	}
	if err := validateReleaseModuleRoot(s.ModuleRoot); err != nil {
		return err
	}
	if err := ValidateReleaseEntrypoint(s.Entrypoint); err != nil {
		return err
	}
	return nil
}

// validateReleaseRecipeIdentity enforces the release-package recipe record:
// one bounded recipe reference, its lowercase SHA-256 and one build id.
func (s ReleasePackageScope) validateReleaseRecipeIdentity() error {
	ref := strings.TrimSpace(s.RecipeRef)
	if ref == "" {
		return fmt.Errorf("release scope recipe_ref is required")
	}
	if len(ref) > 1024 {
		return fmt.Errorf("release scope recipe_ref is longer than 1024 bytes")
	}
	if strings.ContainsAny(ref, "\r\n\x00") {
		return fmt.Errorf("release scope recipe_ref contains control characters")
	}
	sha := strings.ToLower(strings.TrimSpace(s.RecipeSHA256))
	if len(sha) != 64 {
		return fmt.Errorf("release scope recipe_sha256 %q is not 64 hex characters", s.RecipeSHA256)
	}
	for _, c := range sha {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("release scope recipe_sha256 %q is not lowercase hex", s.RecipeSHA256)
		}
	}
	id := strings.TrimSpace(s.RecipeBuildID)
	if id == "" {
		return fmt.Errorf("release scope recipe_build_id is required")
	}
	if len(id) > 128 {
		return fmt.Errorf("release scope recipe_build_id is longer than 128 bytes")
	}
	for _, r := range id {
		if !(r == '-' || r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return fmt.Errorf("release scope recipe_build_id %q contains characters outside the build-id vocabulary", id)
		}
	}
	return nil
}

func validateReleaseModuleRoot(raw string) error {
	root := strings.TrimSpace(raw)
	if root == "" {
		return fmt.Errorf("release scope module_root is required")
	}
	if len(root) > 512 {
		return fmt.Errorf("release scope module_root is longer than 512 bytes")
	}
	if strings.ContainsAny(root, "\\\r\n\x00") {
		return fmt.Errorf("release scope module_root %q contains a path separator escape or control character", raw)
	}
	if strings.HasPrefix(root, "/") || filepath.IsAbs(root) || filepath.VolumeName(root) != "" {
		return fmt.Errorf("release scope module_root %q is absolute", raw)
	}
	clean := path.Clean(root)
	if clean != root || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("release scope module_root %q is not a canonical relative path", raw)
	}
	if hasGlobMeta(root) {
		return fmt.Errorf("release scope module_root %q contains a wildcard", raw)
	}
	return nil
}

// ValidateReleaseEntrypoint rejects everything a release recipe must never
// silently turn into a package pattern: wildcards, multiple packages, file
// lists, path escapes and caller-supplied flags. The accepted forms are one
// literal relative package directory such as "./cmd/headscale" and the exact
// literal "." naming the module-root package itself. "./." is not the literal
// form and stays noncanonical.
func ValidateReleaseEntrypoint(raw string) error {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return fmt.Errorf("release scope entrypoint is required")
	}
	if len(entry) > 512 {
		return fmt.Errorf("release scope entrypoint is longer than 512 bytes")
	}
	if strings.ContainsAny(entry, " \t\r\n\x00") {
		return fmt.Errorf("release scope entrypoint %q contains whitespace or control characters", raw)
	}
	if strings.HasPrefix(entry, "-") {
		return fmt.Errorf("release scope entrypoint %q looks like a caller-supplied flag", raw)
	}
	if filepath.IsAbs(entry) || filepath.VolumeName(entry) != "" || strings.HasPrefix(entry, "/") {
		return fmt.Errorf("release scope entrypoint %q is absolute", raw)
	}
	if entry != "." && !strings.HasPrefix(entry, "./") {
		return fmt.Errorf("release scope entrypoint %q must be the literal . or start with ./ and name one package directory", raw)
	}
	if entry == "." {
		return nil
	}
	if strings.Contains(entry, "...") || hasGlobMeta(entry) {
		return fmt.Errorf("release scope entrypoint %q contains a wildcard or pattern", raw)
	}
	if strings.HasSuffix(entry, ".go") || strings.Contains(entry, ",") {
		return fmt.Errorf("release scope entrypoint %q is a file list, not one package directory", raw)
	}
	relative := strings.TrimPrefix(entry, "./")
	clean := path.Clean(relative)
	if clean != relative || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("release scope entrypoint %q is not a canonical relative package path", raw)
	}
	for _, part := range strings.Split(clean, "/") {
		if part == ".." || part == "" {
			return fmt.Errorf("release scope entrypoint %q escapes or has an empty element", raw)
		}
	}
	if strings.Contains(entry, "@") {
		return fmt.Errorf("release scope entrypoint %q carries a version selector", raw)
	}
	return nil
}

func hasGlobMeta(s string) bool {
	return strings.ContainsAny(s, "*?[]")
}

// EntrypointListArgs is the one pinned argv shape for a release entrypoint
// closure. It is exported so evidence records and tests compare the command
// that actually ran instead of reconstructing it from a display string.
func EntrypointListArgs(build domain.ProductSnapshot, entrypoint string) ([]string, error) {
	if err := ValidateReleaseEntrypoint(entrypoint); err != nil {
		return nil, err
	}
	args := []string{"list", "-deps", "-json", releaseScopeModuleMode}
	if len(build.BuildTags) > 0 {
		tags := append([]string(nil), build.BuildTags...)
		sort.Strings(tags)
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	args = append(args, entrypoint)
	return args, nil
}

// BindReleasePackageScope verifies the scope against the snapshot's recorded
// target, effective build context and module manifest, then returns the
// canonical identity the package measurement must carry. A release scope also
// verifies its recipe bytes; a library scope carries no recipe. Nothing here
// derives a compiler version from go.mod or from the analyzer host: the
// snapshot's resolved toolchain identity is recorded and the caller must label
// the analysis recipe-based when it is not an artifact measurement.
func BindReleasePackageScope(root string, snapshot domain.ProductSnapshot, scope ReleasePackageScope) (ReleasePackageScopeBinding, error) {
	var out ReleasePackageScopeBinding
	if err := scope.Validate(); err != nil {
		return out, err
	}
	if strings.TrimSpace(root) == "" {
		return out, fmt.Errorf("release scope: snapshot root is required")
	}
	if err := domain.ValidateNegativeTarget(snapshot); err != nil {
		return out, fmt.Errorf("release scope: %w", err)
	}
	if snapshot.Target == nil {
		return out, fmt.Errorf("release scope: snapshot has no product target")
	}
	if snapshot.GOOS != scope.Target.GOOS || snapshot.GOARCH != scope.Target.GOARCH ||
		snapshot.CGOEnabled != scope.Target.CGOEnabled || !sameTagSet(snapshot.BuildTags, scope.Target.BuildTags) {
		return out, fmt.Errorf("release scope target %s/%s cgo=%t tags=%v does not match the effective snapshot %s/%s cgo=%t tags=%v",
			scope.Target.GOOS, scope.Target.GOARCH, scope.Target.CGOEnabled, scope.Target.BuildTags,
			snapshot.GOOS, snapshot.GOARCH, snapshot.CGOEnabled, snapshot.BuildTags)
	}
	if snapshot.VendorMode {
		return out, fmt.Errorf("release scope recipe selects %s but the snapshot is in vendor mode", releaseScopeModuleMode)
	}
	if strings.TrimSpace(snapshot.GoVersion) == "" {
		return out, fmt.Errorf("release scope: compiler identity is unresolved; refusing to fall back to an unrecorded host toolchain")
	}
	if mode := strings.TrimSpace(snapshot.GoFlags); mode != "" {
		if strings.Contains(mode, "-mod=vendor") || strings.Contains(mode, "-mod=mod") {
			return out, fmt.Errorf("release scope recipe selects %s but effective GOFLAGS is %q", releaseScopeModuleMode, mode)
		}
		if strings.Contains(mode, "-overlay") {
			return out, fmt.Errorf("release scope: overlay input %q is not admitted by this recipe binding", mode)
		}
	}
	workspace := strings.TrimSpace(snapshot.GoWorkFile)
	if workspace != "" && workspace != domain.GoWorkOff {
		return out, fmt.Errorf("release scope: workspace mode %q is not admitted; the recipe closure requires workspace mode off", workspace)
	}
	if workspace == "" {
		workspace = domain.GoWorkOff
	}

	if scope.Kind == ReleaseScopeKindReleasePackage {
		if err := verifyReleaseRecipe(root, scope); err != nil {
			return out, err
		}
	}

	moduleDir := filepath.Join(root, filepath.FromSlash(scope.ModuleRoot))
	moduleDir, err := filepath.Abs(moduleDir)
	if err != nil {
		return out, fmt.Errorf("release scope module root: %w", err)
	}
	if !pathWithin(root, moduleDir) {
		return out, fmt.Errorf("release scope module_root %q escapes the snapshot root", scope.ModuleRoot)
	}
	goMod, err := os.ReadFile(filepath.Join(moduleDir, "go.mod"))
	if err != nil {
		return out, fmt.Errorf("release scope module_root %q has no readable go.mod: %w", scope.ModuleRoot, err)
	}
	parsed, err := modfile.Parse("go.mod", goMod, nil)
	if err != nil || parsed.Module == nil || strings.TrimSpace(parsed.Module.Mod.Path) == "" {
		return out, fmt.Errorf("release scope module_root %q has no module directive", scope.ModuleRoot)
	}
	entryRel := strings.TrimPrefix(scope.Entrypoint, "./")
	packageDir := path.Join(scope.ModuleRoot, entryRel)
	if scope.ModuleRoot == "." {
		packageDir = entryRel
	}
	entryDir := filepath.Join(root, filepath.FromSlash(packageDir))
	if !pathWithin(root, entryDir) {
		return out, fmt.Errorf("release scope entrypoint %q escapes the snapshot root", scope.Entrypoint)
	}
	info, err := os.Stat(entryDir)
	if err != nil || !info.IsDir() {
		return out, fmt.Errorf("release scope entrypoint %q is not a package directory in this snapshot", scope.Entrypoint)
	}

	argv, err := EntrypointListArgs(snapshot, scope.Entrypoint)
	if err != nil {
		return out, err
	}
	out = ReleasePackageScopeBinding{
		Scope:            scope,
		ModulePath:       parsed.Module.Mod.Path,
		RootImportPath:   path.Join(parsed.Module.Mod.Path, entryRel),
		PackageDir:       packageDir,
		ModuleMode:       releaseScopeModuleMode,
		WorkspaceMode:    workspace,
		Compiler:         snapshot.GoVersion,
		PlatformFeatures: releasePlatformFeatures(snapshot),
		Overlays:         releaseScopeOverlays,
		Argv:             argv,
		Build:            domain.EffectiveBuildContext(snapshot),
	}
	out.ScopeHash = releaseScopeBindingHash(out)
	return out, nil
}

// Validate recomputes the binding digest so a serialized scope hash can never
// substitute for the exact binding content.
func (b ReleasePackageScopeBinding) Validate() error {
	if err := b.Scope.Validate(); err != nil {
		return err
	}
	if b.ScopeHash == "" || b.ScopeHash != releaseScopeBindingHash(b) {
		return fmt.Errorf("release scope binding hash does not match its content")
	}
	if b.ModulePath == "" || b.RootImportPath == "" || b.ModuleMode != releaseScopeModuleMode {
		return fmt.Errorf("release scope binding is missing its module identity")
	}
	if b.Compiler == "" {
		return fmt.Errorf("release scope binding is missing the compiler identity")
	}
	if b.WorkspaceMode != domain.GoWorkOff {
		return fmt.Errorf("release scope binding workspace mode %q is not off", b.WorkspaceMode)
	}
	if want := releasePlatformFeaturesFor(b.Scope.Target.GOARCH); b.PlatformFeatures != want {
		return fmt.Errorf("release scope binding platform features %q != pinned %q", b.PlatformFeatures, want)
	}
	want, err := EntrypointListArgs(domain.ProductSnapshot{BuildTags: b.Scope.Target.BuildTags}, b.Scope.Entrypoint)
	if err != nil {
		return err
	}
	if !sameArgv(b.Argv, want) {
		return fmt.Errorf("release scope binding argv %v does not match the pinned command %v", b.Argv, want)
	}
	return nil
}

func releaseScopeBindingHash(b ReleasePackageScopeBinding) string {
	// The stored hash is excluded by construction; the struct is
	// deterministic (no maps), so the digest is replay-stable. The scope's
	// Kind field is omitempty so a release binding keeps the exact pre-kind
	// bytes and digest; only a library binding grows a kind field.
	type hashInput struct {
		Schema           string              `json:"schema"`
		Scope            ReleasePackageScope `json:"scope"`
		ModulePath       string              `json:"module_path"`
		RootImportPath   string              `json:"root_import_path"`
		PackageDir       string              `json:"package_dir"`
		ModuleMode       string              `json:"module_mode"`
		WorkspaceMode    string              `json:"workspace_mode"`
		Compiler         string              `json:"compiler"`
		PlatformFeatures string              `json:"platform_features"`
		Overlays         string              `json:"overlays"`
		Argv             []string            `json:"argv"`
		Build            domain.BuildContext `json:"build"`
	}
	raw, _ := json.Marshal(hashInput{
		Schema: releaseScopeHashSchema, Scope: b.Scope, ModulePath: b.ModulePath,
		RootImportPath: b.RootImportPath, PackageDir: b.PackageDir,
		ModuleMode: b.ModuleMode, WorkspaceMode: b.WorkspaceMode,
		Compiler: b.Compiler, PlatformFeatures: b.PlatformFeatures,
		Overlays: b.Overlays, Argv: b.Argv, Build: b.Build,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func sameArgv(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameTagSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, tag := range a {
		seen[tag]++
	}
	for _, tag := range b {
		seen[tag]--
		if seen[tag] < 0 {
			return false
		}
	}
	return true
}

// verifyReleaseRecipe binds the admitted scope to the actual recipe bytes.
// RecipeRef is a snapshot-relative file reference, optionally with a
// #fragment naming one build; the fragment selects context but is not part of
// the file path. A missing, escaping, non-regular or digest-mismatched recipe
// is never admitted.
func verifyReleaseRecipe(root string, scope ReleasePackageScope) error {
	rawRef := strings.TrimSpace(scope.RecipeRef)
	ref := rawRef
	if i := strings.IndexByte(ref, '#'); i >= 0 {
		ref = strings.TrimSpace(ref[:i])
	}
	if ref == "" {
		return fmt.Errorf("release scope recipe_ref %q does not name a readable file", rawRef)
	}
	if filepath.IsAbs(ref) || filepath.VolumeName(ref) != "" || strings.HasPrefix(ref, "/") {
		return fmt.Errorf("release scope recipe_ref %q is absolute", rawRef)
	}
	clean := filepath.Clean(filepath.FromSlash(ref))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return fmt.Errorf("release scope recipe_ref %q escapes the snapshot root", rawRef)
	}
	path := filepath.Join(root, clean)
	if !pathWithin(root, path) {
		return fmt.Errorf("release scope recipe_ref %q escapes the snapshot root", rawRef)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("release scope recipe_ref %q is not readable: %w", rawRef, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("release scope recipe_ref %q is not a regular file", rawRef)
	}
	if info.Size() > 1<<20 {
		return fmt.Errorf("release scope recipe_ref %q is larger than 1 MiB", rawRef)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("release scope recipe_ref %q is not readable: %w", rawRef, err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != strings.ToLower(scope.RecipeSHA256) {
		return fmt.Errorf("release scope recipe_ref %q digest %s does not match the frozen recipe digest %s", rawRef, got, scope.RecipeSHA256)
	}
	return nil
}

// releasePlatformFeatures returns the pinned, graph-changing platform
// feature settings for one target architecture. The frozen GoReleaser recipe
// does not override these, so the toolchain defaults are made explicit rather
// than inherited from the operator's environment.
func releasePlatformFeatures(snapshot domain.ProductSnapshot) string {
	return releasePlatformFeaturesFor(snapshot.GOARCH)
}

func releasePlatformFeaturesFor(goarch string) string {
	switch goarch {
	case "amd64":
		return "GOEXPERIMENT= GOAMD64=v1"
	case "386":
		return "GOEXPERIMENT= GO386=sse2"
	case "arm":
		return "GOEXPERIMENT= GOARM=7"
	case "arm64":
		return "GOEXPERIMENT= GOARM64=v8.0"
	default:
		return "GOEXPERIMENT="
	}
}

// releasePlatformEnv is the environment suffix that makes the recorded
// platform features effective for the entrypoint subprocess. It overrides any
// ambient GOAMD64/GOARM/GO386/GOEXPERIMENT value, which could otherwise select
// different source files without changing the recorded release scope.
func releasePlatformEnv(snapshot domain.ProductSnapshot) []string {
	env := []string{"GOEXPERIMENT="}
	switch snapshot.GOARCH {
	case "amd64":
		env = append(env, "GOAMD64=v1")
	case "386":
		env = append(env, "GO386=sse2")
	case "arm":
		env = append(env, "GOARM=7")
	case "arm64":
		env = append(env, "GOARM64=v8.0")
	}
	return env
}
