// Package rootedproof defines the closed, source-free wire contract for
// rooted build attestations and census certificates. Decoding validates shape
// and canonical bytes only; measurement authority, signatures, commitments and
// census conclusions belong to their own layers.
package rootedproof

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/module"
)

// Wire schema identifiers. Each payload is independently versioned.
const (
	SchemaBuildRequest      = "rooted-build-request.v1"
	SchemaBuildAttestation  = "rooted-build-attestation.v1"
	SchemaCensusRequest     = "rooted-census-request.v1"
	SchemaCensusCertificate = "rooted-census-certificate.v1"
	SelectionSemantics      = "go-rooted-selection.v1"
	FactsNormalization      = "go-rooted-facts.v1"
	CensusRules             = "rooted-census-rules.v1"
)

// Variant selects the pass-two census body. The signed statement repeats the
// variant so relabeling an outer envelope cannot change its meaning.
type Variant string

const (
	VariantOperation Variant = "operation"
	VariantLauncher  Variant = "launcher"
)

func (v Variant) validate() error {
	switch v {
	case VariantOperation, VariantLauncher:
		return nil
	default:
		return fmt.Errorf("unknown variant %q", v)
	}
}

// ObservationIdentity is the full acquisition observation key. It mirrors the
// existing triage.ObservationKey field semantics without importing triage.
type ObservationIdentity struct {
	RunID         string `json:"run_id"`
	Attempt       int    `json:"attempt"`
	SessionID     string `json:"session_id"`
	Role          string `json:"role"`
	Phase         string `json:"phase"`
	Tool          string `json:"tool"`
	ObservationID string `json:"observation_id"`
}

func (o ObservationIdentity) validate() error {
	if err := validText("run_id", o.RunID, 256); err != nil {
		return err
	}
	if o.Attempt <= 0 {
		return fmt.Errorf("observation attempt must be positive")
	}
	if err := validText("session_id", o.SessionID, 256); err != nil {
		return err
	}
	if err := validText("role", o.Role, 128); err != nil {
		return err
	}
	if err := validText("phase", o.Phase, 128); err != nil {
		return err
	}
	if err := validText("tool", o.Tool, 256); err != nil {
		return err
	}
	return validText("observation_id", o.ObservationID, 256)
}

// PremiseKind is the closed prerequisite premise vocabulary. It mirrors the
// existing PrerequisiteKey semantics.
type PremiseKind string

const (
	PremiseReachability       PremiseKind = "REACHABILITY"
	PremiseProductUse         PremiseKind = "PRODUCT_USE"
	PremiseServerRole         PremiseKind = "SERVER_ROLE"
	PremiseOperation          PremiseKind = "OPERATION"
	PremiseLauncherCensus     PremiseKind = "LAUNCHER_CENSUS"
	PremiseReleaseClosure     PremiseKind = "RELEASE_CLOSURE"
	PremiseConfiguration      PremiseKind = "CONFIGURATION"
	PremiseEntryApplicability PremiseKind = "ENTRY_APPLICABILITY"
)

func (p PremiseKind) validate() error {
	switch p {
	case PremiseReachability, PremiseProductUse, PremiseServerRole, PremiseOperation,
		PremiseLauncherCensus, PremiseReleaseClosure, PremiseConfiguration, PremiseEntryApplicability:
		return nil
	default:
		return fmt.Errorf("unknown premise kind %q", p)
	}
}

// BranchKey is the exact frozen branch identity. It carries fields rather than
// the historical NUL-separated internal key.
type BranchKey struct {
	AdvisoryDigest     string      `json:"advisory_digest"`
	AffectedEntry      string      `json:"affected_entry"`
	AffectedEntryIndex int         `json:"affected_entry_index"`
	TargetIdentity     string      `json:"target_identity"`
	ProfileDigest      string      `json:"profile_digest"`
	Branch             string      `json:"branch"`
	Premise            PremiseKind `json:"premise"`
	Subject            string      `json:"subject"`
}

func (b BranchKey) validate() error {
	if err := validDigest("advisory_digest", b.AdvisoryDigest); err != nil {
		return err
	}
	if b.AffectedEntryIndex < 0 {
		return fmt.Errorf("affected_entry_index must not be negative")
	}
	if b.AffectedEntry != "" {
		if err := validText("affected_entry", b.AffectedEntry, 512); err != nil {
			return err
		}
	}
	if err := validText("target_identity", b.TargetIdentity, 512); err != nil {
		return err
	}
	if err := validDigest("profile_digest", b.ProfileDigest); err != nil {
		return err
	}
	if err := validText("branch", b.Branch, 256); err != nil {
		return err
	}
	if err := b.Premise.validate(); err != nil {
		return err
	}
	return validText("subject", b.Subject, 512)
}

func branchKeyLess(a, b BranchKey) bool {
	if a.AdvisoryDigest != b.AdvisoryDigest {
		return a.AdvisoryDigest < b.AdvisoryDigest
	}
	if a.AffectedEntryIndex != b.AffectedEntryIndex {
		return a.AffectedEntryIndex < b.AffectedEntryIndex
	}
	if a.AffectedEntry != b.AffectedEntry {
		return a.AffectedEntry < b.AffectedEntry
	}
	if a.TargetIdentity != b.TargetIdentity {
		return a.TargetIdentity < b.TargetIdentity
	}
	if a.ProfileDigest != b.ProfileDigest {
		return a.ProfileDigest < b.ProfileDigest
	}
	if a.Branch != b.Branch {
		return a.Branch < b.Branch
	}
	if a.Premise != b.Premise {
		return a.Premise < b.Premise
	}
	return a.Subject < b.Subject
}

// LookupKind names one exact authenticated lookup table entry.
type LookupKind string

const (
	LookupSelectedModule       LookupKind = "selected_module"
	LookupSelectedModulePath   LookupKind = "selected_module_path"
	LookupPackage              LookupKind = "package"
	LookupRootedOwnerDeclared  LookupKind = "rooted_owner_declared"
	LookupRootedOwnerEffective LookupKind = "rooted_owner_effective"
	LookupSelectedFile         LookupKind = "selected_file"
)

func (k LookupKind) validate() error {
	switch k {
	case LookupSelectedModule, LookupSelectedModulePath, LookupPackage,
		LookupRootedOwnerDeclared, LookupRootedOwnerEffective, LookupSelectedFile:
		return nil
	default:
		return fmt.Errorf("unknown lookup kind %q", k)
	}
}

// LookupKey is one exact table lookup. The key is a module path or import
// path; selected-file lookups also carry the exact owning package so equal
// relative paths in different packages cannot collide.
type LookupKey struct {
	Kind    LookupKind `json:"kind"`
	Key     string     `json:"key"`
	Package string     `json:"package,omitempty"`
}

func (k LookupKey) validate() error {
	if err := k.Kind.validate(); err != nil {
		return err
	}
	if err := validLookupValue(k.Kind, k.Key); err != nil {
		return err
	}
	if k.Kind == LookupSelectedFile {
		if err := validImportPath("lookup package", k.Package); err != nil {
			return err
		}
	} else if k.Package != "" {
		return fmt.Errorf("lookup package is only valid for selected files")
	}
	return nil
}

// lookupKeyProjection is the one table-key projection shared by lookups,
// row helpers and residual ordering. The selected-file projection is
// (package, path); every other table projects to its single path key.
func lookupKeyProjection(k LookupKey) string {
	if k.Kind == LookupSelectedFile {
		return k.Package + "\x00" + k.Key
	}
	return k.Key
}

func lookupKeySortKey(k LookupKey) string {
	return string(k.Kind) + "\x00" + lookupKeyProjection(k)
}

func lookupKeyLess(a, b LookupKey) bool {
	return lookupKeySortKey(a) < lookupKeySortKey(b)
}

// ConfigurationMode is the closed source-configuration boundary.
type ConfigurationMode string

const (
	ConfigurationSourceDefaultsOnly   ConfigurationMode = "SOURCE_DEFAULTS_ONLY"
	ConfigurationSourceArgumentSelect ConfigurationMode = "SOURCE_ARGUMENT_SELECTION"
)

func (m ConfigurationMode) validate() error {
	switch m {
	case ConfigurationSourceDefaultsOnly, ConfigurationSourceArgumentSelect:
		return nil
	default:
		return fmt.Errorf("unknown configuration mode %q", m)
	}
}

// BuildRootKind is the closed pass-one root kind.
type BuildRootKind string

const (
	BuildRootReleaseMain BuildRootKind = "release-main"
	BuildRootLibraryAPI  BuildRootKind = "library-root"
)

func (k BuildRootKind) validate() error {
	switch k {
	case BuildRootReleaseMain, BuildRootLibraryAPI:
		return nil
	default:
		return fmt.Errorf("unknown build root kind %q", k)
	}
}

// BuildCaseScope binds the finding and the immutable case inputs.
type BuildCaseScope struct {
	FindingID           string `json:"finding_id"`
	InputDigest         string `json:"input_digest"`
	ContentDigest       string `json:"content_digest"`
	Revision            string `json:"revision"`
	PreparedScopeDigest string `json:"prepared_scope_digest"`
	TargetIdentity      string `json:"target_identity"`
	ProfileDigest       string `json:"profile_digest"`
}

func (s BuildCaseScope) validate() error {
	if err := validText("finding_id", s.FindingID, 256); err != nil {
		return err
	}
	for name, digest := range map[string]string{
		"input_digest": s.InputDigest, "content_digest": s.ContentDigest,
		"prepared_scope_digest": s.PreparedScopeDigest, "profile_digest": s.ProfileDigest,
	} {
		if err := validDigest(name, digest); err != nil {
			return err
		}
	}
	if err := validText("revision", s.Revision, 128); err != nil {
		return err
	}
	return validText("target_identity", s.TargetIdentity, 512)
}

// ConfigurationPolicy binds the exact configuration policy and digest.
type ConfigurationPolicy struct {
	Digest string            `json:"digest"`
	Mode   ConfigurationMode `json:"mode"`
}

func (p ConfigurationPolicy) validate() error {
	if err := validDigest("configuration digest", p.Digest); err != nil {
		return err
	}
	return p.Mode.validate()
}

// RecipeIdentity is the release-only relative recipe pin.
type RecipeIdentity struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

func (r RecipeIdentity) validate() error {
	if err := validRelativePath("recipe path", r.Path); err != nil {
		return err
	}
	return validDigest("recipe digest", r.Digest)
}

// BuildRoot binds the selected package root and its literal entrypoint.
type BuildRoot struct {
	Kind       BuildRootKind   `json:"kind"`
	ModuleRoot string          `json:"module_root"`
	Entrypoint string          `json:"entrypoint"`
	ImportPath string          `json:"import_path"`
	Recipe     *RecipeIdentity `json:"recipe,omitempty"`
}

func (r BuildRoot) validate() error {
	if err := r.Kind.validate(); err != nil {
		return err
	}
	if err := validModuleRoot("module_root", r.ModuleRoot); err != nil {
		return err
	}
	if err := validEntrypoint("entrypoint", r.Entrypoint); err != nil {
		return err
	}
	if err := validImportPath("root import path", r.ImportPath); err != nil {
		return err
	}
	switch r.Kind {
	case BuildRootReleaseMain:
		if r.Recipe == nil {
			return fmt.Errorf("release-main root requires a recipe identity")
		}
		return r.Recipe.validate()
	default:
		if r.Recipe != nil {
			return fmt.Errorf("library-root must not carry a release recipe")
		}
		return nil
	}
}

// ToolchainPin binds the exact Go distribution.
type ToolchainPin struct {
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

func (t ToolchainPin) validate() error {
	if err := validText("toolchain version", t.Version, 128); err != nil {
		return err
	}
	return validDigest("toolchain digest", t.Digest)
}

// Replacement binds one declared/effective module coordinate. A local
// replacement carries a pinned relative directory and tree digest; it never
// substitutes an absolute path for a module name.
type Replacement struct {
	DeclaredPath     string `json:"declared_path"`
	DeclaredVersion  string `json:"declared_version"`
	EffectivePath    string `json:"effective_path"`
	EffectiveVersion string `json:"effective_version"`
	LocalDirectory   string `json:"local_directory,omitempty"`
	LocalTreeDigest  string `json:"local_tree_digest,omitempty"`
}

func (r Replacement) validate() error {
	if err := validModulePath("declared_path", r.DeclaredPath); err != nil {
		return err
	}
	if err := validModuleVersion("declared_version", r.DeclaredVersion); err != nil {
		return err
	}
	if err := validModulePath("effective_path", r.EffectivePath); err != nil {
		return err
	}
	if err := validModuleVersion("effective_version", r.EffectiveVersion); err != nil {
		return err
	}
	local := r.LocalDirectory != ""
	if local != (r.LocalTreeDigest != "") {
		return fmt.Errorf("local replacement requires both local_directory and local_tree_digest")
	}
	if local {
		if err := validRelativePath("local_directory", r.LocalDirectory); err != nil {
			return err
		}
		return validDigest("local_tree_digest", r.LocalTreeDigest)
	}
	return nil
}

func replacementLess(a, b Replacement) bool {
	return replacementKey(a) < replacementKey(b)
}

func replacementKey(r Replacement) string {
	return strings.Join([]string{
		r.DeclaredPath, r.DeclaredVersion, r.EffectivePath, r.EffectiveVersion,
		r.LocalDirectory, r.LocalTreeDigest,
	}, "\x00")
}

// LanguagePolicy binds source-selection and language semantics.
type LanguagePolicy struct {
	GoVersion       string   `json:"go_version"`
	Experiments     []string `json:"experiments"`
	SourceSelection string   `json:"source_selection"`
}

func (l LanguagePolicy) validate() error {
	if err := validText("go_version", l.GoVersion, 64); err != nil {
		return err
	}
	if err := checkSortedUniqueStrings("experiments", l.Experiments, false); err != nil {
		return err
	}
	for _, experiment := range l.Experiments {
		if err := validToken("experiment", experiment, 64); err != nil {
			return err
		}
	}
	switch l.SourceSelection {
	case "go_directive", "reviewed":
		return nil
	default:
		return fmt.Errorf("unknown source_selection %q", l.SourceSelection)
	}
}

// ExpectedBuild binds every graph-changing build input and the expected
// measured/effective build identities. Argv arrays keep exact order.
type ExpectedBuild struct {
	MeasuredIdentity  string         `json:"measured_identity"`
	EffectiveIdentity string         `json:"effective_identity"`
	Toolchain         ToolchainPin   `json:"toolchain"`
	GOOS              string         `json:"goos"`
	GOARCH            string         `json:"goarch"`
	Tags              []string       `json:"tags"`
	PlatformFeatures  []string       `json:"platform_features"`
	CGO               string         `json:"cgo"`
	ModuleMode        string         `json:"module_mode"`
	WorkspaceMode     string         `json:"workspace_mode"`
	VendorMode        string         `json:"vendor_mode"`
	OverlayPolicy     string         `json:"overlay_policy"`
	Replacements      []Replacement  `json:"replacements"`
	Language          LanguagePolicy `json:"language"`
	PackageArgv       []string       `json:"package_argv"`
	ModuleArgv        []string       `json:"module_argv"`
}

func (b ExpectedBuild) validate() error {
	if err := validDigest("measured_identity", b.MeasuredIdentity); err != nil {
		return err
	}
	if err := validDigest("effective_identity", b.EffectiveIdentity); err != nil {
		return err
	}
	if err := b.Toolchain.validate(); err != nil {
		return err
	}
	if err := validOSArch("goos", b.GOOS); err != nil {
		return err
	}
	if err := validOSArch("goarch", b.GOARCH); err != nil {
		return err
	}
	if err := checkSortedUniqueStrings("tags", b.Tags, false); err != nil {
		return err
	}
	for _, tag := range b.Tags {
		if err := validTag("tag", tag); err != nil {
			return err
		}
	}
	if err := checkSortedUniqueStrings("platform_features", b.PlatformFeatures, false); err != nil {
		return err
	}
	for _, feature := range b.PlatformFeatures {
		if err := validTag("platform feature", feature); err != nil {
			return err
		}
	}
	switch b.CGO {
	case "0", "1":
	default:
		return fmt.Errorf("unknown cgo setting %q", b.CGO)
	}
	switch b.ModuleMode {
	case "readonly", "mod", "vendor":
	default:
		return fmt.Errorf("unknown module_mode %q", b.ModuleMode)
	}
	switch b.WorkspaceMode {
	case "off", "on":
	default:
		return fmt.Errorf("unknown workspace_mode %q", b.WorkspaceMode)
	}
	switch b.VendorMode {
	case "off", "vendor":
	default:
		return fmt.Errorf("unknown vendor_mode %q", b.VendorMode)
	}
	if b.OverlayPolicy != "none" {
		return fmt.Errorf("unknown overlay_policy %q", b.OverlayPolicy)
	}
	if err := checkSortedUnique("replacements", b.Replacements, replacementLess, false); err != nil {
		return err
	}
	for _, replacement := range b.Replacements {
		if err := replacement.validate(); err != nil {
			return err
		}
	}
	if err := b.Language.validate(); err != nil {
		return err
	}
	if err := validatePackageArgv(b.PackageArgv); err != nil {
		return err
	}
	return validateModuleArgv(b.ModuleArgv)
}

// BuildInputs binds advisory material, original affected indices, the frozen
// branch universe, serviced keys and exact typed lookup keys.
type BuildInputs struct {
	AdvisoryDigest          string      `json:"advisory_digest"`
	ReviewedMaterialDigests []string    `json:"reviewed_material_digests"`
	AffectedIndices         []int       `json:"affected_indices"`
	BranchUniverse          []BranchKey `json:"branch_universe"`
	ServicedKeys            []BranchKey `json:"serviced_keys"`
	LookupKeys              []LookupKey `json:"lookup_keys"`
}

func (i BuildInputs) validate() error {
	if err := validDigest("advisory_digest", i.AdvisoryDigest); err != nil {
		return err
	}
	if err := checkSortedUniqueStrings("reviewed_material_digests", i.ReviewedMaterialDigests, false); err != nil {
		return err
	}
	for _, digest := range i.ReviewedMaterialDigests {
		if err := validDigest("reviewed material digest", digest); err != nil {
			return err
		}
	}
	if err := checkSortedUniqueInts("affected_indices", i.AffectedIndices, false); err != nil {
		return err
	}
	for _, index := range i.AffectedIndices {
		if index < 0 {
			return fmt.Errorf("affected_indices must not be negative")
		}
	}
	if err := checkSortedUnique("branch_universe", i.BranchUniverse, branchKeyLess, false); err != nil {
		return err
	}
	for _, branch := range i.BranchUniverse {
		if err := branch.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("serviced_keys", i.ServicedKeys, branchKeyLess, false); err != nil {
		return err
	}
	universe := make(map[BranchKey]bool, len(i.BranchUniverse))
	for _, branch := range i.BranchUniverse {
		universe[branch] = true
	}
	for _, branch := range i.ServicedKeys {
		if err := branch.validate(); err != nil {
			return err
		}
		if !universe[branch] {
			return fmt.Errorf("serviced branch is not in the frozen universe")
		}
	}
	if err := checkSortedUnique("lookup_keys", i.LookupKeys, lookupKeyLess, false); err != nil {
		return err
	}
	for _, key := range i.LookupKeys {
		if err := key.validate(); err != nil {
			return err
		}
	}
	return nil
}

// OperationBuildPins binds the reviewed operation requirement pins.
type OperationBuildPins struct {
	RequirementHashes []string `json:"requirement_hashes"`
}

func (p OperationBuildPins) validate() error {
	if err := checkSortedUniqueStrings("requirement_hashes", p.RequirementHashes, false); err != nil {
		return err
	}
	for _, hash := range p.RequirementHashes {
		if err := validDigest("requirement hash", hash); err != nil {
			return err
		}
	}
	return nil
}

// LauncherBuildPins binds the reviewed launcher authority pins.
type LauncherBuildPins struct {
	AuthorityDigest string `json:"authority_digest"`
	CatalogueDigest string `json:"catalogue_digest"`
}

func (p LauncherBuildPins) validate() error {
	if err := validDigest("authority_digest", p.AuthorityDigest); err != nil {
		return err
	}
	return validDigest("catalogue_digest", p.CatalogueDigest)
}

// BuildRequest is the exact pass-one request.
type BuildRequest struct {
	Schema        string              `json:"schema"`
	Variant       Variant             `json:"variant"`
	Observation   ObservationIdentity `json:"observation"`
	PolicyEpoch   string              `json:"policy_epoch"`
	Case          BuildCaseScope      `json:"case"`
	Configuration ConfigurationPolicy `json:"configuration"`
	Root          BuildRoot           `json:"root"`
	Build         ExpectedBuild       `json:"build"`
	Inputs        BuildInputs         `json:"inputs"`
	Operation     *OperationBuildPins `json:"operation,omitempty"`
	Launcher      *LauncherBuildPins  `json:"launcher,omitempty"`
}

func (r BuildRequest) validate() error {
	if r.Schema != SchemaBuildRequest {
		return fmt.Errorf("unsupported build request schema %q", r.Schema)
	}
	if err := r.Variant.validate(); err != nil {
		return err
	}
	if err := r.Observation.validate(); err != nil {
		return err
	}
	if err := validText("policy_epoch", r.PolicyEpoch, 128); err != nil {
		return err
	}
	if err := r.Case.validate(); err != nil {
		return err
	}
	if err := r.Configuration.validate(); err != nil {
		return err
	}
	if err := r.Root.validate(); err != nil {
		return err
	}
	if err := r.Build.validate(); err != nil {
		return err
	}
	if err := r.Inputs.validate(); err != nil {
		return err
	}
	switch r.Variant {
	case VariantOperation:
		if r.Operation == nil || r.Launcher != nil {
			return fmt.Errorf("operation variant requires exactly the operation body")
		}
		return r.Operation.validate()
	case VariantLauncher:
		if r.Launcher == nil || r.Operation != nil {
			return fmt.Errorf("launcher variant requires exactly the launcher body")
		}
		return r.Launcher.validate()
	}
	return nil
}

// StreamMeasurement binds a raw private stream without carrying its bytes.
type StreamMeasurement struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

func (s StreamMeasurement) validate() error {
	if err := validDigest("stream digest", s.Digest); err != nil {
		return err
	}
	if s.Size < 0 {
		return fmt.Errorf("stream size must not be negative")
	}
	return nil
}

// StdlibSelection binds the selected stdlib identity and its private stream.
type StdlibSelection struct {
	BuildIdentity string            `json:"build_identity"`
	Stream        StreamMeasurement `json:"stream"`
}

func (s StdlibSelection) validate() error {
	if err := validDigest("stdlib build identity", s.BuildIdentity); err != nil {
		return err
	}
	return s.Stream.validate()
}

// TableKind is the closed set of pass-one and pass-two authenticated tables.
type TableKind string

const (
	TableSelectedModules       TableKind = "selected_modules"
	TableSelectedModulePaths   TableKind = "selected_module_paths"
	TablePackages              TableKind = "packages"
	TableSelectedFiles         TableKind = "selected_files"
	TableRootedOwnersDeclared  TableKind = "rooted_owners_declared"
	TableRootedOwnersEffective TableKind = "rooted_owners_effective"
	TableRootEvents            TableKind = "root_events"
	TableUnitEvents            TableKind = "unit_events"
)

func (t TableKind) validate() error {
	switch t {
	case TableSelectedModules, TableSelectedModulePaths, TablePackages, TableSelectedFiles,
		TableRootedOwnersDeclared, TableRootedOwnersEffective, TableRootEvents, TableUnitEvents:
		return nil
	default:
		return fmt.Errorf("unknown table kind %q", t)
	}
}

// TableCommitment commits to one complete indexed table. Root is a SHA-256
// hex digest with the table domain; count includes every row, including rows
// with no requested opening.
type TableCommitment struct {
	Table TableKind `json:"table"`
	Root  string    `json:"root"`
	Count int       `json:"count"`
}

func (c TableCommitment) validate() error {
	if err := c.Table.validate(); err != nil {
		return err
	}
	if err := validDigest("table root", c.Root); err != nil {
		return err
	}
	if c.Count < 0 {
		return fmt.Errorf("table count must not be negative")
	}
	if c.Count > maxTableLeaves {
		return fmt.Errorf("table count %d exceeds the supported maximum of %d", c.Count, maxTableLeaves)
	}
	return nil
}

func (c TableCommitment) validateFor(table TableKind) error {
	if err := c.validate(); err != nil {
		return err
	}
	if c.Table != table {
		return fmt.Errorf("table commitment is %q, want %q", c.Table, table)
	}
	return nil
}

// ValidateUnitEvents validates one complete signed unit-event commitment. It
// is used by verifier configuration parsing; the zero value is not a valid
// commitment and callers that allow an absent approved body commitment must
// test for it separately.
func (c TableCommitment) ValidateUnitEvents() error {
	if err := c.validateFor(TableUnitEvents); err != nil {
		return err
	}
	return validateCensusEventCommitment(c)
}

// BuildSelectionTables is the complete pass-one table set.
type BuildSelectionTables struct {
	SelectedModules       TableCommitment `json:"selected_modules"`
	SelectedModulePaths   TableCommitment `json:"selected_module_paths"`
	Packages              TableCommitment `json:"packages"`
	SelectedFiles         TableCommitment `json:"selected_files"`
	RootedOwnersDeclared  TableCommitment `json:"rooted_owners_declared"`
	RootedOwnersEffective TableCommitment `json:"rooted_owners_effective"`
}

func (t BuildSelectionTables) validate() error {
	if err := t.SelectedModules.validateFor(TableSelectedModules); err != nil {
		return err
	}
	if err := t.SelectedModulePaths.validateFor(TableSelectedModulePaths); err != nil {
		return err
	}
	if err := t.Packages.validateFor(TablePackages); err != nil {
		return err
	}
	if err := t.SelectedFiles.validateFor(TableSelectedFiles); err != nil {
		return err
	}
	if err := t.RootedOwnersDeclared.validateFor(TableRootedOwnersDeclared); err != nil {
		return err
	}
	return t.RootedOwnersEffective.validateFor(TableRootedOwnersEffective)
}

// CompleteSelection is the signed complete pass-one measurement.
type CompleteSelection struct {
	Tables        BuildSelectionTables `json:"tables"`
	Stdlib        StdlibSelection      `json:"stdlib"`
	PackageStream StreamMeasurement    `json:"package_stream"`
	ModuleStream  StreamMeasurement    `json:"module_stream"`
}

func (s CompleteSelection) validate() error {
	if err := s.Tables.validate(); err != nil {
		return err
	}
	if err := s.Stdlib.validate(); err != nil {
		return err
	}
	if err := s.PackageStream.validate(); err != nil {
		return err
	}
	return s.ModuleStream.validate()
}

// BuildOutcome is the signed pass-one outcome.
type BuildOutcome string

const (
	BuildComplete BuildOutcome = "complete"
	BuildGap      BuildOutcome = "gap"
)

func (o BuildOutcome) validate() error {
	switch o {
	case BuildComplete, BuildGap:
		return nil
	default:
		return fmt.Errorf("unknown build outcome %q", o)
	}
}

// GapSelection carries typed residuals. It has no complete roots and no
// usable openings.
type GapSelection struct {
	Residuals []Residual `json:"residuals"`
}

func (g GapSelection) validate() error {
	if len(g.Residuals) == 0 {
		return fmt.Errorf("gap selection requires at least one residual")
	}
	return validateResiduals(g.Residuals)
}

// BuildStatement is the authority-signed pass-one selection statement.
type BuildStatement struct {
	Variant             Variant             `json:"variant"`
	RequestDigest       string              `json:"request_digest"`
	Observation         ObservationIdentity `json:"observation"`
	TrustEpoch          string              `json:"trust_epoch"`
	KeyID               string              `json:"key_id"`
	Semantics           string              `json:"semantics"`
	MeasuredBuildDigest string              `json:"measured_build_digest"`
	InputDigest         string              `json:"input_digest"`
	Outcome             BuildOutcome        `json:"outcome"`
	Complete            *CompleteSelection  `json:"complete,omitempty"`
	Gap                 *GapSelection       `json:"gap,omitempty"`
}

func (s BuildStatement) validate() error {
	if err := s.Variant.validate(); err != nil {
		return err
	}
	if err := validDigest("request_digest", s.RequestDigest); err != nil {
		return err
	}
	if err := s.Observation.validate(); err != nil {
		return err
	}
	if err := validText("trust_epoch", s.TrustEpoch, 128); err != nil {
		return err
	}
	if err := validToken("key_id", s.KeyID, 128); err != nil {
		return err
	}
	if s.Semantics != SelectionSemantics {
		return fmt.Errorf("unsupported selection semantics %q", s.Semantics)
	}
	if err := validDigest("measured_build_digest", s.MeasuredBuildDigest); err != nil {
		return err
	}
	if err := validDigest("input_digest", s.InputDigest); err != nil {
		return err
	}
	if err := s.Outcome.validate(); err != nil {
		return err
	}
	switch s.Outcome {
	case BuildComplete:
		if s.Complete == nil || s.Gap != nil {
			return fmt.Errorf("complete statement requires exactly the complete body")
		}
		return s.Complete.validate()
	case BuildGap:
		if s.Gap == nil || s.Complete != nil {
			return fmt.Errorf("gap statement requires exactly the gap body")
		}
		return s.Gap.validate()
	}
	return nil
}

// OpeningKind is the closed opening shape.
type OpeningKind string

const (
	OpeningMembership    OpeningKind = "membership"
	OpeningNonmembership OpeningKind = "nonmembership"
	OpeningComplete      OpeningKind = "complete"
)

func (k OpeningKind) validate() error {
	switch k {
	case OpeningMembership, OpeningNonmembership, OpeningComplete:
		return nil
	default:
		return fmt.Errorf("unknown opening kind %q", k)
	}
}

// ByteSpan is an exact half-open byte span.
type ByteSpan struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

func (s ByteSpan) validate() error {
	if s.Start < 0 || s.End < s.Start {
		return fmt.Errorf("invalid byte span [%d,%d)", s.Start, s.End)
	}
	return nil
}

func (s ByteSpan) validateNonEmpty(name string) error {
	if err := s.validate(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if s.End == s.Start {
		return fmt.Errorf("%s must not be empty", name)
	}
	return nil
}

// SelectedFileBinding binds one selected file digest without its bytes.
type SelectedFileBinding struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

func (f SelectedFileBinding) validate() error {
	if err := validRelativePath("selected file path", f.Path); err != nil {
		return err
	}
	return validDigest("selected file digest", f.Digest)
}

// RootIdentityLess is the wire's canonical root ordering. Producers that sign
// a commitment table must use this exact order.
func RootIdentityLess(a, b RootIdentity) bool { return rootIdentityKey(a) < rootIdentityKey(b) }

// UnitIDLess is the wire's canonical unit ordering. Producers that sign a unit
// table must use this exact order.
func UnitIDLess(a, b UnitID) bool { return unitIDLess(a, b) }

// SelectedFileBindingLess is the wire's canonical selected-file ordering.
func SelectedFileBindingLess(a, b SelectedFileBinding) bool {
	return selectedFileBindingKey(a) < selectedFileBindingKey(b)
}

func selectedFileBindingKey(f SelectedFileBinding) string {
	return f.Path + "\x00" + f.Digest
}

// FileOrigin is the closed selected-file provenance.
type FileOrigin string

const (
	FileOriginWorkspace    FileOrigin = "workspace"
	FileOriginModule       FileOrigin = "module"
	FileOriginLocalReplace FileOrigin = "local_replace"
	FileOriginStdlib       FileOrigin = "stdlib"
	FileOriginEmbed        FileOrigin = "embed"
)

func (o FileOrigin) validate() error {
	switch o {
	case FileOriginWorkspace, FileOriginModule, FileOriginLocalReplace, FileOriginStdlib, FileOriginEmbed:
		return nil
	default:
		return fmt.Errorf("unknown file origin %q", o)
	}
}

// SelectedModuleRow is one selected module coordinate and its authenticated
// material identities. A mod-only dependency is selected by the build graph
// but owns no selected package, so its go.mod is the only material that can be
// authenticated; it must not claim a ZIP or directory identity.
type SelectedModuleRow struct {
	PathIndex        int    `json:"path_index"`
	Path             string `json:"path"`
	Version          string `json:"version,omitempty"`
	Main             bool   `json:"main"`
	ModOnly          bool   `json:"mod_only,omitempty"`
	DeclaredPath     string `json:"declared_path,omitempty"`
	DeclaredVersion  string `json:"declared_version,omitempty"`
	EffectivePath    string `json:"effective_path"`
	EffectiveVersion string `json:"effective_version,omitempty"`
	GoModDigest      string `json:"go_mod_digest"`
	ZipDigest        string `json:"zip_digest,omitempty"`
	DirDigest        string `json:"dir_digest,omitempty"`
}

func (r SelectedModuleRow) validate() error {
	if r.PathIndex < 0 {
		return fmt.Errorf("selected module path index must not be negative")
	}
	if err := validModulePath("module path", r.Path); err != nil {
		return err
	}
	if err := validModuleVersion("module version", r.Version); err != nil {
		return err
	}
	if err := validModulePath("effective module path", r.EffectivePath); err != nil {
		return err
	}
	if err := validModuleVersion("effective module version", r.EffectiveVersion); err != nil {
		return err
	}
	if r.DeclaredPath != "" {
		if err := validModulePath("declared module path", r.DeclaredPath); err != nil {
			return err
		}
	}
	if r.DeclaredVersion != "" {
		if err := validModuleVersion("declared module version", r.DeclaredVersion); err != nil {
			return err
		}
	}
	if err := validDigest("go_mod_digest", r.GoModDigest); err != nil {
		return err
	}
	if r.Main {
		if r.Version != "" || r.ZipDigest != "" || r.DirDigest != "" || r.ModOnly {
			return fmt.Errorf("main module must not carry a version, ZIP, directory or mod-only identity")
		}
	} else {
		if r.Version == "" {
			return fmt.Errorf("dependency module requires a version")
		}
		if r.ModOnly {
			if r.ZipDigest != "" || r.DirDigest != "" {
				return fmt.Errorf("mod-only dependency must not carry a ZIP or directory identity")
			}
		} else if r.ZipDigest == "" && r.DirDigest == "" {
			return fmt.Errorf("dependency module requires an authenticated ZIP or directory identity")
		}
	}
	if r.ZipDigest != "" {
		if err := validDigest("zip_digest", r.ZipDigest); err != nil {
			return err
		}
	}
	if r.DirDigest != "" {
		if err := validDigest("dir_digest", r.DirDigest); err != nil {
			return err
		}
	}
	return nil
}

// Row-key projections intentionally match lookupKeyProjection. A table is
// ordered by exact lookup key, not by every value carried in the row.
func selectedModuleKey(r SelectedModuleRow) string { return r.Path }

// SelectedModulePathRow is the exact module-path index row.
type SelectedModulePathRow struct {
	PathIndex int    `json:"path_index"`
	Path      string `json:"path"`
}

func (r SelectedModulePathRow) validate() error {
	if r.PathIndex < 0 {
		return fmt.Errorf("selected module path index must not be negative")
	}
	return validModulePath("selected module path", r.Path)
}

func selectedModulePathKey(r SelectedModulePathRow) string { return r.Path }

// PackageRow is one selected package/import row plus its selected owner.
type PackageRow struct {
	ImportPath string `json:"import_path"`
	Owner      string `json:"owner"`
	Name       string `json:"name"`
	Standard   bool   `json:"standard"`
}

func (r PackageRow) validate() error {
	if err := validImportPath("package import path", r.ImportPath); err != nil {
		return err
	}
	if err := validText("package owner", r.Owner, 512); err != nil {
		return err
	}
	if r.Standard {
		if r.Owner != "std" {
			return fmt.Errorf("standard package owner must be %q", "std")
		}
	} else if err := validModulePath("package owner", r.Owner); err != nil {
		return err
	}
	return validIdentifier("package name", r.Name)
}

func packageRowKey(r PackageRow) string { return r.ImportPath }

// SelectedFileRow is one selected file with typed origin, relative path,
// digest and size.
type SelectedFileRow struct {
	Package string     `json:"package"`
	Origin  FileOrigin `json:"origin"`
	Path    string     `json:"path"`
	Digest  string     `json:"digest"`
	Size    int64      `json:"size"`
}

func (r SelectedFileRow) validate() error {
	if err := validImportPath("file package", r.Package); err != nil {
		return err
	}
	if err := r.Origin.validate(); err != nil {
		return err
	}
	if err := validRelativePath("file path", r.Path); err != nil {
		return err
	}
	if err := validDigest("file digest", r.Digest); err != nil {
		return err
	}
	if r.Size < 0 {
		return fmt.Errorf("file size must not be negative")
	}
	return nil
}

func selectedFileRowKey(r SelectedFileRow) string {
	return r.Package + "\x00" + r.Path
}

// OwnerPackageRef is one package linked to an owner module.
type OwnerPackageRef struct {
	ImportPath string `json:"import_path"`
	Name       string `json:"name"`
}

func (p OwnerPackageRef) validate() error {
	if err := validImportPath("owner package import path", p.ImportPath); err != nil {
		return err
	}
	return validIdentifier("owner package name", p.Name)
}

func ownerPackageLess(a, b OwnerPackageRef) bool { return a.ImportPath < b.ImportPath }

// OwnerCoordinate is one declared or effective module coordinate.
type OwnerCoordinate struct {
	Declared bool   `json:"declared"`
	Path     string `json:"path"`
	Version  string `json:"version,omitempty"`
}

func (c OwnerCoordinate) validate() error {
	if err := validModulePath("owner coordinate path", c.Path); err != nil {
		return err
	}
	return validModuleVersion("owner coordinate version", c.Version)
}

func ownerCoordinateLess(a, b OwnerCoordinate) bool {
	if a.Declared != b.Declared {
		// false sorts before true.
		return !a.Declared
	}
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	return a.Version < b.Version
}

func ownerCoordinateKey(c OwnerCoordinate) string {
	return fmt.Sprintf("%t\x00%s\x00%s", c.Declared, c.Path, c.Version)
}

// OwnerIndexRow is one exact module-path key with typed package and
// coordinate records.
type OwnerIndexRow struct {
	ModulePath  string            `json:"module_path"`
	Packages    []OwnerPackageRef `json:"packages"`
	Coordinates []OwnerCoordinate `json:"coordinates"`
}

func (r OwnerIndexRow) validate() error {
	if err := validModulePath("owner module path", r.ModulePath); err != nil {
		return err
	}
	if err := checkSortedUnique("owner packages", r.Packages, ownerPackageLess, false); err != nil {
		return err
	}
	for _, pkg := range r.Packages {
		if err := pkg.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("owner coordinates", r.Coordinates, ownerCoordinateLess, true); err != nil {
		return err
	}
	for _, coordinate := range r.Coordinates {
		if err := coordinate.validate(); err != nil {
			return err
		}
	}
	return nil
}

func ownerIndexRowKey(r OwnerIndexRow) string { return r.ModulePath }

// EventKind is the closed pass-two event vocabulary.
type EventKind string

const (
	EventRootInitializer      EventKind = "root_initializer"
	EventControlFlowSuccessor EventKind = "control_flow_successor"
	EventCall                 EventKind = "call"
	EventDispatch             EventKind = "dispatch"
	EventCallableBinding      EventKind = "callable_binding"
	EventCallbackRegistration EventKind = "callback_registration"
	EventCallbackExecution    EventKind = "callback_execution"
	EventSchedule             EventKind = "schedule"
	EventWrite                EventKind = "write"
	EventEscape               EventKind = "escape"
	EventInvalidation         EventKind = "invalidation"
	EventUnsupportedTransfer  EventKind = "unsupported_transfer"
)

func (k EventKind) validate() error {
	switch k {
	case EventRootInitializer, EventControlFlowSuccessor, EventCall, EventDispatch,
		EventCallableBinding, EventCallbackRegistration, EventCallbackExecution,
		EventSchedule, EventWrite, EventEscape, EventInvalidation, EventUnsupportedTransfer:
		return nil
	default:
		return fmt.Errorf("unknown event kind %q", k)
	}
}

// EdgeKind is the closed control-flow edge vocabulary.
type EdgeKind string

const (
	EdgeBranchTrue    EdgeKind = "branch_true"
	EdgeBranchFalse   EdgeKind = "branch_false"
	EdgeUnconditional EdgeKind = "unconditional"
	EdgePanic         EdgeKind = "panic"
	EdgeDefer         EdgeKind = "defer"
	EdgeGo            EdgeKind = "go"
	EdgeReturn        EdgeKind = "return"
)

func (k EdgeKind) validate() error {
	switch k {
	case EdgeBranchTrue, EdgeBranchFalse, EdgeUnconditional, EdgePanic, EdgeDefer, EdgeGo, EdgeReturn:
		return nil
	default:
		return fmt.Errorf("unknown edge kind %q", k)
	}
}

// CallKind is the closed call/dispatch vocabulary. None is used by a unit that
// is not a call site.
type CallKind string

const (
	CallKindNone          CallKind = "none"
	CallKindStatic        CallKind = "static"
	CallKindMethod        CallKind = "method"
	CallKindInterface     CallKind = "interface"
	CallKindFunctionValue CallKind = "function_value"
	CallKindReflect       CallKind = "reflect"
	CallKindCallback      CallKind = "callback"
	CallKindReturn        CallKind = "return"
	CallKindUnknown       CallKind = "unknown"
)

func (k CallKind) validate() error {
	switch k {
	case CallKindNone, CallKindStatic, CallKindMethod, CallKindInterface,
		CallKindFunctionValue, CallKindReflect, CallKindCallback, CallKindReturn,
		CallKindUnknown:
		return nil
	default:
		return fmt.Errorf("unknown call kind %q", k)
	}
}

// ScheduleMode distinguishes go from defer scheduling.
type ScheduleMode string

const (
	ScheduleGo    ScheduleMode = "go"
	ScheduleDefer ScheduleMode = "defer"
)

func (m ScheduleMode) validate() error {
	switch m {
	case ScheduleGo, ScheduleDefer:
		return nil
	default:
		return fmt.Errorf("unknown schedule mode %q", m)
	}
}

// WriteKind is the closed write vocabulary.
type WriteKind string

const (
	WriteDirect  WriteKind = "direct"
	WriteField   WriteKind = "field"
	WriteGlobal  WriteKind = "global"
	WritePointer WriteKind = "pointer"
	WriteUnknown WriteKind = "unknown"
)

func (k WriteKind) validate() error {
	switch k {
	case WriteDirect, WriteField, WriteGlobal, WritePointer, WriteUnknown:
		return nil
	default:
		return fmt.Errorf("unknown write kind %q", k)
	}
}

// EscapeDestination is the closed escape destination vocabulary.
type EscapeDestination string

const (
	EscapeHeap    EscapeDestination = "heap"
	EscapeGlobal  EscapeDestination = "global"
	EscapeCall    EscapeDestination = "call"
	EscapeReturn  EscapeDestination = "return"
	EscapeUnknown EscapeDestination = "unknown"
)

func (d EscapeDestination) validate() error {
	switch d {
	case EscapeHeap, EscapeGlobal, EscapeCall, EscapeReturn, EscapeUnknown:
		return nil
	default:
		return fmt.Errorf("unknown escape destination %q", d)
	}
}

// InvalidationReason is the closed invalidation vocabulary.
type InvalidationReason string

const (
	InvalidationWrite   InvalidationReason = "write"
	InvalidationAlias   InvalidationReason = "alias"
	InvalidationUnknown InvalidationReason = "unknown"
)

func (r InvalidationReason) validate() error {
	switch r {
	case InvalidationWrite, InvalidationAlias, InvalidationUnknown:
		return nil
	default:
		return fmt.Errorf("unknown invalidation reason %q", r)
	}
}

// UnsupportedReason is the closed unsupported-transfer vocabulary. An
// unsupported transfer is an explicit event, never an omitted event.
type UnsupportedReason string

const (
	UnsupportedReflection         UnsupportedReason = "reflection"
	UnsupportedNative             UnsupportedReason = "native"
	UnsupportedPlugin             UnsupportedReason = "plugin"
	UnsupportedDynamicDispatch    UnsupportedReason = "dynamic_dispatch"
	UnsupportedUnresolvedCallback UnsupportedReason = "unresolved_callback"
	UnsupportedUnknownWriter      UnsupportedReason = "unknown_writer"
	UnsupportedUnknownGuard       UnsupportedReason = "unknown_guard"
	UnsupportedTransfer           UnsupportedReason = "unsupported_transfer"
)

func (r UnsupportedReason) validate() error {
	switch r {
	case UnsupportedReflection, UnsupportedNative, UnsupportedPlugin, UnsupportedDynamicDispatch,
		UnsupportedUnresolvedCallback, UnsupportedUnknownWriter, UnsupportedUnknownGuard, UnsupportedTransfer:
		return nil
	default:
		return fmt.Errorf("unknown unsupported reason %q", r)
	}
}

// SymbolRef names one exact package/member with pointer/value distinction.
type SymbolRef struct {
	Package  string `json:"package"`
	Receiver string `json:"receiver,omitempty"`
	Pointer  bool   `json:"pointer"`
	Member   string `json:"member"`
}

func (s SymbolRef) validate() error {
	if err := validImportPath("symbol package", s.Package); err != nil {
		return err
	}
	if s.Receiver != "" {
		if err := validIdentifier("symbol receiver", s.Receiver); err != nil {
			return err
		}
	} else if s.Pointer {
		return fmt.Errorf("pointer symbol requires a declared receiver")
	}
	return validIdentifier("symbol member", s.Member)
}

func symbolRefLess(a, b SymbolRef) bool {
	if a.Package != b.Package {
		return a.Package < b.Package
	}
	if a.Receiver != b.Receiver {
		return a.Receiver < b.Receiver
	}
	if a.Pointer != b.Pointer {
		return !a.Pointer
	}
	return a.Member < b.Member
}

func symbolRefKey(s SymbolRef) string {
	return fmt.Sprintf("%s\x00%s\x00%t\x00%s", s.Package, s.Receiver, s.Pointer, s.Member)
}

// OperationSelector binds one declared operation receiver/member selector.
type OperationSelector struct {
	Package  string `json:"package"`
	Receiver string `json:"receiver"`
	Pointer  bool   `json:"pointer"`
	Member   string `json:"member"`
}

func (s OperationSelector) validate() error {
	if err := validImportPath("operation package", s.Package); err != nil {
		return err
	}
	if err := validIdentifier("operation receiver", s.Receiver); err != nil {
		return err
	}
	return validIdentifier("operation member", s.Member)
}

func operationSelectorLess(a, b OperationSelector) bool {
	if a.Package != b.Package {
		return a.Package < b.Package
	}
	if a.Receiver != b.Receiver {
		return a.Receiver < b.Receiver
	}
	if a.Pointer != b.Pointer {
		return !a.Pointer
	}
	return a.Member < b.Member
}

// LauncherCatalogueRow is one exact reviewed launcher catalogue entry.
type LauncherCatalogueRow struct {
	Package  string `json:"package"`
	Receiver string `json:"receiver,omitempty"`
	Pointer  bool   `json:"pointer"`
	Member   string `json:"member"`
}

func (s LauncherCatalogueRow) validate() error {
	return SymbolRef{
		Package: s.Package, Receiver: s.Receiver, Pointer: s.Pointer, Member: s.Member,
	}.validate()
}

func launcherCatalogueLess(a, b LauncherCatalogueRow) bool {
	return symbolRefLess(symbolRef(a), symbolRef(b))
}

func symbolRef(row LauncherCatalogueRow) SymbolRef {
	return SymbolRef(row)
}

// UnitKind distinguishes a function unit from a call site.
type UnitKind string

const (
	UnitFunction UnitKind = "unit"
	UnitSite     UnitKind = "site"
)

func (k UnitKind) validate() error {
	switch k {
	case UnitFunction, UnitSite:
		return nil
	default:
		return fmt.Errorf("unknown unit kind %q", k)
	}
}

// DeclarationRef binds one declaration symbol and byte span.
type DeclarationRef struct {
	Symbol string   `json:"symbol"`
	Span   ByteSpan `json:"span"`
}

func (d DeclarationRef) validate() error {
	if err := validIdentifier("declaration symbol", d.Symbol); err != nil {
		return err
	}
	return d.Span.validateNonEmpty("declaration span")
}

// UnitID binds a unit or site to its selected file digest, span, owner,
// declaration, receiver and call kind.
type UnitID struct {
	Kind        UnitKind            `json:"kind"`
	Package     string              `json:"package"`
	Owner       string              `json:"owner"`
	File        SelectedFileBinding `json:"file"`
	Declaration DeclarationRef      `json:"declaration"`
	SiteSpan    *ByteSpan           `json:"site_span,omitempty"`
	Receiver    string              `json:"receiver,omitempty"`
	CallKind    CallKind            `json:"call_kind"`
}

func (u UnitID) validate() error {
	if err := u.Kind.validate(); err != nil {
		return err
	}
	if err := validImportPath("unit package", u.Package); err != nil {
		return err
	}
	if err := validText("unit owner", u.Owner, 512); err != nil {
		return err
	}
	if u.Owner != "std" {
		if err := validModulePath("unit owner", u.Owner); err != nil {
			return err
		}
	}
	if err := u.File.validate(); err != nil {
		return err
	}
	if err := u.Declaration.validate(); err != nil {
		return err
	}
	switch u.Kind {
	case UnitSite:
		if u.SiteSpan == nil {
			return fmt.Errorf("unit site requires an exact site_span")
		}
		if err := u.SiteSpan.validateNonEmpty("unit site_span"); err != nil {
			return err
		}
	case UnitFunction:
		if u.SiteSpan != nil {
			return fmt.Errorf("unit function must not carry a site_span")
		}
	}
	if u.Receiver != "" {
		if err := validIdentifier("unit receiver", u.Receiver); err != nil {
			return err
		}
	}
	return u.CallKind.validate()
}

func unitIDKey(u UnitID) string {
	siteStart, siteEnd := -1, -1
	if u.SiteSpan != nil {
		siteStart, siteEnd = u.SiteSpan.Start, u.SiteSpan.End
	}
	return strings.Join([]string{
		string(u.Kind), u.Package, u.Owner, selectedFileBindingKey(u.File),
		u.Declaration.Symbol, fmt.Sprintf("%d", u.Declaration.Span.Start),
		fmt.Sprintf("%d", u.Declaration.Span.End),
		fmt.Sprintf("%d", siteStart), fmt.Sprintf("%d", siteEnd),
		u.Receiver, string(u.CallKind),
	}, "\x00")
}

// RootEntryKind is the closed census root vocabulary.
type RootEntryKind string

const (
	RootInitializer RootEntryKind = "initializer"
	RootEntry       RootEntryKind = "entry"
	RootAPI         RootEntryKind = "api"
)

func (k RootEntryKind) validate() error {
	switch k {
	case RootInitializer, RootEntry, RootAPI:
		return nil
	default:
		return fmt.Errorf("unknown root entry kind %q", k)
	}
}

// RootIdentity binds one census root to its selected file and declaration.
type RootIdentity struct {
	Kind            RootEntryKind       `json:"kind"`
	Package         string              `json:"package"`
	Symbol          string              `json:"symbol"`
	Receiver        string              `json:"receiver,omitempty"`
	Entrypoint      string              `json:"entrypoint,omitempty"`
	File            SelectedFileBinding `json:"file"`
	DeclarationSpan ByteSpan            `json:"declaration_span"`
}

func (r RootIdentity) validate() error {
	if err := r.Kind.validate(); err != nil {
		return err
	}
	if err := validImportPath("root package", r.Package); err != nil {
		return err
	}
	if err := validIdentifier("root symbol", r.Symbol); err != nil {
		return err
	}
	if r.Receiver != "" {
		if err := validIdentifier("root receiver", r.Receiver); err != nil {
			return err
		}
	}
	if r.Entrypoint != "" {
		if err := validEntrypoint("root entrypoint", r.Entrypoint); err != nil {
			return err
		}
	}
	if err := r.File.validate(); err != nil {
		return err
	}
	return r.DeclarationSpan.validateNonEmpty("root declaration_span")
}

func rootIdentityKey(r RootIdentity) string {
	return strings.Join([]string{
		string(r.Kind), r.Package, r.Symbol, r.Receiver, r.Entrypoint,
		selectedFileBindingKey(r.File),
		fmt.Sprintf("%d", r.DeclarationSpan.Start), fmt.Sprintf("%d", r.DeclarationSpan.End),
	}, "\x00")
}

// ValueRef names one value identity for scheduling, writes and escapes.
type ValueRef struct {
	Unit   UnitID `json:"unit"`
	Symbol string `json:"symbol"`
	Field  string `json:"field,omitempty"`
}

func (v ValueRef) validate() error {
	if err := v.Unit.validate(); err != nil {
		return err
	}
	if err := validIdentifier("value symbol", v.Symbol); err != nil {
		return err
	}
	if v.Field != "" {
		return validIdentifier("value field", v.Field)
	}
	return nil
}

func validateOrderedValueRefs(name string, values []ValueRef) error {
	if values == nil {
		return fmt.Errorf("%s must be an array", name)
	}
	for _, value := range values {
		if err := value.validate(); err != nil {
			return err
		}
	}
	return nil
}

// TypedValueKind is the closed type of a signed guard/transfer value.
type TypedValueKind string

const (
	TypedValueBoolean TypedValueKind = "boolean"
	TypedValueString  TypedValueKind = "string"
	TypedValueInteger TypedValueKind = "integer"
)

func (k TypedValueKind) validate() error {
	switch k {
	case TypedValueBoolean, TypedValueString, TypedValueInteger:
		return nil
	default:
		return fmt.Errorf("unknown typed value kind %q", k)
	}
}

// TypedValue is one closed boolean, string-digest or integer fact. Exactly one
// member corresponds to kind; a pointer is used so false and zero are explicit.
// String facts are digest-bound and never carry their private bytes.
type TypedValue struct {
	Kind         TypedValueKind `json:"kind"`
	Boolean      *bool          `json:"boolean,omitempty"`
	StringDigest string         `json:"string_digest,omitempty"`
	Integer      *int64         `json:"integer,omitempty"`
}

func (v TypedValue) validate() error {
	if err := v.Kind.validate(); err != nil {
		return err
	}
	present := 0
	if v.Boolean != nil {
		present++
	}
	if v.StringDigest != "" {
		present++
	}
	if v.Integer != nil {
		present++
	}
	if present != 1 {
		return fmt.Errorf("typed value must carry exactly one typed member")
	}
	switch v.Kind {
	case TypedValueBoolean:
		if v.Boolean == nil || v.StringDigest != "" || v.Integer != nil {
			return fmt.Errorf("boolean typed value must carry only boolean")
		}
	case TypedValueString:
		if v.StringDigest == "" || v.Boolean != nil || v.Integer != nil {
			return fmt.Errorf("string typed value must carry only string_digest")
		}
		return validDigest("typed string digest", v.StringDigest)
	case TypedValueInteger:
		if v.Integer == nil || v.Boolean != nil || v.StringDigest != "" {
			return fmt.Errorf("integer typed value must carry only integer")
		}
	}
	return nil
}

// ValueSourceKind is the closed provenance of a transferred or written value.
type ValueSourceKind string

const (
	ValueSourceLiteral ValueSourceKind = "literal"
	ValueSourceCopy    ValueSourceKind = "copy"
	ValueSourceNegate  ValueSourceKind = "negate"
	ValueSourceUnknown ValueSourceKind = "unknown"
)

func (k ValueSourceKind) validate() error {
	switch k {
	case ValueSourceLiteral, ValueSourceCopy, ValueSourceNegate, ValueSourceUnknown:
		return nil
	default:
		return fmt.Errorf("unknown value source kind %q", k)
	}
}

// ValueSource binds a transferred value to a typed literal, a copied value, a
// negated value, or an explicit unknown.
type ValueSource struct {
	Kind    ValueSourceKind `json:"kind"`
	Literal *TypedValue     `json:"literal,omitempty"`
	Source  *ValueRef       `json:"source,omitempty"`
}

func (s ValueSource) validate() error {
	if err := s.Kind.validate(); err != nil {
		return err
	}
	switch s.Kind {
	case ValueSourceLiteral:
		if s.Literal == nil || s.Source != nil {
			return fmt.Errorf("literal value source requires only literal")
		}
		return s.Literal.validate()
	case ValueSourceCopy, ValueSourceNegate:
		if s.Source == nil || s.Literal != nil {
			return fmt.Errorf("%s value source requires only source", s.Kind)
		}
		return s.Source.validate()
	case ValueSourceUnknown:
		if s.Source != nil || s.Literal != nil {
			return fmt.Errorf("unknown value source must not carry literal or source")
		}
	}
	return nil
}

// ValueTransfer binds one target value to its signed initialization source.
type ValueTransfer struct {
	Target ValueRef    `json:"target"`
	Source ValueSource `json:"source"`
}

func (t ValueTransfer) validate() error {
	if err := t.Target.validate(); err != nil {
		return err
	}
	return t.Source.validate()
}

func validateOrderedValueTransfers(name string, transfers []ValueTransfer) error {
	if transfers == nil {
		return fmt.Errorf("%s must be an array", name)
	}
	for _, transfer := range transfers {
		if err := transfer.validate(); err != nil {
			return err
		}
	}
	return nil
}

// ValueOperand names one predicate value and whether the branch consumes its
// negation. The edge kind supplies the true/false branch polarity.
type ValueOperand struct {
	Value   ValueRef `json:"value"`
	Negated bool     `json:"negated"`
}

func (o ValueOperand) validate() error {
	return o.Value.validate()
}

func valueRefLess(a, b ValueRef) bool {
	if unitIDLess(a.Unit, b.Unit) {
		return true
	}
	if unitIDLess(b.Unit, a.Unit) {
		return false
	}
	if a.Symbol != b.Symbol {
		return a.Symbol < b.Symbol
	}
	return a.Field < b.Field
}

func valueRefKey(v ValueRef) string {
	return unitIDKey(v.Unit) + "\x00" + v.Symbol + "\x00" + v.Field
}

// WriteRef binds one write value to its site.
type WriteRef struct {
	Value ValueRef `json:"value"`
	Site  UnitID   `json:"site"`
}

func (w WriteRef) validate() error {
	if err := w.Value.validate(); err != nil {
		return err
	}
	return w.Site.validate()
}

func writeRefLess(a, b WriteRef) bool {
	if valueRefLess(a.Value, b.Value) {
		return true
	}
	if valueRefLess(b.Value, a.Value) {
		return false
	}
	return unitIDLess(a.Site, b.Site)
}

func writeRefKey(w WriteRef) string { return valueRefKey(w.Value) + "\x00" + unitIDKey(w.Site) }

// EdgeRef binds one exact control-flow edge.
type EdgeRef struct {
	From UnitID   `json:"from"`
	To   UnitID   `json:"to"`
	Kind EdgeKind `json:"kind"`
}

func (e EdgeRef) validate() error {
	if err := e.From.validate(); err != nil {
		return err
	}
	if err := e.To.validate(); err != nil {
		return err
	}
	return e.Kind.validate()
}

func edgeRefKey(e EdgeRef) string {
	return unitIDKey(e.From) + "\x00" + unitIDKey(e.To) + "\x00" + string(e.Kind)
}

// SuccessorEvent is one control-flow successor. Conditional edges carry the
// exact predicate value and whether its negation was consumed; the edge kind
// supplies the true/false branch polarity.
type SuccessorEvent struct {
	To        UnitID        `json:"to"`
	Edge      EdgeKind      `json:"edge"`
	Predicate *ValueOperand `json:"predicate,omitempty"`
}

func (e SuccessorEvent) validate() error {
	if err := e.To.validate(); err != nil {
		return err
	}
	if err := e.Edge.validate(); err != nil {
		return err
	}
	if e.Edge == EdgeBranchTrue || e.Edge == EdgeBranchFalse {
		if e.Predicate == nil {
			return fmt.Errorf("conditional successor requires a predicate value")
		}
		return e.Predicate.validate()
	}
	if e.Predicate != nil {
		return fmt.Errorf("nonconditional successor must not carry a predicate")
	}
	return nil
}

// FormalSlot maps one ordered argument source to a target declaration's
// zero-based formal parameter slot and the exact destination ValueRef a callee
// guard reads. The source is repeated so the mapping is explicit even when
// argument values are equal.
type FormalSlot struct {
	Source      ValueRef `json:"source"`
	Target      UnitID   `json:"target"`
	Slot        int      `json:"slot"`
	Destination ValueRef `json:"destination"`
}

func (s FormalSlot) validate() error {
	if err := s.Source.validate(); err != nil {
		return err
	}
	if err := s.Target.validate(); err != nil {
		return err
	}
	if s.Target.Kind != UnitFunction {
		return fmt.Errorf("formal slot target must be a declared function unit")
	}
	if s.Slot < 0 {
		return fmt.Errorf("formal slot index must not be negative")
	}
	if err := s.Destination.validate(); err != nil {
		return err
	}
	if unitIDKey(s.Destination.Unit) != unitIDKey(s.Target) {
		return fmt.Errorf("formal slot destination must belong to its target unit")
	}
	return nil
}

func formalDestinationKey(slot FormalSlot) string {
	return unitIDKey(slot.Target) + "\x00" + valueRefKey(slot.Destination)
}

// validateDispatchFormalSlots requires the complete cross product of ordered
// arguments and possible dispatch targets. Rows are argument-major: all
// targets for argument 0, then all targets for argument 1, and so on. A
// repeated source is therefore intentional when one argument reaches several
// implementations, and the duplicate check applies only to the same target
// formal receiving more than one argument.
func validateDispatchFormalSlots(slots []FormalSlot, arguments []ValueRef, targets []SymbolRef) error {
	if slots == nil {
		return fmt.Errorf("dispatch formal_slots must be an array")
	}
	if len(targets) == 0 {
		return fmt.Errorf("dispatch requires at least one target")
	}
	if len(slots) != len(arguments)*len(targets) {
		return fmt.Errorf("dispatch formal_slots must map every argument to every target exactly once")
	}
	seen := make(map[string]struct{}, len(slots))
	destinations := make(map[string]struct{}, len(slots))
	for argIndex, argument := range arguments {
		for targetIndex, target := range targets {
			slot := slots[argIndex*len(targets)+targetIndex]
			if err := slot.validate(); err != nil {
				return fmt.Errorf("dispatch formal slot for argument %d target %d: %w", argIndex, targetIndex, err)
			}
			if valueRefKey(slot.Source) != valueRefKey(argument) {
				return fmt.Errorf("dispatch formal slot source does not match argument %d", argIndex)
			}
			if !formalTargetMatchesSymbol(slot.Target, target) {
				return fmt.Errorf("dispatch formal slot target is not dispatch target %d", targetIndex)
			}
			destinationKey := formalDestinationKey(slot)
			if _, ok := destinations[destinationKey]; ok {
				return fmt.Errorf("dispatch formal slots bind more than one slot to the same destination")
			}
			destinations[destinationKey] = struct{}{}
			key := unitIDKey(slot.Target) + "\x00" + fmt.Sprintf("%d", slot.Slot)
			if _, ok := seen[key]; ok {
				return fmt.Errorf("dispatch formal slots contain a duplicate target/slot")
			}
			seen[key] = struct{}{}
		}
	}
	return nil
}

func validateFormalSlots(name string, slots []FormalSlot, arguments []ValueRef) error {
	if slots == nil {
		return fmt.Errorf("%s formal_slots must be an array", name)
	}
	if len(slots) != len(arguments) {
		return fmt.Errorf("%s formal_slots must map every ordered argument exactly once", name)
	}
	seen := make(map[string]struct{}, len(slots))
	destinations := make(map[string]struct{}, len(slots))
	for i, slot := range slots {
		if err := slot.validate(); err != nil {
			return err
		}
		if valueRefKey(slot.Source) != valueRefKey(arguments[i]) {
			return fmt.Errorf("%s formal slot source does not match argument %d", name, i)
		}
		destinationKey := formalDestinationKey(slot)
		if _, ok := destinations[destinationKey]; ok {
			return fmt.Errorf("%s formal slots bind more than one slot to the same destination", name)
		}
		destinations[destinationKey] = struct{}{}
		key := unitIDKey(slot.Target) + "\x00" + fmt.Sprintf("%d", slot.Slot)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("%s formal slots contain a duplicate target/slot", name)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func formalTargetMatchesSymbol(target UnitID, ref SymbolRef) bool {
	return target.Package == ref.Package &&
		target.Receiver == ref.Receiver &&
		target.Declaration.Symbol == ref.Member
}

// CallEvent is one direct call and its ordered argument transfers.
type CallEvent struct {
	Callee      SymbolRef    `json:"callee"`
	ReturnTo    UnitID       `json:"return_to"`
	Kind        CallKind     `json:"kind"`
	Arguments   []ValueRef   `json:"arguments"`
	FormalSlots []FormalSlot `json:"formal_slots"`
}

func (e CallEvent) validate() error {
	if err := e.Callee.validate(); err != nil {
		return err
	}
	if err := e.ReturnTo.validate(); err != nil {
		return err
	}
	if err := e.Kind.validate(); err != nil {
		return err
	}
	if err := validateOrderedValueRefs("call arguments", e.Arguments); err != nil {
		return err
	}
	if err := validateFormalSlots("call", e.FormalSlots, e.Arguments); err != nil {
		return err
	}
	for _, slot := range e.FormalSlots {
		if !formalTargetMatchesSymbol(slot.Target, e.Callee) {
			return fmt.Errorf("call formal slot target does not match callee")
		}
	}
	return nil
}

// DispatchEvent is one interface dispatch with its exact target set and
// ordered argument transfers.
type DispatchEvent struct {
	Method      string       `json:"method"`
	Targets     []SymbolRef  `json:"targets"`
	Arguments   []ValueRef   `json:"arguments"`
	FormalSlots []FormalSlot `json:"formal_slots"`
}

func (e DispatchEvent) validate() error {
	if err := validIdentifier("dispatch method", e.Method); err != nil {
		return err
	}
	if err := checkSortedUnique("dispatch targets", e.Targets, symbolRefLess, true); err != nil {
		return err
	}
	for _, target := range e.Targets {
		if err := target.validate(); err != nil {
			return err
		}
	}
	if err := validateOrderedValueRefs("dispatch arguments", e.Arguments); err != nil {
		return err
	}
	return validateDispatchFormalSlots(e.FormalSlots, e.Arguments, e.Targets)
}

// CallableEvent binds one callable value to its exact target.
type CallableEvent struct {
	Value  ValueRef  `json:"value"`
	Target SymbolRef `json:"target"`
}

func (e CallableEvent) validate() error {
	if err := e.Value.validate(); err != nil {
		return err
	}
	return e.Target.validate()
}

// CallbackEvent is one callback registration or execution and its ordered
// argument transfers.
type CallbackEvent struct {
	Registration UnitID       `json:"registration"`
	Value        ValueRef     `json:"value"`
	Target       UnitID       `json:"target"`
	Arguments    []ValueRef   `json:"arguments"`
	FormalSlots  []FormalSlot `json:"formal_slots"`
}

func (e CallbackEvent) validate() error {
	if err := e.Registration.validate(); err != nil {
		return err
	}
	if err := e.Value.validate(); err != nil {
		return err
	}
	if err := e.Target.validate(); err != nil {
		return err
	}
	if err := validateOrderedValueRefs("callback arguments", e.Arguments); err != nil {
		return err
	}
	if err := validateFormalSlots("callback", e.FormalSlots, e.Arguments); err != nil {
		return err
	}
	for _, slot := range e.FormalSlots {
		if unitIDKey(slot.Target) != unitIDKey(e.Target) {
			return fmt.Errorf("callback formal slot target does not match callback target")
		}
	}
	return nil
}

// ScheduleEvent distinguishes captured reads from later reads for go/defer.
type ScheduleEvent struct {
	Mode          ScheduleMode `json:"mode"`
	Call          UnitID       `json:"call"`
	CapturedReads []ValueRef   `json:"captured_reads"`
	LaterReads    []ValueRef   `json:"later_reads"`
}

func (e ScheduleEvent) validate() error {
	if err := e.Mode.validate(); err != nil {
		return err
	}
	if err := e.Call.validate(); err != nil {
		return err
	}
	if err := checkSortedUnique("captured reads", e.CapturedReads, valueRefLess, false); err != nil {
		return err
	}
	for _, read := range e.CapturedReads {
		if err := read.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("later reads", e.LaterReads, valueRefLess, false); err != nil {
		return err
	}
	for _, read := range e.LaterReads {
		if err := read.validate(); err != nil {
			return err
		}
	}
	return nil
}

// WriteEvent is one may-write effect and the signed source of the written
// value. Unknown is explicit and prevents an unsupported constant cut.
type WriteEvent struct {
	Target ValueRef    `json:"target"`
	Kind   WriteKind   `json:"kind"`
	Value  ValueSource `json:"value"`
}

func (e WriteEvent) validate() error {
	if err := e.Target.validate(); err != nil {
		return err
	}
	if err := e.Kind.validate(); err != nil {
		return err
	}
	return e.Value.validate()
}

// EscapeEvent is one may-escape effect.
type EscapeEvent struct {
	Value       ValueRef          `json:"value"`
	Destination EscapeDestination `json:"destination"`
}

func (e EscapeEvent) validate() error {
	if err := e.Value.validate(); err != nil {
		return err
	}
	return e.Destination.validate()
}

// InvalidationEvent is one value invalidation.
type InvalidationEvent struct {
	Value  ValueRef           `json:"value"`
	Reason InvalidationReason `json:"reason"`
}

func (e InvalidationEvent) validate() error {
	if err := e.Value.validate(); err != nil {
		return err
	}
	return e.Reason.validate()
}

// UnsupportedEvent is one explicit unsupported transfer.
type UnsupportedEvent struct {
	Reason UnsupportedReason `json:"reason"`
}

func (e UnsupportedEvent) validate() error { return e.Reason.validate() }

// RootEvent is one root/initializer event and its ordered initialization
// transfers.
type RootEvent struct {
	Root           RootIdentity    `json:"root"`
	Initialization []ValueTransfer `json:"initialization"`
}

func (e RootEvent) validate() error {
	if err := e.Root.validate(); err != nil {
		return err
	}
	return validateOrderedValueTransfers("root initialization", e.Initialization)
}

// EventRow is one indexed event in a complete root or unit bucket.
type EventRow struct {
	Index        int                `json:"index"`
	Kind         EventKind          `json:"kind"`
	Root         *RootEvent         `json:"root,omitempty"`
	Successor    *SuccessorEvent    `json:"successor,omitempty"`
	Call         *CallEvent         `json:"call,omitempty"`
	Dispatch     *DispatchEvent     `json:"dispatch,omitempty"`
	Callable     *CallableEvent     `json:"callable,omitempty"`
	Callback     *CallbackEvent     `json:"callback,omitempty"`
	Schedule     *ScheduleEvent     `json:"schedule,omitempty"`
	Write        *WriteEvent        `json:"write,omitempty"`
	Escape       *EscapeEvent       `json:"escape,omitempty"`
	Invalidation *InvalidationEvent `json:"invalidation,omitempty"`
	Unsupported  *UnsupportedEvent  `json:"unsupported,omitempty"`
}

func (e EventRow) validate() error {
	if e.Index < 0 {
		return fmt.Errorf("event index must not be negative")
	}
	if err := e.Kind.validate(); err != nil {
		return err
	}
	present := 0
	var bodyErr error
	if e.Root != nil {
		present++
		bodyErr = e.Root.validate()
	}
	if e.Successor != nil {
		present++
		bodyErr = e.Successor.validate()
	}
	if e.Call != nil {
		present++
		bodyErr = e.Call.validate()
	}
	if e.Dispatch != nil {
		present++
		bodyErr = e.Dispatch.validate()
	}
	if e.Callable != nil {
		present++
		bodyErr = e.Callable.validate()
	}
	if e.Callback != nil {
		present++
		bodyErr = e.Callback.validate()
	}
	if e.Schedule != nil {
		present++
		bodyErr = e.Schedule.validate()
	}
	if e.Write != nil {
		present++
		bodyErr = e.Write.validate()
	}
	if e.Escape != nil {
		present++
		bodyErr = e.Escape.validate()
	}
	if e.Invalidation != nil {
		present++
		bodyErr = e.Invalidation.validate()
	}
	if e.Unsupported != nil {
		present++
		bodyErr = e.Unsupported.validate()
	}
	if present != 1 {
		return fmt.Errorf("event %d must carry exactly one operand", e.Index)
	}
	switch e.Kind {
	case EventRootInitializer:
		if e.Root == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventControlFlowSuccessor:
		if e.Successor == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventCall:
		if e.Call == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventDispatch:
		if e.Dispatch == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventCallableBinding:
		if e.Callable == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventCallbackRegistration, EventCallbackExecution:
		if e.Callback == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventSchedule:
		if e.Schedule == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventWrite:
		if e.Write == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventEscape:
		if e.Escape == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventInvalidation:
		if e.Invalidation == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	case EventUnsupportedTransfer:
		if e.Unsupported == nil {
			return fmt.Errorf("event %d operand does not match kind %q", e.Index, e.Kind)
		}
	}
	return bodyErr
}

// RootCommitment binds a root identity to its complete event bucket.
type RootCommitment struct {
	Root   RootIdentity    `json:"root"`
	Events TableCommitment `json:"events"`
}

func (c RootCommitment) validate() error {
	if err := c.Root.validate(); err != nil {
		return err
	}
	return c.Events.validateFor(TableRootEvents)
}

// UnitCommitment binds a unit identity to its complete event bucket.
type UnitCommitment struct {
	Unit   UnitID          `json:"unit"`
	Events TableCommitment `json:"events"`
}

func (c UnitCommitment) validate() error {
	if err := c.Unit.validate(); err != nil {
		return err
	}
	return c.Events.validateFor(TableUnitEvents)
}

// ReachState is the closed root/join state vocabulary.
type ReachState string

const (
	ReachReachable ReachState = "reachable"
	ReachDisabled  ReachState = "disabled"
	ReachUnknown   ReachState = "unknown"
)

func (s ReachState) validate() error {
	switch s {
	case ReachReachable, ReachDisabled, ReachUnknown:
		return nil
	default:
		return fmt.Errorf("unknown reach state %q", s)
	}
}

// ProofStepKind is the closed proof row vocabulary.
type ProofStepKind string

const (
	ProofRootState ProofStepKind = "root_state"
	ProofSuccessor ProofStepKind = "successor"
	ProofCall      ProofStepKind = "call"
	ProofJoin      ProofStepKind = "join"
	ProofFalseCut  ProofStepKind = "checked_false_cut"
	ProofSummary   ProofStepKind = "summary"
)

func (k ProofStepKind) validate() error {
	switch k {
	case ProofRootState, ProofSuccessor, ProofCall, ProofJoin, ProofFalseCut, ProofSummary:
		return nil
	default:
		return fmt.Errorf("unknown proof step kind %q", k)
	}
}

// FalseCutRule is the closed checked false-cut rule vocabulary.
type FalseCutRule string

const (
	FalseCutConstantValue    FalseCutRule = "constant_value"
	FalseCutNoReachingWrite  FalseCutRule = "no_reaching_write"
	FalseCutProfileDisabled  FalseCutRule = "profile_disabled"
	FalseCutInvalidatedValue FalseCutRule = "invalidated_value"
	FalseCutCheckedJoin      FalseCutRule = "checked_join"
)

func (r FalseCutRule) validate() error {
	switch r {
	case FalseCutConstantValue, FalseCutNoReachingWrite, FalseCutProfileDisabled,
		FalseCutInvalidatedValue, FalseCutCheckedJoin:
		return nil
	default:
		return fmt.Errorf("unknown false-cut rule %q", r)
	}
}

// SummaryRule is the closed exact-code summary rule vocabulary.
type SummaryRule string

const SummaryExactCode SummaryRule = "exact_code"

func (r SummaryRule) validate() error {
	if r != SummaryExactCode {
		return fmt.Errorf("unknown summary rule %q", r)
	}
	return nil
}

// RootStateStep records one checked root state.
type RootStateStep struct {
	Root  RootIdentity `json:"root"`
	State ReachState   `json:"state"`
}

func (s RootStateStep) validate() error {
	if err := s.Root.validate(); err != nil {
		return err
	}
	return s.State.validate()
}

// SuccessorStep records one checked successor transfer.
type SuccessorStep struct {
	From UnitID   `json:"from"`
	To   UnitID   `json:"to"`
	Edge EdgeKind `json:"edge"`
}

func (s SuccessorStep) validate() error {
	return EdgeRef{From: s.From, To: s.To, Kind: s.Edge}.validate()
}

// CallStep records one checked call/return transfer.
type CallStep struct {
	Site     UnitID    `json:"site"`
	Callee   SymbolRef `json:"callee"`
	ReturnTo UnitID    `json:"return_to"`
	Kind     CallKind  `json:"kind"`
}

func (s CallStep) validate() error {
	if err := s.Site.validate(); err != nil {
		return err
	}
	if err := s.Callee.validate(); err != nil {
		return err
	}
	if err := s.ReturnTo.validate(); err != nil {
		return err
	}
	return s.Kind.validate()
}

// JoinInput is one incoming join state.
type JoinInput struct {
	From  UnitID     `json:"from"`
	State ReachState `json:"state"`
}

func (i JoinInput) validate() error {
	if err := i.From.validate(); err != nil {
		return err
	}
	return i.State.validate()
}

func joinInputLess(a, b JoinInput) bool {
	if unitIDLess(a.From, b.From) {
		return true
	}
	if unitIDLess(b.From, a.From) {
		return false
	}
	return a.State < b.State
}

// JoinStep records one conservative join.
type JoinStep struct {
	Unit     UnitID      `json:"unit"`
	Incoming []JoinInput `json:"incoming"`
}

func (s JoinStep) validate() error {
	if err := s.Unit.validate(); err != nil {
		return err
	}
	if err := checkSortedUnique("join inputs", s.Incoming, joinInputLess, true); err != nil {
		return err
	}
	for _, input := range s.Incoming {
		if err := input.validate(); err != nil {
			return err
		}
	}
	return nil
}

// FalseCutStep is the checked derivation of one infeasible branch edge.
type FalseCutStep struct {
	Rule           FalseCutRule `json:"rule"`
	Branch         EdgeRef      `json:"branch"`
	Value          ValueRef     `json:"value"`
	Initialization ValueRef     `json:"initialization"`
	ReachingWrites []WriteRef   `json:"reaching_writes"`
	Aliases        []ValueRef   `json:"aliases"`
	Invalidations  []ValueRef   `json:"invalidations"`
	ProfileDigest  string       `json:"profile_digest"`
}

func (s FalseCutStep) validate() error {
	if err := s.Rule.validate(); err != nil {
		return err
	}
	if err := s.Branch.validate(); err != nil {
		return err
	}
	if err := s.Value.validate(); err != nil {
		return err
	}
	if err := s.Initialization.validate(); err != nil {
		return err
	}
	if err := checkSortedUnique("reaching writes", s.ReachingWrites, writeRefLess, false); err != nil {
		return err
	}
	for _, write := range s.ReachingWrites {
		if err := write.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("aliases", s.Aliases, valueRefLess, false); err != nil {
		return err
	}
	for _, alias := range s.Aliases {
		if err := alias.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("invalidations", s.Invalidations, valueRefLess, false); err != nil {
		return err
	}
	for _, invalidation := range s.Invalidations {
		if err := invalidation.validate(); err != nil {
			return err
		}
	}
	return validDigest("profile_digest", s.ProfileDigest)
}

// SelectedCodeRef binds an exact selected code region.
type SelectedCodeRef struct {
	File   SelectedFileBinding `json:"file"`
	Span   ByteSpan            `json:"span"`
	Symbol string              `json:"symbol"`
}

func (c SelectedCodeRef) validate() error {
	if err := c.File.validate(); err != nil {
		return err
	}
	if err := c.Span.validate(); err != nil {
		return err
	}
	return validIdentifier("selected code symbol", c.Symbol)
}

// SummaryEffects is the complete outgoing effect set of one summary.
type SummaryEffects struct {
	Callbacks      []UnitID   `json:"callbacks"`
	Returns        []ValueRef `json:"returns"`
	Writes         []WriteRef `json:"writes"`
	Escapes        []ValueRef `json:"escapes"`
	SubjectEntries []UnitID   `json:"subject_entries"`
}

func (e SummaryEffects) validate() error {
	if err := checkSortedUnique("summary callbacks", e.Callbacks, unitIDLess, false); err != nil {
		return err
	}
	for _, callback := range e.Callbacks {
		if err := callback.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("summary returns", e.Returns, valueRefLess, false); err != nil {
		return err
	}
	for _, ret := range e.Returns {
		if err := ret.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("summary writes", e.Writes, writeRefLess, false); err != nil {
		return err
	}
	for _, write := range e.Writes {
		if err := write.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("summary escapes", e.Escapes, valueRefLess, false); err != nil {
		return err
	}
	for _, escape := range e.Escapes {
		if err := escape.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("summary subject entries", e.SubjectEntries, unitIDLess, false); err != nil {
		return err
	}
	for _, entry := range e.SubjectEntries {
		if err := entry.validate(); err != nil {
			return err
		}
	}
	return nil
}

// unitIDLess is the one exact UnitID ordering rule: a numeric tuple over
// kind, package, owner, file path, file digest, declaration symbol, declaration
// start/end, site start/end (absent site is -1,-1), receiver and call kind.
func unitIDLess(a, b UnitID) bool {
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Package != b.Package {
		return a.Package < b.Package
	}
	if a.Owner != b.Owner {
		return a.Owner < b.Owner
	}
	if a.File.Path != b.File.Path {
		return a.File.Path < b.File.Path
	}
	if a.File.Digest != b.File.Digest {
		return a.File.Digest < b.File.Digest
	}
	if a.Declaration.Symbol != b.Declaration.Symbol {
		return a.Declaration.Symbol < b.Declaration.Symbol
	}
	if a.Declaration.Span.Start != b.Declaration.Span.Start {
		return a.Declaration.Span.Start < b.Declaration.Span.Start
	}
	if a.Declaration.Span.End != b.Declaration.Span.End {
		return a.Declaration.Span.End < b.Declaration.Span.End
	}
	aSiteStart, aSiteEnd := -1, -1
	if a.SiteSpan != nil {
		aSiteStart, aSiteEnd = a.SiteSpan.Start, a.SiteSpan.End
	}
	bSiteStart, bSiteEnd := -1, -1
	if b.SiteSpan != nil {
		bSiteStart, bSiteEnd = b.SiteSpan.Start, b.SiteSpan.End
	}
	if aSiteStart != bSiteStart {
		return aSiteStart < bSiteStart
	}
	if aSiteEnd != bSiteEnd {
		return aSiteEnd < bSiteEnd
	}
	if a.Receiver != b.Receiver {
		return a.Receiver < b.Receiver
	}
	return a.CallKind < b.CallKind
}

// SummaryStep applies one exact-code summary to selected code.
type SummaryStep struct {
	Rule          SummaryRule     `json:"rule"`
	SummaryDigest string          `json:"summary_digest"`
	Code          SelectedCodeRef `json:"selected_code"`
	Effects       SummaryEffects  `json:"effects"`
}

func (s SummaryStep) validate() error {
	if err := s.Rule.validate(); err != nil {
		return err
	}
	if err := validDigest("summary_digest", s.SummaryDigest); err != nil {
		return err
	}
	if err := s.Code.validate(); err != nil {
		return err
	}
	return s.Effects.validate()
}

// ProofStep is one ordered, untrusted proof row. Exactly one body matches its
// kind. Steps are never sorted.
type ProofStep struct {
	Kind      ProofStepKind  `json:"kind"`
	Root      *RootStateStep `json:"root,omitempty"`
	Successor *SuccessorStep `json:"successor,omitempty"`
	Call      *CallStep      `json:"call,omitempty"`
	Join      *JoinStep      `json:"join,omitempty"`
	Cut       *FalseCutStep  `json:"cut,omitempty"`
	Summary   *SummaryStep   `json:"summary,omitempty"`
}

func (s ProofStep) validate() error {
	if err := s.Kind.validate(); err != nil {
		return err
	}
	present := 0
	var bodyErr error
	if s.Root != nil {
		present++
		bodyErr = s.Root.validate()
	}
	if s.Successor != nil {
		present++
		bodyErr = s.Successor.validate()
	}
	if s.Call != nil {
		present++
		bodyErr = s.Call.validate()
	}
	if s.Join != nil {
		present++
		bodyErr = s.Join.validate()
	}
	if s.Cut != nil {
		present++
		bodyErr = s.Cut.validate()
	}
	if s.Summary != nil {
		present++
		bodyErr = s.Summary.validate()
	}
	if present != 1 {
		return fmt.Errorf("proof step %q must carry exactly one body", s.Kind)
	}
	switch s.Kind {
	case ProofRootState:
		if s.Root == nil {
			return fmt.Errorf("proof step body does not match kind %q", s.Kind)
		}
	case ProofSuccessor:
		if s.Successor == nil {
			return fmt.Errorf("proof step body does not match kind %q", s.Kind)
		}
	case ProofCall:
		if s.Call == nil {
			return fmt.Errorf("proof step body does not match kind %q", s.Kind)
		}
	case ProofJoin:
		if s.Join == nil {
			return fmt.Errorf("proof step body does not match kind %q", s.Kind)
		}
	case ProofFalseCut:
		if s.Cut == nil {
			return fmt.Errorf("proof step body does not match kind %q", s.Kind)
		}
	case ProofSummary:
		if s.Summary == nil {
			return fmt.Errorf("proof step body does not match kind %q", s.Kind)
		}
	}
	return bodyErr
}

// CensusProof is the producer-supplied, untrusted proof.
type CensusProof struct {
	Rules string      `json:"rules"`
	Steps []ProofStep `json:"steps"`
}

func (p CensusProof) validate() error {
	if p.Rules != CensusRules {
		return fmt.Errorf("unsupported census rules version %q", p.Rules)
	}
	if p.Steps == nil {
		return fmt.Errorf("proof steps must be an array")
	}
	for _, step := range p.Steps {
		if err := step.validate(); err != nil {
			return err
		}
	}
	return nil
}

// CallIdentity names the producing pass-two call.
type CallIdentity struct {
	Observation ObservationIdentity `json:"observation"`
	CallID      string              `json:"call_id"`
}

func (c CallIdentity) validate() error {
	if err := c.Observation.validate(); err != nil {
		return err
	}
	return validToken("call_id", c.CallID, 128)
}

// CensusFactStatement is the authority-signed pass-two fact inventory. It
// carries facts, not a verdict, omission claim, proof or outcome.
type CensusFactStatement struct {
	Variant                Variant               `json:"variant"`
	RequestDigest          string                `json:"request_digest"`
	PassOneStatementDigest string                `json:"pass_one_statement_digest"`
	PassOneEnvelopeDigest  string                `json:"pass_one_envelope_digest"`
	ProducingCall          CallIdentity          `json:"producing_call"`
	TrustEpoch             string                `json:"trust_epoch"`
	KeyID                  string                `json:"key_id"`
	Normalization          string                `json:"normalization"`
	Roots                  []RootCommitment      `json:"roots"`
	Units                  []UnitCommitment      `json:"units"`
	SelectedFiles          []SelectedFileBinding `json:"selected_files"`
}

func (s CensusFactStatement) validate() error {
	if err := s.Variant.validate(); err != nil {
		return err
	}
	for name, digest := range map[string]string{
		"request_digest":            s.RequestDigest,
		"pass_one_statement_digest": s.PassOneStatementDigest,
		"pass_one_envelope_digest":  s.PassOneEnvelopeDigest,
	} {
		if err := validDigest(name, digest); err != nil {
			return err
		}
	}
	if err := s.ProducingCall.validate(); err != nil {
		return err
	}
	if err := validText("trust_epoch", s.TrustEpoch, 128); err != nil {
		return err
	}
	if err := validToken("key_id", s.KeyID, 128); err != nil {
		return err
	}
	if s.Normalization != FactsNormalization {
		return fmt.Errorf("unsupported facts normalization %q", s.Normalization)
	}
	if err := checkSortedUnique("roots", s.Roots, func(a, b RootCommitment) bool {
		return rootIdentityKey(a.Root) < rootIdentityKey(b.Root)
	}, true); err != nil {
		return err
	}
	for _, root := range s.Roots {
		if err := root.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("units", s.Units, func(a, b UnitCommitment) bool {
		return unitIDLess(a.Unit, b.Unit)
	}, true); err != nil {
		return err
	}
	for _, unit := range s.Units {
		if err := unit.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("selected files", s.SelectedFiles, func(a, b SelectedFileBinding) bool {
		return selectedFileBindingKey(a) < selectedFileBindingKey(b)
	}, false); err != nil {
		return err
	}
	for _, file := range s.SelectedFiles {
		if err := file.validate(); err != nil {
			return err
		}
	}
	return nil
}

// SignedFactStatement wraps the signed fact statement.
type SignedFactStatement struct {
	Statement CensusFactStatement `json:"statement"`
	Signature string              `json:"signature"`
}

func (s SignedFactStatement) validate() error {
	if err := s.Statement.validate(); err != nil {
		return err
	}
	return validSignature("signature", s.Signature)
}

// CensusCertificate is the pass-two envelope. The authority signs facts only;
// openings and proof remain untrusted claims.
type CensusCertificate struct {
	Schema        string              `json:"schema"`
	Variant       Variant             `json:"variant"`
	FactStatement SignedFactStatement `json:"fact_statement"`
	Openings      []TableOpening      `json:"openings"`
	Proof         CensusProof         `json:"proof"`
	Residuals     []Residual          `json:"residuals"`
}

func (c CensusCertificate) validate() error {
	if c.Schema != SchemaCensusCertificate {
		return fmt.Errorf("unsupported census certificate schema %q", c.Schema)
	}
	if err := c.Variant.validate(); err != nil {
		return err
	}
	if err := c.FactStatement.validate(); err != nil {
		return err
	}
	if c.FactStatement.Statement.Variant != c.Variant {
		return fmt.Errorf("certificate variant does not match its signed fact statement")
	}
	if err := validateCensusOpenings(c.Openings, c.FactStatement.Statement); err != nil {
		return err
	}
	if err := c.Proof.validate(); err != nil {
		return err
	}
	return validateResiduals(c.Residuals)
}

// BuildAttestation is the pass-one proof envelope.
type BuildAttestation struct {
	Schema    string         `json:"schema"`
	Variant   Variant        `json:"variant"`
	Statement BuildStatement `json:"statement"`
	Signature string         `json:"signature"`
	Openings  []TableOpening `json:"openings"`
}

func (a BuildAttestation) validate() error {
	if a.Schema != SchemaBuildAttestation {
		return fmt.Errorf("unsupported build attestation schema %q", a.Schema)
	}
	if err := a.Variant.validate(); err != nil {
		return err
	}
	if err := a.Statement.validate(); err != nil {
		return err
	}
	if a.Statement.Variant != a.Variant {
		return fmt.Errorf("attestation variant does not match its signed statement")
	}
	if err := validSignature("signature", a.Signature); err != nil {
		return err
	}
	if err := validateBuildOpenings(a.Openings, a.Statement.Complete); err != nil {
		return err
	}
	if a.Statement.Outcome == BuildGap && len(a.Openings) != 0 {
		return fmt.Errorf("gap attestation must not carry openings")
	}
	return nil
}

// OpeningLeaf carries exactly one canonical row. Its position is the leaf
// index in the committed table.
type OpeningLeaf struct {
	Position   int                    `json:"position"`
	Module     *SelectedModuleRow     `json:"module,omitempty"`
	ModulePath *SelectedModulePathRow `json:"module_path,omitempty"`
	Package    *PackageRow            `json:"package,omitempty"`
	File       *SelectedFileRow       `json:"file,omitempty"`
	Owner      *OwnerIndexRow         `json:"owner,omitempty"`
	Event      *EventRow              `json:"event,omitempty"`
}

func (l OpeningLeaf) validateFor(table TableKind) error {
	if l.Position < 0 {
		return fmt.Errorf("opening leaf position must not be negative")
	}
	total := 0
	var err error
	switch table {
	case TableSelectedModules:
		if l.Module != nil {
			total++
			err = l.Module.validate()
		}
		if l.ModulePath != nil || l.Package != nil || l.File != nil || l.Owner != nil || l.Event != nil {
			return fmt.Errorf("selected module opening carries a foreign row")
		}
	case TableSelectedModulePaths:
		if l.ModulePath != nil {
			total++
			err = l.ModulePath.validate()
		}
		if l.Module != nil || l.Package != nil || l.File != nil || l.Owner != nil || l.Event != nil {
			return fmt.Errorf("selected module path opening carries a foreign row")
		}
	case TablePackages:
		if l.Package != nil {
			total++
			err = l.Package.validate()
		}
		if l.Module != nil || l.ModulePath != nil || l.File != nil || l.Owner != nil || l.Event != nil {
			return fmt.Errorf("package opening carries a foreign row")
		}
	case TableSelectedFiles:
		if l.File != nil {
			total++
			err = l.File.validate()
		}
		if l.Module != nil || l.ModulePath != nil || l.Package != nil || l.Owner != nil || l.Event != nil {
			return fmt.Errorf("selected file opening carries a foreign row")
		}
	case TableRootedOwnersDeclared, TableRootedOwnersEffective:
		if l.Owner != nil {
			total++
			err = l.Owner.validate()
		}
		if l.Module != nil || l.ModulePath != nil || l.Package != nil || l.File != nil || l.Event != nil {
			return fmt.Errorf("owner opening carries a foreign row")
		}
	case TableRootEvents, TableUnitEvents:
		if l.Event != nil {
			total++
			err = l.Event.validate()
		}
		if l.Module != nil || l.ModulePath != nil || l.Package != nil || l.File != nil || l.Owner != nil {
			return fmt.Errorf("event opening carries a foreign row")
		}
	}
	if total != 1 {
		return fmt.Errorf("opening leaf must carry exactly one row")
	}
	return err
}

// TableOpening is one exact membership or nonmembership proof for a named
// table. Row-table openings name a nonempty key. Event-bucket openings carry
// the typed root or unit identity and omit key; no internal NUL-separated key
// ever appears on the wire. Paths holds one leaf-to-root sibling sequence per
// leaf; orientation is derived from the leaf position and signed table count.
type TableOpening struct {
	Table   TableKind     `json:"table"`
	Key     string        `json:"key,omitempty"`
	Package string        `json:"package,omitempty"`
	Root    *RootIdentity `json:"root,omitempty"`
	Unit    *UnitID       `json:"unit,omitempty"`
	Kind    OpeningKind   `json:"kind"`
	Leaves  []OpeningLeaf `json:"leaves"`
	Paths   [][]string    `json:"paths,omitempty"`
}

func (o TableOpening) validate(tableCount int) error {
	if err := o.Table.validate(); err != nil {
		return err
	}
	if err := o.Kind.validate(); err != nil {
		return err
	}
	if o.Leaves == nil {
		return fmt.Errorf("opening leaves must be an array")
	}
	if tableCount < -1 {
		return fmt.Errorf("opening table count must not be negative")
	}
	if o.Table == TableRootEvents || o.Table == TableUnitEvents {
		return o.validateEventBucket(tableCount)
	}
	return o.validateRowTable(tableCount)
}

// validateEventBucket accepts exactly one complete opening per bucket. The
// empty slice is an explicit empty bucket; otherwise event indices must be
// contiguous and start at zero. Complete buckets carry every committed row,
// so full recomputation may omit paths; supplied paths must still be exact.
func (o TableOpening) validateEventBucket(tableCount int) error {
	if o.Kind != OpeningComplete {
		return fmt.Errorf("event bucket opening requires kind %q", OpeningComplete)
	}
	switch o.Table {
	case TableRootEvents:
		if o.Root == nil || o.Unit != nil {
			return fmt.Errorf("root event opening requires exactly a root identity")
		}
		if err := o.Root.validate(); err != nil {
			return err
		}
	case TableUnitEvents:
		if o.Unit == nil || o.Root != nil {
			return fmt.Errorf("unit event opening requires exactly a unit identity")
		}
		if err := o.Unit.validate(); err != nil {
			return err
		}
	}
	if o.Key != "" || o.Package != "" {
		return fmt.Errorf("event bucket opening must not carry a key or package")
	}
	if tableCount >= 0 && len(o.Leaves) != tableCount {
		return fmt.Errorf("complete event bucket must carry every committed event")
	}
	for i, leaf := range o.Leaves {
		if err := leaf.validateFor(o.Table); err != nil {
			return err
		}
		if leaf.Position != i {
			return fmt.Errorf("complete event bucket indices must be contiguous from zero")
		}
		if leaf.Event != nil && leaf.Event.Index != leaf.Position {
			return fmt.Errorf("event row index does not match its opening position")
		}
	}
	return o.validatePaths(tableCount, true)
}

// validateRowTable accepts membership (one leaf) and nonmembership (zero,
// one, or two adjacent boundary leaves) for the pass-one row tables.
func (o TableOpening) validateRowTable(tableCount int) error {
	if o.Kind == OpeningComplete {
		return fmt.Errorf("complete openings are only valid for event buckets")
	}
	if o.Root != nil || o.Unit != nil {
		return fmt.Errorf("row table opening must not carry an event identity")
	}
	switch o.Table {
	case TableSelectedModules, TableSelectedModulePaths,
		TableRootedOwnersDeclared, TableRootedOwnersEffective:
		if err := validModulePath("opening key", o.Key); err != nil {
			return err
		}
	case TablePackages:
		if err := validImportPath("opening key", o.Key); err != nil {
			return err
		}
	case TableSelectedFiles:
		if err := validRelativePath("opening key", o.Key); err != nil {
			return err
		}
		if err := validImportPath("opening package", o.Package); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown row table %q", o.Table)
	}
	if o.Table != TableSelectedFiles && o.Package != "" {
		return fmt.Errorf("opening package is only valid for selected files")
	}
	for i, leaf := range o.Leaves {
		if err := leaf.validateFor(o.Table); err != nil {
			return err
		}
		if tableCount >= 0 && leaf.Position >= tableCount {
			return fmt.Errorf("opening leaf position is outside the signed table count")
		}
		if i > 0 && leaf.Position <= o.Leaves[i-1].Position {
			return fmt.Errorf("opening leaves are not sorted by unique position")
		}
	}
	switch o.Kind {
	case OpeningMembership:
		if len(o.Leaves) != 1 {
			return fmt.Errorf("membership opening requires exactly one leaf")
		}
	case OpeningNonmembership:
		if len(o.Leaves) > 2 {
			return fmt.Errorf("nonmembership opening carries at most two boundary leaves")
		}
		if len(o.Leaves) == 2 && o.Leaves[1].Position != o.Leaves[0].Position+1 {
			return fmt.Errorf("two-leaf nonmembership boundary must be adjacent")
		}
	}
	return o.validatePaths(tableCount, false)
}

// validatePaths checks one leaf-to-root sibling sequence per leaf. The
// expected length is the height of the canonical binary table tree, from the
// signed row count; position supplies orientation during verification. It
// never trusts a caller-supplied direction.
func (o TableOpening) validatePaths(tableCount int, optional bool) error {
	if len(o.Paths) == 0 {
		if optional || len(o.Leaves) == 0 {
			return nil
		}
		return fmt.Errorf("opening is missing leaf authentication paths")
	}
	if len(o.Paths) != len(o.Leaves) {
		return fmt.Errorf("opening paths must carry exactly one path per leaf")
	}
	for i, path := range o.Paths {
		if path == nil {
			return fmt.Errorf("opening path %d must be an array, not null", i)
		}
		if tableCount >= 0 {
			expected := expectedMerklePathLength(o.Leaves[i].Position, tableCount)
			if expected < 0 {
				return fmt.Errorf("opening path %d cannot derive a length from position %d and table count %d",
					i, o.Leaves[i].Position, tableCount)
			}
			if len(path) != expected {
				return fmt.Errorf("opening path %d has length %d, want %d", i, len(path), expected)
			}
		}
		for _, digest := range path {
			if err := validDigest("opening path digest", digest); err != nil {
				return err
			}
		}
	}
	return nil
}

// expectedMerklePathLength derives one leaf's authentication-path length from
// its verified position and the signed table count. The canonical tree
// recursively splits a subtree of size greater than one at the largest power
// of two strictly below that size. Leaves at different positions can therefore
// have different path lengths; no supplied direction is consulted. An invalid
// position or count returns -1 so callers reject it instead of treating the
// path as zero-length.
func expectedMerklePathLength(position, count int) int {
	steps, err := merkleSteps(position, count)
	if err != nil {
		return -1
	}
	return len(steps)
}

// validateBuildOpenings restricts pass-one attestations to row tables.
// Path lengths come only from the signed complete table counts.
func validateBuildOpenings(openings []TableOpening, complete *CompleteSelection) error {
	return validateOpenings(openings, func(table TableKind) bool {
		switch table {
		case TableSelectedModules, TableSelectedModulePaths, TablePackages,
			TableSelectedFiles, TableRootedOwnersDeclared, TableRootedOwnersEffective:
			return true
		default:
			return false
		}
	}, func(opening TableOpening) (int, error) {
		if complete == nil {
			return 0, fmt.Errorf("row opening has no signed complete table count")
		}
		switch opening.Table {
		case TableSelectedModules:
			return complete.Tables.SelectedModules.Count, nil
		case TableSelectedModulePaths:
			return complete.Tables.SelectedModulePaths.Count, nil
		case TablePackages:
			return complete.Tables.Packages.Count, nil
		case TableSelectedFiles:
			return complete.Tables.SelectedFiles.Count, nil
		case TableRootedOwnersDeclared:
			return complete.Tables.RootedOwnersDeclared.Count, nil
		case TableRootedOwnersEffective:
			return complete.Tables.RootedOwnersEffective.Count, nil
		default:
			return 0, fmt.Errorf("opening table %q has no signed row count", opening.Table)
		}
	})
}

// validateBuildOpeningShape validates a pass-one proof set where no signed
// table counts are available, as when naming an untrusted proof payload.
func validateBuildOpeningShape(openings []TableOpening) error {
	if openings == nil {
		return fmt.Errorf("openings must be an array")
	}
	for i, opening := range openings {
		switch opening.Table {
		case TableSelectedModules, TableSelectedModulePaths, TablePackages,
			TableSelectedFiles, TableRootedOwnersDeclared, TableRootedOwnersEffective:
		default:
			return fmt.Errorf("opening table %q is not valid for this envelope", opening.Table)
		}
		if err := opening.validate(-1); err != nil {
			return err
		}
		if i > 0 && !tableOpeningLess(openings[i-1], opening) {
			return fmt.Errorf("openings are not sorted by unique (table,key)")
		}
	}
	return nil
}

// validateCensusOpenings restricts pass-two certificates to event buckets.
// Path lengths and completeness come only from the signed event commitments.
func validateCensusOpenings(openings []TableOpening, statement CensusFactStatement) error {
	return validateOpenings(openings, func(table TableKind) bool {
		return table == TableRootEvents || table == TableUnitEvents
	}, func(opening TableOpening) (int, error) {
		switch opening.Table {
		case TableRootEvents:
			if opening.Root == nil {
				return 0, fmt.Errorf("root event opening is missing its root identity")
			}
			for _, commitment := range statement.Roots {
				if rootIdentityKey(commitment.Root) == rootIdentityKey(*opening.Root) {
					return commitment.Events.Count, nil
				}
			}
			return 0, fmt.Errorf("root event opening has no signed event commitment")
		case TableUnitEvents:
			if opening.Unit == nil {
				return 0, fmt.Errorf("unit event opening is missing its unit identity")
			}
			for _, commitment := range statement.Units {
				if unitIDKey(commitment.Unit) == unitIDKey(*opening.Unit) {
					return commitment.Events.Count, nil
				}
			}
			return 0, fmt.Errorf("unit event opening has no signed event commitment")
		default:
			return 0, fmt.Errorf("opening table %q has no signed event count", opening.Table)
		}
	})
}

func validateOpenings(openings []TableOpening, allowed func(TableKind) bool, countFor func(TableOpening) (int, error)) error {
	if openings == nil {
		return fmt.Errorf("openings must be an array")
	}
	for i, opening := range openings {
		if !allowed(opening.Table) {
			return fmt.Errorf("opening table %q is not valid for this envelope", opening.Table)
		}
		count, err := countFor(opening)
		if err != nil {
			return err
		}
		if err := opening.validate(count); err != nil {
			return err
		}
		if i > 0 && !tableOpeningLess(openings[i-1], opening) {
			return fmt.Errorf("openings are not sorted by unique (table,key)")
		}
	}
	return nil
}

func tableOpeningLess(a, b TableOpening) bool {
	if a.Table != b.Table {
		return a.Table < b.Table
	}
	switch a.Table {
	case TableRootEvents:
		return rootIdentityKey(*a.Root) < rootIdentityKey(*b.Root)
	case TableUnitEvents:
		return unitIDLess(*a.Unit, *b.Unit)
	default:
		return openingRowKey(a) < openingRowKey(b)
	}
}

func openingRowKey(o TableOpening) string {
	if o.Table == TableSelectedFiles {
		return o.Package + "\x00" + o.Key
	}
	return o.Key
}

// ResidualReason is the closed residual reason vocabulary.
type ResidualReason string

const (
	ResidualIncompletePackageStream ResidualReason = "incomplete_package_stream"
	ResidualIncompleteModuleStream  ResidualReason = "incomplete_module_stream"
	ResidualUnsupportedSelection    ResidualReason = "unsupported_selection"
	ResidualUnsupportedEffects      ResidualReason = "unsupported_effects"
	ResidualUnsupportedTransfer     ResidualReason = "unsupported_transfer"
	ResidualUnavailablePinnedInputs ResidualReason = "unavailable_pinned_inputs"
	ResidualUnknownDispatch         ResidualReason = "unknown_dispatch"
	ResidualUnknownWriters          ResidualReason = "unknown_writers"
	ResidualUnknownGuards           ResidualReason = "unknown_guards"
	ResidualInterrupted             ResidualReason = "interrupted"
	ResidualLiveLimit               ResidualReason = "live_limit"
	ResidualWireLimit               ResidualReason = "wire_limit"
	ResidualUnavailableCensus       ResidualReason = "unavailable_census"
)

func (r ResidualReason) validate() error {
	switch r {
	case ResidualIncompletePackageStream, ResidualIncompleteModuleStream,
		ResidualUnsupportedSelection, ResidualUnsupportedEffects, ResidualUnsupportedTransfer,
		ResidualUnavailablePinnedInputs, ResidualUnknownDispatch, ResidualUnknownWriters,
		ResidualUnknownGuards, ResidualInterrupted, ResidualLiveLimit, ResidualWireLimit,
		ResidualUnavailableCensus:
		return nil
	default:
		return fmt.Errorf("unknown residual reason %q", r)
	}
}

// MissingMeasurement is the closed missing-measurement vocabulary. It never
// carries stdout, stderr or other free-form subprocess text.
type MissingMeasurement string

const (
	MissingPackageStream MissingMeasurement = "package_stream"
	MissingModuleStream  MissingMeasurement = "module_stream"
	MissingPinnedInput   MissingMeasurement = "pinned_input"
	MissingDispatch      MissingMeasurement = "dispatch"
	MissingWriter        MissingMeasurement = "writer"
	MissingGuard         MissingMeasurement = "guard"
	MissingCensus        MissingMeasurement = "census"
	MissingProof         MissingMeasurement = "proof"
	MissingSelection     MissingMeasurement = "selection"
	MissingEffects       MissingMeasurement = "effects"
	MissingTransfer      MissingMeasurement = "transfer"
	MissingCompletion    MissingMeasurement = "completion"
)

func (m MissingMeasurement) validate() error {
	switch m {
	case MissingPackageStream, MissingModuleStream, MissingPinnedInput, MissingDispatch,
		MissingWriter, MissingGuard, MissingCensus, MissingProof, MissingSelection,
		MissingEffects, MissingTransfer, MissingCompletion:
		return nil
	default:
		return fmt.Errorf("unknown missing measurement %q", m)
	}
}

// ResidualScope names the exact branch/key or unit/site a residual applies to.
type ResidualScope struct {
	Branch *BranchKey    `json:"branch,omitempty"`
	Lookup *LookupKey    `json:"lookup,omitempty"`
	Unit   *UnitID       `json:"unit,omitempty"`
	Site   *UnitID       `json:"site,omitempty"`
	Root   *RootIdentity `json:"root,omitempty"`
}

func (s ResidualScope) validate() error {
	present := 0
	var err error
	if s.Branch != nil {
		present++
		err = s.Branch.validate()
	}
	if s.Lookup != nil {
		present++
		err = s.Lookup.validate()
	}
	if s.Unit != nil {
		present++
		err = s.Unit.validate()
		if s.Unit.Kind != UnitFunction && err == nil {
			err = fmt.Errorf("unit residual scope must name a unit")
		}
	}
	if s.Site != nil {
		present++
		err = s.Site.validate()
		if s.Site.Kind != UnitSite && err == nil {
			err = fmt.Errorf("site residual scope must name a site")
		}
	}
	if s.Root != nil {
		present++
		err = s.Root.validate()
	}
	if present != 1 {
		return fmt.Errorf("residual scope must carry exactly one identity")
	}
	return err
}

func residualScopeKey(s ResidualScope) string {
	switch {
	case s.Branch != nil:
		return "branch\x00" + strings.Join([]string{
			s.Branch.AdvisoryDigest, fmt.Sprintf("%d", s.Branch.AffectedEntryIndex),
			s.Branch.AffectedEntry, s.Branch.TargetIdentity, s.Branch.ProfileDigest,
			s.Branch.Branch, string(s.Branch.Premise), s.Branch.Subject,
		}, "\x00")
	case s.Lookup != nil:
		return "lookup\x00" + lookupKeySortKey(*s.Lookup)
	case s.Unit != nil:
		return "unit\x00" + unitIDKey(*s.Unit)
	case s.Site != nil:
		return "site\x00" + unitIDKey(*s.Site)
	default:
		return "root\x00" + rootIdentityKey(*s.Root)
	}
}

// Residual is one closed typed gap. It never carries free-form error text.
type Residual struct {
	Reason             ResidualReason     `json:"reason"`
	Scope              ResidualScope      `json:"scope"`
	MissingMeasurement MissingMeasurement `json:"missing_measurement"`
}

func (r Residual) validate() error {
	if err := r.Reason.validate(); err != nil {
		return err
	}
	if err := r.Scope.validate(); err != nil {
		return err
	}
	return r.MissingMeasurement.validate()
}

func residualLess(a, b Residual) bool {
	if a.Reason != b.Reason {
		return a.Reason < b.Reason
	}
	ka, kb := residualScopeKey(a.Scope), residualScopeKey(b.Scope)
	if ka != kb {
		if a.Scope.Unit != nil && b.Scope.Unit != nil {
			return unitIDLess(*a.Scope.Unit, *b.Scope.Unit)
		}
		if a.Scope.Site != nil && b.Scope.Site != nil {
			return unitIDLess(*a.Scope.Site, *b.Scope.Site)
		}
		return ka < kb
	}
	return a.MissingMeasurement < b.MissingMeasurement
}

func validateResiduals(residuals []Residual) error {
	if residuals == nil {
		return fmt.Errorf("residuals must be an array")
	}
	for i, residual := range residuals {
		if err := residual.validate(); err != nil {
			return err
		}
		if i > 0 && !residualLess(residuals[i-1], residual) {
			return fmt.Errorf("residuals are not sorted with unique (reason,scope,missing_measurement)")
		}
	}
	return nil
}

// OperationCensusInputs binds the exact operation requirement hashes and
// declared receiver/member selectors.
type OperationCensusInputs struct {
	RequirementHashes []string            `json:"requirement_hashes"`
	Selectors         []OperationSelector `json:"selectors"`
}

func (i OperationCensusInputs) validate() error {
	if err := checkSortedUniqueStrings("requirement_hashes", i.RequirementHashes, false); err != nil {
		return err
	}
	for _, hash := range i.RequirementHashes {
		if err := validDigest("requirement hash", hash); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("selectors", i.Selectors, operationSelectorLess, false); err != nil {
		return err
	}
	for _, selector := range i.Selectors {
		if err := selector.validate(); err != nil {
			return err
		}
	}
	return nil
}

// LauncherConfiguration binds the exact command/configuration identity so
// SOURCE_ARGUMENT_SELECTION cannot borrow SOURCE_DEFAULTS_ONLY evidence. The
// command itself is private: only LauncherCommandDigest(command) may appear on
// the wire. That digest covers the domain label, a NUL separator and the
// canonical JSON array of the ordered private argv strings.
type LauncherConfiguration struct {
	Mode          ConfigurationMode `json:"mode"`
	Digest        string            `json:"digest"`
	CommandDigest string            `json:"command_digest,omitempty"`
}

func (c LauncherConfiguration) validate() error {
	if err := c.Mode.validate(); err != nil {
		return err
	}
	if err := validDigest("launcher configuration digest", c.Digest); err != nil {
		return err
	}
	if c.CommandDigest != "" {
		if err := validDigest("launcher command digest", c.CommandDigest); err != nil {
			return err
		}
	}
	switch c.Mode {
	case ConfigurationSourceDefaultsOnly:
		if c.CommandDigest != "" {
			return fmt.Errorf("source defaults must not carry a command digest")
		}
	case ConfigurationSourceArgumentSelect:
		if c.CommandDigest == "" {
			return fmt.Errorf("source argument selection requires a command digest")
		}
	}
	return nil
}

// LauncherCensusInputs binds reviewed authority, exact catalogue, authorized
// branches and configuration identity.
type LauncherCensusInputs struct {
	AuthorityDigest    string                 `json:"authority_digest"`
	CatalogueDigest    string                 `json:"catalogue_digest"`
	Catalogue          []LauncherCatalogueRow `json:"catalogue"`
	AuthorizedBranches []BranchKey            `json:"authorized_branches"`
	Configuration      LauncherConfiguration  `json:"configuration"`
}

func (i LauncherCensusInputs) validate() error {
	if err := validDigest("authority_digest", i.AuthorityDigest); err != nil {
		return err
	}
	if err := validDigest("catalogue_digest", i.CatalogueDigest); err != nil {
		return err
	}
	if err := checkSortedUnique("launcher catalogue", i.Catalogue, launcherCatalogueLess, false); err != nil {
		return err
	}
	for _, row := range i.Catalogue {
		if err := row.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("authorized_branches", i.AuthorizedBranches, branchKeyLess, false); err != nil {
		return err
	}
	for _, branch := range i.AuthorizedBranches {
		if err := branch.validate(); err != nil {
			return err
		}
	}
	return i.Configuration.validate()
}

// CensusBatch binds the frozen pass-two batch and key set.
type CensusBatch struct {
	Digest          string      `json:"digest"`
	ServicedKeys    []BranchKey `json:"serviced_keys"`
	LookupKeys      []LookupKey `json:"lookup_keys"`
	AffectedIndices []int       `json:"affected_indices"`
}

func (b CensusBatch) validate() error {
	if err := validDigest("batch digest", b.Digest); err != nil {
		return err
	}
	if err := checkSortedUnique("serviced_keys", b.ServicedKeys, branchKeyLess, false); err != nil {
		return err
	}
	for _, branch := range b.ServicedKeys {
		if err := branch.validate(); err != nil {
			return err
		}
	}
	if err := checkSortedUnique("lookup_keys", b.LookupKeys, lookupKeyLess, false); err != nil {
		return err
	}
	for _, key := range b.LookupKeys {
		if err := key.validate(); err != nil {
			return err
		}
	}
	return checkSortedUniqueInts("affected_indices", b.AffectedIndices, false)
}

// CensusRequest is the exact pass-two request.
type CensusRequest struct {
	Schema                 string                 `json:"schema"`
	Variant                Variant                `json:"variant"`
	Observation            ObservationIdentity    `json:"observation"`
	BuildRequestDigest     string                 `json:"build_request_digest"`
	CaseDigest             string                 `json:"case_digest"`
	PassOneObservation     ObservationIdentity    `json:"pass_one_observation"`
	PassOneEnvelopeDigest  string                 `json:"pass_one_envelope_digest"`
	PassOneStatementDigest string                 `json:"pass_one_statement_digest"`
	Batch                  CensusBatch            `json:"batch"`
	Operation              *OperationCensusInputs `json:"operation,omitempty"`
	Launcher               *LauncherCensusInputs  `json:"launcher,omitempty"`
}

func (r CensusRequest) validate() error {
	if r.Schema != SchemaCensusRequest {
		return fmt.Errorf("unsupported census request schema %q", r.Schema)
	}
	if err := r.Variant.validate(); err != nil {
		return err
	}
	if err := r.Observation.validate(); err != nil {
		return err
	}
	for name, digest := range map[string]string{
		"build_request_digest":      r.BuildRequestDigest,
		"case_digest":               r.CaseDigest,
		"pass_one_envelope_digest":  r.PassOneEnvelopeDigest,
		"pass_one_statement_digest": r.PassOneStatementDigest,
	} {
		if err := validDigest(name, digest); err != nil {
			return err
		}
	}
	if err := r.PassOneObservation.validate(); err != nil {
		return err
	}
	if err := r.Batch.validate(); err != nil {
		return err
	}
	switch r.Variant {
	case VariantOperation:
		if r.Operation == nil || r.Launcher != nil {
			return fmt.Errorf("operation variant requires exactly the operation body")
		}
		return r.Operation.validate()
	case VariantLauncher:
		if r.Launcher == nil || r.Operation != nil {
			return fmt.Errorf("launcher variant requires exactly the launcher body")
		}
		if err := r.Launcher.validate(); err != nil {
			return err
		}
		if !equalBranchKeys(r.Launcher.AuthorizedBranches, r.Batch.ServicedKeys) {
			return fmt.Errorf("launcher authorized branches do not match the frozen batch")
		}
		return nil
	}
	return nil
}

func equalBranchKeys(a, b []BranchKey) bool {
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

// DecodeBuildRequest strictly decodes one canonical build request.
func DecodeBuildRequest(raw []byte) (BuildRequest, error) {
	var out BuildRequest
	if err := decodeCanonical(raw, &out); err != nil {
		return BuildRequest{}, err
	}
	return out, nil
}

// DecodeBuildAttestation strictly decodes one canonical build attestation.
func DecodeBuildAttestation(raw []byte) (BuildAttestation, error) {
	var out BuildAttestation
	if err := decodeCanonical(raw, &out); err != nil {
		return BuildAttestation{}, err
	}
	return out, nil
}

// DecodeCensusRequest strictly decodes one canonical census request. The
// pass-two request is bounded by MaxCensusWireBytes; the acquisition policy
// separately applies the remaining reservation.
func DecodeCensusRequest(raw []byte) (CensusRequest, error) {
	var out CensusRequest
	if err := decodeCanonicalLimited(raw, &out, MaxCensusWireBytes); err != nil {
		return CensusRequest{}, err
	}
	return out, nil
}

// DecodeCensusCertificate strictly decodes one canonical census certificate.
// The pass-two certificate is bounded by MaxCensusWireBytes; the acquisition
// policy separately applies the soft/hard certificate threshold and the
// remaining reservation.
func DecodeCensusCertificate(raw []byte) (CensusCertificate, error) {
	var out CensusCertificate
	if err := decodeCanonicalLimited(raw, &out, MaxCensusWireBytes); err != nil {
		return CensusCertificate{}, err
	}
	return out, nil
}

// DecodeCensusCertificateLive strictly decodes one canonical census
// certificate under the private live ceiling. It applies the same wire shape,
// strictness and canonicality checks as DecodeCensusCertificate. The result is
// only for the local non-replayable path; the portable decoder is unchanged.
func DecodeCensusCertificateLive(raw []byte) (CensusCertificate, error) {
	var out CensusCertificate
	if err := decodeCanonicalLimited(raw, &out, RootedCensusLiveBytes); err != nil {
		return CensusCertificate{}, err
	}
	return out, nil
}

// ---- shared validation helpers -------------------------------------------

func validText(name, value string, max int) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	if len(value) > max {
		return fmt.Errorf("%s is longer than %d bytes", name, max)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", name)
	}
	if value != strings.TrimSpace(value) {
		return fmt.Errorf("%s has leading or trailing whitespace", name)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", name)
		}
	}
	return nil
}

func validToken(name, value string, max int) error {
	if err := validText(name, value, max); err != nil {
		return err
	}
	for _, r := range value {
		if unicode.IsSpace(r) {
			return fmt.Errorf("%s contains whitespace", name)
		}
	}
	return nil
}

func validDigest(name, value string) error {
	if len(value) != 64 {
		return fmt.Errorf("%s must be a 64-character lowercase SHA-256 hex digest", name)
	}
	for i := 0; i < len(value); i++ {
		if !isLowerHex(value[i]) {
			return fmt.Errorf("%s must be a 64-character lowercase SHA-256 hex digest", name)
		}
	}
	return nil
}

func validSignature(name, value string) error {
	if len(value) != 128 {
		return fmt.Errorf("%s must be a 128-character lowercase hex Ed25519 signature", name)
	}
	for i := 0; i < len(value); i++ {
		if !isLowerHex(value[i]) {
			return fmt.Errorf("%s must be a 128-character lowercase hex Ed25519 signature", name)
		}
	}
	return nil
}

func isLowerHex(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f'
}

func validIdentifier(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	runes := []rune(value)
	if !isIdentStart(runes[0]) {
		return fmt.Errorf("%s %q is not a Go identifier", name, value)
	}
	for _, r := range runes[1:] {
		if !isIdentStart(r) && !unicode.IsDigit(r) {
			return fmt.Errorf("%s %q is not a Go identifier", name, value)
		}
	}
	return nil
}

func isIdentStart(r rune) bool { return r == '_' || unicode.IsLetter(r) }

func validModulePath(name, value string) error {
	if err := validText(name, value, 512); err != nil {
		return err
	}
	if err := module.CheckPath(value); err != nil {
		return fmt.Errorf("%s %q is not a canonical module path: %v", name, value, err)
	}
	return nil
}

func validImportPath(name, value string) error {
	if err := validText(name, value, 512); err != nil {
		return err
	}
	if err := module.CheckImportPath(value); err != nil {
		return fmt.Errorf("%s %q is not a canonical import path: %v", name, value, err)
	}
	return nil
}

func validModuleVersion(name, value string) error {
	if value == "" {
		return nil
	}
	if err := validToken(name, value, 128); err != nil {
		return err
	}
	if module.CanonicalVersion(value) != value {
		return fmt.Errorf("%s %q is not a canonical module version", name, value)
	}
	return nil
}

func validOSArch(name, value string) error {
	if value == "" || len(value) > 32 {
		return fmt.Errorf("%s is invalid", name)
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9') {
			return fmt.Errorf("%s %q is not a lowercase GOOS/GOARCH value", name, value)
		}
	}
	return nil
}

func validTag(name, value string) error {
	if err := validToken(name, value, 128); err != nil {
		return err
	}
	if strings.ContainsAny(value, ",`\"'") {
		return fmt.Errorf("%s %q contains an invalid character", name, value)
	}
	return nil
}

func validModuleRoot(name, value string) error {
	if value == "." {
		return nil
	}
	return validRelativePath(name, value)
}

func validRelativePath(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	if len(value) > 512 {
		return fmt.Errorf("%s is longer than 512 bytes", name)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", name)
	}
	if value == "." {
		return fmt.Errorf("%s %q must name a file or directory below the root", name, value)
	}
	if strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") ||
		strings.Contains(value, "\\") || strings.Contains(value, "//") ||
		strings.ContainsRune(value, 0) || strings.Contains(value, ":") {
		return fmt.Errorf("%s %q is not a portable relative path", name, value)
	}
	if strings.HasPrefix(value, "./") {
		return fmt.Errorf("%s %q must not carry a leading ./", name, value)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", name)
		}
	}
	parts := strings.Split(value, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("%s %q is not a portable relative path", name, value)
		}
	}
	return nil
}

func validEntrypoint(name, value string) error {
	if value == "." {
		return nil
	}
	if !strings.HasPrefix(value, "./") {
		return fmt.Errorf("%s %q must be the literal . or a ./relative package root", name, value)
	}
	rest := strings.TrimPrefix(value, "./")
	if err := validRelativePath(name, rest); err != nil {
		return err
	}
	if strings.Contains(rest, "...") {
		return fmt.Errorf("%s %q must not be a wildcard pattern", name, value)
	}
	if strings.HasSuffix(rest, ".go") {
		return fmt.Errorf("%s %q must select a rooted package, not a Go source file", name, value)
	}
	return nil
}

func validLookupValue(kind LookupKind, value string) error {
	switch kind {
	case LookupSelectedModule, LookupSelectedModulePath, LookupRootedOwnerDeclared, LookupRootedOwnerEffective:
		return validModulePath("lookup key", value)
	case LookupPackage:
		return validImportPath("lookup key", value)
	case LookupSelectedFile:
		return validRelativePath("lookup key", value)
	default:
		return fmt.Errorf("unknown lookup kind %q", kind)
	}
}

func validatePackageArgv(argv []string) error {
	if argv == nil {
		return fmt.Errorf("package_argv must be an array")
	}
	if len(argv) < 4 {
		return fmt.Errorf("package_argv must carry list, -deps, -json and one package selector")
	}
	for _, arg := range argv {
		if err := validateArgToken("package_argv", arg); err != nil {
			return err
		}
	}
	if argv[0] != "list" || argv[1] != "-deps" || argv[2] != "-json" {
		return fmt.Errorf("package_argv must start with list -deps -json")
	}
	next, err := consumeGoListOptions("package_argv", argv, 3)
	if err != nil {
		return err
	}
	if next != len(argv)-1 {
		return fmt.Errorf("package_argv must end with exactly one package selector")
	}
	return validatePackageSelector(argv[next])
}

func validateModuleArgv(argv []string) error {
	if argv == nil {
		return fmt.Errorf("module_argv must be an array")
	}
	if len(argv) < 4 {
		return fmt.Errorf("module_argv must carry list, -m, -json and the all selector")
	}
	for _, arg := range argv {
		if err := validateArgToken("module_argv", arg); err != nil {
			return err
		}
	}
	if argv[0] != "list" || argv[1] != "-m" || argv[2] != "-json" {
		return fmt.Errorf("module_argv must start with list -m -json")
	}
	next, err := consumeGoListOptions("module_argv", argv, 3)
	if err != nil {
		return err
	}
	if next != len(argv)-1 || argv[next] != "all" {
		return fmt.Errorf("module_argv must end with exactly the all selector")
	}
	return nil
}

func consumeGoListOptions(name string, argv []string, next int) (int, error) {
	if next < len(argv) && strings.HasPrefix(argv[next], "-mod=") {
		if err := validateGoListMod(name, argv[next]); err != nil {
			return 0, err
		}
		next++
	}
	if next < len(argv) {
		switch {
		case strings.HasPrefix(argv[next], "-tags="):
			if err := validateGoListTags(name, strings.TrimPrefix(argv[next], "-tags=")); err != nil {
				return 0, err
			}
			next++
		case argv[next] == "-tags":
			next++
			if next >= len(argv) {
				return 0, fmt.Errorf("%s -tags requires one comma-separated tag list", name)
			}
			if err := validateGoListTags(name, argv[next]); err != nil {
				return 0, err
			}
			next++
		}
	}
	return next, nil
}

func validateGoListMod(name, arg string) error {
	value := strings.TrimPrefix(arg, "-mod=")
	switch value {
	case "readonly", "mod", "vendor":
		return nil
	default:
		return fmt.Errorf("%s has unreviewed -mod value %q", name, value)
	}
}

func validateGoListTags(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s -tags must not be empty", name)
	}
	tags := strings.Split(value, ",")
	for i, tag := range tags {
		if err := validGoListTag(tag); err != nil {
			return fmt.Errorf("%s -tags: %w", name, err)
		}
		if i > 0 && tags[i-1] >= tag {
			return fmt.Errorf("%s -tags must be sorted with unique tag names", name)
		}
	}
	return nil
}

func validGoListTag(tag string) error {
	if tag == "" || len(tag) > 128 {
		return fmt.Errorf("build tag %q is invalid", tag)
	}
	for i := 0; i < len(tag); i++ {
		b := tag[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' ||
			b >= '0' && b <= '9' || b == '_' || b == '.' || b == '-') {
			return fmt.Errorf("build tag %q contains an unreviewed character", tag)
		}
	}
	return nil
}

func validatePackageSelector(value string) error {
	if strings.Contains(value, "@") {
		return fmt.Errorf("package selector %q must not be a version selector", value)
	}
	if strings.HasSuffix(value, ".go") {
		return fmt.Errorf("package selector %q must not name a source file", value)
	}
	if value == "." {
		return nil
	}
	if strings.HasPrefix(value, "./") {
		return validEntrypoint("package selector", value)
	}
	if value == "all" || value == "std" || value == "cmd" ||
		strings.Contains(value, "...") {
		return fmt.Errorf("package selector %q is not a literal package path", value)
	}
	return validImportPath("package selector", value)
}

func validateArgToken(name, arg string) error {
	if arg == "" {
		return fmt.Errorf("%s contains an empty argument", name)
	}
	if len(arg) > 1024 {
		return fmt.Errorf("%s argument is longer than 1024 bytes", name)
	}
	if !utf8.ValidString(arg) {
		return fmt.Errorf("%s argument is not valid UTF-8", name)
	}
	for i := 0; i < len(arg); i++ {
		if arg[i] < 0x21 || arg[i] > 0x7e {
			return fmt.Errorf("%s argument %q must be printable ASCII without spaces", name, arg)
		}
	}
	return nil
}

func checkSortedUniqueStrings(name string, values []string, requireNonEmpty bool) error {
	if values == nil {
		return fmt.Errorf("%s must be an array", name)
	}
	if requireNonEmpty && len(values) == 0 {
		return fmt.Errorf("%s must not be empty", name)
	}
	for i, value := range values {
		if err := validText(name, value, 512); err != nil {
			return err
		}
		if i > 0 && values[i-1] >= value {
			return fmt.Errorf("%s is not sorted with unique rows", name)
		}
	}
	return nil
}

func checkSortedUniqueInts(name string, values []int, requireNonEmpty bool) error {
	if values == nil {
		return fmt.Errorf("%s must be an array", name)
	}
	if requireNonEmpty && len(values) == 0 {
		return fmt.Errorf("%s must not be empty", name)
	}
	for i, value := range values {
		if value < 0 {
			return fmt.Errorf("%s must not contain negative values", name)
		}
		if i > 0 && values[i-1] >= value {
			return fmt.Errorf("%s is not sorted with unique rows", name)
		}
	}
	return nil
}

func checkSortedUnique[T any](name string, rows []T, less func(a, b T) bool, requireNonEmpty bool) error {
	if rows == nil {
		return fmt.Errorf("%s must be an array", name)
	}
	if requireNonEmpty && len(rows) == 0 {
		return fmt.Errorf("%s must not be empty", name)
	}
	for i := 1; i < len(rows); i++ {
		if !less(rows[i-1], rows[i]) {
			return fmt.Errorf("%s is not sorted with unique rows", name)
		}
	}
	return nil
}
