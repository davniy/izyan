package triage

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/davniy/izyan/internal/goanalysis"
)

const (
	// LauncherAuthoritySchema versions the reviewed launcher-authority blob.
	// The blob carries reviewed inputs only: a release scope pin, a profile
	// pin, a source-configuration boundary, an exact catalogue and the
	// requirement rows that catalogue is exhaustive for. It never carries a
	// result, completeness or verification field.
	LauncherAuthoritySchema = "launcher-authority.v1"

	// LauncherAuthorityDescriptorSource is the ReviewedRequirementDescriptor
	// source for a row of one launcher-authority blob.
	LauncherAuthorityDescriptorSource = LauncherAuthoritySchema

	// LauncherAuthoritySourceDefaultsOnly is the source-policy boundary for
	// the default invocation: measured values follow from admitted source
	// defaults, not supplied profile overrides.
	LauncherAuthoritySourceDefaultsOnly = "SOURCE_DEFAULTS_ONLY"
	// LauncherAuthoritySourceArgumentSelection names a separately reviewed
	// invocation selection, for example the HTTP diagnostics mode. It is a
	// distinct policy because a supplied argument is not a source default.
	// The current source-only census does not yet measure argument selection,
	// so a profile carrying this mode stays non-admitted until a versioned
	// argument-flow checker exists.
	LauncherAuthoritySourceArgumentSelection = "SOURCE_ARGUMENT_SELECTION"

	maxLauncherAuthorityBytes        int64 = 64 << 10
	maxLauncherAuthorityRequirements       = 256
	maxLauncherAuthorityBranches           = 256
	maxLauncherAuthorityTextLen            = 512
)

// CapturedLauncherAuthority is the optional exact launcher-authority blob
// supplied with a prepared investigation. Raw is the complete reviewed
// document; it is archived by digest and never enters a metadata projection
// or a model material listing.
type CapturedLauncherAuthority struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Raw    []byte `json:"-"`
}

// Document parses and validates the complete captured blob.
func (a CapturedLauncherAuthority) Document() (LauncherAuthority, error) {
	if len(a.Raw) == 0 {
		return LauncherAuthority{}, errors.New("launcher authority has no captured bytes")
	}
	return ParseLauncherAuthority(a.Raw)
}

// CapturedLauncherAuthorityProjection is the metadata-only persisted view of
// one reviewed launcher-authority blob. The complete bytes live at
// ArchivePath; no parsed or derived field is persisted.
type CapturedLauncherAuthorityProjection struct {
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	ArchivePath string `json:"archive_path"`
}

// LauncherAuthorityConfiguration is the reviewed configuration boundary of a
// launcher census. It names only the supported source-derived policy.
type LauncherAuthorityConfiguration struct {
	Mode          string `json:"mode"`
	SourceProfile string `json:"source_profile"`
	// Arguments is the exact reviewed invocation selection for the
	// argument-selection mode. It is nil for source defaults.
	Arguments *LauncherAuthorityArgumentSelection `json:"arguments,omitempty"`
}

// LauncherAuthorityArgumentSelection is the bounded invocation boundary for
// one non-default profile. DiagnosticsMode must be "http" for the currently
// named enabled profile; DiagnosticsDir must be empty because the HTTP mode
// rejects a directory. Command is the exact reviewed argv after the binary.
type LauncherAuthorityArgumentSelection struct {
	Command         []string `json:"command"`
	DiagnosticsMode string   `json:"diagnostics_mode"`
	DiagnosticsDir  string   `json:"diagnostics_dir"`
}

// LauncherAuthorityRequirement is one reviewed catalogue-exhaustiveness row.
// The row means the catalogue is exhaustive for the named mandatory launcher
// role on exactly the listed mechanism branches. It carries no result field.
type LauncherAuthorityRequirement struct {
	RequirementSHA256  string   `json:"requirement_sha256"`
	AffectedEntryIndex int      `json:"affected_entry_index"`
	Subject            string   `json:"subject"`
	Branches           []string `json:"branches"`
}

// LauncherAuthority is the parsed, validated launcher-authority.v1 document.
// Catalogue is canonicalized with the producer's exact validation, ordering
// and digest encoding. CatalogueDigest is derived and never part of the blob.
type LauncherAuthority struct {
	SchemaVersion         string                         `json:"schema_version"`
	ReleaseScopeHash      string                         `json:"release_scope_hash"`
	ProfileID             string                         `json:"profile_id"`
	PrimaryAdvisoryDigest string                         `json:"primary_advisory_digest"`
	Configuration         LauncherAuthorityConfiguration `json:"configuration"`
	Catalogue             []goanalysis.LauncherSymbol    `json:"catalogue"`
	Requirements          []LauncherAuthorityRequirement `json:"requirements"`
	CatalogueDigest       string                         `json:"-"`
}

type launcherAuthorityDocument struct {
	SchemaVersion         string                                 `json:"schema_version"`
	ReleaseScopeHash      string                                 `json:"release_scope_hash"`
	ProfileID             string                                 `json:"profile_id"`
	PrimaryAdvisoryDigest string                                 `json:"primary_advisory_digest"`
	Configuration         *LauncherAuthorityConfiguration        `json:"configuration"`
	Catalogue             []goanalysis.LauncherSymbol            `json:"catalogue"`
	Requirements          []launcherAuthorityRequirementDocument `json:"requirements"`
}

type launcherAuthorityRequirementDocument struct {
	RequirementSHA256  string   `json:"requirement_sha256"`
	AffectedEntryIndex *int     `json:"affected_entry_index"`
	Subject            string   `json:"subject"`
	Branches           []string `json:"branches"`
}

// CanonicalLauncherAuthorityConfigurationHash is the canonical digest of the
// exact reviewed configuration record. Profile.ConfigurationDigest must equal
// it. The hash contains no profile or material digest, so the profile pin and
// the authority blob cannot form a cycle.
func CanonicalLauncherAuthorityConfigurationHash(configuration LauncherAuthorityConfiguration) string {
	return hashCanonical(configuration)
}

// LauncherAuthorityRequirementDescriptor returns the exact reviewed
// descriptor a launcher-authority row uses. The row index is the canonical
// locator; the canonical requirement hash covers this locator.
func LauncherAuthorityRequirementDescriptor(index int) ReviewedRequirementDescriptor {
	return ReviewedRequirementDescriptor{
		Source:  LauncherAuthorityDescriptorSource,
		Locator: fmt.Sprintf("requirements[%d]", index),
	}
}

// ParseLauncherAuthority strictly decodes and validates one complete
// launcher-authority.v1 blob. It rejects malformed or ambiguous JSON, unknown
// fields, unsupported configuration, noncanonical or duplicate catalogue
// coordinates and malformed requirement rows. Cross-field pins and the join to
// the exact reviewed requirement list are checked by InvestigationInputs.Validate.
func ParseLauncherAuthority(raw []byte) (LauncherAuthority, error) {
	var out LauncherAuthority
	if len(raw) == 0 {
		return out, errors.New("launcher authority: no bytes")
	}
	if int64(len(raw)) > maxLauncherAuthorityBytes {
		return out, fmt.Errorf("launcher authority: %d bytes exceeds the %d byte limit", len(raw), maxLauncherAuthorityBytes)
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		// Reuse the package's duplicate-member walker; its assessment-specific
		// wording would misattribute a launcher-authority defect.
		return out, errors.New("launcher authority: ambiguous JSON object members or trailing data")
	}
	var doc launcherAuthorityDocument
	if err := decodeStrictJSON(raw, &doc); err != nil {
		return out, fmt.Errorf("launcher authority: %w", err)
	}
	if doc.SchemaVersion != LauncherAuthoritySchema {
		return out, fmt.Errorf("launcher authority: schema %q is not %s", doc.SchemaVersion, LauncherAuthoritySchema)
	}
	releaseScopeHash, err := normalizedDigest(doc.ReleaseScopeHash)
	if err != nil {
		return out, fmt.Errorf("launcher authority: release scope hash: %w", err)
	}
	profileID := doc.ProfileID
	if err := validateLauncherAuthorityText("profile_id", profileID, maxLauncherAuthorityTextLen); err != nil {
		return out, err
	}
	advisoryDigest, err := normalizedDigest(doc.PrimaryAdvisoryDigest)
	if err != nil {
		return out, fmt.Errorf("launcher authority: primary advisory digest: %w", err)
	}
	if doc.Configuration == nil {
		return out, errors.New("launcher authority: configuration is required")
	}
	switch doc.Configuration.Mode {
	case LauncherAuthoritySourceDefaultsOnly:
		if doc.Configuration.Arguments != nil {
			return out, errors.New("launcher authority: source-defaults configuration must not carry arguments")
		}
	case LauncherAuthoritySourceArgumentSelection:
		if err := validateLauncherArgumentSelection(doc.Configuration.Arguments); err != nil {
			return out, fmt.Errorf("launcher authority: arguments: %w", err)
		}
	default:
		return out, fmt.Errorf("launcher authority: configuration mode %q is not supported", doc.Configuration.Mode)
	}
	if doc.Configuration.SourceProfile != goanalysis.LauncherCensusSourceProfile {
		return out, fmt.Errorf("launcher authority: configuration source profile %q is not %s", doc.Configuration.SourceProfile, goanalysis.LauncherCensusSourceProfile)
	}
	catalogue, catalogueDigest, err := goanalysis.CanonicalLauncherCatalogue(doc.Catalogue)
	if err != nil {
		return out, fmt.Errorf("launcher authority: catalogue: %w", err)
	}
	if len(catalogue) != len(doc.Catalogue) {
		return out, errors.New("launcher authority: catalogue carries duplicate entries")
	}
	if len(doc.Requirements) == 0 {
		return out, errors.New("launcher authority: at least one reviewed requirement row is required")
	}
	if len(doc.Requirements) > maxLauncherAuthorityRequirements {
		return out, fmt.Errorf("launcher authority: %d requirement rows exceed the %d row limit", len(doc.Requirements), maxLauncherAuthorityRequirements)
	}
	requirements := make([]LauncherAuthorityRequirement, 0, len(doc.Requirements))
	seen := make(map[string]bool, len(doc.Requirements))
	for i, row := range doc.Requirements {
		if row.AffectedEntryIndex == nil {
			return out, fmt.Errorf("launcher authority: requirements[%d]: affected_entry_index is required", i)
		}
		if *row.AffectedEntryIndex < 0 {
			return out, fmt.Errorf("launcher authority: requirements[%d]: affected_entry_index %d is negative", i, *row.AffectedEntryIndex)
		}
		requirementHash, derr := normalizedDigest(row.RequirementSHA256)
		if derr != nil {
			return out, fmt.Errorf("launcher authority: requirements[%d]: %w", i, derr)
		}
		if seen[requirementHash] {
			return out, fmt.Errorf("launcher authority: requirements[%d] repeats requirement hash %s", i, requirementHash)
		}
		seen[requirementHash] = true
		if err := validateLauncherAuthorityText(fmt.Sprintf("requirements[%d].subject", i), row.Subject, maxLauncherAuthorityTextLen); err != nil {
			return out, err
		}
		branches, berr := canonicalLauncherAuthorityBranches(row.Branches)
		if berr != nil {
			return out, fmt.Errorf("launcher authority: requirements[%d]: %w", i, berr)
		}
		requirements = append(requirements, LauncherAuthorityRequirement{
			RequirementSHA256:  requirementHash,
			AffectedEntryIndex: *row.AffectedEntryIndex,
			Subject:            row.Subject,
			Branches:           branches,
		})
	}
	out = LauncherAuthority{
		SchemaVersion:         doc.SchemaVersion,
		ReleaseScopeHash:      releaseScopeHash,
		ProfileID:             profileID,
		PrimaryAdvisoryDigest: advisoryDigest,
		Configuration:         *doc.Configuration,
		Catalogue:             catalogue,
		Requirements:          requirements,
		CatalogueDigest:       catalogueDigest,
	}
	return out, nil
}

// validateLauncherAuthority checks the captured blob, its profile and release
// scope pins and its join to the exact canonical reviewed requirements. Raw
// bytes are deliberately unset in a metadata-only projection; that form
// verifies the persisted digest and size and leaves the byte-dependent checks
// to the reader that restores the archived blob.
func (in InvestigationInputs) validateLauncherAuthority() error {
	authority := in.LauncherAuthority
	if authority == nil {
		return nil
	}
	sha, err := normalizedDigest(authority.SHA256)
	if err != nil {
		return fmt.Errorf("launcher authority digest: %w", err)
	}
	if authority.Size <= 0 || authority.Size > maxLauncherAuthorityBytes {
		return fmt.Errorf("launcher authority size %d is outside the 1..%d byte bound", authority.Size, maxLauncherAuthorityBytes)
	}
	profile := in.Profile
	if profile == nil {
		return errors.New("launcher authority requires the selected release profile")
	}
	if profile.Kind != TriageProfileRelease {
		return fmt.Errorf("launcher authority profile %q is %s, not %s", profile.ID, profile.Kind, TriageProfileRelease)
	}
	if strings.TrimSpace(profile.ID) == "" || strings.TrimSpace(profile.MaterialDigest) == "" || strings.TrimSpace(profile.ConfigurationDigest) == "" {
		return errors.New("launcher authority requires a named profile with pinned material and configuration")
	}
	if in.ReleaseScopeBinding == nil {
		return errors.New("launcher authority requires the prepared release scope binding")
	}
	if len(authority.Raw) == 0 {
		return nil
	}
	if int64(len(authority.Raw)) != authority.Size {
		return fmt.Errorf("launcher authority size %d does not match the captured bytes %d", authority.Size, len(authority.Raw))
	}
	if got := hashBytes(authority.Raw); got != sha {
		return fmt.Errorf("launcher authority digest %s does not match the captured bytes %s", sha, got)
	}
	doc, err := ParseLauncherAuthority(authority.Raw)
	if err != nil {
		return err
	}
	if profile.ID != doc.ProfileID {
		return fmt.Errorf("launcher authority profile id %q does not match the selected profile %q", doc.ProfileID, profile.ID)
	}
	if profile.MaterialDigest != sha {
		return fmt.Errorf("launcher authority material digest %s does not match the profile material digest %s", sha, profile.MaterialDigest)
	}
	if want := CanonicalLauncherAuthorityConfigurationHash(doc.Configuration); profile.ConfigurationDigest != want {
		return fmt.Errorf("launcher authority configuration digest %s does not match the profile configuration digest %s", want, profile.ConfigurationDigest)
	}
	if in.ReleaseScopeBinding.ScopeHash != doc.ReleaseScopeHash {
		return fmt.Errorf("launcher authority release scope hash %s does not match the prepared binding %s", doc.ReleaseScopeHash, in.ReleaseScopeBinding.ScopeHash)
	}
	if in.RequirementBinding != nil {
		if in.RequirementBinding.PrimaryAdvisoryAbsent || in.RequirementBinding.PrimaryAdvisoryDigest != doc.PrimaryAdvisoryDigest {
			return fmt.Errorf("launcher authority primary advisory digest %s does not match the requirement binding", doc.PrimaryAdvisoryDigest)
		}
	}
	if len(in.Records) > 0 {
		matched := false
		for _, record := range in.Records {
			if record.SHA256 == doc.PrimaryAdvisoryDigest {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("launcher authority primary advisory digest %s is not present in the captured record set", doc.PrimaryAdvisoryDigest)
		}
	}
	requirements := in.Requirements
	if len(requirements) == 0 && in.RequirementBinding != nil {
		requirements = in.RequirementBinding.Requirements
	}
	byHash := make(map[string]PrerequisiteRequirement, len(requirements))
	for _, requirement := range requirements {
		byHash[CanonicalPrerequisiteRequirementHash(requirement)] = requirement
	}
	for i, row := range doc.Requirements {
		requirement, ok := byHash[row.RequirementSHA256]
		if !ok {
			return fmt.Errorf("launcher authority requirements[%d] does not name a canonical reviewed requirement", i)
		}
		if requirement.Kind != PrerequisiteRequirementLauncherCensus {
			return fmt.Errorf("launcher authority requirements[%d] names a %s requirement, not %s", i, requirement.Kind, PrerequisiteRequirementLauncherCensus)
		}
		if requirement.Provenance != PrerequisiteRequirementReviewed {
			return fmt.Errorf("launcher authority requirements[%d] does not name a %s requirement", i, PrerequisiteRequirementReviewed)
		}
		if requirement.Descriptor == nil {
			return fmt.Errorf("launcher authority requirements[%d] has no reviewed descriptor", i)
		}
		if err := requirement.Descriptor.Validate(); err != nil {
			return fmt.Errorf("launcher authority requirements[%d]: %w", i, err)
		}
		wantDescriptor := LauncherAuthorityRequirementDescriptor(i)
		if requirement.Descriptor.Source != wantDescriptor.Source || requirement.Descriptor.Locator != wantDescriptor.Locator {
			return fmt.Errorf("launcher authority requirements[%d] descriptor %s/%s is not %s/%s", i,
				requirement.Descriptor.Source, requirement.Descriptor.Locator, wantDescriptor.Source, wantDescriptor.Locator)
		}
		if requirement.AffectedEntryIndex == nil || *requirement.AffectedEntryIndex != row.AffectedEntryIndex {
			return fmt.Errorf("launcher authority requirements[%d] affected entry index does not match the reviewed requirement", i)
		}
		if wantEntry := fmt.Sprintf("affected[%d]", row.AffectedEntryIndex); requirement.AffectedEntry != wantEntry {
			return fmt.Errorf("launcher authority requirements[%d] affected entry %q is not %q", i, requirement.AffectedEntry, wantEntry)
		}
		if requirement.effectiveSubject() != row.Subject {
			return fmt.Errorf("launcher authority requirements[%d] subject %q does not match the reviewed requirement subject %q", i, row.Subject, requirement.effectiveSubject())
		}
		if requirement.AdvisoryDigest != doc.PrimaryAdvisoryDigest {
			return fmt.Errorf("launcher authority requirements[%d] is bound to a different advisory digest", i)
		}
	}
	return nil
}

func validateLauncherArgumentSelection(selection *LauncherAuthorityArgumentSelection) error {
	if selection == nil {
		return errors.New("argument-selection mode requires an exact invocation")
	}
	if len(selection.Command) == 0 || len(selection.Command) > 64 {
		return fmt.Errorf("command must contain 1..64 arguments, got %d", len(selection.Command))
	}
	for i, arg := range selection.Command {
		if strings.TrimSpace(arg) == "" || len(arg) > 256 {
			return fmt.Errorf("command[%d] is empty or longer than 256 bytes", i)
		}
		if strings.ContainsAny(arg, "\r\n\x00") {
			return fmt.Errorf("command[%d] contains control characters", i)
		}
	}
	if selection.DiagnosticsMode != "http" {
		return fmt.Errorf("diagnostics_mode %q is not the reviewed http mode", selection.DiagnosticsMode)
	}
	if selection.DiagnosticsDir != "" {
		return errors.New("http diagnostics mode requires an empty diagnostics_dir")
	}
	return nil
}

func validateLauncherAuthorityText(field, value string, max int) error {
	if value == "" {
		return fmt.Errorf("launcher authority: %s is required", field)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("launcher authority: %s has leading or trailing whitespace", field)
	}
	if len(value) > max {
		return fmt.Errorf("launcher authority: %s is longer than %d bytes", field, max)
	}
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("launcher authority: %s contains whitespace or control characters", field)
		}
	}
	return nil
}

func canonicalLauncherAuthorityBranches(branches []string) ([]string, error) {
	if len(branches) == 0 {
		return nil, errors.New("branches are required")
	}
	if len(branches) > maxLauncherAuthorityBranches {
		return nil, fmt.Errorf("branches exceed the %d entry limit", maxLauncherAuthorityBranches)
	}
	seen := make(map[string]bool, len(branches))
	out := make([]string, 0, len(branches))
	for i, branch := range branches {
		if err := validateLauncherAuthorityText(fmt.Sprintf("branches[%d]", i), branch, maxLauncherAuthorityTextLen); err != nil {
			return nil, err
		}
		if seen[branch] {
			return nil, fmt.Errorf("branches[%d] repeats %q", i, branch)
		}
		seen[branch] = true
		out = append(out, branch)
	}
	// Branch order carries no meaning; the canonical set order keeps parsed
	// rows stable for downstream plan equality.
	sort.Strings(out)
	return out, nil
}

func cloneCapturedLauncherAuthority(authority *CapturedLauncherAuthority) *CapturedLauncherAuthority {
	if authority == nil {
		return nil
	}
	cloned := *authority
	cloned.Raw = append([]byte(nil), authority.Raw...)
	return &cloned
}
