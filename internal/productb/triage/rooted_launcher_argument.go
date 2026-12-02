package triage

// This file owns the rooted-only, digest-only argument-selection authority.
// The reviewed complete argv (including argv[0]) is private provisioning: it
// never enters a request, archive, diagnostic or portable projection. The
// portable authority carries only the exact command digest, the reviewed
// catalogue/requirements and the typed HTTP diagnostics policy.

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/rootedproof"
)

// RootedLauncherArgumentAuthority is one independently reviewed
// SOURCE_ARGUMENT_SELECTION profile. Command is private and is never
// serialized.
type RootedLauncherArgumentAuthority struct {
	ReleaseScopeHash      string
	ProfileID             string
	PrimaryAdvisoryDigest string
	SourceProfile         string
	Catalogue             []goanalysis.LauncherSymbol
	Requirements          []LauncherAuthorityRequirement
	DiagnosticsMode       string
	DiagnosticsDir        string
	CommandDigest         string
	ConfigurationDigest   string
	CatalogueDigest       string
	Command               []string `json:"-"`
}

// RootedLauncherArgumentProjection is the closed source-free v8 view. It
// carries no raw argv, raw role artifact or host path.
type RootedLauncherArgumentProjection struct {
	SchemaVersion         string                         `json:"schema_version"`
	ReleaseScopeHash      string                         `json:"release_scope_hash"`
	ProfileID             string                         `json:"profile_id"`
	PrimaryAdvisoryDigest string                         `json:"primary_advisory_digest"`
	SourceProfile         string                         `json:"source_profile"`
	CatalogueDigest       string                         `json:"catalogue_digest"`
	ConfigurationDigest   string                         `json:"configuration_digest"`
	CommandDigest         string                         `json:"command_digest"`
	DiagnosticsMode       string                         `json:"diagnostics_mode"`
	Catalogue             []goanalysis.LauncherSymbol    `json:"catalogue"`
	Requirements          []LauncherAuthorityRequirement `json:"requirements"`
}

const rootedLauncherArgumentAuthoritySchema = "rooted-launcher-argument-authority.v1"

// Validate checks the complete private authority. The exact command digest
// must derive from Command; a digest-only copy cannot stand in for the
// provisioned argv.
func (a RootedLauncherArgumentAuthority) Validate() error {
	if !isLowerHexDigest(a.ReleaseScopeHash) || !isLowerHexDigest(a.PrimaryAdvisoryDigest) {
		return errors.New("rooted launcher argument authority: scope/advisory digest is invalid")
	}
	if err := validateLauncherAuthorityText("profile_id", a.ProfileID, maxLauncherAuthorityTextLen); err != nil {
		return err
	}
	if a.SourceProfile != goanalysis.LauncherCensusSourceProfile {
		return fmt.Errorf("rooted launcher argument authority: source profile %q is not reviewed", a.SourceProfile)
	}
	catalogue, digest, err := goanalysis.CanonicalLauncherCatalogue(a.Catalogue)
	if err != nil || len(catalogue) == 0 {
		return fmt.Errorf("rooted launcher argument authority: catalogue: %w", err)
	}
	if len(catalogue) != len(a.Catalogue) {
		return errors.New("rooted launcher argument authority: catalogue carries duplicate entries")
	}
	if a.CatalogueDigest == "" || a.CatalogueDigest != digest {
		return errors.New("rooted launcher argument authority: catalogue digest must bind the reviewed catalogue")
	}
	if len(a.Requirements) == 0 {
		return errors.New("rooted launcher argument authority: at least one reviewed requirement is required")
	}
	seen := map[string]bool{}
	for i, requirement := range a.Requirements {
		if !isLowerHexDigest(requirement.RequirementSHA256) {
			return fmt.Errorf("rooted launcher argument authority: requirements[%d] hash is invalid", i)
		}
		if requirement.AffectedEntryIndex < 0 {
			return fmt.Errorf("rooted launcher argument authority: requirements[%d] affected index is negative", i)
		}
		if err := validateLauncherAuthorityText("requirement subject", requirement.Subject, maxLauncherAuthorityTextLen); err != nil {
			return err
		}
		if len(requirement.Branches) == 0 {
			return fmt.Errorf("rooted launcher argument authority: requirements[%d] has no branches", i)
		}
		for _, branch := range requirement.Branches {
			if err := rootedPortableBranch(branch); err != nil {
				return fmt.Errorf("rooted launcher argument authority: requirements[%d]: %w", i, err)
			}
		}
		key := requirement.RequirementSHA256 + "\x00" + fmt.Sprint(requirement.AffectedEntryIndex) + "\x00" + requirement.Subject
		if seen[key] {
			return fmt.Errorf("rooted launcher argument authority: requirements[%d] is repeated", i)
		}
		seen[key] = true
	}
	if a.DiagnosticsMode != "http" {
		return fmt.Errorf("rooted launcher argument authority: diagnostics mode %q is not the reviewed http mode", a.DiagnosticsMode)
	}
	if a.DiagnosticsDir != "" {
		return errors.New("rooted launcher argument authority: http mode requires an empty diagnostics directory")
	}
	if len(a.Command) == 0 || a.Command[0] == "" {
		return errors.New("rooted launcher argument authority: private argv must include argv[0]")
	}
	for i, arg := range a.Command {
		if !utf8.ValidString(arg) {
			return fmt.Errorf("rooted launcher argument authority: argv[%d] is not valid UTF-8", i)
		}
		if strings.ContainsAny(arg, "\r\n\x00") {
			return fmt.Errorf("rooted launcher argument authority: argv[%d] contains control characters", i)
		}
		for _, r := range arg {
			if unicode.IsControl(r) {
				return fmt.Errorf("rooted launcher argument authority: argv[%d] contains control characters", i)
			}
		}
	}
	commandDigest, err := rootedproof.LauncherCommandDigest(a.Command)
	if err != nil {
		return fmt.Errorf("rooted launcher argument authority: command digest: %w", err)
	}
	if a.CommandDigest == "" || a.CommandDigest != commandDigest {
		return errors.New("rooted launcher argument authority: command digest must bind the private argv")
	}
	wantConfig := rootedLauncherArgumentConfigurationDigest(a.SourceProfile, a.DiagnosticsMode, a.DiagnosticsDir, commandDigest)
	if a.ConfigurationDigest == "" || a.ConfigurationDigest != wantConfig {
		return errors.New("rooted launcher argument authority: configuration digest must bind the reviewed policy and command")
	}
	return nil
}

func rootedLauncherArgumentConfigurationDigest(sourceProfile, diagnosticsMode, diagnosticsDir, commandDigest string) string {
	return hashCanonical(struct {
		Schema          string `json:"schema"`
		Mode            string `json:"mode"`
		SourceProfile   string `json:"source_profile"`
		DiagnosticsMode string `json:"diagnostics_mode"`
		DiagnosticsDir  string `json:"diagnostics_dir"`
		CommandDigest   string `json:"command_digest"`
	}{
		Schema: "rooted-launcher-argument-configuration.v1", Mode: LauncherAuthoritySourceArgumentSelection,
		SourceProfile: sourceProfile, DiagnosticsMode: diagnosticsMode,
		DiagnosticsDir: diagnosticsDir, CommandDigest: commandDigest,
	})
}

// Projection returns the closed source-free view. Raw argv never appears.
func (a RootedLauncherArgumentAuthority) Projection() (RootedLauncherArgumentProjection, error) {
	if err := a.Validate(); err != nil {
		return RootedLauncherArgumentProjection{}, err
	}
	catalogue, digest, err := goanalysis.CanonicalLauncherCatalogue(a.Catalogue)
	if err != nil {
		return RootedLauncherArgumentProjection{}, err
	}
	return RootedLauncherArgumentProjection{
		SchemaVersion:    rootedLauncherArgumentAuthoritySchema,
		ReleaseScopeHash: a.ReleaseScopeHash, ProfileID: a.ProfileID,
		PrimaryAdvisoryDigest: a.PrimaryAdvisoryDigest, SourceProfile: a.SourceProfile,
		CatalogueDigest: digest, ConfigurationDigest: a.ConfigurationDigest,
		CommandDigest: a.CommandDigest, DiagnosticsMode: a.DiagnosticsMode,
		Catalogue:    append([]goanalysis.LauncherSymbol(nil), catalogue...),
		Requirements: append([]LauncherAuthorityRequirement(nil), a.Requirements...),
	}, nil
}
