package triage

// This file maps the independently captured Stage 0 surface plus operator
// provisioning into the rooted case input. Reviewed descriptors, advisory
// bytes and supplemental records come from Stage 0; policy epoch, toolchain,
// input pins, language and replacements are operator-provisioned and never
// derived from model output.

import (
	"errors"
	"fmt"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/rootedproof"
)

// RootedCaseProvision is the operator-owned half of a rooted attempt.
type RootedCaseProvision struct {
	Variant       rootedproof.Variant             `json:"variant"`
	AffectedEntry string                          `json:"affected_entry"`
	PolicyEpoch   string                          `json:"policy_epoch"`
	Configuration rootedproof.ConfigurationPolicy `json:"configuration"`
	Toolchain     rootedproof.ToolchainPin        `json:"toolchain"`
	InputPins     *RootedProvisionedInputs        `json:"input_pins,omitempty"`
	Language      *rootedproof.LanguagePolicy     `json:"language,omitempty"`
	Replacements  []rootedproof.Replacement       `json:"replacements,omitempty"`
	Attempt       int                             `json:"attempt"`
	SessionID     string                          `json:"session_id,omitempty"`
	// ReviewedDescriptors optionally overrides the binding's canonical
	// requirement rows. When nil the requirement binding supplies them.
	ReviewedDescriptors []PrerequisiteRequirement `json:"reviewed_descriptors,omitempty"`
}

// RootedRunConfig is the operator configuration for one rooted triage run.
// Policy and provisioning are read from this file, never from the model or a
// response payload.
type RootedRunConfig struct {
	Socket         string                  `json:"socket"`
	Policy         rootedproof.TrustPolicy `json:"policy"`
	Provision      RootedCaseProvision     `json:"provision"`
	MaxCensusBytes int64                   `json:"max_census_bytes,omitempty"`
}

// Validate checks the operator configuration before any worker call.
func (c RootedRunConfig) Validate() error {
	if c.Socket == "" {
		return errors.New("rooted run config: socket path is required")
	}
	if err := c.Policy.Validate(); err != nil {
		return fmt.Errorf("rooted run config: %w", err)
	}
	censusEpoch := false
	for _, epoch := range c.Policy.Epochs {
		if epoch.Epoch == c.Provision.PolicyEpoch &&
			epoch.StatementKind == rootedproof.StatementKindCensus &&
			epoch.Normalization == rootedproof.FactsNormalization {
			censusEpoch = true
		}
	}
	if !censusEpoch {
		return errors.New("rooted run config: trust policy requires an independent census statement epoch for the provisioned policy epoch")
	}
	if c.Provision.PolicyEpoch == "" || c.Provision.Toolchain.Version == "" ||
		c.Provision.Toolchain.Digest == "" || c.Provision.AffectedEntry == "" {
		return errors.New("rooted run config: provision requires policy epoch, toolchain, affected entry")
	}
	if c.Provision.Variant != rootedproof.VariantOperation && c.Provision.Variant != rootedproof.VariantLauncher {
		return fmt.Errorf("rooted run config: unsupported variant %q", c.Provision.Variant)
	}
	if c.MaxCensusBytes < 0 || c.MaxCensusBytes > rootedproof.MaxCensusWireBytes {
		return errors.New("rooted run config: max_census_bytes is outside the census ceiling")
	}
	return nil
}

// RootedCaseInputFromStage0 maps one frozen Stage 0 result and operator
// provisioning into the rooted case input. It never reads a model claim, a
// tool status or an interim finding.
func RootedCaseInputFromStage0(s0 Stage0Result, runID string, in RootedCaseProvision) (RootedCaseInput, error) {
	var out RootedCaseInput
	if s0.Investigation.RequirementBinding == nil || s0.Investigation.ReleaseScopeBinding == nil ||
		s0.Investigation.ReleaseScope == nil {
		return out, errors.New("rooted case from stage0: release and requirement bindings are required")
	}
	if in.PolicyEpoch == "" || in.Toolchain.Version == "" || in.Toolchain.Digest == "" {
		return out, errors.New("rooted case from stage0: policy epoch and toolchain pin are required")
	}
	if in.Variant != rootedproof.VariantOperation && in.Variant != rootedproof.VariantLauncher {
		return out, fmt.Errorf("rooted case from stage0: unsupported variant %q", in.Variant)
	}
	if in.AffectedEntry == "" {
		return out, errors.New("rooted case from stage0: affected entry is required")
	}
	if runID == "" {
		return out, errors.New("rooted case from stage0: run id is required")
	}
	attempt := in.Attempt
	if attempt <= 0 {
		attempt = 1
	}
	sessionID := in.SessionID
	if sessionID == "" {
		sessionID = DeriveSessionID(s0.Input.Finding.FindingID, s0.Snapshot.ContentHash,
			SessionRoleAcquisition, SessionPhaseAcquisition)
	}
	advisoryRaw := capturedRecordRaw(s0.Investigation.Records, s0.Advisory.SHA256)
	if len(advisoryRaw) == 0 || hashBytes(advisoryRaw) != s0.Advisory.SHA256 {
		return out, errors.New("rooted case from stage0: exact primary advisory bytes are unavailable")
	}
	buildTarget := s0.Investigation.BuildTarget
	if buildTarget == nil {
		buildTarget = s0.BuildTarget
	}
	effectiveBuildHash := ""
	if buildTarget != nil {
		effectiveBuildHash = evidencetools.TargetBuildHash(buildTarget)
	}
	reviewed := in.ReviewedDescriptors
	if reviewed == nil {
		reviewed = s0.Investigation.RequirementBinding.Requirements
	}
	relations := append([]SupplementalAdvisoryRelation(nil), s0.Investigation.SupplementalAdvisoryRelations...)
	records := supplementalRecords(s0.Investigation.Records, relations)
	requested := RequestedRequirementTarget(s0)
	out = RootedCaseInput{
		Case: PrerequisitePlanInput{
			FindingID: s0.Input.Finding.FindingID, SnapshotHash: s0.Snapshot.ContentHash,
			EffectiveBuildHash: effectiveBuildHash,
			MeasuredBuildHash:  hashCanonical(s0.Investigation.ReleaseScopeBinding.Build),
			AdvisoryDigest:     s0.Advisory.SHA256, AdvisoryRaw: advisoryRaw,
			AffectedEntry: in.AffectedEntry, Target: requested,
			Profile: s0.Investigation.Profile, ReleaseScope: s0.Investigation.ReleaseScope,
			ReleaseScopeComplete: true, ReleaseScopeBinding: s0.Investigation.ReleaseScopeBinding,
			RequirementBinding: s0.Investigation.RequirementBinding,
			Requirements:       s0.Investigation.Requirements,
			LauncherAuthority:  s0.Investigation.LauncherAuthority,
		},
		Finding:                               s0.Input,
		ReviewedDescriptors:                   reviewed,
		ReviewedSupplementalAdvisoryRelations: relations,
		SupplementalAdvisoryRecords:           records,
		Variant:                               in.Variant,
		Revision:                              s0.Snapshot.ResolvedRevision,
		RunID:                                 runID, Attempt: attempt, SessionID: sessionID,
		PolicyEpoch: in.PolicyEpoch, Configuration: in.Configuration,
		Toolchain: in.Toolchain, InputPins: in.InputPins,
		Language: in.Language, Replacements: append([]rootedproof.Replacement(nil), in.Replacements...),
	}
	if out.Revision == "" {
		out.Revision = s0.Snapshot.Revision
	}
	return out, nil
}

func capturedRecordRaw(records []CapturedRecord, digest string) []byte {
	for _, record := range records {
		if record.SHA256 == digest && len(record.Raw) > 0 {
			return record.Raw
		}
	}
	return nil
}

func supplementalRecords(records []CapturedRecord, relations []SupplementalAdvisoryRelation) []CapturedRecord {
	if len(relations) == 0 {
		return nil
	}
	byDigest := map[string]CapturedRecord{}
	for _, record := range records {
		byDigest[record.SHA256] = record
		for _, alias := range record.Aliases {
			byDigest[alias] = record
		}
	}
	seen := map[string]bool{}
	var out []CapturedRecord
	for _, relation := range relations {
		record, ok := byDigest[relation.SupplementalAdvisoryDigest]
		if !ok || len(record.Raw) == 0 || seen[record.SHA256] {
			continue
		}
		seen[record.SHA256] = true
		out = append(out, record)
	}
	return out
}

const rootedRunConfigMaxBytes int64 = 1 << 20

// LoadRootedRunConfig strictly decodes one operator rooted-run configuration.
// Unknown fields, duplicate members, trailing content and out-of-ceiling values
// are refused before any worker call.
func LoadRootedRunConfig(raw []byte) (RootedRunConfig, error) {
	var out RootedRunConfig
	if int64(len(raw)) == 0 || int64(len(raw)) > rootedRunConfigMaxBytes {
		return out, errors.New("rooted run config: size is outside the allowed bound")
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return out, errors.New("rooted run config: ambiguous JSON object members or trailing data")
	}
	if err := decodeStrictJSON(raw, &out); err != nil {
		return out, fmt.Errorf("rooted run config: %w", err)
	}
	if err := out.Validate(); err != nil {
		return out, err
	}
	return out, nil
}
