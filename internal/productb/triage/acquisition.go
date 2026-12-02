package triage

// This file implements the code-owned, bounded evidence-acquisition phase of
// decision-package.v7. It runs after the role archives and the adversarial
// review exist and before decision composition. It uses only the session's
// read-only tool surface over pinned material, never a model, never a network
// fetch and never an attack against a running service.
//
// The budget is deliberately small and hard: at most two passes, eight tool
// calls, 256 KiB of returned source/payload bytes and sixty seconds. Repeated
// tool/argument pairs are not executed again. A cached response is not a new
// check. Exhausting the budget is never negative evidence: the answer stays
// UNRESOLVED and names the missing measurement plus the attempt log.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/productb/affected"
)

// EvidenceAcquisitionSchemaVersion identifies the current acquisition log.
// Version 1 is the historical record: it carried no archive binding, owner or
// session identity, so replay keeps its original semantics.
const (
	EvidenceAcquisitionSchemaVersionV1 = "evidence-acquisition.v1"
	EvidenceAcquisitionSchemaVersionV2 = "evidence-acquisition.v2"
	EvidenceAcquisitionSchemaVersionV3 = "evidence-acquisition.v3"
	// EvidenceAcquisitionSchemaVersionV4 binds every observation to its full
	// structured identity and selects the acquisition-owned witness archive
	// schema. Local observation ids are never archive keys.
	EvidenceAcquisitionSchemaVersionV4 = "evidence-acquisition.v4"
	// EvidenceAcquisitionSchemaVersion is the current receipt.
	EvidenceAcquisitionSchemaVersion = EvidenceAcquisitionSchemaVersionV4
)

// AcquisitionObservationArchiveSchemaVersionV1 is the historical
// acquisition archive: it reused the role observation-archive.v2 wire shape
// and was keyed by role/session/id only. It remains readable as recorded
// history and is never rewritten or relabeled.
const AcquisitionObservationArchiveSchemaVersionV1 = ObservationArchiveSchemaVersion

// AcquisitionObservationArchiveSchemaVersion is the current
// acquisition-owned archive schema. Every entry carries the full v4
// observation key and canonical producing arguments; reused role records stay
// in their own manifest-bound role archives and are referenced, never copied
// here.
const AcquisitionObservationArchiveSchemaVersion = "acquisition-observation-archive.v2"

const (
	// AcquisitionMaxPasses is the hard cap on acquisition passes.
	AcquisitionMaxPasses = 2
	// AcquisitionMaxCalls is the hard cap on executed probe calls.
	AcquisitionMaxCalls = 8
	// AcquisitionMaxSourceBytes bounds the returned payload bytes.
	AcquisitionMaxSourceBytes int64 = 256 << 10
	// AcquisitionMaxDuration bounds wall-clock acquisition time.
	AcquisitionMaxDuration = 60 * time.Second
)

// acquisitionSchemaUsesPrerequisiteWriter reports whether a recorded
// acquisition participates in the typed prerequisite writer. v1 is the
// historical writer; every newer schema, including current v4, uses the
// prerequisite evaluator.
func acquisitionSchemaUsesPrerequisiteWriter(version string) bool {
	switch version {
	case EvidenceAcquisitionSchemaVersionV2, EvidenceAcquisitionSchemaVersionV3, EvidenceAcquisitionSchemaVersionV4:
		return true
	}
	return false
}

// acquisitionSchemaNeedsWitnessArchive reports whether the record is bound to
// a selected witness archive. v1 did not carry one.
func acquisitionSchemaNeedsWitnessArchive(version string) bool {
	return acquisitionSchemaUsesPrerequisiteWriter(version)
}

// acquisitionSchemaNeedsRederive reports whether replay redecodes the
// archived payloads instead of trusting stored findings. v2 predates that
// policy; its recorded findings stay as recorded history.
func acquisitionSchemaNeedsRederive(version string) bool {
	return version == EvidenceAcquisitionSchemaVersionV3 || version == EvidenceAcquisitionSchemaVersionV4
}

// acquisitionSchemaIsV4 reports whether the full identity/archive policy
// applies. Only v4 uses the acquisition-owned archive schema.
func acquisitionSchemaIsV4(version string) bool {
	return version == EvidenceAcquisitionSchemaVersionV4
}

// AcquisitionStopReason names why the bounded acquisition stopped.
type AcquisitionStopReason string

const (
	AcquisitionStoppedAnswered          AcquisitionStopReason = "ANSWER_JUSTIFIED"
	AcquisitionStoppedIndistinguishable AcquisitionStopReason = "NO_PROBE_CAN_DISCRIMINATE"
	AcquisitionStoppedBudget            AcquisitionStopReason = "BUDGET_EXHAUSTED"
	AcquisitionStoppedUnavailable       AcquisitionStopReason = "TOOL_UNAVAILABLE"
	AcquisitionStoppedNotApplicable     AcquisitionStopReason = "NOT_APPLICABLE"
	AcquisitionStoppedInvalidProvenance AcquisitionStopReason = "INVALID_PROVENANCE"
)

// AcquisitionFindingKind is the closed vocabulary of acquisition
// measurements. A finding is evidence, not authority.
type AcquisitionFindingKind string

const (
	AcquisitionFindingExactPath             AcquisitionFindingKind = "EXACT_PATH_RESOLVED"
	AcquisitionFindingClosedAbsence         AcquisitionFindingKind = "CLOSED_STATIC_ABSENCE"
	AcquisitionFindingPackageImportAbsent   AcquisitionFindingKind = "PACKAGE_IMPORT_ABSENT"
	AcquisitionFindingProductModuleUse      AcquisitionFindingKind = "PRODUCT_MODULE_USE"
	AcquisitionFindingProductServerRole     AcquisitionFindingKind = "PRODUCT_SERVER_ROLE"
	AcquisitionFindingExactOperationPresent AcquisitionFindingKind = "DEFECT_OPERATION_PRESENT"
	AcquisitionFindingDefectOperationAbsent AcquisitionFindingKind = "DEFECT_OPERATION_ABSENT"
	AcquisitionFindingHTTPEntrypointGated   AcquisitionFindingKind = "HTTP_ENTRYPOINT_GATED"
	AcquisitionFindingHTTPEntrypointExposed AcquisitionFindingKind = "HTTP_ENTRYPOINT_EXPOSED"
	// AcquisitionFindingConfigurationGuard records typed guard/default/
	// override evidence for one configuration path. It proves the guard
	// measurement, not a safety conclusion.
	AcquisitionFindingConfigurationGuard AcquisitionFindingKind = "CONFIGURATION_GUARD"
	// AcquisitionFindingEntryModuleExcluded records one exact original
	// advisory entry whose module is absent from the selected-module list and
	// owns no package in the rooted release closure. It is emitted only for
	// an admitted selected-module stream and a qualified rooted NOT_LINKED
	// projection; it never substitutes for a package-only absence finding.
	AcquisitionFindingEntryModuleExcluded AcquisitionFindingKind = "ENTRY_MODULE_EXCLUDED"
	// AcquisitionFindingCommonBlocker records one exact LAUNCHER_CENSUS
	// premise whose independently rederived rooted census is complete and
	// closed with a COMPLETE_EMPTY or ALL_DISABLED certificate. It is a
	// common blocker for the exact premise, never an entry-wide exclusion.
	AcquisitionFindingCommonBlocker AcquisitionFindingKind = "COMMON_BLOCKER"
	// AcquisitionFindingLauncherCensusUnresolved records a successful but
	// non-polar launcher census (ENABLED_ROUTE or OPEN) for one exact
	// LAUNCHER_CENSUS premise. It is an open obligation, never evidence.
	AcquisitionFindingLauncherCensusUnresolved AcquisitionFindingKind = "LAUNCHER_CENSUS_UNRESOLVED"
	AcquisitionFindingUnresolved               AcquisitionFindingKind = "UNRESOLVED"
)

// AcquisitionFindingBasis is the closed evidence-basis vocabulary a v4
// finding may carry. A kind alone is never a proof: the evaluator requires
// the exact basis that the producing qualifier minted.
type AcquisitionFindingBasis string

const (
	// AcquisitionBasisRootedNoInvocation is the only basis that may block an
	// OPERATION premise on v4. It certifies a complete, replay-recomputed
	// rooted census with NO_INVOCATION_ROUTE for the exact subject.
	AcquisitionBasisRootedNoInvocation AcquisitionFindingBasis = "ROOTED_NO_INVOCATION"
	// AcquisitionBasisRootedLauncherCensus is the only basis that may block
	// a LAUNCHER_CENSUS premise on v4. It certifies a complete, replay-
	// recomputed rooted launcher census whose exact certificate is
	// COMPLETE_EMPTY or ALL_DISABLED with closed coverage and no residual.
	AcquisitionBasisRootedLauncherCensus AcquisitionFindingBasis = "ROOTED_LAUNCHER_CENSUS"
)

func (b AcquisitionFindingBasis) valid() bool {
	return b == "" || b == AcquisitionBasisRootedNoInvocation || b == AcquisitionBasisRootedLauncherCensus
}

// AcquisitionFinding is one measured acquisition result bound to the probe
// observation that produced it.
type AcquisitionFinding struct {
	Kind    AcquisitionFindingKind  `json:"kind"`
	Basis   AcquisitionFindingBasis `json:"basis,omitempty"`
	Subject string                  `json:"subject,omitempty"`
	Detail  string                  `json:"detail,omitempty"`
	// AffectedEntry/AffectedEntryIndex bind a decisive finding to the
	// original advisory entry it was measured under. A finding never serves
	// a sibling entry by subject alone. Both are omitted from historical
	// records and become mandatory for qualified v4 findings.
	AffectedEntry      string `json:"affected_entry,omitempty"`
	AffectedEntryIndex *int   `json:"affected_entry_index,omitempty"`
	Branch             string `json:"branch,omitempty"`
	// CoveredBranches names every exact planner branch an entry-level
	// measurement covers. An exclusion never blocks a branch outside its
	// original affected entry.
	CoveredBranches    []string                     `json:"covered_branches,omitempty"`
	ClosedAbsenceScope *PrerequisiteScope           `json:"closed_absence_scope,omitempty"`
	Qualified          bool                         `json:"qualified"`
	ReleaseBound       bool                         `json:"release_bound,omitempty"`
	Coverage           evidencetools.Completeness   `json:"coverage,omitempty"`
	EvidenceRefs       []string                     `json:"evidence_refs,omitempty"`
	ObservationRefs    []ReachabilityObservationRef `json:"observation_refs,omitempty"`
	MissingMeasurement string                       `json:"missing_measurement,omitempty"`
}

// AcquisitionCall is one attempted probe. Executed is false for a duplicate
// or budget-refused call; a refused call is not evidence.
type AcquisitionCall struct {
	Pass            int             `json:"pass"`
	Tool            string          `json:"tool"`
	Arguments       json.RawMessage `json:"arguments"`
	ArgumentsSHA256 string          `json:"arguments_sha256"`
	// Keys is the exact serviced prerequisite key set the independent planner
	// attached to this request. It is audit metadata, never evidence: replay
	// rebuilds the same set from the pinned plan and refuses a mismatch.
	Keys          []PrerequisiteKey `json:"keys,omitempty"`
	Executed      bool              `json:"executed"`
	Status        string            `json:"status,omitempty"`
	ObservationID string            `json:"observation_id,omitempty"`
	// ObservationKey is the full v4 identity of the observation this
	// executed call produced. It is the only join replay may use; the local
	// id alone can collide across sessions, tools and attempts.
	ObservationKey *ObservationKey `json:"observation_key,omitempty"`
	DataSHA256     string          `json:"data_sha256,omitempty"`
	Bytes          int64           `json:"bytes,omitempty"`
	Duplicate      bool            `json:"duplicate,omitempty"`
	Refused        string          `json:"refused,omitempty"`
	Error          string          `json:"error,omitempty"`
}

// AcquisitionPass groups the calls of one bounded pass.
type AcquisitionPass struct {
	Number int               `json:"number"`
	Calls  []AcquisitionCall `json:"calls,omitempty"`
}

// EvidenceAcquisition is the persisted record of the bounded acquisition
// phase. Replay consumes this record and never re-runs a probe.
type EvidenceAcquisition struct {
	SchemaVersion string `json:"schema_version"`
	FindingID     string `json:"finding_id"`
	SnapshotHash  string `json:"snapshot_hash,omitempty"`
	// AcquisitionOwner and AcquisitionSessionID identify the code-owned
	// probe session. They are never an investigator or reviewer alias.
	AcquisitionOwner     VerificationRole `json:"acquisition_owner,omitempty"`
	AcquisitionSessionID string           `json:"acquisition_session_id,omitempty"`
	// RunID is the v4 run/attempt namespace the session belongs to. It is
	// required by v4 and omitted from historical records.
	RunID string `json:"run_id,omitempty"`
	// EntryModulePolicy is the versioned opt-in for entry-module exclusion.
	// It is empty on historical records and on runs that did not pin a
	// release scope; an empty value keeps the recorded projection unchanged.
	EntryModulePolicy string `json:"entry_module_policy,omitempty"`
	// Scope is the one pinned scope every v4 witness is matched against. It
	// is produced by the same constructor preliminary evaluation,
	// acquisition, publication and replay use.
	Scope *PrerequisiteScope `json:"scope,omitempty"`
	// AdvisoryDigest and AdvisoryEntry bind the record to the frozen
	// advisory identity rather than to a product or mechanism keyword.
	AdvisoryDigest   string        `json:"advisory_digest,omitempty"`
	AdvisoryEntry    string        `json:"advisory_entry,omitempty"`
	RequestedTarget  *TriageTarget `json:"requested_target,omitempty"`
	RequestedProfile string        `json:"requested_profile,omitempty"`
	// RequestedProfileIdentity binds the selected profile digest and its
	// pinned configuration/material. RequestedProfile is retained as a
	// readable historical label; the digest is the identity.
	RequestedProfileIdentity *TriageProfile `json:"requested_profile_identity,omitempty"`
	// ProfileAbsent and TargetAbsent make an absent selection explicit; an
	// absent profile is never vendor defaults and an absent target is never
	// a source snapshot.
	ProfileAbsent        bool   `json:"profile_absent,omitempty"`
	TargetAbsent         bool   `json:"target_absent,omitempty"`
	EffectiveBuildHash   string `json:"effective_build_hash,omitempty"`
	EffectiveBuildAbsent bool   `json:"effective_build_absent,omitempty"`
	// RequirementSetHash binds the canonical planner requirements. It is
	// required by v3 even when the list is empty.
	RequirementSetHash string `json:"requirement_set_hash,omitempty"`
	// omitempty preserves the recorded hash identity of v1/v2 artifacts
	// that predate the requirement binding.
	Requirements     []PrerequisiteRequirement `json:"requirements,omitempty"`
	AdvisorySubjects []string                  `json:"advisory_subjects,omitempty"`
	// ScopedArguments is the canonical set of executed tool/argument/scope
	// identities. It makes deduplication and cache reuse auditable without
	// storing unrelated payloads.
	ScopedArguments []string `json:"scoped_arguments,omitempty"`
	// CanonicalArguments is the exact, sorted tool/argument/scope identity
	// set. V3 requires it to equal ScopedArguments. The tag is omitempty so
	// a historical v1/v2 record keeps its recorded hash semantics.
	CanonicalArguments  []string             `json:"canonical_arguments,omitempty"`
	Passes              []AcquisitionPass    `json:"passes"`
	Calls               int                  `json:"calls"`
	SourceBytes         int64                `json:"source_bytes"`
	ElapsedMillis       int64                `json:"elapsed_millis"`
	StopReason          string               `json:"stop_reason"`
	MissingMeasurements []string             `json:"missing_measurements,omitempty"`
	Findings            []AcquisitionFinding `json:"findings,omitempty"`
	// FindingsHash binds the canonical qualified findings. V3 replay
	// redecodes the archived payloads and requires this exact projection;
	// stored findings are never trusted as evidence.
	FindingsHash string `json:"findings_hash,omitempty"`
	// ObservationRefs is the selected witness set. Every entry resolves to
	// one payload in the manifest-bound acquisition archive.
	ObservationRefs []ReachabilityObservationRef `json:"observation_refs,omitempty"`
	ArchiveHash     string                       `json:"archive_hash,omitempty"`
	Hash            string                       `json:"hash"`
	// WitnessPayloads is the in-memory payload set the runner archives after
	// acquisition. It is never encoded into decision.json or the record
	// hash; the manifest-bound archive is the persisted copy.
	WitnessPayloads []RecordedObservation `json:"-"`
	// admittedOperationKeys is a non-serialized qualifier-owned admission
	// set. It is rebuilt by the reducer in live acquisition and replay; a
	// serialized finding basis can never populate it.
	admittedOperationKeys map[string]bool `json:"-"`
	// admittedLauncherKeys is the non-serialized launcher admission map
	// from the full PrerequisiteKey.String() identity to the canonical
	// blocker fingerprint. It is rebuilt only by the launcher reducer in
	// live acquisition and replay; a serialized COMMON_BLOCKER can never
	// populate it.
	admittedLauncherKeys map[string]string `json:"-"`
}

// CanonicalAcquisitionHash is the identity a decision package binds. Fields
// introduced by a later schema are zeroed for earlier records so their
// recorded hashes keep their original meaning; no artifact is rewritten.
func CanonicalAcquisitionHash(a EvidenceAcquisition) string {
	a.Hash = ""
	// Wall-clock duration is diagnostic only; excluding it keeps the
	// identity stable across a live run and its offline replay.
	a.ElapsedMillis = 0
	if !acquisitionSchemaIsV4(a.SchemaVersion) {
		// The full identity, scope and entry bindings are v4-only. They are
		// absent from historical bytes; zeroing them here keeps a v1-v3
		// record's canonical hash exactly what it was when recorded.
		a.RunID = ""
		a.EntryModulePolicy = ""
		a.Scope = nil
		a.Passes = legacyAcquisitionPasses(a.Passes)
		a.Findings = legacyAcquisitionFindings(a.Findings)
		a.ObservationRefs = legacyObservationRefs(a.ObservationRefs)
	}
	if a.SchemaVersion != EvidenceAcquisitionSchemaVersionV3 && !acquisitionSchemaIsV4(a.SchemaVersion) {
		a.RequirementSetHash = ""
		a.ProfileAbsent = false
		a.TargetAbsent = false
		a.EffectiveBuildAbsent = false
		a.CanonicalArguments = nil
		a.FindingsHash = ""
	}
	return hashCanonical(a)
}

func legacyAcquisitionPasses(passes []AcquisitionPass) []AcquisitionPass {
	out := make([]AcquisitionPass, len(passes))
	for i, pass := range passes {
		out[i] = pass
		out[i].Calls = append([]AcquisitionCall(nil), pass.Calls...)
		for j := range out[i].Calls {
			out[i].Calls[j].ObservationKey = nil
		}
	}
	return out
}

func legacyAcquisitionFindings(findings []AcquisitionFinding) []AcquisitionFinding {
	out := append([]AcquisitionFinding(nil), findings...)
	for i := range out {
		out[i].AffectedEntry = ""
		out[i].AffectedEntryIndex = nil
		out[i].Branch = ""
		out[i].CoveredBranches = nil
		out[i].ClosedAbsenceScope = nil
		out[i].ObservationRefs = legacyObservationRefs(out[i].ObservationRefs)
	}
	return out
}

func legacyObservationRefs(refs []ReachabilityObservationRef) []ReachabilityObservationRef {
	out := append([]ReachabilityObservationRef(nil), refs...)
	for i := range out {
		out[i].RunID = ""
		out[i].Attempt = 0
		out[i].SessionRole = ""
		out[i].Phase = ""
	}
	return out
}

// SchemaValid reports whether the record names a supported acquisition
// schema. v1-v3 remain readable history; new runs write v4.
func (a EvidenceAcquisition) SchemaValid() bool {
	switch a.SchemaVersion {
	case EvidenceAcquisitionSchemaVersionV1, EvidenceAcquisitionSchemaVersionV2,
		EvidenceAcquisitionSchemaVersionV3, EvidenceAcquisitionSchemaVersionV4:
		return true
	}
	return false
}

func acquisitionBindsAffectedEntry(a EvidenceAcquisition) bool {
	if strings.TrimSpace(a.AdvisoryEntry) != "" {
		return true
	}
	for _, requirement := range a.Requirements {
		if strings.TrimSpace(requirement.AffectedEntry) != "" {
			return true
		}
	}
	return false
}

// Validate checks the record's self identity and its schema-specific
// provenance bindings. v3 and v4 bind the canonical requirement set,
// explicit target/profile/build absence and the canonical argument set. v4
// additionally binds the run namespace, the one pinned scope, the full
// observation keys and the executed-call/argument join.
func (a EvidenceAcquisition) Validate() error {
	if !a.SchemaValid() {
		return fmt.Errorf("invalid acquisition schema_version %q", a.SchemaVersion)
	}
	if strings.TrimSpace(a.FindingID) == "" {
		return errors.New("acquisition finding_id is required")
	}
	if a.Hash != CanonicalAcquisitionHash(a) {
		return errors.New("acquisition hash does not match its content")
	}
	v3plus := a.SchemaVersion == EvidenceAcquisitionSchemaVersionV3 || acquisitionSchemaIsV4(a.SchemaVersion)
	if a.SchemaVersion == EvidenceAcquisitionSchemaVersionV2 || v3plus {
		if a.AcquisitionOwner != VerificationRoleAcquisition {
			return errors.New("acquisition owner must be ACQUISITION")
		}
		if strings.TrimSpace(a.AcquisitionSessionID) == "" {
			return errors.New("acquisition session id is required")
		}
		if a.RequestedProfileIdentity != nil {
			if err := a.RequestedProfileIdentity.Validate(); err != nil {
				return fmt.Errorf("acquisition profile identity: %w", err)
			}
		}
		if strings.TrimSpace(a.ArchiveHash) == "" {
			return errors.New("acquisition archive_hash is required")
		}
		if a.Calls < 0 || a.Calls > AcquisitionMaxCalls {
			return fmt.Errorf("acquisition calls %d exceed the hard cap %d", a.Calls, AcquisitionMaxCalls)
		}
		if a.SourceBytes < 0 || a.SourceBytes > AcquisitionMaxSourceBytes {
			return fmt.Errorf("acquisition source_bytes %d exceed the hard cap %d", a.SourceBytes, AcquisitionMaxSourceBytes)
		}
		seen := map[string]bool{}
		for _, ref := range a.ObservationRefs {
			if strings.TrimSpace(ref.ID) == "" || strings.TrimSpace(ref.Tool) == "" {
				return errors.New("acquisition observation reference requires id and tool")
			}
			if v3plus {
				if ref.Owner == "" || strings.TrimSpace(ref.SessionID) == "" || strings.TrimSpace(ref.PayloadHash) == "" {
					return fmt.Errorf("acquisition observation %q requires owner, session and payload hash", ref.ID)
				}
			} else if ref.Owner != VerificationRoleAcquisition || ref.SessionID != a.AcquisitionSessionID {
				return fmt.Errorf("acquisition observation %q is not owned by the acquisition session", ref.ID)
			}
			if acquisitionSchemaIsV4(a.SchemaVersion) {
				if !ref.FullKey() {
					return fmt.Errorf("v4 acquisition observation %q lacks the full run/session/role/phase/tool identity", ref.ID)
				}
				if ref.Owner == VerificationRoleAcquisition {
					if ref.RunID != a.RunID || ref.SessionID != a.AcquisitionSessionID ||
						ref.SessionRole != SessionRoleAcquisition || ref.Phase != SessionPhaseAcquisition {
						return fmt.Errorf("v4 acquisition observation %q is not owned by the acquisition run/session", ref.ID)
					}
				}
			}
			key := ref.Key()
			if seen[key] {
				return fmt.Errorf("acquisition observation %q is repeated", ref.ID)
			}
			seen[key] = true
		}
	}
	if v3plus {
		if a.RequestedProfileIdentity != nil && a.ProfileAbsent {
			return errors.New("acquisition cannot both carry a profile and declare its absence")
		}
		if a.RequestedTarget != nil && a.TargetAbsent {
			return errors.New("acquisition cannot both carry a target and declare its absence")
		}
		if a.RequestedProfileIdentity != nil {
			if err := a.RequestedProfileIdentity.Validate(); err != nil {
				return fmt.Errorf("acquisition profile identity: %w", err)
			}
			if profileDigestOf(a.RequestedProfileIdentity) != a.RequestedProfileIdentity.SHA256 {
				return errors.New("acquisition profile identity digest does not match its content")
			}
		}
		if a.EffectiveBuildHash != "" && a.EffectiveBuildAbsent {
			return errors.New("acquisition cannot both carry an effective build and declare its absence")
		}
		if a.RequirementSetHash != "" {
			if got := CanonicalPrerequisiteRequirementsHash(a.Requirements); got != a.RequirementSetHash {
				return fmt.Errorf("acquisition requirement_set_hash %s does not match the canonical requirement list %s", a.RequirementSetHash, got)
			}
		} else if len(a.Requirements) > 0 {
			return errors.New("acquisition carries requirements without a requirement_set_hash")
		}
		if !equalStringSlices(a.CanonicalArguments, a.ScopedArguments) {
			return errors.New("acquisition canonical_arguments must equal the scoped argument identities")
		}
		if a.FindingsHash != "" {
			if got := CanonicalAcquisitionFindingsHash(a.Findings); got != a.FindingsHash {
				return fmt.Errorf("acquisition findings_hash %s does not match the canonical findings %s", a.FindingsHash, got)
			}
		} else if len(a.Findings) > 0 {
			return errors.New("acquisition carries findings without a findings_hash")
		}
		for i, finding := range a.Findings {
			if !finding.Basis.valid() {
				return fmt.Errorf("acquisition finding %d declares unknown basis %q", i, finding.Basis)
			}
			if acquisitionSchemaIsV4(a.SchemaVersion) {
				switch finding.Kind {
				case AcquisitionFindingDefectOperationAbsent:
					if finding.Basis != AcquisitionBasisRootedNoInvocation {
						return fmt.Errorf("v4 acquisition finding %d cannot project operation absence without the ROOTED_NO_INVOCATION basis", i)
					}
					if !finding.Qualified || finding.Coverage != evidencetools.CompletenessComplete ||
						finding.AffectedEntryIndex == nil || len(finding.ObservationRefs) < 2 {
						return fmt.Errorf("v4 acquisition finding %d is not a complete rooted operation-absence projection", i)
					}
				case AcquisitionFindingExactOperationPresent:
					if finding.Basis != "" {
						return fmt.Errorf("v4 acquisition finding %d cannot smuggle a positive operation basis", i)
					}
				case AcquisitionFindingCommonBlocker:
					if finding.Basis != AcquisitionBasisRootedLauncherCensus {
						return fmt.Errorf("v4 acquisition finding %d cannot project a common blocker without the ROOTED_LAUNCHER_CENSUS basis", i)
					}
					if !finding.Qualified || finding.Coverage != evidencetools.CompletenessComplete ||
						finding.AffectedEntryIndex == nil || len(finding.ObservationRefs) < 2 ||
						strings.TrimSpace(finding.Subject) == "" || strings.TrimSpace(finding.Branch) == "" {
						return fmt.Errorf("v4 acquisition finding %d is not a complete exact launcher-census blocker", i)
					}
				case AcquisitionFindingLauncherCensusUnresolved:
					if finding.Basis != "" {
						return fmt.Errorf("v4 acquisition finding %d cannot smuggle a launcher blocker basis into an unresolved result", i)
					}
					if finding.Qualified {
						return fmt.Errorf("v4 acquisition finding %d cannot qualify a non-polar launcher census", i)
					}
				}
			}
			if acquisitionSchemaIsV4(a.SchemaVersion) && finding.Qualified && acquisitionBindsAffectedEntry(a) {
				if strings.TrimSpace(finding.AffectedEntry) == "" {
					return fmt.Errorf("v4 acquisition finding %d is qualified without an affected-entry binding", i)
				}
				if a.Scope != nil && a.Scope.RequirementBindingHash != "" &&
					(finding.AffectedEntryIndex == nil || fmt.Sprintf("affected[%d]", *finding.AffectedEntryIndex) != finding.AffectedEntry) {
					return fmt.Errorf("v4 acquisition finding %d does not bind an original affected index", i)
				}
				if len(finding.ObservationRefs) == 0 {
					return fmt.Errorf("v4 acquisition finding %d is qualified without a supporting observation", i)
				}
			}
			for _, ref := range finding.ObservationRefs {
				if ref.Owner == "" || strings.TrimSpace(ref.SessionID) == "" ||
					strings.TrimSpace(ref.ID) == "" || strings.TrimSpace(ref.PayloadHash) == "" {
					return fmt.Errorf("acquisition finding %d witness %q requires owner, session, observation id and payload hash", i, ref.ID)
				}
				if acquisitionSchemaIsV4(a.SchemaVersion) && !ref.FullKey() {
					return fmt.Errorf("v4 acquisition finding %d witness %q lacks the full observation identity", i, ref.ID)
				}
				key := ref.Key()
				resolved := false
				for _, selected := range a.ObservationRefs {
					if selected.Key() == key && selected.PayloadHash == ref.PayloadHash {
						resolved = true
						break
					}
				}
				if !resolved {
					return fmt.Errorf("acquisition finding %d witness %q is not in the selected witness set", i, ref.ID)
				}
			}
			if finding.Kind == AcquisitionFindingEntryModuleExcluded {
				if a.EntryModulePolicy != EntryModuleExclusionPolicyVersion {
					return fmt.Errorf("acquisition finding %d emits ENTRY_MODULE_EXCLUDED without the versioned policy", i)
				}
				if !finding.Qualified || strings.TrimSpace(finding.Subject) == "" ||
					strings.TrimSpace(finding.AffectedEntry) == "" || finding.AffectedEntryIndex == nil ||
					len(finding.CoveredBranches) == 0 {
					return fmt.Errorf("acquisition finding %d is not a complete ENTRY_MODULE_EXCLUDED projection", i)
				}
				if fmt.Sprintf("affected[%d]", *finding.AffectedEntryIndex) != finding.AffectedEntry {
					return fmt.Errorf("acquisition finding %d affected entry and index disagree", i)
				}
			}
		}
	}
	if a.EntryModulePolicy != "" && a.EntryModulePolicy != EntryModuleExclusionPolicyVersion {
		return fmt.Errorf("acquisition entry_module_policy %q is not %s", a.EntryModulePolicy, EntryModuleExclusionPolicyVersion)
	}
	if a.EntryModulePolicy != "" && !acquisitionSchemaIsV4(a.SchemaVersion) {
		return errors.New("entry-module exclusion requires the v4 acquisition identity policy")
	}
	if acquisitionSchemaIsV4(a.SchemaVersion) {
		if err := a.validateV4Bindings(); err != nil {
			return err
		}
	}
	return nil
}

// CanonicalAcquisitionFindingsHash is the stable identity of the qualified
// finding projection. Detail and evidence references participate so a changed
// payload cannot keep an old qualification.
func CanonicalAcquisitionFindingsHash(findings []AcquisitionFinding) string {
	return hashCanonical(CanonicalAcquisitionFindings(findings))
}

// CanonicalAcquisitionFindings sorts the finding projection deterministically
// and strips no semantic field.
func CanonicalAcquisitionFindings(findings []AcquisitionFinding) []AcquisitionFinding {
	out := append([]AcquisitionFinding(nil), findings...)
	for i := range out {
		out[i].ObservationRefs = append([]ReachabilityObservationRef(nil), out[i].ObservationRefs...)
		out[i].CoveredBranches = dedupeSortedStrings(out[i].CoveredBranches)
		out[i].EvidenceRefs = dedupeSortedStrings(out[i].EvidenceRefs)
		sort.Slice(out[i].ObservationRefs, func(a, b int) bool {
			return out[i].ObservationRefs[a].Key() < out[i].ObservationRefs[b].Key()
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		ka := string(a.Kind) + "\x00" + string(a.Basis) + "\x00" + a.Subject + "\x00" + a.AffectedEntry + "\x00" + affectedIndexKey(a.AffectedEntryIndex) + "\x00" + a.Branch +
			"\x00" + strings.Join(a.CoveredBranches, ",") +
			"\x00" + a.Detail + "\x00" + boolKey(a.Qualified) + "\x00" + string(a.Coverage) + "\x00" + strings.Join(a.EvidenceRefs, ",")
		kb := string(b.Kind) + "\x00" + string(b.Basis) + "\x00" + b.Subject + "\x00" + b.AffectedEntry + "\x00" + affectedIndexKey(b.AffectedEntryIndex) + "\x00" + b.Branch +
			"\x00" + strings.Join(b.CoveredBranches, ",") +
			"\x00" + b.Detail + "\x00" + boolKey(b.Qualified) + "\x00" + string(b.Coverage) + "\x00" + strings.Join(b.EvidenceRefs, ",")
		return ka < kb
	})
	return out
}

func affectedIndexKey(index *int) string {
	if index == nil {
		return "-"
	}
	return fmt.Sprintf("%d", *index)
}

func boolKey(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

func equalStringSlices(a, b []string) bool {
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

// CanonicalAcquisitionArchiveHash is the content identity of the selected
// acquisition witness archive. It excludes no payload: the archive is the
// evidence.
func CanonicalAcquisitionArchiveHash(a ObservationArchive) string {
	return hashCanonical(a)
}

// BuildAcquisitionArchive selects the witness observations named by the
// acquisition record (and its findings), binds each payload hash, and stamps
// the acquisition owner/session onto the archived projections. Unrelated
// probes are not copied. The returned record carries the archive identity and
// a recomputed self-hash.
func BuildAcquisitionArchive(acq EvidenceAcquisition, observations []RecordedObservation) (ObservationArchive, EvidenceAcquisition, error) {
	if acquisitionSchemaIsV4(acq.SchemaVersion) {
		return buildAcquisitionArchiveV4(acq, observations)
	}
	archive := ObservationArchive{SchemaVersion: ObservationArchiveSchemaVersion, Payloads: map[string]json.RawMessage{}}
	if acq.SchemaVersion != EvidenceAcquisitionSchemaVersionV3 && acq.SchemaVersion != EvidenceAcquisitionSchemaVersionV2 {
		return archive, acq, fmt.Errorf("acquisition archive requires %s or %s, got %q",
			EvidenceAcquisitionSchemaVersionV2, EvidenceAcquisitionSchemaVersionV3, acq.SchemaVersion)
	}
	if acq.AcquisitionOwner != VerificationRoleAcquisition || strings.TrimSpace(acq.AcquisitionSessionID) == "" {
		return archive, acq, errors.New("acquisition archive requires the acquisition owner and session")
	}
	byKey := map[string]RecordedObservation{}
	byID := map[string][]RecordedObservation{}
	for _, obs := range observations {
		if strings.TrimSpace(obs.ID) == "" {
			continue
		}
		key := string(obs.Role) + "\x00" + obs.SessionID + "\x00" + obs.ID
		if _, exists := byKey[key]; exists {
			return archive, acq, fmt.Errorf("acquisition observations repeat identity %q", obs.ID)
		}
		byKey[key] = obs
		byID[obs.ID] = append(byID[obs.ID], obs)
	}
	refs := append([]ReachabilityObservationRef(nil), acq.ObservationRefs...)
	seenRef := map[string]bool{}
	for _, ref := range refs {
		seenRef[ref.ID] = true
	}
	for _, finding := range acq.Findings {
		for _, ref := range finding.ObservationRefs {
			if !seenRef[ref.ID] {
				seenRef[ref.ID] = true
				refs = append(refs, ref)
			}
		}
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].ID < refs[j].ID })
	selected := make([]RecordedObservation, 0, len(refs))
	normalized := make([]ReachabilityObservationRef, 0, len(refs))
	for _, ref := range refs {
		obs, ok := byKey[ref.Key()]
		if !ok {
			candidates := byID[ref.ID]
			if len(candidates) == 1 {
				obs, ok = candidates[0], true
			}
		}
		if !ok {
			return archive, acq, fmt.Errorf("acquisition witness %q is missing from the recorded observations", ref.ID)
		}
		if strings.TrimSpace(obs.DataSHA256) == "" {
			return archive, acq, fmt.Errorf("acquisition witness %q has no payload hash", ref.ID)
		}
		if strings.TrimSpace(ref.PayloadHash) != "" && ref.PayloadHash != obs.DataSHA256 {
			return archive, acq, fmt.Errorf("acquisition witness %q payload hash does not match its record", ref.ID)
		}
		if strings.TrimSpace(ref.Tool) != "" && ref.Tool != obs.Tool {
			return archive, acq, fmt.Errorf("acquisition witness %q tool does not match its record", ref.ID)
		}
		if acq.SchemaVersion == EvidenceAcquisitionSchemaVersionV2 {
			obs.Role = VerificationRoleAcquisition
			obs.SessionID = acq.AcquisitionSessionID
		} else {
			// Reused role observations keep their original owner/session.
			if obs.Role == "" {
				obs.Role = VerificationRoleAcquisition
			}
			if obs.SessionID == "" {
				obs.SessionID = acq.AcquisitionSessionID
			}
			if ref.Owner != "" && ref.Owner != obs.Role {
				return archive, acq, fmt.Errorf("acquisition witness %q owner %s does not match its archived observation %s", ref.ID, ref.Owner, obs.Role)
			}
			if ref.SessionID != "" && ref.SessionID != obs.SessionID {
				return archive, acq, fmt.Errorf("acquisition witness %q session does not match its archived observation", ref.ID)
			}
		}
		if len(obs.Payload) == 0 {
			return archive, acq, fmt.Errorf("acquisition witness %q has no payload to archive", ref.ID)
		}
		archive.projectPayload(&obs)
		selected = append(selected, obs)
		normalized = append(normalized, ReachabilityObservationRef{
			ID: obs.ID, Tool: obs.Tool, Owner: obs.Role,
			SessionID: obs.SessionID, PayloadHash: obs.DataSHA256,
			Status: obs.Status, Completeness: obs.Completeness, Scope: obs.Scope,
		})
	}
	archive.Observations = selected
	acq.ObservationRefs = normalized
	if acq.SchemaVersion == EvidenceAcquisitionSchemaVersionV3 {
		acq.Requirements = CanonicalPrerequisiteRequirements(acq.Requirements)
		acq.RequirementSetHash = CanonicalPrerequisiteRequirementsHash(acq.Requirements)
		acq.ProfileAbsent = acq.RequestedProfileIdentity == nil
		acq.TargetAbsent = acq.RequestedTarget == nil
		acq.EffectiveBuildAbsent = strings.TrimSpace(acq.EffectiveBuildHash) == ""
		acq.ScopedArguments = dedupeSortedStrings(acq.ScopedArguments)
		acq.CanonicalArguments = make([]string, len(acq.ScopedArguments))
		copy(acq.CanonicalArguments, acq.ScopedArguments)
		acq.Findings = CanonicalAcquisitionFindings(acq.Findings)
		acq.FindingsHash = CanonicalAcquisitionFindingsHash(acq.Findings)
	}
	acq.ArchiveHash = CanonicalAcquisitionArchiveHash(archive)
	acq.Hash = CanonicalAcquisitionHash(acq)
	return archive, acq, nil
}

// ValidateAcquisitionArchive resolves every decisive acquisition reference in
// the owning archive and rejects missing, foreign, repeated or tampered
// payloads. It does not re-run a probe.
func ValidateAcquisitionArchive(acq EvidenceAcquisition, archive ObservationArchive, rolePools ...[]RecordedObservation) error {
	if err := acq.Validate(); err != nil {
		return err
	}
	if acquisitionSchemaIsV4(acq.SchemaVersion) {
		return validateAcquisitionArchiveV4(acq, archive, rolePools...)
	}
	if acq.SchemaVersion != EvidenceAcquisitionSchemaVersionV3 && acq.SchemaVersion != EvidenceAcquisitionSchemaVersionV2 {
		return fmt.Errorf("acquisition archive validation requires %s or %s", EvidenceAcquisitionSchemaVersionV2, EvidenceAcquisitionSchemaVersionV3)
	}
	if archive.SchemaVersion != ObservationArchiveSchemaVersion {
		return fmt.Errorf("acquisition archive schema %q is not %s", archive.SchemaVersion, ObservationArchiveSchemaVersion)
	}
	if got := CanonicalAcquisitionArchiveHash(archive); got != acq.ArchiveHash {
		return fmt.Errorf("acquisition archive hash %s does not match the record %s", got, acq.ArchiveHash)
	}
	byID := map[string]RecordedObservation{}
	for _, obs := range archive.Observations {
		if obs.ID == "" {
			return errors.New("acquisition archive carries an observation without id")
		}
		if obs.Role == "" || strings.TrimSpace(obs.SessionID) == "" {
			return fmt.Errorf("acquisition archive observation %q has no owner or session", obs.ID)
		}
		if acq.SchemaVersion == EvidenceAcquisitionSchemaVersionV2 &&
			(obs.Role != VerificationRoleAcquisition || obs.SessionID != acq.AcquisitionSessionID) {
			return fmt.Errorf("acquisition archive observation %q is not owned by the acquisition session", obs.ID)
		}
		if obs.DataSHA256 == "" {
			return fmt.Errorf("acquisition archive observation %q has no payload hash", obs.ID)
		}
		if payload, ok := archive.Payloads[obs.DataSHA256]; !ok || len(payload) == 0 {
			return fmt.Errorf("acquisition archive observation %q has no payload table entry", obs.ID)
		}
		if _, exists := byID[obs.ID]; exists {
			return fmt.Errorf("acquisition archive repeats observation %q", obs.ID)
		}
		byID[obs.ID] = obs
	}
	if len(acq.ObservationRefs) != len(byID) {
		return fmt.Errorf("acquisition record names %d witnesses but the archive carries %d", len(acq.ObservationRefs), len(byID))
	}
	for _, ref := range acq.ObservationRefs {
		obs, ok := byID[ref.ID]
		if !ok {
			return fmt.Errorf("acquisition witness %q is missing from the archive", ref.ID)
		}
		if acq.SchemaVersion == EvidenceAcquisitionSchemaVersionV2 {
			if ref.Owner != VerificationRoleAcquisition || ref.SessionID != acq.AcquisitionSessionID {
				return fmt.Errorf("acquisition witness %q is not owned by the acquisition session", ref.ID)
			}
		} else if ref.Owner != obs.Role || ref.SessionID != obs.SessionID {
			return fmt.Errorf("acquisition witness %q owner/session does not match the archive", ref.ID)
		}
		if ref.PayloadHash != obs.DataSHA256 || ref.Tool != obs.Tool || ref.Status != obs.Status {
			return fmt.Errorf("acquisition witness %q does not match its archived payload", ref.ID)
		}
	}
	for _, finding := range acq.Findings {
		for _, ref := range finding.ObservationRefs {
			obs, ok := byID[ref.ID]
			if !ok {
				return fmt.Errorf("finding witness %q is missing from the archive", ref.ID)
			}
			if ref.PayloadHash != "" && ref.PayloadHash != obs.DataSHA256 {
				return fmt.Errorf("finding witness %q payload hash does not match the archive", ref.ID)
			}
			if ref.Tool != "" && ref.Tool != obs.Tool {
				return fmt.Errorf("finding witness %q tool does not match the archive", ref.ID)
			}
		}
	}
	return nil
}

// AcquisitionReplayInput is the pinned, non-live surface the pure witness
// decoder may read. It carries no expected verdict and no stored findings.
type AcquisitionReplayInput struct {
	FindingID      string
	SnapshotHash   string
	Scope          DecisionScope
	AdvisoryDigest string
	AdvisoryEntry  string
	// AdvisoryRaw is the pinned advisory document the reviewed descriptors
	// are corroborated against. It is authority input, never probe output.
	AdvisoryRaw         []byte
	Target              *TriageTarget
	Profile             *TriageProfile
	EffectiveBuildHash  string
	MeasuredBuildHash   string
	ReleaseScope        *ReleasePackageScope
	ReleaseScopeBinding *affected.ReleasePackageScopeBinding
	Dependency          *DependencyApplicability
	AdvisorySymbols     []string
	AffectedSymbols     []AffectedSymbol
	Requirements        []PrerequisiteRequirement
	RequirementBinding  *PrerequisiteRequirementBinding
	// LauncherAuthority is the independent reviewed launcher-authority blob
	// the offline qualifier joins to the archived census receipt. It is
	// never recovered from the proof payload.
	LauncherAuthority     *CapturedLauncherAuthority
	Facts                 []ReachabilityFact
	Observations          []RecordedObservation
	BlindObservations     []RecordedObservation
	ChallengeObservations []RecordedObservation
	// RolePools are the manifest-bound role stores. v4 resolves every reused
	// reference against these identities; there is no id-only fallback.
	RolePools []AcquisitionRolePool
}

// RederiveAcquisitionFindings is the one pure witness decoder used by live
// publication and offline replay. It redecodes every archived payload through
// the same analysis functions the live acquisition used, rederives qualified
// findings and rejects a recorded projection that differs. Stored findings
// are never trusted as evidence.
func RederiveAcquisitionFindings(acq EvidenceAcquisition, archive ObservationArchive, in AcquisitionReplayInput) (EvidenceAcquisition, error) {
	if acq.SchemaVersion != EvidenceAcquisitionSchemaVersionV3 && !acquisitionSchemaIsV4(acq.SchemaVersion) {
		return acq, fmt.Errorf("acquisition finding rederivation requires %s or %s", EvidenceAcquisitionSchemaVersionV3, EvidenceAcquisitionSchemaVersionV4)
	}
	v4 := acquisitionSchemaIsV4(acq.SchemaVersion)
	if !v4 {
		in.RequirementBinding = nil
	}
	var roleObservations []RecordedObservation
	if v4 {
		normalized, err := normalizeAcquisitionRolePools(in.RolePools)
		if err != nil {
			return acq, err
		}
		roleObservations = normalized
		if err := ValidateAcquisitionArchive(acq, archive, roleObservations); err != nil {
			return acq, err
		}
		if in.RequirementBinding != nil {
			in.Requirements = in.RequirementBinding.Requirements
		}
		pinned := CanonicalPrerequisiteRequirements(in.Requirements)
		if got := CanonicalPrerequisiteRequirementsHash(pinned); got != acq.RequirementSetHash {
			return acq, fmt.Errorf("acquisition requirement set %s does not match the pinned requirements %s", acq.RequirementSetHash, got)
		}
		if hashCanonical(acq.Requirements) != hashCanonical(pinned) {
			return acq, errors.New("acquisition requirements do not match the independently pinned requirement binding")
		}
		expectedScope := prerequisiteScopeFor(PrerequisitePlanInput{
			FindingID: in.FindingID, SnapshotHash: in.SnapshotHash,
			EffectiveBuildHash: in.EffectiveBuildHash, AdvisoryDigest: in.AdvisoryDigest,
			MeasuredBuildHash: in.MeasuredBuildHash, ReleaseScope: in.ReleaseScope,
			AffectedEntry: in.AdvisoryEntry, Target: in.Target, Profile: in.Profile,
			Dependency:         in.Dependency,
			RequirementBinding: in.RequirementBinding,
		})
		if acq.Scope == nil || hashCanonical(*acq.Scope) != hashCanonical(expectedScope) {
			return acq, errors.New("acquisition scope does not match the independently pinned scope")
		}
		acq.Requirements = pinned
	} else {
		if err := ValidateAcquisitionArchive(acq, archive); err != nil {
			return acq, err
		}
	}
	archive = cloneObservationArchive(archive)
	if err := archive.resolvePayloads(); err != nil {
		return acq, err
	}
	state := &acquisitionState{
		in: AcquisitionInput{
			FindingID: in.FindingID, SnapshotHash: in.SnapshotHash, Scope: in.Scope,
			AdvisoryDigest: in.AdvisoryDigest, AdvisoryEntry: in.AdvisoryEntry,
			AdvisoryRaw:     append([]byte(nil), in.AdvisoryRaw...),
			RequestedTarget: in.Target, Profile: in.Profile,
			EffectiveBuildHash: in.EffectiveBuildHash, ReleaseScope: in.ReleaseScope,
			ReleaseScopeBinding: in.ReleaseScopeBinding,
			MeasuredBuildHash:   in.MeasuredBuildHash,
			Dependency:          in.Dependency, AdvisorySymbols: in.AdvisorySymbols,
			AffectedSymbols: in.AffectedSymbols, Requirements: acq.Requirements,
			RequirementBinding: in.RequirementBinding,
			LauncherAuthority:  cloneCapturedLauncherAuthority(in.LauncherAuthority),
			Observations:       in.Observations, BlindObservations: in.BlindObservations,
			ChallengeObservations: in.ChallengeObservations, ReachabilityFacts: in.Facts,
			RolePools: in.RolePools,
		},
		acq:                  acq,
		defined:              map[string]bool{},
		observed:             map[string]bool{},
		observedLegacy:       map[string]bool{},
		rolePoolObservations: roleObservations,
		callers:              map[string][]PrerequisiteCallerSite{},
		callersKnown:         map[string]bool{},
		guards:               map[string]acquisitionGuardEvidence{},
		config:               map[string]acquisitionConfigEvidence{},
		traceClosed:          map[string]bool{},
		tracePath:            map[string]bool{},
		scopedArguments:      map[string]bool{},
	}
	state.seedExistingEvidence()
	argsByObservation := map[string]json.RawMessage{}
	for _, pass := range acq.Passes {
		for _, call := range pass.Calls {
			if !call.Executed || call.ObservationID == "" {
				continue
			}
			key := call.ObservationID
			if v4 {
				if call.ObservationKey == nil {
					return acq, fmt.Errorf("v4 acquisition call %s has no full observation key", call.Tool)
				}
				key = call.ObservationKey.String()
			}
			argsByObservation[key] = append(json.RawMessage(nil), call.Arguments...)
		}
	}
	var probes []RecordedObservation
	for _, obs := range archive.Observations {
		var args map[string]any
		lookup := obs.ID
		if v4 && obs.Key != nil {
			lookup = obs.Key.String()
		}
		if raw := argsByObservation[lookup]; len(raw) > 0 {
			_ = json.Unmarshal(raw, &args)
		}
		state.ingestObservation(obs, args)
		probes = append(probes, obs)
	}
	state.probeObservations = append([]RecordedObservation(nil), probes...)
	if v4 {
		if err := state.rederiveOperationCensusFindings(); err != nil {
			return acq, err
		}
		if err := state.rederiveLauncherCensusFindings(); err != nil {
			return acq, err
		}
	}
	if len(probes) > 0 {
		facts := BuildReachabilityFacts(ReachabilityFactInput{
			FindingID: in.FindingID, Scope: in.Scope, SnapshotHash: in.SnapshotHash,
			ProfileDigest: profileDigestOf(in.Profile), ReleaseScope: in.ReleaseScope,
			ReleaseScopeBinding: in.ReleaseScopeBinding, MeasuredBuildHash: in.MeasuredBuildHash,
			EffectiveBuildHash: in.EffectiveBuildHash,
			EntryModulePolicy:  acq.EntryModulePolicy,
			Dependency:         in.Dependency, AdvisorySymbols: in.AdvisorySymbols,
			AffectedSymbols: in.AffectedSymbols, Observations: probes,
			RequirementBinding: in.RequirementBinding,
		})
		state.ingestFacts(withoutEntryModuleFacts(facts), true)
		state.refreshModuleFacts()
		state.ingestFacts(ownedEntryModuleFacts(state.moduleFacts, probes), true)
	}
	rederived := CanonicalAcquisitionFindings(state.findings)
	if got := CanonicalAcquisitionFindingsHash(rederived); got != acq.FindingsHash {
		return acq, fmt.Errorf("acquisition findings drift: archived payloads rederive %s, record binds %s", got, acq.FindingsHash)
	}
	if v4 {
		rederivedRefs, err := canonicalAcquisitionRefs(state.selectedObservationRefs())
		if err != nil {
			return acq, err
		}
		storedRefs, err := canonicalAcquisitionRefs(acq.ObservationRefs)
		if err != nil {
			return acq, err
		}
		if hashCanonical(rederivedRefs) != hashCanonical(storedRefs) {
			return acq, errors.New("acquisition witness references drift from the archived observations")
		}
	}
	acq.Findings = rederived
	acq.admittedOperationKeys = state.acq.admittedOperationKeys
	acq.admittedLauncherKeys = state.acq.admittedLauncherKeys
	return acq, nil
}

func cloneObservationArchive(archive ObservationArchive) ObservationArchive {
	out := archive
	out.Observations = append([]RecordedObservation(nil), archive.Observations...)
	out.Payloads = make(map[string]json.RawMessage, len(archive.Payloads))
	for key, payload := range archive.Payloads {
		out.Payloads[key] = append(json.RawMessage(nil), payload...)
	}
	return out
}

// AllAdvisorySubjectsCovered reports whether the supplied subject set covers
// every advisory-defined subject recorded for this acquisition.
func (a EvidenceAcquisition) AllAdvisorySubjectsCovered(covered map[string]bool) bool {
	if len(a.AdvisorySubjects) == 0 {
		return false
	}
	for _, subject := range a.AdvisorySubjects {
		if !covered[subject] {
			return false
		}
	}
	return true
}

// AcquisitionInput is everything the bounded acquirer may read. It never
// contains a resolution or an authorization bit.
type AcquisitionInput struct {
	FindingID    string
	SnapshotHash string
	Scope        DecisionScope
	// AcquisitionSessionID is the explicit code-owned probe identity. An
	// empty value selects a session id derived from the finding.
	AcquisitionSessionID string
	// RunID is the verified run/attempt namespace. Empty derives the
	// deterministic first-attempt identity for this finding.
	RunID string
	// RolePools are the manifest-bound investigator/blind/challenge
	// observation stores. Their identity is the only source of ownership for
	// reused role records.
	RolePools []AcquisitionRolePool
	// AdvisoryDigest binds the record to the frozen advisory bytes.
	AdvisoryDigest string
	AdvisoryEntry  string
	// AdvisoryRaw is the frozen primary advisory bytes. The rooted
	// operation qualifier uses them to corroborate a reviewed descriptor;
	// absence of these bytes keeps an operation absence open.
	AdvisoryRaw      []byte
	RequestedTarget  *TriageTarget
	RequestedProfile string
	// Profile is the explicit selected profile identity. When present it is
	// bound into the acquisition record and every prerequisite key.
	Profile            *TriageProfile
	EffectiveBuildHash string
	MeasuredBuildHash  string
	// RequirementBinding is the derived, canonical planner binding. When
	// present it is the only requirement source; Requirements is then a
	// convenience copy that must match.
	RequirementBinding *PrerequisiteRequirementBinding
	// Requirements are digest-bound, reviewable descriptions of advisory
	// operations/roles not represented in structured affected symbols. They
	// plan probes; they are never evidence that a condition holds.
	Requirements []PrerequisiteRequirement
	// LauncherAuthority is the exact reviewed launcher-authority blob
	// supplied with a prepared investigation. Planning derives the cohort
	// from it independently of any transient probe status; an absent blob
	// leaves the launcher capability absent.
	LauncherAuthority *CapturedLauncherAuthority
	// Budget is the one finding-wide budget. Acquisition reserves only what
	// the role sessions left unspent, after reviewers finish.
	Budget       *FindingBudget
	ReleaseScope *ReleasePackageScope
	// ReleaseScopeBinding is the independently pinned identity persisted with
	// the investigation projection. It is never derived from a probe payload.
	ReleaseScopeBinding   *affected.ReleasePackageScopeBinding
	Dependency            *DependencyApplicability
	AdvisorySymbols       []string
	AffectedSymbols       []AffectedSymbol
	Observations          []RecordedObservation
	BlindObservations     []RecordedObservation
	ChallengeObservations []RecordedObservation
	ReachabilityFacts     []ReachabilityFact
	// PreliminaryEvaluation is the same pure evaluation the writer will use.
	// Its justified answer stops acquisition without re-probing.
	PreliminaryEvaluation *PrerequisiteEvaluation
	Preliminary           TriageAnswer
	AdvisorySummary       string
	AdvisoryDetails       string
}

type acquisitionState struct {
	in       AcquisitionInput
	tools    ToolExecutor
	acq      EvidenceAcquisition
	started  time.Time
	deadline time.Time
	pass     int
	seen     map[string]bool
	defined  map[string]bool
	observed map[string]bool
	// observedLegacy keeps the historical v3 dedup rule (local id only).
	observedLegacy map[string]bool
	// rolePoolObservations are the full-key, owner-stamped copies of the
	// manifest-bound role stores. Reused refs resolve only here.
	rolePoolObservations []RecordedObservation
	// supportRefs are decisive scope observations (inventory/census) that
	// must survive even when no finding names them directly.
	supportRefs []ReachabilityObservationRef
	censusRefs  []ReachabilityObservationRef
	observable  interface{ Observations() []RecordedObservation }
	findings    []AcquisitionFinding
	moduleSites []acquisitionCallSite
	traceClosed map[string]bool
	tracePath   map[string]bool
	launchSites []PrerequisiteLauncherSite
	// callers maps an exact "package.symbol" to its observed product caller
	// sites. callersKnown distinguishes a root with zero callers from a
	// caller probe that never ran.
	callers      map[string][]PrerequisiteCallerSite
	callersKnown map[string]bool
	guards       map[string]acquisitionGuardEvidence
	config       map[string]acquisitionConfigEvidence
	// listenerCensusComplete is true only for a successful complete
	// find_listeners observation.
	listenerCensusComplete bool
	missing                []string
	// probeObservations holds every accepted acquisition observation; facts
	// are rebuilt from them through BuildReachabilityFacts.
	probeObservations []RecordedObservation
	probeFacts        []ReachabilityFact
	// moduleFacts are entry-module measurements projected once over every
	// role and acquisition observation. They replace per-source module facts
	// so conflicting complete inventories cannot close an entry.
	moduleFacts     []ReachabilityFact
	scopedArguments map[string]bool
	reservation     AcquisitionReservation
	hasReservation  bool
	evaluated       PrerequisiteEvaluation
	// liveContext is the caller's acquisition context. The launcher receipt
	// is qualified under it exactly once, before any proof or bytes commit.
	liveContext context.Context
	// launcherQualification is the one committed launcher result. Analysis
	// reuses it instead of requalifying under a later deadline.
	launcherQualification *launcherCensusQualification
	// operationQualification is the one committed operation-census result,
	// qualified before the receipt and its bytes were retained.
	operationQualification *operationCensusQualification
}

type acquisitionCallSite struct {
	Package     string `json:"package"`
	Function    string `json:"function"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Callee      string `json:"callee"`
	Column      int    `json:"column"`
	ModuleOwner string `json:"module_owner,omitempty"`
	DeadCode    bool   `json:"dead_code,omitempty"`
}

type acquisitionGuardEvidence struct {
	Gated    bool
	DeadCode bool
	Detail   string
}

type acquisitionConfigEvidence struct {
	Assignments int
	Blockers    []string
	Values      []string
}

// AcquireEvidence runs the bounded acquisition phase. It returns a record in
// every case; the caller decides whether the resulting evidence supports an
// answer. It never returns an error: tool failures are recorded and remain
// missing measurements.
func AcquireEvidence(ctx context.Context, tools ToolExecutor, in AcquisitionInput) EvidenceAcquisition {
	sessionID := strings.TrimSpace(in.AcquisitionSessionID)
	if sessionID == "" {
		sessionID = DeriveSessionID(in.FindingID, in.SnapshotHash, SessionRoleAcquisition, SessionPhaseAcquisition)
	}
	advisoryDigest := strings.TrimSpace(in.AdvisoryDigest)
	advisoryEntry := strings.TrimSpace(in.AdvisoryEntry)
	if in.Dependency != nil {
		if advisoryDigest == "" {
			advisoryDigest = strings.TrimSpace(in.Dependency.AdvisoryDigest)
		}
		if advisoryEntry == "" {
			advisoryEntry = strings.TrimSpace(in.Dependency.AffectedEntry)
		}
	}
	runID := strings.TrimSpace(in.RunID)
	if runID == "" {
		runID = AttemptRunID(in.FindingID, 1)
	}
	rolePools := append([]AcquisitionRolePool(nil), in.RolePools...)
	state := &acquisitionState{
		in:              in,
		tools:           tools,
		started:         time.Now(),
		seen:            map[string]bool{},
		defined:         map[string]bool{},
		observed:        map[string]bool{},
		observedLegacy:  map[string]bool{},
		traceClosed:     map[string]bool{},
		tracePath:       map[string]bool{},
		callers:         map[string][]PrerequisiteCallerSite{},
		callersKnown:    map[string]bool{},
		guards:          map[string]acquisitionGuardEvidence{},
		config:          map[string]acquisitionConfigEvidence{},
		scopedArguments: map[string]bool{},
	}
	requirements := clonePrerequisiteRequirements(in.Requirements)
	if in.RequirementBinding != nil {
		requirements = clonePrerequisiteRequirements(in.RequirementBinding.Requirements)
	}
	state.in.Requirements = requirements
	scope := prerequisiteScopeFor(PrerequisitePlanInput{
		FindingID: in.FindingID, SnapshotHash: in.SnapshotHash,
		EffectiveBuildHash: strings.TrimSpace(in.EffectiveBuildHash),
		MeasuredBuildHash:  in.MeasuredBuildHash, ReleaseScope: in.ReleaseScope,
		AdvisoryDigest: advisoryDigest, AffectedEntry: advisoryEntry,
		Target: in.RequestedTarget, Profile: in.Profile, Dependency: in.Dependency,
		RequirementBinding: in.RequirementBinding,
	})
	state.acq = EvidenceAcquisition{
		SchemaVersion:            EvidenceAcquisitionSchemaVersion,
		FindingID:                in.FindingID,
		SnapshotHash:             in.SnapshotHash,
		AcquisitionOwner:         VerificationRoleAcquisition,
		AcquisitionSessionID:     sessionID,
		RunID:                    runID,
		EntryModulePolicy:        EntryModulePolicyFor(in.ReleaseScope, in.RequirementBinding),
		Scope:                    &scope,
		AdvisoryDigest:           scope.AdvisoryDigest,
		AdvisoryEntry:            advisoryEntry,
		RequestedTarget:          cloneTriageTarget(in.RequestedTarget),
		RequestedProfile:         strings.TrimSpace(in.RequestedProfile),
		RequestedProfileIdentity: cloneTriageProfile(in.Profile),
		ProfileAbsent:            in.Profile == nil,
		TargetAbsent:             in.RequestedTarget == nil,
		EffectiveBuildHash:       strings.TrimSpace(in.EffectiveBuildHash),
		EffectiveBuildAbsent:     strings.TrimSpace(in.EffectiveBuildHash) == "",
		RequirementSetHash:       CanonicalPrerequisiteRequirementsHash(requirements),
		Requirements:             requirements,
		AdvisorySubjects:         exactAdvisorySubjects(TriageAnswerV7Input{TriageAnswerInput: TriageAnswerInput{AdvisorySymbols: in.AdvisorySymbols, AffectedSymbols: in.AffectedSymbols}}),
		Passes:                   []AcquisitionPass{{Number: 1}, {Number: 2}},
	}
	if len(rolePools) > 0 {
		normalized, err := normalizeAcquisitionRolePools(rolePools)
		if err != nil {
			state.missing = append(state.missing, "the role observation pools are not identity-valid: "+err.Error())
		} else {
			state.rolePoolObservations = normalized
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	state.liveContext = ctx
	state.deadline = state.started.Add(AcquisitionMaxDuration)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(state.deadline) {
		state.deadline = deadline
	}
	if reservation, err := in.Budget.ReserveAcquisition(sessionID, AcquisitionMaxCalls, AcquisitionMaxSourceBytes, AcquisitionMaxDuration); err == nil {
		state.reservation = reservation
		state.hasReservation = true
		if reservation.Deadline.Before(state.deadline) {
			state.deadline = reservation.Deadline
		}
	} else {
		state.missing = append(state.missing, "the finding budget has no remaining acquisition allowance: "+err.Error())
	}
	if tools != nil {
		for _, def := range tools.Definitions() {
			state.defined[def.Function.Name] = true
		}
		if observable, ok := tools.(interface{ Observations() []RecordedObservation }); ok {
			state.observable = observable
		}
	}

	state.seedExistingEvidence()
	// Only the shared pure prerequisite evaluation may stop acquisition.
	// A historical/legacy preliminary headline is not the same evidence
	// surface the writer consumes; stopping on it would publish an answer
	// that the prerequisite writer cannot reproduce.
	if in.PreliminaryEvaluation != nil && in.PreliminaryEvaluation.Justified() {
		state.acq.StopReason = string(AcquisitionStoppedAnswered)
		return state.finish()
	}
	if in.Preliminary.Status == TriageStatusNotCovered {
		state.acq.StopReason = string(AcquisitionStoppedNotApplicable)
		state.missing = append(state.missing, "the analysis target does not cover the requested target")
		return state.finish()
	}
	if in.Preliminary.Status == TriageStatusNotAssessed {
		state.acq.StopReason = string(AcquisitionStoppedNotApplicable)
		state.missing = append(state.missing, "a technical failure prevented the assessment")
		return state.finish()
	}
	if tools == nil {
		state.acq.StopReason = string(AcquisitionStoppedUnavailable)
		state.missing = append(state.missing, "no read-only probe surface is configured for this run")
		return state.finish()
	}
	if len(state.defined) == 0 {
		state.acq.StopReason = string(AcquisitionStoppedUnavailable)
		state.missing = append(state.missing, "the configured tool surface advertises no read-only probe")
		return state.finish()
	}
	if state.decided() {
		state.acq.StopReason = string(AcquisitionStoppedAnswered)
		return state.finish()
	}

	state.pass = 1
	state.runFirstPass(ctx)
	state.analyze()
	if state.decided() {
		state.acq.StopReason = string(AcquisitionStoppedAnswered)
		return state.finish()
	}
	state.pass = 2
	if state.canRunSecondPass() && !state.budgetExhausted(ctx) {
		state.runSecondPass(ctx)
		state.analyze()
	}
	if state.decided() {
		state.acq.StopReason = string(AcquisitionStoppedAnswered)
	} else if state.budgetExhausted(ctx) {
		state.acq.StopReason = string(AcquisitionStoppedBudget)
	} else {
		state.acq.StopReason = string(AcquisitionStoppedIndistinguishable)
	}
	return state.finish()
}

func (s *acquisitionState) finish() EvidenceAcquisition {
	s.finalizeMissing()
	s.evaluated = s.evaluate()
	if !s.evaluated.Justified() {
		s.missing = append(s.missing, s.evaluated.Missing...)
	}
	s.acq.Findings = s.findings
	s.acq.MissingMeasurements = dedupeStrings(s.missing)
	s.acq.Calls = 0
	for _, pass := range s.acq.Passes {
		for _, call := range pass.Calls {
			if call.Executed {
				s.acq.Calls++
			}
		}
	}
	s.acq.ElapsedMillis = time.Since(s.started).Milliseconds()
	sort.SliceStable(s.acq.Findings, func(i, j int) bool {
		if s.acq.Findings[i].Kind != s.acq.Findings[j].Kind {
			return s.acq.Findings[i].Kind < s.acq.Findings[j].Kind
		}
		return s.acq.Findings[i].Subject < s.acq.Findings[j].Subject
	})
	s.acq.ObservationRefs = s.selectedObservationRefs()
	s.acq.WitnessPayloads = s.witnessPayloads()
	s.acq.ScopedArguments = make([]string, 0, len(s.scopedArguments))
	for arg := range s.scopedArguments {
		s.acq.ScopedArguments = append(s.acq.ScopedArguments, arg)
	}
	sort.Strings(s.acq.ScopedArguments)
	s.acq.CanonicalArguments = make([]string, len(s.acq.ScopedArguments))
	copy(s.acq.CanonicalArguments, s.acq.ScopedArguments)
	s.acq.Requirements = CanonicalPrerequisiteRequirements(s.acq.Requirements)
	s.acq.RequirementSetHash = CanonicalPrerequisiteRequirementsHash(s.acq.Requirements)
	s.acq.Findings = CanonicalAcquisitionFindings(s.acq.Findings)
	s.acq.FindingsHash = CanonicalAcquisitionFindingsHash(s.acq.Findings)
	s.acq.ProfileAbsent = s.acq.RequestedProfileIdentity == nil
	s.acq.TargetAbsent = s.acq.RequestedTarget == nil
	s.acq.EffectiveBuildAbsent = strings.TrimSpace(s.acq.EffectiveBuildHash) == ""
	if s.hasReservation {
		s.in.Budget.ReleaseAcquisition(s.reservation.SessionID)
	}
	s.acq.Hash = CanonicalAcquisitionHash(s.acq)
	return s.acq
}

// witnessPayloads returns the acquisition probes plus every reused role
// observation named by a selected witness. The archive builder resolves them
// by owner/session/id, so a role observation keeps its original archive
// ownership.
func (s *acquisitionState) witnessPayloads() []RecordedObservation {
	out := append([]RecordedObservation(nil), s.probeObservations...)
	seen := map[string]bool{}
	for _, obs := range out {
		seen[observationIdentityKey(obs)] = true
	}
	pools := [][]RecordedObservation{s.in.Observations, s.in.BlindObservations, s.in.ChallengeObservations}
	if len(s.rolePoolObservations) > 0 {
		pools = [][]RecordedObservation{s.rolePoolObservations}
	}
	for _, ref := range s.selectedObservationRefs() {
		for _, pool := range pools {
			for _, obs := range pool {
				if !sameObservationIdentity(obs, ref) {
					continue
				}
				if ref.Owner != "" && obs.Role != ref.Owner {
					continue
				}
				if ref.SessionID != "" && obs.SessionID != ref.SessionID {
					continue
				}
				if ref.PayloadHash != "" && observationPayloadHash(obs) != ref.PayloadHash {
					continue
				}
				key := observationIdentityKey(obs)
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, obs)
			}
		}
	}
	return out
}

// observationIdentityKey is the one dedup key in use. v4 acquisitions use
// the full key; historical v3 replay keeps the recorded local-id rule.
func (s *acquisitionState) observationIdentityKey(obs RecordedObservation) string {
	if acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		return observationIdentityKey(obs)
	}
	return string(obs.Role) + "\x00" + obs.SessionID + "\x00" + obs.ID
}

func (s *acquisitionState) selectedObservationRefs() []ReachabilityObservationRef {
	var refs []ReachabilityObservationRef
	seen := map[string]bool{}
	for _, finding := range s.findings {
		for _, ref := range finding.ObservationRefs {
			key := ref.Key()
			if seen[key] {
				continue
			}
			seen[key] = true
			refs = append(refs, ref)
		}
	}
	for _, ref := range s.supportRefs {
		key := ref.Key()
		if seen[key] {
			continue
		}
		seen[key] = true
		refs = append(refs, ref)
	}
	if acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		canonical, err := canonicalAcquisitionRefs(refs)
		if err == nil {
			return canonical
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Owner != refs[j].Owner {
			return refs[i].Owner < refs[j].Owner
		}
		if refs[i].SessionID != refs[j].SessionID {
			return refs[i].SessionID < refs[j].SessionID
		}
		return refs[i].ID < refs[j].ID
	})
	return refs
}

func (s *acquisitionState) seedExistingEvidence() {
	pools := [][]RecordedObservation{s.in.Observations, s.in.BlindObservations, s.in.ChallengeObservations}
	if len(s.rolePoolObservations) > 0 {
		pools = [][]RecordedObservation{s.rolePoolObservations}
	}
	for _, observations := range pools {
		for _, obs := range observations {
			if obs.Status != string(ToolStatusOK) {
				continue
			}
			// Existing role observations are typed evidence, not acquisition
			// witnesses. They are analyzed for locators only and keep their
			// original archive ownership.
			switch obs.Tool {
			case "module_usage", "find_callers", "find_references", "find_may_callers",
				"find_dep_callers", "find_listeners", "module_internal_reach":
				s.ingestObservation(obs, nil)
			}
		}
	}
	// Trace admission is not re-parsed here. The runner already derived the
	// typed projection through BuildReachabilityFacts; acquisition consumes
	// that projection and records the same qualified facts it will answer
	// from.
	s.ingestFacts(s.in.ReachabilityFacts, false)
	s.refreshModuleFacts()
}

// ingestFacts turns qualified typed facts into the acquisition's own finding
// vocabulary. Facts remain the admitted witness; findings are a stable record
// projection of the same evidence. owned marks facts derived from this
// acquisition session: only those observations may enter the acquisition
// archive. Seeded role observations keep their original archive ownership and
// are referenced through evidence, never relabeled.
func (s *acquisitionState) ingestFacts(facts []ReachabilityFact, owned bool) {
	if acquisitionSchemaIsV4(s.acq.SchemaVersion) && !owned {
		// Already-admitted role facts remain in their role archives and are
		// evaluated directly; there is no acquisition finding to re-attribute.
		return
	}
	subjects := map[string]bool{}
	for _, subject := range s.acq.AdvisorySubjects {
		subjects[subject] = true
	}
	v4 := acquisitionSchemaIsV4(s.acq.SchemaVersion)
	var scope PrerequisiteScope
	if v4 && s.acq.Scope != nil {
		scope = *s.acq.Scope
	}
	for _, fact := range facts {
		if fact.TargetProvenance != ReachabilityTargetAdvisoryDefined {
			continue
		}
		if len(subjects) > 0 && !subjects[fact.Subject] &&
			!(v4 && (fact.Kind == ReachabilityFactPrerequisiteAbsent ||
				fact.Kind == ReachabilityFactEntryModuleExcluded ||
				fact.Kind == ReachabilityFactUnresolved && fact.AffectedEntry != "")) {
			continue
		}
		observedScope := reachabilityFactScope(fact)
		if v4 && !reachabilityScopeCompatible(scope, observedScope) {
			continue
		}
		// Acquisition-owned facts name the newly archived probe witnesses.
		// Reused role observations keep their existing role archive and are
		// referenced through evidence rather than re-archived here.
		var observationRefs []ReachabilityObservationRef
		if owned {
			observationRefs = append([]ReachabilityObservationRef(nil), fact.ObservationRefs...)
		}
		switch fact.Kind {
		case ReachabilityFactStaticPathObserved:
			if !fact.Qualified {
				continue
			}
			s.tracePath[fact.Subject] = true
			kind := AcquisitionFindingExactPath
			detail := fact.Reason
			if fact.PathKind == ReachabilityPathProductStaticSite && !acquisitionSchemaIsV4(s.acq.SchemaVersion) {
				kind = AcquisitionFindingExactOperationPresent
				detail = "an observed product source site reaches the exact advisory subject"
			}
			s.addFinding(AcquisitionFinding{
				Kind: kind, Subject: fact.Subject, Qualified: true, ReleaseBound: fact.ReleaseBound,
				Coverage: fact.Coverage, Detail: detail,
				EvidenceRefs:    reachabilityFactEvidenceRefs(fact),
				ObservationRefs: observationRefs,
			})
		case ReachabilityFactStaticPathAbsent:
			if !fact.Qualified {
				continue
			}
			var closedScope *PrerequisiteScope
			if v4 {
				if s.acq.Scope == nil || fact.Coverage != evidencetools.CompletenessComplete ||
					!closedAbsenceMatchesScope(scope, observedScope, fact.ReleaseBound, s.in.ReleaseScope) {
					continue
				}
				closedScope = &observedScope
			}
			s.traceClosed[fact.Subject] = true
			s.addFinding(AcquisitionFinding{
				Kind: AcquisitionFindingClosedAbsence, Subject: fact.Subject, Qualified: true, ReleaseBound: fact.ReleaseBound,
				Coverage: fact.Coverage, Detail: fact.Reason,
				ClosedAbsenceScope: closedScope,
				EvidenceRefs:       reachabilityFactEvidenceRefs(fact),
				ObservationRefs:    observationRefs,
			})
		case ReachabilityFactPrerequisiteAbsent:
			if !v4 || s.acq.Scope == nil || s.in.ReleaseScope == nil || !fact.Qualified ||
				fact.Coverage != evidencetools.CompletenessComplete ||
				!closedAbsenceMatchesScope(scope, observedScope, fact.ReleaseBound, s.in.ReleaseScope) {
				continue
			}
			s.addPackageImportBlockers(fact, observedScope, observationRefs)
		case ReachabilityFactEntryModuleExcluded:
			if !v4 || s.acq.EntryModulePolicy != EntryModuleExclusionPolicyVersion || !fact.Qualified ||
				fact.AffectedEntry == "" || fact.AffectedEntryIndex == nil || len(fact.CoveredBranches) == 0 {
				continue
			}
			if fact.ReleaseBound && (s.in.ReleaseScope == nil || !closedAbsenceMatchesScope(scope, observedScope, fact.ReleaseBound, s.in.ReleaseScope)) {
				continue
			}
			s.addFinding(AcquisitionFinding{
				Kind:               AcquisitionFindingEntryModuleExcluded,
				Subject:            fact.Subject,
				AffectedEntry:      fact.AffectedEntry,
				AffectedEntryIndex: fact.AffectedEntryIndex,
				Branch:             "entry:" + fact.AffectedEntry,
				CoveredBranches:    append([]string(nil), fact.CoveredBranches...),
				Qualified:          true,
				ReleaseBound:       true,
				Coverage:           evidencetools.CompletenessComplete,
				Detail:             fact.Reason,
				EvidenceRefs:       reachabilityFactEvidenceRefs(fact),
				ObservationRefs:    observationRefs,
			})
		case ReachabilityFactUnresolved:
			if strings.TrimSpace(fact.Reason) == "" {
				continue
			}
			s.addFinding(AcquisitionFinding{
				Kind:               AcquisitionFindingUnresolved,
				Subject:            fact.Subject,
				Detail:             fact.Reason,
				AffectedEntry:      fact.AffectedEntry,
				AffectedEntryIndex: fact.AffectedEntryIndex,
				EvidenceRefs:       reachabilityFactEvidenceRefs(fact),
				ObservationRefs:    observationRefs,
				MissingMeasurement: fact.NextMeasurement,
			})
		}
	}
}

func (s *acquisitionState) addPackageImportBlockers(fact ReachabilityFact, scope PrerequisiteScope, refs []ReachabilityObservationRef) {
	binding := s.in.RequirementBinding
	if binding == nil {
		return
	}
	var owner *PrerequisiteEntryBinding
	for i := range binding.Entries {
		entry := &binding.Entries[i]
		for _, residual := range entry.Residual {
			if residual.Kind == "PACKAGE_IMPORT_OPEN" && residual.Subject == fact.Subject {
				if owner != nil && owner != entry {
					return
				}
				owner = entry
			}
		}
	}
	if owner == nil {
		return
	}
	for _, residual := range owner.Residual {
		if residual.Kind == "PACKAGE_IMPORT_OPEN" && residual.Subject == fact.Subject {
			s.addFinding(AcquisitionFinding{
				Kind: AcquisitionFindingPackageImportAbsent, Subject: fact.Subject, Branch: residual.Branch,
				AffectedEntry: owner.AffectedEntry, AffectedEntryIndex: &owner.EntryIndex, Qualified: true,
				ReleaseBound: true, Coverage: fact.Coverage, ClosedAbsenceScope: &scope,
				Detail: fact.Reason, EvidenceRefs: reachabilityFactEvidenceRefs(fact), ObservationRefs: refs,
			})
		}
	}
}

func (s *acquisitionState) runFirstPass(ctx context.Context) {
	s.runPlannedPass(ctx, 1)
}

func (s *acquisitionState) canRunSecondPass() bool {
	return !s.decided()
}

func (s *acquisitionState) runSecondPass(ctx context.Context) {
	// Pass 2 follows newly revealed obligations (for example a caller guard
	// after a launcher census) in a bounded loop. Every call still consumes
	// the same Task 2 executor budget and deduplication keyspace.
	s.runPlannedPass(ctx, 2)
}

func (s *acquisitionState) runPlannedPass(ctx context.Context, pass int) {
	for range 4 {
		plan := PlanAcquisitionPass(s.planInput(), pass, s.executedCalls())
		if plan.Sufficient || len(plan.Requests) == 0 {
			return
		}
		for _, request := range plan.Requests {
			var args map[string]any
			if err := json.Unmarshal(request.Arguments, &args); err != nil {
				s.recordRefused(pass, request.Tool, request.Arguments, "planner arguments do not decode")
				continue
			}
			s.call(ctx, pass, request.Tool, args, request.Keys...)
			if s.decided() || s.budgetExhausted(ctx) {
				break
			}
		}
		s.analyze()
		if s.decided() || s.budgetExhausted(ctx) {
			return
		}
	}
}

func (s *acquisitionState) planInput() PrerequisitePlanInput {
	releaseInventoryReference := ""
	if _, ref, ok := s.admittedReleaseInventory(); ok {
		releaseInventoryReference = ref
	}
	return PrerequisitePlanInput{
		FindingID: s.in.FindingID, SnapshotHash: s.in.SnapshotHash,
		EffectiveBuildHash: s.in.EffectiveBuildHash,
		MeasuredBuildHash:  s.in.MeasuredBuildHash,
		AdvisoryDigest:     s.acq.AdvisoryDigest, AffectedEntry: s.acq.AdvisoryEntry,
		Target: s.in.RequestedTarget, Profile: s.in.Profile,
		ReleaseScope: s.in.ReleaseScope, ReleaseScopeComplete: s.hasCompleteInventory(),
		ReleaseInventoryReference: releaseInventoryReference,
		ReleaseScopeBinding:       s.in.ReleaseScopeBinding,
		Dependency:                s.in.Dependency, AdvisorySymbols: s.in.AdvisorySymbols,
		AffectedSymbols: s.in.AffectedSymbols, Requirements: s.in.Requirements,
		RequirementBinding:    s.in.RequirementBinding,
		AdvisoryRaw:           append([]byte(nil), s.in.AdvisoryRaw...),
		LauncherAuthority:     cloneCapturedLauncherAuthority(s.in.LauncherAuthority),
		AdmittedOperationKeys: s.acq.admittedOperationKeys,
		Facts:                 s.evaluationFacts(),
		Acquisition: func() *EvidenceAcquisition {
			acq := s.acq
			acq.Findings = s.findings
			acq.ObservationRefs = s.selectedObservationRefs()
			return &acq
		}(),
		LauncherSites: append([]PrerequisiteLauncherSite(nil), s.launchSites...),
	}
}

// admittedReleaseInventory returns the one package-scope inventory this
// acquisition session measured and that replays through the independent
// scope binding (release main root or library/API root). A role-owned or
// digest-only summary is deliberately not accepted: the rooted census must
// consume the actual pass-1 measurement.
func (s *acquisitionState) admittedReleaseInventory() (affected.PackageInventoryMeasurement, string, bool) {
	if s.in.ReleaseScopeBinding == nil {
		return affected.PackageInventoryMeasurement{}, "", false
	}
	var found affected.PackageInventoryMeasurement
	var foundRef string
	for _, obs := range s.probeObservations {
		if obs.Tool != "package-inventory" || obs.Status != string(ToolStatusOK) ||
			obs.Completeness != evidencetools.CompletenessComplete {
			continue
		}
		var payload struct {
			Tool         string `json:"tool"`
			ToolStatus   string `json:"tool_status"`
			Completeness string `json:"completeness"`
			Data         struct {
				Inventory    affected.PackageInventoryMeasurement `json:"inventory"`
				Binding      affected.ReleasePackageScopeBinding  `json:"binding"`
				InventoryRef string                               `json:"inventory_ref"`
			} `json:"data"`
		}
		if err := json.Unmarshal(obs.Payload, &payload); err != nil {
			continue
		}
		if payload.Tool != "package-inventory" || payload.ToolStatus != string(ToolStatusOK) ||
			payload.Completeness != string(evidencetools.CompletenessComplete) {
			continue
		}
		measurement := payload.Data.Inventory
		if measurement.RawReference == "" {
			continue
		}
		if hashCanonical(payload.Data.Binding) != hashCanonical(*s.in.ReleaseScopeBinding) {
			continue
		}
		if _, err := measurement.AdmitScope(*s.in.ReleaseScopeBinding); err != nil {
			continue
		}
		if foundRef != "" {
			if foundRef != measurement.RawReference {
				return affected.PackageInventoryMeasurement{}, "", false
			}
			continue
		}
		found, foundRef = measurement, measurement.RawReference
	}
	if foundRef == "" {
		return affected.PackageInventoryMeasurement{}, "", false
	}
	return found, foundRef, true
}

func (s *acquisitionState) executedCalls() []AcquisitionCall {
	var out []AcquisitionCall
	for _, pass := range s.acq.Passes {
		out = append(out, pass.Calls...)
	}
	return out
}

func (s *acquisitionState) call(ctx context.Context, pass int, tool string, args map[string]any, keys ...PrerequisiteKey) *ToolObservation {
	if s.scopedArguments == nil {
		s.scopedArguments = map[string]bool{}
	}
	if pass < 1 || pass > AcquisitionMaxPasses {
		s.recordRefused(pass, tool, args, "the bounded acquisition pass cap is exhausted")
		return nil
	}
	if !s.defined[tool] {
		s.recordRefused(pass, tool, args, "tool is not advertised by the configured read-only surface")
		s.acq.StopReason = string(AcquisitionStoppedUnavailable)
		return nil
	}
	raw, err := json.Marshal(args)
	if err != nil {
		s.recordRefused(pass, tool, args, "arguments do not marshal: "+err.Error())
		return nil
	}
	key := cacheKey(tool, raw) + "\x00" + s.scopeKey()
	if s.seen[key] {
		s.recordDuplicate(pass, tool, raw)
		return nil
	}
	s.seen[key] = true
	if s.budgetExhausted(ctx) {
		s.recordRefused(pass, tool, raw, "bounded acquisition budget exhausted")
		return nil
	}
	if s.hasReservation {
		if err := s.in.Budget.ChargeAcquisitionCall(s.reservation.SessionID); err != nil {
			s.recordRefused(pass, tool, raw, err.Error())
			return nil
		}
	}
	s.scopedArguments[s.scopeKey()+"|"+tool+"|"+hashBytes(raw)] = true
	call := AcquisitionCall{
		Pass: pass, Tool: tool, Arguments: append(json.RawMessage(nil), raw...),
		ArgumentsSHA256: hashBytes(raw), Keys: canonicalPrerequisiteKeys(keys), Executed: true,
	}
	callCtx, cancel := s.callContext(ctx)
	defer cancel()
	if limiter, ok := s.tools.(interface{ SetSourceByteLimit(int64) }); ok {
		limiter.SetSourceByteLimit(s.remainingSourceBytes())
	}
	obs := s.tools.Call(callCtx, tool, raw)
	call.Status = obs.Status
	call.ObservationID = obs.ID
	call.DataSHA256 = obs.DataSHA256
	call.Bytes = int64(len(toolObservationPayload(obs)))
	if obs.ID != "" {
		key := ObservationKey{
			RunID: s.acq.RunID, Attempt: 1, SessionID: s.acq.AcquisitionSessionID,
			Role: SessionRoleAcquisition, Phase: SessionPhaseAcquisition,
			Tool: tool, ObservationID: obs.ID,
		}
		call.ObservationKey = &key
	}
	if obs.Status == string(ToolStatusOK) {
		remaining := s.remainingSourceBytes()
		if call.Bytes > remaining {
			obs.Status = string(ToolStatusUnavailable)
			obs.Data = nil
			obs.archiveData = nil
			call.Status = obs.Status
			call.Bytes = 0
			obs.Limitations = append(obs.Limitations,
				fmt.Sprintf("accepted payload would exceed the remaining %d-byte acquisition allowance", remaining))
		}
	}
	// The launcher and operation receipts are qualified exactly once, under the
	// live caller context and before any proof payload or accepted-byte charge
	// commits. A failed qualification produces a failed call only: replay can
	// never derive a finding the live run did not retain.
	var qualification *launcherCensusQualification
	var operationQualification *operationCensusQualification
	if obs.Status == string(ToolStatusOK) && acquisitionSchemaIsV4(s.acq.SchemaVersion) &&
		tool == evidencetools.RootedLauncherCensusTool {
		recorded := s.recordedToolObservation(&obs, raw)
		qualified, qerr := s.qualifyLauncherCensusReceipt(recorded, call)
		if qerr != nil {
			obs.Status = string(ToolStatusUnavailable)
			obs.Data = nil
			obs.archiveData = nil
			call.Status = obs.Status
			call.Bytes = 0
			message := "rooted launcher census receipt was not admitted: " + qerr.Error()
			obs.Limitations = append(obs.Limitations, message)
			s.missing = append(s.missing, message)
		} else {
			qualification = qualified
		}
	}
	if obs.Status == string(ToolStatusOK) && acquisitionSchemaIsV4(s.acq.SchemaVersion) &&
		tool == evidencetools.RootedOperationCensusTool {
		recorded := s.recordedToolObservation(&obs, raw)
		qualified, qerr := s.qualifyOperationCensusReceipt(recorded, call)
		if qerr != nil {
			obs.Status = string(ToolStatusUnavailable)
			obs.Data = nil
			obs.archiveData = nil
			call.Status = obs.Status
			call.Bytes = 0
			message := "rooted operation census receipt was not admitted: " + qerr.Error()
			obs.Limitations = append(obs.Limitations, message)
			s.missing = append(s.missing, message)
		} else {
			operationQualification = qualified
		}
	}
	if obs.Status == string(ToolStatusOK) && s.hasReservation {
		if err := s.in.Budget.ChargeAcquisitionSourceBytes(s.reservation.SessionID, call.Bytes); err != nil {
			obs.Status = string(ToolStatusUnavailable)
			obs.Data = nil
			obs.archiveData = nil
			call.Status = obs.Status
			call.Bytes = 0
			qualification = nil
			operationQualification = nil
			obs.Limitations = append(obs.Limitations, err.Error())
		}
	}
	if obs.Status != string(ToolStatusOK) {
		call.Error = strings.Join(obs.Limitations, "; ")
	}
	if obs.Status == string(ToolStatusOK) {
		s.acq.SourceBytes += call.Bytes
	}
	s.appendCall(call)
	if obs.Status == string(ToolStatusOK) {
		s.ingestToolObservation(&obs, args)
		if qualification != nil {
			s.launcherQualification = qualification
			s.applyLauncherQualification()
		}
		if operationQualification != nil {
			s.operationQualification = operationQualification
			s.applyOperationQualification()
		}
	}
	return &obs
}

func (s *acquisitionState) callContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := s.deadline
	if s.hasReservation && s.reservation.Deadline.Before(deadline) {
		deadline = s.reservation.Deadline
	}
	if deadline.IsZero() {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, deadline)
}

func (s *acquisitionState) scopeKey() string {
	scope := "finding:" + s.in.FindingID + "|snapshot:" + s.in.SnapshotHash
	if s.in.ReleaseScope != nil {
		scope += "|release:" + hashCanonical(*s.in.ReleaseScope)
	}
	if s.in.RequestedTarget != nil {
		scope += "|target:" + hashCanonical(*s.in.RequestedTarget)
	}
	return scope
}

func (s *acquisitionState) remainingSourceBytes() int64 {
	limit := AcquisitionMaxSourceBytes
	if s.hasReservation && s.reservation.MaxSourceBytes < limit {
		limit = s.reservation.MaxSourceBytes
	}
	remaining := limit - s.acq.SourceBytes
	if remaining < 0 {
		return 0
	}
	return remaining
}

func (s *acquisitionState) recordRefused(pass int, tool string, args any, reason string) {
	raw, _ := json.Marshal(args)
	s.appendCall(AcquisitionCall{
		Pass: pass, Tool: tool, Arguments: raw, ArgumentsSHA256: hashBytes(raw),
		Refused: reason,
	})
	s.missing = append(s.missing, tool+": "+reason)
}

func (s *acquisitionState) recordDuplicate(pass int, tool string, raw json.RawMessage) {
	s.appendCall(AcquisitionCall{
		Pass: pass, Tool: tool, Arguments: append(json.RawMessage(nil), raw...),
		ArgumentsSHA256: hashBytes(raw), Duplicate: true,
		Refused: "identical tool/arguments/scope already ran; a cached response is not a new check",
	})
}

func (s *acquisitionState) appendCall(call AcquisitionCall) {
	if call.Pass < 1 || call.Pass > len(s.acq.Passes) {
		return
	}
	s.acq.Passes[call.Pass-1].Calls = append(s.acq.Passes[call.Pass-1].Calls, call)
}

func (s *acquisitionState) budgetExhausted(ctx context.Context) bool {
	if s.acq.SourceBytes >= AcquisitionMaxSourceBytes {
		return true
	}
	if s.hasReservation && s.acq.SourceBytes >= s.reservation.MaxSourceBytes {
		return true
	}
	if time.Now().After(s.deadline) || ctx.Err() != nil {
		return true
	}
	executed := 0
	for _, pass := range s.acq.Passes {
		for _, call := range pass.Calls {
			if call.Executed {
				executed++
			}
		}
	}
	limit := AcquisitionMaxCalls
	if s.hasReservation && s.reservation.MaxToolCalls < limit {
		limit = s.reservation.MaxToolCalls
	}
	return executed >= limit
}

func (s *acquisitionState) analyze() {
	if len(s.probeObservations) == 0 {
		return
	}
	facts := BuildReachabilityFacts(ReachabilityFactInput{
		FindingID:           s.in.FindingID,
		Scope:               s.in.Scope,
		SnapshotHash:        s.in.SnapshotHash,
		ProfileDigest:       profileDigestOf(s.in.Profile),
		ReleaseScope:        s.in.ReleaseScope,
		ReleaseScopeBinding: s.in.ReleaseScopeBinding,
		MeasuredBuildHash:   s.in.MeasuredBuildHash,
		EffectiveBuildHash:  s.in.EffectiveBuildHash,
		EntryModulePolicy:   s.acq.EntryModulePolicy,
		Dependency:          s.in.Dependency,
		AdvisorySymbols:     s.in.AdvisorySymbols,
		AffectedSymbols:     s.in.AffectedSymbols,
		RequirementBinding:  s.in.RequirementBinding,
		Observations:        append([]RecordedObservation(nil), s.probeObservations...),
		Verification:        nil,
	})
	s.probeFacts = withoutEntryModuleFacts(facts)
	s.refreshModuleFacts()
	s.ingestFacts(s.probeFacts, true)
	s.ingestFacts(ownedEntryModuleFacts(s.moduleFacts, s.probeObservations), true)
	s.ingestOperationCensusFindings()
	s.ingestLauncherCensusFindings()
}

// refreshModuleFacts projects entry-module membership once over every role
// and acquisition observation. A conflict between complete role and probe
// inventories therefore becomes one typed UNKNOWN, never a per-source vote.
func (s *acquisitionState) refreshModuleFacts() {
	if s.acq.EntryModulePolicy != EntryModuleExclusionPolicyVersion {
		s.moduleFacts = nil
		return
	}
	// Role observations keep their own pools and acquisition probes stay in
	// Observations; the projector resolves one measurement across both.
	facts := BuildReachabilityFacts(ReachabilityFactInput{
		FindingID:             s.in.FindingID,
		Scope:                 s.in.Scope,
		SnapshotHash:          s.in.SnapshotHash,
		ProfileDigest:         profileDigestOf(s.in.Profile),
		ReleaseScope:          s.in.ReleaseScope,
		ReleaseScopeBinding:   s.in.ReleaseScopeBinding,
		MeasuredBuildHash:     s.in.MeasuredBuildHash,
		EffectiveBuildHash:    s.in.EffectiveBuildHash,
		EntryModulePolicy:     s.acq.EntryModulePolicy,
		Dependency:            s.in.Dependency,
		AdvisorySymbols:       s.in.AdvisorySymbols,
		AffectedSymbols:       s.in.AffectedSymbols,
		RequirementBinding:    s.in.RequirementBinding,
		Observations:          append(append([]RecordedObservation(nil), s.in.Observations...), s.probeObservations...),
		BlindObservations:     append([]RecordedObservation(nil), s.in.BlindObservations...),
		ChallengeObservations: append([]RecordedObservation(nil), s.in.ChallengeObservations...),
	})
	s.moduleFacts = entryModuleFactsOnly(facts)
}

func (s *acquisitionState) evaluationFacts() []ReachabilityFact {
	facts := append([]ReachabilityFact(nil), s.in.ReachabilityFacts...)
	facts = append(facts, s.probeFacts...)
	if s.acq.EntryModulePolicy != EntryModuleExclusionPolicyVersion {
		return facts
	}
	facts = withoutEntryModuleFacts(facts)
	return append(facts, s.moduleFacts...)
}

// ReplaceEntryModuleFacts re-projects entry-module membership over the base
// fact scope plus additional acquisition observations and replaces every
// per-source module fact. Conflicting complete inventories therefore cannot
// be decided by whichever source happens to be evaluated last.
func ReplaceEntryModuleFacts(base []ReachabilityFact, in ReachabilityFactInput, extra []RecordedObservation) []ReachabilityFact {
	if in.EntryModulePolicy != EntryModuleExclusionPolicyVersion {
		return base
	}
	in.Observations = append(append([]RecordedObservation(nil), in.Observations...), extra...)
	combined := entryModuleFactsOnly(BuildReachabilityFacts(in))
	return append(withoutEntryModuleFacts(base), combined...)
}

func entryModuleFactsOnly(facts []ReachabilityFact) []ReachabilityFact {
	var out []ReachabilityFact
	for _, fact := range facts {
		if fact.AffectedEntry != "" &&
			(fact.Kind == ReachabilityFactEntryModuleExcluded || fact.Kind == ReachabilityFactUnresolved) {
			out = append(out, fact)
		}
	}
	return out
}

func withoutEntryModuleFacts(facts []ReachabilityFact) []ReachabilityFact {
	out := make([]ReachabilityFact, 0, len(facts))
	for _, fact := range facts {
		if fact.AffectedEntry != "" &&
			(fact.Kind == ReachabilityFactEntryModuleExcluded || fact.Kind == ReachabilityFactUnresolved) {
			continue
		}
		out = append(out, fact)
	}
	return out
}

// ownedEntryModuleFacts keeps module facts whose refs are acquisition-owned.
// A role-reused measurement remains in the role archive and is evaluated
// directly; it is never relabeled as an acquisition witness.
func ownedEntryModuleFacts(facts []ReachabilityFact, probes []RecordedObservation) []ReachabilityFact {
	owned := map[string]bool{}
	for _, obs := range probes {
		if obs.Key != nil && obs.Key.Complete() {
			owned[obs.Key.String()] = true
		}
	}
	var out []ReachabilityFact
	for _, fact := range entryModuleFactsOnly(facts) {
		resolved := true
		for _, ref := range fact.ObservationRefs {
			if !owned[ref.ObservationKey().String()] {
				resolved = false
				break
			}
		}
		if resolved {
			out = append(out, fact)
		}
	}
	return out
}

// recordedToolObservation is the single in-memory projection of one tool
// response. The caller's canonical request is carried verbatim; live
// qualification and the eventual archive entry therefore name the same args.
func (s *acquisitionState) recordedToolObservation(obs *ToolObservation, raw json.RawMessage) RecordedObservation {
	canonical := append(json.RawMessage(nil), raw...)
	if value, err := canonicalObservationArguments(raw); err == nil {
		canonical = value
	}
	key := ObservationKey{
		RunID: s.acq.RunID, Attempt: 1, SessionID: s.acq.AcquisitionSessionID,
		Role: SessionRoleAcquisition, Phase: SessionPhaseAcquisition,
		Tool: obs.Tool, ObservationID: obs.ID,
	}
	return RecordedObservation{
		ID: obs.ID, Tool: obs.Tool, Status: obs.Status,
		Completeness: evidencetools.Completeness(obs.Coverage), Payload: append(json.RawMessage(nil), toolObservationPayload(*obs)...),
		DataSHA256: obs.DataSHA256, Role: VerificationRoleAcquisition, SessionID: s.acq.AcquisitionSessionID,
		RunID: s.acq.RunID, Attempt: 1, Key: &key, Arguments: canonical,
	}
}

func (s *acquisitionState) ingestToolObservation(obs *ToolObservation, args map[string]any) {
	if obs == nil || obs.ID == "" {
		return
	}
	recorded := s.recordedToolObservation(obs, mustJSON(args))
	s.ingestObservation(recorded, args)
	s.probeObservations = append(s.probeObservations, recorded)
}

func (s *acquisitionState) ingestObservation(obs RecordedObservation, args map[string]any) {
	if obs.ID == "" {
		return
	}
	identity := s.observationIdentityKey(obs)
	if s.observed[identity] {
		return
	}
	s.observed[identity] = true
	if acquisitionSchemaIsV4(s.acq.SchemaVersion) && obs.Status == string(ToolStatusOK) &&
		((obs.Tool == "package-inventory" && obs.Completeness == "COMPLETE") ||
			obs.Tool == evidencetools.RootedOperationCensusTool ||
			obs.Tool == evidencetools.RootedLauncherCensusTool) {
		s.supportRefs = append(s.supportRefs, acquisitionObservationRef(obs))
	}
	if s.callers == nil {
		s.callers = map[string][]PrerequisiteCallerSite{}
	}
	if s.callersKnown == nil {
		s.callersKnown = map[string]bool{}
	}
	if s.guards == nil {
		s.guards = map[string]acquisitionGuardEvidence{}
	}
	if s.config == nil {
		s.config = map[string]acquisitionConfigEvidence{}
	}
	switch obs.Tool {
	case "module_usage":
		if acquisitionSchemaIsV4(s.acq.SchemaVersion) && s.in.RequirementBinding != nil {
			s.analyzeBoundModuleUsage(obs)
		} else {
			s.analyzeModuleUsageObservation(obs)
		}
	case "find_callers", "find_may_callers", "find_references", "find_dep_callers":
		s.analyzeCallObservation(obs, args)
	case "find_listeners":
		s.analyzeListenerCensusObservation(obs)
	case "check_call_site_guard":
		s.analyzeGuardObservation(obs, args)
	case "field_assignments":
		s.analyzeConfigObservation(obs, args)
	case "module_internal_reach":
		s.analyzeModuleInternalReachObservation(obs)
	}
}

func (s *acquisitionState) analyzeModuleUsageObservation(obs RecordedObservation) {
	payload, ok := parseAcquisitionObservation(obs)
	if !ok {
		return
	}
	sites := callSitesFromData(payload.data)
	if len(sites) == 0 {
		return
	}
	s.moduleSites = append(s.moduleSites, sites...)
	module := stringField(payload.data, "module")
	if s.in.Dependency != nil {
		module = firstNonEmpty(s.in.Dependency.ModulePath, module)
	}
	if module == "" {
		return
	}
	var callees []string
	server := false
	for _, site := range sites {
		callees = append(callees, site.Callee)
		if isServerAPICallee(site.Callee) {
			server = true
		}
	}
	callees = dedupeStrings(callees)
	s.addFinding(AcquisitionFinding{
		Kind:            AcquisitionFindingProductModuleUse,
		Subject:         module,
		Qualified:       true,
		Coverage:        evidencetools.CompletenessPartial,
		Detail:          fmt.Sprintf("product source calls %s through %d site(s): %s", module, len(sites), strings.Join(callees, ", ")),
		EvidenceRefs:    append([]string(nil), payload.refs...),
		ObservationRefs: []ReachabilityObservationRef{acquisitionObservationRef(obs)},
	})
	if server && !acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		s.addFinding(AcquisitionFinding{
			Kind:            AcquisitionFindingProductServerRole,
			Subject:         module,
			Qualified:       true,
			Coverage:        evidencetools.CompletenessPartial,
			Detail:          fmt.Sprintf("product source calls the dependency's server-side API (%s)", strings.Join(serverCallees(sites), ", ")),
			EvidenceRefs:    append([]string(nil), payload.refs...),
			ObservationRefs: []ReachabilityObservationRef{acquisitionObservationRef(obs)},
		})
	}
}

func (s *acquisitionState) analyzeBoundModuleUsage(obs RecordedObservation) {
	payload, ok := parseAcquisitionObservation(obs)
	if !ok || payload.toolStatus != string(ToolStatusOK) || obs.Status != string(ToolStatusOK) {
		return
	}
	sites := callSitesFromData(payload.data)
	var args struct {
		Module string `json:"module"`
	}
	if len(obs.Arguments) != 0 && json.Unmarshal(obs.Arguments, &args) != nil {
		return
	}
	plannerInput := PrerequisitePlanInput{RequirementBinding: s.in.RequirementBinding}
	owners := make(map[string]int, len(s.in.RequirementBinding.Entries))
	for _, entry := range s.in.RequirementBinding.Entries {
		owners[entry.Module]++
	}
	for _, requirement := range s.acq.Requirements {
		if requirement.Provenance != PrerequisiteRequirementReviewed || requirement.AffectedEntryIndex == nil ||
			(requirement.Kind != PrerequisiteRequirementServerRole && requirement.Kind != PrerequisiteRequirementProductUse) {
			continue
		}
		var module string
		for _, entry := range s.in.RequirementBinding.Entries {
			if entry.EntryIndex == *requirement.AffectedEntryIndex {
				module = entry.Module
				break
			}
		}
		if module == "" || owners[module] != 1 || args.Module != "" && args.Module != module {
			continue
		}
		kind := AcquisitionFindingProductModuleUse
		if requirement.Kind == PrerequisiteRequirementServerRole {
			kind = AcquisitionFindingProductServerRole
		}
		var callees []string
		for _, site := range sites {
			if site.ModuleOwner != module || site.DeadCode || site.File == "" || site.Line <= 0 {
				continue
			}
			exact := requirement.Symbol != "" && site.Callee == requirement.Package+"."+requirement.Symbol
			for _, subject := range requirement.EntrySubjects {
				exact = exact || site.Callee == subject
			}
			if exact || kind == AcquisitionFindingProductModuleUse && requirement.effectiveSubject() == module {
				callees = append(callees, site.Callee)
			}
		}
		if len(callees) != 0 {
			for _, branch := range plannerInput.requirementBranchIDs(requirement) {
				s.addFinding(AcquisitionFinding{
					Kind: kind, Subject: requirement.effectiveSubject(), Qualified: true, Branch: branch,
					AffectedEntry: requirement.AffectedEntry, AffectedEntryIndex: requirement.AffectedEntryIndex,
					Coverage:     evidencetools.CompletenessPartial,
					Detail:       "product source calls reviewed dependency sites: " + strings.Join(dedupeSortedStrings(callees), ", "),
					EvidenceRefs: payload.refs, ObservationRefs: []ReachabilityObservationRef{acquisitionObservationRef(obs)},
				})
			}
		}
	}
}

func (s *acquisitionState) analyzeCallObservation(obs RecordedObservation, args map[string]any) {
	payload, ok := parseAcquisitionObservation(obs)
	if !ok {
		return
	}
	sites := callSitesFromData(payload.data)
	pkg := stringField(args, "package")
	symbol := stringField(args, "symbol")
	if pkg != "" && symbol != "" {
		key := pkg + "." + symbol
		s.callersKnown[key] = true
		for _, site := range sites {
			s.callers[key] = append(s.callers[key], PrerequisiteCallerSite{
				Package: site.Package, Function: site.Function, File: site.File,
				Line: site.Line, Column: site.Column,
			})
		}
		s.analyzeLauncherCensus()
	}
}

func (s *acquisitionState) analyzeListenerCensusObservation(obs RecordedObservation) {
	payload, ok := parseAcquisitionObservation(obs)
	if !ok {
		return
	}
	if obs.Completeness != evidencetools.CompletenessComplete {
		return
	}
	s.listenerCensusComplete = true
	if acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		s.censusRefs = append(s.censusRefs, acquisitionObservationRef(obs))
	}
	for _, site := range listenerSitesFromData(payload.data) {
		s.launchSites = append(s.launchSites, PrerequisiteLauncherSite{
			Subject: firstNonEmpty(site.Callee, site.Package+"."+site.Function),
			Package: site.Package, Function: site.Function,
			File: site.File, Line: site.Line, Column: site.Column,
		})
	}
	s.analyzeLauncherCensus()
}

func (s *acquisitionState) analyzeGuardObservation(obs RecordedObservation, args map[string]any) {
	payload, ok := parseAcquisitionObservation(obs)
	if !ok {
		return
	}
	file := stringField(args, "file")
	line := intField(args, "line")
	if file == "" || line <= 0 {
		return
	}
	guard := acquisitionGuardEvidence{
		Gated: boolField(payload.data, "gated"), DeadCode: boolField(payload.data, "dead_code"),
		Detail: stringField(payload.data, "detail"),
	}
	s.guards[fmt.Sprintf("%s:%d", file, line)] = guard
	s.attachGuardToSites(file, line, guard)
	s.addFinding(AcquisitionFinding{
		Kind:            AcquisitionFindingConfigurationGuard,
		Subject:         fmt.Sprintf("%s:%d", file, line),
		Qualified:       true,
		Coverage:        obs.Completeness,
		Detail:          fmt.Sprintf("guard at %s:%d: gated=%t dead_code=%t %s", file, line, guard.Gated, guard.DeadCode, guard.Detail),
		ObservationRefs: []ReachabilityObservationRef{acquisitionObservationRef(obs)},
	})
	s.analyzeLauncherCensus()
}

func (s *acquisitionState) analyzeConfigObservation(obs RecordedObservation, args map[string]any) {
	payload, ok := parseAcquisitionObservation(obs)
	if !ok {
		return
	}
	pkg := stringField(args, "package")
	symbol := stringField(args, "symbol")
	subject := ""
	if pkg != "" && symbol != "" {
		subject = pkg + "." + symbol
	} else {
		subject = firstNonEmpty(stringField(payload.data, "subject"), pkg)
	}
	evidence := acquisitionConfigEvidence{}
	if raw, ok := payload.data["assignments"].([]any); ok {
		evidence.Assignments = len(raw)
		for _, item := range raw {
			if assignment, ok := item.(map[string]any); ok {
				evidence.Values = append(evidence.Values, stringField(assignment, "value"))
			}
		}
	}
	if writers, ok := payload.data["writers"].(map[string]any); ok {
		if blockers, ok := writers["blockers"].([]any); ok {
			for _, blocker := range blockers {
				if text, ok := blocker.(string); ok {
					evidence.Blockers = append(evidence.Blockers, text)
				}
			}
		}
	}
	if subject != "" {
		s.config[subject] = evidence
		if evidence.Assignments > 0 && len(evidence.Blockers) == 0 {
			s.addFinding(AcquisitionFinding{
				Kind: AcquisitionFindingConfigurationGuard, Subject: subject,
				Qualified: true, Coverage: evidencetools.CompletenessComplete,
				Detail:          fmt.Sprintf("typed configuration assignments for %s: %s", subject, strings.Join(evidence.Values, ", ")),
				ObservationRefs: []ReachabilityObservationRef{acquisitionObservationRef(obs)},
			})
		}
	}
}

func (s *acquisitionState) analyzeModuleInternalReachObservation(obs RecordedObservation) {
	if acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		// An intra-module locator does not establish a decision-relevant
		// transition or cover every route through the requested target.
		return
	}
	payload, ok := parseAcquisitionObservation(obs)
	if !ok {
		return
	}
	complete := boolField(payload.data, "complete")
	opaque := boolField(payload.data, "opaque")
	chains, _ := payload.data["chains"].(map[string]any)
	missing := stringListField(payload.data, "unreached_subjects")
	for subject, raw := range chains {
		chain := stringListValue(raw)
		if len(chain) == 0 {
			continue
		}
		s.addFinding(AcquisitionFinding{
			Kind: AcquisitionFindingExactOperationPresent, Subject: subject, Qualified: true,
			Coverage:        evidencetools.CompletenessComplete,
			Detail:          "the typed intra-module call graph reaches the advisory operation: " + strings.Join(chain, " -> "),
			ObservationRefs: []ReachabilityObservationRef{acquisitionObservationRef(obs)},
		})
	}
	if !complete || opaque {
		for _, subject := range missing {
			s.addFinding(AcquisitionFinding{
				Kind: AcquisitionFindingUnresolved, Subject: subject,
				Detail:             "the intra-module operation census is incomplete or contains opaque dispatch",
				ObservationRefs:    []ReachabilityObservationRef{acquisitionObservationRef(obs)},
				MissingMeasurement: "a complete typed operation transition from the selected entry subject",
			})
		}
		return
	}
	for _, subject := range missing {
		s.addFinding(AcquisitionFinding{
			Kind: AcquisitionFindingDefectOperationAbsent, Subject: subject, Qualified: true,
			Coverage:        evidencetools.CompletenessComplete,
			Detail:          "the complete typed intra-module call graph does not reach the advisory operation from the selected entry subject",
			ObservationRefs: []ReachabilityObservationRef{acquisitionObservationRef(obs)},
		})
	}
}

func (s *acquisitionState) attachGuardToSites(file string, line int, guard acquisitionGuardEvidence) {
	for i := range s.launchSites {
		node := s.launchSites[i].Node()
		attachGuard(&node, file, line, guard)
		s.launchSites[i].Guard = node.Guard
		s.launchSites[i].GuardDetail = node.GuardDetail
		s.launchSites[i].Callers = node.Callers
	}
}

func (s *acquisitionState) analyzeLauncherCensus() {
	if acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		// Listener and guard locators do not certify rooted route coverage.
		return
	}
	if !s.listenerCensusComplete {
		return
	}
	s.clearLauncherFindings()
	if len(s.launchSites) == 0 {
		s.addFinding(AcquisitionFinding{
			Kind: AcquisitionFindingHTTPEntrypointGated, Subject: "launcher_census",
			Qualified: true, Coverage: evidencetools.CompletenessComplete,
			Detail:          "the complete typed launcher census found no product listener/server launch site",
			ObservationRefs: s.censusFindingRefs(),
		})
		return
	}
	exposed := false
	closed := true
	for i := range s.launchSites {
		site := &s.launchSites[i]
		s.applyCallerEvidence(site)
		switch launcherPathStatus(site.Node(), 0) {
		case PrerequisitePremiseEstablished:
			exposed = true
			closed = false
			s.addFinding(AcquisitionFinding{
				Kind: AcquisitionFindingHTTPEntrypointExposed, Subject: site.Subject,
				Qualified: true, Coverage: evidencetools.CompletenessComplete,
				Detail:          fmt.Sprintf("launcher %s in %s.%s reaches an unguarded entrypoint", site.Subject, site.Package, site.Function),
				ObservationRefs: s.censusFindingRefs(),
			})
		case PrerequisitePremiseBlocked:
			s.addFinding(AcquisitionFinding{
				Kind: AcquisitionFindingHTTPEntrypointGated, Subject: site.Subject,
				Qualified: true, Coverage: evidencetools.CompletenessComplete,
				Detail:          fmt.Sprintf("launcher %s in %s.%s is behind a disabling default guard", site.Subject, site.Package, site.Function),
				ObservationRefs: s.censusFindingRefs(),
			})
		default:
			closed = false
			s.addFinding(AcquisitionFinding{
				Kind: AcquisitionFindingUnresolved, Subject: site.Subject,
				Detail:             "the launcher path guard/caller evidence is incomplete",
				MissingMeasurement: "guard/default/override evidence for every caller path of " + site.Subject,
			})
		}
	}
	if closed && !exposed {
		s.addFinding(AcquisitionFinding{
			Kind: AcquisitionFindingHTTPEntrypointGated, Subject: "launcher_census",
			Qualified: true, Coverage: evidencetools.CompletenessComplete,
			Detail: "every launch in the complete typed census is behind a disabling default guard",
		})
	}
}

func (s *acquisitionState) clearLauncherFindings() {
	kept := s.findings[:0]
	for _, finding := range s.findings {
		switch finding.Kind {
		case AcquisitionFindingHTTPEntrypointExposed, AcquisitionFindingHTTPEntrypointGated:
			continue
		case AcquisitionFindingUnresolved:
			if finding.Subject == "launcher_census" || s.isLauncherSubject(finding.Subject) {
				continue
			}
		}
		kept = append(kept, finding)
	}
	s.findings = kept
}

func (s *acquisitionState) censusFindingRefs() []ReachabilityObservationRef {
	if !acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		return nil
	}
	return append([]ReachabilityObservationRef(nil), s.censusRefs...)
}

func (s *acquisitionState) isLauncherSubject(subject string) bool {
	for _, site := range s.launchSites {
		if subject == site.Subject {
			return true
		}
	}
	return false
}

func (s *acquisitionState) applyCallerEvidence(site *PrerequisiteLauncherSite) {
	key := site.Package + "." + site.Function
	known := s.callersKnown[key]
	site.CallersKnown = known
	if known {
		site.Callers = append([]PrerequisiteCallerSite(nil), s.callers[key]...)
	}
	for i := range site.Callers {
		applyCallerGuard(&site.Callers[i], s)
	}
}

func applyCallerGuard(node *PrerequisiteCallerSite, s *acquisitionState) {
	if node.File != "" && node.Line > 0 {
		if guard, ok := s.guards[fmt.Sprintf("%s:%d", node.File, node.Line)]; ok {
			switch {
			case guard.DeadCode:
				node.Guard = "DEAD"
			case guard.Gated:
				node.Guard = "GATED"
			default:
				node.Guard = "UNGATED"
			}
			node.GuardDetail = guard.Detail
		}
	}
	key := node.Package + "." + node.Function
	node.CallersKnown = s.callersKnown[key]
	if node.CallersKnown {
		node.Callers = append([]PrerequisiteCallerSite(nil), s.callers[key]...)
		for i := range node.Callers {
			applyCallerGuard(&node.Callers[i], s)
		}
	}
}

func attachGuard(node *PrerequisiteCallerSite, file string, line int, guard acquisitionGuardEvidence) {
	if node.File == file && node.Line == line {
		switch {
		case guard.DeadCode:
			node.Guard = "DEAD"
		case guard.Gated:
			node.Guard = "GATED"
		default:
			node.Guard = "UNGATED"
		}
		node.GuardDetail = guard.Detail
		return
	}
	for i := range node.Callers {
		attachGuard(&node.Callers[i], file, line, guard)
	}
}

func (s *acquisitionState) unresolvedSubjects() []string {
	var out []string
	for _, subject := range s.acq.AdvisorySubjects {
		if !s.traceClosed[subject] && !s.tracePath[subject] {
			out = append(out, subject)
		}
	}
	return out
}

func (s *acquisitionState) decided() bool {
	return s.evaluate().Justified()
}

func (s *acquisitionState) evaluate() PrerequisiteEvaluation {
	return evaluatePrerequisitesPlan(s.planInput())
}

func (s *acquisitionState) addFinding(finding AcquisitionFinding) {
	tagged := []AcquisitionFinding{finding}
	if acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		tagged = s.tagFindingEntries(finding)
	}
	for _, candidate := range tagged {
		duplicate := false
		for _, existing := range s.findings {
			if existing.Kind != candidate.Kind || existing.Subject != candidate.Subject ||
				existing.AffectedEntry != candidate.AffectedEntry || existing.Branch != candidate.Branch {
				continue
			}
			if !sameAffectedIndex(existing.AffectedEntryIndex, candidate.AffectedEntryIndex) {
				continue
			}
			duplicate = true
			break
		}
		if duplicate {
			continue
		}
		s.findings = append(s.findings, candidate)
	}
}

// canonicalPrerequisiteKeys returns the stable, unique serviced key set. It
// is audit metadata on the call and is compared with the independent planner
// on admission.
func canonicalPrerequisiteKeys(keys []PrerequisiteKey) []PrerequisiteKey {
	if len(keys) == 0 {
		return nil
	}
	out := append([]PrerequisiteKey(nil), keys...)
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	deduped := out[:0]
	for _, key := range out {
		if len(deduped) > 0 && deduped[len(deduped)-1].String() == key.String() {
			continue
		}
		deduped = append(deduped, key)
	}
	return append([]PrerequisiteKey(nil), deduped...)
}

func sameAffectedIndex(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// tagFindingEntries attributes a locator only to a unique original affected entry.
func (s *acquisitionState) tagFindingEntries(finding AcquisitionFinding) []AcquisitionFinding {
	if strings.TrimSpace(finding.AffectedEntry) != "" {
		return []AcquisitionFinding{finding}
	}
	var matched bool
	for _, requirement := range s.acq.Requirements {
		if requirement.effectiveSubject() != finding.Subject || requirement.AffectedEntry == "" {
			continue
		}
		entry := affectedSelector(requirement.AffectedEntry)
		if matched && (finding.AffectedEntry != entry || !sameAffectedIndex(finding.AffectedEntryIndex, requirement.AffectedEntryIndex)) {
			return nil
		}
		finding.AffectedEntry, finding.AffectedEntryIndex = entry, requirement.AffectedEntryIndex
		matched = true
	}
	if !matched && s.in.RequirementBinding == nil && len(s.acq.Requirements) == 0 {
		finding.AffectedEntry = s.acq.AdvisoryEntry
	}
	if !matched && acquisitionBindsAffectedEntry(s.acq) && finding.AffectedEntry == "" && finding.Qualified {
		return nil
	}
	return []AcquisitionFinding{finding}
}

func (s *acquisitionState) hasCompleteInventory() bool {
	pools := [][]RecordedObservation{s.in.Observations, s.in.BlindObservations, s.in.ChallengeObservations, s.probeObservations}
	if len(s.rolePoolObservations) > 0 {
		pools = [][]RecordedObservation{s.rolePoolObservations, s.probeObservations}
	}
	for _, observations := range pools {
		for _, obs := range observations {
			if obs.Tool == "package-inventory" && obs.Status == string(ToolStatusOK) &&
				(obs.Completeness == evidencetools.CompletenessComplete || obs.Completeness == "COMPLETE") {
				return true
			}
		}
	}
	return false
}

func (s *acquisitionState) finalizeMissing() {
	evaluated := s.evaluate()
	if evaluated.Justified() {
		return
	}
	s.missing = append(s.missing, evaluated.Missing...)
	if acquisitionSchemaIsV4(s.acq.SchemaVersion) {
		return
	}
	for _, subject := range s.unresolvedSubjects() {
		s.missing = append(s.missing, "a complete product-entrypoint path or a closed release-bound caller graph for "+subject)
	}
	if len(s.findings) == 0 && len(s.missing) == 0 {
		s.missing = append(s.missing, "a read-only probe that can distinguish the two answers for this target")
	}
}

func (s *acquisitionState) moduleEvidenceRefs() []string {
	var refs []string
	for _, finding := range s.findings {
		if finding.Kind == AcquisitionFindingProductModuleUse || finding.Kind == AcquisitionFindingProductServerRole {
			refs = append(refs, finding.EvidenceRefs...)
		}
	}
	return dedupeStrings(refs)
}

type acquisitionPayload struct {
	fact         string
	toolStatus   string
	completeness string
	data         map[string]any
	refs         []string
}

func parseAcquisitionObservation(obs RecordedObservation) (acquisitionPayload, bool) {
	if len(obs.Payload) == 0 {
		return acquisitionPayload{}, false
	}
	var root map[string]any
	if err := json.Unmarshal(obs.Payload, &root); err != nil {
		return acquisitionPayload{}, false
	}
	return parseAcquisitionPayload(root, obs)
}

func parseToolObservation(obs *ToolObservation) (acquisitionPayload, bool) {
	if obs == nil || len(obs.Data) == 0 {
		return acquisitionPayload{}, false
	}
	var root map[string]any
	if err := json.Unmarshal(obs.Data, &root); err != nil {
		return acquisitionPayload{}, false
	}
	return parseAcquisitionPayload(root, RecordedObservation{ID: obs.ID, Tool: obs.Tool, Status: obs.Status})
}

func parseAcquisitionPayload(root map[string]any, obs RecordedObservation) (acquisitionPayload, bool) {
	payload := acquisitionPayload{
		fact:         stringField(root, "fact"),
		toolStatus:   firstNonEmpty(stringField(root, "tool_status"), obs.Status),
		completeness: stringField(root, "completeness"),
		data:         root,
	}
	if nested, ok := root["data"].(map[string]any); ok && root["tool"] != nil {
		payload.data = nested
	}
	if rawRefs, ok := root["evidence_refs"].([]any); ok {
		for _, raw := range rawRefs {
			if ref, ok := raw.(string); ok {
				payload.refs = append(payload.refs, ref)
			}
		}
	}
	if payload.data == nil {
		return acquisitionPayload{}, false
	}
	return payload, true
}

func callSitesFromData(data map[string]any) []acquisitionCallSite {
	var out []acquisitionCallSite
	appendSite := func(raw any) {
		m, ok := raw.(map[string]any)
		if !ok {
			return
		}
		out = append(out, acquisitionCallSite{
			Package:     stringField(m, "package"),
			Function:    stringField(m, "function"),
			File:        stringField(m, "file"),
			Line:        intField(m, "line"),
			Column:      intField(m, "column"),
			Callee:      stringField(m, "callee"),
			ModuleOwner: stringField(m, "module_owner"),
			DeadCode:    boolField(m, "dead_code"),
		})
	}
	for _, key := range []string{"call_sites", "references"} {
		if raw, ok := data[key].([]any); ok {
			for _, item := range raw {
				appendSite(item)
			}
		}
	}
	if raw, ok := data["entrypoints"].([]any); ok {
		for _, item := range raw {
			appendSite(item)
		}
	}
	return out
}

func listenerSitesFromData(data map[string]any) []acquisitionCallSite {
	raw, ok := data["sites"].([]any)
	if !ok {
		return nil
	}
	var out []acquisitionCallSite
	for _, item := range raw {
		site, ok := item.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, acquisitionCallSite{
			Package:  stringField(site, "package"),
			Function: stringField(site, "function"),
			File:     stringField(site, "file"),
			Line:     intField(site, "line"),
			Column:   intField(site, "column"),
			Callee:   stringField(site, "target"),
		})
	}
	return out
}

func boolField(m map[string]any, key string) bool {
	value, _ := m[key].(bool)
	return value
}

func stringListField(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	return stringListValue(raw)
}

func stringListValue(raw any) []string {
	items, ok := raw.([]any)
	if !ok {
		if values, ok := raw.([]string); ok {
			return values
		}
		if text, ok := raw.(string); ok && text != "" {
			return []string{text}
		}
		return nil
	}
	var out []string
	for _, item := range items {
		if text, ok := item.(string); ok && text != "" {
			out = append(out, text)
		}
	}
	return out
}

func isServerAPICallee(callee string) bool {
	lower := strings.ToLower(callee)
	for _, marker := range []string{".servelistener", ".serve", ".listenandserve", ".listenearly", ".servequicconn", ".servehttp", ".accept"} {
		if strings.HasSuffix(lower, marker) {
			return true
		}
	}
	return false
}

func serverCallees(sites []acquisitionCallSite) []string {
	var out []string
	for _, site := range sites {
		if isServerAPICallee(site.Callee) {
			out = append(out, site.Callee)
		}
	}
	return dedupeStrings(out)
}

func acquisitionObservationRef(obs RecordedObservation) ReachabilityObservationRef {
	owner := obs.Role
	if owner == "" {
		owner = VerificationRoleInvestigator
	}
	ref := ReachabilityObservationRef{
		ID: obs.ID, Tool: obs.Tool, Owner: owner, SessionID: obs.SessionID,
		PayloadHash: observationPayloadHash(obs), Status: obs.Status,
		Completeness: obs.Completeness, Scope: obs.Scope,
	}
	if obs.Key != nil {
		ref.RunID, ref.Attempt = obs.Key.RunID, obs.Key.Attempt
		ref.SessionRole, ref.Phase = obs.Key.Role, obs.Key.Phase
	}
	return ref
}

func stringField(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key].(string); ok {
			return value
		}
	}
	return ""
}

func intField(m map[string]any, key string) int {
	switch value := m[key].(type) {
	case float64:
		return int(value)
	case int:
		return value
	}
	return 0
}

func cloneTriageTarget(target *TriageTarget) *TriageTarget {
	if target == nil {
		return nil
	}
	cloned := *target
	if target.Build != nil {
		build := *target.Build
		build.BuildTags = append([]string(nil), target.Build.BuildTags...)
		cloned.Build = &build
	}
	cloned.Profile = cloneTriageProfile(target.Profile)
	return &cloned
}

func acquisitionSourceBytes(obs ToolObservation) int64 {
	return int64(len(obs.Data))
}

func acquisitionArgsHash(args json.RawMessage) string {
	sum := sha256.Sum256(args)
	return hex.EncodeToString(sum[:])
}
