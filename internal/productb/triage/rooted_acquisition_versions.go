package triage

// This file owns the version-dispatch boundary for the staged rooted
// acquisition lane. Version selection precedes payload interpretation:
// an acquisition receipt is classified by its schema string before any
// record-specific decoder is chosen, and a rooted receipt may be paired only
// with the conduct archive generation it was frozen with.
//
// The legacy readers, writers and hashes are unchanged. In particular
// EvidenceAcquisition.SchemaValid, BuildAcquisitionArchive,
// ValidateAcquisitionArchive, RederiveAcquisitionFindings and
// ReadObservationArchive keep their historical version switches and paths.
// The staged rooted lane is registered here for dispatch only; its payload
// reader is intentionally absent from this slice.

import (
	"errors"
	"fmt"
)

const (
	// EvidenceAcquisitionSchemaVersionV5 is the staged rooted-lane receipt
	// schema. It is not a legacy acquisition receipt and must not be accepted
	// by EvidenceAcquisition.SchemaValid until the rooted reader exists.
	EvidenceAcquisitionSchemaVersionV5 = "evidence-acquisition.v5"

	// AcquisitionObservationArchiveSchemaVersionV3 is the staged rooted-lane
	// archive schema. It carries only full keys, canonical arguments and a
	// digest-addressed proof payload table; it never reuses the legacy
	// observation-archive shapes.
	AcquisitionObservationArchiveSchemaVersionV3 = "acquisition-observation-archive.v3"

	// DecisionPackageV8SchemaVersion is reserved for the portable publication
	// envelope. It is deliberately not registered with any writer, reader or
	// replay path in this slice.
	DecisionPackageV8SchemaVersion = "decision-package.v8"
	// AgentManifestV2SchemaVersion is reserved for the portable publication
	// manifest. It is deliberately not registered in this slice.
	AgentManifestV2SchemaVersion = "agent-manifest.v2"
)

// rootedAcquisitionGeneration names one receipt/archive family. A family is a
// version-selection fact; it is not evidence and it never authorizes a
// capture.
type rootedAcquisitionGeneration string

const (
	rootedAcquisitionGenerationLegacy rootedAcquisitionGeneration = "legacy"
	rootedAcquisitionGenerationRooted rootedAcquisitionGeneration = "rooted"
)

var (
	// errUnsupportedAcquisitionVersion is a hard refusal: an unknown schema is
	// never interpreted as a known one.
	errUnsupportedAcquisitionVersion = errors.New("unsupported acquisition schema version")
	// errAcquisitionGenerationMismatch is a hard refusal: pairing a receipt
	// with another generation's archive is never reinterpreted or repaired.
	errAcquisitionGenerationMismatch = errors.New("acquisition receipt and archive belong to different generations")
	// errRootedAcquisitionLaneNotRegistered reports that the staged rooted
	// lane's version is recognized but its payload reader is not enabled in
	// this slice.
	errRootedAcquisitionLaneNotRegistered = errors.New("rooted acquisition lane is not registered in this slice")
	// errRootedAcquisitionRolledBack reports that new rooted captures are
	// disabled. Reading a valid capture is not a new capture.
	errRootedAcquisitionRolledBack = errors.New("rooted acquisition capture is disabled by rollback")
)

// rootedAcquisitionDispatch is the frozen version-selection result for one
// acquisition receipt. Registered is false for the staged rooted lane: the
// family is recognized, but no payload interpreter may run yet.
type rootedAcquisitionDispatch struct {
	Generation rootedAcquisitionGeneration
	Archive    string
	Registered bool
}

// classifyRootedAcquisitionVersion selects the receipt generation from the
// schema string alone. Unknown versions are refused before any field is read.
func classifyRootedAcquisitionVersion(version string) (rootedAcquisitionGeneration, bool) {
	switch version {
	case EvidenceAcquisitionSchemaVersionV1, EvidenceAcquisitionSchemaVersionV2,
		EvidenceAcquisitionSchemaVersionV3, EvidenceAcquisitionSchemaVersionV4:
		return rootedAcquisitionGenerationLegacy, true
	case EvidenceAcquisitionSchemaVersionV5:
		return rootedAcquisitionGenerationRooted, true
	default:
		return "", false
	}
}

// acquisitionArchiveVersionFor returns the only interpretable archive schema
// for one receipt version. A v1 acquisition receipt carried no witness
// archive at all (acquisitionSchemaNeedsWitnessArchive is false); v2-v3 reused
// the role observation archive shape; v4 introduced the acquisition-owned
// archive (v2); v5 requires the staged rooted archive (v3).
func acquisitionArchiveVersionFor(version string) (string, error) {
	switch version {
	case EvidenceAcquisitionSchemaVersionV1:
		return "", nil
	case EvidenceAcquisitionSchemaVersionV2, EvidenceAcquisitionSchemaVersionV3:
		return AcquisitionObservationArchiveSchemaVersionV1, nil
	case EvidenceAcquisitionSchemaVersionV4:
		return AcquisitionObservationArchiveSchemaVersion, nil
	case EvidenceAcquisitionSchemaVersionV5:
		return AcquisitionObservationArchiveSchemaVersionV3, nil
	default:
		return "", fmt.Errorf("%w: %q", errUnsupportedAcquisitionVersion, version)
	}
}

// dispatchRootedAcquisitionVersion selects the generation, the exact archive
// generation and whether a registered reader exists. It is pure: no payload
// byte is consulted. A cross-generation pairing is a hard refusal, and an
// unknown receipt version is refused before the archive version is examined.
func dispatchRootedAcquisitionVersion(acquisitionVersion, archiveVersion string) (rootedAcquisitionDispatch, error) {
	generation, ok := classifyRootedAcquisitionVersion(acquisitionVersion)
	if !ok {
		return rootedAcquisitionDispatch{}, fmt.Errorf("%w: %q", errUnsupportedAcquisitionVersion, acquisitionVersion)
	}
	expectedArchive, err := acquisitionArchiveVersionFor(acquisitionVersion)
	if err != nil {
		return rootedAcquisitionDispatch{}, err
	}
	if archiveVersion != expectedArchive {
		return rootedAcquisitionDispatch{}, fmt.Errorf("%w: receipt %s requires archive %s, got %q",
			errAcquisitionGenerationMismatch, acquisitionVersion, expectedArchive, archiveVersion)
	}
	switch generation {
	case rootedAcquisitionGenerationLegacy:
		return rootedAcquisitionDispatch{Generation: generation, Archive: expectedArchive, Registered: true}, nil
	case rootedAcquisitionGenerationRooted:
		return rootedAcquisitionDispatch{Generation: generation, Archive: expectedArchive, Registered: false}, nil
	default:
		return rootedAcquisitionDispatch{}, fmt.Errorf("%w: %q", errUnsupportedAcquisitionVersion, acquisitionVersion)
	}
}

// readRootedAcquisitionDispatchVersion is the staged-lane entry gate. It
// returns the dispatch only when a registered reader can interpret the
// payload; otherwise it refuses before any record is decoded. Rollback affects
// starting a new capture, never this read gate.
func readRootedAcquisitionDispatchVersion(acquisitionVersion, archiveVersion string) (rootedAcquisitionDispatch, error) {
	dispatch, err := dispatchRootedAcquisitionVersion(acquisitionVersion, archiveVersion)
	if err != nil {
		return rootedAcquisitionDispatch{}, err
	}
	if !dispatch.Registered {
		return rootedAcquisitionDispatch{}, fmt.Errorf("%w: %s / %s",
			errRootedAcquisitionLaneNotRegistered, acquisitionVersion, archiveVersion)
	}
	return dispatch, nil
}

// rootedCaptureStartAllowed gates starting a new rooted capture. Rollback
// disables only new captures: a valid capture of either supported family stays
// readable through dispatchRootedAcquisitionVersion and the historical
// readers.
func rootedCaptureStartAllowed(rolledBack bool) error {
	if rolledBack {
		return errRootedAcquisitionRolledBack
	}
	return nil
}

// rootedAcquisitionLaneVersion reports the only receipt/archive pair a rooted
// capture may write.
func rootedAcquisitionLaneVersion() (acquisition, archive string) {
	return EvidenceAcquisitionSchemaVersionV5, AcquisitionObservationArchiveSchemaVersionV3
}
