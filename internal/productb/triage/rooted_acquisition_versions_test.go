package triage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/davniy/izyan/internal/rootedproof"
)

func TestRootedVersionDispatch(t *testing.T) {
	t.Run("legacy current version and schema switch are unchanged", func(t *testing.T) {
		if EvidenceAcquisitionSchemaVersion != EvidenceAcquisitionSchemaVersionV4 {
			t.Fatalf("current acquisition schema moved to %q", EvidenceAcquisitionSchemaVersion)
		}
		for _, version := range []string{
			EvidenceAcquisitionSchemaVersionV1, EvidenceAcquisitionSchemaVersionV2,
			EvidenceAcquisitionSchemaVersionV3, EvidenceAcquisitionSchemaVersionV4,
		} {
			if !(EvidenceAcquisition{SchemaVersion: version}).SchemaValid() {
				t.Fatalf("legacy schema %s is no longer valid", version)
			}
		}
		if (EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV5}).SchemaValid() {
			t.Fatal("evidence-acquisition.v5 leaked into the legacy SchemaValid switch")
		}
		if acquisitionSchemaIsV4(EvidenceAcquisitionSchemaVersionV5) ||
			acquisitionSchemaUsesPrerequisiteWriter(EvidenceAcquisitionSchemaVersionV5) ||
			acquisitionSchemaNeedsRederive(EvidenceAcquisitionSchemaVersionV5) {
			t.Fatal("v5 leaked into a legacy acquisition policy helper")
		}
		if err := (EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV5}).Validate(); err == nil {
			t.Fatal("legacy acquisition validation accepted a v5 record")
		}
		if _, _, err := BuildAcquisitionArchive(EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV5}, nil); err == nil {
			t.Fatal("legacy archive writer accepted a v5 record")
		}
	})

	t.Run("portable publication versions stay reserved", func(t *testing.T) {
		if DecisionPackageV7SchemaVersion != "decision-package.v7" || AgentManifestSchemaVersion != "agent-manifest.v1" {
			t.Fatalf("current publication versions moved: %s / %s", DecisionPackageV7SchemaVersion, AgentManifestSchemaVersion)
		}
		if DecisionPackageV8SchemaVersion != "decision-package.v8" || AgentManifestV2SchemaVersion != "agent-manifest.v2" {
			t.Fatalf("reserved publication versions = %s / %s", DecisionPackageV8SchemaVersion, AgentManifestV2SchemaVersion)
		}
	})

	t.Run("version selection precedes payload interpretation", func(t *testing.T) {
		legacy, ok := classifyRootedAcquisitionVersion(EvidenceAcquisitionSchemaVersionV4)
		if !ok || legacy != rootedAcquisitionGenerationLegacy {
			t.Fatalf("v4 classified as %q/%t", legacy, ok)
		}
		rooted, ok := classifyRootedAcquisitionVersion(EvidenceAcquisitionSchemaVersionV5)
		if !ok || rooted != rootedAcquisitionGenerationRooted {
			t.Fatalf("v5 classified as %q/%t", rooted, ok)
		}
		if _, ok := classifyRootedAcquisitionVersion("evidence-acquisition.v99"); ok {
			t.Fatal("an unknown acquisition version was classified")
		}
		if _, err := acquisitionArchiveVersionFor("evidence-acquisition.v99"); !errors.Is(err, errUnsupportedAcquisitionVersion) {
			t.Fatalf("unknown version error = %v", err)
		}

		v1, err := dispatchRootedAcquisitionVersion(EvidenceAcquisitionSchemaVersionV1, "")
		if err != nil || !v1.Registered || v1.Archive != "" || v1.Generation != rootedAcquisitionGenerationLegacy {
			t.Fatalf("archive-less v1 dispatch = %+v, %v", v1, err)
		}
		if dispatch, err := readRootedAcquisitionDispatchVersion(EvidenceAcquisitionSchemaVersionV1, ""); err != nil || !dispatch.Registered {
			t.Fatalf("archive-less v1 read gate = %+v, %v", dispatch, err)
		}

		dispatch, err := dispatchRootedAcquisitionVersion(EvidenceAcquisitionSchemaVersionV4, AcquisitionObservationArchiveSchemaVersion)
		if err != nil || !dispatch.Registered || dispatch.Generation != rootedAcquisitionGenerationLegacy {
			t.Fatalf("v4 dispatch = %+v, %v", dispatch, err)
		}
		dispatch, err = dispatchRootedAcquisitionVersion(EvidenceAcquisitionSchemaVersionV5, AcquisitionObservationArchiveSchemaVersionV3)
		if err != nil || dispatch.Registered || dispatch.Generation != rootedAcquisitionGenerationRooted {
			t.Fatalf("v5 dispatch = %+v, %v", dispatch, err)
		}
		if _, err := readRootedAcquisitionDispatchVersion(EvidenceAcquisitionSchemaVersionV5, AcquisitionObservationArchiveSchemaVersionV3); !errors.Is(err, errRootedAcquisitionLaneNotRegistered) {
			t.Fatalf("staged rooted read gate error = %v", err)
		}

		acquisition, archive := rootedAcquisitionLaneVersion()
		if acquisition != EvidenceAcquisitionSchemaVersionV5 || archive != AcquisitionObservationArchiveSchemaVersionV3 {
			t.Fatalf("rooted lane version = %s/%s", acquisition, archive)
		}
	})

	t.Run("unsupported and cross-generation pairing are hard refusals", func(t *testing.T) {
		cases := []struct{ acquisition, archive string }{
			{EvidenceAcquisitionSchemaVersionV1, AcquisitionObservationArchiveSchemaVersion},
			{EvidenceAcquisitionSchemaVersionV2, ""},
			{EvidenceAcquisitionSchemaVersionV4, AcquisitionObservationArchiveSchemaVersionV3},
			{EvidenceAcquisitionSchemaVersionV5, AcquisitionObservationArchiveSchemaVersion},
			{EvidenceAcquisitionSchemaVersionV2, AcquisitionObservationArchiveSchemaVersionV3},
			{"evidence-acquisition.v99", AcquisitionObservationArchiveSchemaVersion},
		}
		for _, tc := range cases {
			if _, err := dispatchRootedAcquisitionVersion(tc.acquisition, tc.archive); err == nil {
				t.Fatalf("pairing %s/%s was admitted", tc.acquisition, tc.archive)
			}
		}
		if _, err := dispatchRootedAcquisitionVersion(EvidenceAcquisitionSchemaVersionV4, AcquisitionObservationArchiveSchemaVersionV3); !errors.Is(err, errAcquisitionGenerationMismatch) {
			t.Fatalf("cross-generation error = %v", err)
		}
	})

	t.Run("rollback disables new captures not reads", func(t *testing.T) {
		if err := rootedCaptureStartAllowed(true); !errors.Is(err, errRootedAcquisitionRolledBack) {
			t.Fatalf("rollback start gate error = %v", err)
		}
		if err := rootedCaptureStartAllowed(false); err != nil {
			t.Fatalf("non-rollback start gate error = %v", err)
		}
		// Classification and the historical read path do not consult the
		// capture-start gate: a rolled-back installation still reads either
		// supported family.
		if _, err := dispatchRootedAcquisitionVersion(EvidenceAcquisitionSchemaVersionV4, AcquisitionObservationArchiveSchemaVersion); err != nil {
			t.Fatalf("rollback blocked legacy classification: %v", err)
		}
		if _, err := dispatchRootedAcquisitionVersion(EvidenceAcquisitionSchemaVersionV5, AcquisitionObservationArchiveSchemaVersionV3); err != nil {
			t.Fatalf("rollback blocked staged rooted classification: %v", err)
		}
	})

	t.Run("legacy readers reject attested payloads", func(t *testing.T) {
		attested, err := os.ReadFile(filepath.Join("..", "..", "rootedproof", "testdata", "build_attestation_gap.json"))
		if err != nil {
			t.Fatalf("read attested fixture: %v", err)
		}
		if _, err := rootedproof.DecodeBuildAttestation(attested); err != nil {
			t.Fatalf("attested fixture is not a valid attestation: %v", err)
		}
		path := filepath.Join(t.TempDir(), "observation-archive.json")
		if err := os.WriteFile(path, attested, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadObservationArchive(path); err == nil {
			t.Fatal("legacy observation-archive reader accepted an attested payload")
		}
	})

	t.Run("attested reader does not reinterpret a legacy inventory", func(t *testing.T) {
		legacy := []byte(`{"tool":"package-inventory","status":"OK","completeness":"COMPLETE","data":{"affected_packages":[{"import_path":"example.test/dep","status":"present"}]}}`)
		if _, err := rootedproof.DecodeBuildAttestation(legacy); err == nil {
			t.Fatal("attested decoder interpreted a legacy inventory payload")
		}
		in := rootedOperationCase(t, 0)
		pins, err := PrepareRootedCasePins(in)
		if err != nil {
			t.Fatalf("prepare pins: %v", err)
		}
		verified, err := rootedproof.VerifyBuildAttestation(pins.Request, rootedproof.TrustPolicy{}, legacy)
		if err == nil {
			t.Fatal("attested verifier accepted a legacy inventory payload")
		}
		if _, lookupErr := verified.Lookup(rootedproof.LookupKey{Kind: rootedproof.LookupSelectedModule, Key: "example.test/dep"}); lookupErr == nil {
			t.Fatal("attested verifier exposed a lookup from a legacy inventory")
		}
	})
}
