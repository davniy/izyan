package triage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/davniy/izyan/internal/rootedproof"
)

func rootedCensusFixtureBytes(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "rootedproof", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRootedAcquisitionArchiveCensusEntry(t *testing.T) {
	requestRaw := rootedCensusFixtureBytes(t, "census_request_launcher.json")
	certRaw := rootedCensusFixtureBytes(t, "census_certificate_launcher.json")
	request, err := rootedproof.DecodeCensusRequest(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootedproof.DecodeCensusCertificate(certRaw); err != nil {
		t.Fatal(err)
	}
	digest := hashBytes(certRaw)
	key := ObservationKey{
		RunID: request.Observation.RunID, Attempt: request.Observation.Attempt,
		SessionID: request.Observation.SessionID, Role: SessionRole(request.Observation.Role),
		Phase: SessionPhase(request.Observation.Phase), Tool: request.Observation.Tool,
		ObservationID: request.Observation.ObservationID,
	}
	archive := RootedAcquisitionArchive{
		SchemaVersion: AcquisitionObservationArchiveSchemaVersionV3,
		Entries: []RootedAcquisitionArchiveEntry{{
			Key: key, Arguments: requestRaw, PayloadSHA256: digest, Bytes: int64(len(certRaw)),
		}},
		Payloads: map[string]json.RawMessage{digest: certRaw},
	}
	if err := archive.Validate(); err != nil {
		t.Fatalf("census archive entry: %v", err)
	}
	encoded, err := EncodeRootedAcquisitionArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRootedAcquisitionArchive(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Entries) != 1 || decoded.Entries[0].Key != key {
		t.Fatalf("decoded archive = %+v", decoded)
	}
	tampered := archive
	tampered.Entries = append([]RootedAcquisitionArchiveEntry(nil), archive.Entries...)
	tampered.Entries[0].Arguments = append([]byte(nil), requestRaw...)
	tampered.Entries[0].Arguments[0] ^= 0x01
	if err := tampered.Validate(); err == nil || !bytes.Contains([]byte(err.Error()), []byte("canonical")) {
		t.Fatalf("tampered census arguments accepted: %v", err)
	}
}
