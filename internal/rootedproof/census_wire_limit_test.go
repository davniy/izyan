package rootedproof

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// The two-pass policy admits a census certificate beyond the pass-one 128 KiB
// wire budget. The seam must widen exactly the census request/certificate
// class and leave every pass-one payload at MaxWireBytes.
func TestRootedCensusWireLimit(t *testing.T) {
	large := struct {
		Rows []string `json:"rows"`
	}{Rows: []string{strings.Repeat("a", 140<<10)}}

	if _, err := EncodeCanonical(large); !errors.Is(err, ErrCanonicalTooLarge) {
		t.Fatalf("pass-one canonical encoding accepted a census-sized payload: %v", err)
	}
	census, err := EncodeCensusCanonical(large)
	if err != nil {
		t.Fatalf("census canonical encoding refused a payload under the hard ceiling: %v", err)
	}
	if len(census) <= MaxWireBytes || len(census) > MaxCensusWireBytes {
		t.Fatalf("census payload size %d is outside the expected census band", len(census))
	}

	if _, err := DecodeCensusCertificate(bytes.Repeat([]byte(" "), MaxCensusWireBytes+1)); err == nil || !strings.Contains(err.Error(), "exceeding the 1048576 byte limit") {
		t.Fatalf("census decode did not enforce the hard ceiling: %v", err)
	}
	// A payload under the census ceiling reaches the shape decoder rather than
	// the size guard; this proves the widened limit is actually in effect.
	if _, err := DecodeCensusCertificate(bytes.Repeat([]byte(" "), MaxWireBytes+1)); err == nil || strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("census decode still applied the pass-one size limit: %v", err)
	}

	// The private live ceiling widens only the live encoder/decoder; the
	// portable encoder still refuses the same payload.
	overPortable := struct {
		Rows []string `json:"rows"`
	}{Rows: []string{strings.Repeat("b", MaxCensusWireBytes+1)}}
	if _, err := EncodeCensusCanonical(overPortable); !errors.Is(err, ErrCanonicalTooLarge) {
		t.Fatalf("portable census encoding accepted a live-sized payload: %v", err)
	}
	if _, err := EncodeCensusCanonicalLive(overPortable); err != nil {
		t.Fatalf("live census encoding refused a payload under the live ceiling: %v", err)
	}
	liveSized := bytes.Repeat([]byte(" "), MaxCensusWireBytes+1)
	if _, err := DecodeCensusCertificate(liveSized); err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("portable census decode accepted a live-sized envelope: %v", err)
	}
	if _, err := DecodeCensusCertificateLive(liveSized); err == nil || strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("live census decode still applied the portable size guard: %v", err)
	}
	if RootedCensusLiveBytes <= MaxCensusWireBytes {
		t.Fatalf("live census ceiling %d does not exceed the portable ceiling %d", RootedCensusLiveBytes, MaxCensusWireBytes)
	}
}

// The batch digest binds the exact frozen key set, not the digest field, so a
// pass-two frame cannot borrow an accepted digest after changing the batch.
func TestRootedCensusBatchDigest(t *testing.T) {
	branch := BranchKey{
		AdvisoryDigest:     testDigest("advisory"),
		AffectedEntry:      "affected[0]",
		AffectedEntryIndex: 0,
		TargetIdentity:     "gitleaks",
		ProfileDigest:      testDigest("profile"),
		Branch:             "affected[0]",
		Premise:            PremiseLauncherCensus,
		Subject:            "example.com/subject",
	}
	batch := CensusBatch{
		Digest:          testDigest("batch"),
		ServicedKeys:    []BranchKey{branch},
		LookupKeys:      []LookupKey{},
		AffectedIndices: []int{0},
	}
	digest, err := CensusBatchDigest(batch)
	if err != nil {
		t.Fatal(err)
	}
	changedDigestField := batch
	changedDigestField.Digest = testDigest("other-batch")
	second, err := CensusBatchDigest(changedDigestField)
	if err != nil || second != digest {
		t.Fatalf("batch digest depends on its own digest field: %q vs %q (%v)", digest, second, err)
	}
	changedKeys := batch
	changedKeys.ServicedKeys = nil
	if _, err := CensusBatchDigest(changedKeys); err == nil {
		t.Fatal("batch digest accepted an empty serviced key set")
	}
	changedIndices := batch
	changedIndices.AffectedIndices = []int{1}
	third, err := CensusBatchDigest(changedIndices)
	if err != nil {
		t.Fatal(err)
	}
	if third == digest {
		t.Fatal("batch digest did not bind the affected index set")
	}
}
