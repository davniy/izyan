package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	triage "github.com/davniy/izyan/internal/productb/triage"
)

// verifyObservationStore is the minimal ObservationStore the archive writer
// needs. The verifier reads only the resolved archive, never a live store.
type verifyObservationStore []triage.RecordedObservation

func (s verifyObservationStore) Observations() []triage.RecordedObservation {
	return append([]triage.RecordedObservation(nil), s...)
}

// roundTripObservation persists one observation through the same
// observation-archive.v2 read path replay uses and returns the resolved
// entry.
func roundTripObservation(t *testing.T, obs triage.RecordedObservation) triage.RecordedObservation {
	t.Helper()
	obs.DataSHA256 = ""
	path := filepath.Join(t.TempDir(), "observations.json")
	if err := triage.WriteObservationArchive(context.Background(), path, verifyObservationStore{obs}); err != nil {
		t.Fatalf("write observation archive: %v", err)
	}
	archive, err := triage.ReadObservationArchive(path)
	if err != nil {
		t.Fatalf("read observation archive: %v", err)
	}
	if len(archive.Observations) != 1 {
		t.Fatalf("archive observations = %d, want 1", len(archive.Observations))
	}
	return archive.Observations[0]
}

// TestArchivedObservationQuoteMatchesLiveVerification is the minimized
// preliminary-verification drift fixture: the live verifier admitted the
// compact package-inventory quote, while the archived payload is re-indented
// by the observation document. Both inputs must produce the same typed check.
func TestArchivedObservationQuoteMatchesLiveVerification(t *testing.T) {
	snapshot, binding := releaseClosureFixture(t)
	m := releaseClosureRaw(true, nil, snapshot, binding, nil)
	obs, ev := releaseClosureObservation(t, snapshot, binding, m, "present", true)
	const quote = `{"import_path":"golang.org/x/net/html","status":"present"}`
	ev.Quote = quote
	if !strings.Contains(string(obs.Payload), quote) {
		t.Fatal("fixture payload does not contain the compact quote the live verifier saw")
	}
	archived := roundTripObservation(t, obs)
	if !strings.Contains(string(archived.Payload), quote) {
		t.Fatalf("archived payload is not the canonical compact bytes: %s", archived.Payload)
	}
	sum := sha256.Sum256(archived.Payload)
	if got := hex.EncodeToString(sum[:]); got != archived.DataSHA256 {
		t.Fatalf("resolved payload hashes to %s, recorded data_sha256 is %s", got, archived.DataSHA256)
	}

	assertion := releaseClosureAssertion(t, binding, triage.ClaimCheckHolds)
	assessment := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{ev}, assertion)
	verify := func(observation triage.RecordedObservation) triage.ClaimCheckResult {
		t.Helper()
		report, err := AssessmentVerifier{Offline: true}.VerifyClaims(context.Background(), verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, assessment,
				[]triage.RecordedObservation{observation}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatalf("verify archived observation: %v", err)
		}
		return findCheck(t, report, triage.VerificationRoleInvestigator, assertion.ID)
	}
	live, offline := verify(obs), verify(archived)
	if live.Status != triage.ClaimCheckConfirmed {
		t.Fatalf("live check = %+v", live)
	}
	if offline.Status != triage.ClaimCheckConfirmed {
		t.Fatalf("archived check = %+v; an indented archive document must not turn the live quote into INVALID", offline)
	}
	if live.Reason != offline.Reason || live.Observed != offline.Observed ||
		strings.Join(live.EvidenceRefs, "\x00") != strings.Join(offline.EvidenceRefs, "\x00") {
		t.Fatalf("live/offline check drift:\nlive:    %+v\noffline: %+v", live, offline)
	}
}

// TestArchivedObservationQuoteRejectsForeignBindings keeps the archived
// admission strict: a witness from another build, snapshot, role or session
// is INVALID, never silently re-scoped to the pinned run.
func TestArchivedObservationQuoteRejectsForeignBindings(t *testing.T) {
	snapshot, binding := releaseClosureFixture(t)
	m := releaseClosureRaw(true, nil, snapshot, binding, nil)
	baseObs, ev := releaseClosureObservation(t, snapshot, binding, m, "present", true)
	ev.Quote = `{"import_path":"golang.org/x/net/html","status":"present"}`
	base := roundTripObservation(t, baseObs)
	assertion := releaseClosureAssertion(t, binding, triage.ClaimCheckHolds)
	assessment := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{ev}, assertion)

	cases := []struct {
		name   string
		mutate func(*triage.RecordedObservation)
		want   string
	}{
		{"foreign build", func(o *triage.RecordedObservation) { o.BuildContextHash = "foreign-build" }, "bound to build context"},
		{"foreign snapshot", func(o *triage.RecordedObservation) { o.SnapshotHash = "foreign-snapshot" }, "bound to snapshot"},
		{"foreign role", func(o *triage.RecordedObservation) { o.Role = triage.VerificationRoleBlindReviewer }, "belongs to role"},
		{"foreign session", func(o *triage.RecordedObservation) { o.SessionID = "foreign-session" }, "belongs to session"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs := base
			tc.mutate(&obs)
			report, err := AssessmentVerifier{Offline: true}.VerifyClaims(context.Background(), verifierRequest(
				verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, assessment,
					[]triage.RecordedObservation{obs}, nil), nil, triage.SnapshotManifest{}))
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			check := findCheck(t, report, triage.VerificationRoleInvestigator, assertion.ID)
			if check.Status != triage.ClaimCheckInvalid || !strings.Contains(check.Reason, tc.want) {
				t.Fatalf("foreign binding check = %+v, want INVALID containing %q", check, tc.want)
			}
		})
	}
}

// TestArchivedTruncatedObservationCannotConfirmClosure pins that remains of a
// size-capped payload are context, never a completed closure measurement.
func TestArchivedTruncatedObservationCannotConfirmClosure(t *testing.T) {
	snapshot, binding := releaseClosureFixture(t)
	obs, ev := releaseClosureObservation(t, snapshot, binding, releaseClosureRaw(true, nil, snapshot, binding, nil), "present", true)
	obs.Payload = json.RawMessage(`{"truncated":true,"bytes":12345,"head":"{\"tool\":\"package-inventory\",\"data\":{\"closure_complete\":true"}`)
	obs.Completeness = "PARTIAL"
	obs.Limitations = append(obs.Limitations, "tool output truncated by size cap")
	ev.Quote = `{"truncated":true`

	archived := roundTripObservation(t, obs)
	assertion := releaseClosureAssertion(t, binding, triage.ClaimCheckHolds)
	assessment := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{ev}, assertion)
	report, err := AssessmentVerifier{Offline: true}.VerifyClaims(context.Background(), verifierRequest(
		verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, assessment,
			[]triage.RecordedObservation{archived}, nil), nil, triage.SnapshotManifest{}))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	check := findCheck(t, report, triage.VerificationRoleInvestigator, assertion.ID)
	if check.Status != triage.ClaimCheckUnverified || check.Observed != "" {
		t.Fatalf("truncated material check = %+v, want UNVERIFIED with no observed polarity", check)
	}
}
