package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/productb/claimshape"
	domain "github.com/davniy/izyan/internal/productb/domain"
	triage "github.com/davniy/izyan/internal/productb/triage"
)

func applicabilityFacts(basis triage.DependencyVersionBasis, digest string) claimshape.AdvisoryFacts {
	return claimshape.AdvisoryFacts{
		Module:            "github.com/quic-go/quic-go",
		DependencyModule:  "github.com/quic-go/quic-go",
		DependencyVersion: "v0.50.0",
		DependencyBasis:   string(basis),
		DependencyDigest:  digest,
		DependencyResult:  string(triage.DependencyRangeInRange),
		AffectedRanges: []claimshape.VersionRange{{
			Introduced: "v0.50.0", Fixed: "v0.50.1",
		}},
	}
}

func applicabilityAssertion(version, basis, digest string) triage.ClaimCheckAssertion {
	return triage.ClaimCheckAssertion{
		ID:        "check-c2",
		ClaimID:   "c2",
		Predicate: string(claimshape.ShapeApplicabilityVersionInRange),
		Subject: triage.ClaimCheckSubject{
			Kind: "module", Name: "github.com/quic-go/quic-go",
		},
		Expected:     triage.ClaimCheckHolds,
		Scope:        "declared go.mod requirement",
		EvidenceRefs: []string{"ev-obs"},
		Parameters: map[string]string{
			"module":           "github.com/quic-go/quic-go",
			"resolved_version": version,
			"version_basis":    basis,
			"advisory_digest":  digest,
		},
	}
}

func dependencyObservation(advisory claimshape.AdvisoryFacts) triage.RecordedObservation {
	payload, _ := json.Marshal(map[string]any{
		"advisory_digest":  advisory.DependencyDigest,
		"module_path":      advisory.DependencyModule,
		"observed_version": advisory.DependencyVersion,
		"version_basis":    advisory.DependencyBasis,
		"result":           advisory.DependencyResult,
	})
	return triage.RecordedObservation{
		ID: "obs-dep", Tool: "check_dependency_applicability", Status: "OK",
		Payload: payload, SnapshotHash: verificationSnapshot, BuildContextHash: verificationBuildHash,
	}
}

func applicabilityEvidence() []triage.EvidenceRef {
	return []triage.EvidenceRef{{ID: "ev-obs", Kind: "observation", Locator: "obs:obs-dep"}}
}

func runApplicabilityVerification(t *testing.T, advisory claimshape.AdvisoryFacts, assertion triage.ClaimCheckAssertion) triage.ClaimCheckResult {
	t.Helper()
	assessment := verifierAssessment([]string{"c2"}, applicabilityEvidence(), assertion)
	report, err := AssessmentVerifier{Advisory: advisory}.VerifyClaims(context.Background(), verifierRequest(
		verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, assessment,
			[]triage.RecordedObservation{dependencyObservation(advisory)}, nil),
		nil, triage.SnapshotManifest{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("report invalid: %v", err)
	}
	return findCheck(t, report, triage.VerificationRoleInvestigator, "check-c2")
}

func TestApplicabilityVersionInRangeDeclared(t *testing.T) {
	check := runApplicabilityVerification(t,
		applicabilityFacts(triage.DependencyBasisDeclaredRequirement, "advisory-digest"),
		applicabilityAssertion("v0.50.0", string(triage.DependencyBasisDeclaredRequirement), "advisory-digest"))
	if check.Status != triage.ClaimCheckConfirmed || check.Observed != triage.ClaimCheckHolds {
		t.Fatalf("check = %+v, want CONFIRMED HOLDS", check)
	}
}

func TestApplicabilityDeclaredCannotConfirmBuildScopedAssertion(t *testing.T) {
	check := runApplicabilityVerification(t,
		applicabilityFacts(triage.DependencyBasisDeclaredRequirement, "advisory-digest"),
		applicabilityAssertion("v0.50.0", string(triage.DependencyBasisResolvedBuild), "advisory-digest"))
	if check.Status != triage.ClaimCheckUnverified || !strings.Contains(check.Reason, "declared requirement cannot establish") {
		t.Fatalf("check = %+v, want UNVERIFIED declared/build refusal", check)
	}
}

func TestApplicabilityForeignSubjectModuleRejected(t *testing.T) {
	advisory := applicabilityFacts(triage.DependencyBasisDeclaredRequirement, "advisory-digest")
	assertion := applicabilityAssertion("v0.50.0", string(triage.DependencyBasisDeclaredRequirement), "advisory-digest")
	assertion.Subject.Name = "github.com/other/module"
	delete(assertion.Parameters, "module")
	check := runApplicabilityVerification(t, advisory, assertion)
	if check.Status != triage.ClaimCheckInvalid || !strings.Contains(check.Reason, "module subject") {
		t.Fatalf("foreign subject module check = %+v", check)
	}
}

func TestApplicabilitySubjectBindsWithoutModuleParameter(t *testing.T) {
	advisory := applicabilityFacts(triage.DependencyBasisDeclaredRequirement, "advisory-digest")
	assertion := applicabilityAssertion("v0.50.0", string(triage.DependencyBasisDeclaredRequirement), "advisory-digest")
	delete(assertion.Parameters, "module")
	check := runApplicabilityVerification(t, advisory, assertion)
	if check.Status != triage.ClaimCheckConfirmed {
		t.Fatalf("subject-only module binding = %+v", check)
	}
}

func TestApplicabilityDigestMismatchIsInvalid(t *testing.T) {
	check := runApplicabilityVerification(t,
		applicabilityFacts(triage.DependencyBasisDeclaredRequirement, "advisory-digest"),
		applicabilityAssertion("v0.50.0", string(triage.DependencyBasisDeclaredRequirement), "foreign-digest"))
	if check.Status != triage.ClaimCheckInvalid || !strings.Contains(check.Reason, "does not match") {
		t.Fatalf("check = %+v, want INVALID digest binding", check)
	}
}

func TestApplicabilityFixedExclusiveEndpoint(t *testing.T) {
	facts := applicabilityFacts(triage.DependencyBasisResolvedBuild, "advisory-digest")
	facts.DependencyVersion = "v0.50.1"
	facts.DependencyResult = string(triage.DependencyRangeOutOfRange)
	assertion := applicabilityAssertion("v0.50.1", string(triage.DependencyBasisResolvedBuild), "advisory-digest")
	assertion.Expected = triage.ClaimCheckDisproved
	check := runApplicabilityVerification(t, facts, assertion)
	if check.Status != triage.ClaimCheckConfirmed || check.Observed != triage.ClaimCheckDisproved {
		t.Fatalf("check = %+v, want CONFIRMED DISPROVED at fixed-exclusive endpoint", check)
	}
}

func TestApplicabilityUnknownFactDoesNotConfirm(t *testing.T) {
	facts := applicabilityFacts(triage.DependencyBasisDeclaredRequirement, "advisory-digest")
	facts.DependencyResult = string(triage.DependencyRangeUnknown)
	check := runApplicabilityVerification(t, facts,
		applicabilityAssertion("v0.50.0", string(triage.DependencyBasisDeclaredRequirement), "advisory-digest"))
	if check.Status != triage.ClaimCheckUnverified {
		t.Fatalf("UNKNOWN fact produced %s: %+v", check.Status, check)
	}
	if !strings.Contains(check.Reason, "UNKNOWN") {
		t.Fatalf("reason does not name UNKNOWN: %s", check.Reason)
	}
}

func TestApplicabilityRequiresExplicitBasis(t *testing.T) {
	advisory := applicabilityFacts(triage.DependencyBasisDeclaredRequirement, "advisory-digest")
	assertion := applicabilityAssertion("v0.50.0", string(triage.DependencyBasisDeclaredRequirement), "advisory-digest")
	delete(assertion.Parameters, "version_basis")
	check := runApplicabilityVerification(t, advisory, assertion)
	if check.Status != triage.ClaimCheckUnverified || !strings.Contains(check.Reason, "must name the pinned version_basis") {
		t.Fatalf("missing basis check = %+v", check)
	}
}

func TestApplicabilityRequiresMatchingRoleObservation(t *testing.T) {
	advisory := applicabilityFacts(triage.DependencyBasisDeclaredRequirement, "advisory-digest")
	assertion := applicabilityAssertion("v0.50.0", string(triage.DependencyBasisDeclaredRequirement), "advisory-digest")
	assertion.EvidenceRefs = []string{"ev-dep"}
	assessment := verifierAssessment([]string{"c2"}, []triage.EvidenceRef{
		{ID: "ev-dep", Kind: "advisory", Locator: "GHSA-j972-j939-p2v3"},
	}, assertion)
	report, err := AssessmentVerifier{Advisory: advisory}.VerifyClaims(context.Background(), verifierRequest(
		verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, assessment, nil, nil),
		nil, triage.SnapshotManifest{}))
	if err != nil {
		t.Fatal(err)
	}
	check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-c2")
	if check.Status != triage.ClaimCheckUnverified || !strings.Contains(check.Reason, "requires a matching role-local") {
		t.Fatalf("advisory-only check = %+v", check)
	}

	assertion.EvidenceRefs = []string{"ev-obs"}
	assessment = verifierAssessment([]string{"c2"}, applicabilityEvidence(), assertion)
	mismatch := dependencyObservation(advisory)
	mismatch.Payload = json.RawMessage(`{"advisory_digest":"advisory-digest","module_path":"github.com/quic-go/quic-go","observed_version":"v0.49.0","version_basis":"DECLARED_REQUIREMENT"}`)
	report, err = AssessmentVerifier{Advisory: advisory}.VerifyClaims(context.Background(), verifierRequest(
		verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, assessment,
			[]triage.RecordedObservation{mismatch}, nil),
		nil, triage.SnapshotManifest{}))
	if err != nil {
		t.Fatal(err)
	}
	check = findCheck(t, report, triage.VerificationRoleInvestigator, "check-c2")
	if check.Status != triage.ClaimCheckUnverified || !strings.Contains(check.Reason, "requires a matching role-local") {
		t.Fatalf("mismatched observation check = %+v", check)
	}
}

func TestClaimCheckFileIdentityAndSourceSpanQuoteRule(t *testing.T) {
	fileText := "package main\n"
	snapshot := triage.SnapshotManifest{
		SchemaVersion: triage.SnapshotSchemaVersion,
		ContentHash:   verificationSnapshot,
		Files: []triage.SnapshotFile{{
			Path: "cmd/app/main.go", SHA256: triage.ContentHash(fileText), Size: int64(len(fileText)),
		}},
	}
	subject := triage.ClaimCheckSubject{Kind: "symbol", Name: "dep/pkg.Victim", Package: "dep/pkg", Symbol: "Victim"}
	run := func(ev triage.EvidenceRef) triage.ClaimCheckResult {
		t.Helper()
		assertion := verifierAssertion("check-file", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, ev.ID)
		assessment := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{ev}, assertion)
		report, err := (AssessmentVerifier{Offline: true}).VerifyClaims(context.Background(), verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, assessment, nil, nil),
			nil, snapshot))
		if err != nil {
			t.Fatal(err)
		}
		return findCheck(t, report, triage.VerificationRoleInvestigator, "check-file")
	}
	identity := run(triage.EvidenceRef{ID: "ev-file", Kind: "file", Locator: "cmd/app/main.go"})
	if identity.Status == triage.ClaimCheckInvalid {
		t.Fatalf("quote-free file identity rejected: %+v", identity)
	}
	span := run(triage.EvidenceRef{ID: "ev-span", Kind: "source_span", Locator: "cmd/app/main.go:1"})
	if span.Status != triage.ClaimCheckInvalid {
		t.Fatalf("quote-free source_span accepted: %+v", span)
	}
}

func TestApplicabilityRequestDependencyOverridesVerifierDefault(t *testing.T) {
	assessment := verifierAssessment([]string{"c2"}, applicabilityEvidence(),
		applicabilityAssertion("v0.50.0", string(triage.DependencyBasisResolvedBuild), "advisory-digest"))
	dep := &triage.DependencyApplicability{
		SchemaVersion:   triage.DependencyApplicabilitySchemaVersion,
		AdvisoryDigest:  "advisory-digest",
		ModulePath:      "github.com/quic-go/quic-go",
		ObservedVersion: "v0.50.0",
		VersionBasis:    triage.DependencyBasisResolvedBuild,
		Result:          triage.DependencyRangeInRange,
		AffectedRanges:  []domain.VersionRange{{Introduced: "v0.50.0", Fixed: "v0.50.1"}},
	}
	advisory := applicabilityFacts(triage.DependencyBasisResolvedBuild, "advisory-digest")
	req := verifierRequest(
		verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, assessment,
			[]triage.RecordedObservation{dependencyObservation(advisory)}, nil),
		nil, triage.SnapshotManifest{})
	req.Dependency = dep
	report, err := AssessmentVerifier{}.VerifyClaims(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-c2")
	if check.Status != triage.ClaimCheckConfirmed {
		t.Fatalf("request dependency fact not used: %+v (%s)", check, fmt.Sprint(check.Reason))
	}
}
