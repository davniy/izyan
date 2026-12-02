package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/productb/claimshape"
	triage "github.com/davniy/izyan/internal/productb/triage"
)

const (
	verificationFinding    = "finding-example"
	verificationSnapshot   = "snap-1"
	verificationBuild      = "build-example"
	verificationBuildHash  = "bc-1"
	investigatorSessionID  = "session-investigator"
	blindReviewerSessionID = "session-blind-reviewer"
)

func verifierAssessment(claimIDs []string, evidence []triage.EvidenceRef, assertions ...triage.ClaimCheckAssertion) triage.AgentAssessment {
	claims := make([]triage.Claim, 0, len(claimIDs))
	for _, id := range claimIDs {
		claims = append(claims, triage.Claim{
			ID:               id,
			Statement:        "structured claim",
			Basis:            triage.PremiseMeasured,
			Subject:          "example subject",
			Scope:            "captured build",
			DecisionRelevant: true,
		})
	}
	return triage.AgentAssessment{
		SchemaVersion:        triage.AssessmentV4SchemaVersion,
		FindingID:            verificationFinding,
		Verdict:              triage.VerdictNotExploitable,
		Claims:               claims,
		Evidence:             evidence,
		ClaimCheckAssertions: assertions,
	}
}

func verifierAssertion(id, claimID, predicate string, subject triage.ClaimCheckSubject, expected triage.ClaimCheckPolarity, refs ...string) triage.ClaimCheckAssertion {
	return triage.ClaimCheckAssertion{
		ID:           id,
		ClaimID:      claimID,
		Predicate:    predicate,
		Subject:      subject,
		Expected:     expected,
		Scope:        "captured build",
		EvidenceRefs: refs,
	}
}

func verifierRole(role triage.VerificationRole, session string, assessment triage.AgentAssessment, observations []triage.RecordedObservation, spans []triage.CapturedSourceSpan) triage.ClaimVerificationRole {
	return triage.ClaimVerificationRole{
		Role:          role,
		SessionID:     session,
		RunID:         "run-1",
		Assessment:    assessment,
		Observations:  observations,
		CapturedSpans: spans,
	}
}

func verifierRequest(investigator triage.ClaimVerificationRole, blind *triage.ClaimVerificationRole, snapshot triage.SnapshotManifest) triage.ClaimVerificationRequest {
	return triage.ClaimVerificationRequest{
		FindingID:        verificationFinding,
		SnapshotHash:     verificationSnapshot,
		BuildContext:     verificationBuild,
		BuildContextHash: verificationBuildHash,
		Snapshot:         snapshot,
		Investigator:     investigator,
		BlindReviewer:    blind,
	}
}

func findCheck(t *testing.T, report triage.VerificationReport, role triage.VerificationRole, id string) triage.ClaimCheckResult {
	t.Helper()
	for _, check := range report.Checks {
		if check.Owner.Role == role && check.Assertion.ID == id {
			return check
		}
	}
	t.Fatalf("report has no check %s/%s: %+v", role, id, report.Checks)
	return triage.ClaimCheckResult{}
}

func TestAssessmentVerifier(t *testing.T) {
	ctx := context.Background()
	absence := absenceObs(t, nil)
	subject := triage.ClaimCheckSubject{Kind: "symbol", Name: "dep/pkg.Victim", Package: "dep/pkg", Symbol: "Victim"}
	baseEvidence := triage.EvidenceRef{ID: "ev-1", Kind: "observation", Locator: "obs:det-1"}

	t.Run("confirmed", func(t *testing.T) {
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{baseEvidence}, assertion)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{absence}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		if err := report.Validate(); err != nil {
			t.Fatalf("report invalid: %v", err)
		}
		check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1")
		if check.Status != triage.ClaimCheckConfirmed || check.Observed != triage.ClaimCheckHolds {
			t.Fatalf("check = %+v, want CONFIRMED HOLDS", check)
		}
		if check.Owner.AssessmentHash != triage.CanonicalAgentAssessmentHash(a) || check.Owner.SessionID != investigatorSessionID {
			t.Fatalf("check owner = %+v", check.Owner)
		}
	})

	t.Run("contradicted", func(t *testing.T) {
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckDisproved, "ev-1")
		a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{baseEvidence}, assertion)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{absence}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1")
		if check.Status != triage.ClaimCheckContradicted || check.Observed != triage.ClaimCheckHolds {
			t.Fatalf("check = %+v, want CONTRADICTED HOLDS", check)
		}
		if !report.HasConcreteContradiction() {
			t.Fatal("contradicted check is not a concrete contradiction")
		}
	})

	t.Run("undeclared evidence is invalid", func(t *testing.T) {
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-missing")
		a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{baseEvidence}, assertion)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{absence}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		if check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1"); check.Status != triage.ClaimCheckInvalid {
			t.Fatalf("check = %+v, want INVALID", check)
		}
	})

	t.Run("missing observation is invalid", func(t *testing.T) {
		ev := triage.EvidenceRef{ID: "ev-1", Kind: "observation", Locator: "obs:det-999"}
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{ev}, assertion)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{absence}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		if check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1"); check.Status != triage.ClaimCheckInvalid {
			t.Fatalf("check = %+v, want INVALID", check)
		}
	})

	for name, mutate := range map[string]func(*triage.RecordedObservation){
		"foreign snapshot": func(o *triage.RecordedObservation) { o.SnapshotHash = "snap-other" },
		"foreign build":    func(o *triage.RecordedObservation) { o.BuildContextHash = "bc-other" },
		"foreign run":      func(o *triage.RecordedObservation) { o.RunID = "run-other" },
	} {
		t.Run(name+" observation is invalid", func(t *testing.T) {
			obs := absenceObs(t, mutate)
			assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
			a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{baseEvidence}, assertion)
			report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
				verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{obs}, nil), nil, triage.SnapshotManifest{}))
			if err != nil {
				t.Fatal(err)
			}
			if check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1"); check.Status != triage.ClaimCheckInvalid {
				t.Fatalf("check = %+v, want INVALID", check)
			}
		})
	}

	t.Run("duplicate local assertion ids across roles are retained", func(t *testing.T) {
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		inv := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{baseEvidence}, assertion)
		blind := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{baseEvidence}, assertion)
		blindRole := verifierRole(triage.VerificationRoleBlindReviewer, blindReviewerSessionID, blind, []triage.RecordedObservation{absence}, nil)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, inv, []triage.RecordedObservation{absence}, nil),
			&blindRole, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Checks) != 2 {
			t.Fatalf("checks = %d, want one per role namespace: %+v", len(report.Checks), report.Checks)
		}
		for _, check := range report.Checks {
			if check.Assertion.ID != "check-1" || check.Status != triage.ClaimCheckConfirmed {
				t.Fatalf("role-local assertion was merged or lost: %+v", check)
			}
		}
		if report.Checks[0].Owner.SessionID == report.Checks[1].Owner.SessionID {
			t.Fatal("role checks share one owner")
		}
	})

	t.Run("supported shape without establishing capability is unverified", func(t *testing.T) {
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeConfigurationPredicate),
			triage.ClaimCheckSubject{Kind: "package", Name: "dep/pkg"}, triage.ClaimCheckHolds, "ev-1")
		a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{baseEvidence}, assertion)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{absence}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1")
		if check.Status != triage.ClaimCheckUnverified {
			t.Fatalf("unsupported semantics = %+v, want UNVERIFIED (not a veto)", check)
		}
		if report.HasConcreteContradiction() {
			t.Fatalf("unsupported semantics became a contradiction: %+v", report.Contradictions)
		}
	})

	t.Run("configuration parameters are not ignored", func(t *testing.T) {
		config := triage.RecordedObservation{
			ID: "det-config", Tool: "field_assignments", Status: "OK",
			Completeness: evidencetools.CompletenessComplete,
			Payload: json.RawMessage(`{
				"tool":"field_assignments","tool_status":"OK","completeness":"COMPLETE",
				"data":{"assignments":[{"field":"feature","value":"disabled"}],"count":1,
				"import_closure":{"complete":true,"hash":"closure-1","scope_hash":"scope-1"}},
				"scope_details":{"snapshot_hash":"snap-1","build_context":{"goos":"linux"}}
			}`),
			DataSHA256: "sha-config", SnapshotHash: "snap-1", BuildContextHash: "bc-1", RunID: "run-1", Attempt: 1,
		}
		ev := triage.EvidenceRef{ID: "ev-1", Kind: "observation", Locator: "obs:det-config"}
		configSubject := triage.ClaimCheckSubject{Kind: "package", Name: "dep/pkg"}
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeConfigurationPredicate),
			configSubject, triage.ClaimCheckHolds, "ev-1")
		assertion.Parameters = map[string]string{"field": "feature", "value": "enabled", "scope": "shipping"}
		a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{ev}, assertion)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{config}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1")
		if check.Status == triage.ClaimCheckConfirmed {
			t.Fatalf("opposite configuration value was confirmed: %+v", check)
		}
		if check.Status != triage.ClaimCheckContradicted || check.Observed != triage.ClaimCheckDisproved {
			t.Fatalf("opposite configuration value = %+v, want CONTRADICTED DISPROVED", check)
		}

		assertion.Parameters = map[string]string{"field": "other_feature", "value": "enabled", "scope": "shipping"}
		a = verifierAssessment([]string{"c1"}, []triage.EvidenceRef{ev}, assertion)
		report, err = AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{config}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		if check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1"); check.Status != triage.ClaimCheckUnverified {
			t.Fatalf("unproved configuration field = %+v, want UNVERIFIED", check)
		}
	})

	t.Run("parameter evidence excludes non-admitted citations", func(t *testing.T) {
		makeConfig := func(id, status, field, value string) triage.RecordedObservation {
			payload, err := json.Marshal(map[string]any{
				"tool": "field_assignments", "tool_status": status, "completeness": "COMPLETE",
				"data": map[string]any{
					"assignments": []any{map[string]any{"field": field, "value": value}},
					"count":       1,
					"import_closure": map[string]any{
						"complete": true, "hash": "closure-1", "scope_hash": "scope-1",
					},
				},
				"scope_details": map[string]any{
					"snapshot_hash": "snap-1",
					"build_context": map[string]any{"goos": "linux"},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			return triage.RecordedObservation{
				ID: id, Tool: "field_assignments", Status: status,
				Completeness: evidencetools.CompletenessComplete,
				Payload:      payload, DataSHA256: "sha-" + id,
				SnapshotHash: "snap-1", BuildContextHash: "bc-1", RunID: "run-1", Attempt: 1,
			}
		}
		admitted := makeConfig("det-admitted", "OK", "other_feature", "enabled")
		failed := makeConfig("det-error", "ERROR", "feature", "enabled")
		evidence := []triage.EvidenceRef{
			{ID: "ev-ok", Kind: "observation", Locator: "obs:det-admitted"},
			{ID: "ev-error", Kind: "observation", Locator: "obs:det-error"},
		}
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeConfigurationPredicate),
			triage.ClaimCheckSubject{Kind: "package", Name: "dep/pkg"}, triage.ClaimCheckHolds, "ev-ok", "ev-error")
		assertion.Parameters = map[string]string{"field": "feature", "value": "enabled", "scope": "shipping"}
		a := verifierAssessment([]string{"c1"}, evidence, assertion)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a,
				[]triage.RecordedObservation{admitted, failed}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1")
		if check.Status == triage.ClaimCheckConfirmed {
			t.Fatalf("non-admitted ERROR citation established parameters: %+v", check)
		}
		if check.Status != triage.ClaimCheckUnverified {
			t.Fatalf("parameter evidence outside admitted witnesses = %+v, want UNVERIFIED", check)
		}
	})

	t.Run("invalid assertion schemas", func(t *testing.T) {
		cases := map[string]triage.ClaimCheckAssertion{
			"unsupported predicate": verifierAssertion("check-1", "c1", "not.a.shape", subject, triage.ClaimCheckHolds, "ev-1"),
			"derived predicate":     verifierAssertion("check-1", "c1", "derived.build_gate", subject, triage.ClaimCheckHolds, "ev-1"),
			"unknown parameter": func() triage.ClaimCheckAssertion {
				a := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
				a.Parameters = map[string]string{"product": "example"}
				return a
			}(),
			"wrong subject kind": func() triage.ClaimCheckAssertion {
				a := verifierAssertion("check-1", "c1", string(claimshape.ShapeControlPresent),
					triage.ClaimCheckSubject{Kind: "symbol", Name: "dep/pkg.Victim"}, triage.ClaimCheckHolds, "ev-1")
				return a
			}(),
			"call site without line": func() triage.ClaimCheckAssertion {
				a := verifierAssertion("check-1", "c1", string(claimshape.ShapeControlPresent),
					triage.ClaimCheckSubject{Kind: "call_site", Name: "cmd/app/main.go"}, triage.ClaimCheckHolds, "ev-1")
				return a
			}(),
		}
		for name, assertion := range cases {
			t.Run(name, func(t *testing.T) {
				a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{baseEvidence}, assertion)
				report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
					verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{absence}, nil), nil, triage.SnapshotManifest{}))
				if err != nil {
					t.Fatal(err)
				}
				if check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1"); check.Status != triage.ClaimCheckInvalid {
					t.Fatalf("check = %+v, want INVALID", check)
				}
			})
		}
	})

	t.Run("source quotation binding", func(t *testing.T) {
		const path = "src/shipping.go"
		content := "line 1\nline 2\nline 3\n"
		fileSHA := hashText(content)
		span := triage.CapturedSourceSpan{
			Path: path, StartLine: 1, EndLine: 2, Text: "line 1\nline 2\n",
			SHA256: hashText("line 1\nline 2\n"), FileText: content, FileSHA256: fileSHA,
		}
		snapshot := triage.SnapshotManifest{
			SchemaVersion: triage.SnapshotSchemaVersion,
			FindingID:     verificationFinding,
			ContentHash:   verificationSnapshot,
			Files:         []triage.SnapshotFile{{Path: path, SHA256: fileSHA, Size: int64(len(content))}},
		}
		makeRequest := func(quote string, spans []triage.CapturedSourceSpan) triage.ClaimVerificationRequest {
			ev := triage.EvidenceRef{ID: "ev-q", Kind: "source_span", Locator: path + ":1-2", Quote: quote}
			if quote == "line 999" {
				ev.SHA256 = hashText(quote)
			}
			assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-q")
			a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{ev}, assertion)
			return verifierRequest(
				verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, nil, spans), nil, snapshot)
		}

		report, err := AssessmentVerifier{}.VerifyClaims(ctx, makeRequest("line 1", []triage.CapturedSourceSpan{span}))
		if err != nil {
			t.Fatal(err)
		}
		validCheck := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1")
		if validCheck.Status == triage.ClaimCheckInvalid {
			t.Fatalf("captured quotation rejected: %+v", validCheck)
		}

		invented := "line 999"
		report, err = AssessmentVerifier{}.VerifyClaims(ctx, makeRequest(invented, []triage.CapturedSourceSpan{span}))
		if err != nil {
			t.Fatal(err)
		}
		if check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1"); check.Status != triage.ClaimCheckInvalid {
			t.Fatalf("invented quotation = %+v, want INVALID", check)
		}

		outside := "line 3"
		report, err = AssessmentVerifier{}.VerifyClaims(ctx, makeRequest(outside, []triage.CapturedSourceSpan{span}))
		if err != nil {
			t.Fatal(err)
		}
		if check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1"); check.Status != triage.ClaimCheckInvalid {
			t.Fatalf("quotation outside cited lines = %+v, want INVALID", check)
		}

		mutated := span
		mutated.Text = "line 9\n"
		mutated.SHA256 = hashText(mutated.Text)
		offline, err := ReplayClaimVerification(ctx, makeRequest("line 1", []triage.CapturedSourceSpan{mutated}))
		if err != nil {
			t.Fatal(err)
		}
		if check := findCheck(t, offline, triage.VerificationRoleInvestigator, "check-1"); check.Status != triage.ClaimCheckInvalid {
			t.Fatalf("offline mutated capture = %+v, want INVALID", check)
		}

		offline, err = ReplayClaimVerification(ctx, makeRequest("line 1", nil))
		if err != nil {
			t.Fatal(err)
		}
		if check := findCheck(t, offline, triage.VerificationRoleInvestigator, "check-1"); check.Status != triage.ClaimCheckInvalid {
			t.Fatalf("offline missing capture = %+v, want INVALID", check)
		}
	})
}

func TestCrossSessionContradiction(t *testing.T) {
	ctx := context.Background()
	subject := triage.ClaimCheckSubject{Kind: "symbol", Name: "dep/pkg.Victim", Package: "dep/pkg", Symbol: "Victim"}
	absence := absenceObs(t, nil)
	presence := presenceObs()

	t.Run("opposite established observations are retained on both sides", func(t *testing.T) {
		invAssertion := verifierAssertion("check-inv", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		blindAssertion := verifierAssertion("check-blind", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		inv := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-1"}}, invAssertion)
		blind := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-2"}}, blindAssertion)
		blindRole := verifierRole(triage.VerificationRoleBlindReviewer, blindReviewerSessionID, blind, []triage.RecordedObservation{presence}, nil)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, inv, []triage.RecordedObservation{absence}, nil),
			&blindRole, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		if err := report.Validate(); err != nil {
			t.Fatalf("report invalid: %v", err)
		}
		invCheck := findCheck(t, report, triage.VerificationRoleInvestigator, "check-inv")
		blindCheck := findCheck(t, report, triage.VerificationRoleBlindReviewer, "check-blind")
		if invCheck.Status != triage.ClaimCheckConfirmed || blindCheck.Status != triage.ClaimCheckContradicted {
			t.Fatalf("checks = %+v / %+v", invCheck, blindCheck)
		}
		if len(report.Contradictions) != 2 {
			t.Fatalf("contradictions = %+v, want one owner-qualified entry per side", report.Contradictions)
		}
		owners := map[triage.VerificationRole]bool{}
		for _, c := range report.Contradictions {
			if c.Owner == nil || len(c.EvidenceRefs) == 0 {
				t.Fatalf("contradiction is not owner-qualified: %+v", c)
			}
			owners[c.Owner.Role] = true
		}
		if !owners[triage.VerificationRoleInvestigator] || !owners[triage.VerificationRoleBlindReviewer] {
			t.Fatalf("contradiction owners = %+v", owners)
		}
	})

	t.Run("confirmed opposite witnesses are retained on both sides", func(t *testing.T) {
		invAssertion := verifierAssertion("check-inv", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		blindAssertion := verifierAssertion("check-blind", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckDisproved, "ev-1")
		inv := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-1"}}, invAssertion)
		blind := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-2"}}, blindAssertion)
		blindRole := verifierRole(triage.VerificationRoleBlindReviewer, blindReviewerSessionID, blind, []triage.RecordedObservation{presence}, nil)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, inv, []triage.RecordedObservation{absence}, nil),
			&blindRole, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		invCheck := findCheck(t, report, triage.VerificationRoleInvestigator, "check-inv")
		blindCheck := findCheck(t, report, triage.VerificationRoleBlindReviewer, "check-blind")
		if invCheck.Status != triage.ClaimCheckConfirmed || invCheck.Observed != triage.ClaimCheckHolds {
			t.Fatalf("investigator witness = %+v", invCheck)
		}
		if blindCheck.Status != triage.ClaimCheckConfirmed || blindCheck.Observed != triage.ClaimCheckDisproved {
			t.Fatalf("blind witness = %+v", blindCheck)
		}
		if len(report.Contradictions) != 2 {
			t.Fatalf("opposite confirmed witnesses = %+v, want one owner-qualified contradiction per side", report.Contradictions)
		}
		if !report.HasConcreteContradiction() {
			t.Fatal("opposite witnesses did not block through HasConcreteContradiction")
		}
	})

	t.Run("different predicate is not a contradiction", func(t *testing.T) {
		invAssertion := verifierAssertion("check-inv", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		blindAssertion := verifierAssertion("check-blind", "c1", string(claimshape.ShapePathReachable), subject, triage.ClaimCheckHolds, "ev-1")
		inv := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-1"}}, invAssertion)
		blind := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-2"}}, blindAssertion)
		blindRole := verifierRole(triage.VerificationRoleBlindReviewer, blindReviewerSessionID, blind, []triage.RecordedObservation{presence}, nil)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, inv, []triage.RecordedObservation{absence}, nil),
			&blindRole, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Contradictions) != 0 {
			t.Fatalf("different predicates produced contradictions: %+v", report.Contradictions)
		}
	})

	t.Run("reachable path with a guarded input is not a contradiction", func(t *testing.T) {
		invAssertion := verifierAssertion("check-inv", "c1", string(claimshape.ShapePathReachable), subject, triage.ClaimCheckHolds, "ev-1")
		guardAssertion := verifierAssertion("check-guard", "c1", string(claimshape.ShapeControlPresent),
			triage.ClaimCheckSubject{Kind: "call_site", Name: "cmd/app/main.go:7"},
			triage.ClaimCheckHolds, "ev-1")
		inv := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-reach"}}, invAssertion)
		blind := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-guard"}}, guardAssertion)
		reach := triage.RecordedObservation{
			ID: "det-reach", Tool: "find_callers", Status: "OK",
			Completeness: evidencetools.CompletenessComplete,
			Payload:      json.RawMessage(`{"data":{"call_sites":[{"file":"cmd/app/main.go","line":7}]},"scope_details":{"subject":"dep/pkg.Victim"}}`),
			DataSHA256:   "sha-reach", SnapshotHash: verificationSnapshot,
			BuildContextHash: verificationBuildHash, RunID: "run-1", Attempt: 1,
		}
		guard := triage.RecordedObservation{
			ID: "det-guard", Tool: "check_call_site_guard", Status: "OK",
			Completeness: evidencetools.CompletenessComplete,
			Payload:      json.RawMessage(`{"data":{"gated":true},"scope_details":{"subject":"cmd/app/main.go:7"}}`),
			DataSHA256:   "sha-guard", SnapshotHash: verificationSnapshot,
			BuildContextHash: verificationBuildHash, RunID: "run-1", Attempt: 1,
		}
		blindRole := verifierRole(triage.VerificationRoleBlindReviewer, blindReviewerSessionID, blind, []triage.RecordedObservation{guard}, nil)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, inv, []triage.RecordedObservation{reach}, nil),
			&blindRole, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		invCheck := findCheck(t, report, triage.VerificationRoleInvestigator, "check-inv")
		guardCheck := findCheck(t, report, triage.VerificationRoleBlindReviewer, "check-guard")
		if invCheck.Status != triage.ClaimCheckConfirmed || guardCheck.Status != triage.ClaimCheckConfirmed {
			t.Fatalf("reachable/guarded checks = %+v / %+v, want both CONFIRMED", invCheck, guardCheck)
		}
		if len(report.Contradictions) != 0 || report.HasConcreteContradiction() {
			t.Fatalf("reachable/guarded paths became a contradiction: %+v", report.Contradictions)
		}
	})

	t.Run("different parameters are not a contradiction", func(t *testing.T) {
		invAssertion := verifierAssertion("check-inv", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		blindAssertion := verifierAssertion("check-blind", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		blindAssertion.Parameters = map[string]string{"scope": "different"}
		inv := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-1"}}, invAssertion)
		blind := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-2"}}, blindAssertion)
		blindRole := verifierRole(triage.VerificationRoleBlindReviewer, blindReviewerSessionID, blind, []triage.RecordedObservation{presence}, nil)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, inv, []triage.RecordedObservation{absence}, nil),
			&blindRole, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Contradictions) != 0 {
			t.Fatalf("different parameters produced contradictions: %+v", report.Contradictions)
		}
	})
}

func TestPartialWitness(t *testing.T) {
	ctx := context.Background()
	subject := triage.ClaimCheckSubject{Kind: "symbol", Name: "dep/pkg.Victim", Package: "dep/pkg", Symbol: "Victim"}

	t.Run("concrete witness in a partial observation contradicts", func(t *testing.T) {
		partial := partialPresenceObs()
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-1")
		a := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-2"}}, assertion)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{partial}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1")
		if check.Status != triage.ClaimCheckContradicted || check.Observed != triage.ClaimCheckDisproved {
			t.Fatalf("partial concrete witness = %+v, want CONTRADICTED DISPROVED", check)
		}
	})

	t.Run("empty partial search is unverified", func(t *testing.T) {
		empty := triage.RecordedObservation{
			ID: "det-3", Tool: "find_callers", Status: "OK",
			Completeness: evidencetools.CompletenessPartial,
			Payload:      json.RawMessage(`{"data":{"count":0}}`),
			DataSHA256:   "sha-empty", SnapshotHash: verificationSnapshot,
			BuildContextHash: verificationBuildHash, RunID: "run-1", Attempt: 1,
		}
		assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapePathUnreachable), subject, triage.ClaimCheckHolds, "ev-1")
		a := verifierAssessment([]string{"c1"},
			[]triage.EvidenceRef{{ID: "ev-1", Kind: "observation", Locator: "obs:det-3"}}, assertion)
		report, err := AssessmentVerifier{}.VerifyClaims(ctx, verifierRequest(
			verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, []triage.RecordedObservation{empty}, nil), nil, triage.SnapshotManifest{}))
		if err != nil {
			t.Fatal(err)
		}
		check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1")
		if check.Status != triage.ClaimCheckUnverified {
			t.Fatalf("empty partial search = %+v, want UNVERIFIED", check)
		}
		if report.HasConcreteContradiction() {
			t.Fatalf("empty partial search became a contradiction: %+v", report.Contradictions)
		}
	})
}

func TestAssessmentVerifierBinding(t *testing.T) {
	ctx := context.Background()
	candidate := bindingAssessment()
	blind := bindingBlindAssessment()
	review := bindingReview(candidate, blind)
	request := verifierRequest(
		verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, candidate, nil, nil),
		&triage.ClaimVerificationRole{
			Role: triage.VerificationRoleBlindReviewer, SessionID: blindReviewerSessionID,
			RunID: "run-1", Assessment: blind,
		},
		triage.SnapshotManifest{})
	report, err := AssessmentVerifier{}.VerifyClaims(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("report invalid: %v", err)
	}
	input := func() triage.ResolutionInput {
		return triage.ResolutionInput{
			Mode:                   triage.DecisionModeAgentAuto,
			FindingID:              candidate.FindingID,
			Scope:                  triage.DecisionScope{Boundary: triage.DecisionBoundaryExactRecords, SnapshotHash: verificationSnapshot},
			BuildContext:           verificationBuild,
			InvestigatorSessionID:  investigatorSessionID,
			BlindReviewerSessionID: blindReviewerSessionID,
			Investigator:           candidate,
			BlindAssessment:        &blind,
			Review:                 &review,
			Verification:           report,
			EvidenceIntegrityValid: true,
			ArtifactsPersisted:     true,
			ReviewerConfigured:     true,
		}
	}
	if err := input().ValidateBindings(); err != nil {
		t.Fatalf("valid verifier report rejected: %v", err)
	}

	rehash := func(r triage.VerificationReport) triage.VerificationReport {
		r.Checks = cloneChecks(r.Checks)
		r.Contradictions = append([]triage.VerificationContradiction(nil), r.Contradictions...)
		r.Hash = triage.CanonicalVerificationReportHash(r)
		return r
	}
	cases := map[string]func(*triage.ResolutionInput){
		"changed predicate": func(in *triage.ResolutionInput) {
			in.Verification = rehash(in.Verification)
			in.Verification.Checks[0].Assertion.Predicate = string(claimshape.ShapeSubjectDeclared)
			in.Verification.Hash = triage.CanonicalVerificationReportHash(in.Verification)
		},
		"changed subject": func(in *triage.ResolutionInput) {
			in.Verification = rehash(in.Verification)
			in.Verification.Checks[0].Assertion.Subject.Name = "example.org/other"
			in.Verification.Hash = triage.CanonicalVerificationReportHash(in.Verification)
		},
		"changed parameters": func(in *triage.ResolutionInput) {
			in.Verification = rehash(in.Verification)
			in.Verification.Checks[0].Assertion.Parameters["scope"] = "changed"
			in.Verification.Hash = triage.CanonicalVerificationReportHash(in.Verification)
		},
		"changed scope": func(in *triage.ResolutionInput) {
			in.Verification = rehash(in.Verification)
			in.Verification.Checks[0].Assertion.Scope = "another scope"
			in.Verification.Hash = triage.CanonicalVerificationReportHash(in.Verification)
		},
		"changed evidence refs": func(in *triage.ResolutionInput) {
			in.Verification = rehash(in.Verification)
			in.Verification.Checks[0].Assertion.EvidenceRefs = []string{"ev-other"}
			in.Verification.Hash = triage.CanonicalVerificationReportHash(in.Verification)
		},
		"foreign assessment": func(in *triage.ResolutionInput) {
			in.Investigator.Summary = "a different assessment"
		},
		"foreign session": func(in *triage.ResolutionInput) {
			in.InvestigatorSessionID = "another-session"
		},
		"foreign snapshot": func(in *triage.ResolutionInput) {
			in.Verification = rehash(in.Verification)
			in.Verification.SnapshotHash = "snap-other"
			in.Verification.Hash = triage.CanonicalVerificationReportHash(in.Verification)
		},
		"foreign build": func(in *triage.ResolutionInput) {
			in.Verification = rehash(in.Verification)
			in.Verification.BuildContext = "build-other"
			in.Verification.Hash = triage.CanonicalVerificationReportHash(in.Verification)
		},
		"reused report": func(in *triage.ResolutionInput) {
			other := triage.NewVerificationReport("finding-other", verificationSnapshot, verificationBuild, report.Checks, report.Contradictions)
			in.Verification = other
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := input()
			mutate(&in)
			if err := in.ValidateBindings(); err == nil {
				t.Fatal("foreign or tampered report was accepted")
			}
		})
	}
}

func cloneChecks(in []triage.ClaimCheckResult) []triage.ClaimCheckResult {
	out := make([]triage.ClaimCheckResult, len(in))
	for i, check := range in {
		out[i] = check
		out[i].Assertion.EvidenceRefs = append([]string(nil), check.Assertion.EvidenceRefs...)
		if check.Assertion.Parameters != nil {
			params := make(map[string]string, len(check.Assertion.Parameters))
			for key, value := range check.Assertion.Parameters {
				params[key] = value
			}
			out[i].Assertion.Parameters = params
		}
		out[i].EvidenceRefs = append([]string(nil), check.EvidenceRefs...)
	}
	return out
}

func hashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// bindingAssessment is a complete, valid assessment.v4 fixture. It is generic:
// no product, advisory or per-case identifier selects a rule.
func bindingAssessment() triage.AgentAssessment {
	return triage.AgentAssessment{
		SchemaVersion: triage.AssessmentV4SchemaVersion,
		FindingID:     verificationFinding,
		Verdict:       triage.VerdictNotExploitable,
		Summary:       "the affected implementation is not part of the captured build",
		Mechanism:     "the affected package is absent from the shipping module graph",
		Confidence: triage.DecisionConfidence{
			Level:  triage.DecisionConfidenceHigh,
			Reason: "the exclusion is grounded in the captured module graph and inspected source",
		},
		Evidence: []triage.EvidenceRef{{
			ID:      "ev-1",
			Kind:    "source_span",
			Locator: "cmd/app/main.go:1-3",
			Quote:   "package main",
			SHA256:  strings.Repeat("a", 64),
		}},
		Claims: []triage.Claim{{
			ID:               "c1",
			Statement:        "the affected package is absent from the shipping module graph",
			Basis:            triage.PremiseMeasured,
			Subject:          "example.org/library build-graph membership",
			Scope:            "captured build",
			DecisionRelevant: true,
			EvidenceRefs:     []string{"ev-1"},
		}},
		NegativeArgument: &triage.NegativeArgument{
			Prerequisite:           "the affected package is linked into the shipping binary",
			Necessity:              "the advisory requires the vulnerable implementation to be invoked by the product",
			SupportingClaimIDs:     []string{"c1"},
			SupportingEvidenceRefs: []string{"ev-1"},
			AlternativeImplementations: []string{
				"a vendored copy of example.org/library",
			},
			AlternativeEntrypoints: []string{
				"the captured command entrypoint",
			},
			AlternativeDispatchPaths: []string{
				"interface dispatch through a registered plugin",
			},
			AlternativeConfigurationPaths: []string{
				"a configuration switch that enables the library",
			},
			GeneratedArtifactsConsidered: []string{
				"generated bindings under the captured source tree",
			},
			StrongestCounterexample: "a second module-graph edge includes the affected package",
			DisconfirmationAttempts: []triage.DisconfirmationAttempt{{
				ClaimID:      "c1",
				Method:       triage.DisconfirmationTargetedToolCall,
				Description:  "searched the complete captured module graph",
				ToolCallID:   "call-1",
				EvidenceRefs: []string{"ev-1"},
				Outcome:      triage.DisconfirmationNoCounterexample,
			}},
		},
		ClaimCheckAssertions: []triage.ClaimCheckAssertion{{
			ID:           "check-1",
			ClaimID:      "c1",
			Predicate:    string(claimshape.ShapeSubjectAbsent),
			Subject:      triage.ClaimCheckSubject{Kind: "package", Name: "example.org/library"},
			Parameters:   map[string]string{"scope": "shipping"},
			Expected:     triage.ClaimCheckHolds,
			Scope:        "captured build",
			EvidenceRefs: []string{"ev-1"},
		}},
		ProposedAction: triage.HumanAction{
			Kind:             triage.HumanActionClose,
			Instruction:      "close the finding",
			Rationale:        "the decisive premise excludes the affected implementation",
			Scope:            "captured build",
			DecisiveClaimIDs: []string{"c1"},
			ReconsiderWhen:   []string{"the affected package appears in the captured build"},
		},
	}
}

func bindingBlindAssessment() triage.AgentAssessment {
	a := bindingAssessment()
	a.Summary = "the blind inspection reached the same exclusion from the shared pinned case"
	a.Confidence.Reason = "independent source inspection found no shipping path"
	return a
}

func bindingReview(candidate, blind triage.AgentAssessment) triage.AdversarialReview {
	return triage.AdversarialReview{
		SchemaVersion:           triage.AdversarialReviewSchemaVersion,
		CandidateAssessmentHash: triage.CanonicalAgentAssessmentHash(candidate),
		BlindAssessmentHash:     triage.CanonicalAgentAssessmentHash(blind),
		ReviewedClaimIDs:        []string{"c1"},
		Decision:                triage.AdversarialReviewAccept,
		Verdict:                 triage.VerdictNotExploitable,
		Confidence: triage.DecisionConfidence{
			Level:  triage.DecisionConfidenceHigh,
			Reason: "the decisive exclusion survived independent inspection",
		},
		DisconfirmationAttempts: []triage.DisconfirmationAttempt{{
			ClaimID:     "c1",
			Method:      triage.DisconfirmationSourceInspection,
			Description: "inspected the module graph and the captured command entrypoints",
			ToolCallID:  "review-call-1",
			Outcome:     triage.DisconfirmationNoCounterexample,
		}},
	}
}

type liveCallerFunc func(context.Context, string, json.RawMessage) (*evidencetools.Observation, error)

func (f liveCallerFunc) CallTool(ctx context.Context, name string, args json.RawMessage) (*evidencetools.Observation, error) {
	return f(ctx, name, args)
}

type captureObservationSink struct {
	observations []triage.RecordedObservation
}

func (s *captureObservationSink) RecordClaimObservation(observation triage.RecordedObservation) error {
	s.observations = append(s.observations, observation)
	return nil
}

// TestLiveWitnessPersistenceReplay pins the live-observation contract: a
// CONFIRMED claim that depends on live re-derivation must cite the admitted
// live witness, the sink must receive it role-qualified, and feeding the
// captured record back into an offline request must reproduce CONFIRMED.
func TestLiveWitnessPersistenceReplay(t *testing.T) {
	ctx := context.Background()
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(absencePayload(), &envelope); err != nil {
		t.Fatalf("decode absence payload: %v", err)
	}
	live := &evidencetools.Observation{
		Tool:         "verify_code_absence",
		Scope:        "closure",
		Completeness: evidencetools.CompletenessComplete,
		ToolStatus:   evidencetools.StatusOK,
		Data:         envelope.Data,
		ScopeDetails: &evidencetools.ScopeDetails{
			SnapshotHash: "snap-1",
			BuildContext: &evidencetools.BuildContext{GOOS: "linux"},
		},
	}

	const path = "src/shipping.go"
	content := "package main\n\nfunc main() {}\n"
	fileSHA := hashText(content)
	span := triage.CapturedSourceSpan{
		Path: path, StartLine: 1, EndLine: 1, Text: "package main\n",
		SHA256: hashText("package main\n"), FileText: content, FileSHA256: fileSHA,
	}
	snapshot := triage.SnapshotManifest{
		SchemaVersion: triage.SnapshotSchemaVersion,
		FindingID:     verificationFinding,
		ContentHash:   verificationSnapshot,
		Files:         []triage.SnapshotFile{{Path: path, SHA256: fileSHA, Size: int64(len(content))}},
	}
	subject := triage.ClaimCheckSubject{Kind: "symbol", Name: "dep/pkg.Victim", Package: "dep/pkg", Symbol: "Victim"}
	ev := triage.EvidenceRef{ID: "ev-q", Kind: "source_span", Locator: path + ":1-1", Quote: "package main"}
	assertion := verifierAssertion("check-1", "c1", string(claimshape.ShapeSubjectAbsent), subject, triage.ClaimCheckHolds, "ev-q")
	a := verifierAssessment([]string{"c1"}, []triage.EvidenceRef{ev}, assertion)
	role := verifierRole(triage.VerificationRoleInvestigator, investigatorSessionID, a, nil, []triage.CapturedSourceSpan{span})
	req := verifierRequest(role, nil, snapshot)
	req.BuildContextHash = ""

	caller := liveCallerFunc(func(context.Context, string, json.RawMessage) (*evidencetools.Observation, error) {
		return live, nil
	})
	if _, err := (AssessmentVerifier{Caller: caller}).VerifyClaims(ctx, req); err == nil ||
		!strings.Contains(err.Error(), "ClaimObservationSink") {
		t.Fatalf("live verification without a sink = %v, want ClaimObservationSink error", err)
	}

	sink := &captureObservationSink{}
	report, err := AssessmentVerifier{Caller: caller, Sink: sink}.VerifyClaims(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	check := findCheck(t, report, triage.VerificationRoleInvestigator, "check-1")
	if check.Status != triage.ClaimCheckConfirmed {
		t.Fatalf("live check = %+v, want CONFIRMED", check)
	}
	if len(sink.observations) != 1 {
		t.Fatalf("sink observations = %d, want 1", len(sink.observations))
	}
	captured := sink.observations[0]
	if captured.Role != triage.VerificationRoleInvestigator || captured.SessionID != investigatorSessionID {
		t.Fatalf("captured observation is not role/session qualified: %+v", captured)
	}
	if !strings.Contains(captured.ID, investigatorSessionID) {
		t.Fatalf("live witness id %q is not role/session qualified", captured.ID)
	}
	found := false
	for _, ref := range check.EvidenceRefs {
		if ref == captured.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("report refs %v do not cite admitted live witness %q", check.EvidenceRefs, captured.ID)
	}

	replayReq := req
	replayReq.Investigator.Observations = append([]triage.RecordedObservation(nil), sink.observations...)
	replayed, err := ReplayClaimVerification(ctx, replayReq)
	if err != nil {
		t.Fatal(err)
	}
	replayedCheck := findCheck(t, replayed, triage.VerificationRoleInvestigator, "check-1")
	if replayedCheck.Status != triage.ClaimCheckConfirmed {
		t.Fatalf("replayed live witness = %+v, want CONFIRMED", replayedCheck)
	}
	found = false
	for _, ref := range replayedCheck.EvidenceRefs {
		if ref == captured.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("replay refs %v do not cite captured witness %q", replayedCheck.EvidenceRefs, captured.ID)
	}
}
