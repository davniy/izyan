package triage

import (
	"strings"
	"testing"
)

func closedAbsenceFact(scope ReleasePackageScope, subject string) ReachabilityFact {
	return ReachabilityFact{
		Kind: ReachabilityFactStaticPathAbsent, PathKind: ReachabilityPathClosedGraphAbsence,
		Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
		Subject: subject, Package: "golang.org/x/net/html", Symbol: strings.TrimPrefix(subject, "golang.org/x/net/html."),
		ReleaseBound: true, ReleaseScopeHash: hashCanonical(scope), EffectiveBuildHash: "effective-build-1",
		Coverage: "COMPLETE", ObservationRefs: []ReachabilityObservationRef{{
			ID: "det-0001", Tool: "trace_call_path", Owner: VerificationRoleBlindReviewer, SessionID: "session-blind",
		}},
		Reason: "closed graph", ScanScope: "release import closure",
	}
}

func TestBuildTriageAnswerV7Statuses(t *testing.T) {
	scope := binaryReleaseScope()
	base := binaryAnswerInput(scope, nil)

	t.Run("answered negative ignores duplicate failed trace", func(t *testing.T) {
		facts := []ReachabilityFact{
			closedAbsenceFact(scope, "golang.org/x/net/html.Parse"),
			{ // A failed duplicate for the same subject must not defeat the
				// complete measurement.
				Kind: ReachabilityFactUnresolved, Subject: "golang.org/x/net/html.Parse",
				TargetProvenance: ReachabilityTargetAdvisoryDefined, Coverage: "UNKNOWN",
				Reason: "neighbouring probe failed",
			},
		}
		in := TriageAnswerV7Input{TriageAnswerInput: base}
		in.ReachabilityFacts = facts
		answer, err := BuildTriageAnswerV7(in)
		if err != nil {
			t.Fatal(err)
		}
		if answer.Status != TriageStatusAnswered || answer.Exploitability != ExploitabilityNotExploitable ||
			answer.EvidenceClass != TriageEvidenceSupported {
			t.Fatalf("answer = %+v", answer)
		}
		if answer.Basis != TriageBasisCallPathAbsent {
			t.Fatalf("basis = %s", answer.Basis)
		}
	})

	t.Run("new credible caller defeats negative", func(t *testing.T) {
		facts := []ReachabilityFact{
			closedAbsenceFact(scope, "golang.org/x/net/html.Parse"),
			{
				Kind: ReachabilityFactStaticPathObserved, PathKind: ReachabilityPathProductStaticSite,
				Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
				Subject: "golang.org/x/net/html.Parse", Coverage: "COMPLETE",
			},
		}
		in := TriageAnswerV7Input{TriageAnswerInput: base}
		in.ReachabilityFacts = facts
		answer, err := BuildTriageAnswerV7(in)
		if err != nil {
			t.Fatal(err)
		}
		if answer.Status == TriageStatusAnswered && answer.Exploitability == ExploitabilityNotExploitable {
			t.Fatalf("a credible caller did not defeat the negative: %+v", answer)
		}
	})

	t.Run("unresolved never invents polarity", func(t *testing.T) {
		in := TriageAnswerV7Input{TriageAnswerInput: base}
		answer, err := BuildTriageAnswerV7(in)
		if err != nil {
			t.Fatal(err)
		}
		if answer.Status != TriageStatusUnresolved || answer.Exploitability != "" || answer.EvidenceClass != "" {
			t.Fatalf("answer = %+v", answer)
		}
		if len(answer.MissingMeasurements) == 0 || answer.StopReason == "" {
			t.Fatalf("unresolved answer lacks missing measurement/stop reason: %+v", answer)
		}
	})

	t.Run("terminal is not assessed", func(t *testing.T) {
		in := TriageAnswerV7Input{TriageAnswerInput: base}
		in.TechnicalFailureReason = "pinned snapshot integrity could not be verified"
		answer, err := BuildTriageAnswerV7(in)
		if err != nil {
			t.Fatal(err)
		}
		if answer.Status != TriageStatusNotAssessed || answer.Exploitability != "" ||
			!strings.Contains(answer.StopReason, "integrity") {
			t.Fatalf("answer = %+v", answer)
		}
	})

	t.Run("deployment without evidence is not covered", func(t *testing.T) {
		in := TriageAnswerV7Input{TriageAnswerInput: base}
		in.RequestedTarget = &TriageTarget{Kind: TriageTargetDeployment, DeploymentID: "prod-1"}
		answer, err := BuildTriageAnswerV7(in)
		if err != nil {
			t.Fatal(err)
		}
		if answer.Status != TriageStatusNotCovered || answer.Exploitability != "" {
			t.Fatalf("answer = %+v", answer)
		}
	})
}

func TestAcquisitionAnswerCaddyShape(t *testing.T) {
	scope := binaryReleaseScope()
	base := binaryAnswerInput(scope, nil)
	base.ReleaseScope = nil
	acq := EvidenceAcquisition{
		SchemaVersion:    EvidenceAcquisitionSchemaVersionV1,
		FindingID:        "vex-caddy",
		AdvisorySubjects: nil,
		Findings: []AcquisitionFinding{{
			Kind:         AcquisitionFindingProductServerRole,
			Subject:      "github.com/quic-go/quic-go",
			Qualified:    true,
			Detail:       "product source calls the dependency's server-side API (github.com/quic-go/quic-go/http3.Server.ServeListener)",
			EvidenceRefs: []string{"sha256:caddy-module-usage"},
		}},
	}
	acq.Hash = CanonicalAcquisitionHash(acq)
	in := TriageAnswerV7Input{TriageAnswerInput: base, Acquisition: &acq}
	answer, err := BuildTriageAnswerV7(in)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusAnswered || answer.Exploitability != ExploitabilityExploitable ||
		answer.EvidenceClass != TriageEvidenceInferred {
		t.Fatalf("Caddy-shaped answer = %+v", answer)
	}
	if !strings.Contains(strings.Join(answer.Limitations, " "), "internal library trace was not measured") {
		t.Fatalf("inferred limitations missing: %v", answer.Limitations)
	}
}

func TestAcquisitionAnswerEchoShape(t *testing.T) {
	scope := binaryReleaseScope()
	base := binaryAnswerInput(scope, nil)
	base.ReleaseScope = nil
	acq := EvidenceAcquisition{
		SchemaVersion: EvidenceAcquisitionSchemaVersionV1,
		FindingID:     "vex-echo",
		Findings: []AcquisitionFinding{{
			Kind:         AcquisitionFindingDefectOperationAbsent,
			Subject:      "github.com/dgrijalva/jwt-go.VerifyAudience",
			Qualified:    true,
			Detail:       "the selected dependency's MapClaims.Valid does not call VerifyAudience and the product source calls it zero times",
			EvidenceRefs: []string{"source:map_claims.go@sha256:abc"},
		}},
	}
	acq.Hash = CanonicalAcquisitionHash(acq)
	answer, err := BuildTriageAnswerV7(TriageAnswerV7Input{TriageAnswerInput: base, Acquisition: &acq})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusAnswered || answer.Exploitability != ExploitabilityNotExploitable ||
		answer.EvidenceClass != TriageEvidenceSupported {
		t.Fatalf("Echo-shaped answer = %+v", answer)
	}
}

func TestAcquisitionAnswerGitleaksCensusShape(t *testing.T) {
	scope := binaryReleaseScope()
	base := binaryAnswerInput(scope, nil)
	base.ReleaseScope = nil
	acq := EvidenceAcquisition{
		SchemaVersion: EvidenceAcquisitionSchemaVersionV1,
		FindingID:     "vex-gitleaks",
		Findings: []AcquisitionFinding{{
			Kind:         AcquisitionFindingHTTPEntrypointGated,
			Subject:      "net/http.ListenAndServe",
			Qualified:    true,
			Detail:       "observed net/http launch is behind a configuration gate disabled in the standard profile",
			EvidenceRefs: []string{"source:cmd/diagnostics.go@sha256:def"},
		}},
	}
	acq.Hash = CanonicalAcquisitionHash(acq)
	answer, err := BuildTriageAnswerV7(TriageAnswerV7Input{TriageAnswerInput: base, Acquisition: &acq})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Status != TriageStatusAnswered || answer.Exploitability != ExploitabilityNotExploitable ||
		answer.EvidenceClass != TriageEvidenceSupported {
		t.Fatalf("Gitleaks-shaped answer = %+v", answer)
	}
}
