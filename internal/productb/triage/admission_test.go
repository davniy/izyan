package triage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/llm"
)

const admissionTestFindingID = "admission-fixture"

var (
	admissionTestGoMod = "module example.org/component\n\ngo 1.25\n\nrequire github.com/dep/module v1.2.3\n"
	admissionTestMain  = "package main\n\nfunc main() {}\n"
)

func admissionTestFinding(t *testing.T, repository string) FindingInput {
	t.Helper()
	return FindingInput{Finding: Finding{
		SchemaVersion: FindingSchemaVersion,
		FindingID:     admissionTestFindingID,
		Vulnerability: Vulnerability{IDs: []string{"CVE-2026-7777", "GHSA-declared-7777"}},
		Component: Component{
			Name: "component", Package: "example.org/component",
			Version: "v1.0.0", Ecosystem: "go",
		},
		Target: Target{Repository: repository},
	}}
}

func admissionTestSnapshot(t *testing.T, repository string) SnapshotManifest {
	t.Helper()
	return SnapshotManifest{
		SchemaVersion:  SnapshotSchemaVersion,
		FindingID:      admissionTestFindingID,
		Repository:     repository,
		Revision:       "rev-admission",
		RevisionStatus: FactValid,
		ContentHash:    "snapshot-admission",
		CreatedAt:      "2026-11-21T00:00:00Z",
		Files: []SnapshotFile{
			{Path: "go.mod", SHA256: hashBytes([]byte(admissionTestGoMod)), Size: int64(len(admissionTestGoMod))},
			{Path: "main.go", SHA256: hashBytes([]byte(admissionTestMain)), Size: int64(len(admissionTestMain))},
		},
	}
}

func admissionTestEvidence(evidence ...EvidenceRef) AgentAssessment {
	return AgentAssessment{
		SchemaVersion: AssessmentV4SchemaVersion,
		FindingID:     admissionTestFindingID,
		Verdict:       VerdictExploitable,
		Summary:       "the pinned manifest decides this fixture",
		Mechanism:     "the captured manifest binds the component",
		Confidence: DecisionConfidence{
			Level: DecisionConfidenceHigh, Reason: "the manifest is in the pinned snapshot",
		},
		Claims: []Claim{{
			ID: "c1", Statement: "the captured manifest decides the conclusion",
			Basis: PremiseMeasured, Subject: "example.org/component",
			Scope: "pinned snapshot", DecisionRelevant: true,
			EvidenceRefs: []string{"ev-1"},
		}},
		Evidence: evidence,
		ProposedAction: HumanAction{
			Kind: HumanActionRemediate, Instruction: "remediate the fixture",
			Rationale: "the captured manifest supports the premise", Scope: "pinned snapshot",
			DecisiveClaimIDs: []string{"c1"},
			ReconsiderWhen:   []string{"the pinned manifest changes"},
		},
	}
}

func admissionTestFixture(t *testing.T) (FindingInput, SnapshotManifest, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(admissionTestGoMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(admissionTestMain), 0o644); err != nil {
		t.Fatal(err)
	}
	return admissionTestFinding(t, dir), admissionTestSnapshot(t, dir), dir
}

func admissionTestGate(t *testing.T, name, session string, in FindingInput, m SnapshotManifest, observations []RecordedObservation) *RoleAdmission {
	t.Helper()
	return NewRoleAdmission(RoleAdmissionInput{
		Name: name, SessionID: session, Finding: in, Snapshot: m,
		Dependency: &DependencyApplicability{
			SchemaVersion: DependencyApplicabilitySchemaVersion,
			ModulePath:    "github.com/dep/module", ObservedVersion: "v1.2.3",
		},
		Observations: func() []RecordedObservation { return observations },
	})
}

func TestRoleAdmissionAcceptsExactQuoteAndCachesFactValidation(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	a := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "source_span", Locator: "go.mod:1-1",
		Quote: "module example.org/component",
	})
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	admission := admissionTestGate(t, "investigator", "session-a", in, m, nil)
	if _, ok := admission.Accepted(a); ok {
		t.Fatal("admission cache was populated before validation")
	}
	if err := admission.Validate(a); err != nil {
		t.Fatalf("exact source quote rejected: %v", err)
	}
	fv, ok := admission.Accepted(a)
	if !ok {
		t.Fatal("accepted assessment is missing from the admission cache")
	}
	if fv.Status == ValidationFailed {
		t.Fatalf("accepted fact validation is FAILED: %+v", fv)
	}
	spans := fv.CapturedSourceSpans()
	if len(spans) != 1 || spans[0].Path != "go.mod" || !spans[0].ContainsQuote(a.Evidence[0].Quote) {
		t.Fatalf("captured spans = %+v, want the exact cited span", spans)
	}
	altered := a
	altered.Evidence = append([]EvidenceRef(nil), a.Evidence...)
	altered.Evidence[0].Quote = "module  example.org/component"
	if _, ok := admission.Accepted(altered); ok {
		t.Fatal("cache resolved an assessment that never passed admission")
	}
}

func TestRoleAdmissionRejectsAlteredSourceQuoteBeforeSeal(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	altered := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "source_span", Locator: "go.mod:1-1",
		Quote: "module  example.org/component",
	})
	if err := ValidateAgentAssessment(altered); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	admission := admissionTestGate(t, "investigator", "session-altered", in, m, nil)
	err := admission.Validate(altered)
	if err == nil {
		t.Fatal("altered source quote was admitted")
	}
	var admissionErr *AdmissionError
	if !errors.As(err, &admissionErr) {
		t.Fatalf("admission error type = %T", err)
	}
	if admissionErr.TerminalClass() != "" {
		t.Fatalf("altered quote must stay repairable, class = %q", admissionErr.TerminalClass())
	}
	if len(admissionErr.Issues) != 1 || admissionErr.Issues[0].Code != "source.quote.mismatch" {
		t.Fatalf("issues = %+v, want source.quote.mismatch", admissionErr.Issues)
	}
	feedback := admissionErr.RepairFeedback()
	for _, want := range []string{`"issue_code":"source.quote.mismatch"`, `"evidence_id":"ev-1"`, "byte-for-byte", `kind \"file\"`} {
		if !strings.Contains(feedback, want) {
			t.Fatalf("repair feedback missing %q:\n%s", want, feedback)
		}
	}
	if _, ok := admission.Accepted(altered); ok {
		t.Fatal("rejected assessment entered the admission cache")
	}

	wholeFile := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "file", Locator: "go.mod",
		SHA256: hashBytes([]byte(admissionTestGoMod)),
	})
	if err := ValidateAgentAssessment(wholeFile); err != nil {
		t.Fatalf("whole-file fixture: %v", err)
	}
	if err := admission.Validate(wholeFile); err != nil {
		t.Fatalf("truthful whole-file identity rejected: %v", err)
	}
	if _, ok := admission.Accepted(wholeFile); !ok {
		t.Fatal("truthful whole-file identity was not cached")
	}

	wrongHash := wholeFile
	wrongHash.Evidence = []EvidenceRef{{
		ID: "ev-1", Kind: "file", Locator: "go.mod", SHA256: strings.Repeat("0", 64),
	}}
	err = admission.Validate(wrongHash)
	if err == nil {
		t.Fatal("whole-file identity with a false hash was admitted")
	}
	if !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("wrong whole-file hash error = %v", err)
	}
}

// TestFactGateRejectsWhatRoleEvidenceAloneAdmits pins the pre-fix gap: the
// role quote/locator rule accepts an advisory alias, so without the fact gate
// in the same pre-seal admission the session can exit its repair phase and be
// rejected only after the reviewer budget is spent.
func TestFactGateRejectsWhatRoleEvidenceAloneAdmits(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	a := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "advisory", Locator: "GHSA-alias-of-7777",
	})
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	if err := ValidateRoleEvidence(context.Background(), "investigator", a, m, nil, nil, "session-alias", "", false); err != nil {
		t.Fatalf("role evidence rejected the advisory alias before the fact gate: %v", err)
	}
	fv := (FactGate{}).Validate(context.Background(), in, m, legacyAssessmentFromAgent(a))
	if fv.Status != ValidationFailed {
		t.Fatalf("fact gate status = %s, want FAILED for the undeclared alias", fv.Status)
	}
	admission := admissionTestGate(t, "investigator", "session-alias", in, m, nil)
	err := admission.Validate(a)
	if err == nil {
		t.Fatal("admission accepted an assessment the fact gate rejects")
	}
	var admissionErr *AdmissionError
	if !errors.As(err, &admissionErr) {
		t.Fatalf("admission error type = %T", err)
	}
	if len(admissionErr.Issues) != 1 || admissionErr.Issues[0].Code != "advisory.citation" {
		t.Fatalf("issues = %+v, want advisory.citation", admissionErr.Issues)
	}
	feedback := admissionErr.RepairFeedback()
	for _, declared := range in.Finding.Vulnerability.IDs {
		if !strings.Contains(feedback, declared) {
			t.Fatalf("feedback omits declared advisory id %q:\n%s", declared, feedback)
		}
	}
	if strings.Contains(feedback, "GHSA-alias-of-7777") {
		t.Fatalf("feedback repeated the rejected alias:\n%s", feedback)
	}
}

func TestRoleAdmissionRejectsDependencyAsFindingComponent(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	a := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "component", Locator: "github.com/dep/module@v1.2.3",
	})
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	admission := admissionTestGate(t, "blind reviewer", "session-component", in, m, nil)
	err := admission.Validate(a)
	if err == nil {
		t.Fatal("dependency module was admitted as the finding component")
	}
	var admissionErr *AdmissionError
	if !errors.As(err, &admissionErr) {
		t.Fatalf("admission error type = %T", err)
	}
	if len(admissionErr.Issues) != 1 || admissionErr.Issues[0].Code != "component.identity" {
		t.Fatalf("issues = %+v, want component.identity", admissionErr.Issues)
	}
	report := admissionErr.RepairFeedback()
	for _, want := range []string{"example.org/component", "v1.0.0", "github.com/dep/module@v1.2.3", "different identity"} {
		if !strings.Contains(report, want) {
			t.Fatalf("component report missing %q:\n%s", want, report)
		}
	}
}

func TestRoleAdmissionRejectsUncapturedUnreferencedSourceEvidence(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	a := admissionTestEvidence(
		EvidenceRef{ID: "ev-1", Kind: "source_span", Locator: "go.mod:1-1", Quote: "module example.org/component"},
		EvidenceRef{ID: "ev-2", Kind: "source_span", Locator: "main.go:1-1", Quote: "package main"},
	)
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	admission := admissionTestGate(t, "investigator", "session-uncaptured", in, m, nil)
	err := admission.Validate(a)
	if err == nil {
		t.Fatal("unreferenced quoted source evidence was admitted without a captured span")
	}
	var admissionErr *AdmissionError
	if !errors.As(err, &admissionErr) {
		t.Fatalf("admission error type = %T", err)
	}
	if len(admissionErr.Issues) != 1 || admissionErr.Issues[0].Code != "source.span.uncaptured" {
		t.Fatalf("issues = %+v, want source.span.uncaptured", admissionErr.Issues)
	}
	if admissionErr.TerminalClass() != "" {
		t.Fatalf("uncaptured evidence must stay repairable, class = %q", admissionErr.TerminalClass())
	}
	if _, ok := admission.Accepted(a); ok {
		t.Fatal("uncaptured evidence entered the admission cache")
	}
	// Citing the entry from a claim captures the exact span on the next
	// validation attempt.
	a.Claims[0].EvidenceRefs = []string{"ev-1", "ev-2"}
	if err := admission.Validate(a); err != nil {
		t.Fatalf("referenced source evidence was rejected: %v", err)
	}
	if _, ok := admission.Accepted(a); !ok {
		t.Fatal("repaired source citation was not cached")
	}
}

func TestRoleAdmissionRejectsSnapshotPinChangeWithoutRepair(t *testing.T) {
	in, m, dir := admissionTestFixture(t)
	a := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "source_span", Locator: "go.mod:1-1",
		Quote: "module example.org/component",
	})
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(admissionTestGoMod+"\n// changed after capture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	admission := admissionTestGate(t, "investigator", "session-pin", in, m, nil)
	err := admission.Validate(a)
	if err == nil {
		t.Fatal("source evidence from a changed working tree was admitted")
	}
	var admissionErr *AdmissionError
	if !errors.As(err, &admissionErr) {
		t.Fatalf("admission error type = %T", err)
	}
	if len(admissionErr.Issues) != 1 || admissionErr.Issues[0].Code != "source.pin.mismatch" {
		t.Fatalf("issues = %+v, want source.pin.mismatch", admissionErr.Issues)
	}
	if admissionErr.TerminalClass() != ErrClassInternal {
		t.Fatalf("pin mismatch class = %q, want terminal internal", admissionErr.TerminalClass())
	}
	if _, ok := admission.Accepted(a); ok {
		t.Fatal("pin-mismatched assessment entered the admission cache")
	}
}

func TestRoleAdmissionDistinguishesEvidenceIDFromObservationLocator(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	payload := json.RawMessage(`{"content":"package main\n"}`)
	observations := []RecordedObservation{{
		ID: "obs-0001", SessionID: "session-locator", Status: string(ToolStatusOK),
		Completeness: "COMPLETE", Payload: payload, DataSHA256: hashBytes(payload),
	}}
	a := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "observation", Locator: "obs:obs-9999",
	})
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	admission := admissionTestGate(t, "blind reviewer", "session-locator", in, m, observations)
	err := admission.Validate(a)
	if err == nil {
		t.Fatal("an unrecorded observation locator was admitted")
	}
	var admissionErr *AdmissionError
	if !errors.As(err, &admissionErr) {
		t.Fatalf("admission error type = %T", err)
	}
	if admissionErr.TerminalClass() != "" {
		t.Fatalf("missing local observation must stay repairable, class = %q", admissionErr.TerminalClass())
	}
	if len(admissionErr.Issues) != 1 || admissionErr.Issues[0].Code != "observation.citation.missing" {
		t.Fatalf("issues = %+v, want observation.citation.missing", admissionErr.Issues)
	}
	feedback := admissionErr.RepairFeedback()
	for _, want := range []string{
		`"evidence_id":"ev-1"`,
		`"observation_ids":["obs-0001"]`,
		`"citation_ids":["ev-1"]`,
		"evidence entry id",
		"observation locator",
		`obs:\u003cid\u003e`,
	} {
		if !strings.Contains(feedback, want) {
			t.Fatalf("observation feedback missing %q:\n%s", want, feedback)
		}
	}
}

func TestRoleAdmissionRejectsForeignSameIDObservationBeforeSeal(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	payload := json.RawMessage(`{"content":"package main\n"}`)
	foreign := []RecordedObservation{{
		ID: "obs-0001", SessionID: "other-session", Status: string(ToolStatusOK),
		Completeness: "COMPLETE", Payload: payload, DataSHA256: hashBytes(payload),
	}}
	a := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "observation", Locator: "obs:obs-0001",
	})
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	admission := admissionTestGate(t, "investigator", "this-session", in, m, foreign)
	err := admission.Validate(a)
	if err == nil {
		t.Fatal("a same-id observation owned by another session was admitted")
	}
	var admissionErr *AdmissionError
	if !errors.As(err, &admissionErr) {
		t.Fatalf("admission error type = %T", err)
	}
	if len(admissionErr.Issues) != 1 || admissionErr.Issues[0].Code != "observation.ownership" {
		t.Fatalf("issues = %+v, want observation.ownership", admissionErr.Issues)
	}
	if admissionErr.TerminalClass() != ErrClassInternal {
		t.Fatalf("foreign observation class = %q, want terminal internal", admissionErr.TerminalClass())
	}
	if _, ok := admission.Accepted(a); ok {
		t.Fatal("foreign observation assessment entered the admission cache")
	}
}

func TestRoleAdmissionRejectsCorruptObservationPayload(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	payload := json.RawMessage(`{"bad":true}`)
	corrupt := []RecordedObservation{{
		ID: "obs-0001", SessionID: "session-corrupt", Status: string(ToolStatusOK),
		Completeness: "COMPLETE", Payload: payload,
		DataSHA256: hashBytes([]byte(`{"ok":true}`)),
	}}
	a := admissionTestEvidence(EvidenceRef{
		ID: "ev-1", Kind: "observation", Locator: "obs:obs-0001",
	})
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	admission := admissionTestGate(t, "investigator", "session-corrupt", in, m, corrupt)
	err := admission.Validate(a)
	if err == nil {
		t.Fatal("corrupt observation payload was admitted")
	}
	var admissionErr *AdmissionError
	if !errors.As(err, &admissionErr) {
		t.Fatalf("admission error type = %T", err)
	}
	if len(admissionErr.Issues) != 1 || admissionErr.Issues[0].Code != "observation.payload.corrupt" {
		t.Fatalf("issues = %+v, want observation.payload.corrupt", admissionErr.Issues)
	}
	if admissionErr.TerminalClass() != ErrClassInternal {
		t.Fatalf("corrupt payload class = %q, want terminal internal", admissionErr.TerminalClass())
	}
}

func TestSessionCorruptObservationFailsClosedWithoutRepair(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	const sessionID = "session-corrupt-live"
	namespace := NewObservationNamespace()
	namespace.Record(sessionID, ToolObservation{
		ID: "obs-0001", Tool: "read_file", Status: ToolStatusOK, Coverage: "COMPLETE",
		Data: json.RawMessage(`{"bad":true}`), DataSHA256: hashBytes([]byte(`{"ok":true}`)),
	})
	a := admissionTestEvidence(EvidenceRef{ID: "ev-1", Kind: "observation", Locator: "obs:obs-0001"})
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	content, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	chat := &sessionScriptedChat{responses: []llm.ChatMessage{
		{Role: "assistant", Content: string(content)},
		{Role: "assistant", Content: string(content)},
	}}
	admission := NewRoleAdmission(RoleAdmissionInput{
		Name: "investigator", SessionID: sessionID, Finding: in, Snapshot: m,
		Observations: func() []RecordedObservation { return namespace.SessionObservations(sessionID) },
	})
	run, err := (SessionRunner{Observations: namespace}).Run(context.Background(), SessionInput{
		SessionID: sessionID, Role: SessionRoleInvestigator, Phase: SessionPhaseInvestigation,
		SystemPrompt: "system instruction", Messages: sessionCaseMessages(),
		Client: chat, MaxExchanges: 4, InitialExchanges: 1,
		FinalSchemaName: AssessmentV4SchemaVersion,
		ValidateFinal:   admission.Validate,
	}, func(value string) (any, error) {
		return DecodeAgentAssessmentJSON([]byte(value), in.Finding.FindingID)
	})
	if err == nil {
		t.Fatal("corrupt observation was admitted")
	}
	if run.ErrorClass != ErrClassInternal {
		t.Fatalf("error class = %q, want %q", run.ErrorClass, ErrClassInternal)
	}
	if chat.Calls() != 1 {
		t.Fatalf("provider calls = %d, want 1 (no repair of corrupted evidence)", chat.Calls())
	}
	if run.Final != nil || run.FinalContent != "" {
		t.Fatal("corrupt-evidence response entered the accepted session value")
	}
}

func TestAdmissionReportFeedbackIsBounded(t *testing.T) {
	report := AdmissionReport{Role: "blind reviewer"}
	for range 40 {
		report.Issues = append(report.Issues, AdmissionIssue{
			Code:       "evidence.invalid",
			Field:      "evidence." + strings.Repeat("id", 100),
			EvidenceID: strings.Repeat("e", 200),
			Correction: strings.Repeat("correct the binding ", 100),
		})
		report.DeclaredAdvisoryIDs = append(report.DeclaredAdvisoryIDs, strings.Repeat("CVE-", 100))
		report.CitationIDs = append(report.CitationIDs, strings.Repeat("ev-", 100))
		report.ObservationIDs = append(report.ObservationIDs, strings.Repeat("obs-", 100))
	}
	encoded := marshalAdmissionReport(report)
	if encoded == "" {
		t.Fatal("bounded report is empty")
	}
	if len(encoded) > maxAdmissionReportBytes {
		t.Fatalf("report bytes = %d, want <= %d", len(encoded), maxAdmissionReportBytes)
	}
	var decoded AdmissionReport
	if err := json.Unmarshal([]byte(encoded), &decoded); err != nil {
		t.Fatalf("bounded report is not valid JSON: %v", err)
	}
	if len(decoded.Issues) == 0 || len(decoded.Issues) > maxAdmissionIssues {
		t.Fatalf("issue count = %d, want 1..%d", len(decoded.Issues), maxAdmissionIssues)
	}
	if len(decoded.DeclaredAdvisoryIDs) > maxAdmissionIDs || len(decoded.CitationIDs) > maxAdmissionIDs ||
		len(decoded.ObservationIDs) > maxAdmissionIDs {
		t.Fatal("report id lists exceed the admission bound")
	}
	for _, id := range decoded.DeclaredAdvisoryIDs {
		if len(id) > maxAdmissionIDLength+len("…") {
			t.Fatalf("advisory id length = %d, want bounded", len(id))
		}
	}
}

func TestRoleAdmissionPreservesPartialFactValidation(t *testing.T) {
	in, m, _ := admissionTestFixture(t)
	a := admissionTestEvidence()
	a.Claims[0].EvidenceRefs = nil
	if err := ValidateAgentAssessment(a); err != nil {
		t.Fatalf("fixture assessment: %v", err)
	}
	admission := admissionTestGate(t, "investigator", "session-partial", in, m, nil)
	if err := admission.Validate(a); err != nil {
		t.Fatalf("PARTIAL assessment was rejected: %v", err)
	}
	fv, ok := admission.Accepted(a)
	if !ok {
		t.Fatal("PARTIAL assessment is missing from the admission cache")
	}
	if fv.Status != ValidationPartial {
		t.Fatalf("cached status = %s, want PARTIAL preserved", fv.Status)
	}
}
