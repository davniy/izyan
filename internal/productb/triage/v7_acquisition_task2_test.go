package triage

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
)

func prerequisiteAcquisition(findings ...AcquisitionFinding) EvidenceAcquisition {
	return EvidenceAcquisition{
		SchemaVersion:        EvidenceAcquisitionSchemaVersionV3,
		FindingID:            "vex-task2",
		SnapshotHash:         "snap-task2",
		AcquisitionOwner:     VerificationRoleAcquisition,
		AcquisitionSessionID: "acq-session",
		AdvisoryDigest:       "sha256:task2",
		AdvisorySubjects:     []string{"example.com/vuln.Parse"},
		Findings:             findings,
	}
}

func TestV7PrerequisiteConflicts(t *testing.T) {
	facts := []ReachabilityFact{
		{
			Kind: ReachabilityFactStaticPathObserved, PathKind: ReachabilityPathResolvedEntrypoint,
			Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
			FindingID: "vex-task2", SnapshotHash: "snap-task2", Subject: "example.com/vuln.Parse",
			Coverage: evidencetools.CompletenessComplete,
		},
		{
			Kind: ReachabilityFactStaticPathAbsent, PathKind: ReachabilityPathClosedGraphAbsence,
			Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
			FindingID: "vex-task2", SnapshotHash: "snap-task2", Subject: "example.com/vuln.Other",
			Coverage: evidencetools.CompletenessComplete,
		},
	}
	eval := EvaluatePrerequisites(PrerequisiteInput{
		FindingID: "vex-task2", SnapshotHash: "snap-task2", AdvisoryDigest: "sha256:task2",
		AdvisorySymbols: []string{"example.com/vuln.Parse", "example.com/vuln.Other"}, Facts: facts,
	})
	if eval.Status != PrerequisiteEstablished || eval.Exploitability != ExploitabilityExploitable {
		t.Fatalf("an independent positive branch did not decide the conflict: %+v", eval)
	}

	conflict := []ReachabilityFact{{
		Kind: ReachabilityFactUnresolved, Conflict: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
		FindingID: "vex-task2", Subject: "example.com/vuln.Parse", Reason: "credible caller conflicts with a closed graph",
	}}
	eval = EvaluatePrerequisites(PrerequisiteInput{
		FindingID: "vex-task2", SnapshotHash: "snap-task2", AdvisoryDigest: "sha256:task2",
		AdvisorySymbols: []string{"example.com/vuln.Parse"}, Facts: conflict,
	})
	if eval.Status != PrerequisiteConflict || eval.Justified() {
		t.Fatalf("equal conflict must stay unresolved: %+v", eval)
	}

	// A negative needs every relevant branch blocked. One open subject
	// defeats an otherwise complete absence.
	eval = EvaluatePrerequisites(PrerequisiteInput{
		FindingID: "vex-task2", SnapshotHash: "snap-task2", AdvisoryDigest: "sha256:task2",
		AdvisorySymbols: []string{"example.com/vuln.One", "example.com/vuln.Two"},
		Facts: []ReachabilityFact{
			{
				Kind: ReachabilityFactStaticPathAbsent, PathKind: ReachabilityPathClosedGraphAbsence,
				Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
				FindingID: "vex-task2", Subject: "example.com/vuln.One", Coverage: evidencetools.CompletenessComplete,
			},
		},
	})
	if eval.Justified() || eval.Status != PrerequisiteUnknown {
		t.Fatalf("an open branch was promoted to a negative: %+v", eval)
	}
}

func TestV7AcquisitionAdmission(t *testing.T) {
	// Foreign finding/snapshot/owner bindings are refused, never pooled.
	base := prerequisiteAcquisition(AcquisitionFinding{
		Kind: AcquisitionFindingExactPath, Subject: "example.com/vuln.Parse", Qualified: true,
		Detail: "complete product-entrypoint path",
	})
	for name, mutate := range map[string]func(*EvidenceAcquisition){
		"foreign owner":    func(a *EvidenceAcquisition) { a.AcquisitionOwner = VerificationRoleInvestigator },
		"missing session":  func(a *EvidenceAcquisition) { a.AcquisitionSessionID = "" },
		"foreign snapshot": func(a *EvidenceAcquisition) { a.SnapshotHash = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			acq := base
			mutate(&acq)
			eval := EvaluatePrerequisites(PrerequisiteInput{
				FindingID: "vex-task2", SnapshotHash: "snap-task2",
				AdvisorySymbols: acq.AdvisorySubjects, Acquisition: &acq,
				AdvisoryDigest: acq.AdvisoryDigest,
			})
			if eval.Justified() || !strings.Contains(strings.Join(eval.Missing, " "), "different") &&
				!strings.Contains(strings.Join(eval.Missing, " "), "owner") &&
				!strings.Contains(strings.Join(eval.Missing, " "), "session") {
				t.Fatalf("foreign provenance was admitted: %+v", eval)
			}
		})
	}

	// Archive construction resolves only the selected witness set and
	// rejects a missing or tampered payload.
	obs := RecordedObservation{
		ID: "acq-0001", Tool: "trace_call_path", Status: string(ToolStatusOK),
		Payload: json.RawMessage(`{"tool_status":"OK","completeness":"COMPLETE","data":{}}`),
		Role:    VerificationRoleAcquisition, SessionID: "acq-session",
	}
	obs.DataSHA256 = hashBytes(compactPayload(obs.Payload))
	acq := base
	acq.Findings[0].ObservationRefs = []ReachabilityObservationRef{{
		ID: obs.ID, Tool: obs.Tool, Owner: VerificationRoleAcquisition,
		SessionID: "acq-session", PayloadHash: obs.DataSHA256,
	}}
	archive, bound, err := BuildAcquisitionArchive(acq, []RecordedObservation{obs})
	if err != nil {
		t.Fatalf("BuildAcquisitionArchive: %v", err)
	}
	if err := ValidateAcquisitionArchive(bound, archive); err != nil {
		t.Fatalf("ValidateAcquisitionArchive: %v", err)
	}
	if bound.ArchiveHash == "" || bound.ObservationRefs[0].PayloadHash != obs.DataSHA256 {
		t.Fatalf("archive binding missing: %+v", bound)
	}
	tampered := archive
	tampered.Payloads = map[string]json.RawMessage{obs.DataSHA256: json.RawMessage(`{"tampered":true}`)}
	if err := ValidateAcquisitionArchive(bound, tampered); err == nil {
		t.Fatal("tampered archive payload was admitted")
	}
	missing := archive
	missing.Observations = nil
	if err := ValidateAcquisitionArchive(bound, missing); err == nil {
		t.Fatal("missing witness was admitted")
	}
}

type acquisitionLimitCaller struct{ payload string }

func (c acquisitionLimitCaller) CallTool(context.Context, string, json.RawMessage) (*evidencetools.Observation, error) {
	var raw evidencetools.Observation
	err := json.Unmarshal([]byte(c.payload), &raw)
	return &raw, err
}

func TestV7AcquisitionBudget(t *testing.T) {
	limits := FindingBudgetLimits{MaxToolCalls: 10, MaxSourceBytes: 1000, Deadline: time.Minute}
	budget := NewFindingBudgetWithLimits(limits)
	first, err := budget.ReserveAcquisition("acq", 8, 256<<10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if first.MaxToolCalls != 8 || first.MaxSourceBytes != 1000 {
		t.Fatalf("reservation did not use the remaining finding allowance: %+v", first)
	}
	if _, err := budget.ReserveAcquisition("second", 8, 256<<10, time.Minute); err == nil {
		t.Fatal("a second acquisition reservation was admitted")
	}
	if err := budget.ChargeAcquisitionCall("acq"); err != nil {
		t.Fatal(err)
	}
	if err := budget.ChargeAcquisitionSourceBytes("acq", 100); err != nil {
		t.Fatal(err)
	}
	budget.ReleaseAcquisition("acq")
	usage := budget.Usage()
	if usage.ToolCalls != 1 || usage.SourceBytes != 100 {
		t.Fatalf("released acquisition usage was not retained: %+v", usage)
	}
	second, err := budget.ReserveAcquisition("acq2", 8, 256<<10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if second.MaxToolCalls != 8 || second.MaxSourceBytes != 900 {
		t.Fatalf("unused first reservation was not released: %+v", second)
	}
	budget.ReleaseAcquisition("acq2")

	strict := NewFindingBudgetWithLimits(FindingBudgetLimits{MaxToolCalls: 3, MaxSourceBytes: 50})
	res, err := strict.ReserveAcquisition("acq", 8, 256<<10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if res.MaxToolCalls != 3 || res.MaxSourceBytes != 50 {
		t.Fatalf("stricter finding budget was not honored: %+v", res)
	}

	det := &DeterministicTools{
		Caller: acquisitionLimitCaller{payload: `{"tool":"trace_call_path","tool_status":"OK","completeness":"COMPLETE","data":{}}`},
		Catalog: []DetToolInfo{{
			ToolContract: evidencetools.ToolContract{Name: "trace_call_path"}, Available: true,
		}},
	}
	det.SetSourceByteLimit(8)
	obs := det.Call(context.Background(), "trace_call_path", json.RawMessage(`{}`))
	if obs.Status != string(ToolStatusUnavailable) || len(obs.Data) != 0 {
		t.Fatalf("oversized response was admitted: %+v", obs)
	}
}

func TestV7AcquisitionArchiveReplay(t *testing.T) {
	payload := json.RawMessage(`{"tool_status":"OK","completeness":"COMPLETE","data":{"call_sites":[]}}`)
	obs := RecordedObservation{
		ID: "acq-0001", Tool: "find_callers", Status: string(ToolStatusOK),
		Payload: payload, Role: VerificationRoleAcquisition, SessionID: "acq-session",
	}
	obs.DataSHA256 = hashBytes(compactPayload(payload))
	acq := prerequisiteAcquisition(AcquisitionFinding{
		Kind: AcquisitionFindingClosedAbsence, Subject: "example.com/vuln.Parse", Qualified: true,
		Detail: "closed graph", ObservationRefs: []ReachabilityObservationRef{{
			ID: obs.ID, Tool: obs.Tool, Owner: VerificationRoleAcquisition,
			SessionID: "acq-session", PayloadHash: obs.DataSHA256,
		}},
	})
	archive, bound, err := BuildAcquisitionArchive(acq, []RecordedObservation{obs})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(archive)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ObservationArchive
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.resolvePayloads(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAcquisitionArchive(bound, decoded); err != nil {
		t.Fatalf("offline archive did not reproduce: %v", err)
	}
	again, rebound, err := BuildAcquisitionArchive(bound, []RecordedObservation{obs})
	if err != nil {
		t.Fatal(err)
	}
	if CanonicalAcquisitionArchiveHash(again) != bound.ArchiveHash || rebound.Hash != bound.Hash {
		t.Fatal("archive identity is not deterministic")
	}
}
