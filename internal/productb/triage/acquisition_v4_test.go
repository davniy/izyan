package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/evidencetools"
)

func v4TestProfile() *TriageProfile {
	profile := NewTriageProfile(TriageProfile{
		ID: "v4-default", Kind: TriageProfileSource, Source: "operator-declared",
		ConfigurationDigest: "v4-config", MaterialDigest: "v4-material",
	})
	return &profile
}

func v4TestAcquisition(requirements []PrerequisiteRequirement, profile *TriageProfile) EvidenceAcquisition {
	scope := prerequisiteScopeFor(PrerequisitePlanInput{
		FindingID: "vex-v4", SnapshotHash: "snap-v4",
		AdvisoryDigest: "sha256:v4", AffectedEntry: "affected[0]", Profile: profile,
	})
	requirements = CanonicalPrerequisiteRequirements(requirements)
	return EvidenceAcquisition{
		SchemaVersion:            EvidenceAcquisitionSchemaVersionV4,
		FindingID:                "vex-v4",
		SnapshotHash:             "snap-v4",
		RunID:                    "run-v4",
		AcquisitionOwner:         VerificationRoleAcquisition,
		AcquisitionSessionID:     "acq-v4",
		Scope:                    &scope,
		AdvisoryDigest:           "sha256:v4",
		AdvisoryEntry:            "affected[0]",
		RequestedProfileIdentity: cloneTriageProfile(profile),
		Requirements:             requirements,
		RequirementSetHash:       CanonicalPrerequisiteRequirementsHash(requirements),
		Passes:                   []AcquisitionPass{{Number: 1}},
	}
}

func v4TestPayload(callee string) json.RawMessage {
	return json.RawMessage(`{"tool":"module_usage","tool_status":"OK","completeness":"PARTIAL","data":{"module":"example.com/vuln","call_sites":[{"package":"example.com/app","function":"main","file":"main.go","line":1,"callee":"` + callee + `"}]}}`)
}

func v4ObservedAcquisition(acq EvidenceAcquisition, tool, id string, arguments map[string]any, payload json.RawMessage) RecordedObservation {
	compact := compactPayload(payload)
	key := ObservationKey{
		RunID: acq.RunID, Attempt: 1, SessionID: acq.AcquisitionSessionID,
		Role: SessionRoleAcquisition, Phase: SessionPhaseAcquisition,
		Tool: tool, ObservationID: id,
	}
	return RecordedObservation{
		ID: id, Tool: tool, Status: string(ToolStatusOK), Completeness: "PARTIAL",
		Payload: compact, DataSHA256: hashBytes(compact), Role: VerificationRoleAcquisition,
		SessionID: acq.AcquisitionSessionID, RunID: acq.RunID, Attempt: 1,
		Key: &key, Arguments: mustJSON(arguments),
	}
}

func v4ExecutedCall(obs RecordedObservation) AcquisitionCall {
	return AcquisitionCall{
		Pass: 1, Tool: obs.Tool, Arguments: append(json.RawMessage(nil), obs.Arguments...),
		ArgumentsSHA256: hashBytes(obs.Arguments), Executed: true, Status: obs.Status,
		ObservationID: obs.ID, ObservationKey: obs.Key, DataSHA256: obs.DataSHA256,
		Bytes: int64(len(obs.Payload)),
	}
}

func v4RoleObservation(pool AcquisitionRolePool, tool, id string, payload json.RawMessage) RecordedObservation {
	compact := compactPayload(payload)
	obs := RecordedObservation{
		ID: id, Tool: tool, Status: string(ToolStatusOK), Completeness: "COMPLETE",
		Payload: compact, DataSHA256: hashBytes(compact), Role: pool.Owner,
		SessionID: pool.SessionID, RunID: pool.RunID,
	}
	key, err := pool.KeyFor(obs)
	if err != nil {
		panic(err)
	}
	obs.Key = &key
	return obs
}

func v4TestFinding(refs ...ReachabilityObservationRef) AcquisitionFinding {
	index := 0
	return AcquisitionFinding{
		Kind: AcquisitionFindingExactPath, Subject: "example.com/vuln",
		AffectedEntry: "affected[0]", AffectedEntryIndex: &index, Qualified: true,
		Coverage: "COMPLETE", ObservationRefs: refs,
	}
}

func TestV4ObservationIdentityDisambiguatesLocalIDs(t *testing.T) {
	profile := v4TestProfile()
	acq := v4TestAcquisition(nil, profile)
	own := v4ObservedAcquisition(acq, "find_callers", "det-0002", map[string]any{"package": "a", "symbol": "b"}, v4TestPayload("example.com/vuln.Serve"))
	rolePool := AcquisitionRolePool{
		Owner: VerificationRoleBlindReviewer, SessionRole: SessionRoleReviewer, Phase: SessionPhaseBlindReview,
		SessionID: "blind-session", RunID: acq.RunID,
	}
	role := v4RoleObservation(rolePool, "find_entrypoints", "det-0002", json.RawMessage(`{"tool":"find_entrypoints","tool_status":"OK","completeness":"COMPLETE","data":{"entrypoints":[]}}`))
	ownRef := acquisitionObservationRef(own)
	roleRef := acquisitionObservationRef(role)
	if ownRef.Key() == roleRef.Key() {
		t.Fatal("equal local ids under different sessions/tools collapsed to one key")
	}
	acq.Passes[0].Calls = []AcquisitionCall{v4ExecutedCall(own)}
	acq.Calls = 1
	acq.SourceBytes = int64(len(own.Payload))
	acq.Findings = []AcquisitionFinding{v4TestFinding(ownRef, roleRef)}
	acq.ObservationRefs = []ReachabilityObservationRef{ownRef, roleRef}

	archive, bound, err := BuildAcquisitionArchive(acq, []RecordedObservation{own, role})
	if err != nil {
		t.Fatal(err)
	}
	if len(archive.Observations) != 1 || archive.Observations[0].ID != own.ID {
		t.Fatalf("acquisition archive copied a reused role record: %+v", archive.Observations)
	}
	if len(bound.ObservationRefs) != 2 {
		t.Fatalf("selected refs = %d, want both distinct identities", len(bound.ObservationRefs))
	}
	rolePool.Observations = []RecordedObservation{role}
	roleObs, err := rolePool.ObservationsWithKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateAcquisitionArchive(bound, archive, roleObs); err != nil {
		t.Fatalf("distinct identities did not validate: %v", err)
	}
}

func TestV4ExactCachedRepeatIsOneObservation(t *testing.T) {
	acq := v4TestAcquisition(nil, v4TestProfile())
	obs := v4ObservedAcquisition(acq, "find_callers", "det-0001", map[string]any{"package": "a"}, v4TestPayload("example.com/vuln.Serve"))
	executed := v4ExecutedCall(obs)
	duplicate := executed
	duplicate.Executed = false
	duplicate.Duplicate = true
	duplicate.ObservationKey = nil
	duplicate.Refused = "identical tool/arguments/scope already ran"
	acq.Passes[0].Calls = []AcquisitionCall{executed, duplicate}
	acq.Calls = 1
	acq.SourceBytes = int64(len(obs.Payload))
	acq.Findings = []AcquisitionFinding{v4TestFinding(acquisitionObservationRef(obs))}
	acq.ObservationRefs = []ReachabilityObservationRef{acquisitionObservationRef(obs)}

	archive, bound, err := BuildAcquisitionArchive(acq, []RecordedObservation{obs, obs})
	if err != nil {
		t.Fatal(err)
	}
	if len(archive.Observations) != 1 {
		t.Fatalf("cached repeat produced %d archive entries", len(archive.Observations))
	}
	if len(bound.Passes[0].Calls) != 2 || bound.Passes[0].Calls[1].Duplicate != true {
		t.Fatalf("separate call audit was lost: %+v", bound.Passes[0].Calls)
	}
	if err := ValidateAcquisitionArchive(bound, archive); err != nil {
		t.Fatalf("exact cached repeat did not validate: %v", err)
	}
}

func TestV4SameKeyDifferentBytesIsIntegrityError(t *testing.T) {
	acq := v4TestAcquisition(nil, v4TestProfile())
	first := v4ObservedAcquisition(acq, "find_callers", "det-0001", map[string]any{"package": "a"}, v4TestPayload("example.com/vuln.Serve"))
	second := first
	second.Payload = v4TestPayload("example.com/vuln.Other")
	second.DataSHA256 = hashBytes(compactPayload(second.Payload))
	acq.Passes[0].Calls = []AcquisitionCall{v4ExecutedCall(first)}
	acq.Calls = 1
	acq.SourceBytes = int64(len(first.Payload))
	acq.Findings = []AcquisitionFinding{v4TestFinding(acquisitionObservationRef(first))}
	acq.ObservationRefs = []ReachabilityObservationRef{acquisitionObservationRef(first)}
	if _, _, err := BuildAcquisitionArchive(acq, []RecordedObservation{first, second}); err == nil {
		t.Fatal("two different payloads under one observation key were admitted")
	}
}

func TestV4WrongArgumentsRejectedWithRecomputedSelfHashes(t *testing.T) {
	acq := v4TestAcquisition(nil, v4TestProfile())
	obs := v4ObservedAcquisition(acq, "find_callers", "det-0001", map[string]any{"package": "a"}, v4TestPayload("example.com/vuln.Serve"))
	acq.Passes[0].Calls = []AcquisitionCall{v4ExecutedCall(obs)}
	acq.Calls = 1
	acq.SourceBytes = int64(len(obs.Payload))
	acq.Findings = []AcquisitionFinding{v4TestFinding(acquisitionObservationRef(obs))}
	acq.ObservationRefs = []ReachabilityObservationRef{acquisitionObservationRef(obs)}
	archive, bound, err := BuildAcquisitionArchive(acq, []RecordedObservation{obs})
	if err != nil {
		t.Fatal(err)
	}
	tampered := bound
	tampered.Passes = append([]AcquisitionPass(nil), bound.Passes...)
	tampered.Passes[0].Calls = append([]AcquisitionCall(nil), bound.Passes[0].Calls...)
	tampered.Passes[0].Calls[0].Arguments = mustJSON(map[string]any{"package": "a", "symbol": "other"})
	tampered.Passes[0].Calls[0].ArgumentsSHA256 = hashBytes(tampered.Passes[0].Calls[0].Arguments)
	tampered.Hash = CanonicalAcquisitionHash(tampered)
	if err := tampered.Validate(); err != nil {
		t.Fatalf("recomputed self hashes should keep the record internally consistent: %v", err)
	}
	if err := ValidateAcquisitionArchive(tampered, archive); err == nil || !strings.Contains(err.Error(), "arguments") {
		t.Fatalf("wrong executed arguments were admitted: %v", err)
	}
}

func TestV4MissingRolePayloadRejected(t *testing.T) {
	acq := v4TestAcquisition(nil, v4TestProfile())
	own := v4ObservedAcquisition(acq, "find_callers", "det-0001", map[string]any{"package": "a"}, v4TestPayload("example.com/vuln.Serve"))
	rolePool := AcquisitionRolePool{
		Owner: VerificationRoleBlindReviewer, SessionRole: SessionRoleReviewer, Phase: SessionPhaseBlindReview,
		SessionID: "blind-session", RunID: acq.RunID,
	}
	role := v4RoleObservation(rolePool, "find_entrypoints", "det-0002", json.RawMessage(`{"tool":"find_entrypoints","tool_status":"OK","completeness":"COMPLETE","data":{"entrypoints":[]}}`))
	refs := []ReachabilityObservationRef{acquisitionObservationRef(own), acquisitionObservationRef(role)}
	acq.Passes[0].Calls = []AcquisitionCall{v4ExecutedCall(own)}
	acq.Calls = 1
	acq.SourceBytes = int64(len(own.Payload))
	acq.Findings = []AcquisitionFinding{v4TestFinding(refs...)}
	acq.ObservationRefs = refs
	archive, bound, err := BuildAcquisitionArchive(acq, []RecordedObservation{own, role})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateAcquisitionArchive(bound, archive); err == nil || !strings.Contains(err.Error(), "owning role archive") {
		t.Fatalf("missing role payload was admitted: %v", err)
	}
}

func TestV4ForeignBindingsRejected(t *testing.T) {
	acq := v4TestAcquisition(nil, v4TestProfile())
	obs := v4ObservedAcquisition(acq, "find_callers", "det-0001", map[string]any{"package": "a"}, v4TestPayload("example.com/vuln.Serve"))
	acq.Passes[0].Calls = []AcquisitionCall{v4ExecutedCall(obs)}
	acq.Calls = 1
	acq.SourceBytes = int64(len(obs.Payload))
	acq.Findings = []AcquisitionFinding{v4TestFinding(acquisitionObservationRef(obs))}
	acq.ObservationRefs = []ReachabilityObservationRef{acquisitionObservationRef(obs)}
	_, bound, err := BuildAcquisitionArchive(acq, []RecordedObservation{obs})
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*EvidenceAcquisition){
		"scope entry": func(a *EvidenceAcquisition) { a.Scope.AffectedEntry = "affected[1]" },
		"scope build": func(a *EvidenceAcquisition) { a.Scope.EffectiveBuildHash = "build-other" },
		"scope profile": func(a *EvidenceAcquisition) {
			a.Scope.ProfileDigest = strings.Repeat("0", 64)
		},
	} {
		t.Run(name, func(t *testing.T) {
			tampered := bound
			scope := *bound.Scope
			tampered.Scope = &scope
			mutate(&tampered)
			tampered.Hash = CanonicalAcquisitionHash(tampered)
			if err := tampered.Validate(); err == nil {
				t.Fatal("foreign scope binding was admitted")
			}
		})
	}

	// A foreign attempt must not resolve the role observation.
	rolePool := AcquisitionRolePool{
		Owner: VerificationRoleBlindReviewer, SessionRole: SessionRoleReviewer, Phase: SessionPhaseBlindReview,
		SessionID: "blind-session", RunID: acq.RunID,
	}
	role := v4RoleObservation(rolePool, "find_entrypoints", "det-0002", json.RawMessage(`{"tool":"find_entrypoints","tool_status":"OK","completeness":"COMPLETE","data":{"entrypoints":[]}}`))
	foreignRef := acquisitionObservationRef(role)
	foreignRef.Attempt = 2
	foreignAcq := v4TestAcquisition(nil, v4TestProfile())
	foreignAcq.Passes[0].Calls = []AcquisitionCall{v4ExecutedCall(obs)}
	foreignAcq.Calls = 1
	foreignAcq.SourceBytes = int64(len(obs.Payload))
	foreignAcq.Findings = []AcquisitionFinding{v4TestFinding(acquisitionObservationRef(obs), foreignRef)}
	foreignAcq.ObservationRefs = []ReachabilityObservationRef{acquisitionObservationRef(obs), foreignRef}
	foreignRole := role
	foreignKey := *role.Key
	foreignKey.Attempt = 2
	foreignRole.Key = &foreignKey
	foreignArchive, foreignBound, err := BuildAcquisitionArchive(foreignAcq, []RecordedObservation{obs, foreignRole})
	if err != nil {
		t.Fatal(err)
	}
	rolePool.Observations = []RecordedObservation{role}
	roleObs, err := rolePool.ObservationsWithKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateAcquisitionArchive(foreignBound, foreignArchive, roleObs); err == nil {
		t.Fatal("foreign attempt resolved a role observation")
	}
}

func TestV4LegacyHashesIgnoreNewFields(t *testing.T) {
	for _, version := range []string{
		EvidenceAcquisitionSchemaVersionV1, EvidenceAcquisitionSchemaVersionV2, EvidenceAcquisitionSchemaVersionV3,
	} {
		t.Run(version, func(t *testing.T) {
			legacyRef := ReachabilityObservationRef{
				ID: "det-1", Tool: "find_callers", Owner: VerificationRoleInvestigator, SessionID: "s",
			}
			base := EvidenceAcquisition{
				SchemaVersion: version, FindingID: "vex-legacy",
				AcquisitionOwner: VerificationRoleAcquisition, AcquisitionSessionID: "acq",
				ObservationRefs: []ReachabilityObservationRef{legacyRef},
				Findings: []AcquisitionFinding{{
					Kind: AcquisitionFindingExactPath, Subject: "example.com/vuln", Qualified: true,
					ObservationRefs: []ReachabilityObservationRef{legacyRef},
				}},
			}
			base.Hash = CanonicalAcquisitionHash(base)
			mutated := base
			mutated.RunID = "foreign-run"
			mutated.Scope = &PrerequisiteScope{AdvisoryDigest: "sha256:foreign"}
			mutated.ObservationRefs = []ReachabilityObservationRef{{
				ID: "det-1", Tool: "find_callers", Owner: VerificationRoleInvestigator,
				SessionID: "s", RunID: "foreign-run", Attempt: 2,
				SessionRole: SessionRoleInvestigator, Phase: SessionPhaseInvestigation,
			}}
			mutated.Findings = []AcquisitionFinding{{
				Kind: AcquisitionFindingExactPath, Subject: "example.com/vuln", Qualified: true,
				AffectedEntry: "affected[1]", AffectedEntryIndex: new(int),
				ObservationRefs: []ReachabilityObservationRef{{
					ID: "det-1", Tool: "find_callers", Owner: VerificationRoleInvestigator,
					SessionID: "s", RunID: "foreign-run", Attempt: 2,
					SessionRole: SessionRoleInvestigator, Phase: SessionPhaseInvestigation,
				}},
			}}
			if got := CanonicalAcquisitionHash(mutated); got != base.Hash {
				t.Fatalf("%s hash changed when v4-only fields were present: %s != %s", version, got, base.Hash)
			}
		})
	}
	if !(EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV1}).SchemaValid() ||
		!(EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV2}).SchemaValid() ||
		!(EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV3}).SchemaValid() ||
		!(EvidenceAcquisition{SchemaVersion: EvidenceAcquisitionSchemaVersionV4}).SchemaValid() {
		t.Fatal("a supported historical or current schema was rejected")
	}
}

func TestV4LiveAcquisitionBindsFullIdentity(t *testing.T) {
	tool := &acquisitionFakeTool{
		defs:    []string{"module_usage"},
		payload: map[string]string{"module_usage": string(v4TestPayload("example.com/vuln.Serve"))},
	}
	profile := v4TestProfile()
	acq := AcquireEvidence(context.Background(), tool, AcquisitionInput{
		FindingID: "vex-live-v4", SnapshotHash: "snap-v4", RunID: "run-v4",
		Scope:          DecisionScope{SnapshotHash: "snap-v4", Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: "sha256:v4", RequestedProfile: profile.ID + "@" + profile.SHA256,
		Profile: profile, Dependency: &DependencyApplicability{ModulePath: "example.com/vuln"},
		Requirements: []PrerequisiteRequirement{{Kind: PrerequisiteRequirementProductUse, Package: "example.com/vuln"}},
	})
	if acq.SchemaVersion != EvidenceAcquisitionSchemaVersionV4 || acq.RunID != "run-v4" || acq.Scope == nil {
		t.Fatalf("live acquisition did not bind v4 identity: %+v", acq)
	}
	for _, pass := range acq.Passes {
		for _, call := range pass.Calls {
			if !call.Executed {
				continue
			}
			if call.ObservationKey == nil || !call.ObservationKey.Complete() {
				t.Fatalf("executed call lacks a full observation key: %+v", call)
			}
		}
	}
	if len(acq.ObservationRefs) == 0 {
		t.Fatal("live acquisition selected no witness")
	}
	for _, ref := range acq.ObservationRefs {
		if !ref.FullKey() {
			t.Fatalf("selected witness lacks the full identity: %+v", ref)
		}
	}
	if _, bound, err := BuildAcquisitionArchive(acq, acq.WitnessPayloads); err != nil {
		t.Fatalf("live acquisition archive: %v", err)
	} else if err := ValidateAcquisitionArchive(bound, mustArchive(t, acq, bound), nil); err != nil {
		t.Fatalf("live acquisition archive validation: %v", err)
	}
}

func mustArchive(t *testing.T, acq EvidenceAcquisition, bound EvidenceAcquisition) ObservationArchive {
	t.Helper()
	archive, _, err := BuildAcquisitionArchive(acq, acq.WitnessPayloads)
	if err != nil {
		t.Fatal(err)
	}
	return archive
}

func TestV4AcquisitionArchiveRoundTrip(t *testing.T) {
	acq := v4TestAcquisition(nil, v4TestProfile())
	obs := v4ObservedAcquisition(acq, "find_callers", "det-0001", map[string]any{"package": "a"}, v4TestPayload("example.com/vuln.Serve"))
	acq.Passes[0].Calls = []AcquisitionCall{v4ExecutedCall(obs)}
	acq.Calls = 1
	acq.SourceBytes = int64(len(obs.Payload))
	acq.Findings = []AcquisitionFinding{v4TestFinding(acquisitionObservationRef(obs))}
	acq.ObservationRefs = []ReachabilityObservationRef{acquisitionObservationRef(obs)}
	archive, bound, err := BuildAcquisitionArchive(acq, []RecordedObservation{obs})
	if err != nil {
		t.Fatal(err)
	}
	if archive.SchemaVersion != AcquisitionObservationArchiveSchemaVersion {
		t.Fatalf("archive schema = %q", archive.SchemaVersion)
	}
	raw, err := json.MarshalIndent(archive, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "acquisition-observations.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadObservationArchive(path)
	if err != nil {
		t.Fatalf("new acquisition archive did not read: %v", err)
	}
	if err := ValidateAcquisitionArchive(bound, decoded); err != nil {
		t.Fatalf("round-tripped archive did not validate: %v", err)
	}
	if err := decoded.resolvePayloads(); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Observations) != 1 || decoded.Observations[0].Key == nil ||
		decoded.Observations[0].Key.ObservationID != "det-0001" {
		t.Fatalf("round trip lost the full key: %+v", decoded.Observations)
	}
	if len(decoded.Observations[0].Arguments) == 0 {
		t.Fatal("round trip lost the canonical producing arguments")
	}
}

func TestV4OperationReceiptBytesUseCanonicalResolvedPayload(t *testing.T) {
	payload := json.RawMessage(`{"tool":"rooted_operation_census","tool_status":"OK","completeness":"UNKNOWN","data":{"schema":"rooted-operation-census-source.v1"}}`)
	compact := compactPayload(payload)
	arguments := map[string]any{"inventory_reference": "sha256:" + strings.Repeat("0", 64)}
	build := func(t *testing.T, bytesForCall int64, presentation json.RawMessage) (EvidenceAcquisition, ObservationArchive) {
		t.Helper()
		acq := v4TestAcquisition(nil, v4TestProfile())
		obs := v4ObservedAcquisition(acq, evidencetools.RootedOperationCensusTool, "det-0001", arguments, payload)
		call := v4ExecutedCall(obs)
		call.Bytes = bytesForCall
		acq.Passes[0].Calls = []AcquisitionCall{call}
		acq.Calls = 1
		acq.SourceBytes = call.Bytes
		acq.ObservationRefs = []ReachabilityObservationRef{acquisitionObservationRef(obs)}
		archive, bound, err := BuildAcquisitionArchive(acq, []RecordedObservation{obs})
		if err != nil {
			t.Fatalf("build archive: %v", err)
		}
		archive.Payloads[obs.DataSHA256] = append(json.RawMessage(nil), presentation...)
		return bound, archive
	}

	t.Run("indented table bytes are compared canonically", func(t *testing.T) {
		var indented bytes.Buffer
		if err := json.Indent(&indented, compact, "", "  "); err != nil {
			t.Fatal(err)
		}
		bound, archive := build(t, int64(len(compact)), json.RawMessage(indented.Bytes()))
		if err := ValidateAcquisitionArchive(bound, archive); err != nil {
			t.Fatalf("canonical operation bytes were rejected: %v", err)
		}
	})

	t.Run("non-canonical byte count is rejected", func(t *testing.T) {
		bound, archive := build(t, int64(len(compact))+1, compact)
		if err := ValidateAcquisitionArchive(bound, archive); err == nil ||
			!strings.Contains(err.Error(), "canonical resolved payload") {
			t.Fatalf("non-canonical operation byte count was admitted: %v", err)
		}
	})
}
