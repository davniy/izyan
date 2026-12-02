package triage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/productb/affected"
)

const (
	syntheticRelationModule          = "example.test/jwt"
	syntheticRelationPrimaryID       = "GHSA-test-relation"
	syntheticRelationSupplementalID  = "GO-test-relation"
	syntheticRelationFindingID       = "CVE-2099-0001"
	syntheticRelationOperationSymbol = "MapClaims.VerifyAudience"
)

func syntheticRelationPrimary() []byte {
	return []byte(`{"id":"GHSA-test-relation","aliases":["CVE-2099-0001"],"affected":[` +
		`{"package":{"name":"example.test/jwt","ecosystem":"Go"}},` +
		`{"package":{"name":"example.test/jwt/v4","ecosystem":"Go"}}]}`)
}

func syntheticRelationSupplemental(symbol string) []byte {
	return []byte(`{"id":"GO-test-relation","aliases":["GHSA-test-relation","CVE-2099-0001"],"affected":[` +
		`{"package":{"name":"example.test/jwt","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.test/jwt","symbols":["` + symbol + `"]}]}},` +
		`{"package":{"name":"example.test/jwt/v4","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.test/jwt/v4","symbols":["MapClaims.VerifyAudience"]}]}}]}`)
}

func syntheticRelationRecords(t *testing.T, supplemental []byte) (CapturedRecord, CapturedRecord) {
	t.Helper()
	primary := syntheticRelationPrimary()
	primaryRecord := CapturedRecord{
		RecordID: syntheticRelationPrimaryID,
		Aliases:  []string{syntheticRelationFindingID},
		SHA256:   hashBytes(primary),
		Size:     int64(len(primary)),
		Raw:      primary,
	}
	// The document aliases deliberately overlap the primary advisory. Only
	// the reviewed digest+role relation keeps it supplemental.
	supplementalRecord := CapturedRecord{
		RecordID: syntheticRelationSupplementalID,
		Aliases:  []string{syntheticRelationPrimaryID, syntheticRelationFindingID},
		SHA256:   hashBytes(supplemental),
		Size:     int64(len(supplemental)),
		Raw:      supplemental,
	}
	return primaryRecord, supplementalRecord
}

func syntheticRelation() SupplementalAdvisoryRelation {
	return SupplementalAdvisoryRelation{
		SchemaVersion:              SupplementalAdvisoryRelationSchemaVersion,
		PrimaryAdvisoryDigest:      hashBytes(syntheticRelationPrimary()),
		PrimaryAffectedEntry:       "affected[0]",
		PrimaryEntryIndex:          0,
		SupplementalAdvisoryDigest: hashBytes(syntheticRelationSupplemental(syntheticRelationOperationSymbol)),
		SupplementalAffectedEntry:  "affected[0]",
		SupplementalEntryIndex:     0,
		ImportIndex:                0,
		SymbolIndex:                0,
		Package:                    syntheticRelationModule,
		Receiver:                   "MapClaims",
		Member:                     "VerifyAudience",
	}
}

func syntheticOperationRequirement(primaryDigest string) PrerequisiteRequirement {
	return PrerequisiteRequirement{
		AdvisoryDigest: primaryDigest,
		AffectedEntry:  "affected[0]",
		AffectedEntryIndex: func() *int {
			index := 0
			return &index
		}(),
		Branch:     "jwt-default-claims",
		Kind:       PrerequisiteRequirementOperation,
		Subject:    syntheticRelationModule + "." + syntheticRelationOperationSymbol,
		Package:    syntheticRelationModule,
		Symbol:     syntheticRelationOperationSymbol,
		Receiver:   "MapClaims",
		Operation:  "VerifyAudience",
		Provenance: PrerequisiteRequirementReviewed,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "synthetic-relation", Source: "supplemental advisory", Locator: "GO-test-relation#affected[0]",
		},
	}
}

func syntheticRelationFinding(t *testing.T) FindingInput {
	t.Helper()
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion,
			FindingID:     "vex-supplemental-relation",
			Vulnerability: Vulnerability{IDs: []string{syntheticRelationFindingID}},
			Target:        Target{Repository: "/synthetic", Revision: "relation"},
		},
		Raw: []byte("synthetic supplemental relation"),
	}
	finding.SHA256 = hashBytes(finding.Raw)
	return finding
}

func syntheticRelationDerivationInput(t *testing.T, relation SupplementalAdvisoryRelation,
	requirement PrerequisiteRequirement, primaryRecord, supplementalRecord CapturedRecord) RequirementDerivationInput {
	t.Helper()
	primary := syntheticRelationPrimary()
	return RequirementDerivationInput{
		Finding:                       syntheticRelationFinding(t),
		AdvisoryRaw:                   primary,
		AdvisoryDigest:                hashBytes(primary),
		SnapshotHash:                  "synthetic-snapshot",
		RequestedTarget:               &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "synthetic-snapshot"},
		ReviewedDescriptors:           []PrerequisiteRequirement{requirement},
		SupplementalAdvisoryRelations: []SupplementalAdvisoryRelation{relation},
		SupplementalAdvisoryRecords:   []CapturedRecord{primaryRecord, supplementalRecord},
	}
}

func deriveSyntheticRelation(t *testing.T, relation SupplementalAdvisoryRelation,
	requirement PrerequisiteRequirement, primaryRecord, supplementalRecord CapturedRecord) PrerequisiteRequirementBinding {
	t.Helper()
	binding, err := DerivePrerequisiteRequirementBinding(
		syntheticRelationDerivationInput(t, relation, requirement, primaryRecord, supplementalRecord))
	if err != nil {
		t.Fatalf("derive supplemental relation binding: %v", err)
	}
	return binding
}

func syntheticOperationKey(t *testing.T, binding *PrerequisiteRequirementBinding) PrerequisiteKey {
	t.Helper()
	plan := BuildPrerequisitePlan(PrerequisitePlanInput{
		FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash,
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, AffectedEntry: "affected[0]",
		Target: binding.RequestedTarget, Profile: binding.Profile,
		Requirements: binding.Requirements, RequirementBinding: binding,
	})
	for _, key := range plan.Keys {
		if key.Premise == PrerequisitePremiseOperation {
			return key
		}
	}
	t.Fatal("operation premise key missing from the independent plan")
	return PrerequisiteKey{}
}

func syntheticRelationWitnessInput(binding *PrerequisiteRequirementBinding) operationCensusWitnessInput {
	return operationCensusWitnessInput{
		FindingID: binding.FindingID, SnapshotHash: binding.SnapshotHash,
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, AdvisoryEntry: "affected[0]",
		AdvisoryRaw: syntheticRelationPrimary(), Requirements: binding.Requirements,
		RequirementBinding: binding,
	}
}

func TestSupplementalAdvisoryRelationGroundsReviewedOperation(t *testing.T) {
	supplemental := syntheticRelationSupplemental(syntheticRelationOperationSymbol)
	primaryRecord, supplementalRecord := syntheticRelationRecords(t, supplemental)
	relation := syntheticRelation()
	requirement := syntheticOperationRequirement(relation.PrimaryAdvisoryDigest)
	binding := deriveSyntheticRelation(t, relation, requirement, primaryRecord, supplementalRecord)

	if len(binding.SupplementalAdvisoryRelations) != 1 {
		t.Fatalf("binding relations = %+v", binding.SupplementalAdvisoryRelations)
	}
	stored := binding.SupplementalAdvisoryRelations[0]
	if string(stored.Raw) != string(supplemental) {
		t.Fatalf("binding relation bytes were not taken from the captured record")
	}
	if err := ValidatePrerequisiteRequirementBinding(binding); err != nil {
		t.Fatalf("binding validation: %v", err)
	}
	key := syntheticOperationKey(t, &binding)
	if err := operationAuthorityGrounded(syntheticRelationWitnessInput(&binding),
		affected.ReleasePackageScopeBinding{}, key); err != nil {
		t.Fatalf("supplemental relation did not ground the reviewed operation: %v", err)
	}

	inputs := InvestigationInputs{
		Records:                       []CapturedRecord{primaryRecord, supplementalRecord},
		SupplementalAdvisoryRelations: []SupplementalAdvisoryRelation{relation},
	}
	if err := inputs.Validate(); err != nil {
		t.Fatalf("overlapping advisory aliases were not admitted by role: %v", err)
	}
	primary, ok := inputs.PrimaryCapturedRecord([]string{syntheticRelationFindingID})
	if !ok || primary.RecordID != syntheticRelationPrimaryID {
		t.Fatalf("primary selection = %+v, %t", primary, ok)
	}
	if advisory, ok := inputs.CapturedAdvisoryForIDs([]string{syntheticRelationFindingID}); !ok ||
		advisory.RecordID != syntheticRelationPrimaryID {
		t.Fatalf("advisory identity selection chose %+v, %t", advisory, ok)
	}
	metadataOnly := inputs
	metadataOnly.Records = []CapturedRecord{
		{RecordID: primaryRecord.RecordID, Aliases: primaryRecord.Aliases, SHA256: primaryRecord.SHA256, Size: primaryRecord.Size},
		{RecordID: supplementalRecord.RecordID, Aliases: supplementalRecord.Aliases, SHA256: supplementalRecord.SHA256, Size: supplementalRecord.Size},
	}
	primary, ok = metadataOnly.PrimaryCapturedRecord([]string{syntheticRelationFindingID})
	if !ok || primary.RecordID != syntheticRelationPrimaryID {
		t.Fatalf("metadata-only primary selection = %+v, %t", primary, ok)
	}
}

func TestSupplementalAdvisoryRelationRejectsMissingOrTamperedBytes(t *testing.T) {
	supplemental := syntheticRelationSupplemental(syntheticRelationOperationSymbol)
	primaryRecord, supplementalRecord := syntheticRelationRecords(t, supplemental)
	relation := syntheticRelation()
	requirement := syntheticOperationRequirement(relation.PrimaryAdvisoryDigest)

	t.Run("missing captured record", func(t *testing.T) {
		_, err := DerivePrerequisiteRequirementBinding(syntheticRelationDerivationInput(
			t, relation, requirement, primaryRecord, CapturedRecord{}))
		if err == nil || !strings.Contains(err.Error(), "no captured supplemental bytes") {
			t.Fatalf("missing supplemental record error = %v", err)
		}
	})

	t.Run("tampered captured bytes", func(t *testing.T) {
		tampered := supplementalRecord
		tampered.Raw = []byte(`{"id":"GO-test-relation","affected":[]}`)
		_, err := DerivePrerequisiteRequirementBinding(syntheticRelationDerivationInput(
			t, relation, requirement, primaryRecord, tampered))
		if err == nil || !(strings.Contains(err.Error(), "hash") || strings.Contains(err.Error(), "digest")) {
			t.Fatalf("tampered supplemental bytes error = %v", err)
		}
	})

	t.Run("tampered replay bytes", func(t *testing.T) {
		binding := deriveSyntheticRelation(t, relation, requirement, primaryRecord, supplementalRecord)
		binding.SupplementalAdvisoryRelations[0].Raw = append([]byte(nil), supplemental...)
		binding.SupplementalAdvisoryRelations[0].Raw[len(binding.SupplementalAdvisoryRelations[0].Raw)-2] ^= 0x01
		key := syntheticOperationKey(t, &binding)
		err := operationAuthorityGrounded(syntheticRelationWitnessInput(&binding),
			affected.ReleasePackageScopeBinding{}, key)
		if err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatalf("tampered replay bytes error = %v", err)
		}
	})
}

func TestSupplementalAdvisoryRelationRejectsWrongEntrySymbolAndReceiver(t *testing.T) {
	supplemental := syntheticRelationSupplemental(syntheticRelationOperationSymbol)
	primaryRecord, supplementalRecord := syntheticRelationRecords(t, supplemental)
	relation := syntheticRelation()
	requirement := syntheticOperationRequirement(relation.PrimaryAdvisoryDigest)

	t.Run("wrong entry", func(t *testing.T) {
		wrong := relation
		wrong.PrimaryEntryIndex = 1
		wrong.PrimaryAffectedEntry = "affected[1]"
		_, err := DerivePrerequisiteRequirementBinding(syntheticRelationDerivationInput(
			t, wrong, requirement, primaryRecord, supplementalRecord))
		if err == nil || !(strings.Contains(err.Error(), "grounds no reviewed") ||
			strings.Contains(err.Error(), "not owned")) {
			t.Fatalf("wrong entry error = %v", err)
		}
	})

	t.Run("wrong primary digest", func(t *testing.T) {
		wrong := relation
		wrong.PrimaryAdvisoryDigest = strings.Repeat("a", 64)
		_, err := DerivePrerequisiteRequirementBinding(syntheticRelationDerivationInput(
			t, wrong, requirement, primaryRecord, supplementalRecord))
		if err == nil || !strings.Contains(err.Error(), "different primary advisory") {
			t.Fatalf("wrong primary digest error = %v", err)
		}
	})

	t.Run("wrong supplemental entry", func(t *testing.T) {
		wrong := relation
		wrong.SupplementalEntryIndex = 1
		wrong.SupplementalAffectedEntry = "affected[1]"
		_, err := DerivePrerequisiteRequirementBinding(syntheticRelationDerivationInput(
			t, wrong, requirement, primaryRecord, supplementalRecord))
		if err == nil || !strings.Contains(err.Error(), "module") {
			t.Fatalf("wrong supplemental entry error = %v", err)
		}
	})

	t.Run("wrong import index", func(t *testing.T) {
		wrong := relation
		wrong.ImportIndex = 1
		_, err := DerivePrerequisiteRequirementBinding(syntheticRelationDerivationInput(
			t, wrong, requirement, primaryRecord, supplementalRecord))
		if err == nil || !strings.Contains(err.Error(), "no import") {
			t.Fatalf("wrong import index error = %v", err)
		}
	})

	t.Run("wrong symbol", func(t *testing.T) {
		wrongSupplemental := syntheticRelationSupplemental("MapClaims.Valid")
		primary, record := syntheticRelationRecords(t, wrongSupplemental)
		wrong := relation
		wrong.SupplementalAdvisoryDigest = hashBytes(wrongSupplemental)
		input := syntheticRelationDerivationInput(t, wrong, requirement, primary, record)
		_, err := DerivePrerequisiteRequirementBinding(input)
		if err == nil || !strings.Contains(err.Error(), "supplemental symbol") {
			t.Fatalf("wrong symbol error = %v", err)
		}
	})

	t.Run("pointer receiver requirement", func(t *testing.T) {
		pointer := requirement
		pointer.Receiver = "*MapClaims"
		pointer.Operation = "VerifyAudience"
		pointer.Symbol = "*MapClaims.VerifyAudience"
		_, err := DerivePrerequisiteRequirementBinding(syntheticRelationDerivationInput(
			t, relation, pointer, primaryRecord, supplementalRecord))
		if err == nil || !strings.Contains(err.Error(), "value-receiver") {
			t.Fatalf("pointer receiver error = %v", err)
		}
	})

	t.Run("pointer receiver relation", func(t *testing.T) {
		pointer := relation
		pointer.Receiver = "*MapClaims"
		if err := pointer.validate(); err == nil || !strings.Contains(err.Error(), "value-receiver") {
			t.Fatalf("pointer relation validation error = %v", err)
		}
	})
}

func TestSupplementalAdvisoryRelationRejectsAmbiguity(t *testing.T) {
	supplemental := syntheticRelationSupplemental(syntheticRelationOperationSymbol)
	primaryRecord, supplementalRecord := syntheticRelationRecords(t, supplemental)
	relation := syntheticRelation()
	requirement := syntheticOperationRequirement(relation.PrimaryAdvisoryDigest)

	t.Run("duplicate derived relation", func(t *testing.T) {
		input := syntheticRelationDerivationInput(t, relation, requirement, primaryRecord, supplementalRecord)
		input.SupplementalAdvisoryRelations = append(input.SupplementalAdvisoryRelations,
			input.SupplementalAdvisoryRelations[0])
		_, err := DerivePrerequisiteRequirementBinding(input)
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("duplicate relation error = %v", err)
		}
	})

	t.Run("role conflict", func(t *testing.T) {
		reversed := relation
		reversed.PrimaryAdvisoryDigest = relation.SupplementalAdvisoryDigest
		reversed.SupplementalAdvisoryDigest = relation.PrimaryAdvisoryDigest
		err := validateSupplementalRelationRoles([]SupplementalAdvisoryRelation{relation, reversed})
		if err == nil || !strings.Contains(err.Error(), "both primary and supplemental") {
			t.Fatalf("role conflict error = %v", err)
		}
	})

	t.Run("duplicate replay relation", func(t *testing.T) {
		binding := deriveSyntheticRelation(t, relation, requirement, primaryRecord, supplementalRecord)
		binding.SupplementalAdvisoryRelations = append(binding.SupplementalAdvisoryRelations,
			binding.SupplementalAdvisoryRelations[0])
		key := syntheticOperationKey(t, &binding)
		err := operationAuthorityGrounded(syntheticRelationWitnessInput(&binding),
			affected.ReleasePackageScopeBinding{}, key)
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("ambiguous replay relation error = %v", err)
		}
	})
}

func TestSupplementalAdvisoryRelationRejectedOnPrimaryStructuredEntry(t *testing.T) {
	structuredPrimary := []byte(`{"id":"GHSA-test-relation","affected":[` +
		`{"package":{"name":"example.test/jwt","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.test/jwt","symbols":["MapClaims.VerifyAudience"]}]}}]}`)
	supplemental := syntheticRelationSupplemental(syntheticRelationOperationSymbol)
	primaryRecord := CapturedRecord{
		RecordID: syntheticRelationPrimaryID, SHA256: hashBytes(structuredPrimary),
		Size: int64(len(structuredPrimary)), Raw: structuredPrimary,
	}
	supplementalRecord := CapturedRecord{
		RecordID: syntheticRelationSupplementalID, SHA256: hashBytes(supplemental),
		Size: int64(len(supplemental)), Raw: supplemental,
	}
	relation := syntheticRelation()
	relation.PrimaryAdvisoryDigest = hashBytes(structuredPrimary)
	// Keep the supplemental digest aligned with the synthetic document.
	requirement := syntheticOperationRequirement(relation.PrimaryAdvisoryDigest)
	input := syntheticRelationDerivationInput(t, relation, requirement, primaryRecord, supplementalRecord)
	input.AdvisoryRaw = structuredPrimary
	input.AdvisoryDigest = hashBytes(structuredPrimary)
	_, err := DerivePrerequisiteRequirementBinding(input)
	if err == nil || !strings.Contains(err.Error(), "structured symbol path") {
		t.Fatalf("primary-structured relation error = %v", err)
	}
}

func TestSupplementalAdvisoryRelationEnsureRequirementBinding(t *testing.T) {
	supplemental := syntheticRelationSupplemental(syntheticRelationOperationSymbol)
	primaryRecord, supplementalRecord := syntheticRelationRecords(t, supplemental)
	relation := syntheticRelation()
	requirement := syntheticOperationRequirement(relation.PrimaryAdvisoryDigest)
	recorded := deriveSyntheticRelation(t, relation, requirement, primaryRecord, supplementalRecord)

	s0 := Stage0Result{
		Input:    syntheticRelationFinding(t),
		Snapshot: SnapshotManifest{ContentHash: "synthetic-snapshot"},
		Investigation: InvestigationInputs{
			Records:                       []CapturedRecord{primaryRecord, supplementalRecord},
			SupplementalAdvisoryRelations: []SupplementalAdvisoryRelation{relation},
			RequirementBinding:            &recorded,
			Requirements:                  recorded.Requirements,
		},
	}
	s0.Advisory.SHA256 = primaryRecord.SHA256
	if err := EnsureRequirementBinding(&s0); err != nil {
		t.Fatalf("ensure requirement binding: %v", err)
	}
	if s0.Investigation.RequirementBinding == nil ||
		len(s0.Investigation.RequirementBinding.SupplementalAdvisoryRelations) != 1 {
		t.Fatalf("prepared binding did not carry the relation: %+v", s0.Investigation.RequirementBinding)
	}
	stored := s0.Investigation.RequirementBinding.SupplementalAdvisoryRelations[0]
	if string(stored.Raw) != string(supplemental) {
		t.Fatalf("prepared binding did not attach the captured supplemental bytes")
	}
	key := syntheticOperationKey(t, s0.Investigation.RequirementBinding)
	in := syntheticRelationWitnessInput(s0.Investigation.RequirementBinding)
	in.AdvisoryRaw = primaryRecord.Raw
	if err := operationAuthorityGrounded(in, affected.ReleasePackageScopeBinding{}, key); err != nil {
		t.Fatalf("prepared binding did not ground: %v", err)
	}
}

func TestSupplementalAdvisoryRelationPublicationRoundTrip(t *testing.T) {
	supplemental := syntheticRelationSupplemental(syntheticRelationOperationSymbol)
	primaryRecord, supplementalRecord := syntheticRelationRecords(t, supplemental)
	relation := syntheticRelation()
	requirement := syntheticOperationRequirement(relation.PrimaryAdvisoryDigest)
	binding := deriveSyntheticRelation(t, relation, requirement, primaryRecord, supplementalRecord)

	dir := t.TempDir()
	inputs := InvestigationInputs{
		Records:                       []CapturedRecord{primaryRecord, supplementalRecord},
		RequirementBinding:            &binding,
		Requirements:                  binding.Requirements,
		SupplementalAdvisoryRelations: []SupplementalAdvisoryRelation{relation},
	}
	if err := writeInvestigationArtifacts(context.Background(), dir, inputs); err != nil {
		t.Fatalf("write investigation artifacts: %v", err)
	}
	projection, err := ReadInvestigationProjection(dir)
	if err != nil {
		t.Fatalf("read projection: %v", err)
	}
	if projection == nil || projection.RequirementBinding == nil ||
		len(projection.RequirementBinding.SupplementalAdvisoryRelations) != 1 {
		t.Fatalf("projection did not carry the relation: %+v", projection)
	}
	loaded := projection.RequirementBinding.SupplementalAdvisoryRelations[0]
	if string(loaded.Raw) != string(supplemental) {
		t.Fatalf("projection did not restore archived supplemental bytes")
	}
	key := syntheticOperationKey(t, projection.RequirementBinding)
	if err := operationAuthorityGrounded(syntheticRelationWitnessInput(projection.RequirementBinding),
		affected.ReleasePackageScopeBinding{}, key); err != nil {
		t.Fatalf("replayed relation did not ground: %v", err)
	}

	// A blob that no longer hashes to the digest named by the relation is
	// rejected when the projection is read, not silently used.
	archivePath := filepath.Join(dir, "materials", relation.SupplementalAdvisoryDigest)
	if err := os.WriteFile(archivePath, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInvestigationProjection(dir); err == nil ||
		!strings.Contains(err.Error(), "drifted") {
		t.Fatalf("tampered archived supplemental material error = %v", err)
	}
}

func TestSupplementalRelationAbsentArtifactUnchanged(t *testing.T) {
	primary := syntheticRelationPrimary()
	primaryRecord, _ := syntheticRelationRecords(t, syntheticRelationSupplemental(syntheticRelationOperationSymbol))
	requirement := syntheticOperationRequirement(hashBytes(primary))
	input := RequirementDerivationInput{
		Finding:                     syntheticRelationFinding(t),
		AdvisoryRaw:                 primary,
		AdvisoryDigest:              hashBytes(primary),
		SnapshotHash:                "synthetic-snapshot",
		RequestedTarget:             &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "synthetic-snapshot"},
		ReviewedDescriptors:         []PrerequisiteRequirement{requirement},
		SupplementalAdvisoryRecords: []CapturedRecord{primaryRecord},
	}
	binding, err := DerivePrerequisiteRequirementBinding(input)
	if err != nil {
		t.Fatalf("derive historical binding: %v", err)
	}
	if len(binding.SupplementalAdvisoryRelations) != 0 {
		t.Fatalf("historical binding gained a relation: %+v", binding.SupplementalAdvisoryRelations)
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "supplemental_advisory_relations") {
		t.Fatalf("historical binding serialized the relation field: %s", raw)
	}
	if err := ValidatePrerequisiteRequirementBinding(binding); err != nil {
		t.Fatalf("historical binding validation: %v", err)
	}
	if got := CanonicalPrerequisiteRequirementBindingHash(binding); got != binding.Hash {
		t.Fatalf("historical binding hash drifted: %s != %s", got, binding.Hash)
	}
	key := syntheticOperationKey(t, &binding)
	if err := operationAuthorityGrounded(syntheticRelationWitnessInput(&binding),
		affected.ReleasePackageScopeBinding{}, key); err == nil {
		t.Fatal("historical binding without a supplemental relation grounded a symbol-less operation")
	}
}
