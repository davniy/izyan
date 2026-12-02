package triage

import (
	"context"
	"strconv"
	"strings"
	"testing"

	canonicaldomain "github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/productb/affected"
	domain "github.com/davniy/izyan/internal/productb/domain"
	"github.com/davniy/izyan/internal/productb/vulnerability"
)

const (
	proofOverrideModule          = "example.org/lib"
	proofOverrideCheckSymbol     = "MapClaims.VerifyAudience"
	proofOverridePipeline        = "MapClaims.Valid"
	proofOverrideAdvisoryID      = "GO-TEST-0001"
	proofOverrideForeignID       = "GO-TEST-FOREIGN"
	proofOverrideFixLocator      = "patch:proof-override"
	proofOverrideFixQuote        = `m.VerifyAudience("", false)`
	proofOverrideInvocationQuote = "MapClaims.VerifyAudience is called with req set to false"
	proofOverrideOmissionQuote   = "MapClaims.VerifyAudience is omitted from MapClaims.Valid."
)

const (
	proofOverrideDefectiveDetails = "MapClaims.VerifyAudience is called with req set to false, which bypasses audience verification."
	proofOverrideOmittedDetails   = "MapClaims.VerifyAudience is omitted from MapClaims.Valid."
)

const proofOverrideAdvisoryTemplate = `{
  "schema_version": "1.3.1",
  "id": "GO-TEST-0001",
  "aliases": ["CVE-TEST-0001"],
  "summary": "Authorization bypass in example.org/lib",
  "details": "__DETAILS__",
  "affected": [
    {
      "package": {"name": "example.org/lib", "ecosystem": "Go"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0"}]}],
      "ecosystem_specific": {"imports": [{"path": "example.org/lib", "symbols": ["MapClaims.VerifyAudience"]}]}
    },
    {
      "package": {"name": "example.org/lib/other", "ecosystem": "Go"},
      "ecosystem_specific": {"imports": [{"path": "example.org/lib/other", "symbols": ["Other.VerifyAudience", "Other.ValidateAudience"]}]}
    }
  ]
}`

func proofOverrideDefectiveAdvisory() []byte {
	return []byte(strings.Replace(proofOverrideAdvisoryTemplate, "__DETAILS__", proofOverrideDefectiveDetails, 1))
}

func proofOverrideOmittedAdvisory() []byte {
	// The omission site must itself be a structured declaration: omission
	// prose and the fix caller are no longer allowed to establish it.
	raw := strings.Replace(proofOverrideAdvisoryTemplate, `"symbols": ["MapClaims.VerifyAudience"]`,
		`"symbols": ["MapClaims.VerifyAudience", "MapClaims.Valid"]`, 1)
	return []byte(strings.Replace(raw, "__DETAILS__", proofOverrideOmittedDetails, 1))
}

func proofOverrideOmittedProsePipelineAdvisory() []byte {
	// The omission sentence and the fix both point at MapClaims.Valid, but
	// the affected entry does not declare it as a structured symbol.
	return []byte(strings.Replace(proofOverrideAdvisoryTemplate, "__DETAILS__", proofOverrideOmittedDetails, 1))
}

func proofOverrideOmittedTwoSiteAdvisory() []byte {
	// Both candidate omission sites are listed; only a reviewed relation can
	// select the exact check/site pair.
	raw := strings.Replace(proofOverrideAdvisoryTemplate, `"symbols": ["MapClaims.VerifyAudience"]`,
		`"symbols": ["MapClaims.VerifyAudience", "MapClaims.Valid", "MapClaims.Other"]`, 1)
	return []byte(strings.Replace(raw, "__DETAILS__", proofOverrideOmittedDetails, 1))
}

func proofOverrideTwoSymbolAdvisory() []byte {
	// Both symbols are listed on the selected entry; only the reviewed
	// mechanism can select the necessary one.
	raw := strings.Replace(proofOverrideAdvisoryTemplate, `"symbols": ["MapClaims.VerifyAudience"]`,
		`"symbols": ["MapClaims.VerifyAudience", "Other.VerifyAudience"]`, 1)
	return []byte(strings.Replace(raw, "__DETAILS__", proofOverrideDefectiveDetails, 1))
}

const proofOverrideProseOnlyAdvisoryTemplate = `{
  "schema_version": "1.3.1",
  "id": "GO-TEST-0001",
  "aliases": ["CVE-TEST-0001"],
  "summary": "Authorization bypass in example.org/lib",
  "details": "__DETAILS__",
  "affected": [
    {
      "package": {"name": "example.org/lib", "ecosystem": "Go"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0"}]}]
    }
  ]
}`

func proofOverrideProseOnlyAdvisory() []byte {
	return []byte(strings.Replace(proofOverrideProseOnlyAdvisoryTemplate, "__DETAILS__", proofOverrideDefectiveDetails, 1))
}

const proofOverrideSupplementalPrimaryTemplate = `{
  "schema_version": "1.3.1",
  "id": "GO-TEST-0001",
  "aliases": ["CVE-TEST-0001"],
  "summary": "Authorization bypass in example.org/lib",
  "details": "__DETAILS__",
  "affected": [
    {
      "package": {"name": "example.org/lib", "ecosystem": "Go"},
      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0"}]}]
    }
  ]
}`

func proofOverrideSupplementalPrimary() []byte {
	return []byte(strings.Replace(proofOverrideSupplementalPrimaryTemplate, "__DETAILS__", proofOverrideDefectiveDetails, 1))
}

const proofOverrideSupplementalJSON = `{
  "schema_version": "1.3.1",
  "id": "GO-TEST-SUPPLEMENTAL",
  "summary": "Supplemental advisory declaring the exact affected symbol",
  "details": "MapClaims.VerifyAudience is called with req set to false.",
  "affected": [
    {
      "package": {"name": "example.org/lib", "ecosystem": "Go"},
      "ecosystem_specific": {"imports": [{"path": "example.org/lib", "symbols": ["MapClaims.VerifyAudience"]}]}
    }
  ]
}`

const proofOverrideForeignJSON = `{
  "schema_version": "1.3.1",
  "id": "GO-TEST-FOREIGN",
  "details": "A different advisory record that must never ground this condition."
}`

const proofOverrideFixRaw = `diff --git a/claims.go b/claims.go
--- a/claims.go
+++ b/claims.go
@@ -10,6 +10,7 @@ func (m MapClaims) Valid() error {
 	if m == nil {
 		return nil
 	}
+    m.VerifyAudience("", false)
 	return m.VerifyExpiresAt(now, false)
 }
`

func proofOverrideCheck() canonicaldomain.SymbolRef {
	return canonicaldomain.SymbolRef{Package: proofOverrideModule, Symbol: proofOverrideCheckSymbol}
}

func proofOverridePipelineRef() canonicaldomain.SymbolRef {
	return canonicaldomain.SymbolRef{Package: proofOverrideModule, Symbol: proofOverridePipeline}
}

func proofOverridePipelineRefPtr() *canonicaldomain.SymbolRef {
	ref := proofOverridePipelineRef()
	return &ref
}

func proofOverrideMechanismText(t *testing.T, raw []byte) string {
	t.Helper()
	v, err := vulnerability.ParseAdvisoryDoc(raw)
	if err != nil {
		t.Fatalf("parse advisory: %v", err)
	}
	text := canonicaldomain.CheckMechanismText(*v)
	if strings.TrimSpace(text) == "" {
		t.Fatal("advisory carries no mechanism text")
	}
	return text
}

func proofOverrideBuildTarget() *domain.ProductTarget {
	return &domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64",
		Source: domain.ProductTargetSourceOperatorDeclared,
		Scope:  domain.ProductTargetScopeOperator,
	}
}

func proofOverrideEffectiveBuildHash() string {
	return evidencetools.TargetBuildHash(proofOverrideBuildTarget())
}

func proofOverrideRequirement(index int, packagePath, symbol, locator string) PrerequisiteRequirement {
	return PrerequisiteRequirement{
		Kind:               PrerequisiteRequirementOperation,
		Branch:             "reviewed:" + symbol,
		Subject:            packagePath + "." + symbol,
		Package:            packagePath,
		Symbol:             symbol,
		Provenance:         PrerequisiteRequirementReviewed,
		AffectedEntry:      "affected[" + strconv.Itoa(index) + "]",
		AffectedEntryIndex: &index,
		Descriptor: &ReviewedRequirementDescriptor{
			ID: "proof-override-fixture", Source: "advisory", Locator: locator,
		},
	}
}

func proofOverrideCheckRequirement(index int) PrerequisiteRequirement {
	return proofOverrideRequirement(index, proofOverrideModule, proofOverrideCheckSymbol,
		"affected["+strconv.Itoa(index)+"].ecosystem_specific.imports[0].symbols[0]")
}

func proofOverridePipelineRequirement(index int) PrerequisiteRequirement {
	return proofOverrideRequirement(index, proofOverrideModule, proofOverridePipeline,
		"affected["+strconv.Itoa(index)+"].reviewed.omission_site")
}

type proofOverrideStage0Input struct {
	advisory     []byte
	fixRaw       []byte
	supplemental []CapturedRecord
	relations    []SupplementalAdvisoryRelation
	requirements []PrerequisiteRequirement
}

func proofOverrideStage0(t *testing.T, advisory, fixRaw []byte, requirements ...PrerequisiteRequirement) Stage0Result {
	t.Helper()
	return proofOverrideStage0From(t, proofOverrideStage0Input{
		advisory: advisory, fixRaw: fixRaw, requirements: requirements,
	})
}

func proofOverrideStage0From(t *testing.T, in proofOverrideStage0Input) Stage0Result {
	t.Helper()
	advisory := in.advisory
	foreign := []byte(proofOverrideForeignJSON)
	advisoryDigest := hashBytes(advisory)
	foreignDigest := hashBytes(foreign)
	snapshotHash := hashBytes([]byte("proof-override-snapshot"))
	profileValue := NewTriageProfile(TriageProfile{
		ID: "proof-override-profile", Kind: TriageProfileSource, Source: "test",
	})
	profile := &profileValue
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion,
			FindingID:     "proof-override-finding",
			Vulnerability: Vulnerability{IDs: []string{proofOverrideAdvisoryID}},
			Component:     Component{Package: proofOverrideModule, Version: "v1.0.0"},
			Target:        Target{Repository: "example.org/product", Revision: "deadbeef"},
		},
		Raw: []byte("proof override binding fixture"),
	}
	finding.SHA256 = hashBytes(finding.Raw)
	records := []CapturedRecord{
		{RecordID: proofOverrideAdvisoryID, Aliases: []string{"CVE-TEST-0001"}, SHA256: advisoryDigest, Size: int64(len(advisory)), Raw: advisory},
		{RecordID: proofOverrideForeignID, SHA256: foreignDigest, Size: int64(len(foreign)), Raw: foreign},
	}
	records = append(records, in.supplemental...)
	var fixes []CapturedFix
	if len(in.fixRaw) > 0 {
		fixes = append(fixes, CapturedFix{
			RecordID: proofOverrideAdvisoryID, RecordSHA256: advisoryDigest,
			Locator: proofOverrideFixLocator, Outcome: CapturedFixCaptured,
			SHA256: hashBytes(in.fixRaw), Size: int64(len(in.fixRaw)), Raw: in.fixRaw,
		})
	}
	s0 := Stage0Result{
		Input:    finding,
		Snapshot: SnapshotManifest{ContentHash: snapshotHash},
		Materials: MaterialSet{PackageBuild: &domain.BuildContext{
			GOOS: "linux", GOARCH: "amd64", ContentHash: snapshotHash,
		}},
		Advisory: vulnerability.FrozenAdvisory{
			ID: proofOverrideAdvisoryID, ResolvedID: proofOverrideAdvisoryID,
			SHA256: advisoryDigest, Size: int64(len(advisory)),
		},
		Investigation: InvestigationInputs{
			Records: records, Fixes: fixes, Profile: profile, Requirements: in.requirements,
			SupplementalAdvisoryRelations: in.relations,
			BuildTarget:                   proofOverrideBuildTarget(),
		},
	}
	if err := EnsureRequirementBinding(&s0); err != nil {
		t.Fatalf("derive requirement binding: %v", err)
	}
	return s0
}

func proofOverrideRequirementHash(t *testing.T, s0 Stage0Result, index int, symbol string) string {
	t.Helper()
	hashes := proofOverrideRequirementHashes(t, s0, index, symbol)
	return hashes[0]
}

func proofOverrideRequirementHashes(t *testing.T, s0 Stage0Result, index int, symbol string) []string {
	t.Helper()
	binding := s0.Investigation.RequirementBinding
	if binding == nil {
		t.Fatal("stage0 carries no requirement binding")
	}
	var hashes []string
	for _, requirement := range binding.Requirements {
		if requirement.AffectedEntryIndex != nil && *requirement.AffectedEntryIndex == index &&
			requirement.Symbol == symbol {
			hashes = append(hashes, CanonicalPrerequisiteRequirementHash(requirement))
		}
	}
	if len(hashes) == 0 {
		t.Fatalf("requirement for affected[%d] %s not found", index, symbol)
	}
	return hashes
}

func proofOverrideRequirementByHash(t *testing.T, s0 Stage0Result, hash string) PrerequisiteRequirement {
	t.Helper()
	binding := s0.Investigation.RequirementBinding
	if binding == nil {
		t.Fatal("stage0 carries no requirement binding")
	}
	for _, requirement := range binding.Requirements {
		if CanonicalPrerequisiteRequirementHash(requirement) == hash {
			return requirement
		}
	}
	t.Fatalf("requirement hash %s not found", hash)
	return PrerequisiteRequirement{}
}

func proofOverrideSupplementalStage0(t *testing.T, primary, supplemental []byte,
	requirements ...PrerequisiteRequirement) (Stage0Result, SupplementalAdvisoryRelation) {
	t.Helper()
	relation := SupplementalAdvisoryRelation{
		SchemaVersion:         SupplementalAdvisoryRelationSchemaVersion,
		PrimaryAdvisoryDigest: hashBytes(primary),
		PrimaryAffectedEntry:  "affected[0]", PrimaryEntryIndex: 0,
		SupplementalAdvisoryDigest: hashBytes(supplemental),
		SupplementalAffectedEntry:  "affected[0]", SupplementalEntryIndex: 0,
		ImportIndex: 0, SymbolIndex: 0,
		Package: proofOverrideModule, Receiver: "MapClaims", Member: "VerifyAudience",
	}
	s0 := proofOverrideStage0From(t, proofOverrideStage0Input{
		advisory:     primary,
		requirements: requirements,
		supplemental: []CapturedRecord{{
			RecordID: "GO-TEST-SUPPLEMENTAL", SHA256: relation.SupplementalAdvisoryDigest,
			Size: int64(len(supplemental)), Raw: supplemental,
		}},
		relations: []SupplementalAdvisoryRelation{relation},
	})
	return s0, relation
}

func proofOverrideDefectiveContract(t *testing.T, advisory []byte) *canonicaldomain.DefectSemanticsContract {
	t.Helper()
	check := proofOverrideCheck()
	mechanismText := proofOverrideMechanismText(t, advisory)
	return &canonicaldomain.DefectSemanticsContract{
		Mode:               canonicaldomain.DefectSemanticsDefectiveCheck,
		RecordID:           proofOverrideAdvisoryID,
		RecordDigest:       "sha256:" + hashBytes(advisory),
		Check:              check,
		TriggerConditionID: canonicaldomain.ConditionID("C-CHECK-TRIGGER"),
		Trigger: &canonicaldomain.CheckTriggerSpec{
			Operation: check,
			Argument:  canonicaldomain.CheckArgumentPredicate{Name: "req", Index: 0, Value: "false"},
			Payload: canonicaldomain.CheckPayloadPredicate{
				ReceiverField: "aud", Shapes: []string{"array"}, ExcludedShapes: []string{"string"},
			},
		},
		Grounds: []canonicaldomain.DefectSemanticsGround{{
			Claim:          canonicaldomain.SemanticsGroundAdvisoryInvocation,
			EvidenceID:     "record:" + proofOverrideAdvisoryID,
			EvidenceKind:   canonicaldomain.EvidenceAdvisory,
			EvidenceDigest: canonicaldomain.EvidenceContentDigest(mechanismText),
			Quote:          proofOverrideInvocationQuote,
			Symbol:         &check,
		}},
	}
}

func proofOverrideOmittedContract(t *testing.T, advisory, fixRaw []byte) *canonicaldomain.DefectSemanticsContract {
	t.Helper()
	check := proofOverrideCheck()
	pipeline := proofOverridePipelineRef()
	mechanismText := proofOverrideMechanismText(t, advisory)
	return &canonicaldomain.DefectSemanticsContract{
		Mode:         canonicaldomain.DefectSemanticsOmittedCheck,
		RecordID:     proofOverrideAdvisoryID,
		RecordDigest: "sha256:" + hashBytes(advisory),
		Check:        check,
		Pipeline:     &pipeline,
		Grounds: []canonicaldomain.DefectSemanticsGround{
			{
				Claim:          canonicaldomain.SemanticsGroundAdvisoryOmission,
				EvidenceID:     "record:" + proofOverrideAdvisoryID,
				EvidenceKind:   canonicaldomain.EvidenceAdvisory,
				EvidenceDigest: canonicaldomain.EvidenceContentDigest(mechanismText),
				Quote:          proofOverrideOmissionQuote,
				Symbol:         &check,
			},
			{
				Claim:          canonicaldomain.SemanticsGroundFixAddsInvocation,
				EvidenceID:     "fix:" + proofOverrideFixLocator,
				EvidenceKind:   canonicaldomain.EvidenceFixDiff,
				EvidenceDigest: canonicaldomain.EvidenceContentDigest(string(fixRaw)),
				Quote:          proofOverrideFixQuote,
				Symbol:         &check,
			},
		},
	}
}

func proofOverrideDefectiveContractFor(t *testing.T, advisory []byte, check canonicaldomain.SymbolRef,
	quote string) *canonicaldomain.DefectSemanticsContract {
	t.Helper()
	contract := proofOverrideDefectiveContract(t, advisory)
	contract.Check = check
	if contract.Trigger != nil {
		contract.Trigger.Operation = check
	}
	contract.Grounds[0].Symbol = &check
	contract.Grounds[0].Quote = quote
	return contract
}

func proofOverrideSealedAssessment(t *testing.T, s0 Stage0Result, role VerificationRole,
	session string) MandatoryConditionSealedAssessment {
	t.Helper()
	document := proofOverrideSealedDocument(t, s0, role, session)
	return MandatoryConditionSealedAssessment{
		FindingID:    s0.Investigation.RequirementBinding.FindingID,
		SnapshotHash: s0.Snapshot.ContentHash,
		Document:     document,
	}
}

func proofOverrideSealedDocument(t *testing.T, s0 Stage0Result, role VerificationRole,
	session string) AgentRoleAssessmentDocument {
	t.Helper()
	assessment := agentContractValidAssessment()
	assessment.FindingID = s0.Investigation.RequirementBinding.FindingID
	document := AgentRoleAssessmentDocument{
		SchemaVersion:  AgentRoleAssessmentSchemaVersion,
		RunID:          "proof-override-run",
		FindingID:      assessment.FindingID,
		SessionID:      session,
		Role:           SessionRoleInvestigator,
		Phase:          SessionPhaseInvestigation,
		AssessmentHash: CanonicalAgentAssessmentHash(assessment),
		Assessment:     assessment,
	}
	switch role {
	case VerificationRoleInvestigator:
	case VerificationRoleBlindReviewer:
		document.Role = SessionRoleReviewer
		document.Phase = SessionPhaseBlindReview
	default:
		t.Fatalf("unsupported verification role %q", role)
	}
	document.Hash = CanonicalAgentRoleAssessmentHash(document)
	if err := document.Validate(); err != nil {
		t.Fatalf("sealed assessment document: %v", err)
	}
	return document
}

func proofOverrideAssessments(t *testing.T, s0 Stage0Result,
	claims ...*MandatoryConditionClaimLookup) []MandatoryConditionSealedAssessment {
	t.Helper()
	var out []MandatoryConditionSealedAssessment
	for _, claim := range claims {
		out = append(out, proofOverrideSealedAssessment(t, s0, claim.Role, claim.SessionID))
	}
	return out
}

func proofOverrideClaim(role VerificationRole, session string) *MandatoryConditionClaimLookup {
	return &MandatoryConditionClaimLookup{ClaimID: "c1", Role: role, SessionID: session}
}

func proofOverrideReviewedSymbol(ref canonicaldomain.SymbolRef) MandatoryConditionReviewedSymbol {
	receiver, member := splitMandatoryConditionSymbol(ref.Symbol)
	return MandatoryConditionReviewedSymbol{Package: ref.Package, Receiver: receiver, Member: member}
}

func proofOverrideReviewedMechanism(t *testing.T, advisory []byte, index int,
	check canonicaldomain.SymbolRef, site *canonicaldomain.SymbolRef) *MandatoryConditionReviewedMechanism {
	t.Helper()
	mechanism := &MandatoryConditionReviewedMechanism{
		SchemaVersion:      MandatoryConditionReviewedMechanismSchemaVersion,
		AdvisoryDigest:     hashBytes(advisory),
		AffectedEntry:      "affected[" + strconv.Itoa(index) + "]",
		AffectedEntryIndex: index,
		Check:              proofOverrideReviewedSymbol(check),
		Descriptor: ReviewedRequirementDescriptor{
			ID: "proof-override-mechanism", Source: "reviewed", Locator: "advisory#mechanism",
		},
	}
	if site != nil {
		omissionSite := proofOverrideReviewedSymbol(*site)
		mechanism.OmissionSite = &omissionSite
	}
	if err := mechanism.Validate(); err != nil {
		t.Fatalf("reviewed mechanism: %v", err)
	}
	return mechanism
}

func TestProofOverrideMandatoryBinding(t *testing.T) {
	t.Run("valid binding carries requirement key scope material and claim identity", func(t *testing.T) {
		advisory := proofOverrideDefectiveAdvisory()
		s0 := proofOverrideStage0(t, advisory, nil, proofOverrideCheckRequirement(0))
		requirementHash := proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol)
		claim := proofOverrideClaim(VerificationRoleInvestigator, "session-investigator")
		otherClaim := proofOverrideClaim(VerificationRoleBlindReviewer, "session-reviewer")
		assessments := proofOverrideAssessments(t, s0, claim, otherClaim)
		binding, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
			Claim:              claim,
			Assessments:        assessments,
		})
		if err != nil {
			t.Fatalf("bind mandatory condition: %v", err)
		}
		if err := ValidateMandatoryConditionBinding(binding); err != nil {
			t.Fatalf("binding does not validate: %v", err)
		}
		if binding.ConditionID != MandatoryConditionID(binding.RequirementHash, binding.Key) {
			t.Fatalf("condition id is not derived from the requirement hash and key: %+v", binding)
		}
		if binding.RequirementHash != CanonicalPrerequisiteRequirementHash(binding.Requirement) {
			t.Fatal("binding requirement hash does not identify the canonical requirement")
		}
		if binding.Key.AffectedEntryIndex == nil || *binding.Key.AffectedEntryIndex != 0 ||
			binding.Key.AffectedEntry != "affected[0]" ||
			binding.Key.Premise != PrerequisitePremiseOperation ||
			binding.Key.Subject != proofOverrideModule+"."+proofOverrideCheckSymbol {
			t.Fatalf("binding key lost the exact requirement identity: %+v", binding.Key)
		}
		if binding.Scope.SnapshotHash != s0.Snapshot.ContentHash ||
			binding.Scope.MeasuredBuildHash != s0.Materials.PrerequisiteBuildHash(s0.Snapshot.ContentHash) ||
			binding.Scope.EffectiveBuildHash != proofOverrideEffectiveBuildHash() {
			t.Fatalf("binding scope lost the build identities: %+v", binding.Scope)
		}
		if binding.Scope.TargetIdentity != binding.Key.TargetIdentity ||
			binding.Scope.ProfileDigest != binding.Key.ProfileDigest ||
			binding.Scope.TargetIdentity == "" || binding.Scope.ProfileDigest == "" {
			t.Fatalf("binding scope target/profile does not match the key: %+v key=%+v", binding.Scope, binding.Key)
		}
		if binding.RootIdentity == "" {
			t.Fatal("binding carries no root identity")
		}
		if binding.Material.RecordID != proofOverrideAdvisoryID ||
			binding.Material.Digest != hashBytes(advisory) ||
			binding.Material.Size != int64(len(advisory)) {
			t.Fatalf("binding material reference is not the exact advisory: %+v", binding.Material)
		}
		if binding.DefectSemantics.RecordID != proofOverrideAdvisoryID ||
			binding.DefectSemantics.RecordDigest != "sha256:"+hashBytes(advisory) {
			t.Fatalf("binding contract is not pinned to the exact advisory record: %+v", binding.DefectSemantics)
		}
		if binding.Fix != nil {
			t.Fatalf("advisory-only binding invented a fix: %+v", binding.Fix)
		}
		if binding.Locus != proofOverrideCheck() {
			t.Fatalf("binding locus = %+v, want the exact check", binding.Locus)
		}
		if binding.Claim == nil || binding.Claim.ClaimID != claim.ClaimID ||
			binding.Claim.Owner.Role != claim.Role || binding.Claim.Owner.SessionID != claim.SessionID ||
			binding.Claim.Provenance != MandatoryConditionClaimProvenance {
			t.Fatalf("binding lost the qualified claim identity: %+v", binding.Claim)
		}
		if binding.Claim.Owner.AssessmentHash != assessments[0].Document.AssessmentHash {
			t.Fatalf("binding claim assessment hash was not derived from the sealed document: %+v", binding.Claim.Owner)
		}

		if claim.ClaimID != otherClaim.ClaimID {
			t.Fatal("fixture does not exercise the same local claim id")
		}
		if claim.Role == otherClaim.Role || claim.SessionID == otherClaim.SessionID {
			t.Fatal("fixture claim selectors are not distinct")
		}
		if err := (MandatoryConditionClaim{ClaimID: "c1"}).Validate(); err == nil {
			t.Fatal("claim id without role/session/assessment was accepted")
		}
		replayed, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
			Claim:              otherClaim,
			Assessments:        assessments,
		})
		if err != nil {
			t.Fatalf("bind with the reviewer claim: %v", err)
		}
		if binding.Hash == replayed.Hash {
			t.Fatal("two role/session/assessment claim identities produced one binding identity")
		}
		if binding.ConditionID != replayed.ConditionID {
			t.Fatal("claim identity changed the requirement/key condition identity")
		}
	})

	t.Run("locator authority without semantics is not an invocation necessity binding", func(t *testing.T) {
		advisory := proofOverrideDefectiveAdvisory()
		s0 := proofOverrideStage0(t, advisory, nil, proofOverrideCheckRequirement(0))
		requirementHash := proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol)
		witness := operationCensusWitnessInput{
			FindingID:          s0.Investigation.RequirementBinding.FindingID,
			SnapshotHash:       s0.Snapshot.ContentHash,
			AdvisoryDigest:     s0.Investigation.RequirementBinding.PrimaryAdvisoryDigest,
			AdvisoryRaw:        advisory,
			RequirementBinding: s0.Investigation.RequirementBinding,
			Requirements:       s0.Investigation.RequirementBinding.Requirements,
			Context:            context.Background(),
		}
		locatorBinding, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
		})
		if err != nil {
			t.Fatalf("bind locator witness: %v", err)
		}
		if err := operationAuthorityGrounded(witness, affected.ReleasePackageScopeBinding{}, locatorBinding.Key); err != nil {
			t.Fatalf("reviewed locator did not ground the operation: %v", err)
		}
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    nil,
		}); err == nil || !strings.Contains(err.Error(), "locator alone") {
			t.Fatalf("locator-only condition was admitted: %v", err)
		}
	})

	t.Run("omitted check binds the omission site not the missing function", func(t *testing.T) {
		advisory := proofOverrideOmittedAdvisory()
		fixRaw := []byte(proofOverrideFixRaw)
		s0 := proofOverrideStage0(t, advisory, fixRaw,
			proofOverrideCheckRequirement(0),
			proofOverridePipelineRequirement(0),
		)
		contract := proofOverrideOmittedContract(t, advisory, fixRaw)
		if _, err := canonicaldomain.RequireDeadnessPremise(contract, []domain.SymbolRef{proofOverrideCheck()}); err == nil {
			t.Fatal("the missing check's own deadness satisfied the OMITTED_CHECK premise")
		}
		if _, err := canonicaldomain.RequireDeadnessPremise(contract, []domain.SymbolRef{proofOverridePipelineRef()}); err != nil {
			t.Fatalf("the omission site did not satisfy the OMITTED_CHECK premise: %v", err)
		}
		pipelineHash := proofOverrideRequirementHash(t, s0, 0, proofOverridePipeline)
		mechanism := proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), proofOverridePipelineRefPtr())
		binding, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    pipelineHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  mechanism,
		})
		if err != nil {
			t.Fatalf("bind omission site: %v", err)
		}
		if binding.Locus != proofOverridePipelineRef() {
			t.Fatalf("omitted-check binding locus = %+v, want the omission site", binding.Locus)
		}
		if binding.Fix == nil || binding.Fix.Locator != proofOverrideFixLocator ||
			binding.Fix.Digest != hashBytes(fixRaw) ||
			binding.Fix.RecordDigest != hashBytes(advisory) {
			t.Fatalf("omitted-check binding lost the exact fix reference: %+v", binding.Fix)
		}
		missingFunctionHash := proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    missingFunctionHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  mechanism,
		}); err == nil {
			t.Fatal("OMITTED_CHECK bound to the missing function instead of the omission site")
		}
	})

	t.Run("foreign record is rejected", func(t *testing.T) {
		advisory := proofOverrideDefectiveAdvisory()
		foreign := []byte(proofOverrideForeignJSON)
		s0 := proofOverrideStage0(t, advisory, nil, proofOverrideCheckRequirement(0))
		requirementHash := proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol)
		contract := proofOverrideDefectiveContract(t, advisory)
		contract.RecordID = proofOverrideForeignID
		contract.RecordDigest = "sha256:" + hashBytes(foreign)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
		}); err == nil || !strings.Contains(err.Error(), "foreign record") {
			t.Fatalf("foreign record was admitted: %v", err)
		}
	})

	t.Run("neighboring affected entry cannot borrow the first entry's declaration", func(t *testing.T) {
		advisory := proofOverrideDefectiveAdvisory()
		s0 := proofOverrideStage0(t, advisory, nil,
			proofOverrideCheckRequirement(0),
			proofOverrideCheckRequirement(1),
		)
		contract := proofOverrideDefectiveContract(t, advisory)
		firstHash := proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol)
		secondHash := proofOverrideRequirementHash(t, s0, 1, proofOverrideCheckSymbol)
		if firstHash == secondHash {
			t.Fatal("neighboring affected entries produced the same canonical requirement hash")
		}
		first, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    firstHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
		})
		if err != nil {
			t.Fatalf("bind affected[0]: %v", err)
		}
		if first.Key.AffectedEntryIndex == nil || *first.Key.AffectedEntryIndex != 0 {
			t.Fatalf("binding lost the original affected index: %+v", first.Key)
		}
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    secondHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 1, proofOverrideCheck(), nil),
		}); err == nil || !strings.Contains(err.Error(), "does not declare the exact check") {
			t.Fatalf("borrowed declaration from the neighboring affected entry was admitted: %v", err)
		}
		tampered := first
		index := 1
		tampered.Key.AffectedEntry = "affected[1]"
		tampered.Key.AffectedEntryIndex = &index
		tampered.Hash = CanonicalMandatoryConditionBindingHash(tampered)
		if err := ValidateMandatoryConditionBinding(tampered); err == nil {
			t.Fatal("a binding key moved to the neighboring affected entry validated")
		}
	})

	proofOverrideExactDeclarationBindingCases(t)
}

func proofOverrideExactDeclarationBindingCases(t *testing.T) {
	t.Run("valid exact declaration binding is admitted", func(t *testing.T) {
		advisory := proofOverrideDefectiveAdvisory()
		s0 := proofOverrideStage0(t, advisory, nil, proofOverrideCheckRequirement(0))
		requirementHash := proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol)
		binding, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
		})
		if err != nil {
			t.Fatalf("bind the exact advisory declaration: %v", err)
		}
		if binding.Locus != proofOverrideCheck() {
			t.Fatalf("binding locus = %+v, want the exact check %+v", binding.Locus, proofOverrideCheck())
		}
		if binding.DefectSemantics.Check != proofOverrideCheck() {
			t.Fatalf("binding check = %+v, want the exact check", binding.DefectSemantics.Check)
		}
		if binding.DefectSemantics.Trigger != nil || binding.DefectSemantics.TriggerConditionID != "" {
			t.Fatalf("necessity-only binding retained a trigger: %+v", binding.DefectSemantics)
		}
	})

	t.Run("wrong receiver structured symbol is rejected", func(t *testing.T) {
		advisory := proofOverrideDefectiveAdvisory()
		wrong := canonicaldomain.SymbolRef{Package: proofOverrideModule, Symbol: "Other.VerifyAudience"}
		requirement := proofOverrideRequirement(0, wrong.Package, wrong.Symbol, "affected[0].reviewed.operation")
		s0 := proofOverrideStage0(t, advisory, nil, requirement)
		requirementHash := proofOverrideRequirementHash(t, s0, 0, wrong.Symbol)
		contract := proofOverrideDefectiveContractFor(t, advisory, wrong, proofOverrideInvocationQuote)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, wrong, nil),
		}); err == nil || !strings.Contains(err.Error(), "does not declare the exact check") {
			t.Fatalf("a wrong receiver was grounded without a structured declaration: %v", err)
		}
	})

	t.Run("wrong package structured symbol is rejected", func(t *testing.T) {
		advisory := proofOverrideDefectiveAdvisory()
		wrong := canonicaldomain.SymbolRef{Package: "example.org/lib/other", Symbol: "Other.ValidateAudience"}
		requirement := proofOverrideRequirement(0, wrong.Package, wrong.Symbol, "affected[0].reviewed.operation")
		s0 := proofOverrideStage0(t, advisory, nil, requirement)
		requirementHash := proofOverrideRequirementHash(t, s0, 0, wrong.Symbol)
		contract := proofOverrideDefectiveContractFor(t, advisory, wrong, proofOverrideInvocationQuote)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, wrong, nil),
		}); err == nil || !strings.Contains(err.Error(), "does not declare the exact check") {
			t.Fatalf("a wrong package was grounded without a structured declaration: %v", err)
		}
	})

	t.Run("listed symbol is not necessity without the reviewed mechanism", func(t *testing.T) {
		advisory := proofOverrideTwoSymbolAdvisory()
		checkRequirement := proofOverrideCheckRequirement(0)
		otherRequirement := proofOverrideRequirement(0, proofOverrideModule, "Other.VerifyAudience", "reviewed:other")
		s0 := proofOverrideStage0(t, advisory, nil, checkRequirement, otherRequirement)
		mechanism := proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol),
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
			ReviewedMechanism:  mechanism,
		}); err != nil {
			t.Fatalf("bind the reviewed mechanism: %v", err)
		}
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol),
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
		}); err == nil || !strings.Contains(err.Error(), "requires a reviewed mechanism") {
			t.Fatalf("raw listed-symbol membership admitted necessity: %v", err)
		}
		other := canonicaldomain.SymbolRef{Package: proofOverrideModule, Symbol: "Other.VerifyAudience"}
		otherRequirementHash := proofOverrideRequirementHashes(t, s0, 0, other.Symbol)[0]
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    otherRequirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContractFor(t, advisory, other, proofOverrideInvocationQuote),
			ReviewedMechanism:  mechanism,
		}); err == nil || !strings.Contains(err.Error(), "reviewed mechanism names check") {
			t.Fatalf("a second listed symbol was admitted without its reviewed mechanism: %v", err)
		}
	})

	t.Run("prose-only advisory without a structured symbol is rejected", func(t *testing.T) {
		advisory := proofOverrideProseOnlyAdvisory()
		s0 := proofOverrideStage0(t, advisory, nil, proofOverrideCheckRequirement(0))
		requirementHash := proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol)
		contract := proofOverrideDefectiveContract(t, advisory)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
		}); err == nil || !strings.Contains(err.Error(), "no structured symbol") {
			t.Fatalf("prose-only advisory created a mandatory condition: %v", err)
		}
	})

	t.Run("reviewed check/site pair rejects another listed omission site", func(t *testing.T) {
		advisory := proofOverrideOmittedTwoSiteAdvisory()
		fixRaw := []byte(proofOverrideFixRaw)
		wrongPipeline := canonicaldomain.SymbolRef{Package: proofOverrideModule, Symbol: "MapClaims.Other"}
		s0 := proofOverrideStage0(t, advisory, fixRaw,
			proofOverrideCheckRequirement(0),
			proofOverrideRequirement(0, wrongPipeline.Package, wrongPipeline.Symbol, "affected[0].reviewed.omission_site"),
		)
		requirementHash := proofOverrideRequirementHash(t, s0, 0, wrongPipeline.Symbol)
		contract := proofOverrideOmittedContract(t, advisory, fixRaw)
		contract.Pipeline = &wrongPipeline
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), proofOverridePipelineRefPtr()),
		}); err == nil || !strings.Contains(err.Error(), "reviewed mechanism names omission site") {
			t.Fatalf("a proposed pipeline overrode the reviewed check/site pair: %v", err)
		}
	})

	t.Run("prose and fix text cannot supply a missing structured pipeline", func(t *testing.T) {
		advisory := proofOverrideOmittedProsePipelineAdvisory()
		fixRaw := []byte(proofOverrideFixRaw)
		s0 := proofOverrideStage0(t, advisory, fixRaw,
			proofOverrideCheckRequirement(0),
			proofOverridePipelineRequirement(0),
		)
		requirementHash := proofOverrideRequirementHash(t, s0, 0, proofOverridePipeline)
		contract := proofOverrideOmittedContract(t, advisory, fixRaw)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), proofOverridePipelineRefPtr()),
		}); err == nil || !strings.Contains(err.Error(), "does not declare the exact check") {
			t.Fatalf("prose/fix-only omission site created a mandatory condition: %v", err)
		}
	})

	t.Run("reviewed check/site pair selects the exact listed omission site", func(t *testing.T) {
		advisory := proofOverrideOmittedTwoSiteAdvisory()
		fixRaw := []byte(proofOverrideFixRaw)
		s0 := proofOverrideStage0(t, advisory, fixRaw,
			proofOverrideCheckRequirement(0),
			proofOverridePipelineRequirement(0),
		)
		requirementHash := proofOverrideRequirementHash(t, s0, 0, proofOverridePipeline)
		contract := proofOverrideOmittedContract(t, advisory, fixRaw)
		binding, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), proofOverridePipelineRefPtr()),
		})
		if err != nil {
			t.Fatalf("bind the exact omission site: %v", err)
		}
		if binding.Locus != proofOverridePipelineRef() {
			t.Fatalf("binding locus = %+v, want the exact omission site %+v", binding.Locus, proofOverridePipelineRef())
		}
		if binding.DefectSemantics.Pipeline == nil || *binding.DefectSemantics.Pipeline != proofOverridePipelineRef() {
			t.Fatalf("binding pipeline = %+v, want the exact omission site", binding.DefectSemantics.Pipeline)
		}
		if binding.Requirement.Package != proofOverrideModule || binding.Requirement.Symbol != proofOverridePipeline {
			t.Fatalf("binding requirement = %s.%s, want the exact omission site",
				binding.Requirement.Package, binding.Requirement.Symbol)
		}
	})

	proofOverrideProvenanceAndAmbiguityCases(t)
	proofOverrideSupplementalAdvisoryCases(t)
}

func proofOverrideProvenanceAndAmbiguityCases(t *testing.T) {
	t.Run("canonical self-omission alias is rejected", func(t *testing.T) {
		contract := proofOverrideOmittedContract(t, proofOverrideOmittedAdvisory(), []byte(proofOverrideFixRaw))
		contract.Check = canonicaldomain.SymbolRef{
			Package: " " + proofOverrideModule,
			Symbol:  proofOverrideCheckSymbol + " ",
		}
		site := canonicaldomain.SymbolRef{Package: proofOverrideModule, Symbol: proofOverrideCheckSymbol}
		contract.Pipeline = &site
		if err := validateMandatoryConditionContractShape(*contract); err == nil ||
			!strings.Contains(err.Error(), "omission site is the missing check itself") {
			t.Fatalf("a whitespace alias bypassed the self-omission guard: %v", err)
		}
	})

	t.Run("disagreeing pinned build declarations are rejected", func(t *testing.T) {
		advisory := proofOverrideDefectiveAdvisory()
		s0 := proofOverrideStage0(t, advisory, nil, proofOverrideCheckRequirement(0))
		conflicting := proofOverrideBuildTarget()
		conflicting.GOOS = "windows"
		s0.BuildTarget = conflicting
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol),
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
		}); err == nil || !strings.Contains(err.Error(), "build declarations disagree") {
			t.Fatalf("disagreeing pinned builds were pooled into one identity: %v", err)
		}
	})

	t.Run("claim must resolve inside the sealed document", func(t *testing.T) {
		advisory := proofOverrideDefectiveAdvisory()
		s0 := proofOverrideStage0(t, advisory, nil, proofOverrideCheckRequirement(0))
		sealed := proofOverrideSealedAssessment(t, s0, VerificationRoleInvestigator, "session-investigator")
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol),
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
			Claim:              &MandatoryConditionClaimLookup{ClaimID: "c2", Role: VerificationRoleInvestigator, SessionID: "session-investigator"},
			Assessments:        []MandatoryConditionSealedAssessment{sealed},
		}); err == nil || !strings.Contains(err.Error(), "declared 0 times") {
			t.Fatalf("a claim absent from the sealed document was admitted: %v", err)
		}
		tampered := sealed
		tampered.Document.Assessment.Claims[0].Statement = "tampered statement"
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol),
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
			Claim:              &MandatoryConditionClaimLookup{ClaimID: "c1", Role: VerificationRoleInvestigator, SessionID: "session-investigator"},
			Assessments:        []MandatoryConditionSealedAssessment{tampered},
		}); err == nil || !strings.Contains(err.Error(), "does not match the embedded assessment") {
			t.Fatalf("a tampered sealed document was admitted: %v", err)
		}
	})

	t.Run("value supplemental relation cannot admit a pointer requirement", func(t *testing.T) {
		primary := proofOverrideSupplementalPrimary()
		supplemental := []byte(proofOverrideSupplementalJSON)
		valueRequirement := proofOverrideRequirement(0, proofOverrideModule, proofOverrideCheckSymbol, "reviewed:value")
		valueRequirement.Branch = "reviewed:value"
		pointerRequirement := valueRequirement
		pointerRequirement.Branch = "reviewed:pointer"
		pointerRequirement.Receiver = "*MapClaims"
		pointerRequirement.Operation = "VerifyAudience"
		pointerRequirement.Descriptor = &ReviewedRequirementDescriptor{
			ID: "proof-override-pointer", Source: "reviewed", Locator: "reviewed:pointer",
		}
		s0, _ := proofOverrideSupplementalStage0(t, primary, supplemental, valueRequirement, pointerRequirement)
		var valueHash, pointerHash string
		for _, hash := range proofOverrideRequirementHashes(t, s0, 0, proofOverrideCheckSymbol) {
			requirement := proofOverrideRequirementByHash(t, s0, hash)
			switch {
			case requirement.Receiver == "":
				valueHash = hash
			case requirement.Receiver == "*MapClaims":
				pointerHash = hash
			}
		}
		if valueHash == "" || pointerHash == "" {
			t.Fatalf("fixture did not produce value and pointer requirements: %+v", s0.Investigation.RequirementBinding.Requirements)
		}
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    valueHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, primary),
		}); err != nil {
			t.Fatalf("value supplemental relation was rejected: %v", err)
		}
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    pointerHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, primary),
		}); err == nil || !strings.Contains(err.Error(), "pointer requirement") {
			t.Fatalf("a value supplemental relation admitted a pointer requirement: %v", err)
		}
	})

	t.Run("unrelated ambiguous plan key does not reject the selected binding", func(t *testing.T) {
		advisory := proofOverrideTwoSymbolAdvisory()
		selected := proofOverrideCheckRequirement(0)
		firstOther := proofOverrideRequirement(0, proofOverrideModule, "Other.VerifyAudience", "reviewed:other:a")
		firstOther.Branch = "reviewed:other:a"
		firstOther.Descriptor = &ReviewedRequirementDescriptor{ID: "other-a", Source: "reviewed", Locator: "reviewed:other:a"}
		secondOther := firstOther
		secondOther.Branch = "reviewed:other:b"
		secondOther.Descriptor = &ReviewedRequirementDescriptor{ID: "other-b", Source: "reviewed", Locator: "reviewed:other:b"}
		s0 := proofOverrideStage0(t, advisory, nil, selected, firstOther, secondOther)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol),
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, advisory),
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, proofOverrideCheck(), nil),
		}); err != nil {
			t.Fatalf("an unrelated ambiguous plan key rejected the selected binding: %v", err)
		}
		other := canonicaldomain.SymbolRef{Package: proofOverrideModule, Symbol: "Other.VerifyAudience"}
		var ambiguousHash string
		for _, hash := range proofOverrideRequirementHashes(t, s0, 0, other.Symbol) {
			requirement := proofOverrideRequirementByHash(t, s0, hash)
			if requirement.Provenance == PrerequisiteRequirementReviewed {
				ambiguousHash = hash
				break
			}
		}
		if ambiguousHash == "" {
			t.Fatal("fixture did not produce an ambiguous reviewed requirement")
		}
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    ambiguousHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContractFor(t, advisory, other, proofOverrideInvocationQuote),
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, advisory, 0, other, nil),
		}); err == nil || !strings.Contains(err.Error(), "ambiguous canonical requirements") {
			t.Fatalf("the selected ambiguous plan key was admitted: %v", err)
		}
	})
}

func proofOverrideSupplementalAdvisoryCases(t *testing.T) {
	primary := proofOverrideSupplementalPrimary()
	supplemental := []byte(proofOverrideSupplementalJSON)
	exact := proofOverrideRequirement(0, proofOverrideModule, proofOverrideCheckSymbol,
		"supplemental:GO-TEST-SUPPLEMENTAL#MapClaims.VerifyAudience")

	t.Run("reviewed supplemental relation grounds its exact declaration", func(t *testing.T) {
		s0, relation := proofOverrideSupplementalStage0(t, primary, supplemental, exact)
		if relation.Package != proofOverrideModule || relation.Receiver != "MapClaims" || relation.Member != "VerifyAudience" {
			t.Fatalf("fixture relation is not the exact declaration: %+v", relation)
		}
		requirementHash := proofOverrideRequirementHash(t, s0, 0, proofOverrideCheckSymbol)
		binding, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    proofOverrideDefectiveContract(t, primary),
		})
		if err != nil {
			t.Fatalf("bind the reviewed supplemental declaration: %v", err)
		}
		if binding.Locus != proofOverrideCheck() {
			t.Fatalf("binding locus = %+v, want the supplemental declaration %+v", binding.Locus, proofOverrideCheck())
		}
	})

	t.Run("reviewed supplemental relation does not ground a different member", func(t *testing.T) {
		other := canonicaldomain.SymbolRef{Package: proofOverrideModule, Symbol: "MapClaims.ValidateAudience"}
		extra := proofOverrideRequirement(0, other.Package, other.Symbol, "supplemental:GO-TEST-SUPPLEMENTAL#MapClaims.ValidateAudience")
		s0, _ := proofOverrideSupplementalStage0(t, primary, supplemental, exact, extra)
		requirementHash := proofOverrideRequirementHash(t, s0, 0, other.Symbol)
		contract := proofOverrideDefectiveContractFor(t, primary, other, proofOverrideInvocationQuote)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, primary, 0, other, nil),
		}); err == nil || !strings.Contains(err.Error(), "no structured symbol or reviewed supplemental relation") {
			t.Fatalf("a supplemental relation grounded a different member: %v", err)
		}
	})

	t.Run("reviewed supplemental relation does not ground a different package", func(t *testing.T) {
		other := canonicaldomain.SymbolRef{Package: "example.org/lib/other", Symbol: "Other.ValidateAudience"}
		extra := proofOverrideRequirement(0, other.Package, other.Symbol, "supplemental:GO-TEST-SUPPLEMENTAL#Other.ValidateAudience")
		s0, _ := proofOverrideSupplementalStage0(t, primary, supplemental, exact, extra)
		requirementHash := proofOverrideRequirementHash(t, s0, 0, other.Symbol)
		contract := proofOverrideDefectiveContractFor(t, primary, other, proofOverrideInvocationQuote)
		if _, err := BindMandatoryCondition(MandatoryConditionBindingRequest{
			Stage0:             s0,
			RequirementHash:    requirementHash,
			EffectiveBuildHash: proofOverrideEffectiveBuildHash(),
			DefectSemantics:    contract,
			ReviewedMechanism:  proofOverrideReviewedMechanism(t, primary, 0, other, nil),
		}); err == nil || !strings.Contains(err.Error(), "no structured symbol or reviewed supplemental relation") {
			t.Fatalf("a supplemental relation grounded a different package: %v", err)
		}
	})
}
