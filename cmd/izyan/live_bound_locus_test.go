package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	canonicaldomain "github.com/davniy/izyan/internal/domain"
	domain "github.com/davniy/izyan/internal/productb/domain"
	triage "github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/vulnerability"
)

const (
	echoLocusPrimaryID      = "GHSA-w73w-5m7g-f7qc"
	echoLocusSupplementalID = "GO-2020-0017"
	echoLocusFindingID      = "CVE-2020-26160"
	echoLocusModule         = "github.com/dgrijalva/jwt-go"
	echoLocusSymbol         = "MapClaims.VerifyAudience"
	echoLocusReceiver       = "MapClaims"
	echoLocusMember         = "VerifyAudience"
	echoLocusRuleset        = "live-bound-locus-test-ruleset"
	echoLocusSnapshot       = "echo-locus-snapshot"
)

type liveLocusManifestRecord struct {
	RecordID string   `json:"record_id"`
	Aliases  []string `json:"aliases,omitempty"`
	Path     string   `json:"path"`
	SHA256   string   `json:"sha256"`
	Source   string   `json:"source,omitempty"`
}

type liveLocusManifest struct {
	SchemaVersion                 string                                `json:"schema_version"`
	Records                       []liveLocusManifestRecord             `json:"records,omitempty"`
	Requirements                  []triage.PrerequisiteRequirement      `json:"requirements,omitempty"`
	SupplementalAdvisoryRelations []triage.SupplementalAdvisoryRelation `json:"supplemental_advisory_relations,omitempty"`
}

func liveLocusDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func readEchoLocusAdvisories(t *testing.T) ([]byte, []byte) {
	t.Helper()
	root := filepath.Join("..", "..", "internal", "productb", "triage", "testdata", "advisories")
	primary, err := os.ReadFile(filepath.Join(root, echoLocusPrimaryID+".json"))
	if err != nil {
		t.Fatalf("read archived %s: %v", echoLocusPrimaryID, err)
	}
	supplemental, err := os.ReadFile(filepath.Join(root, echoLocusSupplementalID+".json"))
	if err != nil {
		t.Fatalf("read archived %s: %v", echoLocusSupplementalID, err)
	}
	if got := liveLocusDigest(primary); got != "66e92b28a3efacec0d1a6d77d3180d6b250ecbcb296a1a59c155df482293afa9" {
		t.Fatalf("archived primary digest changed: %s", got)
	}
	if got := liveLocusDigest(supplemental); got != "d5dd2d641233c3b5015b37e62fe7577b852ab13f448e33abacaa606f9c8a54f8" {
		t.Fatalf("archived supplemental digest changed: %s", got)
	}
	return primary, supplemental
}

// echoLocusContract is the typed advisory-grounded contract the reviewed
// descriptor carries. The ground quote and digest are recomputed from the
// archived GHSA bytes; no proposal or certificate value participates.
func echoLocusContract(t *testing.T, primary []byte) *canonicaldomain.DefectSemanticsContract {
	t.Helper()
	check := canonicaldomain.SymbolRef{Package: echoLocusModule, Symbol: echoLocusSymbol}
	advisory, err := vulnerability.ParseAdvisoryDoc(primary)
	if err != nil {
		t.Fatalf("parse archived %s: %v", echoLocusPrimaryID, err)
	}
	text := canonicaldomain.CheckMechanismText(*advisory)
	if strings.TrimSpace(text) == "" {
		t.Fatal("archived GHSA carries no mechanism text")
	}
	const quote = "Because the type assertion fails"
	if !strings.Contains(text, quote) {
		t.Fatalf("mechanism text does not carry the reviewed invocation quote %q: %s", quote, text)
	}
	return &canonicaldomain.DefectSemanticsContract{
		Mode:         canonicaldomain.DefectSemanticsDefectiveCheck,
		RecordID:     echoLocusPrimaryID,
		RecordDigest: "sha256:" + liveLocusDigest(primary),
		Check:        check,
		Grounds: []canonicaldomain.DefectSemanticsGround{{
			Claim:          canonicaldomain.SemanticsGroundAdvisoryInvocation,
			EvidenceID:     canonicaldomain.EvidenceID("record:" + echoLocusPrimaryID),
			EvidenceKind:   canonicaldomain.EvidenceAdvisory,
			EvidenceDigest: canonicaldomain.EvidenceContentDigest(text),
			Quote:          quote,
			Symbol:         &check,
		}},
	}
}

func echoLocusRequirement(t *testing.T, primary []byte) triage.PrerequisiteRequirement {
	t.Helper()
	index := 0
	return triage.PrerequisiteRequirement{
		Kind:               triage.PrerequisiteRequirementOperation,
		Branch:             "jwt-default-claims",
		Subject:            echoLocusModule + "." + echoLocusSymbol,
		Package:            echoLocusModule,
		Symbol:             echoLocusSymbol,
		Receiver:           echoLocusReceiver,
		Operation:          echoLocusMember,
		AffectedEntry:      "affected[0]",
		AffectedEntryIndex: &index,
		Descriptor: &triage.ReviewedRequirementDescriptor{
			ID:              "echo-ghsa-w73w-5m7g-f7qc-mapclaims-verifyaudience",
			Author:          "reviewed",
			Source:          "archived advisory",
			Locator:         echoLocusSupplementalID + "#affected[0].ecosystem_specific.imports[0].symbols[0]",
			DefectSemantics: echoLocusContract(t, primary),
		},
	}
}

func echoLocusRelation(primary, supplemental []byte) triage.SupplementalAdvisoryRelation {
	return triage.SupplementalAdvisoryRelation{
		SchemaVersion:              triage.SupplementalAdvisoryRelationSchemaVersion,
		PrimaryAdvisoryDigest:      liveLocusDigest(primary),
		PrimaryAffectedEntry:       "affected[0]",
		PrimaryEntryIndex:          0,
		SupplementalAdvisoryDigest: liveLocusDigest(supplemental),
		SupplementalAffectedEntry:  "affected[0]",
		SupplementalEntryIndex:     0,
		ImportIndex:                0,
		SymbolIndex:                0,
		Package:                    echoLocusModule,
		Receiver:                   echoLocusReceiver,
		Member:                     echoLocusMember,
	}
}

// writeEchoLocusManifest archives the two tracked advisory files beside a
// strict investigation-inputs.v1 manifest. It returns the manifest path and
// the two records' bytes; the manifest itself is the only input surface the
// run reads.
func writeEchoLocusManifest(t *testing.T, primary, supplemental []byte,
	requirement triage.PrerequisiteRequirement, relation triage.SupplementalAdvisoryRelation) string {
	t.Helper()
	dir := t.TempDir()
	primaryName := echoLocusPrimaryID + ".json"
	supplementalName := echoLocusSupplementalID + ".json"
	if err := os.WriteFile(filepath.Join(dir, primaryName), primary, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, supplementalName), supplemental, 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := liveLocusManifest{
		SchemaVersion: triage.InvestigationInputsSchemaVersion,
		Records: []liveLocusManifestRecord{
			{
				RecordID: echoLocusPrimaryID,
				Aliases:  []string{echoLocusFindingID, echoLocusSupplementalID},
				Path:     primaryName,
				SHA256:   liveLocusDigest(primary),
				Source:   "archived-advisory",
			},
			{
				RecordID: echoLocusSupplementalID,
				Aliases:  []string{echoLocusFindingID, echoLocusPrimaryID},
				Path:     supplementalName,
				SHA256:   liveLocusDigest(supplemental),
				Source:   "archived-advisory",
			},
		},
		Requirements:                  []triage.PrerequisiteRequirement{requirement},
		SupplementalAdvisoryRelations: []triage.SupplementalAdvisoryRelation{relation},
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "investigation-inputs.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func echoLocusBuildTarget() *domain.ProductTarget {
	return &domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
		Source: domain.ProductTargetSourceOperatorDeclared,
		Scope:  domain.ProductTargetScopeOperator,
	}
}

// echoLocusStage0 builds the pinned Stage 0 identity around the loaded
// investigation set: snapshot/build materials, the frozen GHSA record and
// the selected affected dependency (jwt-go, never Echo's product version).
func echoLocusStage0(t *testing.T, inputs triage.InvestigationInputs, primary []byte) triage.Stage0Result {
	t.Helper()
	buildTarget := echoLocusBuildTarget()
	profileValue := triage.NewTriageProfile(triage.TriageProfile{
		ID: "echo-middleware-source", Kind: triage.TriageProfileSource, Source: "library-source",
	})
	inputs.Profile = &profileValue
	inputs.BuildTarget = buildTarget
	snapshot := triage.SnapshotManifest{
		SchemaVersion: triage.SnapshotSchemaVersion,
		FindingID:     "echo-locus-capability",
		Repository:    "example.org/labstack/echo",
		ContentHash:   echoLocusSnapshot,
	}
	materials := triage.MaterialSet{
		PackageBuild: &domain.BuildContext{
			GOOS: "linux", GOARCH: "amd64", CGOEnabled: false, ContentHash: echoLocusSnapshot,
		},
		ModuleGraph: &triage.ModuleGraph{
			Source: "go list -m all", Complete: true,
			Modules: []triage.ModuleVersion{
				{Path: "github.com/labstack/echo/v4", Version: "v4.1.16"},
				{Path: echoLocusModule, Version: "v3.2.0+incompatible"},
			},
		},
	}
	finding := triage.FindingInput{
		Finding: triage.Finding{
			SchemaVersion: triage.FindingSchemaVersion,
			FindingID:     "echo-locus-capability",
			Vulnerability: triage.Vulnerability{IDs: []string{echoLocusFindingID}},
			Component:     triage.Component{Package: "github.com/labstack/echo/v4", Version: "v4.1.16"},
			Target:        triage.Target{Repository: "example.org/labstack/echo", Revision: "fdacff0d93d54e8065ac7f5072041146f054a201"},
		},
		Raw: []byte("echo bound mandatory locus fixture"),
	}
	finding.SHA256 = liveLocusDigest(finding.Raw)
	s0 := triage.Stage0Result{
		Input:         finding,
		Snapshot:      snapshot,
		Materials:     materials,
		Investigation: inputs,
		Advisory: vulnerability.FrozenAdvisory{
			SchemaVersion: vulnerability.FrozenAdvisorySchemaVersion,
			ID:            echoLocusPrimaryID,
			ResolvedID:    echoLocusPrimaryID,
			SHA256:        liveLocusDigest(primary),
			Size:          int64(len(primary)),
		},
	}
	dependency, err := triage.BindDependencyApplicability(triage.DependencyApplicabilityInput{
		Snapshot:     snapshot,
		Materials:    materials,
		Advisory:     s0.Advisory,
		AdvisoryRaw:  primary,
		RequestedIDs: []string{echoLocusFindingID},
		BuildContext: materials.PackageBuild,
	})
	if err != nil {
		t.Fatalf("bind dependency applicability: %v", err)
	}
	if dependency.Result != triage.DependencyRangeInRange ||
		dependency.ModulePath != echoLocusModule || dependency.ObservedVersion != "v3.2.0+incompatible" {
		t.Fatalf("selected affected dependency = %+v", dependency)
	}
	s0.Dependency = &dependency
	return s0
}

func loadEchoLocusStage0(t *testing.T, manifestPath string, primary []byte) (triage.Stage0Result, triage.InvestigationInputs) {
	t.Helper()
	inputs, err := triage.LoadInvestigationInputs(manifestPath)
	if err != nil {
		t.Fatalf("load investigation inputs: %v", err)
	}
	return echoLocusStage0(t, inputs, primary), inputs
}

func liveLocusCondition(t *testing.T, caps triage.ProposalCapabilities) (triage.CatalogCondition, bool) {
	t.Helper()
	for _, condition := range caps.Conditions {
		if condition.AllowsFalsifierKind(triage.FalsifierLocusFunctionAbsent) {
			return condition, true
		}
	}
	return triage.CatalogCondition{}, false
}

func TestLiveBoundLocusCapability(t *testing.T) {
	primary, supplemental := readEchoLocusAdvisories(t)
	relation := echoLocusRelation(primary, supplemental)
	requirement := echoLocusRequirement(t, primary)
	manifest := writeEchoLocusManifest(t, primary, supplemental, requirement, relation)

	t.Run("valid relation advertises resolves and admits the same locus", func(t *testing.T) {
		s0, _ := loadEchoLocusStage0(t, manifest, primary)
		catalog, binding, caps, source, locus := liveFalsifierContract(&s0, nil, "", echoLocusRuleset)
		if locus == nil || locus.Scope.MeasuredBuildHash != s0.Materials.PrerequisiteBuildHash(s0.Snapshot.ContentHash) {
			t.Fatalf("missing measured locus binding: %+v", locus)
		}
		if catalog == nil {
			t.Fatalf("valid reviewed relation produced no condition catalog: caps=%+v", caps)
		}
		if !catalog.VerifyHash() {
			t.Fatal("projected catalog hash does not verify")
		}
		if caps.CatalogHash != catalog.CatalogHash || caps.UnavailableReason != "" {
			t.Fatalf("capabilities = %+v, catalog hash %s", caps, catalog.CatalogHash)
		}
		condition, ok := liveLocusCondition(t, caps)
		if !ok {
			t.Fatalf("capabilities advertise no locus condition: %+v", caps)
		}
		if len(condition.AllowedFalsifierKinds) != 1 || condition.AllowedFalsifierKinds[0] != triage.FalsifierLocusFunctionAbsent {
			t.Fatalf("advertised allowed kinds = %v", condition.AllowedFalsifierKinds)
		}
		if len(condition.Subjects) != 1 || condition.Subjects[0].Package != echoLocusModule || condition.Subjects[0].Symbol != echoLocusSymbol {
			t.Fatalf("advertised subjects = %+v", condition.Subjects)
		}
		catalogCondition, ok := catalog.Lookup(condition.ConditionID)
		if !ok || catalogCondition.ConditionID != condition.ConditionID {
			t.Fatalf("catalog does not expose the advertised condition %q", condition.ConditionID)
		}
		if binding.AdvisoryID != echoLocusPrimaryID || binding.AdvisoryDigest != liveLocusDigest(primary) || binding.ExpectedCatalogHash != catalog.CatalogHash {
			t.Fatalf("catalog binding = %+v", binding)
		}

		resolved, err := source.Resolve(context.Background(), triage.MandatoryConditionLookup{
			AdvisoryID:      echoLocusFindingID,
			Module:          echoLocusModule,
			ResolvedVersion: "v3.2.0+incompatible",
			SnapshotHash:    echoLocusSnapshot,
			Proposal: triage.FalsifierProposal{
				ConditionID: condition.ConditionID,
				Kind:        triage.FalsifierLocusFunctionAbsent,
			},
		})
		if err != nil {
			t.Fatalf("resolve advertised condition: %v", err)
		}
		if resolved.ID != condition.ConditionID || resolved.Kind != triage.FalsifierLocusFunctionAbsent {
			t.Fatalf("resolved condition = %+v, advertised = %+v", resolved, condition)
		}
		if len(resolved.ExpectedSubjects) != 1 || resolved.ExpectedSubjects[0].Package != echoLocusModule || resolved.ExpectedSubjects[0].Symbol != echoLocusSymbol {
			t.Fatalf("resolved subjects = %+v", resolved.ExpectedSubjects)
		}
		if resolved.RuleID != triage.MandatoryLocusConditionRuleID || resolved.RuleVersion != triage.MandatoryLocusConditionRuleVersion {
			t.Fatalf("resolved rule identity = %s/%s", resolved.RuleID, resolved.RuleVersion)
		}
		if resolved.DefectSemantics == nil || resolved.DefectSemantics.Check.Package != echoLocusModule || resolved.DefectSemantics.Check.Symbol != echoLocusSymbol {
			t.Fatalf("resolved contract = %+v", resolved.DefectSemantics)
		}

		proposal := triage.FalsifierProposal{
			ID: "fp-1", ClaimID: "c1",
			ConditionID:  condition.ConditionID,
			Kind:         triage.FalsifierLocusFunctionAbsent,
			Subjects:     []triage.FalsifierSubject{{Package: echoLocusModule, Symbol: echoLocusSymbol}},
			EvidenceRefs: []string{"ev-1"},
		}
		admission := triage.GateFalsifierProposals(catalog, binding, []triage.FalsifierProposal{proposal})
		if len(admission.Admitted) != 1 || len(admission.Rejected) != 0 {
			t.Fatalf("valid proposal admission = %+v", admission)
		}

		capabilityPrompt := triage.BuildPrompt(nil, true, caps)
		if !strings.Contains(capabilityPrompt, condition.ConditionID) ||
			!strings.Contains(capabilityPrompt, "`symbol-unreachability`") ||
			!strings.Contains(capabilityPrompt, "det:<observation-id>") {
			t.Fatalf("capability prompt does not advertise the locus workflow:\n%s", capabilityPrompt)
		}
	})

	t.Run("missing contract yields no admissible locus proposal", func(t *testing.T) {
		withoutContract := requirement
		descriptor := *requirement.Descriptor
		descriptor.DefectSemantics = nil
		withoutContract.Descriptor = &descriptor
		manifest := writeEchoLocusManifest(t, primary, supplemental, withoutContract, relation)
		s0, _ := loadEchoLocusStage0(t, manifest, primary)
		catalog, binding, caps, _, _ := liveFalsifierContract(&s0, nil, "", echoLocusRuleset)
		assertNoAdmissibleLocus(t, catalog, binding, caps)
	})

	t.Run("wrong receiver yields no admissible locus proposal", func(t *testing.T) {
		wrongRelation := relation
		wrongRelation.Receiver = "OtherClaims"
		manifest := writeEchoLocusManifest(t, primary, supplemental, requirement, wrongRelation)
		s0, _ := loadEchoLocusStage0(t, manifest, primary)
		catalog, binding, caps, _, _ := liveFalsifierContract(&s0, nil, "", echoLocusRuleset)
		assertNoAdmissibleLocus(t, catalog, binding, caps)
	})

	t.Run("wrong original entry yields no admissible locus proposal", func(t *testing.T) {
		wrongRequirement := requirement
		wrongRelation := relation
		index := 1
		wrongRequirement.AffectedEntry = "affected[1]"
		wrongRequirement.AffectedEntryIndex = &index
		wrongRelation.PrimaryAffectedEntry = "affected[1]"
		wrongRelation.PrimaryEntryIndex = 1
		manifest := writeEchoLocusManifest(t, primary, supplemental, wrongRequirement, wrongRelation)
		s0, _ := loadEchoLocusStage0(t, manifest, primary)
		catalog, binding, caps, _, _ := liveFalsifierContract(&s0, nil, "", echoLocusRuleset)
		assertNoAdmissibleLocus(t, catalog, binding, caps)
	})

	t.Run("stale supplied catalog is never replaced", func(t *testing.T) {
		s0, _ := loadEchoLocusStage0(t, manifest, primary)
		validCatalog, validBinding, _, _, _ := liveFalsifierContract(&s0, nil, "", echoLocusRuleset)
		if validCatalog == nil {
			t.Fatal("fixture did not produce a valid catalog")
		}
		staleHash := strings.Repeat("0", 64)
		catalog, binding, caps, _, _ := liveFalsifierContract(&s0, validCatalog, staleHash, echoLocusRuleset)
		if catalog != validCatalog {
			t.Fatal("stale supplied catalog was replaced instead of retained")
		}
		if binding == validBinding {
			t.Fatal("stale supplied catalog binding was silently replaced")
		}
		if binding.ExpectedCatalogHash != staleHash {
			t.Fatalf("binding did not retain the supplied stale pin: %+v", binding)
		}
		assertNoAdmissibleLocus(t, catalog, binding, caps)
	})

	t.Run("foreign supplied catalog is never replaced", func(t *testing.T) {
		s0, _ := loadEchoLocusStage0(t, manifest, primary)
		validCatalog, _, _, _, _ := liveFalsifierContract(&s0, nil, "", echoLocusRuleset)
		if validCatalog == nil {
			t.Fatal("fixture did not produce a valid catalog")
		}
		foreign := *validCatalog
		foreign.AdvisoryID = "CVE-9999-0001"
		foreign.Sign()
		catalog, binding, caps, _, _ := liveFalsifierContract(&s0, &foreign, foreign.CatalogHash, echoLocusRuleset)
		if catalog != &foreign {
			t.Fatal("foreign supplied catalog was replaced instead of retained")
		}
		assertNoAdmissibleLocus(t, catalog, binding, caps)
	})

	t.Run("missing supplemental bytes yields no admissible locus proposal", func(t *testing.T) {
		inputs, err := triage.LoadInvestigationInputs(manifest)
		if err != nil {
			t.Fatalf("load investigation inputs: %v", err)
		}
		var primaryOnly []triage.CapturedRecord
		for _, record := range inputs.Records {
			if record.RecordID != echoLocusSupplementalID {
				primaryOnly = append(primaryOnly, record)
			}
		}
		if len(primaryOnly) == len(inputs.Records) {
			t.Fatal("fixture did not capture the supplemental advisory")
		}
		inputs.Records = primaryOnly
		s0 := echoLocusStage0(t, inputs, primary)
		catalog, binding, caps, _, _ := liveFalsifierContract(&s0, nil, "", echoLocusRuleset)
		assertNoAdmissibleLocus(t, catalog, binding, caps)
	})
}

// assertNoAdmissibleLocus pins the fail-closed shape shared by every negative
// case: nothing is advertised, and a proposal naming any locus condition is
// rejected by the gate instead of reaching the verifier.
func assertNoAdmissibleLocus(t *testing.T, catalog *triage.ConditionCatalog, binding triage.CatalogBinding, caps triage.ProposalCapabilities) {
	t.Helper()
	if _, ok := liveLocusCondition(t, caps); ok {
		t.Fatalf("capabilities advertise a locus condition: %+v", caps)
	}
	proposal := triage.FalsifierProposal{
		ID: "fp-negative", ClaimID: "c1",
		ConditionID:  "cond-unadmitted-locus",
		Kind:         triage.FalsifierLocusFunctionAbsent,
		Subjects:     []triage.FalsifierSubject{{Package: echoLocusModule, Symbol: echoLocusSymbol}},
		EvidenceRefs: []string{"ev-1"},
	}
	admission := triage.GateFalsifierProposals(catalog, binding, []triage.FalsifierProposal{proposal})
	if len(admission.Admitted) != 0 || len(admission.Rejected) != 1 {
		t.Fatalf("negative locus proposal admission = %+v", admission)
	}
	if admission.Rejected[0].Basis != triage.BasisUnsupported || admission.Rejected[0].Status != triage.FalsifierUnknown {
		t.Fatalf("negative locus rejection = %+v", admission.Rejected[0])
	}
}
