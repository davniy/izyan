package triage

import (
	"os"
	"testing"
)

// TestSupplementalAliasesDoNotSwapPrimaryOrMaterialBytes pins the Echo alias
// overlap: GO-2020-0017 shares GHSA/CVE aliases with the primary GHSA record.
// Primary adoption and exact material reads must still use the recorded owner.
func TestSupplementalAliasesDoNotSwapPrimaryOrMaterialBytes(t *testing.T) {
	primary, err := os.ReadFile("testdata/advisories/GHSA-w73w-5m7g-f7qc.json")
	if err != nil {
		t.Fatal(err)
	}
	supplemental, err := os.ReadFile("testdata/advisories/GO-2020-0017.json")
	if err != nil {
		t.Fatal(err)
	}
	primaryDigest := hashBytes(primary)
	supplementalDigest := hashBytes(supplemental)
	inputs := InvestigationInputs{
		Records: []CapturedRecord{
			{RecordID: "GHSA-w73w-5m7g-f7qc", Aliases: []string{"CVE-2020-26160"}, SHA256: primaryDigest, Size: int64(len(primary)), Raw: primary},
			{RecordID: "GO-2020-0017", Aliases: []string{"GHSA-w73w-5m7g-f7qc", "CVE-2020-26160"}, SHA256: supplementalDigest, Size: int64(len(supplemental)), Raw: supplemental},
		},
		SupplementalAdvisoryRelations: []SupplementalAdvisoryRelation{{
			PrimaryAdvisoryDigest: primaryDigest,
		}},
	}
	res := &Stage0Result{Input: FindingInput{Finding: Finding{
		Vulnerability: Vulnerability{IDs: []string{"CVE-2020-26160"}},
	}}}
	ok, err := AdoptPreparedAdvisory(res, inputs)
	if err != nil {
		t.Fatalf("adopt primary: %v", err)
	}
	if !ok || res.Advisory.SHA256 != primaryDigest {
		t.Fatalf("adopted advisory = %+v, want primary %s", res.Advisory, primaryDigest)
	}
	var supplementalMaterial CapturedMaterial
	for _, material := range inputs.Materials() {
		if material.RecordID == "GO-2020-0017" {
			supplementalMaterial = material
			break
		}
	}
	if supplementalMaterial.MaterialID == "" {
		t.Fatal("supplemental material is missing")
	}
	got, raw, ok := inputs.ResolveMaterial(supplementalMaterial.MaterialID)
	if !ok || got.RecordID != "GO-2020-0017" || hashBytes(raw) != supplementalDigest {
		t.Fatalf("supplemental material resolved to %s/%s, want GO-2020-0017/%s", got.RecordID, hashBytes(raw), supplementalDigest)
	}
}
