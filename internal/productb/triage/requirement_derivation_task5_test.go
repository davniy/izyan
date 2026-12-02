package triage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/evidencetools"
)

func requirementTestFinding(t *testing.T, id string) FindingInput {
	t.Helper()
	finding := FindingInput{
		Finding: Finding{
			SchemaVersion: FindingSchemaVersion,
			FindingID:     id,
			Vulnerability: Vulnerability{IDs: []string{"CVE-2099-0101"}},
			Target:        Target{Repository: "example", Revision: "rev"},
		},
		Raw: []byte(`{"finding_id":"` + id + `"}`),
	}
	finding.SHA256 = hashBytes(finding.Raw)
	return finding
}

func requirementTestProfile(t *testing.T, id string, kind TriageProfileKind, verified bool) TriageProfile {
	t.Helper()
	return NewTriageProfile(TriageProfile{
		ID: id, Kind: kind, Source: "operator-declared",
		ConfigurationDigest: "cfg-" + id, MaterialDigest: "material-" + id, Verified: verified,
	})
}

const requirementTestAdvisory = `{
  "id": "ADV-2099-0101",
  "affected": [
    {"package": {"name": "left-pad", "ecosystem": "npm"}},
    {"package": {"name": "example.com/mod", "ecosystem": "Go"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}],
     "ecosystem_specific": {"imports": [
       {"path": "example.com/mod", "symbols": ["Parse", "Parse"]},
       {"path": "example.com/mod/sub", "symbols": ["Read"]}
     ]}},
    {"package": {"name": "example.com/sibling", "ecosystem": "Go"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]}
  ]
}`

func TestRequirementDerivationPreservesEntriesAndCanonicalOrder(t *testing.T) {
	finding := requirementTestFinding(t, "vex-requirements")
	profile := requirementTestProfile(t, "source-default", TriageProfileSource, false)
	target := &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap-requirements", Profile: &profile}
	dependency := &DependencyApplicability{
		AffectedEntry: "affected[1]", ModulePath: "example.com/mod",
		Result: DependencyRangeInRange,
	}
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding:         finding,
		AdvisoryRaw:     []byte(requirementTestAdvisory),
		AdvisoryDigest:  hashBytes([]byte(requirementTestAdvisory)),
		SnapshotHash:    "snap-requirements",
		RequestedTarget: target,
		Profile:         &profile,
		Dependency:      dependency,
		AffectedSymbols: []AffectedSymbol{{Package: "example.com/mod", Symbol: "Parse"}},
	})
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	if binding.AffectedEntryInventoryCount != 2 {
		t.Fatalf("inventory count = %d; non-Go entries must not be invented and Go entries must not be merged", binding.AffectedEntryInventoryCount)
	}
	if len(binding.Entries) != 2 || binding.Entries[0].AffectedEntry != "affected[1]" || binding.Entries[1].AffectedEntry != "affected[2]" {
		t.Fatalf("original entry identity was not preserved: %+v", binding.Entries)
	}
	if binding.ProfileAbsent || binding.ProfileDigest != profile.SHA256 {
		t.Fatalf("profile binding = %+v", binding)
	}
	if binding.RequestedTargetHash != hashCanonical(*target) || binding.RequestedTargetAbsent {
		t.Fatalf("requested target binding = %+v", binding)
	}
	if binding.PrimaryAdvisoryDigest != hashBytes([]byte(requirementTestAdvisory)) || binding.PrimaryAdvisoryAbsent {
		t.Fatalf("advisory digest binding = %+v", binding)
	}
	if binding.RequirementsHash != CanonicalPrerequisiteRequirementsHash(binding.Requirements) {
		t.Fatal("requirements hash is not canonical")
	}
	seen := map[string]bool{}
	for _, requirement := range binding.Requirements {
		if requirement.Provenance != PrerequisiteRequirementStructured {
			t.Fatalf("structured derivation produced %q", requirement.Provenance)
		}
		if requirement.AffectedEntryIndex == nil {
			t.Fatalf("structured requirement lacks original entry index: %+v", requirement)
		}
		key := requirement.Branch + "\x00" + string(requirement.Kind) + "\x00" + requirement.Subject
		if seen[key] {
			t.Fatalf("canonical list repeats %s", key)
		}
		seen[key] = true
	}
	// The dependency selects entry 1; the unmeasured sibling entry 2 stays
	// open rather than disappearing because the binder selected one entry.
	foundSibling := false
	for _, obligation := range binding.ResidualObligations {
		if obligation.Kind == "SIBLING_ENTRY_OPEN" && obligation.AffectedEntry == "affected[2]" {
			foundSibling = true
		}
	}
	if !foundSibling {
		t.Fatalf("sibling entry was discarded: %+v", binding.ResidualObligations)
	}
	if _, err := json.Marshal(binding); err != nil {
		t.Fatalf("binding must marshal: %v", err)
	}
	if err := ValidatePrerequisiteRequirementBinding(binding); err != nil {
		t.Fatalf("derived binding is invalid: %v", err)
	}
}

func TestRequirementDerivationDescriptorDisagreementAndForeignDigest(t *testing.T) {
	finding := requirementTestFinding(t, "vex-requirements")
	digest := hashBytes([]byte(requirementTestAdvisory))
	base := RequirementDerivationInput{
		Finding:        finding,
		AdvisoryRaw:    []byte(requirementTestAdvisory),
		AdvisoryDigest: digest,
		SnapshotHash:   "snap-requirements",
	}
	index := 2
	for name, mutate := range map[string]func(*PrerequisiteRequirement){
		"wrong entry": func(r *PrerequisiteRequirement) {
			r.AffectedEntry = "affected[1]"
			r.AffectedEntryIndex = &index
		},
		"foreign digest": func(r *PrerequisiteRequirement) { r.AdvisoryDigest = hashBytes([]byte("other")) },
		"unknown source": func(r *PrerequisiteRequirement) {
			r.Package = "example.com/unknown"
			r.Subject = "example.com/unknown.Operation"
			r.Descriptor = &ReviewedRequirementDescriptor{Source: "reviewed", Locator: "not-present"}
			r.AffectedEntry = ""
			r.AffectedEntryIndex = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := base
			descriptor := PrerequisiteRequirement{
				Kind: PrerequisiteRequirementOperation, Branch: "op",
				Subject: "example.com/mod.MapClaims.VerifyAudience",
				Package: "example.com/mod", Symbol: "MapClaims.VerifyAudience",
				AffectedEntry: "affected[2]",
			}
			index := 2
			descriptor.AffectedEntryIndex = &index
			mutate(&descriptor)
			in.ReviewedDescriptors = []PrerequisiteRequirement{descriptor}
			if _, err := DerivePrerequisiteRequirementBinding(in); err == nil {
				t.Fatalf("%s was admitted", name)
			}
		})
	}

	// A reviewed descriptor binds exactly one entry and stays a reviewed
	// necessity, not a structured locator.
	index = 2
	descriptor := PrerequisiteRequirement{
		Kind: PrerequisiteRequirementOperation, Branch: "op",
		Subject: "example.com/mod.MapClaims.VerifyAudience",
		Package: "example.com/mod", Symbol: "MapClaims.VerifyAudience",
		AffectedEntry: "affected[2]", AffectedEntryIndex: &index,
		Descriptor: &ReviewedRequirementDescriptor{ID: "review-1", Source: "advisory-fix", Locator: "fix:1"},
	}
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: finding, AdvisoryRaw: []byte(requirementTestAdvisory), AdvisoryDigest: digest,
		SnapshotHash: "snap-requirements", ReviewedDescriptors: []PrerequisiteRequirement{descriptor},
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, requirement := range binding.Requirements {
		if requirement.Subject == descriptor.Subject {
			if requirement.Provenance != PrerequisiteRequirementReviewed {
				t.Fatalf("descriptor provenance = %q", requirement.Provenance)
			}
			if requirement.AffectedEntry != "affected[2]" {
				t.Fatalf("descriptor entry = %q", requirement.AffectedEntry)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("reviewed descriptor missing from binding: %+v", binding.Requirements)
	}
}

func TestRequirementBindingPersistsEmptyAndRejectsTamper(t *testing.T) {
	finding := requirementTestFinding(t, "vex-empty")
	profile := requirementTestProfile(t, "source-default", TriageProfileSource, false)
	target := &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap-empty", Profile: &profile}
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: finding, SnapshotHash: "snap-empty", RequestedTarget: target, Profile: &profile,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(binding.Requirements) != 0 || binding.RequirementsHash != CanonicalPrerequisiteRequirementsHash(nil) {
		t.Fatalf("empty binding = %+v", binding)
	}
	if len(binding.ResidualObligations) == 0 {
		t.Fatal("an empty list without an open obligation would look like historical absence")
	}
	dir := t.TempDir()
	in := InvestigationInputs{RequirementBinding: &binding}
	if err := (ArtifactWriter{}).WriteInvestigationInputs(context.Background(), dir, in); err != nil {
		t.Fatal(err)
	}
	read, err := ReadInvestigationProjection(dir)
	if err != nil {
		t.Fatal(err)
	}
	if read == nil || read.RequirementBinding == nil || read.RequirementBinding.Hash != binding.Hash {
		t.Fatalf("empty binding did not round trip: %+v", read)
	}
	full, err := ReadInvestigationInputs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if full.RequirementBinding == nil || len(full.Requirements) != 0 {
		t.Fatalf("empty binding inputs = %+v", full)
	}

	var decoded map[string]any
	raw, err := os.ReadFile(filepath.Join(dir, InvestigationInputsArtifactName))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	bindingMap := decoded["requirement_binding"].(map[string]any)
	bindingMap["requirements_hash"] = hashBytes([]byte("tampered"))
	tampered, _ := json.MarshalIndent(decoded, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, InvestigationInputsArtifactName), tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInvestigationProjection(dir); err == nil || !strings.Contains(err.Error(), "requirement") {
		t.Fatalf("tampered binding was admitted: %v", err)
	}
}

func TestRequirementBindingEstablishesYesAndBlocksNo(t *testing.T) {
	finding := requirementTestFinding(t, "vex-requirements")
	profile := requirementTestProfile(t, "profile-a", TriageProfileSource, false)
	target := &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap-requirements", Profile: &profile}
	binding, err := DerivePrerequisiteRequirementBinding(RequirementDerivationInput{
		Finding: finding, AdvisoryRaw: []byte(requirementTestAdvisory),
		AdvisoryDigest: hashBytes([]byte(requirementTestAdvisory)),
		SnapshotHash:   "snap-requirements", RequestedTarget: target, Profile: &profile,
	})
	if err != nil {
		t.Fatal(err)
	}
	eval := EvaluatePrerequisites(PrerequisiteInput{
		FindingID: finding.Finding.FindingID, SnapshotHash: "snap-requirements",
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, Target: target, Profile: &profile,
		Requirements: binding.Requirements,
		Facts: []ReachabilityFact{{
			Kind: ReachabilityFactStaticPathObserved, PathKind: ReachabilityPathResolvedEntrypoint,
			Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
			FindingID: finding.Finding.FindingID, SnapshotHash: "snap-requirements",
			AdvisoryDigest: binding.PrimaryAdvisoryDigest, ProfileDigest: profile.SHA256,
			Subject: "example.com/mod.Parse", Coverage: evidencetools.CompletenessComplete,
		}},
	})
	if eval.Status != PrerequisiteEstablished || eval.Exploitability != ExploitabilityExploitable {
		t.Fatalf("one established structured branch did not decide YES: %+v", eval)
	}
	// A witness from another profile does not close this binding.
	other := profile
	other.ID = "profile-b"
	other = NewTriageProfile(other)
	eval = EvaluatePrerequisites(PrerequisiteInput{
		FindingID: finding.Finding.FindingID, SnapshotHash: "snap-requirements",
		AdvisoryDigest: binding.PrimaryAdvisoryDigest, Target: target, Profile: &profile,
		Requirements: binding.Requirements,
		Facts: []ReachabilityFact{{
			Kind: ReachabilityFactStaticPathObserved, PathKind: ReachabilityPathResolvedEntrypoint,
			Qualified: true, TargetProvenance: ReachabilityTargetAdvisoryDefined,
			FindingID: finding.Finding.FindingID, SnapshotHash: "snap-requirements",
			AdvisoryDigest: binding.PrimaryAdvisoryDigest, ProfileDigest: other.SHA256,
			Subject: "example.com/mod.Parse", Coverage: evidencetools.CompletenessComplete,
		}},
	})
	if eval.Justified() {
		t.Fatalf("a profile-B witness closed profile-A: %+v", eval)
	}
}

func TestInvestigationManifestAcceptsProfileAndReviewedRequirements(t *testing.T) {
	dir := t.TempDir()
	advisory := []byte(requirementTestAdvisory)
	if err := os.WriteFile(filepath.Join(dir, "advisory.json"), advisory, 0o644); err != nil {
		t.Fatal(err)
	}
	profile := requirementTestProfile(t, "source-default", TriageProfileSource, false)
	manifest := map[string]any{
		"schema_version": InvestigationInputsSchemaVersion,
		"records": []map[string]any{{
			"record_id": "ADV-2099-0101", "path": "advisory.json", "sha256": hashBytes(advisory),
		}},
		"profile": profile,
		"requirements": []map[string]any{{
			"kind":    string(PrerequisiteRequirementOperation),
			"package": "example.com/mod", "symbol": "MapClaims.VerifyAudience",
			"subject": "example.com/mod.MapClaims.VerifyAudience", "branch": "op",
			"affected_entry": "affected[1]",
			"descriptor":     map[string]any{"source": "reviewed", "locator": "advisory:op"},
		}},
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	path := filepath.Join(dir, "investigation-inputs.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadInvestigationInputs(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Profile == nil || loaded.Profile.SHA256 != profile.SHA256 {
		t.Fatalf("profile not loaded: %+v", loaded.Profile)
	}
	if len(loaded.Requirements) != 1 || loaded.Requirements[0].Provenance != PrerequisiteRequirementReviewed ||
		loaded.Requirements[0].Descriptor == nil {
		t.Fatalf("reviewed requirements not normalized: %+v", loaded.Requirements)
	}

	// A supplied digest that no longer matches the identity is tampering.
	tampered := profile
	tampered.SHA256 = strings.Repeat("0", 64)
	manifest["profile"] = tampered
	raw, _ = json.Marshal(manifest)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInvestigationInputs(path); err == nil {
		t.Fatal("tampered profile digest was admitted")
	}

	// An operator cannot mark a deployment verified.
	deployment := requirementTestProfile(t, "deploy", TriageProfileDeployment, true)
	manifest["profile"] = deployment
	raw, _ = json.Marshal(manifest)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInvestigationInputs(path); err == nil || !strings.Contains(err.Error(), "verified") {
		t.Fatalf("operator-verified deployment was admitted: %v", err)
	}
}

func TestAcquisitionV3RederivesAndRejectsConsistentTamper(t *testing.T) {
	const module = "example.com/rederive"
	tool := &acquisitionFakeTool{
		defs:    []string{"module_usage"},
		payload: map[string]string{"module_usage": `{"tool":"module_usage","tool_status":"OK","completeness":"PARTIAL","data":{"module":"` + module + `","call_sites":[{"package":"example.com/app","function":"main","file":"main.go","line":1,"callee":"` + module + `.Serve"}]}}`},
	}
	profile := requirementTestProfile(t, "source-default", TriageProfileSource, false)
	target := &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap-acq", Profile: &profile}
	requirements := []PrerequisiteRequirement{
		{Kind: PrerequisiteRequirementProductUse, Branch: "module", Subject: module, Package: module},
		{Kind: PrerequisiteRequirementServerRole, Branch: "module", Subject: module, Package: module},
	}
	acq := AcquireEvidence(context.Background(), tool, AcquisitionInput{
		FindingID: "vex-acq-v3", SnapshotHash: "snap-acq",
		Scope:          DecisionScope{SnapshotHash: "snap-acq", Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: "sha256:acq", RequestedTarget: target, Profile: &profile,
		Dependency:   &DependencyApplicability{ModulePath: module},
		Requirements: requirements,
	})
	if acq.SchemaVersion != EvidenceAcquisitionSchemaVersionV4 {
		t.Fatalf("live acquisition schema = %s", acq.SchemaVersion)
	}
	archive, bound, err := BuildAcquisitionArchive(acq, acq.WitnessPayloads)
	if err != nil {
		t.Fatal(err)
	}
	rederived, err := RederiveAcquisitionFindings(bound, archive, AcquisitionReplayInput{
		FindingID: "vex-acq-v3", SnapshotHash: "snap-acq",
		Scope:          DecisionScope{SnapshotHash: "snap-acq", Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: "sha256:acq",
		Target:         target, Profile: &profile, Requirements: bound.Requirements,
	})
	if err != nil {
		t.Fatalf("independent rederivation: %v", err)
	}
	if rederived.FindingsHash != bound.FindingsHash || len(rederived.Findings) == 0 {
		t.Fatalf("rederived findings = %+v", rederived.Findings)
	}

	// A changed finding with internally consistent self-hashes must fail.
	tampered := bound
	tampered.Findings = append([]AcquisitionFinding(nil), bound.Findings...)
	tampered.Findings[0].Qualified = false
	tampered.Findings = CanonicalAcquisitionFindings(tampered.Findings)
	tampered.FindingsHash = CanonicalAcquisitionFindingsHash(tampered.Findings)
	tampered.Hash = CanonicalAcquisitionHash(tampered)
	if err := tampered.Validate(); err != nil {
		t.Fatalf("tampered record should still be internally valid: %v", err)
	}
	if _, err := RederiveAcquisitionFindings(tampered, archive, AcquisitionReplayInput{
		FindingID: "vex-acq-v3", SnapshotHash: "snap-acq",
		Scope:          DecisionScope{SnapshotHash: "snap-acq", Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: "sha256:acq",
		Target:         target, Profile: &profile, Requirements: tampered.Requirements,
	}); err == nil {
		t.Fatal("changed finding was trusted")
	}

	// A changed payload with an unchanged record must also fail.
	changed := archive
	changed.Payloads = map[string]json.RawMessage{}
	for key, payload := range archive.Payloads {
		changed.Payloads[key] = append(json.RawMessage(nil), payload...)
	}
	for key := range changed.Payloads {
		changed.Payloads[key] = json.RawMessage(strings.Replace(string(changed.Payloads[key]), "Serve", "NotServe", 1))
		break
	}
	if _, err := RederiveAcquisitionFindings(bound, changed, AcquisitionReplayInput{
		FindingID: "vex-acq-v3", SnapshotHash: "snap-acq",
		Scope:          DecisionScope{SnapshotHash: "snap-acq", Boundary: DecisionBoundaryExactRecords},
		AdvisoryDigest: "sha256:acq",
		Target:         target, Profile: &profile, Requirements: bound.Requirements,
	}); err == nil {
		t.Fatal("tampered archive payload was trusted")
	}
}
