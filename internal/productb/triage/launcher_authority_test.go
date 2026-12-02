package triage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
)

const (
	launcherAuthorityProfileID = "gitleaks-default-source"
	launcherAuthorityModule    = "example.test/lib"
)

type launcherAuthorityFixture struct {
	scope         affected.ReleasePackageScope
	binding       affected.ReleasePackageScopeBinding
	recordRaw     []byte
	advisory      string
	requirement   PrerequisiteRequirement
	configuration LauncherAuthorityConfiguration
}

// newLauncherAuthorityFixture builds one unrelated synthetic release scope
// plus the reviewed requirement a launcher-authority row names. It never
// consults a product tree, advisory corpus or benchmark fixture.
func newLauncherAuthorityFixture(t *testing.T) launcherAuthorityFixture {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/release\n\ngo 1.23.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "cmd", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cmd", "app", "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipe := []byte("version: 2\nbuilds:\n  - id: app\n    main: ./cmd/app\n")
	if err := os.WriteFile(filepath.Join(root, ".goreleaser.yml"), recipe, 0o644); err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256(recipe)
	target := domain.ProductTarget{
		GOOS: "linux", GOARCH: "amd64", BuildTags: []string{"ts2019"},
		CGOEnabled: false, Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
	}
	snapshot := domain.ProductSnapshot{
		Repository: root, Commit: "abc123", ContentHash: "launcher-authority-snapshot",
		GoVersion: "go version go1.26.1 linux/amd64", GoModDirective: "1.23.1",
		GOOS: target.GOOS, GOARCH: target.GOARCH, BuildTags: append([]string(nil), target.BuildTags...),
		CGOEnabled: target.CGOEnabled, Target: &target, GoWorkFile: domain.GoWorkOff,
	}
	scope := affected.ReleasePackageScope{
		Target: target, RecipeRef: ".goreleaser.yml#builds/0",
		RecipeSHA256: hex.EncodeToString(recipeSum[:]), RecipeBuildID: "app",
		ModuleRoot: ".", Entrypoint: "./cmd/app",
	}
	binding, err := affected.BindReleasePackageScope(root, snapshot, scope)
	if err != nil {
		t.Fatalf("bind launcher authority fixture: %v", err)
	}
	recordRaw := []byte(`{"id":"GHSA-launcher-authority-0001","summary":"synthetic reviewed advisory","affected":[{"package":{"name":"example.test/lib","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.test/lib","symbols":["Read","Write","Delete"]}]}},{"package":{"name":"example.test/lib","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.test/lib","symbols":["Read"]}]}}]}`)
	index := 0
	requirement := PrerequisiteRequirement{
		AdvisoryDigest:     hashBytes(recordRaw),
		AffectedEntry:      "affected[0]",
		AffectedEntryIndex: &index,
		Branch:             "launcher-role",
		Kind:               PrerequisiteRequirementLauncherCensus,
		Subject:            "product-listener-census",
		Provenance:         PrerequisiteRequirementReviewed,
		Descriptor:         &ReviewedRequirementDescriptor{ID: "reviewed-launcher", Source: LauncherAuthorityDescriptorSource, Locator: "requirements[0]"},
	}
	return launcherAuthorityFixture{
		scope: scope, binding: binding, recordRaw: recordRaw, advisory: hashBytes(recordRaw),
		requirement: requirement,
		configuration: LauncherAuthorityConfiguration{
			Mode: LauncherAuthoritySourceDefaultsOnly, SourceProfile: goanalysis.LauncherCensusSourceProfile,
		},
	}
}

func (f launcherAuthorityFixture) document(requirement PrerequisiteRequirement) LauncherAuthority {
	if requirement.AffectedEntryIndex == nil {
		panic("launcher authority fixture requirement lacks an affected entry index")
	}
	return LauncherAuthority{
		SchemaVersion:         LauncherAuthoritySchema,
		ReleaseScopeHash:      f.binding.ScopeHash,
		ProfileID:             launcherAuthorityProfileID,
		PrimaryAdvisoryDigest: f.advisory,
		Configuration:         f.configuration,
		Catalogue: []goanalysis.LauncherSymbol{{
			Package: "example.test/shapes", Receiver: "Server", Pointer: true, Member: "Serve",
		}},
		Requirements: []LauncherAuthorityRequirement{{
			RequirementSHA256:  CanonicalPrerequisiteRequirementHash(requirement),
			AffectedEntryIndex: *requirement.AffectedEntryIndex,
			Subject:            requirement.effectiveSubject(),
			Branches: []string{
				"affected[0]:" + launcherAuthorityModule + ".Read",
				"affected[0]:" + launcherAuthorityModule + ".Write",
			},
		}},
	}
}

func (f launcherAuthorityFixture) requirementBinding(t *testing.T, profile TriageProfile, requirement PrerequisiteRequirement) PrerequisiteRequirementBinding {
	t.Helper()
	if requirement.AffectedEntryIndex == nil {
		t.Fatalf("launcher authority requirement lacks an affected entry index")
	}
	index := *requirement.AffectedEntryIndex
	binding := PrerequisiteRequirementBinding{
		SchemaVersion:               PrerequisiteRequirementsSchemaVersion,
		DerivationPolicy:            PrerequisiteRequirementDerivationPolicy,
		FindingID:                   "vex-launcher-authority",
		FindingInputHash:            "finding-input-hash",
		RequestedTargetAbsent:       true,
		Profile:                     cloneTriageProfile(&profile),
		ProfileDigest:               profile.SHA256,
		PrimaryAdvisoryDigest:       f.advisory,
		PrimaryAdvisoryAbsent:       false,
		AffectedEntryInventoryCount: 1,
		Requirements:                []PrerequisiteRequirement{requirement},
		RequirementsHash:            CanonicalPrerequisiteRequirementsHash([]PrerequisiteRequirement{requirement}),
		Entries: []PrerequisiteEntryBinding{{
			AffectedEntry:      fmt.Sprintf("affected[%d]", index),
			EntryIndex:         index,
			Module:             launcherAuthorityModule,
			Disposition:        "REVIEWED_DESCRIPTOR",
			RequirementIndexes: []int{0},
		}},
	}
	binding.Hash = CanonicalPrerequisiteRequirementBindingHash(binding)
	if err := ValidatePrerequisiteRequirementBinding(binding); err != nil {
		t.Fatalf("launcher authority requirement binding: %v", err)
	}
	return binding
}

func (f launcherAuthorityFixture) inputsFor(t *testing.T, requirement PrerequisiteRequirement, doc LauncherAuthority) InvestigationInputs {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sha := hashBytes(raw)
	profile := NewTriageProfile(TriageProfile{
		ID: doc.ProfileID, Kind: TriageProfileRelease, Source: "reviewed-launcher-authority",
		ConfigurationDigest: CanonicalLauncherAuthorityConfigurationHash(doc.Configuration),
		MaterialDigest:      sha,
	})
	binding := f.requirementBinding(t, profile, requirement)
	scope := cloneReleasePackageScope(&f.scope)
	releaseBinding := cloneReleasePackageScopeBinding(&f.binding)
	return InvestigationInputs{
		Records: []CapturedRecord{{
			RecordID: "CVE-2026-4242", SHA256: f.advisory, Size: int64(len(f.recordRaw)),
			Source: "synthetic", Raw: append([]byte(nil), f.recordRaw...),
		}},
		ReleaseScope:        scope,
		ReleaseScopeBinding: releaseBinding,
		Profile:             &profile,
		Requirements:        []PrerequisiteRequirement{requirement},
		RequirementBinding:  &binding,
		LauncherAuthority:   &CapturedLauncherAuthority{SHA256: sha, Size: int64(len(raw)), Raw: raw},
	}
}

func cloneAuthorityInputs(in InvestigationInputs) InvestigationInputs {
	out := in
	out.Records = append([]CapturedRecord(nil), in.Records...)
	for i := range out.Records {
		out.Records[i].Raw = append([]byte(nil), in.Records[i].Raw...)
	}
	out.ReleaseScope = cloneReleasePackageScope(in.ReleaseScope)
	out.ReleaseScopeBinding = cloneReleasePackageScopeBinding(in.ReleaseScopeBinding)
	out.Profile = cloneTriageProfile(in.Profile)
	out.Requirements = clonePrerequisiteRequirements(in.Requirements)
	out.RequirementBinding = cloneRequirementBinding(in.RequirementBinding)
	out.LauncherAuthority = cloneCapturedLauncherAuthority(in.LauncherAuthority)
	return out
}

func repinAuthorityProfile(t *testing.T, in InvestigationInputs, mutate func(*TriageProfile)) InvestigationInputs {
	t.Helper()
	if in.Profile == nil {
		t.Fatal("launcher authority fixture has no profile")
	}
	profile := *in.Profile
	mutate(&profile)
	profile = NewTriageProfile(profile)
	in.Profile = &profile
	if in.RequirementBinding != nil {
		binding := cloneRequirementBinding(in.RequirementBinding)
		binding.Profile = cloneTriageProfile(&profile)
		binding.ProfileDigest = profile.SHA256
		binding.Hash = CanonicalPrerequisiteRequirementBindingHash(*binding)
		in.RequirementBinding = binding
	}
	return in
}

func rebindAuthorityRaw(t *testing.T, in InvestigationInputs, raw []byte) InvestigationInputs {
	t.Helper()
	sha := hashBytes(raw)
	in.LauncherAuthority = &CapturedLauncherAuthority{SHA256: sha, Size: int64(len(raw)), Raw: append([]byte(nil), raw...)}
	return repinAuthorityProfile(t, in, func(profile *TriageProfile) { profile.MaterialDigest = sha })
}

func requireLauncherAuthorityError(t *testing.T, in InvestigationInputs, want string) {
	t.Helper()
	err := in.Validate()
	if err == nil {
		t.Fatalf("launcher authority drift was admitted")
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("launcher authority error %q does not mention %q", err, want)
	}
}

func TestLauncherAuthorityArchiveRoundTrip(t *testing.T) {
	fixture := newLauncherAuthorityFixture(t)
	requirement := fixture.requirement
	doc := fixture.document(requirement)
	inputs := fixture.inputsFor(t, requirement, doc)
	if err := inputs.Validate(); err != nil {
		t.Fatalf("valid launcher authority inputs: %v", err)
	}
	parsed, err := inputs.LauncherAuthority.Document()
	if err != nil {
		t.Fatalf("parse valid authority: %v", err)
	}
	if parsed.CatalogueDigest != goanalysisCatalogueDigest(t, parsed.Catalogue) {
		t.Fatalf("catalogue digest %q does not use the producer encoding", parsed.CatalogueDigest)
	}
	if len(parsed.Requirements) != 1 || len(parsed.Requirements[0].Branches) != 2 {
		t.Fatalf("parsed authority requirements = %+v", parsed.Requirements)
	}

	dir := t.TempDir()
	if err := (ArtifactWriter{}).WriteInvestigationInputs(context.Background(), dir, inputs); err != nil {
		t.Fatalf("write investigation inputs: %v", err)
	}
	projection, err := ReadInvestigationProjection(dir)
	if err != nil {
		t.Fatalf("read projection: %v", err)
	}
	if projection == nil || projection.LauncherAuthority == nil {
		t.Fatalf("projection lost the launcher authority: %+v", projection)
	}
	if projection.LauncherAuthority.SHA256 != inputs.LauncherAuthority.SHA256 ||
		projection.LauncherAuthority.Size != inputs.LauncherAuthority.Size ||
		projection.LauncherAuthority.ArchivePath != investigationArchivePath(inputs.LauncherAuthority.SHA256) {
		t.Fatalf("projection launcher authority = %+v", projection.LauncherAuthority)
	}
	projectionJSON, err := os.ReadFile(filepath.Join(dir, InvestigationInputsArtifactName))
	if err != nil {
		t.Fatal(err)
	}
	var projectionMap map[string]json.RawMessage
	if err := json.Unmarshal(projectionJSON, &projectionMap); err != nil {
		t.Fatal(err)
	}
	var authorityMap map[string]json.RawMessage
	if err := json.Unmarshal(projectionMap["launcher_authority"], &authorityMap); err != nil {
		t.Fatalf("projection launcher_authority does not parse: %v", err)
	}
	if len(authorityMap) != 3 {
		t.Fatalf("projection authority fields = %v, want digest, size and archive path only", authorityMap)
	}
	for _, key := range []string{"sha256", "size", "archive_path"} {
		if _, ok := authorityMap[key]; !ok {
			t.Fatalf("projection authority field %q is missing", key)
		}
	}
	archived, err := os.ReadFile(filepath.Join(dir, investigationArchiveDir, inputs.LauncherAuthority.SHA256))
	if err != nil {
		t.Fatalf("read archived authority: %v", err)
	}
	if !bytes.Equal(archived, inputs.LauncherAuthority.Raw) {
		t.Fatal("archived launcher authority bytes changed")
	}
	full, err := ReadInvestigationInputs(dir)
	if err != nil {
		t.Fatalf("read full inputs: %v", err)
	}
	if full.LauncherAuthority == nil || !bytes.Equal(full.LauncherAuthority.Raw, inputs.LauncherAuthority.Raw) ||
		full.LauncherAuthority.Size != inputs.LauncherAuthority.Size {
		t.Fatalf("restored launcher authority = %+v", full.LauncherAuthority)
	}

	copied := t.TempDir()
	if err := CopyInvestigationArchive(dir, copied); err != nil {
		t.Fatalf("copy investigation archive: %v", err)
	}
	if err := os.WriteFile(filepath.Join(copied, InvestigationInputsArtifactName), projectionJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	copiedInputs, err := ReadInvestigationInputs(copied)
	if err != nil {
		t.Fatalf("read copied inputs: %v", err)
	}
	if copiedInputs.LauncherAuthority == nil || !bytes.Equal(copiedInputs.LauncherAuthority.Raw, inputs.LauncherAuthority.Raw) {
		t.Fatalf("copied launcher authority = %+v", copiedInputs.LauncherAuthority)
	}

	// A historical projection without the optional field must stay readable
	// and must not grow an empty launcher_authority object.
	legacyDir := t.TempDir()
	legacy := InvestigationInputs{Records: inputs.Records}
	if err := (ArtifactWriter{}).WriteInvestigationInputs(context.Background(), legacyDir, legacy); err != nil {
		t.Fatalf("write legacy inputs: %v", err)
	}
	legacyJSON, err := os.ReadFile(filepath.Join(legacyDir, InvestigationInputsArtifactName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(legacyJSON, []byte("launcher_authority")) {
		t.Fatalf("legacy projection gained an empty launcher_authority field: %s", legacyJSON)
	}
	legacyProjection, err := ReadInvestigationProjection(legacyDir)
	if err != nil {
		t.Fatalf("read legacy projection: %v", err)
	}
	if legacyProjection == nil || legacyProjection.LauncherAuthority != nil {
		t.Fatalf("legacy projection authority = %+v", legacyProjection)
	}
	legacyInputs, err := ReadInvestigationInputs(legacyDir)
	if err != nil {
		t.Fatalf("read legacy inputs: %v", err)
	}
	if legacyInputs.LauncherAuthority != nil {
		t.Fatalf("legacy inputs gained authority: %+v", legacyInputs.LauncherAuthority)
	}

	// The manifest path must accept the same optional ref and restore the
	// exact bytes through the contained-file loader.
	manifestDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(manifestDir, "advisory.json"), fixture.recordRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(manifestDir, "launcher-authority.json"), inputs.LauncherAuthority.Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{
		"schema_version":        InvestigationInputsSchemaVersion,
		"records":               []any{map[string]any{"record_id": "CVE-2026-4242", "path": "advisory.json", "sha256": fixture.advisory, "size": len(fixture.recordRaw), "source": "synthetic"}},
		"release_scope":         fixture.scope,
		"release_scope_binding": fixture.binding,
		"profile":               inputs.Profile,
		"requirements":          inputs.Requirements,
		"requirement_binding":   inputs.RequirementBinding,
		"launcher_authority": map[string]any{
			"path": "launcher-authority.json", "sha256": inputs.LauncherAuthority.SHA256, "size": inputs.LauncherAuthority.Size,
		},
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(manifestDir, "investigation-inputs.json")
	if err := os.WriteFile(manifestPath, manifestJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadInvestigationInputs(manifestPath)
	if err != nil {
		t.Fatalf("load launcher authority manifest: %v", err)
	}
	if loaded.LauncherAuthority == nil || !bytes.Equal(loaded.LauncherAuthority.Raw, inputs.LauncherAuthority.Raw) ||
		loaded.LauncherAuthority.Size != inputs.LauncherAuthority.Size {
		t.Fatalf("loaded launcher authority = %+v", loaded.LauncherAuthority)
	}
}

func TestLauncherAuthorityRejectsDrift(t *testing.T) {
	fixture := newLauncherAuthorityFixture(t)
	requirement := fixture.requirement
	base := fixture.inputsFor(t, requirement, fixture.document(requirement))
	if err := base.Validate(); err != nil {
		t.Fatalf("baseline launcher authority: %v", err)
	}

	t.Run("changed bytes under the old digest", func(t *testing.T) {
		in := cloneAuthorityInputs(base)
		in.LauncherAuthority.Raw[len(in.LauncherAuthority.Raw)-1] = ']'
		requireLauncherAuthorityError(t, in, "digest")
	})

	t.Run("changed archived blob under the old digest", func(t *testing.T) {
		dir := t.TempDir()
		if err := (ArtifactWriter{}).WriteInvestigationInputs(context.Background(), dir, base); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, investigationArchiveDir, base.LauncherAuthority.SHA256)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)-1] = ']'
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadInvestigationProjection(dir); err == nil || !strings.Contains(err.Error(), "drifted") {
			t.Fatalf("tampered archived authority was admitted: %v", err)
		}
	})

	t.Run("manifest changed bytes under the old digest", func(t *testing.T) {
		dir, manifestPath := writeLauncherAuthorityManifest(t, fixture, base)
		authorityPath := filepath.Join(dir, "launcher-authority.json")
		raw, err := os.ReadFile(authorityPath)
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)-1] = ']'
		if err := os.WriteFile(authorityPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadInvestigationInputs(manifestPath); err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatalf("changed manifest authority was admitted: %v", err)
		}
	})

	t.Run("wrong manifest size", func(t *testing.T) {
		_, manifestPath := writeLauncherAuthorityManifest(t, fixture, base)
		var manifest map[string]any
		data, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			t.Fatal(err)
		}
		ref := manifest["launcher_authority"].(map[string]any)
		ref["size"] = base.LauncherAuthority.Size + 1
		data, err = json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadInvestigationInputs(manifestPath); err == nil || !strings.Contains(err.Error(), "size") {
			t.Fatalf("wrong authority size was admitted: %v", err)
		}
	})

	t.Run("wrong profile material digest", func(t *testing.T) {
		in := repinAuthorityProfile(t, cloneAuthorityInputs(base), func(profile *TriageProfile) {
			profile.MaterialDigest = strings.Repeat("0", 64)
		})
		requireLauncherAuthorityError(t, in, "material digest")
	})

	t.Run("wrong profile configuration digest", func(t *testing.T) {
		in := repinAuthorityProfile(t, cloneAuthorityInputs(base), func(profile *TriageProfile) {
			profile.ConfigurationDigest = strings.Repeat("0", 64)
		})
		requireLauncherAuthorityError(t, in, "configuration digest")
	})

	t.Run("wrong profile id", func(t *testing.T) {
		in := repinAuthorityProfile(t, cloneAuthorityInputs(base), func(profile *TriageProfile) { profile.ID = "other-profile" })
		requireLauncherAuthorityError(t, in, "profile id")
	})

	t.Run("wrong profile kind", func(t *testing.T) {
		in := repinAuthorityProfile(t, cloneAuthorityInputs(base), func(profile *TriageProfile) { profile.Kind = TriageProfileSource })
		requireLauncherAuthorityError(t, in, "RELEASE_PROFILE")
	})

	t.Run("alternate configuration mode", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Configuration.Mode = "OVERRIDES_ALLOWED"
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "configuration mode")
	})

	t.Run("alternate source profile", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Configuration.SourceProfile = "rooted-launcher-source-profile.v0"
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "source profile")
	})

	t.Run("wrong release scope hash", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.ReleaseScopeHash = strings.Repeat("0", 64)
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "release scope")
	})

	t.Run("wrong primary advisory digest", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.PrimaryAdvisoryDigest = hashBytes([]byte("other advisory"))
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "primary advisory")
	})

	t.Run("missing profile", func(t *testing.T) {
		in := cloneAuthorityInputs(base)
		in.Profile = nil
		requireLauncherAuthorityError(t, in, "release profile")
	})

	t.Run("missing release scope binding", func(t *testing.T) {
		in := cloneAuthorityInputs(base)
		in.ReleaseScopeBinding = nil
		requireLauncherAuthorityError(t, in, "release scope binding")
	})

	t.Run("unknown requirement hash", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Requirements[0].RequirementSHA256 = strings.Repeat("0", 64)
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "canonical reviewed requirement")
	})

	t.Run("wrong requirement kind", func(t *testing.T) {
		other := requirement
		other.Kind = PrerequisiteRequirementServerRole
		doc := fixture.document(other)
		in := fixture.inputsFor(t, other, doc)
		requireLauncherAuthorityError(t, in, "not LAUNCHER_CENSUS")
	})

	t.Run("wrong descriptor source", func(t *testing.T) {
		other := requirement
		descriptor := *requirement.Descriptor
		descriptor.Source = "investigation-inputs"
		other.Descriptor = &descriptor
		doc := fixture.document(other)
		in := fixture.inputsFor(t, other, doc)
		requireLauncherAuthorityError(t, in, "descriptor")
	})

	t.Run("wrong descriptor locator", func(t *testing.T) {
		other := requirement
		descriptor := *requirement.Descriptor
		descriptor.Locator = "requirements[1]"
		other.Descriptor = &descriptor
		doc := fixture.document(other)
		in := fixture.inputsFor(t, other, doc)
		requireLauncherAuthorityError(t, in, "descriptor")
	})

	t.Run("wrong row subject", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Requirements[0].Subject = "other-subject"
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "subject")
	})

	t.Run("wrong row affected entry index", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Requirements[0].AffectedEntryIndex = 1
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "affected entry index")
	})

	t.Run("empty branches", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Requirements[0].Branches = nil
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "branches")
	})

	t.Run("unsorted branches canonicalize", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Requirements[0].Branches = []string{"b", "a"}
		in := fixture.inputsFor(t, requirement, doc)
		if err := in.Validate(); err != nil {
			t.Fatalf("unsorted branch set was rejected: %v", err)
		}
		parsed, err := in.LauncherAuthority.Document()
		if err != nil {
			t.Fatal(err)
		}
		if got := parsed.Requirements[0].Branches; len(got) != 2 || got[0] != "a" || got[1] != "b" {
			t.Fatalf("canonical branches = %v", got)
		}
	})

	t.Run("duplicate branches", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Requirements[0].Branches = []string{"a", "a"}
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "repeats")
	})

	t.Run("duplicate requirement row", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Requirements = append(doc.Requirements, doc.Requirements[0])
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "repeats requirement hash")
	})

	t.Run("oversized requirement rows", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Requirements = nil
		for i := 0; i <= maxLauncherAuthorityRequirements; i++ {
			doc.Requirements = append(doc.Requirements, LauncherAuthorityRequirement{
				RequirementSHA256: hashBytes([]byte(fmt.Sprintf("requirement-%d", i))),
				Subject:           "role", Branches: []string{"branch"},
			})
		}
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "row limit")
	})

	t.Run("duplicate catalogue entry", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Catalogue = append(doc.Catalogue, doc.Catalogue[0])
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "duplicate")
	})

	t.Run("empty catalogue", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Catalogue = nil
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "catalogue")
	})

	t.Run("oversized catalogue", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Catalogue = nil
		for i := 0; i <= 256; i++ {
			doc.Catalogue = append(doc.Catalogue, goanalysis.LauncherSymbol{
				Package: fmt.Sprintf("example.test/catalogue%d", i), Member: "Serve",
			})
		}
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "catalogue")
	})

	t.Run("invalid catalogue coordinate", func(t *testing.T) {
		doc := fixture.document(requirement)
		doc.Catalogue = []goanalysis.LauncherSymbol{{Package: "bad path", Member: "Serve"}}
		in := fixture.inputsFor(t, requirement, doc)
		requireLauncherAuthorityError(t, in, "catalogue")
	})

	t.Run("pointer and value coordinates stay distinct", func(t *testing.T) {
		value := goanalysis.LauncherSymbol{Package: "example.test/shapes", Receiver: "Server", Member: "Serve"}
		pointer := value
		pointer.Pointer = true
		canonical, digest, err := goanalysis.CanonicalLauncherCatalogue([]goanalysis.LauncherSymbol{pointer, value})
		if err != nil {
			t.Fatalf("canonical catalogue: %v", err)
		}
		if len(canonical) != 2 || canonical[0].Pointer || !canonical[1].Pointer {
			t.Fatalf("pointer/value catalogue = %+v", canonical)
		}
		_, valueDigest, err := goanalysis.CanonicalLauncherCatalogue([]goanalysis.LauncherSymbol{value})
		if err != nil {
			t.Fatal(err)
		}
		if digest == valueDigest || !strings.HasPrefix(digest, "sha256:") {
			t.Fatalf("pointer/value digests = %q / %q", digest, valueDigest)
		}
		doc := fixture.document(requirement)
		doc.Catalogue = []goanalysis.LauncherSymbol{pointer, value}
		in := fixture.inputsFor(t, requirement, doc)
		if err := in.Validate(); err != nil {
			t.Fatalf("pointer/value authority rejected: %v", err)
		}
		parsed, err := in.LauncherAuthority.Document()
		if err != nil {
			t.Fatal(err)
		}
		if len(parsed.Catalogue) != 2 {
			t.Fatalf("parsed pointer/value catalogue = %+v", parsed.Catalogue)
		}
	})

	t.Run("ambiguous duplicate JSON key", func(t *testing.T) {
		raw := append([]byte(nil), base.LauncherAuthority.Raw...)
		raw = bytes.Replace(raw, []byte(`"profile_id":`), []byte(`"profile_id":"duplicate","profile_id":`), 1)
		in := rebindAuthorityRaw(t, cloneAuthorityInputs(base), raw)
		requireLauncherAuthorityError(t, in, "ambiguous")
	})

	t.Run("unknown result field", func(t *testing.T) {
		var document map[string]any
		if err := json.Unmarshal(base.LauncherAuthority.Raw, &document); err != nil {
			t.Fatal(err)
		}
		document["complete"] = false
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		in := rebindAuthorityRaw(t, cloneAuthorityInputs(base), raw)
		requireLauncherAuthorityError(t, in, "unknown field")
	})

	t.Run("malformed JSON", func(t *testing.T) {
		raw := append([]byte(nil), base.LauncherAuthority.Raw...)
		raw = raw[:len(raw)/2]
		in := rebindAuthorityRaw(t, cloneAuthorityInputs(base), raw)
		requireLauncherAuthorityError(t, in, "")
	})

	t.Run("oversized blob", func(t *testing.T) {
		raw := append(append([]byte(nil), base.LauncherAuthority.Raw...), bytes.Repeat([]byte(" "), int(maxLauncherAuthorityBytes))...)
		in := rebindAuthorityRaw(t, cloneAuthorityInputs(base), raw)
		requireLauncherAuthorityError(t, in, "size")
	})
}

func goanalysisCatalogueDigest(t *testing.T, catalogue []goanalysis.LauncherSymbol) string {
	t.Helper()
	_, digest, err := goanalysis.CanonicalLauncherCatalogue(catalogue)
	if err != nil {
		t.Fatalf("canonical catalogue: %v", err)
	}
	return digest
}

func writeLauncherAuthorityManifest(t *testing.T, fixture launcherAuthorityFixture, inputs InvestigationInputs) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "advisory.json"), fixture.recordRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "launcher-authority.json"), inputs.LauncherAuthority.Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{
		"schema_version":        InvestigationInputsSchemaVersion,
		"records":               []any{map[string]any{"record_id": "CVE-2026-4242", "path": "advisory.json", "sha256": fixture.advisory, "size": len(fixture.recordRaw), "source": "synthetic"}},
		"release_scope":         fixture.scope,
		"release_scope_binding": fixture.binding,
		"profile":               inputs.Profile,
		"requirements":          inputs.Requirements,
		"requirement_binding":   inputs.RequirementBinding,
		"launcher_authority": map[string]any{
			"path": "launcher-authority.json", "sha256": inputs.LauncherAuthority.SHA256, "size": inputs.LauncherAuthority.Size,
		},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "investigation-inputs.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, path
}

func TestLauncherAuthorityArgumentSelectionPolicy(t *testing.T) {
	fixture := newLauncherAuthorityFixture(t)
	base := fixture.document(fixture.requirement)
	valid := LauncherAuthorityArgumentSelection{
		Command: []string{"detect", "--source", "."}, DiagnosticsMode: "http",
	}
	cases := []struct {
		name string
		args *LauncherAuthorityArgumentSelection
		want string
	}{
		{name: "missing arguments", args: nil, want: "requires an exact invocation"},
		{name: "empty command", args: &LauncherAuthorityArgumentSelection{DiagnosticsMode: "http"}, want: "command must contain"},
		{name: "wrong diagnostics mode", args: &LauncherAuthorityArgumentSelection{Command: []string{"detect"}, DiagnosticsMode: "cpu"}, want: "not the reviewed http mode"},
		{name: "directory with http", args: &LauncherAuthorityArgumentSelection{Command: []string{"detect"}, DiagnosticsMode: "http", DiagnosticsDir: "logs"}, want: "empty diagnostics_dir"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := base
			doc.Configuration = LauncherAuthorityConfiguration{
				Mode: LauncherAuthoritySourceArgumentSelection, SourceProfile: goanalysis.LauncherCensusSourceProfile,
				Arguments: tc.args,
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseLauncherAuthority(raw); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("argument selection error = %v, want %q", err, tc.want)
			}
		})
	}
	doc := base
	doc.Configuration = LauncherAuthorityConfiguration{
		Mode: LauncherAuthoritySourceArgumentSelection, SourceProfile: goanalysis.LauncherCensusSourceProfile,
		Arguments: &valid,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseLauncherAuthority(raw)
	if err != nil {
		t.Fatalf("valid argument selection: %v", err)
	}
	if parsed.Configuration.Arguments == nil || parsed.Configuration.Arguments.DiagnosticsMode != "http" {
		t.Fatalf("parsed argument selection = %+v", parsed.Configuration.Arguments)
	}
	// A reviewed argument selection must not inherit the default-style
	// launcher blocker until an argument-flow checker measures it.
	plan := newLauncherPlanFixture(t)
	in := plan.in
	raw, err = json.Marshal(LauncherAuthority{
		SchemaVersion: LauncherAuthoritySchema, ReleaseScopeHash: parsed.ReleaseScopeHash,
		ProfileID: parsed.ProfileID, PrimaryAdvisoryDigest: parsed.PrimaryAdvisoryDigest,
		Configuration: LauncherAuthorityConfiguration{
			Mode: LauncherAuthoritySourceArgumentSelection, SourceProfile: goanalysis.LauncherCensusSourceProfile,
			Arguments: &valid,
		},
		Catalogue: parsed.Catalogue, Requirements: parsed.Requirements,
	})
	if err != nil {
		t.Fatal(err)
	}
	sha := hashBytes(raw)
	profile := *in.Profile
	profile.ConfigurationDigest = CanonicalLauncherAuthorityConfigurationHash(LauncherAuthorityConfiguration{
		Mode: LauncherAuthoritySourceArgumentSelection, SourceProfile: goanalysis.LauncherCensusSourceProfile,
		Arguments: &valid,
	})
	profile.MaterialDigest = sha
	profile = NewTriageProfile(profile)
	in.Profile = &profile
	binding := cloneRequirementBinding(in.RequirementBinding)
	binding.Profile = cloneTriageProfile(&profile)
	binding.ProfileDigest = profile.SHA256
	binding.Hash = CanonicalPrerequisiteRequirementBindingHash(*binding)
	in.RequirementBinding = binding
	in.Requirements = binding.Requirements
	in.LauncherAuthority = &CapturedLauncherAuthority{SHA256: sha, Size: int64(len(raw)), Raw: raw}
	if _, err := deriveLauncherCensusCohort(in); err == nil || !strings.Contains(err.Error(), "not measurable") {
		t.Fatalf("argument-selection cohort error = %v", err)
	}
}
