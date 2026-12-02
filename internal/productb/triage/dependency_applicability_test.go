package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/productb/vulnerability"
)

const caddyGoMod = `module github.com/caddyserver/caddy/v2

go 1.24

require (
	github.com/mholt/acmez/v3 v3.1.0
	github.com/quic-go/quic-go v0.50.0
)
`

const caddyAdvisory = `{
  "schema_version": "1.9.0",
  "id": "GHSA-j972-j939-p2v3",
  "aliases": ["CVE-2025-29785", "GO-2025-3735"],
  "summary": "quic-go Has Panic in Path Probe Loss Recovery Handling",
  "affected": [{
    "package": {"ecosystem": "Go", "name": "github.com/quic-go/quic-go"},
    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.50.0"}, {"fixed": "0.50.1"}]}],
    "ecosystem_specific": {"imports": [{"path": "github.com/quic-go/quic-go/internal/ackhandler", "symbols": ["sentPacketHandler.OnLossDetectionTimeout"]}]}
  }]
}`

func writeCaddyFixture(t *testing.T, goMod string, advisory []byte) (SnapshotManifest, MaterialSet, vulnerability.FrozenAdvisory) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	advisoryPath := filepath.Join(t.TempDir(), "advisory.json")
	if err := os.WriteFile(advisoryPath, advisory, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(advisory)
	snapshot := SnapshotManifest{
		SchemaVersion: SnapshotSchemaVersion,
		FindingID:     "vex-caddy",
		Repository:    dir,
		ContentHash:   "snapshot-caddy",
		Files:         []SnapshotFile{{Path: "go.mod", SHA256: hashBytes([]byte(goMod))}},
	}
	materials := MaterialSet{ModuleGraph: &ModuleGraph{
		Source: "go.mod",
		Modules: []ModuleVersion{
			{Path: "github.com/caddyserver/caddy/v2", Main: true},
			{Path: "github.com/mholt/acmez/v3", Version: "v3.1.0"},
			{Path: "github.com/quic-go/quic-go", Version: "v0.50.0"},
		},
		SHA256: hashBytes([]byte(goMod)),
	}}
	frozen := vulnerability.FrozenAdvisory{
		SchemaVersion: vulnerability.FrozenAdvisorySchemaVersion,
		ID:            "CVE-2025-29785",
		ResolvedID:    "GHSA-j972-j939-p2v3",
		Path:          advisoryPath,
		SHA256:        hex.EncodeToString(sum[:]),
	}
	return snapshot, materials, frozen
}

func bindCaddy(t *testing.T, snapshot SnapshotManifest, materials MaterialSet, frozen vulnerability.FrozenAdvisory, requested []string) DependencyApplicability {
	t.Helper()
	raw, err := os.ReadFile(frozen.Path)
	if err != nil {
		t.Fatal(err)
	}
	fact, err := BindDependencyApplicability(DependencyApplicabilityInput{
		Snapshot:     snapshot,
		Materials:    materials,
		Advisory:     frozen,
		AdvisoryRaw:  raw,
		RequestedIDs: requested,
	})
	if err != nil {
		t.Fatal(err)
	}
	return fact
}

func TestDependencyApplicabilityCaddyDeclaredRange(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
	if fact.VersionBasis != DependencyBasisDeclaredRequirement {
		t.Fatalf("version basis = %q, want DECLARED_REQUIREMENT", fact.VersionBasis)
	}
	if fact.Result != DependencyRangeInRange {
		t.Fatalf("result = %s (%s), want IN_RANGE", fact.Result, fact.Reason)
	}
	if fact.ModulePath != "github.com/quic-go/quic-go" || fact.ObservedVersion != "v0.50.0" {
		t.Fatalf("fact = %s@%s", fact.ModulePath, fact.ObservedVersion)
	}
	if fact.AffectedEntry != "affected[0].ranges[type=SEMVER]" {
		t.Fatalf("affected entry = %q", fact.AffectedEntry)
	}
	if len(fact.AffectedRanges) != 1 || fact.AffectedRanges[0].Introduced != "v0.50.0" || fact.AffectedRanges[0].Fixed != "v0.50.1" {
		t.Fatalf("ranges = %+v", fact.AffectedRanges)
	}
	if fact.ManifestPath != "go.mod" || fact.ManifestDigest == "" || !strings.HasPrefix(fact.ManifestSpan, "go.mod:") {
		t.Fatalf("manifest binding = %q %q %q", fact.ManifestPath, fact.ManifestDigest, fact.ManifestSpan)
	}
	if len(fact.FixedVersions) != 1 || fact.FixedVersions[0] != "v0.50.1" {
		t.Fatalf("fixed versions = %v", fact.FixedVersions)
	}
	if fact.AdvisoryDigest != frozen.SHA256 || fact.SnapshotHash != "snapshot-caddy" {
		t.Fatalf("advisory/snapshot binding = %q/%q", fact.AdvisoryDigest, fact.SnapshotHash)
	}
}

func TestDependencyApplicabilityEndpoints(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    DependencyRangeResult
	}{
		{"v0.50.0", DependencyRangeInRange},
		{"v0.50.1", DependencyRangeOutOfRange},
		{"v0.51.0", DependencyRangeOutOfRange},
	} {
		t.Run(tc.version, func(t *testing.T) {
			goMod := strings.Replace(caddyGoMod, "v0.50.0", tc.version, 1)
			snapshot, materials, frozen := writeCaddyFixture(t, goMod, []byte(caddyAdvisory))
			materials.ModuleGraph.Modules[len(materials.ModuleGraph.Modules)-1].Version = tc.version
			fact := bindCaddy(t, snapshot, materials, frozen, []string{"GHSA-j972-j939-p2v3"})
			if fact.Result != tc.want {
				t.Fatalf("result = %s (%s), want %s", fact.Result, fact.Reason, tc.want)
			}
		})
	}
}

func TestDependencyApplicabilityRejections(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))

	t.Run("wrong digest", func(t *testing.T) {
		bad := frozen
		bad.SHA256 = strings.Repeat("0", 64)
		raw := []byte(caddyAdvisory)
		if _, err := BindDependencyApplicability(DependencyApplicabilityInput{
			Snapshot: snapshot, Materials: materials, Advisory: bad, AdvisoryRaw: raw,
		}); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
			t.Fatalf("wrong digest err = %v", err)
		}
	})

	t.Run("wrong alias", func(t *testing.T) {
		fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2000-0001"})
		if fact.Result != DependencyRangeUnknown || !strings.Contains(fact.Reason, "do not match") {
			t.Fatalf("wrong alias fact = %+v", fact)
		}
	})

	t.Run("wrong affected entry", func(t *testing.T) {
		advisory := strings.Replace(caddyAdvisory, "github.com/quic-go/quic-go", "github.com/other/module", 1)
		snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(advisory))
		fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
		if fact.Result != DependencyRangeUnknown || !strings.Contains(fact.Reason, "no advisory affected module matches") {
			t.Fatalf("wrong entry fact = %+v", fact)
		}
	})

	t.Run("missing range", func(t *testing.T) {
		advisory := strings.Replace(caddyAdvisory, `"ranges": [{"type": "SEMVER", "events": [{"introduced": "0.50.0"}, {"fixed": "0.50.1"}]}]`, `"ranges": []`, 1)
		snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(advisory))
		fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
		if fact.Result != DependencyRangeUnknown || !strings.Contains(fact.Reason, "no SEMVER affected range") {
			t.Fatalf("missing range fact = %+v", fact)
		}
	})

	t.Run("go.mod digest drift", func(t *testing.T) {
		drifted := snapshot
		drifted.Files = append([]SnapshotFile(nil), snapshot.Files...)
		drifted.Files[0].SHA256 = strings.Repeat("f", 64)
		raw, _ := os.ReadFile(frozen.Path)
		_, err := BindDependencyApplicability(DependencyApplicabilityInput{
			Snapshot: drifted, Materials: materials, Advisory: frozen, AdvisoryRaw: raw,
			RequestedIDs: []string{"CVE-2025-29785"},
		})
		if err == nil || !strings.Contains(err.Error(), "digest drift") {
			t.Fatalf("go.mod drift err = %v", err)
		}
	})

	t.Run("unresolved replacement", func(t *testing.T) {
		goMod := caddyGoMod + "\nreplace github.com/quic-go/quic-go => ../local-quic-go\n"
		snapshot, materials, frozen := writeCaddyFixture(t, goMod, []byte(caddyAdvisory))
		fact := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
		if fact.Result != DependencyRangeUnknown || fact.VersionBasis != DependencyBasisDeclaredRequirement ||
			!strings.Contains(fact.Reason, "replace directive") {
			t.Fatalf("replacement fact = %+v", fact)
		}
	})
}

func TestDependencyApplicabilityBuildScopeDoesNotRewriteDeclaration(t *testing.T) {
	// The declaration selects the affected version; a recorded build that
	// resolves the fixed version is a separate, more specific fact.
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	declared := bindCaddy(t, snapshot, materials, frozen, []string{"CVE-2025-29785"})
	if declared.VersionBasis != DependencyBasisDeclaredRequirement || declared.Result != DependencyRangeInRange {
		t.Fatalf("declared fact = %+v", declared)
	}

	buildMaterials := MaterialSet{ModuleGraph: &ModuleGraph{
		Source:   "go list -m -json all",
		Complete: true,
		Modules: []ModuleVersion{
			{Path: "github.com/caddyserver/caddy/v2", Main: true},
			{Path: "github.com/quic-go/quic-go", Version: "v0.50.1"},
		},
		SHA256: "module-list",
	}}
	build := bindCaddy(t, snapshot, buildMaterials, frozen, []string{"CVE-2025-29785"})
	if build.VersionBasis != DependencyBasisResolvedBuild || build.Result != DependencyRangeOutOfRange {
		t.Fatalf("build fact = %+v", build)
	}
	if build.BuildHash == "" {
		t.Fatal("build-scoped fact has no build hash")
	}
	if declared.ObservedVersion != "v0.50.0" || declared.Result != DependencyRangeInRange {
		t.Fatal("build fact rewrote the declaration")
	}
}

func TestAdoptPreparedAdvisoryUsesRealBytes(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	raw := []byte(caddyAdvisory)
	res := Stage0Result{
		Input: FindingInput{Finding: Finding{
			FindingID: "vex-caddy", Vulnerability: Vulnerability{IDs: []string{"CVE-2025-29785"}},
		}},
		Snapshot:  snapshot,
		Materials: materials,
		Advisory:  vulnerability.FrozenAdvisory{ID: "CVE-2025-29785", ResolvedID: "CVE-2025-29785", SHA256: strings.Repeat("0", 64)},
		Investigation: InvestigationInputs{Records: []CapturedRecord{{
			RecordID: "GHSA-j972-j939-p2v3", Aliases: []string{"CVE-2025-29785"},
			SHA256: frozen.SHA256, Raw: raw,
		}}},
	}
	adopted, err := AdoptPreparedAdvisory(&res, res.Investigation)
	if err != nil || !adopted {
		t.Fatalf("adopt = %v err=%v", adopted, err)
	}
	if res.Advisory.SHA256 != frozen.SHA256 || res.Advisory.ResolvedID != "GHSA-j972-j939-p2v3" {
		t.Fatalf("adopted advisory = %+v", res.Advisory)
	}
	if res.Resolution == nil || res.Resolution.Projection.Module != "github.com/quic-go/quic-go" {
		t.Fatalf("adopted resolution = %+v", res.Resolution)
	}
	if err := BindStage0DependencyApplicability(&res); err != nil {
		t.Fatal(err)
	}
	if res.Dependency == nil || res.Dependency.Result != DependencyRangeInRange {
		t.Fatalf("adopted dependency = %+v", res.Dependency)
	}
}

func TestAdoptPreparedAdvisoryRejectsDuplicateIdentity(t *testing.T) {
	_, _, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	raw := []byte(caddyAdvisory)
	rec := CapturedRecord{RecordID: "GHSA-j972-j939-p2v3", Aliases: []string{"CVE-2025-29785"}, SHA256: frozen.SHA256, Raw: raw}
	res := Stage0Result{
		Input:         FindingInput{Finding: Finding{Vulnerability: Vulnerability{IDs: []string{"CVE-2025-29785"}}}},
		Investigation: InvestigationInputs{Records: []CapturedRecord{rec, rec}},
	}
	if adopted, err := AdoptPreparedAdvisory(&res, res.Investigation); err == nil || adopted || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("duplicate identity adopted=%v err=%v", adopted, err)
	}
}

func TestBindStage0DependencyApplicabilityFromCapturedRecord(t *testing.T) {
	snapshot, materials, frozen := writeCaddyFixture(t, caddyGoMod, []byte(caddyAdvisory))
	raw := []byte(caddyAdvisory)
	frozen.Path = ""
	res := Stage0Result{
		Input: FindingInput{Finding: Finding{
			FindingID:     "vex-caddy",
			Vulnerability: Vulnerability{IDs: []string{"CVE-2025-29785"}},
		}},
		Snapshot:  snapshot,
		Materials: materials,
		Advisory:  frozen,
		Investigation: InvestigationInputs{Records: []CapturedRecord{{
			RecordID: "GHSA-j972-j939-p2v3",
			Aliases:  []string{"CVE-2025-29785", "GO-2025-3735"},
			SHA256:   frozen.SHA256,
			Raw:      raw,
		}}},
	}
	if err := BindStage0DependencyApplicability(&res); err != nil {
		t.Fatal(err)
	}
	if res.Dependency == nil {
		t.Fatal("no dependency fact")
	}
	if res.Dependency.Result != DependencyRangeInRange || res.Dependency.VersionBasis != DependencyBasisDeclaredRequirement {
		t.Fatalf("captured-record fact = %+v", res.Dependency)
	}
}
