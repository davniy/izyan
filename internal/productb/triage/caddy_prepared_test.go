package triage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/productb/vulnerability"
)

// TestCaddyPreparedCaseBindsDeclaredRange exercises the exact pinned Caddy
// case from the tracked fixture inventory. It never calls a model or the
// network; the required fixture lane fails when the checkout, advisory or
// content digest is absent or drifted.
func TestCaddyPreparedCaseBindsDeclaredRange(t *testing.T) {
	fixture := requireTriageFixture(t, "caddy")

	advisoryRaw, err := os.ReadFile(fixture.AdvisoryPath)
	if err != nil {
		t.Fatalf("pinned Caddy advisory: %v", err)
	}
	goModBytes, err := os.ReadFile(filepath.Join(fixture.Root, "go.mod"))
	if err != nil {
		t.Fatalf("pinned Caddy go.mod: %v", err)
	}
	snapshot := SnapshotManifest{
		SchemaVersion: SnapshotSchemaVersion,
		FindingID:     fixture.FindingID,
		Repository:    fixture.Root,
		ContentHash:   fixture.ContentSHA256,
		Files:         []SnapshotFile{{Path: "go.mod", SHA256: hashBytes(goModBytes), Size: int64(len(goModBytes))}},
	}
	materials, err := CollectMaterials(context.Background(), snapshot, SiteConfig{}, nil)
	if err != nil {
		t.Fatalf("collect Caddy materials: %v", err)
	}
	frozen := vulnerability.FrozenAdvisory{
		SchemaVersion: vulnerability.FrozenAdvisorySchemaVersion,
		ID:            fixture.CVEID,
		ResolvedID:    fixture.CVEID,
		Path:          fixture.AdvisoryPath,
		SHA256:        fixture.AdvisorySHA,
	}
	fact, err := BindDependencyApplicability(DependencyApplicabilityInput{
		Snapshot:     snapshot,
		Materials:    materials,
		Advisory:     frozen,
		AdvisoryRaw:  advisoryRaw,
		RequestedIDs: []string{fixture.CVEID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fact.Result != DependencyRangeInRange {
		t.Fatalf("prepared Caddy fact = %s (%s), want IN_RANGE", fact.Result, fact.Reason)
	}
	if fact.VersionBasis != DependencyBasisDeclaredRequirement {
		t.Fatalf("version basis = %q, want DECLARED_REQUIREMENT", fact.VersionBasis)
	}
	if fact.ModulePath != "github.com/quic-go/quic-go" || fact.ObservedVersion != "v0.50.0" {
		t.Fatalf("prepared Caddy module = %s@%s", fact.ModulePath, fact.ObservedVersion)
	}
	if fact.AdvisoryDigest != fixture.AdvisorySHA {
		t.Fatalf("advisory digest = %s, want %s", fact.AdvisoryDigest, fixture.AdvisorySHA)
	}
	if !strings.HasPrefix(fact.ManifestSpan, "go.mod:") {
		t.Fatalf("manifest span = %q", fact.ManifestSpan)
	}
}
