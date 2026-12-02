package triage

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
)

// TestExactFixMaterialResolvesRecordedOwner pins the alias-overlap fix
// identity: the primary record lists the supplemental record's canonical id
// as an alias, and both records carry a fix at the same locator. The exact
// supplemental material id must still return the supplemental owner's bytes
// and the projection must keep that owner digest.
func TestExactFixMaterialResolvesRecordedOwner(t *testing.T) {
	primaryRaw := []byte("primary advisory bytes")
	supplementalRaw := []byte("supplemental advisory bytes")
	primaryDigest := hashBytes(primaryRaw)
	supplementalDigest := hashBytes(supplementalRaw)
	locator := "https://example.test/fix/one.diff"
	primaryFix := []byte("primary fix bytes")
	supplementalFix := []byte("supplemental fix bytes")
	inputs := InvestigationInputs{
		Records: []CapturedRecord{
			{
				RecordID: "GHSA-w73w-5m7g-f7qc", Aliases: []string{"CVE-2020-26160", "GO-2020-0017"},
				SHA256: primaryDigest, Size: int64(len(primaryRaw)), Raw: primaryRaw,
			},
			{
				RecordID: "GO-2020-0017", Aliases: []string{"CVE-2020-26160"},
				SHA256: supplementalDigest, Size: int64(len(supplementalRaw)), Raw: supplementalRaw,
			},
		},
		Fixes: []CapturedFix{
			{
				RecordID: "GHSA-w73w-5m7g-f7qc", RecordSHA256: primaryDigest, Locator: locator,
				Outcome: CapturedFixCaptured, SHA256: hashBytes(primaryFix), Size: int64(len(primaryFix)), Raw: primaryFix,
			},
			{
				RecordID: "GO-2020-0017", RecordSHA256: supplementalDigest, Locator: locator,
				Outcome: CapturedFixCaptured, SHA256: hashBytes(supplementalFix), Size: int64(len(supplementalFix)), Raw: supplementalFix,
			},
		},
	}

	materialID := CapturedFixMaterialID("GO-2020-0017", locator)
	material, raw, ok := inputs.ResolveMaterial(materialID)
	if !ok {
		t.Fatalf("supplemental fix material %q did not resolve", materialID)
	}
	if string(raw) != string(supplementalFix) {
		t.Fatalf("supplemental fix material resolved to %q, want %q", raw, supplementalFix)
	}
	if material.RecordID != "GO-2020-0017" || material.RecordSHA256 != supplementalDigest {
		t.Fatalf("supplemental fix material identity = %+v", material)
	}

	primaryMaterial, primaryBytes, ok := inputs.ResolveMaterial(CapturedFixMaterialID("GHSA-w73w-5m7g-f7qc", locator))
	if !ok || string(primaryBytes) != string(primaryFix) {
		t.Fatalf("primary fix material resolved to %q (ok=%t), want %q", primaryBytes, ok, primaryFix)
	}
	if primaryMaterial.RecordSHA256 != primaryDigest {
		t.Fatalf("primary fix material owner digest = %q, want %q", primaryMaterial.RecordSHA256, primaryDigest)
	}

	projection := inputs.Projection()
	for _, fix := range projection.Fixes {
		switch fix.RecordID {
		case "GHSA-w73w-5m7g-f7qc":
			if fix.RecordSHA256 != primaryDigest {
				t.Fatalf("primary fix projection owner digest = %q, want %q", fix.RecordSHA256, primaryDigest)
			}
		case "GO-2020-0017":
			if fix.RecordSHA256 != supplementalDigest {
				t.Fatalf("supplemental fix projection owner digest = %q, want %q", fix.RecordSHA256, supplementalDigest)
			}
		}
	}
}

// TestPublicationPrimaryAdvisoryUsesDigestSelector pins publication to the
// same digest-bound primary selector adoption and replay use. The Echo alias
// overlap makes the id/alias match ambiguous; the reviewed relation names the
// primary digest, so publication must still restore the primary bytes.
func TestPublicationPrimaryAdvisoryUsesDigestSelector(t *testing.T) {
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
			{
				RecordID: "GHSA-w73w-5m7g-f7qc", Aliases: []string{"CVE-2020-26160"},
				SHA256: primaryDigest, Size: int64(len(primary)), Raw: primary,
			},
			{
				RecordID: "GO-2020-0017", Aliases: []string{"GHSA-w73w-5m7g-f7qc", "CVE-2020-26160"},
				SHA256: supplementalDigest, Size: int64(len(supplemental)), Raw: supplemental,
			},
		},
		SupplementalAdvisoryRelations: []SupplementalAdvisoryRelation{{
			PrimaryAdvisoryDigest:      primaryDigest,
			SupplementalAdvisoryDigest: supplementalDigest,
		}},
	}

	got, err := publicationPrimaryAdvisory(inputs, []string{"CVE-2020-26160"})
	if err != nil {
		t.Fatalf("publication advisory selection: %v", err)
	}
	if string(got) != string(primary) {
		t.Fatalf("publication advisory bytes are not the digest-bound primary")
	}

	// Historical relation-free artifacts keep the deterministic fallback.
	historical := inputs
	historical.SupplementalAdvisoryRelations = nil
	got, err = publicationPrimaryAdvisory(historical, []string{"CVE-2020-26160"})
	if err != nil || string(got) != string(primary) {
		t.Fatalf("relation-free publication fallback = %q err=%v, want the primary record", got, err)
	}

	// An explicit relation that cannot resolve its primary digest fails
	// closed instead of silently publishing without advisory bytes.
	missing := inputs
	missing.Records = inputs.Records[:1]
	missing.Records[0].SHA256 = strings.Repeat("0", 64)
	if _, err := publicationPrimaryAdvisory(missing, []string{"CVE-2020-26160"}); err == nil {
		t.Fatal("unresolvable explicit primary digest did not fail publication")
	}
}

// TestSourceTargetCoverageComparesLibraryRootAndBuild pins exact source-target
// coverage: a scoped library root cannot cover a different root, module root
// or build, and a narrow library scope cannot cover an unscoped request.
func TestSourceTargetCoverageComparesLibraryRootAndBuild(t *testing.T) {
	build := func(goarch string, tags ...string) *domain.ProductTarget {
		return &domain.ProductTarget{
			GOOS: "linux", GOARCH: goarch, BuildTags: tags, CGOEnabled: false,
			Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
		}
	}
	requested := TriageTarget{
		Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap",
		Entrypoint: "./one", ModuleRoot: ".", Build: build("amd64"),
	}
	same := requested
	same.Build = build("amd64")
	if coverage, _, _ := compareTriageTargets(requested, same, nil); coverage != TriageCoverageCovered {
		t.Fatalf("matching library root coverage = %s", coverage)
	}

	otherEntrypoint := requested
	otherEntrypoint.Entrypoint = "./two"
	otherEntrypoint.Build = build("amd64")
	if coverage, _, _ := compareTriageTargets(requested, otherEntrypoint, nil); coverage != TriageCoverageNotCovered {
		t.Fatalf("different library entrypoint coverage = %s", coverage)
	}

	otherRoot := requested
	otherRoot.ModuleRoot = "sub"
	otherRoot.Build = build("amd64")
	if coverage, _, _ := compareTriageTargets(requested, otherRoot, nil); coverage != TriageCoverageNotCovered {
		t.Fatalf("different library module root coverage = %s", coverage)
	}

	otherBuild := requested
	otherBuild.Build = build("arm64")
	if coverage, _, _ := compareTriageTargets(requested, otherBuild, nil); coverage != TriageCoverageNotCovered {
		t.Fatalf("different library build coverage = %s", coverage)
	}

	otherTags := requested
	otherTags.Build = build("amd64", "ts2019")
	if coverage, _, _ := compareTriageTargets(requested, otherTags, nil); coverage != TriageCoverageNotCovered {
		t.Fatalf("different library build tags coverage = %s", coverage)
	}

	unscoped := TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap"}
	if coverage, _, _ := compareTriageTargets(requested, unscoped, nil); coverage == TriageCoverageCovered {
		t.Fatal("unscoped source analysis covered a scoped library root request")
	}
	if coverage, _, _ := compareTriageTargets(unscoped, requested, nil); coverage == TriageCoverageCovered {
		t.Fatal("narrow library scope covered an unscoped source request")
	}
	if coverage, _, _ := compareTriageTargets(unscoped, unscoped, nil); coverage != TriageCoverageCovered {
		t.Fatalf("historical snapshot-only coverage = %s", coverage)
	}
}

// TestLiteralDotTraceSelector uses the symbolic package.symbol selector while
// the recipe root is the literal "."; the trace is accepted only when its
// resolved source package is the independently pinned RootImportPath.
func TestLiteralDotTraceSelector(t *testing.T) {
	scope := ReleasePackageScope{
		Target: domain.ProductTarget{
			GOOS: "linux", GOARCH: "amd64", CGOEnabled: false,
			Source: domain.ProductTargetSourceOperatorDeclared, Scope: domain.ProductTargetScopeOperator,
		},
		Entrypoint: ".", ModuleRoot: ".",
	}
	inputs := func(sourcePackage string) ReachabilityFactInput {
		data, err := json.Marshal(map[string]any{
			"resolved":           true,
			"closure":            "CLOSED",
			"release_bound":      true,
			"entrypoint":         sourcePackage + ".main",
			"static_path_absent": false,
			"path": map[string]any{
				"complete":             true,
				"entrypoint_qualified": true,
				"partial_edges":        0,
				"source": map[string]any{
					"package": sourcePackage, "symbol": "main", "product": true, "entrypoint": true,
				},
				"edges": []map[string]any{{"completeness": "COMPLETE", "possible": false}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		obs := reachabilityObservation(t, "det-dot", "trace_call_path", "COMPLETE", "example.com/vuln.Parse", string(data))
		return ReachabilityFactInput{
			FindingID: "vex-dot", SnapshotHash: "snap",
			ReleaseScope:        &scope,
			ReleaseScopeBinding: &affected.ReleasePackageScopeBinding{RootImportPath: "example.com/app"},
			AffectedSymbols:     []AffectedSymbol{{Package: "example.com/vuln", Symbol: "Parse"}},
			Observations:        []RecordedObservation{obs},
		}
	}

	facts := BuildReachabilityFacts(inputs("example.com/app"))
	found := false
	for _, fact := range facts {
		if fact.Subject != "example.com/vuln.Parse" {
			continue
		}
		if fact.Kind == ReachabilityFactUnresolved && strings.Contains(fact.Reason, "outside the selected release entrypoint") {
			t.Fatalf("literal-dot root trace was rejected before the pinned root match: %+v", fact)
		}
		if fact.Kind == ReachabilityFactStaticPathObserved {
			found = true
		}
	}
	if !found {
		t.Fatalf("literal-dot root trace produced no static path fact: %+v", facts)
	}

	for _, fact := range BuildReachabilityFacts(inputs("example.com/other")) {
		if fact.Subject == "example.com/vuln.Parse" && fact.Kind == ReachabilityFactStaticPathObserved {
			t.Fatalf("trace from an unpinned source package became a path fact: %+v", fact)
		}
	}
}
