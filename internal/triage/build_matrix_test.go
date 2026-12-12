package triage

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildMatrixRequiresEveryProfile(t *testing.T) {
	const id = "GO-2000-0001"
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.24\n")
	writeLeanTriageFile(t, repo, "cmd/app/main.go", "package main\n\nfunc main() {}\n")
	adv := &Advisory{ID: id, Affected: []AffectedPackage{{Ecosystem: "Go", Package: "example.com/dep", Symbols: []string{"Run"}}}}
	data, err := json.Marshal(adv)
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	writeLeanTriageFile(t, cache, filepath.ToSlash(filepath.Join("advisory", advisoryFileID(id)+advisoryCacheSuffix)), string(data))
	bin, log := writeGovulncheckFake(t, t.TempDir(), `
case "$GOOS/$GOARCH/$GOARM" in
  linux/arm/5|linux/arm/7|freebsd/amd64/) ;;
  *) echo "unexpected platform: $GOOS/$GOARCH/$GOARM" >&2; exit 1 ;;
esac
printf '{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","scan_mode":"source","scan_level":"symbol"}}\n'
if [ "$GOARM" = 7 ]; then
  printf '{"SBOM":{"modules":[{"path":"example.com/product","version":""},{"path":"example.com/dep","version":"v1.0.0"}],"roots":["example.com/product/cmd/app"]}}\n'
  printf '{"osv":{"id":"GO-2000-0001","affected":[{"ecosystem_specific":{"imports":[{"path":"example.com/dep","symbols":["Run"]}]}}]}}\n'
  printf '{"finding":{"osv":"GO-2000-0001","trace":[{"module":"example.com/dep","package":"example.com/dep","function":"Run"},{"module":"example.com/product","package":"example.com/product/cmd/app","function":"main","position":{"filename":"cmd/app/main.go","line":3}}]}}\n'
else
  printf '{"SBOM":{"modules":[{"path":"example.com/product","version":""}],"roots":["example.com/product/cmd/app"]}}\n'
fi
`)
	profiles := []BuildProfile{
		{Target: "./cmd/app", GOOS: "linux", GOARCH: "arm", GOARM: "5"},
		{Target: "./cmd/app", GOOS: "freebsd", GOARCH: "amd64"},
	}
	cfg := Config{
		Case: Case{CVE: id, RepoPath: repo, OutDir: t.TempDir()}, CacheDir: cache,
		Govulncheck: GovulncheckConfig{Bin: bin, BuildProfiles: profiles, MaxConcurrent: 2},
	}
	full, err := Run(context.Background(), cfg)
	if err != nil || full.Error != "" || full.SnapshotVerdict != VerdictNotAffected || !full.Policy.Accepted || full.Verdict != VerdictUnknown {
		t.Fatalf("complete matrix = %+v, err = %v", full, err)
	}
	if len(full.BuildProfiles) != 2 || full.BuildProfiles[0].Scope.GOARM != "5" || full.BuildProfiles[1].Scope.GOOS != "freebsd" {
		t.Fatalf("profile measurements = %+v", full.BuildProfiles)
	}
	if status := vexDocumentFor(full).Statements[0].Status; status != "under_investigation" {
		t.Fatalf("product VEX status = %s", status)
	}
	if got := ScoreBench([]BenchCase{{TaskID: "case", GroundTruth: "not_exploitable", GroundTruthCategory: "code_not_reachable"}}, map[string]*Decision{"case": full}); got.Correct != 0 || got.CategoryCorrect != 0 || got.Abstain != 1 {
		t.Fatalf("declared profiles counted as a repository-wide label: %+v", got)
	}
	benchCase := BenchCase{TaskID: "case", CVE: id, BuildProfiles: profiles, GroundTruth: "not_exploitable", GroundTruthCategory: "code_not_reachable"}
	decisions := map[string]*Decision{"case": full}
	if got := ScoreBench([]BenchCase{benchCase}, decisions); got.Correct != 1 || got.CategoryCorrect != 1 {
		t.Fatalf("matching profile score = %+v", got)
	}
	fixed := *full
	fixed.Category = CategoryCodeNotPresent
	fixed.BuildProfiles = append([]BuildProfileResult(nil), full.BuildProfiles...)
	for i := range fixed.BuildProfiles {
		fixed.BuildProfiles[i].Category = CategoryCodeNotPresent
		fixed.BuildProfiles[i].Policy.Closed = "fixed_code"
	}
	if got := benchmarkVerdict(benchCase, &fixed); got != VerdictNotAffected {
		t.Fatalf("matrix with fixed source for every profile scored %s", got)
	}
	fixed.BuildProfiles[0].Policy.Closed = ""
	if got := benchmarkVerdict(benchCase, &fixed); got != VerdictUnknown {
		t.Fatalf("matrix with incomplete fixed-source proof scored %s", got)
	}
	benchCase.GroundTruth = "exploitable"
	if got := ScoreBench([]BenchCase{benchCase}, decisions); got.FalseSafe != 1 || got.Correct != 0 {
		t.Fatalf("false-safe profile score = %+v", got)
	}
	benchCase.BuildProfiles = profiles[:1]
	if got := ScoreBench([]BenchCase{benchCase}, decisions); got.Abstain != 1 || got.FalseSafe != 0 {
		t.Fatalf("different profile scope score = %+v", got)
	}
	cfg.Govulncheck.BuildProfiles = append(profiles, BuildProfile{Target: "./cmd/app", GOOS: "linux", GOARCH: "arm", GOARM: "7"})
	partial, err := Run(context.Background(), cfg)
	if err != nil || partial.Error != "" || partial.SnapshotVerdict != VerdictUnknown || partial.Policy.Accepted || len(partial.BuildProfiles) != 3 {
		t.Fatalf("matrix with reachable profile = %+v, err = %v", partial, err)
	}
	changed := partial.BuildProfiles[2]
	if changed.Error != "" || changed.Verdict != VerdictUnknown || len(changed.Observations) != 1 ||
		!strings.Contains(changed.Observations[0].Result, "level=symbol") {
		t.Fatalf("reachable profile = %+v", changed)
	}
	if got := fakeGovulncheckScanCount(t, log); got != 3 {
		t.Fatalf("scanner invocations = %d, want 3 distinct profiles", got)
	}
}

func TestBuildMatrixMeasuresNestedModuleAndEveryRoot(t *testing.T) {
	const id = "GO-2000-0001"
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.24\n\nrequire example.com/unrelated v1.0.0\n")
	writeLeanTriageFile(t, repo, "one/one.go", "package one\n")
	writeLeanTriageFile(t, repo, "two/two.go", "package two\n")
	writeLeanTriageFile(t, repo, "tools/tool/go.mod", "module example.com/tool\n\ngo 1.24\n")
	writeLeanTriageFile(t, repo, "tools/tool/main.go", "package main\n\nfunc main() {}\n")
	cache := t.TempDir()
	writeLeanTriageFile(t, cache, filepath.ToSlash(filepath.Join("advisory", advisoryFileID(id)+advisoryCacheSuffix)),
		`{"id":"GO-2000-0001","affected":[{"ecosystem":"Go","package":"example.com/dependency"}]}`)
	bin, log := writeGovulncheckFake(t, t.TempDir(), `
printf '{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","scan_mode":"source","scan_level":"symbol"}}\n'
case "$PWD" in
  */tools/tool) roots='"example.com/tool"'; module=example.com/tool ;;
  *) roots='"example.com/product/one","example.com/product/two"'; module=example.com/product ;;
esac
case "$*" in *incomplete*) roots='"example.com/product/one"' ;; esac
case "$*" in *selected*) extra=',{"path":"example.com/dependency","version":"v1.0.0"}' ;; esac
printf '{"SBOM":{"modules":[{"path":"%s","version":""}%s],"roots":[%s]}}\n' "$module" "$extra" "$roots"
`)
	profiles := []BuildProfile{
		{Target: "./...", GOOS: "linux", GOARCH: "amd64"},
		{Target: ".", ModuleDir: "tools/tool", GOOS: "linux", GOARCH: "amd64"},
	}
	cfg := Config{Case: Case{CVE: id, RepoPath: repo, OutDir: t.TempDir()}, CacheDir: cache,
		Govulncheck: GovulncheckConfig{Bin: bin, BuildProfiles: profiles}}
	complete, err := Run(context.Background(), cfg)
	if err != nil || complete.Error != "" || complete.SnapshotVerdict != VerdictNotAffected {
		t.Fatalf("complete matrix = %+v, err = %v", complete, err)
	}
	root, nested := complete.BuildProfiles[0].Scope, complete.BuildProfiles[1].Scope
	if nested.ModuleDir != "tools/tool" || nested.Package != "example.com/tool" || nested.SnapshotSHA256 != root.SnapshotSHA256 {
		t.Fatalf("root = %+v, nested = %+v", root, nested)
	}
	profiles[0].Tags = "incomplete"
	partial, err := Run(context.Background(), cfg)
	if err != nil || partial.SnapshotVerdict != VerdictUnknown || !strings.Contains(partial.BuildProfiles[0].Error, "root package coverage") {
		t.Fatalf("incomplete matrix = %+v, err = %v", partial, err)
	}
	profiles[0].Tags = "selected"
	selected, err := Run(context.Background(), cfg)
	if err != nil || selected.SnapshotVerdict != VerdictUnknown || selected.BuildProfiles[0].Error != "" {
		t.Fatalf("matrix with a measured transitive module = %+v, err = %v", selected, err)
	}
	profiles[1].ModuleDir = "../outside"
	escaped, err := Run(context.Background(), cfg)
	if err != nil || escaped.SnapshotVerdict != VerdictUnknown || !strings.Contains(escaped.Error, "relative to the snapshot") {
		t.Fatalf("escaped matrix = %+v, err = %v", escaped, err)
	}
	if got := fakeGovulncheckScanCount(t, log); got != 4 {
		t.Fatalf("scanner invocations = %d, want 4", got)
	}
}

func TestBuildInventoryNeedsExactAdvisoryPackageAbsence(t *testing.T) {
	const id = "GO-2000-0001"
	const affected = "example.com/dep/parser"
	env := Env{
		Advisory:           &Advisory{ID: id, Affected: []AffectedPackage{{Ecosystem: "Go", Package: "example.com/dep", ImportPaths: []string{affected}}}},
		GovulncheckScan:    &GovulncheckScan{Status: govulncheckStatusOK, Modules: map[string]string{"example.com/dep": "v1.0.0"}},
		buildAdvisoryAlias: &buildAdvisoryAlias{Package: affected},
	}
	for _, test := range []struct {
		name  string
		paths []string
		want  VerifyStatus
	}{
		{"affected package absent", []string{"example.com/dep/other"}, StatusVerified},
		{"affected package present", []string{affected}, StatusUnverified},
		{"inventory missing", nil, StatusUnverified},
	} {
		t.Run(test.name, func(t *testing.T) {
			env.buildPackagePaths = test.paths
			claim := &Claim{Check: CheckGovulncheckUnreachable, Subject: id}
			if got, reason := checkGovulncheckFinding(context.Background(), env, claim); got != test.want {
				t.Fatalf("verification = %s (%s), want %s", got, reason, test.want)
			}
		})
	}
}
