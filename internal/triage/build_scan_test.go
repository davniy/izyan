package triage

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildScanScopesVerdictAndCache(t *testing.T) {
	repo := t.TempDir()
	writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.24\n")
	writeLeanTriageFile(t, repo, "cmd/one/main.go", "package main\n\nfunc main() {}\n")
	writeLeanTriageFile(t, repo, "cmd/two/main.go", "package main\n\nfunc main() {}\n")
	const id = "GO-2000-0001"
	adv := &Advisory{ID: id, Affected: []AffectedPackage{{Ecosystem: "Go", Package: "example.com/dependency"}}}
	data, err := json.Marshal(adv)
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	writeLeanTriageFile(t, cache, filepath.ToSlash(filepath.Join("advisory", advisoryFileID(id)+advisoryCacheSuffix)), string(data))
	bin, log := writeGovulncheckFake(t, t.TempDir(), `if [ -n "$IZYAN_TEST_MUTATE_SNAPSHOT" ]; then
    printf '\n// modified during the scan\n' >> cmd/one/main.go
fi
for target do :; done
printf '{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","scan_mode":"source","scan_level":"symbol"}}\n'
printf '{"SBOM":{"modules":[{"path":"example.com/product","version":""}],"roots":["example.com/product/%s"]}}\n' "${target#./}"
`)
	cfg := Config{
		Case: Case{CVE: id, RepoPath: repo, OutDir: t.TempDir()}, CacheDir: cache,
		Govulncheck: GovulncheckConfig{Bin: bin, Target: "./cmd/one", Tags: "example"},
	}
	run := func() *Decision {
		t.Helper()
		d, err := Run(context.Background(), cfg)
		if err != nil || d.Error != "" || d.BuildVerdict != VerdictNotAffected || d.Verdict != VerdictUnknown || !d.Policy.Accepted {
			t.Fatalf("build decision = %+v, err = %v", d, err)
		}
		if d.Case.BuildScope == nil || d.Case.BuildScope.Target != cfg.Govulncheck.Target ||
			d.Case.BuildScope.Tags != cfg.Govulncheck.Tags || d.Case.BuildScope.GoVersion != "go1.26.1" || d.Usage.LLMCalls != 0 {
			t.Fatalf("missing measured build information: %+v", d.Case.BuildScope)
		}
		if got := vexDocumentFor(d).Statements[0].Status; got != "under_investigation" {
			t.Fatalf("repository-wide VEX status = %s", got)
		}
		if got := ScoreBench([]BenchCase{{TaskID: "case", GroundTruth: "not_exploitable"}}, map[string]*Decision{"case": d}); got.Correct != 0 || got.Abstain != 1 {
			t.Fatalf("scoped decision counted as a repository-wide label: %+v", got)
		}
		return d
	}
	first := run()
	run()
	if got := fakeGovulncheckScanCount(t, log); got != 1 {
		t.Fatalf("same snapshot/target scans = %d, want 1", got)
	}
	cfg.Govulncheck.Target = "./cmd/two"
	run()
	const editedSource = "package main\n\nfunc main() { println(1) }\n"
	writeLeanTriageFile(t, repo, "cmd/one/main.go", editedSource)
	cfg.Govulncheck.Target = "./cmd/one"
	if last := run(); last.Case.BuildScope.SnapshotSHA256 == first.Case.BuildScope.SnapshotSHA256 {
		t.Fatal("source edit did not change the snapshot digest")
	}
	if got := fakeGovulncheckScanCount(t, log); got != 3 {
		t.Fatalf("changed target and snapshot scans = %d, want 3", got)
	}
	cfg.Govulncheck.Tags = "different-profile"
	t.Setenv("IZYAN_TEST_MUTATE_SNAPSHOT", "1")
	d, err := Run(context.Background(), cfg)
	if err != nil || d.Verdict != VerdictUnknown || !strings.Contains(d.Error, "snapshot changed") {
		t.Fatalf("changed snapshot decision = %+v, err = %v", d, err)
	}
	t.Setenv("IZYAN_TEST_MUTATE_SNAPSHOT", "")
	// Restore the initial bytes and retry the exact measurement key. A scan
	// that observed modified source must not have populated that entry.
	writeLeanTriageFile(t, repo, "cmd/one/main.go", editedSource)
	run()
	if got := fakeGovulncheckScanCount(t, log); got != 5 {
		t.Fatalf("restored snapshot scans = %d, want 5", got)
	}
}

func TestBuildScanDoesNotBroadenFailedTarget(t *testing.T) {
	repo := leanTriageFixtureRepo(t)
	writeLeanTriageFile(t, repo, "cmd/app/main.go", "package main\n\nfunc main() {}\n")
	adv := releaseClosureAdvisory("Run")
	cache := t.TempDir()
	data, err := json.Marshal(adv)
	if err != nil {
		t.Fatal(err)
	}
	writeLeanTriageFile(t, cache, filepath.ToSlash(filepath.Join("advisory", advisoryFileID(adv.ID)+advisoryCacheSuffix)), string(data))
	bin, log := writeGovulncheckFake(t, t.TempDir(), "echo target-failed >&2\nexit 1\n")
	cfg := Config{Case: Case{CVE: adv.ID, RepoPath: repo, OutDir: t.TempDir()}, CacheDir: cache,
		Govulncheck: GovulncheckConfig{Bin: bin, Target: "./cmd/app"}}
	d, err := Run(context.Background(), cfg)
	if err != nil || d.Verdict != VerdictUnknown || !strings.Contains(d.Error, "target-failed") {
		t.Fatalf("failed target decision = %+v, err = %v", d, err)
	}
	if got := fakeGovulncheckScanCount(t, log); got != 1 {
		t.Fatalf("failed target used fallback roots: %d scans", got)
	}
	cfg.Govulncheck.Target = "./..."
	d, err = Run(context.Background(), cfg)
	if err != nil || d.Verdict != VerdictUnknown || !strings.Contains(d.Error, "one package directory") {
		t.Fatalf("invalid target decision = %+v, err = %v", d, err)
	}
}
