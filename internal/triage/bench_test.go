package triage

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	benchSHAAlpha = "1111111111111111111111111111111111111111"
	benchSHABeta  = "2222222222222222222222222222222222222222"
)

func writeBenchTasks(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write tasks: %v", err)
	}
}

func TestLoadBenchCases(t *testing.T) {
	dir := t.TempDir()
	tasksPath := filepath.Join(dir, "tasks.jsonl")
	writeBenchTasks(t, tasksPath,
		`{"task_id":"beta","repo_url":"https://github.com/acme/beta.git","commit_sha":"`+benchSHABeta+`","cve_id":"CVE-2025-2","ground_truth":"not_exploitable","ground_truth_category":"code_not_present","metadata":{"language":"GO","pr_url":"https://github.com/acme/beta/pull/2"}}`,
		`{"task_id":"alpha","repo_url":"https://github.com/acme/alpha","commit_sha":"`+benchSHAAlpha+`","cve_id":"CVE-2025-1","ground_truth":"exploitable","ground_truth_category":"vulnerable","metadata":{"language":"go","pr_url":"https://github.com/acme/alpha/pull/1","go_version":"go1.26.1","distribution":" /dist/alpha.zip "}}`,
		`{"task_id":"gamma","repo_url":"https://github.com/acme/gamma","commit_sha":"`+benchSHABeta+`","cve_id":"CVE-2025-4 GO-2025-0004","ground_truth":"exploitable","ground_truth_category":"vulnerable","metadata":{"language":"go"}}`,
		`{"task_id":"python","repo_url":"https://github.com/acme/python","commit_sha":"`+benchSHAAlpha+`","cve_id":"","ground_truth":"exploitable","ground_truth_category":"vulnerable","metadata":{"language":"python","pr_url":"https://github.com/acme/python/pull/3"}}`,
		``,
	)

	repos := filepath.Join(dir, "repos")
	cases, err := LoadBenchCases(tasksPath, repos)
	if err != nil {
		t.Fatalf("LoadBenchCases: %v", err)
	}
	if len(cases) != 3 {
		t.Fatalf("len(cases) = %d, want 3 (python must be filtered without cve validation): %+v", len(cases), cases)
	}
	if cases[0].TaskID != "alpha" || cases[1].TaskID != "beta" || cases[2].TaskID != "gamma" {
		t.Fatalf("cases not sorted by TaskID: %q, %q, %q", cases[0].TaskID, cases[1].TaskID, cases[2].TaskID)
	}
	alpha := cases[0]
	if alpha.RepoPath != filepath.Join(repos, "acme", "alpha", benchSHAAlpha) {
		t.Errorf("RepoPath = %q", alpha.RepoPath)
	}
	if alpha.RepoURL != "https://github.com/acme/alpha" || alpha.CommitSHA != benchSHAAlpha {
		t.Errorf("repo url/commit = %q/%q", alpha.RepoURL, alpha.CommitSHA)
	}
	if alpha.CVE != "CVE-2025-1" || alpha.GroundTruth != "exploitable" || alpha.GroundTruthCategory != "vulnerable" {
		t.Errorf("labels = %q/%q/%q", alpha.CVE, alpha.GroundTruth, alpha.GroundTruthCategory)
	}
	if alpha.Language != "go" || alpha.PRURL != "https://github.com/acme/alpha/pull/1" || alpha.GoVersion != "go1.26.1" {
		t.Errorf("metadata = %q/%q/%q", alpha.Language, alpha.PRURL, alpha.GoVersion)
	}
	if alpha.Distribution != "/dist/alpha.zip" {
		t.Errorf("alpha Distribution = %q, want the trimmed metadata path", alpha.Distribution)
	}
	if cases[2].GoVersion != "" || cases[2].Distribution != "" {
		t.Errorf("gamma GoVersion/Distribution = %q/%q, want empty when metadata has none", cases[2].GoVersion, cases[2].Distribution)
	}
	if cases[1].RepoPath != filepath.Join(repos, "acme", "beta", benchSHABeta) {
		t.Errorf("beta RepoPath = %q (trailing .git must be stripped)", cases[1].RepoPath)
	}
	if gamma := cases[2]; gamma.CVE != "CVE-2025-4 GO-2025-0004" {
		t.Errorf("gamma cve_id = %q, want the list-capable request", gamma.CVE)
	}

	for _, cveID := range []string{"", " , \t, "} {
		t.Run("rejects empty cve_id "+strconv.Quote(cveID), func(t *testing.T) {
			dir := t.TempDir()
			tasksPath := filepath.Join(dir, "tasks.jsonl")
			writeBenchTasks(t, tasksPath,
				`{"task_id":"bad","repo_url":"https://github.com/acme/bad","commit_sha":"`+benchSHAAlpha+
					`","cve_id":`+strconv.Quote(cveID)+`,"ground_truth":"exploitable","ground_truth_category":"vulnerable","metadata":{"language":"go"}}`,
			)
			_, err := LoadBenchCases(tasksPath, dir)
			if err == nil {
				t.Fatalf("LoadBenchCases accepted cve_id %q", cveID)
			}
			if !strings.Contains(err.Error(), "cve_id") || !strings.Contains(err.Error(), ":1:") {
				t.Fatalf("error does not name the line and field: %v", err)
			}
		})
	}
}

func TestLoadBenchCasesBadSHA(t *testing.T) {
	dir := t.TempDir()
	tasksPath := filepath.Join(dir, "tasks.jsonl")
	writeBenchTasks(t, tasksPath,
		`{"task_id":"bad","repo_url":"https://github.com/acme/bad","commit_sha":"abc123","cve_id":"CVE-2025-9","ground_truth":"exploitable","ground_truth_category":"vulnerable","metadata":{"language":"go"}}`,
	)
	_, err := LoadBenchCases(tasksPath, dir)
	if err == nil {
		t.Fatal("LoadBenchCases accepted a non-40-hex commit_sha")
	}
	if !strings.Contains(err.Error(), "commit_sha") || !strings.Contains(err.Error(), ":1:") {
		t.Fatalf("error does not name the line and field: %v", err)
	}
}

func TestLoadBenchCasesRejectsBadTaskID(t *testing.T) {
	taskLine := func(taskID, groundTruth string) string {
		return `{"task_id":` + strconv.Quote(taskID) + `,` +
			`"repo_url":"https://github.com/acme/alpha","commit_sha":"` + benchSHAAlpha + `",` +
			`"cve_id":"CVE-2025-1","ground_truth":` + strconv.Quote(groundTruth) + `,"ground_truth_category":"vulnerable",` +
			`"metadata":{"language":"go"}}`
	}
	bad := []struct {
		name       string
		taskID     string
		wantReason string
	}{
		{name: "empty", taskID: "", wantReason: "task_id is empty"},
		{name: "parent", taskID: "..", wantReason: "safe directory name"},
		{name: "separator", taskID: "alpha/beta", wantReason: "safe directory name"},
		{name: "backslash", taskID: `alpha\beta`, wantReason: "safe directory name"},
		{name: "dotdot", taskID: "alpha..beta", wantReason: "safe directory name"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tasksPath := filepath.Join(dir, "tasks.jsonl")
			writeBenchTasks(t, tasksPath, taskLine(tc.taskID, "exploitable"))
			_, err := LoadBenchCases(tasksPath, dir)
			if err == nil {
				t.Fatalf("LoadBenchCases accepted task_id %q", tc.taskID)
			}
			if !strings.Contains(err.Error(), "task_id") || !strings.Contains(err.Error(), tc.wantReason) {
				t.Fatalf("error does not name the problem: %v", err)
			}
			if !strings.Contains(err.Error(), ":1:") {
				t.Fatalf("error does not name the line: %v", err)
			}
		})
	}

	t.Run("duplicate", func(t *testing.T) {
		dir := t.TempDir()
		tasksPath := filepath.Join(dir, "tasks.jsonl")
		writeBenchTasks(t, tasksPath,
			taskLine("alpha", "exploitable"),
			taskLine("alpha", "exploitable"),
		)
		_, err := LoadBenchCases(tasksPath, dir)
		if err == nil || !strings.Contains(err.Error(), "duplicate task_id") {
			t.Fatalf("error = %v, want duplicate task_id", err)
		}
		if !strings.Contains(err.Error(), ":2:") {
			t.Fatalf("error does not name the duplicate line: %v", err)
		}
	})

	t.Run("bad ground truth", func(t *testing.T) {
		dir := t.TempDir()
		tasksPath := filepath.Join(dir, "tasks.jsonl")
		writeBenchTasks(t, tasksPath, taskLine("alpha", "probably_safe"))
		_, err := LoadBenchCases(tasksPath, dir)
		if err == nil || !strings.Contains(err.Error(), "ground_truth") {
			t.Fatalf("error = %v, want ground_truth rejection", err)
		}
		if !strings.Contains(err.Error(), ":1:") {
			t.Fatalf("error does not name the line: %v", err)
		}
	})
}

func TestScoreBenchQuadrants(t *testing.T) {
	cases := []BenchCase{
		{TaskID: "correct-exploitable", GroundTruth: "exploitable", GroundTruthCategory: "vulnerable"},
		{TaskID: "correct-safe", GroundTruth: "not_exploitable", GroundTruthCategory: "code_not_present"},
		{TaskID: "false-safe", GroundTruth: "exploitable", GroundTruthCategory: "vulnerable"},
		{TaskID: "false-positive", GroundTruth: "not_exploitable", GroundTruthCategory: "code_not_reachable"},
		{TaskID: "abstain", GroundTruth: "not_exploitable", GroundTruthCategory: "requires_configuration"},
		{TaskID: "failed-nil", GroundTruth: "exploitable", GroundTruthCategory: "vulnerable"},
		{TaskID: "failed-error", GroundTruth: "exploitable", GroundTruthCategory: "vulnerable"},
	}
	decisions := map[string]*Decision{
		"correct-exploitable": {Verdict: VerdictExploitable, Category: CategoryVulnerable, Policy: PolicyResult{Accepted: true}},
		"correct-safe":        {Verdict: VerdictNotAffected, Category: CategoryCodeNotPresent, Policy: PolicyResult{Accepted: true}},
		"false-safe":          {Verdict: VerdictNotAffected, Category: CategoryCodeNotReachable},
		"false-positive":      {Verdict: VerdictExploitable, Category: CategoryVulnerable},
		"abstain":             {Verdict: VerdictUnknown, Category: CategoryUncertain},
		"failed-error":        {Verdict: VerdictExploitable, Category: CategoryUncertain, Error: "boom"},
	}

	sum := ScoreBench(cases, decisions)
	if sum.SchemaVersion != SchemaVersion {
		t.Errorf("SchemaVersion = %q", sum.SchemaVersion)
	}
	if sum.Tasks != 7 || sum.Exploitable != 4 || sum.NotExploitable != 3 {
		t.Errorf("tasks/exploitable/not = %d/%d/%d, want 7/4/3", sum.Tasks, sum.Exploitable, sum.NotExploitable)
	}
	if sum.Correct != 2 || sum.FalseSafe != 1 || sum.FalsePositive != 1 {
		t.Errorf("correct/false-safe/false-positive = %d/%d/%d, want 2/1/1", sum.Correct, sum.FalseSafe, sum.FalsePositive)
	}
	if sum.Abstain != 1 || sum.Failed != 2 || sum.Decided != 4 {
		t.Errorf("abstain/failed/decided = %d/%d/%d, want 1/2/4", sum.Abstain, sum.Failed, sum.Decided)
	}
	if sum.CategoryCorrect != 2 {
		t.Errorf("CategoryCorrect = %d, want 2", sum.CategoryCorrect)
	}
	assertRate(t, "Accuracy", sum.Accuracy, 2.0/7.0)
	assertRate(t, "CategoryAccuracy", sum.CategoryAccuracy, 2.0/7.0)
	assertRate(t, "DecidedRate", sum.DecidedRate, 4.0/7.0)
	assertRate(t, "SafeClearRate", sum.SafeClearRate, 1.0/3.0)
	assertRate(t, "ExploitabilityRecall", sum.ExploitabilityRecall, 1.0/4.0)
	if sum.ElapsedMS != 0 {
		t.Errorf("pure ScoreBench set ElapsedMS = %d", sum.ElapsedMS)
	}
}

func TestScoreBenchCategoryAccuracy(t *testing.T) {
	cases := []BenchCase{
		{TaskID: "a", GroundTruth: "exploitable", GroundTruthCategory: "vulnerable"},
		{TaskID: "b", GroundTruth: "not_exploitable", GroundTruthCategory: "code_not_present"},
		{TaskID: "c", GroundTruth: "exploitable", GroundTruthCategory: "vulnerable"},
		{TaskID: "d", GroundTruth: "not_exploitable", GroundTruthCategory: "code_not_present"},
	}
	decisions := map[string]*Decision{
		"a": {Verdict: VerdictExploitable, Category: CategoryVulnerable},
		"b": {Verdict: VerdictUnknown, Category: CategoryCodeNotPresent},
		"c": {Verdict: VerdictExploitable, Category: CategoryCodeNotReachable},
	}
	sum := ScoreBench(cases, decisions)
	if sum.Tasks != 4 || sum.CategoryCorrect != 2 {
		t.Fatalf("tasks/category correct = %d/%d, want 4/2", sum.Tasks, sum.CategoryCorrect)
	}
	// The denominator is every validated task, including the failed one.
	assertRate(t, "CategoryAccuracy", sum.CategoryAccuracy, 2.0/4.0)

	empty := ScoreBench(nil, nil)
	if empty.Tasks != 0 {
		t.Fatalf("empty tasks = %d", empty.Tasks)
	}
	assertRate(t, "empty CategoryAccuracy", empty.CategoryAccuracy, 0)
}

func assertRate(t *testing.T, name string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 1e-9 {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func TestRunBenchStubAndResume(t *testing.T) {
	const alphaRequest = "CVE-2025-1 GO-2025-0001"
	root := t.TempDir()
	tasksPath := filepath.Join(root, "tasks.jsonl")
	writeBenchTasks(t, tasksPath,
		`{"task_id":"beta","repo_url":"https://github.com/acme/beta","commit_sha":"`+benchSHABeta+`","cve_id":"CVE-2025-2","ground_truth":"not_exploitable","ground_truth_category":"code_not_present","metadata":{"language":"go"}}`,
		`{"task_id":"alpha","repo_url":"https://github.com/acme/alpha","commit_sha":"`+benchSHAAlpha+`","cve_id":"`+alphaRequest+`","ground_truth":"exploitable","ground_truth_category":"vulnerable","metadata":{"language":"go","go_version":"1.26.7","distribution":"/dist/alpha.zip"}}`,
	)
	repos := filepath.Join(root, "repos")
	snapshots := map[string]string{
		alphaRequest: filepath.Join(repos, "acme", "alpha", benchSHAAlpha),
		"CVE-2025-2": filepath.Join(repos, "acme", "beta", benchSHABeta),
	}
	for _, p := range snapshots {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatalf("mkdir snapshot: %v", err)
		}
	}
	out := filepath.Join(root, "out")
	caseDirs := map[string]string{
		alphaRequest: filepath.Join(out, "cases", "alpha"),
		"CVE-2025-2": filepath.Join(out, "cases", "beta"),
	}

	var calls atomic.Int32
	runner := func(ctx context.Context, cfg Config) (*Decision, error) {
		calls.Add(1)
		if cfg.Case.RepoPath != snapshots[cfg.Case.CVE] {
			t.Errorf("%s RepoPath = %q, want %q", cfg.Case.CVE, cfg.Case.RepoPath, snapshots[cfg.Case.CVE])
		}
		if cfg.Case.OutDir != caseDirs[cfg.Case.CVE] {
			t.Errorf("%s OutDir = %q, want %q", cfg.Case.CVE, cfg.Case.OutDir, caseDirs[cfg.Case.CVE])
		}
		if cfg.Model != "stub-model" || cfg.Timeout != 2*time.Second {
			t.Errorf("%s model/timeout = %q/%v", cfg.Case.CVE, cfg.Model, cfg.Timeout)
		}
		if !cfg.DownloadModules {
			t.Errorf("%s DownloadModules = false, want the bench config passed through", cfg.Case.CVE)
		}
		if len(cfg.Fallbacks) != 1 || cfg.Fallbacks[0].Model != "fallback-model" || cfg.Fallbacks[0].Completer == nil {
			t.Errorf("%s fallbacks = %+v, want the bench fallback passed through", cfg.Case.CVE, cfg.Fallbacks)
		}
		if cfg.Case.Commit == "" {
			t.Errorf("%s empty commit", cfg.Case.CVE)
		}
		if cfg.Case.CVE == alphaRequest && cfg.Case.GoVersion != "1.26.7" {
			t.Errorf("%s GoVersion = %q, want the task metadata passed through", cfg.Case.CVE, cfg.Case.GoVersion)
		}
		if cfg.Case.CVE == alphaRequest && cfg.Case.Distribution != "/dist/alpha.zip" {
			t.Errorf("%s Distribution = %q, want the task metadata passed through", cfg.Case.CVE, cfg.Case.Distribution)
		}
		if cfg.Case.CVE != alphaRequest && cfg.Case.Distribution != "" {
			t.Errorf("%s Distribution = %q, want empty", cfg.Case.CVE, cfg.Case.Distribution)
		}
		d := &Decision{
			SchemaVersion: SchemaVersion,
			Case:          benchCaseInfo(BenchCase{CVE: cfg.Case.CVE, RepoPath: cfg.Case.RepoPath, CommitSHA: cfg.Case.Commit}),
			Policy:        PolicyResult{Accepted: true},
			Usage:         Usage{ToolCalls: 2},
			ElapsedMS:     1,
		}
		if cfg.Case.CVE == alphaRequest {
			d.Verdict = VerdictExploitable
			d.Category = CategoryVulnerable
			d.Fallbacks = []FallbackResult{{Model: ModelInfo{Requested: "fallback-model"}, Category: CategoryVulnerable, Accepted: true, Verdict: VerdictExploitable}}
		} else {
			d.Verdict = VerdictNotAffected
			d.Category = CategoryCodeNotPresent
		}
		return d, ctx.Err()
	}
	cfg := BenchConfig{
		TasksPath:       tasksPath,
		ReposDir:        repos,
		OutDir:          out,
		Workers:         2,
		Timeout:         2 * time.Second,
		Model:           "stub-model",
		DownloadModules: true,
		Runner:          runner,
		Fallbacks:       []FallbackSpec{{Model: "fallback-model", Completer: &scriptedTriageCompleter{}}},
	}

	first, err := RunBench(context.Background(), cfg)
	if err != nil {
		t.Fatalf("first RunBench: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("first run called runner %d times, want 2", got)
	}
	if first.Tasks != 2 || first.Correct != 2 || first.Decided != 2 || first.Failed != 0 {
		t.Fatalf("first summary = %+v", first)
	}
	assertRate(t, "first Accuracy", first.Accuracy, 1)
	assertRate(t, "first SafeClearRate", first.SafeClearRate, 1)
	assertRate(t, "first ExploitabilityRecall", first.ExploitabilityRecall, 1)
	if first.ElapsedMS < 0 {
		t.Errorf("negative ElapsedMS %d", first.ElapsedMS)
	}

	var onDisk BenchSummary
	b, err := os.ReadFile(filepath.Join(out, "metrics.json"))
	if err != nil {
		t.Fatalf("metrics.json: %v", err)
	}
	if err := json.Unmarshal(b, &onDisk); err != nil {
		t.Fatalf("decode metrics.json: %v", err)
	}
	if onDisk.Tasks != 2 || onDisk.Correct != 2 || onDisk.Decided != 2 {
		t.Fatalf("metrics.json = %+v", onDisk)
	}
	md, err := os.ReadFile(filepath.Join(out, "metrics.md"))
	if err != nil {
		t.Fatalf("metrics.md: %v", err)
	}
	for _, want := range []string{"# VEX-Bench results", "Accuracy", "Category accuracy", "100.0%", "alpha", "beta"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("metrics.md missing %q", want)
		}
	}

	rows := readBenchRows(t, filepath.Join(out, "cases.jsonl"))
	if len(rows) != 2 {
		t.Fatalf("cases.jsonl rows = %d, want 2", len(rows))
	}
	if rows[0].TaskID != "alpha" || rows[0].Verdict != VerdictExploitable || rows[0].Category != CategoryVulnerable {
		t.Errorf("row[0] = %+v", rows[0])
	}
	if !rows[0].Accepted || rows[0].ToolCalls != 2 || rows[0].Error != "" {
		t.Errorf("row[0] artifacts = %+v", rows[0])
	}
	if rows[0].FallbackModels != "fallback-model" || rows[0].FallbackCategories != "vulnerable" || !rows[0].FallbackAccepted {
		t.Errorf("row[0] fallback columns = %+v, want the fallback outcome", rows[0])
	}
	if rows[1].FallbackModels != "" || rows[1].FallbackCategories != "" || rows[1].FallbackAccepted {
		t.Errorf("row[1] fallback columns = %+v, want empty", rows[1])
	}
	if rows[1].TaskID != "beta" || rows[1].Verdict != VerdictNotAffected {
		t.Errorf("row[1] = %+v", rows[1])
	}
	for cve, dir := range caseDirs {
		var d Decision
		b, err := os.ReadFile(filepath.Join(dir, "decision.json"))
		if err != nil {
			t.Fatalf("%s decision.json (runner must have produced it): %v", cve, err)
		}
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatalf("%s decision.json decode: %v", cve, err)
		}
		ids := ParseAdvisoryIdentifiers(cve)
		if d.Case.CVE != ids[0] || strings.Join(d.Case.Identifiers, ",") != strings.Join(ids, ",") || d.Error != "" {
			t.Errorf("%s decision = %+v", cve, d)
		}
		if _, err := os.Stat(filepath.Join(dir, "decision.md")); err != nil {
			t.Errorf("%s decision.md (WriteReport must run for clean decisions): %v", cve, err)
		}
	}

	second, err := RunBench(context.Background(), cfg)
	if err != nil {
		t.Fatalf("second RunBench: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("resume called runner again: %d calls", got)
	}
	if second.Tasks != 2 || second.Correct != 2 || second.Decided != 2 {
		t.Fatalf("second summary = %+v", second)
	}
	for _, name := range []string{"metrics.json", "metrics.md", "cases.jsonl"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Errorf("second run did not rewrite %s: %v", name, err)
		}
	}
	if rows := readBenchRows(t, filepath.Join(out, "cases.jsonl")); len(rows) != 2 {
		t.Fatalf("second cases.jsonl rows = %d, want 2", len(rows))
	}
}

func TestBenchGovulncheckModeClamp(t *testing.T) {
	root := t.TempDir()
	tasksPath := filepath.Join(root, "tasks.jsonl")
	writeBenchTasks(t, tasksPath,
		`{"task_id":"alpha","repo_url":"https://github.com/acme/alpha","commit_sha":"`+benchSHAAlpha+`","cve_id":"CVE-2025-1","ground_truth":"exploitable","ground_truth_category":"vulnerable","metadata":{"language":"go"}}`,
		`{"task_id":"beta","repo_url":"https://github.com/acme/beta","commit_sha":"`+benchSHABeta+`","cve_id":"CVE-2025-2","ground_truth":"not_exploitable","ground_truth_category":"code_not_present","metadata":{"language":"go"}}`,
	)
	repos := filepath.Join(root, "repos")
	for _, p := range []string{
		filepath.Join(repos, "acme", "alpha", benchSHAAlpha),
		filepath.Join(repos, "acme", "beta", benchSHABeta),
	} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatalf("mkdir snapshot: %v", err)
		}
	}
	fake, _ := writeGovulncheckFake(t, t.TempDir(), govulncheckLeanStream)
	missing := filepath.Join(t.TempDir(), "missing-govulncheck")
	runner := func(ctx context.Context, cfg Config) (*Decision, error) {
		return &Decision{
			SchemaVersion: SchemaVersion,
			Case:          CaseInfo{CVE: cfg.Case.CVE, RepoPath: cfg.Case.RepoPath, Commit: cfg.Case.Commit},
			Verdict:       VerdictUnknown,
			Category:      CategoryUncertain,
		}, nil
	}

	tests := []struct {
		name    string
		mode    GovulncheckMode
		bin     string
		maxConc int
		clamp   bool
	}{
		{name: "empty mode", mode: "", bin: fake, maxConc: 1},
		{name: "lazy", mode: GovulncheckModeLazy, bin: fake, maxConc: 1},
		{name: "off", mode: GovulncheckModeOff, bin: fake, maxConc: 1},
		{name: "always", mode: GovulncheckModeAlways, bin: fake, maxConc: 1, clamp: true},
		{name: "always missing binary", mode: GovulncheckModeAlways, bin: missing, maxConc: 1},
		{name: "always unbounded", mode: GovulncheckModeAlways, bin: fake, maxConc: -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs []string
			_, err := RunBench(context.Background(), BenchConfig{
				TasksPath: tasksPath,
				ReposDir:  repos,
				OutDir:    filepath.Join(t.TempDir(), "out"),
				Workers:   5,
				Timeout:   time.Second,
				Runner:    runner,
				Govulncheck: GovulncheckConfig{
					Mode:          tc.mode,
					Bin:           tc.bin,
					MaxConcurrent: tc.maxConc,
				},
				Log: func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
			})
			if err != nil {
				t.Fatalf("RunBench: %v", err)
			}
			joined := strings.Join(logs, "\n")
			clamped := strings.Contains(joined, "bench workers 5 -> 1")
			if clamped != tc.clamp {
				t.Fatalf("clamp = %t, want %t; logs:\n%s", clamped, tc.clamp, joined)
			}
		})
	}
}

func TestRunBenchResumeValidatesIdentity(t *testing.T) {
	root := t.TempDir()
	tasksPath := filepath.Join(root, "tasks.jsonl")
	writeBenchTasks(t, tasksPath,
		`{"task_id":"alpha","repo_url":"https://github.com/acme/alpha","commit_sha":"`+benchSHAAlpha+`","cve_id":"CVE-2025-1 GO-2025-0001","ground_truth":"exploitable","ground_truth_category":"vulnerable","metadata":{"language":"go"}}`,
	)
	repos := filepath.Join(root, "repos")
	snapshot := filepath.Join(repos, "acme", "alpha", benchSHAAlpha)
	if err := os.MkdirAll(snapshot, 0o755); err != nil {
		t.Fatalf("mkdir snapshot: %v", err)
	}
	out := filepath.Join(root, "out")
	caseDir := filepath.Join(out, "cases", "alpha")
	decisionPath := filepath.Join(caseDir, decisionJSONName)

	var calls atomic.Int32
	runner := func(ctx context.Context, cfg Config) (*Decision, error) {
		calls.Add(1)
		return &Decision{
			SchemaVersion: SchemaVersion,
			Case:          benchCaseInfo(BenchCase{CVE: cfg.Case.CVE, RepoPath: cfg.Case.RepoPath, CommitSHA: cfg.Case.Commit}),
			Verdict:       VerdictExploitable,
			Category:      CategoryVulnerable,
			Policy:        PolicyResult{Accepted: true},
		}, nil
	}
	cfg := BenchConfig{
		TasksPath: tasksPath,
		ReposDir:  repos,
		OutDir:    out,
		Workers:   1,
		Timeout:   time.Second,
		Model:     "stub-model",
		Runner:    runner,
	}

	if _, err := RunBench(context.Background(), cfg); err != nil {
		t.Fatalf("first RunBench: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("first run called runner %d times, want 1", got)
	}

	resume := func(t *testing.T) {
		t.Helper()
		calls.Store(0)
		if _, err := RunBench(context.Background(), cfg); err != nil {
			t.Fatalf("RunBench: %v", err)
		}
	}
	assertRerun := func(t *testing.T) {
		t.Helper()
		if got := calls.Load(); got != 1 {
			t.Fatalf("runner called %d times, want the stale case rerun once", got)
		}
		var d Decision
		raw, err := os.ReadFile(decisionPath)
		if err != nil {
			t.Fatalf("decision.json after rerun: %v", err)
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("decode decision.json after rerun: %v", err)
		}
		if d.Error != "" || d.SchemaVersion != SchemaVersion || d.Case.CVE != "CVE-2025-1" ||
			strings.Join(d.Case.Identifiers, ",") != "CVE-2025-1,GO-2025-0001" {
			t.Fatalf("rerun did not rewrite a fresh decision: %+v", d)
		}
		for _, name := range []string{decisionJSONName, decisionMDName, vexJSONName} {
			if _, err := os.Stat(filepath.Join(caseDir, name)); err != nil {
				t.Fatalf("%s missing after rerun: %v", name, err)
			}
		}
	}

	t.Run("valid report is reused", func(t *testing.T) {
		resume(t)
		if got := calls.Load(); got != 0 {
			t.Fatalf("runner called %d times for a valid stored report", got)
		}
	})

	mutate := func(t *testing.T, change func(*Decision)) {
		t.Helper()
		raw, err := os.ReadFile(decisionPath)
		if err != nil {
			t.Fatalf("read decision.json: %v", err)
		}
		var d Decision
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("decode decision.json: %v", err)
		}
		change(&d)
		raw, err = json.MarshalIndent(&d, "", "  ")
		if err != nil {
			t.Fatalf("encode decision.json: %v", err)
		}
		if err := os.WriteFile(decisionPath, append(raw, '\n'), 0o644); err != nil {
			t.Fatalf("write decision.json: %v", err)
		}
	}

	t.Run("stale secondary identifier", func(t *testing.T) {
		mutate(t, func(d *Decision) { d.Case.Identifiers[1] = "GO-2025-9999" })
		resume(t)
		assertRerun(t)
	})

	t.Run("changed identifier order", func(t *testing.T) {
		mutate(t, func(d *Decision) {
			d.Case.Identifiers[0], d.Case.Identifiers[1] = d.Case.Identifiers[1], d.Case.Identifiers[0]
		})
		resume(t)
		assertRerun(t)
	})

	t.Run("singleton shape for a list request", func(t *testing.T) {
		mutate(t, func(d *Decision) {
			d.Case.Identifiers = nil
			d.Case.CVE = "CVE-2025-1"
		})
		resume(t)
		assertRerun(t)
	})

	t.Run("stale cve", func(t *testing.T) {
		mutate(t, func(d *Decision) { d.Case.CVE = "CVE-1999-0001" })
		resume(t)
		assertRerun(t)
	})

	t.Run("stale commit", func(t *testing.T) {
		mutate(t, func(d *Decision) { d.Case.Commit = benchSHABeta })
		resume(t)
		assertRerun(t)
	})

	t.Run("stored error", func(t *testing.T) {
		mutate(t, func(d *Decision) {
			d.Error = "previous attempt failed"
			d.Verdict = VerdictUnknown
		})
		resume(t)
		assertRerun(t)
	})

	t.Run("old schema", func(t *testing.T) {
		mutate(t, func(d *Decision) { d.SchemaVersion = "lean-triage/v0" })
		resume(t)
		assertRerun(t)
	})

	t.Run("missing artifact", func(t *testing.T) {
		if err := os.Remove(filepath.Join(caseDir, vexJSONName)); err != nil {
			t.Fatalf("remove vex.json: %v", err)
		}
		resume(t)
		assertRerun(t)
	})

	t.Run("legacy singleton report without identifiers is reused", func(t *testing.T) {
		writeBenchTasks(t, tasksPath,
			`{"task_id":"alpha","repo_url":"https://github.com/acme/alpha","commit_sha":"`+benchSHAAlpha+`","cve_id":"CVE-2025-1","ground_truth":"exploitable","ground_truth_category":"vulnerable","metadata":{"language":"go"}}`,
		)
		mutate(t, func(d *Decision) {
			d.Case.Identifiers = nil
			d.Case.CVE = "CVE-2025-1"
		})
		resume(t)
		if got := calls.Load(); got != 0 {
			t.Fatalf("runner called %d times for a legacy singleton report", got)
		}
	})
}

func TestRunBenchResumeSemanticDecision(t *testing.T) {
	for _, tt := range []struct {
		name         string
		investigator string
		reviewer     string
		protocol     string
		verdict      Verdict
		reuse        bool
	}{
		{"matching models and protocol", "investigator", "reviewer", semanticReviewProtocol, VerdictNotAffected, true},
		{"changed investigator", "new-investigator", "reviewer", semanticReviewProtocol, VerdictNotAffected, false},
		{"changed reviewer", "investigator", "new-reviewer", semanticReviewProtocol, VerdictNotAffected, false},
		{"old consensus report", "investigator", "reviewer", "", VerdictNotAffected, false},
		{"prior review protocol", "investigator", "reviewer", "evidence-assessment/v2", VerdictNotAffected, false},
		{"review without snapshot verification", "investigator", "reviewer", "evidence-assessment/v3", VerdictNotAffected, false},
		{"missing verdict", "investigator", "reviewer", semanticReviewProtocol, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BenchConfig{
				OutDir:           t.TempDir(),
				Model:            tt.investigator,
				SemanticReviewer: &FallbackSpec{Model: tt.reviewer},
			}
			c := BenchCase{TaskID: "alpha", CVE: "CVE-2025-1", CommitSHA: benchSHAAlpha, RepoPath: t.TempDir()}
			stored := &Decision{
				SchemaVersion: SchemaVersion,
				Case:          benchCaseInfo(c),
				Verdict:       VerdictUnknown,
				Category:      CategoryUncertain,
				Model:         ModelInfo{Requested: "investigator", Returned: "investigator-version"},
				Semantic: &SemanticReview{
					ReviewProtocol:        tt.protocol,
					ReviewerModel:         ModelInfo{Requested: "reviewer", Returned: "reviewer-version"},
					Proposal:              &finalAnswer{Category: CategoryRuntimeProtected},
					Review:                &finalAnswer{Assessment: assessmentAccept},
					Recommendation:        CategoryRuntimeProtected,
					RecommendationVerdict: tt.verdict,
				},
			}
			if err := WriteReport(filepath.Join(cfg.OutDir, "cases", c.TaskID), stored); err != nil {
				t.Fatal(err)
			}

			ran := false
			runner := func(_ context.Context, cfg Config) (*Decision, error) {
				ran = true
				fresh := *stored
				fresh.Model = ModelInfo{Requested: cfg.Model}
				fresh.Semantic = &SemanticReview{
					ReviewProtocol:        semanticReviewProtocol,
					ReviewerModel:         ModelInfo{Requested: cfg.SemanticReviewer.Model},
					Recommendation:        CategoryUncertain,
					RecommendationVerdict: VerdictUnknown,
				}
				return &fresh, nil
			}
			got := runBenchCase(context.Background(), runner, cfg, c, time.Second)
			if got.Error != "" || ran == tt.reuse {
				t.Fatalf("ran=%t, want %t; error=%q", ran, !tt.reuse, got.Error)
			}
			if ran && got.Semantic.RecommendationVerdict != VerdictUnknown {
				t.Fatalf("rerun kept stale recommendation: %+v", got.Semantic)
			}
		})
	}
}

func TestRunBenchResumeMissingSnapshotIsNotScored(t *testing.T) {
	root := t.TempDir()
	tasksPath := filepath.Join(root, "tasks.jsonl")
	writeBenchTasks(t, tasksPath,
		`{"task_id":"alpha","repo_url":"https://github.com/acme/alpha","commit_sha":"`+benchSHAAlpha+`","cve_id":"CVE-2025-1","ground_truth":"not_exploitable","ground_truth_category":"code_not_present","metadata":{"language":"go"}}`,
	)
	repos := filepath.Join(root, "repos")
	snapshot := filepath.Join(repos, "acme", "alpha", benchSHAAlpha)
	if err := os.MkdirAll(snapshot, 0o755); err != nil {
		t.Fatalf("mkdir snapshot: %v", err)
	}
	out := filepath.Join(root, "out")
	var calls atomic.Int32
	runner := func(ctx context.Context, cfg Config) (*Decision, error) {
		calls.Add(1)
		return &Decision{
			SchemaVersion: SchemaVersion,
			Case:          CaseInfo{CVE: cfg.Case.CVE, RepoPath: cfg.Case.RepoPath, Commit: cfg.Case.Commit},
			Verdict:       VerdictNotAffected,
			Category:      CategoryCodeNotPresent,
			Policy:        PolicyResult{Accepted: true},
		}, nil
	}
	cfg := BenchConfig{
		TasksPath: tasksPath,
		ReposDir:  repos,
		OutDir:    out,
		Workers:   1,
		Timeout:   time.Second,
		Model:     "stub-model",
		Runner:    runner,
	}

	first, err := RunBench(context.Background(), cfg)
	if err != nil {
		t.Fatalf("first RunBench: %v", err)
	}
	if first.Decided != 1 || first.Correct != 1 || first.SafeClearRate != 1 {
		t.Fatalf("first summary = %+v, want the safe case scored", first)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("first run called runner %d times, want 1", got)
	}

	if err := os.RemoveAll(snapshot); err != nil {
		t.Fatalf("remove snapshot: %v", err)
	}
	second, err := RunBench(context.Background(), cfg)
	if err != nil {
		t.Fatalf("second RunBench: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("runner called %d times, want the missing snapshot to stay a fresh failure", got)
	}
	if second.Decided != 0 || second.Correct != 0 || second.FalseSafe != 0 || second.Failed != 1 {
		t.Fatalf("second summary = %+v, want the case failed, not scored safe", second)
	}
	raw, err := os.ReadFile(filepath.Join(out, "cases", "alpha", decisionJSONName))
	if err != nil {
		t.Fatalf("decision.json after snapshot removal: %v", err)
	}
	var d Decision
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("decode decision.json: %v", err)
	}
	if d.Verdict != VerdictUnknown || d.Error != "snapshot missing" {
		t.Fatalf("resumed decision = %+v, want the fresh missing-snapshot failure", d)
	}
}

func TestBenchRowsListFallbacks(t *testing.T) {
	dir := t.TempDir()
	cases := []BenchCase{
		{TaskID: "alpha", GroundTruth: "exploitable"},
		{TaskID: "beta", GroundTruth: "not_exploitable"},
	}
	results := map[string]*Decision{
		"alpha": {
			Verdict:  VerdictExploitable,
			Category: CategoryVulnerable,
			Policy:   PolicyResult{Accepted: true},
			Fallbacks: []FallbackResult{
				{Model: ModelInfo{Requested: "model-a"}, Category: CategoryVulnerable, Accepted: false, Verdict: VerdictUnknown},
				{Model: ModelInfo{Requested: "model-b"}, Category: CategoryRequiresConfiguration, Accepted: true, Verdict: VerdictNotAffected},
			},
		},
		"beta": {
			Verdict:   VerdictUnknown,
			Category:  CategoryUncertain,
			Fallbacks: nil,
		},
	}
	summary := ScoreBench(cases, results)
	if err := writeBenchOutputs(dir, cases, results, summary); err != nil {
		t.Fatalf("writeBenchOutputs: %v", err)
	}
	rows := readBenchRows(t, filepath.Join(dir, "cases.jsonl"))
	if len(rows) != 2 {
		t.Fatalf("cases.jsonl rows = %d, want 2", len(rows))
	}
	if rows[0].FallbackModels != "model-a,model-b" {
		t.Errorf("fallback_models = %q, want the investigators in order", rows[0].FallbackModels)
	}
	if rows[0].FallbackCategories != "vulnerable,requires_configuration" {
		t.Errorf("fallback_categories = %q, want every category in order", rows[0].FallbackCategories)
	}
	if !rows[0].FallbackAccepted {
		t.Error("fallback_accepted = false, want true when any investigator was accepted")
	}
	if rows[1].FallbackModels != "" || rows[1].FallbackCategories != "" || rows[1].FallbackAccepted {
		t.Errorf("row[1] fallback columns = %+v, want empty", rows[1])
	}

	raw, err := os.ReadFile(filepath.Join(dir, "cases.jsonl"))
	if err != nil {
		t.Fatalf("read cases.jsonl: %v", err)
	}
	firstLine, _, _ := strings.Cut(string(raw), "\n")
	for _, want := range []string{
		`"fallback_models":"model-a,model-b"`,
		`"fallback_categories":"vulnerable,requires_configuration"`,
		`"fallback_accepted":true`,
	} {
		if !strings.Contains(firstLine, want) {
			t.Errorf("cases.jsonl missing %s: %s", want, firstLine)
		}
	}
}

func readBenchRows(t *testing.T, path string) []benchCaseRow {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open cases.jsonl: %v", err)
	}
	defer f.Close()
	var rows []benchCaseRow
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var row benchCaseRow
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatalf("decode cases.jsonl line %d: %v", len(rows)+1, err)
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read cases.jsonl: %v", err)
	}
	return rows
}

func TestBenchProjectionRejectsInvalidOrOutOfScopeResults(t *testing.T) {
	c := BenchCase{TaskID: "case", GroundTruth: "not_exploitable", GroundTruthCategory: "code_not_present"}
	d := &Decision{Verdict: VerdictNotAffected, Category: CategoryCodeNotPresent, Policy: PolicyResult{Accepted: true}}
	d.Case.BuildScope = &BuildScope{}
	cases := []BenchCase{c}
	results := map[string]*Decision{c.TaskID: d}
	sum := ScoreBench(cases, results)
	if sum.Abstain != 1 || sum.CategoryCorrect != 0 {
		t.Fatal(sum)
	}
	dir := t.TempDir()
	if err := writeBenchOutputs(dir, cases, results, sum); err != nil {
		t.Fatal(err)
	}
	row := readBenchRows(t, filepath.Join(dir, "cases.jsonl"))[0]
	if row.Accepted || row.Verdict != VerdictUnknown || row.Category != "" {
		t.Fatal(row)
	}
	if !strings.Contains(renderBenchMetrics(cases, results, sum), "| UNKNOWN |  | false |") {
		t.Fatal("Markdown accepted out-of-scope decision")
	}
	d.Case.BuildScope = nil
	d.Verdict = "invalid"
	if got := ScoreBench(cases, results); got.Failed != 1 || got.Decided != 0 || got.CategoryCorrect != 0 {
		t.Fatal(got)
	}
	d.Verdict = VerdictNotAffected
	d.Error = "interrupted"
	if got := ScoreBench(cases, results); got.Failed != 1 || got.CategoryCorrect != 0 {
		t.Fatal(got)
	}
}
