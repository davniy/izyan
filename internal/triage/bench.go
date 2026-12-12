package triage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// benchTaskJSON is the wire form of one VEX-Bench JSONL record. The hidden
// labels live on the control plane; only the fields below are read.
type benchTaskJSON struct {
	TaskID              string `json:"task_id"`
	RepoURL             string `json:"repo_url"`
	CommitSHA           string `json:"commit_sha"`
	CVEID               string `json:"cve_id"`
	GroundTruth         string `json:"ground_truth"`
	GroundTruthCategory string `json:"ground_truth_category"`
	Metadata            struct {
		Language      string          `json:"language"`
		PRURL         string          `json:"pr_url"`
		GoVersion     string          `json:"go_version"`
		Distribution  string          `json:"distribution"`
		BuildProfiles json.RawMessage `json:"build_profiles"`
	} `json:"metadata"`
}

// benchCaseRow is one line of cases.jsonl.
type benchCaseRow struct {
	Evaluation string `json:"evaluation,omitempty"`

	TaskID                string   `json:"task_id"`
	GroundTruth           string   `json:"gt"`
	Verdict               Verdict  `json:"verdict"`
	Category              Category `json:"category"`
	Accepted              bool     `json:"accepted"`
	Basis                 []string `json:"basis,omitempty"`
	FallbackModels        string   `json:"fallback_models,omitempty"`
	FallbackCategories    string   `json:"fallback_categories,omitempty"`
	FallbackAccepted      bool     `json:"fallback_accepted"`
	ConfigurationScope    string   `json:"configuration_scope,omitempty"`
	ConfigurationBoundary string   `json:"configuration_boundary,omitempty"`
	ElapsedMS             int64    `json:"elapsed_ms"`
	ToolCalls             int      `json:"tool_calls"`
	Error                 string   `json:"error"`
}

// LoadBenchCases reads a VEX-Bench JSONL file and keeps the Go tasks. Tasks
// whose metadata.language is not "go" are skipped without validation. The
// snapshot path follows the VEX-Bench layout
// <reposDir>/<owner>/<repo>/<commit_sha>.
func LoadBenchCases(tasksPath, reposDir string) ([]BenchCase, error) {
	f, err := os.Open(tasksPath)
	if err != nil {
		return nil, fmt.Errorf("open bench tasks: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 16<<20)

	var cases []BenchCase
	seen := map[string]int{}
	line := 0
	for sc.Scan() {
		line++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var rec benchTaskJSON
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("bench tasks %s:%d: malformed line: %w", tasksPath, line, err)
		}
		if !strings.EqualFold(rec.Metadata.Language, "go") {
			continue
		}
		taskID := strings.TrimSpace(rec.TaskID)
		if taskID == "" {
			return nil, fmt.Errorf("bench tasks %s:%d: task_id is empty", tasksPath, line)
		}
		if filepath.Base(taskID) != taskID || strings.ContainsAny(taskID, `/\`) || strings.Contains(taskID, "..") {
			return nil, fmt.Errorf("bench tasks %s:%d: task_id %q is not a safe directory name", tasksPath, line, rec.TaskID)
		}
		if first, ok := seen[taskID]; ok {
			return nil, fmt.Errorf("bench tasks %s:%d: duplicate task_id %q (first seen at line %d)", tasksPath, line, taskID, first)
		}
		seen[taskID] = line
		groundTruth := strings.ToLower(strings.TrimSpace(rec.GroundTruth))
		if groundTruth != "exploitable" && groundTruth != "not_exploitable" {
			return nil, fmt.Errorf("bench tasks %s:%d: ground_truth %q is neither exploitable nor not_exploitable", tasksPath, line, rec.GroundTruth)
		}
		owner, repo, err := splitRepoURL(rec.RepoURL)
		if err != nil {
			return nil, fmt.Errorf("bench tasks %s:%d: %w", tasksPath, line, err)
		}
		if !isHex40(rec.CommitSHA) {
			return nil, fmt.Errorf("bench tasks %s:%d: commit_sha %q is not 40 hex characters", tasksPath, line, rec.CommitSHA)
		}
		// The cve_id is an ordered identifier list, validated only for Go
		// tasks: a non-Go task is skipped without interpretation.
		cveID := strings.TrimSpace(rec.CVEID)
		if len(ParseAdvisoryIdentifiers(cveID)) == 0 {
			return nil, fmt.Errorf("bench tasks %s:%d: cve_id is empty", tasksPath, line)
		}
		var profiles []BuildProfile
		if rec.Metadata.BuildProfiles != nil {
			decoder := json.NewDecoder(bytes.NewReader(rec.Metadata.BuildProfiles))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&profiles); err != nil {
				return nil, fmt.Errorf("bench case %s build profiles: %w", taskID, err)
			}
			if len(profiles) == 0 || rec.Metadata.Distribution != "" {
				return nil, fmt.Errorf("bench case %s requires a non-empty source build matrix without a distribution", taskID)
			}
			for i := range profiles {
				profiles[i].Target = strings.TrimSpace(profiles[i].Target)
				profiles[i].Tags = strings.TrimSpace(profiles[i].Tags)
				profiles[i].ModuleDir = strings.TrimSpace(profiles[i].ModuleDir)
			}
		}
		cases = append(cases, BenchCase{
			TaskID:              taskID,
			RepoURL:             rec.RepoURL,
			CommitSHA:           rec.CommitSHA,
			CVE:                 cveID,
			GroundTruth:         groundTruth,
			GroundTruthCategory: rec.GroundTruthCategory,
			Language:            rec.Metadata.Language,
			PRURL:               rec.Metadata.PRURL,
			GoVersion:           strings.TrimSpace(rec.Metadata.GoVersion),
			Distribution:        strings.TrimSpace(rec.Metadata.Distribution),
			RepoPath:            filepath.Join(reposDir, owner, repo, rec.CommitSHA),
			BuildProfiles:       profiles,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read bench tasks %s: %w", tasksPath, err)
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].TaskID < cases[j].TaskID })
	return cases, nil
}

// splitRepoURL extracts owner/repo from the URL forms VEX-Bench uses:
// https://host/owner/repo[.git], ssh://host/owner/repo, git@host:owner/repo
// and bare owner/repo.
func splitRepoURL(raw string) (owner, repo string, err error) {
	s := strings.TrimSpace(strings.TrimRight(raw, "/"))
	if s == "" {
		return "", "", fmt.Errorf("repo_url is empty")
	}
	var tail string
	switch {
	case strings.Contains(s, "://"):
		u, perr := url.Parse(s)
		if perr != nil {
			return "", "", fmt.Errorf("parse repo_url %q: %w", raw, perr)
		}
		tail = strings.Trim(u.Path, "/")
	case strings.HasPrefix(s, "git@"):
		_, after, ok := strings.Cut(s, ":")
		if !ok {
			return "", "", fmt.Errorf("parse repo_url %q: want git@host:owner/repo", raw)
		}
		tail = strings.Trim(after, "/")
	default:
		tail = strings.Trim(s, "/")
	}
	parts := strings.Split(tail, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("parse repo_url %q: want owner/repo", raw)
	}
	owner, repo = parts[0], strings.TrimSuffix(parts[1], ".git")
	for _, seg := range []string{owner, repo} {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "/\\") || strings.EqualFold(seg, ".git") {
			return "", "", fmt.Errorf("parse repo_url %q: invalid path segment %q", raw, seg)
		}
	}
	return owner, repo, nil
}

func isHex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// ScoreBench scores decisions against the hidden labels. It is pure: the
// summary only depends on the arguments and its ElapsedMS stays zero.
func ScoreBench(cases []BenchCase, decisions map[string]*Decision) BenchSummary {
	sum := BenchSummary{SchemaVersion: SchemaVersion, Tasks: len(cases)}
	var safeCorrect, exploitableCorrect int

	for _, c := range cases {
		exploitable := strings.EqualFold(strings.TrimSpace(c.GroundTruth), "exploitable")
		if exploitable {
			sum.Exploitable++
		} else {
			sum.NotExploitable++
		}

		d := decisions[c.TaskID]
		result := projectBenchResult(c, d)
		verdict := result.Verdict
		switch {
		case result.Error != "":
			sum.Failed++
		case verdict == VerdictUnknown:
			sum.Abstain++
		default:
			sum.Decided++
			switch {
			case exploitable && verdict == VerdictExploitable:
				sum.Correct++
				exploitableCorrect++
			case !exploitable && verdict == VerdictNotAffected:
				sum.Correct++
				safeCorrect++
			case exploitable && verdict == VerdictNotAffected:
				sum.FalseSafe++
			case !exploitable && verdict == VerdictExploitable:
				sum.FalsePositive++
			}
		}

		if c.GroundTruthCategory != "" && result.Category == Category(c.GroundTruthCategory) {
			sum.CategoryCorrect++
		}
	}

	if sum.Tasks > 0 {
		sum.Accuracy = float64(sum.Correct) / float64(sum.Tasks)
		sum.DecidedRate = float64(sum.Decided) / float64(sum.Tasks)
		sum.CategoryAccuracy = float64(sum.CategoryCorrect) / float64(sum.Tasks)
	}
	if sum.NotExploitable > 0 {
		sum.SafeClearRate = float64(safeCorrect) / float64(sum.NotExploitable)
	}
	if sum.Exploitable > 0 {
		sum.ExploitabilityRecall = float64(exploitableCorrect) / float64(sum.Exploitable)
	}
	return sum
}

// Keep metrics and both reports on the same scope. The original decision
// retains any proposal that was rejected for this benchmark task.
func projectBenchResult(c BenchCase, d *Decision) benchCaseRow {
	row := benchCaseRow{TaskID: c.TaskID, GroundTruth: c.GroundTruth, Verdict: VerdictUnknown}
	switch {
	case d == nil:
		row.Error = "no decision"
	case d.Error != "":
		row.Error = d.Error
	case d.Verdict != VerdictUnknown && d.Verdict != VerdictExploitable && d.Verdict != VerdictNotAffected:
		row.Error = "missing or invalid verdict"
	default:
		row.Verdict = benchmarkVerdict(c, d)
		row.Accepted = row.Verdict != VerdictUnknown && d.Policy.Accepted
		if row.Verdict != VerdictUnknown || (d.Case.BuildScope == nil && c.BuildProfiles == nil && d.SnapshotVerdict == "") {
			row.Category = d.Category
		}
	}
	return row
}

func benchmarkVerdict(c BenchCase, d *Decision) Verdict {
	if d == nil || d.Case.BuildScope != nil {
		return VerdictUnknown
	}
	if c.BuildProfiles == nil && d.SnapshotVerdict == "" {
		return d.Verdict
	}
	if d.Error != "" || d.SnapshotVerdict != VerdictNotAffected || !d.Policy.Accepted ||
		d.Case.Commit != c.CommitSHA || (d.Category != CategoryCodeNotReachable && d.Category != CategoryCodeNotPresent) ||
		!slices.Equal(ParseAdvisoryIdentifiers(c.CVE), d.Case.Identifiers) ||
		len(c.BuildProfiles) == 0 || len(c.BuildProfiles) != len(d.BuildProfiles) {
		return VerdictUnknown
	}
	for i, profile := range c.BuildProfiles {
		measured := d.BuildProfiles[i]
		if measured.BuildProfile != profile || measured.Error != "" || measured.Verdict != VerdictNotAffected || !measured.Policy.Accepted || measured.Scope == nil {
			return VerdictUnknown
		}
		if d.Category == CategoryCodeNotPresent && (measured.Category != CategoryCodeNotPresent || measured.Policy.Closed != "fixed_code") {
			return VerdictUnknown
		}
		scope := measured.Scope
		if scope.SnapshotSHA256 == "" || scope.GoVersion == "" || scope.CGOEnabled || scope.Target != profile.Target || scope.ModuleDir != profile.ModuleDir ||
			scope.GOOS != profile.GOOS || scope.GOARCH != profile.GOARCH || scope.GOARM != profile.GOARM || scope.Tags != profile.Tags ||
			scope.SnapshotSHA256 != d.BuildProfiles[0].Scope.SnapshotSHA256 || scope.GoVersion != d.BuildProfiles[0].Scope.GoVersion {
			return VerdictUnknown
		}
		if c.GoVersion != "" && strings.TrimPrefix(scope.GoVersion, "go") != strings.TrimPrefix(c.GoVersion, "go") {
			return VerdictUnknown
		}
	}
	return d.SnapshotVerdict
}

// RunBench runs the selected VEX-Bench tasks through the runner and writes
// metrics.json, metrics.md and cases.jsonl under cfg.OutDir. A case whose
// complete report (decision.json, decision.md, vex.json) still matches the
// task's schema, CVE and commit with no error is reused, so an interrupted run
// resumes without calling the model again; stale reports are rerun.
func RunBench(ctx context.Context, cfg BenchConfig) (BenchSummary, error) {
	if cfg.Govulncheck.Target != "" || cfg.Govulncheck.BuildProfiles != nil {
		return BenchSummary{}, fmt.Errorf("scoped build decisions require benchmark labels for the same build targets")
	}
	start := time.Now()

	cases, err := LoadBenchCases(cfg.TasksPath, cfg.ReposDir)
	if err != nil {
		return BenchSummary{}, err
	}
	selected, err := filterBenchCases(cases, cfg.CaseGlob)
	if err != nil {
		return BenchSummary{}, err
	}

	workers := cfg.Workers
	if workers <= 0 {
		workers = 4
	}
	// A worker holds a scan slot while govulncheck runs; more workers than
	// slots only queue cases against their own deadline. Only always mode
	// scans before the session, and only then is the clamp needed: off never
	// scans, and lazy scans after the model session, when the worker is not
	// waiting on a scan slot.
	if cfg.Govulncheck.Mode.effective() == GovulncheckModeAlways {
		if slots := GovulncheckConcurrency(cfg.Govulncheck); slots > 0 && slots < workers &&
			resolveGovulncheckBinary(cfg.Govulncheck.Bin) != "" {
			if cfg.Log != nil {
				cfg.Log("triage: bench workers %d -> %d (govulncheck slots: GOMEMLIMIT %s)", workers, slots, FormatByteSize(GovulncheckMemLimit(cfg.Govulncheck)))
			}
			workers = slots
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	runner := cfg.Runner
	if runner == nil {
		runner = Run
	}
	if workers > len(selected) {
		workers = len(selected)
	}

	var mu sync.Mutex
	results := make(map[string]*Decision, len(selected))

	jobs := make(chan BenchCase)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				d := runBenchCase(ctx, runner, cfg, c, timeout)
				mu.Lock()
				results[c.TaskID] = d
				mu.Unlock()
			}
		}()
	}
	for _, c := range selected {
		jobs <- c
	}
	close(jobs)
	wg.Wait()

	if cfg.SemanticReviewer != nil {
		results = semanticBenchProjection(results)
	}
	summary := ScoreBench(selected, results)
	if cfg.SemanticReviewer != nil {
		summary.Evaluation = "semantic_recommendation"
	}
	for _, c := range selected {
		if c.BuildProfiles != nil {
			summary.Evaluation = "declared_snapshot_matrix"
			if cfg.SemanticReviewer != nil {
				summary.Evaluation = "declared_snapshot_matrix_and_semantic_recommendation"
			}
			break
		}
	}
	summary.ElapsedMS = time.Since(start).Milliseconds()
	if err := writeBenchOutputs(cfg.OutDir, selected, results, summary); err != nil {
		return summary, err
	}
	return summary, nil
}

func filterBenchCases(cases []BenchCase, pattern string) ([]BenchCase, error) {
	if pattern == "" {
		return cases, nil
	}
	glob := strings.ContainsAny(pattern, `*?[\`)
	var out []BenchCase
	for _, c := range cases {
		var (
			ok  bool
			err error
		)
		if glob {
			ok, err = filepath.Match(pattern, c.TaskID)
			if err != nil {
				return nil, fmt.Errorf("case glob %q: %w", pattern, err)
			}
		} else {
			ok = strings.Contains(c.TaskID, pattern)
		}
		if ok {
			out = append(out, c)
		}
	}
	return out, nil
}

// benchCaseInfo is the case identity a bench-created decision records: the
// requested identifier list in order, with its first id in the legacy cve
// field.
func benchCaseInfo(c BenchCase) CaseInfo {
	requested := ParseAdvisoryIdentifiers(c.CVE)
	first := strings.TrimSpace(c.CVE)
	if len(requested) > 0 {
		first = requested[0]
	}
	info := CaseInfo{
		CVE:         first,
		Identifiers: requested,
		RepoPath:    c.RepoPath,
		Commit:      c.CommitSHA,
	}
	if release := normalizeGoRelease(c.GoVersion); release != "" {
		info.GoVersion = release
		info.GoVersionSource = goVersionSourceMetadata
	}
	return info
}

// runBenchCase produces one case decision, resuming from disk when possible.
// Artifact write failures are folded into the decision's Error so the run
// continues and the case is honestly counted as failed.
func runBenchCase(ctx context.Context, runner func(context.Context, Config) (*Decision, error), cfg BenchConfig, c BenchCase, timeout time.Duration) *Decision {
	dir := filepath.Join(cfg.OutDir, "cases", c.TaskID)
	// The snapshot must still exist before a stored decision is reused: a
	// safe verdict about a snapshot that has since been removed would be
	// scored as a correct answer. A missing snapshot keeps the fresh-run
	// treatment below (UNKNOWN, error, counted as failed).
	if info, err := os.Stat(c.RepoPath); err != nil || !info.IsDir() {
		clearBenchArtifacts(dir)
		d := &Decision{
			SchemaVersion: SchemaVersion,
			Case:          benchCaseInfo(c),
			Error:         "snapshot missing",
			Verdict:       VerdictUnknown,
			Category:      CategoryUncertain,
		}
		if werr := writeBenchDecision(dir, d); werr != nil {
			d.Error += "; write decision.json: " + werr.Error()
		}
		return d
	}
	if d := resumableBenchDecision(dir, c, cfg); d != nil {
		return d
	}
	clearBenchArtifacts(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return &Decision{Error: "create case dir: " + err.Error(), Verdict: VerdictUnknown, Category: CategoryUncertain}
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	runCfg := Config{
		Case:            Case{CVE: c.CVE, RepoPath: c.RepoPath, Commit: c.CommitSHA, GoVersion: c.GoVersion, Distribution: c.Distribution, OutDir: dir, Name: c.TaskID},
		Completer:       cfg.Completer,
		HTTP:            cfg.HTTP,
		Model:           cfg.Model,
		CacheDir:        cfg.CacheDir,
		DownloadModules: cfg.DownloadModules,
		Timeout:         timeout,
		Fallbacks:       cfg.Fallbacks,
		Govulncheck:     cfg.Govulncheck,
		Log:             cfg.Log,

		SemanticReviewer: cfg.SemanticReviewer,
	}
	if c.BuildProfiles != nil {
		runCfg.Govulncheck.BuildProfiles = c.BuildProfiles
		runCfg.Govulncheck.Tags = ""
	}

	d, err := runner(runCtx, runCfg)
	if err != nil {
		if d == nil {
			d = &Decision{SchemaVersion: SchemaVersion, Case: benchCaseInfo(c)}
		}
		if d.Error == "" {
			d.Error = err.Error()
		}
		finishErrorDecision(d)
		if werr := writeBenchDecision(dir, d); werr != nil {
			d.Error += "; write decision.json: " + werr.Error()
		}
		return d
	}
	if d == nil {
		d = &Decision{
			SchemaVersion: SchemaVersion,
			Case:          benchCaseInfo(c),
			Error:         "runner returned no decision",
		}
		finishErrorDecision(d)
		if werr := writeBenchDecision(dir, d); werr != nil {
			d.Error += "; write decision.json: " + werr.Error()
		}
		return d
	}
	if d.Error != "" {
		finishErrorDecision(d)
		if werr := writeBenchDecision(dir, d); werr != nil {
			d.Error += "; write decision.json: " + werr.Error()
		}
		return d
	}
	if werr := WriteReport(dir, d); werr != nil {
		d.Error = "write report: " + werr.Error()
		if berr := writeBenchDecision(dir, d); berr != nil {
			d.Error += "; write decision.json: " + berr.Error()
		}
	}
	return d
}

func finishErrorDecision(d *Decision) {
	if d.Verdict == "" {
		d.Verdict = VerdictUnknown
	}
	if d.Category == "" {
		d.Category = CategoryUncertain
	}
}

// benchArtifacts are the files a completed case writes. A case is resumable
// only when all three exist: a half-written report is rerun.
var benchArtifacts = []string{decisionJSONName, decisionMDName, vexJSONName}

// resumableBenchDecision returns the stored decision for one case only when
// its report is complete and still describes this task: same schema, same
// ordered identifier list, same commit (or an unpinned stored commit) and no
// error. The mode must match. Semantic reports also need matching model names
// and the current review protocol.
func resumableBenchDecision(dir string, c BenchCase, cfg BenchConfig) *Decision {
	if c.BuildProfiles != nil {
		return nil
	}
	for _, name := range benchArtifacts {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return nil
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, decisionJSONName))
	if err != nil {
		return nil
	}
	var d Decision
	if err := json.Unmarshal(b, &d); err != nil {
		return nil
	}
	if d.SchemaVersion != SchemaVersion || d.Case.BuildScope != nil || d.SnapshotVerdict != "" {
		return nil
	}
	// The request is an ordered identifier list. A report written before
	// identifiers existed recorded the whole singleton string in cve, so its
	// tokens still compare; a report with identifiers also carries the first
	// token in cve and must agree with the stored list.
	requested := ParseAdvisoryIdentifiers(c.CVE)
	if len(requested) == 0 {
		return nil
	}
	stored := d.Case.Identifiers
	if len(stored) == 0 {
		stored = ParseAdvisoryIdentifiers(d.Case.CVE)
	} else if d.Case.CVE != requested[0] {
		return nil
	}
	if !slices.Equal(stored, requested) {
		return nil
	}
	if d.Case.Commit != "" && d.Case.Commit != c.CommitSHA {
		return nil
	}
	if d.Error != "" {
		return nil
	}
	if (d.Semantic != nil) != (cfg.SemanticReviewer != nil) {
		return nil
	}
	if r := d.Semantic; r != nil {
		if d.Model.Requested != strings.TrimSpace(cfg.Model) || r.ReviewerModel.Requested != strings.TrimSpace(cfg.SemanticReviewer.Model) {
			return nil
		}
		if r.RecommendationVerdict == "" || r.ReviewProtocol != semanticReviewProtocol {
			return nil
		}
	}
	return &d
}

// clearBenchArtifacts removes a stale report before its case is rerun, so a
// failed rerun cannot leave a previous verdict next to a new decision.json.
func clearBenchArtifacts(dir string) {
	for _, name := range benchArtifacts {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

func writeBenchDecision(dir string, d *Decision) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(filepath.Join(dir, "decision.json"), b, 0o644)
}

func writeBenchOutputs(outDir string, cases []BenchCase, results map[string]*Decision, summary BenchSummary) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create bench out dir: %w", err)
	}

	b, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return fmt.Errorf("encode bench summary: %w", err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(filepath.Join(outDir, "metrics.json"), b, 0o644); err != nil {
		return fmt.Errorf("write metrics.json: %w", err)
	}

	md := renderBenchMetrics(cases, results, summary)
	if err := os.WriteFile(filepath.Join(outDir, "metrics.md"), []byte(md), 0o644); err != nil {
		return fmt.Errorf("write metrics.md: %w", err)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, c := range cases {
		row := projectBenchResult(c, results[c.TaskID])
		row.Evaluation = summary.Evaluation
		if d := results[c.TaskID]; d != nil {
			row.Basis = d.Policy.Basis
			if d.Semantic != nil && d.Semantic.Configuration != nil {
				row.ConfigurationScope = d.Semantic.Configuration.Scope
				row.ConfigurationBoundary = d.Semantic.Configuration.Boundary
			}
			if len(d.Fallbacks) > 0 {
				models := make([]string, len(d.Fallbacks))
				categories := make([]string, len(d.Fallbacks))
				for i, fb := range d.Fallbacks {
					models[i] = firstNonEmpty(fb.Model.Requested, "(unknown)")
					categories[i] = string(fb.Category)
					row.FallbackAccepted = row.FallbackAccepted || fb.Accepted
				}
				row.FallbackModels = strings.Join(models, ",")
				row.FallbackCategories = strings.Join(categories, ",")
			}
			row.ElapsedMS = d.ElapsedMS
			row.ToolCalls = d.Usage.ToolCalls
		}
		if err := enc.Encode(row); err != nil {
			return fmt.Errorf("encode cases.jsonl: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(outDir, "cases.jsonl"), buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write cases.jsonl: %w", err)
	}
	return nil
}

func renderBenchMetrics(cases []BenchCase, results map[string]*Decision, s BenchSummary) string {
	var b strings.Builder
	b.WriteString("# VEX-Bench results\n\n")
	if strings.Contains(s.Evaluation, "semantic_recommendation") {
		b.WriteString("Experimental scores of analyst recommendations. Accepted means the reviewer found the cited evidence sufficient.\n\n")
	}
	if strings.Contains(s.Evaluation, "declared_snapshot_matrix") {
		b.WriteString("Tasks with build profiles use the verdict for their declared source snapshot matrix.\n\n")
	}
	b.WriteString("| Metric | Value |\n|---|---|\n")
	row := func(k, v string) {
		fmt.Fprintf(&b, "| %s | %s |\n", k, v)
	}
	row("Tasks", strconv.Itoa(s.Tasks))
	row("Exploitable", strconv.Itoa(s.Exploitable))
	row("Not exploitable", strconv.Itoa(s.NotExploitable))
	row("Decided", strconv.Itoa(s.Decided))
	row("Correct", strconv.Itoa(s.Correct))
	row("False safe", strconv.Itoa(s.FalseSafe))
	row("False positive", strconv.Itoa(s.FalsePositive))
	row("Abstain", strconv.Itoa(s.Abstain))
	row("Failed", strconv.Itoa(s.Failed))
	row("Category correct", strconv.Itoa(s.CategoryCorrect))
	row("Category accuracy", benchRate(s.CategoryAccuracy))
	row("Accuracy", benchRate(s.Accuracy))
	row("Decided rate", benchRate(s.DecidedRate))
	row("Safe clear rate", benchRate(s.SafeClearRate))
	row("Exploitability recall", benchRate(s.ExploitabilityRecall))
	row("Elapsed", fmt.Sprintf("%d ms", s.ElapsedMS))

	b.WriteString("\n## Cases\n\n")
	b.WriteString("| Task | GT | Verdict | Category | Accepted | Elapsed ms | Tool calls | Error |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, c := range cases {
		row := projectBenchResult(c, results[c.TaskID])
		verdict := string(row.Verdict)
		if d := results[c.TaskID]; d != nil {
			if d.Semantic != nil && d.Semantic.Configuration != nil {
				verdict += " for " + d.Semantic.Configuration.scopeLabel()
			}
			row.ElapsedMS = d.ElapsedMS
			row.ToolCalls = d.Usage.ToolCalls
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %t | %d | %d | %s |\n",
			benchCell(c.TaskID), benchCell(c.GroundTruth), benchCell(verdict),
			benchCell(string(row.Category)), row.Accepted, row.ElapsedMS, row.ToolCalls, benchCell(row.Error))
	}
	return b.String()
}

func benchRate(v float64) string {
	return fmt.Sprintf("%.1f%%", v*100)
}

func benchCell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}
