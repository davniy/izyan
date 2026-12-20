package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// BenchCase is one Go vulnerability triage task from a VEX-Bench JSONL file.
type BenchCase struct {
	TaskID              string `json:"task_id"`
	RepoURL             string `json:"repo_url"`
	CommitSHA           string `json:"commit_sha"`
	CVE                 string `json:"cve_id"`
	GroundTruth         string `json:"ground_truth"` // exploitable | not_exploitable
	GroundTruthCategory string `json:"ground_truth_category,omitempty"`
	Language            string `json:"language,omitempty"`
	GoVersion           string `json:"go_version,omitempty"`
	Distribution        string `json:"distribution,omitempty"`
	ArtifactURL         string `json:"artifact_url,omitempty"`
	Component           string `json:"component,omitempty"`
	TargetPackages      []string
	RepoPath            string `json:"repo_path"`
}

// BenchConfig configures a parallel VEX-Bench run over the harness pipeline.
type BenchConfig struct {
	TasksPath                string
	ReposDir                 string
	OutDir                   string
	CaseGlob                 string
	Workers                  int
	Timeout                  time.Duration
	LLMTimeout               time.Duration
	CacheDir                 string
	DistributionsDir         string
	DownloadInputs           bool
	DownloadModules          bool
	SkipGovulncheck          bool
	GovulncheckMemLimit      string
	GovulncheckTimeout       time.Duration
	GovulncheckMaxConcurrent int
	SystemPrompt             string
	MaxSteps                 int
	MaxRepairs               int
	WithCritic               bool
	MemLimit                 int64
	Client                   Completer
	ClientFactory            func() (Completer, error)
	Log                      func(format string, args ...any)
	// Optional single-case runner override for unit tests.
	RunCase func(ctx context.Context, cfg CaseConfig) (CaseOutcome, error)
}

// BenchCaseRow is one JSONL record written to <out>/cases.jsonl.
type BenchCaseRow struct {
	TaskID           string `json:"task_id"`
	GroundTruth      string `json:"gt"`
	VEXStatus        string `json:"vex_status"`
	VEXJustification string `json:"vex_justification,omitempty"`
	TriageTier       string `json:"triage_tier,omitempty"`
	Verdict          string `json:"verdict"`
	ClosureBasis     string `json:"closure_basis,omitempty"`
	Deterministic    bool   `json:"deterministic_closure,omitempty"`
	CriticVerdict    string `json:"critic_verdict,omitempty"`
	ElapsedMS        int64  `json:"elapsed_ms"`
	ToolCalls        int    `json:"tool_calls,omitempty"`
	Error            string `json:"error,omitempty"`
}

// BenchSummary aggregates safety and accuracy metrics for a benchmark run.
type BenchSummary struct {
	Tasks                int            `json:"tasks"`
	Decided              int            `json:"decided"`
	Correct              int            `json:"correct"`
	Abstain              int            `json:"abstain"`
	Failed               int            `json:"failed"`
	FalseSafe            int            `json:"false_safe"`
	FalsePositive        int            `json:"false_positive"`
	DeterministicClosed  int            `json:"deterministic_closed"`
	Accuracy             float64        `json:"accuracy"`
	DecidedRate          float64        `json:"decided_rate"`
	SafeClearRate        float64        `json:"safe_clear_rate"`
	ExploitabilityRecall float64        `json:"exploitability_recall"`
	Tiers                map[string]int `json:"tiers,omitempty"`
	Interrupted          string         `json:"interrupted,omitempty"`
	ElapsedMS            int64          `json:"elapsed_ms"`
}

type benchTaskJSON struct {
	TaskID              string `json:"task_id"`
	RepoURL             string `json:"repo_url"`
	CommitSHA           string `json:"commit_sha"`
	CVEID               string `json:"cve_id"`
	GroundTruth         string `json:"ground_truth"`
	GroundTruthCategory string `json:"ground_truth_category"`
	Metadata            struct {
		Language       string   `json:"language"`
		GoVersion      string   `json:"go_version"`
		Distribution   string   `json:"distribution"`
		ArtifactURL    string   `json:"artifact_url"`
		Component      string   `json:"component"`
		TargetPackages []string `json:"target_packages"`
	} `json:"metadata"`
}

// LoadBenchCases reads a VEX-Bench JSONL file and keeps Go tasks.
// Snapshot directories follow <reposDir>/<owner>/<repo>/<commit_sha>.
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
		if rec.Metadata.Language != "" && !strings.EqualFold(rec.Metadata.Language, "go") {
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

		gt := strings.ToLower(strings.TrimSpace(rec.GroundTruth))
		if gt != "" && gt != "exploitable" && gt != "not_exploitable" {
			return nil, fmt.Errorf("bench tasks %s:%d: ground_truth %q is neither exploitable nor not_exploitable", tasksPath, line, rec.GroundTruth)
		}
		owner, repo, err := splitBenchRepoURL(rec.RepoURL)
		if err != nil {
			return nil, fmt.Errorf("bench tasks %s:%d: %w", tasksPath, line, err)
		}
		if !isHex40(rec.CommitSHA) {
			return nil, fmt.Errorf("bench tasks %s:%d: commit_sha %q is not 40 hex characters", tasksPath, line, rec.CommitSHA)
		}
		ids := ParseAdvisoryIdentifiers(rec.CVEID)
		if len(ids) == 0 {
			return nil, fmt.Errorf("bench tasks %s:%d: cve_id %q has no valid advisory ID", tasksPath, line, rec.CVEID)
		}
		repoPath := filepath.Join(reposDir, owner, repo, rec.CommitSHA)
		cases = append(cases, BenchCase{
			TaskID:              taskID,
			RepoURL:             rec.RepoURL,
			CommitSHA:           rec.CommitSHA,
			CVE:                 strings.TrimSpace(rec.CVEID),
			GroundTruth:         gt,
			GroundTruthCategory: strings.TrimSpace(rec.GroundTruthCategory),
			Language:            rec.Metadata.Language,
			GoVersion:           strings.TrimSpace(rec.Metadata.GoVersion),
			Distribution:        strings.TrimSpace(rec.Metadata.Distribution),
			ArtifactURL:         strings.TrimSpace(rec.Metadata.ArtifactURL),
			Component:           strings.TrimSpace(rec.Metadata.Component),
			TargetPackages:      append([]string(nil), rec.Metadata.TargetPackages...),
			RepoPath:            repoPath,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read bench tasks %s: %w", tasksPath, err)
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].TaskID < cases[j].TaskID })
	return cases, nil
}

// RunBench executes filtered VEX-Bench Go tasks in parallel using ExecuteCase,
// writing cases.jsonl, metrics.json, and metrics.md into cfg.OutDir.
func RunBench(ctx context.Context, cfg BenchConfig) (BenchSummary, error) {
	started := time.Now()
	if strings.TrimSpace(cfg.TasksPath) == "" || strings.TrimSpace(cfg.ReposDir) == "" || strings.TrimSpace(cfg.OutDir) == "" {
		return BenchSummary{}, errors.New("harness bench: tasks, repos_dir, and out_dir are required")
	}
	allCases, err := LoadBenchCases(cfg.TasksPath, cfg.ReposDir)
	if err != nil {
		return BenchSummary{}, err
	}
	cases := filterBenchCases(allCases, cfg.CaseGlob)
	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return BenchSummary{}, err
	}
	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		cacheDir = filepath.Join(cfg.OutDir, "cache")
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = 4
	}
	runOne := cfg.RunCase
	if runOne == nil {
		runOne = ExecuteCase
	}

	rows := make([]BenchCaseRow, len(cases))
	executed := make([]bool, len(cases))

	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				tc := cases[idx]
				executed[idx] = true
				rows[idx] = runBenchTask(ctx, tc, cfg, cacheDir, runOne)
			}
		}()
	}

	notStarted := 0
	for i := range cases {
		if ctx.Err() != nil {
			notStarted = len(cases) - i
			break
		}
		select {
		case jobs <- i:
		case <-ctx.Done():
			notStarted = len(cases) - i
			break
		}
		if notStarted > 0 {
			break
		}
	}
	close(jobs)
	wg.Wait()

	var completedRows []BenchCaseRow
	for i, done := range executed {
		if done {
			completedRows = append(completedRows, rows[i])
		}
	}

	summary := scoreBenchRows(completedRows)
	summary.ElapsedMS = time.Since(started).Milliseconds()

	var runErr error
	if ctx.Err() != nil {
		cause := context.Cause(ctx)
		label := "canceled"
		if errors.Is(cause, ErrMemoryLimit) {
			label = "memory_limit"
		} else if errors.Is(cause, context.DeadlineExceeded) {
			label = "timeout"
		}
		summary.Interrupted = label
		if notStarted > 0 {
			runErr = fmt.Errorf("bench interrupted: %s — %d of %d cases not started", label, notStarted, len(cases))
		} else {
			runErr = fmt.Errorf("bench interrupted: %s", label)
		}
	}

	_ = writeBenchOutputs(cfg.OutDir, completedRows, summary)
	return summary, runErr
}

func runBenchTask(
	ctx context.Context,
	tc BenchCase,
	cfg BenchConfig,
	cacheDir string,
	runOne func(context.Context, CaseConfig) (CaseOutcome, error),
) BenchCaseRow {
	caseStart := time.Now()
	ids := ParseAdvisoryIdentifiers(tc.CVE)
	primaryID := ""
	if len(ids) > 0 {
		primaryID = ids[0]
	}
	in := TriageInput{
		CaseID:           tc.TaskID,
		VulnID:           primaryID,
		VulnIDs:          ids,
		RepoPath:         tc.RepoPath,
		Commit:           tc.CommitSHA,
		DistributionPath: tc.Distribution,
		ArtifactURL:      tc.ArtifactURL,
		GoVersion:        tc.GoVersion,
		Component:        tc.Component,
		TargetPackages:   tc.TargetPackages,
	}
	caseOutDir := filepath.Join(cfg.OutDir, "cases", tc.TaskID)
	outcome, err := runOne(ctx, CaseConfig{
		Input:                    in,
		OutDir:                   caseOutDir,
		CacheDir:                 cacheDir,
		DistributionsDir:         cfg.DistributionsDir,
		DownloadInputs:           cfg.DownloadInputs,
		DownloadModules:          cfg.DownloadModules,
		SkipGovulncheck:          cfg.SkipGovulncheck,
		GovulncheckMemLimit:      cfg.GovulncheckMemLimit,
		GovulncheckTimeout:       cfg.GovulncheckTimeout,
		GovulncheckMaxConcurrent: cfg.GovulncheckMaxConcurrent,
		SystemPrompt:             cfg.SystemPrompt,
		MaxSteps:                 cfg.MaxSteps,
		MaxRepairs:               cfg.MaxRepairs,
		WithCritic:               cfg.WithCritic,
		Timeout:                  cfg.Timeout,
		LLMTimeout:               cfg.LLMTimeout,
		MemLimit:                 cfg.MemLimit,
		Client:                   cfg.Client,
		ClientFactory:            cfg.ClientFactory,
	})
	elapsed := time.Since(caseStart).Milliseconds()
	if err != nil {
		if cfg.Log != nil {
			cfg.Log("[%s] ERROR: %v", tc.TaskID, err)
		}
		return BenchCaseRow{
			TaskID:      tc.TaskID,
			GroundTruth: tc.GroundTruth,
			VEXStatus:   VEXStatusUnderInvestigation,
			Verdict:     VerdictUnknown,
			TriageTier:  TriageTierNeedsReview,
			ElapsedMS:   elapsed,
			Error:       err.Error(),
		}
	}
	v := outcome.Verdict
	vexStatus := v.VEXStatus
	vexJust := v.VEXJustification
	if vexStatus == "" {
		vexStatus, vexJust = ComputeVEXStatus(outcome.Facts, v)
	}
	tier := v.TriageTier
	if tier == "" {
		tier = ComputeTriageTier(outcome.Facts, v)
	}
	toolCalls := 0
	if outcome.Analysis != nil {
		toolCalls = outcome.Analysis.ToolCalls
	}
	criticVerdict := ""
	if v.Critic != nil {
		criticVerdict = v.Critic.Verdict
	}
	if cfg.Log != nil {
		cfg.Log("[%s] gt=%s -> %s (vex=%s, tier=%s, basis=%s) %.1fs",
			tc.TaskID, tc.GroundTruth, v.FinalVerdict, vexStatus, tier, v.ClosureBasis, float64(elapsed)/1000.0)
	}
	return BenchCaseRow{
		TaskID:           tc.TaskID,
		GroundTruth:      tc.GroundTruth,
		VEXStatus:        vexStatus,
		VEXJustification: vexJust,
		TriageTier:       tier,
		Verdict:          v.FinalVerdict,
		ClosureBasis:     v.ClosureBasis,
		Deterministic:    v.DeterministicClosure,
		CriticVerdict:    criticVerdict,
		ElapsedMS:        elapsed,
		ToolCalls:        toolCalls,
	}
}

func scoreBenchRows(rows []BenchCaseRow) BenchSummary {
	s := BenchSummary{
		Tasks: len(rows),
		Tiers: map[string]int{},
	}
	gtSafe := 0
	gtExp := 0
	safeCleared := 0
	expFound := 0

	for _, r := range rows {
		if r.TriageTier != "" {
			s.Tiers[r.TriageTier]++
		}
		switch r.GroundTruth {
		case "not_exploitable":
			gtSafe++
		case "exploitable":
			gtExp++
		}
		if r.Error != "" {
			s.Failed++
			s.Abstain++
			continue
		}
		switch r.VEXStatus {
		case VEXStatusNotAffected:
			s.Decided++
			if r.Deterministic {
				s.DeterministicClosed++
			}
			switch r.GroundTruth {
			case "not_exploitable":
				s.Correct++
				safeCleared++
			case "exploitable":
				s.FalseSafe++
			}
		case VEXStatusAffected:
			s.Decided++
			switch r.GroundTruth {
			case "exploitable":
				s.Correct++
				expFound++
			case "not_exploitable":
				s.FalsePositive++
			}
		default:
			s.Abstain++
		}
	}
	if s.Tasks > 0 {
		s.DecidedRate = float64(s.Decided) / float64(s.Tasks)
	}
	if s.Decided > 0 {
		s.Accuracy = float64(s.Correct) / float64(s.Decided)
	}
	if gtSafe > 0 {
		s.SafeClearRate = float64(safeCleared) / float64(gtSafe)
	}
	if gtExp > 0 {
		s.ExploitabilityRecall = float64(expFound) / float64(gtExp)
	}
	return s
}

func writeBenchOutputs(outDir string, rows []BenchCaseRow, summary BenchSummary) error {
	var jl bytes.Buffer
	enc := json.NewEncoder(&jl)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	if err := writeFileAtomic(filepath.Join(outDir, "cases.jsonl"), jl.Bytes()); err != nil {
		return err
	}
	metricsRaw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(outDir, "metrics.json"), append(metricsRaw, '\n')); err != nil {
		return err
	}
	var md strings.Builder
	fmt.Fprintf(&md, "# Triage Benchmark Summary\n\n")
	fmt.Fprintf(&md, "- **Tasks:** %d (decided: %d, abstain: %d, failed: %d)\n", summary.Tasks, summary.Decided, summary.Abstain, summary.Failed)
	fmt.Fprintf(&md, "- **Correct:** %d (accuracy=%.3f, decided_rate=%.3f)\n", summary.Correct, summary.Accuracy, summary.DecidedRate)
	fmt.Fprintf(&md, "- **Safety:** false_safe=%d, false_positive=%d, deterministic_closed=%d\n", summary.FalseSafe, summary.FalsePositive, summary.DeterministicClosed)
	fmt.Fprintf(&md, "- **Recall:** safe_clear=%.3f, exploitability_recall=%.3f\n", summary.SafeClearRate, summary.ExploitabilityRecall)
	if summary.Interrupted != "" {
		fmt.Fprintf(&md, "- **Interrupted:** %s\n", summary.Interrupted)
	}
	if len(summary.Tiers) > 0 {
		md.WriteString("\n## Triage Tiers\n\n")
		keys := make([]string, 0, len(summary.Tiers))
		for k := range summary.Tiers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&md, "- `%s`: %d\n", k, summary.Tiers[k])
		}
	}
	return writeFileAtomic(filepath.Join(outDir, "metrics.md"), []byte(md.String()))
}

func filterBenchCases(cases []BenchCase, glob string) []BenchCase {
	glob = strings.TrimSpace(glob)
	if glob == "" {
		return cases
	}
	var out []BenchCase
	for _, c := range cases {
		if matched, err := path.Match(glob, c.TaskID); err == nil && matched {
			out = append(out, c)
			continue
		}
		if strings.Contains(c.TaskID, glob) {
			out = append(out, c)
		}
	}
	return out
}

func splitBenchRepoURL(raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("repo_url is empty")
	}
	var p string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", "", fmt.Errorf("invalid repo_url %q: %w", raw, err)
		}
		p = strings.Trim(u.Path, "/")
	} else if idx := strings.IndexByte(s, ':'); idx > 0 && !strings.Contains(s[:idx], "/") {
		// git@host:owner/repo.git
		p = strings.Trim(s[idx+1:], "/")
	} else {
		p = strings.Trim(s, "/")
	}
	p = strings.TrimSuffix(p, ".git")
	parts := strings.Split(p, "/")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("repo_url %q does not contain owner/repo", raw)
	}
	owner := parts[len(parts)-2]
	repo := parts[len(parts)-1]
	if owner == "" || repo == "" || strings.Contains(owner, "..") || strings.Contains(repo, "..") {
		return "", "", fmt.Errorf("repo_url %q has invalid owner/repo", raw)
	}
	return owner, repo, nil
}

func isHex40(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 40 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
