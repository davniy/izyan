package harness

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/repository"
	"github.com/davniy/izyan/internal/vulnerability"
)

// ErrMemoryLimit is the context cancellation cause recorded by the process
// memory guard so single-case and batch runs can name the interruption.
var ErrMemoryLimit = errors.New("memory limit exceeded")

var advisoryIDPattern = regexp.MustCompile(`(?i)\b(?:GO-\d{4}-\d{4,}|CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b`)

// ParseAdvisoryIdentifiers extracts canonical vulnerability IDs (GO-*, CVE-*,
// GHSA-*) from a comma- or whitespace-separated string in first-seen order.
func ParseAdvisoryIdentifiers(raw string) []string {
	matches := advisoryIDPattern.FindAllString(raw, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		id := normalizeAdvisoryID(m)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func normalizeAdvisoryID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	upper := strings.ToUpper(id)
	if strings.HasPrefix(upper, "GHSA-") && len(id) > 5 {
		return "GHSA-" + strings.ToLower(id[5:])
	}
	return upper
}

// CaseConfig configures an end-to-end 5-step triage run (intake -> facts ->
// optional LLM investigation -> deterministic verify -> optional critic -> reports).
type CaseConfig struct {
	Input                    TriageInput
	OutDir                   string
	CacheDir                 string
	DistributionsDir         string
	DownloadInputs           bool
	DownloadModules          bool
	CheckoutCommit           bool // materialize Input.Commit in an isolated git worktree
	SkipGovulncheck          bool
	GovulncheckMemLimit      string
	GovulncheckTimeout       time.Duration
	GovulncheckMaxConcurrent int
	SystemPrompt             string
	MaxSteps                 int
	MaxRepairs               int
	WithCritic               bool
	Timeout                  time.Duration
	LLMTimeout               time.Duration
	MemLimit                 int64 // informational; enforced by caller watchdog

	// Client / ClientFactory supply the LLM completer lazily — only invoked
	// when deterministic Step 2 fast-path leaves the case open (or Step 5 critic runs).
	Client        Completer
	ClientFactory func() (Completer, error)

	// Optional dependency injections for unit tests.
	DistributionClient *http.Client
	VulnSource         vulnerability.Source
	AffectedResolver   affected.Resolver
	GovulncheckRunner  goanalysis.Runner
}

// CaseOutcome holds all serialized artifacts and paths produced by ExecuteCase.
type CaseOutcome struct {
	Input       TriageInput `json:"input"`
	Facts       Facts       `json:"facts"`
	Analysis    *Result     `json:"analysis,omitempty"`
	Verdict     Verdict     `json:"verdict"`
	InputPath   string      `json:"input_path,omitempty"`
	FactsPath   string      `json:"facts_path,omitempty"`
	VerdictPath string      `json:"verdict_path,omitempty"`
	Markdown    string      `json:"markdown_path,omitempty"`
	OpenVEX     string      `json:"openvex_path,omitempty"`
	ElapsedMS   int64       `json:"elapsed_ms"`
}

// ExecuteCase runs the complete 5-step triage pipeline for a single case and
// writes input.json, facts.json, verdict.json, decision.md, and openvex.json
// (plus analysis.json and transcript.jsonl when LLM Step 3 executes).
func ExecuteCase(ctx context.Context, cfg CaseConfig) (CaseOutcome, error) {
	started := time.Now()
	in := cfg.Input
	in.Normalize()
	if err := in.Validate(); err != nil {
		return CaseOutcome{}, err
	}
	if strings.TrimSpace(cfg.OutDir) == "" {
		return CaseOutcome{}, errors.New("harness run: out_dir is required")
	}

	if cfg.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
	}

	// Optional isolated git worktree checkout when caller requests CheckoutCommit.
	effectiveRepo := in.RepoPath
	var worktreeCleanup func()
	if cfg.CheckoutCommit && strings.TrimSpace(in.Commit) != "" {
		wtDir, resolvedSHA, cleanup, err := checkoutIsolatedWorktree(ctx, in.RepoPath, in.Commit)
		if err != nil {
			return CaseOutcome{}, fmt.Errorf("harness run: checkout commit %q: %w", in.Commit, err)
		}
		worktreeCleanup = cleanup
		defer worktreeCleanup()
		effectiveRepo = wtDir
		if resolvedSHA != "" {
			in.Commit = resolvedSHA
		}
	}

	out := CaseOutcome{Input: in}
	inputPath := filepath.Join(cfg.OutDir, "input.json")
	if err := WriteInput(inputPath, in); err != nil {
		return out, err
	}
	out.InputPath = inputPath

	// Step 2: deterministic facts & fast-path (bounded so Step 3 retains budget).
	gvTimeout := cfg.GovulncheckTimeout
	if gvTimeout <= 0 {
		gvTimeout = defaultGovulncheckTimeout
	}
	llmTimeout := cfg.LLMTimeout
	if llmTimeout <= 0 {
		llmTimeout = 10 * time.Minute
	}
	factsCtx := ctx
	var cancelFacts context.CancelFunc
	if cfg.Timeout > 0 {
		factsBudget := gvTimeout + 2*time.Minute
		if maxFacts := cfg.Timeout - llmTimeout; maxFacts > 0 && factsBudget > maxFacts {
			factsBudget = maxFacts
		}
		factsCtx, cancelFacts = context.WithTimeout(ctx, factsBudget)
		defer cancelFacts()
	}

	req := CollectFactsRequestFromInput(in)
	req.RepoDir = effectiveRepo
	req.DistributionsDir = strings.TrimSpace(cfg.DistributionsDir)
	req.DownloadInputs = cfg.DownloadInputs
	req.DistributionClient = cfg.DistributionClient
	req.SkipGovulncheck = cfg.SkipGovulncheck
	req.GovulncheckMemLimit = strings.TrimSpace(cfg.GovulncheckMemLimit)
	req.GovulncheckTimeout = gvTimeout
	req.GovulncheckMaxConcurrent = cfg.GovulncheckMaxConcurrent
	req.CacheDir = strings.TrimSpace(cfg.CacheDir)
	req.DownloadModules = cfg.DownloadModules
	req.VulnSource = cfg.VulnSource
	req.AffectedResolver = cfg.AffectedResolver
	req.GovulncheckRunner = cfg.GovulncheckRunner

	facts, err := CollectFacts(factsCtx, req)
	if err != nil {
		return out, err
	}
	out.Facts = facts
	factsPath := filepath.Join(cfg.OutDir, "facts.json")
	if err := WriteFacts(factsPath, facts); err != nil {
		return out, err
	}
	out.FactsPath = factsPath

	// Lazy LLM client resolution: fast-path closures need 0 LLM configuration.
	client := cfg.Client
	getClient := func() (Completer, error) {
		if client != nil {
			return client, nil
		}
		if cfg.ClientFactory == nil {
			return nil, errors.New("harness run: LLM client is required for open case")
		}
		c, cErr := cfg.ClientFactory()
		if cErr != nil {
			return nil, cErr
		}
		client = c
		return client, nil
	}

	// Step 3: agentic investigation (only when fast-path did not close the case).
	var analysis *Result
	if facts.FastPathVerdict == "" {
		c, cErr := getClient()
		if cErr != nil {
			return out, cErr
		}
		llmCtx, cancelLLM := context.WithTimeout(ctx, llmTimeout)
		defer cancelLLM()
		runner := &Runner{Client: c}
		analysis, err = runner.Run(llmCtx, facts, RunConfig{
			SystemPrompt: cfg.SystemPrompt,
			MaxSteps:     cfg.MaxSteps,
			MaxRepairs:   cfg.MaxRepairs,
			OutDir:       cfg.OutDir,
		})
		out.Analysis = analysis
		if err != nil && analysis == nil {
			return out, err
		}
	}

	// Step 4: deterministic proof gate & verdict table.
	verdict := VerifyWithContext(ctx, facts, analysis)

	// Optional Step 5: sterile critic (standard + adversarial negative audit).
	if cfg.WithCritic && analysis != nil && ShouldRunCritic(facts, verdict) {
		c, cErr := getClient()
		if cErr != nil {
			verdict.GuardNotes = append(verdict.GuardNotes, "critic skipped: "+cErr.Error())
		} else if updated, criticErr := RunCritic(ctx, c, facts, analysis, verdict); criticErr == nil {
			verdict = updated
		} else {
			verdict.GuardNotes = append(verdict.GuardNotes, "critic error: "+criticErr.Error())
		}
	}
	out.Verdict = verdict

	verdictPath := filepath.Join(cfg.OutDir, "verdict.json")
	if err := WriteVerdict(verdictPath, verdict); err != nil {
		return out, err
	}
	out.VerdictPath = verdictPath

	mdPath, vexPath, err := WriteReports(cfg.OutDir, facts, verdict, analysis)
	if err != nil {
		return out, err
	}
	out.Markdown = mdPath
	out.OpenVEX = vexPath
	out.ElapsedMS = time.Since(started).Milliseconds()
	return out, nil
}

func checkoutIsolatedWorktree(ctx context.Context, repoPath, commitOrRef string) (string, string, func(), error) {
	absRepo, err := filepath.Abs(strings.TrimSpace(repoPath))
	if err != nil {
		return "", "", nil, err
	}
	if _, err := os.Stat(filepath.Join(absRepo, ".git")); err != nil {
		return "", "", nil, fmt.Errorf("repository %s is not a git checkout", absRepo)
	}
	_, sha, err := repository.ResolveRef(ctx, absRepo, commitOrRef)
	if err != nil {
		return "", "", nil, err
	}
	wtDir, cleanup, err := repository.NewWorktree(ctx, absRepo, sha)
	if err != nil {
		return "", "", nil, err
	}
	return wtDir, sha, cleanup, nil
}
