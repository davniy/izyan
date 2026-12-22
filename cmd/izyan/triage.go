package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/harness"
)

// triageRun and triageRunBench are the harness-backed single-case and bench
// entry points; tests substitute wrappers to assert flag wiring.
var (
	triageRun      = harness.ExecuteCase
	triageRunBench = harness.RunBench
)

func runTriage(args []string) error {
	if len(args) > 0 && args[0] == "bench" {
		return runTriageBench(args[1:])
	}

	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	cve := fs.String("cve", "", "CVE/GHSA/GO identifier(s) separated by commas or whitespace (alias for --vuln)")
	vuln := fs.String("vuln", "", "vulnerability ID (GO-/CVE-/GHSA-)")
	vulnFile := fs.String("vuln-file", "", "local OSV advisory JSON file")
	osvURL := fs.String("osv-url", "", "override OSV API base URL")
	inputPath := fs.String("input", "", "canonical triage-input JSON file path or '-' for stdin")
	intakeCmd := fs.String("intake-cmd", "", "external shell adapter emitting triage-input JSON on stdout")
	artifactResolverCmd := fs.String("artifact-resolver-cmd", "", "external shell adapter resolving binary_path from triage-input JSON on stdin")
	caseID := fs.String("case-id", "", "optional case identifier")
	repo := fs.String("repo", "", "product snapshot directory")
	commit := fs.String("commit", "", "snapshot commit SHA/tag/branch (optional)")
	checkoutCommit := fs.Bool("checkout-commit", false, "materialize --commit in an isolated git worktree without modifying the working tree")
	ticket := fs.String("ticket", "", "ticket text file (passed to --intake-cmd if set, else attached as bounded context note)")
	component := fs.String("component", "", "optional product component name")
	contextFile := fs.String("context-file", "", "optional product/deployment context JSON file (auto-discovers <repo>/.izyan/context.json)")
	goVersion := fs.String("go-version", "", "release Go version the product was built with (1.N.P; optional)")
	goos := fs.String("goos", "", "target GOOS")
	goarch := fs.String("goarch", "", "target GOARCH")
	buildTags := fs.String("build-tags", "", "comma-separated Go build tags")
	var targetPkgs csvMultiFlag
	fs.Var(&targetPkgs, "target-pkg", "optional target Go package pattern(s) to scope analysis (repeatable or comma-separated)")
	binary := fs.String("binary", "", "optional compiled Go binary for buildinfo inspection and binary-mode govulncheck")
	distribution := fs.String("distribution", "", "optional Go binary, directory, or ZIP distribution archive")
	distributionsDir := fs.String("distributions-dir", "", "local directory searched (and written with --download-inputs) for distributions matching --artifact-url")
	artifactURL := fs.String("artifact-url", "", "optional artifact/distribution URL")
	downloadInputs := fs.Bool("download-inputs", false, "allow HTTPS download of missing distribution ZIP from --artifact-url into --distributions-dir")
	out := fs.String("out", "", "output directory (writes input.json, facts.json, verdict.json, decision.md, openvex.json)")
	model := fs.String("model", "", "model override (default LLM_ANALYZE_MODEL or LLM_BUILD_MODEL)")
	llmEnv := fs.String("llm-env", "", "dotenv file with LLM_* variables")
	goEnv := fs.String("go-env", "", "dotenv file with Go build/proxy variables (GOPROXY, GOSUMDB, HTTP_PROXY, HTTPS_PROXY, NO_PROXY)")
	reasoningEffort := fs.String("reasoning-effort", "", "gateway-specific reasoning effort for model calls")
	skillFile := fs.String("skill", "", "optional path to custom SKILL.md system prompt")
	maxSteps := fs.Int("max-steps", 12, "maximum agentic investigation steps")
	maxRepairs := fs.Int("max-repairs", 2, "maximum proof-gate repair attempts")
	withCritic := fs.Bool("critic", true, "run sterile Step 5 critic on EXPLOITABLE / NEEDS_ENV_CONFIRMATION and adversarial audit on demoted not_exploitable")
	timeout := fs.Duration("timeout", 20*time.Minute, "per-case total deadline")
	llmTimeout := fs.Duration("llm-timeout", 10*time.Minute, "dedicated timeout for Step 3 LLM investigation")
	cacheDir := fs.String("cache-dir", "", "advisory, govulncheck, and module cache directory (default <out>/cache)")
	downloadModules := fs.Bool("download-modules", false, "allow go mod download into <cache-dir>/gomod for vendored fixcheck/releasecheck")
	memLimit := fs.String("mem-limit", "4GiB", "analyzer process memory ceiling (4GiB, 512MiB; 0 disables the guard)")
	skipGV := fs.Bool("skip-govulncheck", false, "skip govulncheck execution")
	gvTimeout := fs.Duration("govulncheck-timeout", 5*time.Minute, "per-scan govulncheck timeout")
	gvMem := fs.String("govulncheck-mem-limit", "4GiB", "hard RSS memory cap for govulncheck subprocess (or 'off')")
	gvConc := fs.Int("govulncheck-max-concurrent", 0, "govulncheck processes at once (0: 16GiB / mem-limit; -1: unbounded)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := applyReasoningEffortEnv(*reasoningEffort); err != nil {
		return err
	}
	if err := harness.LoadRunEnv(*llmEnv, *goEnv); err != nil {
		return fmt.Errorf("load env: %w", err)
	}
	if strings.TrimSpace(*out) == "" {
		return errors.New("triage requires --out")
	}
	budget, err := parseMemLimit(*memLimit)
	if err != nil {
		return err
	}
	sysPrompt, err := loadOptionalSkill(*skillFile)
	if err != nil {
		return err
	}
	if *cacheDir == "" {
		*cacheDir = filepath.Join(*out, "cache")
	}

	// Build canonical TriageInput: --input / --intake-cmd base + CLI overrides.
	ctx, stopMem := applyMemoryLimit(context.Background(), budget)
	defer stopMem()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	var base harness.TriageInput
	if p := strings.TrimSpace(*inputPath); p != "" {
		in, err := harness.ReadInput(p)
		if err != nil {
			return err
		}
		base = in
	}
	var contextNote string
	if cmd := strings.TrimSpace(*intakeCmd); cmd != "" {
		var stdinData []byte
		if tp := strings.TrimSpace(*ticket); tp != "" {
			raw, err := os.ReadFile(tp)
			if err != nil {
				return fmt.Errorf("read ticket %s: %w", tp, err)
			}
			stdinData = raw
		}
		fromCmd, err := harness.RunIntakeCommand(ctx, cmd, stdinData)
		if err != nil {
			return err
		}
		base = harness.MergeInput(base, fromCmd)
	} else if tp := strings.TrimSpace(*ticket); tp != "" {
		raw, err := os.ReadFile(tp)
		if err != nil {
			return fmt.Errorf("read ticket %s: %w", tp, err)
		}
		contextNote = string(raw)
	}

	rawIDs := strings.TrimSpace(*vuln)
	if rawIDs == "" {
		rawIDs = strings.TrimSpace(*cve)
	}
	vulnIDs := harness.ParseAdvisoryIdentifiers(rawIDs)
	primaryID := rawIDs
	if len(vulnIDs) > 0 {
		primaryID = vulnIDs[0]
	}

	override := harness.TriageInput{
		CaseID:           *caseID,
		VulnID:           primaryID,
		VulnIDs:          vulnIDs,
		VulnFile:         *vulnFile,
		OSVURL:           *osvURL,
		RepoPath:         *repo,
		Commit:           *commit,
		BinaryPath:       *binary,
		DistributionPath: *distribution,
		ArtifactURL:      *artifactURL,
		GoVersion:        *goVersion,
		GOOS:             *goos,
		GOARCH:           *goarch,
		BuildTags:        splitCSV(*buildTags),
		TargetPackages:   append([]string(nil), targetPkgs...),
		ContextFile:      *contextFile,
		Component:        *component,
		ContextNote:      contextNote,
	}
	in := harness.MergeInput(base, override)
	in, _, err = harness.ApplyProductContext(in, *contextFile)
	if err != nil {
		return err
	}
	if in.BinaryPath == "" && in.DistributionPath == "" && strings.TrimSpace(*artifactResolverCmd) != "" {
		resolvedBin, err := harness.RunArtifactResolverCommand(ctx, *artifactResolverCmd, in)
		if err != nil {
			return err
		}
		in.BinaryPath = resolvedBin
		in.Normalize()
	}
	if err := in.Validate(); err != nil {
		return fmt.Errorf("triage requires --cve/--vuln (or --vuln-file), --repo and --out (%w)", err)
	}

	start := time.Now()
	outcome, err := triageRun(ctx, harness.CaseConfig{
		Input:                    in,
		OutDir:                   *out,
		CacheDir:                 *cacheDir,
		DistributionsDir:         *distributionsDir,
		DownloadInputs:           *downloadInputs,
		DownloadModules:          *downloadModules,
		CheckoutCommit:           *checkoutCommit,
		SkipGovulncheck:          *skipGV,
		GovulncheckMemLimit:      *gvMem,
		GovulncheckTimeout:       *gvTimeout,
		GovulncheckMaxConcurrent: *gvConc,
		SystemPrompt:             sysPrompt,
		MaxSteps:                 *maxSteps,
		MaxRepairs:               *maxRepairs,
		WithCritic:               *withCritic,
		Timeout:                  *timeout,
		LLMTimeout:               *llmTimeout,
		MemLimit:                 budget,
		ClientFactory: func() (harness.Completer, error) {
			return loadHarnessClient(*llmEnv, *model)
		},
	})
	if err != nil {
		return err
	}
	printVerdictSummary(outcome.VerdictPath, outcome.Verdict)
	fmt.Printf("elapsed: %.1fs\n", time.Since(start).Seconds())
	if outcome.Markdown != "" {
		fmt.Printf("decision_md: %s\n", outcome.Markdown)
	}
	if outcome.OpenVEX != "" {
		fmt.Printf("openvex: %s\n", outcome.OpenVEX)
	}
	return nil
}

func runTriageBench(args []string) error {
	fs := flag.NewFlagSet("triage bench", flag.ContinueOnError)
	tasks := fs.String("tasks", "", "VEX-Bench tasks JSONL")
	repos := fs.String("repos-dir", "", "snapshot root (<owner>/<repo>/<sha>)")
	out := fs.String("out", "", "output directory")
	caseGlob := fs.String("case", "", "task id filter (glob or substring)")
	workers := fs.Int("workers", 4, "parallel cases")
	model := fs.String("model", "", "model override (default LLM_ANALYZE_MODEL or LLM_BUILD_MODEL)")
	llmEnv := fs.String("llm-env", "", "dotenv file with LLM_* variables")
	goEnv := fs.String("go-env", "", "dotenv file with Go build/proxy variables (GOPROXY, GOSUMDB, HTTP_PROXY, HTTPS_PROXY, NO_PROXY)")
	reasoningEffort := fs.String("reasoning-effort", "", "gateway-specific reasoning effort for model calls")
	skillFile := fs.String("skill", "", "optional path to custom SKILL.md system prompt")
	maxSteps := fs.Int("max-steps", 12, "maximum agentic investigation steps")
	maxRepairs := fs.Int("max-repairs", 2, "maximum proof-gate repair attempts")
	withCritic := fs.Bool("critic", true, "run sterile Step 5 critic")
	timeout := fs.Duration("timeout", 20*time.Minute, "per-case deadline")
	llmTimeout := fs.Duration("llm-timeout", 10*time.Minute, "per-case Step 3 LLM investigation deadline")
	cacheDir := fs.String("cache-dir", "", "advisory, govulncheck, and module cache directory (default <out>/cache)")
	distributionsDir := fs.String("distributions-dir", "", "local directory searched (and written with --download-inputs) for distribution ZIPs")
	downloadInputs := fs.Bool("download-inputs", false, "allow HTTPS download of missing distribution ZIPs into --distributions-dir")
	downloadModules := fs.Bool("download-modules", false, "allow go mod download into <cache-dir>/gomod for vendored fixcheck/releasecheck")
	memLimit := fs.String("mem-limit", "8GiB", "analyzer process memory ceiling (8GiB, 512MiB; 0 disables the guard)")
	skipGV := fs.Bool("skip-govulncheck", false, "skip govulncheck execution")
	gvTimeout := fs.Duration("govulncheck-timeout", 5*time.Minute, "per-scan govulncheck timeout")
	gvMem := fs.String("govulncheck-mem-limit", "4GiB", "hard RSS memory cap for govulncheck subprocess (or 'off')")
	gvConc := fs.Int("govulncheck-max-concurrent", 0, "govulncheck processes at once (0: 16GiB / mem-limit; -1: unbounded)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := applyReasoningEffortEnv(*reasoningEffort); err != nil {
		return err
	}
	if err := harness.LoadRunEnv(*llmEnv, *goEnv); err != nil {
		return fmt.Errorf("load env: %w", err)
	}
	if strings.TrimSpace(*tasks) == "" || strings.TrimSpace(*repos) == "" || strings.TrimSpace(*out) == "" {
		return errors.New("triage bench requires --tasks, --repos-dir and --out")
	}
	if *cacheDir == "" {
		*cacheDir = filepath.Join(*out, "cache")
	}
	budget, err := parseMemLimit(*memLimit)
	if err != nil {
		return err
	}
	sysPrompt, err := loadOptionalSkill(*skillFile)
	if err != nil {
		return err
	}

	ctx, stopMem := applyMemoryLimit(context.Background(), budget)
	defer stopMem()

	summary, err := triageRunBench(ctx, harness.BenchConfig{
		TasksPath:                *tasks,
		ReposDir:                 *repos,
		OutDir:                   *out,
		CaseGlob:                 *caseGlob,
		Workers:                  *workers,
		Timeout:                  *timeout,
		LLMTimeout:               *llmTimeout,
		CacheDir:                 *cacheDir,
		DistributionsDir:         *distributionsDir,
		DownloadInputs:           *downloadInputs,
		DownloadModules:          *downloadModules,
		SkipGovulncheck:          *skipGV,
		GovulncheckMemLimit:      *gvMem,
		GovulncheckTimeout:       *gvTimeout,
		GovulncheckMaxConcurrent: *gvConc,
		SystemPrompt:             sysPrompt,
		MaxSteps:                 *maxSteps,
		MaxRepairs:               *maxRepairs,
		WithCritic:               *withCritic,
		MemLimit:                 budget,
		ClientFactory: func() (harness.Completer, error) {
			return loadHarnessClient(*llmEnv, *model)
		},
		Log: func(format string, a ...any) {
			fmt.Fprintf(os.Stderr, format+"\n", a...)
		},
	})
	if err != nil {
		if summary.Interrupted != "" {
			line := summary.Interrupted
			if msg := err.Error(); strings.Contains(msg, "bench interrupted: ") {
				line = msg[strings.Index(msg, "bench interrupted: ")+len("bench interrupted: "):]
			}
			fmt.Printf("interrupted: %s\n", line)
			fmt.Printf("metrics: %s\n", filepath.Join(*out, "metrics.json"))
		}
		return err
	}
	fmt.Printf(
		"cases=%d decided=%d correct=%d abstain=%d failed=%d false_safe=%d false_positive=%d det_closed=%d\n",
		summary.Tasks, summary.Decided, summary.Correct, summary.Abstain, summary.Failed,
		summary.FalseSafe, summary.FalsePositive, summary.DeterministicClosed,
	)
	fmt.Printf(
		"accuracy=%.3f decided_rate=%.3f safe_clear=%.3f exploitability_recall=%.3f\n",
		summary.Accuracy, summary.DecidedRate, summary.SafeClearRate, summary.ExploitabilityRecall,
	)
	fmt.Printf("metrics: %s\n", filepath.Join(*out, "metrics.json"))
	return nil
}
