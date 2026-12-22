package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/harness"
)

func runStep(args []string) error {
	if len(args) == 0 {
		stepUsage()
		return errors.New("step requires a subcommand: intake, facts, investigate, verify, critic, report, or run")
	}
	switch args[0] {
	case "intake":
		return runStepIntake(args[1:])
	case "facts":
		return runStepFacts(args[1:])
	case "investigate":
		return runStepInvestigate(args[1:])
	case "verify":
		return runStepVerify(args[1:])
	case "critic":
		return runStepCritic(args[1:])
	case "report":
		return runStepReport(args[1:])
	case "run":
		return runStepAll(args[1:])
	case "-h", "--help", "help":
		stepUsage()
		return nil
	default:
		stepUsage()
		return fmt.Errorf("unknown step subcommand %q", args[0])
	}
}

func stepUsage() {
	fmt.Fprintln(os.Stderr, `usage:
  izyan step intake      [--input <file|->] [--intake-cmd <cmd> [--ticket <file|->]] [--artifact-resolver-cmd <cmd>] [--repo <path>] [--vuln <id> | --vuln-file <path>] [--out <dir>] [options]
  izyan step facts       (--input <file|-> | --repo <path> (--vuln <id> | --vuln-file <path>)) --out <dir> [options]
  izyan step investigate --facts <facts.json> --out <dir> [--llm-env <file>] [--model <id>] [--skill <file>] [--max-steps 10]
  izyan step verify      --facts <facts.json> [--analysis <analysis.json>] --out <dir>
  izyan step critic      --facts <facts.json> --analysis <analysis.json> --verdict <verdict.json> --out <dir> [--llm-env <file>] [--model <id>]
  izyan step report      --facts <facts.json> --verdict <verdict.json> [--analysis <analysis.json>] --out <dir>
  izyan step run         (--input <file|-> | --intake-cmd <cmd> | --repo <path> (--vuln <id> | --vuln-file <path>)) --out <dir> [--llm-env <file>] [--critic] [options]`)
}

type csvMultiFlag []string

func (f *csvMultiFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *csvMultiFlag) Set(val string) error {
	for _, part := range splitCSV(val) {
		*f = append(*f, part)
	}
	return nil
}

type stepInputFlags struct {
	inputPath           *string
	intakeCmd           *string
	ticketPath          *string
	artifactResolverCmd *string
	caseID              *string
	repo                *string
	commit              *string
	vulnID              *string
	vulnFile            *string
	osvURL              *string
	goos                *string
	goarch              *string
	tags                *string
	targetPkgs          csvMultiFlag
	contextFile         *string
	binary              *string
	distribution        *string
	distributionsDir    *string
	downloadInputs      *bool
	artifactURL         *string
	goVersion           *string
	component           *string
	contextNote         *string
}

func registerStepInputFlags(fs *flag.FlagSet) *stepInputFlags {
	out := &stepInputFlags{
		inputPath:           fs.String("input", "", "canonical triage-input JSON file path or '-' for stdin"),
		intakeCmd:           fs.String("intake-cmd", "", "external shell adapter emitting triage-input JSON on stdout"),
		ticketPath:          fs.String("ticket", "", "raw ticket/export file path or '-' for stdin passed to --intake-cmd"),
		artifactResolverCmd: fs.String("artifact-resolver-cmd", "", "external shell adapter resolving binary_path from triage-input JSON on stdin"),
		caseID:              fs.String("case-id", "", "optional case identifier"),
		repo:                fs.String("repo", "", "target Go repository path"),
		commit:              fs.String("commit", "", "optional analyzed git commit SHA/tag"),
		vulnID:              fs.String("vuln", "", "vulnerability ID (GO-/CVE-/GHSA-)"),
		vulnFile:            fs.String("vuln-file", "", "local OSV advisory JSON file"),
		osvURL:              fs.String("osv-url", "", "override OSV API base URL"),
		goos:                fs.String("goos", "", "target GOOS"),
		goarch:              fs.String("goarch", "", "target GOARCH"),
		tags:                fs.String("build-tags", "", "comma-separated build tags"),
		contextFile:         fs.String("context-file", "", "optional product/deployment context JSON file (auto-discovers <repo>/.izyan/context.json if omitted)"),
		binary:              fs.String("binary", "", "optional compiled Go binary for buildinfo inspection and binary-mode govulncheck"),
		distribution:        fs.String("distribution", "", "optional distribution ZIP archive or directory containing Go binaries"),
		distributionsDir:    fs.String("distributions-dir", "", "optional directory searched (and written when --download-inputs is set) for distribution ZIPs matching --artifact-url"),
		downloadInputs:      fs.Bool("download-inputs", false, "allow HTTPS download of missing distribution ZIP from --artifact-url into --distributions-dir"),
		artifactURL:         fs.String("artifact-url", "", "optional artifact/distribution URL resolved via --distributions-dir / --download-inputs or --artifact-resolver-cmd"),
		goVersion:           fs.String("go-version", "", "optional release Go version override"),
		component:           fs.String("component", "", "optional product component name"),
		contextNote:         fs.String("context-note", "", "optional untrusted ticket context note (bounded and redacted)"),
	}
	fs.Var(&out.targetPkgs, "target-pkg", "optional target Go package pattern(s) to scope analysis (repeatable or comma-separated, e.g. ./cmd/api)")
	return out
}

func (f *stepInputFlags) resolve(ctx context.Context) (harness.TriageInput, error) {
	var base harness.TriageInput
	if p := strings.TrimSpace(*f.inputPath); p != "" {
		in, err := harness.ReadInput(p)
		if err != nil {
			return harness.TriageInput{}, err
		}
		base = in
	}
	if cmd := strings.TrimSpace(*f.intakeCmd); cmd != "" {
		var stdinData []byte
		if tp := strings.TrimSpace(*f.ticketPath); tp != "" {
			var err error
			if tp == "-" {
				stdinData, err = io.ReadAll(io.LimitReader(os.Stdin, 256*1024))
			} else {
				stdinData, err = os.ReadFile(tp)
			}
			if err != nil {
				return harness.TriageInput{}, fmt.Errorf("read --ticket %s: %w", tp, err)
			}
		}
		fromCmd, err := harness.RunIntakeCommand(ctx, cmd, stdinData)
		if err != nil {
			return harness.TriageInput{}, err
		}
		base = harness.MergeInput(base, fromCmd)
	}

	override := harness.TriageInput{
		CaseID:           *f.caseID,
		VulnID:           *f.vulnID,
		VulnFile:         *f.vulnFile,
		OSVURL:           *f.osvURL,
		RepoPath:         *f.repo,
		Commit:           *f.commit,
		BinaryPath:       *f.binary,
		DistributionPath: *f.distribution,
		ArtifactURL:      *f.artifactURL,
		GoVersion:        *f.goVersion,
		GOOS:             *f.goos,
		GOARCH:           *f.goarch,
		BuildTags:        splitCSV(*f.tags),
		TargetPackages:   append([]string(nil), f.targetPkgs...),
		ContextFile:      *f.contextFile,
		Component:        *f.component,
		ContextNote:      *f.contextNote,
	}
	merged := harness.MergeInput(base, override)
	merged, _, err := harness.ApplyProductContext(merged, *f.contextFile)
	if err != nil {
		return harness.TriageInput{}, err
	}

	if merged.BinaryPath == "" && merged.DistributionPath == "" && strings.TrimSpace(*f.artifactResolverCmd) != "" {
		resolvedBin, err := harness.RunArtifactResolverCommand(ctx, *f.artifactResolverCmd, merged)
		if err != nil {
			return harness.TriageInput{}, err
		}
		merged.BinaryPath = resolvedBin
		merged.Normalize()
	}

	if err := merged.Validate(); err != nil {
		return harness.TriageInput{}, err
	}
	return merged, nil
}

func runStepIntake(args []string) error {
	fs := flag.NewFlagSet("step intake", flag.ContinueOnError)
	inFlags := registerStepInputFlags(fs)
	out := fs.String("out", "", "optional output directory (writes input.json; prints JSON to stdout if omitted)")
	timeout := fs.Duration("timeout", 2*time.Minute, "execution timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	in, err := inFlags.resolve(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*out) != "" {
		inPath := filepath.Join(*out, "input.json")
		if err := harness.WriteInput(inPath, in); err != nil {
			return err
		}
		fmt.Printf("input: %s\n", inPath)
		return nil
	}
	b, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func runStepFacts(args []string) error {
	fs := flag.NewFlagSet("step facts", flag.ContinueOnError)
	inFlags := registerStepInputFlags(fs)
	goEnv := fs.String("go-env", "", "optional dotenv file with Go proxy/build variables (GOPROXY, GOSUMDB, HTTP_PROXY, NO_PROXY)")
	cacheDir := fs.String("cache-dir", "", "optional cache directory for advisories, govulncheck streams, and downloaded module releases")
	downloadModules := fs.Bool("download-modules", false, "allow go mod download into <cache-dir>/gomod for vendored fixcheck/releasecheck")
	skipGV := fs.Bool("skip-govulncheck", false, "skip govulncheck execution")
	gvMemLimit := fs.String("govulncheck-mem-limit", "4GiB", "hard RSS memory cap for govulncheck subprocess (or 'off')")
	gvTimeout := fs.Duration("govulncheck-timeout", 5*time.Minute, "per-invocation timeout for govulncheck")
	gvMaxConcurrent := fs.Int("govulncheck-max-concurrent", 0, "maximum concurrent govulncheck subprocesses (0 = auto from 16GiB / mem-limit)")
	out := fs.String("out", "", "output directory (writes facts.json)")
	timeout := fs.Duration("timeout", 8*time.Minute, "execution timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*out) == "" {
		return errors.New("step facts requires --out")
	}
	if err := harness.LoadGoEnv(*goEnv); err != nil {
		return fmt.Errorf("load go-env: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	in, err := inFlags.resolve(ctx)
	if err != nil {
		return err
	}
	req := harness.CollectFactsRequestFromInput(in)
	req.DistributionsDir = *inFlags.distributionsDir
	req.DownloadInputs = *inFlags.downloadInputs
	req.SkipGovulncheck = *skipGV
	req.GovulncheckMemLimit = *gvMemLimit
	req.GovulncheckTimeout = *gvTimeout
	req.GovulncheckMaxConcurrent = *gvMaxConcurrent
	req.CacheDir = *cacheDir
	req.DownloadModules = *downloadModules

	facts, err := harness.CollectFacts(ctx, req)
	if err != nil {
		return err
	}
	factsPath := filepath.Join(*out, "facts.json")
	if err := harness.WriteFacts(factsPath, facts); err != nil {
		return err
	}
	fmt.Printf("facts: %s\n", factsPath)
	if facts.FastPathVerdict != "" {
		fmt.Printf("fast_path: %s (%s)\n", facts.FastPathVerdict, facts.FastPathReason)
	} else {
		fmt.Printf("open: dep=%s call_sites=%d govulncheck=%q missing_call=%t dynamic_escape=%t zero_refs=%t const_input=%t\n",
			facts.Product.DepVersion, len(facts.CallSites), facts.Product.GovulncheckNote,
			facts.Guards.MissingCall, facts.Guards.DynamicEscape, facts.Guards.ZeroProductRefs, facts.Guards.AllConstantInput)
	}
	return nil
}

func runStepInvestigate(args []string) error {
	fs := flag.NewFlagSet("step investigate", flag.ContinueOnError)
	factsPath := fs.String("facts", "", "path to facts.json from step facts")
	out := fs.String("out", "", "output directory (writes analysis.json and transcript.jsonl)")
	llmEnv := fs.String("llm-env", "", "optional dotenv file with LLM_* variables")
	model := fs.String("model", "", "optional model override")
	skillFile := fs.String("skill", "", "optional path to custom SKILL.md system prompt")
	maxSteps := fs.Int("max-steps", 12, "maximum agentic steps")
	maxRepairs := fs.Int("max-repairs", 2, "maximum proof-gate repair attempts")
	force := fs.Bool("force", false, "run LLM even when facts.json already closed via fast-path")
	timeout := fs.Duration("timeout", 10*time.Minute, "execution timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*factsPath) == "" || strings.TrimSpace(*out) == "" {
		return errors.New("step investigate requires --facts and --out")
	}

	facts, err := harness.ReadFacts(*factsPath)
	if err != nil {
		return err
	}
	if facts.FastPathVerdict != "" && !*force {
		fmt.Printf("skipped LLM: fast_path=%s (%s)\n", facts.FastPathVerdict, facts.FastPathReason)
		return nil
	}

	client, err := loadHarnessClient(*llmEnv, *model)
	if err != nil {
		return err
	}
	sysPrompt, err := loadOptionalSkill(*skillFile)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	runner := &harness.Runner{Client: client}
	res, runErr := runner.Run(ctx, facts, harness.RunConfig{
		SystemPrompt: sysPrompt,
		MaxSteps:     *maxSteps,
		MaxRepairs:   *maxRepairs,
		OutDir:       *out,
	})
	if res != nil {
		assess := "none"
		if res.Submission != nil {
			assess = res.Submission.Assessment
		}
		fmt.Printf("analysis: %s\n", filepath.Join(*out, "analysis.json"))
		fmt.Printf("transcript: %s\n", filepath.Join(*out, "transcript.jsonl"))
		fmt.Printf("assessment=%s steps=%d tools=%d repairs=%d prompt=%d cached=%d elapsed=%.1fs\n",
			assess, res.Steps, res.ToolCalls, res.Repairs, res.Usage.PromptTokens, res.Usage.CachedTokens, float64(res.ElapsedMS)/1000.0)
	}
	return runErr
}

func runStepVerify(args []string) error {
	fs := flag.NewFlagSet("step verify", flag.ContinueOnError)
	factsPath := fs.String("facts", "", "path to facts.json from step facts")
	analysisPath := fs.String("analysis", "", "optional path to analysis.json from step investigate")
	out := fs.String("out", "", "output directory (writes verdict.json)")
	timeout := fs.Duration("timeout", 2*time.Minute, "execution timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*factsPath) == "" || strings.TrimSpace(*out) == "" {
		return errors.New("step verify requires --facts and --out")
	}

	facts, err := harness.ReadFacts(*factsPath)
	if err != nil {
		return err
	}
	var analysis *harness.Result
	if strings.TrimSpace(*analysisPath) != "" {
		analysis, err = harness.ReadResult(*analysisPath)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	verdict := harness.VerifyWithContext(ctx, facts, analysis)
	verdictPath := filepath.Join(*out, "verdict.json")
	if err := harness.WriteVerdict(verdictPath, verdict); err != nil {
		return err
	}
	printVerdictSummary(verdictPath, verdict)
	return nil
}

func runStepCritic(args []string) error {
	fs := flag.NewFlagSet("step critic", flag.ContinueOnError)
	factsPath := fs.String("facts", "", "path to facts.json")
	analysisPath := fs.String("analysis", "", "path to analysis.json")
	verdictPath := fs.String("verdict", "", "path to verdict.json from step verify")
	out := fs.String("out", "", "output directory (writes updated verdict.json)")
	llmEnv := fs.String("llm-env", "", "optional dotenv file with LLM_* variables")
	model := fs.String("model", "", "optional model override")
	timeout := fs.Duration("timeout", 5*time.Minute, "execution timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*factsPath) == "" || strings.TrimSpace(*analysisPath) == "" ||
		strings.TrimSpace(*verdictPath) == "" || strings.TrimSpace(*out) == "" {
		return errors.New("step critic requires --facts, --analysis, --verdict, and --out")
	}

	facts, err := harness.ReadFacts(*factsPath)
	if err != nil {
		return err
	}
	analysis, err := harness.ReadResult(*analysisPath)
	if err != nil {
		return err
	}
	verdict, err := harness.ReadVerdict(*verdictPath)
	if err != nil {
		return err
	}
	if !harness.ShouldRunCritic(facts, verdict) {
		outPath := filepath.Join(*out, "verdict.json")
		if err := harness.WriteVerdict(outPath, verdict); err != nil {
			return err
		}
		fmt.Printf("critic skipped: verdict=%s\n", verdict.FinalVerdict)
		return nil
	}
	client, err := loadHarnessClient(*llmEnv, *model)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	updated, err := harness.RunCritic(ctx, client, facts, analysis, verdict)
	if err != nil {
		return err
	}
	outPath := filepath.Join(*out, "verdict.json")
	if err := harness.WriteVerdict(outPath, updated); err != nil {
		return err
	}
	printVerdictSummary(outPath, updated)
	return nil
}

func runStepReport(args []string) error {
	fs := flag.NewFlagSet("step report", flag.ContinueOnError)
	factsPath := fs.String("facts", "", "path to facts.json")
	verdictPath := fs.String("verdict", "", "path to verdict.json")
	analysisPath := fs.String("analysis", "", "optional path to analysis.json")
	out := fs.String("out", "", "output directory (writes decision.md and openvex.json)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*factsPath) == "" || strings.TrimSpace(*verdictPath) == "" || strings.TrimSpace(*out) == "" {
		return errors.New("step report requires --facts, --verdict, and --out")
	}

	facts, err := harness.ReadFacts(*factsPath)
	if err != nil {
		return err
	}
	verdict, err := harness.ReadVerdict(*verdictPath)
	if err != nil {
		return err
	}
	var analysis *harness.Result
	if strings.TrimSpace(*analysisPath) != "" {
		analysis, err = harness.ReadResult(*analysisPath)
		if err != nil {
			return err
		}
	}
	mdPath, vexPath, err := harness.WriteReports(*out, facts, verdict, analysis)
	if err != nil {
		return err
	}
	fmt.Printf("decision_md: %s\n", mdPath)
	fmt.Printf("openvex: %s\n", vexPath)
	return nil
}

func runStepAll(args []string) error {
	fs := flag.NewFlagSet("step run", flag.ContinueOnError)
	inFlags := registerStepInputFlags(fs)
	goEnv := fs.String("go-env", "", "optional dotenv file with Go proxy/build variables (GOPROXY, GOSUMDB, HTTP_PROXY, NO_PROXY)")
	cacheDir := fs.String("cache-dir", "", "optional cache directory for advisories, govulncheck streams, and downloaded module releases")
	checkoutCommit := fs.Bool("checkout-commit", false, "materialize --commit in an isolated git worktree without modifying the working tree")
	downloadModules := fs.Bool("download-modules", false, "allow go mod download into <cache-dir>/gomod for vendored fixcheck/releasecheck")
	skipGV := fs.Bool("skip-govulncheck", false, "skip govulncheck execution")
	gvMemLimit := fs.String("govulncheck-mem-limit", "4GiB", "hard RSS memory cap for govulncheck subprocess (or 'off')")
	gvTimeout := fs.Duration("govulncheck-timeout", 5*time.Minute, "per-invocation timeout for govulncheck")
	gvMaxConcurrent := fs.Int("govulncheck-max-concurrent", 0, "maximum concurrent govulncheck subprocesses (0 = auto from 16GiB / mem-limit)")
	memLimit := fs.String("mem-limit", "0", "analyzer process memory ceiling (e.g. 4GiB, 512MiB; 0 disables the guard)")
	llmEnv := fs.String("llm-env", "", "optional dotenv file with LLM_* variables")
	model := fs.String("model", "", "optional model override")
	reasoningEffort := fs.String("reasoning-effort", "", "gateway-specific reasoning effort for model calls")
	skillFile := fs.String("skill", "", "optional path to custom SKILL.md system prompt")
	maxSteps := fs.Int("max-steps", 12, "maximum agentic steps")
	maxRepairs := fs.Int("max-repairs", 2, "maximum proof-gate repair attempts")
	withCritic := fs.Bool("critic", false, "run sterile Step 5 critic on EXPLOITABLE / NEEDS_ENV_CONFIRMATION and adversarial audit on demoted not_exploitable")
	out := fs.String("out", "", "output directory")
	timeout := fs.Duration("timeout", 20*time.Minute, "total execution timeout")
	llmTimeout := fs.Duration("llm-timeout", 10*time.Minute, "dedicated timeout for Step 3 LLM investigation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*out) == "" {
		return errors.New("step run requires --out")
	}
	if err := applyReasoningEffortEnv(*reasoningEffort); err != nil {
		return err
	}
	if err := harness.LoadRunEnv(*llmEnv, *goEnv); err != nil {
		return fmt.Errorf("load run env: %w", err)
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
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	// Step 1: canonical intake (CLI flags, --input, --intake-cmd, --artifact-resolver-cmd).
	in, err := inFlags.resolve(ctx)
	if err != nil {
		return err
	}

	outcome, err := harness.ExecuteCase(ctx, harness.CaseConfig{
		Input:                    in,
		OutDir:                   *out,
		CacheDir:                 *cacheDir,
		DistributionsDir:         *inFlags.distributionsDir,
		DownloadInputs:           *inFlags.downloadInputs,
		DownloadModules:          *downloadModules,
		CheckoutCommit:           *checkoutCommit,
		SkipGovulncheck:          *skipGV,
		GovulncheckMemLimit:      *gvMemLimit,
		GovulncheckTimeout:       *gvTimeout,
		GovulncheckMaxConcurrent: *gvMaxConcurrent,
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
	fmt.Printf("decision_md: %s\n", outcome.Markdown)
	fmt.Printf("openvex: %s\n", outcome.OpenVEX)
	return nil
}

func applyReasoningEffortEnv(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if err := os.Setenv("LLM_REASONING_EFFORT", value); err != nil {
		return fmt.Errorf("set LLM_REASONING_EFFORT: %w", err)
	}
	return nil
}

func loadHarnessClient(llmEnv, model string) (*harness.Client, error) {
	if strings.TrimSpace(llmEnv) != "" {
		if err := harness.LoadDotEnv(strings.TrimSpace(llmEnv)); err != nil {
			return nil, fmt.Errorf("load llm-env: %w", err)
		}
	}
	cfg, err := harness.ConfigFromEnv(model)
	if err != nil {
		return nil, err
	}
	return harness.NewClient(cfg), nil
}

func loadOptionalSkill(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return "", fmt.Errorf("read skill file: %w", err)
	}
	return string(raw), nil
}

func printVerdictSummary(path string, v harness.Verdict) {
	fmt.Printf("verdict: %s\n", path)
	vexStatus := v.VEXStatus
	if vexStatus == "" {
		vexStatus, _ = harness.ComputeVEXStatus(harness.Facts{}, v)
	}
	fmt.Printf("%s: %s", v.AdvisoryID, vexStatus)
	if v.VEXJustification != "" {
		fmt.Printf(" (justification=%s)", v.VEXJustification)
	}
	fmt.Printf(" [internal=%s", v.FinalVerdict)
	if v.TriageTier != "" {
		fmt.Printf(", tier=%s", v.TriageTier)
	}
	if v.ClosureBasis != "" {
		fmt.Printf(", basis=%s", v.ClosureBasis)
	}
	if v.DemotedFrom != "" {
		fmt.Printf(", demoted_from=%s", v.DemotedFrom)
	}
	if v.Critic != nil {
		fmt.Printf(", critic=%s", v.Critic.Verdict)
	}
	fmt.Println("]")
	if v.Reason != "" {
		fmt.Printf("reason: %s\n", v.Reason)
	}
	if v.ExternalQuestion != "" {
		fmt.Printf("question: %s\n", v.ExternalQuestion)
	}
}
