package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/triage"
)

func runTriage(args []string) error {
	if len(args) > 0 && args[0] == "diagnostic" {
		return runTriageDiagnostic(args[1:])
	}
	if len(args) > 0 && args[0] == "bench" {
		return runTriageBench(args[1:])
	}
	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	cve := fs.String("cve", "", "CVE/GHSA/GO identifiers separated by commas or whitespace")
	repo := fs.String("repo", "", "product snapshot directory")
	commit := fs.String("commit", "", "snapshot commit (optional, recorded)")
	ticket := fs.String("ticket", "", "ticket text file (optional context)")
	goVersion := fs.String("go-version", "", "release Go version the product was built with (1.N.P; optional, outranks the ticket and go.mod)")
	distribution := fs.String("distribution", "", "Go binary, directory, or ZIP whose Go binaries measure the product toolchain (optional, outranks every declaration)")
	out := fs.String("out", "", "output directory (decision.json, decision.md, vex.json)")
	model := fs.String("model", "", "model override (default LLM_BUILD_MODEL)")
	semanticModel := fs.String("semantic-review-model", "", "experimental LLM reviewer model (recommendations only; no automatic verdict)")
	var fallbackModels fallbackModelList
	fs.Var(&fallbackModels, "fallback-model", "second investigator model used when the primary abstains (repeatable)")
	llmEnv := fs.String("llm-env", "", "dotenv file with LLM_* variables")
	reasoningEffort := fs.String("reasoning-effort", "", "gateway-specific reasoning effort for every model call (default: gateway default)")
	maxTools := fs.Int("max-tool-calls", 24, "tool-call budget")
	timeout := fs.Duration("timeout", 10*time.Minute, "per-case deadline")
	cacheDir := fs.String("cache-dir", "", "advisory and fetch cache (default <out>/cache)")
	downloadModules := fs.Bool("download-modules", false, "fetch missing module sources with go mod download")
	gvBin := fs.String("govulncheck-bin", "", "govulncheck executable (default PATH, then $HOME/go/bin/govulncheck)")
	gvDB := fs.String("govulncheck-db", "", "vulnerability database for govulncheck (-db)")
	gvTags := fs.String("govulncheck-tags", "", "build tags for the govulncheck scan (-tags)")
	gvTarget := fs.String("govulncheck-target", "", "one release build package, such as ./cmd/app (a scoped source scan without an LLM)")
	gvMatrix := fs.String("govulncheck-matrix", "", "JSON list of build profiles declared for the source snapshot")
	argumentCheck := fs.String("argument-check", "", "JSON argument type requirement for analyst review of --govulncheck-target")
	gvTimeout := fs.Duration("govulncheck-timeout", 5*time.Minute, "per-scan govulncheck timeout")
	gvMem := fs.String("govulncheck-mem-limit", "4GiB", "GOMEMLIMIT per govulncheck process (4GiB, 6G, ...)")
	gvConc := fs.Int("govulncheck-max-concurrent", 0, "govulncheck processes at once (0: 16GiB budget / mem limit; -1: unbounded)")
	gvMode := triageGovulncheckModeFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := triageApplyReasoningEffort(*reasoningEffort); err != nil {
		return err
	}
	if len(triage.ParseAdvisoryIdentifiers(*cve)) == 0 || *repo == "" || *out == "" {
		return fmt.Errorf("triage requires --cve, --repo and --out")
	}
	if *cacheDir == "" {
		*cacheDir = filepath.Join(*out, "cache")
	}
	gvc, err := triageGovulncheckConfig(*gvMode, *gvBin, *gvDB, *gvTags, *gvTimeout, *gvMem, *gvConc)
	if err != nil {
		return err
	}
	gvc.Target = strings.TrimSpace(*gvTarget)
	if *gvMatrix != "" {
		if gvc.Target != "" || *gvTags != "" {
			return fmt.Errorf("--govulncheck-matrix supplies targets and tags for each profile")
		}
		gvc.BuildProfiles, err = readBuildProfiles(*gvMatrix)
		if err != nil {
			return err
		}
	}
	var check *triage.ArgumentCheck
	if *argumentCheck != "" {
		if gvc.Target == "" || gvc.BuildProfiles != nil {
			return fmt.Errorf("--argument-check requires one --govulncheck-target")
		}
		file, err := os.Open(*argumentCheck)
		if err != nil {
			return err
		}
		defer file.Close()
		decoder := json.NewDecoder(file)
		decoder.DisallowUnknownFields()
		check = new(triage.ArgumentCheck)
		if err := decoder.Decode(check); err != nil {
			return fmt.Errorf("decode argument check: %w", err)
		}
		if decoder.Decode(new(json.RawMessage)) != io.EOF {
			return fmt.Errorf("argument check requires a single JSON object")
		}
	}
	var completer triage.Completer
	var usedModel string
	var fallbacks []triage.FallbackSpec
	var semanticReviewer *triage.FallbackSpec
	if gvc.Target == "" && gvc.BuildProfiles == nil {
		completer, usedModel, err = triageCompleter(*llmEnv, *model)
		if err != nil {
			return err
		}
		fallbacks, err = triageFallbackSpecs(fallbackModels)
		if err != nil {
			return err
		}
		semanticReviewer, err = triageSemanticReviewer(*semanticModel, fallbacks)
		if err != nil {
			return err
		}
	} else if (check == nil && *gvMode == triage.GovulncheckModeOff) || *semanticModel != "" || len(fallbackModels) > 0 {
		return fmt.Errorf("scoped triage requires a standalone build measurement")
	} else if *distribution != "" || *goVersion != "" {
		return fmt.Errorf("scoped triage uses the local Go toolchain and conflicts with --distribution and --go-version")
	}
	var ticketText string
	if *ticket != "" {
		raw, err := os.ReadFile(*ticket)
		if err != nil {
			return fmt.Errorf("read ticket: %w", err)
		}
		ticketText = string(raw)
	}
	start := time.Now()
	d, err := triage.Run(context.Background(), triage.Config{
		Case: triage.Case{
			CVE:          *cve,
			RepoPath:     *repo,
			Commit:       *commit,
			Ticket:       ticketText,
			GoVersion:    *goVersion,
			Distribution: *distribution,
			OutDir:       *out,
		},
		Completer:       completer,
		HTTP:            &http.Client{Timeout: 30 * time.Second},
		Model:           usedModel,
		CacheDir:        *cacheDir,
		MaxToolCalls:    *maxTools,
		Timeout:         *timeout,
		DownloadModules: *downloadModules,
		Fallbacks:       fallbacks,
		Govulncheck:     gvc,
		ArgumentCheck:   check,
		Log:             func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },

		SemanticReviewer: semanticReviewer,
	})
	if err != nil {
		return err
	}
	if d.SnapshotVerdict != "" {
		fmt.Printf("%s: %s (%s) for the declared snapshot matrix of %d profiles in %.1fs\n", d.Case.CVE,
			d.SnapshotVerdict, d.Category, len(d.BuildProfiles), time.Since(start).Seconds())
	} else if d.Arguments != nil {
		fmt.Printf("%s: argument shape %s among %d typed calls for %s on %s/%s\n", d.Case.CVE,
			d.Arguments.Outcome, len(d.Arguments.Calls), d.Case.BuildScope.Target, d.Case.BuildScope.GOOS, d.Case.BuildScope.GOARCH)
	} else if scope := d.Case.BuildScope; scope != nil {
		fmt.Printf("%s: %s (%s) for build %s on %s/%s in %.1fs\n", d.Case.CVE, d.BuildVerdict, d.Category,
			scope.Target, scope.GOOS, scope.GOARCH, time.Since(start).Seconds())
	} else if d.Semantic == nil {
		fmt.Printf("%s: %s (%s) in %.1fs\n", d.Case.CVE, d.Verdict, d.Category, time.Since(start).Seconds())
	} else {
		fmt.Printf("%s: experimental recommendation %s in %.1fs (human review required)\n",
			d.Case.CVE, d.Semantic.RecommendationLabel(), time.Since(start).Seconds())
		fmt.Printf("review: %s\n", d.Semantic.Reason)
		fmt.Printf("official verdict: %s\n", d.Verdict)
	}
	if d.Error != "" {
		fmt.Printf("error: %s\n", d.Error)
	}
	for _, reason := range d.Policy.Reasons {
		fmt.Printf("policy: %s\n", reason)
	}
	fmt.Printf("decision: %s\n", filepath.Join(*out, "decision.json"))
	fmt.Printf("report:   %s\n", filepath.Join(*out, "decision.md"))
	return nil
}

func readBuildProfiles(path string) ([]triage.BuildProfile, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open build matrix: %w", err)
	}
	defer file.Close()
	var profiles []triage.BuildProfile
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profiles); err != nil {
		return nil, fmt.Errorf("decode build matrix: %w", err)
	}
	if len(profiles) == 0 || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return nil, fmt.Errorf("build matrix must contain one non-empty JSON list of profiles")
	}
	return profiles, nil
}

func runTriageBench(args []string) error {
	fs := flag.NewFlagSet("triage bench", flag.ContinueOnError)
	tasks := fs.String("tasks", "", "VEX-Bench tasks JSONL")
	repos := fs.String("repos-dir", "", "snapshot root (<owner>/<repo>/<sha>)")
	out := fs.String("out", "", "output directory")
	caseGlob := fs.String("case", "", "task id filter (glob or substring)")
	workers := fs.Int("workers", 4, "parallel cases")
	model := fs.String("model", "", "model override (default LLM_BUILD_MODEL)")
	semanticModel := fs.String("semantic-review-model", "", "experimental LLM reviewer model (recommendations only; no automatic verdict)")
	var fallbackModels fallbackModelList
	fs.Var(&fallbackModels, "fallback-model", "second investigator model used when the primary abstains (repeatable)")
	llmEnv := fs.String("llm-env", "", "dotenv file with LLM_* variables")
	reasoningEffort := fs.String("reasoning-effort", "", "gateway-specific reasoning effort for every model call (default: gateway default)")
	timeout := fs.Duration("timeout", 15*time.Minute, "per-case deadline")
	cacheDir := fs.String("cache-dir", "", "advisory and fetch cache (default <out>/cache)")
	downloadModules := fs.Bool("download-modules", false, "fetch missing module sources with go mod download")
	gvBin := fs.String("govulncheck-bin", "", "govulncheck executable (default PATH, then $HOME/go/bin/govulncheck)")
	gvDB := fs.String("govulncheck-db", "", "vulnerability database for govulncheck (-db)")
	gvTags := fs.String("govulncheck-tags", "", "build tags for the govulncheck scan (-tags)")
	gvTimeout := fs.Duration("govulncheck-timeout", 5*time.Minute, "per-scan govulncheck timeout")
	gvMem := fs.String("govulncheck-mem-limit", "4GiB", "GOMEMLIMIT per govulncheck process (4GiB, 6G, ...)")
	gvConc := fs.Int("govulncheck-max-concurrent", 0, "govulncheck processes at once (0: 16GiB budget / mem limit; -1: unbounded)")
	gvMode := triageGovulncheckModeFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := triageApplyReasoningEffort(*reasoningEffort); err != nil {
		return err
	}
	if *tasks == "" || *repos == "" || *out == "" {
		return fmt.Errorf("triage bench requires --tasks, --repos-dir and --out")
	}
	if *cacheDir == "" {
		*cacheDir = filepath.Join(*out, "cache")
	}
	gvc, err := triageGovulncheckConfig(*gvMode, *gvBin, *gvDB, *gvTags, *gvTimeout, *gvMem, *gvConc)
	if err != nil {
		return err
	}
	completer, usedModel, err := triageCompleter(*llmEnv, *model)
	if err != nil {
		return err
	}
	fallbacks, err := triageFallbackSpecs(fallbackModels)
	if err != nil {
		return err
	}
	semanticReviewer, err := triageSemanticReviewer(*semanticModel, fallbacks)
	if err != nil {
		return err
	}
	summary, err := triage.RunBench(context.Background(), triage.BenchConfig{
		TasksPath:       *tasks,
		ReposDir:        *repos,
		OutDir:          *out,
		CaseGlob:        *caseGlob,
		Workers:         *workers,
		Timeout:         *timeout,
		Model:           usedModel,
		CacheDir:        *cacheDir,
		DownloadModules: *downloadModules,
		HTTP:            &http.Client{Timeout: 30 * time.Second},
		Completer:       completer,
		Fallbacks:       fallbacks,
		Govulncheck:     gvc,
		Log:             func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },

		SemanticReviewer: semanticReviewer,
	})
	if err != nil {
		return err
	}
	if summary.Evaluation != "" {
		fmt.Printf("evaluation: %s (not authoritative verdicts)\n", summary.Evaluation)
	}
	fmt.Printf("cases=%d correct=%d decided=%d abstain=%d failed=%d false_safe=%d false_positive=%d\n",
		summary.Tasks, summary.Correct, summary.Decided, summary.Abstain, summary.Failed,
		summary.FalseSafe, summary.FalsePositive)
	fmt.Printf("accuracy=%.3f decided_rate=%.3f safe_clear=%.3f exploitability_recall=%.3f category_correct=%d\n",
		summary.Accuracy, summary.DecidedRate, summary.SafeClearRate,
		summary.ExploitabilityRecall, summary.CategoryCorrect)
	fmt.Printf("metrics: %s\n", filepath.Join(*out, "metrics.json"))
	return nil
}

// triageApplyReasoningEffort exports the flag into LLM_REASONING_EFFORT before
// LoadDotEnv runs, so the flag wins over the dotenv file while the file still
// wins over an unset variable. An empty flag leaves the environment untouched.
// The value is gateway-specific and not validated here: an unsupported level
// surfaces as the gateway's own error.
func triageApplyReasoningEffort(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if err := os.Setenv("LLM_REASONING_EFFORT", value); err != nil {
		return fmt.Errorf("set LLM_REASONING_EFFORT: %w", err)
	}
	return nil
}

func triageCompleter(llmEnv, model string) (triage.Completer, string, error) {
	if llmEnv != "" {
		if err := triage.LoadDotEnv(llmEnv); err != nil {
			return nil, "", fmt.Errorf("load %s: %w", llmEnv, err)
		}
	}
	cfg, err := triage.LLMConfigFromEnv(model)
	if err != nil {
		return nil, "", fmt.Errorf("%w (set LLM_BASE_URL and LLM_BUILD_MODEL or LLM_ANALYZE_MODEL, or pass --llm-env)", err)
	}
	return triage.NewLLMCompleter(cfg), cfg.Model, nil
}

func triageSemanticReviewer(model string, fallbacks []triage.FallbackSpec) (*triage.FallbackSpec, error) {
	if model == "" {
		return nil, nil
	}
	if len(fallbacks) != 0 {
		return nil, fmt.Errorf("--semantic-review-model and --fallback-model are mutually exclusive")
	}
	completer, usedModel, err := triageCompleter("", model)
	if err != nil {
		return nil, err
	}
	return &triage.FallbackSpec{Model: usedModel, Completer: completer}, nil
}

// fallbackModelList collects repeated --fallback-model values in flag order.
type fallbackModelList []string

func (m *fallbackModelList) String() string { return strings.Join(*m, ",") }

func (m *fallbackModelList) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("fallback model is empty")
	}
	*m = append(*m, value)
	return nil
}

// triageFallbackSpecs builds one second investigator per --fallback-model
// occurrence from the same LLM_* environment, with the model overriding the
// primary.
func triageFallbackSpecs(models []string) ([]triage.FallbackSpec, error) {
	specs := make([]triage.FallbackSpec, 0, len(models))
	for _, model := range models {
		cfg, err := triage.LLMConfigFromEnv(model)
		if err != nil {
			return nil, fmt.Errorf("fallback model %s: %w", model, err)
		}
		specs = append(specs, triage.FallbackSpec{Model: cfg.Model, Completer: triage.NewLLMCompleter(cfg)})
	}
	return specs, nil
}

// triageGovulncheckModeFlag registers --govulncheck-mode on one command's flag
// set and returns the value the parse fills. The flag accepts exactly the
// three mode literals; an unknown or empty value is a parse error, before any
// required-argument, filesystem or model setup.
func triageGovulncheckModeFlag(fs *flag.FlagSet) *triage.GovulncheckMode {
	mode := triage.GovulncheckModeLazy
	fs.Func("govulncheck-mode", "call-graph scan mode: off, lazy or always", func(value string) error {
		switch parsed := triage.GovulncheckMode(value); parsed {
		case triage.GovulncheckModeOff, triage.GovulncheckModeLazy, triage.GovulncheckModeAlways:
			mode = parsed
			return nil
		default:
			return fmt.Errorf("must be off, lazy or always, got %q", value)
		}
	})
	return &mode
}

// triageGovulncheckConfig assembles the scan configuration from the flags.
func triageGovulncheckConfig(mode triage.GovulncheckMode, bin, db, tags string, timeout time.Duration, memLimit string, maxConcurrent int) (triage.GovulncheckConfig, error) {
	mem, err := triage.ParseByteSize(memLimit)
	if err != nil {
		return triage.GovulncheckConfig{}, fmt.Errorf("--govulncheck-mem-limit: %w", err)
	}
	return triage.GovulncheckConfig{
		Mode:          mode,
		Bin:           bin,
		DB:            db,
		Tags:          tags,
		Timeout:       timeout,
		MemLimit:      mem,
		MaxConcurrent: maxConcurrent,
	}, nil
}
