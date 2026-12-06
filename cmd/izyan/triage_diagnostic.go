package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/triage"
)

func runTriageDiagnostic(args []string) error {
	fs := flag.NewFlagSet("triage diagnostic", flag.ContinueOnError)
	input := fs.String("input", "", "completed triage case directory")
	expected := fs.String("expected-verdict", "", "optional expected verdict (EXPLOITABLE, NOT_AFFECTED, UNKNOWN)")
	model := fs.String("model", "", "generator model override")
	reviewModel := fs.String("review-model", "", "reviewer model override (default: generator model)")
	llmEnv := fs.String("llm-env", "", "dotenv file for approved LLM endpoint")
	approvedEndpoint := fs.String("approved-endpoint", "", "explicitly approved LLM base URL (required)")
	reasoningEffort := fs.String("reasoning-effort", "", "gateway-specific reasoning effort")
	timeout := fs.Duration("timeout", 15*time.Minute, "generation and review deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" || *timeout <= 0 || fs.NArg() != 0 {
		return fmt.Errorf("triage diagnostic requires --input and a positive timeout")
	}
	if err := triageApplyReasoningEffort(*reasoningEffort); err != nil {
		return err
	}
	cfg, err := diagnosticLLMConfig(*llmEnv, *model, *approvedEndpoint)
	if err != nil {
		return err
	}
	reviewCfg := cfg
	if strings.TrimSpace(*reviewModel) != "" {
		reviewCfg.Model = strings.TrimSpace(*reviewModel)
	}
	generator := triage.NewLLMCompleter(cfg)
	reviewer := triage.NewLLMCompleter(reviewCfg)
	fmt.Fprintf(os.Stderr, "Diagnostic generation and review send original case artifacts to %s. Keep outputs local pending authorized review.\n", cfg.BaseURL)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if err := triage.WriteDiagnostic(ctx, *input, triage.Verdict(*expected), generator, reviewer); err != nil {
		return err
	}
	fmt.Println("LLM confidentiality review: PASS (not export authorization). See diagnostic.md and diagnostic-review.json; human review required.")
	return nil
}

// diagnosticLLMConfig requires explicit approval of the effective destination
// before either model receives original case artifacts.
func diagnosticLLMConfig(envFile, model, approvedEndpoint string) (triage.LLMConfig, error) {
	approved := strings.TrimRight(strings.TrimSpace(approvedEndpoint), "/")
	u, err := url.Parse(approved)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return triage.LLMConfig{}, fmt.Errorf("triage diagnostic: --approved-endpoint must be an explicit HTTP(S) base URL without credentials, query or fragment")
	}
	if envFile != "" {
		if err := triage.LoadDiagnosticDotEnv(envFile); err != nil {
			return triage.LLMConfig{}, err
		}
	}
	cfg, err := triage.LLMConfigFromEnv(model)
	if err != nil {
		return triage.LLMConfig{}, err
	}
	if strings.TrimRight(cfg.BaseURL, "/") != approved {
		return triage.LLMConfig{}, fmt.Errorf("triage diagnostic: effective LLM_BASE_URL does not match --approved-endpoint; check environment and dotenv settings")
	}
	cfg.BaseURL = approved
	cfg.NoRedirects = true
	return cfg, nil
}
