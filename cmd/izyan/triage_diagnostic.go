package main

import (
	"context"
	"flag"
	"fmt"
	"os"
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
	generator, usedModel, err := triageCompleter(*llmEnv, *model)
	if err != nil {
		return err
	}
	if *reviewModel == "" {
		*reviewModel = usedModel
	}
	reviewer, _, err := triageCompleter("", *reviewModel)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Diagnostic generation and review use original case artifacts. Use only an approved LLM endpoint; keep outputs local pending authorized review.")
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if err := triage.WriteDiagnostic(ctx, *input, triage.Verdict(*expected), generator, reviewer); err != nil {
		return err
	}
	fmt.Println("LLM confidentiality review: PASS (not export authorization). See diagnostic.md and diagnostic-review.json; human review required.")
	return nil
}
