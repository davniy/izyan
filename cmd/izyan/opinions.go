package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/opinions"
)

func runOpinions(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "collect" {
		return collectOpinions(args[1:], out)
	}
	fs := flag.NewFlagSet("opinions", flag.ContinueOnError)
	a := fs.String("a", "", "first saved run (JSON)")
	b := fs.String("b", "", "second saved run (JSON)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *a == "" || *b == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: izyan opinions --a first.json --b second.json")
	}
	var left, right opinions.Run
	err := readOpinionJSON(*a, &left)
	if err != nil {
		return fmt.Errorf("a: %w", err)
	}
	err = readOpinionJSON(*b, &right)
	if err != nil {
		return fmt.Errorf("b: %w", err)
	}
	report, err := opinions.Compare(left, right)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func readOpinionJSON(path string, target any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("expected exactly one JSON document")
	}
	return nil
}

func collectOpinions(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("opinions collect", flag.ContinueOnError)
	retryIncomplete := fs.Bool("retry-incomplete", false, "retry once on a token limit or malformed JSON")
	forecast := fs.Bool("forecast", false, "predict analyst disposition for evaluation only")
	archive := fs.String("archive", "", "new directory for raw replies")
	input := fs.String("input", "", "JSON array of scope-bound records")
	id := fs.String("run-id", "", "unique run identifier")
	cfg := llm.ConfigFromEnv()
	model := fs.String("model", cfg.AnalyzeModel, "model identifier")
	workers := fs.Int("workers", 1, "maximum concurrent requests")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" || fs.NArg() != 0 || cfg.BaseURL == "" || !cfg.Enabled {
		return fmt.Errorf("provide --input, LLM_ENABLED=1 and LLM_BASE_URL")
	}
	var packets []opinions.Packet
	if err := readOpinionJSON(*input, &packets); err != nil {
		return err
	}
	if *archive != "" {
		if err := os.Mkdir(*archive, 0700); err != nil {
			return err
		}
	}
	cfg.AnalyzeModel = *model
	client := llm.NewClient(cfg)
	ask := func(ctx context.Context, system, body string) (string, string, error) {
		raw, finish, err := client.Complete(ctx, llm.Analyze, system, body)
		if err == nil && *archive != "" {
			name := fmt.Sprintf("%x.txt", sha256.Sum256([]byte(body)))
			err = os.WriteFile(filepath.Join(*archive, name), []byte(raw), 0600)
		}
		return raw, finish, err
	}
	source := opinions.Source{
		RunID: *id, Model: *model, Forecast: *forecast,
		RetryIncomplete: *retryIncomplete, MaxTokens: cfg.MaxTokens, TimeoutSec: cfg.TimeoutSec,
	}
	run, err := opinions.Collect(context.Background(), source, packets, *workers, ask)
	if err != nil {
		return err
	}
	if *retryIncomplete {
		for i, first := range run.Cases {
			if first.RetryCause() == "" {
				continue
			}
			if *archive != "" {
				file := filepath.Join(*archive, first.InputSHA256)
				if err := os.Rename(file+".txt", file+".first.txt"); err != nil {
					return err
				}
			}
			retry, err := opinions.Collect(context.Background(), source, packets[i:i+1], 1, ask)
			if err != nil {
				return err
			}
			run.Cases[i] = retry.Cases[0]
			run.Cases[i].RetryReason = first.RetryCause()
			run.Cases[i].ElapsedMS += first.ElapsedMS
		}
	}
	if err = json.NewEncoder(out).Encode(run); err != nil {
		return err
	}
	for _, o := range run.Cases {
		if o.Verdict == "FAILED" {
			return fmt.Errorf("run includes failed requests; see JSON output")
		}
	}
	return nil
}
