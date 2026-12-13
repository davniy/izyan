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

	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/opinions"
)

func ticketOpinions(args []string, out io.Writer, transport http.RoundTripper) error {
	cfg := llm.ConfigFromEnv()
	fs := flag.NewFlagSet("opinions tickets", flag.ContinueOnError)
	input := fs.String("input", "", "public ticket JSONL")
	dir := fs.String("out", "", "new directory for documents and results")
	language := fs.String("language", "", "filter by metadata.language")
	workers := fs.Int("workers", 1, "maximum concurrent requests")
	prepare := fs.Bool("prepare-only", false, "only retrieve public documents")
	model := fs.String("model", cfg.AnalyzeModel, "model identifier")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" || *dir == "" || *workers < 1 || fs.NArg() != 0 {
		return fmt.Errorf("provide --input, --out and positive workers")
	}
	if !*prepare && (!cfg.Enabled || cfg.BaseURL == "" || strings.TrimSpace(*model) == "") {
		return fmt.Errorf("provide LLM_ENABLED=1, LLM_BASE_URL and --model")
	}
	f, err := os.Open(*input)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := os.Mkdir(*dir, 0700); err != nil {
		return err
	}
	write := func(name string, v any) error {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(*dir, name), raw, 0600)
	}
	start := time.Now()
	docs, receipts, err := opinions.PublicDocuments(context.Background(), f, *language, *workers, transport)
	if err != nil {
		return err
	}
	if err = write("sources.json", receipts); err != nil {
		return err
	}
	if err = write("documents.json", docs); err != nil {
		return err
	}
	packets, err := opinions.Assemble(docs)
	if err != nil {
		return err
	}
	missing := 0
	for _, s := range receipts {
		if s.Error != "" {
			missing++
		}
	}
	fmt.Fprintf(os.Stderr, "tickets=%d documents=%d unavailable=%d preparation=%s\n", len(packets), len(docs), missing, time.Since(start).Round(time.Millisecond))
	if *prepare {
		return nil
	}
	source := opinions.Source{RunID: filepath.Base(filepath.Clean(*dir)), Model: *model, Forecast: true, RetryIncomplete: true, PublicTickets: true, MaxTokens: cfg.MaxTokens, TimeoutSec: cfg.TimeoutSec}
	run, err := requestOpinions(cfg, source, packets, *workers, filepath.Join(*dir, "raw"))
	if err != nil {
		return err
	}
	if err = write("run.json", run); err != nil {
		return err
	}
	review, err := opinions.Review(run, docs)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(*dir, "review.txt"), []byte(review), 0600); err != nil {
		return err
	}
	return writeOpinions(out, run)
}
