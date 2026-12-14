package main

import (
	"cmp"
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
	input := fs.String("input", "", "public ticket JSONL or -")
	ticket := fs.String("ticket", "", "one local tracker JSON object or -")
	id := fs.String("ticket-id", "", "select a public task_id before requesting documents")
	dir := fs.String("out", "", "optional new directory for audit records")
	language := fs.String("language", "", "filter public tickets by metadata.language")
	workers := fs.Int("workers", 1, "maximum concurrent requests")
	prepare := fs.Bool("prepare-only", false, "emit ready packets without a model call")
	model := fs.String("model", cfg.AnalyzeModel, "model identifier")
	include := fs.Bool("include-delivery", false, "include matched inventory and verified artifact digest in model input")
	factsPath := fs.String("facts", "", "scope-bound build, deployment and measurement JSONL")
	demand := fs.String("on-demand-facts", "", "optional recorded JSONL for one selective follow-up")
	advisories := fs.String("advisories", "", "local CVE or OSV JSON by ID, no public requests")
	var supply supplyFlags
	supply.register(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !onePath(*input, *ticket) || *workers < 1 || fs.NArg() != 0 {
		return fmt.Errorf("provide one of --ticket or --input and positive workers")
	}
	if *ticket != "" && (*language != "" || *id != "") {
		return fmt.Errorf("--language and --ticket-id apply only to --input")
	}
	withSupply := supply != (supplyFlags{})
	if *include && !withSupply {
		return fmt.Errorf("--include-delivery requires local supply data")
	}
	if withSupply && !*include && *dir == "" {
		return fmt.Errorf("specify --out to keep supply data local or --include-delivery to include it in packets")
	}
	if !*prepare && (!cfg.Enabled || cfg.BaseURL == "" || strings.TrimSpace(*model) == "") {
		return fmt.Errorf("provide LLM_ENABLED=1, LLM_BASE_URL and --model")
	}

	f := os.Stdin
	if path := cmp.Or(*input, *ticket); path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		f = file
	}
	dest := reviewDir(*dir)
	runID := time.Now().UTC().Format("20060102T150405.000000000Z")
	archive := ""
	if *dir != "" {
		if err := os.Mkdir(*dir, 0700); err != nil {
			return err
		}
		runID = filepath.Base(filepath.Clean(*dir))
		archive = filepath.Join(*dir, "raw")
	}
	start := time.Now()
	var tasks []opinions.Task
	var docs []opinions.Document
	public := &opinions.PublicNotices{Workers: *workers, Transport: transport}
	var providers []opinions.FactProvider
	var err error
	if *ticket != "" {
		tasks, docs, err = opinions.TrackerDocuments(f)
	} else {
		tasks, err = opinions.ReadPublicTickets(f, *language, *id)
		docs = opinions.TicketDocuments(tasks)
	}
	if err != nil {
		return err
	}
	if *factsPath != "" {
		providers = append(providers, opinions.RecordedFacts{Path: *factsPath, Filter: *id != "" || *language != ""})
	}
	if withSupply {
		coverage, err := supply.coverage(tasks)
		if err != nil {
			return err
		}
		local, err := coverage.Facts(tasks)
		if err != nil {
			return err
		}
		if *dir != "" {
			if err = dest.save("coverage.json", coverage); err != nil {
				return err
			}
			if err = dest.save("supply.json", local); err != nil {
				return err
			}
		}
		if *include {
			providers = append(providers, opinions.SuppliedFacts(local))
		}
	}
	if *advisories != "" {
		providers = append(providers, opinions.AdvisoryDirectory(*advisories))
	} else if *input != "" {
		providers = append(providers, public)
	}
	docs, packets, err := opinions.PrepareFacts(tasks, docs, providers...)
	if err != nil {
		return err
	}
	requestFacts := *demand != "" && !*prepare
	if *dir != "" {
		if len(public.Receipts) > 0 {
			if err = dest.save("sources.json", public.Receipts); err != nil {
				return err
			}
		}
		prefix := ""
		if requestFacts {
			prefix = "initial-"
		}
		if err = dest.save(prefix+"documents.json", docs); err != nil {
			return err
		}
		if err = dest.save(prefix+"packets.json", packets); err != nil {
			return err
		}
	}
	missing := 0
	for _, s := range public.Receipts {
		if s.Error != "" {
			missing++
		}
	}
	fmt.Fprintf(os.Stderr, "tickets=%d documents=%d unavailable=%d preparation=%s\n", len(packets), len(docs), missing, time.Since(start).Round(time.Millisecond))
	if *prepare {
		return json.NewEncoder(out).Encode(packets)
	}
	source := opinions.Source{
		RunID: runID, Model: *model, Forecast: true, RetryIncomplete: true,
		RequestFacts: requestFacts, PublicTickets: *input != "",
		MaxTokens: cfg.MaxTokens, TimeoutSec: cfg.TimeoutSec,
	}
	run, err := requestOpinions(cfg, source, packets, *workers, archive)
	if err != nil {
		return err
	}
	if requestFacts {
		if *dir != "" {
			if err = dest.save("initial-run.json", run); err != nil {
				return err
			}
			archive = filepath.Join(*dir, "followup-raw")
		}
		provider := opinions.RecordedFacts{Path: *demand, Filter: true}
		run, docs, err = opinions.FollowUp(tasks, docs, run, provider, func(src opinions.Source, changed []opinions.Packet) (opinions.Run, error) {
			return requestOpinions(cfg, src, changed, *workers, archive)
		})
		if err != nil {
			return err
		}
		if *dir != "" {
			packets, err = opinions.Assemble(docs)
			if err != nil {
				return err
			}
			if err = dest.save("documents.json", docs); err != nil {
				return err
			}
			if err = dest.save("packets.json", packets); err != nil {
				return err
			}
		}
	}
	if *dir != "" {
		if err = dest.save("run.json", run); err != nil {
			return err
		}
	}
	return writeOpinions(out, run)
}
