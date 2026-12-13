package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/davniy/izyan/internal/llm"
	"github.com/davniy/izyan/internal/opinions"
)

func onePath(paths ...string) bool {
	n := 0
	for _, p := range paths {
		if p != "" {
			n++
		}
	}
	return n == 1
}

type reviewDir string

func (d reviewDir) save(name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(string(d), name), data, 0600)
}

func (d reviewDir) report(tasks []opinions.Task, rows []opinions.ReviewRow, packets []opinions.Packet, run opinions.Run, actions []opinions.Selection) (opinions.Summary, error) {
	q, err := opinions.Reconcile(rows, packets, run, actions)
	if err != nil {
		return q.Summary, err
	}
	benchmark, err := q.Benchmark(tasks)
	if err != nil {
		return q.Summary, err
	}
	page, err := q.HTML()
	if err != nil {
		return q.Summary, err
	}
	if err = d.save("queue.json", q); err != nil {
		return q.Summary, err
	}
	if err = d.save("benchmark.json", benchmark); err != nil {
		return q.Summary, err
	}
	return q.Summary, os.WriteFile(filepath.Join(string(d), "review.html"), page, 0600)
}

type supplyFlags struct{ builds, boms, files string }

func (s *supplyFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&s.builds, "builds", "", "release catalog JSONL")
	fs.StringVar(&s.boms, "sbom-dir", "", "CycloneDX inventory directory")
	fs.StringVar(&s.files, "artifacts", "", "distribution directory (digest only)")
}
func (s supplyFlags) coverage(tasks []opinions.Task) (opinions.Coverage, error) {
	return opinions.Delivery(tasks, s.builds, s.boms, s.files)
}

func prepareOpinions(command string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("opinions "+command, flag.ContinueOnError)
	input := fs.String("input", "", "ticket JSONL")
	lang := fs.String("language", "", "language filter")
	dir := fs.String("out", "", "new output directory")
	documents := fs.String("documents", "", "saved documents.json")
	var supply supplyFlags
	supply.register(fs)
	var archive, packetFile, runFile, decisions, model string
	var collect bool
	var workers int
	cfg := llm.ConfigFromEnv()
	if command == "queue" {
		fs.StringVar(&archive, "archive", "", "report directory")
		fs.StringVar(&packetFile, "packets", "", "prepared packets")
		fs.StringVar(&runFile, "run", "", "saved forecast")
		fs.StringVar(&decisions, "decisions", "", "exported analyst decisions")
		fs.BoolVar(&collect, "collect", false, "send prepared packets to configured model")
		fs.StringVar(&model, "model", cfg.AnalyzeModel, "model identifier")
		fs.IntVar(&workers, "workers", 1, "maximum concurrent requests")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *input == "" || *dir == "" {
		return fmt.Errorf("provide --input and --out")
	}
	if command == "queue" && (!onePath(archive, packetFile, *documents) || collect == (runFile != "") || decisions != "" && collect) {
		return fmt.Errorf("provide one of --archive, --packets, --documents and either --run [--decisions] or --collect")
	}
	raw, err := os.ReadFile(*input)
	if err != nil {
		return err
	}
	tasks, err := opinions.ReadTasks(raw, *lang)
	if err != nil {
		return err
	}
	if archive != "" {
		if err = opinions.CheckManifest(archive, raw, false); err != nil {
			return err
		}
	}
	coverage, err := supply.coverage(tasks)
	if err != nil {
		return err
	}
	var docs []opinions.Document
	if *documents != "" {
		if err = readOpinionJSON(*documents, &docs); err != nil {
			return err
		}
		if len(docs) == 0 {
			return fmt.Errorf("empty documents")
		}
	}
	dest := reviewDir(*dir)
	if command == "delivery" {
		return dest.delivery(coverage, docs, out)
	}
	var inputs []opinions.Packet
	if packetFile != "" {
		if err = readOpinionJSON(packetFile, &inputs); err != nil {
			return err
		}
		if len(inputs) == 0 {
			return fmt.Errorf("empty packets")
		}
	} else if docs != nil {
		inputs, err = opinions.Assemble(docs)
		if err != nil {
			return err
		}
	}
	rows, packets, err := opinions.PrepareQueue(tasks, coverage, archive, inputs)
	if err != nil {
		return err
	}
	var run opinions.Run
	var actions []opinions.Selection
	if collect {
		if !cfg.Enabled || cfg.BaseURL == "" || model == "" || workers < 1 || len(packets) == 0 {
			return fmt.Errorf("require prepared packets, enabled model, base URL and positive workers")
		}
	} else {
		if err = readOpinionJSON(runFile, &run); err != nil {
			return err
		}
		if decisions != "" {
			if err = readOpinionJSON(decisions, &actions); err != nil {
				return err
			}
		}
	}
	if err = os.Mkdir(*dir, 0700); err != nil {
		return err
	}
	if err = dest.save("packets.json", packets); err != nil {
		return err
	}
	if collect {
		source := opinions.Source{RunID: filepath.Base(filepath.Clean(*dir)), Model: model, Forecast: true, RetryIncomplete: true, MaxTokens: cfg.MaxTokens, TimeoutSec: cfg.TimeoutSec}
		run, err = requestOpinions(cfg, source, packets, workers, filepath.Join(*dir, "raw"))
		if err != nil {
			return err
		}
		if err = dest.save("run.json", run); err != nil {
			return err
		}
	}
	summary, err := dest.report(tasks, rows, packets, run, actions)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(out).Encode(summary); err != nil {
		return err
	}
	if collect && (summary.Proposal["FAILED"] > 0 || summary.States["no_forecast"] > 0) {
		return fmt.Errorf("incomplete forecast run, see queue.json")
	}
	return nil
}

func (d reviewDir) delivery(c opinions.Coverage, base []opinions.Document, out io.Writer) error {
	docs, err := c.Documents(base)
	if err != nil {
		return err
	}
	name := "delivery.json"
	if base != nil {
		name = "documents.json"
	}
	if err = os.Mkdir(string(d), 0700); err != nil {
		return err
	}
	if err = d.save("coverage.json", c); err != nil {
		return err
	}
	if err = d.save("requests.json", c.Requests); err != nil {
		return err
	}
	if err = d.save(name, docs); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"counts": c.Counts, "requests": len(c.Requests)})
}
