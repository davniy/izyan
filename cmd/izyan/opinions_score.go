package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/davniy/izyan/internal/opinions"
	"github.com/davniy/izyan/internal/triage"
)

func scoreOpinions(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("opinions score", flag.ContinueOnError)
	input := fs.String("input", "", "reference JSONL")
	lang := fs.String("language", "", "language filter")
	run := fs.String("run", "", "forecast, assessment or paired report")
	parsed := fs.String("parsed", "", "VEX-Bench parsed JSONL")
	archive := fs.String("archive", "", "directory with manifest.json and metrics.json")
	var repeats []string
	fs.Func("repeat", "another individual run", func(p string) error { repeats = append(repeats, p); return nil })
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *input == "" || !onePath(*run, *parsed, *archive) || len(repeats) > 0 && *run == "" {
		return fmt.Errorf("provide --input and one of --run [--repeat ...], --archive, --parsed")
	}
	raw, err := os.ReadFile(*input)
	if err != nil {
		return err
	}
	tasks, err := opinions.ReadTasks(raw, *lang)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if *run != "" {
		var reports [][]byte
		for _, p := range append([]string{*run}, repeats...) {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			reports = append(reports, data)
		}
		score, err := opinions.ScoreReports(tasks, reports)
		if err != nil {
			return err
		}
		return enc.Encode(score)
	}
	groups := map[string][]vexRecord{}
	if *archive != "" {
		if err := opinions.CheckManifest(*archive, raw, true); err != nil {
			return err
		}
		data, err := os.ReadFile(filepath.Join(*archive, "metrics.json"))
		if err != nil {
			return err
		}
		var report struct{ Cases []vexRecord }
		if err := json.Unmarshal(data, &report); err != nil {
			return err
		}
		groups["archive"] = report.Cases
	} else {
		all, err := opinions.ReadTasks(raw, "")
		if err != nil {
			return err
		}
		known := map[string]bool{}
		for _, t := range all {
			known[t.ID] = false
		}
		for _, t := range tasks {
			known[t.ID] = true
		}
		f, err := os.Open(*parsed)
		if err != nil {
			return err
		}
		defer f.Close()
		dec := json.NewDecoder(f)
		for {
			var r vexRecord
			if err := dec.Decode(&r); err == io.EOF {
				break
			} else if err != nil {
				return err
			}
			selected, ok := known[r.ID]
			if !ok || r.Run == "" {
				return fmt.Errorf("unexpected task or empty run identifier")
			}
			if selected {
				groups[r.Run] = append(groups[r.Run], r)
			}
		}
	}
	if len(groups) == 0 {
		return fmt.Errorf("no matching runs")
	}
	results := map[string]vexResult{}
	for id, rows := range groups {
		result, err := scoreVEX(tasks, rows, *parsed != "")
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		results[id] = result
	}
	return enc.Encode(results)
}

type vexRecord struct {
	ID                                          string          `json:"task_id"`
	Run                                         string          `json:"run_id"`
	Truth                                       *string         `json:"ground_truth"`
	Label                                       *string         `json:"ground_truth_category"`
	CVE                                         *string         `json:"cve_id"`
	Category                                    triage.Category `json:"category"`
	Prediction                                  triage.Category `json:"predicted_category"`
	Status, Predicted, Expected, Error, Verdict string
}
type vexResult struct {
	Binary      map[string]int  `json:"benchmark_binary"`
	Exact       int             `json:"exact_category"`
	Strict      opinions.Score  `json:"category_with_abstention"`
	Saved       *opinions.Score `json:"saved_decisions,omitempty"`
	Differences *int            `json:"category_decision_differences,omitempty"`
}

func binary(c triage.Category) string {
	if c == triage.CategoryVulnerable {
		return "exploitable"
	}
	return "not_exploitable"
}
func scoreVEX(tasks []opinions.Task, rows []vexRecord, native bool) (vexResult, error) {
	r := vexResult{Binary: map[string]int{"tp": 0, "tn": 0, "fp": 0, "fn": 0, "failed": 0}}
	if !native {
		r.Saved = new(opinions.Score)
		r.Differences = new(int)
	}
	index := map[string]opinions.Task{}
	for _, t := range tasks {
		index[t.ID] = t
	}
	if len(tasks) == 0 || len(rows) != len(index) {
		return r, fmt.Errorf("incomplete results")
	}
	for _, row := range rows {
		t, ok := index[row.ID]
		delete(index, row.ID)
		gt := triage.Category(t.Category)
		if !ok || !gt.Valid() || binary(gt) != t.Truth || row.Truth != nil && *row.Truth != t.Truth || row.CVE != nil && *row.CVE != t.CVE || row.Label != nil && *row.Label != t.Category || row.Expected != "" && row.Expected != t.Truth {
			return r, fmt.Errorf("%s: duplicate, unexpected or inconsistent task", row.ID)
		}
		cat, failed := row.Category, row.Error != "" || row.Verdict == "FAILED"
		if native {
			if row.Status == "" {
				return r, fmt.Errorf("%s: missing status", row.ID)
			}
			cat, failed = row.Prediction, row.Status != "ok"
		}
		answer := "FAILED"
		if failed {
			if native && row.Predicted != "" {
				return r, fmt.Errorf("%s: prediction on failed record", row.ID)
			}
			row.Verdict = "FAILED"
			r.Binary["failed"]++
		} else {
			if !cat.Valid() || native && binary(cat) != row.Predicted {
				return r, fmt.Errorf("%s: invalid category or prediction", row.ID)
			}
			if cat == gt {
				r.Exact++
			}
			answer = string(cat.Verdict())
			switch {
			case cat == triage.CategoryVulnerable && gt == cat:
				r.Binary["tp"]++
			case cat == triage.CategoryVulnerable:
				r.Binary["fp"]++
			case gt == triage.CategoryVulnerable:
				r.Binary["fn"]++
			default:
				r.Binary["tn"]++
			}
		}
		if err := r.Strict.Add(t, answer); err != nil {
			return r, err
		}
		if !native {
			if err := r.Saved.Add(t, row.Verdict); err != nil {
				return r, err
			}
			if row.Verdict != answer {
				*r.Differences++
			}
		}
	}
	return r, nil
}
