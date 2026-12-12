package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/davniy/izyan/internal/opinions"
)

func runOpinions(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("opinions", flag.ContinueOnError)
	a := fs.String("a", "", "first saved run (JSON)")
	b := fs.String("b", "", "second saved run (JSON)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *a == "" || *b == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: izyan opinions --a first.json --b second.json")
	}
	left, err := loadOpinions(*a)
	if err != nil {
		return fmt.Errorf("a: %w", err)
	}
	right, err := loadOpinions(*b)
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

func loadOpinions(path string) (opinions.Run, error) {
	f, err := os.Open(path)
	if err != nil {
		return opinions.Run{}, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var run opinions.Run
	if err := dec.Decode(&run); err != nil {
		return opinions.Run{}, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return opinions.Run{}, fmt.Errorf("expected exactly one JSON document")
	}
	return run, nil
}
