// Command archivefacts converts the initial inventory in a historical Go
// benchmark archive to JSONL for opinions tickets.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/davniy/izyan/internal/opinions"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

func main() {
	input := flag.String("input", "", "public benchmark JSONL")
	archive := flag.String("archive", "", "directory containing manifest.json and saved transcripts")
	flag.Parse()
	if *input == "" || *archive == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := export(*input, *archive, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func export(input, dir string, out io.Writer) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	if err = opinions.CheckManifest(dir, raw, true); err != nil {
		return err
	}
	tasks, err := opinions.ReadPublicTickets(bytes.NewReader(raw), "go", "")
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, t := range tasks {
		if !filepath.IsLocal(t.ID) || filepath.Base(t.ID) != t.ID || t.ID == "." {
			return fmt.Errorf("invalid task identifier")
		}
		f, err := root.Open(filepath.Join(t.ID, "cases", t.ID, "transcript.jsonl"))
		if err != nil {
			return err
		}
		row, err := inventory(t, f)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", t.ID, err)
		}
		if err := enc.Encode(row); err != nil {
			return err
		}
	}
	_, err = buf.WriteTo(out)
	return err
}

var header = regexp.MustCompile(`(?m)^## Case
CVE: ([^\n]+)
Repository: [^\n]+
Commit: ([^\n]+)
Ticket:
\(empty\)

## Product
Main module: ([^\n]+)
Go version: ([^\n]+)
Vendored: (yes|no)
Module source: (vendor|gomod)
Modules: ([0-9]+)

## Relevant Go modules
`)

func inventory(t opinions.Task, r io.Reader) (map[string]any, error) {
	var msg struct{ Role, Content string }
	if err := json.NewDecoder(r).Decode(&msg); err != nil {
		return nil, err
	}
	h := header.FindStringSubmatch(msg.Content)
	if msg.Role != "user" || h == nil || strings.Count(msg.Content, "## Case\n") != 1 || h[1] != t.CVE || h[2] != t.Revision {
		return nil, fmt.Errorf("unexpected initial record or scope")
	}
	mainModule, directive, vendored, source := h[3], h[4], h[5], h[6]
	count, err := strconv.Atoi(h[7])
	if err != nil || module.CheckImportPath(mainModule) != nil || !modfile.GoVersionRE.MatchString(directive) || (vendored == "yes") != (source == "vendor") {
		return nil, fmt.Errorf("inconsistent product metadata")
	}
	build := opinions.RecordedBuild{Module: mainModule, GoDirective: directive, ModuleSource: "go.mod"}
	if source == "vendor" {
		build.ModuleSource = "vendor/modules.txt"
	}
	_, rest, _ := strings.Cut(msg.Content, h[0])
	lines, _, ok := strings.Cut(rest, "\n## ")
	if !ok {
		return nil, fmt.Errorf("incomplete inventory")
	}
	for line := range strings.SplitSeq(lines, "\n") {
		name, tail, present := strings.Cut(line, ": present version=")
		if !present {
			continue
		}
		path, ok := strings.CutPrefix(name, "- ")
		version, _, _ := strings.Cut(tail, " ")
		if !ok || module.CheckImportPath(path) != nil || !semver.IsValid(version) {
			return nil, fmt.Errorf("malformed component")
		}
		build.Components = append(build.Components, opinions.Component{Name: path, Version: version})
	}
	return map[string]any{
		"task_id": t.ID, "scope": t.Repo + "@" + t.Revision + " " + t.CVE,
		"build":  build,
		"checks": []any{map[string]any{"name": "module_count", "subject": "snapshot", "count": count}},
	}, nil
}
