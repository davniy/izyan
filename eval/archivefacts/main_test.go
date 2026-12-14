package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/opinions"
)

const initial = `## Case
CVE: CVE-2000-0000
Repository: private
Commit: 0123456789012345678901234567890123456789
Ticket:
(empty)

## Product
Main module: example.org/demo
Go version: 1.24
Vendored: yes
Module source: vendor
Modules: 5

## Relevant Go modules
- example.org/lib: present version=v1.0.0+incompatible status=private
- example.org/other: absent status=private

## Next section
- private: present version=v1.0.0
`

func transcript(text string) string {
	b, _ := json.Marshal(map[string]string{"role": "user", "content": text})
	return string(b) + "\n" + `{"role":"assistant","content":"private"}`
}

func TestExport(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	task := `{"task_id":"a","repo_url":"https://github.com/example/demo","commit_sha":"0123456789012345678901234567890123456789","cve_id":"CVE-2000-0000","metadata":{"language":"Go"},"ground_truth":"private"}`
	for _, vendor := range []bool{true, false} {
		text, source := initial, "vendor/modules.txt"
		if !vendor {
			text = strings.NewReplacer("yes", "no", "source: vendor", "source: gomod").Replace(text)
			source = "go.mod"
		}
		path := write("input", task)
		write("manifest.json", fmt.Sprintf(`{"tasks_sha256":"%x"}`, sha256.Sum256([]byte(task))))
		write("a/cases/a/transcript.jsonl", transcript(text))
		var out bytes.Buffer
		if err := export(path, dir, &out); err != nil {
			t.Fatal(err)
		}
		tasks, err := opinions.ReadPublicTickets(strings.NewReader(task), "", "")
		if err != nil {
			t.Fatal(err)
		}
		_, packets, err := opinions.PrepareFacts(tasks, opinions.TicketDocuments(tasks), opinions.RecordedFacts{Path: write("facts", out.String())})
		if err != nil {
			t.Fatal(err)
		}
		var b opinions.RecordedBuild
		if err := json.Unmarshal([]byte(packets[0].Documents["build"]), &b); err != nil {
			t.Fatal(err)
		}
		if b.ModuleSource != source || b.Toolchain != "" || b.GoDirective != "1.24" || len(b.Components) != 1 || b.Components[0].Version != "v1.0.0+incompatible" || strings.Contains(out.String(), "private") || !strings.Contains(packets[0].Documents["checks"], `"count":5`) {
			t.Fatal(out.String())
		}
		out.Reset()
		write("input", task+"\n")
		if err := export(path, dir, &out); err == nil || out.Len() != 0 {
			t.Fatal("manifest mismatch")
		}
		two := task + "\n" + strings.Replace(task, `"a"`, `"b"`, 1)
		write("input", two)
		write("manifest.json", fmt.Sprintf(`{"tasks_sha256":"%x"}`, sha256.Sum256([]byte(two))))
		if err := export(path, dir, &out); err == nil || out.Len() != 0 {
			t.Fatal("partial export")
		}
	}
}

func TestInvalidInventory(t *testing.T) {
	task := opinions.Task{CVE: "CVE-2000-0000", Revision: "0123456789012345678901234567890123456789"}
	for from, to := range map[string]string{"CVE-2000-0000": "another", "Commit: 0": "Commit: 1", "(empty)": "extra ticket text", "Vendored: yes": "Vendored: no", "1.24": "go1.24", "v1.0.0+incompatible": "invalid", "## Next section": "missing"} {
		text := strings.Replace(initial, from, to, 1)
		if _, err := inventory(task, strings.NewReader(transcript(text))); err == nil {
			t.Errorf("accepted change to %q", from)
		}
	}
}
