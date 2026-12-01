package triage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func coreFactsWriteFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadModuleGraphVendor(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "vendor/modules.txt", `# example.com/direct v1.2.3
## explicit; go 1.21
example.com/direct/pkg
# example.com/indirect v0.4.0
example.com/indirect
# example.com/unused => ./unused
## explicit
# example.com/replaced v1.0.0 => ../local
## explicit
example.com/replaced/pkg
# example.com/versioned v2.0.0 => example.com/fork/versioned v2.1.0
## explicit
example.com/versioned/pkg
# example.com/replaced-unversioned v1.1.0 => ./local2
example.com/replaced-unversioned
# example.com/unused-versioned => example.com/unused v0.1.0-unused
`)
	coreFactsWriteFile(t, repo, "go.mod", `module example.com/main

go 1.22

require example.com/from-gomod v9.9.9
`)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	if graph.Source != "vendor" || !graph.Vendored {
		t.Fatalf("source/vendored = %q/%v", graph.Source, graph.Vendored)
	}
	if graph.MainPath != "example.com/main" || graph.GoVersion != "1.22" {
		t.Fatalf("main/go = %q/%q, want the root go.mod's module path and language version", graph.MainPath, graph.GoVersion)
	}
	if len(graph.Modules) != 5 {
		t.Fatalf("modules = %+v, want 5 entries", graph.Modules)
	}
	want := []Module{
		{Path: "example.com/direct", Version: "v1.2.3"},
		{Path: "example.com/indirect", Version: "v0.4.0", Indirect: true},
		{Path: "example.com/replaced", Version: "v1.0.0"},
		{Path: "example.com/replaced-unversioned", Version: "v1.1.0", Indirect: true},
		{Path: "example.com/versioned", Version: "v2.0.0"},
	}
	for i, w := range want {
		if graph.Modules[i] != w {
			t.Fatalf("module[%d] = %+v, want %+v", i, graph.Modules[i], w)
		}
	}
	if _, ok := graph.Lookup("example.com/from-gomod"); ok {
		t.Fatalf("go.mod was consulted despite vendor/modules.txt: %+v", graph.Modules)
	}
	// A replacement marker without an old version is not a selected module
	// and must not surface as a module whose version is "=>".
	for _, path := range []string{"example.com/unused", "example.com/unused-versioned", "example.com/fork/versioned"} {
		if m, ok := graph.Lookup(path); ok {
			t.Fatalf("replacement marker or target selected as module %+v", m)
		}
		if _, ok := graph.Replacements[path]; ok {
			t.Fatalf("unselected replacement marker recorded for %q: %+v", path, graph.Replacements)
		}
	}
	wantReplaced := map[string]string{
		"example.com/replaced":             "../local",
		"example.com/replaced-unversioned": "./local2",
		"example.com/versioned":            "example.com/fork/versioned v2.1.0",
	}
	if len(graph.Replacements) != len(wantReplaced) {
		t.Fatalf("replacements = %+v, want %+v", graph.Replacements, wantReplaced)
	}
	for path, want := range wantReplaced {
		if got := graph.Replacements[path]; got != want {
			t.Fatalf("replacement[%q] = %q, want %q", path, got, want)
		}
	}
	var encoded map[string]any
	b, err := json.Marshal(graph)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	if err := json.Unmarshal(b, &encoded); err != nil {
		t.Fatalf("unmarshal graph: %v", err)
	}
	replacements, ok := encoded["replacements"].(map[string]any)
	if !ok || replacements["example.com/replaced"] != "../local" {
		t.Fatalf("json replacements = %#v, want the replacement map", encoded["replacements"])
	}
}

func TestLoadModuleGraphGoMod(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "go.mod", `module github.com/acme/app

go 1.22

replace (
	example.com/pinned v2.0.0 => ../pinned
	example.com/oldmismatch v1.0.0 => ../mismatch
	example.com/precedence => ../wild
	example.com/precedence v0.5.0 => ../exact
)

replace github.com/foo/bar => ../bar

replace example.com/replaced v1.4.0 => github.com/fork/replaced v1.5.0 // forked

require github.com/foo/bar v1.2.3

require (
	github.com/baz/qux v0.1.0 // indirect
	golang.org/x/text v0.14.0
	example.com/replaced v1.4.0
	example.com/pinned v2.0.0
	example.com/oldmismatch v2.0.0
	example.com/precedence v0.5.0
)
`)
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		t.Fatalf("LoadModuleGraph: %v", err)
	}
	if graph.Source != "gomod" || graph.Vendored {
		t.Fatalf("source/vendored = %q/%v", graph.Source, graph.Vendored)
	}
	if graph.MainPath != "github.com/acme/app" || graph.GoVersion != "1.22" {
		t.Fatalf("main/go = %q/%q", graph.MainPath, graph.GoVersion)
	}
	want := []Module{
		{Path: "example.com/oldmismatch", Version: "v2.0.0"},
		{Path: "example.com/pinned", Version: "v2.0.0"},
		{Path: "example.com/precedence", Version: "v0.5.0"},
		{Path: "example.com/replaced", Version: "v1.4.0"},
		{Path: "github.com/baz/qux", Version: "v0.1.0", Indirect: true},
		{Path: "github.com/foo/bar", Version: "v1.2.3"},
		{Path: "golang.org/x/text", Version: "v0.14.0"},
	}
	if len(graph.Modules) != len(want) {
		t.Fatalf("modules = %+v, want %+v", graph.Modules, want)
	}
	for i, w := range want {
		if graph.Modules[i] != w {
			t.Fatalf("module[%d] = %+v, want %+v", i, graph.Modules[i], w)
		}
	}
	for _, path := range []string{"example.com/fork", "github.com/fork/replaced", "../pinned", "../bar"} {
		if _, ok := graph.Lookup(path); ok {
			t.Fatalf("replace target leaked into the graph: %+v", graph.Modules)
		}
	}
	wantReplaced := map[string]string{
		"example.com/pinned":     "../pinned",
		"example.com/precedence": "../exact",
		"example.com/replaced":   "github.com/fork/replaced v1.5.0",
		"github.com/foo/bar":     "../bar",
	}
	if len(graph.Replacements) != len(wantReplaced) {
		t.Fatalf("replacements = %+v, want %+v", graph.Replacements, wantReplaced)
	}
	for path, want := range wantReplaced {
		if got := graph.Replacements[path]; got != want {
			t.Fatalf("replacement[%q] = %q, want %q", path, got, want)
		}
	}
	// The directive names an old version the graph did not select, so it is
	// not an installed replacement.
	if got, ok := graph.Replacements["example.com/oldmismatch"]; ok {
		t.Fatalf("unselected old version recorded as replacement: %q", got)
	}
	var encoded map[string]any
	b, err := json.Marshal(graph)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	if err := json.Unmarshal(b, &encoded); err != nil {
		t.Fatalf("unmarshal graph: %v", err)
	}
	replacements, ok := encoded["replacements"].(map[string]any)
	if !ok || replacements["github.com/foo/bar"] != "../bar" {
		t.Fatalf("json replacements = %#v, want the replacement map", encoded["replacements"])
	}
	if strings.Contains(string(b), `"replacements":null`) {
		t.Fatalf("json replacements encoded as null: %s", b)
	}

	if _, err := LoadModuleGraph(t.TempDir()); err == nil {
		t.Fatal("LoadModuleGraph on an empty snapshot succeeded, want an error")
	}
}
