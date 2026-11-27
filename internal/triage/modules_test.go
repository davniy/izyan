package triage

import (
	"os"
	"path/filepath"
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
# example.com/replaced v1.0.0 => ../local
## explicit
example.com/replaced/pkg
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
	if len(graph.Modules) != 3 {
		t.Fatalf("modules = %+v, want 3 entries", graph.Modules)
	}
	want := []Module{
		{Path: "example.com/direct", Version: "v1.2.3"},
		{Path: "example.com/indirect", Version: "v0.4.0", Indirect: true},
		{Path: "example.com/replaced", Version: "v1.0.0"},
	}
	for i, w := range want {
		if graph.Modules[i] != w {
			t.Fatalf("module[%d] = %+v, want %+v", i, graph.Modules[i], w)
		}
	}
	if _, ok := graph.Lookup("example.com/from-gomod"); ok {
		t.Fatalf("go.mod was consulted despite vendor/modules.txt: %+v", graph.Modules)
	}
}

func TestLoadModuleGraphGoMod(t *testing.T) {
	repo := t.TempDir()
	coreFactsWriteFile(t, repo, "go.mod", `module github.com/acme/app

go 1.22

require github.com/foo/bar v1.2.3

require (
	github.com/baz/qux v0.1.0 // indirect
	golang.org/x/text v0.14.0
)

replace github.com/foo/bar => ../bar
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
	if _, ok := graph.Lookup("example.com/fork"); ok {
		t.Fatalf("replace target leaked into the graph: %+v", graph.Modules)
	}

	if _, err := LoadModuleGraph(t.TempDir()); err == nil {
		t.Fatal("LoadModuleGraph on an empty snapshot succeeded, want an error")
	}
}
