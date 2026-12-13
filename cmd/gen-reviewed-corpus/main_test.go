package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineExport(t *testing.T) {
	root := t.TempDir()
	put := func(path, data string) string {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	config := put("map", `{"fields":{"component":"a","package":"b","package_version":"c","vuln_ids":"d","rationale":"e"},"skip_packages":["skip"],"components":{"unit":{"repo":"example","refs":{"1.0":"release"},"default":"fallback","eval_overrides":{"perimeter":"cluster"}}}}`)
	row := `{"unit":{"summary":"demo 1.0","code":"X-1"},"attributes":[{"attribute":{"code":"a"},"value":{"name":"unit"}},{"attribute":{"code":"b"},"value":"pkg"},{"attribute":{"code":"d"},"value":["CVE-demo",{"code":"GHSA-demo"}]},{"attribute":{"code":"e"},"value":"reviewed"}]}`
	input := put("export", "["+row+","+strings.Replace(row, "pkg", "skip", 1)+","+strings.Replace(strings.Replace(row, "1.0", "2.0", 1), "X-1", "X-2", 1)+"]")
	for _, id := range []string{"CVE-demo", "GHSA-demo"} {
		put("advisories/reviewed/"+id+".json", "{}")
	}
	out := filepath.Join(root, "corpus.json")
	if err := generate(config, input, root, out, nil); err != nil {
		t.Fatal(err)
	}
	var result struct{ Cases []map[string]any }
	if err := load(out, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Cases) != 2 || result.Cases[0]["ref"] != "release" || result.Cases[1]["ref"] != "fallback" || result.Cases[0]["vuln"] != "GHSA-demo" || result.Cases[0]["perimeter"] != "cluster" || !strings.Contains(result.Cases[0]["_note"].(string), "reviewed") {
		t.Fatal(result)
	}
}
