package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davniy/izyan/internal/opinions"
)

func TestOpinionsCLI(t *testing.T) {
	dir := t.TempDir()
	write := func(name, input string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	first := `{"run_id":"a","model":"one","cases":[{"task_id":"task","scope":"rev","verdict":"EXPLOITABLE","reason":"first"}]}`
	second := `{"run_id":"b","model":"two","cases":[{"task_id":"task","scope":"rev","verdict":"NOT_AFFECTED","reason":"second"}]}`
	a := write("a", first)
	var out bytes.Buffer
	args := []string{"--a", a, "--b", write("b", second)}
	if err := runOpinions(args, &out); err != nil {
		t.Fatal(err)
	}
	var r opinions.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Counts["resolve_disagreement"] != 1 || r.A.Model != "one" || r.B.Model != "two" {
		t.Fatal(err, out.String())
	}
	for _, bad := range []string{first, second + second, strings.Replace(second, `"reason"`, `"gt":"safe","reason"`, 1)} {
		out.Reset()
		args[3] = write("bad", bad)
		if err := runOpinions(args, &out); err == nil || out.Len() != 0 {
			t.Fatal("invalid input produced a report")
		}
	}
}
