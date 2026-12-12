package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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

func TestOpinionsCollectCLI(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body struct {
			Messages []struct{ Role, Content string }
			Model    string
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Messages) != 2 || body.Messages[0].Role != "system" || body.Messages[1].Role != "user" || body.Model != "demo" {
			t.Error("unexpected chat request")
		}
		io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":"{\"verdict\":\"UNKNOWN\",\"reason\":\"missing detail\"}"}}]}`)
	}))
	defer srv.Close()
	t.Setenv("LLM_ENABLED", "1")
	t.Setenv("LLM_BASE_URL", srv.URL)
	t.Setenv("LLM_API_KEY", "test")
	dir := t.TempDir()
	input, archive := filepath.Join(dir, "input.json"), filepath.Join(dir, "raw")
	args := []string{"collect", "--model", "demo", "--input", input, "--run-id", "one", "--archive", archive}
	packet := `[{"task_id":"task","scope":"scope","material":"summary"}]`
	var out bytes.Buffer
	if err := os.WriteFile(input, []byte(strings.Replace(packet, `"scope":`, `"ground_truth":"spoiler","scope":`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runOpinions(args, &out); err == nil || calls != 0 {
		t.Fatal("expected blind input validation")
	}
	if err := os.WriteFile(input, []byte(packet), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runOpinions(args, &out); err != nil {
		t.Fatal(err)
	}
	var result opinions.Run
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || len(result.Cases) != 1 || result.Cases[0].Verdict != "UNKNOWN" {
		t.Fatal(err, out.String())
	}
	if _, err := os.Stat(filepath.Join(archive, result.Cases[0].InputSHA256+".txt")); err != nil {
		t.Fatal(err)
	}
	if err := runOpinions(args, &out); err == nil || calls != 1 {
		t.Fatal("archive overwritten")
	}
}
