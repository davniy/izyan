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
	t.Setenv("LLM_MAX_TOKENS", "8192")
	t.Setenv("LLM_TIMEOUT_SEC", "210")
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
	if result.MaxTokens != 8192 || result.TimeoutSec != 210 || result.Cases[0].FinishReason != "stop" {
		t.Fatal("missing response metadata")
	}
	if _, err := os.Stat(filepath.Join(archive, result.Cases[0].InputSHA256+".txt")); err != nil {
		t.Fatal(err)
	}
	if err := runOpinions(args, &out); err == nil || calls != 1 {
		t.Fatal("archive overwritten")
	}
}

func TestOpinionsRetryIncomplete(t *testing.T) {
	dir := t.TempDir()
	input, archive := filepath.Join(dir, "in"), filepath.Join(dir, "raw")
	if err := os.WriteFile(input, []byte(`[{"task_id":"one","scope":"scope","material":"record"},{"task_id":"two","scope":"scope","material":"keep"},{"task_id":"three","scope":"scope","material":"retry"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 3 {
			io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":"partial"}}]}`)
			return
		}
		if calls == 2 || calls == 5 {
			io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":"{\"verdict\":\"UNKNOWN\",\"reason\":\"missing\"}"}}]}`)
			return
		}
		io.WriteString(w, `{"choices":[{"finish_reason":"length","message":{"content":"partial"}}]}`)
	}))
	defer srv.Close()
	t.Setenv("LLM_ENABLED", "1")
	t.Setenv("LLM_BASE_URL", srv.URL)
	t.Setenv("LLM_API_KEY", "test")
	var out bytes.Buffer
	err := runOpinions([]string{"collect", "--model", "demo", "--input", input, "--run-id", "one", "--archive", archive, "--retry-incomplete"}, &out)
	if err == nil || calls != 5 {
		t.Fatal(err, calls)
	}
	var run opinions.Run
	if err := json.Unmarshal(out.Bytes(), &run); err != nil || len(run.Cases) != 3 || !run.RetryIncomplete {
		t.Fatal(err, out.String())
	}
	a, b := run.Cases[0], run.Cases[1]
	if a.Verdict != "FAILED" || a.FinishReason != "length" || a.RetryReason != "length" || b.RetryReason != "" || b.Verdict != "UNKNOWN" {
		t.Fatal(run)
	}
	c := run.Cases[2]
	if c.TaskID != "three" || c.Verdict != "UNKNOWN" || c.RetryReason != "invalid_json" || c.FinishReason != "stop" {
		t.Fatal(c)
	}
	for suffix, want := range map[string]string{".first.txt": "partial", ".txt": `{"verdict":"UNKNOWN","reason":"missing"}`} {
		if raw, err := os.ReadFile(filepath.Join(archive, c.InputSHA256+suffix)); err != nil || string(raw) != want {
			t.Fatal(err, string(raw))
		}
		if raw, err := os.ReadFile(filepath.Join(archive, a.InputSHA256+suffix)); err != nil || string(raw) != "partial" {
			t.Fatal(err)
		}
	}
}

func TestOpinionsDocumentsReview(t *testing.T) {
	dir := t.TempDir()
	input, result := filepath.Join(dir, "docs"), filepath.Join(dir, "run")
	docs := `[{"task_id":"one","scope":"r1","source":"notice","text":"record"},{"task_id":"one","scope":"r1","source":"inventory","text":"list"}]`
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":"{\"verdict\":\"UNKNOWN\",\"reason\":\"no data\",\"sources\":[\"notice\"],\"missing_information\":\"profile\"}"}}]}`)
	}))
	defer srv.Close()
	t.Setenv("LLM_ENABLED", "1")
	t.Setenv("LLM_API_KEY", "test")
	t.Setenv("LLM_BASE_URL", srv.URL)
	args := []string{"collect", "--documents", input, "--run-id", "run", "--model", "demo", "--forecast"}
	var out bytes.Buffer
	write(input, strings.Replace(docs, `"text":"list"`, `"ground_truth":"spoiler"`, 1))
	if runOpinions(args, &out) == nil || calls != 0 {
		t.Fatal("label accepted")
	}
	write(input, docs)
	if runOpinions(append(args, "--input", input), &out) == nil || calls != 0 {
		t.Fatal("ambiguous input")
	}
	if err := runOpinions(args, &out); err != nil {
		t.Fatal(err, out.String())
	}
	original := out.String()
	t.Setenv("LLM_ENABLED", "0")
	review := []string{"review", "--documents", input, "--run", result}
	write(result, original)
	out.Reset()
	if err := runOpinions(review, &out); err != nil || !strings.Contains(out.String(), "profile") || !strings.Contains(out.String(), "notice") || calls != 1 {
		t.Fatal(err, out.String())
	}
	for _, bad := range []string{
		strings.Replace(original, `["notice"]`, `["another"]`, 1),
		strings.Replace(original, `"forecast":true`, `"forecast":false`, 1),
	} {
		write(result, bad)
		out.Reset()
		if runOpinions(review, &out) == nil || out.Len() > 0 {
			t.Fatal("invalid review accepted")
		}
	}
	write(result, original)
	write(input, strings.Replace(docs, "list", "revised", 1))
	if runOpinions(review, &out) == nil || out.Len() > 0 {
		t.Fatal("changed input accepted")
	}
}
