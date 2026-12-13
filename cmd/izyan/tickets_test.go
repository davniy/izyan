package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/davniy/izyan/internal/opinions"
)

type publicTransport func(*http.Request) (*http.Response, error)

func (f publicTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const publicExample = `{"task_id":"one","cve_id":"CVE-2000-0000","repo_url":"https://github.com/example/demo","commit_sha":"0123456789012345678901234567890123456789","ground_truth":"secret-label","ground_truth_category":"secret-type","metadata":{"language":"Go","pr_url":"secret-link"}}`
const noticeExample = `{"cveMetadata":{"cveId":"CVE-2000-0000","state":"PUBLISHED"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"Public description."}],"references":[{"url":"secret-ref"}]}}}`

func TestOpinionsTicketWorkflow(t *testing.T) {
	var docs, calls atomic.Int32
	client := publicTransport(func(r *http.Request) (*http.Response, error) {
		docs.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("model auth sent to public endpoint")
		}
		body := "Public documentation."
		switch r.URL.Host {
		case "cveawg.mitre.org":
			body = noticeExample
		case "raw.githubusercontent.com":
			if !strings.HasSuffix(r.URL.Path, "/0123456789012345678901234567890123456789/README.md") {
				t.Error("unpinned document")
			}
		default:
			t.Error("unexpected host")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		if !bytes.Contains(raw, []byte("describe limitations separately")) || bytes.Contains(raw, []byte("secret-")) || !bytes.Contains(raw, []byte("Public documentation.")) || !bytes.Contains(raw, []byte("Public description.")) {
			t.Error("wrong public inputs")
		}
		io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":"{\"verdict\":\"UNKNOWN\",\"reason\":\"gap\",\"sources\":[\"notice\"]}"}}]}`)
	}))
	defer srv.Close()
	t.Setenv("LLM_ENABLED", "1")
	t.Setenv("LLM_API_KEY", "test")
	t.Setenv("LLM_BASE_URL", srv.URL)
	dir := t.TempDir()
	input, result := filepath.Join(dir, "tickets"), filepath.Join(dir, "report")
	data := publicExample + "\n" + strings.Replace(publicExample, "one", "two", 1) + "\n" + strings.Replace(publicExample, "Go", "ignored", 1)
	if err := os.WriteFile(input, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--input", input, "--out", result, "--model", "demo", "--language", "go", "--workers", "2"}
	var out bytes.Buffer
	if err := ticketOpinions(args, &out, client); err != nil {
		t.Fatal(err)
	}
	var run opinions.Run
	if err := json.Unmarshal(out.Bytes(), &run); err != nil || len(run.Cases) != 2 || !run.PublicTickets || !run.Forecast || run.Cases[1].TaskID != "two" || docs.Load() != 2 || calls.Load() != 2 {
		t.Fatal(err, run, docs.Load(), calls.Load())
	}
	for _, name := range []string{"sources.json", "documents.json", "review.txt", "run.json", "queue.json", "review.html", "packets.json"} {
		b, err := os.ReadFile(filepath.Join(result, name))
		if err != nil || len(b) == 0 || bytes.Contains(b, []byte("secret-")) {
			t.Fatal(name, err)
		}
	}
	if ticketOpinions(args, &out, client) == nil || docs.Load() != 2 {
		t.Fatal("overwritten results")
	}
}

func TestOpinionsTicketBoundaries(t *testing.T) {
	var calls int
	client := publicTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://example.invalid/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	for _, extra := range []string{publicExample, strings.Replace(strings.Replace(publicExample, "one", "two", 1), "example/demo", "example/..", 1), `{"task_id":"two"}`, "invalid"} {
		if _, _, _, err := opinions.PublicDocuments(t.Context(), strings.NewReader(publicExample+"\n"+extra), "", 1, client); err == nil || calls > 0 {
			t.Fatal("accepted invalid batch")
		}
	}
	_, rows, receipts, err := opinions.PublicDocuments(t.Context(), strings.NewReader(publicExample), "", 1, client)
	if err != nil || len(rows) != 1 || len(receipts) != 2 || calls != 2 || receipts[0].Error == "" {
		t.Fatal(err, calls)
	}
	packets, err := opinions.Assemble(rows)
	if err != nil {
		t.Fatal(err)
	}
	run, err := opinions.Collect(t.Context(), opinions.Source{RunID: "a", Model: "demo", PublicTickets: true, Forecast: true}, packets, 1, func(context.Context, string, string) (string, string, error) {
		t.Fatal("sent missing notice")
		return "", "", nil
	})
	if err != nil || len(run.Cases) != 1 || run.Cases[0].Verdict != "FAILED" {
		t.Fatal(err, run)
	}
	if _, err := opinions.Review(run, rows); err != nil {
		t.Fatal(err)
	}
}

func TestOpinionsTicketPublications(t *testing.T) {
	client := publicTransport(func(r *http.Request) (*http.Response, error) {
		code, body := 200, ""
		switch r.URL.Host {
		case "cveawg.mitre.org":
			body = strings.Replace(noticeExample, "0000", "1111", 1)
		case "raw.githubusercontent.com":
			code = 404
		case "api.github.com":
			if r.URL.Query().Get("ref") != "0123456789012345678901234567890123456789" || r.Header.Get("Accept") != "application/vnd.github.raw+json" {
				t.Error("wrong README fallback")
			}
			body = strings.Repeat("x", 33000)
		default:
			t.Error("unexpected host")
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	_, rows, receipts, err := opinions.PublicDocuments(t.Context(), strings.NewReader(publicExample), "", 2, client)
	if err != nil || len(rows) != 2 || rows[1].Source != "readme" || !receipts[1].Truncated || !strings.HasSuffix(rows[1].Text, "[Document truncated]") || receipts[0].Error == "" {
		t.Fatal(err, receipts)
	}
}
