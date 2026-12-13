package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
	for _, name := range []string{"sources.json", "documents.json", "run.json", "packets.json"} {
		b, err := os.ReadFile(filepath.Join(result, name))
		if err != nil || len(b) == 0 || bytes.Contains(b, []byte("secret-")) {
			t.Fatal(name, err)
		}
	}
	for _, name := range []string{"review.html", "review.txt", "queue.json", "benchmark.json"} {
		if _, err := os.Stat(filepath.Join(result, name)); !os.IsNotExist(err) {
			t.Fatal("unexpected report", name)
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
		if _, _, _, err := opinions.PublicDocuments(t.Context(), strings.NewReader(publicExample+"\n"+extra), "", "", 1, client); err == nil || calls > 0 {
			t.Fatal("accepted invalid batch")
		}
	}
	_, rows, receipts, err := opinions.PublicDocuments(t.Context(), strings.NewReader(publicExample), "", "", 1, client)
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
	_, rows, receipts, err := opinions.PublicDocuments(t.Context(), strings.NewReader(publicExample), "", "", 2, client)
	if err != nil || len(rows) != 2 || rows[1].Source != "readme" || !receipts[1].Truncated || !strings.HasSuffix(rows[1].Text, "[Document truncated]") || receipts[0].Error == "" {
		t.Fatal(err, receipts)
	}
}

func TestTicketPreparation(t *testing.T) {
	t.Setenv("LLM_ENABLED", "0")
	root := t.TempDir()
	input := filepath.Join(root, "input")
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(input, publicExample+"\n"+strings.Replace(publicExample, "one", "other", 1))
	client := publicTransport(func(r *http.Request) (*http.Response, error) {
		data := "Documentation"
		if r.URL.Host == "cveawg.mitre.org" {
			data = strings.Replace(noticeExample, `"descriptions"`, `"title":"notice title","affected":[{"product":"library","vendor":"org","packageName":"package","extra":"secret-detail"},{"product":"library","vendor":"org","packageName":"package"}],"descriptions"`, 1)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})
	var out bytes.Buffer
	args := []string{"--input", input, "--ticket-id", "other", "--prepare-only", "--out", filepath.Join(root, "prepared")}
	if err := ticketOpinions(args, &out, client); err != nil {
		t.Fatal(err)
	}
	var packets []opinions.Packet
	if err := json.Unmarshal(out.Bytes(), &packets); err != nil || len(packets) != 1 || packets[0].TaskID != "other" || strings.Contains(out.String(), "secret-") {
		t.Fatal(err, out.String())
	}
	p := packets[0]
	if p.Documents["notice"] != "Public description." || strings.Count(p.Documents["notice_metadata"], "library") != 1 || !strings.Contains(p.Documents["notice_metadata"], "notice title") {
		t.Fatal(p)
	}
	raw, err := os.ReadFile(filepath.Join(root, "prepared", "packets.json"))
	if err != nil || !bytes.Equal(raw, bytes.TrimSpace(out.Bytes())) {
		t.Fatal("prepared packets differ", err)
	}
	var receipts []opinions.Receipt
	if err = readOpinionJSON(filepath.Join(root, "prepared", "sources.json"), &receipts); err != nil || receipts[0].MetadataSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(p.Documents["notice_metadata"]))) {
		t.Fatal(err, receipts)
	}
}

func TestTrackerCardWithSupply(t *testing.T) {
	t.Setenv("LLM_ENABLED", "0")
	dir := t.TempDir()
	boms, dist := filepath.Join(dir, "boms"), filepath.Join(dir, "dist")
	for _, path := range []string{boms, dist} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("build")))
	write(filepath.Join(dist, "private-file"), "build")
	write(filepath.Join(boms, "one.json"), fmt.Sprintf(`{"bomFormat":"CycloneDX","metadata":{"component":{"hashes":[{"alg":"SHA-256","content":%q}]}},"components":[{"name":"inventory-item","description":"private-note"}]}`, digest))
	path := filepath.Join(dir, "ticket")
	body := fmt.Sprintf(`{"id":"one","vulnerability":"notice","product":"demo","release":"2","package":"lib","version":"1","summary":"question","description":"context","repo":"private-path","rationale":"private-outcome","ground_truth":"private-label","artifact_sha256":%q}`, digest)
	write(path, body)
	client := publicTransport(func(r *http.Request) (*http.Response, error) {
		t.Fatal("local ticket contacted public service")
		return nil, nil
	})
	args := []string{"--ticket", path, "--prepare-only", "--sbom-dir", boms, "--artifacts", dist}
	var out bytes.Buffer
	if err := ticketOpinions(append(args, "--out", filepath.Join(dir, "local")), &out, client); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "private-") || strings.Contains(out.String(), "inventory-item") || strings.Contains(out.String(), digest) {
		t.Fatal("included local-only fields")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "local", "supply.json"))
	if err != nil || !bytes.Contains(raw, []byte("inventory-item")) {
		t.Fatal("missing local inventory", err)
	}
	out.Reset()
	if err = ticketOpinions(append(args, "--include-delivery"), &out, client); err != nil {
		t.Fatal(err)
	}
	var packets []opinions.Packet
	if err = json.Unmarshal(out.Bytes(), &packets); err != nil || len(packets) != 1 {
		t.Fatal(err, out.String())
	}
	p := packets[0]
	if p.Scope != "demo@2 notice" || p.Documents["description"] != "context" || p.Documents["summary"] != "question" || !strings.Contains(p.Documents["delivery"], "inventory-item") || !strings.Contains(p.Documents["distribution"], digest) || strings.Contains(out.String(), "private-") {
		t.Fatal(p)
	}
	write(path, strings.Replace(body, digest, strings.Repeat("a", 64), 1))
	out.Reset()
	if err = ticketOpinions(append(args, "--include-delivery"), &out, client); err != nil || strings.Contains(out.String(), "inventory-item") || strings.Contains(out.String(), "distribution") {
		t.Fatal("unbound facts", err)
	}
	for _, bad := range []string{body + body, `{"id":"one"}`, strings.Replace(body, digest, "short", 1)} {
		write(path, bad)
		if err = ticketOpinions([]string{"--ticket", path, "--prepare-only"}, io.Discard, client); err == nil {
			t.Fatal("invalid ticket")
		}
	}
}

func TestTrackerForecastWithoutOutputDirectory(t *testing.T) {
	t.Setenv("LLM_ENABLED", "1")
	t.Setenv("LLM_API_KEY", "test")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if !bytes.Contains(raw, []byte("ticket-context")) || bytes.Contains(raw, []byte("private-")) {
			t.Error("wrong model input")
		}
		io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":"{\"verdict\":\"UNKNOWN\",\"reason\":\"review\",\"sources\":[\"summary\"],\"missing_information\":\"gap\"}"}}]}`)
	}))
	defer srv.Close()
	t.Setenv("LLM_BASE_URL", srv.URL)
	input := filepath.Join(t.TempDir(), "ticket")
	if err := os.WriteFile(input, []byte(`{"id":"one","vulnerability":"notice","component":"app","summary":"ticket-context","rationale":"private-answer"}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := ticketOpinions([]string{"--ticket", input, "--model", "demo"}, &out, nil); err != nil {
		t.Fatal(err)
	}
	var run opinions.Run
	if err := json.Unmarshal(out.Bytes(), &run); err != nil || len(run.Cases) != 1 || run.Cases[0].Missing != "gap" || run.PublicTickets || run.Cases[0].TaskID != "one" {
		t.Fatal(err, run)
	}
}
