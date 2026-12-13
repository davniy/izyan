package opinions

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/davniy/izyan/internal/tracker"
)

type Receipt struct {
	URL            string `json:"url"`
	SHA256         string `json:"sha256,omitempty"`
	MetadataSHA256 string `json:"metadata_sha256,omitempty"`
	Truncated      bool   `json:"truncated,omitempty"`
	Error          string `json:"error,omitempty"`
}

var publicRepo = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)
var fullRevision = regexp.MustCompile(`^[a-f0-9]{40}$`)
var noticeID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func TrackerDocuments(r io.Reader) ([]Task, []Document, error) {
	var record struct {
		tracker.Ticket
		Commit   string `json:"commit_sha"`
		Artifact string `json:"artifact_sha256"`
	}
	dec := json.NewDecoder(r)
	if err := dec.Decode(&record); err != nil {
		return nil, nil, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, nil, fmt.Errorf("expected a single tracker ticket")
	}
	ticket := record.Ticket
	product := cmp.Or(strings.TrimSpace(ticket.Product), strings.TrimSpace(ticket.Component))
	if strings.TrimSpace(ticket.ID) == "" || strings.TrimSpace(ticket.Vulnerability) == "" || product == "" {
		return nil, nil, fmt.Errorf("ticket requires id, vulnerability and product or component")
	}
	if record.Commit != "" && !fullRevision.MatchString(record.Commit) {
		return nil, nil, fmt.Errorf("invalid commit_sha")
	}
	if record.Artifact != "" {
		if _, err := digest(record.Artifact); err != nil {
			return nil, nil, err
		}
	}
	task := Task{ID: ticket.ID, CVE: ticket.Vulnerability, Repo: ticket.Repo, Revision: record.Commit}
	task.Metadata.Artifact = record.Artifact
	task.localScope = product
	if ref := cmp.Or(record.Commit, strings.TrimSpace(ticket.Release)); ref != "" {
		task.localScope += "@" + ref
	}
	task.localScope += " " + ticket.Vulnerability
	facts := tracker.Ticket{Product: ticket.Product, Component: ticket.Component, Release: ticket.Release, Module: ticket.Module, Package: ticket.Package, Version: ticket.Version, Vulnerability: ticket.Vulnerability}
	data, err := json.Marshal(facts)
	if err != nil {
		return nil, nil, err
	}
	origin := &Origin{"tracker", "reported"}
	docs := []Document{{origin, task.ID, task.scope(), "ticket", string(data)}}
	for _, part := range []struct{ name, value string }{{"summary", ticket.Summary}, {"description", ticket.Description}} {
		if strings.TrimSpace(part.value) != "" {
			docs = append(docs, Document{origin, task.ID, task.scope(), part.name, knownOutcome.ReplaceAllString(part.value, "[masked]")})
		}
	}
	return []Task{task}, docs, nil
}

func ReadPublicTickets(r io.Reader, language, id string) ([]Task, error) {
	var tickets []Task
	seen := map[string]bool{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, 1<<20)
	for n := 1; scanner.Scan(); n++ {
		var t Task
		if err := json.Unmarshal(scanner.Bytes(), &t); err != nil {
			return nil, fmt.Errorf("ticket line %d: %w", n, err)
		}
		if id != "" && t.ID != id || language != "" && !strings.EqualFold(language, t.Metadata.Language) {
			continue
		}
		if strings.TrimSpace(t.ID) == "" || seen[t.ID] || !publicRepo.MatchString(t.Repo) || !fullRevision.MatchString(t.Revision) || !noticeID.MatchString(t.CVE) {
			return nil, fmt.Errorf("ticket line %d: require unique task_id, public GitHub repo_url, full commit_sha and cve_id", n)
		}
		seen[t.ID] = true
		t.Truth, t.Category = "", ""
		tickets = append(tickets, t)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(tickets) == 0 {
		return nil, fmt.Errorf("no matching tickets")
	}
	return tickets, nil
}

type reportedProduct struct {
	Vendor  string `json:"vendor,omitempty"`
	Product string `json:"product,omitempty"`
	Package string `json:"packageName,omitempty"`
}

func noticeText(raw []byte, id string) (string, string, error) {
	var record struct {
		Metadata struct {
			ID    string `json:"cveId"`
			State string `json:"state"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA struct {
				Descriptions []struct{ Lang, Value string }
				Title        string
				Affected     []reportedProduct
			}
		}
	}
	if json.Unmarshal(raw, &record) != nil || record.Metadata.ID != id || record.Metadata.State != "PUBLISHED" {
		return "", "", fmt.Errorf("missing or mismatched published notice")
	}
	cna := record.Containers.CNA
	description := ""
	for _, d := range cna.Descriptions {
		if (d.Lang == "en" || strings.HasPrefix(d.Lang, "en-")) && strings.TrimSpace(d.Value) != "" {
			description = d.Value
			break
		}
	}
	if description == "" {
		return "", "", fmt.Errorf("missing English description")
	}
	var products []reportedProduct
	seen := map[reportedProduct]bool{}
	for _, p := range cna.Affected {
		if (p.Product != "" || p.Package != "") && !seen[p] {
			products = append(products, p)
			seen[p] = true
		}
	}
	if len(products) == 0 && cna.Title == "" {
		return description, "", nil
	}
	details, err := json.Marshal(struct {
		Title    string            `json:"title,omitempty"`
		Products []reportedProduct `json:"products_in_notice,omitempty"`
	}{cna.Title, products})
	return description, string(details), err
}

type publication struct {
	Receipt
	text     string
	metadata string
	id       string
}

func (p *publication) fetch(ctx context.Context, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if len(raw) > limit || !utf8.Valid(raw) || len(strings.TrimSpace(string(raw))) == 0 {
		return fmt.Errorf("empty, oversized or non-UTF-8 document")
	}
	text, meta, err := noticeText(raw, p.id)
	if err != nil {
		return err
	}
	p.metadata = meta
	const preview = 32 << 10
	if len(text) > preview {
		text = strings.ToValidUTF8(text[:preview], "") + "\n[Document truncated]"
		p.Truncated = true
	}
	p.text = text
	p.SHA256 = hashBytes([]byte(text))
	if len(p.metadata) > preview {
		p.metadata = ""
		p.Truncated = true
	}
	if p.metadata != "" {
		p.MetadataSHA256 = hashBytes([]byte(p.metadata))
	}
	return nil
}

func TicketDocuments(tickets []Task) []Document {
	docs := make([]Document, 0, len(tickets))
	for _, t := range tickets {
		docs = append(docs, Document{&Origin{"input", "reported"}, t.ID, t.scope(), "ticket", t.scope()})
	}
	return docs
}

type PublicNotices struct {
	Workers   int
	Transport http.RoundTripper
	Receipts  []Receipt
}

func (src *PublicNotices) Facts(tickets []Task) ([]Document, error) {
	transport, workers := src.Transport, src.Workers
	ctx := context.Background()
	if workers < 1 {
		return nil, fmt.Errorf("positive worker count required")
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cache := map[string]*publication{}
	var jobs []*publication
	for _, t := range tickets {
		if cache[t.CVE] == nil {
			p := &publication{Receipt: Receipt{URL: "https://cveawg.mitre.org/api/cve/" + t.CVE}, id: t.CVE}
			cache[t.CVE] = p
			jobs = append(jobs, p)
		}
	}
	var wg sync.WaitGroup
	queue := make(chan *publication)
	for range min(workers, len(jobs)) {
		wg.Go(func() {
			for p := range queue {
				if err := p.fetch(ctx, client); err != nil {
					p.Error = err.Error()
				}
			}
		})
	}
	for _, p := range jobs {
		queue <- p
	}
	close(queue)
	wg.Wait()
	src.Receipts = nil
	for _, p := range jobs {
		src.Receipts = append(src.Receipts, p.Receipt)
	}
	var docs []Document
	for _, t := range tickets {
		p := cache[t.CVE]
		if p.Error == "" {
			docs = append(docs, noticeDocuments(t, "cve", p.text, p.metadata)...)
		}
	}
	return docs, nil
}
