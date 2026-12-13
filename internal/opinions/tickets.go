package opinions

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type ticket struct {
	ID       string `json:"task_id"`
	Product  string `json:"repo_url"`
	Revision string `json:"commit_sha"`
	Notice   string `json:"cve_id"`
	Metadata struct {
		Language string `json:"language"`
	} `json:"metadata"`
}

type Receipt struct {
	URL       string `json:"url"`
	SHA256    string `json:"sha256,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
}

var publicRepo = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)
var fullRevision = regexp.MustCompile(`^[a-f0-9]{40}$`)
var noticeID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func readTickets(r io.Reader, language string) ([]ticket, error) {
	var tickets []ticket
	seen := map[string]bool{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, 1<<20)
	for n := 1; scanner.Scan(); n++ {
		var t ticket
		if err := json.Unmarshal(scanner.Bytes(), &t); err != nil {
			return nil, fmt.Errorf("ticket line %d: %w", n, err)
		}
		if language != "" && !strings.EqualFold(language, t.Metadata.Language) {
			continue
		}
		if strings.TrimSpace(t.ID) == "" || seen[t.ID] || !publicRepo.MatchString(t.Product) || !fullRevision.MatchString(t.Revision) || !noticeID.MatchString(t.Notice) {
			return nil, fmt.Errorf("ticket line %d: require unique task_id, public GitHub repo_url, full commit_sha and cve_id", n)
		}
		seen[t.ID] = true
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

func (t ticket) urls() (string, string) {
	return "https://cveawg.mitre.org/api/cve/" + t.Notice, "https://raw.githubusercontent.com/" + strings.TrimPrefix(t.Product, "https://github.com/") + "/" + t.Revision + "/README.md"
}

func noticeText(raw []byte, id string) (string, error) {
	var record struct {
		Metadata struct {
			ID    string `json:"cveId"`
			State string `json:"state"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA struct {
				Descriptions []struct{ Lang, Value string }
			}
		}
	}
	if json.Unmarshal(raw, &record) != nil || record.Metadata.ID != id || record.Metadata.State != "PUBLISHED" {
		return "", fmt.Errorf("missing or mismatched published notice")
	}
	for _, d := range record.Containers.CNA.Descriptions {
		if (d.Lang == "en" || strings.HasPrefix(d.Lang, "en-")) && strings.TrimSpace(d.Value) != "" {
			return d.Value, nil
		}
	}
	return "", fmt.Errorf("missing English description")
}

type publication struct {
	Receipt
	text      string
	id        string
	alternate string
}

func (p *publication) fetch(ctx context.Context, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return err
	}
	if req.URL.Host == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github.raw+json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound && p.alternate != "" {
		resp.Body.Close()
		p.URL, p.alternate = p.alternate, ""
		return p.fetch(ctx, client)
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
	text := string(raw)
	if p.id != "" {
		text, err = noticeText(raw, p.id)
		if err != nil {
			return err
		}
	}
	const preview = 32 << 10
	if len(text) > preview {
		text = strings.ToValidUTF8(text[:preview], "") + "\n[Document truncated]"
		p.Truncated = true
	}
	p.text = text
	p.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
	return nil
}

func PublicDocuments(ctx context.Context, r io.Reader, language string, workers int, transport http.RoundTripper) ([]Document, []Receipt, error) {
	tickets, err := readTickets(r, language)
	if err != nil {
		return nil, nil, err
	}
	if workers < 1 {
		return nil, nil, fmt.Errorf("positive worker count required")
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cache := map[string]*publication{}
	var jobs []*publication
	for _, t := range tickets {
		notice, readme := t.urls()
		alternate := "https://api.github.com/repos/" + strings.TrimPrefix(t.Product, "https://github.com/") + "/readme?ref=" + t.Revision
		for _, p := range []*publication{
			{Receipt: Receipt{URL: notice}, id: t.Notice},
			{Receipt: Receipt{URL: readme}, alternate: alternate},
		} {
			if cache[p.URL] == nil {
				cache[p.URL] = p
				jobs = append(jobs, p)
			}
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
	var receipts []Receipt
	for _, p := range jobs {
		receipts = append(receipts, p.Receipt)
	}
	var docs []Document
	for _, t := range tickets {
		scope := t.Product + "@" + t.Revision + " " + t.Notice
		notice, readme := t.urls()
		docs = append(docs, Document{t.ID, scope, "ticket", scope})
		for _, src := range []struct{ name, url string }{{"notice", notice}, {"readme", readme}} {
			if p := cache[src.url]; p.Error == "" {
				docs = append(docs, Document{t.ID, scope, src.name, p.text})
			}
		}
	}
	return docs, receipts, ctx.Err()
}
