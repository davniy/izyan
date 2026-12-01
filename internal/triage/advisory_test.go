package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type coreFactsRoundTripper func(*http.Request) (*http.Response, error)

func (f coreFactsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func coreFactsJSONResponse(status int, body string) *http.Response {
	statusText := fmt.Sprintf("%d OK", status)
	if status != http.StatusOK {
		statusText = fmt.Sprintf("%d status", status)
	}
	return &http.Response{
		StatusCode: status,
		Status:     statusText,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func coreFactsAdvisoryID(req *http.Request) string {
	const prefix = "/v1/vulns/"
	path := req.URL.Path
	if idx := strings.LastIndex(path, prefix); idx >= 0 {
		return path[idx+len(prefix):]
	}
	return filepath.Base(path)
}

type coreFactsRequestLog struct {
	mu  sync.Mutex
	ids []string
}

func (l *coreFactsRequestLog) add(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ids = append(l.ids, id)
}

func (l *coreFactsRequestLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.ids...)
}

// coreFactsRewriteTransport sends the hard-coded api.osv.dev requests to an
// httptest server so the loader can be tested over a real HTTP round trip.
type coreFactsRewriteTransport struct {
	base *url.URL
}

func (t coreFactsRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = t.base.Scheme
	clone.URL.Host = t.base.Host
	clone.Host = t.base.Host
	return http.DefaultTransport.RoundTrip(clone)
}

func coreFactsServerClient(t *testing.T, docs map[string]string, status map[string]int, log *coreFactsRequestLog) *http.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := coreFactsAdvisoryID(r)
		if log != nil {
			log.add(id)
		}
		body, ok := docs[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if code := status[id]; code != 0 && code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse httptest URL: %v", err)
	}
	return &http.Client{Transport: coreFactsRewriteTransport{base: base}}
}

func coreFactsPackageByName(t *testing.T, pkgs []AffectedPackage, name string) AffectedPackage {
	t.Helper()
	for _, p := range pkgs {
		if p.Package == name {
			return p
		}
	}
	t.Fatalf("affected package %q not found in %+v", name, pkgs)
	return AffectedPackage{}
}

func coreFactsGoRecord(id, pkg string, symbols ...string) string {
	syms, _ := json.Marshal(symbols)
	return fmt.Sprintf(`{
  "id": %q,
  "affected": [
    {"package": {"ecosystem": "Go", "name": %q},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}],
     "ecosystem_specific": {"imports": [{"path": %q, "symbols": %s}]}}
  ]
}`, id, pkg, pkg, syms)
}

func TestLoadAdvisoryAliasMerge(t *testing.T) {
	docs := map[string]string{
		"CVE-2024-1111": `{
  "id": "CVE-2024-1111",
  "aliases": ["GO-2024-2222", "GHSA-1111-2222-3333", "GHSA-9999-8888-7777", "not-an-alias"],
  "summary": "primary summary",
  "details": "",
  "affected": [
    {"package": {"ecosystem": "Go", "name": "example.com/lib"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
     "ecosystem_specific": {"imports": [{"path": "example.com/lib", "symbols": ["Vulnerable"]}]}},
    {"package": {"ecosystem": "npm", "name": "left-pad"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}
  ],
  "references": [
    {"type": "ADVISORY", "url": "https://example.test/a"},
    {"type": "WEB", "url": "https://example.test/b"}
  ]
}`,
		"GO-2024-2222": `{
  "id": "GO-2024-2222",
  "aliases": ["CVE-2024-1111", "GHSA-zzzz-yyyy-xxxx"],
  "summary": "",
  "details": "merged alias details",
  "affected": [
    {"package": {"ecosystem": "Go", "name": "example.com/lib"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]},
    {"package": {"ecosystem": "Go", "name": "example.com/lib"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.3.0"}, {"fixed": "1.4.0"}]}]},
    {"package": {"ecosystem": "Go", "name": "example.com/other"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}
  ],
  "references": [
    {"type": "WEB", "url": "https://example.test/b"},
    {"type": "WEB", "url": "https://example.test/c"}
  ]
}`,
		"GHSA-1111-2222-3333": `{
  "id": "GHSA-1111-2222-3333",
  "details": "second alias details",
  "affected": [
    {"package": {"ecosystem": "Go", "name": "example.com/ghsa"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}
  ],
  "references": [
    {"type": "WEB", "url": "https://example.test/c"},
    {"type": "WEB", "url": "https://example.test/d"}
  ]
}`,
		"GHSA-9999-8888-7777": `{
  "id": "GHSA-9999-8888-7777",
  "details": "must not be fetched",
  "affected": [
    {"package": {"ecosystem": "Go", "name": "example.com/unfetched"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}
  ]
}`,
	}
	var requests []string
	client := &http.Client{Transport: coreFactsRoundTripper(func(req *http.Request) (*http.Response, error) {
		id := coreFactsAdvisoryID(req)
		requests = append(requests, id)
		body, ok := docs[id]
		if !ok {
			return coreFactsJSONResponse(http.StatusNotFound, `{}`), nil
		}
		return coreFactsJSONResponse(http.StatusOK, body), nil
	})}

	adv, err := LoadAdvisory(context.Background(), client, "CVE-2024-1111", "")
	if err != nil {
		t.Fatalf("LoadAdvisory: %v", err)
	}
	wantRequests := []string{"CVE-2024-1111", "GO-2024-2222", "GHSA-1111-2222-3333"}
	if strings.Join(requests, ",") != strings.Join(wantRequests, ",") {
		t.Fatalf("requests = %v, want %v", requests, wantRequests)
	}
	if adv.SchemaVersion != AdvisorySchemaVersion {
		t.Fatalf("schema = %q", adv.SchemaVersion)
	}
	if adv.ID != "CVE-2024-1111" {
		t.Fatalf("id = %q", adv.ID)
	}
	if adv.Summary != "primary summary" {
		t.Fatalf("summary = %q", adv.Summary)
	}
	if adv.Details != "merged alias details" {
		t.Fatalf("details = %q", adv.Details)
	}
	for _, alias := range []string{"GO-2024-2222", "GHSA-1111-2222-3333", "GHSA-9999-8888-7777", "GHSA-zzzz-yyyy-xxxx"} {
		if !coreFactsContains(adv.Aliases, alias) {
			t.Errorf("aliases %v do not contain %q", adv.Aliases, alias)
		}
	}
	if coreFactsContains(adv.Aliases, "CVE-2024-1111") {
		t.Errorf("aliases must not contain the advisory id: %v", adv.Aliases)
	}
	for _, p := range adv.Affected {
		if p.Ecosystem != "Go" {
			t.Fatalf("non-Go affected entry survived: %+v", p)
		}
	}
	if len(adv.Affected) != 3 {
		t.Fatalf("affected = %d entries (%+v), want 3 merged packages", len(adv.Affected), adv.Affected)
	}
	libEntries := 0
	for _, p := range adv.Affected {
		if p.Package == "example.com/lib" {
			libEntries++
		}
	}
	// The primary record and its alias name the same package: that is one
	// entry whose ranges, versions and metadata are the union.
	if libEntries != 1 {
		t.Fatalf("example.com/lib entries = %d, want 1 (same package merged)", libEntries)
	}
	lib := coreFactsPackageByName(t, adv.Affected, "example.com/lib")
	if len(lib.Intervals) != 2 {
		t.Fatalf("example.com/lib intervals = %+v, want both records' ranges", lib.Intervals)
	}
	if !coreFactsContains(lib.Symbols, "Vulnerable") || !coreFactsContains(lib.ImportPaths, "example.com/lib") {
		t.Fatalf("example.com/lib metadata = %+v, want the import facts", lib)
	}
	if lib.Source != "" {
		t.Fatalf("example.com/lib source = %q, want empty across the primary and alias records", lib.Source)
	}
	if coreFactsPackageNamed(adv.Affected, "example.com/unfetched") {
		t.Fatalf("third alias was fetched: %+v", adv.Affected)
	}
	wantRefs := []string{
		"https://example.test/a",
		"https://example.test/b",
		"https://example.test/c",
		"https://example.test/d",
	}
	var gotRefs []string
	for _, ref := range adv.References {
		gotRefs = append(gotRefs, ref.URL)
	}
	if strings.Join(gotRefs, ",") != strings.Join(wantRefs, ",") {
		t.Fatalf("references = %v, want %v", gotRefs, wantRefs)
	}
}

func TestLoadAdvisoryCache(t *testing.T) {
	t.Run("seeded cache avoids network", func(t *testing.T) {
		dir := t.TempDir()
		cachePath := filepath.Join(dir, "advisory", "GO-2020-0001.v3.json")
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
			t.Fatal(err)
		}
		body := `{"schema_version":"advisory.v1","id":"GO-2020-0001","summary":"cached summary","details":"cached details"}`
		if err := os.WriteFile(cachePath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		calls := 0
		client := &http.Client{Transport: coreFactsRoundTripper(func(*http.Request) (*http.Response, error) {
			calls++
			return nil, fmt.Errorf("network disabled")
		})}
		adv, err := LoadAdvisory(context.Background(), client, "GO-2020-0001", dir)
		if err != nil {
			t.Fatalf("LoadAdvisory: %v", err)
		}
		if calls != 0 {
			t.Fatalf("network calls = %d, want 0", calls)
		}
		if adv.Details != "cached details" || adv.ID != "GO-2020-0001" {
			t.Fatalf("cached advisory = %+v", adv)
		}
	})

	t.Run("legacy cache folds same-package entries", func(t *testing.T) {
		dir := t.TempDir()
		cachePath := filepath.Join(dir, "advisory", "GO-2020-0002.v3.json")
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
			t.Fatal(err)
		}
		// A v3 cache written before assembly folded same-package entries.
		body, err := json.Marshal(Advisory{
			SchemaVersion: AdvisorySchemaVersion,
			ID:            "GO-2020-0002",
			Affected: []AffectedPackage{
				{Ecosystem: "Go", Package: "example.com/lib", Source: "GO-2020-0002",
					Intervals: []VersionInterval{{Introduced: "0", Fixed: "1.2.0"}},
					Symbols:   []string{"Alpha"}},
				{Ecosystem: "Go", Package: "example.com/lib", Source: "GO-2020-0002",
					Intervals: []VersionInterval{{Introduced: "2.0.0", Fixed: "2.1.0"}},
					Symbols:   []string{"Beta"}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cachePath, body, 0o644); err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: coreFactsRoundTripper(func(*http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("network disabled")
		})}
		adv, err := LoadAdvisory(context.Background(), client, "GO-2020-0002", dir)
		if err != nil {
			t.Fatalf("LoadAdvisory: %v", err)
		}
		if got := advisoryEntryCount(adv); got != 1 {
			t.Fatalf("cached entries = %d (%+v), want one merged package", got, adv.Affected)
		}
		p := adv.GoPackages()[0]
		if len(p.Intervals) != 2 || strings.Join(p.Symbols, ",") != "Alpha,Beta" || p.Source != "GO-2020-0002" {
			t.Fatalf("merged cached entry = %+v, want both ranges and symbols with the shared source", p)
		}
	})

	t.Run("cache without path symbols leaves attribution empty", func(t *testing.T) {
		dir := t.TempDir()
		cachePath := filepath.Join(dir, "advisory", "GO-2020-0003.v3.json")
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
			t.Fatal(err)
		}
		// A v3 cache written before per-path attribution held only the
		// entry-level symbol union; reading it must not invent path facts.
		body, err := json.Marshal(Advisory{
			SchemaVersion: AdvisorySchemaVersion,
			ID:            "GO-2020-0003",
			Affected: []AffectedPackage{{
				Ecosystem:   "Go",
				Package:     "example.com/lib",
				ImportPaths: []string{"example.com/lib/a"},
				Symbols:     []string{"Alpha"},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cachePath, body, 0o644); err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: coreFactsRoundTripper(func(*http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("network disabled")
		})}
		adv, err := LoadAdvisory(context.Background(), client, "GO-2020-0003", dir)
		if err != nil {
			t.Fatalf("LoadAdvisory: %v", err)
		}
		p := adv.GoPackages()[0]
		if len(p.PathSymbols) != 0 {
			t.Fatalf("path symbols = %+v, want no attribution from a legacy cache", p.PathSymbols)
		}
		if strings.Join(p.Symbols, ",") != "Alpha" {
			t.Fatalf("symbols = %v, want the entry-level union kept", p.Symbols)
		}
	})

	t.Run("writes capped cache and reloads it", func(t *testing.T) {
		var affected []any
		for i := range 60 {
			affected = append(affected, map[string]any{
				"package": map[string]any{"ecosystem": "Go", "name": fmt.Sprintf("example.com/m%02d", i)},
				"ranges": []any{map[string]any{
					"type":   "SEMVER",
					"events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "1.0.0"}},
				}},
			})
		}
		var refs []any
		for i := range 60 {
			refs = append(refs, map[string]any{"type": "WEB", "url": fmt.Sprintf("https://example.test/r/%02d", i)})
		}
		doc, err := json.Marshal(map[string]any{
			"id":         "CVE-2024-9999",
			"summary":    "cap test",
			"details":    strings.Repeat("x", advisoryMaxDetails+4096),
			"affected":   affected,
			"references": refs,
		})
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		client := &http.Client{Transport: coreFactsRoundTripper(func(*http.Request) (*http.Response, error) {
			calls++
			return coreFactsJSONResponse(http.StatusOK, string(doc)), nil
		})}
		cacheDir := t.TempDir()
		adv, err := LoadAdvisory(context.Background(), client, "CVE-2024-9999", cacheDir)
		if err != nil {
			t.Fatalf("LoadAdvisory: %v", err)
		}
		if calls != 1 {
			t.Fatalf("network calls = %d, want 1", calls)
		}
		if got := len(adv.Details); got != advisoryMaxDetails {
			t.Fatalf("details bytes = %d, want %d", got, advisoryMaxDetails)
		}
		if got := len(adv.References); got != advisoryMaxRefs {
			t.Fatalf("references = %d, want %d", got, advisoryMaxRefs)
		}
		if got := len(adv.Affected); got != advisoryMaxAffected {
			t.Fatalf("affected = %d, want %d", got, advisoryMaxAffected)
		}
		cachePath := filepath.Join(cacheDir, "advisory", "CVE-2024-9999.v3.json")
		if _, err := os.Stat(cachePath); err != nil {
			t.Fatalf("cache file: %v", err)
		}
		failing := &http.Client{Transport: coreFactsRoundTripper(func(*http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("network disabled")
		})}
		again, err := LoadAdvisory(context.Background(), failing, "CVE-2024-9999", cacheDir)
		if err != nil {
			t.Fatalf("cached LoadAdvisory: %v", err)
		}
		if again.SchemaVersion != AdvisorySchemaVersion || len(again.Affected) != advisoryMaxAffected {
			t.Fatalf("cached advisory = %+v", again)
		}
	})

	t.Run("non-200 is an error with status", func(t *testing.T) {
		client := &http.Client{Transport: coreFactsRoundTripper(func(*http.Request) (*http.Response, error) {
			return coreFactsJSONResponse(http.StatusNotFound, `{}`), nil
		})}
		_, err := LoadAdvisory(context.Background(), client, "CVE-2024-404", t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "404") {
			t.Fatalf("err = %v, want a 404 status error", err)
		}
	})
}

// TestLoadAdvisoryIdentifiers covers ordered candidate resolution. Only a
// primary 404 advances; every other failure stops the lookup, and a cached
// candidate keeps its requested id.
func TestLoadAdvisoryIdentifiers(t *testing.T) {
	t.Run("mixed separators resolve in order and stop at the first success", func(t *testing.T) {
		docs := map[string]string{
			"GO-known": coreFactsGoRecord("GO-known", "example.com/list", "Vuln"),
		}
		log := &coreFactsRequestLog{}
		client := coreFactsServerClient(t, docs, nil, log)
		raw := "CVE-unknown,\n\tGO-known  GHSA-aaaa-bbbb-cccc"
		adv, err := LoadAdvisory(context.Background(), client, raw, "")
		if err != nil {
			t.Fatalf("LoadAdvisory: %v", err)
		}
		wantRequests := []string{"CVE-unknown", "GO-known"}
		if got := log.snapshot(); strings.Join(got, ",") != strings.Join(wantRequests, ",") {
			t.Fatalf("requests = %v, want the first success to stop the list: %v", got, wantRequests)
		}
		if adv.ID != "GO-known" {
			t.Fatalf("advisory id = %q, want the resolved candidate", adv.ID)
		}
		if coreFactsContains(adv.Aliases, "CVE-unknown") {
			t.Fatalf("an unsuccessful candidate was recorded as an alias: %v", adv.Aliases)
		}
		wantTokens := []string{"CVE-unknown", "GO-known", "GHSA-aaaa-bbbb-cccc"}
		if got := ParseAdvisoryIdentifiers(raw); strings.Join(got, ",") != strings.Join(wantTokens, ",") {
			t.Fatalf("ParseAdvisoryIdentifiers(%q) = %v, want %v", raw, got, wantTokens)
		}
		if got := ParseAdvisoryIdentifiers(" GO-1,\tCVE-2 ,, GO-1 \n"); strings.Join(got, ",") != "GO-1,CVE-2,GO-1" {
			t.Fatalf("ParseAdvisoryIdentifiers kept the wrong tokens: %v", got)
		}
	})

	t.Run("document id differing from the candidate is an alias", func(t *testing.T) {
		docs := map[string]string{
			"GO-2024-7003": `{"id":"GO-doc-7003","summary":"aliased record"}`,
		}
		client := coreFactsServerClient(t, docs, nil, nil)
		adv, err := LoadAdvisory(context.Background(), client, "GO-2024-7003", "")
		if err != nil {
			t.Fatalf("LoadAdvisory: %v", err)
		}
		if adv.ID != "GO-2024-7003" {
			t.Fatalf("advisory id = %q, want the requested candidate", adv.ID)
		}
		if !coreFactsContains(adv.Aliases, "GO-doc-7003") {
			t.Fatalf("document id is not retained as an alias: %v", adv.Aliases)
		}
	})

	t.Run("all misses return the first 404", func(t *testing.T) {
		log := &coreFactsRequestLog{}
		client := coreFactsServerClient(t, map[string]string{}, nil, log)
		_, err := LoadAdvisory(context.Background(), client, "CVE-2024-7010 CVE-2024-7011,GO-2024-7012", "")
		if err == nil {
			t.Fatal("LoadAdvisory resolved a list where every candidate is missing")
		}
		wantRequests := []string{"CVE-2024-7010", "CVE-2024-7011", "GO-2024-7012"}
		if got := log.snapshot(); strings.Join(got, ",") != strings.Join(wantRequests, ",") {
			t.Fatalf("requests = %v, want every candidate tried: %v", got, wantRequests)
		}
		var httpErr *osvHTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusNotFound {
			t.Fatalf("error = %v, want a typed 404", err)
		}
		if !strings.Contains(err.Error(), "CVE-2024-7010") {
			t.Fatalf("error = %v, want the first identifier's error", err)
		}
	})

	t.Run("a later 404 then 500 stops immediately", func(t *testing.T) {
		docs := map[string]string{"GO-2024-7020": coreFactsGoRecord("GO-2024-7020", "example.com/ok", "Vuln")}
		status := map[string]int{"GO-2024-7020": http.StatusInternalServerError}
		log := &coreFactsRequestLog{}
		client := coreFactsServerClient(t, docs, status, log)
		_, err := LoadAdvisory(context.Background(), client, "CVE-2024-7020,GO-2024-7020,GO-2024-7021", "")
		if err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatalf("err = %v, want the 500 to stop the lookup", err)
		}
		wantRequests := []string{"CVE-2024-7020", "GO-2024-7020"}
		if got := log.snapshot(); strings.Join(got, ",") != strings.Join(wantRequests, ",") {
			t.Fatalf("requests = %v, want no request after the 500: %v", got, wantRequests)
		}
	})

	t.Run("a later decode failure stops immediately", func(t *testing.T) {
		docs := map[string]string{
			"GO-2024-7030": "{not json",
			"GO-2024-7031": coreFactsGoRecord("GO-2024-7031", "example.com/ok", "Vuln"),
		}
		log := &coreFactsRequestLog{}
		client := coreFactsServerClient(t, docs, nil, log)
		_, err := LoadAdvisory(context.Background(), client, "CVE-2024-7030,GO-2024-7030,GO-2024-7031", "")
		if err == nil || !strings.Contains(err.Error(), "decode") {
			t.Fatalf("err = %v, want the decode failure to stop the lookup", err)
		}
		wantRequests := []string{"CVE-2024-7030", "GO-2024-7030"}
		if got := log.snapshot(); strings.Join(got, ",") != strings.Join(wantRequests, ",") {
			t.Fatalf("requests = %v, want no request after the decode failure: %v", got, wantRequests)
		}
	})

	t.Run("cached candidate keeps its requested id", func(t *testing.T) {
		cacheDir := t.TempDir()
		cachePath := filepath.Join(cacheDir, "advisory", "GO-2024-7040.v3.json")
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cachePath, []byte(`{"schema_version":"advisory.v1","id":"GO-doc-7040","summary":"cached"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		log := &coreFactsRequestLog{}
		client := coreFactsServerClient(t, map[string]string{}, nil, log)
		adv, err := LoadAdvisory(context.Background(), client, "CVE-2024-7040,GO-2024-7040", cacheDir)
		if err != nil {
			t.Fatalf("LoadAdvisory: %v", err)
		}
		if got := log.snapshot(); strings.Join(got, ",") != "CVE-2024-7040" {
			t.Fatalf("requests = %v, want only the missing first candidate", got)
		}
		if adv.ID != "GO-2024-7040" {
			t.Fatalf("advisory id = %q, want the cached candidate", adv.ID)
		}
		if !coreFactsContains(adv.Aliases, "GO-doc-7040") {
			t.Fatalf("cached document id is not retained as an alias: %v", adv.Aliases)
		}
	})

	t.Run("separator-only input keeps the empty-id error", func(t *testing.T) {
		_, err := LoadAdvisory(context.Background(), nil, " ,\t ", "")
		if err == nil || !strings.Contains(err.Error(), "id is empty") {
			t.Fatalf("err = %v, want the existing empty-id error", err)
		}
		if got := ParseAdvisoryIdentifiers(" ,\t "); len(got) != 0 {
			t.Fatalf("ParseAdvisoryIdentifiers = %v, want no tokens", got)
		}
	})
}

func coreFactsContains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func TestAdvisoryAliasDedupeKeepsLastAffected(t *testing.T) {
	docs := map[string]string{
		"CVE-2024-3333": `{
  "id": "CVE-2024-3333",
  "aliases": ["GO-2024-4444"],
  "summary": "last affected merge",
  "affected": [
    {"package": {"ecosystem": "Go", "name": "example.com/last"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.3.0"}]}],
     "ecosystem_specific": {"imports": [{"path": "example.com/last", "symbols": ["LastVuln"]}]}}
  ]
}`,
		"GO-2024-4444": `{
  "id": "GO-2024-4444",
  "aliases": ["CVE-2024-3333"],
  "affected": [
    {"package": {"ecosystem": "Go", "name": "example.com/last"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.3.0"}]}],
     "versions": ["1.0.0", "1.2.0"],
     "ecosystem_specific": {"imports": [{"path": "example.com/last", "symbols": ["LastVuln"]}]}}
  ]
}`,
	}
	client := &http.Client{Transport: coreFactsRoundTripper(func(req *http.Request) (*http.Response, error) {
		body, ok := docs[coreFactsAdvisoryID(req)]
		if !ok {
			return coreFactsJSONResponse(http.StatusNotFound, `{}`), nil
		}
		return coreFactsJSONResponse(http.StatusOK, body), nil
	})}
	adv, err := LoadAdvisory(context.Background(), client, "CVE-2024-3333", "")
	if err != nil {
		t.Fatalf("LoadAdvisory: %v", err)
	}
	if len(adv.Affected) != 1 {
		t.Fatalf("affected = %+v, want one merged entry", adv.Affected)
	}
	p := adv.Affected[0]
	wantIntervals := []VersionInterval{{Introduced: "1.0.0", LastAffected: "1.3.0"}}
	if len(p.Intervals) != 1 || p.Intervals[0] != wantIntervals[0] {
		t.Fatalf("intervals = %+v, want %+v", p.Intervals, wantIntervals)
	}
	if p.Intervals[0].Fixed != "" {
		t.Fatalf("last_affected interval gained a fixed bound: %+v", p.Intervals[0])
	}
	for _, want := range []string{"1.0.0", "1.2.0"} {
		if !coreFactsContains(p.Versions, want) {
			t.Errorf("versions %v do not contain %q", p.Versions, want)
		}
	}
	if got := ClassifyVersion(adv, "example.com/last", "v1.3.0"); got != VersionAffected {
		t.Errorf("v1.3.0 = %s, want affected (inclusive last_affected)", got)
	}
	if got := ClassifyVersion(adv, "example.com/last", "v1.3.1"); got != VersionNotAffected {
		t.Errorf("v1.3.1 = %s, want not_affected", got)
	}
}

func TestAdvisorySamePackageEntriesMerge(t *testing.T) {
	record := func(id string, entries ...osvAffected) advisoryDocument {
		return advisoryDocument{source: id, doc: &osvDocument{ID: id, Affected: entries}}
	}
	vulnlib := func(introduced, fixed, path string, symbols ...string) osvAffected {
		return osvAffected{
			Package: osvPackage{Ecosystem: "Go", Name: "example.com/vulnlib"},
			Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: introduced}, {Fixed: fixed}}}},
			EcosystemSpecific: osvEcosystemSpecific{Imports: []osvImport{{
				Path: path, Symbols: symbols,
			}}},
		}
	}

	// Two records list the same package with disjoint ranges and different
	// symbols. The advisory must carry one entry at the first record's
	// position whose intervals, symbols and import paths are the unions.
	adv := mergeAdvisories("CVE-2024-7001",
		[]advisoryDocument{record("CVE-2024-7001",
			vulnlib("0", "1.2.0", "example.com/vulnlib/alpha", "Alpha"))},
		[]advisoryDocument{record("GO-2024-7001",
			vulnlib("2.0.0", "2.1.0", "example.com/vulnlib/beta", "Beta"))},
	)
	pkgs := adv.GoPackages()
	if len(pkgs) != 1 {
		t.Fatalf("entries = %+v, want one merged entry", pkgs)
	}
	p := pkgs[0]
	wantIntervals := []VersionInterval{
		{Introduced: "0", Fixed: "1.2.0"},
		{Introduced: "2.0.0", Fixed: "2.1.0"},
	}
	if len(p.Intervals) != len(wantIntervals) || p.Intervals[0] != wantIntervals[0] || p.Intervals[1] != wantIntervals[1] {
		t.Fatalf("intervals = %+v, want %+v in record order", p.Intervals, wantIntervals)
	}
	if got := strings.Join(p.Symbols, ","); got != "Alpha,Beta" {
		t.Fatalf("symbols = %v, want Alpha,Beta", p.Symbols)
	}
	if got := strings.Join(p.ImportPaths, ","); got != "example.com/vulnlib/alpha,example.com/vulnlib/beta" {
		t.Fatalf("import paths = %v, want both record paths", p.ImportPaths)
	}
	if p.Source != "" {
		t.Fatalf("source = %q, want empty when the records differ", p.Source)
	}
	for version, want := range map[string]VersionStatus{
		"v1.0.0": VersionAffected,
		"v1.5.0": VersionNotAffected,
		"v2.0.5": VersionAffected,
	} {
		if got := classifyPackageVersion(p, version); got != want {
			t.Errorf("classifyPackageVersion(%s) = %s, want %s", version, got, want)
		}
	}
	if got := ClassifyVersion(adv, "example.com/vulnlib", "v2.0.5"); got != VersionAffected {
		t.Errorf("ClassifyVersion(v2.0.5) = %s, want affected", got)
	}

	t.Run("one record keeps its source", func(t *testing.T) {
		adv := mergeAdvisories("CVE-2024-7002", []advisoryDocument{record("CVE-2024-7002",
			vulnlib("0", "1.2.0", "example.com/vulnlib", "Alpha"),
			vulnlib("2.0.0", "2.1.0", "example.com/vulnlib", "Beta"),
		)}, nil)
		pkgs := adv.GoPackages()
		if len(pkgs) != 1 || pkgs[0].Source != "CVE-2024-7002" {
			t.Fatalf("entries = %+v, want one entry with its source", pkgs)
		}
	})

	t.Run("package-less entries stay separate", func(t *testing.T) {
		merged := mergeAffectedPackages([]AffectedPackage{
			{Ecosystem: "Go", ImportPaths: []string{"example.com/a"}, Symbols: []string{"Alpha"}},
			{Ecosystem: "Go", ImportPaths: []string{"example.com/b"}, Symbols: []string{"Beta"}},
		})
		if len(merged) != 2 {
			t.Fatalf("package-less entries merged: %+v", merged)
		}
	})
}

// TestAdvisoryPathSymbols pins per-path symbol attribution: one OSV record
// that lists two import paths with different symbols keeps them apart through
// assembly, and the same-package fold unions each path's list in record order.
func TestAdvisoryPathSymbols(t *testing.T) {
	vulnlib := func(introduced, fixed string, imports ...osvImport) osvAffected {
		return osvAffected{
			Package:           osvPackage{Ecosystem: "Go", Name: "example.com/vulnlib"},
			Ranges:            []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: introduced}, {Fixed: fixed}}}},
			EcosystemSpecific: osvEcosystemSpecific{Imports: imports},
		}
	}
	record := func(id string, entries ...osvAffected) advisoryDocument {
		return advisoryDocument{source: id, doc: &osvDocument{ID: id, Affected: entries}}
	}

	t.Run("assembly keeps symbols per import path", func(t *testing.T) {
		adv := mergeAdvisories("CVE-2024-7101",
			[]advisoryDocument{record("CVE-2024-7101",
				vulnlib("0", "1.2.0",
					osvImport{Path: "example.com/vulnlib/alpha", Symbols: []string{"Alpha", "Shared"}},
					osvImport{Path: "example.com/vulnlib/beta", Symbols: []string{"Beta"}},
				))}, nil)
		pkgs := adv.GoPackages()
		if len(pkgs) != 1 {
			t.Fatalf("entries = %+v, want one entry", pkgs)
		}
		want := []PathSymbols{
			{Path: "example.com/vulnlib/alpha", Symbols: []string{"Alpha", "Shared"}},
			{Path: "example.com/vulnlib/beta", Symbols: []string{"Beta"}},
		}
		if !reflect.DeepEqual(pkgs[0].PathSymbols, want) {
			t.Fatalf("path symbols = %+v, want %+v", pkgs[0].PathSymbols, want)
		}
		if got := strings.Join(pkgs[0].Symbols, ","); got != "Alpha,Shared,Beta" {
			t.Fatalf("entry symbols = %q, want the record-order union", got)
		}
	})

	t.Run("same-package fold unions each path in record order", func(t *testing.T) {
		adv := mergeAdvisories("CVE-2024-7102",
			[]advisoryDocument{record("CVE-2024-7102",
				vulnlib("0", "1.2.0",
					osvImport{Path: "example.com/vulnlib/alpha", Symbols: []string{"Alpha"}},
					osvImport{Path: "example.com/vulnlib/beta", Symbols: []string{"Beta"}},
				))},
			[]advisoryDocument{record("GO-2024-7102",
				vulnlib("2.0.0", "2.1.0",
					osvImport{Path: "example.com/vulnlib/beta", Symbols: []string{"Beta", "Beta2"}},
					osvImport{Path: "example.com/vulnlib/alpha", Symbols: []string{"Alpha2", "Alpha"}},
				))},
		)
		pkgs := adv.GoPackages()
		if len(pkgs) != 1 {
			t.Fatalf("entries = %+v, want the same package folded", pkgs)
		}
		want := []PathSymbols{
			{Path: "example.com/vulnlib/alpha", Symbols: []string{"Alpha", "Alpha2"}},
			{Path: "example.com/vulnlib/beta", Symbols: []string{"Beta", "Beta2"}},
		}
		if !reflect.DeepEqual(pkgs[0].PathSymbols, want) {
			t.Fatalf("path symbols = %+v, want %+v", pkgs[0].PathSymbols, want)
		}
	})
}

func TestLoadAdvisoryGITRangesUnknown(t *testing.T) {
	client := &http.Client{Transport: coreFactsRoundTripper(func(*http.Request) (*http.Response, error) {
		return coreFactsJSONResponse(http.StatusOK, `{
  "id": "CVE-2024-5555",
  "affected": [
    {"package": {"ecosystem": "Go", "name": "example.com/git"},
     "ranges": [{"type": "GIT", "events": [{"introduced": "abc123"}, {"fixed": "def456"}]}]}
  ]
}`), nil
	})}
	adv, err := LoadAdvisory(context.Background(), client, "CVE-2024-5555", "")
	if err != nil {
		t.Fatalf("LoadAdvisory: %v", err)
	}
	pkgs := adv.GoPackages()
	if len(pkgs) != 1 || len(pkgs[0].Intervals) != 0 {
		t.Fatalf("git ranges leaked into version intervals: %+v", pkgs)
	}
	if got := ClassifyVersion(adv, "example.com/git", "v1.0.0"); got != VersionUnknown {
		t.Fatalf("git-only advisory classified as %s, want unknown", got)
	}
}

func TestLoadAdvisoryOldCacheIgnored(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "advisory", "CVE-2020-1111.v2.json")
	if err := os.MkdirAll(filepath.Dir(oldPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, []byte(`{"schema_version":"advisory.v1","id":"CVE-2020-1111","summary":"stale pre-related cache"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := &http.Client{Transport: coreFactsRoundTripper(func(*http.Request) (*http.Response, error) {
		calls++
		return coreFactsJSONResponse(http.StatusOK, `{"id":"CVE-2020-1111","summary":"fresh"}`), nil
	})}
	adv, err := LoadAdvisory(context.Background(), client, "CVE-2020-1111", dir)
	if err != nil {
		t.Fatalf("LoadAdvisory: %v", err)
	}
	if calls != 1 {
		t.Fatalf("network calls = %d, want 1 (old cache ignored)", calls)
	}
	if adv.Summary != "fresh" {
		t.Fatalf("summary = %q, want fresh", adv.Summary)
	}
	if _, err := os.Stat(filepath.Join(dir, "advisory", "CVE-2020-1111.v3.json")); err != nil {
		t.Fatalf("v3 cache file: %v", err)
	}
}

func TestLoadAdvisoryRelatedMerge(t *testing.T) {
	docs := map[string]string{
		"CVE-2023-44487": `{
  "id": "CVE-2023-44487",
  "summary": "HTTP/2 rapid reset",
  "related": ["RUSTSEC-2023-0001", "CVE-2023-44487", "GO-2023-2102", "GO-2023-2153"],
  "references": [{"type": "ADVISORY", "url": "https://example.test/rapid-reset"}]
}`,
		"GO-2023-2102": `{
  "id": "GO-2023-2102",
  "summary": "HTTP/2 rapid reset in x/net",
  "affected": [
    {"package": {"ecosystem": "Go", "name": "golang.org/x/net"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.17.0"}]}],
     "ecosystem_specific": {"imports": [{"path": "golang.org/x/net/http2", "symbols": ["Server.ServeConn"]}]}}
  ]
}`,
		"GO-2023-2153": `{
  "id": "GO-2023-2153",
  "summary": "HTTP/2 rapid reset in grpc",
  "affected": [
    {"package": {"ecosystem": "Go", "name": "google.golang.org/grpc"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.56.3"}]}],
     "ecosystem_specific": {"imports": [{"path": "google.golang.org/grpc", "symbols": ["NewServer", "Server.Serve", "Server.initServerWorkers"]}]}}
  ]
}`,
	}
	log := &coreFactsRequestLog{}
	client := coreFactsServerClient(t, docs, nil, log)
	adv, err := LoadAdvisory(context.Background(), client, "CVE-2023-44487", "")
	if err != nil {
		t.Fatalf("LoadAdvisory: %v", err)
	}
	wantRequests := []string{"CVE-2023-44487", "GO-2023-2102", "GO-2023-2153"}
	if got := log.snapshot(); strings.Join(got, ",") != strings.Join(wantRequests, ",") {
		t.Fatalf("requests = %v, want %v", got, wantRequests)
	}
	wantRelated := []string{"GO-2023-2102", "GO-2023-2153"}
	if strings.Join(adv.Related, ",") != strings.Join(wantRelated, ",") {
		t.Fatalf("related = %v, want %v", adv.Related, wantRelated)
	}
	if len(adv.Affected) != 2 {
		t.Fatalf("affected = %+v, want both related Go packages", adv.Affected)
	}

	xnet := coreFactsPackageByName(t, adv.Affected, "golang.org/x/net")
	if xnet.Source != "GO-2023-2102" {
		t.Errorf("x/net source = %q, want GO-2023-2102", xnet.Source)
	}
	if !coreFactsContains(xnet.ImportPaths, "golang.org/x/net/http2") {
		t.Errorf("x/net import paths = %v", xnet.ImportPaths)
	}
	if !coreFactsContains(xnet.Symbols, "Server.ServeConn") {
		t.Errorf("x/net symbols = %v", xnet.Symbols)
	}

	grpc := coreFactsPackageByName(t, adv.Affected, "google.golang.org/grpc")
	if grpc.Source != "GO-2023-2153" {
		t.Errorf("grpc source = %q, want GO-2023-2153", grpc.Source)
	}
	if !coreFactsContains(grpc.ImportPaths, "google.golang.org/grpc") {
		t.Errorf("grpc import paths = %v", grpc.ImportPaths)
	}
	wantSymbols := []string{"NewServer", "Server.Serve", "Server.initServerWorkers"}
	if strings.Join(grpc.Symbols, ",") != strings.Join(wantSymbols, ",") {
		t.Errorf("grpc symbols = %v, want %v", grpc.Symbols, wantSymbols)
	}
}

func TestLoadAdvisoryRelatedBoundedAndResilient(t *testing.T) {
	t.Run("at most eight related records fetched, Go first", func(t *testing.T) {
		related := []string{"GHSA-aaaa-bbbb-cccc"}
		docs := map[string]string{}
		for i := 1; i <= advisoryMaxRelated+1; i++ {
			id := fmt.Sprintf("GO-2024-90%02d", i)
			related = append(related, id)
			docs[id] = coreFactsGoRecord(id, fmt.Sprintf("example.com/related%02d", i), "Vuln")
		}
		quoted, err := json.Marshal(related)
		if err != nil {
			t.Fatal(err)
		}
		docs["CVE-2024-8000"] = fmt.Sprintf(`{"id":"CVE-2024-8000","related":%s}`, quoted)

		log := &coreFactsRequestLog{}
		client := coreFactsServerClient(t, docs, nil, log)
		adv, err := LoadAdvisory(context.Background(), client, "CVE-2024-8000", "")
		if err != nil {
			t.Fatalf("LoadAdvisory: %v", err)
		}
		wantRequests := []string{"CVE-2024-8000"}
		for i := 1; i <= advisoryMaxRelated; i++ {
			wantRequests = append(wantRequests, fmt.Sprintf("GO-2024-90%02d", i))
		}
		if got := log.snapshot(); strings.Join(got, ",") != strings.Join(wantRequests, ",") {
			t.Fatalf("requests = %v, want %v", got, wantRequests)
		}
		if len(adv.Related) != advisoryMaxRelated {
			t.Fatalf("related = %v, want %d ids", adv.Related, advisoryMaxRelated)
		}
		if coreFactsContains(log.snapshot(), "GHSA-aaaa-bbbb-cccc") {
			t.Errorf("GHSA was fetched before the Go ids: %v", log.snapshot())
		}
		if coreFactsPackageNamed(adv.Affected, "example.com/related09") {
			t.Errorf("ninth related record was merged: %+v", adv.Affected)
		}
	})

	t.Run("failed related record is skipped", func(t *testing.T) {
		docs := map[string]string{
			"CVE-2024-8100":       `{"id":"CVE-2024-8100","related":["GO-2024-9101","GO-2024-9102","GHSA-dddd-eeee-ffff"]}`,
			"GO-2024-9101":        coreFactsGoRecord("GO-2024-9101", "example.com/ok", "Vuln"),
			"GO-2024-9102":        coreFactsGoRecord("GO-2024-9102", "example.com/failing", "Vuln"),
			"GHSA-dddd-eeee-ffff": coreFactsGoRecord("GHSA-dddd-eeee-ffff", "example.com/ghsa", "Vuln"),
		}
		status := map[string]int{"GO-2024-9102": http.StatusInternalServerError}
		log := &coreFactsRequestLog{}
		client := coreFactsServerClient(t, docs, status, log)
		adv, err := LoadAdvisory(context.Background(), client, "CVE-2024-8100", "")
		if err != nil {
			t.Fatalf("a failed related fetch must not fail the advisory: %v", err)
		}
		wantRequests := []string{"CVE-2024-8100", "GO-2024-9101", "GO-2024-9102", "GHSA-dddd-eeee-ffff"}
		if got := log.snapshot(); strings.Join(got, ",") != strings.Join(wantRequests, ",") {
			t.Fatalf("requests = %v, want %v", got, wantRequests)
		}
		if !coreFactsContains(adv.Related, "GO-2024-9101") || !coreFactsContains(adv.Related, "GHSA-dddd-eeee-ffff") {
			t.Errorf("related = %v, want both successful records", adv.Related)
		}
		if coreFactsContains(adv.Related, "GO-2024-9102") {
			t.Errorf("failed related record recorded: %v", adv.Related)
		}
		if coreFactsPackageNamed(adv.Affected, "example.com/failing") {
			t.Errorf("failed related record merged: %+v", adv.Affected)
		}
		if !coreFactsPackageNamed(adv.Affected, "example.com/ok") || !coreFactsPackageNamed(adv.Affected, "example.com/ghsa") {
			t.Errorf("successful related packages missing: %+v", adv.Affected)
		}
	})
}

func TestAdvisorySourceFields(t *testing.T) {
	const primaryAffected = `{
     "package": {"ecosystem": "Go", "name": "example.com/primary"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}],
     "ecosystem_specific": {"imports": [{"path": "example.com/primary", "symbols": ["PrimaryVuln"]}]}
    }`
	const aliasAffected = `{
     "package": {"ecosystem": "Go", "name": "example.com/alias"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}],
     "ecosystem_specific": {"imports": [{"path": "example.com/alias", "symbols": ["AliasVuln"]}]}
    }`
	const relatedAffected = `{
     "package": {"ecosystem": "Go", "name": "example.com/related"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}],
     "ecosystem_specific": {"imports": [{"path": "example.com/related", "symbols": ["RelatedVuln"]}]}
    }`
	docs := map[string]string{
		"CVE-2024-1000": `{
  "id": "CVE-2024-1000",
  "aliases": ["GO-2024-2000"],
  "related": ["GO-2024-3000"],
  "affected": [` + primaryAffected + `]
}`,
		"GO-2024-2000": `{
  "id": "GO-2024-2000",
  "affected": [` + primaryAffected + `,
    ` + aliasAffected + `]
}`,
		"GO-2024-3000": `{
  "id": "GO-2024-3000",
  "affected": [` + aliasAffected + `,
    ` + relatedAffected + `]
}`,
	}
	client := coreFactsServerClient(t, docs, nil, nil)
	adv, err := LoadAdvisory(context.Background(), client, "CVE-2024-1000", "")
	if err != nil {
		t.Fatalf("LoadAdvisory: %v", err)
	}
	if len(adv.Affected) != 3 {
		t.Fatalf("affected = %+v, want three packages", adv.Affected)
	}
	// A package named by several records is not one record's fact: its source
	// is empty. Only a package with a single contributing record keeps the
	// source id.
	wantSources := map[string]string{
		"example.com/primary": "",
		"example.com/alias":   "",
		"example.com/related": "GO-2024-3000",
	}
	for pkg, want := range wantSources {
		if got := coreFactsPackageByName(t, adv.Affected, pkg).Source; got != want {
			t.Errorf("%s source = %q, want %q", pkg, got, want)
		}
	}
}

func coreFactsPackageNamed(pkgs []AffectedPackage, name string) bool {
	for _, p := range pkgs {
		if p.Package == name {
			return true
		}
	}
	return false
}
