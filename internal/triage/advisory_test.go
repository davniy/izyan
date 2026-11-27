package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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
	if len(adv.Affected) != 5 {
		t.Fatalf("affected = %d entries (%+v), want 5", len(adv.Affected), adv.Affected)
	}
	libEntries := 0
	for _, p := range adv.Affected {
		if p.Package == "example.com/lib" {
			libEntries++
		}
	}
	// The alias dedupe identity includes symbols and import paths, so the
	// same range with different metadata stays a separate entry.
	if libEntries != 3 {
		t.Fatalf("example.com/lib entries = %d, want 3 (distinct metadata kept)", libEntries)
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
		cachePath := filepath.Join(dir, "advisory", "GO-2020-0001.v2.json")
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
		cachePath := filepath.Join(cacheDir, "advisory", "CVE-2024-9999.v2.json")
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
	oldPath := filepath.Join(dir, "advisory", "CVE-2020-1111.json")
	if err := os.MkdirAll(filepath.Dir(oldPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, []byte(`{"id":"CVE-2020-1111","summary":"stale flat-slice cache"}`), 0o644); err != nil {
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
	if _, err := os.Stat(filepath.Join(dir, "advisory", "CVE-2020-1111.v2.json")); err != nil {
		t.Fatalf("v2 cache file: %v", err)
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
