package triage

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildScanAdvisoryAliasCoverage(t *testing.T) {
	const cve = "CVE-2000-0001"
	const goRecord = `{"id":"GO-2000-0001","aliases":["CVE-2000-0001","GHSA-0000-0000-0000"],"affected":[{"package":{"name":"example.com/dep","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}],"ecosystem_specific":{"imports":[{"path":"example.com/dep/parser","symbols":["Parse","Read"]}]}}],"references":[{"type":"FIX","url":"https://example.com/fix"}]}`
	const ghRecord = `{"id":"GHSA-0000-0000-0000","aliases":["CVE-2000-0001","GO-2000-0001"],"affected":[{"package":{"name":"example.com/dep/parser","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}],"references":[{"url":"https://pkg.go.dev/vuln/GO-2000-0001"},{"url":"https://example.com/fix"}]}`
	const cna = `{"cveMetadata":{"cveId":"CVE-2000-0001","state":"PUBLISHED"},"containers":{"cna":{"providerMetadata":{"orgId":"1bb62c36-49e3-4200-9d77-64a1400537cc"},"affected":[{"vendor":"example.com/dep","product":"example.com/dep/parser","collectionURL":"https://pkg.go.dev","packageName":"example.com/dep/parser","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"1.2.0","versionType":"semver","status":"affected"}],"programRoutines":[{"name":"Read"},{"name":"Parse"}]}],"references":[{"url":"https://pkg.go.dev/vuln/GO-2000-0001"},{"url":"https://example.com/fix"}]}}}`
	folded := strings.Replace(ghRecord, `"name":"example.com/dep/parser"`, `"name":"example.com/dep"`, 1)
	foldedWithPackage := `{"summary":"example.com/dep/parser advisory",` + folded[1:]
	for _, tt := range []struct {
		name, goDoc, ghDoc, cnaDoc string
		want                       Verdict
	}{
		{"same canonical coverage", goRecord, ghRecord, cna, VerdictNotAffected},
		{"merged module with matching scope", goRecord, foldedWithPackage, cna, VerdictNotAffected},
		{"merged module without an exact package", goRecord, folded, cna, VerdictUnknown},
		{"merged module with broader GitHub range", goRecord, strings.Replace(foldedWithPackage, "1.2.0", "1.3.0", 1), cna, VerdictUnknown},
		{"broader GitHub range", goRecord, strings.Replace(ghRecord, "1.2.0", "1.3.0", 1), cna, VerdictUnknown},
		{"extra CNA routine", goRecord, ghRecord, strings.Replace(cna, `{"name":"Parse"}`, `{"name":"Parse"},{"name":"Other"}`, 1), VerdictUnknown},
		{"restricted Go platform", strings.Replace(goRecord, `"symbols":[`, `"goos":["linux"],"symbols":[`, 1), ghRecord, cna, VerdictUnknown},
		{"different fix", goRecord, ghRecord, strings.Replace(cna, "/fix", "/another-fix", 1), VerdictUnknown},
		{"CNA unavailable", goRecord, ghRecord, "", VerdictUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var goDoc, ghDoc osvDocument
			if err := json.Unmarshal([]byte(tt.goDoc), &goDoc); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tt.ghDoc), &ghDoc); err != nil {
				t.Fatal(err)
			}
			adv := mergeAdvisories(cve, []advisoryDocument{{goDoc.ID, &goDoc}, {ghDoc.ID, &ghDoc}}, nil)
			data, err := json.Marshal(adv)
			if err != nil {
				t.Fatal(err)
			}
			cache := t.TempDir()
			writeLeanTriageFile(t, cache, filepath.ToSlash(filepath.Join("advisory", advisoryFileID(cve)+advisoryCacheSuffix)), string(data))
			repo := t.TempDir()
			writeLeanTriageFile(t, repo, "go.mod", "module example.com/product\n\ngo 1.24\n\nrequire example.com/dep v1.0.0\n")
			writeLeanTriageFile(t, repo, "cmd/app/main.go", "package main\n\nfunc main() {}\n")
			bin, _ := writeFakeGovulncheck(t, t.TempDir(), `{"config":{"scanner_version":"v1.9.0","go_version":"go1.26.1","scan_mode":"source","scan_level":"symbol"}}
{"SBOM":{"modules":[{"path":"example.com/product","version":""},{"path":"example.com/dep","version":"v1.0.0"}],"roots":["example.com/product/cmd/app"]}}
{"osv":`+tt.goDoc+`}
{"finding":{"osv":"GO-2000-0001","fixed_version":"v1.2.0","trace":[{"module":"example.com/dep","package":"example.com/dep/parser"}]}}
`)
			client := &http.Client{Transport: coreFactsRoundTripper(func(req *http.Request) (*http.Response, error) {
				body, status := tt.ghDoc, http.StatusOK
				if req.URL.Host == "cveawg.mitre.org" {
					body = tt.cnaDoc
					if body == "" {
						status = http.StatusServiceUnavailable
					}
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			d, err := Run(context.Background(), Config{
				Case: Case{CVE: cve, RepoPath: repo, OutDir: t.TempDir()}, CacheDir: cache, HTTP: client,
				Govulncheck: GovulncheckConfig{Bin: bin, Target: "./cmd/app"},
			})
			if err != nil || d.Error != "" || d.BuildVerdict != tt.want || d.Verdict != VerdictUnknown ||
				(d.Case.BuildScope.AdvisoryAlias != nil) != (tt.want == VerdictNotAffected) || len(d.Advisory.Affected) != len(adv.Affected) {
				t.Fatalf("build decision = %+v, err = %v", d, err)
			}
			if got := vexDocumentFor(d).Statements[0].Status; got != "under_investigation" {
				t.Fatalf("product VEX status = %s", got)
			}
		})
	}
}
