package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// AdvisorySchemaVersion is the normalized advisory document schema.
	AdvisorySchemaVersion = "advisory.v1"

	advisoryMaxDetails  = 64 << 10
	advisoryMaxRefs     = 50
	advisoryMaxAffected = 50
	advisoryMaxAliases  = 2
	advisoryMaxBody     = 8 << 20

	// advisoryCacheSuffix invalidates caches written with the old flat
	// introduced/fixed slices: intervals travel together now.
	advisoryCacheSuffix = ".v2.json"
)

// goAliasPattern is the Go vulnerability database identifier form.
var goAliasPattern = regexp.MustCompile(`^GO-\d{4}-\d+$`)

// OSV schema subset, see https://ossf.github.io/osv-schema/.
type osvDocument struct {
	ID         string         `json:"id"`
	Aliases    []string       `json:"aliases"`
	Summary    string         `json:"summary"`
	Details    string         `json:"details"`
	Affected   []osvAffected  `json:"affected"`
	References []osvReference `json:"references"`
}

type osvAffected struct {
	Package           osvPackage           `json:"package"`
	Ranges            []osvRange           `json:"ranges"`
	Versions          []string             `json:"versions"`
	EcosystemSpecific osvEcosystemSpecific `json:"ecosystem_specific"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

type osvEcosystemSpecific struct {
	Imports []osvImport `json:"imports"`
}

type osvImport struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// LoadAdvisory resolves a CVE, GHSA or GO identifier through the OSV API and
// merges the aliases that carry Go-ecosystem facts. The normalized document is
// cached at <cacheDir>/advisory/<id>.v2.json; an empty cacheDir disables
// caching. The v2 suffix invalidates caches written with the old flat
// introduced/fixed slices.
func LoadAdvisory(ctx context.Context, hc *http.Client, id, cacheDir string) (*Advisory, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("advisory: id is empty")
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	var cachePath string
	if cacheDir != "" {
		cachePath = filepath.Join(cacheDir, "advisory", advisoryFileID(id)+advisoryCacheSuffix)
		if b, err := os.ReadFile(cachePath); err == nil {
			var adv Advisory
			if json.Unmarshal(b, &adv) == nil {
				if adv.ID == "" {
					adv.ID = id
				}
				if adv.SchemaVersion == "" {
					adv.SchemaVersion = AdvisorySchemaVersion
				}
				return &adv, nil
			}
		}
	}

	primary, err := fetchOSVDocument(ctx, hc, id)
	if err != nil {
		return nil, err
	}
	docs := []*osvDocument{primary}
	seen := map[string]bool{id: true, primary.ID: true}
	attempts := 0
	for _, alias := range aliasCandidates(primary) {
		if attempts >= advisoryMaxAliases {
			break
		}
		if seen[alias] {
			continue
		}
		seen[alias] = true
		attempts++
		doc, err := fetchOSVDocument(ctx, hc, alias)
		if err != nil {
			continue
		}
		docs = append(docs, doc)
	}

	adv := mergeAdvisories(id, docs)
	if adv.ID != id {
		adv.Aliases = appendUniqueString(adv.Aliases, id)
	}
	adv.SchemaVersion = AdvisorySchemaVersion
	if cachePath != "" {
		if b, err := json.Marshal(adv); err == nil {
			if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
				_ = os.WriteFile(cachePath, b, 0o644)
			}
		}
	}
	return adv, nil
}

func fetchOSVDocument(ctx context.Context, hc *http.Client, id string) (*osvDocument, error) {
	endpoint := "https://api.osv.dev/v1/vulns/" + url.PathEscape(id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("osv: build request for %s: %w", id, err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("osv: GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		status := resp.Status
		if status == "" {
			status = fmt.Sprintf("%d", resp.StatusCode)
		}
		return nil, fmt.Errorf("osv: GET %s: %s", endpoint, status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, advisoryMaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("osv: read %s: %w", endpoint, err)
	}
	if len(b) > advisoryMaxBody {
		return nil, fmt.Errorf("osv: response for %s exceeds %d bytes", id, advisoryMaxBody)
	}
	var doc osvDocument
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("osv: decode %s: %w", id, err)
	}
	if doc.ID == "" {
		doc.ID = id
	}
	return &doc, nil
}

func aliasCandidates(doc *osvDocument) []string {
	var goAliases, ghsaAliases []string
	seen := map[string]bool{}
	for _, alias := range doc.Aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" || alias == doc.ID || seen[alias] {
			continue
		}
		seen[alias] = true
		switch {
		case goAliasPattern.MatchString(alias):
			goAliases = append(goAliases, alias)
		case strings.HasPrefix(alias, "GHSA-"):
			ghsaAliases = append(ghsaAliases, alias)
		}
	}
	return append(goAliases, ghsaAliases...)
}

func mergeAdvisories(requested string, docs []*osvDocument) *Advisory {
	adv := &Advisory{ID: requested}
	aliasSeen := map[string]bool{}
	refSeen := map[string]bool{}
	affectedIndex := map[string]int{}
	for i, doc := range docs {
		if doc == nil {
			continue
		}
		if i == 0 && doc.ID != "" {
			adv.ID = doc.ID
		}
		if doc.Summary != "" && adv.Summary == "" {
			adv.Summary = doc.Summary
		}
		if doc.Details != "" && adv.Details == "" {
			adv.Details = doc.Details
		}
		for _, alias := range doc.Aliases {
			alias = strings.TrimSpace(alias)
			if alias == "" || alias == adv.ID || aliasSeen[alias] {
				continue
			}
			aliasSeen[alias] = true
			adv.Aliases = append(adv.Aliases, alias)
		}
		if i > 0 && doc.ID != "" && doc.ID != adv.ID && !aliasSeen[doc.ID] {
			aliasSeen[doc.ID] = true
			adv.Aliases = append(adv.Aliases, doc.ID)
		}
		for _, a := range doc.Affected {
			p, ok := affectedFromOSV(a)
			if !ok {
				continue
			}
			key := affectedKey(p)
			if idx, dup := affectedIndex[key]; dup {
				adv.Affected[idx].Versions = appendUniqueString(adv.Affected[idx].Versions, p.Versions...)
				adv.Affected[idx].Symbols = appendUniqueString(adv.Affected[idx].Symbols, p.Symbols...)
				adv.Affected[idx].ImportPaths = appendUniqueString(adv.Affected[idx].ImportPaths, p.ImportPaths...)
				continue
			}
			affectedIndex[key] = len(adv.Affected)
			adv.Affected = append(adv.Affected, p)
		}
		for _, ref := range doc.References {
			ref.URL = strings.TrimSpace(ref.URL)
			if ref.URL == "" || refSeen[ref.URL] || len(adv.References) >= advisoryMaxRefs {
				continue
			}
			refSeen[ref.URL] = true
			adv.References = append(adv.References, AdvisoryReference{Type: ref.Type, URL: ref.URL})
		}
	}
	if len(adv.Affected) > advisoryMaxAffected {
		adv.Affected = adv.Affected[:advisoryMaxAffected]
	}
	adv.Details = truncateUTF8(adv.Details, advisoryMaxDetails)
	return adv
}

func affectedFromOSV(a osvAffected) (AffectedPackage, bool) {
	if !isGoEcosystem(a.Package.Ecosystem) || strings.TrimSpace(a.Package.Name) == "" {
		return AffectedPackage{}, false
	}
	p := AffectedPackage{
		Ecosystem: a.Package.Ecosystem,
		Package:   a.Package.Name,
		Versions:  uniqueStrings(a.Versions),
	}
	for _, imp := range a.EcosystemSpecific.Imports {
		p.ImportPaths = appendUniqueString(p.ImportPaths, strings.TrimSpace(imp.Path))
		for _, sym := range imp.Symbols {
			p.Symbols = appendUniqueString(p.Symbols, sym)
		}
	}
	seenInterval := map[string]bool{}
	for _, r := range a.Ranges {
		// Only semantic-version ranges carry facts the classifier can use;
		// commit (GIT) ranges stay unknown rather than pretending to be
		// versions.
		if !strings.EqualFold(r.Type, "SEMVER") {
			continue
		}
		for _, iv := range semverIntervals(r.Events) {
			key := iv.introduced + "\x00" + iv.fixed + "\x00" + iv.lastAffected
			if seenInterval[key] {
				continue
			}
			seenInterval[key] = true
			// The bounds are one interval: a fixed bound never gets paired
			// with another range's introduced value.
			p.Intervals = append(p.Intervals, VersionInterval{
				Introduced:   iv.introduced,
				Fixed:        iv.fixed,
				LastAffected: iv.lastAffected,
			})
		}
	}
	return p, true
}

type osvInterval struct {
	introduced   string
	fixed        string
	lastAffected string
}

func semverIntervals(events []osvEvent) []osvInterval {
	var out []osvInterval
	active := false
	introduced := ""
	flush := func(fixed, lastAffected string) {
		out = append(out, osvInterval{introduced: introduced, fixed: fixed, lastAffected: lastAffected})
		active = false
		introduced = ""
	}
	for _, ev := range events {
		switch {
		case ev.Introduced != "":
			if active {
				flush("", "")
			}
			introduced = ev.Introduced
			active = true
		case ev.Fixed != "":
			if !active {
				active = true
			}
			flush(ev.Fixed, "")
		case ev.LastAffected != "":
			if !active {
				active = true
			}
			flush("", ev.LastAffected)
		}
	}
	if active {
		flush("", "")
	}
	return out
}

// affectedKey is the alias-dedupe identity of one affected entry. Two entries
// merge only when the package, the exact interval list and the symbol/import
// metadata all agree; the version list is unioned on merge.
func affectedKey(p AffectedPackage) string {
	intervals, _ := json.Marshal(p.Intervals)
	symbols, _ := json.Marshal(p.Symbols)
	imports, _ := json.Marshal(p.ImportPaths)
	return p.Package + "\x00" + string(intervals) + "\x00" + string(symbols) + "\x00" + string(imports)
}

func isGoEcosystem(ecosystem string) bool {
	return ecosystem == "" || strings.EqualFold(ecosystem, "Go")
}

func uniqueStrings(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func appendUniqueString(dst []string, values ...string) []string {
	seen := make(map[string]bool, len(dst)+len(values))
	for _, s := range dst {
		seen[s] = true
	}
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		dst = append(dst, v)
	}
	return dst
}

func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func advisoryFileID(id string) string {
	return strings.NewReplacer("/", "_", "\\", "_", "..", "__").Replace(id)
}
