package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// AdvisorySchemaVersion is the normalized advisory document schema.
	AdvisorySchemaVersion = "advisory.v1"

	advisoryMaxDetails  = 64 << 10
	advisoryMaxRefs     = 50
	advisoryMaxAffected = 50
	advisoryMaxAliases  = 2
	advisoryMaxRelated  = 8
	advisoryMaxBody     = 8 << 20

	// advisoryCacheSuffix invalidates caches written before related
	// advisories were merged: a v3 cache records Advisory.Related and the
	// source id of every affected entry.
	advisoryCacheSuffix = ".v3.json"
)

// goAliasPattern is the Go vulnerability database identifier form.
var goAliasPattern = regexp.MustCompile(`^GO-\d{4}-\d+$`)

// OSV schema subset, see https://ossf.github.io/osv-schema/.
type osvDocument struct {
	ID         string         `json:"id"`
	Aliases    []string       `json:"aliases"`
	Related    []string       `json:"related"`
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

// advisoryDocument pairs a fetched OSV record with the id that contributed
// it, so every affected entry can name its source.
type advisoryDocument struct {
	source string
	doc    *osvDocument
}

// ParseAdvisoryIdentifiers splits an advisory request into its identifiers.
// Commas and Unicode whitespace separate identifiers, so both
// "CVE-2024-0001,GO-2024-0002" and a quoted "CVE-2024-0001 GO-2024-0002" are
// accepted. The order is kept and empty tokens are dropped.
func ParseAdvisoryIdentifiers(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
}

// LoadAdvisory resolves one or more CVE, GHSA or GO identifiers through the
// OSV API and merges the aliases and related advisories that carry
// Go-ecosystem facts. The identifiers are tried in input order; a 404 moves to
// the next one and any other error stops the lookup. The resolved document is
// cached at <cacheDir>/advisory/<candidate>.v3.json; an empty cacheDir
// disables caching. The v3 suffix invalidates caches written before related
// advisories were merged and affected entries carried their source id.
func LoadAdvisory(ctx context.Context, hc *http.Client, id, cacheDir string) (*Advisory, error) {
	id = strings.TrimSpace(id)
	if len(ParseAdvisoryIdentifiers(id)) == 0 {
		return nil, fmt.Errorf("advisory: id is empty")
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	var firstNotFound error
	for _, candidate := range ParseAdvisoryIdentifiers(id) {
		adv, err := loadAdvisoryID(ctx, hc, candidate, cacheDir)
		if err == nil {
			return adv, nil
		}
		var httpErr *osvHTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound {
			if firstNotFound == nil {
				firstNotFound = err
			}
			continue
		}
		return nil, err
	}
	return nil, firstNotFound
}

// loadAdvisoryID resolves exactly one identifier: its per-id cache entry, the
// OSV fetch, the alias merge and the related-record merge. The normalized
// advisory keeps the requested candidate as its ID on a fresh and a cached
// load; a differing document ID becomes an alias.
func loadAdvisoryID(ctx context.Context, hc *http.Client, id, cacheDir string) (*Advisory, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("advisory: id is empty")
	}
	var cachePath string
	if cacheDir != "" {
		cachePath = filepath.Join(cacheDir, "advisory", advisoryFileID(id)+advisoryCacheSuffix)
		if b, err := os.ReadFile(cachePath); err == nil {
			var adv Advisory
			if json.Unmarshal(b, &adv) == nil {
				normalizeAdvisoryID(&adv, id)
				// A v3 cache written before same-package entries were folded
				// still holds one entry per record; normalize it so every
				// consumer reads the merged entry shape.
				adv.Affected = mergeAffectedPackages(adv.Affected)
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
	docs := []advisoryDocument{{source: id, doc: primary}}
	merged := map[string]bool{id: true, primary.ID: true}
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
		docs = append(docs, advisoryDocument{source: alias, doc: doc})
		merged[alias] = true
		if doc.ID != "" {
			merged[doc.ID] = true
		}
	}

	// The requested record may only name a Go advisory as related: merge the
	// Go facts of those records so a CVE that lists one ecosystem still binds
	// its Go modules.
	relatedDocs := make([]advisoryDocument, 0, advisoryMaxRelated)
	attempts = 0
	for _, relatedID := range relatedCandidates(primary) {
		if attempts >= advisoryMaxRelated {
			break
		}
		if merged[relatedID] {
			continue
		}
		merged[relatedID] = true
		attempts++
		doc, err := fetchOSVDocument(ctx, hc, relatedID)
		if err != nil {
			continue
		}
		relatedDocs = append(relatedDocs, advisoryDocument{source: relatedID, doc: doc})
		if doc.ID != "" {
			merged[doc.ID] = true
		}
	}

	adv := mergeAdvisories(id, docs, relatedDocs)
	normalizeAdvisoryID(adv, id)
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

// osvHTTPError is a non-200 OSV response. The loader distinguishes a missing
// candidate from every other failure by the status code.
type osvHTTPError struct {
	URL        string
	StatusCode int
	Status     string
}

func (e *osvHTTPError) Error() string {
	if e == nil {
		return "osv: HTTP error"
	}
	status := strings.TrimSpace(e.Status)
	if status == "" {
		status = strconv.Itoa(e.StatusCode)
	}
	return fmt.Sprintf("osv: GET %s: %s", e.URL, status)
}

// normalizeAdvisoryID makes the requested candidate the advisory's ID. A
// document ID that differs from the candidate is retained as an alias, and the
// candidate is never listed as its own alias.
func normalizeAdvisoryID(adv *Advisory, id string) {
	if adv == nil {
		return
	}
	documentID := strings.TrimSpace(adv.ID)
	if documentID != "" && documentID != id {
		adv.Aliases = appendUniqueString(adv.Aliases, documentID)
	}
	aliases := adv.Aliases[:0]
	for _, alias := range adv.Aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" || alias == id {
			continue
		}
		aliases = append(aliases, alias)
	}
	adv.Aliases = aliases
	adv.ID = id
}

func fetchOSVDocument(ctx context.Context, hc *http.Client, id string) (*osvDocument, error) {
	endpoint := "https://api.osv.dev/v1/vulns/" + url.PathEscape(id)
	var doc osvDocument
	if err := fetchAdvisoryJSON(ctx, hc, endpoint, &doc); err != nil {
		return nil, err
	}
	if doc.ID == "" {
		doc.ID = id
	}
	return &doc, nil
}

func fetchAdvisoryJSON(ctx context.Context, hc *http.Client, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("advisory: build request for %s: %w", endpoint, err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("advisory: GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		status := resp.Status
		if status == "" {
			status = fmt.Sprintf("%d", resp.StatusCode)
		}
		return &osvHTTPError{URL: endpoint, StatusCode: resp.StatusCode, Status: status}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, advisoryMaxBody+1))
	if err != nil {
		return fmt.Errorf("advisory: read %s: %w", endpoint, err)
	}
	if len(b) > advisoryMaxBody {
		return fmt.Errorf("advisory: response for %s exceeds %d bytes", endpoint, advisoryMaxBody)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("advisory: decode %s: %w", endpoint, err)
	}
	return nil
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

// relatedCandidates lists the related ids that can contribute Go facts, Go
// vulnerability ids first, deduplicated.
func relatedCandidates(doc *osvDocument) []string {
	var goIDs, ghsaIDs []string
	seen := map[string]bool{}
	for _, id := range doc.Related {
		id = strings.TrimSpace(id)
		if id == "" || id == doc.ID || seen[id] {
			continue
		}
		seen[id] = true
		switch {
		case goAliasPattern.MatchString(id):
			goIDs = append(goIDs, id)
		case strings.HasPrefix(id, "GHSA-"):
			ghsaIDs = append(ghsaIDs, id)
		}
	}
	return append(goIDs, ghsaIDs...)
}

func mergeAdvisories(requested string, docs, related []advisoryDocument) *Advisory {
	adv := &Advisory{ID: requested}
	aliasSeen := map[string]bool{}
	refSeen := map[string]bool{}
	mergeAffected := func(d advisoryDocument) {
		if d.doc == nil {
			return
		}
		source := d.source
		if source == "" {
			source = d.doc.ID
		}
		for _, a := range d.doc.Affected {
			p, ok := affectedFromOSV(a)
			if !ok {
				continue
			}
			p.Source = source
			adv.Affected = append(adv.Affected, p)
		}
	}
	for i, d := range docs {
		doc := d.doc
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
		mergeAffected(d)
		for _, ref := range doc.References {
			ref.URL = strings.TrimSpace(ref.URL)
			if ref.URL == "" || refSeen[ref.URL] || len(adv.References) >= advisoryMaxRefs {
				continue
			}
			refSeen[ref.URL] = true
			adv.References = append(adv.References, AdvisoryReference{Type: ref.Type, URL: ref.URL})
		}
	}
	for _, d := range related {
		mergeAffected(d)
		if d.source != "" {
			adv.Related = appendUniqueString(adv.Related, d.source)
		}
	}
	adv.Affected = mergeAffectedPackages(adv.Affected)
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
		path := strings.TrimSpace(imp.Path)
		p.ImportPaths = appendUniqueString(p.ImportPaths, path)
		symbols := appendUniqueString(nil, imp.Symbols...)
		for _, sym := range imp.Symbols {
			p.Symbols = appendUniqueString(p.Symbols, sym)
		}
		if path == "" {
			continue
		}
		index := -1
		for i := range p.PathSymbols {
			if p.PathSymbols[i].Path == path {
				index = i
				break
			}
		}
		if index < 0 {
			p.PathSymbols = append(p.PathSymbols, PathSymbols{Path: path, Symbols: symbols})
			continue
		}
		p.PathSymbols[index].Symbols = appendUniqueString(p.PathSymbols[index].Symbols, symbols...)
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

// mergeAffectedPackages folds entries that name the same package path into one
// entry: the merged entry takes the position of its first constituent and
// unions the intervals, versions, symbols and import paths in record order.
// The source survives only when every constituent shares it; a package-less
// entry (import paths only) has no identity to merge on and stays separate.
func mergeAffectedPackages(entries []AffectedPackage) []AffectedPackage {
	index := map[string]int{}
	merged := make([]AffectedPackage, 0, len(entries))
	for _, p := range entries {
		pkg := strings.TrimSpace(p.Package)
		if pkg == "" {
			merged = append(merged, p)
			continue
		}
		idx, ok := index[pkg]
		if !ok {
			index[pkg] = len(merged)
			merged = append(merged, p)
			continue
		}
		dst := &merged[idx]
		dst.Intervals = appendUniqueIntervals(dst.Intervals, p.Intervals...)
		dst.Versions = appendUniqueString(dst.Versions, p.Versions...)
		dst.Symbols = appendUniqueString(dst.Symbols, p.Symbols...)
		dst.ImportPaths = appendUniqueString(dst.ImportPaths, p.ImportPaths...)
		dst.PathSymbols = mergePathSymbols(dst.PathSymbols, p.PathSymbols)
		if dst.Source != p.Source {
			dst.Source = ""
		}
	}
	return merged
}

// mergePathSymbols unions per-path symbol lists in record order. It never
// invents attribution: an entry loaded from a cache written before
// path_symbols existed contributes none and stays empty.
func mergePathSymbols(dst, src []PathSymbols) []PathSymbols {
	if len(src) == 0 {
		return dst
	}
	index := make(map[string]int, len(dst))
	for i := range dst {
		path := strings.TrimSpace(dst[i].Path)
		if path == "" {
			continue
		}
		if _, ok := index[path]; !ok {
			index[path] = i
		}
	}
	for _, ps := range src {
		path := strings.TrimSpace(ps.Path)
		if path == "" {
			continue
		}
		symbols := appendUniqueString(nil, ps.Symbols...)
		if i, ok := index[path]; ok {
			dst[i].Symbols = appendUniqueString(dst[i].Symbols, symbols...)
			continue
		}
		index[path] = len(dst)
		dst = append(dst, PathSymbols{Path: path, Symbols: symbols})
	}
	return dst
}

func appendUniqueIntervals(dst []VersionInterval, values ...VersionInterval) []VersionInterval {
	seen := make(map[VersionInterval]bool, len(dst)+len(values))
	for _, iv := range dst {
		seen[iv] = true
	}
	for _, iv := range values {
		if seen[iv] {
			continue
		}
		seen[iv] = true
		dst = append(dst, iv)
	}
	return dst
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
