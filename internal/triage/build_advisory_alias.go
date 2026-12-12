package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

type buildAdvisoryAlias struct {
	GoRecord     string `json:"go_record"`
	GitHubRecord string `json:"github_record"`
	CNASource    string `json:"cna_source"`
	Fix          string `json:"fix"`
	Package      string `json:"package"`
	Folded       bool   `json:"folded,omitempty"`
}

type coverageOSVAffected struct {
	Package struct {
		osvPackage
		PURL string `json:"purl"`
	} `json:"package"`
	Ranges            []osvRange           `json:"ranges"`
	EcosystemSpecific osvEcosystemSpecific `json:"ecosystem_specific"`
	DatabaseSpecific  struct {
		Source string `json:"source"`
	} `json:"database_specific"`
}

type cnaAffected struct {
	Vendor        string `json:"vendor"`
	Product       string `json:"product"`
	CollectionURL string `json:"collectionURL"`
	PackageName   string `json:"packageName"`
	DefaultStatus string `json:"defaultStatus"`
	Versions      []struct {
		Version     string `json:"version"`
		LessThan    string `json:"lessThan"`
		Status      string `json:"status"`
		VersionType string `json:"versionType"`
	} `json:"versions"`
	ProgramRoutines []struct {
		Name string `json:"name"`
	} `json:"programRoutines"`
}

type cnaRecord struct {
	Metadata struct {
		ID    string `json:"cveId"`
		State string `json:"state"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Provider struct {
				OrgID string `json:"orgId"`
			} `json:"providerMetadata"`
			Affected   []json.RawMessage `json:"affected"`
			References []osvReference    `json:"references"`
		} `json:"cna"`
	} `json:"containers"`
}

func verifyBuildAdvisoryAlias(ctx context.Context, hc *http.Client, env Env) *buildAdvisoryAlias {
	adv := env.Advisory
	entries := advisoryEntries(adv)
	if adv == nil || !cveAdvisoryIDRE.MatchString(adv.ID) || len(adv.Related) != 0 || len(entries) == 0 || len(entries) > 2 {
		return nil
	}
	goEntry := entries[0]
	var ghEntry AffectedPackage
	folded := len(entries) == 1
	if folded {
		ids := aliasCandidates(&osvDocument{Aliases: adv.Aliases})
		if goEntry.Source != "" || len(ids) != 2 {
			return nil
		}
		goEntry.Source = ids[0]
		ghEntry = AffectedPackage{Ecosystem: goEntry.Ecosystem, Package: goEntry.Package, Intervals: goEntry.Intervals, Source: ids[1]}
	} else {
		ghEntry = entries[1]
		if !goAdvisoryIDRE.MatchString(goEntry.Source) {
			goEntry, ghEntry = ghEntry, goEntry
		}
	}
	if !goAdvisoryIDRE.MatchString(goEntry.Source) || !ghsaAdvisoryIDRE.MatchString(ghEntry.Source) {
		return nil
	}
	scan := env.GovulncheckScan
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	goDoc := scan.OSV[goEntry.Source].record
	if goDoc == nil && len(env.buildPackagePaths) > 0 {
		goDoc = new(govulncheckOSVJSON)
		if err := fetchAdvisoryJSON(ctx, hc, "https://vuln.go.dev/ID/"+goEntry.Source+".json", goDoc); err != nil {
			return nil
		}
	}
	if goDoc == nil || goDoc.ID != goEntry.Source || !slices.Contains(goDoc.Aliases, adv.ID) || !slices.Contains(goDoc.Aliases, ghEntry.Source) {
		return nil
	}
	goAffected, goRange, ok := exactCoverageAffected(goDoc, goEntry)
	if !ok || len(goAffected.EcosystemSpecific.Imports) != 1 {
		return nil
	}
	imp := goAffected.EcosystemSpecific.Imports[0]
	if (!folded && imp.Path != ghEntry.Package) || !strings.HasPrefix(imp.Path, goEntry.Package+"/") || len(imp.Symbols) == 0 {
		return nil
	}
	var ghDoc govulncheckOSVJSON
	if err := fetchAdvisoryJSON(ctx, hc, "https://api.osv.dev/v1/vulns/"+ghEntry.Source, &ghDoc); err != nil {
		return nil
	}
	ghAffected, ghRange, ok := exactCoverageAffected(&ghDoc, ghEntry)
	goURL := "https://pkg.go.dev/vuln/" + goDoc.ID
	if !ok || ghDoc.ID != ghEntry.Source || ghRange != goRange || len(ghAffected.EcosystemSpecific.Imports) != 0 ||
		!slices.Contains(ghDoc.Aliases, adv.ID) || !slices.Contains(ghDoc.Aliases, goDoc.ID) || !hasAdvisoryReference(ghDoc.References, goURL) {
		return nil
	}
	if folded && !strings.HasPrefix(ghDoc.Summary, imp.Path+" ") && !strings.HasSuffix(ghDoc.Summary, " "+imp.Path) {
		return nil
	}
	cnaURL := "https://cveawg.mitre.org/api/cve/" + adv.ID
	var record cnaRecord
	if err := fetchAdvisoryJSON(ctx, hc, cnaURL, &record); err != nil {
		return nil
	}
	cna := record.Containers.CNA
	const goCNA = "1bb62c36-49e3-4200-9d77-64a1400537cc"
	var affected cnaAffected
	if record.Metadata.ID != adv.ID || record.Metadata.State != "PUBLISHED" || cna.Provider.OrgID != goCNA ||
		!hasAdvisoryReference(cna.References, goURL) || !decodeCoverageEntry(cna.Affected, &affected) ||
		affected.Vendor != goEntry.Package || affected.PackageName != imp.Path || affected.Product != imp.Path ||
		affected.CollectionURL != "https://pkg.go.dev" || affected.DefaultStatus != "unaffected" || len(affected.Versions) != 1 {
		return nil
	}
	version := affected.Versions[0]
	if version.Version != goRange.Introduced || version.LessThan != goRange.Fixed || version.Status != "affected" || version.VersionType != "semver" {
		return nil
	}
	routines := make([]string, 0, len(affected.ProgramRoutines))
	for _, routine := range affected.ProgramRoutines {
		routines = append(routines, routine.Name)
	}
	slices.Sort(routines)
	symbols := slices.Clone(imp.Symbols)
	slices.Sort(symbols)
	if !slices.Equal(routines, symbols) || slices.Contains(symbols, "") {
		return nil
	}
	for _, ref := range goDoc.References {
		if ref.Type == "FIX" && strings.HasPrefix(ref.URL, "https://") &&
			hasAdvisoryReference(cna.References, ref.URL) && hasAdvisoryReference(ghDoc.References, ref.URL) {
			return &buildAdvisoryAlias{GoRecord: goDoc.ID, GitHubRecord: ghDoc.ID, CNASource: cnaURL, Fix: ref.URL, Package: imp.Path, Folded: folded}
		}
	}
	return nil
}

func exactCoverageAffected(doc *govulncheckOSVJSON, entry AffectedPackage) (coverageOSVAffected, VersionInterval, bool) {
	var coverage coverageOSVAffected
	if doc.Withdrawn != "" || !decodeCoverageEntry(doc.Affected, &coverage) || len(coverage.Ranges) != 1 {
		return coverage, VersionInterval{}, false
	}
	r := coverage.Ranges[0]
	if r.Type != "SEMVER" || len(r.Events) != 2 || r.Events[0] != (osvEvent{Introduced: "0"}) ||
		r.Events[1] != (osvEvent{Fixed: r.Events[1].Fixed}) || !semver.IsValid("v"+r.Events[1].Fixed) {
		return coverage, VersionInterval{}, false
	}
	normalized, ok := affectedFromOSV(osvAffected{Package: coverage.Package.osvPackage, Ranges: coverage.Ranges, EcosystemSpecific: coverage.EcosystemSpecific})
	normalized.Source = entry.Source
	return coverage, VersionInterval{Introduced: "0", Fixed: r.Events[1].Fixed}, ok && reflect.DeepEqual(normalized, entry)
}

func decodeCoverageEntry(entries []json.RawMessage, value any) bool {
	if len(entries) != 1 {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(entries[0]))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value) == nil
}

func hasAdvisoryReference(refs []osvReference, url string) bool {
	return slices.ContainsFunc(refs, func(ref osvReference) bool { return ref.URL == url })
}
