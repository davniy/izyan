package opinions

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"golang.org/x/mod/modfile"
)

type FactProvider interface {
	Facts([]Task) ([]Document, error)
}

type SuppliedFacts []Document

func (d SuppliedFacts) Facts(_ []Task) ([]Document, error) { return d, nil }

func PrepareFacts(tasks []Task, base []Document, providers ...FactProvider) ([]Document, []Packet, error) {
	scopes := make(map[string]string, len(tasks))
	for _, t := range tasks {
		if t.ID == "" || scopes[t.ID] != "" {
			return nil, nil, fmt.Errorf("empty or duplicate task")
		}
		scopes[t.ID] = t.scope()
	}
	var docs []Document
	for _, provider := range append([]FactProvider{SuppliedFacts(base)}, providers...) {
		rows, err := provider.Facts(tasks)
		if err != nil {
			return nil, nil, err
		}
		for _, row := range rows {
			if row.Origin == nil || row.Scope == "" || scopes[row.TaskID] != row.Scope {
				return nil, nil, fmt.Errorf("%q: missing origin or mismatched scope", row.TaskID)
			}
			docs = append(docs, row)
		}
	}
	packets, err := Assemble(docs)
	if err != nil {
		return nil, nil, err
	}
	if len(packets) != len(tasks) {
		return nil, nil, fmt.Errorf("missing ticket data")
	}
	for _, p := range packets {
		if !p.validMaterial() || p.Documents["ticket"] == "" {
			return nil, nil, fmt.Errorf("%s: incomplete ticket", p.TaskID)
		}
	}
	return docs, packets, nil
}

func (c Coverage) Facts(_ []Task) ([]Document, error) {
	docs, err := c.Documents(nil)
	if err != nil {
		return nil, err
	}
	for _, s := range c.Tickets {
		if s.Artifact != nil {
			docs = append(docs, Document{&Origin{"distribution", "digest_matched"}, s.ID, s.Scope, "distribution", "SHA-256 " + s.Artifact.Hash})
		}
	}
	return docs, nil
}

type RecordedFacts struct {
	Path   string
	Filter bool
}

var knownOutcome = regexp.MustCompile(`(?i:\b(NOT_AFFECTED|NOT_EXPLOITABLE|UNDER_INVESTIGATION|NO_EXPLOIT_PATH_FOUND)\b)|\b(EXPLOITABLE|UNKNOWN|AFFECTED|INCONCLUSIVE)\b`)

type RecordedBuild struct {
	Module       string      `json:"module,omitempty"`
	Toolchain    string      `json:"toolchain,omitempty"`
	Platform     string      `json:"platform,omitempty"`
	Components   []Component `json:"components,omitempty"`
	GoDirective  string      `json:"go_directive,omitempty"`
	ModuleSource string      `json:"module_source,omitempty"`
}

type record struct {
	ID         string         `json:"task_id"`
	Scope      string         `json:"scope"`
	Build      *RecordedBuild `json:"build,omitempty"`
	Deployment *struct {
		Profile  string `json:"profile,omitempty"`
		Release  string `json:"release,omitempty"`
		Platform string `json:"platform,omitempty"`
	} `json:"deployment,omitempty"`
	Checks []struct {
		Name    string `json:"name"`
		Subject string `json:"subject"`
		Count   *int   `json:"count,omitempty"`
		Version string `json:"version,omitempty"`
	} `json:"checks,omitempty"`
}

func (src RecordedFacts) Facts(tasks []Task) ([]Document, error) {
	selected := map[string]bool{}
	for _, t := range tasks {
		selected[t.ID] = true
	}
	f, err := os.Open(src.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	seen := map[string]bool{}
	var docs []Document
	for n := 1; ; n++ {
		var r record
		if err := dec.Decode(&r); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("facts record %d: %w", n, err)
		}
		if seen[r.ID] || strings.TrimSpace(r.ID) == "" || r.Scope == "" || r.Build == nil && r.Deployment == nil && len(r.Checks) == 0 {
			return nil, fmt.Errorf("facts record %d: duplicate or incomplete record", n)
		}
		seen[r.ID] = true
		if src.Filter && !selected[r.ID] {
			continue
		}
		if r.Build != nil {
			if v := r.Build.GoDirective; v != "" && !modfile.GoVersionRE.MatchString(v) {
				return nil, fmt.Errorf("%s: invalid go directive", r.ID)
			}
			for _, c := range r.Build.Components {
				if strings.TrimSpace(c.Name) == "" {
					return nil, fmt.Errorf("%s: unnamed component", r.ID)
				}
			}
		}
		for _, c := range r.Checks {
			if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Subject) == "" || c.Count == nil && strings.TrimSpace(c.Version) == "" || c.Count != nil && *c.Count < 0 {
				return nil, fmt.Errorf("%s: invalid measurement", r.ID)
			}
		}
		for _, field := range []struct {
			key   string
			value any
		}{{"build", r.Build}, {"deployment", r.Deployment}, {"checks", r.Checks}} {
			raw, err := json.Marshal(field.value)
			if err != nil {
				return nil, err
			}
			switch string(raw) {
			case "null", "[]":
				continue
			case "{}":
				return nil, fmt.Errorf("%s: empty %s", r.ID, field.key)
			}
			if knownOutcome.Match(raw) {
				return nil, fmt.Errorf("%s: prior decision in %s", r.ID, field.key)
			}
			docs = append(docs, Document{&Origin{"import", "recorded"}, r.ID, r.Scope, field.key, string(raw)})
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("no recorded facts")
	}
	return docs, nil
}

func noticeDocuments(t Task, provider, description, metadata string) []Document {
	origin := &Origin{provider, "published"}
	docs := []Document{{origin, t.ID, t.scope(), "notice", description}}
	if metadata != "" {
		docs = append(docs, Document{origin, t.ID, t.scope(), "notice_metadata", metadata})
	}
	return docs
}

type AdvisoryDirectory string

func (dir AdvisoryDirectory) Facts(tasks []Task) ([]Document, error) {
	root, err := os.OpenRoot(string(dir))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var docs []Document
	for _, t := range tasks {
		if !safeID.MatchString(t.CVE) || t.CVE == "." || t.CVE == ".." {
			return nil, fmt.Errorf("invalid advisory ID")
		}
		raw, err := root.ReadFile(t.CVE + ".json")
		if err != nil {
			return nil, err
		}
		var osv struct {
			ID, Summary, Details, Withdrawn string
			CVEMetadata                     json.RawMessage `json:"cveMetadata"`
			Affected                        []struct {
				Package struct{ Name, Ecosystem string }
			}
		}
		if err = json.Unmarshal(raw, &osv); err != nil {
			return nil, err
		}
		if osv.CVEMetadata != nil {
			description, meta, err := noticeText(raw, t.CVE)
			if err != nil {
				return nil, err
			}
			docs = append(docs, noticeDocuments(t, "cve", description, meta)...)
			continue
		}
		text := strings.TrimSpace(osv.Summary + "\n" + osv.Details)
		if osv.ID != t.CVE || osv.Withdrawn != "" || text == "" {
			return nil, fmt.Errorf("%s: invalid or mismatched advisory", t.ID)
		}
		var names []string
		for _, a := range osv.Affected {
			if a.Package.Name != "" {
				names = append(names, strings.TrimSpace(a.Package.Ecosystem+" "+a.Package.Name))
			}
		}
		meta := ""
		if len(names) > 0 {
			data, err := json.Marshal(map[string][]string{"packages_in_notice": names})
			if err != nil {
				return nil, err
			}
			meta = string(data)
		}
		docs = append(docs, noticeDocuments(t, "osv", text, meta)...)
	}
	return docs, nil
}
