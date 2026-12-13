package opinions

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed review_queue.html
var queueHTML string

type Decision struct {
	Action string `json:"action"`
	Note   string `json:"note"`
}
type Selection struct {
	ID   string `json:"task_id"`
	Hash string `json:"review_sha256"`
	Decision
}

type ReviewRow struct {
	ID         string     `json:"task_id"`
	Scope      string     `json:"scope"`
	CVE        string     `json:"cve_id"`
	Commit     string     `json:"commit_sha"`
	Language   string     `json:"language"`
	Repo       string     `json:"repo"`
	Supply     Supply     `json:"supply"`
	Inventory  *Inventory `json:"inventory"`
	Artifact   *Artifact  `json:"artifact,omitempty"`
	Original   string     `json:"original,omitempty"`
	ReportHash string     `json:"report_sha256,omitempty"`
	Summary    string     `json:"original_summary,omitempty"`
	Statements *int       `json:"statements,omitempty"`
	InputHash  string     `json:"input_sha256,omitempty"`
	Proposal   string     `json:"proposal,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	Sources    []string   `json:"sources,omitempty"`
	Missing    string     `json:"missing_information,omitempty"`
	State      string     `json:"state"`
	ReviewHash string     `json:"review_sha256,omitempty"`
	Decision   *Decision  `json:"decision,omitempty"`
}

type counts map[string]int
type Summary struct {
	Model      string `json:"model"`
	RunID      string `json:"run_id"`
	Tasks      int    `json:"tasks"`
	Statements int    `json:"statements"`
	States     counts `json:"states"`
	Original   counts `json:"original"`
	Proposal   counts `json:"proposal"`
	Human      counts `json:"human"`
	Review     counts `json:"review"`
	SBOM       counts `json:"sbom"`
	Artifacts  int    `json:"artifacts"`
}
type Queue struct {
	Summary Summary     `json:"summary"`
	Rows    []ReviewRow `json:"tickets"`
}

func (q Queue) HTML() ([]byte, error) {
	raw, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	return bytes.Replace([]byte(queueHTML), []byte("__QUEUE__"), raw, 1), nil
}

func compact(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

var maskedLabels = regexp.MustCompile(`(?i:\b(not_affected|exploitable|not_exploitable|under_investigation)\b|status=[a-z_]+)|\b(AFFECTED|UNKNOWN)\b`)
var safeID = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

type note struct {
	Statement string `json:"statement"`
}

func archivePacket(root *os.Root, row *ReviewRow) (Packet, error) {
	key := row.ID
	if !safeID.MatchString(key) || key == "." || key == ".." {
		return Packet{}, fmt.Errorf("invalid task identifier")
	}
	raw, err := root.ReadFile(filepath.Join(key, "cases", key, "decision.json"))
	if os.IsNotExist(err) {
		return Packet{}, nil
	}
	if err != nil {
		return Packet{}, err
	}
	var d struct {
		Case             struct{ Commit, CVE string }
		Verdict, Summary string
		Advisory         struct{ Summary, Details string }
		Claims           []note
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return Packet{}, err
	}
	if d.Case.Commit != row.Commit || d.Case.CVE != row.CVE || !validVerdict(d.Verdict) {
		return Packet{}, fmt.Errorf("report scope or verdict mismatch")
	}
	row.Original, row.Summary, row.ReportHash = d.Verdict, d.Summary, hashBytes(raw)
	n := len(d.Claims)
	row.Statements = &n
	notice := d.Advisory.Summary
	if notice == "" {
		notice = d.Advisory.Details
	}
	if n == 0 || strings.TrimSpace(notice) == "" || d.Verdict == "FAILED" {
		return Packet{}, nil
	}
	for i, c := range d.Claims {
		if strings.TrimSpace(c.Statement) == "" {
			return Packet{}, fmt.Errorf("empty archived statement")
		}
		d.Claims[i].Statement = maskedLabels.ReplaceAllStringFunc(c.Statement, func(s string) string {
			if strings.Contains(s, "=") {
				return s[:strings.IndexByte(s, '=')+1] + "[masked]"
			}
			return "[masked]"
		})
	}
	material, err := compact(map[string]any{"notes": d.Claims, "notice": notice})
	if err != nil {
		return Packet{}, err
	}
	return Packet{TaskID: key, Scope: row.Scope, Material: string(material)}, nil
}

func CheckManifest(dir string, tasks []byte, required bool) error {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if !required && os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var m struct {
		Hash string `json:"tasks_sha256"`
	}
	if err = json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if m.Hash != hashBytes(tasks) {
		return fmt.Errorf("benchmark checksum mismatch")
	}
	return nil
}

func PrepareQueue(tasks []Task, coverage Coverage, archive string, inputs []Packet) ([]ReviewRow, []Packet, error) {
	if len(tasks) != len(coverage.Tickets) {
		return nil, nil, fmt.Errorf("inconsistent coverage")
	}
	var root *os.Root
	if archive != "" {
		var err error
		root, err = os.OpenRoot(archive)
		if err != nil {
			return nil, nil, err
		}
		defer root.Close()
	}
	byID := map[string]Packet{}
	for _, p := range inputs {
		if p.TaskID == "" || !p.validMaterial() || byID[p.TaskID].TaskID != "" || root != nil {
			return nil, nil, fmt.Errorf("invalid or duplicate input")
		}
		byID[p.TaskID] = p
	}
	rows := make([]ReviewRow, 0, len(tasks))
	packets := make([]Packet, 0, len(tasks))
	for i, t := range tasks {
		s := coverage.Tickets[i]
		if s.ID != t.ID || s.Scope != t.scope() {
			return nil, nil, fmt.Errorf("inconsistent coverage for %s", t.ID)
		}
		row := ReviewRow{ID: t.ID, Scope: s.Scope, CVE: t.CVE, Commit: t.Revision, Language: t.Metadata.Language,
			Repo: t.Repo, Supply: s, Inventory: s.Inventory, Artifact: s.Artifact}
		p := byID[t.ID]
		delete(byID, t.ID)
		if root != nil {
			var err error
			p, err = archivePacket(root, &row)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", t.ID, err)
			}
		}
		if p.TaskID != "" {
			if p.Scope != row.Scope {
				return nil, nil, fmt.Errorf("%s: scope mismatch", t.ID)
			}
			_, row.InputHash = p.encode()
			packets = append(packets, p)
		}
		rows = append(rows, row)
	}
	if len(byID) != 0 {
		return nil, nil, fmt.Errorf("unexpected packet")
	}
	return rows, packets, nil
}

func (r ReviewRow) state() string {
	switch {
	case r.InputHash == "" && r.Original == "":
		return "no_report"
	case r.InputHash == "":
		return "no_material"
	case r.Proposal == "":
		return "no_forecast"
	case r.Proposal == "UNKNOWN" || r.Proposal == "FAILED":
		return "open"
	case r.Original == "":
		return "independent"
	case r.Original == "UNKNOWN":
		return "new"
	case r.Original == r.Proposal:
		return "same"
	default:
		return "changed"
	}
}
func (r ReviewRow) result() string {
	if r.Decision == nil {
		return "pending"
	}
	if r.Decision.Action == "review" {
		return "review"
	}
	if r.Proposal != "EXPLOITABLE" && r.Proposal != "NOT_AFFECTED" {
		return "without_proposal"
	}
	if (r.Proposal == "EXPLOITABLE") == (r.Decision.Action == "priority") {
		return "agreed"
	}
	return "changed"
}

func Reconcile(rows []ReviewRow, packets []Packet, run Run, actions []Selection) (Queue, error) {
	if !run.Forecast || run.Model == "" || run.RunID == "" {
		return Queue{}, fmt.Errorf("expected identified forecast")
	}
	answers := map[string]Opinion{}
	if len(run.Cases) > 0 {
		var err error
		answers, err = run.index()
		if err != nil {
			return Queue{}, err
		}
	}
	for _, p := range packets {
		a, ok := answers[p.TaskID]
		if !ok {
			continue
		}
		needCitations := p.Documents != nil && a.Verdict != "FAILED"
		if !maps.Equal(a.SourceSHA256, p.sourceHashes()) || (needCitations || len(a.Sources) > 0) && !p.validCitations(a.Sources) {
			return Queue{}, fmt.Errorf("invalid document references for %s", p.TaskID)
		}
	}
	decisions := map[string]Selection{}
	for _, a := range actions {
		if _, dup := decisions[a.ID]; dup || strings.TrimSpace(a.Note) == "" || (a.Action != "priority" && a.Action != "dismiss" && a.Action != "review") {
			return Queue{}, fmt.Errorf("invalid or duplicate decision")
		}
		decisions[a.ID] = a
	}
	totals := Summary{Model: run.Model, RunID: run.RunID, Tasks: len(rows), States: counts{}, Original: counts{}, Proposal: counts{}, Human: counts{}, Review: counts{}, SBOM: counts{}}
	result := Queue{Rows: make([]ReviewRow, 0, len(rows))}
	for _, r := range rows {
		if a, ok := answers[r.ID]; ok {
			if r.InputHash == "" || r.InputHash != a.InputSHA256 || r.Scope != a.Scope {
				return Queue{}, fmt.Errorf("%s: forecast does not match packet", r.ID)
			}
			r.Proposal, r.Reason = a.Verdict, a.Reason
			r.Sources, r.Missing = a.Sources, a.Missing
			delete(answers, r.ID)
		}
		r.State = r.state()
		data, err := compact([]any{run.Model, run.RunID, r})
		if err != nil {
			return Queue{}, err
		}
		r.ReviewHash = hashBytes(data)
		if a, ok := decisions[r.ID]; ok {
			if a.Hash != r.ReviewHash {
				return Queue{}, fmt.Errorf("%s: stale human decision", r.ID)
			}
			r.Decision = &a.Decision
			delete(decisions, r.ID)
		}
		if r.Statements != nil {
			totals.Statements += *r.Statements
		}
		if r.Artifact != nil {
			totals.Artifacts++
		}
		totals.States[r.State]++
		totals.SBOM[r.Supply.Status]++
		totals.Original[missing(r.Original)]++
		totals.Proposal[missing(r.Proposal)]++
		action := "pending"
		if r.Decision != nil {
			action = r.Decision.Action
		}
		totals.Human[action]++
		totals.Review[r.result()]++
		result.Rows = append(result.Rows, r)
	}
	if len(answers)+len(decisions) > 0 {
		return Queue{}, fmt.Errorf("unmatched forecasts or decisions")
	}
	result.Summary = totals
	return result, nil
}

func missing(s string) string {
	if s == "" {
		return "missing"
	}
	return s
}
