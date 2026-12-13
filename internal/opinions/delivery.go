package opinions

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type Task struct {
	localScope string
	ID         string `json:"task_id"`
	Repo       string `json:"repo_url"`
	Revision   string `json:"commit_sha"`
	CVE        string `json:"cve_id"`
	Truth      string `json:"ground_truth"`
	Category   string `json:"ground_truth_category"`
	Metadata   struct {
		Language string `json:"language"`
		Artifact string `json:"artifact_sha256"`
	} `json:"metadata"`
}

func (t Task) scope() string {
	if t.localScope != "" {
		return t.localScope
	}
	return t.Repo + "@" + t.Revision + " " + t.CVE
}

func decodeRecords[T any](r io.Reader, apply func(T) error) error {
	dec := json.NewDecoder(r)
	for n := 1; ; n++ {
		var item T
		err := dec.Decode(&item)
		if err == io.EOF {
			return nil
		}
		if err == nil {
			err = apply(item)
		}
		if err != nil {
			return fmt.Errorf("record %d: %w", n, err)
		}
	}
}

func ReadTasks(data []byte, language string) ([]Task, error) {
	seen := map[string]bool{}
	var tasks []Task
	err := decodeRecords(bytes.NewReader(data), func(t Task) error {
		if strings.TrimSpace(t.ID) == "" || seen[t.ID] {
			return fmt.Errorf("empty or duplicate task_id %q", t.ID)
		}
		seen[t.ID] = true
		if language == "" || strings.EqualFold(language, t.Metadata.Language) {
			tasks = append(tasks, t)
		}
		return nil
	})
	if err == nil && len(tasks) == 0 {
		err = fmt.Errorf("no matching tickets")
	}
	return tasks, err
}

type Component struct {
	Group   string `json:"group,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type Inventory struct {
	Artifact string      `json:"artifact_sha256"`
	Hash     string      `json:"bom_sha256"`
	Items    []Component `json:"reported_components"`
}

type Artifact struct {
	Name string `json:"name"`
	Size int64  `json:"bytes"`
	Hash string `json:"sha256"`
}

type Supply struct {
	ID        string     `json:"task_id"`
	Repo      string     `json:"repo_url"`
	Revision  string     `json:"commit_sha"`
	Scope     string     `json:"scope"`
	Digest    string     `json:"artifact_sha256,omitempty"`
	BOM       string     `json:"bom_sha256,omitempty"`
	Count     *int       `json:"components,omitempty"`
	Status    string     `json:"status"`
	Inventory *Inventory `json:"-"`
	Artifact  *Artifact  `json:"-"`
}

type Request struct {
	Repo     string   `json:"repo_url"`
	Revision string   `json:"commit_sha"`
	Digest   *string  `json:"artifact_sha256"`
	Status   string   `json:"status"`
	IDs      []string `json:"task_ids"`
}
type Coverage struct {
	Counts   map[string]int `json:"counts"`
	Tickets  []Supply       `json:"tickets"`
	Requests []*Request     `json:"-"`
}

type build struct {
	Repo     string `json:"repo_url"`
	Revision string `json:"commit_sha"`
	Digest   string `json:"artifact_sha256"`
}
type buildKey struct{ repo, rev string }
type catalog struct {
	builds map[buildKey]map[string]bool
	boms   map[string]map[string]*Inventory
	files  map[string]*Artifact
}

func hashBytes(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func digest(value string) (string, error) {
	if b, err := hex.DecodeString(value); err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("expected full SHA-256")
	}
	return strings.ToLower(value), nil
}

func (c catalog) addBuild(b build) error {
	if b.Repo == "" || !fullRevision.MatchString(b.Revision) {
		return fmt.Errorf("invalid build scope")
	}
	id, err := digest(b.Digest)
	if err != nil {
		return err
	}
	k := buildKey{b.Repo, b.Revision}
	if c.builds[k] == nil {
		c.builds[k] = map[string]bool{}
	}
	c.builds[k][id] = true
	return nil
}

func (c catalog) addBOM(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc struct {
		BOMFormat string `json:"bomFormat"`
		Metadata  struct {
			Component struct {
				Hashes []struct{ Alg, Content string }
			}
		}
		Components []Component
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if doc.BOMFormat != "CycloneDX" {
		return nil
	}
	id := ""
	for _, h := range doc.Metadata.Component.Hashes {
		if h.Alg != "SHA-256" {
			continue
		}
		v, err := digest(h.Content)
		if err != nil {
			return err
		}
		if id != "" && id != v {
			return fmt.Errorf("conflicting artifact digests")
		}
		id = v
	}
	if id == "" {
		return fmt.Errorf("missing primary artifact SHA-256")
	}
	for _, item := range doc.Components {
		if strings.TrimSpace(item.Name) == "" {
			return fmt.Errorf("unnamed component")
		}
	}
	if c.boms[id] == nil {
		c.boms[id] = map[string]*Inventory{}
	}
	sha := hashBytes(raw)
	c.boms[id][sha] = &Inventory{id, sha, doc.Components}
	return nil
}

func (c catalog) addFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	id := hex.EncodeToString(h.Sum(nil))
	c.files[id] = &Artifact{filepath.Base(path), size, id}
	return nil
}

func (c catalog) match(t Task, s *Supply) (string, error) {
	if t.localScope != "" && (t.Repo == "" || t.Revision == "") && t.Metadata.Artifact == "" {
		return "missing_build", nil
	}
	if t.localScope == "" && (strings.TrimSpace(t.Repo) == "" || !fullRevision.MatchString(t.Revision)) {
		return "", fmt.Errorf("invalid ticket revision")
	}
	ids := c.builds[buildKey{t.Repo, t.Revision}]
	if pin := t.Metadata.Artifact; pin != "" {
		id, err := digest(pin)
		if err != nil {
			return "", err
		}
		s.Digest = id
		if len(ids) > 0 && !ids[id] {
			return "conflicting_build", nil
		}
	} else {
		if len(ids) == 0 {
			return "missing_build", nil
		}
		if len(ids) > 1 {
			return "ambiguous_build", nil
		}
		for id := range ids {
			s.Digest = id
		}
	}
	s.Artifact = c.files[s.Digest]
	options := c.boms[s.Digest]
	if len(options) == 0 {
		return "missing_bom", nil
	}
	if len(options) > 1 {
		return "ambiguous_bom", nil
	}
	for hash, bom := range options {
		n := len(bom.Items)
		s.Count = &n
		s.BOM = hash
		if n == 0 {
			return "empty_bom", nil
		}
		s.Inventory = bom
	}
	return "matched", nil
}

func Delivery(tasks []Task, builds, boms, files string) (Coverage, error) {
	audit := Coverage{Counts: map[string]int{}, Requests: []*Request{}}
	if len(tasks) == 0 {
		return audit, fmt.Errorf("empty ticket list")
	}
	c := catalog{map[buildKey]map[string]bool{}, map[string]map[string]*Inventory{}, map[string]*Artifact{}}
	if builds != "" {
		f, err := os.Open(builds)
		if err != nil {
			return audit, err
		}
		err = decodeRecords(f, c.addBuild)
		f.Close()
		if err != nil {
			return audit, err
		}
	}
	for _, src := range []struct {
		dir, suffix string
		add         func(string) error
	}{{boms, ".json", c.addBOM}, {files, "", c.addFile}} {
		if src.dir == "" {
			continue
		}
		entries, err := os.ReadDir(src.dir)
		if err != nil {
			return audit, err
		}
		for _, e := range entries {
			if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), src.suffix) {
				continue
			}
			if err := src.add(filepath.Join(src.dir, e.Name())); err != nil {
				return audit, fmt.Errorf("%s: %w", e.Name(), err)
			}
		}
	}
	pending := map[[4]string]*Request{}
	for _, t := range tasks {
		s := Supply{ID: t.ID, Repo: t.Repo, Revision: t.Revision, Scope: t.scope()}
		status, err := c.match(t, &s)
		if err != nil {
			return audit, fmt.Errorf("%s: %w", t.ID, err)
		}
		s.Status = status
		audit.Tickets = append(audit.Tickets, s)
		audit.Counts[status]++
		if s.Inventory == nil {
			key := [4]string{s.Repo, s.Revision, s.Digest, status}
			if pending[key] == nil {
				pending[key] = &Request{Repo: s.Repo, Revision: s.Revision, Status: status}
				if s.Digest != "" {
					pending[key].Digest = &s.Digest
				}
				audit.Requests = append(audit.Requests, pending[key])
			}
			pending[key].IDs = append(pending[key].IDs, s.ID)
		}
	}
	return audit, nil
}

func (audit Coverage) Documents(base []Document) ([]Document, error) {
	result := append([]Document{}, base...)
	if base != nil {
		packets, err := Assemble(base)
		if err != nil {
			return nil, err
		}
		scopes := map[string]string{}
		for _, p := range packets {
			if p.Documents["ticket"] == "" || !p.validMaterial() {
				return nil, fmt.Errorf("missing or invalid ticket")
			}
			if _, exists := p.Documents["delivery"]; exists {
				return nil, fmt.Errorf("existing delivery")
			}
			scopes[p.TaskID] = p.Scope
		}
		if len(scopes) != len(audit.Tickets) {
			return nil, fmt.Errorf("mismatched ticket count")
		}
		for _, s := range audit.Tickets {
			if scopes[s.ID] != s.Scope {
				return nil, fmt.Errorf("mismatched scope for %s", s.ID)
			}
		}
	}
	for _, s := range audit.Tickets {
		if s.Inventory != nil {
			data, err := json.Marshal(s.Inventory)
			if err != nil {
				return nil, err
			}
			result = append(result, Document{&Origin{"cyclonedx", "artifact_digest_matched"}, s.ID, s.Scope, "delivery", string(data)})
		}
	}
	return result, nil
}
