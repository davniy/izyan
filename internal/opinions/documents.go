package opinions

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

type Document struct {
	TaskID string `json:"task_id"`
	Scope  string `json:"scope"`
	Source string `json:"source"`
	Text   string `json:"text"`
}

func Assemble(rows []Document) ([]Packet, error) {
	var packets []Packet
	index := map[string]int{}
	for i, d := range rows {
		n, ok := index[d.TaskID]
		if !ok {
			n = len(packets)
			index[d.TaskID] = n
			packets = append(packets, Packet{TaskID: d.TaskID, Scope: d.Scope, Documents: map[string]string{}})
		}
		p := &packets[n]
		if p.Scope != d.Scope {
			return nil, fmt.Errorf("document %d: conflicting scope for task %q", i+1, d.TaskID)
		}
		if _, ok := p.Documents[d.Source]; ok {
			return nil, fmt.Errorf("document %d: duplicate source for task %q", i+1, d.TaskID)
		}
		p.Documents[d.Source] = d.Text
	}
	return packets, nil
}

func (p Packet) validMaterial() bool {
	if p.Documents == nil {
		return strings.TrimSpace(p.Material) != ""
	}
	if len(p.Documents) == 0 || p.Material != "" {
		return false
	}
	for id, text := range p.Documents {
		if id == "" || strings.TrimSpace(id) != id || strings.TrimSpace(text) == "" {
			return false
		}
	}
	return true
}

func (p Packet) sourceHashes() map[string]string {
	if p.Documents == nil {
		return nil
	}
	hashes := make(map[string]string, len(p.Documents))
	for id, text := range p.Documents {
		hashes[id] = fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
	}
	return hashes
}

func (p Packet) validCitations(ids []string) bool {
	if len(ids) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if _, ok := p.Documents[id]; !ok || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
