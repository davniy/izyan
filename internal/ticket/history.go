package ticket

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type Action string

const (
	Close          Action = "CLOSE"
	Remediate      Action = "REMEDIATE"
	KeepOpen       Action = "KEEP_OPEN"
	ObtainEvidence Action = "OBTAIN_EVIDENCE"
)

type Review struct {
	Action   Action `json:"action"`
	Actor    string `json:"actor"`
	Reason   string `json:"reason"`
	ReviewMS int64  `json:"review_ms,omitempty"`
}

type Event struct {
	Review
	TicketID       string     `json:"ticket_id"`
	Source         string     `json:"source_sha256"`
	Recommendation Action     `json:"recommendation"`
	At             time.Time  `json:"at"`
	Materials      []Material `json:"materials,omitempty"`
}

func (a Action) valid() bool {
	return a == Close || a == Remediate || a == KeepOpen || a == ObtainEvidence
}

func (e Event) validate() error {
	if !e.Action.valid() || !e.Recommendation.valid() || e.At.IsZero() || e.Source == "" || e.ReviewMS < 0 || strings.TrimSpace(e.Actor) == "" || strings.TrimSpace(e.Reason) == "" {
		return fmt.Errorf("ticket: expected a valid action, actor, reason and non-negative review time")
	}
	return nil
}

type Record struct {
	TicketID       string     `json:"ticket_id"`
	Source         string     `json:"source_sha256"`
	Recommendation Action     `json:"recommendation"`
	Revision       string     `json:"revision"`
	Decision       *Event     `json:"decision"`
	History        []Event    `json:"history,omitempty"`
	Materials      []Material `json:"materials,omitempty"`
}

func Load(dir, id string, source []byte, recommendation Action) (Record, error) {
	if strings.TrimSpace(id) == "" || !recommendation.valid() {
		return Record{}, fmt.Errorf("ticket: invalid ticket ID or recommendation")
	}
	r := Record{TicketID: id, Source: fmt.Sprintf("%x", sha256.Sum256(source)), Recommendation: recommendation}
	materials, err := inventory(dir)
	if err != nil {
		return Record{}, err
	}
	r.Materials = materials
	path := historyDir(dir, id)
	entries, err := os.ReadDir(path)
	if err != nil && !os.IsNotExist(err) {
		return Record{}, err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if entry.Name() != eventName(len(r.History)) {
			return Record{}, fmt.Errorf("ticket: non-contiguous history at %s", entry.Name())
		}
		raw, err := os.ReadFile(filepath.Join(path, entry.Name()))
		if err != nil {
			return Record{}, err
		}
		var e Event
		if err := json.Unmarshal(raw, &e); err != nil {
			return Record{}, err
		}
		if e.TicketID != id || e.validate() != nil {
			return Record{}, fmt.Errorf("ticket: invalid review in %s", entry.Name())
		}
		r.History = append(r.History, e)
	}
	r.refresh()
	return r, nil
}

func historyDir(dir, id string) string {
	return filepath.Join(dir, "ticket-history", fmt.Sprintf("%x", sha256.Sum256([]byte(id))))
}

func eventName(n int) string { return fmt.Sprintf("%09d.json", n+1) }

func (r *Record) refresh() {
	r.Decision = nil
	if n := len(r.History); n > 0 && r.History[n-1].Source == r.Source && slices.Equal(r.History[n-1].Materials, r.Materials) {
		r.Decision = &r.History[n-1]
	}
	r.Revision = ""
	raw, _ := json.Marshal(r)
	r.Revision = fmt.Sprintf("%x", sha256.Sum256(raw))
}

func (r *Record) Append(dir, revision string, review Review) error {
	if revision == "" || revision != r.Revision {
		return fmt.Errorf("ticket: stale or missing revision, read the ticket again")
	}
	e := Event{
		Review: review, TicketID: r.TicketID, Source: r.Source,
		Recommendation: r.Recommendation, At: time.Now().UTC(), Materials: slices.Clone(r.Materials),
	}
	if err := e.validate(); err != nil {
		return err
	}
	path := historyDir(dir, r.TicketID)
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(path, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	writeErr := json.NewEncoder(f).Encode(e)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Link(f.Name(), filepath.Join(path, eventName(len(r.History)))); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("ticket: concurrent review, read the ticket again")
		}
		return err
	}
	r.History = append(r.History, e)
	r.refresh()
	return nil
}
