package ticket

import (
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"
)

type Stats struct {
	Tickets       int      `json:"tickets"`
	Reviewed      int      `json:"reviewed"`
	Stale         int      `json:"stale"`
	Overrides     int      `json:"overrides"`
	OverrideRate  *float64 `json:"override_rate"`
	Reviews       int      `json:"reviews"`
	RepeatReviews int      `json:"repeat_reviews"`
	MissingTimes  int      `json:"missing_times"`
	MedianMS      *float64 `json:"median_ms"`
	P95MS         *int64   `json:"p95_ms"`
}

func Summarize(in io.Reader) (Stats, error) {
	dec := json.NewDecoder(in)
	var s Stats
	var times []int64
	seen := make(map[string]bool)
	for {
		var view struct {
			Record
			SchemaVersion string `json:"schema_version"`
		}
		if err := dec.Decode(&view); err == io.EOF {
			break
		} else if err != nil {
			return Stats{}, err
		}
		if view.SchemaVersion != "ticket/v1" {
			return Stats{}, fmt.Errorf("ticket stats: expected ticket/v1 on stdin")
		}
		r := view.Record
		if seen[r.TicketID] {
			return Stats{}, fmt.Errorf("ticket stats: duplicate ticket %q", r.TicketID)
		}
		seen[r.TicketID] = true
		s.Tickets++
		r.refresh()
		if r.TicketID == "" || r.Source == "" || !r.Recommendation.valid() || r.Revision != view.Revision || !reflect.DeepEqual(r.Decision, view.Decision) {
			return Stats{}, fmt.Errorf("ticket stats: invalid ticket %q", r.TicketID)
		}
		if r.Decision != nil {
			s.Reviewed++
			if r.Decision.Action != r.Decision.Recommendation {
				s.Overrides++
			}
		} else if len(r.History) > 0 {
			s.Stale++
		}
		for i, e := range r.History {
			if e.TicketID != r.TicketID || e.validate() != nil {
				return Stats{}, fmt.Errorf("ticket stats: invalid history for %q", r.TicketID)
			}
			s.Reviews++
			if i > 0 {
				s.RepeatReviews++
			}
			if e.ReviewMS > 0 {
				times = append(times, e.ReviewMS)
			} else {
				s.MissingTimes++
			}
		}
	}
	if s.Tickets == 0 {
		return Stats{}, fmt.Errorf("ticket stats: expected at least one ticket")
	}
	if s.Reviewed > 0 {
		rate := float64(s.Overrides) / float64(s.Reviewed)
		s.OverrideRate = &rate
	}
	if n := len(times); n > 0 {
		slices.Sort(times)
		median := (float64(times[(n-1)/2]) + float64(times[n/2])) / 2
		p95 := times[(95*n-1)/100]
		s.MedianMS, s.P95MS = &median, &p95
	}
	return s, nil
}
