package opinions

import (
	"fmt"
	"slices"
)

type FactRequest struct {
	Requested          []string `json:"requested"`
	AlreadyPresent     []string `json:"already_present,omitempty"`
	Added              []string `json:"added,omitempty"`
	Unavailable        []string `json:"unavailable,omitempty"`
	InitialVerdict     string   `json:"initial_verdict,omitempty"`
	InitialInputSHA256 string   `json:"initial_input_sha256,omitempty"`
}

func validRequest(keys []string) bool {
	for i, k := range keys {
		if (k != "build" && k != "deployment" && k != "checks") || slices.Contains(keys[:i], k) {
			return false
		}
	}
	return len(keys) > 0
}

// FollowUp reads the configured provider at most once. Only changed packets
// reach the second pass, without the initial predictions or their reasons.
func FollowUp(tasks []Task, docs []Document, first Run, provider FactProvider, rerun func(Source, []Packet) (Run, error)) (Run, []Document, error) {
	if !first.RequestFacts || provider == nil || rerun == nil {
		return Run{}, nil, fmt.Errorf("require a fact request pass, provider and client")
	}
	if err := first.validateDocuments(docs); err != nil {
		return Run{}, nil, err
	}
	final := first
	final.Cases = slices.Clone(first.Cases)
	pending := map[string][]string{}
	for i, o := range first.Cases {
		if o.Facts == nil {
			continue
		}
		if !validRequest(o.Facts.Requested) || o.Verdict == "FAILED" || o.Facts.InitialInputSHA256 != "" {
			return Run{}, nil, fmt.Errorf("%q: invalid or completed fact request", o.TaskID)
		}
		q := &FactRequest{Requested: o.Facts.Requested, InitialVerdict: o.Verdict, InitialInputSHA256: o.InputSHA256}
		final.Cases[i].Facts = q
		for _, k := range q.Requested {
			if _, ok := o.SourceSHA256[k]; ok {
				q.AlreadyPresent = append(q.AlreadyPresent, k)
			} else {
				pending[o.TaskID] = append(pending[o.TaskID], k)
			}
		}
	}
	extra, err := requestedRecords(provider, tasks, pending)
	if err != nil {
		return Run{}, nil, err
	}
	docs, packets, err := PrepareFacts(tasks, docs, extra)
	if err != nil {
		return Run{}, nil, err
	}
	byID := make(map[string]*Opinion, len(final.Cases))
	for i := range final.Cases {
		byID[final.Cases[i].TaskID] = &final.Cases[i]
	}
	var changed []Packet
	for _, p := range packets {
		q := byID[p.TaskID].Facts
		if q == nil {
			continue
		}
		for _, key := range pending[p.TaskID] {
			if _, ok := p.Documents[key]; ok {
				q.Added = append(q.Added, key)
			} else {
				q.Unavailable = append(q.Unavailable, key)
			}
		}
		if len(q.Added) > 0 {
			changed = append(changed, p)
		}
	}
	if len(changed) == 0 {
		return final, docs, nil
	}
	src := first.Source
	src.RequestFacts = false
	next, err := rerun(src, changed)
	if err != nil {
		return Run{}, nil, err
	}
	if next.Source != src || len(next.Cases) != len(changed) {
		return Run{}, nil, fmt.Errorf("inconsistent follow-up run")
	}
	for i, o := range next.Cases {
		if o.TaskID != changed[i].TaskID || o.Facts != nil {
			return Run{}, nil, fmt.Errorf("unexpected follow-up for %q", o.TaskID)
		}
		old := byID[o.TaskID]
		o.Facts = old.Facts
		o.ElapsedMS += old.ElapsedMS
		*old = o
	}
	if err := final.validateDocuments(docs); err != nil {
		return Run{}, nil, err
	}
	return final, docs, nil
}

func requestedRecords(provider FactProvider, tasks []Task, pending map[string][]string) (SuppliedFacts, error) {
	var selected []Task
	for _, t := range tasks {
		if len(pending[t.ID]) > 0 {
			selected = append(selected, t)
		}
	}
	if len(selected) == 0 {
		return nil, nil
	}
	var extra SuppliedFacts
	rows, err := provider.Facts(selected)
	if err != nil {
		return nil, err
	}
	for _, d := range rows {
		if slices.Contains(pending[d.TaskID], d.Source) {
			if d.Origin == nil || d.Origin.Basis != "recorded" {
				return nil, fmt.Errorf("%q: expected recorded facts", d.TaskID)
			}
			extra = append(extra, d)
		}
	}

	return extra, nil
}
