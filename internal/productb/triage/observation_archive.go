package triage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/davniy/izyan/internal/evidencetools"
)

const (
	// ObservationArchiveSchemaVersion is the current archive schema: the
	// canonical payload of every observation is stored exactly once in the
	// archive's content-addressed payload table (keyed by its sha256), and
	// each observation entry is a projection that references those bytes by
	// data_sha256. Two observations that produced identical bytes therefore
	// share one archived payload.
	ObservationArchiveSchemaVersion = "observation-archive.v2"
	// observationArchiveSchemaV1 is the historical schema: every entry
	// carried its payload inline. Such an archive stays readable as recorded
	// history — its entries keep their original meaning and are never
	// rewritten into the current shape.
	observationArchiveSchemaV1 = "observation-archive.v1"
)

// RecordedObservation is one archived observation: the hash-pinned
// projection of a tool call the run recorded. Status, completeness, scope,
// evidence refs and the scope hashes are derived projections of the payload;
// the canonical payload itself is stored once in ObservationArchive.Payloads
// and referenced here by DataSHA256. In-memory callers still read the resolved
// bytes from Payload, which ReadObservationArchive fills from the table and
// WriteObservationArchive moves into it.
type RecordedObservation struct {
	ID               string                     `json:"id"`
	Tool             string                     `json:"tool"`
	Status           string                     `json:"status"`
	Completeness     evidencetools.Completeness `json:"completeness"`
	Scope            string                     `json:"scope"`
	Payload          json.RawMessage            `json:"-"`
	DataSHA256       string                     `json:"data_sha256,omitempty"`
	EvidenceRefs     []string                   `json:"evidence_refs,omitempty"`
	Limitations      []string                   `json:"limitations,omitempty"`
	SnapshotHash     string                     `json:"snapshot_hash,omitempty"`
	BuildContextHash string                     `json:"build_context_hash,omitempty"`
	RunID            string                     `json:"run_id,omitempty"`
	Role             VerificationRole           `json:"role,omitempty"`
	SessionID        string                     `json:"session_id,omitempty"`
	AssertionID      string                     `json:"assertion_id,omitempty"`
	Attempt          int                        `json:"attempt"`
	// Key is the full v4 acquisition identity of this entry. Role archives
	// never set it, so their wire format is unchanged. When present it must
	// equal the identity computed from the entry's own fields.
	Key *ObservationKey `json:"key,omitempty"`
	// Arguments is the canonical tool request that produced this
	// acquisition entry. It binds the archived bytes to the executed call;
	// replay compares it byte-for-byte with the canonical call arguments.
	Arguments json.RawMessage `json:"arguments,omitempty"`
}
type observationRecorder interface{ record(ToolObservation) }

func recordObservation(store ObservationStore, obs ToolObservation) {
	if r, ok := store.(observationRecorder); ok {
		r.record(obs)
	}
}

type ObservationStore interface{ Observations() []RecordedObservation }
type observationAttempt interface{ attemptNumber() int }

func attemptNumber(store ObservationStore) int {
	if s, ok := store.(observationAttempt); ok {
		return s.attemptNumber()
	}
	return 0
}
func observationID(prefix string, seq int, store ObservationStore) string {
	// Only retries carry an attempt-qualified id: the primary attempt keeps
	// the historical unattributed form, while every stability retry gets an
	// isolated id space so no attempt can resolve another attempt's evidence.
	if n := attemptNumber(store); n > 1 {
		return fmt.Sprintf("%s-a%d-%04d", prefix, n, seq)
	}
	return fmt.Sprintf("%s-%04d", prefix, seq)
}

type observationStore struct {
	mu           sync.Mutex
	attempt      int
	runID        string
	observations []RecordedObservation
}

// NewObservationStore returns a per-attempt store that stamps the attempt
// number on every recorded observation.
func NewObservationStore(attempt int) ObservationStore { return &observationStore{attempt: attempt} }

// NewRunObservationStore returns a per-attempt store that additionally stamps
// the owning run identity on every recorded observation, so the falsifier
// verifier can reject evidence recorded by another run.
func NewRunObservationStore(runID string, attempt int) ObservationStore {
	return &observationStore{attempt: attempt, runID: runID}
}
func (s *observationStore) attemptNumber() int { return s.attempt }

// AttemptRunID derives the deterministic run identity of one stability
// attempt: the same finding at the same attempt always gets the same id, so
// live verification and offline replay agree without extra state.
func AttemptRunID(findingID string, attempt int) string {
	return fmt.Sprintf("%s@attempt-%d", findingID, attempt)
}
func (s *observationStore) Observations() []RecordedObservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]RecordedObservation(nil), s.observations...)
}
func (s *observationStore) record(obs ToolObservation) {
	if obs.ID == "" {
		return
	}
	s.mu.Lock()
	for _, existing := range s.observations {
		if existing.ID == obs.ID {
			// One observation id is one canonical archive entry: a
			// repeated (cached) call re-records the same id and must not
			// mint a second binding — the per-call audit event already
			// covers the request.
			s.mu.Unlock()
			return
		}
	}
	s.mu.Unlock()
	payload := obs.Data
	if len(obs.archiveData) > 0 {
		payload = obs.archiveData
	}
	r := RecordedObservation{ID: obs.ID, Tool: obs.Tool, Status: obs.Status, Scope: obs.Scope, Payload: append(json.RawMessage(nil), payload...), DataSHA256: obs.DataSHA256, Limitations: append([]string(nil), obs.Limitations...), RunID: obs.RunID, Attempt: obs.Attempt}
	if r.RunID == "" {
		r.RunID = s.runID
	}
	if r.Attempt == 0 {
		r.Attempt = s.attempt
	}
	if obs.Coverage != "" {
		r.Completeness = evidencetools.Completeness(obs.Coverage)
	}
	if len(payload) > 0 {
		var raw evidencetools.Observation
		if json.Unmarshal(payload, &raw) == nil {
			r.EvidenceRefs = append([]string(nil), raw.EvidenceRefs...)
			if raw.ScopeDetails != nil {
				r.SnapshotHash = raw.ScopeDetails.SnapshotHash
				r.BuildContextHash = evidencetools.PinnedBuildContextHash(raw.ScopeDetails.BuildContext)
			}
		}
	}
	if r.DataSHA256 == "" && len(r.Payload) > 0 {
		h := sha256.Sum256(r.Payload)
		r.DataSHA256 = hex.EncodeToString(h[:])
	}
	s.mu.Lock()
	for _, existing := range s.observations {
		if existing.ID == obs.ID {
			s.mu.Unlock()
			return
		}
	}
	s.observations = append(s.observations, r)
	s.mu.Unlock()
}

// ObservationArchive is the persisted archive of one run's recorded
// observations. Payloads holds every distinct canonical observation payload
// exactly once, keyed by its sha256; Observations holds the hash-pinned
// projections that reference those payloads by DataSHA256. The payload is the
// canonical record — a display or audit projection never carries it a second
// time. SourceSpans retains the exact cited source bytes the run captured
// while validating quotations, so offline replay can re-verify a quotation
// without the working tree.
type ObservationArchive struct {
	SchemaVersion string                     `json:"schema_version"`
	Payloads      map[string]json.RawMessage `json:"payloads,omitempty"`
	Observations  []RecordedObservation      `json:"observations"`
	SourceSpans   []CapturedSourceSpan       `json:"source_spans,omitempty"`
}

// SourceSpanStore is implemented by an observation store that also captured
// exact source spans. WriteObservationArchive copies the spans into the
// archive; a store without captures simply omits them.
type SourceSpanStore interface {
	SourceSpans() []CapturedSourceSpan
}

// AddSourceSpan records one captured span, deduplicating by its exact
// identity. It rejects a span whose text digest does not match its bytes.
func (a *ObservationArchive) AddSourceSpan(span CapturedSourceSpan) error {
	if err := span.Validate(); err != nil {
		return err
	}
	for _, existing := range a.SourceSpans {
		if existing.Path == span.Path && existing.StartLine == span.StartLine &&
			existing.EndLine == span.EndLine && strings.EqualFold(existing.SHA256, span.SHA256) {
			return nil
		}
	}
	a.SourceSpans = append(a.SourceSpans, span)
	return nil
}

// SourceSpanFor returns the exact captured span a file locator names.
func (a ObservationArchive) SourceSpanFor(locator string) (CapturedSourceSpan, bool) {
	loc, err := parseFileLocator(locator)
	if err != nil {
		return CapturedSourceSpan{}, false
	}
	for _, span := range a.SourceSpans {
		if span.coversLocator(loc) && span.Validate() == nil {
			return span, true
		}
	}
	return CapturedSourceSpan{}, false
}

// FindRecordedObservation resolves one observation locator against a role's
// recorded observations. The exact spelling wins; otherwise ids compare
// normalized and only an unambiguous match resolves. An ambiguous id never
// resolves to an arbitrary observation.
func FindRecordedObservation(observations []RecordedObservation, locator string) (*RecordedObservation, bool) {
	id, _, ok := parseDetLocator(locator)
	if !ok {
		return nil, false
	}
	scheme := observationLocatorScheme(locator)
	exact := -1
	for i := range observations {
		if observations[i].ID != id {
			continue
		}
		if exact >= 0 {
			return nil, false
		}
		exact = i
	}
	if exact >= 0 {
		return &observations[exact], true
	}
	want := normalizeObservationID(id)
	found := -1
	for i := range observations {
		if normalizeObservationID(observations[i].ID) != want {
			continue
		}
		if found >= 0 {
			return nil, false
		}
		found = i
	}
	if found < 0 && scheme != "" {
		// A deterministic id already carries its scheme prefix
		// ("det-0002"). The prompt asks for "det:<observation-id>", but
		// models routinely write "det:0002". Resolve that spelling only
		// when it names exactly one recorded observation.
		prefixed := normalizeObservationID(strings.TrimSuffix(scheme, ":") + "-" + id)
		for i := range observations {
			if normalizeObservationID(observations[i].ID) != prefixed {
				continue
			}
			if found >= 0 {
				return nil, false
			}
			found = i
		}
	}
	if found < 0 {
		return nil, false
	}
	return &observations[found], true
}

func observationLocatorScheme(locator string) string {
	for _, scheme := range observationIDSchemes {
		if len(locator) > len(scheme) && strings.EqualFold(locator[:len(scheme)], scheme) {
			return strings.ToLower(scheme)
		}
	}
	return ""
}

// ObservationLocatorID reports whether a locator names a recorded
// observation and returns its id. It is the shape test a verifier uses before
// deciding that a missing observation is a broken binding rather than a
// different evidence form.
func ObservationLocatorID(locator string) (string, bool) {
	id, _, ok := parseDetLocator(locator)
	return id, ok
}

// validateSourceSpans checks every archived capture's internal integrity.
func (a ObservationArchive) validateSourceSpans() error {
	seen := map[string]bool{}
	for _, span := range a.SourceSpans {
		if err := span.Validate(); err != nil {
			return fmt.Errorf("triage: observation archive: %w", err)
		}
		key := span.Path + "\x00" + fmt.Sprint(span.StartLine) + "\x00" + fmt.Sprint(span.EndLine) + "\x00" + span.SHA256
		if seen[key] {
			return fmt.Errorf("triage: observation archive repeats captured span %s:%d-%d", span.Path, span.StartLine, span.EndLine)
		}
		seen[key] = true
	}
	return nil
}

// observationArchiveV1 is the historical wire form: each entry carried its
// payload inline. It is read as history only.
type observationArchiveV1 struct {
	SchemaVersion string                  `json:"schema_version"`
	Observations  []recordedObservationV1 `json:"observations"`
}

// recordedObservationV1 is the historical entry: the current projection plus
// the inline payload the schema carried before the payload table existed.
type recordedObservationV1 struct {
	RecordedObservation
	Payload json.RawMessage `json:"payload,omitempty"`
}

type observationSliceStore struct{ items []RecordedObservation }

func (s observationSliceStore) Observations() []RecordedObservation {
	return append([]RecordedObservation(nil), s.items...)
}

func WriteObservationArchive(ctx context.Context, path string, store ObservationStore) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	archive := ObservationArchive{
		SchemaVersion: ObservationArchiveSchemaVersion,
		Payloads:      map[string]json.RawMessage{},
	}
	if store != nil {
		// The archive stores each observation id once: the first recorded
		// entry is canonical — a repeat (e.g. a cached call) adds an audit
		// event, never a second binding. The payload table stores each
		// distinct payload once no matter how many entries reference it.
		seen := map[string]bool{}
		for _, o := range store.Observations() {
			if o.ID != "" && seen[o.ID] {
				continue
			}
			seen[o.ID] = true
			archive.projectPayload(&o)
			archive.Observations = append(archive.Observations, o)
		}
		if spans, ok := store.(SourceSpanStore); ok {
			for _, span := range spans.SourceSpans() {
				if err := archive.AddSourceSpan(span); err != nil {
					return fmt.Errorf("triage: observation archive source span: %w", err)
				}
			}
		}
	}
	b, err := json.MarshalIndent(archive, "", "  ")
	if err != nil {
		return fmt.Errorf("triage: encode observation archive: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".observation-archive-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	return nil
}

// projectPayload moves one entry's canonical payload into the archive's
// content-addressed table and reduces the entry to a digest reference. The
// payload is stored once, in compact form, under the digest the entry names —
// so a read-then-write round trip keeps the same reference. An entry whose
// recorded digest disagrees with its bytes keeps a reference nothing
// resolves: the writer never invents a digest that would make a tampered
// record load.
func (a *ObservationArchive) projectPayload(o *RecordedObservation) {
	if len(o.Payload) == 0 {
		return
	}
	compact := compactPayload(o.Payload)
	sum := hex.EncodeToString(sha256Sum(compact))
	if o.DataSHA256 == "" {
		o.DataSHA256 = sum
	}
	if payloadDigestMatches(o.Payload, o.DataSHA256) {
		if _, ok := a.Payloads[o.DataSHA256]; !ok {
			a.Payloads[o.DataSHA256] = compact
		}
	}
	o.Payload = nil
}

func ReadObservationArchive(path string) (ObservationArchive, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ObservationArchive{}, err
	}
	var head struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return ObservationArchive{}, fmt.Errorf("triage: observation archive: %w", err)
	}
	switch head.SchemaVersion {
	case ObservationArchiveSchemaVersion, AcquisitionObservationArchiveSchemaVersion:
		var a ObservationArchive
		if err := json.Unmarshal(b, &a); err != nil {
			return a, fmt.Errorf("triage: observation archive: %w", err)
		}
		if a.SchemaVersion == AcquisitionObservationArchiveSchemaVersion {
			for _, obs := range a.Observations {
				if obs.Key == nil || !obs.Key.Complete() {
					return a, fmt.Errorf("triage: acquisition observation %q has no complete v4 key", obs.ID)
				}
				if obs.Key.ObservationID != obs.ID || obs.Key.Tool != obs.Tool {
					return a, fmt.Errorf("triage: acquisition observation %q key does not match its entry", obs.ID)
				}
			}
		}
		if err := a.resolvePayloads(); err != nil {
			return a, err
		}
		if err := a.validateSourceSpans(); err != nil {
			return a, err
		}
		return a, nil
	case observationArchiveSchemaV1:
		var historical observationArchiveV1
		if err := json.Unmarshal(b, &historical); err != nil {
			return ObservationArchive{}, fmt.Errorf("triage: historical observation archive: %w", err)
		}
		return historical.current()
	default:
		return ObservationArchive{}, fmt.Errorf("triage: observation archive schema %q is not %s", head.SchemaVersion, ObservationArchiveSchemaVersion)
	}
}

// resolvePayloads binds every entry to the payload its digest names and
// verifies the bytes still hash to that digest: an unresolved reference or a
// swapped payload is a read error, so no locator can resolve against
// tampered evidence.
func (a ObservationArchive) resolvePayloads() error {
	for i := range a.Observations {
		o := &a.Observations[i]
		if o.DataSHA256 == "" {
			continue
		}
		payload, ok := a.Payloads[o.DataSHA256]
		if !ok {
			return fmt.Errorf("triage: observation %s: payload %s is not archived", o.ID, o.DataSHA256)
		}
		canonical, err := canonicalArchivedPayload(payload, o.DataSHA256)
		if err != nil {
			return fmt.Errorf("triage: observation %s: %w", o.ID, err)
		}
		o.Payload = canonical
	}
	return nil
}

// canonicalArchivedPayload returns the exact bytes the recorded digest names.
// The archive is persisted with indentation, so a payload table entry reloads
// as the canonical compact bytes re-indented by the document encoder, while
// live tool payloads are compact json.Marshal output. Resolving to the compact
// form restores the bytes the run recorded: a quote containment check and any
// digest comparison then see the same payload live and offline instead of a
// formatting-equivalent document. Bytes that hash verbatim to the digest are
// kept as stored, so a non-JSON or already-canonical payload is never altered.
func canonicalArchivedPayload(payload json.RawMessage, digest string) (json.RawMessage, error) {
	if hex.EncodeToString(sha256Sum(payload)) == digest {
		return append(json.RawMessage(nil), payload...), nil
	}
	compact := compactPayload(payload)
	if hex.EncodeToString(sha256Sum(compact)) == digest {
		return compact, nil
	}
	return nil, errors.New("data hash mismatch")
}

// payloadDigestMatches reports whether payload hashes to digest verbatim or
// after compaction. The archive is persisted with indentation, so a reloaded
// payload carries formatting whitespace the original compact marshal did not
// have; the digest always names the canonical compact bytes.
func payloadDigestMatches(payload json.RawMessage, digest string) bool {
	if digest == "" {
		return true
	}
	if hex.EncodeToString(sha256Sum(payload)) == digest {
		return true
	}
	return hex.EncodeToString(sha256Sum(compactPayload(payload))) == digest
}

// compactPayload returns the canonical compact form of a JSON payload. Bytes
// that are not valid JSON are returned unchanged, so a malformed payload still
// keeps its own digest and fails closed on the recorded comparison.
func compactPayload(payload json.RawMessage) json.RawMessage {
	var buf bytes.Buffer
	if err := json.Compact(&buf, payload); err != nil {
		return append(json.RawMessage(nil), payload...)
	}
	return append(json.RawMessage(nil), buf.Bytes()...)
}

// current converts a historical v1 archive into the in-memory archive shape,
// keeping every entry's recorded inline payload and verifying it against its
// data_sha256 exactly as the v1 reader did. History is read, never upgraded.
func (h observationArchiveV1) current() (ObservationArchive, error) {
	a := ObservationArchive{
		SchemaVersion: h.SchemaVersion,
		Payloads:      map[string]json.RawMessage{},
		Observations:  make([]RecordedObservation, 0, len(h.Observations)),
	}
	for _, legacy := range h.Observations {
		o := legacy.RecordedObservation
		o.Payload = legacy.Payload
		if len(o.Payload) > 0 && !payloadDigestMatches(o.Payload, o.DataSHA256) {
			return a, fmt.Errorf("triage: observation %s: data hash mismatch", o.ID)
		}
		a.Observations = append(a.Observations, o)
	}
	return a, nil
}
func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
