package triage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type archiveSpanStore struct {
	ObservationStore
	spans []CapturedSourceSpan
}

func (s archiveSpanStore) SourceSpans() []CapturedSourceSpan { return s.spans }

// TestFindRecordedObservationSchemeShorthand pins the model-facing form:
// recorded deterministic ids already carry the scheme prefix, while a
// citation may spell only the numeric suffix. The shorthand resolves only
// when it names exactly one recorded observation.
func TestFindRecordedObservationSchemeShorthand(t *testing.T) {
	observations := []RecordedObservation{{ID: "det-0002"}, {ID: "det-0003"}}
	for _, locator := range []string{"det:det-0002", "det:0002", "DET:DET-0002"} {
		obs, ok := FindRecordedObservation(observations, locator)
		if !ok || obs.ID != "det-0002" {
			t.Fatalf("FindRecordedObservation(%q) = %+v, %v; want det-0002", locator, obs, ok)
		}
	}
	if obs, ok := FindRecordedObservation(observations, "det:9999"); ok {
		t.Fatalf("resolved absent suffix to %+v", obs)
	}
	if obs, ok := FindRecordedObservation([]RecordedObservation{{ID: "det-0002"}, {ID: "obs-0002"}}, "det:0002"); !ok || obs.ID != "det-0002" {
		t.Fatalf("scheme shorthand did not select the det id: %+v, %v", obs, ok)
	}
	if obs, ok := FindRecordedObservation([]RecordedObservation{{ID: "det-0002"}, {ID: "det-0002"}}, "det:0002"); ok {
		t.Fatalf("ambiguous shorthand resolved to %+v", obs)
	}
}

// TestQuoteBindingObservationArchive pins that exact captured spans survive
// the archive round trip and that a tampered span fails validation on read.
func TestQuoteBindingObservationArchive(t *testing.T) {
	store := NewRunObservationStore("run-span", 1)
	fileText := "line 1\nline 2\nline 3\n"
	span := newCapturedSourceSpan("main.go", 1, 2, "line 1\nline 2\n", fileText, sourceSpanSHA(fileText))
	path := filepath.Join(t.TempDir(), "observation-archive.json")
	if err := WriteObservationArchive(context.Background(), path, archiveSpanStore{ObservationStore: store, spans: []CapturedSourceSpan{span}}); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	archive, err := ReadObservationArchive(path)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	got, ok := archive.SourceSpanFor("main.go:1-2")
	if !ok {
		t.Fatalf("archived span not resolved: %+v", archive.SourceSpans)
	}
	if got.Text != span.Text || got.SHA256 != span.SHA256 || got.FileSHA256 != span.FileSHA256 {
		t.Fatalf("archived span drifted: %+v", got)
	}
	if _, ok := archive.SourceSpanFor("main.go:2-3"); ok {
		t.Fatal("archive resolved a non-captured citation")
	}
	before := len(archive.SourceSpans)
	if err := archive.AddSourceSpan(got); err != nil {
		t.Fatalf("dedupe add: %v", err)
	}
	if len(archive.SourceSpans) != before {
		t.Fatal("archive dedupe appended an identical span")
	}

	archive.SourceSpans[0].Text = "tampered\n"
	data, err := json.Marshal(archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadObservationArchive(path); err == nil || !strings.Contains(err.Error(), "captured source span") {
		t.Fatalf("tampered archive read = %v, want captured-span validation error", err)
	}
}

// TestToolExecutorObservationsAreCollected pins that DeterministicTools and
// ToolSet both expose their recorded observations to the runner: without
// this delegation the archive stays empty, the build context is lost, and
// the falsifier verifier refuses to admit a proof. Parts sharing one store
// surface each recorded id exactly once — a repeated (cached) call never
// mints a second binding. (The V2 original also covered ReadOnlyTools,
// which is deferred to the S-06b slice.)
func TestToolExecutorObservationsAreCollected(t *testing.T) {
	store := NewRunObservationStore("run-test", 1)
	rec, ok := interface{}(store).(ObservationStore)
	if !ok {
		t.Fatal("observation store does not implement ObservationStore")
	}
	recordObservation(store, ToolObservation{ID: "obs-1", Tool: "read_file"})
	recordObservation(store, ToolObservation{ID: "det-1", Tool: "find_symbol"})
	if got := rec.Observations(); len(got) != 2 || got[0].ID != "obs-1" {
		t.Fatalf("store.Observations = %+v", got)
	}

	det := &DeterministicTools{ObservationStore: store}
	drec, ok := interface{}(det).(ObservationStore)
	if !ok {
		t.Fatal("DeterministicTools does not implement ObservationStore")
	}
	if got := drec.Observations(); len(got) != 2 {
		t.Fatalf("DeterministicTools.Observations = %+v", got)
	}

	set := &ToolSet{Parts: []ToolExecutor{&fakeExecutor{defs: []string{"read_file"}}, det}}
	srec, ok := interface{}(set).(ObservationStore)
	if !ok {
		t.Fatal("ToolSet does not implement ObservationStore")
	}
	if got := srec.Observations(); len(got) != 2 {
		t.Fatalf("ToolSet.Observations = %+v (want the 2 recorded ids once each)", got)
	}
}

// TestObservationStoreDedup: one observation id is one canonical archive
// entry — a repeated record (the cached-call path) keeps the first entry,
// while every request still produced its own audit event upstream.
func TestObservationStoreDedup(t *testing.T) {
	store := NewRunObservationStore("run-test", 1)
	payload := json.RawMessage(`{"total":3}`)
	sum := sha256.Sum256(payload)
	first := ToolObservation{ID: "obs-0001", Tool: "list_files", Status: ToolStatusOK,
		Data: payload, DataSHA256: hex.EncodeToString(sum[:])}
	recordObservation(store, first)
	// The cached replay re-records the same id, marked served from cache:
	// the archive keeps the canonical entry, limitations and all.
	replayed := first
	replayed.Limitations = []string{"served from cache"}
	recordObservation(store, replayed)
	recordObservation(store, ToolObservation{ID: "obs-0002", Tool: "read_file", Status: ToolStatusOK})

	got := store.Observations()
	if len(got) != 2 {
		t.Fatalf("observations = %d, want 2 (no duplicate id)", len(got))
	}
	if got[0].ID != "obs-0001" || len(got[0].Limitations) != 0 {
		t.Fatalf("canonical entry replaced by the replay: %+v", got[0])
	}

	// The written archive is deduplicated even for a slice store that
	// already contains duplicates.
	path := filepath.Join(t.TempDir(), "observation-archive.json")
	dup := observationSliceStore{items: []RecordedObservation{got[0], got[0], got[1]}}
	if err := WriteObservationArchive(context.Background(), path, dup); err != nil {
		t.Fatal(err)
	}
	a, err := ReadObservationArchive(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Observations) != 2 {
		t.Fatalf("archive observations = %d, want 2", len(a.Observations))
	}
}

// TestObservationArchiveResolvesCanonicalPayloadBytes pins the replay
// admission fix for the v6 Headscale drift: the live verifier saw the compact
// json.Marshal payload from the tool call, while the archive document stores
// that payload re-indented. A quote present in the live bytes must still be
// present, and DataSHA256 must name the resolved bytes, after a reload.
func TestObservationArchiveResolvesCanonicalPayloadBytes(t *testing.T) {
	const (
		quote   = `{"import_path":"golang.org/x/net/html","status":"present"}`
		payload = `{"tool":"package-inventory","tool_status":"OK","completeness":"COMPLETE","data":{"closure_complete":true,"affected_packages":[{"import_path":"golang.org/x/net/html","status":"present"}]}}`
	)
	store := NewRunObservationStore("run-canonical-payload", 1)
	recordObservation(store, ToolObservation{
		ID: "det-0001", Tool: "package-inventory", Status: ToolStatusOK,
		Coverage: "COMPLETE", Data: json.RawMessage(payload),
	})
	path := filepath.Join(t.TempDir(), "obs.json")
	if err := WriteObservationArchive(context.Background(), path, store); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The divergence only exists when the persisted document is indented:
	// assert the on-disk payload does not contain the compact quote, so this
	// fixture would fail before resolvePayloads restores the canonical bytes.
	var wire struct {
		Payloads map[string]json.RawMessage `json:"payloads"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("archive does not parse: %v", err)
	}
	if len(wire.Payloads) != 1 {
		t.Fatalf("payload table = %d entries, want 1", len(wire.Payloads))
	}
	for _, stored := range wire.Payloads {
		if bytes.Contains(stored, []byte(quote)) {
			t.Fatalf("fixture payload is not indented on disk; it does not reproduce the archive-read divergence: %s", stored)
		}
	}

	a, err := ReadObservationArchive(path)
	if err != nil {
		t.Fatal(err)
	}
	o := a.Observations[0]
	sum := sha256.Sum256(o.Payload)
	if got := hex.EncodeToString(sum[:]); got != o.DataSHA256 {
		t.Fatalf("resolved payload hashes to %s, recorded data_sha256 is %s", got, o.DataSHA256)
	}
	if !bytes.Contains(o.Payload, []byte(quote)) {
		t.Fatalf("resolved payload does not contain the live quote %q: %s", quote, o.Payload)
	}
}

// TestObservationArchiveRoundTripAndTamper: a persisted archive reloads
// hash-valid, and a payload that no longer matches its data_sha256 is a
// read error — a tampered archive can never feed locators.
func TestObservationArchiveRoundTripAndTamper(t *testing.T) {
	store := NewRunObservationStore("run-x", 1)
	recordObservation(store, ToolObservation{
		ID: "det-0001", Tool: "find_callers", Status: ToolStatusOK,
		Coverage: "COMPLETE",
		Data:     json.RawMessage(`{"count":2}`),
	})
	path := filepath.Join(t.TempDir(), "obs.json")
	if err := WriteObservationArchive(context.Background(), path, store); err != nil {
		t.Fatal(err)
	}
	a, err := ReadObservationArchive(path)
	if err != nil {
		t.Fatal(err)
	}
	if a.SchemaVersion != ObservationArchiveSchemaVersion || len(a.Observations) != 1 {
		t.Fatalf("archive = %+v", a)
	}
	o := a.Observations[0]
	if o.ID != "det-0001" || o.DataSHA256 == "" || o.Completeness != "COMPLETE" {
		t.Fatalf("observation = %+v", o)
	}
	if string(o.Payload) == "" {
		t.Fatalf("observation %s resolved no payload", o.ID)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, o.Payload); err != nil || compact.String() != `{"count":2}` {
		t.Fatalf("resolved payload = %s", o.Payload)
	}
	// Tamper with the archived payload while keeping its digest key: the
	// bytes no longer hash to the digest that names them, so the read fails.
	a.Payloads[o.DataSHA256] = json.RawMessage(`{"count":3}`)
	raw, _ := json.Marshal(a)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadObservationArchive(path); err == nil {
		t.Fatal("tampered archive must fail the data hash check")
	}
}

// TestArchiveDoesNotDuplicateFullPayload pins the archive's canonical-payload
// contract: the payload bytes are stored once, in the content-addressed
// payload table, and every observation entry references them by data_sha256.
// Two observations that produced identical bytes — the normal cache/repeat
// case — must not store the payload twice, and the archive carries no inline
// payload copy beside the table.
func TestArchiveDoesNotDuplicateFullPayload(t *testing.T) {
	// A unique marker makes the payload's stored occurrences countable.
	const marker = "canonical-payload-marker-6f1c2a"
	payload := json.RawMessage(`{"marker":"` + marker + `","count":2,"call_sites":[{"file":"main.go","line":3}]}`)
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	store := NewRunObservationStore("run-dedup", 1)
	// Two distinct observation ids with byte-identical payloads.
	recordObservation(store, ToolObservation{ID: "det-0001", Tool: "find_callers", Status: ToolStatusOK, Data: payload})
	recordObservation(store, ToolObservation{ID: "det-0002", Tool: "find_references", Status: ToolStatusOK, Data: payload})

	path := filepath.Join(t.TempDir(), "obs.json")
	if err := WriteObservationArchive(context.Background(), path, store); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := bytes.Count(raw, []byte(marker)); got != 1 {
		t.Fatalf("payload stored %d times, want exactly once\n%s", got, raw)
	}
	var wire struct {
		SchemaVersion string                       `json:"schema_version"`
		Payloads      map[string]json.RawMessage   `json:"payloads"`
		Observations  []map[string]json.RawMessage `json:"observations"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("archive does not parse: %v", err)
	}
	if len(wire.Payloads) != 1 {
		t.Fatalf("payload table = %d entries, want the one canonical payload", len(wire.Payloads))
	}
	if _, ok := wire.Payloads[digest]; !ok {
		t.Fatalf("payload table is not keyed by the payload digest %s: %v", digest, wire.Payloads)
	}
	for _, entry := range wire.Observations {
		if inline, ok := entry["payload"]; ok && len(inline) > 0 {
			t.Fatalf("observation entry %s still carries an inline payload copy: %s", entry["id"], inline)
		}
		var got string
		if err := json.Unmarshal(entry["data_sha256"], &got); err != nil || got != digest {
			t.Fatalf("observation entry %s does not reference the canonical digest: %s", entry["id"], entry["data_sha256"])
		}
	}

	// The projection still resolves to the canonical bytes for every reader.
	a, err := ReadObservationArchive(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Observations) != 2 {
		t.Fatalf("archive observations = %d, want 2", len(a.Observations))
	}
	var want bytes.Buffer
	if err := json.Compact(&want, payload); err != nil {
		t.Fatal(err)
	}
	for _, o := range a.Observations {
		var got bytes.Buffer
		if err := json.Compact(&got, o.Payload); err != nil {
			t.Fatalf("observation %s resolved an unparsable payload: %v", o.ID, err)
		}
		if !bytes.Equal(got.Bytes(), want.Bytes()) || o.DataSHA256 != digest {
			t.Fatalf("observation %s did not resolve the canonical payload: %+v", o.ID, o)
		}
	}
}
