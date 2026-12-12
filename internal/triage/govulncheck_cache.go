package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// --- single flight --------------------------------------------------------

// govulncheckFlight is one running scan shared by callers with the same final
// cache key. The owner writes scan before closing done, so a waiter that
// receives from done reads a published, read-only result. purpose is the
// owner's purpose: only a best-effort owner hands a deciding waiter an
// unusable result that the waiter must replace with its own deciding flight.
type govulncheckFlight struct {
	done    chan struct{}
	scan    *GovulncheckScan
	purpose GovulncheckPurpose
}

// govulncheckFlights shares concurrent scans inside one process, keyed by the
// final cache key. The same snapshot measured for two cases is one execution
// and one cache write, not two.
var govulncheckFlights = struct {
	sync.Mutex
	calls map[string]*govulncheckFlight
}{calls: map[string]*govulncheckFlight{}}

// govulncheckFlightJoined is a test hook called after a caller joins an
// existing flight. Tests use it instead of sleeping to know the waiter is
// registered before they cancel it or release the owner.
var govulncheckFlightJoined func(key string)

// withGovulncheckFlight runs one scan per key at a time. The first caller owns
// the scan; later callers wait for its published result or for their own
// context to end. A positive waitLimit additionally bounds the waiter's wait
// without touching the owner: a best-effort caller must not spend the case
// deadline behind another case's scan. A canceled or expired waiter returns
// its own did-not-start timeout and never touches the flight, the map entry or
// the disk.
//
// A complete ok owner result is shared by every waiter. When a best-effort
// owner ends without one, a live deciding waiter does not inherit the shorter
// budget: it loops and becomes (or joins) a successor deciding flight for the
// same key under its own budget. A best-effort waiter never starts a
// successor; it returns the owner's result.
func withGovulncheckFlight(ctx context.Context, key string, purpose GovulncheckPurpose, waitLimit time.Duration, run func() *GovulncheckScan) *GovulncheckScan {
	for {
		govulncheckFlights.Lock()
		flight, joined := govulncheckFlights.calls[key]
		if !joined {
			flight = &govulncheckFlight{done: make(chan struct{}), purpose: purpose}
			govulncheckFlights.calls[key] = flight
			govulncheckFlights.Unlock()
			scan := run()
			govulncheckFlights.Lock()
			flight.scan = scan
			close(flight.done)
			delete(govulncheckFlights.calls, key)
			govulncheckFlights.Unlock()
			return scan
		}
		govulncheckFlights.Unlock()
		if govulncheckFlightJoined != nil {
			govulncheckFlightJoined(key)
		}
		waitCtx := ctx
		if waitLimit > 0 {
			var cancel context.CancelFunc
			waitCtx, cancel = context.WithTimeout(ctx, waitLimit)
			defer cancel()
		}
		select {
		case <-flight.done:
		case <-waitCtx.Done():
			// The flight is the owner's measurement; this caller's own
			// cancellation or wait limit did not scan anything.
			return &GovulncheckScan{Status: govulncheckStatusTimeout, Reason: govulncheckDidNotStartReason(waitCtx.Err())}
		}
		scan := flight.scan
		reusable := scan != nil && scan.Status == govulncheckStatusOK &&
			(flight.purpose != GovulncheckBestEffort || len(scan.FailedRoots) == 0)
		if reusable || purpose != GovulncheckDeciding || flight.purpose != GovulncheckBestEffort {
			return scan
		}
		// The deciding waiter has the time and the record rule to measure for
		// itself; the loop either claims the successor flight or joins it.
	}
}

// govulncheckDidNotStartReason names a measurement that was never taken, so
// it can never be persisted or presented as the scanner's result.
func govulncheckDidNotStartReason(err error) string {
	reason := "govulncheck did not start"
	if err != nil {
		reason += ": " + err.Error()
	}
	return reason
}

// --- terminal failure record ----------------------------------------------

// govulncheckFailureTTL is how long a terminal failure suppresses a retry of
// the same measurement. A memory kill or a timeout of the same snapshot tends
// to repeat; a day later the machine or the budget may have changed.
const govulncheckFailureTTL = 24 * time.Hour

// govulncheckFailureRecord is the sidecar of a terminal failed or timed-out
// scan: the status, the reason a reader would have seen, and the write time
// that starts the retry window.
type govulncheckFailureRecord struct {
	Status    string    `json:"status"`
	Reason    string    `json:"reason"`
	WrittenAt time.Time `json:"written_at"`
	// Layout binds the record to the content-addressed cache. A record
	// written for the old keyed stream layout is not trusted.
	Layout string `json:"layout"`
}

// govulncheckFailureLayout is the current cache layout of a failure record.
const govulncheckFailureLayout = "stream-v2"

// readGovulncheckFailure returns the stored failure for a scan that must not
// run again yet. A missing, malformed, old-layout or unrelated record does not
// suppress a scan; a record at or past its lifetime is deleted and also does
// not.
func readGovulncheckFailure(path string, now time.Time) *GovulncheckScan {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var rec govulncheckFailureRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil
	}
	if rec.Layout != govulncheckFailureLayout {
		os.Remove(path)
		return nil
	}
	if rec.Status != govulncheckStatusFailed && rec.Status != govulncheckStatusTimeout {
		return nil
	}
	if now.Sub(rec.WrittenAt) >= govulncheckFailureTTL {
		os.Remove(path)
		return nil
	}
	return &GovulncheckScan{Status: rec.Status, Reason: "cached: " + rec.Reason}
}

// writeGovulncheckFailure persists a terminal execution failure. Only a
// failed or timed-out scan is a scanner result worth remembering; unavailable
// means the tool never ran, and a cache write error is not a measurement.
func writeGovulncheckFailure(path string, scan *GovulncheckScan, now time.Time) error {
	if scan == nil {
		return fmt.Errorf("govulncheck failure: nil scan")
	}
	if scan.Status != govulncheckStatusFailed && scan.Status != govulncheckStatusTimeout {
		return fmt.Errorf("govulncheck failure: status %q is not a terminal failure", scan.Status)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.Marshal(govulncheckFailureRecord{
		Status:    scan.Status,
		Reason:    scan.Reason,
		WrittenAt: now,
		Layout:    govulncheckFailureLayout,
	})
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'))
}

// recordGovulncheckFailure writes the sidecar for a terminal execution
// result, but only for a deciding scan: a best-effort scan corroborates an
// accepted answer and a transient budget must never suppress the deciding scan
// of a later case with the same key. Persistence is an economy, not a
// measurement: a write error is logged and the measured status/reason still
// returns.
func recordGovulncheckFailure(path string, scan *GovulncheckScan, purpose GovulncheckPurpose, log func(string, ...any)) {
	if purpose != GovulncheckDeciding {
		return
	}
	if scan.Status != govulncheckStatusFailed && scan.Status != govulncheckStatusTimeout {
		return
	}
	if err := writeGovulncheckFailure(path, scan, time.Now()); err != nil && log != nil {
		log("triage: govulncheck failure record: %v", err)
	}
}

// clearGovulncheckFailure removes a failure record that a successful
// measurement has made obsolete.
func clearGovulncheckFailure(path string, log func(string, ...any)) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && log != nil {
		log("triage: remove govulncheck failure record: %v", err)
	}
}

// invalidateGovulncheckCache removes an entry that is not a usable
// measurement. The content-addressed stream is immutable and may be shared
// with another entry, so it is left in place.
func invalidateGovulncheckCache(entryPath string, log func(string, ...any)) {
	if err := os.Remove(entryPath); err != nil && !errors.Is(err, os.ErrNotExist) && log != nil {
		log("triage: remove govulncheck cache entry: %v", err)
	}
}

// invalidateLegacyGovulncheckCache removes the pre-content-addressed stream
// and metadata pair. It is never read as a measurement.
func invalidateLegacyGovulncheckCache(cacheDir, key string, log func(string, ...any)) {
	streamPath, metaPath := govulncheckLegacyCachePaths(cacheDir, key)
	for _, path := range []string{metaPath, streamPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && log != nil {
			log("triage: remove legacy govulncheck cache entry: %v", err)
		}
	}
}

// --- scanner and go versions ---------------------------------------------

// govulncheckVersionEntry is one in-process `govulncheck -version` probe.
// done closes after the versions are published, success or miss.
type govulncheckVersionEntry struct {
	done      chan struct{}
	tool      string
	goVersion string
}

// govulncheckVersionMemo keeps one probe per binary, repository and database.
// The probe runs before the disk cache can be keyed, so without the memo every
// cache hit and every joined flight pays another process and, with the default
// database, another network round trip.
var govulncheckVersionMemo = struct {
	sync.Mutex
	entries map[string]*govulncheckVersionEntry
}{entries: map[string]*govulncheckVersionEntry{}}

// readGovulncheckVersions returns the scanner and go versions for one
// (binary, repository, database) triple. The first caller starts one bounded
// probe; other callers wait for its published result or their own context end.
// A failed or timed-out probe publishes an empty miss so later callers never
// wait on it.
func readGovulncheckVersions(ctx context.Context, bin, dir, db string) (tool, goVersion string) {
	key := bin + "\x00" + dir + "\x00" + strings.TrimSpace(db)
	govulncheckVersionMemo.Lock()
	entry, ok := govulncheckVersionMemo.entries[key]
	if !ok {
		entry = &govulncheckVersionEntry{done: make(chan struct{})}
		govulncheckVersionMemo.entries[key] = entry
	}
	govulncheckVersionMemo.Unlock()

	if ok {
		select {
		case <-entry.done:
			return entry.tool, entry.goVersion
		case <-ctx.Done():
			return "", ""
		}
	}

	go func() {
		// The memo is process-wide: its probe must not inherit any one
		// caller's cancellation. Callers wait independently; the probe
		// publishes a miss after its own bounded budget.
		tool, goVersion := probeGovulncheckVersions(context.Background(), bin, dir, db)
		govulncheckVersionMemo.Lock()
		entry.tool = tool
		entry.goVersion = goVersion
		govulncheckVersionMemo.Unlock()
		close(entry.done)
	}()

	select {
	case <-entry.done:
		return entry.tool, entry.goVersion
	case <-ctx.Done():
		return "", ""
	}
}

// govulncheckVersionProbeTimeout bounds one version probe. It is a variable
// so a test can prove that a probe whose child holds the pipes still publishes
// a miss instead of blocking the memo entry forever.
var govulncheckVersionProbeTimeout = 30 * time.Second

// probeGovulncheckVersions runs the one `govulncheck -version` call. The
// configured database is passed through so a local mirror is not bypassed by
// the probe; a probe failure or timeout is an empty version, not a scan
// failure.
func probeGovulncheckVersions(ctx context.Context, bin, dir, db string) (tool, goVersion string) {
	vctx, cancel := context.WithTimeout(ctx, govulncheckVersionProbeTimeout)
	defer cancel()
	args := []string{"-version"}
	if db = strings.TrimSpace(db); db != "" {
		args = append(args, "-db", db)
	}
	var out bytes.Buffer
	cmd, err := startGovulncheckProcess(vctx, bin, dir, args, setEnvValue(os.Environ(), "LLM_API_KEY", ""), &out, io.Discard)
	if err != nil {
		return "", ""
	}
	if err := cmd.Wait(); err != nil {
		return "", ""
	}
	for _, line := range strings.Split(out.String(), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "Scanner":
			tool = strings.TrimPrefix(strings.TrimSpace(value), "govulncheck@")
		case "Go":
			goVersion = strings.TrimSpace(value)
		}
	}
	return tool, goVersion
}

// --- database freshness ---------------------------------------------------

const (
	// govulncheckDefaultDB is the database govulncheck uses without -db. Its
	// freshness matters even when the configuration leaves the flag empty.
	govulncheckDefaultDB = "https://vuln.go.dev"
	// govulncheckDBTimeout bounds the one freshness lookup per process and
	// database URL. The metadata is tiny; a slow mirror must not hold a case.
	govulncheckDBTimeout = 10 * time.Second
)

// govulncheckDBEntry is one in-process freshness lookup. done closes after
// modified is published, success or miss.
type govulncheckDBEntry struct {
	done     chan struct{}
	modified string
}

// govulncheckDBMemo keeps one lookup per effective database URL. A miss is
// memoized too: an unreadable database must not cost a request per case.
var govulncheckDBMemo = struct {
	sync.Mutex
	entries map[string]*govulncheckDBEntry
}{entries: map[string]*govulncheckDBEntry{}}

// govulncheckEffectiveDB is the URL the freshness lookup addresses. The
// configured value stays untouched in the cache key; this form only removes
// the defaulting and a trailing slash so equivalent URLs share one lookup.
func govulncheckEffectiveDB(db string) string {
	db = strings.TrimSpace(db)
	if db == "" {
		db = govulncheckDefaultDB
	}
	return strings.TrimRight(db, "/")
}

// govulncheckDBModified returns the database's last modification time for the
// cache key, or "" when it cannot be read. The first caller for a URL starts
// one lookup with its own ten-second budget; every caller selects the
// published result or its own context end, so no case waits past its
// deadline.
func govulncheckDBModified(ctx context.Context, db string) string {
	effective := govulncheckEffectiveDB(db)
	if effective == "" {
		return ""
	}

	govulncheckDBMemo.Lock()
	entry, ok := govulncheckDBMemo.entries[effective]
	if !ok {
		entry = &govulncheckDBEntry{done: make(chan struct{})}
		govulncheckDBMemo.entries[effective] = entry
	}
	govulncheckDBMemo.Unlock()

	if ok {
		select {
		case <-entry.done:
			return entry.modified
		case <-ctx.Done():
			return ""
		}
	}

	go func() {
		modified := readGovulncheckDBModified(context.Background(), effective)
		govulncheckDBMemo.Lock()
		entry.modified = modified
		govulncheckDBMemo.Unlock()
		close(entry.done)
	}()

	select {
	case <-entry.done:
		return entry.modified
	case <-ctx.Done():
		return ""
	}
}

// readGovulncheckDBModified performs the one lookup for a URL: a local
// file:// mirror or an HTTP(S) GET of <db>/index/db.json. Missing, invalid,
// unreadable or timed-out metadata is an empty component, never a scan
// failure.
func readGovulncheckDBModified(ctx context.Context, db string) string {
	effective := govulncheckEffectiveDB(db)
	if effective == "" {
		return ""
	}
	lookupCtx, cancel := context.WithTimeout(ctx, govulncheckDBTimeout)
	defer cancel()

	var raw []byte
	switch {
	case strings.HasPrefix(effective, "file://"):
		u, err := url.Parse(effective)
		if err != nil || u.Scheme != "file" {
			return ""
		}
		data, err := readGovulncheckDBFile(lookupCtx, filepath.Join(filepath.FromSlash(u.Path), "index", "db.json"))
		if err != nil {
			return ""
		}
		raw = data
	case strings.HasPrefix(effective, "http://"), strings.HasPrefix(effective, "https://"):
		req, err := http.NewRequestWithContext(lookupCtx, http.MethodGet, effective+"/index/db.json", nil)
		if err != nil {
			return ""
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return ""
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return ""
		}
		raw = data
	default:
		return ""
	}

	var meta struct {
		Modified string `json:"modified"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return ""
	}
	if _, err := time.Parse(time.RFC3339, meta.Modified); err != nil {
		return ""
	}
	return meta.Modified
}

// readGovulncheckDBFile reads the local mirror's index under ctx. A directory
// or other non-regular path is not metadata; a read that outlives the context
// is a miss, not a reason to hold the memo entry open.
func readGovulncheckDBFile(ctx context.Context, path string) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		// Stat follows a symlink so a mirror whose index is a symlink to a
		// regular file still works; the opened descriptor is checked again
		// below so the path cannot be swapped for a directory or FIFO.
		info, err := os.Stat(path)
		if err != nil {
			done <- result{err: err}
			return
		}
		if !info.Mode().IsRegular() {
			done <- result{err: fmt.Errorf("%s is not a regular file", path)}
			return
		}
		// O_NONBLOCK keeps a path swapped to a FIFO between Stat and Open
		// from blocking before the opened descriptor can be inspected.
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			done <- result{err: err}
			return
		}
		defer f.Close()
		info, err = f.Stat()
		if err != nil {
			done <- result{err: err}
			return
		}
		if !info.Mode().IsRegular() {
			done <- result{err: fmt.Errorf("%s is not a regular file", path)}
			return
		}
		data, err := io.ReadAll(io.LimitReader(f, 1<<20))
		done <- result{data: data, err: err}
	}()
	select {
	case res := <-done:
		return res.data, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
