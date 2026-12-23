package harness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/goanalysis"
)

const (
	defaultGovulncheckCacheTTL = 24 * time.Hour
	defaultGovulncheckBudget   = int64(16) << 30
)

// --- Advisory disk cache ---------------------------------------------------

func readCachedAdvisory(cacheDir, id string) (*domain.Vulnerability, bool) {
	p := advisoryCachePath(cacheDir, id)
	if p == "" {
		return nil, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var v domain.Vulnerability
	if err := json.Unmarshal(raw, &v); err != nil || strings.TrimSpace(v.ID) == "" {
		return nil, false
	}
	return &v, true
}

func writeCachedAdvisory(cacheDir, id string, v *domain.Vulnerability) {
	if v == nil {
		return
	}
	p := advisoryCachePath(cacheDir, id)
	if p == "" {
		return
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(p, append(raw, '\n'))
}

func advisoryCachePath(cacheDir, id string) string {
	cacheDir = strings.TrimSpace(cacheDir)
	id = strings.TrimSpace(id)
	if cacheDir == "" || id == "" {
		return ""
	}
	return filepath.Join(cacheDir, "advisory", sanitizeURNPart(strings.ToUpper(id))+".v2.json")
}

// --- Govulncheck concurrency limiter, single-flight, and disk cache --------

type govulncheckDiskEntry struct {
	Key       string    `json:"key"`
	Pattern   string    `json:"pattern"`
	Stream    []byte    `json:"stream"`
	WrittenAt time.Time `json:"written_at"`
}

type govulncheckFlightCall struct {
	done    chan struct{}
	raw     []byte
	pattern string
	err     error
}

var (
	gvFlightsMu sync.Mutex
	gvFlights   = map[string]*govulncheckFlightCall{}

	gvSlotsMu sync.Mutex
	gvSlots   = map[int]chan struct{}{}
)

func govulncheckConcurrencyLimit(memLimit string, explicit int) int {
	if explicit < 0 {
		return 0 // unbounded
	}
	if explicit > 0 {
		return explicit
	}
	perScan := parseMemLimitBytes(memLimit)
	if perScan <= 0 {
		perScan = int64(4) << 30
	}
	n := int(defaultGovulncheckBudget / perScan)
	if n < 1 {
		n = 1
	}
	return n
}

func parseMemLimitBytes(s string) int64 {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "off" {
		return 0
	}
	mult := int64(1)
	for _, pair := range []struct {
		suffix string
		scale  int64
	}{
		{"gib", 1 << 30},
		{"gb", 1 << 30},
		{"g", 1 << 30},
		{"mib", 1 << 20},
		{"mb", 1 << 20},
		{"m", 1 << 20},
		{"kib", 1 << 10},
		{"kb", 1 << 10},
		{"k", 1 << 10},
		{"b", 1},
	} {
		if strings.HasSuffix(s, pair.suffix) {
			s = strings.TrimSpace(strings.TrimSuffix(s, pair.suffix))
			mult = pair.scale
			break
		}
	}
	var val int64
	if _, err := fmt.Sscanf(s, "%d", &val); err != nil || val <= 0 {
		return 0
	}
	return val * mult
}

func acquireGovulncheckSlot(ctx context.Context, limit int) (func(), error) {
	if limit <= 0 {
		return func() {}, nil
	}
	gvSlotsMu.Lock()
	ch, ok := gvSlots[limit]
	if !ok {
		ch = make(chan struct{}, limit)
		gvSlots[limit] = ch
	}
	gvSlotsMu.Unlock()

	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// runGovulncheckCached wraps a govulncheck Runner with:
//  1. optional disk cache under <cacheDir>/govulncheck (24h TTL, successful scans only);
//  2. in-process single-flight deduplication for concurrent cases on the same snapshot;
//  3. in-process concurrency semaphore bounded by memory budget.
func runGovulncheckCached(
	ctx context.Context,
	runner goanalysis.Runner,
	repoDir string,
	snap domain.ProductSnapshot,
	patterns []string,
	cacheDir string,
	memLimit string,
	maxConcurrent int,
) ([]byte, string, error) {
	key := govulncheckCacheKey(repoDir, snap, patterns)

	// 1. Check disk cache first (no slot needed).
	if cacheDir != "" {
		if raw, pat, ok := readGovulncheckDiskCache(cacheDir, key, time.Now()); ok {
			return raw, pat, nil
		}
	}

	// 2. Join an active in-process flight for the same snapshot/build key, or start one.
	gvFlightsMu.Lock()
	if flight, ok := gvFlights[key]; ok {
		gvFlightsMu.Unlock()
		select {
		case <-flight.done:
			return flight.raw, flight.pattern, flight.err
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	flight := &govulncheckFlightCall{done: make(chan struct{})}
	gvFlights[key] = flight
	gvFlightsMu.Unlock()

	var raw []byte
	var pat string
	var err error
	defer func() {
		flight.raw = raw
		flight.pattern = pat
		flight.err = err
		close(flight.done)
		gvFlightsMu.Lock()
		delete(gvFlights, key)
		gvFlightsMu.Unlock()
	}()

	// 3. Acquire a bounded concurrency slot before spawning govulncheck.
	limit := govulncheckConcurrencyLimit(memLimit, maxConcurrent)
	release, sErr := acquireGovulncheckSlot(ctx, limit)
	if sErr != nil {
		err = fmt.Errorf("govulncheck wait for concurrency slot: %w", sErr)
		return nil, "", err
	}
	defer release()

	raw, pat, err = runner.RunGovulncheck(ctx, repoDir, snap)
	if err == nil && cacheDir != "" && len(raw) > 0 {
		writeGovulncheckDiskCache(cacheDir, key, pat, raw, time.Now())
	}
	return raw, pat, err
}

func govulncheckCacheKey(repoDir string, snap domain.ProductSnapshot, patterns []string) string {
	h := sha256.New()
	writeKV := func(k, v string) {
		h.Write([]byte(k))
		h.Write([]byte("="))
		h.Write([]byte(v))
		h.Write([]byte{0})
	}
	writeKV("repo", repoDir)
	writeKV("commit", strings.TrimSpace(snap.Commit))
	if binPath := strings.TrimSpace(snap.BinaryPath); binPath != "" {
		// Hash binary contents rather than its filesystem path or mtime:
		// distribution archives extract the same binary into a fresh temp dir
		// on every invocation, and identical bytes must share the disk cache.
		if binHash, ok := fileSHA256Hex(binPath); ok {
			writeKV("binary_sha256", binHash)
		} else {
			writeKV("binary", binPath)
		}
	}
	writeKV("goos", strings.TrimSpace(snap.GOOS))
	writeKV("goarch", strings.TrimSpace(snap.GOARCH))
	writeKV("cgo", fmt.Sprintf("%t", snap.CGOEnabled))
	tags := append([]string(nil), snap.BuildTags...)
	sort.Strings(tags)
	writeKV("tags", strings.Join(tags, ","))
	pats := append([]string(nil), patterns...)
	sort.Strings(pats)
	writeKV("patterns", strings.Join(pats, ","))
	writeKV("govulndb", strings.TrimSpace(os.Getenv("GOVULNDB")))

	// Hash go.mod and vendor/modules.txt (when present) so edits in the same
	// repo directory automatically invalidate cached results.
	for _, rel := range []string{"go.mod", filepath.Join("vendor", "modules.txt")} {
		if raw, err := os.ReadFile(filepath.Join(repoDir, rel)); err == nil {
			sum := sha256.Sum256(raw)
			writeKV(rel, hex.EncodeToString(sum[:]))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func fileSHA256Hex(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func govulncheckDiskCachePath(cacheDir, key string) string {
	cacheDir = strings.TrimSpace(cacheDir)
	if cacheDir == "" || key == "" {
		return ""
	}
	return filepath.Join(cacheDir, "govulncheck", key+".json")
}

func readGovulncheckDiskCache(cacheDir, key string, now time.Time) ([]byte, string, bool) {
	p := govulncheckDiskCachePath(cacheDir, key)
	if p == "" {
		return nil, "", false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, "", false
	}
	var entry govulncheckDiskEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		_ = os.Remove(p)
		return nil, "", false
	}
	if entry.Key != key || len(entry.Stream) == 0 {
		_ = os.Remove(p)
		return nil, "", false
	}
	if !entry.WrittenAt.IsZero() && now.Sub(entry.WrittenAt) >= defaultGovulncheckCacheTTL {
		_ = os.Remove(p)
		return nil, "", false
	}
	return entry.Stream, entry.Pattern, true
}

func writeGovulncheckDiskCache(cacheDir, key, pattern string, stream []byte, now time.Time) {
	p := govulncheckDiskCachePath(cacheDir, key)
	if p == "" {
		return
	}
	raw, err := json.Marshal(govulncheckDiskEntry{
		Key:       key,
		Pattern:   pattern,
		Stream:    stream,
		WrittenAt: now.UTC(),
	})
	if err != nil {
		return
	}
	_ = writeFileAtomic(p, append(raw, '\n'))
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
