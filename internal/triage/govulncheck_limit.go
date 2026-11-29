package triage

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A govulncheck scan is memory-bound: the type check of a large vendored
// snapshot (k8s, cilium, moby) grows to several gigabytes, and four of them
// next to each other swapped the host. Every scan process therefore runs
// under GOMEMLIMIT, and the number of scan processes running at once in this
// process is bounded by a budget divided by that limit.
const (
	// govulncheckDefaultMemLimit is GOMEMLIMIT per scan when none is set.
	govulncheckDefaultMemLimit int64 = 4 << 30
	// govulncheckMemoryBudget is what the scans together may occupy.
	govulncheckMemoryBudget int64 = 16 << 30
	// govulncheckGOGC makes the soft limit effective: the collector works
	// twice as hard before the limit turns into thrashing.
	govulncheckGOGC = "50"
)

// GovulncheckMemLimit is GOMEMLIMIT in bytes for one scan.
func GovulncheckMemLimit(cfg GovulncheckConfig) int64 {
	if cfg.MemLimit > 0 {
		return cfg.MemLimit
	}
	return govulncheckDefaultMemLimit
}

// GovulncheckConcurrency is the maximum number of scan processes this process
// runs at once; zero means unbounded.
func GovulncheckConcurrency(cfg GovulncheckConfig) int {
	if cfg.MaxConcurrent < 0 {
		return 0
	}
	if cfg.MaxConcurrent > 0 {
		return cfg.MaxConcurrent
	}
	n := int(govulncheckMemoryBudget / GovulncheckMemLimit(cfg))
	if n < 1 {
		n = 1
	}
	return n
}

// ParseByteSize parses a human byte size such as "4GiB", "6G", "512MiB",
// "1.5g" or a plain byte count.
func ParseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty byte size")
	}
	mult := int64(1)
	lower := strings.ToLower(s)
	suffix := ""
	for _, cand := range []string{"gib", "mib", "kib", "gb", "mb", "kb", "g", "m", "k", "b"} {
		if strings.HasSuffix(lower, cand) {
			suffix = cand
			break
		}
	}
	number := s
	if suffix != "" {
		number = strings.TrimSpace(s[:len(s)-len(suffix)])
		switch suffix {
		case "gib", "gb", "g":
			mult = 1 << 30
		case "mib", "mb", "m":
			mult = 1 << 20
		case "kib", "kb", "k":
			mult = 1 << 10
		}
	}
	value, err := strconv.ParseInt(number, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("byte size %q: %w", s, err)
	}
	if value < 0 {
		return 0, fmt.Errorf("byte size %q is negative", s)
	}
	return value * mult, nil
}

var govulncheckSlots = struct {
	sync.Mutex
	channels map[int]chan struct{}
}{channels: map[int]chan struct{}{}}

// acquireGovulncheckSlot takes one of the limit scan slots; the returned
// release gives it back. A limit of zero or less never blocks. Waiting
// respects ctx, so a queued scan reports a timeout instead of outliving the
// case.
func acquireGovulncheckSlot(ctx context.Context, limit int) (func(), error) {
	if limit <= 0 {
		return func() {}, nil
	}
	govulncheckSlots.Lock()
	ch, ok := govulncheckSlots.channels[limit]
	if !ok {
		ch = make(chan struct{}, limit)
		govulncheckSlots.channels[limit] = ch
	}
	govulncheckSlots.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// FormatByteSize renders a byte count with a binary unit, as the CLI accepts it.
func FormatByteSize(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return strconv.FormatInt(n>>30, 10) + "GiB"
	case n >= 1<<20 && n%(1<<20) == 0:
		return strconv.FormatInt(n>>20, 10) + "MiB"
	case n >= 1<<10 && n%(1<<10) == 0:
		return strconv.FormatInt(n>>10, 10) + "KiB"
	}
	return strconv.FormatInt(n, 10) + "B"
}

// errGovulncheckMemory ends a scan whose process group outgrew the hard cap.
var errGovulncheckMemory = errors.New("govulncheck exceeded the memory budget")

// GovulncheckRSSCap is the hard resident-memory cap of one scan process
// group: one and a half times GOMEMLIMIT unless overridden. GOMEMLIMIT is a
// soft limit the collector may overshoot (a cilium scan reached 10 GiB under
// a 6 GiB limit), so the watchdog kills the group at this cap.
func GovulncheckRSSCap(cfg GovulncheckConfig) int64 {
	if cfg.RSSCap > 0 {
		return cfg.RSSCap
	}
	return GovulncheckMemLimit(cfg) * 3 / 2
}

// govulncheckProcessGroupRSS is the watchdog's sample function, a variable so
// a test can make one sample outlive the scan context.
var govulncheckProcessGroupRSS = processGroupRSS

// watchGovulncheckMemory samples the resident set of the scanner's process
// group once a second until done (the scanner's Wait) and kills the group
// when it exceeds cap. The sample itself is bound to ctx so a canceled scan
// never waits for ps. It returns the peak in bytes and errGovulncheckMemory
// when it killed.
func watchGovulncheckMemory(ctx context.Context, pgid int, cap int64, done <-chan struct{}) (int64, error) {
	if cap <= 0 {
		return 0, nil
	}
	var peak int64
	ticker := time.NewTicker(govulncheckWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return peak, nil
		case <-ticker.C:
			rss, alive := govulncheckProcessGroupRSS(ctx, pgid)
			if rss > peak {
				peak = rss
			}
			if rss > cap && alive {
				// The process may have exited while ps was sampling: never
				// kill a group that is already reaped and whose id may be
				// reused.
				select {
				case <-done:
					return peak, nil
				default:
				}
				// A memory kill is a classification of this watchdog, so it
				// is reported only when the signal was actually delivered.
				// ESRCH means the scanner already exited; Wait and the
				// context decide its status.
				if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil {
					continue
				}
				return peak, errGovulncheckMemory
			}
		}
	}
}

// govulncheckWatchInterval is the sampling period of the memory watchdog.
const govulncheckWatchInterval = time.Second

// govulncheckWatchSampleTimeout bounds one ps sample. A sample that outlives
// it is a miss, never a reason to hold the scan.
const govulncheckWatchSampleTimeout = 2 * time.Second

// processGroupRSS sums the resident set of every process in the group, in
// bytes; alive reports whether any member was seen. ps is portable across
// the unix hosts the tool runs on; a failing ps reads as zero.
func processGroupRSS(ctx context.Context, pgid int) (rss int64, alive bool) {
	sampleCtx, cancel := context.WithTimeout(ctx, govulncheckWatchSampleTimeout)
	defer cancel()
	cmd := exec.CommandContext(sampleCtx, "ps", "-axo", "pid=,pgid=,rss=")
	// A fake or wrapper ps whose child holds the pipe must not extend the
	// sample past its bound.
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return 0, false
	}
	want := strconv.Itoa(pgid)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[1] != want {
			continue
		}
		kiB, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			continue
		}
		rss += kiB << 10
		alive = true
	}
	return rss, alive
}

// The scan may use at most this share of the case deadline (each of its two
// phases gets that budget), so the model keeps the rest; never less than the
// minimum, so a short case still gets measured.
const (
	govulncheckDeadlineShare = 3
	govulncheckMinTimeout    = 30 * time.Second
)
