package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/harness"
)

// Memory budget enforcement for the analysis process. Real products can
// pull arbitrarily large dependency graphs into the source index; without
// a ceiling the analyzer has eaten whole-machine memory on products like
// hashicorp/go-getter (aws-sdk-scale transitive trees).
//
// The mechanism is two-tier:
//
//   - debug.SetMemoryLimit(90% of budget) makes the runtime apply GC
//     pressure early — most runs stay under the budget cheaply.
//   - a watchdog samples real usage: crossing the budget cancels the
//     analysis context (subprocesses die, packages.Load aborts); if a
//     pure-Go loop keeps allocating past 150% anyway, the process exits —
//     a lost run is recoverable, a swapped-out host is not.
//
// A pure-Go loop does not notice ctx cancellation mid-scan; the hard exit
// is the honest guarantee for that case. Child processes (govulncheck,
// go) have separate heaps — cancellation kills them, but their own
// consumption is not bounded by this guard.
func applyMemoryLimit(ctx context.Context, budget int64) (context.Context, context.CancelFunc) {
	if budget <= 0 {
		return ctx, func() {}
	}
	debug.SetMemoryLimit(int64(float64(budget) * 0.9))
	ctx, cancelCause := context.WithCancelCause(ctx)
	cancel := func() { cancelCause(context.Canceled) }
	done := make(chan struct{})
	watch := &memoryLimitWatch{
		budget: budget,
		cancel: func() { cancelCause(harness.ErrMemoryLimit) },
		freeOS: debug.FreeOSMemory,
		exit:   os.Exit,
		stderr: os.Stderr,
		now:    time.Now,
	}
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				// HeapSys+StackInuse is the memory the runtime actually
				// holds — the number that matters against machine RAM.
				watch.sample(int64(m.HeapSys) + int64(m.StackInuse))
			}
		}
	}()
	return ctx, func() {
		close(done)
		cancel()
	}
}

// memoryLimitWatch is the watchdog state machine: any sample above budget
// cancels cooperatively, and a hold past 150% for at least a second exits.
type memoryLimitWatch struct {
	budget int64
	cancel func()
	freeOS func()
	exit   func(int)
	stderr io.Writer
	now    func() time.Time

	firstOver time.Time
	lastFree  time.Time
	hasFreed  bool
}

func (w *memoryLimitWatch) sample(used int64) {
	now := w.now()
	over := used > w.budget
	overHalf := over && used-w.budget > w.budget/2
	if over {
		w.cancel()
		if !w.hasFreed || now.Sub(w.lastFree) > time.Second {
			w.freeOS()
			w.hasFreed = true
			w.lastFree = now
		}
	}
	if !overHalf {
		w.firstOver = time.Time{}
		return
	}
	if w.firstOver.IsZero() {
		w.firstOver = now
		return
	}
	if now.Sub(w.firstOver) >= time.Second {
		_, _ = fmt.Fprintf(w.stderr,
			"analyzer: memory %.1fGiB held past 150%% of --mem-limit for over a second — aborting to protect the host\n",
			float64(used)/float64(int64(1)<<30))
		w.exit(4)
	}
}

// parseMemLimit parses a --mem-limit value: "4GiB", "512MiB", "2GB",
// "800MB", a bare byte count, or "0"/"off" to disable the guard.
func parseMemLimit(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" || strings.EqualFold(s, "off") {
		return 0, nil
	}
	type suffix struct {
		name string
		mult float64
	}
	// Longest suffixes first — "gib" must win over "b".
	for _, suf := range []suffix{
		{"gib", 1 << 30}, {"mib", 1 << 20}, {"kib", 1 << 10},
		{"gb", 1e9}, {"mb", 1e6}, {"kb", 1e3}, {"b", 1},
	} {
		if _, ok := strings.CutSuffix(strings.ToLower(s), suf.name); ok {
			n, err := strconv.ParseFloat(strings.TrimSpace(s[:len(s)-len(suf.name)]), 64)
			if err != nil || n < 0 {
				return 0, fmt.Errorf("bad --mem-limit %q", s)
			}
			return int64(n * suf.mult), nil
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad --mem-limit %q (want e.g. 4GiB, 512MiB, 0)", s)
	}
	return n, nil
}
