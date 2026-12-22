package main

import (
	"context"
	"io"
	"math"
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

func TestParseMemLimit(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"4GiB", 4 << 30},
		{"512MiB", 512 << 20},
		{"2GB", 2_000_000_000},
		{"800MB", 800_000_000},
		{"1KiB", 1 << 10},
		{"4096", 4096},
		{"0", 0},
		{"off", 0},
		{"", 0},
		{"1.5GiB", int64(1.5 * float64(int64(1)<<30))},
	}
	for _, c := range cases {
		got, err := parseMemLimit(c.in)
		if err != nil {
			t.Fatalf("parseMemLimit(%q): %v", c.in, err)
		}
		if got != c.want {
			t.Errorf("parseMemLimit(%q) = %d, want %d", c.in, got, c.want)
		}
	}
	for _, bad := range []string{"bogus", "-1GiB", "GiB", "1e9x"} {
		if _, err := parseMemLimit(bad); err == nil {
			t.Errorf("parseMemLimit(%q): expected error", bad)
		}
	}
}

// A zero budget leaves the context untouched — the guard is opt-out.
func TestApplyMemoryLimitDisabled(t *testing.T) {
	ctx, stop := applyMemoryLimit(context.Background(), 0)
	defer stop()
	select {
	case <-ctx.Done():
		t.Fatal("disabled guard cancelled the context")
	default:
	}
}

// A jump straight past 150% still cancels cooperatively before the hold timer
// starts; every over-budget sample keeps requesting cancellation.
func TestMemGuardCancelsJumpAbove150Percent(t *testing.T) {
	now := time.Unix(1000, 0)
	cancels, exits, frees := 0, 0, 0
	w := &memoryLimitWatch{
		budget: 4 << 30,
		cancel: func() { cancels++ },
		freeOS: func() { frees++ },
		exit:   func(int) { exits++ },
		stderr: io.Discard,
		now:    func() time.Time { return now },
	}
	w.sample(7 << 30)
	if cancels != 1 || exits != 0 || frees != 1 {
		t.Fatalf("jump above 150%%: cancels=%d exits=%d frees=%d, want 1/0/1", cancels, exits, frees)
	}
	now = now.Add(200 * time.Millisecond)
	w.sample(4<<30 + 1)
	if cancels != 2 || exits != 0 {
		t.Fatalf("second over-budget sample: cancels=%d exits=%d, want 2/0", cancels, exits)
	}
}

// The hard exit waits for a full second after the first over-150% sample; five
// samples inside 800 ms must not exit.
func TestMemGuardHardExitAfterElapsedSecond(t *testing.T) {
	now := time.Unix(1000, 0)
	exits := 0
	w := &memoryLimitWatch{
		budget: 4 << 30,
		cancel: func() {},
		freeOS: func() {},
		exit:   func(int) { exits++ },
		stderr: io.Discard,
		now:    func() time.Time { return now },
	}
	w.sample(7 << 30)
	for range 4 {
		now = now.Add(200 * time.Millisecond)
		w.sample(7 << 30)
	}
	if exits != 0 {
		t.Fatalf("exited after 800ms of over-150%% samples")
	}
	now = now.Add(200 * time.Millisecond)
	w.sample(7 << 30)
	if exits != 1 {
		t.Fatalf("exits after one second = %d, want 1", exits)
	}
}

// The maximum int64 budget must not overflow the 150% threshold and exit a
// healthy process.
func TestMemGuardMaxBudgetNeverExits(t *testing.T) {
	now := time.Unix(1000, 0)
	cancels, exits := 0, 0
	w := &memoryLimitWatch{
		budget: math.MaxInt64,
		cancel: func() { cancels++ },
		freeOS: func() {},
		exit:   func(int) { exits++ },
		stderr: io.Discard,
		now:    func() time.Time { return now },
	}
	for range 10 {
		now = now.Add(200 * time.Millisecond)
		w.sample(1 << 20)
		w.sample(math.MaxInt64)
	}
	if cancels != 0 || exits != 0 {
		t.Fatalf("max budget: cancels=%d exits=%d, want 0/0", cancels, exits)
	}
}

// With the budget set between current usage and 150% of it, the watchdog
// cancels promptly without entering the hard-exit band.
func TestApplyMemoryLimitCancelsOverBudget(t *testing.T) {
	oldLimit := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(oldLimit)

	retained := make([]byte, 256<<20)
	for i := 0; i < len(retained); i += 4096 {
		retained[i] = byte(i)
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	used := int64(m.HeapSys) + int64(m.StackInuse)
	ctx, stop := applyMemoryLimit(context.Background(), int64(float64(used)*0.95))
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not cancel the over-budget context")
	}
	runtime.KeepAlive(retained)
}
