// Package toolaudit records external tool executions into the case's
// audit trail (spec §22 tool_executions: which tool ran, with what
// arguments, exit code, duration and output hashes).
//
// The recorder rides in context: shared tool wrappers (the cached
// govulncheck runner and go tool in scan mode) are built before a case
// exists, so executions are attributed through the context of whichever
// case currently runs them.
package toolaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/davniy/izyan/internal/domain"
)

type ctxKey struct{}

// Recorder persists audit records. Sink is nil-safe — executions without
// a sink are simply not recorded (unit tests, ad-hoc tool use).
type Recorder struct {
	Sink func(domain.ToolExecution)
}

func (r *Recorder) Record(t domain.ToolExecution) {
	if r == nil || r.Sink == nil {
		return
	}
	r.Sink(t)
}

// WithRecorder attaches a recorder to ctx; every Run under this context
// is recorded.
func WithRecorder(ctx context.Context, r *Recorder) context.Context {
	return context.WithValue(ctx, ctxKey{}, r)
}

// RecorderFrom returns the recorder attached to ctx, or nil.
func RecorderFrom(ctx context.Context) *Recorder {
	r, _ := ctx.Value(ctxKey{}).(*Recorder)
	return r
}

// ErrMemoryCapExceeded is returned when a child process group exceeds its hard RSS cap.
var ErrMemoryCapExceeded = errors.New("process exceeded hard RSS memory cap")

// Run executes name args in dir with env appended to the ambient
// environment, records the execution through the context's recorder,
// and returns the raw stdout/stderr so callers keep their own error
// handling. version tags the record when the caller knows the tool's
// version (e.g. the resolved toolchain); pass "" otherwise.
func Run(ctx context.Context, tool, version, dir, name string, env []string, args ...string) (stdout, stderr []byte, err error) {
	return RunWithMemoryCap(ctx, tool, version, dir, name, env, 0, args...)
}

// RunWithMemoryCap executes name args in dir like Run, and when rssCapBytes > 0
// monitors the child's process-group resident set size every second, SIGKILLing
// the group and returning ErrMemoryCapExceeded if RSS exceeds rssCapBytes.
func RunWithMemoryCap(ctx context.Context, tool, version, dir, name string, env []string, rssCapBytes int64, args ...string) (stdout, stderr []byte, err error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if len(env) > 0 {
		cmd.Env = append(cmd.Environ(), env...)
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	start := time.Now()
	err = runProcessGroupWithRSSCap(ctx, cmd, rssCapBytes)
	rec := domain.ToolExecution{
		Tool:         tool,
		Version:      version,
		Dir:          dir,
		Args:         args,
		DurationMs:   time.Since(start).Milliseconds(),
		StdoutSHA256: hashOf(so.Bytes()),
		StderrSHA256: hashOf(se.Bytes()),
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			rec.ExitCode = ee.ExitCode()
		} else {
			rec.ExitCode = -1 // never started / killed by ctx cancel or RSS cap
		}
		rec.Error = err.Error()
	}
	if r := RecorderFrom(ctx); r != nil {
		r.Record(rec)
	}
	return so.Bytes(), se.Bytes(), err
}

const (
	pipeTeardownTimeout = 500 * time.Millisecond
	rssWatchInterval    = time.Second
	rssSampleTimeout    = 2 * time.Second
)

func runProcessGroupWithRSSCap(ctx context.Context, cmd *exec.Cmd, rssCapBytes int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	setProcessGroup(cmd)
	cmd.WaitDelay = pipeTeardownTimeout
	if err := cmd.Start(); err != nil {
		return err
	}
	pgid := cmd.Process.Pid
	done := make(chan struct{})
	watcherDone := make(chan struct{})
	var memKilled bool
	var peakRSS int64
	go func() {
		defer close(watcherDone)
		var ticker *time.Ticker
		var tickCh <-chan time.Time
		if rssCapBytes > 0 {
			ticker = time.NewTicker(rssWatchInterval)
			defer ticker.Stop()
			tickCh = ticker.C
		}
		for {
			select {
			case <-ctx.Done():
				killProcessGroup(cmd)
				return
			case <-done:
				return
			case <-tickCh:
				rss, alive := sampleProcessGroupRSS(ctx, pgid)
				if rss > peakRSS {
					peakRSS = rss
				}
				if alive && rss > rssCapBytes {
					select {
					case <-done:
						return
					default:
					}
					memKilled = true
					killProcessGroup(cmd)
					return
				}
			}
		}
	}()
	err := cmd.Wait()
	close(done)
	<-watcherDone
	if memKilled {
		return fmt.Errorf("%w (peak %d MiB > cap %d MiB)", ErrMemoryCapExceeded, peakRSS>>20, rssCapBytes>>20)
	}
	return err
}

func hashOf(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// DiffExecutions compares two tool-execution trails — the prior run's and the
// current one — and reports drift lines: outputs whose sha256 changed for the
// same tool+dir+args, and invocations present on only one side. Deterministic
// analyzers should produce identical hashes for an unchanged snapshot; drift
// is informational, never a verdict input.
func DiffExecutions(prev, cur []domain.ToolExecution) (drift []string) {
	key := func(t domain.ToolExecution) string {
		return t.Tool + "|" + t.Dir + "|" + strings.Join(t.Args, " ")
	}
	prevs := map[string]domain.ToolExecution{}
	for _, t := range prev {
		prevs[key(t)] = t
	}
	curs := map[string]bool{}
	for _, t := range cur {
		k := key(t)
		curs[k] = true
		p, ok := prevs[k]
		if !ok {
			drift = append(drift, fmt.Sprintf("new invocation: %s", k))
			continue
		}
		var what []string
		if p.StdoutSHA256 != t.StdoutSHA256 {
			what = append(what, "stdout")
		}
		if p.StderrSHA256 != t.StderrSHA256 {
			what = append(what, "stderr")
		}
		if p.ExitCode != t.ExitCode {
			what = append(what, fmt.Sprintf("exit %d→%d", p.ExitCode, t.ExitCode))
		}
		if len(what) > 0 {
			drift = append(drift, fmt.Sprintf("%s: %s changed", k, strings.Join(what, ", ")))
		}
	}
	for k := range prevs {
		if !curs[k] {
			drift = append(drift, fmt.Sprintf("missing invocation: %s", k))
		}
	}
	sort.Strings(drift)
	return drift
}
