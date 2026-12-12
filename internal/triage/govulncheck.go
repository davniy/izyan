package triage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Govulncheck status values. A scan is always one of these: an unavailable
// binary, a failed run and a timeout are measurements too, and they render as
// a status line the model can cite and a reader can check.
const (
	govulncheckStatusOK          = "ok"
	govulncheckStatusUnavailable = "unavailable"
	govulncheckStatusFailed      = "failed"
	govulncheckStatusTimeout     = "timeout"
)

// govulncheckUnavailableReason is the one reason a graph claim gets when no
// scan was measured for the case (off mode, or lazy before the scan).
const govulncheckUnavailableReason = "govulncheck scan is unavailable"

// govulncheckGeneratorReason is the reason a negative graph claim gets when
// the advisory's plugin packages are source generators or their source is
// unavailable: generated output does not import its generator.
const govulncheckGeneratorReason = "the vulnerable code is a generator; its generated output is not visible to govulncheck"

// govulncheckPurposeLabel names a purpose in logs; it is not a report field.
func govulncheckPurposeLabel(purpose GovulncheckPurpose) string {
	if purpose == GovulncheckBestEffort {
		return "best-effort"
	}
	return "deciding"
}

// govulncheckCancelledReason names a scan cut by the caller's context, not by
// its own phase budget. It is never written as a failure record.
const govulncheckCancelledReason = "govulncheck did not finish: cancelled"

// errGovulncheckCacheMiss separates a missing or empty raw stream, which a
// scheduler treats as a cache miss, from a read error it must report.
var errGovulncheckCacheMiss = errors.New("govulncheck cache miss")

// errGovulncheckMalformed marks a raw stream that ends with a decode error.
// A truncated stream is not a complete measurement: it is neither published
// nor replayed as one.
var errGovulncheckMalformed = errors.New("malformed govulncheck output")

// errGovulncheckCacheEntryInvalid marks a stream whose coverage metadata is
// missing, unreadable or bound to different bytes. Such an entry is not a
// measurement: the replay path reports failed and the scheduler measures
// again.
var errGovulncheckCacheEntryInvalid = errors.New("govulncheck cache entry invalid")

// errGovulncheckCorroborationBudget is the cause of a best-effort scan cut by
// its own cap. A context cause names the bound that expired first even when
// the case deadline ends during process or pipe cleanup.
var errGovulncheckCorroborationBudget = errors.New("corroboration budget exhausted")

// Finding levels, deepest first. A module-level finding is one frame (the
// module), a package-level finding is two frames (package set, no function)
// and a symbol-level finding carries the called function.
const (
	govulncheckLevelModule  = "module"
	govulncheckLevelPackage = "package"
	govulncheckLevelSymbol  = "symbol"
	govulncheckLevelNone    = "none"
)

// Trace entry classes: where the last frame of a finding sits.
const (
	govulncheckEntryFirstParty = "first_party"
	govulncheckEntryVendor     = "vendor"
	govulncheckEntryTest       = "test"
	govulncheckEntryNone       = "none"
)

const (
	// govulncheckDefaultTimeout bounds one scan, including the retry with
	// enumerated roots.
	govulncheckDefaultTimeout = 5 * time.Minute
	// govulncheckBestEffortSlotWait bounds how long a best-effort scan waits
	// for a slot: it only corroborates or vetoes an accepted answer, so a
	// queue that long is not worth the case deadline.
	govulncheckBestEffortSlotWait = 30 * time.Second
	// govulncheckBestEffortScanTimeout bounds one best-effort execution,
	// ./... and its root fallback together.
	govulncheckBestEffortScanTimeout = 2 * time.Minute
	// govulncheckStdoutCap bounds the raw stream kept in memory and on disk.
	govulncheckStdoutCap = 256 << 20
	// govulncheckStderrCap bounds the diagnostics kept for the failure reason.
	govulncheckStderrCap = 64 << 10
	// govulncheckReasonLimit bounds the first stderr line reported as reason.
	govulncheckReasonLimit = 200
	// govulncheckMaxTraces bounds the distinct traces kept per OSV id.
	govulncheckMaxTraces = 3
	// govulncheckPromptLimit bounds one govulncheck prompt block.
	govulncheckPromptLimit = 6 << 10
)

// govulncheckLookPath and govulncheckHomeDir are variables so a test process
// can disable the ambient tool; production resolution is PATH and $HOME.
var (
	govulncheckLookPath = exec.LookPath
	govulncheckHomeDir  = os.UserHomeDir
)

// Parallel bench workers share one cache directory, hence one GOCACHE path.
// The build cache is kept between scans — a cold cache recompiles the stdlib
// and every dependency of a large snapshot each time, which is what made
// four concurrent scans exceed their budget — and Go trims it by itself.
// Concurrent go commands share a build cache safely, so nothing removes it
// under a running scan.

// errGovulncheckOutputTooLarge ends a scan whose stream exceeds the cap.
var errGovulncheckOutputTooLarge = errors.New("govulncheck output exceeds 256 MiB")

// GovulncheckFrame is one call-graph frame of a govulncheck finding. Position
// is flattened into File and Line.
type GovulncheckFrame struct {
	Module   string `json:"module,omitempty"`
	Package  string `json:"package,omitempty"`
	Function string `json:"function,omitempty"`
	Receiver string `json:"receiver,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
}

// GovulncheckFinding is one finding for one OSV id: the deepest level the tool
// could prove, the first fixed version it names, and the call trace. Entry
// classifies the last frame (the entry point): first_party, vendor, test or
// none.
type GovulncheckFinding struct {
	Level        string             `json:"level"`
	FixedVersion string             `json:"fixed_version,omitempty"`
	Trace        []GovulncheckFrame `json:"trace,omitempty"`
	Entry        string             `json:"entry"`
}

// GovulncheckOSV is the alias set govulncheck reported for one OSV id and
// whether the record names no vulnerable symbol. A package-wide record makes
// the tool count every function of the module as vulnerable, so a call trace
// it produces cannot show that the vulnerable function is reached.
type GovulncheckOSV struct {
	Aliases      []string `json:"aliases,omitempty"`
	PackageLevel bool     `json:"package_level,omitempty"`
	record       *govulncheckOSVJSON
}

// GovulncheckScan is the parsed result of one govulncheck run. The raw stream
// on disk is authoritative; this value is a re-parse of it. A partial scan
// keeps the roots that succeeded in Patterns and the roots that did not in
// FailedRoots.
type GovulncheckScan struct {
	Status      string
	Reason      string
	DB          string
	DBModified  string
	GoVersion   string
	ToolVersion string
	ScanLevel   string
	ScanMode    string
	Patterns    string
	Roots       []string
	FailedRoots []string
	Modules     map[string]string
	OSV         map[string]GovulncheckOSV
	Findings    map[string][]GovulncheckFinding
	// cacheKey names the raw stream this scan was parsed from (or written
	// to). An observation replay reads only that stream; it never re-runs the
	// tool.
	cacheKey string
	// cacheDir is the cache that holds the raw stream. A flight shared with
	// a caller that has another cache directory still replays from the
	// owner's stream, so the bytes verified are the bytes measured.
	cacheDir string
	// malformed reports that the stream ended with a decode error. Such a
	// scan is a failed measurement, never an OK one.
	malformed bool
}

// AdvisoryOSVIDs returns every well-formed identifier the advisory covers: the
// requested id, its aliases and its related records, sorted and deduplicated.
// Matching a finding against an advisory is a membership test on this set.
// A malformed related id (the echo smoke rendered GO-596515) never becomes a
// canonical line or a citable subject.
func AdvisoryOSVIDs(adv *Advisory) []string {
	if adv == nil {
		return nil
	}
	set := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && wellFormedAdvisoryID(s) {
			set[s] = true
		}
	}
	add(adv.ID)
	for _, id := range adv.Aliases {
		add(id)
	}
	for _, id := range adv.Related {
		add(id)
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Advisory id shapes govulncheck output and claim subjects may carry. Anything
// else (a truncated number, a foreign ecosystem id) is not an OSV id this
// call-graph check can reason about.
var (
	goAdvisoryIDRE   = regexp.MustCompile(`^GO-\d{4,5}-\d+$`)
	ghsaAdvisoryIDRE = regexp.MustCompile(`(?i)^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$`)
	cveAdvisoryIDRE  = regexp.MustCompile(`^CVE-\d{4}-\d+$`)
)

func wellFormedAdvisoryID(id string) bool {
	return goAdvisoryIDRE.MatchString(id) ||
		ghsaAdvisoryIDRE.MatchString(id) ||
		cveAdvisoryIDRE.MatchString(id)
}

// RunGovulncheck measures the snapshot with govulncheck, or re-parses the raw
// stream cached for the same repository, build tags, database and toolchain.
// Concurrent callers with the same final cache key share one execution and one
// cache write: the first owns the scan, the others wait for its published
// result or for their own context end. A snapshot whose full pattern fails to
// load is measured root by root; the successful streams are merged and the
// failed roots recorded, so a partial scan is still a replayable measurement.
// A terminal failed or timed-out execution is recorded next to the stream and
// suppresses the same measurement for a day; a best-effort call never writes
// that record and bounds its own wait for a shared flight. The raw stream is
// cached, so a replay never invokes the tool again.
func RunGovulncheck(ctx context.Context, env Env, cfg GovulncheckConfig, purpose GovulncheckPurpose, log func(string, ...any)) *GovulncheckScan {
	// Off starts no scan: no binary probe, no cache read, no database lookup.
	if cfg.Mode.effective() == GovulncheckModeOff {
		return nil
	}
	scan := &GovulncheckScan{Status: govulncheckStatusFailed}
	if cfg.Target != "" && cfg.buildScope == nil {
		scan.Reason = "build scan target needs a verified snapshot scope"
		return scan
	}
	repo := strings.TrimSpace(env.Repo)
	if repo == "" {
		scan.Reason = "repository path is empty"
		return scan
	}
	absRepo, err := filepath.Abs(repo)
	if err != nil {
		scan.Reason = "resolve repository path: " + err.Error()
		return scan
	}
	// Without a cache there is nothing to replay against, so the measurement
	// is refused before any binary runs: an uncached scan is not evidence.
	if strings.TrimSpace(env.CacheDir) == "" {
		scan.Reason = "govulncheck needs a cache directory"
		return scan
	}
	bin := resolveGovulncheckBinary(cfg.Bin)
	if bin == "" {
		scan.Status = govulncheckStatusUnavailable
		scan.Reason = "govulncheck binary not found"
		return scan
	}
	toolVersion, goVersion := readGovulncheckVersions(ctx, bin, absRepo, cfg.DB)
	// A fresh database changes what the same snapshot means, so its last
	// modification time joins the key. An unreadable database keeps today's
	// key and never turns a cache miss into a scan failure.
	modified := govulncheckDBModified(ctx, cfg.DB)
	key := govulncheckCacheKey(absRepo, cfg.Tags, cfg.DB, goVersion, toolVersion, modified)
	if scope := cfg.buildScope; scope != nil {
		if purpose != GovulncheckDeciding {
			scan.Reason = "build scan requires a deciding measurement"
			return scan
		}
		if goVersion == "" || toolVersion == "" {
			scan.Reason = "build scan could not identify govulncheck and Go versions"
			return scan
		}
		key = obsHashText(strings.Join([]string{key, scope.Target, scope.GOOS, scope.GOARCH, scope.SnapshotSHA256}, "\x00"))
		if scope.GOARM != "" {
			key = obsHashText(key + "\x00" + scope.GOARM)
		}
	}
	// A best-effort caller joining an existing flight bounds only its own wait:
	// the owner keeps its measurement, and this caller returns a local
	// did-not-start timeout without taking a slot or touching the disk.
	waitLimit := time.Duration(0)
	if purpose == GovulncheckBestEffort {
		waitLimit = cfg.bestEffortWait()
	}
	return withGovulncheckFlight(ctx, key, purpose, waitLimit, func() *GovulncheckScan {
		return measureGovulncheck(ctx, env, cfg, purpose, bin, absRepo, key, log, toolVersion, goVersion)
	})
}

// measureGovulncheck is the flight owner's work: success-stream replay,
// failure-record replay, one execution with its root fallback, and cache
// publication. It runs once per key at a time; purpose selects the execution
// budget and whether a terminal failure may be recorded.
func measureGovulncheck(ctx context.Context, env Env, cfg GovulncheckConfig, purpose GovulncheckPurpose, bin, repo, key string, log func(string, ...any), toolVersion, goVersion string) *GovulncheckScan {
	entryPath, failedPath := govulncheckCachePaths(env.CacheDir, key)
	// The old keyed stream plus metadata pair is not a measurement under this
	// layout, and neither is an old failure record.
	invalidateLegacyGovulncheckCache(env.CacheDir, key, log)
	scan := &GovulncheckScan{Status: govulncheckStatusFailed}
	var invalidEntry error
	if parsed, rerr := readGovulncheckStreamCache(env.CacheDir, key, repo, toolVersion, goVersion); rerr == nil {
		parsed.cacheDir = env.CacheDir
		return parsed
	} else if errors.Is(rerr, errGovulncheckMalformed) {
		// A truncated stream cannot be recovered by replaying it; drop the
		// entry so the next scheduled scan measures again.
		if log != nil {
			log("triage: %v; invalidating cache entry", rerr)
		}
		invalidateGovulncheckCache(entryPath, log)
		scan.Status = govulncheckStatusFailed
		scan.Reason = rerr.Error()
		return scan
	} else if errors.Is(rerr, errGovulncheckCacheEntryInvalid) {
		// The entry does not name a matching stream. This is not a
		// measurement: invalidate it, then let a fresh failure record decide
		// whether a replacement scan runs.
		invalidateGovulncheckCache(entryPath, log)
		invalidEntry = rerr
	} else if !errors.Is(rerr, errGovulncheckCacheMiss) {
		scan.Reason = "read govulncheck cache: " + rerr.Error()
		return scan
	}
	// A success stream outranks a failure record: a partial scan that
	// succeeded later is still a measurement.
	if cached := readGovulncheckFailure(failedPath, time.Now()); cached != nil {
		if invalidEntry != nil && log != nil {
			log("triage: %v; a cached failure suppresses the scan: %s", invalidEntry, cached.Reason)
		}
		return cached
	}
	if invalidEntry != nil && log != nil {
		log("triage: %v; measuring again", invalidEntry)
	}
	// The two purposes spend different clocks and leave different traces: a
	// best-effort scan is bounded and recordless; a deciding scan keeps the
	// configured/deadline budget and may suppress a known terminal failure.
	if purpose == GovulncheckBestEffort {
		return measureGovulncheckBestEffort(ctx, env, cfg, bin, repo, key, log, toolVersion, goVersion)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = govulncheckDefaultTimeout
	}
	// The scan must leave the model its share of the case deadline: a scan
	// that eats the whole budget leaves an accepted lexical answer unpublished.
	if deadline, ok := ctx.Deadline(); ok && cfg.Target == "" {
		share := time.Until(deadline) / govulncheckDeadlineShare
		if share < timeout {
			timeout = share
		}
		if timeout < govulncheckMinTimeout {
			timeout = govulncheckMinTimeout
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	runEnv := govulncheckRunEnv(env, cfg, repo)

	patterns := []string{"./..."}
	if cfg.Target != "" {
		patterns = []string{cfg.Target}
	}
	stdout, stderr, started, execErr := govulncheckExec(runCtx, bin, cfg, repo, patterns, runEnv)
	if execErr != nil && !started {
		// The scanner never began: a slot wait or a start failure is not a
		// measurement of the snapshot and must not suppress a retry.
		if errors.Is(execErr, context.Canceled) || errors.Is(execErr, context.DeadlineExceeded) || ctx.Err() != nil {
			scan.Status = govulncheckStatusTimeout
		} else {
			scan.Status = govulncheckStatusFailed
		}
		scan.Reason = "govulncheck did not start: " +
			string(obsTruncateBytes([]byte(govulncheckStartReason(stderr, execErr)), govulncheckReasonLimit))
		return scan
	}
	if execErr != nil && ctx.Err() != nil {
		// The caller's context ended, not the scan's own budget. The result
		// belongs to this run only and must never suppress a later case.
		scan.Status = govulncheckStatusTimeout
		scan.Reason = govulncheckCancelledReason
		return scan
	}
	if execErr != nil && runCtx.Err() != nil {
		scan.Status = govulncheckStatusTimeout
		scan.Reason = "govulncheck timed out"
		recordGovulncheckFailure(failedPath, scan, purpose, log)
		return scan
	}
	var failedRoots []string
	if execErr != nil {
		fullReason := govulncheckFailureReason(stderr, execErr)
		if cfg.Target != "" {
			scan.Reason = fullReason
			recordGovulncheckFailure(failedPath, scan, purpose, log)
			return scan
		}
		roots := govulncheckEnumeratedRoots(ctx, repo)
		if ctx.Err() != nil {
			scan.Status = govulncheckStatusTimeout
			scan.Reason = govulncheckCancelledReason
			return scan
		}
		if len(roots) == 0 {
			scan.Status = govulncheckStatusFailed
			scan.Reason = fullReason
			recordGovulncheckFailure(failedPath, scan, purpose, log)
			return scan
		}
		// A vendored snapshot whose full pattern fails to type-check (test-only
		// vendored tools, cgo-only packages, non-compiling tools) is measured
		// one root at a time: the failing roots are recorded and the successful
		// streams are merged. The roots share the scan's remaining timeout.
		if log != nil {
			log("triage: govulncheck ./... failed (%s); scanning %d roots separately",
				fullReason, len(roots))
		}
		// Each phase gets its own budget: the full scan, then the roots.
		rootsCtx, cancelRoots := context.WithTimeout(ctx, timeout)
		merged, succeeded, failed, overflow, anyStarted, rootReason := runGovulncheckRoots(rootsCtx, bin, cfg, repo, roots, runEnv)
		rootsCancelled := ctx.Err() != nil
		rootsTimedOut := !rootsCancelled && rootsCtx.Err() != nil
		cancelRoots()
		if rootsCancelled {
			// The case deadline ended the phase; this is this caller's
			// timeout, not a completed measurement of the snapshot.
			scan.FailedRoots = failed
			scan.Status = govulncheckStatusTimeout
			scan.Reason = govulncheckCancelledReason
			return scan
		}
		if rootsTimedOut {
			// A root phase cut short did not finish the snapshot: the
			// successful prefix covers only part of the build, so it is a
			// timeout, not a partial success.
			scan.FailedRoots = failed
			scan.Status = govulncheckStatusTimeout
			scan.Reason = "govulncheck timed out"
			if anyStarted {
				recordGovulncheckFailure(failedPath, scan, purpose, log)
			}
			return scan
		}
		if len(succeeded) == 0 {
			scan.FailedRoots = failed
			scan.Status = govulncheckStatusFailed
			scan.Reason = string(obsTruncateBytes([]byte(firstNonEmpty(rootReason, fullReason)), govulncheckReasonLimit))
			if anyStarted {
				recordGovulncheckFailure(failedPath, scan, purpose, log)
			}
			return scan
		}
		if overflow {
			scan.Status = govulncheckStatusFailed
			scan.Reason = "govulncheck output exceeds 256 MiB"
			if anyStarted {
				recordGovulncheckFailure(failedPath, scan, purpose, log)
			}
			return scan
		}
		stdout = merged
		patterns = succeeded
		failedRoots = failed
	}
	if scope := cfg.buildScope; scope != nil {
		if err := scope.verifySnapshot(ctx, repo); err != nil {
			scan.Reason = err.Error()
			return scan
		}
	}
	return publishGovulncheckResult(env, key, repo, stdout, patterns, failedRoots, toolVersion, goVersion, log)
}

// measureGovulncheckBestEffort runs a bounded corroboration scan for an answer
// the policy already accepted. It waits for a slot under the short slot-wait
// budget and holds it for the ./... attempt. When that pattern does not load,
// the slot is released and the root fallback runs through the same parallel
// root workers as the deciding path, each process acquiring its own slot under
// the slot limit. The whole execution shares one scan context, so the root
// fallback cannot restart the clock. It never writes a failure record: the
// accepted answer stands, and a transient budget must not suppress the
// deciding scan of a later case with the same key.
func measureGovulncheckBestEffort(ctx context.Context, env Env, cfg GovulncheckConfig, bin, repo, key string, log func(string, ...any), toolVersion, goVersion string) *GovulncheckScan {
	scan := &GovulncheckScan{Status: govulncheckStatusFailed}
	waitCtx, cancelWait := context.WithTimeout(ctx, cfg.bestEffortWait())
	release, slotErr := acquireGovulncheckSlot(waitCtx, GovulncheckConcurrency(cfg))
	cancelWait()
	if slotErr != nil {
		scan.Status = govulncheckStatusTimeout
		scan.Reason = "govulncheck did not start: " +
			string(obsTruncateBytes([]byte(govulncheckStartReason("", slotErr)), govulncheckReasonLimit))
		return scan
	}
	// The ./... attempt holds one slot; the parallel root workers acquire
	// their own. Release it as soon as the attempt is reaped, so the root
	// phase is bounded by the slot limit rather than by this caller's one.
	slotHeld := true
	releaseSlot := func() {
		if slotHeld {
			release()
			slotHeld = false
		}
	}
	defer releaseSlot()

	// The cap has its own cause so the timeout reason names the bound that
	// expired first, even if the case deadline ends during cleanup.
	runCtx, cancel := context.WithTimeoutCause(ctx, cfg.bestEffortTimeout(), errGovulncheckCorroborationBudget)
	defer cancel()

	runEnv := govulncheckRunEnv(env, cfg, repo)

	patterns := []string{"./..."}
	stdout, stderr, started, execErr := govulncheckProcess(runCtx, bin, cfg, repo, patterns, runEnv)
	// The full-pattern process is reaped. The root workers take their own
	// slots under the slot limit, so this one is free before any root runs.
	releaseSlot()
	if execErr != nil && !started {
		// A start failure is not a measurement. The wait/context path keeps
		// the timeout status; any other start error is failed.
		if ctx.Err() != nil || runCtx.Err() != nil ||
			errors.Is(execErr, context.Canceled) || errors.Is(execErr, context.DeadlineExceeded) {
			scan.Status = govulncheckStatusTimeout
		}
		scan.Reason = "govulncheck did not start: " +
			string(obsTruncateBytes([]byte(govulncheckStartReason(stderr, execErr)), govulncheckReasonLimit))
		return scan
	}
	if status, reason, done := govulncheckBestEffortTermination(ctx, runCtx); done {
		scan.Status = status
		scan.Reason = reason
		return scan
	}
	var failedRoots []string
	if execErr != nil {
		fullReason := govulncheckFailureReason(stderr, execErr)
		roots := govulncheckEnumeratedRoots(runCtx, repo)
		// Root discovery itself spends the cap: a scan cut while walking the
		// tree never gets to report the full-pattern failure.
		if status, reason, done := govulncheckBestEffortTermination(ctx, runCtx); done {
			scan.Status = status
			scan.Reason = reason
			return scan
		}
		if len(roots) == 0 {
			scan.Status = govulncheckStatusFailed
			scan.Reason = fullReason
			return scan
		}
		if log != nil {
			log("triage: govulncheck ./... failed (%s); scanning %d roots in parallel within the corroboration budget",
				fullReason, len(roots))
		}
		merged, succeeded, failed, overflow, _, rootReason := runGovulncheckRoots(runCtx, bin, cfg, repo, roots, runEnv)
		if status, reason, done := govulncheckBestEffortTermination(ctx, runCtx); done {
			scan.FailedRoots = failed
			scan.Status = status
			scan.Reason = reason
			return scan
		}
		if len(succeeded) == 0 {
			// Nothing was measured; the execution failure is the diagnostic.
			scan.FailedRoots = failed
			scan.Status = govulncheckStatusFailed
			scan.Reason = string(obsTruncateBytes([]byte(firstNonEmpty(rootReason, fullReason)), govulncheckReasonLimit))
			return scan
		}
		if len(failed) > 0 {
			// A successful prefix is not a measurement of the build closure:
			// an unscanned root may hold the call the scan is looking for, so
			// publish nothing and do not let a later caller consume it as
			// finished.
			scan.FailedRoots = failed
			scan.Status = govulncheckStatusFailed
			scan.Reason = "govulncheck did not scan: " + strings.Join(failed, ", ")
			return scan
		}
		if overflow {
			scan.Status = govulncheckStatusFailed
			scan.Reason = errGovulncheckOutputTooLarge.Error()
			return scan
		}
		stdout = merged
		patterns = succeeded
		failedRoots = failed
	}
	// Every scanner process has been reaped and every slot returned. The
	// admission check still decides whether the bytes may become a finished
	// measurement.
	if status, reason, done := govulncheckBestEffortTermination(ctx, runCtx); done {
		scan.Status = status
		scan.Reason = reason
		return scan
	}
	return publishGovulncheckResult(env, key, repo, stdout, patterns, failedRoots, toolVersion, goVersion, log)
}

// govulncheckBestEffortTermination reports how a best-effort scan ended when
// its context is done. The context cause records which bound expired first:
// the scan's own corroboration cap or the caller's case context.
func govulncheckBestEffortTermination(ctx, runCtx context.Context) (status, reason string, done bool) {
	cause := context.Cause(runCtx)
	if errors.Is(cause, errGovulncheckCorroborationBudget) {
		return govulncheckStatusTimeout, "corroboration budget exhausted", true
	}
	if ctx.Err() != nil || cause != nil {
		return govulncheckStatusTimeout, govulncheckCancelledReason, true
	}
	return "", "", false
}

// publishGovulncheckResult turns one completed raw stream into the cached OK
// measurement both purposes share: parse, write the content-addressed stream
// and its entry, and clear an obsolete failure record.
func publishGovulncheckResult(env Env, key, repo string, stdout []byte, patterns, failedRoots []string, toolVersion, goVersion string, log func(string, ...any)) *GovulncheckScan {
	scan := &GovulncheckScan{Status: govulncheckStatusFailed}
	if len(stdout) == 0 {
		// An empty stream has a clean EOF but no measurement in it.
		scan.Reason = errGovulncheckMalformed.Error()
		return scan
	}
	parsed := parseGovulncheckStream(stdout, repo)
	if parsed.malformed {
		// A truncated stream is not a finished measurement: publish nothing
		// and let a later scan replace the bad output.
		return parsed
	}
	patternsText := strings.Join(patterns, " ")
	if werr := writeGovulncheckCache(env.CacheDir, key, stdout, patternsText, failedRoots); werr != nil {
		scan.Reason = "cache govulncheck output: " + werr.Error()
		return scan
	}
	parsed.Patterns = patternsText
	parsed.FailedRoots = failedRoots
	parsed.ToolVersion = firstNonEmpty(parsed.ToolVersion, toolVersion)
	parsed.GoVersion = firstNonEmpty(parsed.GoVersion, goVersion)
	parsed.Status = govulncheckStatusOK
	parsed.Reason = ""
	parsed.cacheKey = key
	parsed.cacheDir = env.CacheDir
	// A success stream outranks an obsolete failure record; leave none
	// behind for a later miss to replay.
	_, failedPath := govulncheckCachePaths(env.CacheDir, key)
	clearGovulncheckFailure(failedPath, log)
	return parsed
}

const govulncheckRootWorkers = 4

// govulncheckRootRun is one root's invocation result. The merged stream keeps
// successful roots in enumeration order, so the scan is deterministic no
// matter which root finishes first.
type govulncheckRootRun struct {
	root    string
	stdout  []byte
	stderr  string
	started bool
	err     error
}

// runGovulncheckRoots measures every enumerated root, at most four at a time
// under the shared context. The successful raw streams are concatenated for
// the parser; failed roots are reported in enumeration order. firstReason is
// the first failed root's informative stderr line.
func runGovulncheckRoots(ctx context.Context, bin string, cfg GovulncheckConfig, dir string, roots, envv []string) (merged []byte, succeeded, failed []string, tooLarge, anyStarted bool, firstReason string) {
	runs := make([]govulncheckRootRun, len(roots))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := govulncheckRootWorkers
	if len(roots) < workers {
		workers = len(roots)
	}
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				run := govulncheckRootRun{root: roots[i]}
				if err := ctx.Err(); err != nil {
					run.err = err
				} else {
					run.stdout, run.stderr, run.started, run.err = govulncheckExec(ctx, bin, cfg, dir, []string{roots[i]}, envv)
				}
				runs[i] = run
			}
		}()
	}
	for i := range roots {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return mergeGovulncheckRootRuns(runs)
}

// mergeGovulncheckRootRuns concatenates the successful raw streams in
// enumeration order and reports the failed roots with the first informative
// stderr line. A root that matches no package of the module is skipped, not
// failed.
func mergeGovulncheckRootRuns(runs []govulncheckRootRun) (merged []byte, succeeded, failed []string, tooLarge, anyStarted bool, firstReason string) {
	var buf bytes.Buffer
	for _, run := range runs {
		anyStarted = anyStarted || run.started
		if run.err != nil {
			if !strings.Contains(run.stderr, "no packages matched the provided patterns") {
				failed = append(failed, run.root)
				if firstReason == "" {
					firstReason = firstStderrLine(run.stderr)
				}
			}
			continue
		}
		if buf.Len()+len(run.stdout) > govulncheckStdoutCap {
			return nil, succeeded, failed, true, anyStarted, firstReason
		}
		succeeded = append(succeeded, run.root)
		buf.Write(run.stdout)
	}
	return buf.Bytes(), succeeded, failed, false, anyStarted, firstReason
}

// resolveGovulncheckBinary applies the configured, PATH and $HOME fallbacks.
func resolveGovulncheckBinary(configured string) string {
	if bin := strings.TrimSpace(configured); bin != "" {
		if p, err := govulncheckLookPath(bin); err == nil {
			return p
		}
		if govulncheckExecutable(bin) {
			return bin
		}
		return ""
	}
	if p, err := govulncheckLookPath("govulncheck"); err == nil {
		return p
	}
	home, err := govulncheckHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	name := "govulncheck"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(home, "go", "bin", name)
	if govulncheckExecutable(p) {
		return p
	}
	return ""
}

func govulncheckExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode()&0o111 != 0
}

// govulncheckCacheKey names one raw stream: the same snapshot measured with
// the same tags, database and toolchain is the same measurement. A database
// modification time joins the digest only when it was read; an unreadable
// database keeps the exact legacy key, not a sixth empty component.
func govulncheckCacheKey(repo, tags, db, goVersion, toolVersion, dbModified string) string {
	h := sha256.New()
	for _, part := range []string{repo, tags, db, goVersion, toolVersion} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	if dbModified != "" {
		h.Write([]byte(dbModified))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// govulncheckCachePaths names the atomic entry that describes one execution
// and its failure sidecar.
func govulncheckCachePaths(cacheDir, key string) (entry, failed string) {
	dir := filepath.Join(cacheDir, "govulncheck")
	return filepath.Join(dir, key+".scan.json"), filepath.Join(dir, key+".failed.json")
}

// govulncheckStreamPath is the content-addressed immutable raw stream. Two
// executions with identical bytes share one file; the entry that names the
// digest carries the coverage of its own execution.
func govulncheckStreamPath(cacheDir, digest string) string {
	return filepath.Join(cacheDir, "govulncheck", digest+".stream")
}

// govulncheckLegacyCachePaths are the pre-content-addressed pair: a stream
// keyed by the scan key and a separate metadata file. They are never read as
// a measurement; the scheduler invalidates them before measuring again.
func govulncheckLegacyCachePaths(cacheDir, key string) (stream, meta string) {
	dir := filepath.Join(cacheDir, "govulncheck")
	return filepath.Join(dir, key+".json"), filepath.Join(dir, key+".meta.json")
}

func validGovulncheckStreamDigest(digest string) bool {
	if len(digest) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// readGovulncheckStreamCache re-parses one cached measurement. It never
// executes the tool: a replay can only read a measurement that was already
// taken. A missing entry is an errGovulncheckCacheMiss for the scheduler; an
// entry that does not name and match its stream is an invalid measurement. The
// replay path reports both as errors.
func readGovulncheckStreamCache(cacheDir, key, repo, toolVersion, goVersion string) (*GovulncheckScan, error) {
	if strings.TrimSpace(cacheDir) == "" {
		return nil, fmt.Errorf("%w: cache directory is empty", errGovulncheckCacheMiss)
	}
	if strings.TrimSpace(key) == "" {
		return nil, fmt.Errorf("%w: cache key is empty", errGovulncheckCacheMiss)
	}
	entryPath, _ := govulncheckCachePaths(cacheDir, key)
	rawEntry, err := os.ReadFile(entryPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", errGovulncheckCacheMiss, entryPath)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read entry: %v", errGovulncheckCacheEntryInvalid, err)
	}
	var entry govulncheckCacheEntry
	if err := json.Unmarshal(rawEntry, &entry); err != nil {
		return nil, fmt.Errorf("%w: decode entry: %v", errGovulncheckCacheEntryInvalid, err)
	}
	digest := strings.ToLower(strings.TrimSpace(entry.StreamSHA256))
	if !validGovulncheckStreamDigest(digest) {
		return nil, fmt.Errorf("%w: entry has no valid stream digest", errGovulncheckCacheEntryInvalid)
	}
	if strings.TrimSpace(entry.Patterns) == "" {
		return nil, fmt.Errorf("%w: entry has no patterns", errGovulncheckCacheEntryInvalid)
	}
	streamPath := govulncheckStreamPath(cacheDir, digest)
	data, err := os.ReadFile(streamPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: stream %s is missing", errGovulncheckCacheEntryInvalid, digest)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read stream: %v", errGovulncheckCacheEntryInvalid, err)
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(digest, hex.EncodeToString(sum[:])) {
		return nil, fmt.Errorf("%w: stream digest mismatch", errGovulncheckCacheEntryInvalid)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty stream %s", errGovulncheckMalformed, digest)
	}
	parsed := parseGovulncheckStream(data, repo)
	if parsed.malformed {
		return nil, errGovulncheckMalformed
	}
	parsed.Patterns, parsed.FailedRoots = entry.Patterns, entry.FailedRoots
	parsed.ToolVersion = firstNonEmpty(parsed.ToolVersion, toolVersion)
	parsed.GoVersion = firstNonEmpty(parsed.GoVersion, goVersion)
	parsed.Status = govulncheckStatusOK
	parsed.Reason = ""
	parsed.cacheKey = key
	parsed.cacheDir = cacheDir
	return parsed, nil
}

// govulncheckCacheEntry is the atomic publication of one execution: the
// digest of its immutable raw stream plus the coverage that is not part of
// govulncheck's output. The file is replaced whole, so a reader sees either
// the old entry or the new one, never a stream from one run with coverage from
// another.
type govulncheckCacheEntry struct {
	Patterns     string   `json:"patterns"`
	FailedRoots  []string `json:"failed_roots,omitempty"`
	StreamSHA256 string   `json:"stream_sha256"`
}

// writeGovulncheckCache persists the content-addressed stream and then the
// entry that names it. An identical stream is rewritten harmlessly; a crash or
// concurrent writer between the two writes leaves either the old entry or the
// new entry, and an entry is usable only when the named stream hashes to its
// digest.
func writeGovulncheckCache(cacheDir, key string, stream []byte, patterns string, failedRoots []string) error {
	dir := filepath.Join(cacheDir, "govulncheck")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	sum := sha256.Sum256(stream)
	digest := hex.EncodeToString(sum[:])
	if err := writeFileAtomic(govulncheckStreamPath(cacheDir, digest), stream); err != nil {
		return err
	}
	entry, err := json.Marshal(govulncheckCacheEntry{
		Patterns:     patterns,
		FailedRoots:  failedRoots,
		StreamSHA256: digest,
	})
	if err != nil {
		return err
	}
	entryPath, _ := govulncheckCachePaths(cacheDir, key)
	return writeFileAtomic(entryPath, append(entry, '\n'))
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// govulncheckRunEnv is the environment of one scan of repo. The child runs
// with cwd set to the snapshot, so a relative cache path must be resolved
// first or it lands inside the pinned repository.
func govulncheckRunEnv(env Env, cfg GovulncheckConfig, repo string) []string {
	gocache := filepath.Join(env.CacheDir, "govulncheck-gocache")
	if abs, err := filepath.Abs(gocache); err == nil {
		gocache = abs
	}
	runEnv := govulncheckEnv(os.Environ(), repo, gocache, GovulncheckMemLimit(cfg))
	if scope := cfg.buildScope; scope != nil {
		runEnv = setEnvValue(runEnv, "GOOS", scope.GOOS)
		runEnv = setEnvValue(runEnv, "GOARCH", scope.GOARCH)
		runEnv = setEnvValue(runEnv, "GOENV", "off")
		runEnv = setEnvValue(runEnv, "GOWORK", "off")
		for _, key := range []string{"GOAMD64", "GOARM", "GOARM64", "GO386", "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64", "GOEXPERIMENT", "GOCACHEPROG", "LLM_API_KEY"} {
			runEnv = setEnvValue(runEnv, key, "")
		}
		runEnv = setEnvValue(runEnv, "GOARM", scope.GOARM)
		if !govulncheckVendored(repo) {
			runEnv = setEnvValue(runEnv, "GOFLAGS", "-mod=readonly -buildvcs=false")
		}
	}
	return runEnv
}

// govulncheckEnv is the build environment of one scan: a private GOCACHE (the
// type check of a large snapshot fills gigabytes), the host toolchain, pure Go
// and linux so cgo-only dependencies do not need their system libraries, and
// a soft heap limit so one scan cannot swap the host. Vendored snapshots are
// scanned offline from the vendor tree; a force of -mod=mod would download
// modules into a pinned snapshot.
func govulncheckEnv(base []string, repo, gocache string, memLimit int64) []string {
	env := append([]string(nil), base...)
	set := func(key, value string) { env = setEnvValue(env, key, value) }
	set("GOCACHE", gocache)
	set("GOTOOLCHAIN", "local")
	set("CGO_ENABLED", "0")
	set("GOOS", "linux")
	if memLimit > 0 {
		set("GOMEMLIMIT", strconv.FormatInt(memLimit, 10))
		set("GOGC", govulncheckGOGC)
	}
	// Several scans run next to each other during a bench; a bounded
	// GOMAXPROCS keeps them from starving one another on a 12-core host.
	set("GOMAXPROCS", "4")
	if govulncheckVendored(repo) {
		set("GOFLAGS", "-mod=vendor")
		set("GOPROXY", "off")
		set("GOSUMDB", "off")
	} else {
		set("GOFLAGS", "-mod=mod")
	}
	return env
}

func setEnvValue(env []string, key, value string) []string {
	prefix := key + "="
	out := env[:0]
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+value)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return out
}

func govulncheckVendored(repo string) bool {
	info, err := os.Stat(filepath.Join(repo, "vendor", "modules.txt"))
	return err == nil && !info.IsDir()
}

// govulncheckExec runs one attempt under a scan slot and returns its captured
// streams. started reports whether the scanner process began: a slot wait or
// a start failure is not a measurement of the snapshot.
func govulncheckExec(ctx context.Context, bin string, cfg GovulncheckConfig, dir string, patterns, envv []string) (stdout []byte, stderr string, started bool, err error) {
	release, slotErr := acquireGovulncheckSlot(ctx, GovulncheckConcurrency(cfg))
	if slotErr != nil {
		return nil, "govulncheck: waiting for a scan slot: " + slotErr.Error(), false, slotErr
	}
	defer release()
	return govulncheckProcess(ctx, bin, cfg, dir, patterns, envv)
}

// govulncheckProcess launches one scanner process and waits for it under the
// caller's context. The caller owns the scan slot: the deciding root workers
// take one per process, while a best-effort execution holds one slot for its
// ./... attempt and serial roots.
func govulncheckProcess(ctx context.Context, bin string, cfg GovulncheckConfig, dir string, patterns, envv []string) (stdout []byte, stderr string, started bool, err error) {
	args := []string{"-json"}
	if db := strings.TrimSpace(cfg.DB); db != "" {
		args = append(args, "-db", db)
	}
	if tags := strings.TrimSpace(cfg.Tags); tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, patterns...)

	out := &govulncheckCappedWriter{max: govulncheckStdoutCap}
	diag := &govulncheckCappedWriter{max: govulncheckStderrCap, truncateOnly: true}
	cmd, err := startGovulncheckProcess(ctx, bin, dir, args, envv, out, diag)
	if err != nil {
		return nil, diag.buf.String(), false, err
	}
	started = true
	// Wait runs beside the watchdog: an exited scanner must be reaped, or
	// its zombie keeps the process group alive for the sampler.
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	peak, memErr := watchGovulncheckMemory(ctx, cmd.Process.Pid, GovulncheckRSSCap(cfg), done)
	<-done
	if memErr != nil {
		return out.buf.Bytes(), diag.buf.String(), started, fmt.Errorf("%w: peak RSS %s > cap %s",
			memErr, FormatByteSize(peak), FormatByteSize(GovulncheckRSSCap(cfg)))
	}
	return out.buf.Bytes(), diag.buf.String(), started, waitErr
}

// startGovulncheckProcess starts one child in its own process group and arms
// cancellation for the whole group. CommandContext alone kills only the shell:
// a child that inherited stdout or stderr would keep Wait open and the slot,
// flight or memo entry taken. WaitDelay releases the pipes even if a grandchild
// escaped the group. Both the scanner and the version probe start here.
func startGovulncheckProcess(ctx context.Context, bin, dir string, args, envv []string, stdout, stderr io.Writer) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = envv
	cmd.SysProcAttr = newGovulncheckSysProcAttr()
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return killGovulncheckGroup(cmd.Process.Pid)
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

// govulncheckStartReason is the informative cause of a scan that never
// started: the slot wait or the exec error, without the scanner's own prefix.
func govulncheckStartReason(stderr string, err error) string {
	const slotPrefix = "govulncheck: waiting for a scan slot: "
	reason := firstStderrLine(stderr)
	if strings.HasPrefix(reason, slotPrefix) {
		reason = strings.TrimPrefix(reason, slotPrefix)
	}
	if reason == "" && err != nil {
		reason = err.Error()
	}
	if reason == "" {
		reason = "scanner did not start"
	}
	return reason
}

// govulncheckCappedWriter bounds a child stream. A truncated diagnostic is
// harmless; a truncated JSON stream is an error, so the scan fails instead of
// parsing half a finding.
type govulncheckCappedWriter struct {
	buf          bytes.Buffer
	max          int
	truncateOnly bool
}

func (w *govulncheckCappedWriter) Write(p []byte) (int, error) {
	room := w.max - w.buf.Len()
	if room <= 0 {
		if w.truncateOnly {
			return len(p), nil
		}
		return 0, errGovulncheckOutputTooLarge
	}
	if len(p) > room {
		n, _ := w.buf.Write(p[:room])
		if w.truncateOnly {
			return len(p), nil
		}
		return n, errGovulncheckOutputTooLarge
	}
	return w.buf.Write(p)
}

// govulncheckExcludedRoots are top-level directories that are not production
// build roots: vendored code, tests, testdata, generators and docs.
var govulncheckExcludedRoots = map[string]bool{
	"vendor":      true,
	"test":        true,
	"tests":       true,
	"testdata":    true,
	"hack":        true,
	"docs":        true,
	"third_party": true,
}

// govulncheckEnumeratedRoots lists the build roots of a snapshot whose `./...`
// pattern did not load: the module root when it has non-test Go files at the
// top, plus every non-excluded top-level directory that contains such a file.
// It stops on ctx: a partial enumeration is discarded because the caller must
// report the cancellation, not a snapshot with fewer roots.
func govulncheckEnumeratedRoots(ctx context.Context, repo string) []string {
	if ctx.Err() != nil {
		return nil
	}
	entries, err := os.ReadDir(repo)
	if err != nil {
		return nil
	}
	var roots []string
	if govulncheckDirHasGo(ctx, repo, false) {
		roots = append(roots, ".")
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil
		}
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || govulncheckExcludedRoots[name] {
			continue
		}
		if govulncheckDirHasGo(ctx, filepath.Join(repo, name), true) {
			roots = append(roots, "./"+name+"/...")
		}
	}
	return roots
}

func govulncheckDirHasGo(ctx context.Context, dir string, recursive bool) bool {
	if ctx.Err() != nil {
		return false
	}
	if !recursive {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return false
		}
		for _, entry := range entries {
			if !entry.IsDir() && govulncheckNonTestGo(entry.Name()) {
				return true
			}
		}
		return false
	}
	found := false
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return fs.SkipAll
		}
		if err != nil || d.IsDir() {
			return nil
		}
		if govulncheckNonTestGo(d.Name()) {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

func govulncheckNonTestGo(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
}

// govulncheckFailureReason is the first informative stderr line, bounded to
// 200 bytes. govulncheck prefixes a package-loading failure with a bare
// "govulncheck: loading packages: " line; the real diagnostic is the next
// non-empty line.
func govulncheckFailureReason(stderr string, err error) string {
	reason := firstStderrLine(stderr)
	if reason == "" && err != nil {
		reason = err.Error()
	}
	return string(obsTruncateBytes([]byte(reason), govulncheckReasonLimit))
}

func firstStderrLine(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "govulncheck: loading packages:" {
			continue
		}
		return line
	}
	return ""
}

// --- stream parsing ------------------------------------------------------

type govulncheckStreamLine struct {
	Config  *govulncheckConfigJSON  `json:"config"`
	SBOM    *govulncheckSBOMJSON    `json:"SBOM"`
	OSV     *govulncheckOSVJSON     `json:"osv"`
	Finding *govulncheckFindingJSON `json:"finding"`
}

type govulncheckConfigJSON struct {
	ScannerVersion string `json:"scanner_version"`
	GoVersion      string `json:"go_version"`
	DB             string `json:"db"`
	DBLastModified string `json:"db_last_modified"`
	ScanLevel      string `json:"scan_level"`
	ScanMode       string `json:"scan_mode"`
}

type govulncheckSBOMJSON struct {
	GoVersion string `json:"go_version"`
	Modules   []struct {
		Path    string `json:"path"`
		Version string `json:"version"`
	} `json:"modules"`
	Roots []string `json:"roots"`
}

type govulncheckOSVJSON struct {
	ID         string            `json:"id"`
	Aliases    []string          `json:"aliases"`
	Summary    string            `json:"summary"`
	Withdrawn  string            `json:"withdrawn"`
	Affected   []json.RawMessage `json:"affected"`
	References []osvReference    `json:"references"`
}

type govulncheckFindingJSON struct {
	OSV          string                 `json:"osv"`
	FixedVersion string                 `json:"fixed_version"`
	Trace        []govulncheckFrameJSON `json:"trace"`
}

type govulncheckFrameJSON struct {
	Module   string `json:"module"`
	Package  string `json:"package"`
	Function string `json:"function"`
	Receiver string `json:"receiver"`
	Position *struct {
		Filename string `json:"filename"`
		Line     int    `json:"line"`
	} `json:"position"`
}

// parseGovulncheckStream reads the JSON value stream. govulncheck emits either
// one object per line or pretty-printed objects back to back depending on the
// build; a decoder consumes both. A clean EOF ends the parse; any other decode
// error means the stream is truncated or not JSON, so the records already
// decoded stay visible but the scan is marked failed and must not be published
// as a complete measurement.
func parseGovulncheckStream(data []byte, repo string) *GovulncheckScan {
	scan := &GovulncheckScan{
		Modules:  map[string]string{},
		OSV:      map[string]GovulncheckOSV{},
		Findings: map[string][]GovulncheckFinding{},
	}
	roots := map[string]bool{}
	configSeen := false
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var line govulncheckStreamLine
		if err := dec.Decode(&line); err != nil {
			if !errors.Is(err, io.EOF) {
				scan.malformed = true
				scan.Status = govulncheckStatusFailed
				scan.Reason = errGovulncheckMalformed.Error()
			}
			break
		}
		switch {
		case line.Config != nil:
			// A merged partial scan concatenates several runs; the first
			// successful run's config describes the merged measurement.
			if configSeen {
				continue
			}
			configSeen = true
			scan.DB = strings.TrimSpace(line.Config.DB)
			scan.DBModified = strings.TrimSpace(line.Config.DBLastModified)
			scan.ToolVersion = strings.TrimSpace(line.Config.ScannerVersion)
			scan.GoVersion = strings.TrimSpace(line.Config.GoVersion)
			scan.ScanLevel = strings.TrimSpace(line.Config.ScanLevel)
			scan.ScanMode = strings.TrimSpace(line.Config.ScanMode)
		case line.SBOM != nil:
			if v := strings.TrimSpace(line.SBOM.GoVersion); v != "" && scan.GoVersion == "" {
				scan.GoVersion = v
			}
			for _, m := range line.SBOM.Modules {
				path := strings.TrimSpace(m.Path)
				if path != "" {
					scan.Modules[path] = strings.TrimSpace(m.Version)
				}
			}
			for _, root := range line.SBOM.Roots {
				if root = strings.TrimSpace(root); root != "" {
					roots[root] = true
				}
			}
		case line.OSV != nil:
			id := strings.TrimSpace(line.OSV.ID)
			if id == "" {
				continue
			}
			// The record, not the finding depth, decides the scope: a
			// database entry that names no symbol makes govulncheck count
			// every function of the module as vulnerable.
			packageLevel := true
			for _, raw := range line.OSV.Affected {
				var affected struct {
					EcosystemSpecific osvEcosystemSpecific `json:"ecosystem_specific"`
				}
				if err := json.Unmarshal(raw, &affected); err != nil {
					scan.malformed = true
					scan.Status = govulncheckStatusFailed
					scan.Reason = errGovulncheckMalformed.Error()
					return scan
				}
				for _, imp := range affected.EcosystemSpecific.Imports {
					for _, symbol := range imp.Symbols {
						if strings.TrimSpace(symbol) != "" {
							packageLevel = false
						}
					}
				}
			}
			scan.OSV[id] = GovulncheckOSV{
				Aliases:      cleanGovulncheckAliases(line.OSV.Aliases),
				PackageLevel: packageLevel,
				record:       line.OSV,
			}
		case line.Finding != nil:
			id := strings.TrimSpace(line.Finding.OSV)
			if id == "" {
				continue
			}
			trace := make([]GovulncheckFrame, 0, len(line.Finding.Trace))
			for _, f := range line.Finding.Trace {
				frame := GovulncheckFrame{
					Module:   strings.TrimSpace(f.Module),
					Package:  strings.TrimSpace(f.Package),
					Function: strings.TrimSpace(f.Function),
					Receiver: strings.TrimSpace(f.Receiver),
				}
				if f.Position != nil {
					frame.File = filepath.ToSlash(strings.TrimSpace(f.Position.Filename))
					frame.Line = f.Position.Line
				}
				trace = append(trace, frame)
			}
			level := govulncheckFindingLevel(trace)
			scan.Findings[id] = append(scan.Findings[id], GovulncheckFinding{
				Level:        level,
				FixedVersion: strings.TrimSpace(line.Finding.FixedVersion),
				Trace:        trace,
				Entry:        govulncheckFindingEntry(trace, repo),
			})
			if _, ok := scan.OSV[id]; !ok {
				// A finding without its OSV entry is not a record: the zero
				// value keeps the id symbol-specific.
				scan.OSV[id] = GovulncheckOSV{}
			}
		}
	}
	for id, findings := range scan.Findings {
		scan.Findings[id] = tidyGovulncheckFindings(findings)
	}
	scan.Roots = make([]string, 0, len(roots))
	for root := range roots {
		scan.Roots = append(scan.Roots, root)
	}
	sort.Strings(scan.Roots)
	return scan
}

func cleanGovulncheckAliases(in []string) []string {
	set := map[string]bool{}
	var out []string
	for _, a := range in {
		if a = strings.TrimSpace(a); a != "" && !set[a] {
			set[a] = true
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// govulncheckFindingLevel classifies one finding's trace the way govulncheck
// emits it: a module-level finding is a single frame without a package, a
// package-level finding is a single frame that names the package, and a
// symbol-level finding carries at least one function frame.
func govulncheckFindingLevel(trace []GovulncheckFrame) string {
	for _, f := range trace {
		if strings.TrimSpace(f.Function) != "" {
			return govulncheckLevelSymbol
		}
	}
	for _, f := range trace {
		if strings.TrimSpace(f.Package) != "" {
			return govulncheckLevelPackage
		}
	}
	return govulncheckLevelModule
}

func govulncheckFindingEntry(trace []GovulncheckFrame, repo string) string {
	if len(trace) == 0 {
		return govulncheckEntryNone
	}
	return govulncheckFrameEntry(trace[len(trace)-1], repo)
}

// govulncheckFrameEntry classifies the entry point of a trace: vendored code,
// a test, first-party snapshot code, or a frame without a file.
func govulncheckFrameEntry(f GovulncheckFrame, repo string) string {
	file := strings.TrimSpace(f.File)
	if file == "" {
		return govulncheckEntryNone
	}
	slashed := filepath.ToSlash(file)
	if strings.HasPrefix(slashed, "vendor/") || strings.Contains(slashed, "/vendor/") {
		return govulncheckEntryVendor
	}
	if strings.HasSuffix(slashed, "_test.go") {
		return govulncheckEntryTest
	}
	if filepath.IsAbs(file) {
		absRepo, err := filepath.Abs(repo)
		if err != nil {
			return govulncheckEntryNone
		}
		rel, err := filepath.Rel(absRepo, file)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return govulncheckEntryNone
		}
		return govulncheckEntryFirstParty
	}
	if slashed == ".." || strings.HasPrefix(slashed, "../") {
		return govulncheckEntryNone
	}
	return govulncheckEntryFirstParty
}

// tidyGovulncheckFindings keeps at most three distinct traces, deepest level
// first and shortest trace first, so the decisive symbol trace survives while
// the canonical text stays bounded.
func tidyGovulncheckFindings(findings []GovulncheckFinding) []GovulncheckFinding {
	seen := map[string]bool{}
	out := make([]GovulncheckFinding, 0, len(findings))
	for _, f := range findings {
		key := govulncheckTraceKey(f.Trace)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := govulncheckLevelRank(out[i].Level), govulncheckLevelRank(out[j].Level)
		if ri != rj {
			return ri > rj
		}
		if len(out[i].Trace) != len(out[j].Trace) {
			return len(out[i].Trace) < len(out[j].Trace)
		}
		return govulncheckTraceKey(out[i].Trace) < govulncheckTraceKey(out[j].Trace)
	})
	if len(out) > govulncheckMaxTraces {
		out = out[:govulncheckMaxTraces]
	}
	return out
}

func govulncheckTraceKey(trace []GovulncheckFrame) string {
	var b strings.Builder
	for i, f := range trace {
		if i > 0 {
			b.WriteByte(0)
		}
		if f.Function != "" {
			if f.Receiver != "" {
				b.WriteString(f.Receiver)
				b.WriteByte('.')
			}
			b.WriteString(f.Function)
			continue
		}
		b.WriteString(f.Package)
		b.WriteByte('|')
		b.WriteString(f.Module)
	}
	return b.String()
}

func govulncheckLevelRank(level string) int {
	switch level {
	case govulncheckLevelSymbol:
		return 3
	case govulncheckLevelPackage:
		return 2
	case govulncheckLevelModule:
		return 1
	}
	return 0
}

func govulncheckFrameLabel(f GovulncheckFrame) string {
	name := strings.TrimSpace(f.Function)
	if name != "" && strings.TrimSpace(f.Receiver) != "" {
		name = strings.TrimSpace(f.Receiver) + "." + name
	}
	if name == "" {
		name = strings.TrimSpace(f.Package)
	}
	if name == "" {
		name = strings.TrimSpace(f.Module)
	}
	if file := strings.TrimSpace(f.File); file != "" {
		name += "@" + file
	}
	if f.Line > 0 {
		name += ":" + strconv.Itoa(f.Line)
	}
	return name
}

// --- advisory matching and canonical text --------------------------------

// govulncheckIDMatches reports whether a scan OSV id is the advisory id or one
// of its aliases.
func govulncheckIDMatches(scan *GovulncheckScan, scanID, advisoryID string) bool {
	if scanID == advisoryID {
		return true
	}
	osv, ok := scan.OSV[scanID]
	if !ok {
		return false
	}
	for _, alias := range osv.Aliases {
		if alias == advisoryID {
			return true
		}
	}
	return false
}

// govulncheckMatchesAdvisory reports whether a scan OSV id belongs to the
// advisory at all: its id or any alias is one of the advisory ids.
func govulncheckMatchesAdvisory(scan *GovulncheckScan, scanID string, advisoryIDs map[string]bool) bool {
	if advisoryIDs[scanID] {
		return true
	}
	osv, ok := scan.OSV[scanID]
	if !ok {
		return false
	}
	for _, alias := range osv.Aliases {
		if advisoryIDs[alias] {
			return true
		}
	}
	return false
}

func govulncheckAdvisoryFindings(scan *GovulncheckScan, advisoryID string, includePackageLevel bool) []GovulncheckFinding {
	if scan == nil || advisoryID == "" {
		return nil
	}
	var out []GovulncheckFinding
	for _, scanID := range sortedGovulncheckFindings(scan.Findings) {
		if !govulncheckIDMatches(scan, scanID, advisoryID) {
			continue
		}
		if !includePackageLevel && scan.OSV[scanID].PackageLevel {
			continue
		}
		out = append(out, scan.Findings[scanID]...)
	}
	return out
}

// govulncheckPackageLevel reports whether every OSV record that matches the
// advisory is package-wide: the database names no vulnerable symbol, so
// govulncheck counts every function of the module as vulnerable and a trace
// into it is no evidence that the vulnerable function is reached. Records
// match by id or alias through govulncheckIDMatches; a matching record that
// names symbols makes the advisory symbol-specific. An id without a record
// (a finding placeholder) is not package-wide.
func govulncheckPackageLevel(scan *GovulncheckScan, advisoryID string) bool {
	if scan == nil || advisoryID == "" {
		return false
	}
	matched := false
	for scanID, osv := range scan.OSV {
		if !govulncheckIDMatches(scan, scanID, advisoryID) {
			continue
		}
		matched = true
		if !osv.PackageLevel {
			return false
		}
	}
	return matched
}

// bestGovulncheckFinding returns the deepest finding for one advisory id and
// the scan id that produced it. On an equal level an informative record wins
// over a package-wide one, so a package-wide trace cannot stand in for the
// record whose symbols the database names. The scan ids are walked in sorted
// order so alias duplicates cannot make the choice depend on map iteration.
func bestGovulncheckFinding(scan *GovulncheckScan, advisoryID string) (*GovulncheckFinding, string) {
	if scan == nil || advisoryID == "" {
		return nil, ""
	}
	var best *GovulncheckFinding
	bestID := ""
	bestPackageLevel := false
	for _, scanID := range sortedGovulncheckFindings(scan.Findings) {
		if !govulncheckIDMatches(scan, scanID, advisoryID) {
			continue
		}
		packageLevel := scan.OSV[scanID].PackageLevel
		for i := range scan.Findings[scanID] {
			f := &scan.Findings[scanID][i]
			if best == nil {
				best, bestID, bestPackageLevel = f, scanID, packageLevel
				continue
			}
			rank, bestRank := govulncheckLevelRank(f.Level), govulncheckLevelRank(best.Level)
			better := rank > bestRank || (rank == bestRank && bestPackageLevel && !packageLevel)
			if better {
				best, bestID, bestPackageLevel = f, scanID, packageLevel
			}
		}
	}
	return best, bestID
}

func sortedGovulncheckFindings(findings map[string][]GovulncheckFinding) []string {
	out := make([]string, 0, len(findings))
	for id := range findings {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// govulncheckBestLevel is the deepest level any finding for one advisory id
// proved; "none" when nothing was found.
func govulncheckBestLevel(findings []GovulncheckFinding) string {
	best := govulncheckLevelNone
	for _, f := range findings {
		if govulncheckLevelRank(f.Level) > govulncheckLevelRank(best) {
			best = f.Level
		}
	}
	return best
}

// govulncheckObservation builds the citable observation of one measured scan.
// The pre-measured seed uses "pre-1"; a lazy scan uses "gov-1".
func govulncheckObservation(id string, adv *Advisory, scan *GovulncheckScan) Observation {
	text := RenderGovulncheck(adv, scan)
	return Observation{
		ID:     id,
		Kind:   KindGovulncheck,
		Args:   map[string]any{"modules": advisoryGoPackagePaths(adv)},
		Result: text,
		Hash:   obsHashText(text),
	}
}

// RenderGovulncheck renders the canonical observation text. Only OSV ids the
// advisory covers are listed by name; every other finding is counted. The text
// is what the verifier hashes and what a check looks up by id.
func RenderGovulncheck(adv *Advisory, scan *GovulncheckScan) string {
	if scan == nil {
		return "govulncheck status=failed reason=no scan"
	}
	if scan.Status != govulncheckStatusOK {
		reason := strings.TrimSpace(scan.Reason)
		if reason == "" {
			return fmt.Sprintf("govulncheck status=%s", scan.Status)
		}
		return fmt.Sprintf("govulncheck status=%s reason=%s", scan.Status, reason)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "govulncheck status=ok db=%s db_modified=%s tool=%s go=%s patterns=%s",
		scan.DB, scan.DBModified, scan.ToolVersion, scan.GoVersion, scan.Patterns)
	if len(scan.FailedRoots) > 0 {
		fmt.Fprintf(&b, " roots_failed=%s", strings.Join(scan.FailedRoots, ","))
	}
	fmt.Fprintf(&b, " modules=%d\n", len(scan.Modules))

	ids := AdvisoryOSVIDs(adv)
	advisoryIDs := make(map[string]bool, len(ids))
	for _, id := range ids {
		advisoryIDs[id] = true
	}
	for _, id := range ids {
		finding, scanID := bestGovulncheckFinding(scan, id)
		if finding == nil {
			fmt.Fprintf(&b, "%s: level=none\n", id)
			continue
		}
		packageLevel := scan.OSV[scanID].PackageLevel
		writeGovulncheckFindingLine(&b, id, *finding, packageLevel)
		if finding.Level == govulncheckLevelSymbol && !packageLevel {
			writeGovulncheckTraceLines(&b, scan, id)
		}
	}
	other := 0
	for _, scanID := range sortedGovulncheckFindings(scan.Findings) {
		if !govulncheckMatchesAdvisory(scan, scanID, advisoryIDs) {
			other++
		}
	}
	fmt.Fprintf(&b, "other findings: %d\n", other)
	return b.String()
}

// govulncheckPackageLevelNote replaces the trace of a package-wide record: the
// record names no symbol, so no trace can show that the vulnerable function is
// reached.
const govulncheckPackageLevelNote = "  note: the record names no symbols; govulncheck counts every function of the module as vulnerable, so no trace can show that the vulnerable function is reached"

func writeGovulncheckFindingLine(b *strings.Builder, id string, f GovulncheckFinding, packageLevel bool) {
	fmt.Fprintf(b, "%s: level=%s", id, f.Level)
	if module := govulncheckTraceModule(f.Trace); module != "" {
		fmt.Fprintf(b, " module=%s", module)
	}
	if fixed := strings.TrimSpace(f.FixedVersion); fixed != "" {
		fmt.Fprintf(b, " fixed=%s", fixed)
	}
	if f.Level == govulncheckLevelPackage {
		if pkg := govulncheckTracePackage(f.Trace); pkg != "" {
			fmt.Fprintf(b, " package=%s", pkg)
		}
	}
	// Only a symbol-level finding claims a call path; a module- or
	// package-level record still proves the module was scanned and is
	// rendered exactly as before.
	packageWideSymbol := f.Level == govulncheckLevelSymbol && packageLevel
	if packageWideSymbol {
		b.WriteString(" record=package-level")
	}
	b.WriteString("\n")
	if packageWideSymbol {
		b.WriteString(govulncheckPackageLevelNote)
		b.WriteString("\n")
	}
}

// writeGovulncheckTraceLines prints the call traces of the deepest symbol
// findings, deduplicated by function sequence and bounded to three. A
// package-wide record is skipped here even when an alias matches: its trace
// does not show a call to the vulnerable function.
func writeGovulncheckTraceLines(b *strings.Builder, scan *GovulncheckScan, advisoryID string) {
	seen := map[string]bool{}
	printed := 0
	for _, scanID := range sortedGovulncheckFindings(scan.Findings) {
		if !govulncheckIDMatches(scan, scanID, advisoryID) {
			continue
		}
		if scan.OSV[scanID].PackageLevel {
			continue
		}
		for _, f := range scan.Findings[scanID] {
			if f.Level != govulncheckLevelSymbol || len(f.Trace) == 0 {
				continue
			}
			key := govulncheckTraceKey(f.Trace)
			if seen[key] {
				continue
			}
			seen[key] = true
			first := govulncheckFrameLabel(f.Trace[0])
			last := govulncheckFrameLabel(f.Trace[len(f.Trace)-1])
			fmt.Fprintf(b, "  trace: %s <- %s entry=%s\n", first, last, f.Entry)
			printed++
			if printed >= govulncheckMaxTraces {
				return
			}
		}
	}
}

func govulncheckTraceModule(trace []GovulncheckFrame) string {
	for _, f := range trace {
		if m := strings.TrimSpace(f.Module); m != "" {
			return m
		}
	}
	return ""
}

func govulncheckTracePackage(trace []GovulncheckFrame) string {
	for _, f := range trace {
		if p := strings.TrimSpace(f.Package); p != "" {
			return p
		}
	}
	return ""
}

// --- claim checks --------------------------------------------------------

// govulncheckPackageLevelReason is the verifier's reason for refusing a
// govulncheck_reachable claim on a package-wide record: the tool counted every
// function of the module, so the trace is not evidence about the vulnerable
// function.
const govulncheckPackageLevelReason = "package-level record: govulncheck counts every function of the module as vulnerable; the trace does not show that the vulnerable function is reached"

// checkGovulncheckFinding re-executes govulncheck_reachable and
// govulncheck_unreachable against the scan measured for this case. The subject
// must be an OSV id the advisory covers; a scan that did not finish cannot
// support either predicate.
func checkGovulncheckFinding(ctx context.Context, env Env, c *Claim) (VerifyStatus, string) {
	subject := strings.TrimSpace(c.Subject)
	if !govulncheckAdvisoryID(env.Advisory, subject) {
		return StatusUnverified, "subject is not an id of this advisory"
	}
	scan := env.GovulncheckScan
	if scan == nil {
		return StatusUnverified, govulncheckUnavailableReason
	}
	if scan.Status != govulncheckStatusOK {
		reason := strings.TrimSpace(scan.Reason)
		if reason == "" {
			return StatusUnverified, fmt.Sprintf("govulncheck status=%s", scan.Status)
		}
		return StatusUnverified, fmt.Sprintf("govulncheck status=%s reason=%s", scan.Status, reason)
	}
	// An unscanned root may hold the call the claim says is absent, and a
	// trace from the scanned prefix cannot prove the build closure reaches it.
	// Neither direction of the graph check is evidence on partial coverage.
	if len(scan.FailedRoots) > 0 {
		return StatusUnverified, "govulncheck did not scan: " + strings.Join(scan.FailedRoots, ", ")
	}
	switch c.Check {
	case CheckGovulncheckReachable:
		// A package-wide record makes the tool count every function of the
		// module as vulnerable: a call trace into the module says nothing
		// about the vulnerable function. A mixed alias still has an
		// informative record, and only that record may verify.
		if govulncheckPackageLevel(scan, subject) {
			return StatusUnverified, govulncheckPackageLevelReason
		}
		findings := govulncheckAdvisoryFindings(scan, subject, false)
		symbols := govulncheckFindingsAtLevel(findings, govulncheckLevelSymbol)
		if firstParty, scanID := govulncheckFirstPartyFindingRecord(scan, subject); firstParty != nil {
			if !stampGovulncheckFinding(env, c, *firstParty, scanID) {
				return StatusUnverified, entryVerificationReason(env)
			}
			return StatusVerified, govulncheckReachableReason(subject, *firstParty)
		}
		if len(symbols) > 0 {
			return StatusRefuted, fmt.Sprintf(
				"govulncheck symbol-level findings for %s have no first-party entry point (vendor, test or fileless entries only)", subject)
		}
		return StatusRefuted, fmt.Sprintf(
			"govulncheck found no symbol-level finding for %s (level=%s)", subject, govulncheckBestLevel(findings))
	case CheckGovulncheckUnreachable:
		// Silence is still a fact about every finding, including a
		// package-wide record: module and package levels prove unreachable.
		findings := govulncheckAdvisoryFindings(scan, subject, true)
		symbols := govulncheckFindingsAtLevel(findings, govulncheckLevelSymbol)
		if firstParty := govulncheckFirstPartyFinding(symbols); firstParty != nil {
			return StatusRefuted, fmt.Sprintf(
				"govulncheck finds a first-party vulnerable symbol for %s: %s", subject, govulncheckEntryLabel(*firstParty))
		}
		if len(symbols) > 0 {
			return StatusUnverified, fmt.Sprintf(
				"govulncheck symbol-level findings for %s exist only for vendor or test entry points", subject)
		}
		if len(findings) == 0 {
			// Generated output does not import its generator, so govulncheck
			// cannot see a copy of the vulnerable code in it. The guard
			// blocks the graph fact: silence about a generator package is no
			// evidence even when its module is outside the build graph.
			if govulncheckGeneratorOnly(ctx, env, env.Advisory) {
				return StatusUnverified, govulncheckGeneratorReason
			}
			if a := env.buildAdvisoryAlias; a != nil && a.Package != "" && len(env.buildPackagePaths) > 0 &&
				!slices.Contains(env.buildPackagePaths, a.Package) && !slices.ContainsFunc(AdvisoryOSVIDs(env.Advisory), func(id string) bool {
				return len(govulncheckAdvisoryFindings(scan, id, true)) > 0
			}) {
				var covered []int
				for entry, p := range advisoryEntries(env.Advisory) {
					paths := entryCoveragePaths(p)
					if len(paths) == 1 && paths[0] == a.Package {
						covered = append(covered, entry)
					}
				}
				if len(covered) > 0 && stampGraphEntries(env, c, covered) {
					return StatusVerified, fmt.Sprintf("the build profile package inventory does not contain %s", a.Package)
				}
			}
			if covered, module, pkg, ok := govulncheckAbsentEntries(env); ok {
				if !stampGraphEntries(env, c, covered) {
					return StatusUnverified, entryVerificationReason(env)
				}
				if module != "" {
					return StatusVerified, fmt.Sprintf("govulncheck's build graph does not contain module %s", module)
				}
				return StatusVerified, fmt.Sprintf("govulncheck's build graph does not contain a module providing %s", pkg)
			}
			return StatusUnverified, "module not loaded or not affected per govulncheck"
		}
		if govulncheckGeneratorOnly(ctx, env, env.Advisory) {
			return StatusUnverified, govulncheckGeneratorReason
		}
		level := govulncheckBestLevel(findings)
		if level == govulncheckLevelModule || level == govulncheckLevelPackage {
			finding, scanID := govulncheckFindingRecord(scan, subject, level)
			if finding == nil || !stampGovulncheckFinding(env, c, *finding, scanID) {
				return StatusUnverified, entryVerificationReason(env)
			}
			return StatusVerified, fmt.Sprintf(
				"govulncheck scanned the module of %s and found no symbol-level call path (level=%s)", subject, level)
		}
		return StatusUnverified, fmt.Sprintf("govulncheck findings for %s are inconclusive (level=%s)", subject, level)
	}
	return StatusUnverified, fmt.Sprintf("unknown govulncheck check %q", c.Check)
}

// govulncheckAbsentEntries proves which advisory entries are outside the
// build graph the scan measured. It is the deterministic fact the "no finding"
// path needs: a finished, complete scan with no finding for any advisory id,
// and an entry whose every named package and import path is absent from the
// scanned module inventory. An entry with no usable package or import path is
// an unresolved obligation, and a stdlib entry is not inferred absent from the
// dependency-module inventory. The returned reason names the first covered
// entry's package/module in stable order.
func govulncheckAbsentEntries(env Env) (covered []int, module, pkg string, ok bool) {
	scan := env.GovulncheckScan
	if scan == nil || scan.Status != govulncheckStatusOK || len(scan.FailedRoots) > 0 {
		return nil, "", "", false
	}
	adv := env.Advisory
	if adv == nil {
		return nil, "", "", false
	}
	// A package-wide record is still a finding: the tool counted the module
	// as vulnerable even when it names no symbol.
	for _, id := range AdvisoryOSVIDs(adv) {
		if len(govulncheckAdvisoryFindings(scan, id, true)) > 0 {
			return nil, "", "", false
		}
	}
	var reasonPackages []string
	for entry, p := range advisoryEntries(adv) {
		if strings.TrimSpace(p.Package) == "" || strings.TrimSpace(p.Package) == stdlibPackage {
			// An entry with no package is an unresolved obligation, and the
			// standard library is not inferred absent from a dependency
			// inventory.
			continue
		}
		keys := entryKeys(p)
		if len(keys) == 0 {
			continue
		}
		absent := true
		for _, key := range keys {
			if govulncheckScanProvidesPackage(scan, key) {
				absent = false
				break
			}
		}
		if absent {
			covered = append(covered, entry)
			reasonPackages = append(reasonPackages, keys...)
		}
	}
	if len(covered) == 0 {
		return nil, "", "", false
	}
	sort.Strings(reasonPackages)
	pkg = reasonPackages[0]
	return covered, govulncheckProvidingModule(env, scan, pkg), pkg, true
}

// govulncheckProvidingModule names the module that provides the advisory
// package: the longest slash-boundary prefix over the product's module graph
// when it is known, then over the modules the scan measured. The product graph
// only names the dependency the reason points at; it never decides the
// verification condition, which reads the scanned inventory alone.
func govulncheckProvidingModule(env Env, scan *GovulncheckScan, pkg string) string {
	if m, ok := moduleForPackage(env.Graph, pkg); ok {
		return m.Path
	}
	best := ""
	for module := range scan.Modules {
		if (module == pkg || strings.HasPrefix(pkg, module+"/")) && len(module) > len(best) {
			best = module
		}
	}
	return best
}

// govulncheckScanProvidesPackage reports whether one scanned module provides
// pkg (the advisory's package/module path): the module path is pkg itself, or
// pkg is a sub-package of it. A sibling that only shares a textual prefix does
// not provide anything.
func govulncheckScanProvidesPackage(scan *GovulncheckScan, pkg string) bool {
	for module := range scan.Modules {
		if module == pkg || strings.HasPrefix(pkg, module+"/") {
			return true
		}
	}
	return false
}

func govulncheckAdvisoryID(adv *Advisory, subject string) bool {
	for _, id := range AdvisoryOSVIDs(adv) {
		if id == subject {
			return true
		}
	}
	return false
}

// entryOwnGovulncheckRecord is the exact OSV record that contributed an
// advisory entry: its Source, or the advisory's primary record when no source
// is recorded. Aliases locate findings; they never grant coverage.
func entryOwnGovulncheckRecord(adv *Advisory, entry int) string {
	p, ok := advisoryEntryAt(adv, entry)
	if !ok {
		return ""
	}
	if source := strings.TrimSpace(p.Source); source != "" {
		return source
	}
	if adv == nil {
		return ""
	}
	return strings.TrimSpace(adv.ID)
}

// entryCoveragePaths is the path set a finding must have measured for one
// entry: its listed import paths when it has any, else its package.
func entryCoveragePaths(p AffectedPackage) []string {
	if len(p.ImportPaths) > 0 {
		var paths []string
		for _, ip := range p.ImportPaths {
			if ip = strings.TrimSpace(ip); ip != "" {
				paths = append(paths, ip)
			}
		}
		return paths
	}
	if pkg := strings.TrimSpace(p.Package); pkg != "" {
		return []string{pkg}
	}
	return nil
}

// entryCoveredByGovulncheckFinding reports whether one finding measured the
// whole entry. Every path the entry names lies inside the measured module or
// package of the entry's own record or its verified alias. A package-level finding
// covers an entry only when every listed path is that exact package; a
// module-level finding must have measured every package and import path the
// entry names, so an entry spanning a nested selected module is not cleared by
// a finding for the parent alone.
func entryCoveredByGovulncheckFinding(env Env, entry int, scanID, module, pkg string) bool {
	scanID = strings.TrimSpace(scanID)
	owner := entryOwnGovulncheckRecord(env.Advisory, entry)
	alias := env.buildAdvisoryAlias
	if scanID == "" {
		return false
	}
	p, ok := advisoryEntryAt(env.Advisory, entry)
	if !ok || strings.TrimSpace(p.Package) == "" {
		// An import-only entry has no package identity to compare with the
		// scan; the inventory-only branch leaves it unresolved too.
		return false
	}
	if owner != scanID && (alias == nil || alias.GoRecord != scanID ||
		(alias.GitHubRecord != owner && !(alias.Folded && p.Source == "" && len(advisoryEntries(env.Advisory)) == 1))) {
		return false
	}
	if pkg != "" {
		paths := entryCoveragePaths(p)
		if len(paths) == 0 {
			return false
		}
		for _, path := range paths {
			if path != pkg {
				return false
			}
		}
		return true
	}
	if module == "" {
		return false
	}
	keys := entryKeys(p)
	if len(keys) == 0 {
		return false
	}
	for _, key := range keys {
		owner := govulncheckScanOwner(env.GovulncheckScan, key)
		if owner == "" || owner != module {
			// The completed scan's own inventory decides who provided the
			// path; a nested selected module is not covered by its parent's
			// finding, and an unresolved path stays open.
			return false
		}
	}
	return true
}

// govulncheckScanOwner resolves a path to the longest module the completed
// scan loaded. A path no scanned module provides is unresolved.
func govulncheckScanOwner(scan *GovulncheckScan, path string) string {
	if scan == nil {
		return ""
	}
	path = strings.TrimSpace(path)
	best := ""
	for module := range scan.Modules {
		module = strings.TrimSpace(module)
		if module == "" {
			continue
		}
		if path == module || strings.HasPrefix(path, module+"/") {
			if len(module) > len(best) {
				best = module
			}
		}
	}
	return best
}

// stampGovulncheckFinding records the measured coverage of one finding. A
// finding covers an entry when its record supplied the entry or the build
// scan verified equivalent coverage with the Go CNA. Every listed package
// or import path must still be measured by the finding.
func stampGovulncheckFinding(env Env, c *Claim, finding GovulncheckFinding, scanID string) bool {
	module := govulncheckTraceModule(finding.Trace)
	pkg := govulncheckTracePackage(finding.Trace)
	scanID = strings.TrimSpace(scanID)
	c.graphRecord = scanID
	c.graphPackage = strings.TrimSpace(pkg)
	c.graphModule = strings.TrimSpace(module)
	switch {
	case module == stdlibPackage:
		c.OwnerModule = stdlibPackage
	case module != "":
		c.OwnerModule = module
	case pkg != "":
		c.OwnerModule = govulncheckProvidingModule(env, env.GovulncheckScan, pkg)
	}
	var covered []int
	for entry := range advisoryEntries(env.Advisory) {
		if entryCoveredByGovulncheckFinding(env, entry, scanID, module, pkg) {
			covered = append(covered, entry)
		}
	}
	return stampGraphEntries(env, c, covered)
}

// stampGraphEntries records the covered advisory entries. A scoped
// verification accepts only its own target; otherwise a single covered entry
// is the claim's owner and several entries stay ambiguous at Entry == -1 but
// remain explicit coverage in graphEntries.
func stampGraphEntries(env Env, c *Claim, entries []int) bool {
	sort.Ints(entries)
	deduped := entries[:0]
	for _, entry := range entries {
		if len(deduped) == 0 || deduped[len(deduped)-1] != entry {
			deduped = append(deduped, entry)
		}
	}
	c.graphEntries = append([]int(nil), deduped...)
	if env.entryScoped {
		if containsEntry(deduped, env.entryTarget) {
			c.Entry = env.entryTarget
			return true
		}
		c.Entry = noAdvisoryEntry
		return false
	}
	if len(deduped) == 1 {
		c.Entry = deduped[0]
	} else {
		c.Entry = noAdvisoryEntry
	}
	return true
}

// moduleGraphForEnv returns the run's measured graph, loading it only for
// direct callers that did not pre-load one.
func moduleGraphForEnv(env Env) *ModuleGraph {
	if env.Graph != nil {
		return env.Graph
	}
	graph, _ := LoadModuleGraph(env.Repo)
	return graph
}

// govulncheckFirstFindingAtLevel returns the first finding at one level in the
// already sorted finding list.
func govulncheckFirstFindingAtLevel(findings []GovulncheckFinding, level string) *GovulncheckFinding {
	for i := range findings {
		if findings[i].Level == level {
			return &findings[i]
		}
	}
	return nil
}

// govulncheckFindingRecord returns the first finding at one level for the
// subject and the scan record id that supplied it.
func govulncheckFindingRecord(scan *GovulncheckScan, subject, level string) (*GovulncheckFinding, string) {
	if scan == nil {
		return nil, ""
	}
	for _, scanID := range sortedGovulncheckFindings(scan.Findings) {
		if !govulncheckIDMatches(scan, scanID, subject) {
			continue
		}
		for i := range scan.Findings[scanID] {
			if scan.Findings[scanID][i].Level == level {
				return &scan.Findings[scanID][i], scanID
			}
		}
	}
	return nil, ""
}

// govulncheckFirstPartyFindingRecord returns the first first-party
// symbol-level finding for the subject and its scan record id.
func govulncheckFirstPartyFindingRecord(scan *GovulncheckScan, subject string) (*GovulncheckFinding, string) {
	if scan == nil {
		return nil, ""
	}
	for _, scanID := range sortedGovulncheckFindings(scan.Findings) {
		if !govulncheckIDMatches(scan, scanID, subject) {
			continue
		}
		// A package-wide record names no symbol: its trace is not evidence
		// that the vulnerable function is reached.
		if scan.OSV[scanID].PackageLevel {
			continue
		}
		for i := range scan.Findings[scanID] {
			f := &scan.Findings[scanID][i]
			if f.Level == govulncheckLevelSymbol && f.Entry == govulncheckEntryFirstParty {
				return f, scanID
			}
		}
	}
	return nil, ""
}

func govulncheckFindingsAtLevel(findings []GovulncheckFinding, level string) []GovulncheckFinding {
	var out []GovulncheckFinding
	for _, f := range findings {
		if f.Level == level {
			out = append(out, f)
		}
	}
	return out
}

func govulncheckFirstPartyFinding(findings []GovulncheckFinding) *GovulncheckFinding {
	for i := range findings {
		if findings[i].Entry == govulncheckEntryFirstParty {
			return &findings[i]
		}
	}
	return nil
}

// govulncheckReachableReason names the id, the vulnerable symbol and the entry
// function with its file:line.
func govulncheckReachableReason(id string, f GovulncheckFinding) string {
	if len(f.Trace) == 0 {
		return fmt.Sprintf("govulncheck finds a first-party vulnerable symbol for %s", id)
	}
	symbol := govulncheckFrameLabel(f.Trace[0])
	entry := govulncheckFrameLabel(f.Trace[len(f.Trace)-1])
	if entry == "" {
		return fmt.Sprintf("govulncheck finds a first-party call path to %s of %s", symbol, id)
	}
	return fmt.Sprintf("govulncheck finds a first-party call path to %s of %s; entry %s", symbol, id, entry)
}

func govulncheckEntryLabel(f GovulncheckFinding) string {
	if len(f.Trace) == 0 {
		return "unknown entry"
	}
	return govulncheckFrameLabel(f.Trace[len(f.Trace)-1])
}

// govulncheckGeneratorOnly reports whether graph silence cannot prove
// unreachability because the vulnerable code is a source generator. The
// exclusion needs every listed advisory import path to be non-importable with
// an exact plugin segment, and the installed source of the first such package
// to look like a generator. An unavailable or uninspectable source keeps the
// exclusion; readable ordinary source releases it, and the call-graph claims
// are then evaluated like any other advisory's.
func govulncheckGeneratorOnly(ctx context.Context, env Env, adv *Advisory) bool {
	if adv == nil {
		return false
	}
	var paths []string
	for _, p := range adv.GoPackages() {
		for _, raw := range p.ImportPaths {
			if ip := strings.TrimSpace(raw); ip != "" {
				paths = append(paths, ip)
			}
		}
	}
	return generatorPathsOnly(ctx, env, paths)
}

// generatorPathsOnly reports whether the given advisory paths name only a
// non-importable plugin package whose installed source looks like a code
// generator. It is the shared inspection behind the advisory-wide
// govulncheckGeneratorOnly and the per-entry fixed-code closure exclusion.
func generatorPathsOnly(ctx context.Context, env Env, paths []string) bool {
	first := ""
	for _, ip := range paths {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if importable(ip) {
			return false
		}
		plugin := false
		for _, segment := range strings.Split(ip, "/") {
			if segment == "plugin" {
				plugin = true
				break
			}
		}
		if !plugin {
			return false
		}
		if first == "" {
			first = ip
		}
	}
	if first == "" {
		return false
	}
	// Generated output does not import its generator, so a copy of the
	// vulnerable code in it is invisible to govulncheck. An unreadable
	// source cannot rule that out.
	dir, _, modPath, ok := resolveSourceModule(env.Sources, first)
	if !ok || dir == "" || ctx.Err() != nil {
		return true
	}
	rel := strings.TrimPrefix(first, modPath)
	if rel != "" && !strings.HasPrefix(rel, "/") {
		return true
	}
	rel = strings.TrimPrefix(rel, "/")
	if rel != "" && !validModulePath(rel) {
		return true
	}
	pkgDir := filepath.Join(dir, filepath.FromSlash(rel))
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return true
	}
	inspected := 0
	for _, entry := range entries {
		if ctx.Err() != nil {
			return true
		}
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(pkgDir, name))
		if err != nil {
			return true
		}
		inspected++
		generator, ok := goFileLooksLikeGenerator(name, body)
		if !ok || generator {
			return true
		}
	}
	// A package with no non-test Go file has no readable ordinary source to
	// release the exclusion.
	return inspected == 0
}

// goFileLooksLikeGenerator reports whether one installed non-test Go file
// carries the source of a code generator: a formatting, printing or template
// dependency, the go/ast plus go/token pair, or a generated-file header. The
// second result is false when the file could not be inspected completely.
func goFileLooksLikeGenerator(name string, body []byte) (generator, ok bool) {
	if bytes.Contains(body, []byte("Code generated by")) {
		return true, true
	}
	file, err := parser.ParseFile(token.NewFileSet(), name, body, parser.ImportsOnly)
	if err != nil {
		return false, false
	}
	imports := make(map[string]bool, len(file.Imports))
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return false, false
		}
		imports[path] = true
	}
	if imports["go/format"] || imports["go/printer"] || imports["text/template"] {
		return true, true
	}
	if imports["go/ast"] && imports["go/token"] {
		return true, true
	}
	return false, true
}

// govulncheckResultHasLevel reports whether canonical text carries a line
// starting with "<subject>: level=". It is the support gate of the two
// govulncheck checks: the cited observation must have measured this id.
func govulncheckResultHasLevel(result, subject string) bool {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return false
	}
	lines := strings.Split(result, "\n")
	// Only a finished scan can support a claim. A failed diagnostic can
	// contain an advisory id and a level-like line (a cache path can), so the
	// status=ok header must be the first line before any advisory line counts.
	if len(lines) == 0 {
		return false
	}
	header := strings.TrimSpace(lines[0])
	if header != "govulncheck status=ok" && !strings.HasPrefix(header, "govulncheck status=ok ") {
		return false
	}
	prefix := subject + ": level="
	for _, line := range lines[1:] {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return true
		}
	}
	return false
}
