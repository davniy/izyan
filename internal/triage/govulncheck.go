package triage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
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

// GovulncheckOSV is the alias set govulncheck reported for one OSV id.
type GovulncheckOSV struct {
	Aliases []string `json:"aliases,omitempty"`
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
	Patterns    string
	Roots       []string
	FailedRoots []string
	Modules     map[string]string
	OSV         map[string]GovulncheckOSV
	Findings    map[string][]GovulncheckFinding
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
// stream cached for the same repository, build tags, database, go version and
// tool version. A snapshot whose full pattern fails to load is measured root
// by root; the successful streams are merged and the failed roots recorded, so
// a partial scan is still a replayable measurement. The raw stream is cached,
// so a replay never invokes the tool again.
func RunGovulncheck(ctx context.Context, env Env, cfg GovulncheckConfig, log func(string, ...any)) *GovulncheckScan {
	scan := &GovulncheckScan{Status: govulncheckStatusFailed}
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
	toolVersion, goVersion := readGovulncheckVersions(ctx, bin, absRepo)
	key := govulncheckCacheKey(absRepo, cfg.Tags, cfg.DB, goVersion, toolVersion)
	streamPath, metaPath := govulncheckCachePaths(env.CacheDir, key)
	if data, rerr := os.ReadFile(streamPath); rerr == nil && len(data) > 0 {
		parsed := parseGovulncheckStream(data, absRepo)
		parsed.Patterns, parsed.FailedRoots = readGovulncheckCachedMeta(metaPath)
		parsed.ToolVersion = firstNonEmpty(parsed.ToolVersion, toolVersion)
		parsed.GoVersion = firstNonEmpty(parsed.GoVersion, goVersion)
		parsed.Status = govulncheckStatusOK
		parsed.Reason = ""
		return parsed
	} else if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		scan.Reason = "read govulncheck cache: " + rerr.Error()
		return scan
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = govulncheckDefaultTimeout
	}
	// The scan must leave the model its share of the case deadline: a scan
	// that eats the whole budget leaves an accepted lexical answer unpublished.
	if deadline, ok := ctx.Deadline(); ok {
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

	gocache := filepath.Join(env.CacheDir, "govulncheck-gocache")
	if abs, err := filepath.Abs(gocache); err == nil {
		// The child runs with cwd set to the snapshot, so a relative cache
		// path would land inside the pinned repo.
		gocache = abs
	}
	runEnv := govulncheckEnv(os.Environ(), absRepo, gocache, GovulncheckMemLimit(cfg))

	patterns := []string{"./..."}
	stdout, stderr, execErr := govulncheckExec(runCtx, bin, cfg, absRepo, patterns, runEnv)
	if execErr != nil && runCtx.Err() != nil {
		scan.Status = govulncheckStatusTimeout
		scan.Reason = "govulncheck timed out"
		return scan
	}
	var failedRoots []string
	if execErr != nil {
		fullReason := govulncheckFailureReason(stderr, execErr)
		roots := govulncheckEnumeratedRoots(absRepo)
		if len(roots) == 0 {
			scan.Status = govulncheckStatusFailed
			scan.Reason = fullReason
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
		merged, succeeded, failed, overflow, rootReason := runGovulncheckRoots(rootsCtx, bin, cfg, absRepo, roots, runEnv)
		rootsTimedOut := rootsCtx.Err() != nil
		cancelRoots()
		if len(succeeded) == 0 {
			scan.FailedRoots = failed
			if rootsTimedOut {
				scan.Status = govulncheckStatusTimeout
				scan.Reason = "govulncheck timed out"
				return scan
			}
			scan.Status = govulncheckStatusFailed
			scan.Reason = string(obsTruncateBytes([]byte(firstNonEmpty(rootReason, fullReason)), govulncheckReasonLimit))
			return scan
		}
		if overflow {
			scan.Status = govulncheckStatusFailed
			scan.Reason = "govulncheck output exceeds 256 MiB"
			return scan
		}
		stdout = merged
		patterns = succeeded
		failedRoots = failed
	}
	patternsText := strings.Join(patterns, " ")
	if werr := writeGovulncheckCache(streamPath, metaPath, stdout, patternsText, failedRoots); werr != nil {
		scan.Status = govulncheckStatusFailed
		scan.Reason = "cache govulncheck output: " + werr.Error()
		return scan
	}
	parsed := parseGovulncheckStream(stdout, absRepo)
	parsed.Patterns = patternsText
	parsed.FailedRoots = failedRoots
	parsed.ToolVersion = firstNonEmpty(parsed.ToolVersion, toolVersion)
	parsed.GoVersion = firstNonEmpty(parsed.GoVersion, goVersion)
	parsed.Status = govulncheckStatusOK
	parsed.Reason = ""
	return parsed
}

const govulncheckRootWorkers = 4

// govulncheckRootRun is one root's invocation result. The merged stream keeps
// successful roots in enumeration order, so the scan is deterministic no
// matter which root finishes first.
type govulncheckRootRun struct {
	root   string
	stdout []byte
	stderr string
	err    error
}

// runGovulncheckRoots measures every enumerated root, at most four at a time
// under the shared context. The successful raw streams are concatenated for
// the parser; failed roots are reported in enumeration order. firstReason is
// the first failed root's informative stderr line.
func runGovulncheckRoots(ctx context.Context, bin string, cfg GovulncheckConfig, dir string, roots, envv []string) (merged []byte, succeeded, failed []string, tooLarge bool, firstReason string) {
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
					run.stdout, run.stderr, run.err = govulncheckExec(ctx, bin, cfg, dir, []string{roots[i]}, envv)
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

	var buf bytes.Buffer
	for _, run := range runs {
		if run.err != nil {
			// A root that matches no package of this module (a multi-module
			// subtree such as k8s staging) is neither scanned nor failed.
			if !strings.Contains(run.stderr, "no packages matched the provided patterns") {
				failed = append(failed, run.root)
				if firstReason == "" {
					firstReason = firstStderrLine(run.stderr)
				}
			}
			continue
		}
		if buf.Len()+len(run.stdout) > govulncheckStdoutCap {
			return nil, succeeded, failed, true, firstReason
		}
		succeeded = append(succeeded, run.root)
		buf.Write(run.stdout)
	}
	return buf.Bytes(), succeeded, failed, false, firstReason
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

// readGovulncheckVersions reads `govulncheck -version` once: the scanner
// version and go version are part of the cache key and of the canonical text.
func readGovulncheckVersions(ctx context.Context, bin, dir string) (tool, goVersion string) {
	vctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vctx, bin, "-version")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(out), "\n") {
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

// govulncheckCacheKey names one raw stream: the same snapshot measured with
// the same tags, database and toolchain is the same measurement.
func govulncheckCacheKey(repo, tags, db, goVersion, toolVersion string) string {
	h := sha256.New()
	for _, part := range []string{repo, tags, db, goVersion, toolVersion} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func govulncheckCachePaths(cacheDir, key string) (stream, meta string) {
	dir := filepath.Join(cacheDir, "govulncheck")
	return filepath.Join(dir, key+".json"), filepath.Join(dir, key+".meta.json")
}

// govulncheckCacheMeta is the sidecar of one raw stream. Neither the pattern
// set nor the roots that failed are part of govulncheck's output, but the
// canonical text carries them, so a replay must reconstruct them exactly.
type govulncheckCacheMeta struct {
	Patterns    string   `json:"patterns"`
	FailedRoots []string `json:"failed_roots,omitempty"`
}

func readGovulncheckCachedMeta(path string) (patterns string, failedRoots []string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", nil
	}
	var meta govulncheckCacheMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return "", nil
	}
	return meta.Patterns, meta.FailedRoots
}

// writeGovulncheckCache persists the raw stream, the pattern set that produced
// it and the roots that failed.
func writeGovulncheckCache(streamPath, metaPath string, stream []byte, patterns string, failedRoots []string) error {
	dir := filepath.Dir(streamPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	meta, err := json.Marshal(govulncheckCacheMeta{Patterns: patterns, FailedRoots: failedRoots})
	if err != nil {
		return err
	}
	// The metadata first: a stream without its pattern set cannot reproduce
	// the canonical text, so a half-written cache must stay a cache miss.
	if err := writeFileAtomic(metaPath, append(meta, '\n')); err != nil {
		return err
	}
	return writeFileAtomic(streamPath, stream)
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

// govulncheckExec runs one attempt under a scan slot and returns its
// captured streams.
func govulncheckExec(ctx context.Context, bin string, cfg GovulncheckConfig, dir string, patterns, envv []string) (stdout []byte, stderr string, err error) {
	release, slotErr := acquireGovulncheckSlot(ctx, GovulncheckConcurrency(cfg))
	if slotErr != nil {
		return nil, "govulncheck: waiting for a scan slot: " + slotErr.Error(), slotErr
	}
	defer release()
	args := []string{"-json"}
	if db := strings.TrimSpace(cfg.DB); db != "" {
		args = append(args, "-db", db)
	}
	if tags := strings.TrimSpace(cfg.Tags); tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, patterns...)

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = envv
	// A private process group: the memory watchdog measures and kills the
	// scanner together with the go commands it spawns.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out := &govulncheckCappedWriter{max: govulncheckStdoutCap}
	diag := &govulncheckCappedWriter{max: govulncheckStderrCap, truncateOnly: true}
	cmd.Stdout = out
	cmd.Stderr = diag
	if err = cmd.Start(); err != nil {
		return nil, diag.buf.String(), err
	}
	// Wait runs beside the watchdog: an exited scanner must be reaped, or
	// its zombie keeps the process group alive for the sampler.
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	peak, memErr := watchGovulncheckMemory(cmd.Process.Pid, GovulncheckRSSCap(cfg), done)
	<-done
	if memErr != nil {
		return out.buf.Bytes(), diag.buf.String(), fmt.Errorf("%w: peak RSS %s > cap %s",
			memErr, FormatByteSize(peak), FormatByteSize(GovulncheckRSSCap(cfg)))
	}
	return out.buf.Bytes(), diag.buf.String(), waitErr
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
// pattern cannot be loaded: every top-level directory holding a non-test Go
// file anywhere beneath it, plus "." when the root itself holds one. Bare
// patterns silently match nothing, so the "./" prefix is mandatory.
func govulncheckEnumeratedRoots(repo string) []string {
	entries, err := os.ReadDir(repo)
	if err != nil {
		return nil
	}
	var roots []string
	if govulncheckDirHasGo(repo, false) {
		roots = append(roots, ".")
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || govulncheckExcludedRoots[name] {
			continue
		}
		if govulncheckDirHasGo(filepath.Join(repo, name), true) {
			roots = append(roots, "./"+name+"/...")
		}
	}
	return roots
}

func govulncheckDirHasGo(dir string, recursive bool) bool {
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
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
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
// build; a decoder consumes both. A trailing partial object (a process killed
// while writing) or a non-JSON diagnostic ends the parse without discarding
// the records already decoded.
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
			scan.OSV[id] = GovulncheckOSV{Aliases: cleanGovulncheckAliases(line.OSV.Aliases)}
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

func govulncheckAdvisoryFindings(scan *GovulncheckScan, advisoryID string) []GovulncheckFinding {
	if scan == nil || advisoryID == "" {
		return nil
	}
	var out []GovulncheckFinding
	for _, scanID := range sortedGovulncheckFindings(scan.Findings) {
		if !govulncheckIDMatches(scan, scanID, advisoryID) {
			continue
		}
		out = append(out, scan.Findings[scanID]...)
	}
	return out
}

// bestGovulncheckFinding returns the deepest finding for one advisory id. The
// scan ids are walked in sorted order so alias duplicates cannot make the
// choice depend on map iteration.
func bestGovulncheckFinding(scan *GovulncheckScan, advisoryID string) *GovulncheckFinding {
	if scan == nil || advisoryID == "" {
		return nil
	}
	var best *GovulncheckFinding
	for _, scanID := range sortedGovulncheckFindings(scan.Findings) {
		if !govulncheckIDMatches(scan, scanID, advisoryID) {
			continue
		}
		for i := range scan.Findings[scanID] {
			f := &scan.Findings[scanID][i]
			if best == nil || govulncheckLevelRank(f.Level) > govulncheckLevelRank(best.Level) {
				best = f
			}
		}
	}
	return best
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
		finding := bestGovulncheckFinding(scan, id)
		if finding == nil {
			fmt.Fprintf(&b, "%s: level=none\n", id)
			continue
		}
		writeGovulncheckFindingLine(&b, id, *finding)
		if finding.Level == govulncheckLevelSymbol {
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

func writeGovulncheckFindingLine(b *strings.Builder, id string, f GovulncheckFinding) {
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
	b.WriteString("\n")
}

// writeGovulncheckTraceLines prints the call traces of the deepest symbol
// findings, deduplicated by function sequence and bounded to three.
func writeGovulncheckTraceLines(b *strings.Builder, scan *GovulncheckScan, advisoryID string) {
	seen := map[string]bool{}
	printed := 0
	for _, scanID := range sortedGovulncheckFindings(scan.Findings) {
		if !govulncheckIDMatches(scan, scanID, advisoryID) {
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

// checkGovulncheckFinding re-executes govulncheck_reachable and
// govulncheck_unreachable against the scan measured for this case. The subject
// must be an OSV id the advisory covers; a scan that did not finish cannot
// support either predicate.
func checkGovulncheckFinding(env Env, c *Claim) (VerifyStatus, string) {
	subject := strings.TrimSpace(c.Subject)
	if !govulncheckAdvisoryID(env.Advisory, subject) {
		return StatusUnverified, "subject is not an id of this advisory"
	}
	scan := env.GovulncheckScan
	if scan == nil {
		return StatusUnverified, "govulncheck scan is unavailable"
	}
	if scan.Status != govulncheckStatusOK {
		reason := strings.TrimSpace(scan.Reason)
		if reason == "" {
			return StatusUnverified, fmt.Sprintf("govulncheck status=%s", scan.Status)
		}
		return StatusUnverified, fmt.Sprintf("govulncheck status=%s reason=%s", scan.Status, reason)
	}
	findings := govulncheckAdvisoryFindings(scan, subject)
	symbols := govulncheckFindingsAtLevel(findings, govulncheckLevelSymbol)
	firstParty := govulncheckFirstPartyFinding(symbols)
	switch c.Check {
	case CheckGovulncheckReachable:
		if firstParty != nil {
			return StatusVerified, govulncheckReachableReason(subject, *firstParty)
		}
		if len(symbols) > 0 {
			return StatusRefuted, fmt.Sprintf(
				"govulncheck symbol-level findings for %s have no first-party entry point (vendor, test or fileless entries only)", subject)
		}
		return StatusRefuted, fmt.Sprintf(
			"govulncheck found no symbol-level finding for %s (level=%s)", subject, govulncheckBestLevel(findings))
	case CheckGovulncheckUnreachable:
		if firstParty != nil {
			return StatusRefuted, fmt.Sprintf(
				"govulncheck finds a first-party vulnerable symbol for %s: %s", subject, govulncheckEntryLabel(*firstParty))
		}
		if len(symbols) > 0 {
			return StatusUnverified, fmt.Sprintf(
				"govulncheck symbol-level findings for %s exist only for vendor or test entry points", subject)
		}
		if len(findings) == 0 {
			return StatusUnverified, "module not loaded or not affected per govulncheck"
		}
		if govulncheckPluginOnly(env.Advisory) {
			return StatusUnverified, "the vulnerable code is a generator; its generated output is not visible to govulncheck"
		}
		level := govulncheckBestLevel(findings)
		if level == govulncheckLevelModule || level == govulncheckLevelPackage {
			reason := fmt.Sprintf(
				"govulncheck scanned the module of %s and found no symbol-level call path (level=%s)", subject, level)
			if len(scan.FailedRoots) > 0 {
				reason += "; not scanned: " + strings.Join(scan.FailedRoots, ", ")
			}
			return StatusVerified, reason
		}
		return StatusUnverified, fmt.Sprintf("govulncheck findings for %s are inconclusive (level=%s)", subject, level)
	}
	return StatusUnverified, fmt.Sprintf("unknown govulncheck check %q", c.Check)
}

func govulncheckAdvisoryID(adv *Advisory, subject string) bool {
	for _, id := range AdvisoryOSVIDs(adv) {
		if id == subject {
			return true
		}
	}
	return false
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

// govulncheckPluginOnly reports whether every advisory import path is a plugin
// package: generated output does not import its generator, so govulncheck
// cannot see that code and its silence proves nothing.
func govulncheckPluginOnly(adv *Advisory) bool {
	if adv == nil {
		return false
	}
	total := 0
	for _, p := range adv.GoPackages() {
		for _, ip := range p.ImportPaths {
			if strings.TrimSpace(ip) == "" {
				continue
			}
			total++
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
		}
	}
	return total > 0
}

// govulncheckResultHasLevel reports whether canonical text carries a line
// starting with "<subject>: level=". It is the support gate of the two
// govulncheck checks: the cited observation must have measured this id.
func govulncheckResultHasLevel(result, subject string) bool {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return false
	}
	prefix := subject + ": level="
	for _, line := range strings.Split(result, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return true
		}
	}
	return false
}
