// Package goanalysis wraps Go-specific analysis tools. govulncheck is the
// primary reachability source per the governing spec; everything else is a
// targeted gap-filler.
package goanalysis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/toolaudit"
)

// Runner executes govulncheck and returns the raw -json stream plus the
// package pattern that actually produced it ("./...", "./cmd/...", or the
// binary path) — callers record the real scope, a fallback narrows it.
type Runner interface {
	RunGovulncheck(ctx context.Context, dir string, build domain.ProductSnapshot) (raw []byte, pattern string, err error)
}

const (
	// DefaultGovulncheckMemLimit is the default total memory budget (hard RSS cap)
	// for one govulncheck subprocess; GOMEMLIMIT is set to 75% of this value so
	// Go's GC works ahead of the hard watchdog.
	DefaultGovulncheckMemLimit = "4GiB"
	defaultGovulncheckGOGC     = "50"
)

type ExecRunner struct {
	Bin string
	// Env carries the target toolchain (PATH/GOTOOLCHAIN) into the
	// govulncheck subprocess and, for source mode, the `go` it spawns.
	Env []string
	// MemLimit sets the memory budget (hard RSS cap; GOMEMLIMIT is set to 75%)
	// for the govulncheck subprocess (default "4GiB"). Set to "off" to disable.
	MemLimit string
	// Timeout bounds each govulncheck subprocess invocation when > 0.
	Timeout time.Duration
	// Patterns overrides the default "./..." source-mode package patterns
	// (e.g. "./cmd/server"). When set, no fallback broadening/narrowing occurs.
	Patterns []string
	// FallbackPatterns overrides the default "./cmd/..." fallback when "./..."
	// fails due to build/CGO errors (e.g. discovered `package main` dirs).
	FallbackPatterns []string
}

// resolveGovulnBin finds the govulncheck executable: PATH first, then the
// well-known `go install` destinations (GOBIN, GOPATH[0]/bin, ~/go/bin) —
// restricted environments routinely lack ~/go/bin on PATH.
func resolveGovulnBin(ctx context.Context) string {
	if p, err := exec.LookPath("govulncheck"); err == nil {
		return p
	}
	for _, key := range []string{"GOBIN", "GOPATH"} {
		out, err := exec.CommandContext(ctx, "go", "env", key).Output()
		if err != nil {
			continue
		}
		for _, d := range filepath.SplitList(strings.TrimSpace(string(out))) {
			if d == "" {
				continue
			}
			if key == "GOPATH" {
				d = filepath.Join(d, "bin")
			}
			if cand := filepath.Join(d, "govulncheck"); fileExists(cand) {
				return cand
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		if cand := filepath.Join(home, "go", "bin", "govulncheck"); fileExists(cand) {
			return cand
		}
	}
	return "govulncheck" // unresolved — the exec error is recorded honestly
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// CachingRunner runs govulncheck once per (repo, build) — its output
// covers the whole vulnerability database, so a single run serves every
// advisory in a batch scan.
func CachingRunner(inner Runner) Runner { return &cachingRunner{inner: inner} }

type cachingRunner struct {
	inner   Runner
	once    sync.Once
	out     []byte
	pattern string
	err     error
}

func (r *cachingRunner) RunGovulncheck(ctx context.Context, dir string, build domain.ProductSnapshot) ([]byte, string, error) {
	r.once.Do(func() {
		r.out, r.pattern, r.err = r.inner.RunGovulncheck(ctx, dir, build)
	})
	return r.out, r.pattern, r.err
}

func (r ExecRunner) RunGovulncheck(ctx context.Context, dir string, build domain.ProductSnapshot) ([]byte, string, error) {
	bin := r.Bin
	if bin == "" {
		bin = resolveGovulnBin(ctx)
	}
	// r.Env carries the target toolchain (PATH/GOTOOLCHAIN): govulncheck
	// source mode loads stdlib through the `go` it finds in PATH.
	extraEnv := r.Env
	var args []string
	pattern := "./..."
	explicitPatterns := false
	if build.BinaryPath != "" {
		// Binary mode reads the release artifact's embedded build info: the
		// real toolchain and module versions, not the source tree's claims.
		args = []string{"-json", "-mode", "binary", build.BinaryPath}
		pattern = build.BinaryPath
	} else {
		args = []string{"-json", "-mode", "source"}
		if len(build.BuildTags) > 0 {
			args = append(args, "-tags", strings.Join(build.BuildTags, ","))
		}
		if len(r.Patterns) > 0 {
			explicitPatterns = true
			args = append(args, r.Patterns...)
			pattern = strings.Join(r.Patterns, " ")
		} else {
			args = append(args, "./...")
		}
	}
	var env []string
	if build.GOOS != "" {
		env = append(env, "GOOS="+build.GOOS)
	}
	if build.GOARCH != "" {
		env = append(env, "GOARCH="+build.GOARCH)
	}
	cgo := "0"
	if build.CGOEnabled {
		cgo = "1"
	}
	env = append(env, "CGO_ENABLED="+cgo)
	env = append(env, extraEnv...)
	env = applyGovulncheckLimits(env, r.MemLimit)
	rssCap := govulncheckRSSCapBytes(r.MemLimit)

	runOnce := func(runArgs []string) ([]byte, []byte, error) {
		runCtx := ctx
		var cancel context.CancelFunc
		if r.Timeout > 0 {
			runCtx, cancel = context.WithTimeout(ctx, r.Timeout)
			defer cancel()
		}
		stdout, stderr, err := toolaudit.RunWithMemoryCap(runCtx, "govulncheck", "", dir, bin, env, rssCap, runArgs...)
		if err != nil && runCtx.Err() != nil && !errors.Is(err, toolaudit.ErrMemoryCapExceeded) {
			return stdout, stderr, fmt.Errorf("%w (%w)", runCtx.Err(), err)
		}
		return stdout, stderr, err
	}

	stdout, stderr, err := runOnce(args)
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 3 {
			// govulncheck exits with code 3 when vulnerabilities are found; stdout has the full JSON stream.
			return stdout, pattern, nil
		}
		// Never retry ./cmd/... if ./... was killed by timeout or hard RSS cap —
		// repeating on a giant monorepo only burns the remaining case budget.
		if errors.Is(err, toolaudit.ErrMemoryCapExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return stdout, pattern, fmt.Errorf("govulncheck: %w", err)
		}
		// Fallback: if "./..." failed (e.g. uncompilable optional subpackages/cgo),
		// try discovered main-package patterns (if supplied) or "./cmd/..." if ./cmd exists.
		// The narrowed scope is reported via the pattern return value.
		if !explicitPatterns && len(args) > 0 && args[len(args)-1] == "./..." {
			var fallback []string
			if len(r.FallbackPatterns) > 0 {
				fallback = append([]string(nil), r.FallbackPatterns...)
			} else if st, serr := os.Stat(filepath.Join(dir, "cmd")); serr == nil && st.IsDir() {
				fallback = []string{"./cmd/..."}
			}
			if len(fallback) > 0 {
				fbArgs := make([]string, len(args)-1)
				copy(fbArgs, args[:len(args)-1])
				fbArgs = append(fbArgs, fallback...)
				fbPattern := strings.Join(fallback, " ")
				fbStdout, fbStderr, fbErr := runOnce(fbArgs)
				if fbErr == nil {
					return fbStdout, fbPattern, nil
				}
				if errors.As(fbErr, &ee) && ee.ExitCode() == 3 {
					return fbStdout, fbPattern, nil
				}
				stderr = append(append(stderr, "\nfallback "+fbPattern+": "...), fbStderr...)
			}
		}
		return stdout, pattern, fmt.Errorf("govulncheck: %w: %s", err, stderr)
	}
	return stdout, pattern, nil
}

// govulncheckRSSCapBytes returns the hard process-group RSS cap in bytes
// matching memLimit (default 4GiB). Returns 0 only when memLimit is "off".
func govulncheckRSSCapBytes(memLimit string) int64 {
	limit := strings.TrimSpace(memLimit)
	if limit == "" {
		if ambient := strings.TrimSpace(os.Getenv("GOMEMLIMIT")); ambient != "" {
			limit = ambient
		} else {
			limit = DefaultGovulncheckMemLimit
		}
	}
	if strings.EqualFold(limit, "off") {
		return 0
	}
	n, ok := parseByteSize(limit)
	if !ok || n <= 0 {
		return (4 << 30) // 4 GiB conservative fallback
	}
	return n
}

func parseByteSize(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	lower := strings.ToLower(s)
	mult := int64(1)
	suffix := ""
	for _, cand := range []string{"gib", "mib", "kib", "gb", "mb", "kb", "g", "m", "k", "b"} {
		if strings.HasSuffix(lower, cand) {
			suffix = cand
			break
		}
	}
	numStr := strings.TrimSpace(s[:len(s)-len(suffix)])
	switch suffix {
	case "gib", "gb", "g":
		mult = 1 << 30
	case "mib", "mb", "m":
		mult = 1 << 20
	case "kib", "kb", "k":
		mult = 1 << 10
	}
	v, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v * mult, true
}

func applyGovulncheckLimits(env []string, memLimit string) []string {
	limit := strings.TrimSpace(memLimit)
	if limit == "" {
		if ambient := strings.TrimSpace(os.Getenv("GOMEMLIMIT")); ambient != "" {
			limit = ambient
		} else {
			limit = DefaultGovulncheckMemLimit
		}
	}
	if strings.EqualFold(limit, "off") {
		return env
	}
	if !hasEnvKey(env, "GOMEMLIMIT") {
		// Set Go's soft heap target to 75% of the hard RSS cap so GC reacts
		// before the RSS watchdog fires.
		softLimit := limit
		if n, ok := parseByteSize(limit); ok && n >= (256<<20) {
			softMiB := (n * 3 / 4) >> 20
			softLimit = fmt.Sprintf("%dMiB", softMiB)
		}
		env = append(env, "GOMEMLIMIT="+softLimit)
	}
	if !hasEnvKey(env, "GOGC") && strings.TrimSpace(os.Getenv("GOGC")) == "" {
		env = append(env, "GOGC="+defaultGovulncheckGOGC)
	}
	return env
}

func hasEnvKey(env []string, key string) bool {
	prefix := key + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return true
		}
	}
	return false
}

// DBInformer is an optional Runner capability: it reports the local
// vulnerability database's identity/timestamp so a not-covered advisory can
// be explained ("DB snapshot older than the advisory").
type DBInformer interface {
	DBInfo(ctx context.Context) (string, error)
}

// DBInfo runs `govulncheck -version` and returns the vulndb lines.
func (r ExecRunner) DBInfo(ctx context.Context) (string, error) {
	bin := r.Bin
	if bin == "" {
		bin = resolveGovulnBin(ctx)
	}
	out, _, err := toolaudit.Run(ctx, "govulncheck", "", "", bin, nil, "-version")
	if err != nil {
		return "", err
	}
	var db []string
	for _, ln := range strings.Split(string(out), "\n") {
		if strings.Contains(strings.ToLower(ln), "vulndb") || strings.Contains(strings.ToLower(ln), "updated") {
			db = append(db, strings.TrimSpace(ln))
		}
	}
	if len(db) == 0 {
		return strings.TrimSpace(string(out)), nil
	}
	return strings.Join(db, "; "), nil
}

// Finding is the subset of the govulncheck -json finding message we use.
type Finding struct {
	OSV          string       `json:"osv"`
	FixedVersion string       `json:"fixed_version"`
	Trace        []TraceFrame `json:"trace"`
}

type TraceFrame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
	Receiver string `json:"receiver"`
	Position *struct {
		Filename string `json:"filename"`
		Line     int    `json:"line"`
		Column   int    `json:"column"`
	} `json:"position"`
}

type Result struct {
	Findings []Finding
	// KnownOSVs is the set of advisory ids (and aliases) present in the
	// vulnerability database govulncheck used. An advisory absent here was
	// never evaluated — silence is not evidence of no path.
	KnownOSVs map[string]bool
	// ScanLevel is the effective govulncheck scan_level from the config
	// message ("symbol", "package", or "module"). Stripped binaries downgrade
	// binary-mode scans to "package" or "module".
	ScanLevel string
	// ScanMode is the govulncheck scan_mode from the config message ("source" or "binary").
	ScanMode string
}

// IsSymbolLevel reports whether govulncheck executed symbol-level call-graph
// analysis. Stripped binaries downgrade scan_level to "package" or "module".
func (r Result) IsSymbolLevel() bool {
	return strings.EqualFold(strings.TrimSpace(r.ScanLevel), "symbol")
}

// Covers reports whether the vulnerability was in govulncheck's DB.
func (r Result) Covers(v domain.Vulnerability) bool {
	if r.KnownOSVs == nil {
		return false
	}
	if r.KnownOSVs[v.ID] {
		return true
	}
	for _, a := range v.Aliases {
		if r.KnownOSVs[a] {
			return true
		}
	}
	return false
}

// Parse decodes the govulncheck -json stream, keeping findings and the set
// of advisories the embedded database knows.
func Parse(raw []byte) (Result, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	res := Result{KnownOSVs: map[string]bool{}}
	for dec.More() {
		var msg map[string]json.RawMessage
		if err := dec.Decode(&msg); err != nil {
			return res, fmt.Errorf("decode govulncheck stream: %w", err)
		}
		if cfgRaw, ok := msg["config"]; ok {
			var cfg struct {
				ScanLevel string `json:"scan_level"`
				ScanMode  string `json:"scan_mode"`
			}
			if err := json.Unmarshal(cfgRaw, &cfg); err == nil {
				if strings.TrimSpace(cfg.ScanLevel) != "" {
					res.ScanLevel = strings.TrimSpace(cfg.ScanLevel)
				}
				if strings.TrimSpace(cfg.ScanMode) != "" {
					res.ScanMode = strings.TrimSpace(cfg.ScanMode)
				}
			}
			continue
		}
		if f, ok := msg["finding"]; ok {
			var finding Finding
			if err := json.Unmarshal(f, &finding); err != nil {
				return res, fmt.Errorf("decode finding: %w", err)
			}
			res.Findings = append(res.Findings, finding)
			res.KnownOSVs[finding.OSV] = true
			continue
		}
		if o, ok := msg["osv"]; ok {
			var doc struct {
				ID      string   `json:"id"`
				Aliases []string `json:"aliases"`
			}
			if err := json.Unmarshal(o, &doc); err == nil {
				res.KnownOSVs[doc.ID] = true
				for _, a := range doc.Aliases {
					res.KnownOSVs[a] = true
				}
			}
		}
	}
	return res, nil
}

// ForVulnerability returns findings whose OSV id matches the vulnerability or
// one of its aliases.
func (r Result) ForVulnerability(v domain.Vulnerability) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.OSV == v.ID || hasString(v.Aliases, f.OSV) {
			out = append(out, f)
		}
	}
	return out
}

// TraceReaches reports whether any trace frame invokes the symbol. Function
// names may carry a receiver ("(*T).M"); the receiver is stripped before
// comparison.
func (f Finding) TraceReaches(sym domain.SymbolRef) bool {
	for _, fr := range f.Trace {
		if frameIsSymbol(fr, sym) {
			return true
		}
	}
	return false
}

func frameIsSymbol(fr TraceFrame, sym domain.SymbolRef) bool {
	if fr.Package != sym.Package {
		return false
	}
	fn := fr.Function
	if strings.HasPrefix(fn, "(") {
		if i := strings.Index(fn, ")."); i >= 0 {
			fn = fn[i+2:]
		}
	}
	fn = strings.TrimPrefix(fn, "*")
	// Receiver-qualified symbols ("Type.Method") must also match the frame's
	// receiver; bare symbols match on the function name alone.
	if i := strings.LastIndexByte(sym.Symbol, '.'); i >= 0 {
		recv := strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(fr.Receiver, "("), ")"), "*")
		return fn == sym.Symbol[i+1:] && recv == sym.Symbol[:i]
	}
	return fn == sym.Symbol
}

func hasString(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// HasCallPath reports whether the finding contains an actual function-level
// call path (at least one frame has a non-empty Function name). Module-level
// and package-level presence findings from govulncheck have no function in trace.
func (f Finding) HasCallPath() bool {
	for _, fr := range f.Trace {
		if strings.TrimSpace(fr.Function) != "" {
			return true
		}
	}
	return false
}

// CallPath converts a finding trace into the graph's normalized form.
// Frames without a function name are filtered out as they represent
// module/package level presence rather than function call sites.
func (f Finding) CallPath() domain.CallPath {
	cp := domain.CallPath{Frames: make([]domain.CallSite, 0, len(f.Trace))}
	for _, fr := range f.Trace {
		if strings.TrimSpace(fr.Function) == "" {
			continue
		}
		cs := domain.CallSite{Package: fr.Package, Function: fr.Function, Receiver: fr.Receiver}
		if fr.Position != nil {
			cs.File = fr.Position.Filename
			cs.Line = fr.Position.Line
		}
		cp.Frames = append(cp.Frames, cs)
	}
	return cp
}
