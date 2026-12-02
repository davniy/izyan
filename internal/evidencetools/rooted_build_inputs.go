package evidencetools

// This file owns the private input boundary of the rooted pass-one
// measurement worker. A worker is configured by its own identity with an
// immutable checkout, protected offline module store, exact Go distribution
// and the exact prepared request bytes for one attempt. Nothing here is
// serialized into the portable envelope: only digests, sizes and typed facts
// cross the measurement boundary.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/mod/module"

	"github.com/davniy/izyan/internal/repository"
	"github.com/davniy/izyan/internal/rootedproof"
)

// Domain labels for private identities. Each preimage is the ASCII label, one
// NUL byte and canonical bytes. The labels never appear on the wire.
const (
	rootedMeasuredBuildDomain   = "rooted-measured-build.v1"
	rootedEffectiveBuildDomain  = "rooted-effective-build.v1"
	rootedStdlibSelectionDomain = "rooted-stdlib-selection.v1"
)

// Installed ceilings. A worker configuration must set every limit to a
// positive value no larger than its ceiling. The ceilings are finite,
// deliberately above the frozen acquisition budget, and never grow because a
// caller asked for more.
const (
	RootedInstalledMaxReturnedBytes            int64 = rootedproof.MaxWireBytes
	rootedInstalledMaxRequestBytes             int64 = rootedproof.MaxWireBytes
	rootedInstalledMaxPackageStreamBytes       int64 = 8 << 20
	rootedInstalledMaxModuleStreamBytes        int64 = 2 << 20
	rootedInstalledMaxStderrBytes              int64 = 64 << 10
	rootedInstalledMaxDecodedPackages                = 20000
	rootedInstalledMaxDecodedModules                 = 2000
	rootedInstalledMaxSelectedFiles                  = 100000
	rootedInstalledMaxSelectedFileBytes        int64 = 8 << 20
	rootedInstalledMaxSelectedTotalBytes       int64 = 512 << 20
	rootedInstalledMaxModuleArchiveBytes       int64 = 64 << 20
	rootedInstalledMaxModuleArchiveFiles             = 20000
	rootedInstalledMaxInflatedModuleBytes      int64 = 512 << 20
	rootedInstalledMaxInputManifestEntries           = 200000
	rootedInstalledMaxInputManifestFileBytes   int64 = 64 << 20
	rootedInstalledMaxInputManifestTotalBytes  int64 = 8 << 30
	rootedInstalledMaxInputManifestOutputBytes       = 64 << 20
	rootedInstalledMaxScratchBytes             int64 = 1 << 30
	rootedInstalledMaxProcessMemoryBytes       int64 = 4 << 30
	rootedInstalledMaxDeadline                       = 60 * time.Second
	rootedInstalledMaxGoBinaryBytes            int64 = 1 << 30
	rootedInstalledMaxGOModBytes               int64 = 4 << 20
	rootedInstalledMaxGOSumBytes               int64 = 8 << 20
	rootedInstalledMaxRecipeBytes              int64 = 1 << 20
	rootedInstalledMaxVersionBytes             int64 = 4 << 10
)

// RootedWorkerLimits bounds one private measurement. Every field is
// mandatory and positive; a zero value is never interpreted as unlimited.
// The caller may only tighten an installed worker configuration.
type RootedWorkerLimits struct {
	// MaxReturnedBytes bounds the exact accepted canonical envelope,
	// including signatures and openings.
	MaxReturnedBytes int64 `json:"max_returned_bytes"`
	// MaxRequestBytes bounds the exact prepared request bytes.
	MaxRequestBytes int64 `json:"max_request_bytes"`
	// MaxPackageStreamBytes and MaxModuleStreamBytes bound each raw
	// `go list` stdout stream. No truncated prefix is ever decoded.
	MaxPackageStreamBytes int64 `json:"max_package_stream_bytes"`
	MaxModuleStreamBytes  int64 `json:"max_module_stream_bytes"`
	// MaxStderrBytes bounds discarded child stderr accounting.
	MaxStderrBytes int64 `json:"max_stderr_bytes"`
	// MaxDecodedPackages, MaxDecodedModules and MaxSelectedFiles bound
	// normalized rows read from the admitted streams.
	MaxDecodedPackages int `json:"max_decoded_packages"`
	MaxDecodedModules  int `json:"max_decoded_modules"`
	MaxSelectedFiles   int `json:"max_selected_files"`
	// MaxSelectedFileBytes and MaxSelectedTotalBytes bound actual selected
	// source, embed and other build-input bytes read privately.
	MaxSelectedFileBytes  int64 `json:"max_selected_file_bytes"`
	MaxSelectedTotalBytes int64 `json:"max_selected_total_bytes"`
	// MaxModuleArchiveBytes, MaxModuleArchiveFiles and
	// MaxInflatedModuleBytes bound one authenticated module ZIP plus the
	// cumulative expansion allowance of the measurement.
	MaxModuleArchiveBytes  int64 `json:"max_module_archive_bytes"`
	MaxModuleArchiveFiles  int   `json:"max_module_archive_files"`
	MaxInflatedModuleBytes int64 `json:"max_inflated_module_bytes"`
	// Input manifest limits bound each pinned tree verification.
	MaxInputManifestEntries     int   `json:"max_input_manifest_entries"`
	MaxInputManifestFileBytes   int64 `json:"max_input_manifest_file_bytes"`
	MaxInputManifestTotalBytes  int64 `json:"max_input_manifest_total_bytes"`
	MaxInputManifestOutputBytes int   `json:"max_input_manifest_output_bytes"`
	// MaxScratchBytes and MaxProcessMemoryBytes bound private scratch and the
	// soft Go runtime memory ceiling exported to child commands.
	MaxScratchBytes       int64 `json:"max_scratch_bytes"`
	MaxProcessMemoryBytes int64 `json:"max_process_memory_bytes"`
	// Deadline bounds one measurement when the caller's deadline is looser.
	Deadline time.Duration `json:"deadline"`
}

// DefaultRootedWorkerLimits returns a complete, positive limit set below every
// installed ceiling. Operators may tighten individual fields before use.
func DefaultRootedWorkerLimits() RootedWorkerLimits {
	return RootedWorkerLimits{
		MaxReturnedBytes:            RootedInstalledMaxReturnedBytes,
		MaxRequestBytes:             rootedInstalledMaxRequestBytes,
		MaxPackageStreamBytes:       4 << 20,
		MaxModuleStreamBytes:        1 << 20,
		MaxStderrBytes:              32 << 10,
		MaxDecodedPackages:          5000,
		MaxDecodedModules:           500,
		MaxSelectedFiles:            20000,
		MaxSelectedFileBytes:        2 << 20,
		MaxSelectedTotalBytes:       128 << 20,
		MaxModuleArchiveBytes:       16 << 20,
		MaxModuleArchiveFiles:       5000,
		MaxInflatedModuleBytes:      64 << 20,
		MaxInputManifestEntries:     100000,
		MaxInputManifestFileBytes:   32 << 20,
		MaxInputManifestTotalBytes:  1 << 30,
		MaxInputManifestOutputBytes: 16 << 20,
		MaxScratchBytes:             256 << 20,
		MaxProcessMemoryBytes:       2 << 30,
		Deadline:                    60 * time.Second,
	}
}

func (l RootedWorkerLimits) validate() error {
	type bound struct {
		name    string
		value   int64
		ceiling int64
	}
	bounds := []bound{
		{"max_returned_bytes", l.MaxReturnedBytes, RootedInstalledMaxReturnedBytes},
		{"max_request_bytes", l.MaxRequestBytes, rootedInstalledMaxRequestBytes},
		{"max_package_stream_bytes", l.MaxPackageStreamBytes, rootedInstalledMaxPackageStreamBytes},
		{"max_module_stream_bytes", l.MaxModuleStreamBytes, rootedInstalledMaxModuleStreamBytes},
		{"max_stderr_bytes", l.MaxStderrBytes, rootedInstalledMaxStderrBytes},
		{"max_decoded_packages", int64(l.MaxDecodedPackages), rootedInstalledMaxDecodedPackages},
		{"max_decoded_modules", int64(l.MaxDecodedModules), rootedInstalledMaxDecodedModules},
		{"max_selected_files", int64(l.MaxSelectedFiles), rootedInstalledMaxSelectedFiles},
		{"max_selected_file_bytes", l.MaxSelectedFileBytes, rootedInstalledMaxSelectedFileBytes},
		{"max_selected_total_bytes", l.MaxSelectedTotalBytes, rootedInstalledMaxSelectedTotalBytes},
		{"max_module_archive_bytes", l.MaxModuleArchiveBytes, rootedInstalledMaxModuleArchiveBytes},
		{"max_module_archive_files", int64(l.MaxModuleArchiveFiles), rootedInstalledMaxModuleArchiveFiles},
		{"max_inflated_module_bytes", l.MaxInflatedModuleBytes, rootedInstalledMaxInflatedModuleBytes},
		{"max_input_manifest_entries", int64(l.MaxInputManifestEntries), rootedInstalledMaxInputManifestEntries},
		{"max_input_manifest_file_bytes", l.MaxInputManifestFileBytes, rootedInstalledMaxInputManifestFileBytes},
		{"max_input_manifest_total_bytes", l.MaxInputManifestTotalBytes, rootedInstalledMaxInputManifestTotalBytes},
		{"max_input_manifest_output_bytes", int64(l.MaxInputManifestOutputBytes), rootedInstalledMaxInputManifestOutputBytes},
		{"max_scratch_bytes", l.MaxScratchBytes, rootedInstalledMaxScratchBytes},
		{"max_process_memory_bytes", l.MaxProcessMemoryBytes, rootedInstalledMaxProcessMemoryBytes},
	}
	for _, b := range bounds {
		if b.value <= 0 {
			return fmt.Errorf("rooted worker limit %s must be positive", b.name)
		}
		if b.value > b.ceiling {
			return fmt.Errorf("rooted worker limit %s value %d exceeds the installed ceiling %d", b.name, b.value, b.ceiling)
		}
	}
	if l.Deadline <= 0 || l.Deadline > rootedInstalledMaxDeadline {
		return fmt.Errorf("rooted worker deadline must be positive and at most %s", rootedInstalledMaxDeadline)
	}
	return nil
}

// RootedInputPin binds one provisioned private tree to its canonical content
// hash. The hash is the repository t1 manifest digest over the complete tree:
// a version string, ambient GOROOT, mutable extracted module cache or a cache
// .ziphash file is never a substitute for it.
type RootedInputPin struct {
	Root       string `json:"root"`
	TreeDigest string `json:"tree_digest"`
}

func (p RootedInputPin) validate(name string) error {
	if strings.TrimSpace(p.Root) == "" {
		return fmt.Errorf("%s root is required", name)
	}
	if !filepath.IsAbs(p.Root) {
		return fmt.Errorf("%s root is not an absolute private path", name)
	}
	return validRootedDigest(name+" tree digest", p.TreeDigest)
}

// RootedToolchainPin binds the exact Go distribution tree and its reported
// version label. The tree digest is the input identity; the version is only
// the compatible label carried on the wire.
type RootedToolchainPin struct {
	Root       string `json:"root"`
	TreeDigest string `json:"tree_digest"`
	Version    string `json:"version"`
}

func (p RootedToolchainPin) validate() error {
	if err := (RootedInputPin{Root: p.Root, TreeDigest: p.TreeDigest}).validate("toolchain"); err != nil {
		return err
	}
	if strings.TrimSpace(p.Version) == "" || len(p.Version) > 128 {
		return fmt.Errorf("toolchain version is required and must be at most 128 bytes")
	}
	return nil
}

func (p RootedToolchainPin) pin() RootedInputPin {
	return RootedInputPin{Root: p.Root, TreeDigest: p.TreeDigest}
}

// RootedCommandRunner is the only process boundary of the worker. Tests may
// replace it to inject stream failures at the command boundary; the real
// measurement, admissions, commitments and signer still run.
type RootedCommandRunner interface {
	Run(ctx context.Context, spec RootedCommandSpec) error
}

// RootedCommandSpec is one explicit, bounded child invocation.
type RootedCommandSpec struct {
	Path   string
	Dir    string
	Env    []string
	Args   []string
	Stdout io.Writer
	Stderr io.Writer
}

// rootedExecRunner is the only real process boundary. Every child runs under
// hard `ulimit -f`/`-v`/`-d` limits applied before exec; a limit the shell
// cannot set is a typed live-limit refusal. The RSS poll is an additional
// backstop for kernels that accept but do not enforce address-space limits
// for anonymous mappings.
type rootedExecRunner struct {
	maxMemory  int64
	maxScratch int64
}

func (r rootedExecRunner) Run(ctx context.Context, spec RootedCommandSpec) error {
	spec = rootedHardLimitedSpec(spec, r.maxMemory, r.maxScratch)
	cmd := exec.CommandContext(ctx, spec.Path, spec.Args...)
	cmd.Dir = spec.Dir
	cmd.Env = spec.Env
	cmd.Stdout = spec.Stdout
	cmd.Stderr = spec.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	stop := make(chan struct{})
	var exceeded atomic.Bool
	if r.maxMemory > 0 {
		go rootedWatchProcessMemory(cmd.Process.Pid, r.maxMemory, stop, &exceeded, func() {
			_ = cmd.Process.Kill()
		})
	}
	waitErr := cmd.Wait()
	close(stop)
	if exceeded.Load() {
		return errRootedMemoryLimit
	}
	if waitErr != nil {
		if exit := exitCode(waitErr); exit == rootedHardMemoryRefusal || exit == rootedHardDataRefusal {
			return errRootedMemoryLimit
		} else if exit == rootedHardFileRefusal {
			return errRootedStreamLimit
		}
	}
	return waitErr
}

const (
	rootedHardMemoryRefusal = 70
	rootedHardDataRefusal   = 71
	rootedHardFileRefusal   = 72
)

func exitCode(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// rootedHardLimitScript sets a hard file-size ceiling and a hard address-space
// (or data-segment) ceiling before exec. `-f` uses 1024-byte blocks, which is
// enforced on Darwin and Linux. `-v` takes bytes on Darwin and kilobytes on
// Linux, so the platform-specific value is tried first; the other unit is a
// fallback. A shell that cannot set either ceiling exits with a typed code and
// the measurement is refused.
func rootedHardLimitScript() string {
	return `mem="$1"; memkb="$2"; fs="$3"; first="$4"; second="$5"; shift 5
ulimit -f "$fs" 2>/dev/null || exit 72
ulimit -v "$first" 2>/dev/null || ulimit -v "$second" 2>/dev/null || ulimit -d "$first" 2>/dev/null || ulimit -d "$second" 2>/dev/null || exit 70
exec "$@"`
}

// rootedHardLimitedSpec wraps one child invocation with the hard limiter. The
// first memory unit is platform-specific: bytes on Darwin, kilobytes on Linux.
func rootedHardLimitedSpec(spec RootedCommandSpec, memoryBytes, scratchBytes int64) RootedCommandSpec {
	if memoryBytes <= 0 && scratchBytes <= 0 {
		return spec
	}
	memKB := memoryBytes / 1024
	if memKB < 1 {
		memKB = 1
	}
	fsBlocks := scratchBytes / 1024
	if fsBlocks < 1 {
		fsBlocks = 1
	}
	first, second := strconv.FormatInt(memoryBytes, 10), strconv.FormatInt(memKB, 10)
	if runtime.GOOS != "darwin" {
		first, second = second, first
	}
	args := []string{
		"-c", rootedHardLimitScript(), "rooted-limiter",
		strconv.FormatInt(memoryBytes, 10),
		strconv.FormatInt(memKB, 10),
		strconv.FormatInt(fsBlocks, 10),
		first, second,
		spec.Path,
	}
	args = append(args, spec.Args...)
	spec.Path = "/bin/sh"
	spec.Args = args
	return spec
}

// rootedProbeHardLimits checks that the shell can actually apply the
// configured hard ceilings. A false result means the worker must return a
// typed live_limit gap instead of running an unbounded command.
func rootedProbeHardLimits(memoryBytes, scratchBytes int64) error {
	return rootedProbeHardLimitsWith("/bin/sh", memoryBytes, scratchBytes)
}

func rootedProbeHardLimitsWith(shell string, memoryBytes, scratchBytes int64) error {
	spec := rootedHardLimitedSpec(RootedCommandSpec{
		Path: shell,
		Args: []string{"-c", "exit 0"},
	}, memoryBytes, scratchBytes)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, spec.Path, spec.Args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("hard resource limit probe failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// rootedWatchProcessMemory polls one child's resident set and kills it when
// the configured process-memory ceiling is crossed. The poll interval is
// deliberately short relative to one pinned list command.
func rootedWatchProcessMemory(pid int, limit int64, stop <-chan struct{}, exceeded *atomic.Bool, kill func()) {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			rss, err := rootedProcessRSS(pid)
			if err != nil {
				continue
			}
			if rss > limit {
				exceeded.Store(true)
				kill()
				return
			}
		}
	}
}

// rootedProcessRSS reports one process's resident set size. Linux reads
// /proc; Darwin and other Unix systems use ps. A missing value is an error,
// never a zero-size assumption.
func rootedProcessRSS(pid int) (int64, error) {
	if runtime.GOOS == "linux" {
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
		if err != nil {
			return 0, err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.HasPrefix(line, "VmRSS:") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return 0, fmt.Errorf("unparsable VmRSS line")
			}
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return kb * 1024, nil
		}
		return 0, fmt.Errorf("VmRSS is not present")
	}
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return 0, fmt.Errorf("ps reported no RSS")
	}
	kb, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, err
	}
	return kb * 1024, nil
}

// rootedResolvePrivatePath resolves one path below a private root and
// requires its final target to be a regular file inside that root. It is the
// structural construction-time check; measurement additionally requires the
// resolved path to be a regular-file entry in the verified manifest.
func rootedResolvePrivatePath(root, input string) (string, error) {
	if strings.TrimSpace(root) == "" || !filepath.IsAbs(root) {
		return "", fmt.Errorf("pinned root is not an absolute private path")
	}
	abs := input
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(root, filepath.FromSlash(input))
	}
	abs = filepath.Clean(abs)
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve pinned root: %w", err)
	}
	if !rootedPathWithin(root, abs) && !rootedPathWithin(resolvedRoot, abs) {
		return "", fmt.Errorf("input path escapes its pinned tree")
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve pinned input: %w", err)
	}
	if !rootedPathWithin(resolvedRoot, resolved) {
		return "", fmt.Errorf("pinned input resolves outside its verified tree")
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("pinned input is not a regular file")
	}
	return resolved, nil
}

// rootedResolveInTree resolves one input and requires the resolved path to be
// a regular-file entry in the verified manifest. The returned rel is the
// canonical slash path used as the manifest key.
func rootedResolveInTree(tree rootedPinnedTree, input string, limit int64) (resolved, rel string, entry repository.ContentManifestEntry, err error) {
	if strings.TrimSpace(tree.pin.Root) == "" || !filepath.IsAbs(tree.pin.Root) {
		return "", "", entry, fmt.Errorf("verified tree root is not an absolute private path")
	}
	abs := input
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(tree.pin.Root, filepath.FromSlash(input))
	}
	abs = filepath.Clean(abs)
	if !rootedPathWithin(tree.pin.Root, abs) && !rootedPathWithin(tree.resolvedRoot, abs) {
		return "", "", entry, fmt.Errorf("input path escapes its verified tree")
	}
	resolved, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", entry, fmt.Errorf("resolve pinned input: %w", err)
	}
	if !rootedPathWithin(tree.resolvedRoot, resolved) {
		return "", "", entry, fmt.Errorf("pinned input resolves outside its verified tree")
	}
	relPath, err := filepath.Rel(tree.resolvedRoot, resolved)
	if err != nil {
		return "", "", entry, fmt.Errorf("pinned input relative path: %w", err)
	}
	rel = filepath.ToSlash(relPath)
	entry, ok := tree.entries[rel]
	if !ok || entry.Kind != "file" {
		// `.git` metadata, a symlink target outside the manifest, or any
		// other unhashed path has no regular-file entry here.
		return "", "", entry, fmt.Errorf("pinned input %q is not a regular-file manifest entry", rel)
	}
	if entry.Size < 0 || entry.Size > limit {
		return "", "", entry, fmt.Errorf("pinned input %q exceeds the %d-byte limit", rel, limit)
	}
	return resolved, rel, entry, nil
}

// rootedResolvePinnedFile resolves one manifest-authenticated regular file.
func rootedResolvePinnedFile(tree rootedPinnedTree, input string, limit int64) (string, error) {
	resolved, _, _, err := rootedResolveInTree(tree, input, limit)
	return resolved, err
}

// rootedReadPinnedFile reads one manifest-authenticated regular file and
// verifies its exact size and content digest against the entry the verified
// tree committed to. A changed file is refused, not signed.
func rootedReadPinnedFile(tree rootedPinnedTree, input string, limit int64) ([]byte, error) {
	resolved, rel, entry, err := rootedResolveInTree(tree, input, limit)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > limit {
		return nil, fmt.Errorf("pinned input changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != info.Size() || int64(len(raw)) != entry.Size {
		return nil, fmt.Errorf("pinned input %q changed size while reading", rel)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != strings.ToLower(entry.Payload) {
		return nil, fmt.Errorf("pinned input %q no longer matches its authenticated manifest entry", rel)
	}
	return raw, nil
}

var (
	// ErrRootedRequestRefused reports a request that is not the exact prepared
	// attempt or violates the worker's immutable configuration. No envelope
	// is produced.
	ErrRootedRequestRefused = errors.New("rooted measurement request refused")
	// ErrRootedInputDrift reports a pinned private input that no longer
	// matches its independently configured tree digest. No envelope is
	// produced.
	ErrRootedInputDrift = errors.New("rooted measurement input drift")
	// ErrRootedToolchainUntrusted reports a Go distribution that is not the
	// pinned one. No envelope is produced.
	ErrRootedToolchainUntrusted = errors.New("rooted measurement toolchain untrusted")
	// ErrRootedEnvelopeTooLarge reports a proof that does not fit the exact
	// allowance. Proofs are refused, never trimmed.
	ErrRootedEnvelopeTooLarge = errors.New("rooted measurement envelope exceeds its allowance")
)

var (
	errRootedStreamLimit = errors.New("rooted measurement stream exceeds its live limit")
	errRootedMemoryLimit = errors.New("rooted measurement process memory exceeds its live limit")
)

// RootedBuildWorkerConfig is the complete private identity of one worker. It
// is built by the worker's own provisioning path, never from request fields.
type RootedBuildWorkerConfig struct {
	Attempt         int
	ExpectedRequest []byte
	Checkout        RootedInputPin
	ModuleStore     RootedInputPin
	Toolchain       RootedToolchainPin
	ScratchRoot     string
	GoBinary        string
	TrustEpoch      string
	KeyID           string
	PrivateKey      ed25519.PrivateKey
	Limits          RootedWorkerLimits
	Runner          RootedCommandRunner

	// CensusObservation, CensusCallID, CensusCaseDigest and
	// CensusBatchDigest are the independently provisioned pass-two frame
	// identity. All four are required together; an absent set means the
	// worker is build-only. CensusKeyID/CensusPrivateKey optionally name the
	// separate census-facts signer; both must be present or absent.
	CensusObservation *rootedproof.ObservationIdentity
	CensusCallID      string
	CensusCaseDigest  string
	CensusBatchDigest string
	CensusScopeDigest string
	CensusKeyID       string
	CensusPrivateKey  ed25519.PrivateKey
	// LiveCensusBytes enables the private live census answer path for this
	// worker. Zero keeps the portable 1 MiB ceiling. A nonzero value must be
	// greater than the portable ceiling and no greater than the live ceiling;
	// the worker may then sign and return a certificate that the portable
	// package could not decode or replay. This result is explicitly
	// non-replayable and must not be published.
	LiveCensusBytes int64
	// CensusSummaries are the same independently reviewed exact-code
	// descriptors the verifier installs. They are provisioning data, never
	// certificate data.
	CensusSummaries []rootedproof.CensusSummaryDescriptor
}

// RootedBuildWorker is one independently configured private measurement
// worker. It can sign only a measurement of its own configured request and
// inputs; there is no sign-bytes, sign-table, path, argv or environment
// entry point.
type RootedBuildWorker struct {
	cfg           RootedBuildWorkerConfig
	runner        RootedCommandRunner
	hardLimitsErr error

	censusMu       sync.Mutex
	census         *rootedCensusSelection
	attemptStarted time.Time
	censusClosed   bool
}

// NewRootedBuildWorker validates an immutable worker configuration. It does
// not run Go or verify the provisioned trees; MeasureRootedBuild verifies
// every pin before measuring. The hard resource ceiling is probed here so a
// worker that cannot enforce it reports a typed live_limit gap instead of
// running unbounded.
func NewRootedBuildWorker(cfg RootedBuildWorkerConfig) (*RootedBuildWorker, error) {
	if cfg.Attempt <= 0 {
		return nil, fmt.Errorf("rooted worker attempt must be positive")
	}
	if len(cfg.ExpectedRequest) == 0 {
		return nil, fmt.Errorf("rooted worker requires the exact prepared request bytes")
	}
	if int64(len(cfg.ExpectedRequest)) > cfg.Limits.MaxRequestBytes || cfg.Limits.MaxRequestBytes <= 0 {
		return nil, fmt.Errorf("rooted worker prepared request exceeds the configured request allowance")
	}
	request, err := rootedproof.DecodeBuildRequest(cfg.ExpectedRequest)
	if err != nil {
		return nil, fmt.Errorf("rooted worker prepared request: %w", err)
	}
	canonical, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		return nil, fmt.Errorf("rooted worker prepared request: %w", err)
	}
	if !bytes.Equal(canonical, cfg.ExpectedRequest) {
		return nil, fmt.Errorf("rooted worker prepared request is not canonical")
	}
	if request.Observation.Attempt != cfg.Attempt {
		return nil, fmt.Errorf("%w: prepared request attempt %d is not the configured attempt %d",
			ErrRootedRequestRefused, request.Observation.Attempt, cfg.Attempt)
	}
	if err := cfg.Checkout.validate("checkout"); err != nil {
		return nil, err
	}
	if err := cfg.ModuleStore.validate("module store"); err != nil {
		return nil, err
	}
	if err := cfg.Toolchain.validate(); err != nil {
		return nil, err
	}
	if request.Build.Toolchain.Version != cfg.Toolchain.Version || request.Build.Toolchain.Digest != cfg.Toolchain.TreeDigest {
		return nil, fmt.Errorf("%w: prepared request does not bind the configured toolchain", ErrRootedToolchainUntrusted)
	}
	if cfg.TrustEpoch == "" || cfg.TrustEpoch != request.PolicyEpoch {
		return nil, fmt.Errorf("%w: prepared request policy epoch does not match the configured authority epoch", ErrRootedRequestRefused)
	}
	if cfg.KeyID == "" {
		return nil, fmt.Errorf("rooted worker key id is required")
	}
	if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("rooted worker requires an Ed25519 private key")
	}
	if err := validateRootedCensusConfig(cfg, request); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ScratchRoot) == "" || !filepath.IsAbs(cfg.ScratchRoot) {
		return nil, fmt.Errorf("rooted worker requires an absolute private scratch root")
	}
	info, err := os.Stat(cfg.ScratchRoot)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("rooted worker scratch root is not a directory")
	}
	if cfg.GoBinary == "" {
		cfg.GoBinary = filepath.Join(cfg.Toolchain.Root, "bin", "go")
	}
	resolvedGo, err := rootedResolvePrivatePath(cfg.Toolchain.Root, cfg.GoBinary)
	if err != nil {
		return nil, fmt.Errorf("%w: go binary: %v", ErrRootedToolchainUntrusted, err)
	}
	cfg.GoBinary = resolvedGo
	if err := cfg.Limits.validate(); err != nil {
		return nil, err
	}
	hardLimitsErr := rootedProbeHardLimits(cfg.Limits.MaxProcessMemoryBytes, cfg.Limits.MaxScratchBytes)
	runner := cfg.Runner
	if runner == nil {
		runner = rootedExecRunner{
			maxMemory:  cfg.Limits.MaxProcessMemoryBytes,
			maxScratch: cfg.Limits.MaxScratchBytes,
		}
	}
	return &RootedBuildWorker{cfg: cfg, runner: runner, hardLimitsErr: hardLimitsErr}, nil
}

// rootedPinnedTree is one verified input tree: its pin, resolved root and
// canonical manifest entries. A build input is accepted only when its
// resolved path is a regular-file entry in this map. `.git` metadata and any
// other unhashed path have no entry and are therefore rejected.
type rootedPinnedTree struct {
	pin          RootedInputPin
	resolvedRoot string
	entries      map[string]repository.ContentManifestEntry
}

func verifyRootedTree(ctx context.Context, pin RootedInputPin, limits RootedWorkerLimits) (rootedPinnedTree, error) {
	raw, err := repository.CaptureContentManifestBounded(ctx, pin.Root, repository.ContentManifestLimits{
		MaxEntries:     limits.MaxInputManifestEntries,
		MaxFileBytes:   limits.MaxInputManifestFileBytes,
		MaxTotalBytes:  limits.MaxInputManifestTotalBytes,
		MaxOutputBytes: limits.MaxInputManifestOutputBytes,
	})
	if err != nil {
		return rootedPinnedTree{}, err
	}
	canonical, err := canonicalRootedManifest(raw)
	if err != nil {
		return rootedPinnedTree{}, err
	}
	entries, err := repository.ValidateContentManifest(canonical, pin.TreeDigest)
	if err != nil {
		return rootedPinnedTree{}, err
	}
	resolvedRoot, err := filepath.EvalSymlinks(pin.Root)
	if err != nil {
		return rootedPinnedTree{}, err
	}
	tree := rootedPinnedTree{
		pin:          pin,
		resolvedRoot: resolvedRoot,
		entries:      make(map[string]repository.ContentManifestEntry, len(entries)),
	}
	for _, entry := range entries {
		tree.entries[entry.Path] = entry
	}
	return tree, nil
}

// Limits returns a copy of the configured worker limits.
func (w *RootedBuildWorker) Limits() RootedWorkerLimits { return w.cfg.Limits }

// RootedMeasurementClient is the private measurement boundary consumed by the
// acquisition lane. It accepts only the exact prepared canonical request and
// a returned-byte allowance no greater than the worker's configured ceiling.
// The response is a canonical proof envelope; no source object crosses it.
type RootedMeasurementClient interface {
	MeasureRootedBuild(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error)
}

// VerifyRootedInputPin verifies one provisioned tree against its pin with the
// configured live limits. It is exported so provisioning can fail closed
// before a worker starts.
func VerifyRootedInputPin(ctx context.Context, pin RootedInputPin, limits RootedWorkerLimits) error {
	if err := limits.validate(); err != nil {
		return err
	}
	if err := pin.validate("input"); err != nil {
		return err
	}
	_, err := verifyRootedTree(ctx, pin, limits)
	return err
}

// canonicalRootedManifest sorts the t1 entry lines of a bounded manifest.
// Each entry is one line whose first tab-separated field is the path, so a
// whole-line sort is the same path order the canonical writer uses.
func canonicalRootedManifest(raw []byte) ([]byte, error) {
	const header = "t1\n"
	if !bytes.HasPrefix(raw, []byte(header)) {
		return nil, fmt.Errorf("unsupported bounded manifest header")
	}
	body := raw[len(header):]
	if len(body) == 0 {
		return []byte(header), nil
	}
	if body[len(body)-1] != '\n' {
		return nil, fmt.Errorf("bounded manifest has an unterminated entry line")
	}
	lines := bytes.Split(body[:len(body)-1], []byte("\n"))
	for _, line := range lines {
		if len(line) == 0 {
			return nil, fmt.Errorf("bounded manifest has an empty entry line")
		}
	}
	sort.Slice(lines, func(i, j int) bool { return bytes.Compare(lines[i], lines[j]) < 0 })
	var buf bytes.Buffer
	buf.WriteString(header)
	for _, line := range lines {
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

func rootedContentDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// RootedBuildIdentityInputs names the independently pinned inputs from which
// the expected measured and effective build identities are derived. A
// producer that prepares a request and a worker that measures it compute the
// same identities from their own copies of these inputs.
type RootedBuildIdentityInputs struct {
	Toolchain      RootedToolchainPin
	Checkout       RootedInputPin
	ModuleStore    RootedInputPin
	Build          rootedproof.ExpectedBuild
	MainModulePath string
}

type rootedMeasuredBuildBody struct {
	Schema           string                     `json:"schema"`
	Toolchain        rootedproof.ToolchainPin   `json:"toolchain"`
	Checkout         string                     `json:"checkout"`
	ModuleStore      string                     `json:"module_store"`
	GOOS             string                     `json:"goos"`
	GOARCH           string                     `json:"goarch"`
	Tags             []string                   `json:"tags"`
	PlatformFeatures []string                   `json:"platform_features"`
	CGO              string                     `json:"cgo"`
	ModuleMode       string                     `json:"module_mode"`
	WorkspaceMode    string                     `json:"workspace_mode"`
	VendorMode       string                     `json:"vendor_mode"`
	OverlayPolicy    string                     `json:"overlay_policy"`
	Language         rootedproof.LanguagePolicy `json:"language"`
	PackageArgv      []string                   `json:"package_argv"`
	ModuleArgv       []string                   `json:"module_argv"`
}

type rootedEffectiveBuildBody struct {
	Schema         string                    `json:"schema"`
	Measured       string                    `json:"measured"`
	MainModulePath string                    `json:"main_module_path"`
	Replacements   []rootedproof.Replacement `json:"replacements"`
}

// RootedBuildIdentities derives the expected measured and effective build
// identities from independently pinned inputs. The request carries these
// digests; the worker recomputes them from the inputs it actually verified.
func RootedBuildIdentities(in RootedBuildIdentityInputs) (string, string, error) {
	if err := in.Toolchain.validate(); err != nil {
		return "", "", err
	}
	if err := in.Checkout.validate("checkout"); err != nil {
		return "", "", err
	}
	if err := in.ModuleStore.validate("module store"); err != nil {
		return "", "", err
	}
	if err := rootedValidateModulePath("main module path", in.MainModulePath); err != nil {
		return "", "", err
	}
	measuredBody := rootedMeasuredBuildBody{
		Schema:           rootedMeasuredBuildDomain,
		Toolchain:        rootedproof.ToolchainPin{Version: in.Toolchain.Version, Digest: in.Toolchain.TreeDigest},
		Checkout:         in.Checkout.TreeDigest,
		ModuleStore:      in.ModuleStore.TreeDigest,
		GOOS:             in.Build.GOOS,
		GOARCH:           in.Build.GOARCH,
		Tags:             append([]string{}, in.Build.Tags...),
		PlatformFeatures: append([]string{}, in.Build.PlatformFeatures...),
		CGO:              in.Build.CGO,
		ModuleMode:       in.Build.ModuleMode,
		WorkspaceMode:    in.Build.WorkspaceMode,
		VendorMode:       in.Build.VendorMode,
		OverlayPolicy:    in.Build.OverlayPolicy,
		Language:         in.Build.Language,
		PackageArgv:      append([]string{}, in.Build.PackageArgv...),
		ModuleArgv:       append([]string{}, in.Build.ModuleArgv...),
	}
	measuredRaw, err := rootedproof.EncodeCanonical(measuredBody)
	if err != nil {
		return "", "", err
	}
	measured := rootedDomainDigest(rootedMeasuredBuildDomain, measuredRaw)

	effectiveBody := rootedEffectiveBuildBody{
		Schema:         rootedEffectiveBuildDomain,
		Measured:       measured,
		MainModulePath: in.MainModulePath,
		Replacements:   append([]rootedproof.Replacement{}, in.Build.Replacements...),
	}
	effectiveRaw, err := rootedproof.EncodeCanonical(effectiveBody)
	if err != nil {
		return "", "", err
	}
	return measured, rootedDomainDigest(rootedEffectiveBuildDomain, effectiveRaw), nil
}

func rootedDomainDigest(domain string, payload []byte) string {
	sum := sha256.Sum256(append([]byte(domain+"\x00"), payload...))
	return hex.EncodeToString(sum[:])
}

// RootedPlatformFeatures returns the closed, graph-changing platform feature
// settings for one architecture, sorted for the wire. The worker force-sets
// them and rejects a request that disagrees.
func RootedPlatformFeatures(goarch string) []string {
	switch goarch {
	case "amd64":
		return []string{"GOAMD64=v1", "GOEXPERIMENT="}
	case "386":
		return []string{"GO386=sse2", "GOEXPERIMENT="}
	case "arm":
		return []string{"GOARM=7", "GOEXPERIMENT="}
	case "arm64":
		return []string{"GOARM64=v8.0", "GOEXPERIMENT="}
	default:
		return []string{"GOEXPERIMENT="}
	}
}

// rootedGoEnv builds the complete child environment. Nothing is inherited
// from the worker's ambient environment: no proxy, no network, no ambient
// GOFLAGS, GODEBUG, GOENV or toolchain selection.
func rootedGoEnv(cfg RootedBuildWorkerConfig, build rootedproof.ExpectedBuild, scratch, moduleDir string) ([]string, error) {
	wantFeatures := RootedPlatformFeatures(build.GOARCH)
	if !rootedSameStrings(build.PlatformFeatures, wantFeatures) {
		return nil, fmt.Errorf("rooted measurement platform features %v do not match the pinned %v", build.PlatformFeatures, wantFeatures)
	}
	gocache := filepath.Join(scratch, "gocache")
	gopath := filepath.Join(scratch, "gopath")
	tmp := filepath.Join(scratch, "tmp")
	for _, dir := range []string{gocache, gopath, tmp} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("rooted measurement scratch: %w", err)
		}
	}
	env := []string{
		"PATH=" + filepath.Join(cfg.Toolchain.Root, "bin"),
		"HOME=" + scratch,
		"TMPDIR=" + tmp,
		"PWD=" + moduleDir,
		"LANG=C",
		"LC_ALL=C",
		"GOROOT=" + cfg.Toolchain.Root,
		"GOTOOLCHAIN=local",
		"GOENV=off",
		"GOFLAGS=",
		"GOPROXY=off",
		"GOSUMDB=off",
		"GO111MODULE=on",
		"GOMODCACHE=" + cfg.ModuleStore.Root,
		"GOPATH=" + gopath,
		"GOCACHE=" + gocache,
		"GOWORK=off",
		"GOOS=" + build.GOOS,
		"GOARCH=" + build.GOARCH,
		"CGO_ENABLED=" + build.CGO,
		"GOEXPERIMENT=",
		"GOTELEMETRY=off",
		"GOMAXPROCS=1",
		fmt.Sprintf("GOMEMLIMIT=%dB", cfg.Limits.MaxProcessMemoryBytes),
	}
	for _, feature := range wantFeatures {
		if feature == "GOEXPERIMENT=" {
			continue
		}
		env = append(env, feature)
	}
	return env, nil
}

// rootedStreamRecorder retains a bounded stream, its SHA-256 digest and its
// exact observed length. Exceeding the limit is an error, never a truncation.
type rootedStreamRecorder struct {
	limit    int64
	buf      bytes.Buffer
	hash     hash.Hash
	size     int64
	overflow bool
}

func newRootedStreamRecorder(limit int64) *rootedStreamRecorder {
	return &rootedStreamRecorder{limit: limit, hash: sha256.New()}
}

func (r *rootedStreamRecorder) Write(p []byte) (int, error) {
	if r.size+int64(len(p)) > r.limit {
		r.overflow = true
		return 0, errRootedStreamLimit
	}
	r.size += int64(len(p))
	_, _ = r.hash.Write(p)
	return r.buf.Write(p)
}

func (r *rootedStreamRecorder) Measurement() rootedproof.StreamMeasurement {
	return rootedproof.StreamMeasurement{
		Digest: hex.EncodeToString(r.hash.Sum(nil)),
		Size:   r.size,
	}
}

func (r *rootedStreamRecorder) Bytes() []byte { return r.buf.Bytes() }

// rootedLimitWriter discards child stderr while accounting its size and
// refusing unbounded output.
type rootedLimitWriter struct {
	limit    int64
	size     int64
	overflow bool
}

func (w *rootedLimitWriter) Write(p []byte) (int, error) {
	if w.size+int64(len(p)) > w.limit {
		w.overflow = true
		return 0, errRootedStreamLimit
	}
	w.size += int64(len(p))
	return len(p), nil
}

func (w *rootedLimitWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

// rootedPathWithin reports whether p is root or below it after lexical
// cleaning. Symlink resolution is the caller's responsibility where the
// filesystem is read.
func rootedPathWithin(root, p string) bool {
	root = filepath.Clean(root)
	p = filepath.Clean(p)
	if p == root {
		return true
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func validRootedDigest(name, value string) error {
	if len(value) != 64 {
		return fmt.Errorf("%s must be a 64-character lowercase SHA-256 hex digest", name)
	}
	for i := range len(value) {
		if !(value[i] >= '0' && value[i] <= '9' || value[i] >= 'a' && value[i] <= 'f') {
			return fmt.Errorf("%s must be a 64-character lowercase SHA-256 hex digest", name)
		}
	}
	return nil
}

func rootedSameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func rootedValidateModulePath(name, value string) error {
	if err := module.CheckPath(value); err != nil {
		return fmt.Errorf("%s %q is not a canonical module path: %w", name, value, err)
	}
	return nil
}

// The worker socket is deliberately one endpoint: one length-prefixed frame
// carrying the exact prepared request bytes and a returned-byte allowance.
// There is no sign-bytes, sign-table, path, argv, environment or arbitrary
// root request. Unknown magic, versions, lengths or trailing requests are
// refused before Go runs.
const (
	rootedSocketMagic         = "IZRM"
	rootedSocketVersion       = byte(1)
	rootedSocketCensusVersion = byte(2)
	rootedOperationBuild      = byte(0)
	rootedOperationCensus     = byte(1)
	rootedRequestHeader       = 4 + 1 + 8 + 4
	rootedCensusRequestHeader = 4 + 1 + 1 + 8 + 4
	rootedResponseHeader      = 1 + 4
	rootedStatusOK            = byte(0)
	rootedStatusRefused       = byte(1)
	rootedMaxRefusalCode      = 64
)

// ErrRootedWorkerUnavailable reports a worker socket that cannot be reached.
// The error intentionally carries no filesystem path from the client side.
var ErrRootedWorkerUnavailable = errors.New("rooted measurement worker unavailable")

// RootedSocketClient is the production measurement client. It speaks only the
// worker's one restricted request frame over a Unix socket.
type RootedSocketClient struct {
	SocketPath      string
	Timeout         time.Duration
	MaxRequestBytes int64
	// LiveCensusBytes opts this client into the private live census answer
	// path. Zero keeps the portable 1 MiB ceiling. A nonzero value must be
	// greater than the portable ceiling and no greater than
	// rootedproof.RootedCensusLiveBytes; it never widens the request or
	// publication boundaries.
	LiveCensusBytes int64
}

var (
	_ RootedMeasurementClient       = RootedSocketClient{}
	_ RootedCensusMeasurementClient = RootedSocketClient{}
)

// MeasureRootedBuild sends the exact prepared request bytes to the local
// worker. Only the worker can produce an envelope; the client never signs.
func (c RootedSocketClient) MeasureRootedBuild(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error) {
	return c.measure(ctx, canonicalRequest, maxReturnedBytes, false)
}

// MeasureRootedCensus sends one canonical pass-two request on the census
// operation of the same restricted socket. It never signs and never accepts
// a worker-produced statement other than the retained selection's own.
func (c RootedSocketClient) MeasureRootedCensus(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error) {
	return c.measure(ctx, canonicalRequest, maxReturnedBytes, true)
}

func (c RootedSocketClient) measure(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64, census bool) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(c.SocketPath) == "" {
		return nil, fmt.Errorf("%w: socket path is required", ErrRootedWorkerUnavailable)
	}
	ceiling := int64(RootedInstalledMaxReturnedBytes)
	requestCeiling := int64(rootedInstalledMaxRequestBytes)
	sentinel := error(ErrRootedEnvelopeTooLarge)
	if census {
		ceiling = int64(rootedproof.MaxCensusWireBytes)
		requestCeiling = int64(rootedproof.MaxCensusWireBytes)
		if maxReturnedBytes > rootedproof.MaxCensusWireBytes {
			// A live allowance is never inferred from a portable request; it
			// requires an explicit client ceiling and stays inside the
			// private live maximum.
			if c.LiveCensusBytes <= rootedproof.MaxCensusWireBytes ||
				c.LiveCensusBytes > rootedproof.RootedCensusLiveBytes ||
				maxReturnedBytes > c.LiveCensusBytes {
				return nil, fmt.Errorf("%w: live census allowance is outside the configured live ceiling", ErrRootedCensusTooLarge)
			}
			ceiling = c.LiveCensusBytes
		}
		sentinel = ErrRootedCensusTooLarge
	}
	if maxReturnedBytes <= 0 || maxReturnedBytes > ceiling {
		return nil, fmt.Errorf("%w: returned-byte allowance is outside the installed census/build ceiling", sentinel)
	}
	if len(canonicalRequest) == 0 || int64(len(canonicalRequest)) > requestCeiling {
		return nil, fmt.Errorf("%w: request size is outside the installed ceiling", ErrRootedRequestRefused)
	}
	if c.MaxRequestBytes > 0 && int64(len(canonicalRequest)) > c.MaxRequestBytes {
		return nil, fmt.Errorf("%w: request exceeds the client allowance", ErrRootedRequestRefused)
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return nil, ErrRootedWorkerUnavailable
	}
	defer conn.Close()
	deadline := time.Now().Add(c.Timeout)
	if c.Timeout <= 0 {
		deadline = time.Now().Add(rootedInstalledMaxDeadline)
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, ErrRootedWorkerUnavailable
	}
	// A caller cancellation must stop the blocked response read immediately.
	// Closing the connection is the only way to interrupt a read already in
	// progress; the deadline alone would keep the worker and caller waiting.
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-watchDone:
		}
	}()
	defer close(watchDone)
	var header []byte
	if census {
		header = make([]byte, rootedCensusRequestHeader)
		copy(header, rootedSocketMagic)
		header[4] = rootedSocketCensusVersion
		header[5] = rootedOperationCensus
		binary.BigEndian.PutUint64(header[6:14], uint64(maxReturnedBytes))
		binary.BigEndian.PutUint32(header[14:18], uint32(len(canonicalRequest)))
	} else {
		header = make([]byte, rootedRequestHeader)
		copy(header, rootedSocketMagic)
		header[4] = rootedSocketVersion
		binary.BigEndian.PutUint64(header[5:13], uint64(maxReturnedBytes))
		binary.BigEndian.PutUint32(header[13:17], uint32(len(canonicalRequest)))
	}
	if _, err := conn.Write(header); err != nil {
		return nil, rootedClientIOError(ctx)
	}
	if _, err := conn.Write(canonicalRequest); err != nil {
		return nil, rootedClientIOError(ctx)
	}
	response := make([]byte, rootedResponseHeader)
	if _, err := io.ReadFull(conn, response); err != nil {
		return nil, rootedClientIOError(ctx)
	}
	length := binary.BigEndian.Uint32(response[1:5])
	if int64(length) > ceiling {
		return nil, fmt.Errorf("%w: response length is outside the installed ceiling", sentinel)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, rootedClientIOError(ctx)
	}
	switch response[0] {
	case rootedStatusOK:
		if int64(len(payload)) > maxReturnedBytes {
			return nil, fmt.Errorf("%w: worker returned more than the requested allowance", sentinel)
		}
		return payload, nil
	case rootedStatusRefused:
		return nil, rootedRefusalError(payload)
	default:
		return nil, errors.New("rooted measurement refused: protocol")
	}
}

// rootedRefusalError maps the worker's fixed refusal codes to the existing
// typed sentinels. The payload is never echoed: an unknown or overlength code
// stays a fixed, source-free refusal.
func rootedRefusalError(code []byte) error {
	if len(code) > rootedMaxRefusalCode {
		return errors.New("rooted measurement refused")
	}
	switch string(code) {
	case "request_refused":
		return fmt.Errorf("%w: worker refused the request", ErrRootedRequestRefused)
	case "input_drift":
		return fmt.Errorf("%w: worker reported input drift", ErrRootedInputDrift)
	case "toolchain_untrusted":
		return fmt.Errorf("%w: worker reported an untrusted toolchain", ErrRootedToolchainUntrusted)
	case "envelope_too_large":
		return fmt.Errorf("%w: worker refused the proof envelope", ErrRootedEnvelopeTooLarge)
	case "census_unavailable":
		return fmt.Errorf("%w: worker has no retained census selection", ErrRootedCensusUnavailable)
	case "census_refused":
		return fmt.Errorf("%w: worker refused the census request", ErrRootedCensusRefused)
	case "census_unsupported":
		return fmt.Errorf("%w: worker cannot normalize the retained closure", ErrRootedCensusUnsupportedClosure)
	case "census_too_large":
		return fmt.Errorf("%w: worker refused the census certificate", ErrRootedCensusTooLarge)
	case "protocol":
		return errors.New("rooted measurement refused: protocol")
	default:
		return errors.New("rooted measurement refused")
	}
}

// ServeRootedMeasurement accepts one restricted measurement request per
// connection until the context ends or the listener closes. A single worker
// serves requests sequentially; a connection cannot ask the worker to run
// anything other than its configured measurement.
func ServeRootedMeasurement(ctx context.Context, listener net.Listener, worker *RootedBuildWorker) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if listener == nil || worker == nil {
		return fmt.Errorf("rooted measurement server requires a listener and a worker")
	}
	limits := worker.Limits()
	defer worker.closeCensusSelection()
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		serveRootedConnection(ctx, conn, worker, limits)
	}
}

func serveRootedConnection(ctx context.Context, conn net.Conn, worker *RootedBuildWorker, limits RootedWorkerLimits) {
	defer conn.Close()
	deadline := time.Now().Add(limits.Deadline)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	refuse := func(code string) {
		writeRootedResponse(conn, rootedStatusRefused, []byte(code), rootedproof.MaxCensusWireBytes)
	}
	version := make([]byte, 5)
	if _, err := io.ReadFull(conn, version); err != nil {
		return
	}
	if string(version[:4]) != rootedSocketMagic {
		refuse("protocol")
		return
	}
	operation := rootedOperationBuild
	var tail []byte
	switch version[4] {
	case rootedSocketVersion:
		tail = make([]byte, 12)
	case rootedSocketCensusVersion:
		tail = make([]byte, 13)
	default:
		refuse("protocol")
		return
	}
	if _, err := io.ReadFull(conn, tail); err != nil {
		return
	}
	var maxReturnedU uint64
	var lengthU uint32
	if version[4] == rootedSocketCensusVersion {
		operation = tail[0]
		maxReturnedU = binary.BigEndian.Uint64(tail[1:9])
		lengthU = binary.BigEndian.Uint32(tail[9:13])
	} else {
		maxReturnedU = binary.BigEndian.Uint64(tail[0:8])
		lengthU = binary.BigEndian.Uint32(tail[8:12])
	}
	if operation != rootedOperationBuild && operation != rootedOperationCensus {
		refuse("protocol")
		return
	}
	census := operation == rootedOperationCensus
	byteCeiling := limits.MaxReturnedBytes
	requestCeiling := limits.MaxRequestBytes
	if census {
		byteCeiling = worker.censusByteCeiling()
		// The census request stays a portable artifact even when the
		// response uses the private live ceiling.
		requestCeiling = rootedproof.MaxCensusWireBytes
	}
	maxReturned := int64(maxReturnedU)
	if maxReturned <= 0 || maxReturned > byteCeiling {
		refuse("protocol")
		return
	}
	length := int64(lengthU)
	if length <= 0 || length > requestCeiling {
		refuse("protocol")
		return
	}
	request := make([]byte, length)
	if _, err := io.ReadFull(conn, request); err != nil {
		return
	}
	// Tie the measurement to the connection lifetime and to one fixed
	// deadline computed when the connection was accepted. A caller that
	// times out or disconnects cancels the worker instead of leaving an
	// abandoned measurement blocking the next request.
	requestCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var trailing atomic.Bool
	go func() {
		var extra [1]byte
		n, readErr := conn.Read(extra[:])
		if n > 0 {
			trailing.Store(true)
			cancel()
			return
		}
		if readErr != nil {
			cancel()
		}
	}()
	var envelope []byte
	var measureErr error
	if census {
		envelope, measureErr = worker.MeasureRootedCensus(requestCtx, request, maxReturned)
	} else {
		envelope, measureErr = worker.MeasureRootedBuild(requestCtx, request, maxReturned)
	}
	if trailing.Load() {
		refuse("protocol")
		return
	}
	if measureErr != nil {
		refuse(rootedRefusalCode(measureErr))
		return
	}
	writeRootedResponse(conn, rootedStatusOK, envelope, byteCeiling)
}

func writeRootedResponse(conn net.Conn, status byte, payload []byte, limit int64) {
	if int64(len(payload)) > limit {
		return
	}
	response := make([]byte, rootedResponseHeader+len(payload))
	response[0] = status
	binary.BigEndian.PutUint32(response[1:5], uint32(len(payload)))
	copy(response[rootedResponseHeader:], payload)
	_, _ = conn.Write(response)
}

func rootedRefusalCode(err error) string {
	switch {
	case errors.Is(err, ErrRootedRequestRefused):
		return "request_refused"
	case errors.Is(err, ErrRootedInputDrift):
		return "input_drift"
	case errors.Is(err, ErrRootedToolchainUntrusted):
		return "toolchain_untrusted"
	case errors.Is(err, ErrRootedEnvelopeTooLarge):
		return "envelope_too_large"
	case errors.Is(err, ErrRootedCensusUnavailable):
		return "census_unavailable"
	case errors.Is(err, ErrRootedCensusRefused):
		return "census_refused"
	case errors.Is(err, ErrRootedCensusUnsupportedClosure):
		return "census_unsupported"
	case errors.Is(err, ErrRootedCensusTooLarge):
		return "census_too_large"
	default:
		return "measurement_failed"
	}
}

// rootedScratchMonitor enforces the scratch ceiling while the pinned
// commands run. It cancels the work context as soon as the observed size
// crosses the configured limit, so a command cannot overrun the quota and
// clean up afterwards.
type rootedScratchMonitor struct {
	root     string
	limit    int64
	stopCh   chan struct{}
	doneCh   chan struct{}
	exceeded atomic.Bool
}

func startRootedScratchMonitor(root string, limit int64, cancel func()) *rootedScratchMonitor {
	monitor := &rootedScratchMonitor{
		root:   root,
		limit:  limit,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	go func() {
		defer close(monitor.doneCh)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-monitor.stopCh:
				return
			case <-ticker.C:
				size, err := rootedDirectorySize(root, limit)
				if errors.Is(err, errRootedStreamLimit) || size > limit {
					monitor.exceeded.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	return monitor
}

func (m *rootedScratchMonitor) stop() {
	close(m.stopCh)
	<-m.doneCh
}

func (m *rootedScratchMonitor) exceededLimit() bool { return m.exceeded.Load() }

// rootedClientIOError reports the caller's cancellation when one occurred,
// otherwise a fixed worker-unavailable error with no host path.
func rootedClientIOError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrRootedWorkerUnavailable
}

// RootedCensusMeasurementClient is the private pass-two boundary. It accepts
// only a canonical census request bound to the worker's retained pass-one
// selection and returns one canonical signed census certificate.
type RootedCensusMeasurementClient interface {
	MeasureRootedCensus(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error)
}
