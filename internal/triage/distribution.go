package triage

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"go/version"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// The distribution walk is bounded so one archive cannot exhaust the process.
// The per-member bound applies to leaf members only: a nested archive is
// always entered (until the depth and total bounds), because the product's Go
// binaries may live inside a bundle larger than the leaf bound. A member that
// crosses a bound is recorded and the walk continues; an archive whose central
// directory cannot fit the remaining member budget is recorded and skipped
// without being entered; only the cumulative total and the member count end
// the walk because every later member would cross them too.
const (
	distributionMaxDepth       = 6
	distributionMaxMembers     = 50000
	distributionMaxTotalBytes  = int64(8) << 30 // 8 GiB
	distributionMaxMemberBytes = int64(1) << 30 // 1 GiB

	distributionJavaSkip = "distribution skip: java archive not entered "

	// binaryBinding* name how a contributing binary is tied to the snapshot.
	// revision outranks module because it binds the exact bytes; none is an
	// unbound operator-supplied binary whose build info still measures the
	// toolchain.
	binaryBindingNone     = "none"
	binaryBindingModule   = "module"
	binaryBindingRevision = "revision"

	binaryUnboundExclusion = "unbound; a binary bound to the snapshot contributes"
)

// distributionLimits carries the walk bounds. scanDistribution uses the
// package defaults; tests lower them without building gigabyte fixtures.
type distributionLimits struct {
	depth       int
	members     int
	totalBytes  int64
	memberBytes int64
}

var defaultDistributionLimits = distributionLimits{
	depth:       distributionMaxDepth,
	members:     distributionMaxMembers,
	totalBytes:  distributionMaxTotalBytes,
	memberBytes: distributionMaxMemberBytes,
}

// BinaryRecord is one Go binary the distribution walk found. A record is
// evidence only when Error is empty; an excluded record keeps the measured
// fields and names the guard that rejected it.
type BinaryRecord struct {
	Member    string `json:"member"`
	GoVersion string `json:"go_version,omitempty"`
	MainPath  string `json:"main,omitempty"`
	Revision  string `json:"revision,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Binding   string `json:"binding,omitempty"`
	Error     string `json:"error,omitempty"`
}

// DistributionScan is one walk of a supplied distribution path. Records are
// the Go binaries found, in lexical member order; Events are the bound hits
// and skipped Java archives that explain a partial walk.
type DistributionScan struct {
	Records []BinaryRecord
	Events  []string
}

// distributionResolution is the outcome of applying E13.5's guards to one
// scan: the fact when every contributing binary agrees, the records with
// Binding and Error filled, and the limitation and open questions the
// decision records.
type distributionResolution struct {
	Fact          toolchainFact
	Records       []BinaryRecord
	Limitation    string
	OpenQuestions []string
}

// scanDistribution walks a Go binary, a directory, or a ZIP (nested ZIPs
// included). It never fetches and never invokes a toolchain: build info is
// read through debug/buildinfo. Only ELF, PE and Mach-O members are probed;
// every other member is skipped after its first four bytes.
func scanDistribution(path string) (DistributionScan, error) {
	return scanDistributionWithLimits(path, defaultDistributionLimits)
}

func scanDistributionWithLimits(path string, limits distributionLimits) (DistributionScan, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return DistributionScan{}, fmt.Errorf("distribution path is empty")
	}
	if limits.depth <= 0 || limits.members <= 0 || limits.totalBytes <= 0 || limits.memberBytes <= 0 {
		return DistributionScan{}, fmt.Errorf("distribution bounds must be positive")
	}
	info, err := os.Stat(path)
	if err != nil {
		return DistributionScan{}, fmt.Errorf("distribution %s: %w", path, err)
	}
	s := &distributionScanner{limits: limits}
	defer s.cleanup()
	switch {
	case info.IsDir():
		if err := s.walkDir(path, "", 1); err != nil {
			return s.scan, err
		}
	case info.Mode().IsRegular():
		member := filepath.Base(path)
		if distributionJavaClass(member) {
			break
		}
		kind, err := distributionFileKind(path)
		if err != nil {
			return s.scan, err
		}
		if kind == distributionZip {
			if err := s.walkZip(path, "", 1); err != nil {
				return s.scan, err
			}
			break
		}
		if kind == distributionClassBytes {
			// A Java class body is not a Mach-O fat binary and is never a Go
			// binary; it is skipped silently.
			break
		}
		// An explicitly supplied file is probed even without an executable
		// magic: the operator named it, so a non-Go file is recorded as an
		// error instead of vanishing. Directory and archive members are
		// filtered by magic first and never read whole when they cannot be a
		// Go binary.
		if err := s.probePath(path, member, info.Size()); err != nil {
			return s.scan, err
		}
	default:
		return s.scan, fmt.Errorf("distribution %s is not a regular file or directory", path)
	}
	return s.scan, nil
}

type distributionScanner struct {
	limits  distributionLimits
	scan    DistributionScan
	total   int64
	members int
	tempDir string
	tempSeq int
	stopped bool
}

func (s *distributionScanner) cleanup() {
	if s.tempDir != "" {
		_ = os.RemoveAll(s.tempDir)
	}
}

// walkDir walks one directory, sorted by entry name. depth is the depth of
// the directory's entries; the supplied root's entries are depth 1.
func (s *distributionScanner) walkDir(dir, identity string, depth int) error {
	if depth > s.limits.depth {
		s.addBound("depth "+fmt.Sprintf("%d", s.limits.depth), identity)
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("distribution directory %s: %w", identityOr(identity, dir), err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if s.stopped {
			return nil
		}
		member := joinDistributionMember(identity, entry.Name())
		full := filepath.Join(dir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("distribution member %s: %w", member, err)
		}
		if info.IsDir() {
			if err := s.walkDir(full, member, depth+1); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if distributionJavaClass(member) {
			continue
		}
		if !s.countMember(member) {
			return nil
		}
		kind, err := distributionFileKind(full)
		if err != nil {
			return err
		}
		switch kind {
		case distributionClassBytes:
			// A CAFEBABE class body is never a fat Mach-O binary and is
			// skipped silently, like its .class extension.
		case distributionZip:
			if distributionJavaArchive(member) {
				s.addJavaSkip(member)
				continue
			}
			if depth+1 > s.limits.depth {
				s.addBound("depth "+fmt.Sprintf("%d", s.limits.depth), member)
				continue
			}
			if info.Size() > s.limits.totalBytes-s.total {
				s.addBound("total bytes "+distributionBytes(s.limits.totalBytes), member)
				s.stopped = true
				return nil
			}
			s.total += info.Size()
			if err := s.walkZip(full, member, depth+1); err != nil {
				return err
			}
		case distributionExecutable:
			if info.Size() > s.limits.memberBytes {
				s.addBound("member bytes "+distributionBytes(s.limits.memberBytes), member)
				continue
			}
			if err := s.probePath(full, member, info.Size()); err != nil {
				return err
			}
		default:
			if info.Size() > s.limits.memberBytes {
				s.addBound("member bytes "+distributionBytes(s.limits.memberBytes), member)
			}
		}
	}
	return nil
}

// walkZip walks one archive. identity is the archive's member identity (empty
// for the supplied path itself); depth is the depth of its entries.
func (s *distributionScanner) walkZip(zipPath, identity string, depth int) error {
	if depth > s.limits.depth {
		s.addBound("depth "+fmt.Sprintf("%d", s.limits.depth), identity)
		return nil
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("distribution archive %s: %w", identityOr(identity, zipPath), err)
	}
	defer zr.Close()
	// The member bound is enforced from the central directory: an archive
	// that cannot fit the remaining budget is skipped before any entry is
	// visited, instead of walking it until the per-member counter trips.
	if remaining := s.limits.members - s.members; len(zr.File) > remaining {
		s.addBound(fmt.Sprintf("members %d", s.limits.members), identityOr(identity, zipPath))
		return nil
	}
	files := append([]*zip.File(nil), zr.File...)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	for _, f := range files {
		if s.stopped {
			return nil
		}
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			continue
		}
		member := joinDistributionMember(identity, f.Name)
		if distributionJavaClass(member) {
			continue
		}
		if !s.countMember(member) {
			return nil
		}
		if !f.Mode().IsRegular() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("distribution member %s: %w", member, err)
		}
		head := make([]byte, 8)
		n, readErr := io.ReadFull(rc, head)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			_ = rc.Close()
			return fmt.Errorf("distribution member %s: %w", member, readErr)
		}
		kind := distributionKindOf(head[:n])
		if kind == distributionClassBytes {
			_ = rc.Close()
			continue
		}
		if kind == distributionZip && distributionJavaArchive(member) {
			_ = rc.Close()
			s.addJavaSkip(member)
			continue
		}
		remaining := s.limits.totalBytes - s.total
		switch kind {
		case distributionZip:
			// A nested archive is entered regardless of its own size; only
			// the depth and cumulative total bounds stop it.
			if depth+1 > s.limits.depth {
				_ = rc.Close()
				s.addBound("depth "+fmt.Sprintf("%d", s.limits.depth), member)
				continue
			}
			if f.UncompressedSize64 > uint64(remaining) {
				_ = rc.Close()
				s.addBound("total bytes "+distributionBytes(s.limits.totalBytes), member)
				s.stopped = true
				return nil
			}
		case distributionExecutable:
			if f.UncompressedSize64 > uint64(s.limits.memberBytes) {
				_ = rc.Close()
				s.addBound("member bytes "+distributionBytes(s.limits.memberBytes), member)
				continue
			}
			if f.UncompressedSize64 > uint64(remaining) {
				_ = rc.Close()
				s.addBound("total bytes "+distributionBytes(s.limits.totalBytes), member)
				s.stopped = true
				return nil
			}
		default:
			// Not a Go candidate: never read the whole member. An oversized
			// leaf still records its bound.
			_ = rc.Close()
			if f.UncompressedSize64 > uint64(s.limits.memberBytes) {
				s.addBound("member bytes "+distributionBytes(s.limits.memberBytes), member)
			}
			continue
		}
		tmp, out, err := s.tempFile()
		if err != nil {
			_ = rc.Close()
			return err
		}
		digest, _, ok, err := s.copyBounded(out, io.MultiReader(bytes.NewReader(head[:n]), rc),
			member, kind == distributionExecutable, kind == distributionExecutable)
		_ = rc.Close()
		_ = out.Close()
		if err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("distribution member %s: %w", member, err)
		}
		if !ok {
			_ = os.Remove(tmp)
			continue
		}
		if kind == distributionZip {
			if err := s.walkZip(tmp, member, depth+1); err != nil {
				_ = os.Remove(tmp)
				return err
			}
			_ = os.Remove(tmp)
			continue
		}
		bi, buildErr := buildinfo.ReadFile(tmp)
		s.record(member, digest, bi, buildErr)
		_ = os.Remove(tmp)
	}
	return nil
}

// probePath reads one already-selected file: the root file or a directory
// member whose magic named it executable. The digest is over the same bytes
// debug/buildinfo reads; a failed build-info read is recorded, never fatal.
func (s *distributionScanner) probePath(path, member string, size int64) error {
	if size > s.limits.memberBytes {
		s.addBound("member bytes "+distributionBytes(s.limits.memberBytes), member)
		return nil
	}
	if s.total+size > s.limits.totalBytes {
		s.addBound("total bytes "+distributionBytes(s.limits.totalBytes), member)
		s.stopped = true
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("distribution member %s: %w", member, err)
	}
	digest, _, ok, err := s.copyBounded(nil, f, member, true, true)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("distribution member %s: %w", member, err)
	}
	if !ok {
		return nil
	}
	bi, buildErr := buildinfo.ReadFile(path)
	s.record(member, digest, bi, buildErr)
	return nil
}

// copyBounded streams src into dst (when non-nil) and, when hash is set, a
// SHA-256. It stops one byte past the effective bound so an oversized or
// lying member is detected without being read whole. memberBound applies the
// per-leaf bound; a nested archive is bounded only by the cumulative total.
// A bound hit is recorded here and reported as ok=false with a nil error.
func (s *distributionScanner) copyBounded(dst io.Writer, src io.Reader, member string, memberBound, hash bool) (digest string, written int64, ok bool, err error) {
	h := sha256.New()
	var w io.Writer = io.Discard
	if hash {
		w = h
		if dst != nil {
			w = io.MultiWriter(dst, h)
		}
	} else if dst != nil {
		w = dst
	}
	remaining := s.limits.totalBytes - s.total
	if remaining < 0 {
		remaining = 0
	}
	limit := remaining + 1
	if memberBound && s.limits.memberBytes+1 < limit {
		limit = s.limits.memberBytes + 1
	}
	n, err := io.Copy(w, io.LimitReader(src, limit))
	if err != nil {
		return "", n, false, err
	}
	if memberBound && n > s.limits.memberBytes {
		s.addBound("member bytes "+distributionBytes(s.limits.memberBytes), member)
		return "", n, false, nil
	}
	if s.total+n > s.limits.totalBytes {
		s.addBound("total bytes "+distributionBytes(s.limits.totalBytes), member)
		s.stopped = true
		return "", n, false, nil
	}
	s.total += n
	if !hash {
		return "", n, true, nil
	}
	return hex.EncodeToString(h.Sum(nil)), n, true, nil
}

// record appends the measured binary. A failed build-info read still carries
// the member digest; the resolver excludes it and never turns it into a fact.
func (s *distributionScanner) record(member, digest string, bi *buildinfo.BuildInfo, buildErr error) {
	rec := BinaryRecord{Member: member, SHA256: digest}
	if buildErr != nil {
		rec.Error = "build info: " + buildErr.Error()
		s.scan.Records = append(s.scan.Records, rec)
		return
	}
	if bi != nil {
		raw := strings.TrimSpace(bi.GoVersion)
		if release := binaryGoRelease(raw); release != "" {
			rec.GoVersion = release
		} else {
			rec.GoVersion = raw
		}
		rec.MainPath = strings.TrimSpace(bi.Main.Path)
		rec.Revision = buildInfoSetting(bi, "vcs.revision")
	}
	s.scan.Records = append(s.scan.Records, rec)
}

func (s *distributionScanner) tempFile() (string, *os.File, error) {
	if s.tempDir == "" {
		dir, err := os.MkdirTemp("", "izyan-distribution-*")
		if err != nil {
			return "", nil, fmt.Errorf("distribution temp dir: %w", err)
		}
		s.tempDir = dir
	}
	s.tempSeq++
	path := filepath.Join(s.tempDir, fmt.Sprintf("member-%d", s.tempSeq))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", nil, fmt.Errorf("distribution temp file: %w", err)
	}
	return path, f, nil
}

func (s *distributionScanner) countMember(member string) bool {
	s.members++
	if s.members > s.limits.members {
		s.addBound(fmt.Sprintf("members %d", s.limits.members), member)
		s.stopped = true
		return false
	}
	return true
}

func (s *distributionScanner) addBound(bound, member string) {
	s.scan.Events = append(s.scan.Events,
		fmt.Sprintf("distribution bound: %s exceeded by %s", bound, member))
}

func (s *distributionScanner) addJavaSkip(member string) {
	s.scan.Events = append(s.scan.Events, distributionJavaSkip+member)
}

type distributionKind uint8

const (
	distributionOther distributionKind = iota
	distributionZip
	distributionExecutable
	// distributionClassBytes is a CAFEBABE header whose nfat_arch is outside
	// the fat Mach-O range: a Java class body, never a Go binary. It is
	// skipped silently, not recorded and not reported as a bound.
	distributionClassBytes
)

// distributionKindOf classifies the leading bytes. Only the listed executable
// magics are read whole and probed. CAFEBABE is the Java class magic and the
// big-endian Mach-O fat magic; the following nfat_arch decides which, so a JAR
// class body never becomes a probe.
func distributionKindOf(head []byte) distributionKind {
	switch {
	case len(head) >= 4 && head[0] == 'P' && head[1] == 'K' &&
		(head[2] == 0x03 && head[3] == 0x04 ||
			head[2] == 0x05 && head[3] == 0x06 ||
			head[2] == 0x07 && head[3] == 0x08):
		return distributionZip
	case len(head) >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F':
		return distributionExecutable
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		return distributionExecutable
	case len(head) >= 4 &&
		(bytes.Equal(head[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
			bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xcf})):
		return distributionExecutable
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{0xca, 0xfe, 0xba, 0xbe}):
		if len(head) >= 8 {
			architectures := binary.BigEndian.Uint32(head[4:8])
			if architectures >= 1 && architectures <= 32 {
				return distributionExecutable
			}
		}
		return distributionClassBytes
	default:
		return distributionOther
	}
}

func distributionFileKind(path string) (distributionKind, error) {
	f, err := os.Open(path)
	if err != nil {
		return distributionOther, fmt.Errorf("distribution member %s: %w", path, err)
	}
	defer f.Close()
	head := make([]byte, 8)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return distributionOther, fmt.Errorf("distribution member %s: %w", path, err)
	}
	return distributionKindOf(head[:n]), nil
}

// binaryGoRelease normalizes the GoVersion embedded in build info. A binary
// built before Go 1.21 may report the language spelling 1.N; it is the same
// release as 1.N.0. A devel or custom build reports no release.
func binaryGoRelease(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && strings.EqualFold(s[:2], "go") {
		s = strings.TrimSpace(s[2:])
	}
	if stableGoReleaseRE.MatchString(s) {
		return s
	}
	parts := strings.Split(s, ".")
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		digits := true
		for _, part := range parts {
			for _, r := range part {
				if r < '0' || r > '9' {
					digits = false
					break
				}
			}
		}
		if digits {
			return s + ".0"
		}
	}
	// A pre-release (1.27rc1, 1.27beta2) is a release; devel and custom
	// build-info values are not.
	if validGoRelease("go" + s) {
		return s
	}
	return ""
}

func buildInfoSetting(bi *buildinfo.BuildInfo, key string) string {
	for _, setting := range bi.Settings {
		if setting.Key == key {
			return strings.TrimSpace(setting.Value)
		}
	}
	return ""
}

// resolveDistributionGoVersion applies E13.5's per-binary guards. A record
// contributes only when its build info was readable, its main module is the
// snapshot's or nested under it, its revision is a Git revision matching a
// known commit, its Go release is a Go release at or above the go directive,
// and (when the shipped surface is complete) it is a shipped root. A module
// root main package binds only as a fallback when no shipped-root binary
// exists. All contributing releases must agree.
func resolveDistributionGoVersion(scan DistributionScan, modulePath, commit, goDirective string, shipped *Shipped) distributionResolution {
	res := distributionResolution{Records: append([]BinaryRecord(nil), scan.Records...)}
	modulePath = strings.TrimSpace(modulePath)
	commit = strings.TrimSpace(commit)
	commitKnown := knownHexRevision(commit)
	surfaceComplete := shipped != nil && shipped.Complete
	minimum := goLanguageVersion(goDirective)
	versions := map[string]bool{}
	contributing := 0
	passing := make([]int, 0, len(res.Records))
	rootMainFallback := make([]int, 0, len(res.Records))
	shippedRootBound := false
	hasBound := false
	for i := range res.Records {
		rec := &res.Records[i]
		if rec.Error != "" {
			continue
		}
		release := binaryGoRelease(rec.GoVersion)
		revision := strings.TrimSpace(rec.Revision)
		revisionIssue := ""
		if revision != "" && commitKnown {
			switch {
			case !validGitRevision(revision):
				revisionIssue = fmt.Sprintf("revision %s is not a Git revision", revision)
			case !revisionMatches(commit, revision):
				revisionIssue = fmt.Sprintf("revision %s is not the snapshot commit %s", revision, commit)
			}
		}
		if revisionIssue != "" {
			res.OpenQuestions = appendOpenQuestion(res.OpenQuestions,
				fmt.Sprintf("the supplied binary %s was built from revision %s, not the snapshot's %s",
					rec.Member, rec.Revision, commit))
		}
		switch {
		case release == "":
			rec.Error = fmt.Sprintf("go version %q is not a release", strings.TrimSpace(rec.GoVersion))
		case rec.MainPath != "":
			if modulePath == "" {
				rec.Error = fmt.Sprintf("main module %s is not the snapshot module", rec.MainPath)
			} else if rec.MainPath != modulePath && !strings.HasPrefix(rec.MainPath, modulePath+"/") {
				rec.Error = fmt.Sprintf("main module %s is not %s", rec.MainPath, modulePath)
			}
		}
		if rec.Error != "" {
			continue
		}
		if revisionIssue != "" {
			rec.Error = revisionIssue
			continue
		}
		if minimum != "" && version.Compare("go"+release, minimum) < 0 {
			rec.Error = fmt.Sprintf("go %s is below the go directive minimum %s", release, strings.TrimSpace(goDirective))
			continue
		}
		if surfaceComplete && rec.MainPath != "" {
			switch {
			case binaryInShippedRoot(rec.MainPath, modulePath, shipped.Roots):
				shippedRootBound = true
			case rec.MainPath == modulePath:
				// The snapshot has no root-main binary: prefer every shipped
				// root, and admit the root main only if none remains.
				rootMainFallback = append(rootMainFallback, i)
			default:
				rec.Error = fmt.Sprintf("main module %s is not a shipped root", rec.MainPath)
				continue
			}
		}
		rec.GoVersion = release
		switch {
		case revision != "" && commitKnown && revisionMatches(commit, revision):
			rec.Binding = binaryBindingRevision
		case rec.MainPath != "" && modulePath != "" && (rec.MainPath == modulePath || strings.HasPrefix(rec.MainPath, modulePath+"/")):
			rec.Binding = binaryBindingModule
		default:
			rec.Binding = binaryBindingNone
		}
		if rec.Binding != binaryBindingNone {
			hasBound = true
		}
		passing = append(passing, i)
	}
	// A main package at the module root is admitted only as a fallback: a
	// complete shipped surface whose records bind to a shipped root excludes
	// it as a same-module helper; with no such record it binds, with the
	// layout disagreement left as an open question.
	for _, i := range rootMainFallback {
		rec := &res.Records[i]
		if rec.Error != "" {
			continue
		}
		if shippedRootBound {
			rec.Error = fmt.Sprintf("main module %s is not a shipped root", rec.MainPath)
			continue
		}
		res.OpenQuestions = appendOpenQuestion(res.OpenQuestions,
			fmt.Sprintf("the binary %s has its main package at the module root, which the snapshot does not ship as a root; the built revision's layout may differ",
				rec.Member))
	}
	// A binary bound to the snapshot outranks an unbound component binary:
	// only bound records may decide the release when any exists.
	if hasBound {
		for _, i := range passing {
			rec := &res.Records[i]
			if rec.Binding == binaryBindingNone {
				rec.Error = binaryUnboundExclusion
			}
		}
	}
	for _, i := range passing {
		rec := &res.Records[i]
		if rec.Error != "" {
			continue
		}
		versions[rec.GoVersion] = true
		contributing++
	}

	var events []string
	for _, event := range scan.Events {
		// Java-archive skips stay in the scan events; only a bound hit
		// shortens the binary-contribution limitation.
		if distributionIsBoundEvent(event) {
			events = append(events, event)
		}
	}
	for i := range res.Records {
		if res.Records[i].Error != "" {
			events = append(events, fmt.Sprintf("excluded %s: %s", res.Records[i].Member, res.Records[i].Error))
		}
	}
	if contributing < len(res.Records) || distributionHasBoundEvent(scan.Events) {
		res.Limitation = fmt.Sprintf("%d of %d supplied binaries contributed", contributing, len(res.Records))
		if len(events) > 0 {
			res.Limitation += "; " + strings.Join(events, "; ")
		}
	}
	if len(versions) == 0 {
		return res
	}
	if len(versions) > 1 {
		releases := make([]string, 0, len(versions))
		for release := range versions {
			releases = append(releases, release)
		}
		sort.Strings(releases)
		disagreement := "the supplied binaries disagree on the Go release: " + strings.Join(releases, ", ")
		if res.Limitation == "" {
			res.Limitation = disagreement
		} else {
			res.Limitation = disagreement + "; " + res.Limitation
		}
		return res
	}
	for release := range versions {
		res.Fact = newBinaryToolchainFact(goDirective, release)
	}
	if !res.Fact.binary {
		// The guard above already rejected releases below the minimum; an
		// unexpected rejection leaves the next source in charge.
		res.Fact = toolchainFact{}
	}
	return res
}

// binaryInShippedRoot reports whether a binary's main package is one of the
// shipped main-package directories. The root package's shipped root is ".",
// which is the module path itself; a module-root main is not a shipped root
// unless "." is among the measured roots.
func binaryInShippedRoot(mainPath, modulePath string, roots []string) bool {
	if mainPath == "" || modulePath == "" {
		return false
	}
	for _, root := range roots {
		root = strings.Trim(strings.TrimSpace(root), "/")
		switch root {
		case "":
			continue
		case ".":
			if mainPath == modulePath {
				return true
			}
		default:
			if mainPath == modulePath+"/"+root {
				return true
			}
		}
	}
	return false
}

func knownHexRevision(commit string) bool {
	if len(commit) < 7 {
		return false
	}
	return hexRevision(commit)
}

// validGitRevision bounds a binary's vcs.revision: a Git revision is 7–40 hex
// characters. Anything else is a malformed stamp and never prefix-matches the
// case commit.
func validGitRevision(revision string) bool {
	return len(revision) >= 7 && len(revision) <= 40 && hexRevision(revision)
}

func hexRevision(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func revisionMatches(commit, revision string) bool {
	commit = strings.ToLower(strings.TrimSpace(commit))
	revision = strings.ToLower(strings.TrimSpace(revision))
	if !knownHexRevision(commit) || !validGitRevision(revision) {
		return false
	}
	if commit == revision {
		return true
	}
	if len(commit) >= 7 && strings.HasPrefix(revision, commit) {
		return true
	}
	if len(revision) >= 7 && strings.HasPrefix(commit, revision) {
		return true
	}
	return false
}

func joinDistributionMember(prefix, name string) string {
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimLeft(name, "/")
	if prefix == "" {
		return name
	}
	return strings.TrimSuffix(prefix, "/") + "/" + name
}

// distributionJavaClass reports the extension Java class files carry; they are
// never Go binaries and are skipped before any probe.
func distributionJavaClass(name string) bool {
	return strings.EqualFold(path.Ext(name), ".class")
}

// distributionJavaArchive reports the archive extensions whose contents are
// application classes, not a Go distribution. They are counted and reported
// once, never entered.
func distributionJavaArchive(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".jar", ".war", ".ear", ".apk", ".aab":
		return true
	default:
		return false
	}
}

func identityOr(identity, fallback string) string {
	if identity != "" {
		return identity
	}
	return fallback
}

// distributionHasBoundEvent reports whether the scan recorded a bound hit.
// Java-archive skip events are informational and alone do not shorten the
// binary-contribution limitation.
func distributionHasBoundEvent(events []string) bool {
	for _, event := range events {
		if distributionIsBoundEvent(event) {
			return true
		}
	}
	return false
}

func distributionIsBoundEvent(event string) bool {
	return strings.HasPrefix(event, "distribution bound: ")
}

func distributionBytes(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return fmt.Sprintf("%d GiB", n>>30)
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	default:
		return fmt.Sprintf("%d B", n)
	}
}
