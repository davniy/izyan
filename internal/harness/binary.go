package harness

import (
	"archive/zip"
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/davniy/izyan/internal/domain"
)

const (
	artifactMaxDepth       = 6
	artifactMaxMembers     = 25000
	artifactMaxTotalBytes  = int64(4) << 30
	artifactMaxMemberBytes = int64(512) << 20
)

// BinaryDep records one module dependency compiled into a Go binary.
type BinaryDep struct {
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
	Replace string `json:"replace,omitempty"`
}

// BinaryRecord holds deterministic build metadata read via debug/buildinfo
// from a shipped Go executable (standalone file, directory, or ZIP distribution).
type BinaryRecord struct {
	Member      string      `json:"member"`
	GoVersion   string      `json:"go_version,omitempty"`
	MainPath    string      `json:"main_path,omitempty"`
	MainModule  string      `json:"main_module,omitempty"`
	GOOS        string      `json:"goos,omitempty"`
	GOARCH      string      `json:"goarch,omitempty"`
	CGOEnabled  *bool       `json:"cgo_enabled,omitempty"`
	BuildTags   []string    `json:"build_tags,omitempty"`
	Stripped    bool        `json:"stripped,omitempty"`
	VCSRevision string      `json:"vcs_revision,omitempty"`
	VCSModified *bool       `json:"vcs_modified,omitempty"`
	Deps        []BinaryDep `json:"deps,omitempty"`
}

// DepVersion returns the compiled version of modPath in this binary, if linked.
func (b BinaryRecord) DepVersion(modPath string) (string, bool) {
	modPath = strings.TrimSpace(modPath)
	if modPath == "" {
		return "", false
	}
	if b.MainModule != "" && b.MainModule == modPath {
		return "(main)", true
	}
	for _, d := range b.Deps {
		if d.Path == modPath {
			return d.Version, true
		}
	}
	return "", false
}

// ArtifactInspection summarizes all Go binaries discovered in a binary file,
// directory, or ZIP distribution archive.
type ArtifactInspection struct {
	SourcePath string         `json:"source_path"`
	Binaries   []BinaryRecord `json:"binaries,omitempty"`
	Truncated  bool           `json:"truncated,omitempty"`
	Warnings   []string       `json:"warnings,omitempty"`
}

// InspectArtifact inspects a single Go binary, a directory, or a ZIP archive
// (including nested ZIPs) using Go's stdlib debug/buildinfo.
func InspectArtifact(artifactPath string) (*ArtifactInspection, error) {
	p := strings.TrimSpace(artifactPath)
	if p == "" {
		return nil, errors.New("harness artifact: path is empty")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return nil, fmt.Errorf("harness artifact: resolve %q: %w", p, err)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("harness artifact: stat %q: %w", abs, err)
	}

	out := &ArtifactInspection{SourcePath: abs}
	if st.IsDir() {
		w := &artifactWalker{out: out}
		err = filepath.WalkDir(abs, func(curr string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("walk %s: %v", curr, wErr))
				out.Truncated = true
				return nil
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, rErr := filepath.Rel(abs, curr)
			if rErr != nil {
				rel = filepath.Base(curr)
			}
			rel = filepath.ToSlash(rel)
			info, iErr := d.Info()
			if iErr != nil {
				return nil
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			if isZipName(rel) && !isJavaArchive(rel) {
				if err := w.walkZipFile(curr, rel, 1); err != nil {
					out.Warnings = append(out.Warnings, fmt.Sprintf("zip %s: %v", rel, err))
					out.Truncated = true
				}
				return nil
			}
			if rec, ok := inspectRegularBinary(curr, rel); ok {
				out.Binaries = append(out.Binaries, rec)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		sortBinaries(out.Binaries)
		return out, nil
	}

	// Single file: check if ZIP archive or Go executable.
	if isZipFile(abs) && !isJavaArchive(abs) {
		w := &artifactWalker{out: out}
		if err := w.walkZipFile(abs, "", 1); err != nil {
			return nil, fmt.Errorf("harness artifact: read zip %s: %w", abs, err)
		}
		sortBinaries(out.Binaries)
		return out, nil
	}

	rec, ok := inspectRegularBinary(abs, filepath.Base(abs))
	if !ok {
		return nil, fmt.Errorf("harness artifact: %s is neither a Go binary with buildinfo nor a ZIP archive", abs)
	}
	out.Binaries = []BinaryRecord{rec}
	return out, nil
}

// ExtractBinary materializes the named Go binary member from artifactPath into
// dstDir and returns its local file path. For a direct standalone binary,
// artifactPath is returned without copying.
func ExtractBinary(artifactPath, member, dstDir string) (string, error) {
	abs, err := filepath.Abs(strings.TrimSpace(artifactPath))
	if err != nil {
		return "", err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !st.IsDir() && !isZipFile(abs) {
		return abs, nil
	}
	if st.IsDir() {
		parts := strings.Split(member, "::")
		first := filepath.Join(abs, filepath.FromSlash(parts[0]))
		if len(parts) == 1 {
			return first, nil
		}
		return extractFromZipChain(first, parts[1:], dstDir)
	}
	parts := strings.Split(member, "::")
	return extractFromZipChain(abs, parts, dstDir)
}

func extractFromZipChain(zipPath string, chain []string, dstDir string) (string, error) {
	if len(chain) == 0 {
		return "", errors.New("harness artifact: empty zip member chain")
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = zr.Close() }()
	return extractFromZipReader(&zr.Reader, chain, dstDir)
}

func extractFromZipReader(zr *zip.Reader, chain []string, dstDir string) (string, error) {
	want := path.Clean(strings.TrimPrefix(chain[0], "/"))
	var match *zip.File
	for _, f := range zr.File {
		if path.Clean(strings.TrimPrefix(f.Name, "/")) == want {
			match = f
			break
		}
	}
	if match == nil {
		return "", fmt.Errorf("harness artifact: member %q not found in archive", want)
	}
	if len(chain) == 1 {
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			return "", err
		}
		base := filepath.Base(want)
		if base == "" || base == "." || base == "/" {
			base = "binary"
		}
		dst := filepath.Join(dstDir, base)
		rc, err := match.Open()
		if err != nil {
			return "", err
		}
		defer func() { _ = rc.Close() }()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return "", err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, artifactMaxMemberBytes+1))
		closeErr := out.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		return dst, nil
	}

	// Nested zip: spool to a temp file inside dstDir so we don't hold gigabytes in RAM.
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dstDir, "nested-*.zip")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	rc, err := match.Open()
	if err != nil {
		_ = tmp.Close()
		return "", err
	}
	_, copyErr := io.Copy(tmp, io.LimitReader(rc, artifactMaxTotalBytes))
	_ = rc.Close()
	if closeErr := tmp.Close(); copyErr != nil || closeErr != nil {
		if copyErr != nil {
			return "", copyErr
		}
		return "", closeErr
	}
	return extractFromZipChain(tmpPath, chain[1:], dstDir)
}

type artifactWalker struct {
	out        *ArtifactInspection
	members    int
	totalBytes int64
}

func (w *artifactWalker) walkZipFile(zipPath, prefix string, depth int) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	return w.walkZipReader(&zr.Reader, prefix, depth)
}

func (w *artifactWalker) walkZipReader(zr *zip.Reader, prefix string, depth int) error {
	if depth > artifactMaxDepth {
		w.out.Truncated = true
		w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("archive depth limit (%d) reached at %s", artifactMaxDepth, prefix))
		return nil
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		w.members++
		if w.members > artifactMaxMembers {
			w.out.Truncated = true
			w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("archive member limit (%d) reached", artifactMaxMembers))
			return nil
		}
		cleanName := path.Clean(strings.TrimPrefix(f.Name, "/"))
		if cleanName == "." || strings.HasPrefix(cleanName, "../") {
			continue
		}
		memberLabel := cleanName
		if prefix != "" {
			memberLabel = prefix + "::" + cleanName
		}
		if isJavaArchive(cleanName) {
			continue
		}
		if isZipName(cleanName) {
			// Nested archive: stream to temp file and recurse.
			size := int64(f.UncompressedSize64)
			if w.totalBytes+size > artifactMaxTotalBytes {
				w.out.Truncated = true
				w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("archive byte limit reached before %s", memberLabel))
				return nil
			}
			tmp, err := os.CreateTemp("", "izyan-nested-*.zip")
			if err != nil {
				w.out.Truncated = true
				w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("temp file for %s: %v", memberLabel, err))
				continue
			}
			tmpPath := tmp.Name()
			rc, err := f.Open()
			if err != nil {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
				w.out.Truncated = true
				w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("open %s: %v", memberLabel, err))
				continue
			}
			n, copyErr := io.Copy(tmp, io.LimitReader(rc, artifactMaxTotalBytes-w.totalBytes+1))
			_ = rc.Close()
			_ = tmp.Close()
			w.totalBytes += n
			if copyErr != nil {
				_ = os.Remove(tmpPath)
				w.out.Truncated = true
				w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("extract %s: %v", memberLabel, copyErr))
				continue
			}
			if err := w.walkZipFile(tmpPath, memberLabel, depth+1); err != nil {
				w.out.Truncated = true
				w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("nested zip %s: %v", memberLabel, err))
			}
			_ = os.Remove(tmpPath)
			continue
		}

		// Quick magic-byte probe so we only read executable binaries (ELF/Mach-O/PE).
		if f.UncompressedSize64 < 64 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		var magic [4]byte
		n, _ := io.ReadFull(rc, magic[:])
		if n < 4 || !isExecutableMagic(magic[:]) {
			_ = rc.Close()
			continue
		}
		if int64(f.UncompressedSize64) > artifactMaxMemberBytes {
			_ = rc.Close()
			w.out.Truncated = true
			w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("binary %s exceeds max member size (%d bytes)", memberLabel, artifactMaxMemberBytes))
			continue
		}
		if w.totalBytes+int64(f.UncompressedSize64) > artifactMaxTotalBytes {
			_ = rc.Close()
			w.out.Truncated = true
			w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("archive byte limit reached before %s", memberLabel))
			return nil
		}

		// Spool executable to a temp file so debug/buildinfo can use io.ReaderAt without huge RAM.
		tmp, err := os.CreateTemp("", "izyan-bin-*")
		if err != nil {
			_ = rc.Close()
			w.out.Truncated = true
			w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("temp binary %s: %v", memberLabel, err))
			continue
		}
		tmpPath := tmp.Name()
		_, wErr1 := tmp.Write(magic[:n])
		copied, wErr2 := io.Copy(tmp, io.LimitReader(rc, artifactMaxMemberBytes))
		_ = rc.Close()
		_ = tmp.Close()
		w.totalBytes += int64(n) + copied
		if wErr1 != nil || wErr2 != nil {
			_ = os.Remove(tmpPath)
			w.out.Truncated = true
			w.out.Warnings = append(w.out.Warnings, fmt.Sprintf("read binary %s: %v", memberLabel, firstErr(wErr1, wErr2)))
			continue
		}
		if bi, biErr := buildinfo.ReadFile(tmpPath); biErr == nil && bi != nil {
			rec := recordFromBuildInfo(memberLabel, bi)
			if !rec.Stripped && isBinarySymbolTableStripped(tmpPath) {
				rec.Stripped = true
			}
			w.out.Binaries = append(w.out.Binaries, rec)
		}
		_ = os.Remove(tmpPath)
	}
	return nil
}

func inspectRegularBinary(filePath, member string) (BinaryRecord, bool) {
	f, err := os.Open(filePath)
	if err != nil {
		return BinaryRecord{}, false
	}
	var magic [4]byte
	n, _ := io.ReadFull(f, magic[:])
	_ = f.Close()
	if n < 4 || !isExecutableMagic(magic[:]) {
		return BinaryRecord{}, false
	}
	bi, err := buildinfo.ReadFile(filePath)
	if err != nil || bi == nil {
		return BinaryRecord{}, false
	}
	rec := recordFromBuildInfo(member, bi)
	if !rec.Stripped && isBinarySymbolTableStripped(filePath) {
		rec.Stripped = true
	}
	return rec, true
}

func recordFromBuildInfo(member string, bi *buildinfo.BuildInfo) BinaryRecord {
	rec := BinaryRecord{
		Member:     member,
		GoVersion:  strings.TrimSpace(bi.GoVersion),
		MainPath:   strings.TrimSpace(bi.Path),
		MainModule: strings.TrimSpace(bi.Main.Path),
	}
	for _, s := range bi.Settings {
		k := strings.TrimSpace(s.Key)
		v := strings.TrimSpace(s.Value)
		switch k {
		case "GOOS":
			rec.GOOS = v
		case "GOARCH":
			rec.GOARCH = v
		case "CGO_ENABLED":
			b := v == "1" || strings.EqualFold(v, "true")
			rec.CGOEnabled = &b
		case "-tags":
			rec.BuildTags = splitBuildTags(v)
		case "-ldflags":
			if hasStripLDFlag(v) {
				rec.Stripped = true
			}
		case "vcs.revision":
			rec.VCSRevision = v
		case "vcs.modified":
			b := strings.EqualFold(v, "true")
			rec.VCSModified = &b
		}
	}
	for _, dep := range bi.Deps {
		if dep == nil || strings.TrimSpace(dep.Path) == "" {
			continue
		}
		d := BinaryDep{
			Path:    strings.TrimSpace(dep.Path),
			Version: strings.TrimSpace(dep.Version),
		}
		if dep.Replace != nil {
			rp := strings.TrimSpace(dep.Replace.Path)
			rv := strings.TrimSpace(dep.Replace.Version)
			if rv != "" {
				d.Version = rv
			}
			if rp != "" && !isLocalPath(rp) {
				if rv != "" {
					d.Replace = rp + "@" + rv
				} else {
					d.Replace = rp
				}
			} else if rp != "" {
				d.Replace = "local-replacement"
			}
		}
		rec.Deps = append(rec.Deps, d)
	}
	sort.Slice(rec.Deps, func(i, j int) bool {
		return rec.Deps[i].Path < rec.Deps[j].Path
	})
	return rec
}

func splitBuildTags(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	var out []string
	seen := map[string]bool{}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// hasStripLDFlag reports whether a Go -ldflags build setting contains the
// linker symbol-stripping flag (-s). Stripped Go binaries lack the symbol
// table needed for accurate symbol-level binary govulncheck.
func hasStripLDFlag(raw string) bool {
	// Walk whitespace-separated tokens while skipping single/double quoted args
	// (e.g. -X 'pkg.Ver=1.0 -s') so string values do not trigger false positives.
	var quote byte
	var tok strings.Builder
	flush := func() bool {
		t := tok.String()
		tok.Reset()
		return t == "-s" || t == "--s"
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			if flush() {
				return true
			}
			continue
		}
		tok.WriteByte(c)
	}
	return flush()
}

// isBinarySymbolTableStripped inspects an ELF, Mach-O, or PE executable on disk
// and reports whether its Go symbol table was stripped (e.g. via `-ldflags -s`
// or post-build `strip`).
func isBinarySymbolTableStripped(filePath string) bool {
	if ef, err := elf.Open(filePath); err == nil {
		defer func() { _ = ef.Close() }()
		syms, sErr := ef.Symbols()
		return sErr != nil || len(syms) == 0
	}
	if mf, err := macho.Open(filePath); err == nil {
		defer func() { _ = mf.Close() }()
		if mf.Symtab == nil || len(mf.Symtab.Syms) == 0 {
			return true
		}
		for _, sym := range mf.Symtab.Syms {
			if strings.HasPrefix(sym.Name, "runtime.") || strings.HasPrefix(sym.Name, "_runtime.") {
				return false
			}
		}
		return true
	}
	if pf, err := pe.Open(filePath); err == nil {
		defer func() { _ = pf.Close() }()
		return len(pf.Symbols) == 0
	}
	return false
}

func isExecutableMagic(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	// ELF (\x7fELF)
	if bytes.Equal(b[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return true
	}
	// PE (MZ)
	if b[0] == 'M' && b[1] == 'Z' {
		return true
	}
	// Mach-O 32/64 & universal fat binaries
	switch {
	case bytes.Equal(b[:4], []byte{0xfe, 0xed, 0xfa, 0xce}),
		bytes.Equal(b[:4], []byte{0xce, 0xfa, 0xed, 0xfe}),
		bytes.Equal(b[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}),
		bytes.Equal(b[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}),
		bytes.Equal(b[:4], []byte{0xca, 0xfe, 0xba, 0xbe}),
		bytes.Equal(b[:4], []byte{0xbe, 0xba, 0xfe, 0xca}):
		return true
	}
	return false
}

func isZipName(name string) bool {
	return strings.EqualFold(filepath.Ext(name), ".zip")
}

func isJavaArchive(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".jar", ".war", ".ear", ".jmod":
		return true
	default:
		return false
	}
}

func isZipFile(filePath string) bool {
	f, err := os.Open(filePath)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var hdr [4]byte
	n, _ := io.ReadFull(f, hdr[:])
	return n >= 4 && hdr[0] == 'P' && hdr[1] == 'K' && (hdr[2] == 3 || hdr[2] == 5 || hdr[2] == 7)
}

func isLocalPath(p string) bool {
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) ||
		strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") ||
		strings.HasPrefix(p, `.\`) || strings.HasPrefix(p, `..\`) {
		return true
	}
	if len(p) >= 2 && p[1] == ':' {
		return true
	}
	return strings.Contains(p, `\`)
}

func sortBinaries(bins []BinaryRecord) {
	sort.Slice(bins, func(i, j int) bool {
		return bins[i].Member < bins[j].Member
	})
}

func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// SelectMatchingBinaries returns binaries from insp that correspond to repoMainModule
// (or all discovered binaries when there is a single binary or none declares a main module).
func SelectMatchingBinaries(insp *ArtifactInspection, repoMainModule string) []BinaryRecord {
	if insp == nil || len(insp.Binaries) == 0 {
		return nil
	}
	if len(insp.Binaries) == 1 || strings.TrimSpace(repoMainModule) == "" {
		out := make([]BinaryRecord, len(insp.Binaries))
		copy(out, insp.Binaries)
		return out
	}
	mod := strings.TrimSpace(repoMainModule)
	var matched []BinaryRecord
	for _, b := range insp.Binaries {
		if b.MainModule == mod || b.MainPath == mod || strings.HasPrefix(b.MainPath, mod+"/") {
			matched = append(matched, b)
		}
	}
	if len(matched) > 0 {
		return matched
	}
	out := make([]BinaryRecord, len(insp.Binaries))
	copy(out, insp.Binaries)
	return out
}

// CheckBinaryModuleAbsence verifies deterministically via debug/buildinfo whether
// ALL shipped Go binaries in bins omit every affected non-stdlib module of vuln.
// Safety invariants:
//   - returns false if inspection was truncated or no binaries were found;
//   - returns false if any affected entry targets stdlib/toolchain (always linked);
//   - returns false if any binary has an empty Deps list (missing module metadata).
func CheckBinaryModuleAbsence(bins []BinaryRecord, truncated bool, vuln *domain.Vulnerability) (bool, string) {
	if truncated || len(bins) == 0 || vuln == nil {
		return false, ""
	}
	var affectedMods []string
	seen := map[string]bool{}
	addMod := func(m string) {
		m = strings.TrimSpace(m)
		if m == "" || seen[m] {
			return
		}
		seen[m] = true
		affectedMods = append(affectedMods, m)
	}
	if len(vuln.AffectedModules) > 0 {
		for _, am := range vuln.AffectedModules {
			addMod(am.Module)
		}
	} else {
		addMod(vuln.Module)
	}
	if len(affectedMods) == 0 {
		return false, ""
	}
	for _, m := range affectedMods {
		if !isThirdPartyModulePath(m) {
			// Stdlib/toolchain advisories cannot be closed by third-party Dep absence.
			return false, ""
		}
	}

	members := make([]string, 0, len(bins))
	for _, b := range bins {
		if len(b.Deps) == 0 {
			// Without embedded dependency metadata, absence cannot be proven.
			return false, ""
		}
		members = append(members, b.Member)
		for _, m := range affectedMods {
			if _, present := b.DepVersion(m); present {
				return false, ""
			}
		}
	}
	sort.Strings(affectedMods)
	return true, fmt.Sprintf(
		"affected module(s) %s not linked into shipped Go binary %s (verified via debug/buildinfo)",
		strings.Join(affectedMods, ", "),
		strings.Join(members, ", "),
	)
}
