package goanalysis

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/module"
)

// operationArchiveBudget is the shared allowance for one bounded archive
// verification. RemainingBytes counts inflated member bytes and RemainingFiles
// counts admitted regular members. Callers share one budget across every
// archive that may contribute to the same attachment.
type operationArchiveBudget struct {
	RemainingBytes int64
	RemainingFiles int
}

// operationArchiveFile is one authenticated regular member of a module zip.
// Path is canonical and module-relative; Bytes are the exact inflated bytes.
type operationArchiveFile struct {
	Path   string // canonical module-relative path
	Bytes  []byte
	SHA256 [32]byte
}

// verifyOperationModuleZip authenticates the complete member tree of one
// module zip against an independently obtained h1 checksum.
//
// The coordinate must be canonical, every member must live under the exact
// unescaped "<path>@<version>/" prefix, and only canonical regular files are
// admitted. Directory entries, symlinks and other special members, duplicate
// or case-folding-equal paths, file/directory collisions, traversal, and
// nested or case-variant go.mod files are rejected structurally. Every member
// is read through EOF under the caller's context and the shared budget; the
// checksum is derived from the sorted full member names and content hashes,
// exactly matching Go's h1 rule. No partial tree is returned on any failure.
func verifyOperationModuleZip(
	ctx context.Context,
	coord module.Version,
	raw []byte,
	wantH1 string,
	budget *operationArchiveBudget,
) ([]operationArchiveFile, error) {
	if ctx == nil {
		return nil, fmt.Errorf("module archive verification requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("verify module archive %s@%s: %w", coord.Path, coord.Version, err)
	}
	if budget == nil {
		return nil, fmt.Errorf("module archive verification requires a budget")
	}
	if budget.RemainingBytes < 0 || budget.RemainingFiles < 0 {
		return nil, fmt.Errorf("module archive budget must not be negative")
	}
	if err := checkOperationArchiveCoordinate(coord); err != nil {
		return nil, err
	}
	wantSum, err := decodeOperationArchiveH1(wantH1)
	if err != nil {
		return nil, fmt.Errorf("module archive %s@%s: %w", coord.Path, coord.Version, err)
	}

	prefix := coord.Path + "@" + coord.Version + "/"
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode module archive %s@%s: %w", coord.Path, coord.Version, err)
	}
	if len(zr.File) == 0 {
		return nil, fmt.Errorf("module archive %s@%s contains no members", coord.Path, coord.Version)
	}
	if len(zr.File) > budget.RemainingFiles {
		return nil, fmt.Errorf(
			"module archive %s@%s exceeds the remaining file budget: %d members, %d remaining",
			coord.Path, coord.Version, len(zr.File), budget.RemainingFiles)
	}

	type archiveMember struct {
		file *zip.File
		rel  string
		size int64
	}
	members := make([]archiveMember, 0, len(zr.File))
	collisions := operationArchiveCollisionIndex{}
	var declaredBytes int64
	for _, zf := range zr.File {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("verify module archive %s@%s: %w", coord.Path, coord.Version, err)
		}
		name := zf.Name
		if !strings.HasPrefix(name, prefix) {
			return nil, fmt.Errorf("module archive member %q has the wrong coordinate prefix %q", name, prefix)
		}
		rel := strings.TrimPrefix(name, prefix)
		if rel == "" {
			return nil, fmt.Errorf("module archive member %q has an empty module-relative path", name)
		}
		if strings.HasSuffix(rel, "/") || zf.FileInfo().IsDir() {
			return nil, fmt.Errorf("module archive member %q is an explicit directory entry", name)
		}
		if path.Clean(rel) != rel || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\\x00") {
			return nil, fmt.Errorf("module archive member %q is not a canonical module-relative path", name)
		}
		if err := module.CheckFilePath(rel); err != nil {
			return nil, fmt.Errorf("module archive member %q is not a valid module file path: %w", name, err)
		}
		if base := path.Base(rel); strings.EqualFold(base, "go.mod") && rel != "go.mod" {
			return nil, fmt.Errorf("module archive member %q is a nested or case-variant go.mod", name)
		}
		if !zf.Mode().IsRegular() {
			return nil, fmt.Errorf("module archive member %q is not a regular file", name)
		}
		if err := collisions.check(rel); err != nil {
			return nil, fmt.Errorf("module archive member %q: %w", name, err)
		}
		if zf.UncompressedSize64 > uint64(math.MaxInt64-1) {
			return nil, fmt.Errorf("module archive member %q declares an unrepresentable size", name)
		}
		size := int64(zf.UncompressedSize64)
		if size > budget.RemainingBytes-declaredBytes {
			return nil, fmt.Errorf(
				"module archive %s@%s exceeds the remaining expansion budget: member %q declares %d bytes, %d remaining",
				coord.Path, coord.Version, rel, size, budget.RemainingBytes-declaredBytes)
		}
		declaredBytes += size
		members = append(members, archiveMember{file: zf, rel: rel, size: size})
	}

	files := make([]operationArchiveFile, 0, len(members))
	remainingBytes := budget.RemainingBytes
	remainingFiles := budget.RemainingFiles
	for _, m := range members {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("verify module archive %s@%s: %w", coord.Path, coord.Version, err)
		}
		if remainingFiles < 1 {
			return nil, fmt.Errorf("module archive %s@%s exceeds the remaining file budget", coord.Path, coord.Version)
		}
		if m.size > remainingBytes {
			return nil, fmt.Errorf("module archive %s@%s exceeds the remaining expansion budget", coord.Path, coord.Version)
		}
		r, err := m.file.Open()
		if err != nil {
			return nil, fmt.Errorf("open module archive member %q: %w", m.file.Name, err)
		}
		content, readErr := io.ReadAll(&io.LimitedReader{
			R: operationArchiveContextReader{ctx: ctx, r: r},
			N: m.size + 1,
		})
		closeErr := r.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read module archive member %q: %w", m.file.Name, readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("read module archive member %q: %w", m.file.Name, closeErr)
		}
		if int64(len(content)) != m.size {
			return nil, fmt.Errorf(
				"module archive member %q declares %d bytes but read %d",
				m.file.Name, m.size, len(content))
		}
		remainingBytes -= m.size
		remainingFiles--
		files = append(files, operationArchiveFile{
			Path:   m.rel,
			Bytes:  content,
			SHA256: sha256.Sum256(content),
		})
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("verify module archive %s@%s: %w", coord.Path, coord.Version, err)
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%x  %s\n", f.SHA256[:], prefix+f.Path)
	}
	gotSum := h.Sum(nil)
	if !bytes.Equal(gotSum, wantSum) {
		return nil, fmt.Errorf(
			"module archive %s@%s checksum mismatch: got h1:%s, want %s",
			coord.Path, coord.Version, base64.StdEncoding.EncodeToString(gotSum), wantH1)
	}

	budget.RemainingBytes = remainingBytes
	budget.RemainingFiles = remainingFiles
	return files, nil
}

// checkOperationArchiveCoordinate accepts only a canonical module coordinate,
// including a canonical version whose major suffix matches the module path.
func checkOperationArchiveCoordinate(coord module.Version) error {
	if coord.Path == "" || coord.Version == "" {
		return fmt.Errorf("module archive requires an exact path and version coordinate")
	}
	if err := module.Check(coord.Path, coord.Version); err != nil {
		return fmt.Errorf("module archive coordinate %s@%s is invalid: %w", coord.Path, coord.Version, err)
	}
	if canonical := module.CanonicalVersion(coord.Version); canonical != coord.Version {
		return fmt.Errorf("module archive version %q is not canonical (canonical form is %q)", coord.Version, canonical)
	}
	return nil
}

// decodeOperationArchiveH1 accepts only the canonical "h1:" form of a SHA-256
// directory checksum. A transported digest or a recomputed receipt hash can
// never stand in for the independently recorded line.
func decodeOperationArchiveH1(want string) ([]byte, error) {
	if !strings.HasPrefix(want, "h1:") {
		return nil, fmt.Errorf("expected an h1: module archive checksum")
	}
	sum, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(want, "h1:"))
	if err != nil {
		return nil, fmt.Errorf("module archive checksum is not valid base64: %w", err)
	}
	if len(sum) != sha256.Size {
		return nil, fmt.Errorf("module archive checksum has %d bytes, want %d", len(sum), sha256.Size)
	}
	if canonical := "h1:" + base64.StdEncoding.EncodeToString(sum); canonical != want {
		return nil, fmt.Errorf("module archive checksum is not canonical")
	}
	return sum, nil
}

// OperationModuleArchiveHasRootGoMod reports whether a raw module ZIP contains
// the exact module-root go.mod member. Capture uses it to choose the versioned
// legacy archive case; verification still authenticates the complete tree and
// refuses nested or case-variant go.mod members.
func OperationModuleArchiveHasRootGoMod(coord module.Version, raw []byte) (bool, error) {
	if err := checkOperationArchiveCoordinate(coord); err != nil {
		return false, err
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return false, fmt.Errorf("decode module archive %s@%s: %w", coord.Path, coord.Version, err)
	}
	prefix := coord.Path + "@" + coord.Version + "/"
	for _, zf := range zr.File {
		if zf.Name == prefix+"go.mod" {
			return true, nil
		}
	}
	return false, nil
}

// A member path is folded and indexed once per component. These bounds keep
// the index work linear in the path length while staying far above real
// module trees.
const (
	operationArchiveMaxMemberPathBytes = 4 << 10
	operationArchiveMaxMemberDepth     = 64
)

// operationArchiveCollisionIndex is a component trie keyed by case-folded
// components. Each component is folded and stored once, so the index is
// linear in the member path length and shares common prefixes.
type operationArchiveCollisionIndex struct {
	root operationArchiveCollisionNode
}

type operationArchiveCollisionNode struct {
	parent    *operationArchiveCollisionNode
	component string
	file      bool
	dir       bool
	children  map[string]*operationArchiveCollisionNode
}

// check mirrors the module zip path rules: no two members may be equal under
// case folding, the same path may not be both a file and a directory, and a
// file may not also be a parent of another file. Every ancestor is inserted
// in one forward pass, so each component is folded exactly once.
func (idx *operationArchiveCollisionIndex) check(p string) error {
	if len(p) > operationArchiveMaxMemberPathBytes {
		return fmt.Errorf("path exceeds the %d-byte member path bound", operationArchiveMaxMemberPathBytes)
	}
	components := strings.Split(p, "/")
	if len(components) > operationArchiveMaxMemberDepth {
		return fmt.Errorf("path exceeds the %d-component member depth bound", operationArchiveMaxMemberDepth)
	}
	node := &idx.root
	offset := 0
	for i, component := range components {
		last := i == len(components)-1
		prefix := p[:offset+len(component)]
		fold := operationArchiveFold(component)
		child := node.children[fold]
		if child == nil {
			if node.children == nil {
				node.children = make(map[string]*operationArchiveCollisionNode)
			}
			child = &operationArchiveCollisionNode{
				parent:    node,
				component: strings.Clone(component),
			}
			node.children[fold] = child
		} else if child.component != component {
			return fmt.Errorf("case-insensitive path collision: %q and %q", child.originalPath(), prefix)
		}
		if last {
			switch {
			case child.file:
				return fmt.Errorf("duplicate file path %q", p)
			case child.dir:
				return fmt.Errorf("path %q is both a file and a directory", p)
			default:
				child.file = true
			}
		} else {
			if child.file {
				return fmt.Errorf("path %q is both a file and a directory", prefix)
			}
			child.dir = true
		}
		node = child
		offset += len(component) + 1
	}
	return nil
}

// originalPath reconstructs the first spelling that reached this node; it is
// used only when reporting a collision.
func (n *operationArchiveCollisionNode) originalPath() string {
	var parts []string
	for current := n; current != nil && current.parent != nil; current = current.parent {
		parts = append(parts, current.component)
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, "/")
}

// operationArchiveFold derives a key that is equal for paths equal under
// Unicode simple case folding: the minimum rune of each simple-fold orbit,
// with A-Z folded to a-z so the ASCII fast path stays compatible.
func operationArchiveFold(s string) string {
	for i := range len(s) {
		c := s[i]
		if c >= utf8.RuneSelf || 'A' <= c && c <= 'Z' {
			return operationArchiveFoldSlow(s)
		}
	}
	return s
}

func operationArchiveFoldSlow(s string) string {
	var b strings.Builder
	for _, r := range s {
		lo := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < lo {
				lo = next
			}
		}
		if 'A' <= lo && lo <= 'Z' {
			lo += 'a' - 'A'
		}
		b.WriteRune(lo)
	}
	return b.String()
}

// operationArchiveContextReader checks cancellation before every underlying
// read so a canceled verification stops during inflation, not after it.
type operationArchiveContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c operationArchiveContextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// OperationModuleArchiveLimits is the live allowance for one authenticated
// module archive. Every field is mandatory; a zero value is never unlimited.
// It is deliberately separate from the legacy 88 KiB attachment bound.
type OperationModuleArchiveLimits struct {
	MaxRawBytes      int64
	MaxInflatedBytes int64
	MaxFiles         int
}

func (l OperationModuleArchiveLimits) validate() error {
	if l.MaxRawBytes <= 0 {
		return fmt.Errorf("module archive raw byte limit must be positive")
	}
	if l.MaxInflatedBytes <= 0 {
		return fmt.Errorf("module archive inflation limit must be positive")
	}
	if l.MaxFiles <= 0 {
		return fmt.Errorf("module archive file limit must be positive")
	}
	return nil
}

// OperationModuleArchiveFile is one authenticated module-relative member.
// Only the normalized path, content digest and size leave the parser; member
// bytes never do.
type OperationModuleArchiveFile struct {
	Path   string
	Digest string
	Size   int64
}

// OperationModuleArchiveVerification is the complete authenticated member
// identity of one module ZIP. It carries no bytes and no selection claim.
type OperationModuleArchiveVerification struct {
	Files         []OperationModuleArchiveFile
	InflatedBytes int64
}

// VerifyOperationModuleArchive authenticates one module ZIP against an
// independently obtained h1 checksum with an explicit live allowance. It
// reuses the hardened parser and checksum logic of the legacy capture path
// without inheriting its 88 KiB attachment bound.
func VerifyOperationModuleArchive(
	ctx context.Context,
	coord module.Version,
	raw []byte,
	wantH1 string,
	limits OperationModuleArchiveLimits,
) (OperationModuleArchiveVerification, error) {
	if err := limits.validate(); err != nil {
		return OperationModuleArchiveVerification{}, err
	}
	if int64(len(raw)) > limits.MaxRawBytes {
		return OperationModuleArchiveVerification{}, fmt.Errorf(
			"module archive %s@%s raw size %d exceeds the %d-byte live allowance",
			coord.Path, coord.Version, len(raw), limits.MaxRawBytes)
	}
	budget := &operationArchiveBudget{
		RemainingBytes: limits.MaxInflatedBytes,
		RemainingFiles: limits.MaxFiles,
	}
	files, err := verifyOperationModuleZip(ctx, coord, raw, wantH1, budget)
	if err != nil {
		return OperationModuleArchiveVerification{}, err
	}
	out := OperationModuleArchiveVerification{
		Files:         make([]OperationModuleArchiveFile, 0, len(files)),
		InflatedBytes: limits.MaxInflatedBytes - budget.RemainingBytes,
	}
	for _, file := range files {
		out.Files = append(out.Files, OperationModuleArchiveFile{
			Path:   file.Path,
			Digest: hex.EncodeToString(file.SHA256[:]),
			Size:   int64(len(file.Bytes)),
		})
	}
	return out, nil
}
