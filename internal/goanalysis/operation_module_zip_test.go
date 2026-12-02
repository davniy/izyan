package goanalysis

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
)

const (
	operationZipTestModule      = "example.test/dependency"
	operationZipTestVersion     = "v1.2.3"
	operationZipTestPrefix      = operationZipTestModule + "@" + operationZipTestVersion + "/"
	operationZipTestBudgetBytes = int64(1 << 20)
	operationZipTestBudgetFiles = 64
)

type operationZipTestMember struct {
	name    string
	content string
	mode    fs.FileMode
}

func operationZipTestMembers() []operationZipTestMember {
	return []operationZipTestMember{
		{name: operationZipTestPrefix + "go.mod", content: "module example.test/dependency\n\ngo 1.23\n"},
		{name: operationZipTestPrefix + "dep.go", content: "package dependency\n\nfunc Selected() {}\n"},
		{name: operationZipTestPrefix + "nested/util.go", content: "package nested\n"},
		{name: operationZipTestPrefix + "README.md", content: "fixture readme\n"},
		{name: operationZipTestPrefix + "unused/extra.go", content: "package unused\n\nfunc Unselected() {}\n"},
	}
}

func operationZipTestBuild(t *testing.T, members []operationZipTestMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		h := &zip.FileHeader{Name: m.name, Method: zip.Deflate}
		if m.mode != 0 {
			h.SetMode(m.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatalf("create module zip member %q: %v", m.name, err)
		}
		if _, err := io.WriteString(w, m.content); err != nil {
			t.Fatalf("write module zip member %q: %v", m.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close module zip: %v", err)
	}
	return buf.Bytes()
}

// operationZipTestRawEntry writes a member whose declared uncompressed size
// does not match the stored bytes, which no regular writer will produce.
func operationZipTestRawEntry(t *testing.T, name string, declared uint64, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	h := &zip.FileHeader{
		Name:               name,
		Method:             zip.Store,
		CompressedSize64:   uint64(len(content)),
		UncompressedSize64: declared,
	}
	w, err := zw.CreateRaw(h)
	if err != nil {
		t.Fatalf("create raw module zip member %q: %v", name, err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatalf("write raw module zip member %q: %v", name, err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close raw module zip: %v", err)
	}
	return buf.Bytes()
}

func operationZipTestH1(t *testing.T, raw []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "module.zip")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write module zip for independent hashing: %v", err)
	}
	h1, err := dirhash.HashZip(p, dirhash.Hash1)
	if err != nil {
		t.Fatalf("hash module zip independently: %v", err)
	}
	return h1
}

func newOperationZipTestBudget() *operationArchiveBudget {
	return &operationArchiveBudget{
		RemainingBytes: operationZipTestBudgetBytes,
		RemainingFiles: operationZipTestBudgetFiles,
	}
}

func operationZipTestClone(members []operationZipTestMember) []operationZipTestMember {
	return append([]operationZipTestMember(nil), members...)
}

func operationZipTestFailure(t *testing.T, coord module.Version, raw []byte, wantH1 string, budget *operationArchiveBudget) error {
	t.Helper()
	if budget == nil {
		budget = newOperationZipTestBudget()
	}
	files, err := verifyOperationModuleZip(context.Background(), coord, raw, wantH1, budget)
	if err == nil {
		t.Fatalf("verifyOperationModuleZip succeeded with %d files; want error", len(files))
	}
	return err
}

// operationZipTestCancelAfter cancels on the Nth Err call, so a test can stop
// verification strictly inside member inflation rather than before it.
type operationZipTestCancelAfter struct {
	context.Context
	remaining int
}

func (c *operationZipTestCancelAfter) Err() error {
	if c.remaining <= 0 {
		return context.Canceled
	}
	c.remaining--
	return nil
}

func TestOperationModuleZip(t *testing.T) {
	coord := module.Version{Path: operationZipTestModule, Version: operationZipTestVersion}
	base := operationZipTestMembers()
	raw := operationZipTestBuild(t, base)
	wantH1 := operationZipTestH1(t, raw)

	t.Run("authenticates the complete tree", func(t *testing.T) {
		budget := newOperationZipTestBudget()
		files, err := verifyOperationModuleZip(context.Background(), coord, raw, wantH1, budget)
		if err != nil {
			t.Fatalf("verifyOperationModuleZip: %v", err)
		}
		if len(files) != len(base) {
			t.Fatalf("authenticated %d files, want %d", len(files), len(base))
		}
		expected := make(map[string]string, len(base))
		for _, m := range base {
			expected[strings.TrimPrefix(m.name, operationZipTestPrefix)] = m.content
		}
		var total int64
		for i, f := range files {
			if i > 0 && files[i-1].Path >= f.Path {
				t.Errorf("authenticated files are not sorted by path: %q then %q", files[i-1].Path, f.Path)
			}
			body, ok := expected[f.Path]
			if !ok {
				t.Errorf("unexpected authenticated file %q", f.Path)
				continue
			}
			if string(f.Bytes) != body {
				t.Errorf("authenticated file %q has bytes %q, want %q", f.Path, f.Bytes, body)
			}
			if sum := sha256.Sum256([]byte(body)); f.SHA256 != sum {
				t.Errorf("authenticated file %q has digest %x, want %x", f.Path, f.SHA256, sum)
			}
			delete(expected, f.Path)
			total += int64(len(f.Bytes))
		}
		for path := range expected {
			t.Errorf("complete authenticated tree is missing %q", path)
		}
		if budget.RemainingFiles != operationZipTestBudgetFiles-len(base) {
			t.Errorf("remaining file budget is %d, want %d", budget.RemainingFiles, operationZipTestBudgetFiles-len(base))
		}
		if budget.RemainingBytes != operationZipTestBudgetBytes-total {
			t.Errorf("remaining byte budget is %d, want %d", budget.RemainingBytes, operationZipTestBudgetBytes-total)
		}
	})

	t.Run("unselected member content change fails authentication", func(t *testing.T) {
		changed := operationZipTestClone(base)
		for i := range changed {
			if changed[i].name == operationZipTestPrefix+"README.md" {
				changed[i].content = "tampered readme\n"
			}
		}
		tampered := operationZipTestBuild(t, changed)
		if got := operationZipTestH1(t, tampered); got == wantH1 {
			t.Fatal("independent h1 did not change with the unselected member content")
		}
		err := operationZipTestFailure(t, coord, tampered, wantH1, nil)
		if !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("error = %v, want checksum mismatch", err)
		}
	})

	t.Run("unselected member omission fails authentication", func(t *testing.T) {
		var omitted []operationZipTestMember
		for _, m := range base {
			if m.name != operationZipTestPrefix+"README.md" {
				omitted = append(omitted, m)
			}
		}
		tampered := operationZipTestBuild(t, omitted)
		if got := operationZipTestH1(t, tampered); got == wantH1 {
			t.Fatal("independent h1 did not change when the unselected member was omitted")
		}
		err := operationZipTestFailure(t, coord, tampered, wantH1, nil)
		if !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("error = %v, want checksum mismatch", err)
		}
	})

	t.Run("wrong coordinate prefix", func(t *testing.T) {
		wrong := []operationZipTestMember{
			{name: "example.test/other@v1.2.3/go.mod", content: "module example.test/other\n"},
		}
		wrongRaw := operationZipTestBuild(t, wrong)
		err := operationZipTestFailure(t, coord, wrongRaw, operationZipTestH1(t, wrongRaw), nil)
		if !strings.Contains(err.Error(), "wrong coordinate prefix") {
			t.Fatalf("error = %v, want wrong coordinate prefix", err)
		}
	})

	t.Run("duplicate path", func(t *testing.T) {
		dup := append(operationZipTestClone(base), operationZipTestMember{
			name: operationZipTestPrefix + "dep.go", content: "package dependency\n",
		})
		dupRaw := operationZipTestBuild(t, dup)
		err := operationZipTestFailure(t, coord, dupRaw, operationZipTestH1(t, dupRaw), nil)
		if !strings.Contains(err.Error(), "duplicate file path") {
			t.Fatalf("error = %v, want duplicate file path", err)
		}
	})

	t.Run("case-fold path collision", func(t *testing.T) {
		folded := append(operationZipTestClone(base), operationZipTestMember{
			name: operationZipTestPrefix + "Dep.go", content: "package dependency\n",
		})
		foldedRaw := operationZipTestBuild(t, folded)
		err := operationZipTestFailure(t, coord, foldedRaw, operationZipTestH1(t, foldedRaw), nil)
		if !strings.Contains(err.Error(), "case-insensitive path collision") {
			t.Fatalf("error = %v, want case-insensitive path collision", err)
		}
	})

	t.Run("unicode case-fold path collision", func(t *testing.T) {
		folded := append(operationZipTestClone(base),
			operationZipTestMember{name: operationZipTestPrefix + "k.go", content: "package dependency\n"},
			operationZipTestMember{name: operationZipTestPrefix + "\u212a.go", content: "package dependency\n"},
		)
		foldedRaw := operationZipTestBuild(t, folded)
		err := operationZipTestFailure(t, coord, foldedRaw, operationZipTestH1(t, foldedRaw), nil)
		if !strings.Contains(err.Error(), "case-insensitive path collision") {
			t.Fatalf("error = %v, want case-insensitive path collision", err)
		}
	})

	t.Run("file and directory collision", func(t *testing.T) {
		colliding := append(operationZipTestClone(base),
			operationZipTestMember{name: operationZipTestPrefix + "collide", content: "file\n"},
			operationZipTestMember{name: operationZipTestPrefix + "collide/child.txt", content: "child\n"},
		)
		collidingRaw := operationZipTestBuild(t, colliding)
		err := operationZipTestFailure(t, coord, collidingRaw, operationZipTestH1(t, collidingRaw), nil)
		if !strings.Contains(err.Error(), "both a file and a directory") {
			t.Fatalf("error = %v, want file/directory collision", err)
		}
	})

	t.Run("traversal", func(t *testing.T) {
		traversing := []operationZipTestMember{
			{name: operationZipTestPrefix + "../escape.go", content: "package escape\n"},
		}
		traversingRaw := operationZipTestBuild(t, traversing)
		err := operationZipTestFailure(t, coord, traversingRaw, operationZipTestH1(t, traversingRaw), nil)
		if !strings.Contains(err.Error(), "not a valid module file path") {
			t.Fatalf("error = %v, want invalid module file path", err)
		}
	})

	t.Run("member path over the byte bound", func(t *testing.T) {
		name := operationZipTestPrefix + strings.Repeat("a", operationArchiveMaxMemberPathBytes+1)
		longRaw := operationZipTestBuild(t, []operationZipTestMember{
			{name: name, content: "package dependency\n"},
		})
		err := operationZipTestFailure(t, coord, longRaw, operationZipTestH1(t, longRaw), nil)
		if !strings.Contains(err.Error(), "path bound") {
			t.Fatalf("error = %v, want member path bound refusal", err)
		}
	})

	t.Run("member path over the depth bound", func(t *testing.T) {
		name := operationZipTestPrefix + strings.Repeat("d/", operationArchiveMaxMemberDepth) + "leaf.go"
		deepRaw := operationZipTestBuild(t, []operationZipTestMember{
			{name: name, content: "package dependency\n"},
		})
		err := operationZipTestFailure(t, coord, deepRaw, operationZipTestH1(t, deepRaw), nil)
		if !strings.Contains(err.Error(), "depth bound") {
			t.Fatalf("error = %v, want member depth bound refusal", err)
		}
	})

	t.Run("deep file and directory collision", func(t *testing.T) {
		deep := strings.Repeat("d/", operationArchiveMaxMemberDepth-2)
		collidingRaw := operationZipTestBuild(t, []operationZipTestMember{
			{name: operationZipTestPrefix + deep + "leaf", content: "file\n"},
			{name: operationZipTestPrefix + deep + "leaf/child.txt", content: "child\n"},
		})
		err := operationZipTestFailure(t, coord, collidingRaw, operationZipTestH1(t, collidingRaw), nil)
		if !strings.Contains(err.Error(), "both a file and a directory") {
			t.Fatalf("error = %v, want deep file/directory collision", err)
		}
	})

	t.Run("explicit directory entry", func(t *testing.T) {
		withDir := []operationZipTestMember{
			{name: operationZipTestPrefix + "go.mod", content: "module example.test/dependency\n"},
			{name: operationZipTestPrefix + "emptydir/", content: ""},
		}
		withDirRaw := operationZipTestBuild(t, withDir)
		err := operationZipTestFailure(t, coord, withDirRaw, operationZipTestH1(t, withDirRaw), nil)
		if !strings.Contains(err.Error(), "explicit directory entry") {
			t.Fatalf("error = %v, want explicit directory entry", err)
		}
	})

	t.Run("nested go.mod", func(t *testing.T) {
		nested := []operationZipTestMember{
			{name: operationZipTestPrefix + "go.mod", content: "module example.test/dependency\n"},
			{name: operationZipTestPrefix + "nested/go.mod", content: "module example.test/nested\n"},
		}
		nestedRaw := operationZipTestBuild(t, nested)
		err := operationZipTestFailure(t, coord, nestedRaw, operationZipTestH1(t, nestedRaw), nil)
		if !strings.Contains(err.Error(), "nested or case-variant go.mod") {
			t.Fatalf("error = %v, want nested or case-variant go.mod", err)
		}
	})

	t.Run("case-variant go.mod", func(t *testing.T) {
		variant := []operationZipTestMember{
			{name: operationZipTestPrefix + "go.mod", content: "module example.test/dependency\n"},
			{name: operationZipTestPrefix + "Go.Mod", content: "module example.test/dependency\n"},
		}
		variantRaw := operationZipTestBuild(t, variant)
		err := operationZipTestFailure(t, coord, variantRaw, operationZipTestH1(t, variantRaw), nil)
		if !strings.Contains(err.Error(), "nested or case-variant go.mod") {
			t.Fatalf("error = %v, want nested or case-variant go.mod", err)
		}
	})

	for _, tc := range []struct {
		name string
		mode fs.FileMode
	}{
		{name: "symlink", mode: fs.ModeSymlink | 0o777},
		{name: "special", mode: fs.ModeNamedPipe | 0o600},
	} {
		t.Run(tc.name+" member", func(t *testing.T) {
			special := []operationZipTestMember{
				{name: operationZipTestPrefix + "go.mod", content: "module example.test/dependency\n"},
				{name: operationZipTestPrefix + "irregular", content: "target", mode: tc.mode},
			}
			specialRaw := operationZipTestBuild(t, special)
			err := operationZipTestFailure(t, coord, specialRaw, operationZipTestH1(t, specialRaw), nil)
			if !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("error = %v, want nonregular member rejection", err)
			}
		})
	}

	t.Run("truncated member content", func(t *testing.T) {
		content := []byte("pkg")
		name := operationZipTestPrefix + "dep.go"
		truncatedRaw := operationZipTestRawEntry(t, name, 64, content)
		h1, err := dirhash.Hash1([]string{name}, func(string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(content)), nil
		})
		if err != nil {
			t.Fatalf("hash truncated fixture independently: %v", err)
		}
		err = operationZipTestFailure(t, coord, truncatedRaw, h1, nil)
		if !strings.Contains(err.Error(), "module archive member") {
			t.Fatalf("error = %v, want member read failure", err)
		}
	})

	t.Run("aggregate expansion budget", func(t *testing.T) {
		var total int64
		for _, m := range base {
			total += int64(len(m.content))
		}
		budget := newOperationZipTestBudget()
		budget.RemainingBytes = total - 1
		err := operationZipTestFailure(t, coord, raw, wantH1, budget)
		if !strings.Contains(err.Error(), "expansion budget") {
			t.Fatalf("error = %v, want expansion budget refusal", err)
		}
	})

	t.Run("file budget", func(t *testing.T) {
		budget := newOperationZipTestBudget()
		budget.RemainingFiles = len(base) - 1
		err := operationZipTestFailure(t, coord, raw, wantH1, budget)
		if !strings.Contains(err.Error(), "file budget") {
			t.Fatalf("error = %v, want file budget refusal", err)
		}
	})

	t.Run("empty archive", func(t *testing.T) {
		emptyRaw := operationZipTestBuild(t, nil)
		err := operationZipTestFailure(t, coord, emptyRaw, operationZipTestH1(t, emptyRaw), nil)
		if !strings.Contains(err.Error(), "contains no members") {
			t.Fatalf("error = %v, want empty archive refusal", err)
		}
	})

	t.Run("cancellation before reading", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := verifyOperationModuleZip(ctx, coord, raw, wantH1, newOperationZipTestBudget()); !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	})

	t.Run("cancellation during inflation", func(t *testing.T) {
		// One Err call at entry, one per member header, one at the read-loop
		// head, then the first inflation Read is the eighth call.
		ctx := &operationZipTestCancelAfter{Context: context.Background(), remaining: 7}
		_, err := verifyOperationModuleZip(ctx, coord, raw, wantH1, newOperationZipTestBudget())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
		if !strings.Contains(err.Error(), "read module archive member") {
			t.Fatalf("error = %v, want cancellation during member inflation", err)
		}
	})

	t.Run("noncanonical version", func(t *testing.T) {
		bad := module.Version{Path: operationZipTestModule, Version: "v1.2"}
		badPrefix := bad.Path + "@" + bad.Version + "/"
		badRaw := operationZipTestBuild(t, []operationZipTestMember{
			{name: badPrefix + "go.mod", content: "module example.test/dependency\n"},
		})
		err := operationZipTestFailure(t, bad, badRaw, operationZipTestH1(t, badRaw), nil)
		if !strings.Contains(err.Error(), "not canonical") {
			t.Fatalf("error = %v, want noncanonical version refusal", err)
		}
	})

	t.Run("invalid module path", func(t *testing.T) {
		bad := module.Version{Path: "Example.test/dependency", Version: operationZipTestVersion}
		badPrefix := bad.Path + "@" + bad.Version + "/"
		badRaw := operationZipTestBuild(t, []operationZipTestMember{
			{name: badPrefix + "go.mod", content: "module example.test/dependency\n"},
		})
		err := operationZipTestFailure(t, bad, badRaw, operationZipTestH1(t, badRaw), nil)
		if !strings.Contains(err.Error(), "coordinate") {
			t.Fatalf("error = %v, want invalid coordinate refusal", err)
		}
	})

	for _, tc := range []struct {
		name string
		h1   string
	}{
		{name: "missing h1 prefix", h1: strings.TrimPrefix(wantH1, "h1:")},
		{name: "invalid base64", h1: "h1:not-base64!"},
		{name: "short digest", h1: "h1:" + base64.StdEncoding.EncodeToString([]byte("short"))},
		{name: "noncanonical encoding", h1: wantH1 + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := operationZipTestFailure(t, coord, raw, tc.h1, nil)
			if !strings.Contains(err.Error(), "checksum") {
				t.Fatalf("error = %v, want checksum format refusal", err)
			}
		})
	}
}
