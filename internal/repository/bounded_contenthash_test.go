package repository

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCaptureContentManifestBoundedMatchesCanonical(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{
		"go.mod":         "module example.test/bounded\n\ngo 1.23\n",
		"pkg/main.go":    "package pkg\n\nfunc F() {}\n",
		"docs/readme.md": "bounded\n",
	} {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	full, err := CaptureContentManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	bounded, err := CaptureContentManifestBounded(context.Background(), root, ContentManifestLimits{
		MaxEntries: 100, MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 20, MaxOutputBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(bounded) != string(full) {
		t.Fatalf("bounded manifest drifted:\n%s\nwant:\n%s", bounded, full)
	}
	if _, err := CaptureContentManifestBounded(context.Background(), root, ContentManifestLimits{
		MaxEntries: 100, MaxFileBytes: 4, MaxTotalBytes: 1 << 20, MaxOutputBytes: 1 << 20,
	}); err == nil {
		t.Fatal("bounded capture admitted an oversized file")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CaptureContentManifestBounded(ctx, root, ContentManifestLimits{
		MaxEntries: 100, MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 20, MaxOutputBytes: 1 << 20,
	}); err == nil {
		t.Fatal("bounded capture ignored cancellation")
	}
}
