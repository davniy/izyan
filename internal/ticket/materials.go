package ticket

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"unicode/utf8"
)

type Material struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

func inventory(dir string) ([]Material, error) {
	root := filepath.Join(dir, "ticket-materials")
	var materials []Material
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path == root && entry == nil && os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if path == root || !entry.Type().IsRegular() {
			return fmt.Errorf("ticket: expected regular material file, got %q", path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if !utf8.ValidString(rel) {
			return fmt.Errorf("ticket: unsupported material path %q", rel)
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		digest := sha256.New()
		n, err := io.Copy(digest, file)
		if err != nil {
			return err
		}
		materials = append(materials, Material{Path: filepath.ToSlash(rel), SHA256: fmt.Sprintf("%x", digest.Sum(nil)), Bytes: n})
		return nil
	})
	return materials, err
}
