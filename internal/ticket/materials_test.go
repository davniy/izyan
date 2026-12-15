package ticket

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReviewMaterials(t *testing.T) {
	dir := t.TempDir()
	load := func() Record {
		t.Helper()
		r, err := Load(dir, "example", []byte("technical decision"), KeepOpen)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	record := func(r *Record) {
		t.Helper()
		if err := r.Append(dir, r.Revision, Review{Action: KeepOpen, Actor: "reviewer", Reason: "pending"}); err != nil {
			t.Fatal(err)
		}
	}
	original := load()
	record(&original)
	if err := os.WriteFile(filepath.Join(dir, "other.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := load(); got.Revision != original.Revision || got.Decision == nil {
		t.Fatal("unrelated file invalidated review")
	}
	root := filepath.Join(dir, "ticket-materials")
	put := func(path, data string) {
		t.Helper()
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("release/sbom.json", "{}")
	put("build/archive", "abc")
	put("analyst/note", "release confirmed")
	added := load()
	if added.Decision != nil || added.Source != original.Source || added.Revision == original.Revision || len(added.Materials) != 3 || len(added.History[0].Materials) != 0 {
		t.Fatalf("%+v", added)
	}
	m := added.Materials[1]
	if m.Path != "build/archive" || m.Bytes != 3 || m.SHA256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("%+v", m)
	}
	record(&added)
	put("build/archive", "abc")
	if got := load(); got.Decision == nil || got.Revision != added.Revision {
		t.Fatal("identical content invalidated review")
	}
	put("build/archive", "xyz")
	changed := load()
	if changed.Decision != nil || changed.History[1].Materials[1] != m || changed.Materials[1] == m {
		t.Fatalf("%+v", changed)
	}
	if err := changed.Append(dir, added.Revision, Review{Action: Close, Actor: "reviewer", Reason: "done"}); err == nil {
		t.Fatal("stale revision accepted")
	}
	record(&changed)
	if err := os.Remove(filepath.Join(root, "release", "sbom.json")); err != nil {
		t.Fatal(err)
	}
	if got := load(); got.Decision != nil || len(got.Materials) != 2 {
		t.Fatal("removed material went unnoticed")
	}
}

func TestUnreadableMaterialIsNotIgnored(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ticket-materials")
	if err := os.Symlink(dir, path); err != nil {
		t.Skip(err)
	}
	if _, err := Load(dir, "example", nil, Close); err == nil {
		t.Fatal("accepted linked material root")
	}
}
