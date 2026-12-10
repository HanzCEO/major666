package seedfile_test

import (
	"os"
	"path/filepath"
	"testing"

	"major666/internal/secrets/seedfile"
)

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "instance.json")

	source, err := seedfile.New(path)
	if err != nil {
		t.Fatalf("New returned an error: %v", err)
	}
	if source.Path() != path {
		t.Fatalf("Path = %q, want %q", source.Path(), path)
	}

	// A missing file on first boot is not an error.
	data, err := source.Load()
	if err != nil {
		t.Fatalf("Load on a missing file returned an error: %v", err)
	}
	if len(data) != 0 {
		t.Fatalf("Load on a missing file returned %d bytes", len(data))
	}

	payload := []byte(`{"version":1,"seed":"00ff"}`)
	if err := source.Save(payload); err != nil {
		t.Fatalf("Save returned an error: %v", err)
	}

	loaded, err := source.Load()
	if err != nil {
		t.Fatalf("Load returned an error: %v", err)
	}
	if string(loaded) != string(payload) {
		t.Fatalf("Load returned %q, want %q", loaded, payload)
	}
}

func TestSaveCreatesMissingDirectories(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "deeper", "instance.json")

	source, err := seedfile.New(path)
	if err != nil {
		t.Fatalf("New returned an error: %v", err)
	}
	if err := source.Save([]byte("hello")); err != nil {
		t.Fatalf("Save returned an error: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the file was not created: %v", err)
	}
}

func TestSaveIsAtomicAndLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "instance.json")

	source, err := seedfile.New(path)
	if err != nil {
		t.Fatalf("New returned an error: %v", err)
	}
	if err := source.Save([]byte("first")); err != nil {
		t.Fatalf("Save returned an error: %v", err)
	}
	if err := source.Save([]byte("second")); err != nil {
		t.Fatalf("Save returned an error: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir returned an error: %v", err)
	}
	for _, entry := range entries {
		if entry.Name() != "instance.json" {
			t.Fatalf("a temporary file was left behind: %q", entry.Name())
		}
	}

	loaded, err := source.Load()
	if err != nil {
		t.Fatalf("Load returned an error: %v", err)
	}
	if string(loaded) != "second" {
		t.Fatalf("Load returned %q, want second", loaded)
	}
}

func TestSaveUsesRestrictivePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "instance.json")

	source, err := seedfile.New(path)
	if err != nil {
		t.Fatalf("New returned an error: %v", err)
	}
	if err := source.Save([]byte("secret")); err != nil {
		t.Fatalf("Save returned an error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat returned an error: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("file mode = %o, want 600", mode)
	}
}

func TestNewRejectsEmptyPath(t *testing.T) {
	if _, err := seedfile.New(""); err == nil {
		t.Fatal("New accepted an empty path")
	}
}

func TestNilSourceIsSafe(t *testing.T) {
	var source *seedfile.Source
	if got := source.Path(); got != "" {
		t.Fatalf("nil Path = %q", got)
	}
	if _, err := source.Load(); err == nil {
		t.Fatal("nil Load should fail")
	}
	if err := source.Save([]byte("x")); err == nil {
		t.Fatal("nil Save should fail")
	}
}
