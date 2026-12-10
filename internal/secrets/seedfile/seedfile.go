// Package seedfile persists the honeypot instance state to a file.
//
// It is a plugin. The core never opens files, it only talks to the
// options.SeedSource interface, so an embedder can keep this state in a
// database, a Kubernetes secret, or nowhere at all.
package seedfile

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Source stores the state blob in a single file.
type Source struct {
	mu   sync.Mutex
	path string
}

// New returns a source bound to path. The directory is created on first save,
// so a fresh volume works without any preparation.
func New(path string) (*Source, error) {
	if path == "" {
		return nil, fmt.Errorf("seedfile: path must not be empty")
	}
	return &Source{path: path}, nil
}

// Load returns the stored blob. A missing file is not an error, it just means
// this is the first boot.
func (s *Source) Load() ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("seedfile: nil source")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("seedfile: read %s: %w", s.path, err)
	}
	return data, nil
}

// Save writes the blob atomically. A partial write would corrupt the credential
// set on the next boot, so the data goes to a temporary file and is renamed into
// place.
func (s *Source) Save(data []byte) error {
	if s == nil {
		return fmt.Errorf("seedfile: nil source")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("seedfile: create %s: %w", dir, err)
	}

	temp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("seedfile: create temporary file in %s: %w", dir, err)
	}
	tempName := temp.Name()

	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}

	if _, err := temp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("seedfile: write %s: %w", tempName, err)
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("seedfile: sync %s: %w", tempName, err)
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("seedfile: close %s: %w", tempName, err)
	}
	if err := os.Chmod(tempName, 0o600); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("seedfile: chmod %s: %w", tempName, err)
	}
	if err := os.Rename(tempName, s.path); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("seedfile: rename into %s: %w", s.path, err)
	}
	return nil
}

// Path returns the file the source is bound to.
func (s *Source) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}
