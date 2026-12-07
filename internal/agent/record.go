package agent

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// Record is the containers this connector started, kept on disk so a
// restart can still remove them. It, not a label, is what makes a
// container the connector's own: an image can carry any label.
type Record struct {
	path string
	mu   sync.Mutex
	ids  []string
}

// OpenRecord reads the record at path, empty if there is none yet.
func OpenRecord(path string) (*Record, error) {
	r := &Record{path: path}
	raw, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return r, json.Unmarshal(raw, &r.ids)
}

// Add records id, before anything else happens to it.
func (r *Record) Add(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.Contains(r.ids, id) {
		return nil
	}
	return r.save(append(slices.Clone(r.ids), id))
}

// Forget drops id once it is removed.
func (r *Record) Forget(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.save(slices.DeleteFunc(slices.Clone(r.ids), func(s string) bool { return s == id }))
}

// Has reports whether the connector started id.
func (r *Record) Has(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.ids, id)
}

func (r *Record) save(ids []string) error {
	raw, _ := json.Marshal(ids)
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.path); err != nil {
		return err
	}
	r.ids = ids
	return nil
}
