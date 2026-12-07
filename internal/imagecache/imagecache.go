// Package imagecache keeps the toolbox image's blobs, as HKr relays them
// down the tunnel (`image_have`, `image_blob`, `image_load`), so the
// customer's network never pulls from a registry. Every blob is checked
// against its sha256 before it is kept. The cache holds a set number of
// bytes and evicts the least recently used blobs, except pinned ones: the
// image loaded last and the running toolbox's.
package imagecache

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Errors as HKr reads them in a `res`.
var (
	ErrTooLarge          = errors.New("too_large")
	ErrUnsupportedDigest = errors.New("unsupported_digest")
	ErrDigestMismatch    = errors.New("digest_mismatch")
	ErrBadManifest       = errors.New("bad_manifest")
)

// MissingBlobError is a manifest naming a blob the cache does not hold.
type MissingBlobError struct{ Digest string }

func (e MissingBlobError) Error() string { return "missing_blob:" + e.Digest }

// DefaultLimit is the cache's size unless the operator sets another.
const DefaultLimit = 8 << 30

// Cache is the blob store on disk.
type Cache struct {
	dir   string
	limit int64

	mu     sync.Mutex
	pinned map[string]bool
}

// Open uses dir for blobs, holding at most limit bytes. Uploads an earlier
// process left unfinished are deleted: none can be in progress yet.
func Open(dir string, limit int64) (*Cache, error) {
	blobs := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(blobs, 0o700); err != nil {
		return nil, err
	}
	partial, _ := filepath.Glob(filepath.Join(blobs, ".incoming-*"))
	for _, p := range partial {
		_ = os.Remove(p)
	}
	return &Cache{dir: dir, limit: limit, pinned: map[string]bool{}}, nil
}

func (c *Cache) blob(digest string) string {
	return filepath.Join(c.dir, "blobs", strings.Replace(digest, ":", "-", 1))
}

// Missing is the digests the cache does not hold, in the order given. A
// name that is not a digest is missing, and never looked up on disk.
func (c *Cache) Missing(digests []string) []string {
	missing := []string{}
	for _, d := range digests {
		if !validDigest(d) {
			missing = append(missing, d)
			continue
		}
		if _, err := os.Stat(c.blob(d)); err != nil {
			missing = append(missing, d)
		}
	}
	return missing
}

// Put keeps r as digest once its size and sha256 match; on any error,
// nothing is kept.
func (c *Cache) Put(digest string, size int64, r io.Reader) error {
	if !validDigest(digest) {
		return ErrUnsupportedDigest
	}
	if size+c.pinnedSize() > c.limit {
		return ErrTooLarge
	}
	tmp, err := os.CreateTemp(filepath.Join(c.dir, "blobs"), ".incoming-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, size+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != size || "sha256:"+hex.EncodeToString(h.Sum(nil)) != digest {
		return ErrDigestMismatch
	}
	if err := os.Rename(tmp.Name(), c.blob(digest)); err != nil {
		return err
	}
	return c.evict(digest)
}

func validDigest(d string) bool {
	hexPart, ok := strings.CutPrefix(d, "sha256:")
	if !ok || len(hexPart) != 64 {
		return false
	}
	_, err := hex.DecodeString(hexPart)
	return err == nil
}

// pinnedSize is what the blobs in use take, which eviction cannot free.
func (c *Cache) pinnedSize() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var total int64
	for d := range c.pinned {
		if info, err := os.Stat(c.blob(d)); err == nil {
			total += info.Size()
		}
	}
	return total
}

// Pin keeps digests from eviction, in place of what was pinned before.
func (c *Cache) Pin(digests []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pinned = map[string]bool{}
	for _, d := range digests {
		c.pinned[d] = true
	}
}

// Clear removes every blob, pinned or not.
func (c *Cache) Clear() error {
	entries, err := os.ReadDir(filepath.Join(c.dir, "blobs"))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue // still arriving
		}
		if err := os.Remove(filepath.Join(c.dir, "blobs", e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// evict removes the least recently used unpinned blobs, never keep, until
// the cache fits its limit.
func (c *Cache) evict(keep string) error {
	entries, err := os.ReadDir(filepath.Join(c.dir, "blobs"))
	if err != nil {
		return err
	}
	type held struct {
		digest string
		size   int64
		used   time.Time
	}
	var all []held
	var total int64
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		d := strings.Replace(e.Name(), "-", ":", 1)
		all = append(all, held{d, info.Size(), info.ModTime()})
		total += info.Size()
	}
	slices.SortFunc(all, func(a, b held) int { return a.used.Compare(b.used) })
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range all {
		if total <= c.limit {
			break
		}
		if h.digest == keep || c.pinned[h.digest] {
			continue
		}
		if err := os.Remove(c.blob(h.digest)); err != nil {
			return err
		}
		total -= h.size
	}
	return nil
}

// Manifest is an image manifest's blobs, and its own digest.
type Manifest struct {
	Digest string
	Config string
	Layers []string
}

// Blobs is every blob the manifest names.
func (m Manifest) Blobs() []string {
	return append([]string{m.Config}, m.Layers...)
}

// ParseManifest checks raw hashes to digest, exactly as sent, and is an
// image manifest rather than an index.
func ParseManifest(raw, digest string) (Manifest, error) {
	sum := sha256.Sum256([]byte(raw))
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return Manifest{}, ErrBadManifest
	}
	type descriptor struct {
		Digest string `json:"digest"`
	}
	var m struct {
		MediaType string       `json:"mediaType"`
		Manifests []any        `json:"manifests"`
		Config    descriptor   `json:"config"`
		Layers    []descriptor `json:"layers"`
	}
	if err := json.Unmarshal([]byte(raw), &m); err != nil || m.Manifests != nil || strings.Contains(m.MediaType, "index") ||
		strings.Contains(m.MediaType, "list") || !validDigest(m.Config.Digest) {
		return Manifest{}, ErrBadManifest
	}
	out := Manifest{Digest: digest, Config: m.Config.Digest}
	for _, l := range m.Layers {
		if !validDigest(l.Digest) {
			return Manifest{}, ErrBadManifest
		}
		out.Layers = append(out.Layers, l.Digest)
	}
	return out, nil
}

// Archive is the image as a `docker save` tarball tagged ref, which Docker
// and Podman both load. Its blobs count as used now.
func (c *Cache) Archive(ref string, m Manifest) (io.ReadCloser, error) {
	now := time.Now()
	for _, d := range m.Blobs() {
		if err := os.Chtimes(c.blob(d), now, now); err != nil {
			return nil, MissingBlobError{d}
		}
	}
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(c.writeArchive(pw, ref, m)) }()
	return pr, nil
}

func (c *Cache) writeArchive(w io.Writer, ref string, m Manifest) error {
	name := func(d string) string { return "blobs/" + strings.Replace(d, ":", "/", 1) }
	entry := map[string]any{"Config": name(m.Config), "RepoTags": []string{ref}}
	layers := []string{}
	for _, l := range m.Layers {
		layers = append(layers, name(l))
	}
	entry["Layers"] = layers
	index, _ := json.Marshal([]any{entry})

	tw := tar.NewWriter(w)
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(index))}); err != nil {
		return err
	}
	if _, err := tw.Write(index); err != nil {
		return err
	}
	for _, d := range m.Blobs() {
		if err := c.addBlob(tw, name(d), d); err != nil {
			return err
		}
	}
	return tw.Close()
}

func (c *Cache) addBlob(tw *tar.Writer, name, digest string) error {
	f, err := os.Open(c.blob(digest))
	if err != nil {
		return MissingBlobError{digest}
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: info.Size()}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

type loaded struct {
	Digest string   `json:"digest"`
	Blobs  []string `json:"blobs"`
}

// Loaded records that ref was loaded from m, so Digest answers for it.
func (c *Cache) Loaded(ref string, m Manifest) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	refs := c.readRefs()
	refs[ref] = loaded{Digest: m.Digest, Blobs: m.Blobs()}
	raw, _ := json.MarshalIndent(refs, "", "  ")
	tmp := filepath.Join(c.dir, ".refs.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(c.dir, "refs.json"))
}

// Digest is the manifest digest ref was loaded from; "" for one never loaded.
func (c *Cache) Digest(ref string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readRefs()[ref].Digest
}

// LocalRepository is where the connector loads HKr's images: a name of its
// own, so loading never moves a tag anything else on the host uses.
const LocalRepository = "hkr-connector.local/toolbox"

// Tag is the connector's own name for the image of manifest digest.
func Tag(digest string) (string, bool) {
	if !validDigest(digest) {
		return "", false
	}
	return LocalRepository + ":" + strings.TrimPrefix(digest, "sha256:"), true
}

// Repository is ref without its tag or digest.
func Repository(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i]
	}
	return ref
}

// BlobsOf is the blobs ref was loaded from.
func (c *Cache) BlobsOf(ref string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readRefs()[ref].Blobs
}

func (c *Cache) readRefs() map[string]loaded {
	refs := map[string]loaded{}
	raw, err := os.ReadFile(filepath.Join(c.dir, "refs.json"))
	if err == nil {
		if err := json.Unmarshal(raw, &refs); err != nil {
			slog.Warn("the image cache's refs.json is unreadable; starting over", "error", err)
			return map[string]loaded{}
		}
	}
	return refs
}
