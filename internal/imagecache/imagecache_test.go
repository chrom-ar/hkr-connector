package imagecache

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func open(t *testing.T, limit int64) *Cache {
	t.Helper()
	c, err := Open(t.TempDir(), limit)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func put(t *testing.T, c *Cache, blob []byte) string {
	t.Helper()
	d := digestOf(blob)
	if err := c.Put(d, int64(len(blob)), strings.NewReader(string(blob))); err != nil {
		t.Fatal(err)
	}
	return d
}

func manifest(t *testing.T, config []byte, layers ...[]byte) (string, string) {
	t.Helper()
	m := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digestOf(config), "size": len(config)},
	}
	var ls []any
	for _, l := range layers {
		ls = append(ls, map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digestOf(l), "size": len(l)})
	}
	m["layers"] = ls
	raw, _ := json.Marshal(m)
	return string(raw), digestOf(raw)
}

func TestMissingListsWhatIsNotCached(t *testing.T) {
	c := open(t, 1<<20)
	have := put(t, c, []byte("layer one"))
	lacking := digestOf([]byte("layer two"))
	if got := c.Missing([]string{have, lacking}); !reflect.DeepEqual(got, []string{lacking}) {
		t.Fatalf("missing %v", got)
	}
}

func TestPutRefusesWhatItCannotTrust(t *testing.T) {
	c := open(t, 16)
	blob := []byte("layer")
	for name, tc := range map[string]struct {
		digest string
		size   int64
		want   error
	}{
		"wrong bytes": {digestOf([]byte("other")), int64(len(blob)), ErrDigestMismatch},
		"wrong size":  {digestOf(blob), int64(len(blob)) + 1, ErrDigestMismatch},
		"not sha256":  {"sha512:" + strings.Repeat("0", 128), int64(len(blob)), ErrUnsupportedDigest},
		"bad hex":     {"sha256:zz", int64(len(blob)), ErrUnsupportedDigest},
		"over limit":  {digestOf(blob), 17, ErrTooLarge},
	} {
		err := c.Put(tc.digest, tc.size, strings.NewReader(string(blob)))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(c.dir, "blobs"))
	if len(entries) != 0 {
		t.Fatalf("a refused blob left %d files", len(entries))
	}
}

func TestTheErrorsAreTheWireOnes(t *testing.T) {
	for err, want := range map[error]string{
		ErrTooLarge: "too_large", ErrUnsupportedDigest: "unsupported_digest", ErrDigestMismatch: "digest_mismatch",
		ErrBadManifest: "bad_manifest", MissingBlobError{"sha256:ab"}: "missing_blob:sha256:ab",
	} {
		if err.Error() != want {
			t.Errorf("%q, want %q", err.Error(), want)
		}
	}
}

func TestParseManifestChecksDigestAndKind(t *testing.T) {
	raw, digest := manifest(t, []byte("config"), []byte("layer"))
	m, err := ParseManifest(raw, digest)
	if err != nil || m.Config != digestOf([]byte("config")) || !reflect.DeepEqual(m.Layers, []string{digestOf([]byte("layer"))}) || m.Digest != digest {
		t.Fatalf("parsed %+v %v", m, err)
	}
	if _, err := ParseManifest(raw+" ", digest); !errors.Is(err, ErrBadManifest) {
		t.Fatalf("a re-encoded manifest passed: %v", err)
	}
	index := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	if _, err := ParseManifest(index, digestOf([]byte(index))); !errors.Is(err, ErrBadManifest) {
		t.Fatalf("an index passed: %v", err)
	}
}

func TestArchiveIsADockerSaveTarball(t *testing.T) {
	c := open(t, 1<<20)
	config, layer := []byte(`{"architecture":"amd64"}`), []byte("layer bytes")
	put(t, c, config)
	put(t, c, layer)
	raw, digest := manifest(t, config, layer)
	m, _ := ParseManifest(raw, digest)

	r, err := c.Archive("hkr-runner:1", m)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	files := map[string][]byte{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		files[h.Name], _ = io.ReadAll(tr)
	}
	var index []struct {
		Config   string
		RepoTags []string
		Layers   []string
	}
	if err := json.Unmarshal(files["manifest.json"], &index); err != nil || len(index) != 1 {
		t.Fatalf("manifest.json %s %v", files["manifest.json"], err)
	}
	e := index[0]
	if !reflect.DeepEqual(e.RepoTags, []string{"hkr-runner:1"}) || string(files[e.Config]) != string(config) ||
		len(e.Layers) != 1 || string(files[e.Layers[0]]) != string(layer) {
		t.Fatalf("entry %+v, files %v", e, files)
	}
}

func TestArchiveNamesAMissingBlob(t *testing.T) {
	c := open(t, 1<<20)
	config, layer := []byte("config"), []byte("layer")
	put(t, c, config)
	raw, digest := manifest(t, config, layer)
	m, _ := ParseManifest(raw, digest)
	var missing MissingBlobError
	if _, err := c.Archive("r:1", m); !errors.As(err, &missing) || missing.Digest != digestOf(layer) {
		t.Fatalf("got %v", err)
	}
}

func TestEvictsLeastRecentlyUsedButNeverPinned(t *testing.T) {
	c := open(t, 30)
	old := put(t, c, []byte(strings.Repeat("a", 10)))
	pinned := put(t, c, []byte(strings.Repeat("b", 10)))
	c.Pin([]string{pinned})
	// Make "old" the least recently used, then go over the limit.
	past := time.Now().Add(-time.Hour)
	_ = os.Chtimes(c.blob(old), past, past)
	_ = os.Chtimes(c.blob(pinned), past.Add(-time.Hour), past.Add(-time.Hour))
	fresh := put(t, c, []byte(strings.Repeat("c", 15)))

	if got := c.Missing([]string{old, pinned, fresh}); !reflect.DeepEqual(got, []string{old}) {
		t.Fatalf("after eviction, missing %v; want only the unpinned LRU blob", got)
	}
}

func TestRemembersTheManifestDigestOfEachRef(t *testing.T) {
	dir := t.TempDir()
	c, _ := Open(dir, 1<<20)
	config := []byte("config")
	put(t, c, config)
	raw, digest := manifest(t, config)
	m, _ := ParseManifest(raw, digest)
	if err := c.Loaded("hkr-runner:1", m); err != nil {
		t.Fatal(err)
	}
	reopened, _ := Open(dir, 1<<20)
	if got := reopened.Digest("hkr-runner:1"); got != digest {
		t.Fatalf("digest %q after reopening", got)
	}
}

// A loader reads layers in manifest order, so a repeated layer, as empty
// layers often are, is written each time.
func TestArchiveWritesEveryLayerInOrder(t *testing.T) {
	c := open(t, 1<<20)
	config, empty := []byte("config"), []byte("empty")
	put(t, c, config)
	put(t, c, empty)
	raw, digest := manifest(t, config, empty, empty)
	m, _ := ParseManifest(raw, digest)
	r, err := c.Archive("r:1", m)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var names []string
	tr := tar.NewReader(r)
	for h, err := tr.Next(); err == nil; h, err = tr.Next() {
		names = append(names, h.Name)
	}
	layer := "blobs/" + strings.Replace(digestOf(empty), ":", "/", 1)
	if len(names) != 4 || names[2] != layer || names[3] != layer {
		t.Fatalf("entries %v", names)
	}
}

func TestRepositoryDropsTheTagOrDigest(t *testing.T) {
	for ref, want := range map[string]string{
		"hkr-runner:1":                     "hkr-runner",
		"reg.example:5000/hkr-runner":      "reg.example:5000/hkr-runner",
		"reg.example:5000/hkr-runner:2026": "reg.example:5000/hkr-runner",
		"reg.example/hkr-runner@sha256:ab": "reg.example/hkr-runner",
	} {
		if got := Repository(ref); got != want {
			t.Errorf("%s: %s", ref, got)
		}
	}
}

// HKr names blobs; a name that is not a digest never reaches the disk, so
// image_have cannot tell HKr which paths exist on the host.
func TestMissingNeverLooksOutsideTheCache(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "secret"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Open(filepath.Join(root, "cache"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Missing([]string{"../../secret"}); len(got) != 1 {
		t.Fatalf("a path outside the cache answered as held: %v", got)
	}
}

// An upload a stopped connector left half done is deleted at the next start.
func TestOpenRemovesUnfinishedUploads(t *testing.T) {
	dir := t.TempDir()
	partial := filepath.Join(dir, "blobs", ".incoming-123")
	_ = os.MkdirAll(filepath.Dir(partial), 0o700)
	_ = os.WriteFile(partial, make([]byte, 1024), 0o600)
	if _, err := Open(dir, 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(partial); err == nil {
		t.Fatal("an unfinished upload was kept")
	}
}

// Blobs in use still count: past the limit, a new one is refused.
func TestPinnedBlobsCountAgainstTheLimit(t *testing.T) {
	c, err := Open(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	a := []byte("12345678")
	if err := c.Put(digestOf(a), int64(len(a)), bytes.NewReader(a)); err != nil {
		t.Fatal(err)
	}
	c.Pin([]string{digestOf(a)})
	b := []byte("abcde")
	if err := c.Put(digestOf(b), int64(len(b)), bytes.NewReader(b)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over the limit with pinned blobs: %v", err)
	}
}
