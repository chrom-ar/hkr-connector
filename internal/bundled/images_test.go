package bundled

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/imagecache"
	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

// entry is one file in a test layer: a regular file unless Link or
// Symlink is set; a name ending in "/" is a directory.
type entry struct {
	Name, Body, Link, Symlink string
	Mode                      int64
}

// layer is a gzipped tar of entries and its diff_id.
func layer(t *testing.T, entries ...entry) ([]byte, string) {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range entries {
		h := &tar.Header{Name: e.Name, Mode: 0o644, ModTime: time.Unix(0, 0)}
		if e.Mode != 0 {
			h.Mode = e.Mode
		}
		switch {
		case e.Link != "":
			h.Typeflag, h.Linkname = tar.TypeLink, e.Link
		case e.Symlink != "":
			h.Typeflag, h.Linkname = tar.TypeSymlink, e.Symlink
		case e.Name[len(e.Name)-1] == '/':
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		default:
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.Body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			_, _ = tw.Write([]byte(e.Body))
		}
	}
	_ = tw.Close()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw.Bytes())
	_ = zw.Close()
	return gz.Bytes(), digestOf(raw.Bytes())
}

type imageConfig struct {
	Entrypoint, Cmd, Env []string
	WorkingDir, User     string
}

// archive builds the docker save tarball HKr's relay would load, through
// imagecache as the agent does. diffIDs may override the layers' own.
func archive(t *testing.T, ref string, cfg imageConfig, diffIDs []string, layers ...[]byte) (io.ReadCloser, string) {
	t.Helper()
	config, _ := json.Marshal(map[string]any{
		"architecture": "amd64", "os": "linux",
		"config": map[string]any{"Entrypoint": cfg.Entrypoint, "Cmd": cfg.Cmd, "Env": cfg.Env, "WorkingDir": cfg.WorkingDir, "User": cfg.User},
		"rootfs": map[string]any{"type": "layers", "diff_ids": diffIDs},
	})
	cache, err := imagecache.Open(t.TempDir(), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	descs := []any{}
	for _, b := range append([][]byte{config}, layers...) {
		if err := cache.Put(digestOf(b), int64(len(b)), bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
		descs = append(descs, map[string]any{"digest": digestOf(b), "size": len(b)})
	}
	raw, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": descs[0], "layers": descs[1:],
	})
	m, err := imagecache.ParseManifest(string(raw), digestOf(raw))
	if err != nil {
		t.Fatal(err)
	}
	r, err := cache.Archive(ref, m)
	if err != nil {
		t.Fatal(err)
	}
	return r, digestOf(config)
}

func load(t *testing.T, imgs *Images, ref string, layers ...[]entry) (Image, error) {
	t.Helper()
	var blobs [][]byte
	var diffIDs []string
	for _, l := range layers {
		b, d := layer(t, l...)
		blobs, diffIDs = append(blobs, b), append(diffIDs, d)
	}
	r, _ := archive(t, ref, imageConfig{}, diffIDs, blobs...)
	defer r.Close()
	if _, err := imgs.Load(r); err != nil {
		return Image{}, err
	}
	return imgs.Get(ref)
}

func TestLoadUnpacksLikeDocker(t *testing.T) {
	imgs := &Images{Dir: t.TempDir()}
	img, err := load(t, imgs, "r:1",
		[]entry{{Name: "a/"}, {Name: "a/keep", Body: "keep"}, {Name: "a/gone", Body: "x"}, {Name: "d/"}, {Name: "d/old", Body: "x"}},
		[]entry{{Name: "a/.wh.gone"}, {Name: "d/.wh..wh..opq"}, {Name: "d/new", Body: "new"},
			{Name: "h2", Link: "a/keep"}, {Name: "s", Symlink: "/etc/passwd"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	root := img.Rootfs
	if b, err := os.ReadFile(filepath.Join(root, "a/keep")); err != nil || string(b) != "keep" {
		t.Fatalf("a/keep %q %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "a/gone")); !os.IsNotExist(err) {
		t.Fatalf("a/gone survived its whiteout: %v", err)
	}
	if names := dirNames(t, filepath.Join(root, "d")); !reflect.DeepEqual(names, []string{"new"}) {
		t.Fatalf("opaque d holds %v", names)
	}
	if b, err := os.ReadFile(filepath.Join(root, "h2")); err != nil || string(b) != "keep" {
		t.Fatalf("hard link h2 %q %v", b, err)
	}
	if target, err := os.Readlink(filepath.Join(root, "s")); err != nil || target != "/etc/passwd" {
		t.Fatalf("symlink s -> %q %v", target, err)
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestALayerCannotWriteThroughASymlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	imgs := &Images{Dir: filepath.Join(base, "images")}
	img, err := load(t, imgs, "r:1",
		[]entry{{Name: "x", Symlink: outside}, {Name: "up", Symlink: "../../../.."}},
		[]entry{{Name: "x/evil", Body: "1"}, {Name: "up/evil2", Body: "2"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, escaped := range []string{filepath.Join(outside, "evil"), filepath.Join(base, "evil2")} {
		if _, err := os.Stat(escaped); err == nil {
			t.Fatalf("a layer wrote %s, outside the rootfs", escaped)
		}
	}
	if b, err := os.ReadFile(filepath.Join(img.Rootfs, outside, "evil")); err != nil || string(b) != "1" {
		t.Fatalf("x/evil did not land inside the root: %q %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(img.Rootfs, "evil2")); err != nil || string(b) != "2" {
		t.Fatalf("up/evil2 did not land at the root: %q %v", b, err)
	}
}

func TestLoadReadsTheImageConfig(t *testing.T) {
	imgs := &Images{Dir: t.TempDir()}
	cfg := imageConfig{Entrypoint: []string{"/entry"}, Cmd: []string{"run"}, Env: []string{"A=1"}, WorkingDir: "/w", User: "1000:1000"}
	b, d := layer(t, entry{Name: "f", Body: "x"})
	r, configDigest := archive(t, "r:1", cfg, []string{d}, b)
	defer r.Close()
	refs, err := imgs.Load(r)
	if err != nil || !reflect.DeepEqual(refs, []string{"r:1"}) {
		t.Fatalf("refs %v %v", refs, err)
	}
	img, err := imgs.Get("r:1")
	if err != nil {
		t.Fatal(err)
	}
	if img.ID != configDigest || !reflect.DeepEqual(img.Entrypoint, cfg.Entrypoint) || !reflect.DeepEqual(img.Cmd, cfg.Cmd) ||
		!reflect.DeepEqual(img.Env, cfg.Env) || img.Workdir != "/w" || img.User != "1000:1000" {
		t.Fatalf("image %+v", img)
	}
	if _, err := imgs.Get("other:1"); err == nil {
		t.Fatal("got an image never loaded")
	}
}

func TestLoadRefusesALayerThatIsNotItsDiffID(t *testing.T) {
	imgs := &Images{Dir: t.TempDir()}
	b, _ := layer(t, entry{Name: "f", Body: "x"})
	r, _ := archive(t, "r:1", imageConfig{}, []string{digestOf([]byte("something else"))}, b)
	defer r.Close()
	if _, err := imgs.Load(r); err == nil {
		t.Fatal("loaded a layer that is not its diff_id")
	}
	if names := dirNames(t, imgs.Dir); len(names) != 0 {
		t.Fatalf("a refused load left %v", names)
	}
}

func TestLoadingTwiceIsANoOp(t *testing.T) {
	imgs := &Images{Dir: t.TempDir()}
	first, err := load(t, imgs, "r:1", []entry{{Name: "f", Body: "x"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(first.Rootfs, "marker"), nil, 0o600)
	second, err := load(t, imgs, "r:1", []entry{{Name: "f", Body: "x"}})
	if err != nil || second.Rootfs != first.Rootfs {
		t.Fatalf("second load %+v %v", second, err)
	}
	if _, err := os.Stat(filepath.Join(second.Rootfs, "marker")); err != nil {
		t.Fatal("the second load unpacked again")
	}
}

func TestPruneKeepsWhatIsUsedAndTheNewest(t *testing.T) {
	imgs := &Images{Dir: t.TempDir()}
	old, _ := load(t, imgs, "r:1", []entry{{Name: "f", Body: "1"}})
	used, _ := load(t, imgs, "r:2", []entry{{Name: "f", Body: "2"}})
	newest, _ := load(t, imgs, "r:3", []entry{{Name: "f", Body: "3"}})

	if err := imgs.Prune(map[string]bool{used.ID: true}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		img  Image
		kept bool
	}{{old, false}, {used, true}, {newest, true}} {
		if _, err := os.Stat(c.img.Rootfs); (err == nil) != c.kept {
			t.Errorf("%s kept=%v, want %v", c.img.ID, err == nil, c.kept)
		}
	}
	if _, err := imgs.Get("r:1"); err == nil {
		t.Fatal("a pruned image is still found by its ref")
	}
}

func TestLoadSkipsDeviceNodes(t *testing.T) {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	_ = tw.WriteHeader(&tar.Header{Name: "disk", Typeflag: tar.TypeBlock, Mode: 0o600, Devmajor: 8})
	_ = tw.WriteHeader(&tar.Header{Name: "mem", Typeflag: tar.TypeChar, Mode: 0o600, Devmajor: 1, Devminor: 1})
	_ = tw.WriteHeader(&tar.Header{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644})
	_ = tw.Close()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw.Bytes())
	_ = zw.Close()

	imgs := &Images{Dir: t.TempDir()}
	r, _ := archive(t, "r:1", imageConfig{}, []string{digestOf(raw.Bytes())}, gz.Bytes())
	defer r.Close()
	if _, err := imgs.Load(r); err != nil {
		t.Fatal(err)
	}
	img, _ := imgs.Get("r:1")
	for _, n := range []string{"disk", "mem"} {
		if _, err := os.Lstat(filepath.Join(img.Rootfs, n)); err == nil {
			t.Errorf("the image's device node %s was made on the host", n)
		}
	}
}

func TestCleanRemovesInterruptedLoads(t *testing.T) {
	imgs := &Images{Dir: t.TempDir()}
	stale := filepath.Join(imgs.Dir, ".unpack-1234")
	_ = os.MkdirAll(filepath.Join(stale, "rootfs/usr"), 0o755)
	if err := imgs.Clean(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Fatal("an interrupted load's leftovers survived Clean")
	}
}

func TestGetOfAnImageNeverLoadedIsImageMissing(t *testing.T) {
	if _, err := (&Images{Dir: t.TempDir()}).Get("r:1"); !errors.Is(err, runtime.ErrImageMissing) {
		t.Fatalf("got %v", err)
	}
}

func TestAWhiteoutCannotNameItsOwnDirectoryOrTheOneAbove(t *testing.T) {
	for _, name := range []string{"a/.wh.", "a/.wh..", "a/.wh..."} {
		imgs := &Images{Dir: t.TempDir()}
		_, err := load(t, imgs, "r:1", []entry{{Name: "keep", Body: "x"}, {Name: "a/"}, {Name: "a/keep", Body: "x"}}, []entry{{Name: name}})
		if err == nil || !strings.Contains(err.Error(), "whiteout") {
			t.Errorf("%s: loaded, or failed otherwise: %v", name, err)
		}
	}
}

func TestLoadingAgainMakesAnImageTheNewest(t *testing.T) {
	imgs := &Images{Dir: t.TempDir()}
	again, _ := load(t, imgs, "r:1", []entry{{Name: "f", Body: "1"}})
	_, _ = load(t, imgs, "r:2", []entry{{Name: "f", Body: "2"}})
	_, _ = load(t, imgs, "r:1", []entry{{Name: "f", Body: "1"}})

	if err := imgs.Prune(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(again.Rootfs); err != nil {
		t.Fatal("the image just loaded again was pruned")
	}
}
