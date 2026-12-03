package bundled

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

// Images is the bundled runtime's image store: each image unpacked once,
// from the `docker save` tarball the image relay builds, into
// Dir/<config digest>/rootfs.
type Images struct {
	Dir string

	mu sync.Mutex
}

// Image is one unpacked image, with what its config says to run.
type Image struct {
	ID                   string
	Rootfs               string
	Entrypoint, Cmd, Env []string
	Workdir, User        string
}

// maxConfig caps an image config read into memory.
const maxConfig = 4 << 20

type saveEntry struct {
	Config   string
	RepoTags []string
	Layers   []string
}

// Load unpacks the image in tarball, unless it already is, and answers the
// refs it is tagged with. The tarball's entries come in the order
// imagecache.Archive writes them: manifest.json, the config, then each
// layer in manifest order.
func (s *Images) Load(tarball io.Reader) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tr := tar.NewReader(tarball)
	var index []saveEntry
	if err := readJSON(tr, "manifest.json", &index); err != nil {
		return nil, err
	}
	if len(index) != 1 {
		return nil, fmt.Errorf("load: %d images in one archive, want 1", len(index))
	}
	e := index[0]
	raw, err := readEntry(tr, e.Config, maxConfig)
	if err != nil {
		return nil, err
	}
	img, diffIDs, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	img.Rootfs = filepath.Join(s.Dir, strings.TrimPrefix(img.ID, "sha256:"), "rootfs")
	if _, err := os.Stat(img.Rootfs); err != nil {
		if err := s.unpack(tr, e.Layers, diffIDs, img); err != nil {
			return nil, err
		}
	} else if err := s.touch(img.ID); err != nil {
		return nil, err
	}
	return e.RepoTags, s.tag(e.RepoTags, img.ID)
}

// touch makes an image the newest, which Prune always keeps.
func (s *Images) touch(id string) error {
	now := time.Now()
	return os.Chtimes(s.metaFile(id), now, now)
}

func (s *Images) metaFile(id string) string {
	return filepath.Join(s.Dir, strings.TrimPrefix(id, "sha256:"), "image.json")
}

func parseConfig(raw []byte) (Image, []string, error) {
	var cfg struct {
		Config struct {
			Entrypoint, Cmd, Env []string
			WorkingDir, User     string
		} `json:"config"`
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Image{}, nil, fmt.Errorf("load: image config: %w", err)
	}
	c := cfg.Config
	return Image{ID: digestOf(raw), Entrypoint: c.Entrypoint, Cmd: c.Cmd, Env: c.Env, Workdir: c.WorkingDir, User: c.User},
		cfg.RootFS.DiffIDs, nil
}

// unpack applies each layer in turn to a fresh rootfs, checking each
// against its diff_id, and puts it in place only once all of them held.
func (s *Images) unpack(tr *tar.Reader, layers, diffIDs []string, img Image) error {
	if len(layers) != len(diffIDs) {
		return fmt.Errorf("load: %d layers but %d diff_ids", len(layers), len(diffIDs))
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(s.Dir, ".unpack-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	root := filepath.Join(tmp, "rootfs")
	if err := os.Mkdir(root, 0o755); err != nil {
		return err
	}
	for i, name := range layers {
		h, err := tr.Next()
		if err != nil || h.Name != name {
			return fmt.Errorf("load: expected layer %s next in the archive", name)
		}
		if err := applyLayer(root, tr, diffIDs[i]); err != nil {
			return fmt.Errorf("load: layer %d: %w", i+1, err)
		}
	}
	meta, _ := json.Marshal(img)
	if err := os.WriteFile(filepath.Join(tmp, "image.json"), meta, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Dir(img.Rootfs))
}

// applyLayer unpacks one compressed or plain layer into root, and checks
// its uncompressed bytes hash to diffID.
func applyLayer(root string, blob io.Reader, diffID string) error {
	plain, err := decompress(blob)
	if err != nil {
		return err
	}
	h := sha256.New()
	if err := unpackTar(root, io.TeeReader(plain, h)); err != nil {
		return err
	}
	if _, err := io.Copy(h, plain); err != nil {
		return err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != diffID {
		return fmt.Errorf("uncompressed it is %s, the config says %s", got, diffID)
	}
	return nil
}

var (
	gzipMagic = []byte{0x1f, 0x8b}
	zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}
)

func decompress(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	head, _ := br.Peek(4)
	switch {
	case bytes.HasPrefix(head, gzipMagic):
		return gzip.NewReader(br)
	case bytes.HasPrefix(head, zstdMagic):
		d, err := zstd.NewReader(br)
		if err != nil {
			return nil, err
		}
		return d.IOReadCloser(), nil
	}
	return br, nil
}

const whiteout, opaque = ".wh.", ".wh..wh..opq"

// unpackTar applies one layer's tar to root. Every path resolves inside
// root, through any symlink an earlier layer left, as Docker resolves it.
func unpackTar(root string, r io.Reader) error {
	tr := tar.NewReader(r)
	created := map[string]bool{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		rel := path.Clean("/" + h.Name)
		if rel == "/" {
			continue
		}
		parent, err := resolveInRoot(root, path.Dir(rel), true)
		if err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
		base := path.Base(rel)
		switch {
		case base == opaque:
			if err := clearExcept(parent, created); err != nil {
				return err
			}
			continue
		case strings.HasPrefix(base, whiteout):
			gone := strings.TrimPrefix(base, whiteout)
			if gone == "" || gone == "." || gone == ".." {
				return fmt.Errorf("%s: a whiteout of no file", h.Name)
			}
			if err := os.RemoveAll(filepath.Join(parent, gone)); err != nil {
				return err
			}
			continue
		}
		target := filepath.Join(parent, base)
		if err := writeEntry(root, target, h, tr); err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
		created[target] = true
	}
}

// clearExcept empties dir of what earlier layers put there.
func clearExcept(dir string, created map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if !created[p] {
			if err := os.RemoveAll(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeEntry makes one layer entry. Device nodes are not made: the toolbox's
// /dev is its own, and a node in its image would let the connector, as
// host root, open a host device.
func writeEntry(root, target string, h *tar.Header, r io.Reader) error {
	mode := h.FileInfo().Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	if fi, err := os.Lstat(target); err == nil && (!fi.IsDir() || h.Typeflag != tar.TypeDir) {
		if err := os.RemoveAll(target); err != nil {
			return err
		}
	}
	switch h.Typeflag {
	case tar.TypeDir:
		if err := os.Mkdir(target, 0o755); err != nil && !os.IsExist(err) {
			return err
		}
	case tar.TypeReg:
		f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, r)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	case tar.TypeSymlink:
		return os.Symlink(h.Linkname, target)
	case tar.TypeLink:
		lrel := path.Clean("/" + h.Linkname)
		lparent, err := resolveInRoot(root, path.Dir(lrel), false)
		if err != nil {
			return err
		}
		return os.Link(filepath.Join(lparent, path.Base(lrel)), target)
	case tar.TypeFifo:
		return fifo(target, h)
	default:
		return nil
	}
	return own(target, h, mode)
}

// maxLinks bounds the symlinks followed resolving one path.
const maxLinks = 40

// resolveInRoot is rel's location under root, following symlinks as if
// root were "/": an absolute target restarts from root, and ".." never
// climbs above it. With create, missing directories are made.
func resolveInRoot(root, rel string, create bool) (string, error) {
	todo := splitPath(rel)
	var done []string
	links := 0
	for len(todo) > 0 {
		comp := todo[0]
		todo = todo[1:]
		if comp == ".." {
			if len(done) > 0 {
				done = done[:len(done)-1]
			}
			continue
		}
		next := filepath.Join(append([]string{root}, append(slices.Clone(done), comp)...)...)
		fi, err := os.Lstat(next)
		switch {
		case os.IsNotExist(err) && create:
			if err := os.Mkdir(next, 0o755); err != nil {
				return "", err
			}
		case err != nil:
			return "", err
		case fi.Mode()&os.ModeSymlink != 0:
			links++
			if links > maxLinks {
				return "", errors.New("too many symlinks")
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", err
			}
			if path.IsAbs(target) {
				done = nil
			}
			todo = append(splitPath(target), todo...)
			continue
		case !fi.IsDir() && len(todo) > 0:
			return "", fmt.Errorf("%s is not a directory", path.Join(append(done, comp)...))
		}
		done = append(done, comp)
	}
	return filepath.Join(append([]string{root}, done...)...), nil
}

func splitPath(p string) []string {
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

// Get is the image tagged ref.
func (s *Images) Get(ref string) (Image, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.refs()[ref]
	if !ok {
		return Image{}, fmt.Errorf("image %s: %w", ref, runtime.ErrImageMissing)
	}
	return s.image(id)
}

func (s *Images) image(id string) (Image, error) {
	var img Image
	raw, err := os.ReadFile(s.metaFile(id))
	if err != nil {
		return Image{}, err
	}
	return img, json.Unmarshal(raw, &img)
}

// Prune removes the unpacked images not in keep, by ID, except the newest.
func (s *Images) Prune(keep map[string]bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	type unpacked struct {
		id   string
		when int64
	}
	var all []unpacked
	for _, e := range entries {
		info, err := os.Stat(filepath.Join(s.Dir, e.Name(), "image.json"))
		if err != nil || !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		all = append(all, unpacked{"sha256:" + e.Name(), info.ModTime().UnixNano()})
	}
	slices.SortFunc(all, func(a, b unpacked) int { return int(b.when - a.when) })
	refs := s.refs()
	for i, u := range all {
		if i == 0 || keep[u.id] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(s.Dir, strings.TrimPrefix(u.id, "sha256:"))); err != nil {
			return err
		}
		for ref, id := range refs {
			if id == u.id {
				delete(refs, ref)
			}
		}
	}
	return s.writeRefs(refs)
}

func (s *Images) tag(refs []string, id string) error {
	all := s.refs()
	for _, r := range refs {
		all[r] = id
	}
	return s.writeRefs(all)
}

func (s *Images) refs() map[string]string {
	refs := map[string]string{}
	if raw, err := os.ReadFile(filepath.Join(s.Dir, "refs.json")); err == nil {
		_ = json.Unmarshal(raw, &refs)
	}
	return refs
}

func (s *Images) writeRefs(refs map[string]string) error {
	raw, _ := json.MarshalIndent(refs, "", "  ")
	tmp := filepath.Join(s.Dir, ".refs.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.Dir, "refs.json"))
}

func readJSON(tr *tar.Reader, name string, v any) error {
	raw, err := readEntry(tr, name, maxConfig)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func readEntry(tr *tar.Reader, name string, max int64) ([]byte, error) {
	h, err := tr.Next()
	if err != nil || h.Name != name {
		return nil, fmt.Errorf("load: expected %s next in the archive", name)
	}
	if h.Size > max {
		return nil, fmt.Errorf("load: %s is %d bytes, over %d", name, h.Size, max)
	}
	return io.ReadAll(tr)
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Clean removes what loads that never finished left: a connector stopped
// mid-unpack leaves a partial root behind.
func (s *Images) Clean() error {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".unpack-") {
			if err := os.RemoveAll(filepath.Join(s.Dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
