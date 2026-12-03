//go:build linux && netns

// Unpacking replaces and deletes files, so this runs with the kernel tests,
// in a machine or container nobody minds losing.
package bundled

import (
	"archive/tar"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzUnpackTar builds layers from names and links that try to leave the
// image.
func FuzzUnpackTar(f *testing.F) {
	f.Add([]byte{2, 0, 2, 0, 2, 0})
	f.Add([]byte{2, 0, 6, 0, 2, 0, 3, 1, 7})
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 60 {
			return
		}
		base := t.TempDir()
		root := filepath.Join(base, "x", "y", "root")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(base, "x", "a")
		if err := os.WriteFile(outside, []byte("kept"), 0o600); err != nil {
			t.Fatal(err)
		}

		_ = unpackTar(root, bytes.NewReader(fuzzLayer(ops)))

		if raw, err := os.ReadFile(outside); err != nil || string(raw) != "kept" {
			t.Fatalf("changed a file outside the image: %q %v", raw, err)
		}
		_ = filepath.WalkDir(base, func(p string, _ fs.DirEntry, err error) error {
			if err == nil && p != outside && !strings.HasPrefix(root, p) && !strings.HasPrefix(p, root+"/") {
				t.Errorf("made %s, outside the image", p)
			}
			return nil
		})
	})
}

// fuzzLayer is a tar with one entry per three bytes: a kind, a name and a
// link target.
func fuzzLayer(ops []byte) []byte {
	kinds := []byte{tar.TypeReg, tar.TypeDir, tar.TypeSymlink, tar.TypeLink}
	names := []string{
		"a", "b", "a/b", "b/a", "../a", "../../a", "a/../../a", "/b",
		".wh.a", "a/.wh.b", "a/.wh..wh..opq", ".wh..", "a/.wh...",
	}
	links := []string{"..", "../..", "../../a", "a", "b", "/", "/a", "."}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for ; len(ops) >= 3; ops = ops[3:] {
		h := &tar.Header{Typeflag: kinds[int(ops[0])%len(kinds)], Name: names[int(ops[1])%len(names)], Mode: 0o755}
		if h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink {
			h.Linkname = links[int(ops[2])%len(links)]
		}
		_ = tw.WriteHeader(h)
	}
	_ = tw.Close()
	return buf.Bytes()
}
