//go:build linux

package bundled

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// rootWithLinks is a toolbox root holding /etc, /tmp/x -> /etc and
// /up -> ../../.., beside a host directory it must never reach.
func rootWithLinks(t *testing.T) (root, host string) {
	t.Helper()
	base := t.TempDir()
	root, host = filepath.Join(base, "root"), filepath.Join(base, "host")
	for _, d := range []string{root + "/etc", root + "/tmp", host} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(host, "secret"), []byte("host"), 0o600)
	_ = os.Symlink("/etc", filepath.Join(root, "tmp/x"))
	_ = os.Symlink("../../..", filepath.Join(root, "up"))
	_ = os.Symlink(host, filepath.Join(root, "hostlink"))
	return root, host
}

func tarNames(t *testing.T, r io.Reader) []string {
	t.Helper()
	var names []string
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	sort.Strings(names)
	return names
}

func TestASymlinkCannotLeaveTheRoot(t *testing.T) {
	root, host := rootWithLinks(t)
	if err := writeFile(root, "/tmp/x/passwd", []byte("toolbox")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "etc/passwd")); err != nil || string(b) != "toolbox" {
		t.Fatalf("root/etc/passwd %q %v", b, err)
	}
	if err := writeFile(root, "/hostlink/secret", []byte("overwritten")); err == nil {
		if b, _ := os.ReadFile(filepath.Join(host, "secret")); string(b) != "host" {
			t.Fatal("a write through an absolute symlink reached the host")
		}
	}

	r, err := copyOut(root, "/up")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	names := tarNames(t, r)
	for _, n := range names {
		if n == "up/host/" || n == "up/host/secret" {
			t.Fatalf("copyOut through ../../.. reached the host: %v", names)
		}
	}
	if !contains(names, "up/etc/") {
		t.Fatalf("copyOut of /up did not list the root: %v", names)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func tarOf(t *testing.T, headers ...*tar.Header) io.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range headers {
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(h.Name))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			_, _ = tw.Write([]byte(h.Name))
		}
	}
	_ = tw.Close()
	return &buf
}

func TestCopyInRefusesEscapingEntries(t *testing.T) {
	for name, entries := range map[string]func(host string) []*tar.Header{
		"dotdot": func(string) []*tar.Header {
			return []*tar.Header{{Name: "../evil", Typeflag: tar.TypeReg, Mode: 0o644}}
		},
		"absolute": func(host string) []*tar.Header {
			return []*tar.Header{{Name: host + "/evil", Typeflag: tar.TypeReg, Mode: 0o644}}
		},
		"via link": func(host string) []*tar.Header {
			return []*tar.Header{{Name: "l", Typeflag: tar.TypeSymlink, Linkname: host}, {Name: "l/evil", Typeflag: tar.TypeReg, Mode: 0o644}}
		},
		"up link": func(string) []*tar.Header {
			return []*tar.Header{{Name: "u", Typeflag: tar.TypeSymlink, Linkname: "../../host"}, {Name: "u/evil", Typeflag: tar.TypeReg, Mode: 0o644}}
		},
		"hard link out": func(host string) []*tar.Header {
			return []*tar.Header{{Name: "h", Typeflag: tar.TypeLink, Linkname: "../../host/secret"}}
		},
	} {
		root, host := rootWithLinks(t)
		_ = os.MkdirAll(filepath.Join(root, "work"), 0o755)
		err := copyIn(root, "/work", tarOf(t, entries(host)...))
		if err == nil {
			t.Errorf("%s: an escaping entry was accepted", name)
		}
		if names := hostNames(t, host); !reflect.DeepEqual(names, []string{"secret"}) {
			t.Errorf("%s: the host directory now holds %v", name, names)
		}
		if _, err := os.Lstat(filepath.Join(root, "evil")); err == nil {
			t.Errorf("%s: wrote outside /work", name)
		}
	}
}

func hostNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestCopyInUnpacksInsideDir(t *testing.T) {
	root, _ := rootWithLinks(t)
	_ = os.MkdirAll(filepath.Join(root, "work"), 0o755)
	err := copyIn(root, "/work", tarOf(t,
		&tar.Header{Name: "sub/", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "sub/a", Typeflag: tar.TypeReg, Mode: 0o640},
		&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "sub/a"},
	))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "work/sub/a")); err != nil || string(b) != "sub/a" {
		t.Fatalf("sub/a %q %v", b, err)
	}
	info, _ := os.Stat(filepath.Join(root, "work/sub/a"))
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	if target, _ := os.Readlink(filepath.Join(root, "work/link")); target != "sub/a" {
		t.Fatalf("link -> %q", target)
	}
}

func TestCopyOutNamesLikeDocker(t *testing.T) {
	root, _ := rootWithLinks(t)
	_ = os.MkdirAll(filepath.Join(root, "work/out/sub"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "work/out/a"), []byte("a"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "work/out/sub/b"), []byte("b"), 0o644)
	r, err := copyOut(root, "/work/out")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got := tarNames(t, r); !reflect.DeepEqual(got, []string{"out/", "out/a", "out/sub/", "out/sub/b"}) {
		t.Fatalf("entries %v", got)
	}
}

func TestCopyInIntoAMissingDirErrs(t *testing.T) {
	root, _ := rootWithLinks(t)
	if err := copyIn(root, "/nowhere", tarOf(t, &tar.Header{Name: "a", Typeflag: tar.TypeReg})); err == nil {
		t.Fatal("copied into a directory that does not exist")
	}
}

// within fails the test if fn does not return in time: a FIFO opened
// without a reader blocks forever.
func within(t *testing.T, d time.Duration, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not return within %v", what, d)
	}
}

func TestWriteFileReplacesAFifoOrDeviceWithAFile(t *testing.T) {
	root, _ := rootWithLinks(t)
	if err := unix.Mkfifo(filepath.Join(root, "tmp/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	nodes := []string{"/tmp/fifo"}
	if os.Geteuid() == 0 {
		if err := unix.Mknod(filepath.Join(root, "tmp/dev"), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3))); err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, "/tmp/dev")
	}
	for _, n := range nodes {
		within(t, 3*time.Second, "writing "+n, func() {
			if err := writeFile(root, n, []byte("data")); err != nil {
				t.Errorf("%s: %v", n, err)
			}
		})
		info, err := os.Lstat(filepath.Join(root, n))
		if err != nil || !info.Mode().IsRegular() {
			t.Errorf("%s is %v after a write, want a regular file", n, info.Mode())
		}
	}
}

func TestCopyOutRefusesAFifo(t *testing.T) {
	root, _ := rootWithLinks(t)
	if err := unix.Mkfifo(filepath.Join(root, "tmp/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	within(t, 3*time.Second, "copying out a FIFO", func() {
		r, err := copyOut(root, "/tmp/fifo")
		if err == nil {
			_, err = io.Copy(io.Discard, r)
			r.Close()
		}
		if err == nil {
			t.Error("copied out a FIFO")
		}
	})
	within(t, 3*time.Second, "copying out a directory holding a FIFO", func() {
		r, err := copyOut(root, "/tmp")
		if err != nil {
			t.Error(err)
			return
		}
		defer r.Close()
		if names := tarNames(t, r); contains(names, "tmp/fifo") {
			t.Errorf("a FIFO went into the archive: %v", names)
		}
	})
}

func TestWriteFileMakesMissingDirectoriesInsideTheRoot(t *testing.T) {
	root, host := rootWithLinks(t)
	for file, lands := range map[string]string{
		"/etc/opencode/deep/opencode.json": "etc/opencode/deep/opencode.json",
		"/tmp/x/new/file":                  "etc/new/file",
	} {
		if err := writeFile(root, file, []byte("data")); err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		if raw, err := os.ReadFile(filepath.Join(root, lands)); err != nil || string(raw) != "data" {
			t.Errorf("%s did not land at %s: %q %v", file, lands, raw, err)
		}
	}
	_ = writeFile(root, "/hostlink/new/file", []byte("data"))
	if _, err := os.Stat(filepath.Join(host, "new")); err == nil {
		t.Fatal("made a directory on the host")
	}
}

// The toolbox decides how many files it holds; copy_out lists them a batch
// at a time and stops past a cap, so the root daemon's memory stays bounded.
func TestCopyOutStopsPastItsEntryCap(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "many")
	_ = os.MkdirAll(dir, 0o755)
	for i := range 20 {
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d", i)), nil, 0o644)
	}
	old := maxCopyOutEntries
	maxCopyOutEntries = 10
	t.Cleanup(func() { maxCopyOutEntries = old })
	r, err := copyOut(root, "/many")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.Copy(io.Discard, r); err == nil {
		t.Fatal("copied out past the entry cap")
	}
}
