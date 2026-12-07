//go:build linux

package bundled

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The toolbox runs while the connector reads and writes its files, so
// every path is resolved by the kernel relative to a file descriptor, and
// never as a host path string: a symlink the toolbox plants, even between
// two calls, cannot take the connector outside the toolbox's root.

const (
	inRootFlags  = unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS
	beneathFlags = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS
)

func openRoot(root string) (int, error) {
	return unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

func openat2(dirfd int, p string, flags uint64, resolve uint64) (int, error) {
	return unix.Openat2(dirfd, p, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: resolve})
}

// writeFile puts contents at file, as the toolbox would see it, as a new
// regular file: whatever was there, a FIFO or a device node included, is
// replaced, never opened.
func writeFile(root, file string, contents []byte) error {
	rootfd, err := openRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(rootfd) }()
	rel := path.Clean("/" + file)
	parent, err := mkdirInRoot(rootfd, path.Dir(rel))
	if err != nil {
		return fmt.Errorf("write %s: %w", file, err)
	}
	defer func() { _ = unix.Close(parent) }()
	base := path.Base(rel)
	if err := unix.Unlinkat(parent, base, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("write %s: %w", file, err)
	}
	fd, err := unix.Openat(parent, base, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
	if err != nil {
		return fmt.Errorf("write %s: %w", file, err)
	}
	f := os.NewFile(uintptr(fd), file)
	_, err = f.Write(contents)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// mkdirInRoot opens dir, absolute and clean, as the toolbox would see it,
// making what is missing.
func mkdirInRoot(rootfd int, dir string) (int, error) {
	const flags = unix.O_PATH | unix.O_DIRECTORY
	fd, err := openat2(rootfd, "/", flags, inRootFlags)
	if err != nil {
		return -1, err
	}
	walked := "/"
	for _, comp := range splitPath(dir) {
		walked = path.Join(walked, comp)
		next, err := openat2(rootfd, walked, flags, inRootFlags)
		if errors.Is(err, unix.ENOENT) {
			if err = unix.Mkdirat(fd, comp, 0o755); err == nil || errors.Is(err, unix.EEXIST) {
				next, err = openat2(rootfd, walked, flags, inRootFlags)
			}
		}
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// copyIn unpacks a tar stream into dir, which must exist. No entry may
// land outside dir: absolute names, "..", and symlinks that lead out are
// refused.
func copyIn(root, dir string, tarball io.Reader) error {
	rootfd, err := openRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(rootfd) }()
	dirfd, err := openat2(rootfd, dir, unix.O_PATH|unix.O_DIRECTORY, inRootFlags)
	if err != nil {
		return fmt.Errorf("copy into %s: %w", dir, err)
	}
	defer func() { _ = unix.Close(dirfd) }()

	tr := tar.NewReader(tarball)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		rel := path.Clean(h.Name)
		if path.IsAbs(h.Name) || rel == ".." || strings.HasPrefix(rel, "../") {
			return fmt.Errorf("copy into %s: %q leaves it", dir, h.Name)
		}
		if rel == "." {
			continue
		}
		if err := extract(dirfd, rel, h, tr); err != nil {
			return fmt.Errorf("copy into %s: %s: %w", dir, h.Name, err)
		}
	}
}

func extract(dirfd int, rel string, h *tar.Header, r io.Reader) error {
	parent, err := mkdirBeneath(dirfd, path.Dir(rel))
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(parent) }()
	base := path.Base(rel)
	mode := uint32(h.FileInfo().Mode().Perm())
	switch h.Typeflag {
	case tar.TypeDir:
		if err := unix.Mkdirat(parent, base, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
		fd, err := unix.Openat(parent, base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		return settle(fd, h, mode)
	case tar.TypeReg:
		_ = unix.Unlinkat(parent, base, 0)
		fd, err := unix.Openat(parent, base, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), base)
		if _, err := io.Copy(f, r); err != nil {
			_ = f.Close()
			return err
		}
		return settleFile(f, h, mode)
	case tar.TypeSymlink:
		_ = unix.Unlinkat(parent, base, 0)
		return unix.Symlinkat(h.Linkname, parent, base)
	case tar.TypeLink:
		target := path.Clean(h.Linkname)
		if path.IsAbs(h.Linkname) || target == ".." || strings.HasPrefix(target, "../") {
			return fmt.Errorf("hard link to %q leaves the target", h.Linkname)
		}
		srcParent, err := openat2(dirfd, path.Dir(target), unix.O_PATH|unix.O_DIRECTORY, beneathFlags)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(srcParent) }()
		_ = unix.Unlinkat(parent, base, 0)
		return unix.Linkat(srcParent, path.Base(target), parent, base, 0)
	}
	return nil
}

// mkdirBeneath opens rel under dirfd, making what is missing; a symlink
// that leads out of dirfd is refused by the kernel.
func mkdirBeneath(dirfd int, rel string) (int, error) {
	fd, err := unix.Dup(dirfd)
	if err != nil {
		return -1, err
	}
	for _, comp := range splitPath(rel) {
		next, err := openat2(fd, comp, unix.O_PATH|unix.O_DIRECTORY, beneathFlags)
		if errors.Is(err, unix.ENOENT) {
			if err = unix.Mkdirat(fd, comp, 0o755); err == nil || errors.Is(err, unix.EEXIST) {
				next, err = openat2(fd, comp, unix.O_PATH|unix.O_DIRECTORY, beneathFlags)
			}
		}
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// settle gives an open directory the entry's owner, then its mode.
func settle(fd int, h *tar.Header, mode uint32) error {
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Fchown(fd, h.Uid, h.Gid); err != nil && !errors.Is(err, unix.EPERM) {
		return err
	}
	return unix.Fchmod(fd, mode)
}

func settleFile(f *os.File, h *tar.Header, mode uint32) error {
	err := f.Chown(h.Uid, h.Gid)
	if err != nil && !errors.Is(err, os.ErrPermission) {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(os.FileMode(mode)); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// copyOut is a tar of dir, its entries named under path.Base(dir), as
// Docker's archive API names them.
// maxCopyOutEntries caps the files and directories one copy_out walks:
// the toolbox decides how many there are.
var maxCopyOutEntries = 1_000_000

func copyOut(root, dir string) (io.ReadCloser, error) {
	rootfd, err := openRoot(root)
	if err != nil {
		return nil, err
	}
	fd, err := openat2(rootfd, dir, readFlags, inRootFlags)
	_ = unix.Close(rootfd)
	if err != nil {
		return nil, fmt.Errorf("copy out %s: %w", dir, err)
	}
	if err := fileOrDir(fd); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("copy out %s: %w", dir, err)
	}
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		w := &walker{tw: tw, left: maxCopyOutEntries}
		err := w.walk(fd, path.Base(path.Clean("/"+dir)))
		if err == nil {
			err = tw.Close()
		}
		pw.CloseWithError(err)
	}()
	return pr, nil
}

// readFlags open a file to read without blocking on a FIFO the toolbox
// swapped in, nor taking a terminal.
const readFlags = unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOCTTY

var errNotFile = errors.New("not a regular file or a directory")

// fileOrDir refuses an open fd that is neither.
func fileOrDir(fd int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if t := st.Mode & unix.S_IFMT; t != unix.S_IFREG && t != unix.S_IFDIR {
		return errNotFile
	}
	return nil
}

// walk writes the open file fd, named name, and all it holds; it closes fd.
// walker writes a tree as tar, counting down the entries it may visit.
type walker struct {
	tw   *tar.Writer
	left int
}

func (w *walker) walk(fd int, name string) error {
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
	h := header(name, &st)
	if isDir {
		h.Name += "/"
	}
	if w.left--; w.left < 0 {
		return errors.New("copy out: too many files")
	}
	if err := w.tw.WriteHeader(h); err != nil {
		return err
	}
	if !isDir {
		_, err := io.Copy(w.tw, f)
		return err
	}
	// A batch at a time: the toolbox decides how large a directory is.
	for {
		entries, err := f.ReadDir(1024)
		for _, e := range entries {
			if err := w.walkChild(fd, e.Name(), name+"/"+e.Name()); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (w *walker) walkChild(dirfd int, child, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, child, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		if w.left--; w.left < 0 {
			return errors.New("copy out: too many files")
		}
		buf := make([]byte, unix.PathMax)
		n, err := unix.Readlinkat(dirfd, child, buf)
		if err != nil {
			return err
		}
		h := header(name, &st)
		h.Typeflag, h.Linkname = tar.TypeSymlink, string(buf[:n])
		return w.tw.WriteHeader(h)
	case unix.S_IFDIR, unix.S_IFREG:
		fd, err := unix.Openat(dirfd, child, readFlags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		// It may have been swapped since Fstatat: check what was opened.
		if err := fileOrDir(fd); err != nil {
			_ = unix.Close(fd)
			return nil
		}
		return w.walk(fd, name)
	}
	return nil
}

func header(name string, st *unix.Stat_t) *tar.Header {
	h := &tar.Header{
		Name: name, Mode: int64(st.Mode & 0o7777), Uid: int(st.Uid), Gid: int(st.Gid),
		ModTime: time.Unix(st.Mtim.Unix()),
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		h.Typeflag = tar.TypeDir
	default:
		h.Typeflag, h.Size = tar.TypeReg, st.Size
	}
	return h
}
