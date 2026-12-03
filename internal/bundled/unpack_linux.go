//go:build linux

package bundled

import (
	"archive/tar"
	"os"

	"golang.org/x/sys/unix"
)

// fifo makes a named pipe the image holds.
func fifo(target string, h *tar.Header) error {
	if err := unix.Mkfifo(target, uint32(h.FileInfo().Mode().Perm())); err != nil {
		return err
	}
	return os.Lchown(target, h.Uid, h.Gid)
}

// own gives target the layer's owner, then its mode: chown clears setuid.
func own(target string, h *tar.Header, mode os.FileMode) error {
	if err := os.Lchown(target, h.Uid, h.Gid); err != nil && !os.IsPermission(err) {
		return err
	}
	return os.Chmod(target, mode)
}
