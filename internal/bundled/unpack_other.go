//go:build !linux

package bundled

import (
	"archive/tar"
	"os"
)

// fifo skips named pipes where they cannot be made.
func fifo(string, *tar.Header) error { return nil }

// own sets mode; ownership is kept only on Linux.
func own(target string, _ *tar.Header, mode os.FileMode) error {
	return os.Chmod(target, mode)
}
