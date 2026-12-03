//go:build !linux

package bundled

import "errors"

// RunInit is the toolbox's PID 1, which exists only on Linux.
func RunInit([]string) error {
	return errors.New("toolbox-init runs on Linux only")
}
