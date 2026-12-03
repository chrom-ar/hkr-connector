//go:build !linux

package bundled

import "errors"

// Runtime is the bundled runtime, which exists only on Linux.
type Runtime struct{}

// New answers that the bundled runtime runs on Linux only.
func New(string) (*Runtime, error) {
	return nil, errors.New("the bundled runtime runs on Linux only")
}
