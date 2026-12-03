package main

import (
	"fmt"

	"github.com/chrom-ar/hkr-connector/internal/agent"
	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

// chooseRuntime prefers the host's Docker or Podman, and falls back to the
// connector's own runtime under dir. It answers the runtime and its name:
// docker, podman or bundled.
func chooseRuntime(sockets []string, dir string) (agent.Runtime, string, error) {
	if e, err := runtime.DetectIn(sockets); err == nil {
		return e, e.Name(), nil
	}
	b, err := newBundled(dir)
	if err != nil {
		return nil, "", fmt.Errorf("neither Docker nor Podman answers, and the bundled runtime cannot run: %w", err)
	}
	return b, "bundled", nil
}
