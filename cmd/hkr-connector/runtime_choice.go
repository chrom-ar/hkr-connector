package main

import (
	"errors"
	"fmt"

	"github.com/chrom-ar/hkr-connector/internal/agent"
	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

// chooseRuntime prefers the host's Docker or Podman, and falls back to the
// connector's own runtime under dir only when neither is there. It answers the runtime and its name:
// docker, podman or bundled.
func chooseRuntime(sockets []string, dir string) (agent.Runtime, string, error) {
	e, err := runtime.DetectIn(sockets)
	switch {
	case err == nil:
		return e, e.Name(), nil
	case errors.Is(err, runtime.ErrEngineSilent):
		// systemd starts the connector again; the bundled runtime would
		// lose the engine's profiles and the toolboxes it runs.
		return nil, "", err
	}
	b, err := newBundled(dir)
	if err != nil {
		return nil, "", fmt.Errorf("neither Docker nor Podman answers, and the bundled runtime cannot run: %w", err)
	}
	return b, "bundled", nil
}
