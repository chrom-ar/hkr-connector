//go:build !linux

package main

import (
	"github.com/chrom-ar/hkr-connector/internal/agent"
	"github.com/chrom-ar/hkr-connector/internal/bundled"
)

func newBundled(dir string) (agent.Runtime, error) {
	_, err := bundled.New(dir)
	return nil, err
}
