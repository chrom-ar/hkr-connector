//go:build linux

package main

import (
	"github.com/chrom-ar/hkr-connector/internal/agent"
	"github.com/chrom-ar/hkr-connector/internal/bundled"
)

func newBundled(dir string) (agent.Runtime, error) {
	rt, err := bundled.New(dir)
	if err != nil {
		return nil, err
	}
	return rt, nil
}
