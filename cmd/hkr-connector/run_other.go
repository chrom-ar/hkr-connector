//go:build !linux

package main

import (
	"context"
	"errors"

	"github.com/chrom-ar/hkr-connector/internal/identity"
)

func run(context.Context, runOptions, identity.State, identity.Key) error {
	return errors.New("the connector runs on Linux only")
}
