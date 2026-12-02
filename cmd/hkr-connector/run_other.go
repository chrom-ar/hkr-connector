//go:build !linux

package main

import (
	"context"
	"crypto/ed25519"
	"errors"

	"github.com/chrom-ar/hkr-connector/internal/identity"
)

func run(context.Context, runOptions, identity.State, ed25519.PrivateKey) error {
	return errors.New("the connector runs on Linux only")
}
