package main

import (
	"bytes"
	"context"
	"net"
	"slices"
	"time"
)

// stillDropped is what the fence refuses during a run: what it refused
// already, and what it refuses now, never the toolbox's own address. A
// newly learned neighbour cannot lift a refusal before the run ends.
func stillDropped(held, now []net.HardwareAddr, self net.HardwareAddr) []net.HardwareAddr {
	out := slices.Clone(held)
	for _, m := range now {
		if !slices.ContainsFunc(out, func(h net.HardwareAddr) bool { return bytes.Equal(h, m) }) {
			out = append(out, m)
		}
	}
	return slices.DeleteFunc(out, func(m net.HardwareAddr) bool { return bytes.Equal(m, self) })
}

// tryThrice runs update until it succeeds, three times at most, pause apart.
func tryThrice(ctx context.Context, pause time.Duration, update func(context.Context) error) error {
	var err error
	for range 3 {
		if err = update(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(pause):
		}
	}
	return err
}
