package main

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/violations"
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

// stopWhenOffline stops the toolbox once HKr has been unreachable for
// limit: revocations and new exclusions arrive only from HKr, so a toolbox
// cut off from it may not go on.
func stopWhenOffline(ctx context.Context, limit, every time.Duration, connected, running func() bool, stop func(context.Context)) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	var down time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		switch {
		case connected():
			down = time.Time{}
		case down.IsZero():
			down = time.Now()
		case running() && time.Since(down) >= limit:
			stop(ctx)
		}
	}
}

// outbox keeps frames for HKr until a session takes them.
type outbox struct {
	mu      sync.Mutex
	pending []map[string]any
}

func (o *outbox) add(h map[string]any) {
	o.mu.Lock()
	o.pending = append(o.pending, h)
	o.mu.Unlock()
}

// flush sends what is pending, in order, and keeps what could not be sent.
func (o *outbox) flush(send func(map[string]any) error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for len(o.pending) > 0 {
		if send(o.pending[0]) != nil {
			return
		}
		o.pending = o.pending[1:]
	}
}

// stopWhenOver stops the toolbox once what it wrote passes limit bytes.
// used reports the running toolbox's usage, and false when none runs.
func stopWhenOver(ctx context.Context, limit int64, every time.Duration, used func(context.Context) (int64, bool), stop func(context.Context)) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if n, running := used(ctx); running && n > limit {
			stop(ctx)
		}
	}
}

// haltedMACs are the hardware addresses of the halted hosts, so the fence
// refuses them at addresses damage control does not watch. A found one is
// kept in known; one not found is asked for again next time.
func haltedMACs(halted []netip.Addr, known map[netip.Addr]net.HardwareAddr, resolve func(netip.Addr) net.HardwareAddr) []net.HardwareAddr {
	var out []net.HardwareAddr
	for _, a := range halted {
		mac, ok := known[a]
		if !ok {
			if mac = resolve(a); mac != nil {
				known[a] = mac
			}
		}
		if mac != nil && !slices.ContainsFunc(out, func(m net.HardwareAddr) bool { return bytes.Equal(m, mac) }) {
			out = append(out, mac)
		}
	}
	return out
}

// refusalReason is why the fence refused e, as HKr shows it: "excluded"
// whenever an excluded device is involved, by address or hardware address,
// as destination, source or claim; "halted" only after that.
func refusalReason(b boundary.Boundary, dropped []net.HardwareAddr, halted func(netip.Addr) bool, e violations.Event) string {
	isDropped := func(m net.HardwareAddr) bool {
		return m != nil && slices.ContainsFunc(dropped, func(d net.HardwareAddr) bool { return bytes.Equal(d, m) })
	}
	for _, a := range []netip.Addr{e.Addr, e.Src, e.Claimed} {
		if a.IsValid() && b.Excludes(a) {
			return violations.Excluded
		}
	}
	if isDropped(e.DstMAC) || isDropped(e.SrcMAC) {
		return violations.Excluded
	}
	if halted(e.Addr) {
		return "halted"
	}
	return violations.NotInScope
}

// coalescer runs fn at most once an interval however often it is poked,
// and always once after the last poke.
type coalescer struct {
	every time.Duration
	fn    func()

	mu      sync.Mutex
	pending bool
}

func newCoalescer(every time.Duration, fn func()) *coalescer {
	return &coalescer{every: every, fn: fn}
}

func (c *coalescer) poke() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending {
		return
	}
	c.pending = true
	time.AfterFunc(c.every, func() {
		c.mu.Lock()
		c.pending = false
		c.mu.Unlock()
		c.fn()
	})
}
