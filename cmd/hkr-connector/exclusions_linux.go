//go:build linux

package main

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/neighbours"
	"github.com/chrom-ar/hkr-connector/internal/netplumb"
	"github.com/chrom-ar/hkr-connector/internal/scope"
	"github.com/chrom-ar/hkr-connector/internal/tunnel"
	"github.com/chrom-ar/hkr-connector/internal/violations"
)

const (
	// tableEvery is how often the host's neighbour table is read, and the
	// most often HKr gets a changed `boundary`.
	tableEvery          = time.Minute
	neighbourProbeEvery = 10 * time.Minute
)

// exclusions keeps the running toolbox's fence and HKr's consent record in
// step with the scope and the excluded hosts' hardware addresses: the fence
// at once, the record within a minute, or at once when HKr's exclusions
// change.
type exclusions struct {
	scope   *scope.Scope
	ifaces  []string // as runOptions has them
	gateway netip.Addr
	table   *neighbours.Table
	client  *tunnel.Client

	mu       sync.Mutex
	pid      int              // the plumbed toolbox; 0 for none
	self     net.HardwareAddr // its eth0
	held     []net.HardwareAddr
	reported map[string]any
	cancel   context.CancelFunc

	// applying serializes fence updates, so an older one never lands
	// after a newer one.
	applying sync.Mutex
	// refenced runs after the whole fence was replaced, for the rules
	// others keep in it.
	refenced func(context.Context)
	// unfenced stops the toolbox when its fence could not be updated: it
	// may not go on under rules the customer has narrowed.
	unfenced func(context.Context)
}

func newExclusions(sc *scope.Scope, ifaces []string, gateway netip.Addr, client *tunnel.Client) *exclusions {
	return &exclusions{scope: sc, ifaces: ifaces, gateway: gateway, table: neighbours.NewTable(), client: client}
}

func (e *exclusions) hosts() []boundary.ExcludedHost {
	var gatewayMAC net.HardwareAddr
	if e.gateway.IsValid() {
		gatewayMAC = e.table.Latest(e.gateway)
	}
	return e.scope.Enforced().ExcludedHosts(e.table.All(), gatewayMAC)
}

// Dropped is what the toolbox's L2 fence refuses; while a toolbox runs, it
// only grows.
func (e *exclusions) Dropped() []net.HardwareAddr {
	now := boundary.DroppedMACs(e.hosts())
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pid == 0 {
		return now
	}
	e.held = stillDropped(e.held, now, e.self)
	return e.held
}

func (e *exclusions) fence(ctx context.Context) netplumb.Fence {
	return netplumb.Fence{Boundary: e.scope.Enforced(), Protected: protected(ctx), Dropped: e.Dropped()}
}

// Reason is why the fence refused a packet, as HKr shows it.
func (e *exclusions) Reason(ev violations.Event) string {
	if e.scope.Enforced().Excludes(ev.Addr) {
		return violations.Excluded
	}
	if ev.DstMAC != nil && slices.ContainsFunc(e.Dropped(), func(m net.HardwareAddr) bool { return bytes.Equal(m, ev.DstMAC) }) {
		return violations.Excluded
	}
	return violations.NotInScope
}

// report is the `boundary` frame's content now: what is enforced, with the
// hosts known, and the exclusions HKr sent, verbatim.
func (e *exclusions) report() map[string]any {
	r := e.scope.Enforced().Report(e.hosts())
	r["requested"] = e.scope.Requested()
	return r
}

// Report sends the `boundary` frame.
func (e *exclusions) Report(s *tunnel.Session) {
	r := e.report()
	h := frame.Header{"t": "boundary"}
	for k, v := range r {
		h[k] = v
	}
	if err := s.Send(h, nil); err != nil {
		return
	}
	e.mu.Lock()
	e.reported = r
	e.mu.Unlock()
}

// ReportNow sends the `boundary` frame if HKr is connected.
func (e *exclusions) ReportNow() {
	if s := e.client.Session(); s != nil {
		e.Report(s)
	}
}

// learn records found; a changed set reaches the running fence at once.
func (e *exclusions) learn(ctx context.Context, found ...boundary.Neighbour) {
	if e.table.Learn(found...) {
		e.apply(ctx)
	}
}

// refence reinstalls the running toolbox's whole fence for the enforced
// scope.
func (e *exclusions) refence(ctx context.Context) {
	done := e.update(ctx, "replace the fence", func(ctx context.Context, pid int) error {
		return netplumb.Refence(ctx, pid, e.fence(ctx))
	})
	if done && e.refenced != nil {
		e.refenced(ctx)
	}
}

// apply puts the current set in the running toolbox's fence.
func (e *exclusions) apply(ctx context.Context) {
	_ = e.update(ctx, "refuse an excluded host's hardware address", func(ctx context.Context, pid int) error {
		return netplumb.UpdateDroppedMACs(ctx, pid, e.Dropped())
	})
}

// update changes the running toolbox's fence, or stops the toolbox. It
// reports whether the change is in.
func (e *exclusions) update(ctx context.Context, what string, change func(context.Context, int) error) bool {
	e.applying.Lock()
	defer e.applying.Unlock()
	e.mu.Lock()
	pid := e.pid
	e.mu.Unlock()
	if pid == 0 {
		return false
	}
	err := tryThrice(ctx, time.Second, func(ctx context.Context) error { return change(ctx, pid) })
	if err == nil {
		return true
	}
	if ctx.Err() == nil {
		slog.Error("could not "+what+"; stopping the toolbox", "error", err)
		if e.unfenced != nil {
			e.unfenced(context.WithoutCancel(ctx))
		}
	}
	return false
}

// refresh reads the host's neighbour table and, when due, probes the small
// exclusions.
func (e *exclusions) refresh(ctx context.Context, probe bool) {
	if found, err := neighbours.HostTable(ctx, e.scope.Enforced().Interfaces); err == nil {
		e.learn(ctx, found...)
	} else {
		slog.Warn("could not read the neighbour table", "error", err)
	}
	if !probe {
		return
	}
	for iface, targets := range e.probeTargets() {
		found, err := neighbours.Probe(ctx, iface, targets)
		if err != nil {
			slog.Warn("could not probe the excluded hosts", "interface", iface, "error", err)
			continue
		}
		e.learn(ctx, found...)
	}
}

// probeTargets groups the addresses to probe by the interface on their
// segment.
func (e *exclusions) probeTargets() map[string][]netip.Addr {
	ifaces, err := boundary.Host(e.ifaces)
	if err != nil {
		return nil
	}
	out := map[string][]netip.Addr{}
	for _, a := range neighbours.ProbeTargets(e.scope.Enforced()) {
		for _, i := range ifaces {
			if slices.ContainsFunc(i.Addrs, func(p netip.Prefix) bool { return p.Masked().Contains(a) }) {
				out[i.Name] = append(out[i.Name], a)
				break
			}
		}
	}
	return out
}

// loop keeps the table current and resends `boundary` when its hosts changed.
func (e *exclusions) loop(ctx context.Context) {
	table := time.NewTicker(tableEvery)
	defer table.Stop()
	lastProbe := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-table.C:
		}
		probe := time.Since(lastProbe) >= neighbourProbeEvery
		if probe {
			lastProbe = time.Now()
		}
		e.refresh(ctx, probe)

		report := e.report()
		e.mu.Lock()
		stale := !reflect.DeepEqual(e.reported, report)
		e.mu.Unlock()
		if s := e.client.Session(); s != nil && stale {
			e.Report(s)
		}
	}
}

// watch learns from what excluded hosts send onto the toolbox's segment.
func (e *exclusions) watch(ctx context.Context, pid int) {
	e.stop()
	wctx, cancel := context.WithCancel(ctx)
	self, err := netplumb.SegmentMAC(ctx, pid)
	if err != nil {
		slog.Warn("could not read the toolbox's hardware address", "error", err)
	}
	e.mu.Lock()
	e.pid, e.self, e.held, e.cancel = pid, self, nil, cancel
	e.mu.Unlock()
	// Anything learned, or narrowed, since the toolbox was plumbed.
	e.refence(wctx)
	go func() {
		err := neighbours.ListenSeen(wctx, pid, netplumb.SeenGroup, func(n boundary.Neighbour) { e.learn(wctx, n) })
		if err != nil && wctx.Err() == nil {
			slog.Error("could not watch for excluded hosts", "error", err)
		}
	}()
}

func (e *exclusions) stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	e.pid, e.self, e.held = 0, nil, nil
}
