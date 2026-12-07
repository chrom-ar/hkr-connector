//go:build linux

package main

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/health"
	"github.com/chrom-ar/hkr-connector/internal/netplumb"
	"github.com/chrom-ar/hkr-connector/internal/nsnflog"
	"github.com/chrom-ar/hkr-connector/internal/tunnel"
)

const (
	healthProbeEvery = 5 * time.Second
	// maxProbed caps the hosts probed at once.
	maxProbed = 64
)

// damage is damage control for the run in progress: it probes the hosts the
// toolbox works on, paces or halts those that degrade, and reports each
// change to HKr.
type damage struct {
	client  *tunnel.Client
	enforce func() boundary.Boundary
	policy  health.Policy
	// macOf finds a host's hardware address, nil for none or the gateway's.
	macOf func(context.Context, netip.Addr) net.HardwareAddr

	mu      sync.Mutex
	run     *damageRun
	inScope atomic.Pointer[boundary.Boundary]
}

// damageRun is one run's damage control.
type damageRun struct {
	id         string
	pid        int
	monitor    *health.Monitor
	targets    *health.Targets
	handshakes *health.Handshakes
	kick       chan struct{}
	cancel     context.CancelFunc

	macMu sync.Mutex
	macs  map[netip.Addr]net.HardwareAddr // of hosts halted so far
}

func newDamage(client *tunnel.Client, enforced func() boundary.Boundary) *damage {
	return &damage{client: client, enforce: enforced, policy: health.Balanced}
}

func (d *damage) current() *damageRun {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.run
}

// start begins damage control for the toolbox pid, running runID.
func (d *damage) start(ctx context.Context, pid int, runID string) {
	d.stop()
	rctx, cancel := context.WithCancel(ctx)
	r := &damageRun{
		id: runID, pid: pid, cancel: cancel,
		monitor:    health.NewMonitor(d.policy),
		targets:    health.NewTargets(maxProbed),
		handshakes: health.NewHandshakes(),
		kick:       make(chan struct{}, 1),
		macs:       map[netip.Addr]net.HardwareAddr{},
	}
	d.mu.Lock()
	d.run = r
	d.mu.Unlock()
	d.refreshScope()

	go func() {
		err := nsnflog.Listen(rctx, pid, netplumb.HealthGroup, func(p nsnflog.Packet) { d.sampled(r, p) })
		if err != nil && rctx.Err() == nil {
			slog.Error("could not sample the toolbox's traffic for damage control", "error", err)
		}
	}()
	go d.probeLoop(rctx, r)
}

func (d *damage) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.run != nil {
		d.run.cancel()
		d.run = nil
	}
}

func (d *damage) refreshScope() {
	b := d.enforce()
	d.inScope.Store(&b)
}

func (d *damage) allows(a netip.Addr) bool {
	b := d.inScope.Load()
	return b != nil && b.Allows(a)
}

// sampled reads a packet the fence sampled: a SYN or echo out marks a host
// busy; a slow SYN-ACK back calls for a probe now.
func (d *damage) sampled(r *damageRun, p nsnflog.Packet) {
	now := time.Now()
	_, network := p.Split()
	if _, out := p.Frame(); out {
		if s, ok := r.handshakes.Out(network, now); ok && d.allows(s.Host) {
			r.targets.Hit(s, false, now)
		}
		return
	}
	s, ok := r.handshakes.In(network, now)
	if !ok || !d.allows(s.Host) {
		return
	}
	r.targets.Hit(s, true, now)
	if base := r.monitor.Baseline(s.Host); base > 0 && s.Handshake > max(time.Duration(d.policy.SlowFactor*float64(base)), d.policy.SlowFloor) {
		select {
		case r.kick <- struct{}{}:
		default:
		}
	}
}

func (d *damage) probeLoop(ctx context.Context, r *damageRun) {
	t := time.NewTicker(healthProbeEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.kick:
		}
		d.refreshScope()
		r.handshakes.Expire(time.Now())
		d.probeAll(ctx, r)
	}
}

// probeAll probes every due host at once and acts on what changed.
func (d *damage) probeAll(ctx context.Context, r *damageRun) {
	held := func(a netip.Addr) bool { return r.monitor.State(a) != health.OK }
	var wg sync.WaitGroup
	changes := make(chan health.Item, maxProbed)
	for _, tg := range r.targets.Due(time.Now(), held) {
		if r.monitor.State(tg.Host) == health.Halted {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if it, changed := r.monitor.Observe(tg.Host, health.Measure(ctx, tg)); changed {
				changes <- it
			}
		}()
	}
	wg.Wait()
	close(changes)
	var items []health.Item
	for it := range changes {
		items = append(items, it)
	}
	if len(items) == 0 || ctx.Err() != nil {
		return
	}
	d.apply(ctx, r)
	d.report(r, items)
}

// apply puts the run's paced and halted hosts in the toolbox's fence.
func (d *damage) apply(ctx context.Context, r *damageRun) {
	halted := r.monitor.InState(health.Halted)
	r.macMu.Lock()
	haltedMACs(halted, r.macs, func(a netip.Addr) net.HardwareAddr {
		if d.macOf == nil {
			return nil
		}
		return d.macOf(ctx, a)
	})
	r.macMu.Unlock()
	err := netplumb.UpdateHealth(ctx, r.pid, d.holdsOf(r))
	if err != nil {
		slog.Error("could not pace or halt a degrading host", "error", err)
	}
}

// holds is what the run holds the toolbox to, for a fence that replaces
// the running one.
func (d *damage) holds() netplumb.Holds {
	r := d.current()
	if r == nil {
		return netplumb.Holds{PaceLimit: d.policy.PaceLimit}
	}
	return d.holdsOf(r)
}

// holdsOf is r's holds, with the hardware addresses found so far.
func (d *damage) holdsOf(r *damageRun) netplumb.Holds {
	halted := r.monitor.InState(health.Halted)
	r.macMu.Lock()
	macs := haltedMACs(halted, r.macs, func(netip.Addr) net.HardwareAddr { return nil })
	r.macMu.Unlock()
	return netplumb.Holds{Halted: halted, HaltedMACs: macs, Paced: r.monitor.InState(health.Paced), PaceLimit: d.policy.PaceLimit}
}

// report sends items to HKr. One that cannot go now is not lost: every
// host that ever left ok is sent again on the next connect.
func (d *damage) report(r *damageRun, items []health.Item) {
	s := d.client.Session()
	if s == nil {
		return
	}
	list := make([]any, len(items))
	for i, it := range items {
		list[i] = healthItem(r.id, it)
	}
	if err := s.Send(frame.Header{"t": "target_health", "items": list}, nil); err != nil {
		slog.Warn("could not report a host's health; it goes again on reconnect", "error", err)
	}
}

// ReportAll sends every host that left ok, in its current state.
func (d *damage) ReportAll() {
	if r := d.current(); r != nil {
		if items := r.monitor.Items(); len(items) > 0 {
			d.report(r, items)
		}
	}
}

// Halted is whether the run in progress halted addr.
func (d *damage) Halted(addr netip.Addr) bool {
	r := d.current()
	return r != nil && r.monitor.State(addr) == health.Halted
}

// Release lets a halted host be tested again; false when the run is not
// the one in progress or the host is not halted.
func (d *damage) Release(ctx context.Context, runID string, addr netip.Addr) bool {
	r := d.current()
	if r == nil || r.id != runID {
		return false
	}
	it, ok := r.monitor.Release(addr, time.Now())
	if !ok {
		return false
	}
	d.apply(ctx, r)
	d.report(r, []health.Item{it})
	return true
}

func healthItem(runID string, it health.Item) map[string]any {
	m := map[string]any{
		"run_id": runID, "address": it.Address.String(), "state": it.State, "reason": it.Reason,
		"baseline_ms": it.Baseline.Milliseconds(), "current_ms": it.Current.Milliseconds(),
		"error_rate": it.ErrorRate, "changed_at": it.ChangedAt.UTC().Format(time.RFC3339Nano),
	}
	if it.LimitPPS > 0 {
		m["limit_pps"] = it.LimitPPS
	}
	return m
}

// handler answers HKr: `release` here, every other op through the agent.
type handler struct {
	agent  tunnel.Handler
	damage *damage
}

func (h handler) Handle(ctx context.Context, r *tunnel.Request) {
	if r.Op != "release" {
		h.agent.Handle(ctx, r)
		return
	}
	addr, err := netip.ParseAddr(frame.String(r.Args, "address"))
	if err != nil || !h.damage.Release(ctx, frame.String(r.Args, "run_id"), addr) {
		r.Fail("not_halted")
		return
	}
	r.Respond(map[string]any{}, nil)
}
