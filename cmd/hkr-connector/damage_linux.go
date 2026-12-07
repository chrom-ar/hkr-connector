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
	"github.com/chrom-ar/hkr-connector/internal/tally"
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
	// install puts holds in the toolbox's fence; measure probes a host.
	install func(context.Context, int, netplumb.Holds) error
	measure func(context.Context, health.ProbeTarget) health.Probe
	// unfenced stops the toolbox when its holds cannot be installed.
	unfenced func(context.Context)
	// applying serializes updates of the holds: one that read the states
	// before a new halt must not land after the one that installed it.
	applying sync.Mutex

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
	return &damage{client: client, enforce: enforced, policy: health.Balanced, install: netplumb.UpdateHealth, measure: health.Measure}
}

// keeps says which hosts keep their place among the targets: the paced
// ones, still probed. A halted host is not probed again until released.
func (d *damage) keeps(m *health.Monitor) func(netip.Addr) bool {
	return func(a netip.Addr) bool { return m.State(a) == health.Paced }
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
	monitor := health.NewMonitor(d.policy)
	r := &damageRun{
		id: runID, pid: pid, cancel: cancel,
		monitor:    monitor,
		targets:    health.NewTargets(maxProbed, d.keeps(monitor)),
		handshakes: health.NewHandshakes(),
		kick:       make(chan struct{}, 1),
		macs:       map[netip.Addr]net.HardwareAddr{},
	}
	d.mu.Lock()
	d.run = r
	d.mu.Unlock()
	d.refreshScope()

	go nsnflog.Keep(rctx, pid, netplumb.HealthGroup, func(p nsnflog.Packet) { d.sampled(r, p) })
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

// minRoundGap spaces out probe rounds that slow handshakes call for: a
// scanned host decides how slow they are.
const minRoundGap = time.Second

func (d *damage) probeLoop(ctx context.Context, r *damageRun) {
	t := time.NewTicker(healthProbeEvery)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.kick:
			if wait := minRoundGap - time.Since(last); wait > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
		}
		last = time.Now()
		d.refreshScope()
		r.handshakes.Expire(time.Now())
		d.probeAll(ctx, r)
	}
}

// probeAll probes every due host at once and acts on what changed.
func (d *damage) probeAll(ctx context.Context, r *damageRun) {
	var wg sync.WaitGroup
	changes := make(chan health.Item, maxProbed)
	for _, tg := range r.targets.Due(time.Now()) {
		// Excluded since it was found: no longer probed from the host.
		if r.monitor.State(tg.Host) == health.Halted || !d.allows(tg.Host) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if it, changed := r.monitor.Observe(tg.Host, d.measure(ctx, tg)); changed {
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
	// HKr hears of a pace or a halt only once it is in place.
	if d.apply(ctx, r) == nil {
		d.report(r, items)
	}
}

// apply puts the run's paced and halted hosts in the toolbox's fence. If
// they cannot be, after a few tries, the toolbox is stopped.
func (d *damage) apply(ctx context.Context, r *damageRun) error {
	d.applying.Lock()
	defer d.applying.Unlock()
	halted := r.monitor.InState(health.Halted)
	r.macMu.Lock()
	haltedMACs(halted, r.macs, func(a netip.Addr) net.HardwareAddr {
		if d.macOf == nil {
			return nil
		}
		return d.macOf(ctx, a)
	})
	r.macMu.Unlock()
	err := tryThrice(ctx, 200*time.Millisecond, func(ctx context.Context) error { return d.install(ctx, r.pid, d.holdsOf(r)) })
	if err != nil && ctx.Err() == nil {
		slog.Error("could not pace or halt a degrading host; stopping the toolbox", "error", err)
		if d.unfenced != nil {
			d.unfenced(context.WithoutCancel(ctx))
		}
	}
	return err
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

// report sends items to HKr, in pages that fit a frame. One that cannot go
// now is not lost: every host that ever left ok is sent again on the next
// connect.
func (d *damage) report(r *damageRun, items []health.Item) {
	s := d.client.Session()
	if s == nil {
		return
	}
	list := make([]map[string]any, len(items))
	for i, it := range items {
		list[i] = healthItem(r.id, it)
	}
	for _, page := range tally.Pages(list) {
		if err := s.Send(frame.Header{"t": "target_health", "items": page}, nil); err != nil {
			slog.Warn("could not report a host's health; it goes again on reconnect", "error", err)
			return
		}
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
	if d.apply(ctx, r) == nil {
		d.report(r, []health.Item{it})
	}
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
