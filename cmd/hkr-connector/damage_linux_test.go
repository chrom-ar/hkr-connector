//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/health"
	"github.com/chrom-ar/hkr-connector/internal/netplumb"
)

// testDamage is damage control for a run on 10.77.0.0/24.
func testDamage(t *testing.T) (*damage, *damageRun) {
	t.Helper()
	b := boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}}
	d := newDamage(nil, func() boundary.Boundary { return b })
	monitor := health.NewMonitor(d.policy)
	r := &damageRun{
		id: "r1", pid: 4242, monitor: monitor,
		targets:    health.NewTargets(maxProbed, d.keeps(monitor)),
		handshakes: health.NewHandshakes(),
		kick:       make(chan struct{}, 1),
		macs:       map[netip.Addr]net.HardwareAddr{},
	}
	d.run = r
	d.refreshScope()
	return d, r
}

// Updates of the health rules never interleave: one that read the halted
// set before a new halt cannot land after the one that installed it.
func TestHealthUpdatesAreSerialized(t *testing.T) {
	d, r := testDamage(t)
	var in, most atomic.Int32
	d.install = func(context.Context, int, netplumb.Holds) error {
		n := in.Add(1)
		if n > most.Load() {
			most.Store(n)
		}
		time.Sleep(20 * time.Millisecond)
		in.Add(-1)
		return nil
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _ = d.apply(context.Background(), r) })
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Fatalf("%d updates ran at once", most.Load())
	}
}

// A hold that cannot be installed is retried, then the toolbox is stopped:
// HKr is never told a host is paced or halted when it is not.
func TestAHoldThatCannotBeInstalledStopsTheToolbox(t *testing.T) {
	d, r := testDamage(t)
	tries := 0
	d.install = func(context.Context, int, netplumb.Holds) error { tries++; return errors.New("nft failed") }
	stopped := false
	d.unfenced = func(context.Context) { stopped = true }
	if err := d.apply(context.Background(), r); err == nil || tries != 3 || !stopped {
		t.Fatalf("err %v, %d tries, stopped %v", err, tries, stopped)
	}
}

// A host excluded during the run is no longer probed from the host.
func TestATargetOutOfScopeIsNotProbed(t *testing.T) {
	d, r := testDamage(t)
	var probed []netip.Addr
	d.measure = func(_ context.Context, tg health.ProbeTarget) health.Probe {
		probed = append(probed, tg.Host)
		return health.Probe{OK: true, RTT: time.Millisecond, At: time.Now()}
	}
	r.targets.Hit(health.Sample{Host: netip.MustParseAddr("10.77.0.50")}, false, time.Now())
	r.targets.Hit(health.Sample{Host: netip.MustParseAddr("10.88.0.9")}, false, time.Now())
	d.probeAll(context.Background(), r)
	if len(probed) != 1 || probed[0] != netip.MustParseAddr("10.77.0.50") {
		t.Fatalf("probed %v", probed)
	}
}

// A halted host is no longer probed, so it does not keep a slot either;
// a paced one does.
func TestOnlyPacedHostsKeepTheirSlot(t *testing.T) {
	d, r := testDamage(t)
	keep := d.keeps(r.monitor)
	halted, paced := netip.MustParseAddr("10.77.0.50"), netip.MustParseAddr("10.77.0.51")
	at := time.Now()
	feed := func(a netip.Addr, rtt time.Duration, ok bool) {
		at = at.Add(5 * time.Second)
		r.monitor.Observe(a, health.Probe{RTT: rtt, OK: ok, At: at})
	}
	for range d.policy.BaselineProbes {
		feed(halted, 10*time.Millisecond, true)
		feed(paced, 10*time.Millisecond, true)
	}
	for range d.policy.Unreachable {
		feed(halted, 0, false)
	}
	for range d.policy.Streak {
		feed(paced, 400*time.Millisecond, true)
	}
	if r.monitor.State(halted) != health.Halted || r.monitor.State(paced) != health.Paced {
		t.Fatalf("states %s %s", r.monitor.State(halted), r.monitor.State(paced))
	}
	if keep(halted) || !keep(paced) {
		t.Fatalf("halted kept %v, paced kept %v", keep(halted), keep(paced))
	}
}

// A host slow to answer handshakes calls for probes at once, but at most
// one round a second.
func TestProbeRoundsAreSpacedOut(t *testing.T) {
	d, r := testDamage(t)
	var rounds atomic.Int32
	d.measure = func(context.Context, health.ProbeTarget) health.Probe {
		rounds.Add(1)
		return health.Probe{OK: true, RTT: time.Millisecond, At: time.Now()}
	}
	r.targets.Hit(health.Sample{Host: netip.MustParseAddr("10.77.0.50")}, false, time.Now())
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			select {
			case r.kick <- struct{}{}:
			default:
			}
			time.Sleep(time.Millisecond)
		}
	}()
	d.probeLoop(ctx, r)
	if n := rounds.Load(); n > 2 {
		t.Fatalf("%d rounds in 1.5 s", n)
	}
}
