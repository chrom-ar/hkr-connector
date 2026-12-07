package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/violations"
)

func hw(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

// During a run the fence never lets go of a hardware address it refused,
// and never refuses the toolbox's own.
func TestDroppedMACsOnlyGrowDuringARun(t *testing.T) {
	held := []net.HardwareAddr{hw("aa:00:00:00:00:09")}
	now := []net.HardwareAddr{hw("aa:00:00:00:00:10"), hw("aa:00:00:00:00:99")}
	got := stillDropped(held, now, hw("aa:00:00:00:00:99"))
	want := []net.HardwareAddr{hw("aa:00:00:00:00:09"), hw("aa:00:00:00:00:10")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestAFenceUpdateIsTriedThreeTimes(t *testing.T) {
	calls := 0
	err := tryThrice(context.Background(), time.Millisecond, func(context.Context) error {
		calls++
		return errors.New("nft failed")
	})
	if err == nil || calls != 3 {
		t.Fatalf("err %v after %d calls", err, calls)
	}
	calls = 0
	err = tryThrice(context.Background(), time.Millisecond, func(context.Context) error {
		calls++
		if calls < 2 {
			return errors.New("once")
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("err %v after %d calls", err, calls)
	}
}

// Without HKr, revocations and new exclusions cannot arrive: limit after
// HKr was last heard, the toolbox is stopped, once. It counts from HKr's
// last frame, not from when the drop was noticed, which takes a while.
func TestTheToolboxStopsLimitAfterHKrWasLastHeard(t *testing.T) {
	var running atomicBool
	running.set(true)
	heard := time.Now().Add(-50 * time.Millisecond)
	stopped := make(chan time.Time, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go stopWhenOffline(ctx, 100*time.Millisecond, 5*time.Millisecond, func() time.Time { return heard }, running.get, func(context.Context) {
		running.set(false)
		stopped <- time.Now()
	})
	select {
	case at := <-stopped:
		if late := at.Sub(heard) - 100*time.Millisecond; late < 0 || late > 30*time.Millisecond {
			t.Fatalf("stopped %v after the limit", late)
		}
	case <-time.After(time.Second):
		t.Fatal("the toolbox was never stopped")
	}
	select {
	case <-stopped:
		t.Fatal("stopped twice")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestHearingFromHKrKeepsTheToolbox(t *testing.T) {
	var running atomicBool
	running.set(true)
	var heard atomic.Int64
	heard.Store(time.Now().UnixNano())
	stopped := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go stopWhenOffline(ctx, 80*time.Millisecond, 5*time.Millisecond, func() time.Time { return time.Unix(0, heard.Load()) }, running.get, func(context.Context) { stopped <- struct{}{} })
	for range 8 {
		time.Sleep(30 * time.Millisecond)
		heard.Store(time.Now().UnixNano())
	}
	select {
	case <-stopped:
		t.Fatal("stopped although HKr kept being heard")
	default:
	}
}

// A frame for HKr that finds it disconnected waits for the next session.
func TestTheOutboxKeepsFramesUntilSent(t *testing.T) {
	var o outbox
	o.add(map[string]any{"t": "toolbox_stopped", "run_id": "r1"})
	if o.flush(func(map[string]any) error { return errors.New("down") }); len(o.pending) != 1 {
		t.Fatal("a frame that could not be sent was dropped")
	}
	var sent []string
	o.flush(func(h map[string]any) error { sent = append(sent, h["run_id"].(string)); return nil })
	if len(sent) != 1 || len(o.pending) != 0 {
		t.Fatalf("sent %v, pending %v", sent, o.pending)
	}
}

type atomicBool struct{ v atomic.Bool }

func (b *atomicBool) get() bool  { return b.v.Load() }
func (b *atomicBool) set(v bool) { b.v.Store(v) }

// A toolbox that writes past its disk limit is stopped, once.
func TestTheToolboxStopsPastItsDiskLimit(t *testing.T) {
	var used atomic.Int64
	used.Store(10)
	stopped := make(chan struct{}, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go stopWhenOver(ctx, 100, 5*time.Millisecond, func(context.Context) (int64, bool) { return used.Load(), used.Load() > 0 }, func(context.Context) {
		used.Store(0)
		stopped <- struct{}{}
	})
	time.Sleep(30 * time.Millisecond)
	select {
	case <-stopped:
		t.Fatal("stopped under the limit")
	default:
	}
	used.Store(101)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("never stopped past the limit")
	}
	select {
	case <-stopped:
		t.Fatal("stopped twice")
	case <-time.After(50 * time.Millisecond):
	}
}

// A halted host's hardware address is asked for once, and kept; one that
// cannot be found, or is the gateway's, is not refused.
func TestHaltedHostsAreRefusedByTheirMACOnce(t *testing.T) {
	asked := 0
	resolve := func(a netip.Addr) net.HardwareAddr {
		asked++
		if a == netip.MustParseAddr("10.0.0.51") {
			return hw("aa:00:00:00:00:51")
		}
		return nil
	}
	known := map[netip.Addr]net.HardwareAddr{}
	halted := []netip.Addr{netip.MustParseAddr("10.0.0.51"), netip.MustParseAddr("10.0.0.52")}
	got := haltedMACs(halted, known, resolve)
	if !reflect.DeepEqual(got, []net.HardwareAddr{hw("aa:00:00:00:00:51")}) {
		t.Fatalf("got %v", got)
	}
	haltedMACs(halted, known, resolve)
	if asked != 3 {
		t.Fatalf("asked %d times; the found one should be kept", asked)
	}
}

// A refusal is "excluded" whenever an excluded device is involved, by
// address or hardware address, as destination, source or claim; "halted"
// only otherwise.
func TestARefusalNamesTheExcludedDeviceFirst(t *testing.T) {
	b := boundary.Boundary{
		Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		Excluded: []netip.Prefix{netip.MustParsePrefix("10.0.0.9/32")},
	}
	dropped := []net.HardwareAddr{hw("aa:00:00:00:00:09")}
	halted := func(a netip.Addr) bool {
		return a == netip.MustParseAddr("10.0.0.50") || a == netip.MustParseAddr("10.0.0.9")
	}
	ip := netip.MustParseAddr
	for name, c := range map[string]struct {
		e    violations.Event
		want string
	}{
		"to excluded":       {violations.Event{Addr: ip("10.0.0.9")}, violations.Excluded},
		"from excluded":     {violations.Event{Addr: ip("10.0.0.60"), Src: ip("10.0.0.9")}, violations.Excluded},
		"claims excluded":   {violations.Event{Addr: ip("10.0.0.60"), Claimed: ip("10.0.0.9")}, violations.Excluded},
		"to excluded MAC":   {violations.Event{Addr: ip("10.0.0.60"), DstMAC: hw("aa:00:00:00:00:09")}, violations.Excluded},
		"from excluded MAC": {violations.Event{Addr: ip("10.0.0.60"), SrcMAC: hw("aa:00:00:00:00:09")}, violations.Excluded},
		"to halted":         {violations.Event{Addr: ip("10.0.0.50")}, "halted"},
		"to outside":        {violations.Event{Addr: ip("198.51.100.7")}, violations.NotInScope},
	} {
		if got := refusalReason(b, dropped, halted, c.e); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// A burst of changes updates the fence at most once an interval, and the
// last change is never left out.
func TestFenceUpdatesAreCoalesced(t *testing.T) {
	var runs atomic.Int32
	c := newCoalescer(100*time.Millisecond, func() { runs.Add(1) })
	for range 50 {
		c.poke()
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(250 * time.Millisecond)
	if n := runs.Load(); n < 1 || n > 3 {
		t.Fatalf("%d updates for a burst of 50", n)
	}
}
