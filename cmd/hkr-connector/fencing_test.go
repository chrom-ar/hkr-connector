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

// Without HKr, revocations and new exclusions cannot arrive: after a while
// offline the toolbox is stopped, once.
func TestTheToolboxStopsAfterTooLongOffline(t *testing.T) {
	var connected, running atomicBool
	running.set(true)
	stopped := make(chan struct{}, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go stopWhenOffline(ctx, 60*time.Millisecond, 5*time.Millisecond, connected.get, running.get, func(context.Context) {
		running.set(false)
		stopped <- struct{}{}
	})
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("the toolbox was never stopped")
	}
	select {
	case <-stopped:
		t.Fatal("stopped twice")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestReconnectingInTimeKeepsTheToolbox(t *testing.T) {
	var connected, running atomicBool
	running.set(true)
	stopped := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go stopWhenOffline(ctx, 80*time.Millisecond, 5*time.Millisecond, connected.get, running.get, func(context.Context) { stopped <- struct{}{} })
	for range 4 {
		time.Sleep(50 * time.Millisecond)
		connected.set(true)
		time.Sleep(10 * time.Millisecond)
		connected.set(false)
	}
	select {
	case <-stopped:
		t.Fatal("stopped although HKr came back each time")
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
