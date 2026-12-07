package health

import (
	"net/netip"
	"testing"
	"time"
)

var (
	t0   = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	addr = netip.MustParseAddr("10.77.0.50")
)

// prober feeds probes 5 s apart, as the connector does.
type prober struct {
	t  *testing.T
	m  *Monitor
	at time.Time
}

func newProber(t *testing.T) *prober {
	return &prober{t: t, m: NewMonitor(Balanced), at: t0}
}

func (p *prober) probe(rtt time.Duration, ok bool) (Item, bool) {
	p.at = p.at.Add(5 * time.Second)
	return p.m.Observe(addr, Probe{RTT: rtt, OK: ok, At: p.at})
}

// warm gives the host a 10 ms baseline.
func (p *prober) warm() {
	for i := 0; i < Balanced.BaselineProbes; i++ {
		if _, changed := p.probe(10*time.Millisecond, true); changed {
			p.t.Fatal("a state change while learning the baseline")
		}
	}
}

func (p *prober) expect(it Item, changed bool, state, reason string) {
	p.t.Helper()
	if !changed || it.State != state || it.Reason != reason {
		p.t.Fatalf("got %+v changed=%v, want %s/%s", it, changed, state, reason)
	}
}

func TestNothingIsJudgedBeforeTheBaseline(t *testing.T) {
	p := newProber(t)
	for i := 0; i < 5; i++ {
		if _, changed := p.probe(0, false); changed {
			t.Fatal("a host with no baseline changed state")
		}
	}
}

func TestSlowAnswersPaceThenRecover(t *testing.T) {
	p := newProber(t)
	p.warm()
	p.probe(300*time.Millisecond, true)
	p.probe(300*time.Millisecond, true)
	it, changed := p.probe(300*time.Millisecond, true)
	p.expect(it, changed, Paced, LatencyClimb)
	if it.LimitPPS != 50 || it.Baseline != 10*time.Millisecond || it.Current != 300*time.Millisecond {
		t.Fatalf("item %+v", it)
	}

	// Near baseline for 30 s: six probes after the first good one.
	var last Item
	for i := 0; i < 7; i++ {
		if it, changed := p.probe(15*time.Millisecond, true); changed {
			last = it
		}
	}
	if last.State != OK || last.Reason != Recovered {
		t.Fatalf("after 30 s near baseline: %+v", last)
	}
}

// A small absolute climb on a very fast host is not degradation.
func TestTheFloorKeepsFastHostsFromPacing(t *testing.T) {
	p := newProber(t)
	p.warm()
	for i := 0; i < 5; i++ {
		if _, changed := p.probe(150*time.Millisecond, true); changed {
			t.Fatal("15× a 10 ms baseline, under the 200 ms floor, paced the host")
		}
	}
}

func TestFailuresPace(t *testing.T) {
	p := newProber(t)
	p.warm()
	p.probe(10*time.Millisecond, true)
	p.probe(0, false)
	it, changed := p.probe(0, false)
	// 2 of 3 failed: over 30%.
	p.expect(it, changed, Paced, ErrorsClimb)
}

func TestUnreachableAfterLoadHalts(t *testing.T) {
	p := newProber(t)
	p.warm()
	p.probe(0, false)
	p.probe(10*time.Millisecond, true)
	p.probe(10*time.Millisecond, true)
	p.probe(10*time.Millisecond, true)
	p.probe(10*time.Millisecond, true)
	p.probe(10*time.Millisecond, true)
	p.probe(0, false)
	p.probe(0, false)
	it, changed := p.probe(0, false)
	p.expect(it, changed, Halted, UnreachableAfterLoad)
}

func TestStillDegradedAfterAMinutePacedHalts(t *testing.T) {
	p := newProber(t)
	p.warm()
	for i := 0; i < 3; i++ {
		p.probe(300*time.Millisecond, true)
	}
	var last Item
	for i := 0; i < 12; i++ {
		if it, changed := p.probe(300*time.Millisecond, true); changed {
			last = it
		}
	}
	if last.State != Halted || last.Reason != LatencyClimb {
		t.Fatalf("after a minute paced: %+v", last)
	}
	if got := p.m.InState(Halted); len(got) != 1 || got[0] != addr {
		t.Fatalf("halted %v", got)
	}
}

func TestAHaltHoldsUntilReleased(t *testing.T) {
	p := newProber(t)
	p.warm()
	for i := 0; i < 3; i++ {
		p.probe(0, false)
	}
	for i := 0; i < 10; i++ {
		if _, changed := p.probe(10*time.Millisecond, true); changed {
			t.Fatal("a halted host recovered on its own")
		}
	}
	if _, ok := p.m.Release(netip.MustParseAddr("10.77.0.51"), p.at); ok {
		t.Fatal("released a host that is not halted")
	}
	it, ok := p.m.Release(addr, p.at)
	p.expect(it, ok, OK, Released)
	if _, ok := p.m.Release(addr, p.at); ok {
		t.Fatal("released twice")
	}
}

func TestItemsListsOnlyHostsThatLeftOK(t *testing.T) {
	p := newProber(t)
	p.warm()
	p.m.Observe(netip.MustParseAddr("10.77.0.60"), Probe{RTT: time.Millisecond, OK: true, At: t0})
	for i := 0; i < 3; i++ {
		p.probe(0, false)
	}
	items := p.m.Items()
	if len(items) != 1 || items[0].Address != addr || items[0].State != Halted {
		t.Fatalf("items %+v", items)
	}
}

// A host already slow when first measured gets a high baseline; the slow
// limit still stays under the probe's timeout, so it can be paced.
func TestASlowStartingHostCanStillBePaced(t *testing.T) {
	p := newProber(t)
	for i := 0; i < Balanced.BaselineProbes; i++ {
		p.probe(600*time.Millisecond, true)
	}
	p.probe(1900*time.Millisecond, true)
	p.probe(1900*time.Millisecond, true)
	it, changed := p.probe(1900*time.Millisecond, true)
	p.expect(it, changed, Paced, LatencyClimb)
}
