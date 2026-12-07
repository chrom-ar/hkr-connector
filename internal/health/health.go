// Package health is damage control: it watches how each host the toolbox
// works on answers the connector's probes, and decides when to pace the
// toolbox's traffic to a host that degrades under load, and when to halt it
// for the rest of the run. It never narrows which hosts are found, only how
// hard a struggling one is pushed.
package health

import (
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

// States and reasons as HKr shows them.
const (
	OK     = "ok"
	Paced  = "paced"
	Halted = "halted"

	LatencyClimb         = "latency_climb"
	ErrorsClimb          = "errors_climb"
	UnreachableAfterLoad = "unreachable_after_load"
	Recovered            = "recovered"
	Released             = "released"
)

// Policy is how cautious damage control is.
type Policy struct {
	// BaselineProbes good answers make a host's baseline, their median.
	BaselineProbes int
	// A probe is slow above SlowFactor × baseline, and above SlowFloor;
	// always above SlowCeiling, which stays under the probe's timeout so a
	// host already slow when first measured can still be paced.
	SlowFactor  float64
	SlowFloor   time.Duration
	SlowCeiling time.Duration
	// Window is how many recent probes the failure rate is over.
	Window   int
	FailRate float64
	// Streak slow probes running pace a host.
	Streak int
	// PaceLimit is the toolbox's packets per second to a paced host.
	PaceLimit int
	// HaltAfter is how long a paced host may stay degraded before it is
	// halted.
	HaltAfter time.Duration
	// Unreachable failures running, after the host answered, halt it.
	Unreachable int
	// A paced host recovers after RecoverAfter of answers within
	// RecoverFactor × baseline.
	RecoverFactor float64
	RecoverAfter  time.Duration
}

// Balanced is the default.
var Balanced = Policy{
	BaselineProbes: 6,
	SlowFactor:     5,
	SlowFloor:      200 * time.Millisecond,
	SlowCeiling:    1500 * time.Millisecond,
	Window:         10,
	FailRate:       0.3,
	Streak:         3,
	PaceLimit:      50,
	HaltAfter:      60 * time.Second,
	Unreachable:    3,
	RecoverFactor:  2,
	RecoverAfter:   30 * time.Second,
}

// Probe is one answer, or its absence.
type Probe struct {
	RTT time.Duration
	OK  bool
	At  time.Time
}

// Item is a host's state, as a `target_health` item carries it.
type Item struct {
	Address   netip.Addr
	State     string
	Reason    string
	Baseline  time.Duration
	Current   time.Duration
	ErrorRate float64
	LimitPPS  int
	ChangedAt time.Time
}

type host struct {
	addr      netip.Addr
	baseline  time.Duration
	warmup    []time.Duration
	window    []bool // recent probes: true for a failure
	last      Probe
	slow      int // slow probes running
	fails     int // failures running
	state     string
	reason    string
	since     time.Time // when the state was entered
	goodSince time.Time // start of the current run of near-baseline answers
	changed   bool      // ever left ok
}

// Monitor tracks every host probed during one run.
type Monitor struct {
	policy Policy

	mu    sync.Mutex
	hosts map[netip.Addr]*host
}

// NewMonitor tracks hosts under p.
func NewMonitor(p Policy) *Monitor {
	return &Monitor{policy: p, hosts: map[netip.Addr]*host{}}
}

// Observe takes a probe's result and returns the host's new state when it
// changed.
func (m *Monitor) Observe(addr netip.Addr, p Probe) (Item, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.hosts[addr]
	if h == nil {
		h = &host{addr: addr, state: OK}
		m.hosts[addr] = h
	}
	before := h.state
	m.record(h, p)
	m.decide(h, p.At)
	if h.state == before {
		return Item{}, false
	}
	return m.item(h), true
}

// Release lets a halted host be tested again.
func (m *Monitor) Release(addr netip.Addr, at time.Time) (Item, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.hosts[addr]
	if h == nil || h.state != Halted {
		return Item{}, false
	}
	h.window, h.slow, h.fails, h.goodSince = nil, 0, 0, time.Time{}
	m.enter(h, OK, Released, at)
	return m.item(h), true
}

// Items is every host that ever left ok, in its current state.
func (m *Monitor) Items() []Item {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Item
	for _, h := range m.hosts {
		if h.changed {
			out = append(out, m.item(h))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address.Less(out[j].Address) })
	return out
}

// InState lists the hosts in state, sorted.
func (m *Monitor) InState(state string) []netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []netip.Addr
	for a, h := range m.hosts {
		if h.state == state {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// State is a host's state; ok for one never probed.
func (m *Monitor) State(addr netip.Addr) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.hosts[addr]; h != nil {
		return h.state
	}
	return OK
}

// Baseline is a host's, zero until it has one.
func (m *Monitor) Baseline(addr netip.Addr) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.hosts[addr]; h != nil {
		return h.baseline
	}
	return 0
}

func (m *Monitor) record(h *host, p Probe) {
	h.last = p
	if h.baseline == 0 {
		if p.OK {
			h.warmup = append(h.warmup, p.RTT)
			if len(h.warmup) == m.policy.BaselineProbes {
				h.baseline = median(h.warmup)
				h.warmup = nil
			}
		}
		return
	}
	h.window = append(h.window, !p.OK)
	if len(h.window) > m.policy.Window {
		h.window = h.window[1:]
	}
	if p.OK {
		h.fails = 0
	} else {
		h.fails++
	}
	if m.slow(h, p) {
		h.slow++
	} else {
		h.slow = 0
	}
	if p.OK && p.RTT <= time.Duration(m.policy.RecoverFactor*float64(h.baseline)) {
		if h.goodSince.IsZero() {
			h.goodSince = p.At
		}
	} else {
		h.goodSince = time.Time{}
	}
}

func (m *Monitor) slow(h *host, p Probe) bool {
	limit := max(time.Duration(m.policy.SlowFactor*float64(h.baseline)), m.policy.SlowFloor)
	if m.policy.SlowCeiling > 0 {
		limit = min(limit, m.policy.SlowCeiling)
	}
	return p.OK && p.RTT > limit
}

// decide moves a host with a baseline between states.
func (m *Monitor) decide(h *host, now time.Time) {
	if h.baseline == 0 {
		return
	}
	switch h.state {
	case OK:
		switch {
		case h.fails >= m.policy.Unreachable:
			m.enter(h, Halted, UnreachableAfterLoad, now)
		case h.slow >= m.policy.Streak:
			m.enter(h, Paced, LatencyClimb, now)
		case len(h.window) >= m.policy.Streak && m.failRate(h) > m.policy.FailRate:
			m.enter(h, Paced, ErrorsClimb, now)
		}
	case Paced:
		switch {
		case h.fails >= m.policy.Unreachable:
			m.enter(h, Halted, UnreachableAfterLoad, now)
		case !h.goodSince.IsZero() && now.Sub(h.goodSince) >= m.policy.RecoverAfter:
			m.enter(h, OK, Recovered, now)
		case now.Sub(h.since) >= m.policy.HaltAfter && m.degraded(h):
			m.enter(h, Halted, h.reason, now)
		}
	}
}

// degraded is whether the last probe was slow or failed.
func (m *Monitor) degraded(h *host) bool {
	return !h.last.OK || m.slow(h, h.last)
}

func (m *Monitor) enter(h *host, state, reason string, at time.Time) {
	h.state, h.reason, h.since, h.changed = state, reason, at, true
}

func (m *Monitor) failRate(h *host) float64 {
	if len(h.window) == 0 {
		return 0
	}
	n := 0
	for _, failed := range h.window {
		if failed {
			n++
		}
	}
	return float64(n) / float64(len(h.window))
}

func (m *Monitor) item(h *host) Item {
	it := Item{
		Address: h.addr, State: h.state, Reason: h.reason, Baseline: h.baseline,
		ErrorRate: m.failRate(h), ChangedAt: h.since,
	}
	if h.last.OK {
		it.Current = h.last.RTT
	}
	if h.state == Paced {
		it.LimitPPS = m.policy.PaceLimit
	}
	return it
}

func median(d []time.Duration) time.Duration {
	s := slices.Clone(d)
	slices.Sort(s)
	return s[len(s)/2]
}
