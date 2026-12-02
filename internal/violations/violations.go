// Package violations turns packets the boundary refused (logged to NFLOG
// group 77 inside the toolbox's namespace) into the `violations` frames HKr
// stores as scope violations: one aggregate per destination, flushed every
// 10 s. Nothing refused goes unreported; past the cap, the rest is counted.
package violations

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
)

// Event is one refused packet.
type Event struct {
	Addr     netip.Addr
	Protocol string
	Port     int
}

// Parse reads a refused packet's destination: an IP packet from the output
// hook, or an Ethernet frame from the egress hook.
func Parse(p []byte) (Event, bool) {
	if len(p) >= 14 && p[0]>>4 != 4 && p[0]>>4 != 6 {
		switch binary.BigEndian.Uint16(p[12:14]) {
		case 0x0800, 0x86dd:
			p = p[14:]
		}
	}
	if len(p) < 1 {
		return Event{}, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return Event{}, false
		}
		ihl := int(p[0]&0x0f) * 4
		addr := netip.AddrFrom4([4]byte(p[16:20]))
		return Event{addr, proto(p[9]), port(p, ihl, p[9])}, true
	case 6:
		if len(p) < 40 {
			return Event{}, false
		}
		addr := netip.AddrFrom16([16]byte(p[24:40]))
		return Event{addr, proto(p[6]), port(p, 40, p[6])}, true
	}
	return Event{}, false
}

func proto(n byte) string {
	switch n {
	case 1, 58:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 132:
		return "sctp"
	}
	return "ip"
}

func port(p []byte, at int, n byte) int {
	if (n == 6 || n == 17 || n == 132) && len(p) >= at+4 {
		return int(binary.BigEndian.Uint16(p[at+2 : at+4]))
	}
	return 0
}

type key struct {
	addr     netip.Addr
	protocol string
	port     int
}

type agg struct {
	count       int
	first, last time.Time
}

// PageSize keeps a `violations` frame's header, where the items travel,
// under frame.MaxHeader (64 KiB): an item encodes to about 200 bytes.
const PageSize = 250

// Pages splits items into frames' worth.
func Pages(items []map[string]any) [][]map[string]any {
	var pages [][]map[string]any
	for len(items) > 0 {
		n := min(len(items), PageSize)
		pages = append(pages, items[:n])
		items = items[n:]
	}
	return pages
}

// Aggregator counts refused packets per destination, up to a cap.
type Aggregator struct {
	queued   []map[string]any
	mu       sync.Mutex
	max      int
	seen     map[key]*agg
	order    []key
	overflow agg
}

func NewAggregator(max int) *Aggregator {
	return &Aggregator{max: max, seen: map[key]*agg{}}
}

func (a *Aggregator) Add(e Event, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := key{e.Addr, e.Protocol, e.Port}
	g := a.seen[k]
	if g == nil {
		if len(a.seen) >= a.max {
			bump(&a.overflow, at)
			return
		}
		g = &agg{}
		a.seen[k] = g
		a.order = append(a.order, k)
	}
	bump(g, at)
}

func bump(g *agg, at time.Time) {
	if g.count == 0 || at.Before(g.first) {
		g.first = at
	}
	if at.After(g.last) {
		g.last = at
	}
	g.count++
}

// Flush returns what was counted, as `violations` items, and starts over.
func (a *Aggregator) Flush(runID string, b boundary.Boundary) []map[string]any {
	a.mu.Lock()
	order, seen, overflow, queued := a.order, a.seen, a.overflow, a.queued
	a.order, a.seen, a.overflow, a.queued = nil, map[key]*agg{}, agg{}, nil
	a.mu.Unlock()

	items := make([]map[string]any, 0, len(queued)+len(order)+1)
	items = append(items, queued...)
	for _, k := range order {
		g := seen[k]
		reason := "address_not_in_scope"
		if b.Excludes(k.addr) {
			reason = "excluded"
		}
		items = append(items, item(runID, k.addr.String(), k.protocol, k.port, reason, g))
	}
	if overflow.count > 0 {
		items = append(items, item(runID, "*", "ip", 0, "address_not_in_scope", &overflow))
	}
	return items
}

// Requeue keeps items that could not be sent for the next flush, up to the
// aggregator's cap; past it they are dropped and counted in the overflow.
func (a *Aggregator) Requeue(items []map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, it := range items {
		if len(a.queued) >= a.max {
			bump(&a.overflow, time.Now())
			continue
		}
		a.queued = append(a.queued, it)
	}
}

func item(runID, addr, protocol string, port int, reason string, g *agg) map[string]any {
	return map[string]any{
		"run_id": runID, "address": addr, "protocol": protocol, "port": port, "reason": reason,
		"count": g.count, "first_seen_at": g.first.UTC().Format(time.RFC3339Nano),
		"last_seen_at": g.last.UTC().Format(time.RFC3339Nano),
	}
}
