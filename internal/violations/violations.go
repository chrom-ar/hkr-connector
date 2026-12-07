// Package violations turns packets the boundary refused (logged to NFLOG
// group 77 inside the toolbox's namespace) into the `violations` frames HKr
// stores as scope violations: one aggregate per destination, flushed every
// 10 s.
package violations

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/tally"
)

// Event is one refused packet. DstMAC and SrcMAC are set when it was
// refused as an Ethernet frame, at the egress hook. Src is who the packet
// claimed to come from, and Claimed the address a neighbour advertisement
// claimed, if any.
type Event struct {
	Addr     netip.Addr
	Protocol string
	Port     int
	DstMAC   net.HardwareAddr
	SrcMAC   net.HardwareAddr
	Src      netip.Addr
	Claimed  netip.Addr
}

// Reasons HKr shows for a refusal.
const (
	NotInScope = "address_not_in_scope"
	Excluded   = "excluded"
	// Unrecorded is refusals the kernel dropped from a full log: counted,
	// with no address.
	Unrecorded = "unrecorded"
)

// Parse reads a refused packet's destination from its network layer. dst
// is the hardware address it was for, when it was refused as a frame.
func Parse(p []byte, dst net.HardwareAddr) (Event, bool) {
	dst = slices.Clone(dst)
	if len(p) < 1 {
		return Event{}, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return Event{}, false
		}
		addr := netip.AddrFrom4([4]byte(p[16:20]))
		return Event{Addr: addr, Protocol: proto(p[9]), Port: ipv4Port(p), DstMAC: dst, Src: netip.AddrFrom4([4]byte(p[12:16]))}, true
	case 6:
		if len(p) < 40 {
			return Event{}, false
		}
		e := Event{
			Addr: netip.AddrFrom16([16]byte(p[24:40])), Protocol: proto(p[6]), Port: port(p, 40, p[6]),
			DstMAC: dst, Src: netip.AddrFrom16([16]byte(p[8:24])),
		}
		// A neighbour advertisement's target, right after the header.
		if p[6] == 58 && len(p) >= 64 && p[40] == 136 {
			e.Claimed = netip.AddrFrom16([16]byte(p[48:64]))
		}
		return e, true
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

// ipv4Port is 0 for a malformed header, and for any fragment but the first,
// which carries no ports.
func ipv4Port(p []byte) int {
	headerLen := int(p[0]&0x0f) * 4
	fragmentOffset := binary.BigEndian.Uint16(p[6:8]) & 0x1fff
	if headerLen < 20 || fragmentOffset != 0 {
		return 0
	}
	return port(p, headerLen, p[9])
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

// Aggregator counts refused packets per destination, up to a cap for each
// reason: a flood of refusals for one reason cannot push the others into
// an overflow that has lost its addresses.
type Aggregator struct {
	max    int
	reason func(Event) string

	mu         sync.Mutex
	tallies    map[string]*tally.Tally[key, Event]
	order      []string
	unrecorded tally.Count
}

// NewAggregator holds at most max destinations per reason, which reason
// names when each refusal is counted.
func NewAggregator(max int, reason func(Event) string) *Aggregator {
	return &Aggregator{max: max, reason: reason, tallies: map[string]*tally.Tally[key, Event]{}}
}

func (a *Aggregator) of(reason string) *tally.Tally[key, Event] {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.tallies[reason]
	if t == nil {
		t = tally.New[key, Event](a.max)
		a.tallies[reason] = t
		a.order = append(a.order, reason)
	}
	return t
}

// Add counts e, refused at at.
func (a *Aggregator) Add(e Event, at time.Time) {
	a.of(a.reason(e)).Add(key{e.Addr, e.Protocol, e.Port}, e, at)
}

// Unrecorded counts n refusals the kernel could not log.
func (a *Aggregator) Unrecorded(n int, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.unrecorded.Add(tally.Count{N: n, First: at, Last: at})
}

// Flush returns what was counted, as `violations` items, and starts over.
func (a *Aggregator) Flush(runID string) []map[string]any {
	a.mu.Lock()
	reasons := slices.Clone(a.order)
	lost := a.unrecorded
	a.unrecorded = tally.Count{}
	a.mu.Unlock()
	var items []map[string]any
	if lost.N > 0 {
		items = append(items, item(runID, "*", "ip", 0, Unrecorded, lost))
	}
	for _, reason := range reasons {
		queued, entries, overflow := a.of(reason).Flush()
		items = append(items, queued...)
		for _, e := range entries {
			items = append(items, item(runID, e.Key.addr.String(), e.Key.protocol, e.Key.port, reason, e.Count))
		}
		if overflow.N > 0 {
			items = append(items, item(runID, "*", "ip", 0, reason, overflow))
		}
	}
	return items
}

// Requeue keeps items that could not be sent for the next flush, each
// with the others of its reason.
func (a *Aggregator) Requeue(items []map[string]any) {
	for _, it := range items {
		reason, _ := it["reason"].(string)
		if reason == "" {
			reason = NotInScope
		}
		a.of(reason).Requeue([]map[string]any{it})
	}
}

func item(runID, addr, protocol string, port int, reason string, c tally.Count) map[string]any {
	first, last := c.Stamps()
	return map[string]any{
		"run_id": runID, "address": addr, "protocol": protocol, "port": port, "reason": reason,
		"count": c.N, "first_seen_at": first, "last_seen_at": last,
	}
}
